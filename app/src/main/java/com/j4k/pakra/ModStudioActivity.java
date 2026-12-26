package com.j4k.pakra;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Mod Studio: analyze, patch, inject into, and re-sign APKs the user
 * owns or has permission to modify. Flat red/cream rows, no boxed
 * buttons, no chips, no three-dots menu. Heavy work runs on a
 * background executor; results open in {@link ReportActivity}.
 */
public class ModStudioActivity extends Activity {

    public static final String EXTRA_APK_PATH = "apk_path";
    public static final String EXTRA_SECTION = "section";

    private static final int REQ_PICK_APK = 4101;
    private static final int REQ_PICK_DEX = 4102;
    private static final int REQ_PICK_SO = 4103;
    private static final int REQ_PICK_ASSET = 4104;
    private static final int REQ_PICK_ANY = 4105;

    private static final String[] ABIS = {
            "arm64-v8a", "armeabi-v7a", "x86_64", "x86"};
    private static final String[] HOOK_TYPES = {
            "entry-log", "return-true", "return-false", "return-int",
            "call-static"};

    private Ui ui;
    private boolean destroyed;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private ScrollView scrollView;
    private TextView statusText;
    private TextView targetStatus;
    private View workflowAnchor;
    private View templateAnchor;
    private int rowIndex;

    /** Current working APK (picked copy or a produced output). */
    private File targetApk;
    /** First picked / preselected APK, for before/after checks. */
    private File originalApk;
    private String pendingAbi = ABIS[0];

    private interface ReportJob {
        String run() throws Exception;
    }

    private interface FileJob {
        File run() throws Exception;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        buildUi();
        String preset = getIntent().getStringExtra(EXTRA_APK_PATH);
        if (preset != null && !preset.trim().isEmpty()) {
            File file = new File(preset.trim());
            if (file.isFile()) {
                setTarget(file, true);
            } else {
                setTargetStatus("No target APK yet. Pick one below.\n"
                        + "Preselected path not found: " + preset.trim());
                toast("Preselected APK not found");
            }
        }
        String section = getIntent().getStringExtra(EXTRA_SECTION);
        if (section != null) {
            final String wanted = section.trim().toLowerCase(Locale.ROOT);
            scrollView.post(() -> {
                if (destroyed) return;
                if ("template".equals(wanted)) scrollTo(templateAnchor);
                else if ("workflow".equals(wanted)) scrollTo(workflowAnchor);
            });
        }
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        io.shutdownNow();
        super.onDestroy();
    }

    // ---- layout -----------------------------------------------------------

    private ImageButton toolButton(int res, String desc, Runnable action) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(res);
        b.setColorFilter(ui.text);
        b.setBackground(ui.ripple());
        b.setContentDescription(desc);
        b.setPadding(ui.dp(9), ui.dp(9), ui.dp(9), ui.dp(9));
        b.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(42), ui.dp(42)));
        b.setOnClickListener(v -> action.run());
        ui.pressable(b);
        return b;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(ui.bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        top.addView(toolButton(R.drawable.ic_back, "Back", () -> {
            finish();
            overridePendingTransition(R.anim.screen_enter_back,
                    R.anim.screen_exit_back);
        }));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView title = ui.text("Mod Studio", 16, ui.text, true);
        title.setSingleLine(true);
        statusText = ui.text("Analyze, patch, inject, re-sign", 11,
                ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_tools, "Mod Studio tools",
                this::showToolsSheet));
        root.addView(top);
        root.addView(ui.divider());

        scrollView = new ScrollView(this);
        scrollView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, ui.dp(6), 0, ui.dp(28));
        scrollView.addView(content);
        root.addView(scrollView);
        setContentView(root);
        ui.fadeInScreen(root);

        // Honest banner.
        TextView banner = ui.text(
                "For apps you own or have permission to modify only. "
                        + "A modified APK must be re-signed before it can "
                        + "install, and some apps detect tampering and "
                        + "refuse to run. Pakra does not bypass licenses, "
                        + "DRM, or payments.",
                13, ui.muted, false);
        banner.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(6));
        banner.setLineSpacing(0, 1.25f);
        content.addView(banner);
        ui.fadeSlideIn(banner, 0);

        buildWorkflow(content);
        buildTarget(content);
        buildAnalyze(content);
        buildPatch(content);
        buildInject(content);
        buildTemplate(content);
        buildRebuild(content);
    }

    private void addRow(LinearLayout content, int icon, String label,
                        String subtitle, Runnable action) {
        LinearLayout row = ui.flatRow(icon, label, subtitle, null,
                ui.accent, action);
        content.addView(row);
        ui.fadeSlideIn(row, Math.min(rowIndex++, 14) * 36L);
    }

    private void buildWorkflow(LinearLayout content) {
        workflowAnchor = ui.sectionHeader("WORKFLOW");
        content.addView(workflowAnchor);
        String[][] steps = {
                {"1. Analyze APK",
                        "Manifest, permissions, DEX, signature, native libs"},
                {"2. Find class / method / strings",
                        "Class and method finder, secret and URL finder"},
                {"3. Patch",
                        "String patch, smali hook snippet, overlay permission"},
                {"4. Inject dex / .so / assets",
                        "Add code, native libraries, or any file"},
                {"5. Add overlay mod menu",
                        "Generate the mod menu template project"},
                {"6. Rebuild",
                        "Repack the modified APK"},
                {"7. Re-sign",
                        "Sign with your own key so it can install"},
                {"8. Install / test",
                        "Install the result and test it on the device"},
        };
        for (String[] step : steps) {
            addRow(content, R.drawable.ic_check, step[0], step[1],
                    this::openWorkflowGuide);
        }
        addRow(content, R.drawable.ic_info, "Open the full workflow guide",
                "What each step does, in order", this::openWorkflowGuide);
    }

    private void buildTarget(LinearLayout content) {
        content.addView(ui.sectionHeader("TARGET APK"));
        targetStatus = ui.text("No target APK yet. Pick one below.",
                13, ui.muted, false);
        targetStatus.setPadding(ui.dp(18), ui.dp(2), ui.dp(18), ui.dp(6));
        targetStatus.setLineSpacing(0, 1.25f);
        content.addView(targetStatus);
        addRow(content, R.drawable.ic_apk, "Pick APK",
                "Copied to Pakra cache; the original is untouched",
                this::pickApk);
        addRow(content, R.drawable.ic_refresh, "Reset to original APK",
                "Point the tools back at the first picked APK", () -> {
                    if (originalApk == null || !originalApk.isFile()) {
                        toast("No original APK yet - pick one first");
                        return;
                    }
                    setTarget(originalApk, false);
                    toast("Target reset to " + originalApk.getName());
                });
    }

    private void buildAnalyze(LinearLayout content) {
        content.addView(ui.sectionHeader("ANALYZE"));
        addRow(content, R.drawable.ic_file_code, "Manifest",
                "Decoded AndroidManifest.xml",
                () -> withTarget(apk -> runReport("Manifest",
                        () -> ApkParsers.manifestXml(apk))));
        addRow(content, R.drawable.ic_lock, "Permissions",
                "Requested permissions and what they allow",
                () -> withTarget(apk -> runReport("Permissions",
                        () -> ModStudio.permissionReport(apk, this))));
        addRow(content, R.drawable.ic_code, "DEX report",
                "Classes, methods, and strings overview",
                () -> withTarget(apk -> runReport("DEX report",
                        () -> ApkParsers.dexReport(apk))));
        addRow(content, R.drawable.ic_search, "Class / method finder",
                "Search cross-references and classes.dex strings",
                this::promptFinder);
        addRow(content, R.drawable.ic_find, "Secret / URL finder",
                "URLs, keys, and tokens hiding in the APK",
                () -> withTarget(apk -> runReport("Secrets and URLs",
                        () -> ApkAdvanced.secretFinder(apk))));
        addRow(content, R.drawable.ic_eye, "Anti-tamper scan",
                "Signature, root, and integrity checks the app may run",
                () -> withTarget(apk -> runReport("Anti-tamper scan",
                        () -> ApkAdvanced.antiTamperScan(apk, this))));
        addRow(content, R.drawable.ic_sign, "Signature",
                "Who signed this APK and with what",
                () -> withTarget(apk -> runReport("Signature",
                        () -> PowerTools.apkSignatureDetails(this, apk))));
        addRow(content, R.drawable.ic_storage, "Native libraries",
                ".so files per ABI inside the APK",
                () -> withTarget(apk -> runReport("Native libraries",
                        () -> ModStudio.nativeLibSummary(apk))));
    }

    private void buildPatch(LinearLayout content) {
        content.addView(ui.sectionHeader("PATCH"));
        addRow(content, R.drawable.ic_replace, "String patcher",
                "Replace a string in place; same length works best",
                this::promptStringPatch);
        addRow(content, R.drawable.ic_code, "Smali hook snippet",
                "Generate a hook for a class and method",
                this::promptSmaliHook);
        addRow(content, R.drawable.ic_plus, "Add overlay permission",
                "SYSTEM_ALERT_WINDOW for a floating mod menu",
                () -> withTarget(apk -> runResultJob(
                        "Overlay permission added",
                        () -> ModStudio.addOverlayPermission(apk,
                                downloadDir()))));
    }

    private void buildInject(LinearLayout content) {
        content.addView(ui.sectionHeader("INJECT"));
        addRow(content, R.drawable.ic_code, "Inject dex",
                "Add a classesN.dex to the APK",
                () -> withTarget(apk -> pickFile(REQ_PICK_DEX)));
        addRow(content, R.drawable.ic_storage, "Inject .so",
                "Add a native library for one ABI",
                () -> withTarget(apk -> chooseAbi()));
        addRow(content, R.drawable.ic_file, "Add asset",
                "Put a file under assets/",
                () -> withTarget(apk -> pickFile(REQ_PICK_ASSET)));
        addRow(content, R.drawable.ic_plus, "Inject any file",
                "Put a file at an exact entry path in the APK",
                () -> withTarget(apk -> pickFile(REQ_PICK_ANY)));
    }

    private void buildTemplate(LinearLayout content) {
        templateAnchor = ui.sectionHeader("MOD MENU TEMPLATE");
        content.addView(templateAnchor);
        addRow(content, R.drawable.ic_archive, "Generate mod menu project",
                "Overlay menu source zip to Download/Pakra",
                this::promptTemplate);
        addRow(content, R.drawable.ic_info, "View default features",
                "The feature list the template starts with",
                () -> runReport("Default mod menu features",
                        () -> ModMenuTemplate.defaultFeaturesText()));
    }

    private void buildRebuild(LinearLayout content) {
        content.addView(ui.sectionHeader("REBUILD"));
        addRow(content, R.drawable.ic_sign, "Rebuild + re-sign",
                "Repack and sign with a new key; output to Download/Pakra",
                this::promptRebuild);
        addRow(content, R.drawable.ic_grep, "Before / after check",
                "Compare the original APK with the current target",
                () -> {
                    if (originalApk == null || targetApk == null) {
                        toast("Pick a target APK first");
                        return;
                    }
                    final File before = originalApk;
                    final File after = targetApk;
                    runReport("Before / after check",
                            () -> ModStudio.beforeAfterCheck(this, before,
                                    after));
                });
        addRow(content, R.drawable.ic_install, "Install current target",
                "Open the system installer for the target APK",
                () -> withTarget(this::installApk));
    }

    private void showToolsSheet() {
        Ui.Sheet sheet = ui.floatingTools(this, "Mod Studio",
                targetApk == null ? "No target APK yet"
                        : targetApk.getName());
        ui.sheetRow(sheet, R.drawable.ic_apk, "Pick APK", null,
                this::pickApk);
        ui.sheetRow(sheet, R.drawable.ic_info, "Workflow guide", null,
                this::openWorkflowGuide);
        ui.sheetRow(sheet, R.drawable.ic_file_code, "Analyze manifest",
                null, () -> withTarget(apk -> runReport("Manifest",
                        () -> ApkParsers.manifestXml(apk))));
        ui.sheetRow(sheet, R.drawable.ic_search, "Class / method finder",
                null, this::promptFinder);
        ui.sheetRow(sheet, R.drawable.ic_archive,
                "Generate mod menu project", null, this::promptTemplate);
        ui.sheetRow(sheet, R.drawable.ic_sign, "Rebuild + re-sign", null,
                this::promptRebuild);
        ui.sheetRow(sheet, R.drawable.ic_install, "Install current target",
                null, () -> withTarget(this::installApk));
        sheet.dialog.show();
    }

    private void scrollTo(View anchor) {
        if (anchor == null) return;
        scrollView.smoothScrollTo(0, Math.max(0, anchor.getTop()
                - ui.dp(8)));
    }

    // ---- target handling ----------------------------------------------------

    private interface TargetAction {
        void run(File apk);
    }

    private void withTarget(TargetAction action) {
        File apk = targetApk;
        if (apk == null || !apk.isFile()) {
            toast("Pick a target APK first");
            return;
        }
        action.run(apk);
    }

    private void setTargetStatus(String message) {
        if (targetStatus != null) targetStatus.setText(message);
        if (statusText != null) {
            statusText.setText(targetApk == null
                    ? "Analyze, patch, inject, re-sign"
                    : targetApk.getName());
        }
    }

    /** Set the working target and refresh its name/size/package line. */
    private void setTarget(File file, boolean isOriginal) {
        targetApk = file;
        if (isOriginal || originalApk == null) originalApk = file;
        final File snapshot = file;
        setTargetStatus("Reading " + file.getName() + "...");
        io.execute(() -> {
            String pkg = "package unknown";
            String version = "";
            try {
                PackageInfo info = getPackageManager()
                        .getPackageArchiveInfo(snapshot.getAbsolutePath(),
                                PackageManager.GET_PERMISSIONS);
                if (info != null) {
                    if (info.packageName != null) pkg = info.packageName;
                    if (info.versionName != null) {
                        version = "  -  v" + info.versionName;
                    }
                }
            } catch (Exception ignored) {
            }
            final String line = snapshot.getName() + "\n"
                    + FileOps.formatSize(snapshot.length()) + "  -  "
                    + pkg + version + "\n" + snapshot.getAbsolutePath();
            handler.post(() -> {
                if (!destroyed && snapshot.equals(targetApk)) {
                    setTargetStatus(line);
                }
            });
        });
    }

    private void pickApk() {
        pickFile(REQ_PICK_APK);
    }

    private void pickFile(int request) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, request);
        } catch (Exception e) {
            toast("No file picker available");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null
                || data.getData() == null) {
            return;
        }
        final Uri uri = data.getData();
        switch (requestCode) {
            case REQ_PICK_APK:
                copyPicked(uri, true, file -> {
                    setTarget(file, true);
                    toast("Target: " + file.getName());
                });
                break;
            case REQ_PICK_DEX:
                withTarget(apk -> copyPicked(uri, false, dex ->
                        runFileJob("Dex injected",
                                () -> ModStudio.injectDex(apk, dex,
                                        downloadDir()))));
                break;
            case REQ_PICK_SO:
                withTarget(apk -> {
                    final String abi = pendingAbi;
                    copyPicked(uri, false, so -> runFileJob(
                            "Native library injected (" + abi + ")",
                            () -> ModStudio.injectNativeLib(apk, so, abi,
                                    downloadDir())));
                });
                break;
            case REQ_PICK_ASSET:
                withTarget(apk -> copyPicked(uri, false, src ->
                        promptSingle("Asset name",
                                "Saved under assets/ in the APK",
                                "Asset file name", src.getName(), false,
                                name -> {
                                    String clean = name.trim();
                                    if (clean.isEmpty()) {
                                        toast("Asset name is empty");
                                        return;
                                    }
                                    runFileJob("Asset added",
                                            () -> ModStudio.addAsset(apk,
                                                    src, clean,
                                                    downloadDir()));
                                })));
                break;
            case REQ_PICK_ANY:
                withTarget(apk -> copyPicked(uri, false, src ->
                        promptSingle("Entry path",
                                "Exact path inside the APK, for example "
                                        + "assets/config.json",
                                "Entry path", src.getName(), false,
                                path -> {
                                    String clean = path.trim()
                                            .replace('\\', '/');
                                    while (clean.startsWith("/")) {
                                        clean = clean.substring(1);
                                    }
                                    if (clean.isEmpty()
                                            || clean.contains("..")) {
                                        toast("Enter a valid entry path");
                                        return;
                                    }
                                    final String entryPath = clean;
                                    runFileJob("File injected",
                                            () -> ModStudio.injectEntry(apk,
                                                    src, entryPath,
                                                    downloadDir()));
                                })));
                break;
            default:
                break;
        }
    }

    private interface PickedAction {
        void run(File file);
    }

    /**
     * Copy a picked document into cacheDir/modstudio so tools can work
     * on a real file. The picked original is never modified.
     */
    private void copyPicked(Uri uri, boolean apkNameHint,
                            PickedAction action) {
        toast("Copying picked file...");
        io.execute(() -> {
            try {
                String name = displayName(uri);
                if (name == null || name.trim().isEmpty()) {
                    name = apkNameHint ? "target.apk" : "picked-file";
                }
                name = name.replaceAll("[\\\\/:*?\"<>|]", "_");
                File dir = new File(getCacheDir(), "modstudio");
                if (!dir.exists() && !dir.mkdirs()) {
                    throw new IllegalStateException(
                            "Cannot create the Mod Studio cache folder");
                }
                File out = new File(dir, name);
                try (InputStream in = getContentResolver()
                        .openInputStream(uri);
                     FileOutputStream stream = new FileOutputStream(out)) {
                    if (in == null) {
                        throw new IllegalStateException(
                                "Cannot open the picked file");
                    }
                    byte[] buffer = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buffer)) >= 0) {
                        stream.write(buffer, 0, n);
                    }
                }
                if (out.length() == 0) {
                    throw new IllegalStateException("Picked file is empty");
                }
                handler.post(() -> {
                    if (!destroyed) action.run(out);
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (!destroyed) {
                        toast("Copy failed: " + messageOf(e));
                    }
                });
            }
        });
    }

    private String displayName(Uri uri) {
        try (Cursor cursor = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME},
                null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                String name = cursor.getString(0);
                if (name != null && !name.isEmpty()) return name;
            }
        } catch (Exception ignored) {
        }
        String segment = uri.getLastPathSegment();
        if (segment == null) return null;
        int slash = segment.lastIndexOf('/');
        return slash >= 0 ? segment.substring(slash + 1) : segment;
    }

    // ---- analyze / patch prompts -------------------------------------------

    private void openWorkflowGuide() {
        runReport("Mod Studio workflow",
                () -> ModStudio.workflowGuide());
    }

    private void promptFinder() {
        withTarget(apk -> promptSingle("Class / method finder",
                "Class name, method name, or text to look for",
                "Search query", "", false, query -> {
                    String clean = query.trim();
                    if (clean.isEmpty()) {
                        toast("Enter a search query");
                        return;
                    }
                    runReport("Finder: " + clean, () -> {
                        StringBuilder out = new StringBuilder();
                        out.append(ApkAdvanced.xref(apk, clean));
                        out.append("\n\n---- classes.dex search ----\n");
                        out.append(searchClassesDex(apk, clean));
                        return out.toString();
                    });
                }));
    }

    /** DexEditor string/class/method search over classes.dex, if sane. */
    private String searchClassesDex(File apk, String query) {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry("classes.dex");
            if (entry == null) {
                return "No classes.dex entry in this APK.\n";
            }
            long size = entry.getSize();
            if (size > 64L * 1024L * 1024L) {
                return "classes.dex is " + FileOps.formatSize(size)
                        + " - too large for the in-memory DEX search; "
                        + "the cross-reference results above still apply.\n";
            }
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(
                    size > 0 ? (int) Math.min(size, 1 << 20) : 8192);
            try (InputStream in = zip.getInputStream(entry)) {
                byte[] buffer = new byte[64 * 1024];
                int n;
                while ((n = in.read(buffer)) >= 0) {
                    bytes.write(buffer, 0, n);
                }
            }
            return DexEditor.searchDex(bytes.toByteArray(), query);
        } catch (Exception e) {
            return "classes.dex search failed: " + messageOf(e) + "\n";
        }
    }

    private void promptStringPatch() {
        withTarget(apk -> promptForm("String patcher",
                "Replaces the text in place. Exact-length replacement "
                        + "is safest: a different length can break DEX "
                        + "offsets and checksums. The output goes to "
                        + "Download/Pakra and the original is untouched.",
                new String[]{"Find", "Replace with"},
                new String[]{"Text to find", "Replacement text"},
                new String[]{"", ""},
                new boolean[]{false, false},
                new boolean[]{false, false},
                values -> {
                    String find = values.get(0);
                    String replace = values.get(1);
                    if (find.isEmpty()) {
                        toast("Enter the text to find");
                        return;
                    }
                    if (find.length() != replace.length()) {
                        toast("Warning: lengths differ (" + find.length()
                                + " vs " + replace.length()
                                + ") - exact length is safest");
                    }
                    runResultJob("String patch",
                            () -> ModStudio.patchString(apk, find, replace,
                                    downloadDir()));
                }));
    }

    private void promptSmaliHook() {
        promptForm("Smali hook snippet",
                "Class in smali form, for example "
                        + "Lcom/example/Game; or com.example.Game",
                new String[]{"Class", "Method", "Signature"},
                new String[]{"Lcom/example/Game;", "onCreate",
                        "(Landroid/os/Bundle;)V"},
                new String[]{"", "", ""},
                new boolean[]{false, false, false},
                new boolean[]{false, false, false},
                values -> {
                    String cls = values.get(0).trim();
                    String method = values.get(1).trim();
                    String sig = values.get(2).trim();
                    if (cls.isEmpty() || method.isEmpty()) {
                        toast("Enter a class and a method");
                        return;
                    }
                    Ui.Sheet sheet = ui.floatingTools(this, "Hook type",
                            cls + " -> " + method);
                    for (String type : HOOK_TYPES) {
                        final String hookType = type;
                        ui.sheetRow(sheet, R.drawable.ic_code,
                                hookType, null,
                                () -> runReport("Smali hook: " + hookType,
                                        () -> ModStudio.smaliHookSnippet(
                                                cls, method, sig,
                                                hookType)));
                    }
                    sheet.dialog.show();
                });
    }

    private void chooseAbi() {
        Ui.Sheet sheet = ui.floatingTools(this, "Native library ABI",
                "The .so must match the ABI it was built for");
        for (String abi : ABIS) {
            final String chosen = abi;
            ui.sheetRow(sheet, R.drawable.ic_storage, chosen,
                    "lib/" + chosen + "/", () -> {
                        pendingAbi = chosen;
                        pickFile(REQ_PICK_SO);
                    });
        }
        sheet.dialog.show();
    }

    // ---- template / rebuild --------------------------------------------------

    private void promptTemplate() {
        String defaults;
        try {
            defaults = ModMenuTemplate.defaultFeaturesText();
        } catch (Exception e) {
            defaults = "";
        }
        final String defaultFeatures = defaults == null ? "" : defaults;
        promptForm("Generate mod menu project",
                "One feature per line. The project zip goes to "
                        + "Download/Pakra; build it, then inject its dex "
                        + "and add the overlay permission.",
                new String[]{"App name", "Package", "Features"},
                new String[]{"My Mod Menu", "com.example.modmenu",
                        "One feature per line"},
                new String[]{"My Mod Menu", "com.example.modmenu",
                        defaultFeatures},
                new boolean[]{false, false, true},
                new boolean[]{false, false, false},
                values -> {
                    String appName = values.get(0).trim();
                    String pkg = values.get(1).trim();
                    if (appName.isEmpty() || pkg.isEmpty()) {
                        toast("Enter an app name and a package");
                        return;
                    }
                    List<String> features = new ArrayList<>();
                    for (String line : values.get(2).split("\n")) {
                        String clean = line.trim();
                        if (!clean.isEmpty()) features.add(clean);
                    }
                    toast("Generating mod menu project...");
                    io.execute(() -> {
                        try {
                            File zip = ModMenuTemplate.generateProjectZip(
                                    downloadDir(), appName, pkg, features);
                            if (zip == null || !zip.isFile()) {
                                throw new IllegalStateException(
                                        "Template generator produced "
                                                + "no zip file");
                            }
                            String body = "Mod menu project generated.\n\n"
                                    + "File: " + zip.getAbsolutePath()
                                    + "\nSize: "
                                    + FileOps.formatSize(zip.length())
                                    + "\nApp name: " + appName
                                    + "\nPackage: " + pkg
                                    + "\nFeatures (" + features.size()
                                    + "):\n";
                            StringBuilder sb = new StringBuilder(body);
                            for (String feature : features) {
                                sb.append("  - ").append(feature)
                                        .append("\n");
                            }
                            sb.append("\nNext steps\n")
                                    .append("1. Unzip the project and build "
                                            + "it (see its README).\n")
                                    .append("2. In Mod Studio, inject the "
                                            + "built dex into your target "
                                            + "APK.\n")
                                    .append("3. Add the overlay permission "
                                            + "so the menu can float.\n")
                                    .append("4. Rebuild + re-sign, then "
                                            + "install and test.\n")
                                    .append("5. Grant \"display over other "
                                            + "apps\" to the modded app on "
                                            + "first run.\n");
                            final String report = sb.toString();
                            handler.post(() -> {
                                if (destroyed) return;
                                toast("Saved to " + zip.getAbsolutePath());
                                openReport("Mod menu project", report);
                            });
                        } catch (Exception e) {
                            handler.post(() -> {
                                if (!destroyed) {
                                    toast("Template failed: "
                                            + messageOf(e));
                                }
                            });
                        }
                    });
                });
    }

    private void promptRebuild() {
        withTarget(apk -> promptSingle("Rebuild + re-sign",
                "Password for the new signing key (at least 6 "
                        + "characters). Keep it safe: future updates of "
                        + "this modded app must use the same key.",
                "Key password", "", true, password -> {
                    if (password.length() < 6) {
                        toast("Password must be at least 6 characters");
                        promptRebuild();
                        return;
                    }
                    runResultJob("Rebuilt + re-signed",
                            () -> ModStudio.rebuildAndResign(apk,
                                    downloadDir(), password));
                }));
    }

    private void installApk(File file) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(PakraProvider.uriFor(file),
                    "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (Exception e) {
            toast("Cannot start installer: " + messageOf(e));
        }
    }

    // ---- background jobs / reports ------------------------------------------

    /** Run a report job in the background and open it in ReportActivity. */
    private void runReport(String title, ReportJob job) {
        toast("Working: " + title + "...");
        io.execute(() -> {
            try {
                String body = job.run();
                if (body == null || body.trim().isEmpty()) {
                    body = "(no output)\n";
                }
                final String report = body;
                handler.post(() -> {
                    if (!destroyed) openReport(title, report);
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (!destroyed) {
                        toast(title + " failed: " + messageOf(e));
                    }
                });
            }
        });
    }

    /** Job producing a new APK file; offers it as the new target. */
    private void runFileJob(String title, FileJob job) {
        toast("Working: " + title + "...");
        io.execute(() -> {
            try {
                File out = job.run();
                if (out == null || !out.isFile()) {
                    throw new IllegalStateException(
                            "No output file was produced");
                }
                handler.post(() -> {
                    if (destroyed) return;
                    toast("Saved to " + out.getAbsolutePath());
                    offerAsTarget(title, out,
                            "Output: " + out.getAbsolutePath()
                                    + "\nSize: "
                                    + FileOps.formatSize(out.length())
                                    + "\n\nNext: rebuild + re-sign before "
                                    + "installing, unless this output is "
                                    + "already signed.");
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (!destroyed) {
                        toast(title + " failed: " + messageOf(e));
                    }
                });
            }
        });
    }

    /** Job producing a ModStudio.Result (output file + report text). */
    private void runResultJob(String title, ResultJob job) {
        toast("Working: " + title + "...");
        io.execute(() -> {
            try {
                ModStudio.Result result = job.run();
                if (result == null) {
                    throw new IllegalStateException("No result returned");
                }
                final File out = result.file;
                String body = result.report == null ? "" : result.report;
                if (out != null) {
                    body += (body.isEmpty() ? "" : "\n\n")
                            + "Output: " + out.getAbsolutePath()
                            + "\nSize: " + FileOps.formatSize(out.length());
                }
                final String report = body.isEmpty()
                        ? "(no report text)\n" : body;
                handler.post(() -> {
                    if (destroyed) return;
                    if (out != null && out.isFile()) {
                        toast("Saved to " + out.getAbsolutePath());
                        offerAsTarget(title, out, report);
                    } else {
                        openReport(title, report);
                    }
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (!destroyed) {
                        toast(title + " failed: " + messageOf(e));
                    }
                });
            }
        });
    }

    private interface ResultJob {
        ModStudio.Result run() throws Exception;
    }

    /** Report dialog with a flat "use as target" action. */
    private void offerAsTarget(String title, File out, String report) {
        LinearLayout content = dialogContent(title,
                out.getName() + "  -  "
                        + FileOps.formatSize(out.length()));
        ScrollView scroll = new ScrollView(this);
        TextView body = ui.text(report, 13, ui.text, false);
        body.setTextIsSelectable(true);
        body.setPadding(0, ui.dp(8), 0, ui.dp(8));
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(300)));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Close", "Full report", "Use as target"},
                new Runnable[]{null,
                        () -> openReport(title, report),
                        () -> {
                            setTarget(out, false);
                            toast("Target: " + out.getName());
                        }});
        dialog.show();
    }

    /** Write the report to cache and open ReportActivity with the file. */
    private void openReport(String title, String body) {
        io.execute(() -> {
            try {
                File dir = new File(getCacheDir(), "modstudio/reports");
                if (!dir.exists() && !dir.mkdirs()) {
                    throw new IllegalStateException(
                            "Cannot create the report folder");
                }
                String base = title.replaceAll("[^A-Za-z0-9._-]", "_");
                if (base.isEmpty()) base = "report";
                File out = new File(dir, base + "-"
                        + System.currentTimeMillis() + ".txt");
                try (OutputStreamWriter writer = new OutputStreamWriter(
                        new FileOutputStream(out), StandardCharsets.UTF_8)) {
                    writer.write(body);
                }
                handler.post(() -> {
                    if (destroyed) return;
                    Intent intent = new Intent(this, ReportActivity.class);
                    intent.putExtra(ReportActivity.EXTRA_TITLE, title);
                    intent.putExtra(ReportActivity.EXTRA_FILE,
                            out.getAbsolutePath());
                    startActivity(intent);
                });
            } catch (Exception e) {
                // Small enough to pass inline as a fallback.
                handler.post(() -> {
                    if (destroyed) return;
                    if (body.length() > 200_000) {
                        toast("Cannot open report: " + messageOf(e));
                        return;
                    }
                    Intent intent = new Intent(this, ReportActivity.class);
                    intent.putExtra(ReportActivity.EXTRA_TITLE, title);
                    intent.putExtra(ReportActivity.EXTRA_BODY, body);
                    startActivity(intent);
                });
            }
        });
    }

    /** Download/Pakra, with the same scoped-storage fallback as reports. */
    private File downloadDir() throws Exception {
        File dir = new File(Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS), "Pakra");
        if (!dir.exists() && !dir.mkdirs()) dir = null;
        if (dir != null && !dir.canWrite()) dir = null;
        if (dir == null) {
            File base = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            if (base == null) base = getFilesDir();
            dir = new File(base, "Pakra");
            if (!dir.exists() && !dir.mkdirs()) {
                throw new IllegalStateException(
                        "Cannot create the Download/Pakra folder");
            }
        }
        return dir;
    }

    // ---- dialogs --------------------------------------------------------------

    private LinearLayout dialogContent(String title, String message) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text(title, 17, ui.text, true));
        if (message != null && !message.isEmpty()) {
            TextView msg = ui.text(message, 14, ui.muted, false);
            msg.setPadding(0, ui.dp(8), 0, ui.dp(4));
            msg.setLineSpacing(0, 1.25f);
            content.addView(msg);
        }
        return content;
    }

    private void addDialogActions(LinearLayout content, Dialog dialog,
                                  String[] labels, Runnable[] actions) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.END);
        for (int i = 0; i < labels.length; i++) {
            final Runnable action = actions[i];
            int color = i == labels.length - 1 ? ui.accent : ui.muted;
            row.addView(ui.flatAction(labels[i], color, () -> {
                dialog.dismiss();
                if (action != null) action.run();
            }));
        }
        content.addView(row);
    }

    private EditText plainInput(String hint, String value, boolean multiline,
                                boolean password) {
        EditText input = new EditText(this);
        input.setHint(hint);
        if (value != null && !value.isEmpty()) input.setText(value);
        input.setTextSize(15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(2), ui.dp(10), ui.dp(2), ui.dp(10));
        if (password) {
            input.setSingleLine(true);
            input.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        } else if (multiline) {
            input.setSingleLine(false);
            input.setMinLines(4);
            input.setMaxLines(10);
            input.setGravity(Gravity.TOP | Gravity.START);
            input.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_FLAG_MULTI_LINE
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        } else {
            input.setSingleLine(true);
            input.setInputType(InputType.TYPE_CLASS_TEXT
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        }
        return input;
    }

    private interface FormAction {
        void run(List<String> values);
    }

    private void promptSingle(String title, String message, String hint,
                              String value, boolean password,
                              java.util.function.Consumer<String> action) {
        promptForm(title, message, new String[]{hint},
                new String[]{hint}, new String[]{value},
                new boolean[]{false}, new boolean[]{password},
                values -> action.accept(values.get(0)));
    }

    /**
     * Center dialog with one labelled flat input per field and flat
     * Cancel / OK actions. Values are passed back untrimmed (callers
     * trim where it matters, e.g. string patch text stays exact).
     */
    private void promptForm(String title, String message, String[] labels,
                            String[] hints, String[] values,
                            boolean[] multiline, boolean[] password,
                            FormAction action) {
        LinearLayout content = dialogContent(title, message);
        ScrollView scroll = new ScrollView(this);
        LinearLayout fields = new LinearLayout(this);
        fields.setOrientation(LinearLayout.VERTICAL);
        final List<EditText> inputs = new ArrayList<>();
        for (int i = 0; i < labels.length; i++) {
            TextView label = ui.text(labels[i].toUpperCase(Locale.ROOT),
                    11, ui.accent, true);
            label.setLetterSpacing(0.12f);
            label.setPadding(0, ui.dp(i == 0 ? 6 : 12), 0, 0);
            fields.addView(label);
            EditText input = plainInput(hints[i],
                    i < values.length ? values[i] : "",
                    multiline[i], password[i]);
            inputs.add(input);
            fields.addView(input);
            fields.addView(ui.divider());
        }
        scroll.addView(fields);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", "OK"},
                new Runnable[]{null, () -> {
                    List<String> result = new ArrayList<>();
                    for (EditText input : inputs) {
                        result.add(input.getText().toString());
                    }
                    action.run(result);
                }});
        dialog.show();
        if (!inputs.isEmpty()) inputs.get(0).requestFocus();
    }

    private static String messageOf(Exception e) {
        String message = e.getMessage();
        return message == null || message.isEmpty()
                ? e.getClass().getSimpleName() : message;
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }
}
