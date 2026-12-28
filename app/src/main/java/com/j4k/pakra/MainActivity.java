package com.j4k.pakra;

import android.Manifest;
import android.animation.AnimatorListenerAdapter;
import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ComponentName;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.Signature;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.database.Cursor;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.DragAndDropPermissions;
import android.view.DragEvent;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.InputMethodManager;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridView;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Pakra V0.3 - huge platform: file manager, archiver, APK tools,
 * terminal, root and SAF storage, network clients and servers,
 * crypto vault, PDF/SQLite viewers and a full tools suite.
 *
 * Professional flat UI: no container/boxed/pill buttons, no sliding
 * category chips, and NO three-dots button anywhere. HOLD a file to
 * open the compact floating tools panel (files stay visible behind
 * it); hold the title or empty area for folder tools.
 * Animations everywhere. All file IO runs on background executors.
 */
public class MainActivity extends Activity {

    private static final int REQ_INJECT = 41;
    private static final int REQ_PERM = 42;
    private static final int REQ_SAF_TREE = 43;
    private static final int REQ_DIFF_PICK = 44;
    private static final int REQ_KEYSTORE_PICK = 45;
    private static final int REQ_VAULT_UNLOCK = 46;
    private static final int REQ_PICK_FILE = 47;

    private static final int VIEW_DETAILED = 0;
    private static final int VIEW_COMPACT = 1;
    private static final int VIEW_GRID = 2;

    private static final int SORT_NAME = 0;
    private static final int SORT_SIZE = 1;
    private static final int SORT_DATE = 2;
    private static final int SORT_TYPE = 3;

    private final ExecutorService io = Executors.newFixedThreadPool(4);
    // Folder listing gets its own lane so thumbnails and tools
    // can never delay opening a folder.
    private final java.util.Map<Integer,
            android.graphics.drawable.Drawable.ConstantState>
            drawableCache = new java.util.HashMap<>();
    private final ExecutorService folderIo =
            Executors.newSingleThreadExecutor();
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    private Ui ui;
    private SharedPreferences prefs;

    private int viewMode = VIEW_DETAILED;
    private int sortMode = SORT_NAME;
    private boolean sortDesc;
    private boolean showHidden;
    private boolean thumbnails = true;
    private boolean dualPane;
    private int activePane;

    private final Set<String> selected = new LinkedHashSet<>();
    private final List<File> clipboard = new ArrayList<>();
    private boolean clipboardCut;

    private File archiveFile;
    private boolean searchMode;
    private String searchQuery = "";
    private String searchFilter = "All types";
    private boolean grepMode;

    private String pendingInjectEntry;
    private File pendingInjectArchive;
    private String pendingSafLabel;
    private File pendingDiffFile;
    private File pendingSignApk;
    private boolean confirmDelete = true;
    private boolean showExtensions = true;
    private boolean folderSizes;
    private boolean haptics = true;
    private boolean vaultUnlocked;

    private View rootView;
    private TextView titleText;
    private TextView summaryText;
    private LinearLayout breadcrumbRow;
    private LinearLayout storageBarHolder;
    private TextView storageText;
    private LinearLayout bottomBar;
    private ImageButton fab;
    private FrameLayout drawerScrim;
    private LinearLayout drawerPanel;
    private ScrollView drawerScroll;
    private LinearLayout drawerListArea;
    private List<DrawerItem> drawerItems = new ArrayList<>();
    private FrameLayout overlayHolder;
    private final List<Runnable> overlayBackStack = new ArrayList<>();
    private boolean animateNextLoad = true;
    private java.util.function.Consumer<File> pendingFilePick;
    private int screenToken;
    private float edgeSwipeStartX = -1f;
    private float edgeSwipeStartY = -1f;
    private long lastFolderOpenAt;
    private String lastFolderOpenPath = "";
    private final java.util.IdentityHashMap<View,
            android.graphics.drawable.Drawable> dragHighlightBg =
            new java.util.IdentityHashMap<>();

    private static final class Item {
        final File file;
        final ZipTools.EntryInfo entry;
        final String name;
        final boolean dir;
        final long size;
        final long modified;
        int childCount = -1;
        String extra;
        String cachedSubtitle;

        Item(File file) {
            this.file = file;
            this.entry = null;
            this.name = file.getName().isEmpty()
                    ? file.getPath() : file.getName();
            this.dir = file.isDirectory();
            this.size = dir ? 0 : file.length();
            this.modified = file.lastModified();
        }

        Item(ZipTools.EntryInfo entry) {
            this.file = null;
            this.entry = entry;
            String n = entry.name;
            this.name = n.endsWith("/") ? n.substring(0, n.length() - 1) : n;
            this.dir = entry.directory;
            this.size = entry.size;
            this.modified = 0;
        }
    }

    private final class Pane {
        File dir;
        final List<Item> items = new ArrayList<>();
        ItemAdapter adapter;
        ListView listView;
        GridView gridView;
        TextView emptyText;
        TextView paneLabel;
        LinearLayout container;
        final Set<Integer> animatedPositions = new HashSet<>();
        int loadGeneration;
        long loadTime;

        Pane(File dir) {
            this.dir = dir;
        }
    }

    private Pane paneA;
    private Pane paneB;

    private Pane active() {
        return activePane == 1 && dualPane ? paneB : paneA;
    }

    private File currentDir() {
        return active().dir;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("pakra", MODE_PRIVATE);
        viewMode = prefs.getInt("viewMode", VIEW_DETAILED);
        sortMode = prefs.getInt("sortMode", SORT_NAME);
        sortDesc = prefs.getBoolean("sortDesc", false);
        showHidden = prefs.getBoolean("showHidden", false);
        thumbnails = prefs.getBoolean("thumbnails", true);
        dualPane = prefs.getBoolean("dualPane", false);
        confirmDelete = prefs.getBoolean("confirmDelete", true);
        showExtensions = prefs.getBoolean("showExtensions", true);
        folderSizes = prefs.getBoolean("folderSizes", false);
        haptics = prefs.getBoolean("haptics", true);
        autoCleanTrash();
        ui = new Ui(this);
        File internal = Environment.getExternalStorageDirectory();
        if (internal == null || !internal.exists()) {
            internal = new File("/storage/emulated/0");
        }
        String startFolder = prefs.getString("startFolder", null);
        if (startFolder != null
                && new File(startFolder).isDirectory()) {
            internal = new File(startFolder);
        } else {
            // Never force the user back home: reopen the last
            // folder, even after a crash or process restart.
            String lastDir = prefs.getString("lastDir", null);
            if (lastDir != null && new File(lastDir).isDirectory()) {
                internal = new File(lastDir);
            }
        }
        paneA = new Pane(internal);
        String second = prefs.getString("paneBDir", null);
        paneB = new Pane(second != null && new File(second).isDirectory()
                ? new File(second) : new File(internal, "Download"));
        buildUi();
        checkPermission(true);
        if (CrashReport.pending(this)) {
            uiHandler.postDelayed(this::showCrashReport, 600);
        }
        loadPane(paneA);
        if (dualPane) loadPane(paneB);
        updateHeader();
        updateBottomBar();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (hasStorageAccess() && active().items.isEmpty()
                && archiveFile == null && !searchMode) {
            loadPane(active());
        }
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    private boolean hasStorageAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            return Environment.isExternalStorageManager();
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void checkPermission(boolean prompt) {
        if (hasStorageAccess() || !prompt) return;
        LinearLayout content = dialogContent("All-files access",
                "Pakra needs all-files access to browse, copy, archive "
                        + "and edit files. Grant it in system Settings. "
                        + "Pakra sends no file or personal data anywhere.");
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Later", "Open Settings"},
                new Runnable[]{null, this::requestStorageAccess});
        dialog.show();
    }

    private void requestStorageAccess() {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                Intent intent = new Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName()));
                startActivity(intent);
            } else {
                requestPermissions(new String[]{
                        Manifest.permission.READ_EXTERNAL_STORAGE,
                        Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_PERM);
            }
        } catch (Exception e) {
            toast("Open Settings > Apps > Pakra > All-files access");
        }
    }

    private LinearLayout dialogContent(String title, String message) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text(title, 17, ui.text, true));
        if (message != null && !message.isEmpty()) {
            TextView msg = ui.text(message, 14, ui.muted, false);
            msg.setPadding(0, ui.dp(8), 0, ui.dp(4));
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
            if (labels[i].equals("Delete")
                    || labels[i].equals("Delete forever")) {
                color = ui.danger;
            }
            row.addView(ui.flatAction(labels[i], color, () -> {
                dialog.dismiss();
                if (action != null) action.run();
            }));
        }
        content.addView(row);
    }

    private EditText plainInput(String hint, String value) {
        EditText input = new EditText(this);
        input.setHint(hint);
        if (value != null) input.setText(value);
        input.setSingleLine(true);
        input.setTextSize(15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(2), ui.dp(10), ui.dp(2), ui.dp(10));
        return input;
    }

    private void inputDialog(String title, String message, String hint,
                             String value, String actionLabel,
                             java.util.function.Consumer<String> action) {
        LinearLayout content = dialogContent(title, message);
        EditText input = plainInput(hint, value);
        input.setSelectAllOnFocus(true);
        content.addView(input);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", actionLabel},
                new Runnable[]{null,
                        () -> action.accept(input.getText().toString().trim())});
        dialog.show();
        input.requestFocus();
    }

    private void confirmDialog(String title, String message,
                               String actionLabel, Runnable action) {
        LinearLayout content = dialogContent(title, message);
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", actionLabel},
                new Runnable[]{null, action});
        dialog.show();
    }

    private void infoDialog(String title, String message) {
        LinearLayout content = dialogContent(title, null);
        ScrollView scroll = new ScrollView(this);
        TextView body = ui.text(message, 13, ui.text, false);
        body.setTextIsSelectable(true);
        body.setPadding(0, ui.dp(8), 0, ui.dp(8));
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(380)));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog, new String[]{"OK"},
                new Runnable[]{null});
        dialog.show();
    }

    private void showCrashReport() {
        String report = CrashReport.read(this);
        if (report == null) {
            toast("No crash report saved");
            return;
        }
        CrashReport.markShown(this);
        LinearLayout content = dialogContent("Crash report",
                "Copy this exact error and send it to J4K iTeach.");
        ScrollView scroll = new ScrollView(this);
        TextView body = ui.text(report, 11, ui.text, false);
        body.setTypeface(Typeface.MONOSPACE);
        body.setTextIsSelectable(true);
        body.setPadding(0, ui.dp(8), 0, ui.dp(8));
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(380)));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Clear", "Share", "Copy report"},
                new Runnable[]{
                        () -> CrashReport.clear(this),
                        () -> {
                            Intent intent = new Intent(Intent.ACTION_SEND);
                            intent.setType("text/plain");
                            intent.putExtra(Intent.EXTRA_SUBJECT,
                                    "Pakra crash report");
                            intent.putExtra(Intent.EXTRA_TEXT, report);
                            startActivity(Intent.createChooser(intent,
                                    "Share crash report"));
                        },
                        () -> {
                            copyToClipboard(report);
                            toast("Crash report copied");
                        }});
        dialog.show();
    }

    private ImageButton iconButton(int res, String desc, Runnable action) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(res);
        b.setColorFilter(ui.text);
        b.setBackground(ui.ripple());
        b.setContentDescription(desc);
        b.setPadding(ui.dp(9), ui.dp(9), ui.dp(9), ui.dp(9));
        b.setLayoutParams(new LinearLayout.LayoutParams(ui.dp(42), ui.dp(42)));
        b.setOnClickListener(v -> action.run());
        ui.pressable(b);
        return b;
    }

    private void buildUi() {
        FrameLayout root = new FrameLayout(this);
        rootView = root;
        root.setBackgroundColor(ui.bg);
        root.setOnDragListener(dropListener(this::currentDir, root));

        LinearLayout main = new LinearLayout(this);
        main.setOrientation(LinearLayout.VERTICAL);
        root.addView(main, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(6), ui.dp(4), ui.dp(2));
        top.addView(iconButton(R.drawable.ic_menu, "Menu", this::openDrawer));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = ui.text("Pakra", 19, ui.text, true);
        titleText.setSingleLine(true);
        titleText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.setOnLongClickListener(v -> {
            if (haptics) ui.haptic(v);
            showFolderTools();
            return true;
        });
        summaryText = ui.text("", 11, ui.muted, false);
        summaryText.setSingleLine(true);
        summaryText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(titleText);
        titles.addView(summaryText);
        top.addView(titles);
        top.addView(iconButton(R.drawable.ic_search, "Search",
                this::showSearchScreen));
        top.addView(iconButton(R.drawable.ic_tools, "Folder tools",
                this::showFolderTools));
        main.addView(top);

        HorizontalScrollView breadcrumbScroll = new HorizontalScrollView(this);
        breadcrumbScroll.setHorizontalScrollBarEnabled(false);
        breadcrumbScroll.setBackgroundColor(ui.headerBg);
        breadcrumbRow = new LinearLayout(this);
        breadcrumbRow.setOrientation(LinearLayout.HORIZONTAL);
        breadcrumbRow.setGravity(Gravity.CENTER_VERTICAL);
        breadcrumbRow.setPadding(ui.dp(10), ui.dp(2), ui.dp(10), ui.dp(2));
        breadcrumbScroll.addView(breadcrumbRow);
        main.addView(breadcrumbScroll);

        LinearLayout storageRow = new LinearLayout(this);
        storageRow.setOrientation(LinearLayout.VERTICAL);
        storageRow.setBackgroundColor(ui.headerBg);
        storageRow.setPadding(ui.dp(16), ui.dp(2), ui.dp(16), ui.dp(10));
        storageBarHolder = new LinearLayout(this);
        storageBarHolder.setOrientation(LinearLayout.VERTICAL);
        storageRow.addView(storageBarHolder);
        storageText = ui.text("", 11, ui.muted, false);
        storageText.setPadding(0, ui.dp(4), 0, 0);
        storageRow.addView(storageText);
        main.addView(storageRow);
        main.addView(ui.divider());

        LinearLayout panesRow = new LinearLayout(this);
        panesRow.setOrientation(LinearLayout.HORIZONTAL);
        panesRow.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        buildPane(paneA, 0);
        buildPane(paneB, 1);
        panesRow.addView(paneA.container, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        View paneDivider = new View(this);
        paneDivider.setBackgroundColor(ui.divider);
        paneDivider.setLayoutParams(new LinearLayout.LayoutParams(
                1, ViewGroup.LayoutParams.MATCH_PARENT));
        paneDivider.setTag("paneDivider");
        panesRow.addView(paneDivider);
        panesRow.addView(paneB.container, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        paneB.container.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        paneDivider.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        main.addView(panesRow);

        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setGravity(Gravity.CENTER_VERTICAL);
        bottomBar.setBackgroundColor(ui.surface);
        bottomBar.setPadding(ui.dp(6), ui.dp(2), ui.dp(6), ui.dp(2));
        bottomBar.setVisibility(View.GONE);
        main.addView(bottomBar);

        fab = new ImageButton(this);
        fab.setImageResource(R.drawable.ic_plus);
        fab.setColorFilter(Color.WHITE);
        GradientDrawable fabBg = new GradientDrawable();
        fabBg.setShape(GradientDrawable.OVAL);
        fabBg.setColor(ui.accent);
        fab.setBackground(fabBg);
        fab.setElevation(ui.dp(6));
        fab.setContentDescription("Create");
        fab.setPadding(ui.dp(15), ui.dp(15), ui.dp(15), ui.dp(15));
        FrameLayout.LayoutParams fabParams =
                new FrameLayout.LayoutParams(ui.dp(56), ui.dp(56));
        fabParams.gravity = Gravity.BOTTOM | Gravity.END;
        fabParams.setMargins(0, 0, ui.dp(18), ui.dp(18));
        fab.setLayoutParams(fabParams);
        fab.setOnClickListener(v -> {
            if (ui.animations) {
                fab.animate().rotationBy(45f).setDuration(240).start();
                uiHandler.postDelayed(() -> fab.animate().rotation(0f)
                        .setDuration(240).start(), 320);
            }
            showCreateSheet();
        });
        ui.pressable(fab);
        root.addView(fab);

        overlayHolder = new FrameLayout(this);
        overlayHolder.setBackgroundColor(ui.bg);
        overlayHolder.setVisibility(View.GONE);
        root.addView(overlayHolder, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        drawerScrim = new FrameLayout(this);
        drawerScrim.setBackgroundColor(0x88000000);
        drawerScrim.setVisibility(View.GONE);
        drawerScrim.setOnClickListener(v -> closeDrawer());
        root.addView(drawerScrim, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        drawerPanel = new LinearLayout(this);
        drawerPanel.setOrientation(LinearLayout.VERTICAL);
        drawerPanel.setBackgroundColor(ui.bg);
        drawerPanel.setElevation(ui.dp(10));
        FrameLayout.LayoutParams drawerParams = new FrameLayout.LayoutParams(
                ui.dp(310), ViewGroup.LayoutParams.MATCH_PARENT);
        drawerParams.gravity = Gravity.START;
        drawerPanel.setLayoutParams(drawerParams);
        drawerPanel.setVisibility(View.GONE);
        root.addView(drawerPanel);

        setContentView(root);
        applyViewMode(false);
        ui.fadeInScreen(main);
    }

    /** Swipe in from the left edge opens the drawer. Only touches
     *  starting within 24dp of the left edge count, and the swipe
     *  must be clearly horizontal, so list scrolling is untouched. */
    @Override
    public boolean dispatchTouchEvent(MotionEvent event) {
        if (drawerPanel != null
                && drawerPanel.getVisibility() != View.VISIBLE
                && overlayHolder != null
                && overlayHolder.getVisibility() != View.VISIBLE) {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                if (event.getX() < ui.dp(24)) {
                    edgeSwipeStartX = event.getX();
                    edgeSwipeStartY = event.getY();
                } else {
                    edgeSwipeStartX = -1f;
                }
            } else if (action == MotionEvent.ACTION_MOVE
                    && edgeSwipeStartX >= 0) {
                float dx = event.getX() - edgeSwipeStartX;
                float dy = Math.abs(event.getY() - edgeSwipeStartY);
                if (dx > ui.dp(60) && dx > dy * 1.5f) {
                    edgeSwipeStartX = -1f;
                    if (haptics) ui.haptic(drawerPanel);
                    openDrawer();
                    return true;
                }
                if (dy > ui.dp(40) && dy > dx) {
                    edgeSwipeStartX = -1f;
                }
            } else if (action == MotionEvent.ACTION_UP
                    || action == MotionEvent.ACTION_CANCEL) {
                edgeSwipeStartX = -1f;
            }
        }
        return super.dispatchTouchEvent(event);
    }

    private void buildPane(final Pane pane, final int paneIndex) {
        pane.container = new LinearLayout(this);
        pane.container.setOrientation(LinearLayout.VERTICAL);

        pane.paneLabel = ui.text("", 11, ui.muted, true);
        pane.paneLabel.setSingleLine(true);
        pane.paneLabel.setEllipsize(
                android.text.TextUtils.TruncateAt.MIDDLE);
        pane.paneLabel.setPadding(ui.dp(14), ui.dp(6), ui.dp(14), ui.dp(6));
        pane.paneLabel.setBackground(ui.ripple());
        pane.paneLabel.setOnClickListener(v -> {
            activePane = paneIndex;
            updateHeader();
            updatePaneLabels();
        });
        pane.container.addView(pane.paneLabel);

        FrameLayout holder = new FrameLayout(this);
        holder.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        pane.adapter = new ItemAdapter(pane);
        pane.listView = new ListView(this);
        pane.listView.setDivider(
                new android.graphics.drawable.ColorDrawable(ui.divider));
        pane.listView.setDividerHeight(1);
        pane.listView.setAdapter(pane.adapter);
        pane.listView.setFastScrollEnabled(true);
        pane.gridView = new GridView(this);
        pane.gridView.setNumColumns(dualPane ? 3 : 4);
        pane.gridView.setAdapter(pane.adapter);
        pane.gridView.setVisibility(View.GONE);
        pane.emptyText = ui.text("", 14, ui.muted, false);
        pane.emptyText.setGravity(Gravity.CENTER);
        pane.emptyText.setVisibility(View.GONE);
        holder.addView(pane.listView);
        holder.addView(pane.gridView);
        holder.addView(pane.emptyText, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        pane.container.addView(holder);

        AdapterView.OnItemClickListener click = (parent, view, pos, id) -> {
            activePane = paneIndex;
            updatePaneLabels();
            if (pos < pane.items.size()) onItemClick(pane.items.get(pos));
        };
        AdapterView.OnItemLongClickListener longClick =
                (parent, view, pos, id) -> {
                    activePane = paneIndex;
                    updatePaneLabels();
                    if (pos >= pane.items.size()) return true;
                    if (haptics) ui.haptic(view);
                    ui.scalePop(view);
                    onItemLongPress(pane.items.get(pos), view);
                    return true;
                };
        pane.listView.setOnItemClickListener(click);
        pane.gridView.setOnItemClickListener(click);
        pane.listView.setOnItemLongClickListener(longClick);
        pane.gridView.setOnItemLongClickListener(longClick);
        pane.emptyText.setOnLongClickListener(v -> {
            if (haptics) ui.haptic(v);
            showFolderTools();
            return true;
        });
        pane.container.setOnLongClickListener(v -> {
            if (haptics) ui.haptic(v);
            showFolderTools();
            return true;
        });
        // Drop target: this pane's folder (other pane in dual mode,
        // empty area, and incoming drags from other apps).
        View.OnDragListener paneDrop =
                dropListener(() -> pane.dir, pane.container);
        pane.container.setOnDragListener(paneDrop);
        pane.emptyText.setOnDragListener(paneDrop);
        pane.paneLabel.setOnDragListener(paneDrop);
    }

    /** User-facing path: never show /storage/emulated/0. */
    private String displayPath(File file) {
        String path = file.getAbsolutePath();
        String root = Environment.getExternalStorageDirectory()
                .getAbsolutePath();
        if (path.equals(root)) return "Internal Storage";
        if (path.startsWith(root + "/")) {
            return "Internal Storage/" + path.substring(root.length() + 1);
        }
        return path;
    }

    private void updatePaneLabels() {
        paneA.paneLabel.setText((activePane == 0 ? "● " : "○ ")
                + displayPath(paneA.dir));
        paneA.paneLabel.setTextColor(activePane == 0 ? ui.accent : ui.muted);
        paneB.paneLabel.setText((activePane == 1 ? "● " : "○ ")
                + displayPath(paneB.dir));
        paneB.paneLabel.setTextColor(activePane == 1 ? ui.accent : ui.muted);
        paneA.paneLabel.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        paneB.paneLabel.setVisibility(dualPane ? View.VISIBLE : View.GONE);
    }

    private void applyViewMode(boolean animate) {
        boolean grid = viewMode == VIEW_GRID;
        for (Pane pane : new Pane[]{paneA, paneB}) {
            View show = grid ? pane.gridView : pane.listView;
            View hide = grid ? pane.listView : pane.gridView;
            if (animate && show.getVisibility() != View.VISIBLE) {
                ui.crossfade(hide, show);
            } else {
                show.setVisibility(View.VISIBLE);
                hide.setVisibility(View.GONE);
            }
            pane.animatedPositions.clear();
            pane.adapter.notifyDataSetChanged();
        }
    }

    private void setDualPane(boolean enabled) {
        dualPane = enabled;
        prefs.edit().putBoolean("dualPane", enabled).apply();
        View divider = ((ViewGroup) paneB.container.getParent())
                .findViewWithTag("paneDivider");
        if (enabled) {
            paneB.container.setVisibility(View.VISIBLE);
            if (divider != null) divider.setVisibility(View.VISIBLE);
            ui.fadeSlideIn(paneB.container, 0);
            loadPane(paneB);
        } else {
            activePane = 0;
            paneB.container.setVisibility(View.GONE);
            if (divider != null) divider.setVisibility(View.GONE);
        }
        paneA.gridView.setNumColumns(enabled ? 3 : 4);
        paneB.gridView.setNumColumns(enabled ? 3 : 4);
        updatePaneLabels();
        updateHeader();
        updateBottomBar();
        toast(enabled ? "Dual pane on" : "Dual pane off");
    }

    private void updateHeader() {
        updatePaneLabels();
        File dir = currentDir();
        if (archiveFile != null) {
            titleText.setText(archiveFile.getName());
        } else if (searchMode) {
            titleText.setText("Search: " + searchQuery);
        } else {
            titleText.setText(dir.getName().isEmpty()
                    ? "Pakra" : dir.getName());
        }
        buildBreadcrumb();
        updateStorageBar();
        updateSummary();
    }

    private void updateSummary() {
        List<Item> items = active().items;
        int folders = 0;
        int files = 0;
        long total = 0;
        for (Item item : items) {
            if (item.dir) folders++;
            else {
                files++;
                total += item.size;
            }
        }
        summaryText.setText(folders + " folders  -  " + files + " files  -  "
                + FileOps.formatSize(total)
                + (selected.isEmpty() ? ""
                        : "  -  " + selected.size() + " selected"));
    }

    private void buildBreadcrumb() {
        breadcrumbRow.removeAllViews();
        if (archiveFile != null) {
            addCrumb(archiveFile.getName(), true, null);
            addCrumbSeparator();
            addCrumb(active().items.size() + " entries", false, null);
            return;
        }
        File dir = currentDir();
        List<File> chain = new ArrayList<>();
        File cursor = dir;
        String internalRoot = Environment.getExternalStorageDirectory()
                .getAbsolutePath();
        while (cursor != null) {
            chain.add(0, cursor);
            if (cursor.getAbsolutePath().equals(internalRoot)) break;
            cursor = cursor.getParentFile();
        }
        for (int i = 0; i < chain.size(); i++) {
            final File segment = chain.get(i);
            String label = segment.getAbsolutePath().equals(internalRoot)
                    ? "Internal Storage"
                    : segment.getName().isEmpty()
                    ? "Root" : segment.getName();
            boolean last = i == chain.size() - 1;
            addCrumb(label, last, () -> goTo(segment), segment);
            if (!last) addCrumbSeparator();
        }
        breadcrumbRow.setOnLongClickListener(v -> {
            showPathDialog();
            return true;
        });
    }

    private void addCrumb(String label, boolean current, Runnable action) {
        addCrumb(label, current, action, null);
    }

    private void addCrumb(String label, boolean current, Runnable action,
                          File dropDir) {
        TextView crumb = ui.text(label, 13,
                current ? ui.accent : ui.muted, current);
        crumb.setSingleLine(true);
        crumb.setPadding(ui.dp(6), ui.dp(6), ui.dp(6), ui.dp(6));
        crumb.setBackground(ui.ripple());
        if (action != null) {
            crumb.setClickable(true);
            crumb.setOnClickListener(v -> action.run());
            ui.pressable(crumb);
        }
        if (dropDir != null) {
            crumb.setOnDragListener(dropListener(() -> dropDir, crumb));
        }
        breadcrumbRow.addView(crumb);
        ui.fadeSlideIn(crumb, breadcrumbRow.getChildCount() * 24L);
    }

    private void addCrumbSeparator() {
        breadcrumbRow.addView(
                ui.icon(R.drawable.ic_chevron_right, 16, ui.muted));
    }

    private void updateStorageBar() {
        storageBarHolder.removeAllViews();
        try {
            File dir = archiveFile != null
                    ? archiveFile.getParentFile() : currentDir();
            StatFs stat = new StatFs(dir.getAbsolutePath());
            long total = stat.getTotalBytes();
            long free = stat.getAvailableBytes();
            long used = total - free;
            float fraction = total > 0 ? (float) used / total : 0f;
            storageBarHolder.addView(ui.animatedBar(fraction, ui.accent, 6));
            storageText.setText(FileOps.formatSize(free) + " free of "
                    + FileOps.formatSize(total) + "  -  "
                    + Math.round(fraction * 100) + "% used");
        } catch (Exception e) {
            storageText.setText("");
        }
    }

    private String storageInfo(File dir) {
        try {
            StatFs stat = new StatFs(dir.getAbsolutePath());
            return FileOps.formatSize(stat.getAvailableBytes())
                    + " free of " + FileOps.formatSize(stat.getTotalBytes());
        } catch (Exception e) {
            return "";
        }
    }

    // ---- adapter: flat rows, thumbnails, stagger animation --------------------

    private final class ItemAdapter extends BaseAdapter {
        private final Pane pane;

        ItemAdapter(Pane pane) {
            this.pane = pane;
        }

        @Override
        public int getCount() {
            return pane.items.size();
        }

        @Override
        public Object getItem(int position) {
            return pane.items.get(position);
        }

        @Override
        public long getItemId(int position) {
            Item item = pane.items.get(position);
            return item.file != null
                    ? item.file.getAbsolutePath().hashCode()
                    : item.name.hashCode();
        }

        @Override
        public boolean hasStableIds() {
            return true;
        }

        private final class Holder {
            int mode;
            LinearLayout row;
            FrameLayout iconHolder;
            ImageView check;
            TextView name;
            TextView sub;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            Item item = pane.items.get(position);
            boolean grid = viewMode == VIEW_GRID;
            boolean compact = viewMode == VIEW_COMPACT;
            Holder holder = convertView != null
                    && convertView.getTag() instanceof Holder
                    ? (Holder) convertView.getTag() : null;
            if (holder == null || holder.mode != viewMode) {
                holder = new Holder();
                holder.mode = viewMode;
                LinearLayout row = new LinearLayout(MainActivity.this);
                row.setOrientation(grid
                        ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
                row.setGravity(grid ? Gravity.CENTER
                        : Gravity.CENTER_VERTICAL);
                int padV = grid ? ui.dp(6) : ui.dp(compact ? 2 : 4);
                row.setPadding(ui.dp(14), padV, ui.dp(14), padV);
                holder.row = row;

                int iconSize = grid ? 64 : (compact ? 38 : 48);
                FrameLayout iconHolder = new FrameLayout(MainActivity.this);
                // Generous touch target around the icon: holding ONLY
                // the icon starts a drag. Holding row text/empty row
                // still opens the tools sheet, never a drag.
                int holderSize = iconSize + 14;
                iconHolder.setLayoutParams(new LinearLayout.LayoutParams(
                        ui.dp(holderSize), ui.dp(holderSize)));
                holder.iconHolder = iconHolder;
                row.addView(iconHolder);

                ImageView check = new ImageView(MainActivity.this);
                check.setImageResource(R.drawable.ic_check);
                check.setColorFilter(Color.WHITE);
                GradientDrawable checkBg = new GradientDrawable();
                checkBg.setShape(GradientDrawable.OVAL);
                checkBg.setColor(ui.accent);
                check.setBackground(checkBg);
                check.setPadding(ui.dp(3), ui.dp(3), ui.dp(3), ui.dp(3));
                FrameLayout.LayoutParams checkParams =
                        new FrameLayout.LayoutParams(ui.dp(20), ui.dp(20));
                checkParams.gravity = Gravity.BOTTOM | Gravity.END;
                check.setVisibility(View.GONE);
                holder.check = check;
                iconHolder.addView(check, checkParams);

                LinearLayout texts = new LinearLayout(MainActivity.this);
                texts.setOrientation(LinearLayout.VERTICAL);
                if (grid) {
                    texts.setGravity(Gravity.CENTER_HORIZONTAL);
                    texts.setPadding(0, ui.dp(6), 0, 0);
                } else {
                    texts.setPadding(ui.dp(14), 0, 0, 0);
                    texts.setLayoutParams(new LinearLayout.LayoutParams(
                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                }
                TextView name = ui.text("", grid ? 11 : 15, ui.text, false);
                name.setSingleLine(true);
                name.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
                if (grid) name.setGravity(Gravity.CENTER);
                holder.name = name;
                texts.addView(name);
                if (!grid && !compact) {
                    TextView sub = ui.text("", 12, ui.muted, false);
                    sub.setSingleLine(true);
                    sub.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    sub.setPadding(0, ui.dp(2), 0, 0);
                    holder.sub = sub;
                    texts.addView(sub);
                } else if (grid) {
                    TextView sub = ui.text("", 10, ui.muted, false);
                    sub.setGravity(Gravity.CENTER);
                    holder.sub = sub;
                    texts.addView(sub);
                }
                row.addView(texts);
                row.setTag(holder);
            }

            LinearLayout row = holder.row;
            row.animate().cancel();
            row.setAlpha(1f);
            row.setTranslationX(0f);
            row.setTranslationY(0f);
            row.setScaleX(1f);
            row.setScaleY(1f);
            boolean isSelected = item.file != null
                    && selected.contains(item.file.getAbsolutePath());
            row.setBackground(isSelected
                    ? ui.rippleOn(ui.selectedBg) : ui.ripple());

            int iconSize = grid ? 64 : (compact ? 38 : 48);
            // Swap only the icon view; the row shell is recycled.
            if (holder.iconHolder.getChildCount() > 1) {
                holder.iconHolder.removeViewAt(0);
            }
            FrameLayout.LayoutParams iconParams =
                    new FrameLayout.LayoutParams(ui.dp(iconSize),
                            ui.dp(iconSize));
            iconParams.gravity = Gravity.CENTER;
            View icon;
            try {
                icon = iconView(item, iconSize);
            } catch (Exception e) {
                // One bad icon must never crash the whole list
                // back to home (e.g. a .md in the folder).
                String ext = LanguageIcons.extension(item.name);
                icon = badgeView(ext.isEmpty() ? "FILE"
                        : ext.toUpperCase(Locale.ROOT),
                        0xFF455A64, iconSize);
            }
            holder.iconHolder.addView(icon, 0,
                    iconParams);
            holder.check.setVisibility(
                    isSelected ? View.VISIBLE : View.GONE);
            if (item.file != null) {
                final Item dragItem = item;
                holder.iconHolder.setOnClickListener(v -> {
                    activePane = pane == paneB ? 1 : 0;
                    updatePaneLabels();
                    onItemClick(dragItem);
                });
                holder.iconHolder.setOnLongClickListener(v -> {
                    activePane = pane == paneB ? 1 : 0;
                    updatePaneLabels();
                    if (haptics) ui.haptic(v);
                    List<File> dragFiles = selected.contains(
                            dragItem.file.getAbsolutePath())
                            ? selectedFiles()
                            : Collections.singletonList(dragItem.file);
                    startDrag(v, dragFiles);
                    return true;
                });
            } else {
                holder.iconHolder.setOnClickListener(null);
                holder.iconHolder.setOnLongClickListener(null);
            }

            holder.name.setText(shortName(item.name));
            if (holder.sub != null) {
                holder.sub.setText(grid
                        ? (item.dir ? "" : FileOps.formatSize(item.size))
                        : subtitle(item));
            }

            if (item.file != null) {
                final Item boundItem = item;
                row.setOnDragListener(dropListener(() ->
                        boundItem.dir ? boundItem.file : pane.dir, row));
            } else {
                row.setOnDragListener(null);
            }
            if (animateNextLoad && position < 8
                    && System.currentTimeMillis() - pane.loadTime < 400
                    && !pane.animatedPositions.contains(position)) {
                pane.animatedPositions.add(position);
                ui.listItemIn(row, position);
            }
            return row;
        }
    }

    private String shortName(String name) {
        int slash = name.lastIndexOf('/');
        String base = slash >= 0 ? name.substring(slash + 1) : name;
        if (!showExtensions) {
            int dot = base.lastIndexOf('.');
            if (dot > 0) return base.substring(0, dot);
        }
        return base;
    }

    private String subtitle(Item item) {
        if (item.extra != null) return item.extra;
        if (item.cachedSubtitle != null) return item.cachedSubtitle;
        if (item.entry != null) {
            return item.dir ? "Folder in archive"
                    : FileOps.formatSize(item.size) + "  -  compressed "
                    + FileOps.formatSize(item.entry.compressedSize);
        }
        if (item.dir) {
            String count = item.childCount >= 0
                    ? item.childCount + " items  -  " : "";
            item.cachedSubtitle = count
                    + FileOps.formatDate(item.modified);
            return item.cachedSubtitle;
        }
        LanguageIcons.Badge badge = LanguageIcons.forFile(item.name);
        String type = badge != null ? badge.language : category(item.name);
        item.cachedSubtitle = FileOps.formatSize(item.size) + "  -  " + type
                + "  -  " + FileOps.formatDate(item.modified);
        return item.cachedSubtitle;
    }

    private android.graphics.drawable.Drawable cachedDrawable(int res) {
        android.graphics.drawable.Drawable.ConstantState state =
                drawableCache.get(res);
        if (state == null) {
            android.graphics.drawable.Drawable fresh =
                    getDrawable(res);
            if (fresh == null) return null;
            state = fresh.getConstantState();
            if (state != null) drawableCache.put(res, state);
            return fresh;
        }
        return state.newDrawable(getResources());
    }

    /**
     * Flat icon: format icon shows instantly, real thumbnail
     * (image/video/APK) replaces it the moment it is ready.
     * No blank delay, no fade.
     */
    private View iconView(Item item, int sizeDp) {
        View base = baseIconView(item, sizeDp);
        if (!thumbnails || item.file == null || item.dir) return base;
        ImageView thumb = new ImageView(this);
        thumb.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        GradientDrawable clip = new GradientDrawable();
        clip.setColor(Color.TRANSPARENT);
        clip.setCornerRadius(ui.dp(10));
        thumb.setBackground(clip);
        thumb.setClipToOutline(true);
        if (!Thumbs.load(this, item.file, ui.dp(sizeDp), thumb,
                item.modified)) {
            return base;
        }
        FrameLayout stack = new FrameLayout(this);
        stack.addView(base, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        stack.addView(thumb, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        return stack;
    }

    /** Flat icon: real language logo, badge, or Material icon. */
    private View baseIconView(Item item, int sizeDp) {
        // Full name with extension: hiding extensions in the list
        // must never hide the file-type icon (.md, .json, ...).
        String displayName = item.name;
        LanguageIcons.Badge badge = item.dir
                || "APK".equals(category(displayName)) ? null
                : LanguageIcons.iconForFile(displayName);
        if (badge != null && badge.drawable != 0) {
            ImageView icon = new ImageView(this);
            icon.setImageDrawable(cachedDrawable(badge.drawable));
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            int pad = ui.dp(4);
            icon.setPadding(pad, pad, pad, pad);
            return icon;
        }
        if (badge != null) {
            return badgeView(badge.label, badge.color, sizeDp);
        }
        int iconRes;
        int tint;
        if (item.dir) {
            iconRes = R.drawable.ic_folder;
            tint = 0xFFF2A93B;
        } else {
            switch (category(displayName)) {
                case "APK":
                    iconRes = R.drawable.ic_apk;
                    tint = 0xFF3DDC84;
                    break;
                case "Archive":
                    iconRes = R.drawable.ic_archive;
                    tint = 0xFFF2A93B;
                    break;
                case "Image":
                    iconRes = R.drawable.ic_image;
                    tint = 0xFF4A90D9;
                    break;
                case "Video":
                    iconRes = R.drawable.ic_video;
                    tint = 0xFF9B59B6;
                    break;
                case "Audio":
                    iconRes = R.drawable.ic_audio;
                    tint = 0xFFE5484D;
                    break;
                case "PDF":
                    iconRes = R.drawable.ic_pdf;
                    tint = 0xFFD32F2F;
                    break;
                case "Document":
                    iconRes = R.drawable.ic_file;
                    tint = 0xFF4A90D9;
                    break;
                case "Code":
                    iconRes = R.drawable.ic_file_code;
                    tint = ui.accent;
                    break;
                default:
                    String ext = LanguageIcons.extension(displayName);
                    if (!ext.isEmpty() && ext.length() <= 4) {
                        return badgeView(ext.toUpperCase(Locale.ROOT),
                                0xFF8A736A, sizeDp);
                    }
                    iconRes = R.drawable.ic_file;
                    tint = ui.muted;
                    break;
            }
        }
        ImageView icon = new ImageView(this);
        icon.setImageDrawable(cachedDrawable(iconRes));
        icon.setColorFilter(tint);
        icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        int pad = ui.dp(3);
        icon.setPadding(pad, pad, pad, pad);
        return icon;
    }

    private View badgeView(String label, int color, int sizeDp) {
        TextView badge = ui.text(label, sizeDp > 44 ? 13 : 10,
                Color.WHITE, true);
        badge.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(ui.dp(8));
        badge.setBackground(bg);
        FrameLayout holder = new FrameLayout(this);
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                ui.dp(sizeDp - 8), ui.dp(sizeDp - 18));
        params.gravity = Gravity.CENTER;
        holder.addView(badge, params);
        return holder;
    }

    // ---- categories (search filter only, never home chips) ---------------------

    private String category(String fileName) {
        String ext = LanguageIcons.extension(fileName);
        switch (ext) {
            case "apk": case "aab": case "apks": case "xapk": case "apkm":
                return "APK";
            case "zip": case "7z": case "rar": case "tar": case "gz":
            case "bz2": case "xz": case "zst": case "tgz": case "jar":
            case "tar.gz": case "tar.bz2": case "tar.xz":
            case "tar.zst": case "tar.lz4": case "tar.lzma":
            case "war":
                return "Archive";
            case "mp3": case "wav": case "flac": case "ogg": case "m4a":
            case "aac": case "opus": case "wma": case "mid": case "midi":
                return "Audio";
            case "jpg": case "jpeg": case "png": case "gif": case "webp":
            case "bmp": case "heic": case "heif": case "avif": case "ico":
            case "tiff": case "raw":
                return "Image";
            case "mp4": case "mkv": case "avi": case "mov": case "webm":
            case "3gp": case "flv": case "wmv": case "m4v": case "ts":
                return LanguageIcons.isCode(fileName) ? "Code" : "Video";
            case "pdf":
                return "PDF";
            case "doc": case "docx": case "xls": case "xlsx": case "ppt":
            case "pptx": case "odt": case "ods": case "odp": case "rtf":
            case "epub": case "mobi":
                return "Document";
            default:
                return LanguageIcons.isCode(fileName) ? "Code" : "File";
        }
    }

    private boolean matchesSearchFilter(String fileName, boolean dir) {
        if ("All types".equals(searchFilter)) return true;
        if (dir) return false;
        String cat = category(fileName);
        if ("Document".equals(searchFilter)) {
            return "Document".equals(cat) || "PDF".equals(cat)
                    || "txt".equals(LanguageIcons.extension(fileName))
                    || "md".equals(LanguageIcons.extension(fileName));
        }
        return searchFilter.equals(cat);
    }

    private boolean isTextLike(File file) {
        if (LanguageIcons.isCode(file.getName())) return true;
        String ext = LanguageIcons.extension(file.getName());
        switch (ext) {
            case "txt": case "md": case "log": case "ini": case "cfg":
            case "conf": case "properties": case "csv": case "tsv":
            case "json": case "xml": case "yaml": case "yml": case "toml":
            case "gitignore": case "env": case "":
                return file.length() <= 16 * 1024 * 1024;
            default:
                return false;
        }
    }

    // ---- loading ------------------------------------------------------------------

    private void loadCurrent() {
        if (archiveFile != null) {
            loadArchive(active());
        } else if (searchMode) {
            loadSearch();
        } else {
            loadPane(active());
        }
        updateBottomBar();
    }

    private void setItems(Pane pane, List<Item> newItems) {
        pane.items.clear();
        pane.items.addAll(newItems);
        pane.animatedPositions.clear();
        pane.loadTime = System.currentTimeMillis();
        animateNextLoad = true;
        pane.emptyText.setText(pane.items.isEmpty()
                ? (hasStorageAccess() ? "Empty folder"
                        : "Grant all-files access to browse")
                : "");
        pane.emptyText.setVisibility(
                pane.items.isEmpty() ? View.VISIBLE : View.GONE);
        pane.adapter.notifyDataSetChanged();
        if (pane == active()) {
            updateHeader();
        } else {
            updatePaneLabels();
        }
    }

    private Comparator<Item> itemComparator() {
        Comparator<Item> byName = Comparator.comparing(
                (Item i) -> i.name.toLowerCase(Locale.ROOT));
        Comparator<Item> cmp;
        switch (sortMode) {
            case SORT_SIZE:
                cmp = Comparator.comparingLong((Item i) -> i.size)
                        .thenComparing(byName);
                break;
            case SORT_DATE:
                cmp = Comparator.comparingLong((Item i) -> i.modified)
                        .thenComparing(byName);
                break;
            case SORT_TYPE:
                cmp = Comparator.comparing(
                                (Item i) -> LanguageIcons.extension(i.name))
                        .thenComparing(byName);
                break;
            default:
                cmp = byName;
                break;
        }
        if (sortDesc) cmp = cmp.reversed();
        return Comparator.comparing((Item i) -> !i.dir).thenComparing(cmp);
    }

    private void loadPane(final Pane pane) {
        final File dir = pane.dir;
        final int generation = ++pane.loadGeneration;
        folderIo.execute(() -> {
            // A newer tap already superseded this load: skip the IO.
            if (generation != pane.loadGeneration) return;
            List<Item> result = new ArrayList<>();
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (!showHidden && f.getName().startsWith(".")) continue;
                    result.add(new Item(f));
                }
            }
            Collections.sort(result, itemComparator());
            uiHandler.post(() -> {
                // Drop stale results: a slower earlier folder load
                // must never overwrite the folder now on screen.
                if (generation == pane.loadGeneration
                        && dir.equals(pane.dir)) {
                    setItems(pane, result);
                }
            });
            // Phase 2: folder item counts (one extra listing per
            // subfolder) must never delay the folder opening.
            boolean counted = false;
            for (Item item : result) {
                if (generation != pane.loadGeneration) return;
                if (item.dir && item.file != null) {
                    item.childCount = FileOps.folderChildCount(item.file);
                    if (folderSizes) {
                        item.extra = item.childCount + " items  -  "
                                + FileOps.formatSize(
                                        FileOps.sizeRecursive(item.file));
                    }
                    item.cachedSubtitle = null;
                    counted = true;
                }
            }
            if (counted) {
                uiHandler.post(() -> {
                    if (generation == pane.loadGeneration
                            && dir.equals(pane.dir)
                            && pane.adapter != null) {
                        pane.adapter.notifyDataSetChanged();
                    }
                });
            }
        });
    }

    private void loadSearch() {
        final Pane pane = active();
        final File root = pane.dir;
        final String query = searchQuery.toLowerCase(Locale.ROOT);
        final boolean grep = grepMode;
        io.execute(() -> {
            List<Item> result = new ArrayList<>();
            searchRecursive(root, query, grep, result, 0,
                    new AtomicBoolean(false));
            Collections.sort(result, itemComparator());
            uiHandler.post(() -> {
                setItems(pane, result);
                summaryText.setText(result.size() + " results in "
                        + root.getAbsolutePath()
                        + (grep ? "  -  content search" : ""));
            });
        });
    }

    private void searchRecursive(File dir, String query, boolean grep,
                                 List<Item> out, int depth,
                                 AtomicBoolean cancelled) {
        if (depth > 14 || out.size() >= 3000 || cancelled.get()) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (out.size() >= 3000 || cancelled.get()) return;
            if (!showHidden && f.getName().startsWith(".")) continue;
            boolean nameMatch = f.getName().toLowerCase(Locale.ROOT)
                    .contains(query);
            if (nameMatch && matchesSearchFilter(f.getName(), f.isDirectory())) {
                out.add(new Item(f));
            } else if (grep && f.isFile() && isTextLike(f)
                    && f.length() <= 2 * 1024 * 1024
                    && matchesSearchFilter(f.getName(), false)) {
                String hit = grepFile(f, query);
                if (hit != null) {
                    Item item = new Item(f);
                    item.extra = hit;
                    out.add(item);
                }
            }
            if (f.isDirectory()) {
                searchRecursive(f, query, grep, out, depth + 1, cancelled);
            }
        }
    }

    private String grepFile(File file, String queryLower) {
        try {
            List<String> lines = Files.readAllLines(file.toPath(),
                    StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).toLowerCase(Locale.ROOT).contains(queryLower)) {
                    String line = lines.get(i).trim();
                    if (line.length() > 90) line = line.substring(0, 90) + "...";
                    return "Line " + (i + 1) + ": " + line;
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private void loadArchive(final Pane pane) {
        final File archive = archiveFile;
        io.execute(() -> {
            try {
                List<Item> result = new ArrayList<>();
                for (ZipTools.EntryInfo e : ArchiveTools.listEntries(archive)) {
                    result.add(new Item(e));
                }
                Collections.sort(result, itemComparator());
                uiHandler.post(() -> setItems(pane, result));
            } catch (IOException e) {
                uiHandler.post(() -> {
                    toast("Cannot open archive: " + e.getMessage());
                    archiveFile = null;
                    loadCurrent();
                });
            }
        });
    }

    private void goTo(File dir) {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        archiveFile = null;
        searchMode = false;
        selected.clear();
        Pane pane = active();
        if (dir.exists() && dir.isDirectory()) {
            pane.dir = dir;
            prefs.edit().putString("lastDir", dir.getAbsolutePath())
                    .apply();
            if (pane == paneB) {
                prefs.edit().putString("paneBDir", dir.getAbsolutePath())
                        .apply();
            }
            FileOps.pushHistory(this, dir.getAbsolutePath());
            loadPane(pane);
        } else {
            toast("Not accessible: " + dir.getAbsolutePath());
            loadPane(pane);
        }
        updateHeader();
        updateBottomBar();
    }

    // ---- drawer (minimal: places + essentials, storage bar) -------------

    private void openDrawer() {
        buildDrawer();
        ui.animateDrawerIn(drawerPanel, drawerScrim, ui.dp(310));
    }

    private void closeDrawer() {
        hideDrawerKeyboard();
        if (drawerPanel.getVisibility() == View.VISIBLE) {
            ui.animateDrawerOut(drawerPanel, drawerScrim, ui.dp(310));
        }
    }

    private void hideDrawerKeyboard() {
        View focus = getCurrentFocus();
        if (focus == null) return;
        InputMethodManager imm = (InputMethodManager)
                getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) {
            imm.hideSoftInputFromWindow(focus.getWindowToken(), 0);
        }
    }

    /** One minimal drawer row: places and essentials only.
     *  Tools live on the files themselves (hold a file, the wrench
     *  folder-tools panel, and the Tools screen inside it). */
    private static final class DrawerItem {
        final int iconRes;
        final String label;
        final String sub;
        final Runnable action;
        final Runnable holdAction;

        DrawerItem(int iconRes, String label, String sub,
                   Runnable action) {
            this(iconRes, label, sub, action, null);
        }

        DrawerItem(int iconRes, String label, String sub,
                   Runnable action, Runnable holdAction) {
            this.iconRes = iconRes;
            this.label = label;
            this.sub = sub == null ? "" : sub;
            this.action = action;
            this.holdAction = holdAction;
        }
    }

    private void refreshDrawerList() {
        drawerItems = collectDrawerItems();
        renderDrawerList();
    }

    private View drawerItemRow(final DrawerItem item) {
        View row = ui.flatRow(item.iconRes, item.label, item.sub, null,
                ui.accent, () -> {
                    closeDrawer();
                    item.action.run();
                });
        if (item.holdAction != null) {
            row.setOnLongClickListener(v -> {
                if (haptics) ui.haptic(v);
                item.holdAction.run();
                return true;
            });
        }
        return row;
    }

    /** Flat list, no folders/search/pins: places first, then a
     *  divider, then Settings / About / Check updates / Exit. */
    private void renderDrawerList() {
        if (drawerListArea == null) return;
        drawerListArea.removeAllViews();
        int index = 0;
        for (DrawerItem item : drawerItems) {
            if ("Settings".equals(item.label)) {
                View divider = ui.divider();
                LinearLayout.LayoutParams params =
                        new LinearLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT, 1);
                params.setMargins(ui.dp(18), ui.dp(8), ui.dp(18),
                        ui.dp(8));
                divider.setLayoutParams(params);
                drawerListArea.addView(divider);
            }
            View row = drawerItemRow(item);
            drawerListArea.addView(row);
            ui.fadeSlideIn(row, 30L + index * 25L);
            index++;
        }
    }

    private void openModStudio(String section) {
        Intent intent = new Intent(this, ModStudioActivity.class);
        intent.putExtra("section", section);
        startActivity(intent);
    }

    /** Minimal drawer: places + essentials only, in clean order.
     *  Every tool removed here stays reachable from the file hold
     *  sheet, the wrench folder-tools panel, or its Tools screen
     *  (see docs/DRAWER_MAP.md). */
    private List<DrawerItem> collectDrawerItems() {
        List<DrawerItem> items = new ArrayList<>();
        File internal = Environment.getExternalStorageDirectory();

        items.add(new DrawerItem(R.drawable.ic_storage,
                "Internal Storage", storageInfo(internal),
                () -> goTo(internal)));
        items.add(new DrawerItem(R.drawable.ic_plus, "Add storage",
                "SD, USB, Android/data, root, network",
                this::showAddStorage));
        for (SafStorage.Saved saved : SafStorage.saved(this)) {
            final SafStorage.Saved entry = saved;
            items.add(new DrawerItem(R.drawable.ic_sd, entry.label,
                    "Saved storage - hold to remove",
                    () -> showSafScreen(entry.label, entry.treeUri,
                            SafStorage.rootDocumentId(entry.treeUri)),
                    () -> confirmDialog("Remove storage?",
                            entry.label + " will be removed from Pakra. "
                                    + "Files stay untouched.",
                            "Remove", () -> {
                                SafStorage.remove(this, entry.treeUri);
                                toast("Storage removed");
                                refreshDrawerList();
                            })));
        }
        items.add(new DrawerItem(R.drawable.ic_recent, "Recent", "",
                this::showRecentScreen));
        items.add(new DrawerItem(R.drawable.ic_bookmarks, "Bookmarks",
                FileOps.bookmarks(this).size() + " saved",
                this::showBookmarksScreen));
        items.add(new DrawerItem(R.drawable.ic_trash_bin, "Trash",
                FileOps.trashItems().size() + " items",
                this::showTrashScreen));
        items.add(new DrawerItem(R.drawable.ic_apps, "Apps",
                "Installed apps, extract APK",
                this::showAppManagerScreen));

        items.add(new DrawerItem(R.drawable.ic_settings, "Settings", "",
                this::showSettingsScreen));
        items.add(new DrawerItem(R.drawable.ic_info, "About",
                "Pakra V0.6.5", this::showAboutScreen));
        items.add(new DrawerItem(R.drawable.ic_refresh, "Check updates",
                "", this::showUpdaterScreen));
        items.add(new DrawerItem(R.drawable.ic_close, "Exit", "",
                this::finish));
        return items;
    }

    private void buildDrawer() {
        drawerPanel.removeAllViews();
        ScrollView scroll = new ScrollView(this);
        drawerScroll = scroll;
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, 0, 0, ui.dp(20));

        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setBackgroundColor(ui.accent);
        brand.setPadding(ui.dp(18), ui.dp(20), ui.dp(18), ui.dp(16));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(48), ui.dp(48)));
        brand.addView(logo);
        LinearLayout brandTexts = new LinearLayout(this);
        brandTexts.setOrientation(LinearLayout.VERTICAL);
        brandTexts.setPadding(ui.dp(14), 0, 0, 0);
        brandTexts.addView(ui.text("Pakra", 22, Color.WHITE, true));
        brandTexts.addView(ui.text("Files, archives, APK tools  -  V0.6.5",
                11, 0xFFFFE3D6, false));
        brand.addView(brandTexts);
        content.addView(brand);

        File internal = Environment.getExternalStorageDirectory();
        LinearLayout storageBox = new LinearLayout(this);
        storageBox.setOrientation(LinearLayout.VERTICAL);
        storageBox.setPadding(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(4));
        try {
            StatFs stat = new StatFs(internal.getAbsolutePath());
            long total = stat.getTotalBytes();
            long free = stat.getAvailableBytes();
            float fraction = total > 0 ? (float) (total - free) / total : 0f;
            storageBox.addView(ui.animatedBar(fraction, ui.accent, 8));
            TextView info = ui.text(storageInfo(internal) + "  -  "
                    + Math.round(fraction * 100) + "% used",
                    12, ui.muted, false);
            info.setPadding(0, ui.dp(6), 0, 0);
            storageBox.addView(info);
        } catch (Exception ignored) {
        }
        content.addView(storageBox);

        drawerListArea = new LinearLayout(this);
        drawerListArea.setOrientation(LinearLayout.VERTICAL);
        content.addView(drawerListArea);

        drawerItems = collectDrawerItems();
        renderDrawerList();

        scroll.addView(content);
        drawerPanel.addView(scroll);
        ui.fadeSlideIn(brand, 0L);
        ui.fadeSlideIn(storageBox, 30L);
    }

    private void showAddStorage() {
        Ui.Sheet sheet = ui.floatingTools(this, "Add storage",
                "Setup happens here - grant once, saved in drawer");
        ui.sheetRow(sheet, R.drawable.ic_sd, "External storage (SD / USB)",
                "Pick the volume in the system picker",
                () -> startSafPicker("External storage"));
        ui.sheetRow(sheet, R.drawable.ic_folder, "Android/data",
                "Pick Android/data in the system picker",
                () -> startSafPicker("Android/data"));
        ui.sheetRow(sheet, R.drawable.ic_folder, "Android/obb",
                "Pick Android/obb in the system picker",
                () -> startSafPicker("Android/obb"));
        ui.sheetRow(sheet, R.drawable.ic_folder_open, "Any folder",
                "Grant any folder through SAF",
                () -> startSafPicker("Folder"));
        ui.sheetRow(sheet, R.drawable.ic_root, "Root storage",
                "Real su detection and root browsing",
                this::showRootScreen);
        ui.sheetRow(sheet, R.drawable.ic_server, "FTP client",
                "Connect, browse, download, upload",
                () -> promptNetworkConnect("FTP"));
        ui.sheetRow(sheet, R.drawable.ic_server, "SFTP client",
                "SSH file transfer",
                () -> promptNetworkConnect("SFTP"));
        ui.sheetRow(sheet, R.drawable.ic_cloud, "WebDAV client",
                "Browse and download from WebDAV",
                () -> promptNetworkConnect("WebDAV"));
        ui.sheetRow(sheet, R.drawable.ic_server, "SMB / Windows share",
                "SMB2/SMB3 shares on your network", this::promptSmb);
        ui.sheetRow(sheet, R.drawable.ic_root, "Shizuku",
                "Privileged shell and Android/data access",
                this::showShizukuScreen);
        ui.sheetRow(sheet, R.drawable.ic_cloud, "Nextcloud",
                "Connect through WebDAV", this::promptNextcloud);
        sheet.dialog.show();
    }

    private void startSafPicker(String label) {
        pendingSafLabel = label;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
        try {
            startActivityForResult(intent, REQ_SAF_TREE);
            toast("Pick " + label + " then tap Use this folder");
        } catch (Exception e) {
            toast("No system folder picker available");
        }
    }

    private void showExternalStorage() {
        LinearLayout content = overlayScreen("External storage",
                "SD card and USB volumes");
        List<File> dirs = externalVolumes();
        if (dirs.isEmpty()) {
            overlayNote(content, "No directly readable external volume "
                    + "found. Grant the SD card or USB drive through "
                    + "the system picker - it will be saved in the "
                    + "drawer and work after reboot.");
        }
        for (File dir : dirs) {
            final File volume = dir;
            content.addView(ui.flatRow(R.drawable.ic_sd, volume.getName(),
                    volume.getAbsolutePath() + "  -  "
                            + storageInfo(volume), null, ui.accent,
                    () -> goTo(volume)));
        }
        content.addView(ui.flatRow(R.drawable.ic_plus,
                "Grant external storage (SAF)",
                "Recommended for SD card and USB", null, ui.accent,
                () -> startSafPicker("External storage")));
        for (SafStorage.Saved saved : SafStorage.saved(this)) {
            final SafStorage.Saved entry = saved;
            content.addView(ui.flatRow(R.drawable.ic_sd, entry.label,
                    "Saved storage", null, ui.accent,
                    () -> showSafScreen(entry.label, entry.treeUri,
                            SafStorage.rootDocumentId(entry.treeUri))));
        }
        stagger(content);
    }

    private List<File> externalVolumes() {
        List<File> dirs = new ArrayList<>();
        File storage = new File("/storage");
        File[] volumes = storage.listFiles();
        if (volumes != null) {
            for (File v : volumes) {
                if (v.isDirectory() && !"self".equals(v.getName())
                        && !"emulated".equals(v.getName())
                        && v.canRead()) {
                    dirs.add(v);
                }
            }
        }
        try {
            File[] external = getExternalFilesDirs(null);
            if (external != null) {
                for (File dir : external) {
                    if (dir == null) continue;
                    String path = dir.getAbsolutePath();
                    int marker = path.indexOf("/Android/data/");
                    if (marker > 0) {
                        File root = new File(path.substring(0, marker));
                        if (root.canRead() && !dirs.contains(root)
                                && !root.getAbsolutePath().equals(
                                        Environment
                                                .getExternalStorageDirectory()
                                                .getAbsolutePath())) {
                            dirs.add(root);
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return dirs;
    }

    // ---- folder tools: hold title / empty area (no three-dots) ---------------

    private void showFolderTools() {
        Ui.Sheet sheet = ui.floatingTools(this,
                currentDir().getName().isEmpty() ? "Pakra"
                        : currentDir().getName(),
                currentDir().getAbsolutePath());
        if (!clipboard.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_paste,
                    "Paste (" + clipboard.size() + ")",
                    clipboardCut ? "Move here" : "Copy here",
                    this::pasteClipboard);
        }
        ui.sheetRow(sheet, R.drawable.ic_plus, "Create",
                "Folder, file, compress", this::showCreateSheet);
        ui.sheetRow(sheet, R.drawable.ic_select, "Multi-select",
                "Or hold any file for its tools", () -> {
                    if (!active().items.isEmpty()) {
                        toggleSelect(active().items.get(0));
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_sort, "View / Sort", null,
                this::showViewSortSheet);
        ui.sheetRow(sheet, R.drawable.ic_search, "Search", null,
                this::showSearchScreen);
        ui.sheetRow(sheet, R.drawable.ic_tools, "All tools",
                "APK, Mod Studio, network, platform and more",
                this::showToolsScreen);
        ui.sheetRow(sheet, R.drawable.ic_terminal, "Terminal here", null,
                () -> openTerminal(currentDir(), false, false));
        ui.sheetRow(sheet, R.drawable.ic_dual,
                dualPane ? "Dual pane: on" : "Dual pane: off", null,
                () -> setDualPane(!dualPane));
        ui.sheetRow(sheet, R.drawable.ic_eye,
                showHidden ? "Hide hidden files" : "Show hidden files",
                null, () -> {
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden)
                            .apply();
                    loadCurrent();
                });
        ui.sheetRow(sheet, R.drawable.ic_bookmark, "Bookmark folder",
                null, () -> {
                    boolean added = FileOps.toggleBookmark(this,
                            currentDir().getAbsolutePath());
                    toast(added ? "Bookmarked" : "Bookmark removed");
                });
        if (!clipboard.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_copy,
                    "Queue paste here (" + clipboard.size() + ")",
                    "Background transfer with progress",
                    () -> showQueuePolicy(new ArrayList<>(clipboard),
                            clipboardCut, currentDir()));
        }
        if (!selected.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_copy,
                    "Queue selected here (" + selected.size() + ")",
                    "Background copy with progress",
                    () -> showQueuePolicy(selectedFiles(), false,
                            currentDir()));
        }
        ui.sheetRow(sheet, R.drawable.ic_copy_path, "Copy path", null,
                () -> copyToClipboard(currentDir().getAbsolutePath()));
        ui.sheetRow(sheet, R.drawable.ic_copy_path, "Go to path", null,
                this::showPathDialog);
        ui.sheetRow(sheet, R.drawable.ic_refresh, "Refresh", null,
                this::loadCurrent);
        ui.sheetRow(sheet, R.drawable.ic_settings, "Settings", null,
                this::showSettingsScreen);
        ui.sheetRow(sheet, R.drawable.ic_info, "About", "Pakra V0.6.5",
                this::showAboutScreen);
        ui.sheetRowTinted(sheet, R.drawable.ic_close, "Exit", null,
                ui.danger, this::finish);
        sheet.dialog.show();
    }

    private void showViewSortSheet() {
        Ui.Sheet sheet = ui.bottomSheet(this, "View and sort", null);
        sheet.content.addView(ui.sectionHeader("VIEW"));
        String[] views = {"Detailed", "Compact", "Grid"};
        int[] viewIcons = {R.drawable.ic_list, R.drawable.ic_list,
                R.drawable.ic_grid};
        for (int i = 0; i < views.length; i++) {
            final int mode = i;
            sheet.content.addView(ui.flatRow(viewIcons[i], views[i], null,
                    viewMode == mode ? "✓" : null, ui.accent, () -> {
                        sheet.dismiss();
                        viewMode = mode;
                        prefs.edit().putInt("viewMode", viewMode).apply();
                        applyViewMode(true);
                    }));
        }
        sheet.content.addView(ui.sectionHeader("SORT"));
        String[] sorts = {"Name", "Size", "Date", "Type"};
        for (int i = 0; i < sorts.length; i++) {
            final int mode = i;
            sheet.content.addView(ui.flatRow(R.drawable.ic_sort, sorts[i],
                    null, sortMode == mode ? "✓" : null, ui.accent, () -> {
                        sheet.dismiss();
                        sortMode = mode;
                        prefs.edit().putInt("sortMode", sortMode).apply();
                        loadCurrent();
                    }));
        }
        sheet.content.addView(ui.flatRow(R.drawable.ic_arrow_up,
                "Descending", null, sortDesc ? "On" : "Off", ui.accent,
                () -> {
                    sheet.dismiss();
                    sortDesc = !sortDesc;
                    prefs.edit().putBoolean("sortDesc", sortDesc).apply();
                    loadCurrent();
                }));
        sheet.content.addView(ui.flatRow(R.drawable.ic_eye, "Hidden files",
                null, showHidden ? "Shown" : "Hidden", ui.accent, () -> {
                    sheet.dismiss();
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden).apply();
                    loadCurrent();
                }));
        sheet.dialog.show();
    }

    private void showCreateSheet() {
        if (archiveFile != null) {
            String kind = ArchiveTools.archiveKind(archiveFile);
            if (kind.equals("zip") || kind.equals("apk")) {
                startInject(null);
            } else {
                toast("Inject is available for ZIP and APK archives");
            }
            return;
        }
        Ui.Sheet sheet = ui.bottomSheet(this, "Create",
                currentDir().getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_new_folder, "New folder", null,
                () -> promptCreate(true));
        ui.sheetRow(sheet, R.drawable.ic_new_file, "New file",
                "Language icon applies automatically",
                () -> promptCreate(false));
        ui.sheetRow(sheet, R.drawable.ic_compress,
                selected.isEmpty() ? "Compress this folder"
                        : "Compress selected (" + selected.size() + ")",
                "ZIP, TAR.GZ, 7Z, TAR.XZ and more",
                this::showCompressDialog);
        if (!clipboard.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_paste,
                    "Paste (" + clipboard.size() + ")", null,
                    this::pasteClipboard);
        }
        ui.sheetRow(sheet, R.drawable.ic_bookmark, "Bookmark this folder",
                null, () -> {
                    boolean added = FileOps.toggleBookmark(this,
                            currentDir().getAbsolutePath());
                    toast(added ? "Bookmarked" : "Bookmark removed");
                });
        sheet.dialog.show();
    }

    private void promptCreate(boolean folder) {
        inputDialog(folder ? "New folder" : "New file", null,
                folder ? "Folder name" : "File name, e.g. main.py", "",
                "Create", name -> {
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File target = new File(currentDir(), name);
                    io.execute(() -> {
                        try {
                            boolean ok = folder ? target.mkdirs()
                                    : target.createNewFile();
                            uiHandler.post(() -> {
                                toast(ok ? "Created " + name
                                        : "Already exists");
                                loadCurrent();
                                if (ok && !folder && isTextLike(target)) {
                                    openEditor(target);
                                }
                            });
                        } catch (IOException e) {
                            uiHandler.post(() -> toast(
                                    "Failed: " + e.getMessage()));
                        }
                    });
                });
    }

    private void showPathDialog() {
        if (archiveFile != null) return;
        inputDialog("Go to path", null, "/storage/emulated/0",
                currentDir().getAbsolutePath(), "Go", value -> {
                    File dir = new File(value);
                    if (dir.isDirectory()) {
                        goTo(dir);
                    } else if (dir.isFile()) {
                        goTo(dir.getParentFile());
                    } else {
                        toast("Path not found");
                    }
                });
    }

    private void showAboutScreen() {
        LinearLayout content = overlayScreen("About Pakra", "V0.6.5");

        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);
        hero.setBackgroundColor(ui.accent);
        hero.setPadding(ui.dp(24), ui.dp(28), ui.dp(24), ui.dp(24));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(96), ui.dp(96)));
        hero.addView(logo);
        ui.scalePop(logo);
        TextView name = ui.text("Pakra", 32, Color.WHITE, true);
        name.setGravity(Gravity.CENTER);
        name.setPadding(0, ui.dp(12), 0, 0);
        hero.addView(name);
        TextView tagline = ui.text(
                "Advanced file manager, archiver and APK platform",
                13, 0xFFFFE3D6, false);
        tagline.setGravity(Gravity.CENTER);
        tagline.setPadding(0, ui.dp(4), 0, 0);
        hero.addView(tagline);
        TextView version = ui.text("Version 0.6.1  -  com.j4k.pakra",
                12, Color.WHITE, true);
        version.setGravity(Gravity.CENTER);
        version.setPadding(0, ui.dp(10), 0, 0);
        hero.addView(version);
        content.addView(hero);

        content.addView(ui.sectionHeader("PLATFORM"));
        Object[][] features = {
                {R.drawable.ic_folder, "File manager",
                        "Dual pane, trash, bookmarks, grep search"},
                {R.drawable.ic_archive, "Archiver",
                        "ZIP, TAR, 7Z, GZ, BZ2, XZ create and extract"},
                {R.drawable.ic_apk, "APK tools",
                        "Info, inject, signature, re-sign V1/V2/V3"},
                {R.drawable.ic_terminal, "Terminal",
                        "Shell, root shell and live logcat"},
                {R.drawable.ic_root, "Root storage",
                        "Real su detection and root browsing"},
                {R.drawable.ic_sd, "External storage",
                        "SAF volumes, Android/data and obb"},
                {R.drawable.ic_server, "Network",
                        "FTP, SFTP, WebDAV clients and servers"},
                {R.drawable.ic_lock, "Vault",
                        "AES-256-GCM encrypt and decrypt"},
                {R.drawable.ic_code, "Code editor",
                        "Syntax highlighting, all language icons"},
                {R.drawable.ic_hex, "Hex editor",
                        "Paged hex, search, edit bytes"},
                {R.drawable.ic_pdf, "PDF and SQLite",
                        "Built-in viewers, table browser, CSV export"},
                {R.drawable.ic_tools, "Power tools",
                        "Analyzer, duplicates, diff, split and merge"},
                {R.drawable.ic_hex, "Binary analyzer",
                        "EXE, DLL and ELF headers, imports, strings"},
                {R.drawable.ic_apk, "DEX / APK advanced",
                        "Smali, pseudo-Java, xref, clone, compare"},
                {R.drawable.ic_server, "SMB and Shizuku",
                        "Windows shares and privileged shell access"},
                {R.drawable.ic_play, "Media and office",
                        "Player, DOCX, XLSX, PPTX, EPUB and SVG"},
                {R.drawable.ic_code, "Scripts and plugins",
                        "JavaScript engine and plugin API"},
                {R.drawable.ic_refresh, "Updater",
                        "Check, download and install new releases"},
        };
        for (int i = 0; i < features.length; i += 2) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.addView(ui.featureCell((Integer) features[i][0],
                    (String) features[i][1], (String) features[i][2]),
                    new LinearLayout.LayoutParams(0,
                            ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            if (i + 1 < features.length) {
                row.addView(ui.featureCell((Integer) features[i + 1][0],
                        (String) features[i + 1][1],
                        (String) features[i + 1][2]),
                        new LinearLayout.LayoutParams(0,
                                ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            }
            content.addView(row);
        }

        content.addView(ui.sectionHeader("STATS"));
        content.addView(ui.flatRow(R.drawable.ic_code, "Java source",
                "Hand-written platform code, no padding", "40,000+ lines",
                ui.accent, null));
        content.addView(ui.flatRow(R.drawable.ic_image, "Icons",
                "Material Symbols plus real language logos", "170+",
                ui.accent, null));
        content.addView(ui.flatRow(R.drawable.ic_storage, "Storage",
                storageInfo(Environment.getExternalStorageDirectory()),
                null, ui.accent, this::showExternalStorage));
        content.addView(ui.flatRow(R.drawable.ic_phone, "Device",
                Build.MANUFACTURER + " " + Build.MODEL
                        + "  -  Android " + Build.VERSION.RELEASE,
                null, ui.accent, this::showDeviceInfoScreen));

        content.addView(ui.sectionHeader("CREDITS"));
        content.addView(ui.flatRow(R.drawable.ic_star, "Powered by",
                "J4K iTeach", null, ui.accent, null));
        content.addView(ui.flatRow(R.drawable.ic_info, "Open source",
                "Commons Compress, BouncyCastle, apksig, Commons Net, "
                        + "JSch, Gson, ZXing, Shizuku, jcifs-ng, Rhino, "
                        + "Simple Icons, Material Symbols",
                null, ui.accent, () -> infoDialog("Open source licenses",
                        "Apache Commons Compress and Commons Net - "
                                + "Apache License 2.0\n"
                                + "XZ for Java - public domain / 0BSD\n"
                                + "BouncyCastle - MIT-style license\n"
                                + "apksig (Android tools) - Apache 2.0\n"
                                + "JSch - BSD-style license\n"
                                + "Gson - Apache License 2.0\n"
                                + "ZXing - Apache License 2.0\n"
                                + "Shizuku API - Apache License 2.0\n"
                                + "jcifs-ng - LGPL 2.1\n"
                                + "Rhino JavaScript - MPL 2.0\n"
                                + "Simple Icons language logos - CC0 1.0\n"
                                + "Material Symbols icons - Apache 2.0\n\n"
                                + "Full notices ship in NOTICE.md in the "
                                + "Pakra repository.")));
        content.addView(ui.flatRow(R.drawable.ic_cloud, "GitHub",
                "github.com/J4K-iTeach/Pakra", null, ui.accent,
                () -> openUrl("https://github.com/J4K-iTeach/Pakra")));
        content.addView(ui.flatRow(R.drawable.ic_download, "Releases",
                "Download the latest Pakra.apk", null, ui.accent,
                () -> openUrl("https://github.com/J4K-iTeach/Pakra"
                        + "/releases/tag/pakra-latest")));
        content.addView(ui.flatRow(R.drawable.ic_settings, "Settings",
                "Complete Pakra settings", null, ui.accent, () -> {
                    pushOverlay(this::showAboutScreen);
                    showSettingsScreen();
                }));
        stagger(content);
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (Exception e) {
            copyToClipboard(url);
            toast("Link copied: " + url);
        }
    }

    // ---- item click / long-press context menu -----------------------------------

    private void onItemClick(Item item) {
        if (item.entry != null) {
            showEntrySheet(item);
            return;
        }
        if (!selected.isEmpty()) {
            toggleSelect(item);
            return;
        }
        openItem(item);
    }

    private void openItem(Item item) {
        File file = item.file;
        if (file == null) return;
        if (file.isDirectory()) {
            long now = System.currentTimeMillis();
            if (file.getAbsolutePath().equals(lastFolderOpenPath)
                    && now - lastFolderOpenAt < 400) {
                return;
            }
            lastFolderOpenPath = file.getAbsolutePath();
            lastFolderOpenAt = now;
            searchMode = false;
            FileOps.pushHistory(this, file.getAbsolutePath());
            active().dir = file;
            prefs.edit().putString("lastDir", file.getAbsolutePath())
                    .apply();
            if (active() == paneB) {
                prefs.edit().putString("paneBDir", file.getAbsolutePath())
                        .apply();
            }
            loadPane(active());
            updateHeader();
            return;
        }
        FileOps.pushRecent(this, file.getAbsolutePath());
        try {
            openFileDispatch(file);
        } catch (Exception e) {
            toast("Could not open " + file.getName()
                    + " - choose another app");
            try {
                showOpenWith(file);
            } catch (Exception ignored) {
            }
        }
    }

    private void openFileDispatch(File file) {
        if (openWithAssociation(file)) return;
        String kind = ArchiveTools.archiveKind(file);
        String ext = extOf(file);
        if (isApkFile(file)) {
            showApkSheet(file);
        } else if (isBinaryFile(file)) {
            openAnalyzer(file);
        } else if (isOfficeFile(file)) {
            openOffice(file);
        } else if (ext.equals("svg")) {
            openSvg(file);
        } else if (isAudioFile(file) || isVideoFile(file)) {
            openMedia(file);
        } else if (ArchiveTools.isArchive(file)) {
            showArchiveSheet(file);
        } else if (ext.equals("pdf")) {
            openPdf(file);
        } else if (ext.equals("db") || ext.equals("sqlite")
                || ext.equals("sqlite3")) {
            openSqlite(file);
        } else if (Thumbs.isImage(file.getName())) {
            openImageViewer(file);
        } else if (isTextLike(file)) {
            openEditor(file);
        } else {
            showOpenWith(file);
        }
    }

    /** Long-press: haptic + scale already applied by caller. */
    private void onItemLongPress(Item item, View view) {
        if (item.entry != null) {
            showEntrySheet(item);
            return;
        }
        if (!selected.isEmpty()) {
            toggleSelect(item);
            return;
        }
        showFileContextSheet(item.file);
    }

    private void showFileContextSheet(final File file) {
        String subtitle = file.isDirectory()
                ? FileOps.folderChildCount(file) + " items  -  "
                        + file.getAbsolutePath()
                : FileOps.formatSize(file.length()) + "  -  "
                        + file.getAbsolutePath();
        Ui.Sheet sheet = ui.floatingTools(this, file.getName(), subtitle);
        // Primary action first, by file type.
        if (isApkFile(file)) {
            ui.sheetRow(sheet, R.drawable.ic_install, "Install", null,
                    () -> installApk(file));
            ui.sheetRow(sheet, R.drawable.ic_apk, "APK tools",
                    "Manifest, DEX, edit, compare, re-sign",
                    () -> showApkSheet(file));
            ui.sheetRow(sheet, R.drawable.ic_tools, "Mod Studio",
                    "Mod menus, inject, patch, re-sign workflow",
                    () -> openModStudio("home"));
        } else if (!file.isDirectory() && ArchiveTools.isArchive(file)) {
            ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here",
                    null, () -> extractArchive(file,
                            file.getParentFile()));
        } else if (!file.isDirectory() && isBinaryFile(file)) {
            ui.sheetRow(sheet, R.drawable.ic_hex, "Analyze binary",
                    "Headers, sections, imports, strings",
                    () -> openAnalyzer(file));
        } else if (!file.isDirectory()
                && (isAudioFile(file) || isVideoFile(file))) {
            ui.sheetRow(sheet, R.drawable.ic_play, "Play", null,
                    () -> openMedia(file));
        } else {
            ui.sheetRow(sheet, R.drawable.ic_open_with, "Open", null,
                    () -> openItem(new Item(file)));
        }
        if (!file.isDirectory()) {
            ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with",
                    "Pakra viewers and installed apps",
                    () -> showOpenWith(file));
            ui.sheetRow(sheet, R.drawable.ic_eye, "Open as",
                    "Text, image, audio, video, PDF, archive, APK, binary",
                    () -> showOpenAs(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_select, "Select",
                "Enter multi-select", () -> toggleSelect(new Item(file)));
        ui.sheetRow(sheet, R.drawable.ic_copy, "Copy", null,
                () -> setClipboard(Collections.singletonList(file), false));
        ui.sheetRow(sheet, R.drawable.ic_move, "Move / Cut", null,
                () -> setClipboard(Collections.singletonList(file), true));
        if (dualPane) {
            Pane other = active() == paneA ? paneB : paneA;
            ui.sheetRow(sheet, R.drawable.ic_dual,
                    "Copy to other pane", other.dir.getAbsolutePath(),
                    () -> copyMoveTo(
                            Collections.singletonList(file), other.dir, false));
            ui.sheetRow(sheet, R.drawable.ic_dual,
                    "Move to other pane", other.dir.getAbsolutePath(),
                    () -> copyMoveTo(
                            Collections.singletonList(file), other.dir, true));
        }
        ui.sheetRow(sheet, R.drawable.ic_rename, "Rename", null,
                () -> promptRename(file));
        ui.sheetRow(sheet, R.drawable.ic_share, "Share", null,
                () -> shareFiles(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_compress, "Compress",
                "ZIP, TAR.GZ, 7Z and more", () -> {
                    selected.clear();
                    selected.add(file.getAbsolutePath());
                    showCompressDialog();
                });
        if (ArchiveTools.isArchive(file)) {
            ui.sheetRow(sheet, R.drawable.ic_folder_open, "Browse contents",
                    null, () -> browseArchive(file));
            ui.sheetRow(sheet, R.drawable.ic_test_archive, "Test archive",
                    null, () -> testArchive(file));
        }
        if (!file.isDirectory() && isTextLike(file)) {
            ui.sheetRow(sheet, R.drawable.ic_edit, "Edit",
                    "Code editor with syntax highlighting",
                    () -> openEditor(file));
        }
        if (!file.isDirectory()) {
            ui.sheetRow(sheet, R.drawable.ic_hex, "Hex view", null,
                    () -> openHex(file));
            ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum",
                    "MD5, SHA-1, SHA-256, SHA-512",
                    () -> showChecksum(file));
        }
        if (!file.isDirectory() && isBinaryFile(file)) {
            ui.sheetRow(sheet, R.drawable.ic_search,
                    "Binary advanced tools",
                    "Disassembly, packer, VirusTotal, resources",
                    () -> showBinaryAdvanced(file));
        }
        if (!file.isDirectory() && isOfficeFile(file)) {
            ui.sheetRow(sheet, R.drawable.ic_pdf, "Read document",
                    "Office / EPUB text viewer",
                    () -> openOffice(file));
        }
        if (!file.isDirectory() && extOf(file).equals("svg")) {
            ui.sheetRow(sheet, R.drawable.ic_image, "View SVG", null,
                    () -> openSvg(file));
        }
        if (!file.isDirectory()) {
            String ext = extOf(file);
            if (ext.equals("pakraenc")) {
                ui.sheetRow(sheet, R.drawable.ic_lock, "Decrypt (AES)",
                        "Password decrypt to original file",
                        () -> promptCrypto(file, false));
            } else {
                ui.sheetRow(sheet, R.drawable.ic_lock, "Encrypt (AES)",
                        "AES-256-GCM with password",
                        () -> promptCrypto(file, true));
            }
            ui.sheetRow(sheet, R.drawable.ic_batch, "Split file",
                    "Split into numbered parts",
                    () -> promptSplit(file));
            if (ext.matches("\\d{3}")) {
                ui.sheetRow(sheet, R.drawable.ic_batch, "Merge parts",
                        "Join .001 .002 parts back together",
                        () -> runWithProgress("Merging parts...", () -> {
                            File out = PowerTools.mergeParts(file);
                            return "Merged into " + out.getName();
                        }));
            }
            ui.sheetRow(sheet, R.drawable.ic_grep, "Compare / diff",
                    "Pick a second file to diff against",
                    () -> startDiffPick(file));
            if (ext.equals("json") || ext.equals("xml")) {
                ui.sheetRow(sheet, R.drawable.ic_code,
                        "Format " + ext.toUpperCase(Locale.ROOT),
                        "Pretty-print or minify",
                        () -> showFormatSheet(file));
            }
            if (Thumbs.isImage(file.getName())) {
                ui.sheetRow(sheet, R.drawable.ic_image, "Image tools",
                        "Resize, compress, convert JPG/PNG/WebP",
                        () -> showImageToolsSheet(file));
            }
            if (ext.equals("pdf")) {
                ui.sheetRow(sheet, R.drawable.ic_pdf, "Open PDF viewer",
                        null, () -> openPdf(file));
            }
            if (ext.equals("db") || ext.equals("sqlite")
                    || ext.equals("sqlite3")) {
                ui.sheetRow(sheet, R.drawable.ic_storage,
                        "Open SQLite viewer", null,
                        () -> openSqlite(file));
            }
            ui.sheetRow(sheet, R.drawable.ic_checksum,
                    "SHA-256 speed test", "Hash speed and digest",
                    () -> showReport("SHA-256 speed - " + file.getName(),
                            () -> MiscAdvanced.sha256SpeedTest(file)));
            ui.sheetRow(sheet, R.drawable.ic_star,
                    "Plugins for this file",
                    "Open with an installed Pakra plugin",
                    () -> showPluginsForFile(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_copy, "Queue copy here",
                "Background copy into current folder",
                () -> showQueuePolicy(
                        Collections.singletonList(file), false,
                        currentDir()));
        ui.sheetRow(sheet, R.drawable.ic_move, "Queue move here",
                "Background move into current folder",
                () -> showQueuePolicy(
                        Collections.singletonList(file), true,
                        currentDir()));
        if (file.isDirectory()) {
            ui.sheetRow(sheet, R.drawable.ic_terminal, "Terminal here",
                    null, () -> openTerminal(file, false, false));
            ui.sheetRow(sheet, R.drawable.ic_server,
                    "Share folder (FTP / Wi-Fi)",
                    "Start a server for this folder",
                    this::showServersScreen);
        }
        ui.sheetRow(sheet, R.drawable.ic_copy_path, "Copy path", null,
                () -> copyToClipboard(file.getAbsolutePath()));
        boolean bookmarked = FileOps.isBookmarked(this,
                file.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_bookmark,
                bookmarked ? "Remove bookmark" : "Add bookmark", null, () -> {
                    boolean added = FileOps.toggleBookmark(this,
                            file.getAbsolutePath());
                    toast(added ? "Bookmarked" : "Bookmark removed");
                });
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRowTinted(sheet, R.drawable.ic_trash, "Delete",
                "Moves to Pakra trash", ui.danger,
                () -> confirmTrash(Collections.singletonList(file)));
        sheet.dialog.show();
    }

    private void openEditor(File file) {
        Intent intent = new Intent(this, EditorActivity.class);
        intent.putExtra(EditorActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openHex(File file) {
        Intent intent = new Intent(this, HexActivity.class);
        intent.putExtra(HexActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openImageViewer(File file) {
        Intent intent = new Intent(this, ImageViewerActivity.class);
        intent.putExtra(ImageViewerActivity.EXTRA_PATH,
                file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- selection ------------------------------------------------------------------

    private void toggleSelect(Item item) {
        if (item.file == null) return;
        String path = item.file.getAbsolutePath();
        if (selected.contains(path)) selected.remove(path);
        else selected.add(path);
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private List<File> selectedFiles() {
        List<File> files = new ArrayList<>();
        for (String path : selected) files.add(new File(path));
        return files;
    }

    private void updateBottomBar() {
        boolean wasVisible = bottomBar.getVisibility() == View.VISIBLE;
        bottomBar.removeAllViews();
        if (!selected.isEmpty()) {
            long total = 0;
            for (File f : selectedFiles()) {
                if (f.isFile()) total += f.length();
            }
            TextView count = ui.text(selected.size() + " selected\n"
                    + FileOps.formatSize(total), 11, ui.text, true);
            count.setPadding(ui.dp(8), 0, ui.dp(4), 0);
            bottomBar.addView(count);
            HorizontalScrollView scroll = new HorizontalScrollView(this);
            scroll.setHorizontalScrollBarEnabled(false);
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setGravity(Gravity.CENTER_VERTICAL);
            addBarAction(actions, R.drawable.ic_copy, "Copy",
                    () -> setClipboard(selectedFiles(), false));
            addBarAction(actions, R.drawable.ic_move, "Move",
                    () -> setClipboard(selectedFiles(), true));
            if (dualPane) {
                Pane other = active() == paneA ? paneB : paneA;
                addBarAction(actions, R.drawable.ic_dual, "To pane",
                        () -> copyMoveTo(selectedFiles(), other.dir, false));
            }
            addBarAction(actions, R.drawable.ic_copy, "Queue copy",
                    () -> showQueuePolicy(selectedFiles(), false,
                            currentDir()));
            addBarAction(actions, R.drawable.ic_move, "Queue move",
                    () -> showQueuePolicy(selectedFiles(), true,
                            currentDir()));
            addBarAction(actions, R.drawable.ic_compress, "Compress",
                    this::showCompressDialog);
            addBarAction(actions, R.drawable.ic_share, "Share",
                    () -> shareFiles(selectedFiles()));
            addBarAction(actions, R.drawable.ic_select_all, "All",
                    this::selectAll);
            addBarAction(actions, R.drawable.ic_select_invert, "Invert",
                    this::invertSelection);
            addBarAction(actions, R.drawable.ic_batch, "Rename",
                    this::showBatchRename);
            addBarAction(actions, R.drawable.ic_properties, "Info",
                    () -> showProperties(selectedFiles()));
            addBarAction(actions, R.drawable.ic_trash, "Delete",
                    () -> confirmTrash(selectedFiles()));
            addBarAction(actions, R.drawable.ic_close, "Clear", () -> {
                selected.clear();
                active().adapter.notifyDataSetChanged();
                updateBottomBar();
                updateSummary();
            });
            scroll.addView(actions);
            bottomBar.addView(scroll, new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            if (!wasVisible) ui.slideBarIn(bottomBar);
            else bottomBar.setVisibility(View.VISIBLE);
        } else if (!clipboard.isEmpty() && archiveFile == null) {
            TextView count = ui.text(clipboard.size()
                    + (clipboardCut ? " to move" : " to copy"),
                    13, ui.text, true);
            count.setPadding(ui.dp(10), 0, ui.dp(6), 0);
            bottomBar.addView(count);
            addBarAction(bottomBar, R.drawable.ic_paste, "Paste here",
                    this::pasteClipboard);
            addBarAction(bottomBar, R.drawable.ic_copy, "Queue here",
                    () -> showQueuePolicy(new ArrayList<>(clipboard),
                            clipboardCut, currentDir()));
            addBarAction(bottomBar, R.drawable.ic_close, "Cancel", () -> {
                clipboard.clear();
                updateBottomBar();
            });
            if (!wasVisible) ui.slideBarIn(bottomBar);
            else bottomBar.setVisibility(View.VISIBLE);
        } else if (wasVisible) {
            ui.slideBarOut(bottomBar);
        } else {
            bottomBar.setVisibility(View.GONE);
        }
    }

    private void addBarAction(LinearLayout parent, int iconRes, String label,
                              Runnable action) {
        LinearLayout button = new LinearLayout(this);
        button.setOrientation(LinearLayout.VERTICAL);
        button.setGravity(Gravity.CENTER);
        button.setPadding(ui.dp(10), ui.dp(6), ui.dp(10), ui.dp(6));
        button.setBackground(ui.ripple());
        button.setClickable(true);
        button.addView(ui.icon(iconRes, 22, ui.accent));
        TextView text = ui.text(label, 10, ui.text, false);
        text.setGravity(Gravity.CENTER);
        button.addView(text);
        button.setOnClickListener(v -> action.run());
        ui.pressable(button);
        parent.addView(button);
    }

    private void selectAll() {
        for (Item item : active().items) {
            if (item.file != null) {
                selected.add(item.file.getAbsolutePath());
            }
        }
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private void invertSelection() {
        Set<String> next = new LinkedHashSet<>();
        for (Item item : active().items) {
            if (item.file != null
                    && !selected.contains(item.file.getAbsolutePath())) {
                next.add(item.file.getAbsolutePath());
            }
        }
        selected.clear();
        selected.addAll(next);
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private void setClipboard(List<File> files, boolean cut) {
        clipboard.clear();
        clipboard.addAll(files);
        clipboardCut = cut;
        selected.clear();
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
        toast(cut ? "Cut - open a folder and Paste"
                : "Copied - open a folder and Paste");
    }

    private void pasteClipboard() {
        copyMoveTo(new ArrayList<>(clipboard), currentDir(), clipboardCut);
        clipboard.clear();
    }

    private void copyMoveTo(List<File> sources, File destDir, boolean move) {
        runWithProgress(move ? "Moving..." : "Copying...", () -> {
            for (File source : sources) {
                if (source.getAbsolutePath().equals(destDir.getAbsolutePath())
                        || destDir.getAbsolutePath().startsWith(
                                source.getAbsolutePath() + File.separator)) {
                    throw new IOException("Cannot copy a folder into itself");
                }
                File dest = ZipTools.uniqueFile(
                        new File(destDir, source.getName()));
                if (move) FileOps.move(source, dest);
                else FileOps.copyRecursive(source, dest);
            }
            selected.clear();
            return (move ? "Moved " : "Copied ") + sources.size()
                    + " item(s) to " + destDir.getName();
        });
    }

    private void confirmTrash(List<File> files) {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        if (!confirmDelete) {
            runWithProgress("Moving to trash...", () -> {
                for (File f : files) FileOps.moveToTrash(f);
                selected.clear();
                return "Moved " + files.size() + " item(s) to trash";
            });
            return;
        }
        confirmDialog("Delete " + files.size() + " item(s)?",
                "Items move to Pakra trash and can be restored. "
                        + "Permanent delete is inside Trash.",
                "Delete", () -> runWithProgress("Moving to trash...", () -> {
                    for (File f : files) FileOps.moveToTrash(f);
                    selected.clear();
                    return "Moved " + files.size() + " item(s) to trash";
                }));
    }

    private void promptRename(File file) {
        inputDialog("Rename", null, "New name", file.getName(), "Rename",
                name -> {
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File dest = new File(file.getParentFile(), name);
                    io.execute(() -> {
                        boolean ok = !dest.exists() && file.renameTo(dest);
                        uiHandler.post(() -> {
                            toast(ok ? "Renamed to " + name
                                    : "Rename failed");
                            selected.clear();
                            loadCurrent();
                        });
                    });
                });
    }

    private void showProperties(List<File> files) {
        io.execute(() -> {
            long total = 0;
            int count = 0;
            for (File f : files) {
                total += FileOps.sizeRecursive(f);
                count += FileOps.countRecursive(f);
            }
            StringBuilder sb = new StringBuilder();
            if (files.size() == 1) {
                File f = files.get(0);
                sb.append("Name: ").append(f.getName()).append('\n');
                sb.append("Path: ").append(f.getAbsolutePath()).append('\n');
                LanguageIcons.Badge badge = LanguageIcons.forFile(f.getName());
                sb.append("Type: ").append(f.isDirectory() ? "Folder"
                        : badge != null ? badge.language
                                : category(f.getName())).append('\n');
                sb.append("Modified: ")
                        .append(FileOps.formatDate(f.lastModified()))
                        .append('\n');
                sb.append("Permissions: ")
                        .append(f.canRead() ? "r" : "-")
                        .append(f.canWrite() ? "w" : "-")
                        .append(f.canExecute() ? "x" : "-").append('\n');
                sb.append("Bookmarked: ")
                        .append(FileOps.isBookmarked(this,
                                f.getAbsolutePath()) ? "yes" : "no")
                        .append('\n');
            } else {
                sb.append(files.size()).append(" items\n");
            }
            sb.append("Size: ").append(FileOps.formatSize(total))
                    .append(" (").append(total).append(" bytes)\n");
            sb.append("Files: ").append(count);
            String message = sb.toString();
            uiHandler.post(() -> infoDialog("Properties", message));
        });
    }

    private void showChecksum(File file) {
        runWithProgress("Computing checksums...", () -> {
            StringBuilder sb = new StringBuilder();
            for (String algorithm : new String[]{"MD5", "SHA-1",
                    "SHA-256", "SHA-512"}) {
                sb.append(algorithm).append(":\n")
                        .append(FileOps.checksum(file, algorithm))
                        .append("\n\n");
            }
            String message = sb.toString().trim();
            uiHandler.post(() -> {
                LinearLayout content = dialogContent(
                        "Checksum - " + file.getName(), null);
                ScrollView scroll = new ScrollView(this);
                TextView body = ui.text(message, 12, ui.text, false);
                body.setTypeface(Typeface.MONOSPACE);
                body.setTextIsSelectable(true);
                body.setPadding(0, ui.dp(8), 0, ui.dp(8));
                scroll.addView(body);
                content.addView(scroll);
                Dialog dialog = ui.centerDialog(this, content);
                addDialogActions(content, dialog,
                        new String[]{"Close", "Copy SHA-256"},
                        new Runnable[]{null, () -> io.execute(() -> {
                            try {
                                String hash = FileOps.checksum(file, "SHA-256");
                                uiHandler.post(() -> copyToClipboard(hash));
                            } catch (Exception e) {
                                uiHandler.post(() -> toast(
                                        "Checksum failed"));
                            }
                        })});
                dialog.show();
            });
            return null;
        });
    }

    private void shareFiles(List<File> files) {
        try {
            if (files.size() == 1) {
                File file = files.get(0);
                Intent intent = new Intent(Intent.ACTION_SEND);
                intent.setType(PakraProvider.mimeFor(file.getName()));
                intent.putExtra(Intent.EXTRA_STREAM,
                        PakraProvider.uriFor(file));
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(Intent.createChooser(intent,
                        "Share " + file.getName()));
            } else {
                ArrayList<Uri> uris = new ArrayList<>();
                for (File f : files) {
                    if (f.isFile()) uris.add(PakraProvider.uriFor(f));
                }
                Intent intent = new Intent(Intent.ACTION_SEND_MULTIPLE);
                intent.setType("*/*");
                intent.putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(Intent.createChooser(intent,
                        "Share " + uris.size() + " files"));
            }
        } catch (Exception e) {
            toast("No app can share these files");
        }
    }

    /** Kept for archive/APK sheets: now the in-app Open With sheet. */
    private void openFileExternal(File file) {
        showOpenWith(file);
    }

    // ---- Open With: Pakra viewers, installed apps, associations ----------

    private String associationKey(File file) {
        String ext = extOf(file);
        return ext.isEmpty() ? null : "assoc_" + ext;
    }

    private void saveAssociation(File file, String openerId, boolean always) {
        String key = associationKey(file);
        if (key == null || !always) return;
        prefs.edit().putString(key, openerId).apply();
        toast("Always open ." + extOf(file) + " this way");
    }

    /** Returns true when a saved default opener handled the file. */
    private boolean openWithAssociation(File file) {
        String key = associationKey(file);
        if (key == null) return false;
        String opener = prefs.getString(key, null);
        if (opener == null) return false;
        if (launchOpener(file, opener, PakraProvider.mimeFor(
                file.getName()))) {
            return true;
        }
        prefs.edit().remove(key).apply();
        return false;
    }

    private boolean launchOpener(File file, String openerId, String mime) {
        try {
            switch (openerId) {
                case "pakra:editor": openEditor(file); return true;
                case "pakra:hex": openHex(file); return true;
                case "pakra:image": openImageViewer(file); return true;
                case "pakra:media": openMedia(file); return true;
                case "pakra:pdf": openPdf(file); return true;
                case "pakra:sqlite": openSqlite(file); return true;
                case "pakra:archive": showArchiveSheet(file); return true;
                case "pakra:apk": showApkSheet(file); return true;
                case "pakra:analyzer": openAnalyzer(file); return true;
                case "pakra:office": openOffice(file); return true;
                case "pakra:svg": openSvg(file); return true;
                case "pakra:share":
                    shareFiles(Collections.singletonList(file));
                    return true;
                default:
                    break;
            }
            int slash = openerId.indexOf('/');
            if (slash <= 0) return false;
            String pkg = openerId.substring(0, slash);
            String cls = openerId.substring(slash + 1);
            Uri uri = PakraProvider.uriFor(file);
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setComponent(new ComponentName(pkg, cls));
            intent.setDataAndType(uri, mime);
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            grantUriPermission(pkg, uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(intent);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private void showOpenWith(File file) {
        showOpenWith(file, false, null);
    }

    private void showOpenWith(final File file, final boolean always,
                              final String forcedMime) {
        final String mime = forcedMime != null ? forcedMime
                : PakraProvider.mimeFor(file.getName());
        Ui.Sheet sheet = ui.floatingTools(this, "Open with",
                file.getName() + "  -  " + mime);
        String ext = extOf(file);
        if (!ext.isEmpty()) {
            ui.sheetRow(sheet, always ? R.drawable.ic_check
                            : R.drawable.ic_select,
                    "Always for ." + ext,
                    always ? "On - the opener you pick becomes default"
                            : "Off - just once",
                    () -> showOpenWith(file, !always, forcedMime));
        }
        sheet.content.addView(ui.sectionHeader("IN PAKRA"));
        boolean anyPakra = false;
        if (isApkFile(file)) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_apk, "APK tools",
                    "Install is at the top inside", "pakra:apk",
                    always, mime);
        }
        if (ArchiveTools.isArchive(file)) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_archive, "Archive",
                    "Browse, extract, test", "pakra:archive", always, mime);
        }
        if (isBinaryFile(file)) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_hex, "Binary analyzer",
                    "Headers, imports, strings", "pakra:analyzer",
                    always, mime);
        }
        if (isOfficeFile(file)) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_pdf, "Document reader",
                    "Office / EPUB viewer", "pakra:office", always, mime);
        }
        if (ext.equals("svg")) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_image, "SVG viewer",
                    null, "pakra:svg", always, mime);
        }
        if (Thumbs.isImage(file.getName())) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_image, "Image viewer",
                    "Pinch and double-tap zoom", "pakra:image",
                    always, mime);
        }
        if (isAudioFile(file) || isVideoFile(file)) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_play, "Media player",
                    null, "pakra:media", always, mime);
        }
        if (ext.equals("pdf")) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_pdf, "PDF viewer",
                    null, "pakra:pdf", always, mime);
        }
        if (ext.equals("db") || ext.equals("sqlite")
                || ext.equals("sqlite3")) {
            anyPakra = true;
            openerRow(sheet, file, R.drawable.ic_storage,
                    "SQLite viewer", null, "pakra:sqlite", always, mime);
        }
        // Always available: never a dead end.
        openerRow(sheet, file, R.drawable.ic_edit, "Text editor",
                "Open as text / code", "pakra:editor", always, mime);
        openerRow(sheet, file, R.drawable.ic_hex, "Hex viewer",
                "Raw bytes", "pakra:hex", always, mime);
        openerRow(sheet, file, R.drawable.ic_share, "Share",
                "Send to another app", "pakra:share", always, mime);
        ui.sheetRow(sheet, R.drawable.ic_eye, "Open as...",
                "Force a type: text, image, audio, video, PDF...",
                () -> showOpenAs(file));

        sheet.content.addView(ui.sectionHeader("INSTALLED APPS"));
        List<ResolveInfo> apps = queryOpenApps(file, mime);
        if (apps.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_apps,
                    "No installed app matches " + mime,
                    "Pakra editor, hex and share above still work",
                    null);
        }
        PackageManager pm = getPackageManager();
        for (ResolveInfo info : apps) {
            final ResolveInfo app = info;
            final String pkg = app.activityInfo.packageName;
            final String cls = app.activityInfo.name;
            CharSequence labelCs = app.loadLabel(pm);
            final String label = labelCs == null ? pkg
                    : labelCs.toString();
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(ui.dp(18), ui.dp(9), ui.dp(18), ui.dp(9));
            row.setBackground(ui.ripple());
            row.setClickable(true);
            ImageView icon = new ImageView(this);
            try {
                icon.setImageDrawable(app.loadIcon(pm));
            } catch (Exception ignored) {
                icon.setImageResource(R.drawable.ic_apps);
            }
            icon.setLayoutParams(new LinearLayout.LayoutParams(
                    ui.dp(36), ui.dp(36)));
            row.addView(icon);
            LinearLayout texts = new LinearLayout(this);
            texts.setOrientation(LinearLayout.VERTICAL);
            texts.setPadding(ui.dp(14), 0, 0, 0);
            texts.addView(ui.text(label, 15, ui.text, false));
            texts.addView(ui.text(pkg, 11, ui.muted, false));
            row.addView(texts);
            row.setOnClickListener(v -> {
                sheet.dismiss();
                String openerId = pkg + "/" + cls;
                if (launchOpener(file, openerId, mime)) {
                    saveAssociation(file, openerId, always);
                } else {
                    toast(label + " could not open this file");
                    showOpenWith(file, always, forcedMime);
                }
            });
            ui.pressable(row);
            sheet.content.addView(row);
        }
        sheet.dialog.show();
    }

    private void openerRow(Ui.Sheet sheet, final File file, int iconRes,
                           String label, String subtitle,
                           final String openerId, final boolean always,
                           final String mime) {
        ui.sheetRow(sheet, iconRes, label, subtitle, () -> {
            if (launchOpener(file, openerId, mime)) {
                saveAssociation(file, openerId, always);
            } else {
                toast("Could not open with " + label);
                showOpenWith(file, always, null);
            }
        });
    }

    private List<ResolveInfo> queryOpenApps(File file, String mime) {
        PackageManager pm = getPackageManager();
        List<ResolveInfo> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        String[] types = mime.equals("*/*")
                ? new String[]{"*/*"} : new String[]{mime, "*/*"};
        for (String type : types) {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(PakraProvider.uriFor(file), type);
            intent.addCategory(Intent.CATEGORY_DEFAULT);
            List<ResolveInfo> found;
            try {
                found = pm.queryIntentActivities(intent,
                        PackageManager.MATCH_ALL);
            } catch (Exception e) {
                found = Collections.emptyList();
            }
            for (ResolveInfo info : found) {
                if (info.activityInfo == null) continue;
                String key = info.activityInfo.packageName + "/"
                        + info.activityInfo.name;
                if (info.activityInfo.packageName.equals(
                        getPackageName())) continue;
                if (seen.add(key) && result.size() < 80) {
                    result.add(info);
                }
            }
            if (!result.isEmpty()) break;
        }
        Collections.sort(result, (a, b) -> String.valueOf(
                a.loadLabel(pm)).compareToIgnoreCase(
                String.valueOf(b.loadLabel(pm))));
        return result;
    }

    /** Force a viewer / MIME type regardless of extension. */
    private void showOpenAs(final File file) {
        Ui.Sheet sheet = ui.floatingTools(this, "Open as",
                file.getName());
        ui.sheetRow(sheet, R.drawable.ic_edit, "Text",
                "Pakra editor", () -> openEditor(file));
        ui.sheetRow(sheet, R.drawable.ic_image, "Image",
                "Pakra image viewer", () -> openImageViewer(file));
        ui.sheetRow(sheet, R.drawable.ic_audio, "Audio",
                "Pakra media player", () -> openMedia(file));
        ui.sheetRow(sheet, R.drawable.ic_video, "Video",
                "Pakra media player", () -> openMedia(file));
        ui.sheetRow(sheet, R.drawable.ic_pdf, "PDF",
                "Pakra PDF viewer", () -> openPdf(file));
        ui.sheetRow(sheet, R.drawable.ic_archive, "Archive",
                "Browse / extract sheet", () -> showArchiveSheet(file));
        ui.sheetRow(sheet, R.drawable.ic_apk, "APK",
                "APK tools, Install on top", () -> showApkSheet(file));
        ui.sheetRow(sheet, R.drawable.ic_hex, "Binary",
                "Analyzer: headers, imports, strings",
                () -> openAnalyzer(file));
        ui.sheetRow(sheet, R.drawable.ic_apps, "Other app",
                "All installed apps, any type",
                () -> showOpenWith(file, false, "*/*"));
        ui.sheetRow(sheet, R.drawable.ic_hex, "Hex",
                "Raw bytes", () -> openHex(file));
        sheet.dialog.show();
    }

    // ---- drag and drop -----------------------------------------------------

    private void startDrag(View anchor, List<File> files) {
        if (files == null || files.isEmpty()) return;
        List<File> sources = new ArrayList<>(files);
        ClipData clip = null;
        Set<String> mimes = new LinkedHashSet<>();
        for (File f : sources) {
            if (f.isFile()) mimes.add(PakraProvider.mimeFor(f.getName()));
            ClipData.Item item = new ClipData.Item(PakraProvider.uriFor(f));
            if (clip == null) {
                clip = new ClipData("Pakra files",
                        mimes.isEmpty() ? new String[]{"text/uri-list"}
                                : mimes.toArray(new String[0]), item);
            } else {
                clip.addItem(item);
            }
        }
        if (clip == null) return;
        TextView shadow = ui.text(sources.size() == 1
                        ? sources.get(0).getName()
                        : sources.size() + " items",
                14, Color.WHITE, true);
        shadow.setSingleLine(true);
        shadow.setEllipsize(android.text.TextUtils.TruncateAt.END);
        shadow.setPadding(ui.dp(16), ui.dp(10), ui.dp(16), ui.dp(10));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(ui.accent);
        bg.setCornerRadius(ui.dp(14));
        shadow.setBackground(bg);
        int spec = View.MeasureSpec.makeMeasureSpec(ui.dp(260),
                View.MeasureSpec.AT_MOST);
        shadow.measure(spec, spec);
        shadow.layout(0, 0, shadow.getMeasuredWidth(),
                shadow.getMeasuredHeight());
        View host = anchor != null && anchor.isAttachedToWindow()
                ? anchor : rootView;
        if (host == null) return;
        boolean started = host.startDragAndDrop(clip,
                new View.DragShadowBuilder(shadow), sources,
                View.DRAG_FLAG_GLOBAL | View.DRAG_FLAG_GLOBAL_URI_READ);
        if (!started) toast("Drag could not start here");
    }

    private View.OnDragListener dropListener(
            final java.util.function.Supplier<File> destSupplier,
            final View highlight) {
        return new View.OnDragListener() {

            @Override
            public boolean onDrag(View v, DragEvent event) {
                switch (event.getAction()) {
                    case DragEvent.ACTION_DRAG_STARTED: {
                        ClipDescription desc = event.getClipDescription();
                        if (desc == null) return false;
                        return desc.hasMimeType(ClipDescription
                                        .MIMETYPE_TEXT_URILIST)
                                || desc.hasMimeType("*/*")
                                || event.getLocalState() != null
                                || desc.getMimeTypeCount() > 0;
                    }
                    case DragEvent.ACTION_DRAG_ENTERED:
                        if (!dragHighlightBg.containsKey(highlight)) {
                            dragHighlightBg.put(highlight,
                                    highlight.getBackground());
                        }
                        GradientDrawable hl = new GradientDrawable();
                        hl.setColor((ui.accent & 0x00FFFFFF) | 0x33000000);
                        hl.setStroke(ui.dp(2), ui.accent);
                        hl.setCornerRadius(ui.dp(10));
                        highlight.setBackground(hl);
                        return true;
                    case DragEvent.ACTION_DRAG_LOCATION: {
                        // Auto-scroll the file list near its edges.
                        View parent = v.getParent() instanceof View
                                ? (View) v.getParent() : null;
                        if (parent instanceof ListView) {
                            ListView list = (ListView) parent;
                            int[] loc = new int[2];
                            list.getLocationOnScreen(loc);
                            float y = event.getY() + v.getTop();
                            if (y < ui.dp(64)) {
                                list.smoothScrollBy(-ui.dp(48), 120);
                            } else if (y > list.getHeight() - ui.dp(64)) {
                                list.smoothScrollBy(ui.dp(48), 120);
                            }
                        }
                        return true;
                    }
                    case DragEvent.ACTION_DRAG_EXITED:
                        restoreDragHighlight(highlight);
                        return true;
                    case DragEvent.ACTION_DRAG_ENDED:
                        restoreAllDragHighlights();
                        return true;
                    case DragEvent.ACTION_DROP: {
                        restoreAllDragHighlights();
                        File dest = destSupplier.get();
                        if (dest == null || !dest.isDirectory()) {
                            toast("Drop target is not a folder");
                            return false;
                        }
                        Object local = event.getLocalState();
                        if (local instanceof List) {
                            @SuppressWarnings("unchecked")
                            List<File> sources = (List<File>) local;
                            showDropChoice(new ArrayList<>(sources), dest);
                            return true;
                        }
                        return importDroppedUris(event, dest);
                    }
                    default:
                        return false;
                }
            }
        };
    }

    private void restoreDragHighlight(View view) {
        if (dragHighlightBg.containsKey(view)) {
            view.setBackground(dragHighlightBg.remove(view));
        }
    }

    private void restoreAllDragHighlights() {
        for (java.util.Map.Entry<View,
                android.graphics.drawable.Drawable> entry
                : dragHighlightBg.entrySet()) {
            entry.getKey().setBackground(entry.getValue());
        }
        dragHighlightBg.clear();
    }

    private void showDropChoice(List<File> sources, final File dest) {
        List<File> valid = new ArrayList<>();
        for (File source : sources) {
            String src = source.getAbsolutePath();
            String dst = dest.getAbsolutePath();
            if (src.equals(dst)
                    || dst.startsWith(src + File.separator)) {
                continue;
            }
            valid.add(source);
        }
        if (valid.isEmpty()) {
            toast("Cannot drop a folder into itself");
            return;
        }
        final List<File> items = valid;
        Ui.Sheet sheet = ui.floatingTools(this,
                "Drop " + items.size() + " item(s)",
                "Into " + displayPath(dest)
                        + " - existing names are kept, renamed");
        ui.sheetRow(sheet, R.drawable.ic_move, "Move here", null,
                () -> copyMoveTo(items, dest, true));
        ui.sheetRow(sheet, R.drawable.ic_copy, "Copy here", null,
                () -> copyMoveTo(items, dest, false));
        ui.sheetRow(sheet, R.drawable.ic_close, "Cancel", null,
                () -> { });
        sheet.dialog.show();
    }

    /** Incoming drag from another app: copy URIs into dest. */
    private boolean importDroppedUris(DragEvent event, final File dest) {
        ClipData clip = event.getClipData();
        if (clip == null || clip.getItemCount() == 0) return false;
        final List<Uri> uris = new ArrayList<>();
        for (int i = 0; i < clip.getItemCount(); i++) {
            Uri uri = clip.getItemAt(i).getUri();
            if (uri != null) uris.add(uri);
        }
        if (uris.isEmpty()) return false;
        final DragAndDropPermissions permission =
                requestDragAndDropPermissions(event);
        runWithProgress("Importing dropped files...", () -> {
            int count = 0;
            try {
                for (Uri uri : uris) {
                    String name = droppedName(uri);
                    File out = ZipTools.uniqueFile(new File(dest, name));
                    try (InputStream in = getContentResolver()
                            .openInputStream(uri);
                         OutputStream os = new BufferedOutputStream(
                                 new FileOutputStream(out))) {
                        if (in == null) {
                            throw new IOException("Cannot read " + name);
                        }
                        byte[] buffer = new byte[64 * 1024];
                        int read;
                        while ((read = in.read(buffer)) > 0) {
                            os.write(buffer, 0, read);
                        }
                    }
                    count++;
                }
            } finally {
                if (permission != null) permission.release();
            }
            return "Imported " + count + " file(s) to " + dest.getName();
        });
        return true;
    }

    private String droppedName(Uri uri) {
        String name = null;
        try (Cursor cursor = getContentResolver().query(uri,
                new String[]{OpenableColumns.DISPLAY_NAME},
                null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int idx = cursor.getColumnIndex(
                        OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) name = cursor.getString(idx);
            }
        } catch (Exception ignored) {
        }
        if (name == null || name.isEmpty()) {
            name = uri.getLastPathSegment();
        }
        if (name == null || name.isEmpty()) name = "dropped-file";
        name = name.replace('/', '_').replace('\\', '_');
        return name;
    }

    private void copyToClipboard(String value) {
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("Pakra", value));
            toast("Copied");
        }
    }

    // ---- archives -----------------------------------------------------------------

    private void browseArchive(File file) {
        archiveFile = file;
        searchMode = false;
        selected.clear();
        loadArchive(active());
        updateHeader();
        updateBottomBar();
    }

    private void showArchiveSheet(final File file) {
        String kind = ArchiveTools.archiveKind(file);
        Ui.Sheet sheet = ui.bottomSheet(this, file.getName(),
                kind.toUpperCase(Locale.ROOT) + " archive  -  "
                        + FileOps.formatSize(file.length()));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here", null,
                () -> extractArchive(file, file.getParentFile()));
        if (ArchiveTools.canBrowse(file)) {
            ui.sheetRow(sheet, R.drawable.ic_folder_open, "Browse contents",
                    null, () -> browseArchive(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract to folder", null,
                () -> extractArchive(file, new File(file.getParentFile(),
                        FileOps.stem(file.getName()
                                .replaceAll("(?i)\\.tar$", "")))));
        ui.sheetRow(sheet, R.drawable.ic_test_archive, "Test archive", null,
                () -> testArchive(file));
        ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum", null,
                () -> showChecksum(file));
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with", null,
                () -> openFileExternal(file));
        sheet.dialog.show();
    }

    private void extractArchive(File file, File destDir) {
        runWithProgress("Extracting...", () -> {
            int count = ArchiveTools.extract(file, destDir);
            return "Extracted " + count + " file(s) to " + destDir.getName();
        });
    }

    private void testArchive(File file) {
        runWithProgress("Testing archive...", () -> {
            int count = ArchiveTools.testArchive(file);
            return "Archive OK: " + count + " entries verified";
        });
    }

    private void showCompressDialog() {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        List<File> sources = selected.isEmpty()
                ? Collections.singletonList(currentDir()) : selectedFiles();
        String base = sources.size() == 1
                ? FileOps.stem(sources.get(0).getName()) : "archive";
        String[] formats = {"zip", "tar.gz", "7z", "tar", "tar.xz",
                "tar.bz2"};
        String[] labels = {"ZIP", "TAR.GZ", "7Z", "TAR", "TAR.XZ",
                "TAR.BZ2"};
        LinearLayout content = dialogContent("Compress",
                sources.size() + " item(s) from "
                        + currentDir().getAbsolutePath());
        EditText nameInput = plainInput("Archive name", base);
        content.addView(nameInput);
        content.addView(ui.divider());
        final String[] chosen = {prefs.getString("archiveFormat", "zip")};
        LinearLayout formatRows = new LinearLayout(this);
        formatRows.setOrientation(LinearLayout.VERTICAL);
        content.addView(formatRows);
        Dialog dialog = ui.centerDialog(this, content);
        Runnable rebuildFormats = () -> {
            formatRows.removeAllViews();
            for (int i = 0; i < formats.length; i++) {
                final String format = formats[i];
                formatRows.addView(ui.flatRow(R.drawable.ic_archive,
                        labels[i], "." + format,
                        chosen[0].equals(format) ? "✓" : " ", ui.accent,
                        () -> {
                            chosen[0] = format;
                            // Rebuild check marks in place.
                            for (int j = 0; j < formatRows.getChildCount();
                                 j++) {
                                View row = formatRows.getChildAt(j);
                                if (row instanceof LinearLayout) {
                                    LinearLayout rowLayout =
                                            (LinearLayout) row;
                                    View last = rowLayout.getChildAt(
                                            rowLayout.getChildCount() - 1);
                                    if (last instanceof TextView) {
                                        ((TextView) last).setText(
                                                formats[j].equals(format)
                                                        ? "✓" : "");
                                    }
                                }
                            }
                        }));
            }
        };
        rebuildFormats.run();
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Compress"},
                new Runnable[]{null, () -> {
                    String name = nameInput.getText().toString().trim();
                    if (name.isEmpty()) name = base;
                    String format = chosen[0];
                    if (!name.toLowerCase(Locale.ROOT)
                            .endsWith("." + format)) {
                        name = FileOps.stem(name) + "." + format;
                    }
                    File dest = ZipTools.uniqueFile(
                            new File(currentDir(), name));
                    List<File> finalSources = new ArrayList<>(sources);
                    runWithProgress("Compressing...", () -> {
                        ArchiveTools.createArchive(finalSources, dest, format,
                                prefs.getInt("compressionLevel", 6));
                        selected.clear();
                        return "Created " + dest.getName() + " ("
                                + FileOps.formatSize(dest.length()) + ")";
                    });
                }});
        dialog.show();
    }

    // ---- APK tools ------------------------------------------------------------------

    private void showApkSheet(final File file) {
        boolean bundle = !extOf(file).equals("apk");
        Ui.Sheet sheet = ui.floatingTools(this, file.getName(),
                (bundle ? "App bundle" : "APK") + "  -  "
                        + FileOps.formatSize(file.length()));
        // Primary action first: Install (or merge for bundles).
        if (bundle) {
            ui.sheetRow(sheet, R.drawable.ic_archive,
                    "Merge splits and install",
                    "Combine bundle splits into one APK first",
                    () -> mergeSplitsAction(file));
            ui.sheetRow(sheet, R.drawable.ic_install, "Install splits",
                    "Install contained split APKs",
                    () -> installApk(file));
        } else {
            ui.sheetRow(sheet, R.drawable.ic_install, "Install", null,
                    () -> installApk(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_folder_open,
                "Browse contents", "Inject, replace or remove entries",
                () -> browseArchive(file));
        ui.sheetRow(sheet, R.drawable.ic_info, "APK info",
                "Package, version, SDK, permissions, signature",
                () -> showApkInfo(file));
        ui.sheetRow(sheet, R.drawable.ic_tools, "Mod Studio",
                "Mod menus, inject, patch, re-sign workflow",
                () -> openModStudio("home"));
        sheet.content.addView(ui.sectionHeader("INFO"));
        ui.sheetRow(sheet, R.drawable.ic_key, "Permissions risk",
                "Dangerous permissions explained",
                () -> showReport("Permissions risk - " + file.getName(),
                        () -> ApkParsers.permissionsRisk(file, this)));
        ui.sheetRow(sheet, R.drawable.ic_apps, "Components",
                "Activities, services, receivers, providers",
                () -> showReport("Components - " + file.getName(),
                        () -> ApkParsers.componentsReport(file, this)));
        ui.sheetRow(sheet, R.drawable.ic_sign, "Signature details",
                "Certificate, fingerprints, schemes",
                () -> showSignatureDetails(file));
        ui.sheetRow(sheet, R.drawable.ic_code, "Native libraries",
                "Bundled .so files by ABI",
                () -> showReport("Native libraries - " + file.getName(),
                        () -> ApkParsers.nativeLibs(file)));
        ui.sheetRow(sheet, R.drawable.ic_archive, "Zipalign check",
                "Alignment of stored entries",
                () -> showReport("Zipalign - " + file.getName(),
                        () -> ApkParsers.zipalignReport(file)));
        ui.sheetRow(sheet, R.drawable.ic_archive, "Bundle / splits",
                "Contained APKs and split inventory",
                () -> showReport("Bundle - " + file.getName(),
                        () -> ApkParsers.bundleReport(file)));

        sheet.content.addView(ui.sectionHeader("VIEW"));
        ui.sheetRow(sheet, R.drawable.ic_code, "Manifest XML",
                "Decoded AndroidManifest.xml",
                () -> showReport("Manifest - " + file.getName(),
                        () -> ApkParsers.manifestXml(file)));
        ui.sheetRow(sheet, R.drawable.ic_list, "resources.arsc strings",
                "All resource string pools",
                () -> showReport("ARSC strings - " + file.getName(),
                        () -> ApkParsers.arscStrings(file)));
        ui.sheetRow(sheet, R.drawable.ic_search,
                "Search resources by ID or text", null,
                () -> inputDialog("Search resources",
                        "Resource ID (0x7f...) or text to find",
                        "0x7f0a0001 or app name", "", "Search",
                        query -> showReport("Resource search - "
                                        + file.getName(),
                                () -> ApkAdvanced.arscSearchById(file,
                                        query))));
        ui.sheetRow(sheet, R.drawable.ic_code, "DEX report",
                "Classes, methods, strings per DEX",
                () -> showReport("DEX - " + file.getName(),
                        () -> ApkParsers.dexReport(file)));
        ui.sheetRow(sheet, R.drawable.ic_list, "Class list",
                "Pick a class: smali-like and pseudo-Java",
                () -> showDexClasses(file));
        ui.sheetRow(sheet, R.drawable.ic_grep, "Cross-references (xref)",
                "Where a class, method or string is used",
                () -> inputDialog("Cross-references", null,
                        "Class, method or string", "", "Search",
                        query -> showReport("Xref: " + query,
                                () -> ApkAdvanced.xref(file, query))));
        ui.sheetRow(sheet, R.drawable.ic_key, "Secret finder",
                "API keys, tokens and URLs in the APK",
                () -> showReport("Secrets - " + file.getName(),
                        () -> ApkAdvanced.secretFinder(file)));
        ui.sheetRow(sheet, R.drawable.ic_lock, "Anti-tamper scan",
                "Root, emulator and signature checks",
                () -> showReport("Anti-tamper - " + file.getName(),
                        () -> ApkAdvanced.antiTamperScan(file, this)));
        ui.sheetRow(sheet, R.drawable.ic_search, "Search DEX strings",
                null, () -> inputDialog("Search DEX", null,
                        "Text to find in DEX strings", "", "Search",
                        query -> showReport("DEX search: " + query,
                                () -> DexEditor.searchDex(
                                        readDexBytes(file), query))));

        sheet.content.addView(ui.sectionHeader("EDIT"));
        ui.sheetRow(sheet, R.drawable.ic_edit, "Replace manifest string",
                "Same or shorter text, writes a modified copy",
                () -> promptPoolReplace(file, "AndroidManifest.xml",
                        "manifest"));
        ui.sheetRow(sheet, R.drawable.ic_edit, "Replace arsc string",
                "Same or shorter text, writes a modified copy",
                () -> promptPoolReplace(file, "resources.arsc", "arsc"));
        ui.sheetRow(sheet, R.drawable.ic_edit, "Replace DEX string",
                "Exact same length only",
                () -> promptDexReplace(file));
        ui.sheetRow(sheet, R.drawable.ic_download,
                "Export translation CSV",
                "To Download/Pakra for editing",
                () -> exportTranslationCsv(file));
        ui.sheetRow(sheet, R.drawable.ic_folder_open,
                "Import translation CSV",
                "From Download/Pakra/translation.csv or pick a file",
                () -> importTranslationCsv(file));
        ui.sheetRow(sheet, R.drawable.ic_copy, "Clone attempt",
                "New package and label, then re-sign",
                () -> promptClone(file));
        ui.sheetRow(sheet, R.drawable.ic_analytics, "Shrinker report",
                "Largest entries and removal candidates",
                () -> showReport("Shrinker - " + file.getName(),
                        () -> ApkAdvanced.shrinkerReport(file)));
        ui.sheetRow(sheet, R.drawable.ic_compress, "Shrink copy",
                "Remove entries you name from the report",
                () -> promptShrinkCopy(file));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract resources",
                "Icons and res files to Download/Pakra",
                () -> extractResourcesAction(file));
        ui.sheetRow(sheet, R.drawable.ic_folder_open, "Extract project",
                "Unpack to an editable project folder",
                () -> extractProjectAction(file));
        ui.sheetRow(sheet, R.drawable.ic_archive, "Rebuild project",
                "Pack a project folder back into an APK",
                () -> promptRebuildProject(file));
        ui.sheetRow(sheet, R.drawable.ic_test_archive, "DEX repair report",
                "Header, checksum and signature state",
                () -> showReport("DEX repair - " + file.getName(),
                        () -> ApkAdvanced.dexRepairReport(
                                readDexBytes(file))));
        ui.sheetRow(sheet, R.drawable.ic_edit, "Repair DEX copy",
                "Fix DEX checksum and signature, modified copy",
                () -> repairDexAction(file));

        sheet.content.addView(ui.sectionHeader("COMPARE"));
        ui.sheetRow(sheet, R.drawable.ic_grep, "Compare with APK",
                "Pick a second APK", () -> pickFile(other ->
                        showReport("Compare APKs",
                                () -> ApkParsers.compareApks(file, other,
                                        this))));
        ui.sheetRow(sheet, R.drawable.ic_code, "Compare DEX",
                "Pick a second APK", () -> pickFile(other ->
                        showReport("Compare DEX",
                                () -> ApkAdvanced.dexCompare(file,
                                        other))));
        ui.sheetRow(sheet, R.drawable.ic_list, "Compare resources.arsc",
                "Pick a second APK", () -> pickFile(other ->
                        showReport("Compare ARSC",
                                () -> ApkAdvanced.arscCompare(file,
                                        other))));

        sheet.content.addView(ui.sectionHeader("PACKAGE"));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here", null,
                () -> extractArchive(file, file.getParentFile()));
        ui.sheetRow(sheet, R.drawable.ic_sign, "Re-sign APK",
                "V1/V2/V3 with your keystore or a generated one",
                () -> showSignSheet(file));
        ui.sheetRow(sheet, R.drawable.ic_copy, "Clone info",
                "Package identity and clone requirements",
                () -> showCloneInfo(file));
        ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum", null,
                () -> showChecksum(file));
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with", null,
                () -> openFileExternal(file));
        sheet.dialog.show();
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
            toast("Cannot start installer: " + e.getMessage());
        }
    }

    private void showApkInfo(File file) {
        io.execute(() -> {
            String message;
            try {
                int flags = PackageManager.GET_PERMISSIONS
                        | PackageManager.GET_ACTIVITIES
                        | PackageManager.GET_SERVICES
                        | PackageManager.GET_RECEIVERS
                        | PackageManager.GET_PROVIDERS;
                if (Build.VERSION.SDK_INT >= 28) {
                    flags |= PackageManager.GET_SIGNING_CERTIFICATES;
                } else {
                    flags |= PackageManager.GET_SIGNATURES;
                }
                PackageInfo info = getPackageManager()
                        .getPackageArchiveInfo(file.getAbsolutePath(), flags);
                if (info == null) {
                    message = "Not a valid APK, or Android cannot parse it.";
                } else {
                    StringBuilder sb = new StringBuilder();
                    sb.append("Package: ").append(info.packageName)
                            .append('\n');
                    long versionCode = Build.VERSION.SDK_INT >= 28
                            ? info.getLongVersionCode() : info.versionCode;
                    sb.append("Version: ").append(info.versionName)
                            .append(" (").append(versionCode).append(")\n");
                    if (info.applicationInfo != null) {
                        ApplicationInfo app = info.applicationInfo;
                        app.sourceDir = file.getAbsolutePath();
                        app.publicSourceDir = file.getAbsolutePath();
                        sb.append("Label: ")
                                .append(app.loadLabel(getPackageManager()))
                                .append('\n');
                        sb.append("Min SDK: ").append(app.minSdkVersion)
                                .append('\n');
                        sb.append("Target SDK: ")
                                .append(app.targetSdkVersion).append('\n');
                    }
                    sb.append("Size: ")
                            .append(FileOps.formatSize(file.length()))
                            .append('\n');
                    String[] perms = info.requestedPermissions;
                    sb.append("\nPermissions (")
                            .append(perms == null ? 0 : perms.length)
                            .append("):\n");
                    if (perms != null) {
                        for (String p : perms) {
                            sb.append("  ").append(p).append('\n');
                        }
                    }
                    appendComponents(sb, "Activities", info.activities);
                    appendComponents(sb, "Services", info.services);
                    appendComponents(sb, "Receivers", info.receivers);
                    if (info.providers != null) {
                        sb.append("\nProviders (")
                                .append(info.providers.length).append("):\n");
                        int shown = Math.min(info.providers.length, 20);
                        for (int i = 0; i < shown; i++) {
                            sb.append("  ").append(info.providers[i].name)
                                    .append('\n');
                        }
                    }
                    sb.append("\nSignature SHA-256:\n")
                            .append(signatureHash(info));
                    message = sb.toString();
                }
            } catch (Exception e) {
                message = "APK info failed: " + e.getMessage();
            }
            String finalMessage = message;
            uiHandler.post(() -> infoDialog(file.getName(), finalMessage));
        });
    }

    private void appendComponents(StringBuilder sb, String label,
                                  android.content.pm.ComponentInfo[] items) {
        sb.append('\n').append(label).append(" (")
                .append(items == null ? 0 : items.length).append("):\n");
        if (items != null) {
            int shown = Math.min(items.length, 30);
            for (int i = 0; i < shown; i++) {
                sb.append("  ").append(items[i].name).append('\n');
            }
            if (items.length > shown) {
                sb.append("  ... and ").append(items.length - shown)
                        .append(" more\n");
            }
        }
    }

    private String signatureHash(PackageInfo info) {
        try {
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
                signatures = info.signingInfo.getApkContentsSigners();
            } else {
                signatures = info.signatures;
            }
            if (signatures == null || signatures.length == 0) return "none";
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(signatures[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format(Locale.ROOT, "%02X", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "unavailable";
        }
    }

    // ---- archive entries / inject ------------------------------------------------------

    private void showEntrySheet(Item item) {
        ZipTools.EntryInfo entry = item.entry;
        String kind = ArchiveTools.archiveKind(archiveFile);
        boolean zipLike = kind.equals("zip") || kind.equals("apk");
        Ui.Sheet sheet = ui.bottomSheet(this, entry.name,
                entry.directory ? "Folder in archive"
                        : FileOps.formatSize(entry.size) + "  -  compressed "
                        + FileOps.formatSize(entry.compressedSize));
        if (!entry.directory) {
            ui.sheetRow(sheet, R.drawable.ic_extract, "Extract entry", null,
                    () -> {
                        File archive = archiveFile;
                        runWithProgress("Extracting entry...", () -> {
                            File out = ArchiveTools.extractEntry(archive,
                                    entry.name, currentDir());
                            return "Extracted " + out.getName();
                        });
                    });
            ui.sheetRow(sheet, R.drawable.ic_eye, "View as text", null,
                    () -> viewEntryText(entry));
            if (zipLike) {
                ui.sheetRow(sheet, R.drawable.ic_edit,
                        "Replace / inject file", null,
                        () -> startInject(entry.name));
            }
        }
        if (zipLike) {
            ui.sheetRow(sheet, R.drawable.ic_plus, "Add new entry", null,
                    () -> startInject(null));
            ui.sheetRowTinted(sheet, R.drawable.ic_trash, "Remove entry",
                    "Writes a modified copy", ui.danger,
                    () -> confirmRemoveEntry(entry));
        }
        ui.sheetRow(sheet, R.drawable.ic_properties, "Entry properties",
                null, () -> infoDialog(entry.name,
                        "Size: " + FileOps.formatSize(entry.size)
                                + "\nCompressed: "
                                + FileOps.formatSize(entry.compressedSize)
                                + "\nArchive: " + archiveFile.getName()));
        sheet.dialog.show();
    }

    private void viewEntryText(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        io.execute(() -> {
            String text;
            try {
                text = ArchiveTools.readEntryText(archive, entry.name,
                        200 * 1024);
            } catch (IOException e) {
                text = "Cannot read entry: " + e.getMessage();
            }
            String finalText = text;
            uiHandler.post(() -> infoDialog(entry.name, finalText));
        });
    }

    private void confirmRemoveEntry(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        confirmDialog("Remove entry?",
                entry.name + "\n\nA modified copy is written beside the "
                        + "original; the original stays untouched. Modified "
                        + "APKs can be re-signed from APK tools before install.",
                "Delete", () -> runWithProgress("Writing modified copy...",
                        () -> {
                            File out = ZipTools.rewrite(archive,
                                    Collections.singleton(entry.name),
                                    null, null);
                            return "Created " + out.getName();
                        }));
    }

    private void startInject(String entryName) {
        pendingInjectEntry = entryName;
        pendingInjectArchive = archiveFile;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_INJECT);
        } catch (Exception e) {
            toast("No file picker available");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VAULT_UNLOCK) {
            if (resultCode == RESULT_OK) {
                vaultUnlocked = true;
                showVaultScreen();
            } else {
                toast("Vault locked");
            }
            return;
        }
        if (resultCode != RESULT_OK || data == null
                || data.getData() == null) {
            return;
        }
        if (requestCode == REQ_SAF_TREE) {
            Uri treeUri = data.getData();
            SafStorage.takePersistable(this, data);
            String label = pendingSafLabel == null ? "Storage"
                    : pendingSafLabel;
            String rootId = SafStorage.rootDocumentId(treeUri.toString());
            String display = SafStorage.displayName(this,
                    treeUri.toString(), rootId);
            if (!display.isEmpty() && !"Folder".equals(label)) {
                label = label + " (" + display + ")";
            } else if ("Folder".equals(label)) {
                label = display.isEmpty() ? "Folder" : display;
            }
            SafStorage.save(this, label, treeUri.toString());
            toast("Storage added: " + label);
            showSafScreen(label, treeUri.toString(), rootId);
            return;
        }
        if (requestCode == REQ_DIFF_PICK) {
            Uri uri = data.getData();
            File first = pendingDiffFile;
            if (first == null) return;
            runWithProgress("Comparing...", () -> {
                File temp = copyUriToCache(uri, "diff_");
                String diff = PowerTools.diffFiles(first, temp);
                uiHandler.post(() -> infoDialog("Diff: " + first.getName()
                        + " vs " + queryDisplayName(uri), diff));
                return null;
            });
            return;
        }
        if (requestCode == REQ_KEYSTORE_PICK) {
            Uri uri = data.getData();
            File apk = pendingSignApk;
            if (apk == null) return;
            io.execute(() -> {
                try {
                    File ks = copyUriToCache(uri, "keystore_");
                    uiHandler.post(() -> promptSignPasswords(apk, ks));
                } catch (Exception e) {
                    uiHandler.post(() -> toast(
                            "Keystore read failed: " + e.getMessage()));
                }
            });
            return;
        }
        if (requestCode == REQ_PICK_FILE) {
            Uri uri = data.getData();
            java.util.function.Consumer<File> action = pendingFilePick;
            pendingFilePick = null;
            if (action == null) return;
            io.execute(() -> {
                try {
                    File picked = copyUriToCache(uri, "pick_");
                    uiHandler.post(() -> action.accept(picked));
                } catch (Exception e) {
                    uiHandler.post(() -> toast(
                            "Could not read picked file: "
                                    + e.getMessage()));
                }
            });
            return;
        }
        if (requestCode != REQ_INJECT || pendingInjectArchive == null) {
            return;
        }
        Uri uri = data.getData();
        File archive = pendingInjectArchive;
        String entryName = pendingInjectEntry;
        runWithProgress("Injecting...", () -> {
            String pickedName = queryDisplayName(uri);
            File temp = new File(getCacheDir(),
                    "inject_" + System.currentTimeMillis());
            try (InputStream in = new BufferedInputStream(
                    getContentResolver().openInputStream(uri));
                 OutputStream out = new BufferedOutputStream(
                         new FileOutputStream(temp))) {
                byte[] buffer = new byte[128 * 1024];
                int n;
                while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            }
            String targetEntry = entryName != null ? entryName : pickedName;
            File out = ZipTools.rewrite(archive, Collections.emptySet(),
                    targetEntry, temp);
            temp.delete();
            return "Injected " + targetEntry + " into " + out.getName()
                    + " (re-sign from APK tools before install)";
        });
    }

    private File copyUriToCache(Uri uri, String prefix) throws Exception {
        File temp = new File(getCacheDir(),
                prefix + System.currentTimeMillis() + "_"
                        + queryDisplayName(uri));
        try (InputStream in = new BufferedInputStream(
                getContentResolver().openInputStream(uri));
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(temp))) {
            if (in == null) throw new IllegalStateException("No stream");
            byte[] buffer = new byte[128 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        return temp;
    }

    private String queryDisplayName(Uri uri) {
        try (android.database.Cursor cursor = getContentResolver().query(
                uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int index = cursor.getColumnIndex(
                        android.provider.OpenableColumns.DISPLAY_NAME);
                if (index >= 0) return cursor.getString(index);
            }
        } catch (Exception ignored) {
        }
        return "injected_file";
    }

    // ---- background work with animated progress -----------------------------------------

    private interface Work {
        String run() throws Exception;
    }

    private void runWithProgress(String label, Work work) {
        LinearLayout content = dialogContent(label, null);
        ProgressBar bar = new ProgressBar(this);
        bar.setIndeterminate(true);
        bar.getIndeterminateDrawable().setColorFilter(ui.accent,
                android.graphics.PorterDuff.Mode.SRC_IN);
        LinearLayout barHolder = new LinearLayout(this);
        barHolder.setGravity(Gravity.CENTER);
        barHolder.setPadding(0, ui.dp(16), 0, ui.dp(16));
        barHolder.addView(bar, new LinearLayout.LayoutParams(
                ui.dp(48), ui.dp(48)));
        content.addView(barHolder);
        Dialog dialog = ui.centerDialog(this, content);
        dialog.setCancelable(false);
        dialog.show();
        ui.pulse(barHolder);
        io.execute(() -> {
            String result;
            try {
                result = work.run();
            } catch (Exception e) {
                result = "Failed: " + e.getMessage();
            }
            String finalResult = result;
            uiHandler.post(() -> {
                dialog.dismiss();
                if (finalResult != null) toast(finalResult);
                loadCurrent();
                if (dualPane) loadPane(paneB);
                updateBottomBar();
            });
        });
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    // ---- overlay screen framework -----------------------------------------------------

    private LinearLayout overlayScreen(String title, String subtitle) {
        screenToken++;
        overlayHolder.removeAllViews();
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(ui.bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(6), ui.dp(4), ui.dp(6));
        top.addView(iconButton(R.drawable.ic_back, "Back",
                this::overlayBack));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView titleView = ui.text(title, 18, ui.text, true);
        titleView.setSingleLine(true);
        titleView.setEllipsize(
                android.text.TextUtils.TruncateAt.MIDDLE);
        titles.addView(titleView);
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = ui.text(subtitle, 11, ui.muted, false);
            sub.setSingleLine(true);
            sub.setEllipsize(
                    android.text.TextUtils.TruncateAt.MIDDLE);
            titles.addView(sub);
        }
        top.addView(titles);
        screen.addView(top);
        screen.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, ui.dp(6), 0, ui.dp(24));
        scroll.addView(content);
        screen.addView(scroll);

        overlayHolder.addView(screen, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        boolean wasHidden = overlayHolder.getVisibility() != View.VISIBLE;
        overlayHolder.setVisibility(View.VISIBLE);
        fab.setVisibility(View.GONE);
        if (wasHidden && ui.animations) {
            overlayHolder.setTranslationX(ui.dp(80));
            overlayHolder.setAlpha(0f);
            overlayHolder.animate().translationX(0).alpha(1f)
                    .setDuration(340).start();
        } else {
            ui.fadeInScreen(screen);
        }
        return content;
    }

    private void overlayBack() {
        if (!overlayBackStack.isEmpty()) {
            Runnable previous = overlayBackStack.remove(
                    overlayBackStack.size() - 1);
            previous.run();
            return;
        }
        closeOverlay();
    }

    private void closeOverlay() {
        overlayBackStack.clear();
        if (ui.animations) {
            overlayHolder.animate().translationX(ui.dp(80)).alpha(0f)
                    .setDuration(260)
                    .withEndAction(() -> {
                        overlayHolder.setVisibility(View.GONE);
                        overlayHolder.setTranslationX(0);
                        overlayHolder.setAlpha(1f);
                        fab.setVisibility(View.VISIBLE);
                        ui.scalePop(fab);
                    }).start();
        } else {
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        loadCurrent();
    }

    private void pushOverlay(Runnable currentScreen) {
        overlayBackStack.add(currentScreen);
    }

    private TextView overlayNote(LinearLayout content, String message) {
        TextView note = ui.text(message, 13, ui.muted, false);
        note.setPadding(ui.dp(18), ui.dp(12), ui.dp(18), ui.dp(12));
        content.addView(note);
        return note;
    }

    private void stagger(LinearLayout content) {
        for (int i = 0; i < content.getChildCount(); i++) {
            ui.fadeSlideIn(content.getChildAt(i), Math.min(i, 8) * 15L);
        }
    }

    // ---- search screen (filter rows inside search, never home chips) -------------------

    private void showSearchScreen() {
        LinearLayout content = overlayScreen("Search",
                "In " + currentDir().getAbsolutePath());
        LinearLayout searchBox = new LinearLayout(this);
        searchBox.setOrientation(LinearLayout.VERTICAL);
        searchBox.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(4));
        EditText input = plainInput("Search files and folders", searchQuery);
        input.setTextSize(17);
        searchBox.addView(input);
        searchBox.addView(ui.divider());
        content.addView(searchBox);

        content.addView(ui.flatRow(R.drawable.ic_filter, "Type filter",
                "Applies to search results only", searchFilter, ui.accent,
                () -> {
                    Ui.Sheet sheet = ui.bottomSheet(this, "Type filter", null);
                    for (String filter : new String[]{"All types", "APK",
                            "Archive", "Audio", "Document", "Image",
                            "Video", "Code"}) {
                        sheet.content.addView(ui.flatRow(
                                R.drawable.ic_filter, filter, null,
                                searchFilter.equals(filter) ? "✓" : null,
                                ui.accent, () -> {
                                    sheet.dismiss();
                                    searchFilter = filter;
                                    showSearchScreen();
                                }));
                    }
                    sheet.dialog.show();
                }));
        content.addView(ui.flatRow(R.drawable.ic_grep, "Content search",
                "Grep inside text and code files",
                grepMode ? "On" : "Off", ui.accent, () -> {
                    grepMode = !grepMode;
                    showSearchScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_search, "Search now",
                "Recursive from current folder", null, ui.accent, () -> {
                    searchQuery = input.getText().toString().trim();
                    if (searchQuery.isEmpty()) {
                        toast("Type a search query");
                        return;
                    }
                    MiscAdvanced.saveSearchHistory(this, searchQuery);
                    archiveFile = null;
                    searchMode = true;
                    selected.clear();
                    closeOverlay();
                    loadCurrent();
                }));
        if (searchMode) {
            content.addView(ui.flatRow(R.drawable.ic_close,
                    "Clear search", null, null, ui.danger, () -> {
                        searchMode = false;
                        searchQuery = "";
                        closeOverlay();
                        loadCurrent();
                    }));
        }
        java.util.List<String> pastSearches =
                MiscAdvanced.searchHistory(this);
        if (!pastSearches.isEmpty()) {
            content.addView(ui.sectionHeader("RECENT SEARCHES"));
            for (String past : pastSearches) {
                final String query = past;
                content.addView(ui.flatRow(R.drawable.ic_history, query,
                        null, null, ui.accent, () -> {
                            searchQuery = query;
                            MiscAdvanced.saveSearchHistory(this, query);
                            archiveFile = null;
                            searchMode = true;
                            selected.clear();
                            closeOverlay();
                            loadCurrent();
                        }));
            }
            content.addView(ui.flatRow(R.drawable.ic_clean,
                    "Clear search history", null, null, ui.danger,
                    () -> {
                        MiscAdvanced.clearSearchHistory(this);
                        showSearchScreen();
                    }));
        }
        content.addView(ui.sectionHeader("QUICK SEARCHES"));
        for (String quick : new String[]{".apk", ".zip", ".py", ".jpg",
                ".mp4", ".pdf"}) {
            content.addView(ui.flatRow(R.drawable.ic_search, quick, null,
                    null, ui.accent, () -> {
                        searchQuery = quick;
                        archiveFile = null;
                        searchMode = true;
                        selected.clear();
                        closeOverlay();
                        loadCurrent();
                    }));
        }
        stagger(content);
        input.requestFocus();
    }

    // ---- tools suite ----------------------------------------------------------------------

    private void showToolsScreen() {
        LinearLayout content = overlayScreen("Tools",
                "Power tools for " + currentDir().getName());
        content.addView(ui.sectionHeader("STORAGE"));
        content.addView(ui.flatRow(R.drawable.ic_analytics,
                "Storage analyzer", "Top folders and category breakdown",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showStorageAnalyzer();
                }));
        content.addView(ui.flatRow(R.drawable.ic_duplicate,
                "Duplicate finder", "Same size and hash in this folder",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showDuplicateFinder();
                }));
        content.addView(ui.flatRow(R.drawable.ic_large, "Large files",
                "Biggest files under this folder", null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showLargeFiles();
                }));
        content.addView(ui.flatRow(R.drawable.ic_empty_folder,
                "Empty folders", "Find and clean empty folders", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showEmptyFolders();
                }));
        content.addView(ui.sectionHeader("FILES"));
        content.addView(ui.flatRow(R.drawable.ic_batch, "Batch rename",
                selected.isEmpty() ? "Rename files in this folder"
                        : "Rename " + selected.size() + " selected",
                null, ui.accent, this::showBatchRename));
        content.addView(ui.flatRow(R.drawable.ic_checksum, "Checksum tool",
                "Pick a file: MD5, SHA-1, SHA-256, SHA-512", null,
                ui.accent, () -> pickFile(this::showChecksum)));
        content.addView(ui.flatRow(R.drawable.ic_checksum,
                "SHA-256 speed test", "Pick a file to hash and time",
                null, ui.accent, () -> pickFile(file ->
                        showReport("SHA-256 speed - " + file.getName(),
                                () -> MiscAdvanced
                                        .sha256SpeedTest(file)))));
        content.addView(ui.flatRow(R.drawable.ic_compress,
                "Compress folder", "ZIP, TAR.GZ, 7Z, TAR.XZ, TAR.BZ2",
                null, ui.accent, this::showCompressDialog));
        content.addView(ui.sectionHeader("PLATFORM"));
        content.addView(ui.flatRow(R.drawable.ic_terminal, "Terminal",
                "Shell in this folder", null, ui.accent,
                () -> openTerminal(currentDir(), false, false)));
        content.addView(ui.flatRow(R.drawable.ic_root, "Root shell",
                "su shell (rooted phones)", null, ui.accent,
                () -> openTerminal(currentDir(), true, false)));
        content.addView(ui.flatRow(R.drawable.ic_list, "Logcat viewer",
                "Live Android logs with filter", null, ui.accent,
                () -> openTerminal(currentDir(), false, true)));
        content.addView(ui.flatRow(R.drawable.ic_lock, "Vault",
                "AES-256-GCM encrypt and decrypt files", null, ui.accent,
                this::showVaultScreen));
        content.addView(ui.flatRow(R.drawable.ic_server, "Servers",
                "FTP server and Wi-Fi transfer", null, ui.accent,
                this::showServersScreen));
        content.addView(ui.flatRow(R.drawable.ic_download,
                "Download manager", "Download from URL to this folder",
                null, ui.accent, this::promptDownload));
        content.addView(ui.flatRow(R.drawable.ic_cloud, "Network storage",
                "FTP, SFTP and WebDAV clients", null, ui.accent,
                this::showAddStorage));
        content.addView(ui.flatRow(R.drawable.ic_sd, "External and SAF",
                "SD, USB, Android/data, obb", null, ui.accent,
                this::showExternalStorage));
        content.addView(ui.flatRow(R.drawable.ic_root, "Root storage",
                "Browse / with real su", null, ui.accent,
                this::showRootScreen));
        content.addView(ui.flatRow(R.drawable.ic_info, "Crash report",
                CrashReport.read(this) == null
                        ? "No crash saved - tap after a crash to copy it"
                        : "Saved crash found - tap to copy exact error",
                null, ui.accent, this::showCrashReport));
        content.addView(ui.flatRow(R.drawable.ic_phone, "Device info",
                "Storage, battery, RAM, Android, CPU", null, ui.accent,
                this::showDeviceInfoScreen));
        content.addView(ui.sectionHeader("EDITORS AND VIEWERS"));
        content.addView(ui.flatRow(R.drawable.ic_code, "Code editor",
                "Pick a file to edit with syntax highlighting", null,
                ui.accent, () -> pickFile(this::openEditor)));
        content.addView(ui.flatRow(R.drawable.ic_pdf, "PDF viewer",
                "Pick a PDF file", null, ui.accent,
                () -> pickFile(this::openPdf)));
        content.addView(ui.flatRow(R.drawable.ic_storage, "SQLite viewer",
                "Pick a .db or .sqlite file", null, ui.accent,
                () -> pickFile(this::openSqlite)));
        content.addView(ui.flatRow(R.drawable.ic_hex, "Binary analyzer",
                "Pick EXE, DLL or SO to analyze", null, ui.accent,
                () -> pickFile(this::openAnalyzer)));
        content.addView(ui.flatRow(R.drawable.ic_apk, "APK tools",
                "Pick an APK or bundle", null, ui.accent,
                () -> pickFile(this::showApkSheet)));
        content.addView(ui.flatRow(R.drawable.ic_play, "Media player",
                "Pick audio or video", null, ui.accent,
                () -> pickFile(this::openMedia)));
        content.addView(ui.flatRow(R.drawable.ic_pdf, "Office / EPUB",
                "Pick DOCX, XLSX, PPTX or EPUB", null, ui.accent,
                () -> pickFile(this::openOffice)));
        content.addView(ui.flatRow(R.drawable.ic_image, "SVG viewer",
                "Pick an SVG file", null, ui.accent,
                () -> pickFile(this::openSvg)));
        if (!prefs.getBoolean("hideTools", false)) {
            content.addView(ui.sectionHeader("EXTRA TOOLBOX"));
            String[][] extraTools = {
                    {"hash", "Hash calculator",
                            "MD5, SHA-1, SHA-256, SHA-512"},
                    {"encode", "Encode and decode",
                            "Base64, hex and URL"},
                    {"qr", "QR code generator", "Text to QR image"},
                    {"password", "Password generator",
                            "Secure random passwords and UUIDs"},
                    {"regex", "Regex tester",
                            "Pattern matching with groups"},
                    {"timestamp", "Timestamp converter",
                            "Unix time and date, both ways"},
                    {"color", "Color converter", "HEX, RGB, HSL and HSV"},
                    {"textstats", "Text statistics",
                            "Counts and most common words"},
                    {"markdown", "Markdown preview",
                            "Live basic rendering"},
                    {"font", "Font preview", "Preview a TTF or OTF file"},
                    {"audio", "Audio info and player",
                            "Metadata and playback"},
                    {"video", "Video info", "Metadata and thumbnail frame"},
            };
            int[] extraIcons = {R.drawable.ic_checksum, R.drawable.ic_code,
                    R.drawable.ic_grid, R.drawable.ic_key,
                    R.drawable.ic_grep, R.drawable.ic_history,
                    R.drawable.ic_theme, R.drawable.ic_list,
                    R.drawable.ic_edit, R.drawable.ic_font_size,
                    R.drawable.ic_audio, R.drawable.ic_video};
            for (int i = 0; i < extraTools.length; i++) {
                final String mode = extraTools[i][0];
                content.addView(ui.flatRow(extraIcons[i],
                        extraTools[i][1], extraTools[i][2], null,
                        ui.accent, () -> openExtraTool(mode)));
            }
        }
        content.addView(ui.sectionHeader("MORE TOOLS"));
        content.addView(ui.flatRow(R.drawable.ic_copy, "Transfer queue",
                TransferQueue.activeJobs().size()
                        + " active, background copy and move",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showTransferQueueScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_code, "Script engine",
                "JavaScript with a file API, sample included", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showScriptScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_search, "LAN discovery",
                "Find devices and open ports on your Wi-Fi", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showLanScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_cloud, "Cloud guide",
                "Nextcloud, WebDAV and cloud storage options", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showCloudScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_cloud,
                "Nextcloud connect", "Connect through WebDAV", null,
                ui.accent, this::promptNextcloud));
        content.addView(ui.flatRow(R.drawable.ic_star, "Plugins",
                PluginApi.discover(this).size() + " plugin(s) installed",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showPluginsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_refresh, "Check updates",
                "Latest Pakra release, download and install", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showUpdaterScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_save, "Export settings",
                "Save Pakra settings to Download/Pakra", null,
                ui.accent, this::exportSettingsAction));
        content.addView(ui.flatRow(R.drawable.ic_folder_open,
                "Import settings", "Pick a pakra-settings.json file",
                null, ui.accent, this::importSettingsAction));
        content.addView(ui.flatRow(R.drawable.ic_edit, "Translator",
                "Offline dictionary translation", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showTranslatorScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_archive,
                "Archive support", "Formats Pakra can open and create",
                null, ui.accent, () -> showReportText("Archive support",
                        MiscAdvanced.archiveSupportNote())));
        content.addView(ui.flatRow(R.drawable.ic_server, "SMB client",
                "Windows and Samba shares (SMB2/SMB3)", null,
                ui.accent, this::promptSmb));
        content.addView(ui.flatRow(R.drawable.ic_root, "Shizuku",
                "Status, permission, Android/data, shell", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showShizukuScreen();
                }));
        content.addView(ui.sectionHeader("LIBRARY"));
        content.addView(ui.flatRow(R.drawable.ic_trash_bin, "Trash",
                FileOps.trashItems().size() + " items, restore or empty",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showTrashScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_bookmarks, "Bookmarks",
                FileOps.bookmarks(this).size() + " saved", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showBookmarksScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_recent, "Recent files",
                null, null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showRecentScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_history, "History", null,
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showHistoryScreen();
                }));
        content.addView(ui.sectionHeader("MOD STUDIO"));
        content.addView(ui.flatRow(R.drawable.ic_tools, "Mod Studio",
                "Mod menus, inject, patch, re-sign workflow", null,
                ui.accent, () -> openModStudio("home")));
        content.addView(ui.flatRow(R.drawable.ic_code,
                "Mod menu template", "Ready mod menu template", null,
                ui.accent, () -> openModStudio("template")));
        content.addView(ui.flatRow(R.drawable.ic_list,
                "Modding workflow", "Step-by-step modding workflow",
                null, ui.accent, () -> openModStudio("workflow")));
        content.addView(ui.flatRow(R.drawable.ic_search,
                "Packer and VirusTotal",
                "Pick a binary: packer, VirusTotal, disassembly", null,
                ui.accent, () -> pickFile(this::showBinaryAdvanced)));
        content.addView(ui.flatRow(R.drawable.ic_search,
                "Search history", "Past searches", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showSearchHistoryScreen();
                }));
        content.addView(ui.sectionHeader("ANDROID"));
        content.addView(ui.flatRow(R.drawable.ic_apps, "App manager",
                "Installed apps, extract APK, uninstall", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showAppManagerScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_dual,
                dualPane ? "Dual pane: on" : "Dual pane: off",
                "Two folders side by side", null, ui.accent,
                () -> setDualPane(!dualPane)));
        stagger(content);
    }

    private void scanFiles(File root, List<File> out, int depth, int cap) {
        if (depth > 12 || out.size() >= cap) return;
        File[] files = root.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (out.size() >= cap) return;
            if (f.isDirectory()) {
                if (!f.getName().startsWith(".")) {
                    scanFiles(f, out, depth + 1, cap);
                }
            } else {
                out.add(f);
            }
        }
    }

    private void showStorageAnalyzer() {
        LinearLayout content = overlayScreen("Storage analyzer",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Analyzing...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 60000);
            Map<String, Long> byCategory = new LinkedHashMap<>();
            Map<String, Long> byFolder = new HashMap<>();
            long total = 0;
            for (File f : files) {
                long size = f.length();
                total += size;
                byCategory.merge(category(f.getName()), size, Long::sum);
                File parent = f.getParentFile();
                // Key by full path: same-named folders in different
                // places must not merge into one wrong total.
                String folder = parent == null ? "/"
                        : parent.getAbsolutePath();
                byFolder.merge(folder, size, Long::sum);
            }
            List<Map.Entry<String, Long>> categories =
                    new ArrayList<>(byCategory.entrySet());
            categories.sort((a, b) -> Long.compare(b.getValue(),
                    a.getValue()));
            List<Map.Entry<String, Long>> folders =
                    new ArrayList<>(byFolder.entrySet());
            folders.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
            long finalTotal = total;
            int fileCount = files.size();
            uiHandler.post(() -> {
                content.removeView(note);
                overlayNote(content, fileCount + " files  -  "
                        + FileOps.formatSize(finalTotal) + " total");
                content.addView(ui.sectionHeader("BY CATEGORY"));
                int[] colors = {ui.accent, 0xFFF2A93B, 0xFF4A90D9,
                        0xFF9B59B6, 0xFF2E9E5B, 0xFF8A736A};
                int colorIndex = 0;
                for (Map.Entry<String, Long> entry : categories) {
                    float fraction = finalTotal > 0
                            ? (float) entry.getValue() / finalTotal : 0f;
                    LinearLayout block = new LinearLayout(this);
                    block.setOrientation(LinearLayout.VERTICAL);
                    block.setPadding(ui.dp(18), ui.dp(8), ui.dp(18),
                            ui.dp(8));
                    LinearLayout labelRow = new LinearLayout(this);
                    labelRow.setOrientation(LinearLayout.HORIZONTAL);
                    TextView label = ui.text(entry.getKey(), 14, ui.text,
                            false);
                    label.setLayoutParams(new LinearLayout.LayoutParams(
                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                    labelRow.addView(label);
                    labelRow.addView(ui.text(
                            FileOps.formatSize(entry.getValue()) + "  -  "
                                    + Math.round(fraction * 100) + "%",
                            12, ui.muted, false));
                    block.addView(labelRow);
                    LinearLayout barHolder = new LinearLayout(this);
                    barHolder.setOrientation(LinearLayout.VERTICAL);
                    barHolder.setPadding(0, ui.dp(6), 0, 0);
                    barHolder.addView(ui.animatedBar(fraction,
                            colors[colorIndex++ % colors.length], 8));
                    block.addView(barHolder);
                    content.addView(block);
                }
                content.addView(ui.sectionHeader("TOP FOLDERS"));
                int shown = Math.min(folders.size(), 20);
                for (int i = 0; i < shown; i++) {
                    Map.Entry<String, Long> entry = folders.get(i);
                    final File folder = new File(entry.getKey());
                    String folderName = folder.getName().isEmpty()
                            ? entry.getKey() : folder.getName();
                    content.addView(ui.flatRow(R.drawable.ic_folder,
                            folderName, entry.getKey(),
                            FileOps.formatSize(entry.getValue()),
                            0xFFF2A93B, () -> goTo(folder)));
                }
                stagger(content);
            });
        });
    }

    private void showDuplicateFinder() {
        LinearLayout content = overlayScreen("Duplicate finder",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content,
                "Scanning by size, then MD5 hash...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 30000);
            Map<Long, List<File>> bySize = new HashMap<>();
            for (File f : files) {
                if (f.length() > 0) {
                    bySize.computeIfAbsent(f.length(),
                            k -> new ArrayList<>()).add(f);
                }
            }
            Map<String, List<File>> byHash = new LinkedHashMap<>();
            for (List<File> group : bySize.values()) {
                if (group.size() < 2) continue;
                for (File f : group) {
                    try {
                        String hash = FileOps.checksum(f, "MD5");
                        byHash.computeIfAbsent(hash,
                                k -> new ArrayList<>()).add(f);
                    } catch (Exception ignored) {
                    }
                }
            }
            List<List<File>> duplicates = new ArrayList<>();
            long wasted = 0;
            for (List<File> group : byHash.values()) {
                if (group.size() > 1) {
                    duplicates.add(group);
                    wasted += group.get(0).length() * (group.size() - 1);
                }
            }
            long finalWasted = wasted;
            uiHandler.post(() -> {
                content.removeView(note);
                if (duplicates.isEmpty()) {
                    overlayNote(content, "No duplicates found. Clean.");
                    return;
                }
                overlayNote(content, duplicates.size()
                        + " duplicate groups  -  "
                        + FileOps.formatSize(finalWasted) + " wasted. "
                        + "Tap a copy to move it to trash.");
                for (List<File> group : duplicates) {
                    content.addView(ui.sectionHeader(
                            group.get(0).getName() + "  -  "
                                    + FileOps.formatSize(
                                            group.get(0).length())
                                    + " x " + group.size()));
                    for (int i = 0; i < group.size(); i++) {
                        final File f = group.get(i);
                        final boolean keep = i == 0;
                        content.addView(ui.flatRow(
                                keep ? R.drawable.ic_check
                                        : R.drawable.ic_duplicate,
                                f.getName(),
                                f.getParentFile() == null ? ""
                                        : f.getParentFile()
                                                .getAbsolutePath(),
                                keep ? "keep" : "trash", ui.accent,
                                () -> {
                                    if (keep) {
                                        toast("This is the kept copy");
                                        return;
                                    }
                                    confirmTrash(
                                            Collections.singletonList(f));
                                }));
                    }
                }
                stagger(content);
            });
        });
    }

    private void showLargeFiles() {
        LinearLayout content = overlayScreen("Large files",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Scanning...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 60000);
            files.sort((a, b) -> Long.compare(b.length(), a.length()));
            List<File> top = files.subList(0, Math.min(100, files.size()));
            uiHandler.post(() -> {
                content.removeView(note);
                if (top.isEmpty()) {
                    overlayNote(content, "No files found.");
                    return;
                }
                for (File f : top) {
                    content.addView(ui.flatRow(R.drawable.ic_large,
                            f.getName(),
                            f.getParentFile() == null ? ""
                                    : f.getParentFile().getAbsolutePath(),
                            FileOps.formatSize(f.length()), ui.accent,
                            () -> {
                                closeOverlay();
                                goTo(f.getParentFile());
                                showFileContextSheet(f);
                            }));
                }
                stagger(content);
            });
        });
    }

    private void showEmptyFolders() {
        LinearLayout content = overlayScreen("Empty folders",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Scanning...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> empty = new ArrayList<>();
            findEmptyFolders(root, empty, 0);
            uiHandler.post(() -> {
                content.removeView(note);
                if (empty.isEmpty()) {
                    overlayNote(content, "No empty folders. Clean.");
                    return;
                }
                overlayNote(content, empty.size() + " empty folders");
                content.addView(ui.flatRow(R.drawable.ic_clean,
                        "Delete all empty folders",
                        "Moves them to trash", null, ui.danger,
                        () -> confirmTrash(new ArrayList<>(empty))));
                for (File f : empty) {
                    content.addView(ui.flatRow(
                            R.drawable.ic_empty_folder, f.getName(),
                            f.getAbsolutePath(), null, 0xFFF2A93B,
                            () -> confirmTrash(
                                    Collections.singletonList(f))));
                }
                stagger(content);
            });
        });
    }

    private void findEmptyFolders(File dir, List<File> out, int depth) {
        if (depth > 12 || out.size() >= 500) return;
        File[] children = dir.listFiles();
        if (children == null) return;
        if (children.length == 0 && depth > 0) {
            out.add(dir);
            return;
        }
        for (File child : children) {
            if (child.isDirectory()
                    && !child.getName().startsWith(".")) {
                findEmptyFolders(child, out, depth + 1);
            }
        }
    }

    private void showBatchRename() {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        List<File> targets = selected.isEmpty()
                ? filesInCurrentDir() : selectedFiles();
        if (targets.isEmpty()) {
            toast("No files to rename");
            return;
        }
        LinearLayout content = dialogContent("Batch rename",
                targets.size() + " file(s). Empty fields are skipped.");
        EditText prefix = plainInput("Prefix", "");
        EditText suffix = plainInput("Suffix (before extension)", "");
        EditText find = plainInput("Find in name", "");
        EditText replace = plainInput("Replace with", "");
        EditText numbering = plainInput(
                "Numbering start (blank = off), e.g. 1", "");
        EditText template = plainInput(
                "Template (optional): {name} {n} {n:03} {date} {ext}",
                "");
        content.addView(template);
        for (String past : MiscAdvanced.renameHistory(this)) {
            final String pastTemplate = past;
            content.addView(ui.flatRow(R.drawable.ic_history,
                    pastTemplate, "Tap to reuse this template", null,
                    ui.accent, () -> template.setText(pastTemplate)));
        }
        content.addView(prefix);
        content.addView(suffix);
        content.addView(find);
        content.addView(replace);
        content.addView(numbering);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Rename"},
                new Runnable[]{null, () -> {
                    String prefixText = prefix.getText().toString();
                    String suffixText = suffix.getText().toString();
                    String findText = find.getText().toString();
                    String replaceText = replace.getText().toString();
                    String numberingText = numbering.getText().toString()
                            .trim();
                    String templateText = template.getText().toString()
                            .trim();
                    if (!templateText.isEmpty()) {
                        MiscAdvanced.saveRenameHistory(this, templateText);
                    }
                    runWithProgress("Renaming...", () -> {
                        int number = numberingText.isEmpty() ? -1
                                : Integer.parseInt(numberingText);
                        int renamed = 0;
                        List<File> sorted = new ArrayList<>(targets);
                        sorted.sort(Comparator.comparing(
                                f -> f.getName().toLowerCase(Locale.ROOT)));
                        int templateIndex = 1;
                        for (File f : sorted) {
                            if (!f.isFile()) continue;
                            String name = f.getName();
                            if (!templateText.isEmpty()) {
                                String templated = MiscAdvanced
                                        .applyTemplate(templateText, name,
                                                templateIndex++,
                                                f.lastModified());
                                templated = templated.replace("/", "_")
                                        .trim();
                                if (!templated.isEmpty()
                                        && !templated.equals(name)) {
                                    File dest = ZipTools.uniqueFile(
                                            new File(f.getParentFile(),
                                                    templated));
                                    if (f.renameTo(dest)) renamed++;
                                }
                                continue;
                            }
                            String stem = FileOps.stem(name);
                            String ext = name.length() > stem.length()
                                    ? name.substring(stem.length()) : "";
                            String next = stem;
                            if (!findText.isEmpty()) {
                                next = next.replace(findText, replaceText);
                            }
                            next = prefixText + next + suffixText;
                            if (number >= 0) {
                                next = next + " " + number;
                                number++;
                            }
                            String finalName = next + ext;
                            if (!finalName.equals(name)) {
                                File dest = ZipTools.uniqueFile(
                                        new File(f.getParentFile(),
                                                finalName));
                                if (f.renameTo(dest)) renamed++;
                            }
                        }
                        selected.clear();
                        return "Renamed " + renamed + " file(s)";
                    });
                }});
        dialog.show();
    }

    private List<File> filesInCurrentDir() {
        List<File> files = new ArrayList<>();
        File[] children = currentDir().listFiles();
        if (children != null) {
            for (File f : children) {
                if (f.isFile()) files.add(f);
            }
        }
        return files;
    }

    // ---- trash / bookmarks / recent / history -----------------------------------------

    private void showTrashScreen() {
        LinearLayout content = overlayScreen("Trash",
                "Restore or permanently delete");
        List<File> items = FileOps.trashItems();
        if (items.isEmpty()) {
            overlayNote(content, "Trash is empty.");
            return;
        }
        long total = 0;
        for (File f : items) total += FileOps.sizeRecursive(f);
        overlayNote(content, items.size() + " items  -  "
                + FileOps.formatSize(total));
        content.addView(ui.flatRow(R.drawable.ic_clean, "Empty trash",
                "Permanently delete everything", null, ui.danger,
                () -> confirmDialog("Empty trash?",
                        "All " + items.size()
                                + " item(s) will be permanently deleted.",
                        "Delete forever",
                        () -> runWithProgress("Emptying trash...", () -> {
                            FileOps.emptyTrash();
                            uiHandler.post(this::showTrashScreen);
                            return "Trash emptied";
                        }))));
        for (File f : items) {
            String original = FileOps.trashOriginalPath(f);
            String display = new File(original).getName();
            content.addView(ui.flatRow(
                    f.isDirectory() ? R.drawable.ic_folder
                            : R.drawable.ic_file,
                    display, "From " + original,
                    FileOps.formatSize(FileOps.sizeRecursive(f)),
                    ui.accent, () -> {
                        Ui.Sheet sheet = ui.bottomSheet(this, display,
                                original);
                        ui.sheetRow(sheet, R.drawable.ic_trash_restore,
                                "Restore", null,
                                () -> runWithProgress("Restoring...",
                                        () -> {
                                            File restored =
                                                    FileOps.restoreFromTrash(f);
                                            uiHandler.post(
                                                    this::showTrashScreen);
                                            return "Restored to "
                                                    + restored.getAbsolutePath();
                                        }));
                        ui.sheetRowTinted(sheet, R.drawable.ic_trash,
                                "Delete forever", null, ui.danger,
                                () -> confirmDialog("Delete forever?",
                                        display, "Delete forever",
                                        () -> runWithProgress("Deleting...",
                                                () -> {
                                                    FileOps.deleteRecursive(f);
                                                    new File(FileOps.trashDir(),
                                                            f.getName()
                                                                    + ".pakrameta")
                                                            .delete();
                                                    uiHandler.post(
                                                            this::showTrashScreen);
                                                    return "Deleted forever";
                                                })));
                        sheet.dialog.show();
                    }));
        }
        stagger(content);
    }

    private void showPathListScreen(String title, List<String> paths,
                                    boolean bookmarks) {
        LinearLayout content = overlayScreen(title, paths.size() + " items");
        if (paths.isEmpty()) {
            overlayNote(content, "Nothing here yet.");
            return;
        }
        for (String path : paths) {
            File f = new File(path);
            content.addView(ui.flatRow(
                    f.isDirectory() ? R.drawable.ic_folder
                            : R.drawable.ic_file,
                    f.getName().isEmpty() ? path : f.getName(), path,
                    f.exists() ? null : "missing", ui.accent, () -> {
                        if (!f.exists()) {
                            toast("No longer exists: " + path);
                            return;
                        }
                        closeOverlay();
                        if (f.isDirectory()) goTo(f);
                        else {
                            goTo(f.getParentFile());
                            showFileContextSheet(f);
                        }
                    }));
            if (bookmarks) {
                content.addView(ui.flatRow(R.drawable.ic_close,
                        "Remove bookmark", path, null, ui.danger, () -> {
                            FileOps.removeBookmark(this, path);
                            showBookmarksScreen();
                        }));
            }
        }
        stagger(content);
    }

    private void showBookmarksScreen() {
        showPathListScreen("Bookmarks", FileOps.bookmarks(this), true);
    }

    private void showRecentScreen() {
        LinearLayout content = overlayScreen("Recent files", null);
        List<String> recent = FileOps.recent(this);
        if (!recent.isEmpty()) {
            content.addView(ui.flatRow(R.drawable.ic_clean,
                    "Clear recent and history", null, null, ui.danger,
                    () -> {
                        FileOps.clearRecent(this);
                        showRecentScreen();
                    }));
        }
        // Reuse the list rendering below the clear row.
        if (recent.isEmpty()) {
            overlayNote(content, "No recent files yet. Open a file first.");
            return;
        }
        for (String path : recent) {
            File f = new File(path);
            content.addView(ui.flatRow(R.drawable.ic_recent_file,
                    f.getName(), path, f.exists() ? null : "missing",
                    ui.accent, () -> {
                        if (!f.exists()) {
                            toast("No longer exists: " + path);
                            return;
                        }
                        closeOverlay();
                        openItem(new Item(f));
                    }));
        }
        stagger(content);
    }

    private void showHistoryScreen() {
        showPathListScreen("History", FileOps.history(this), false);
    }

    // ---- app manager ----------------------------------------------------------------------

    private void showAppManagerScreen() {
        LinearLayout content = overlayScreen("App manager",
                "Installed applications");
        TextView note = overlayNote(content, "Loading apps...");
        ui.pulse(note);
        io.execute(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            apps.sort(Comparator.comparing(
                    a -> a.loadLabel(pm).toString().toLowerCase(Locale.ROOT)));
            uiHandler.post(() -> {
                content.removeView(note);
                overlayNote(content, apps.size() + " installed apps");
                for (ApplicationInfo app : apps) {
                    String label = app.loadLabel(pm).toString();
                    boolean system = (app.flags
                            & ApplicationInfo.FLAG_SYSTEM) != 0;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(ui.dp(18), ui.dp(9), ui.dp(18), ui.dp(9));
                    row.setBackground(ui.ripple());
                    row.setClickable(true);
                    ImageView icon = new ImageView(this);
                    Drawable drawable = app.loadIcon(pm);
                    icon.setImageDrawable(drawable);
                    icon.setLayoutParams(new LinearLayout.LayoutParams(
                            ui.dp(42), ui.dp(42)));
                    row.addView(icon);
                    LinearLayout texts = new LinearLayout(this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(ui.dp(14), 0, 0, 0);
                    texts.setLayoutParams(new LinearLayout.LayoutParams(
                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                    TextView name = ui.text(label, 15, ui.text, false);
                    name.setSingleLine(true);
                    name.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(name);
                    TextView sub = ui.text(app.packageName
                            + (system ? "  -  system" : ""), 12, ui.muted,
                            false);
                    sub.setSingleLine(true);
                    sub.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(sub);
                    row.addView(texts);
                    row.setOnClickListener(v -> showAppSheet(app, label));
                    ui.pressable(row);
                    content.addView(row);
                }
                stagger(content);
            });
        });
    }

    private void showAppSheet(ApplicationInfo app, String label) {
        Ui.Sheet sheet = ui.bottomSheet(this, label, app.packageName);
        ui.sheetRow(sheet, R.drawable.ic_extract_apk, "Extract APK",
                "Copy to Download/Pakra", () -> {
                    File source = new File(app.sourceDir);
                    File destDir = new File(
                            Environment.getExternalStorageDirectory(),
                            "Download/Pakra");
                    runWithProgress("Extracting APK...", () -> {
                        destDir.mkdirs();
                        File dest = ZipTools.uniqueFile(new File(destDir,
                                label.replaceAll("[^A-Za-z0-9._-]", "_")
                                        + ".apk"));
                        FileOps.copyRecursive(source, dest);
                        return "Extracted to " + dest.getAbsolutePath();
                    });
                });
        ui.sheetRow(sheet, R.drawable.ic_download, "Backup app",
                "APK plus split APKs to Download/Pakra/Backup",
                () -> backupApp(app, label));
        ui.sheetRow(sheet, R.drawable.ic_sign, "Signature details",
                "Certificate and fingerprints",
                () -> showSignatureDetails(new File(app.sourceDir)));
        ui.sheetRow(sheet, R.drawable.ic_info, "App info",
                "System settings page", () -> {
                    try {
                        Intent intent = new Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + app.packageName));
                        startActivity(intent);
                    } catch (Exception e) {
                        toast("Cannot open app info");
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open app", null,
                () -> {
                    Intent intent = getPackageManager()
                            .getLaunchIntentForPackage(app.packageName);
                    if (intent != null) startActivity(intent);
                    else toast("This app has no launcher screen");
                });
        ui.sheetRowTinted(sheet, R.drawable.ic_uninstall, "Uninstall",
                null, ui.danger, () -> {
                    try {
                        Intent intent = new Intent(Intent.ACTION_DELETE,
                                Uri.parse("package:" + app.packageName));
                        startActivity(intent);
                    } catch (Exception e) {
                        toast("Cannot start uninstall");
                    }
                });
        sheet.dialog.show();
    }

    // ---- V0.3 platform: terminal / viewers --------------------------------------

    private void openTerminal(File dir, boolean root, boolean logcat) {
        if (root && !prefs.getBoolean("rootMode", true)) {
            toast("Root mode is off in Settings");
            return;
        }
        Intent intent = new Intent(this, TerminalActivity.class);
        intent.putExtra(TerminalActivity.EXTRA_PATH,
                dir == null ? currentDir().getAbsolutePath()
                        : dir.getAbsolutePath());
        intent.putExtra(TerminalActivity.EXTRA_ROOT, root);
        intent.putExtra(TerminalActivity.EXTRA_LOGCAT, logcat);
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openPdf(File file) {
        Intent intent = new Intent(this, PdfActivity.class);
        intent.putExtra(PdfActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openSqlite(File file) {
        Intent intent = new Intent(this, SqliteActivity.class);
        intent.putExtra(SqliteActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void passwordDialog(String title, String message,
                                java.util.function.Consumer<String> action) {
        LinearLayout content = dialogContent(title, message);
        EditText input = plainInput("Password", "");
        input.setInputType(InputType.TYPE_CLASS_TEXT
                | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        content.addView(input);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Continue"},
                new Runnable[]{null,
                        () -> action.accept(
                                input.getText().toString())});
        dialog.show();
        input.requestFocus();
    }

    private void promptCrypto(File file, boolean encrypt) {
        passwordDialog(encrypt ? "Encrypt file" : "Decrypt file",
                file.getName() + "\nAES-256-GCM, PBKDF2 key derivation. "
                        + "Keep the password safe - it cannot be recovered.",
                password -> {
                    if (password.length() < 4) {
                        toast("Password must be at least 4 characters");
                        return;
                    }
                    runWithProgress(encrypt ? "Encrypting..."
                            : "Decrypting...", () -> {
                        File out = encrypt
                                ? PowerTools.encryptFile(file, password)
                                : PowerTools.decryptFile(file, password);
                        return (encrypt ? "Encrypted: " : "Decrypted: ")
                                + out.getName();
                    });
                });
    }

    private void showVaultScreen() {
        if (prefs.getBoolean("vaultLock", false) && !vaultUnlocked) {
            android.app.KeyguardManager keyguard =
                    (android.app.KeyguardManager)
                            getSystemService(KEYGUARD_SERVICE);
            if (keyguard != null && keyguard.isDeviceSecure()) {
                Intent intent = keyguard
                        .createConfirmDeviceCredentialIntent(
                                "Unlock Pakra Vault",
                                "Confirm your device lock");
                if (intent != null) {
                    startActivityForResult(intent, REQ_VAULT_UNLOCK);
                    return;
                }
            }
        }
        LinearLayout content = overlayScreen("Vault",
                "AES-256-GCM file encryption");
        overlayNote(content, "Tap a file in this folder to encrypt it, "
                + "or tap a .pakraenc file to decrypt it. Originals "
                + "stay untouched; encrypted copies sit beside them.");
        File[] files = currentDir().listFiles();
        if (files != null) {
            Arrays.sort(files, Comparator.comparing(
                    f -> f.getName().toLowerCase(Locale.ROOT)));
            for (File f : files) {
                if (!f.isFile()) continue;
                final File file = f;
                boolean encrypted = file.getName().endsWith(".pakraenc");
                content.addView(ui.flatRow(
                        encrypted ? R.drawable.ic_lock
                                : R.drawable.ic_file,
                        file.getName(),
                        FileOps.formatSize(file.length())
                                + (encrypted ? "  -  encrypted" : ""),
                        encrypted ? "Decrypt" : "Encrypt", ui.accent,
                        () -> promptCrypto(file, !encrypted)));
            }
        }
        stagger(content);
    }

    private void promptSplit(File file) {
        Ui.Sheet sheet = ui.floatingTools(this, "Split " + file.getName(),
                FileOps.formatSize(file.length()));
        long[] sizes = {1024 * 1024L, 5 * 1024 * 1024L,
                10 * 1024 * 1024L, 25 * 1024 * 1024L,
                100 * 1024 * 1024L};
        for (long size : sizes) {
            final long partSize = size;
            ui.sheetRow(sheet, R.drawable.ic_batch,
                    FileOps.formatSize(partSize) + " parts", null,
                    () -> runWithProgress("Splitting...", () -> {
                        List<File> parts = PowerTools.splitFile(file,
                                partSize);
                        return "Split into " + parts.size() + " parts";
                    }));
        }
        sheet.dialog.show();
    }

    private void startDiffPick(File file) {
        pendingDiffFile = file;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_DIFF_PICK);
            toast("Pick the second file to compare");
        } catch (Exception e) {
            toast("No file picker available");
        }
    }

    private void showFormatSheet(File file) {
        boolean json = LanguageIcons.extension(file.getName())
                .equals("json");
        Ui.Sheet sheet = ui.floatingTools(this, file.getName(),
                json ? "JSON tools" : "XML tools");
        ui.sheetRow(sheet, R.drawable.ic_code, "Format (pretty-print)",
                "Writes a formatted copy", () -> runWithProgress(
                        "Formatting...", () -> {
                            String text = new String(
                                    Files.readAllBytes(file.toPath()),
                                    StandardCharsets.UTF_8);
                            String out = json
                                    ? PowerTools.formatJson(text)
                                    : PowerTools.formatXml(text);
                            File dest = ZipTools.uniqueFile(new File(
                                    file.getParentFile(),
                                    FileOps.stem(file.getName())
                                            + "_formatted."
                                            + LanguageIcons.extension(
                                                    file.getName())));
                            Files.write(dest.toPath(),
                                    out.getBytes(StandardCharsets.UTF_8));
                            return "Wrote " + dest.getName();
                        }));
        ui.sheetRow(sheet, R.drawable.ic_compress, "Minify",
                "Writes a minified copy", () -> runWithProgress(
                        "Minifying...", () -> {
                            String text = new String(
                                    Files.readAllBytes(file.toPath()),
                                    StandardCharsets.UTF_8);
                            String out = json
                                    ? PowerTools.minifyJson(text)
                                    : PowerTools.minifyXml(text);
                            File dest = ZipTools.uniqueFile(new File(
                                    file.getParentFile(),
                                    FileOps.stem(file.getName())
                                            + "_min."
                                            + LanguageIcons.extension(
                                                    file.getName())));
                            Files.write(dest.toPath(),
                                    out.getBytes(StandardCharsets.UTF_8));
                            return "Wrote " + dest.getName();
                        }));
        if (json) {
            ui.sheetRow(sheet, R.drawable.ic_check, "Validate JSON", null,
                    () -> io.execute(() -> {
                        String result;
                        try {
                            String text = new String(
                                    Files.readAllBytes(file.toPath()),
                                    StandardCharsets.UTF_8);
                            result = PowerTools.validateJson(text);
                        } catch (Exception e) {
                            result = "Read failed: " + e.getMessage();
                        }
                        String finalResult = result;
                        uiHandler.post(() -> infoDialog("JSON validation",
                                finalResult));
                    }));
        }
        sheet.dialog.show();
    }

    private void showImageToolsSheet(File file) {
        Ui.Sheet sheet = ui.floatingTools(this, file.getName(),
                "Image tools");
        int[] dims = {480, 720, 1080, 1440, 2048};
        for (int dim : dims) {
            final int maxDim = dim;
            ui.sheetRow(sheet, R.drawable.ic_image,
                    "Resize to " + maxDim + "px", "Quality 85",
                    () -> runWithProgress("Resizing...", () -> {
                        File out = PowerTools.resizeImage(file, maxDim, 85);
                        return "Wrote " + out.getName() + " ("
                                + FileOps.formatSize(out.length()) + ")";
                    }));
        }
        for (String format : new String[]{"jpg", "png", "webp"}) {
            ui.sheetRow(sheet, R.drawable.ic_replace,
                    "Convert to " + format.toUpperCase(Locale.ROOT), null,
                    () -> runWithProgress("Converting...", () -> {
                        File out = PowerTools.convertImage(file, format, 90);
                        return "Wrote " + out.getName();
                    }));
        }
        sheet.dialog.show();
    }

    // ---- APK signing / signature / clone -----------------------------------------

    private void showSignSheet(File apk) {
        Ui.Sheet sheet = ui.floatingTools(this, "Re-sign APK",
                apk.getName() + "  -  V1 + V2 + V3 signing");
        ui.sheetRow(sheet, R.drawable.ic_key,
                "Generate keystore and sign",
                "New RSA key saved to Download/Pakra",
                () -> promptGenerateAndSign(apk));
        ui.sheetRow(sheet, R.drawable.ic_folder_open,
                "Use my keystore file",
                "Pick .keystore / .jks / .p12, then enter passwords",
                () -> {
                    pendingSignApk = apk;
                    Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
                    intent.addCategory(Intent.CATEGORY_OPENABLE);
                    intent.setType("*/*");
                    try {
                        startActivityForResult(intent, REQ_KEYSTORE_PICK);
                    } catch (Exception e) {
                        toast("No file picker available");
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_info, "Signature details", null,
                () -> showSignatureDetails(apk));
        sheet.dialog.show();
    }

    private void promptGenerateAndSign(File apk) {
        passwordDialog("Keystore password",
                "A new RSA-2048 keystore will be generated in "
                        + "Download/Pakra. This password protects it - "
                        + "keep it and the keystore file safe, updates "
                        + "must use the same key.",
                password -> {
                    if (password.length() < 6) {
                        toast("Use at least 6 characters");
                        return;
                    }
                    runWithProgress("Generating key and signing...",
                            () -> {
                                File dir = new File(Environment
                                        .getExternalStorageDirectory(),
                                        "Download/Pakra");
                                dir.mkdirs();
                                File ks = ZipTools.uniqueFile(new File(dir,
                                        "pakra-signing.keystore"));
                                PowerTools.generateKeystore(ks, password,
                                        "pakra");
                                File signed = PowerTools.signApk(apk, ks,
                                        password, "pakra", password);
                                return "Signed: " + signed.getName()
                                        + "\nKeystore: " + ks.getName()
                                        + " in Download/Pakra";
                            });
                });
    }

    /** Settings entry point: generate a signing keystore on its own,
     *  without needing an APK first. Same keystore the re-sign flow
     *  creates, saved to Download/Pakra. */
    private void promptGenerateKeystore() {
        passwordDialog("Keystore password",
                "A new RSA-2048 keystore will be generated in "
                        + "Download/Pakra (alias: pakra). This password "
                        + "protects it - keep it and the keystore file "
                        + "safe, updates must use the same key.",
                password -> {
                    if (password.length() < 6) {
                        toast("Use at least 6 characters");
                        return;
                    }
                    runWithProgress("Generating keystore...", () -> {
                        File dir = pakraDownloadDir();
                        File ks = ZipTools.uniqueFile(new File(dir,
                                "pakra-signing.keystore"));
                        PowerTools.generateKeystore(ks, password,
                                "pakra");
                        return "Keystore: " + ks.getName()
                                + " in Download/Pakra\n"
                                + "Use it from APK tools, Re-sign APK, "
                                + "Use my keystore file.";
                    });
                });
    }

    private void promptSignPasswords(File apk, File keystore) {
        inputDialog("Key alias", "Alias inside " + keystore.getName(),
                "e.g. pakra", "pakra", "Continue", alias ->
                        passwordDialog("Keystore password", null,
                                storePass -> passwordDialog(
                                        "Key password",
                                        "Leave same as keystore password "
                                                + "if unsure",
                                        keyPass -> runWithProgress(
                                                "Signing APK...", () -> {
                                                    File signed = PowerTools
                                                            .signApk(apk,
                                                                    keystore,
                                                                    storePass,
                                                                    alias,
                                                                    keyPass
                                                                            .isEmpty()
                                                                            ? storePass
                                                                            : keyPass);
                                                    return "Signed: "
                                                            + signed
                                                                    .getName();
                                                }))));
    }

    private void showSignatureDetails(File apk) {
        io.execute(() -> {
            String details = PowerTools.apkSignatureDetails(this, apk);
            uiHandler.post(() -> infoDialog("Signature - " + apk.getName(),
                    details));
        });
    }

    private void showCloneInfo(File apk) {
        io.execute(() -> {
            String message;
            try {
                PackageInfo info = getPackageManager()
                        .getPackageArchiveInfo(apk.getAbsolutePath(), 0);
                if (info == null) {
                    message = "Not a valid APK.";
                } else {
                    message = "Package: " + info.packageName + "\n"
                            + "Version: " + info.versionName + "\n\n"
                            + "A true clone (install beside the original) "
                            + "needs the package name rewritten inside "
                            + "AndroidManifest.xml and resources.arsc, "
                            + "then re-signing.\n\n"
                            + "Use Clone attempt in APK tools (EDIT "
                            + "section): it does a same-length package "
                            + "and label replacement, then re-signs the "
                            + "copy. That is a best-effort attempt, not a "
                            + "full binary rewrite. Some apps "
                            + "also check their package in native code "
                            + "or providers, so a clone is not "
                            + "guaranteed to run.";
                }
            } catch (Exception e) {
                message = "Clone info failed: " + e.getMessage();
            }
            String finalMessage = message;
            uiHandler.post(() -> infoDialog("Clone info", finalMessage));
        });
    }

    private void backupApp(ApplicationInfo app, String label) {
        runWithProgress("Backing up " + label + "...", () -> {
            File dir = new File(Environment.getExternalStorageDirectory(),
                    "Download/Pakra/Backup/"
                            + label.replaceAll("[^A-Za-z0-9._-]", "_"));
            dir.mkdirs();
            FileOps.copyRecursive(new File(app.sourceDir),
                    ZipTools.uniqueFile(new File(dir, "base.apk")));
            int splits = 0;
            if (app.splitSourceDirs != null) {
                for (String split : app.splitSourceDirs) {
                    FileOps.copyRecursive(new File(split),
                            ZipTools.uniqueFile(new File(dir,
                                    new File(split).getName())));
                    splits++;
                }
            }
            return "Backed up base.apk"
                    + (splits > 0 ? " + " + splits + " split(s)" : "")
                    + " to " + dir.getAbsolutePath();
        });
    }

    // ---- servers / download / device ----------------------------------------------

    private void showServersScreen() {
        LinearLayout content = overlayScreen("Servers",
                "Share " + currentDir().getAbsolutePath());
        int ftpPort = prefs.getInt("ftpPort", 2121);
        int httpPort = prefs.getInt("httpPort", 8080);
        overlayNote(content, "Servers run only while Pakra is open, on "
                + "your local network. Stop them when done.");
        content.addView(ui.sectionHeader("FTP SERVER"));
        content.addView(ui.flatRow(R.drawable.ic_server, "FTP server",
                Servers.ftpInfo(),
                Servers.isFtpRunning() ? "Stop" : "Start", ui.accent,
                () -> {
                    if (Servers.isFtpRunning()) {
                        Servers.stopFtp();
                        showServersScreen();
                    } else {
                        String user = prefs.getString("ftpUser", "pakra");
                        String pass = prefs.getString("ftpPass", "pakra");
                        io.execute(() -> {
                            try {
                                String info = Servers.startFtp(currentDir(),
                                        ftpPort, user, pass);
                                uiHandler.post(() -> {
                                    toast("FTP running: " + info);
                                    showServersScreen();
                                });
                            } catch (Exception e) {
                                uiHandler.post(() -> toast(
                                        "FTP failed: " + e.getMessage()));
                            }
                        });
                    }
                }));
        content.addView(ui.flatRow(R.drawable.ic_copy_path,
                "Copy FTP address", Servers.ftpInfo(), null, ui.accent,
                () -> copyToClipboard(Servers.ftpInfo())));
        content.addView(ui.sectionHeader("WI-FI TRANSFER (HTTP)"));
        content.addView(ui.flatRow(R.drawable.ic_cloud,
                "Wi-Fi transfer server", Servers.httpInfo(),
                Servers.isHttpRunning() ? "Stop" : "Start", ui.accent,
                () -> {
                    if (Servers.isHttpRunning()) {
                        Servers.stopHttp();
                        showServersScreen();
                    } else {
                        io.execute(() -> {
                            try {
                                String info = Servers.startHttp(currentDir(),
                                        httpPort);
                                uiHandler.post(() -> {
                                    toast("Wi-Fi transfer: " + info);
                                    showServersScreen();
                                });
                            } catch (Exception e) {
                                uiHandler.post(() -> toast("Wi-Fi transfer "
                                        + "failed: " + e.getMessage()));
                            }
                        });
                    }
                }));
        content.addView(ui.flatRow(R.drawable.ic_copy_path,
                "Copy Wi-Fi address", Servers.httpInfo(), null, ui.accent,
                () -> copyToClipboard(Servers.httpInfo())));
        content.addView(ui.sectionHeader("NETWORK CLIENTS"));
        content.addView(ui.flatRow(R.drawable.ic_server, "FTP client",
                null, null, ui.accent, () -> promptNetworkConnect("FTP")));
        content.addView(ui.flatRow(R.drawable.ic_server, "SFTP client",
                null, null, ui.accent, () -> promptNetworkConnect("SFTP")));
        content.addView(ui.flatRow(R.drawable.ic_cloud, "WebDAV client",
                null, null, ui.accent,
                () -> promptNetworkConnect("WebDAV")));
        content.addView(ui.flatRow(R.drawable.ic_server, "SMB client",
                "Windows and Samba shares", null, ui.accent,
                this::promptSmb));
        content.addView(ui.flatRow(R.drawable.ic_cloud,
                "Nextcloud / cloud", "Nextcloud WebDAV and cloud guide",
                null, ui.accent, this::showCloudScreen));
        content.addView(ui.flatRow(R.drawable.ic_root, "Shizuku",
                "Privileged shell and Android/data", null, ui.accent,
                this::showShizukuScreen));
        stagger(content);
    }

    private void promptDownload() {
        inputDialog("Download from URL",
                "Saved into " + currentDir().getAbsolutePath(),
                "https://example.com/file.zip", "", "Download", url -> {
                    if (!url.startsWith("http://")
                            && !url.startsWith("https://")) {
                        toast("Enter an http or https URL");
                        return;
                    }
                    File destDir = currentDir();
                    runWithProgress("Downloading...", () -> {
                        File out = PowerTools.downloadFile(url, destDir);
                        return "Downloaded " + out.getName() + " ("
                                + FileOps.formatSize(out.length()) + ")";
                    });
                });
    }

    private void showDeviceInfoScreen() {
        LinearLayout content = overlayScreen("Device info",
                Build.MANUFACTURER + " " + Build.MODEL);
        TextView note = overlayNote(content, "Reading device...");
        io.execute(() -> {
            String info = PowerTools.deviceInfo(this);
            uiHandler.post(() -> {
                content.removeView(note);
                for (String line : info.split("\n")) {
                    int split = line.indexOf(':');
                    if (split > 0) {
                        content.addView(ui.flatRow(R.drawable.ic_info,
                                line.substring(0, split).trim(),
                                line.substring(split + 1).trim(), null,
                                ui.accent, null));
                    } else if (!line.trim().isEmpty()) {
                        overlayNote(content, line);
                    }
                }
                content.addView(ui.flatRow(R.drawable.ic_copy,
                        "Copy device info", null, null, ui.accent,
                        () -> copyToClipboard(info)));
                stagger(content);
            });
        });
    }

    private void autoCleanTrash() {
        int days = prefs.getInt("trashAutoCleanDays", 30);
        if (days <= 0) return;
        io.execute(() -> {
            long cutoff = System.currentTimeMillis()
                    - days * 24L * 60 * 60 * 1000;
            for (File f : FileOps.trashItems()) {
                if (f.lastModified() < cutoff) {
                    FileOps.deleteRecursive(f);
                    new File(FileOps.trashDir(),
                            f.getName() + ".pakrameta").delete();
                }
            }
        });
    }

    // ---- SAF storage screen ---------------------------------------------------------

    private void showSafScreen(String label, String treeUri,
                               String documentId) {
        LinearLayout content = overlayScreen(label,
                SafStorage.displayName(this, treeUri, documentId));
        TextView note = overlayNote(content, "Loading storage...");
        ui.pulse(note);
        io.execute(() -> {
            List<SafStorage.Entry> entries =
                    SafStorage.list(this, treeUri, documentId);
            uiHandler.post(() -> {
                content.removeView(note);
                if (entries.isEmpty()) {
                    overlayNote(content, "Empty folder, or access was "
                            + "revoked. Re-grant it from Add storage.");
                }
                content.addView(ui.flatRow(R.drawable.ic_plus,
                        "New folder", null, null, ui.accent,
                        () -> inputDialog("New folder", null,
                                "Folder name", "", "Create", name -> {
                                    if (name.isEmpty()) return;
                                    io.execute(() -> {
                                        boolean ok = SafStorage
                                                .createFolder(this, treeUri,
                                                        documentId, name);
                                        uiHandler.post(() -> {
                                            toast(ok ? "Created " + name
                                                    : "Create failed");
                                            showSafScreen(label, treeUri,
                                                    documentId);
                                        });
                                    });
                                })));
                content.addView(ui.flatRow(R.drawable.ic_paste,
                        "Copy from internal here",
                        "Pick a file from " + currentDir().getName(), null,
                        ui.accent,
                        () -> showSafCopyInSheet(label, treeUri,
                                documentId)));
                for (SafStorage.Entry entry : entries) {
                    content.addView(safRow(label, treeUri, documentId,
                            entry));
                }
                stagger(content);
            });
        });
    }

    private View safRow(String label, String treeUri, String parentId,
                        SafStorage.Entry entry) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(ui.dp(18), ui.dp(11), ui.dp(18), ui.dp(11));
        row.setBackground(ui.ripple());
        row.setClickable(true);
        row.addView(ui.icon(entry.dir ? R.drawable.ic_folder
                        : R.drawable.ic_file, 24,
                entry.dir ? 0xFFF2A93B : ui.accent));
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(ui.dp(16), 0, 0, 0);
        texts.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView name = ui.text(entry.name, 15, ui.text, false);
        name.setSingleLine(true);
        name.setEllipsize(
                android.text.TextUtils.TruncateAt.MIDDLE);
        texts.addView(name);
        TextView sub = ui.text(entry.dir ? "Folder - hold for tools"
                : FileOps.formatSize(entry.size)
                        + "  -  hold for tools", 12, ui.muted, false);
        sub.setSingleLine(true);
        sub.setEllipsize(
                android.text.TextUtils.TruncateAt.MIDDLE);
        texts.addView(sub);
        row.addView(texts);
        row.setOnClickListener(v -> {
            if (entry.dir) {
                pushOverlay(() -> showSafScreen(label, treeUri, parentId));
                showSafScreen(label, treeUri, entry.documentId);
            } else {
                copySafOutAndOpen(treeUri, entry);
            }
        });
        row.setOnLongClickListener(v -> {
            if (haptics) ui.haptic(v);
            Ui.Sheet sheet = ui.floatingTools(this, entry.name,
                    entry.dir ? "Folder" : FileOps.formatSize(entry.size));
            if (!entry.dir) {
                ui.sheetRow(sheet, R.drawable.ic_open_with,
                        "Copy out and open", "To Download/Pakra", () ->
                                copySafOutAndOpen(treeUri, entry));
                ui.sheetRow(sheet, R.drawable.ic_copy,
                        "Copy to internal storage",
                        currentDir().getAbsolutePath(),
                        () -> runWithProgress("Copying...", () -> {
                            File out = SafStorage.copyOut(this, treeUri,
                                    entry, currentDir());
                            return "Copied " + out.getName();
                        }));
            }
            ui.sheetRow(sheet, R.drawable.ic_rename, "Rename", null,
                    () -> inputDialog("Rename", null, "New name",
                            entry.name, "Rename", newName -> {
                                if (newName.isEmpty()) return;
                                io.execute(() -> {
                                    boolean ok = SafStorage.rename(this,
                                            treeUri, entry, newName);
                                    uiHandler.post(() -> {
                                        toast(ok ? "Renamed"
                                                : "Rename failed");
                                        showSafScreen(label, treeUri,
                                                parentId);
                                    });
                                });
                            }));
            ui.sheetRowTinted(sheet, R.drawable.ic_trash, "Delete", null,
                    ui.danger, () -> confirmDialog("Delete?",
                            entry.name, "Delete", () -> io.execute(() -> {
                                boolean ok = SafStorage.delete(this,
                                        treeUri, entry);
                                uiHandler.post(() -> {
                                    toast(ok ? "Deleted"
                                            : "Delete failed");
                                    showSafScreen(label, treeUri, parentId);
                                });
                            })));
            sheet.dialog.show();
            return true;
        });
        ui.pressable(row);
        return row;
    }

    private void copySafOutAndOpen(String treeUri, SafStorage.Entry entry) {
        File destDir = new File(Environment.getExternalStorageDirectory(),
                "Download/Pakra");
        runWithProgress("Copying out...", () -> {
            File out = SafStorage.copyOut(this, treeUri, entry, destDir);
            uiHandler.post(() -> {
                closeOverlay();
                openItem(new Item(out));
            });
            return "Copied to " + out.getAbsolutePath();
        });
    }

    private void showSafCopyInSheet(String label, String treeUri,
                                    String documentId) {
        Ui.Sheet sheet = ui.floatingTools(this, "Copy into storage",
                "From " + currentDir().getAbsolutePath());
        File[] files = currentDir().listFiles();
        if (files != null) {
            Arrays.sort(files, Comparator.comparing(
                    f -> f.getName().toLowerCase(Locale.ROOT)));
            for (File f : files) {
                if (!f.isFile()) continue;
                final File file = f;
                ui.sheetRow(sheet, R.drawable.ic_file, file.getName(),
                        FileOps.formatSize(file.length()),
                        () -> runWithProgress("Copying in...", () -> {
                            SafStorage.copyIn(this, treeUri, documentId,
                                    file);
                            uiHandler.post(() -> showSafScreen(label,
                                    treeUri, documentId));
                            return "Copied " + file.getName();
                        }));
            }
        }
        sheet.dialog.show();
    }

    // ---- root storage screen ----------------------------------------------------------

    private void showRootScreen() {
        if (!prefs.getBoolean("rootMode", true)) {
            toast("Root mode is off in Settings");
            return;
        }
        LinearLayout content = overlayScreen("Root storage", "/");
        TextView note = overlayNote(content,
                "Checking root access (su)...");
        ui.pulse(note);
        io.execute(() -> {
            RootTools.Status status = RootTools.detect();
            prefs.edit().putBoolean("rootGranted", status.rooted).apply();
            uiHandler.post(() -> {
                content.removeView(note);
                if (status.rooted) {
                    overlayNote(content, status.detail);
                    content.addView(ui.flatRow(R.drawable.ic_root,
                            "Browse root filesystem", "/",
                            null, ui.accent,
                            () -> showRootDirScreen("/")));
                    content.addView(ui.flatRow(R.drawable.ic_terminal,
                            "Root terminal", "su shell", null, ui.accent,
                            () -> openTerminal(new File("/"), true,
                                    false)));
                } else {
                    overlayNote(content, status.detail);
                    overlayNote(content, "How root works: Pakra uses the "
                            + "su binary from Magisk, KernelSU or APatch. "
                            + "Root the phone, open your root manager, "
                            + "allow Pakra when prompted, then check "
                            + "again. Without root, Android blocks other "
                            + "apps' private data - use Add storage "
                            + "(SAF) for external, Android/data and obb.");
                    content.addView(ui.flatRow(R.drawable.ic_refresh,
                            "Check root again", null, null, ui.accent,
                            this::showRootScreen));
                    content.addView(ui.flatRow(R.drawable.ic_plus,
                            "Add storage instead (SAF)", null, null,
                            ui.accent, this::showAddStorage));
                }
                content.addView(ui.sectionHeader("ROOT TOOLS"));
                content.addView(ui.flatRow(R.drawable.ic_storage,
                        "Mount info", "ro/rw state of system partitions",
                        null, ui.accent, () -> showReport("Mount info",
                                RootTools::mountInfo)));
                content.addView(ui.flatRow(R.drawable.ic_analytics,
                        "Disk info", "df -h for all mounts", null,
                        ui.accent, () -> showReport("Disk info",
                                RootTools::diskInfo)));
                content.addView(ui.flatRow(R.drawable.ic_root,
                        "Remount read-write",
                        "Try rw remount of a system partition", null,
                        ui.accent, () -> showRemountSheet(true)));
                content.addView(ui.flatRow(R.drawable.ic_lock,
                        "Remount read-only",
                        "Return a partition to ro", null, ui.accent,
                        () -> showRemountSheet(false)));
                stagger(content);
            });
        });
    }

    private void showRootDirScreen(String path) {
        LinearLayout content = overlayScreen("Root", path);
        TextView note = overlayNote(content, "Listing as root...");
        io.execute(() -> {
            List<RootTools.Entry> entries;
            String error = null;
            try {
                entries = RootTools.list(path);
            } catch (Exception e) {
                entries = new ArrayList<>();
                error = e.getMessage();
            }
            List<RootTools.Entry> finalEntries = entries;
            String finalError = error;
            uiHandler.post(() -> {
                content.removeView(note);
                if (finalError != null) {
                    overlayNote(content, "Root listing failed: "
                            + finalError);
                }
                if (!path.equals("/")) {
                    String parent = new File(path).getParent();
                    content.addView(ui.flatRow(R.drawable.ic_arrow_up,
                            "Parent folder",
                            parent == null ? "/" : parent, null, ui.accent,
                            () -> showRootDirScreen(
                                    parent == null ? "/" : parent)));
                }
                for (RootTools.Entry entry : finalEntries) {
                    final RootTools.Entry item = entry;
                    String childPath = path.endsWith("/")
                            ? path + item.name : path + "/" + item.name;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(ui.dp(18), ui.dp(11), ui.dp(18),
                            ui.dp(11));
                    row.setBackground(ui.ripple());
                    row.setClickable(true);
                    row.addView(ui.icon(item.dir
                                    ? R.drawable.ic_folder
                                    : R.drawable.ic_file, 24,
                            item.dir ? 0xFFF2A93B : ui.accent));
                    LinearLayout texts = new LinearLayout(this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(ui.dp(16), 0, 0, 0);
                    TextView name = ui.text(item.name, 15, ui.text,
                            false);
                    name.setSingleLine(true);
                    name.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(name);
                    TextView sub = ui.text(childPath
                            + (item.link ? "  -  symlink" : "")
                            + "  -  hold for tools", 12, ui.muted, false);
                    sub.setSingleLine(true);
                    sub.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(sub);
                    row.addView(texts);
                    row.setOnClickListener(v -> {
                        if (item.dir) {
                            pushOverlay(() -> showRootDirScreen(path));
                            showRootDirScreen(childPath);
                        } else {
                            copyRootOutAndOpen(childPath);
                        }
                    });
                    row.setOnLongClickListener(v -> {
                        if (haptics) ui.haptic(v);
                        Ui.Sheet sheet = ui.floatingTools(this, item.name,
                                childPath);
                        if (!item.dir) {
                            ui.sheetRow(sheet, R.drawable.ic_open_with,
                                    "Copy out and open",
                                    "To Download/Pakra",
                                    () -> copyRootOutAndOpen(childPath));
                            ui.sheetRow(sheet, R.drawable.ic_copy,
                                    "Copy to internal",
                                    currentDir().getAbsolutePath(),
                                    () -> runWithProgress("Copying...",
                                            () -> {
                                                File out = RootTools
                                                        .copyOut(childPath,
                                                                currentDir());
                                                return "Copied "
                                                        + out.getName();
                                            }));
                        }
                        ui.sheetRow(sheet, R.drawable.ic_properties,
                                "Root info", null, () -> io.execute(() -> {
                                    String info = RootTools.info(childPath);
                                    uiHandler.post(() -> infoDialog(
                                            item.name, info));
                                }));
                        ui.sheetRow(sheet, R.drawable.ic_properties,
                                "Permissions info",
                                "Mode, owner, SELinux context",
                                () -> showReport("Permissions - "
                                                + item.name,
                                        () -> RootTools
                                                .permissionsInfo(
                                                        childPath)));
                        ui.sheetRow(sheet, R.drawable.ic_key,
                                "chmod (root)", "e.g. 755 or u+x",
                                () -> promptRootChmod(childPath, path));
                        ui.sheetRow(sheet, R.drawable.ic_key,
                                "chown (root)", "e.g. root:shell",
                                () -> promptRootChown(childPath, path));
                        ui.sheetRow(sheet, R.drawable.ic_copy,
                                "Copy as root to...",
                                "Destination path prompt",
                                () -> promptRootCopyMove(childPath,
                                        path, false));
                        ui.sheetRow(sheet, R.drawable.ic_move,
                                "Move as root to...",
                                "Destination path prompt",
                                () -> promptRootCopyMove(childPath,
                                        path, true));
                        ui.sheetRowTinted(sheet, R.drawable.ic_trash,
                                "Delete as root", null, ui.danger,
                                () -> confirmDialog("Delete as root?",
                                        childPath, "Delete",
                                        () -> runWithProgress(
                                                "Deleting...", () -> {
                                                    RootTools.delete(
                                                            childPath);
                                                    uiHandler.post(() ->
                                                            showRootDirScreen(
                                                                    path));
                                                    return "Deleted "
                                                            + item.name;
                                                })));
                        sheet.dialog.show();
                        return true;
                    });
                    ui.pressable(row);
                    content.addView(row);
                }
                stagger(content);
            });
        });
    }

    private void copyRootOutAndOpen(String rootPath) {
        File destDir = new File(Environment.getExternalStorageDirectory(),
                "Download/Pakra");
        runWithProgress("Copying out as root...", () -> {
            File out = RootTools.copyOut(rootPath, destDir);
            uiHandler.post(() -> {
                closeOverlay();
                openItem(new Item(out));
            });
            return "Copied to " + out.getAbsolutePath();
        });
    }

    // ---- network clients ----------------------------------------------------------------

    private void promptNetworkConnect(String kind) {
        String lastHost = prefs.getString("netHost" + kind, "");
        String lastUser = prefs.getString("netUser" + kind, "");
        boolean webdav = kind.equals("WebDAV");
        inputDialog(kind + " client",
                webdav ? "Full WebDAV URL" : "Server host or IP",
                webdav ? "https://example.com/dav/" : "ftp.example.com",
                lastHost, "Continue", host -> {
                    if (host.isEmpty()) return;
                    if (webdav) {
                        promptNetworkCredentials(kind, host, 0, lastUser,
                                host);
                    } else {
                        int defaultPort = kind.equals("SFTP") ? 22 : 21;
                        inputDialog(kind + " port", null,
                                String.valueOf(defaultPort),
                                String.valueOf(defaultPort), "Continue",
                                portText -> {
                                    int port = defaultPort;
                                    try {
                                        port = Integer.parseInt(portText);
                                    } catch (Exception ignored) {
                                    }
                                    promptNetworkCredentials(kind, host,
                                            port, lastUser, "/");
                                });
                    }
                });
    }

    private void promptNetworkCredentials(String kind, String host,
                                          int port, String lastUser,
                                          String startPath) {
        inputDialog(kind + " username", null, "Username", lastUser,
                "Continue", user -> passwordDialog(kind + " password",
                        null, pass -> {
                            prefs.edit()
                                    .putString("netHost" + kind, host)
                                    .putString("netUser" + kind, user)
                                    .apply();
                            showNetworkScreen(kind, host, port, user, pass,
                                    startPath);
                        }));
    }

    private void showNetworkScreen(String kind, String host, int port,
                                   String user, String pass, String path) {
        LinearLayout content = overlayScreen(kind + " - " + host, path);
        TextView note = overlayNote(content, "Connecting...");
        ui.pulse(note);
        io.execute(() -> {
            List<NetworkClients.Entry> entries;
            String error = null;
            try {
                if (kind.equals("FTP")) {
                    entries = NetworkClients.ftpList(host, port, user,
                            pass, path);
                } else if (kind.equals("SFTP")) {
                    entries = NetworkClients.sftpList(host, port, user,
                            pass, path);
                } else {
                    entries = NetworkClients.webdavList(path, user, pass);
                }
            } catch (Exception e) {
                entries = new ArrayList<>();
                error = e.getMessage();
            }
            List<NetworkClients.Entry> finalEntries = entries;
            String finalError = error;
            uiHandler.post(() -> {
                content.removeView(note);
                if (finalError != null) {
                    overlayNote(content, "Connection failed: "
                            + finalError);
                    content.addView(ui.flatRow(R.drawable.ic_refresh,
                            "Retry", null, null, ui.accent,
                            () -> showNetworkScreen(kind, host, port,
                                    user, pass, path)));
                    return;
                }
                overlayNote(content, finalEntries.size()
                        + " items  -  tap file to download, hold for tools");
                if (!kind.equals("WebDAV")) {
                    content.addView(ui.flatRow(R.drawable.ic_download,
                            "Upload from current folder",
                            currentDir().getAbsolutePath(), null, ui.accent,
                            () -> showNetworkUploadSheet(kind, host, port,
                                    user, pass, path)));
                }
                for (NetworkClients.Entry entry : finalEntries) {
                    final NetworkClients.Entry item = entry;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(ui.dp(18), ui.dp(11), ui.dp(18),
                            ui.dp(11));
                    row.setBackground(ui.ripple());
                    row.setClickable(true);
                    row.addView(ui.icon(item.dir
                                    ? R.drawable.ic_folder
                                    : R.drawable.ic_file, 24,
                            item.dir ? 0xFFF2A93B : ui.accent));
                    LinearLayout texts = new LinearLayout(this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(ui.dp(16), 0, 0, 0);
                    TextView name = ui.text(item.name, 15, ui.text,
                            false);
                    name.setSingleLine(true);
                    name.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(name);
                    TextView sub = ui.text(item.dir ? item.path
                            : FileOps.formatSize(item.size) + "  -  "
                                    + item.path, 12, ui.muted, false);
                    sub.setSingleLine(true);
                    sub.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(sub);
                    row.addView(texts);
                    row.setOnClickListener(v -> {
                        if (item.dir) {
                            pushOverlay(() -> showNetworkScreen(kind,
                                    host, port, user, pass, path));
                            showNetworkScreen(kind, host, port, user,
                                    pass, item.path);
                        } else {
                            downloadNetworkFile(kind, host, port, user,
                                    pass, item);
                        }
                    });
                    row.setOnLongClickListener(v -> {
                        if (haptics) ui.haptic(v);
                        Ui.Sheet sheet = ui.floatingTools(this, item.name,
                                item.path);
                        if (!item.dir) {
                            ui.sheetRow(sheet, R.drawable.ic_download,
                                    "Download here",
                                    currentDir().getAbsolutePath(),
                                    () -> downloadNetworkFile(kind, host,
                                            port, user, pass, item));
                        }
                        ui.sheetRow(sheet, R.drawable.ic_copy_path,
                                "Copy path", null,
                                () -> copyToClipboard(item.path));
                        sheet.dialog.show();
                        return true;
                    });
                    ui.pressable(row);
                    content.addView(row);
                }
                stagger(content);
            });
        });
    }

    private void downloadNetworkFile(String kind, String host, int port,
                                     String user, String pass,
                                     NetworkClients.Entry item) {
        File dest = ZipTools.uniqueFile(new File(currentDir(), item.name));
        runWithProgress("Downloading " + item.name + "...", () -> {
            if (kind.equals("FTP")) {
                NetworkClients.ftpDownload(host, port, user, pass,
                        item.path, dest);
            } else if (kind.equals("SFTP")) {
                NetworkClients.sftpDownload(host, port, user, pass,
                        item.path, dest);
            } else {
                NetworkClients.webdavDownload(item.path, user, pass, dest);
            }
            return "Downloaded " + dest.getName() + " ("
                    + FileOps.formatSize(dest.length()) + ")";
        });
    }

    private void showNetworkUploadSheet(String kind, String host, int port,
                                        String user, String pass,
                                        String remoteDir) {
        Ui.Sheet sheet = ui.floatingTools(this, "Upload to " + kind,
                remoteDir);
        File[] files = currentDir().listFiles();
        if (files != null) {
            Arrays.sort(files, Comparator.comparing(
                    f -> f.getName().toLowerCase(Locale.ROOT)));
            for (File f : files) {
                if (!f.isFile()) continue;
                final File file = f;
                ui.sheetRow(sheet, R.drawable.ic_file, file.getName(),
                        FileOps.formatSize(file.length()),
                        () -> runWithProgress("Uploading...", () -> {
                            if (kind.equals("FTP")) {
                                NetworkClients.ftpUpload(host, port, user,
                                        pass, remoteDir, file);
                            } else {
                                NetworkClients.sftpUpload(host, port, user,
                                        pass, remoteDir, file);
                            }
                            return "Uploaded " + file.getName();
                        }));
            }
        }
        sheet.dialog.show();
    }

    // ---- settings ----------------------------------------------------------------------------

    private void showSettingsScreen() {
        LinearLayout content = overlayScreen("Settings", "Pakra V0.6.5");
        String theme = prefs.getString("theme", "system");

        content.addView(ui.sectionHeader("GENERAL"));
        content.addView(ui.flatRow(R.drawable.ic_theme, "Theme",
                "Same layout in light and dark", theme, ui.accent, () -> {
                    Ui.Sheet sheet = ui.floatingTools(this, "Theme", null);
                    for (String option : new String[]{"system", "light",
                            "dark"}) {
                        sheet.content.addView(ui.flatRow(
                                option.equals("dark") ? R.drawable.ic_dark
                                        : option.equals("light")
                                                ? R.drawable.ic_light
                                                : R.drawable.ic_theme,
                                option.substring(0, 1).toUpperCase(
                                        Locale.ROOT) + option.substring(1),
                                null, theme.equals(option) ? "✓" : null,
                                ui.accent, () -> {
                                    sheet.dismiss();
                                    prefs.edit().putString("theme", option)
                                            .apply();
                                    recreate();
                                }));
                    }
                    sheet.dialog.show();
                }));
        content.addView(ui.flatRow(R.drawable.ic_animation, "Animations",
                "Drawer, panels, lists, transitions",
                ui.animations ? "On" : "Off", ui.accent, () -> {
                    boolean next = !ui.animations;
                    prefs.edit().putBoolean("animations", next).apply();
                    ui.animations = next;
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_check, "Haptics",
                "Vibrate on hold", haptics ? "On" : "Off", ui.accent,
                () -> {
                    haptics = !haptics;
                    prefs.edit().putBoolean("haptics", haptics).apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_home, "Start folder",
                prefs.getString("startFolder",
                        Environment.getExternalStorageDirectory()
                                .getAbsolutePath()),
                null, ui.accent, () -> inputDialog("Start folder", null,
                        "/storage/emulated/0",
                        prefs.getString("startFolder",
                                Environment.getExternalStorageDirectory()
                                        .getAbsolutePath()),
                        "Save", value -> {
                            File dir = new File(value);
                            if (dir.isDirectory()) {
                                prefs.edit().putString("startFolder",
                                        dir.getAbsolutePath()).apply();
                                toast("Start folder saved");
                                showSettingsScreen();
                            } else {
                                toast("Folder not found");
                            }
                        })));

        int associationCount = 0;
        for (String key : prefs.getAll().keySet()) {
            if (key.startsWith("assoc_")) associationCount++;
        }
        final int savedAssociations = associationCount;
        content.addView(ui.flatRow(R.drawable.ic_open_with,
                "Reset file associations",
                savedAssociations + " default opener(s) saved",
                null, ui.accent, () -> {
                    SharedPreferences.Editor editor = prefs.edit();
                    for (String key : prefs.getAll().keySet()) {
                        if (key.startsWith("assoc_")) editor.remove(key);
                    }
                    editor.apply();
                    toast("File associations reset");
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("INTERFACE"));
        content.addView(ui.flatRow(R.drawable.ic_thumbnail, "Thumbnails",
                "Image, video and APK icons",
                thumbnails ? "On" : "Off", ui.accent, () -> {
                    thumbnails = !thumbnails;
                    prefs.edit().putBoolean("thumbnails", thumbnails)
                            .apply();
                    if (!thumbnails) Thumbs.clearCache();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_grid, "Default view",
                null, new String[]{"Detailed", "Compact", "Grid"}[viewMode],
                ui.accent, this::showViewSortSheet));
        content.addView(ui.flatRow(R.drawable.ic_dual, "Dual pane",
                "Two folders side by side", dualPane ? "On" : "Off",
                ui.accent, () -> {
                    setDualPane(!dualPane);
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("FILE LIST"));
        content.addView(ui.flatRow(R.drawable.ic_sort, "Default sort",
                null, new String[]{"Name", "Size", "Date", "Type"}[sortMode]
                        + (sortDesc ? " desc" : ""), ui.accent,
                this::showViewSortSheet));
        content.addView(ui.flatRow(R.drawable.ic_eye, "Hidden files",
                null, showHidden ? "Shown" : "Hidden", ui.accent, () -> {
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden)
                            .apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_file, "Show extensions",
                "main.py or main", showExtensions ? "On" : "Off",
                ui.accent, () -> {
                    showExtensions = !showExtensions;
                    prefs.edit().putBoolean("showExtensions",
                            showExtensions).apply();
                    active().adapter.notifyDataSetChanged();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_folder, "Folder sizes",
                "Recursive size in list (slower)",
                folderSizes ? "On" : "Off", ui.accent, () -> {
                    folderSizes = !folderSizes;
                    prefs.edit().putBoolean("folderSizes", folderSizes)
                            .apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_trash, "Confirm delete",
                "Ask before moving to trash",
                confirmDelete ? "On" : "Off", ui.accent, () -> {
                    confirmDelete = !confirmDelete;
                    prefs.edit().putBoolean("confirmDelete", confirmDelete)
                            .apply();
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("EDITOR"));
        int editorFont = prefs.getInt("editorFont", 13);
        content.addView(ui.flatRow(R.drawable.ic_font_size,
                "Editor font size", null, String.valueOf(editorFont),
                ui.accent, () -> {
                    int next = editorFont >= 20 ? 11 : editorFont + 1;
                    prefs.edit().putInt("editorFont", next).apply();
                    showSettingsScreen();
                }));
        boolean editorWrap = prefs.getBoolean("editorWrap", true);
        content.addView(ui.flatRow(R.drawable.ic_wrap, "Editor word wrap",
                null, editorWrap ? "On" : "Off", ui.accent, () -> {
                    prefs.edit().putBoolean("editorWrap", !editorWrap)
                            .apply();
                    showSettingsScreen();
                }));
        boolean editorLines = prefs.getBoolean("editorLineNumbers", true);
        content.addView(ui.flatRow(R.drawable.ic_list,
                "Editor line numbers", null, editorLines ? "On" : "Off",
                ui.accent, () -> {
                    prefs.edit().putBoolean("editorLineNumbers",
                            !editorLines).apply();
                    showSettingsScreen();
                }));
        boolean editorHighlight = prefs.getBoolean("editorHighlight",
                true);
        content.addView(ui.flatRow(R.drawable.ic_code,
                "Syntax highlighting", null,
                editorHighlight ? "On" : "Off", ui.accent, () -> {
                    prefs.edit().putBoolean("editorHighlight",
                            !editorHighlight).apply();
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("ARCHIVES"));
        String archiveFormat = prefs.getString("archiveFormat", "zip");
        content.addView(ui.flatRow(R.drawable.ic_archive,
                "Default archive format", null,
                archiveFormat.toUpperCase(Locale.ROOT), ui.accent, () -> {
                    Ui.Sheet sheet = ui.floatingTools(this,
                            "Default archive format", null);
                    for (String format : new String[]{"zip", "tar.gz",
                            "tar.bz2", "tar.xz", "7z", "tar"}) {
                        sheet.content.addView(ui.flatRow(
                                R.drawable.ic_archive,
                                format.toUpperCase(Locale.ROOT), null,
                                archiveFormat.equals(format) ? "✓" : null,
                                ui.accent, () -> {
                                    sheet.dismiss();
                                    prefs.edit().putString("archiveFormat",
                                            format).apply();
                                    showSettingsScreen();
                                }));
                    }
                    sheet.dialog.show();
                }));
        int compression = prefs.getInt("compressionLevel", 6);
        content.addView(ui.flatRow(R.drawable.ic_compress,
                "Compression level", "1 fast - 9 smallest",
                String.valueOf(compression), ui.accent, () -> {
                    int next = compression >= 9 ? 1 : compression + 1;
                    prefs.edit().putInt("compressionLevel", next).apply();
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("STORAGE"));
        content.addView(ui.flatRow(R.drawable.ic_storage,
                "All-files access",
                hasStorageAccess() ? "Granted" : "Not granted", null,
                ui.accent, this::requestStorageAccess));
        content.addView(ui.flatRow(R.drawable.ic_sd, "External storage",
                "SD, USB, SAF volumes", null, ui.accent, () -> {
                    pushOverlay(this::showSettingsScreen);
                    showExternalStorage();
                }));
        content.addView(ui.flatRow(R.drawable.ic_plus, "Add storage",
                "External, Android/data, obb, FTP, SFTP, WebDAV", null,
                ui.accent, this::showAddStorage));
        int trashDays = prefs.getInt("trashAutoCleanDays", 30);
        content.addView(ui.flatRow(R.drawable.ic_trash_bin,
                "Trash auto-clean",
                trashDays <= 0 ? "Never" : "After " + trashDays + " days",
                FileOps.trashItems().size() + " in trash", ui.accent,
                () -> {
                    int[] options = {0, 7, 14, 30, 60, 90};
                    int next = options[0];
                    for (int i = 0; i < options.length; i++) {
                        if (options[i] == trashDays
                                && i + 1 < options.length) {
                            next = options[i + 1];
                        }
                    }
                    prefs.edit().putInt("trashAutoCleanDays", next)
                            .apply();
                    autoCleanTrash();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_trash_bin, "Open trash",
                FileOps.trashItems().size() + " items", null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showTrashScreen();
                }));

        content.addView(ui.sectionHeader("ROOT"));
        boolean rootMode = prefs.getBoolean("rootMode", true);
        content.addView(ui.flatRow(R.drawable.ic_root, "Root mode",
                "Allow su detection and root browsing",
                rootMode ? "On" : "Off", ui.accent, () -> {
                    prefs.edit().putBoolean("rootMode", !rootMode).apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_root, "Root status",
                prefs.getBoolean("rootGranted", false)
                        ? "Root granted" : "Not granted / unchecked",
                null, ui.accent, () -> {
                    if (!prefs.getBoolean("rootMode", true)) {
                        toast("Root mode is off");
                        return;
                    }
                    pushOverlay(this::showSettingsScreen);
                    showRootScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_terminal, "Root terminal",
                "su shell", null, ui.accent,
                () -> openTerminal(currentDir(), true, false)));

        content.addView(ui.sectionHeader("NETWORK"));
        int ftpPort = prefs.getInt("ftpPort", 2121);
        content.addView(ui.flatRow(R.drawable.ic_server, "FTP server port",
                Servers.ftpInfo(), String.valueOf(ftpPort), ui.accent,
                () -> inputDialog("FTP server port", null, "2121",
                        String.valueOf(ftpPort), "Save", value -> {
                            try {
                                int port = Integer.parseInt(value);
                                if (port < 1024 || port > 65535) {
                                    toast("Use 1024-65535");
                                    return;
                                }
                                prefs.edit().putInt("ftpPort", port)
                                        .apply();
                                showSettingsScreen();
                            } catch (Exception e) {
                                toast("Invalid port");
                            }
                        })));
        content.addView(ui.flatRow(R.drawable.ic_key, "FTP credentials",
                prefs.getString("ftpUser", "pakra") + " / password set",
                null, ui.accent,
                () -> inputDialog("FTP username", null, "pakra",
                        prefs.getString("ftpUser", "pakra"), "Continue",
                        user -> passwordDialog("FTP password", null,
                                pass -> {
                                    prefs.edit()
                                            .putString("ftpUser", user)
                                            .putString("ftpPass", pass)
                                            .apply();
                                    toast("FTP credentials saved");
                                    showSettingsScreen();
                                }))));
        int httpPort = prefs.getInt("httpPort", 8080);
        content.addView(ui.flatRow(R.drawable.ic_cloud,
                "Wi-Fi transfer port", Servers.httpInfo(),
                String.valueOf(httpPort), ui.accent,
                () -> inputDialog("Wi-Fi transfer port", null, "8080",
                        String.valueOf(httpPort), "Save", value -> {
                            try {
                                int port = Integer.parseInt(value);
                                if (port < 1024 || port > 65535) {
                                    toast("Use 1024-65535");
                                    return;
                                }
                                prefs.edit().putInt("httpPort", port)
                                        .apply();
                                showSettingsScreen();
                            } catch (Exception e) {
                                toast("Invalid port");
                            }
                        })));
        content.addView(ui.flatRow(R.drawable.ic_server, "Servers",
                "Start or stop FTP and Wi-Fi transfer", null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showServersScreen();
                }));

        content.addView(ui.sectionHeader("SECURITY"));
        boolean vaultLock = prefs.getBoolean("vaultLock", false);
        content.addView(ui.flatRow(R.drawable.ic_lock, "Vault lock",
                "Require device lock before opening Vault",
                vaultLock ? "On" : "Off", ui.accent, () -> {
                    prefs.edit().putBoolean("vaultLock", !vaultLock)
                            .apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_lock, "Open vault",
                "AES-256-GCM encrypt and decrypt", null, ui.accent,
                this::showVaultScreen));
        content.addView(ui.flatRow(R.drawable.ic_key, "Signing keystore",
                "Generate a new RSA keystore in Download/Pakra", null,
                ui.accent, this::promptGenerateKeystore));

        content.addView(ui.sectionHeader("MAINTENANCE"));
        content.addView(ui.flatRow(R.drawable.ic_clean,
                "Clear thumbnail cache", null, null, ui.accent, () -> {
                    Thumbs.clearCache();
                    toast("Thumbnail cache cleared");
                }));
        content.addView(ui.flatRow(R.drawable.ic_history,
                "Clear recent and history", null, null, ui.accent, () -> {
                    FileOps.clearRecent(this);
                    toast("Cleared");
                }));
        content.addView(ui.flatRow(R.drawable.ic_clean, "Clear app cache",
                FileOps.formatSize(FileOps.sizeRecursive(getCacheDir())),
                null, ui.accent, () -> runWithProgress(
                        "Clearing cache...", () -> {
                            File[] files = getCacheDir().listFiles();
                            if (files != null) {
                                for (File f : files) {
                                    FileOps.deleteRecursive(f);
                                }
                            }
                            uiHandler.post(this::showSettingsScreen);
                            return "Cache cleared";
                        })));
        content.addView(ui.flatRow(R.drawable.ic_refresh,
                "Reset all settings", "Preferences back to defaults",
                null, ui.danger,
                () -> confirmDialog("Reset settings?",
                        "Theme, view, sort, servers and all Pakra "
                                + "preferences return to defaults. Files "
                                + "and trash stay untouched.",
                        "Reset", () -> {
                            prefs.edit().clear().apply();
                            toast("Settings reset");
                            recreate();
                        })));

        content.addView(ui.sectionHeader("MORE TOOLS"));
        content.addView(ui.flatRow(R.drawable.ic_eye,
                "Hide extra toolbox",
                "Hide the 12 extra tools in Tools and drawer",
                prefs.getBoolean("hideTools", false) ? "On" : "Off",
                ui.accent, () -> {
                    boolean next = !prefs.getBoolean("hideTools", false);
                    prefs.edit().putBoolean("hideTools", next).apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_refresh, "Check updates",
                "Latest Pakra release on GitHub", null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showUpdaterScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_save, "Export settings",
                "Save to Download/Pakra/pakra-settings.json", null,
                ui.accent, this::exportSettingsAction));
        content.addView(ui.flatRow(R.drawable.ic_folder_open,
                "Import settings", "Pick a pakra-settings.json file",
                null, ui.accent, this::importSettingsAction));
        content.addView(ui.flatRow(R.drawable.ic_root, "Shizuku status",
                "Privileged shell and Android/data access", null,
                ui.accent, () -> {
                    pushOverlay(this::showSettingsScreen);
                    showShizukuScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_server, "SMB client",
                "Windows and Samba shares (SMB2/SMB3)", null,
                ui.accent, this::promptSmb));
        content.addView(ui.flatRow(R.drawable.ic_archive,
                "Archive support", "Formats Pakra can open and create",
                null, ui.accent, () -> showReportText("Archive support",
                        MiscAdvanced.archiveSupportNote())));
        content.addView(ui.flatRow(R.drawable.ic_star, "Plugins",
                PluginApi.discover(this).size() + " plugin(s) installed",
                null, ui.accent, () -> {
                    pushOverlay(this::showSettingsScreen);
                    showPluginsScreen();
                }));
        content.addView(ui.sectionHeader("ABOUT"));
        content.addView(ui.flatRow(R.drawable.ic_info, "About Pakra",
                "V0.6.5 - powered by J4K iTeach", null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showAboutScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_info, "Crash report",
                CrashReport.read(this) == null
                        ? "No crash saved - tap after a crash to copy it"
                        : "Saved crash found - tap to copy exact error",
                null, ui.accent, this::showCrashReport));
        content.addView(ui.flatRow(R.drawable.ic_phone, "Device info",
                Build.MANUFACTURER + " " + Build.MODEL, null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showDeviceInfoScreen();
                }));
        stagger(content);
    }


    // ---- V0.3 platform integration: reports, pickers, routing -------------------

    private interface TextWork {
        String run() throws Exception;
    }

    private interface TwoInput {
        void accept(String first, String second);
    }

    private String extOf(File file) {
        return LanguageIcons.extension(file.getName())
                .toLowerCase(Locale.ROOT);
    }

    private boolean isApkFile(File file) {
        String ext = extOf(file);
        return ext.equals("apk") || ext.equals("aab") || ext.equals("apks")
                || ext.equals("xapk") || ext.equals("apkm");
    }

    private boolean isBinaryFile(File file) {
        String ext = extOf(file);
        return ext.equals("exe") || ext.equals("dll") || ext.equals("sys")
                || ext.equals("ocx") || ext.equals("so")
                || ext.equals("elf");
    }

    private boolean isAudioFile(File file) {
        String ext = extOf(file);
        return ext.equals("mp3") || ext.equals("wav") || ext.equals("flac")
                || ext.equals("ogg") || ext.equals("m4a")
                || ext.equals("aac") || ext.equals("opus")
                || ext.equals("wma") || ext.equals("mid")
                || ext.equals("midi") || ext.equals("amr");
    }

    private boolean isVideoFile(File file) {
        String ext = extOf(file);
        return ext.equals("mp4") || ext.equals("mkv") || ext.equals("avi")
                || ext.equals("mov") || ext.equals("webm")
                || ext.equals("3gp") || ext.equals("flv")
                || ext.equals("wmv") || ext.equals("m4v");
    }

    private boolean isOfficeFile(File file) {
        String ext = extOf(file);
        return ext.equals("docx") || ext.equals("xlsx")
                || ext.equals("pptx") || ext.equals("epub");
    }

    private File pakraDownloadDir() {
        File dir = new File(Environment.getExternalStorageDirectory(),
                "Download/Pakra");
        dir.mkdirs();
        return dir;
    }

    /** Run a text-producing task in background, show via ReportActivity
     *  through a cache file so large reports never hit intent limits. */
    private void showReport(String title, TextWork work) {
        io.execute(() -> {
            String body;
            try {
                body = work.run();
                if (body == null) body = "(empty report)";
            } catch (Exception e) {
                body = "Failed: " + e.getMessage();
            }
            String finalBody = body;
            uiHandler.post(() -> showReportText(title, finalBody));
        });
        toast("Preparing report...");
    }

    private void showReportText(String title, String body) {
        io.execute(() -> {
            try {
                File cache = new File(getCacheDir(),
                        "report_" + System.currentTimeMillis() + ".txt");
                Files.write(cache.toPath(),
                        body.getBytes(StandardCharsets.UTF_8));
                uiHandler.post(() -> {
                    Intent intent = new Intent(this, ReportActivity.class);
                    intent.putExtra(ReportActivity.EXTRA_TITLE, title);
                    intent.putExtra(ReportActivity.EXTRA_FILE,
                            cache.getAbsolutePath());
                    startActivity(intent);
                    overridePendingTransition(R.anim.screen_enter,
                            R.anim.screen_exit);
                });
            } catch (Exception e) {
                uiHandler.post(() -> infoDialog(title, body));
            }
        });
    }

    /** Pick any file; a cache copy is handed to the action. */
    private void pickFile(java.util.function.Consumer<File> action) {
        pendingFilePick = action;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_PICK_FILE);
        } catch (Exception e) {
            pendingFilePick = null;
            toast("No file picker available");
        }
    }

    private void promptTwo(String title, String message, String hint1,
                           String value1, String hint2, String value2,
                           String actionLabel, TwoInput action) {
        LinearLayout content = dialogContent(title, message);
        EditText first = plainInput(hint1, value1);
        EditText second = plainInput(hint2, value2);
        content.addView(first);
        content.addView(ui.divider());
        content.addView(second);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", actionLabel},
                new Runnable[]{null, () -> action.accept(
                        first.getText().toString().trim(),
                        second.getText().toString().trim())});
        dialog.show();
        first.requestFocus();
    }

    private void openAnalyzer(File file) {
        Intent intent = new Intent(this, AnalyzerActivity.class);
        intent.putExtra(AnalyzerActivity.EXTRA_PATH,
                file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openMedia(File file) {
        Intent intent = new Intent(this, MediaPlayerActivity.class);
        intent.putExtra(MediaPlayerActivity.EXTRA_PATH,
                file.getAbsolutePath());
        if (file.getParentFile() != null) {
            intent.putExtra(MediaPlayerActivity.EXTRA_PLAYLIST_DIR,
                    file.getParentFile().getAbsolutePath());
        }
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openSvg(File file) {
        Intent intent = new Intent(this, SvgActivity.class);
        intent.putExtra(SvgActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openExtraTool(String mode) {
        Intent intent = new Intent(this, ExtraToolsActivity.class);
        intent.putExtra(ExtraToolsActivity.EXTRA_TOOL, mode);
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openOffice(File file) {
        String ext = extOf(file);
        showReport(file.getName(), () -> {
            if (ext.equals("docx")) return OfficeEpub.docxText(file);
            if (ext.equals("xlsx")) return OfficeEpub.xlsxText(file);
            if (ext.equals("pptx")) return OfficeEpub.pptxText(file);
            if (ext.equals("epub")) {
                OfficeEpub.EpubBook book = OfficeEpub.epub(file);
                StringBuilder sb = new StringBuilder();
                sb.append(book.title).append('\n');
                if (!book.author.isEmpty()) {
                    sb.append("by ").append(book.author).append('\n');
                }
                sb.append(book.chapters.size()).append(" chapter(s)\n");
                for (String[] chapter : book.chapters) {
                    sb.append("\n\n== ").append(chapter[0])
                            .append(" ==\n\n").append(chapter[1]);
                }
                return sb.toString();
            }
            return "Unsupported document type: ." + ext
                    + "\nPakra reads DOCX, XLSX, PPTX and EPUB.";
        });
    }

    private void showApkToolsHint() {
        LinearLayout content = overlayScreen("APK tools",
                "Manifest, DEX, edit, compare, clone, re-sign");
        overlayNote(content, "Tap any APK file to open the full APK "
                + "tools panel, or pick one here. Hold an APK and tap "
                + "APK tools for the same panel.");
        content.addView(ui.flatRow(R.drawable.ic_apk, "Pick an APK",
                "APK, AAB, APKS, XAPK or APKM", null, ui.accent,
                () -> pickFile(this::showApkSheet)));
        content.addView(ui.flatRow(R.drawable.ic_apps, "App manager",
                "Extract an installed app's APK first", null, ui.accent,
                this::showAppManagerScreen));
        stagger(content);
    }

    private void showBundleHint() {
        LinearLayout content = overlayScreen("Bundle / splits",
                "AAB, APKS, XAPK and APKM");
        overlayNote(content, "Tap a bundle file to inspect its splits, "
                + "then use Merge splits in APK tools to combine them "
                + "into one installable APK.");
        content.addView(ui.flatRow(R.drawable.ic_archive, "Pick a bundle",
                null, null, ui.accent,
                () -> pickFile(this::showApkSheet)));
        stagger(content);
    }

    private void showBinaryHint() {
        LinearLayout content = overlayScreen("Binary analyzer",
                "EXE, DLL, SYS, OCX, SO and ELF");
        overlayNote(content, "Tap a binary file to analyze it. Hold it "
                + "for Binary advanced tools: disassembly, packer "
                + "detector, VirusTotal, PE resources and DLL tree.");
        content.addView(ui.flatRow(R.drawable.ic_hex, "Pick a binary",
                null, null, ui.accent,
                () -> pickFile(this::openAnalyzer)));
        stagger(content);
    }

    private void showBinaryAdvanced(final File file) {
        Ui.Sheet sheet = ui.floatingTools(this, file.getName(),
                "Binary advanced tools");
        ui.sheetRow(sheet, R.drawable.ic_hex, "Analyze binary",
                "Headers, sections, imports, strings",
                () -> openAnalyzer(file));
        ui.sheetRow(sheet, R.drawable.ic_code, "Disassembly (lite)",
                "x86/x64/ARM listing from an offset",
                () -> inputDialog("Disassemble",
                        "File offset in bytes (decimal or 0x hex)",
                        "0", "0", "Disassemble", value -> {
                            long offset = 0;
                            try {
                                offset = value.startsWith("0x")
                                        || value.startsWith("0X")
                                        ? Long.parseLong(
                                                value.substring(2), 16)
                                        : Long.parseLong(value);
                            } catch (Exception ignored) {
                            }
                            final long at = offset;
                            showReport("Disassembly - " + file.getName(),
                                    () -> BinaryAdvanced
                                            .disassembleLite(file, at,
                                                    400));
                        }));
        ui.sheetRow(sheet, R.drawable.ic_search, "Packer detector",
                "UPX and other packer signatures",
                () -> showReport("Packer - " + file.getName(),
                        () -> BinaryAdvanced.packerDetector(file)));
        ui.sheetRow(sheet, R.drawable.ic_cloud, "VirusTotal lookup",
                "Open this file's hash on VirusTotal",
                () -> io.execute(() -> {
                    String url = BinaryAdvanced.virusTotalUrl(file);
                    uiHandler.post(() -> {
                        if (url == null || url.isEmpty()) {
                            toast("Could not hash this file");
                        } else {
                            openUrl(url);
                        }
                    });
                }));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract PE resources",
                "Icons, dialogs and version info to Download/Pakra",
                () -> runWithProgress("Extracting resources...", () -> {
                    File dir = new File(pakraDownloadDir(),
                            FileOps.stem(file.getName()) + "-resources");
                    int count = BinaryAdvanced
                            .extractPeResources(file, dir);
                    return "Extracted " + count + " resource(s) to "
                            + dir.getAbsolutePath();
                }));
        ui.sheetRow(sheet, R.drawable.ic_list, "DLL dependency tree",
                "Imported DLLs resolved beside this file",
                () -> showReport("DLL tree - " + file.getName(),
                        () -> BinaryAdvanced.dllDependencyTree(file,
                                file.getParentFile())));
        ui.sheetRow(sheet, R.drawable.ic_checksum, "SHA-256 speed test",
                null, () -> showReport("SHA-256 speed - " + file.getName(),
                        () -> MiscAdvanced.sha256SpeedTest(file)));
        sheet.dialog.show();
    }

    // ---- plugins -----------------------------------------------------------------

    private void showPluginsForFile(final File file) {
        io.execute(() -> {
            List<PluginApi.Plugin> plugins = PluginApi.discover(this);
            uiHandler.post(() -> {
                Ui.Sheet sheet = ui.floatingTools(this,
                        "Plugins for " + file.getName(),
                        plugins.isEmpty()
                                ? "No Pakra plugins installed"
                                : plugins.size() + " plugin(s)");
                if (plugins.isEmpty()) {
                    ui.sheetRow(sheet, R.drawable.ic_info,
                            "About plugins",
                            "Apps declaring the Pakra plugin action "
                                    + "appear here",
                            this::showPluginsScreen);
                }
                for (PluginApi.Plugin plugin : plugins) {
                    final PluginApi.Plugin item = plugin;
                    ui.sheetRow(sheet, R.drawable.ic_star, item.label,
                            item.description.isEmpty()
                                    ? item.packageName
                                    : item.description,
                            () -> {
                                try {
                                    startActivity(PluginApi
                                            .buildInvokeIntent(item, file,
                                                    null));
                                } catch (Exception e) {
                                    toast("Plugin failed: "
                                            + e.getMessage());
                                }
                            });
                }
                sheet.dialog.show();
            });
        });
    }

    private void showPluginsScreen() {
        LinearLayout content = overlayScreen("Plugins",
                "Pakra plugin API v" + PluginApi.API_VERSION);
        overlayNote(content, "Plugins are other apps that declare the "
                + "Pakra plugin action. Hold any file and tap Plugins "
                + "for this file to send it to a plugin.");
        io.execute(() -> {
            List<PluginApi.Plugin> plugins = PluginApi.discover(this);
            uiHandler.post(() -> {
                if (plugins.isEmpty()) {
                    overlayNote(content,
                            "No Pakra plugins are installed yet.");
                }
                for (PluginApi.Plugin plugin : plugins) {
                    content.addView(ui.flatRow(R.drawable.ic_star,
                            plugin.label,
                            plugin.packageName + "  -  API "
                                    + plugin.apiVersion
                                    + (plugin.description.isEmpty() ? ""
                                            : "  -  " + plugin.description),
                            null, ui.accent, () -> pickFile(file -> {
                                try {
                                    startActivity(PluginApi
                                            .buildInvokeIntent(plugin,
                                                    file, null));
                                } catch (Exception e) {
                                    toast("Plugin failed: "
                                            + e.getMessage());
                                }
                            })));
                }
                stagger(content);
            });
        });
    }

    // ---- transfer queue ------------------------------------------------------------

    private void showQueuePolicy(final List<File> sources,
                                 final boolean move, final File destDir) {
        if (sources.isEmpty()) {
            toast("Nothing to queue");
            return;
        }
        Ui.Sheet sheet = ui.floatingTools(this,
                (move ? "Queue move" : "Queue copy") + " ("
                        + sources.size() + ")",
                "To " + destDir.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_copy, "Keep both",
                "Rename on name conflict", () -> enqueueQueue(sources,
                        move, destDir,
                        TransferQueue.ConflictPolicy.KEEP_BOTH));
        ui.sheetRow(sheet, R.drawable.ic_refresh, "Overwrite",
                "Replace existing files", () -> enqueueQueue(sources,
                        move, destDir,
                        TransferQueue.ConflictPolicy.OVERWRITE));
        ui.sheetRow(sheet, R.drawable.ic_close, "Skip existing",
                "Leave existing files untouched",
                () -> enqueueQueue(sources, move, destDir,
                        TransferQueue.ConflictPolicy.SKIP));
        ui.sheetRow(sheet, R.drawable.ic_list, "Open transfer queue",
                null, this::showTransferQueueScreen);
        sheet.dialog.show();
    }

    private void enqueueQueue(List<File> sources, boolean move,
                              File destDir,
                              TransferQueue.ConflictPolicy policy) {
        long id = move
                ? TransferQueue.enqueueMove(sources, destDir, policy)
                : TransferQueue.enqueueCopy(sources, destDir, policy);
        clipboard.clear();
        selected.clear();
        updateBottomBar();
        updateSummary();
        toast("Queued job #" + id + " - see Transfer queue");
    }

    private void showTransferQueueScreen() {
        LinearLayout content = overlayScreen("Transfer queue",
                "Background copy and move jobs");
        final int token = screenToken;
        List<TransferQueue.Job> jobs = TransferQueue.jobs();
        if (jobs.isEmpty()) {
            overlayNote(content, "No jobs yet. Select files, then Queue "
                    + "copy or Queue move, or hold a file and queue it "
                    + "into the current folder.");
        }
        content.addView(ui.flatRow(R.drawable.ic_refresh, "Refresh",
                null, null, ui.accent, this::showTransferQueueScreen));
        if (!jobs.isEmpty()) {
            content.addView(ui.flatRow(R.drawable.ic_clean,
                    "Clear finished", null, null, ui.accent, () -> {
                        TransferQueue.clearFinished();
                        showTransferQueueScreen();
                    }));
        }
        for (TransferQueue.Job job : jobs) {
            final TransferQueue.Job item = job;
            String detail = item.status.name() + "  -  " + item.percent()
                    + "%  -  " + FileOps.formatSize(item.bytesDone)
                    + " / " + FileOps.formatSize(item.totalBytes)
                    + "  -  to " + item.destDir.getName()
                    + (item.currentFile == null ? ""
                            : "  -  " + new File(item.currentFile)
                                    .getName())
                    + (item.error == null ? "" : "  -  " + item.error);
            content.addView(ui.flatRow(
                    item.move ? R.drawable.ic_move : R.drawable.ic_copy,
                    item.title(), detail, item.percent() + "%",
                    ui.accent, () -> {
                        Ui.Sheet sheet = ui.floatingTools(this,
                                item.title(), detail);
                        if (item.status
                                == TransferQueue.Status.RUNNING
                                || item.status
                                        == TransferQueue.Status.QUEUED) {
                            ui.sheetRow(sheet, R.drawable.ic_pause,
                                    "Pause", null, () -> {
                                        TransferQueue.pause(item.id);
                                        showTransferQueueScreen();
                                    });
                        }
                        if (item.status
                                == TransferQueue.Status.PAUSED) {
                            ui.sheetRow(sheet, R.drawable.ic_play,
                                    "Resume", null, () -> {
                                        TransferQueue.resume(item.id);
                                        showTransferQueueScreen();
                                    });
                        }
                        if (!item.isTerminal()) {
                            ui.sheetRowTinted(sheet, R.drawable.ic_close,
                                    "Cancel job", null, ui.danger, () -> {
                                        TransferQueue.cancel(item.id);
                                        showTransferQueueScreen();
                                    });
                        }
                        ui.sheetRow(sheet, R.drawable.ic_folder_open,
                                "Open destination",
                                item.destDir.getAbsolutePath(),
                                () -> goTo(item.destDir));
                        sheet.dialog.show();
                    }));
            content.addView(ui.animatedBar(item.percent() / 100f,
                    ui.accent, 5));
        }
        stagger(content);
        if (TransferQueue.isBusy()) {
            uiHandler.postDelayed(() -> {
                if (token == screenToken
                        && overlayHolder.getVisibility() == View.VISIBLE) {
                    showTransferQueueScreen();
                }
            }, 1500);
        }
    }

    // ---- SMB client ------------------------------------------------------------------

    private void promptSmb() {
        inputDialog("SMB client", "Windows / Samba server host or IP",
                "192.168.1.10", prefs.getString("smbHost", ""),
                "Continue", host -> {
                    if (host.isEmpty()) return;
                    inputDialog("SMB share", "Share name on " + host,
                            "Shared", prefs.getString("smbShare", ""),
                            "Continue", share -> {
                                if (share.isEmpty()) return;
                                inputDialog("SMB username",
                                        "Leave empty for guest",
                                        "Username",
                                        prefs.getString("smbUser", ""),
                                        "Continue", user ->
                                                passwordDialog(
                                                        "SMB password",
                                                        null, pass -> {
                                                            prefs.edit()
                                                                    .putString("smbHost", host)
                                                                    .putString("smbShare", share)
                                                                    .putString("smbUser", user)
                                                                    .apply();
                                                            showSmbScreen(host,
                                                                    share,
                                                                    user,
                                                                    pass,
                                                                    "");
                                                        }));
                            });
                });
    }

    private void showSmbScreen(String host, String share, String user,
                               String pass, String path) {
        LinearLayout content = overlayScreen("SMB - " + share,
                host + (path.isEmpty() ? "" : "/" + path));
        TextView note = overlayNote(content, "Connecting...");
        ui.pulse(note);
        io.execute(() -> {
            List<String[]> entries;
            String error = null;
            try {
                entries = SmbClient.list(host, share, path, user, pass);
            } catch (Exception e) {
                entries = new ArrayList<>();
                error = e.getMessage();
            }
            List<String[]> finalEntries = entries;
            String finalError = error;
            uiHandler.post(() -> {
                content.removeView(note);
                if (finalError != null) {
                    overlayNote(content, "SMB failed: " + finalError);
                    content.addView(ui.flatRow(R.drawable.ic_refresh,
                            "Retry", null, null, ui.accent,
                            () -> showSmbScreen(host, share, user, pass,
                                    path)));
                    content.addView(ui.flatRow(R.drawable.ic_info,
                            "SMB support notes", null, null, ui.accent,
                            () -> showReportText("SMB support",
                                    SmbClient.statusText())));
                    return;
                }
                overlayNote(content, finalEntries.size()
                        + " items  -  tap to open/download, hold for tools");
                content.addView(ui.flatRow(R.drawable.ic_download,
                        "Upload from current folder",
                        currentDir().getAbsolutePath(), null, ui.accent,
                        () -> showSmbUploadSheet(host, share, user, pass,
                                path)));
                content.addView(ui.flatRow(R.drawable.ic_new_folder,
                        "New folder", null, null, ui.accent,
                        () -> inputDialog("New SMB folder", null,
                                "Folder name", "", "Create", name -> {
                                    if (name.isEmpty()) return;
                                    String target = path.isEmpty() ? name
                                            : path + "/" + name;
                                    runWithProgress("Creating...", () -> {
                                        SmbClient.mkdir(host, share,
                                                target, user, pass);
                                        uiHandler.post(() ->
                                                showSmbScreen(host, share,
                                                        user, pass, path));
                                        return "Created " + name;
                                    });
                                })));
                if (!path.isEmpty()) {
                    int slash = path.lastIndexOf('/');
                    String parent = slash < 0 ? ""
                            : path.substring(0, slash);
                    content.addView(ui.flatRow(R.drawable.ic_arrow_up,
                            "Parent folder",
                            parent.isEmpty() ? share : parent, null,
                            ui.accent, () -> showSmbScreen(host, share,
                                    user, pass, parent)));
                }
                for (String[] entry : finalEntries) {
                    final String name = entry[0];
                    final boolean dir = "1".equals(entry[1]);
                    long size = 0;
                    try {
                        size = Long.parseLong(entry[2]);
                    } catch (Exception ignored) {
                    }
                    final String child = path.isEmpty() ? name
                            : path + "/" + name;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(ui.dp(18), ui.dp(11), ui.dp(18),
                            ui.dp(11));
                    row.setBackground(ui.ripple());
                    row.setClickable(true);
                    row.addView(ui.icon(dir ? R.drawable.ic_folder
                                    : R.drawable.ic_file, 24,
                            dir ? 0xFFF2A93B : ui.accent));
                    LinearLayout texts = new LinearLayout(this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(ui.dp(16), 0, 0, 0);
                    TextView title = ui.text(name, 15, ui.text, false);
                    title.setSingleLine(true);
                    title.setEllipsize(
                            android.text.TextUtils.TruncateAt.END);
                    texts.addView(title);
                    TextView sub = ui.text(dir ? child
                            : FileOps.formatSize(size) + "  -  " + child,
                            12, ui.muted, false);
                    sub.setSingleLine(true);
                    sub.setEllipsize(
                            android.text.TextUtils.TruncateAt.MIDDLE);
                    texts.addView(sub);
                    row.addView(texts);
                    row.setOnClickListener(v -> {
                        if (dir) {
                            pushOverlay(() -> showSmbScreen(host, share,
                                    user, pass, path));
                            showSmbScreen(host, share, user, pass, child);
                        } else {
                            downloadSmbFile(host, share, user, pass,
                                    child, name);
                        }
                    });
                    row.setOnLongClickListener(v -> {
                        if (haptics) ui.haptic(v);
                        Ui.Sheet sheet = ui.floatingTools(this, name,
                                child);
                        if (!dir) {
                            ui.sheetRow(sheet, R.drawable.ic_download,
                                    "Download here",
                                    currentDir().getAbsolutePath(),
                                    () -> downloadSmbFile(host, share,
                                            user, pass, child, name));
                        }
                        ui.sheetRow(sheet, R.drawable.ic_copy_path,
                                "Copy path", null,
                                () -> copyToClipboard(child));
                        ui.sheetRowTinted(sheet, R.drawable.ic_trash,
                                "Delete on server", null, ui.danger,
                                () -> confirmDialog("Delete on server?",
                                        child, "Delete",
                                        () -> runWithProgress(
                                                "Deleting...", () -> {
                                                    SmbClient.delete(host,
                                                            share, child,
                                                            user, pass);
                                                    uiHandler.post(() ->
                                                            showSmbScreen(
                                                                    host,
                                                                    share,
                                                                    user,
                                                                    pass,
                                                                    path));
                                                    return "Deleted " + name;
                                                })));
                        sheet.dialog.show();
                        return true;
                    });
                    ui.pressable(row);
                    content.addView(row);
                }
                stagger(content);
            });
        });
    }

    private void downloadSmbFile(String host, String share, String user,
                                 String pass, String remote, String name) {
        File dest = ZipTools.uniqueFile(new File(currentDir(), name));
        runWithProgress("Downloading " + name + "...", () -> {
            SmbClient.download(host, share, remote, user, pass, dest);
            return "Downloaded " + dest.getName() + " ("
                    + FileOps.formatSize(dest.length()) + ")";
        });
    }

    private void showSmbUploadSheet(String host, String share, String user,
                                    String pass, String remoteDir) {
        Ui.Sheet sheet = ui.floatingTools(this, "Upload to SMB",
                remoteDir.isEmpty() ? share : remoteDir);
        File[] files = currentDir().listFiles();
        if (files != null) {
            Arrays.sort(files, Comparator.comparing(
                    f -> f.getName().toLowerCase(Locale.ROOT)));
            for (File f : files) {
                if (!f.isFile()) continue;
                final File file = f;
                ui.sheetRow(sheet, R.drawable.ic_file, file.getName(),
                        FileOps.formatSize(file.length()),
                        () -> runWithProgress("Uploading...", () -> {
                            SmbClient.upload(host, share, remoteDir,
                                    user, pass, file);
                            return "Uploaded " + file.getName();
                        }));
            }
        }
        sheet.dialog.show();
    }

    // ---- Shizuku -----------------------------------------------------------------------

    private void showShizukuScreen() {
        LinearLayout content = overlayScreen("Shizuku",
                "Privileged shell without root");
        overlayNote(content, ShizukuTools.statusText(this));
        content.addView(ui.flatRow(R.drawable.ic_check,
                "Request permission",
                "Allow Pakra in the Shizuku dialog", null, ui.accent,
                () -> {
                    ShizukuTools.requestPermission(1001);
                    toast("Check the Shizuku permission dialog");
                }));
        content.addView(ui.flatRow(R.drawable.ic_open_with,
                "Open Shizuku app", null, null, ui.accent, () -> {
                    Intent intent = getPackageManager()
                            .getLaunchIntentForPackage(
                                    "moe.shizuku.privileged.api");
                    if (intent != null) startActivity(intent);
                    else toast("Shizuku app is not installed");
                }));
        content.addView(ui.flatRow(R.drawable.ic_folder,
                "Browse Android/data",
                "/storage/emulated/0/Android/data", null, ui.accent,
                () -> showShizukuDir(
                        "/storage/emulated/0/Android/data")));
        content.addView(ui.flatRow(R.drawable.ic_folder,
                "Browse Android/obb",
                "/storage/emulated/0/Android/obb", null, ui.accent,
                () -> showShizukuDir("/storage/emulated/0/Android/obb")));
        content.addView(ui.flatRow(R.drawable.ic_terminal,
                "Run shell command", "As shell (uid 2000) via Shizuku",
                null, ui.accent, () -> inputDialog("Shizuku shell",
                        null, "id; ls /storage/emulated/0", "",
                        "Run", command -> {
                            if (command.isEmpty()) return;
                            showReport("Shizuku: " + command,
                                    () -> ShizukuTools
                                            .execShell(command));
                        })));
        content.addView(ui.flatRow(R.drawable.ic_refresh, "Refresh status",
                null, null, ui.accent, this::showShizukuScreen));
        stagger(content);
    }

    private void showShizukuDir(String path) {
        LinearLayout content = overlayScreen("Shizuku files", path);
        TextView note = overlayNote(content, "Listing via Shizuku...");
        io.execute(() -> {
            List<String> names;
            String error = null;
            try {
                names = ShizukuTools.listDir(path);
            } catch (Exception e) {
                names = new ArrayList<>();
                error = e.getMessage();
            }
            List<String> finalNames = names;
            String finalError = error;
            uiHandler.post(() -> {
                content.removeView(note);
                if (finalError != null) {
                    overlayNote(content, finalError);
                    content.addView(ui.flatRow(R.drawable.ic_info,
                            "Shizuku status and setup", null, null,
                            ui.accent, this::showShizukuScreen));
                    return;
                }
                String parent = new File(path).getParent();
                if (parent != null) {
                    content.addView(ui.flatRow(R.drawable.ic_arrow_up,
                            "Parent folder", parent, null, ui.accent,
                            () -> showShizukuDir(parent)));
                }
                for (String raw : finalNames) {
                    final boolean dir = raw.endsWith("/");
                    String clean = raw;
                    while (clean.endsWith("/") || clean.endsWith("@")) {
                        clean = clean.substring(0, clean.length() - 1);
                    }
                    final String name = clean;
                    final String child = path + "/" + name;
                    content.addView(ui.flatRow(
                            dir ? R.drawable.ic_folder
                                    : R.drawable.ic_file,
                            name, child, dir ? "folder" : null, ui.accent,
                            () -> {
                                if (dir) {
                                    pushOverlay(() ->
                                            showShizukuDir(path));
                                    showShizukuDir(child);
                                } else {
                                    showReport(name,
                                            () -> ShizukuTools.execShell(
                                                    "ls -l "
                                                            + RootTools
                                                                    .shellQuote(
                                                                            child)));
                                }
                            }));
                }
                stagger(content);
            });
        });
    }

    // ---- cloud / Nextcloud / LAN / script / translator / updater ------------------------

    private void promptNextcloud() {
        inputDialog("Nextcloud server", "Your Nextcloud address",
                "https://cloud.example.com",
                prefs.getString("nextcloudServer", ""), "Continue",
                server -> {
                    if (server.isEmpty()) return;
                    inputDialog("Nextcloud username", null, "Username",
                            prefs.getString("nextcloudUser", ""),
                            "Continue", user -> passwordDialog(
                                    "Nextcloud password",
                                    "Use an app password if two-factor "
                                            + "login is on", pass -> {
                                        prefs.edit()
                                                .putString(
                                                        "nextcloudServer",
                                                        server)
                                                .putString("nextcloudUser",
                                                        user)
                                                .apply();
                                        String url = PlatformAdvanced
                                                .nextcloudWebDavUrl(server,
                                                        user);
                                        showNetworkScreen("WebDAV", url, 0,
                                                user, pass, url);
                                    }));
                });
    }

    private void showCloudScreen() {
        LinearLayout content = overlayScreen("Cloud storage",
                "Nextcloud and WebDAV work in Pakra");
        content.addView(ui.flatRow(R.drawable.ic_cloud,
                "Connect Nextcloud", "Through WebDAV", null, ui.accent,
                this::promptNextcloud));
        content.addView(ui.flatRow(R.drawable.ic_cloud, "WebDAV client",
                "Any WebDAV server", null, ui.accent,
                () -> promptNetworkConnect("WebDAV")));
        content.addView(ui.flatRow(R.drawable.ic_info, "Cloud guide",
                "What works, what needs their own apps", null, ui.accent,
                () -> showReportText("Cloud storage in Pakra",
                        PlatformAdvanced.cloudGuide())));
        String[] links = PlatformAdvanced.cloudLinks();
        for (int i = 0; i + 1 < links.length; i += 2) {
            final String url = links[i + 1];
            content.addView(ui.flatRow(R.drawable.ic_open_with, links[i],
                    url, null, ui.accent, () -> openUrl(url)));
        }
        stagger(content);
    }

    private void showLanScreen() {
        LinearLayout content = overlayScreen("LAN discovery",
                "Devices on your Wi-Fi network");
        String prefix = PlatformAdvanced.localSubnetPrefix(this);
        overlayNote(content, "Probes ports 21, 22, 80, 443, 445 and "
                + "8080 on every address in your subnet. Only your own "
                + "network is scanned; no login is tried.");
        EditText input = plainInput("Subnet, e.g. 192.168.1",
                prefix == null ? "" : prefix);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(ui.dp(18), ui.dp(4), ui.dp(18), ui.dp(4));
        box.addView(input);
        box.addView(ui.divider());
        content.addView(box);
        TextView status = overlayNote(content, "");
        LinearLayout results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        content.addView(ui.flatRow(R.drawable.ic_search, "Scan network",
                null, null, ui.accent, () -> {
                    String subnet = input.getText().toString().trim();
                    if (subnet.isEmpty()) {
                        toast("Enter a subnet like 192.168.1");
                        return;
                    }
                    status.setText("Scanning " + subnet + ".1 - "
                            + subnet + ".254 ...");
                    results.removeAllViews();
                    io.execute(() -> {
                        List<String> found = PlatformAdvanced.scanLan(
                                subnet, 300, (done, total, hit) ->
                                        uiHandler.post(() ->
                                                status.setText("Scanning "
                                                        + done + " / "
                                                        + total)));
                        uiHandler.post(() -> {
                            status.setText(found.isEmpty()
                                    ? "No devices with open service "
                                            + "ports found."
                                    : found.size() + " device(s) found. "
                                            + "Tap one to copy its "
                                            + "address.");
                            for (String line : found) {
                                final String hit = line;
                                String host = line.split("\\s+")[0];
                                results.addView(ui.flatRow(
                                        R.drawable.ic_phone, host, line,
                                        null, ui.accent,
                                        () -> copyToClipboard(host)));
                                if (line.contains("445")) {
                                    results.addView(ui.flatRow(
                                            R.drawable.ic_server,
                                            "Open SMB on " + host, null,
                                            null, ui.accent, () -> {
                                                prefs.edit().putString(
                                                        "smbHost", host)
                                                        .apply();
                                                promptSmb();
                                            }));
                                }
                            }
                        });
                    });
                }));
        content.addView(results);
        stagger(content);
    }

    private void showScriptScreen() {
        LinearLayout content = overlayScreen("Script engine",
                "JavaScript in " + currentDir().getName());
        overlayNote(content, "Scripts run sandboxed inside the current "
                + "folder with the pakra file API. Edit the sample, "
                + "then run it.");
        EditText editor = new EditText(this);
        editor.setText(PlatformAdvanced.SAMPLE_SCRIPT);
        editor.setTextSize(13);
        editor.setTypeface(Typeface.MONOSPACE);
        editor.setTextColor(ui.text);
        editor.setHintTextColor(ui.muted);
        editor.setBackgroundColor(Color.TRANSPARENT);
        editor.setGravity(Gravity.TOP);
        editor.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(10));
        editor.setMinLines(12);
        content.addView(editor);
        content.addView(ui.divider());
        TextView output = overlayNote(content, "Output appears here.");
        output.setTypeface(Typeface.MONOSPACE);
        output.setTextIsSelectable(true);
        File workDir = currentDir();
        content.addView(ui.flatRow(R.drawable.ic_play, "Run script",
                "In " + workDir.getAbsolutePath(), null, ui.accent,
                () -> {
                    String script = editor.getText().toString();
                    output.setText("Running...");
                    io.execute(() -> {
                        String result = PlatformAdvanced.runScript(
                                script, workDir);
                        uiHandler.post(() -> {
                            output.setText(result);
                            loadCurrent();
                        });
                    });
                }));
        content.addView(ui.flatRow(R.drawable.ic_refresh,
                "Load sample script", null, null, ui.accent,
                () -> editor.setText(PlatformAdvanced.SAMPLE_SCRIPT)));
        content.addView(ui.flatRow(R.drawable.ic_save, "Save script",
                "To script.js in this folder", null, ui.accent,
                () -> runWithProgress("Saving script...", () -> {
                    File dest = ZipTools.uniqueFile(
                            new File(workDir, "script.js"));
                    Files.write(dest.toPath(), editor.getText()
                            .toString().getBytes(StandardCharsets.UTF_8));
                    return "Saved " + dest.getName();
                })));
        stagger(content);
    }

    private void showTranslatorScreen() {
        LinearLayout content = overlayScreen("Translator",
                "Offline dictionary translation");
        overlayNote(content, "Uses your own CSV dictionary "
                + "(source,target per line). Longest match wins; "
                + "unknown words stay unchanged.");
        EditText input = new EditText(this);
        input.setHint("Text to translate");
        input.setTextSize(15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setGravity(Gravity.TOP);
        input.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(10));
        input.setMinLines(4);
        content.addView(input);
        content.addView(ui.divider());
        TextView output = overlayNote(content, "Translation appears here.");
        output.setTextIsSelectable(true);
        content.addView(ui.flatRow(R.drawable.ic_edit, "Translate", null,
                null, ui.accent, () -> {
                    String dictCsv = prefs.getString("translatorDict",
                            MiscAdvanced.dictionaryTemplate());
                    java.util.Map<String, String> dict = MiscAdvanced
                            .loadDictionaryCsv(dictCsv);
                    output.setText(MiscAdvanced.translateText(
                            input.getText().toString(), dict)
                            + "\n\n(" + dict.size()
                            + " dictionary entries)");
                }));
        content.addView(ui.flatRow(R.drawable.ic_list, "Edit dictionary",
                "CSV: source,target per line", null, ui.accent,
                this::editDictionary));
        content.addView(ui.flatRow(R.drawable.ic_folder_open,
                "Import dictionary CSV", "Pick a .csv file", null,
                ui.accent, () -> pickFile(file -> io.execute(() -> {
                    try {
                        String csv = new String(Files.readAllBytes(
                                file.toPath()), StandardCharsets.UTF_8);
                        prefs.edit().putString("translatorDict", csv)
                                .apply();
                        uiHandler.post(() -> toast("Dictionary imported: "
                                + MiscAdvanced.loadDictionaryCsv(csv)
                                        .size() + " entries"));
                    } catch (Exception e) {
                        uiHandler.post(() -> toast(
                                "Import failed: " + e.getMessage()));
                    }
                }))));
        content.addView(ui.flatRow(R.drawable.ic_refresh,
                "Reset dictionary to template", null, null, ui.accent,
                () -> {
                    prefs.edit().putString("translatorDict",
                            MiscAdvanced.dictionaryTemplate()).apply();
                    toast("Dictionary reset");
                }));
        stagger(content);
    }

    private void editDictionary() {
        LinearLayout content = dialogContent("Dictionary CSV",
                "One entry per line: source,target");
        EditText editor = new EditText(this);
        editor.setText(prefs.getString("translatorDict",
                MiscAdvanced.dictionaryTemplate()));
        editor.setTextSize(13);
        editor.setTypeface(Typeface.MONOSPACE);
        editor.setTextColor(ui.text);
        editor.setBackgroundColor(Color.TRANSPARENT);
        editor.setGravity(Gravity.TOP);
        editor.setMinLines(10);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(editor);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(320)));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Save dictionary"},
                new Runnable[]{null, () -> {
                    prefs.edit().putString("translatorDict",
                            editor.getText().toString()).apply();
                    toast("Dictionary saved");
                }});
        dialog.show();
    }

    private void showUpdaterScreen() {
        LinearLayout content = overlayScreen("Updates",
                "Pakra V0.6.5 installed");
        TextView note = overlayNote(content,
                "Checking GitHub for the latest release...");
        ui.pulse(note);
        io.execute(() -> {
            try {
                Updater.UpdateInfo info = Updater.checkLatest();
                uiHandler.post(() -> {
                    content.removeView(note);
                    boolean newer = info.isNewerThan("0.6.5");
                    overlayNote(content, (newer
                            ? "Update available: " : "Latest release: ")
                            + info.name
                            + (info.version.isEmpty() ? ""
                                    : "  (V" + info.version + ")")
                            + (info.apkSize > 0 ? "  -  "
                                    + FileOps.formatSize(info.apkSize)
                                    : ""));
                    if (!info.body.isEmpty()) {
                        content.addView(ui.flatRow(R.drawable.ic_info,
                                "Release notes", null, null, ui.accent,
                                () -> showReportText(info.name,
                                        info.body)));
                    }
                    if (info.apkUrl != null) {
                        content.addView(ui.flatRow(
                                R.drawable.ic_download,
                                newer ? "Download and install update"
                                        : "Download latest APK",
                                "To Download/Pakra", null, ui.accent,
                                () -> downloadUpdate(info)));
                    }
                    content.addView(ui.flatRow(R.drawable.ic_cloud,
                            "Open releases page", null, null, ui.accent,
                            () -> openUrl("https://github.com/"
                                    + "J4K-iTeach/Pakra/releases")));
                    stagger(content);
                });
            } catch (Exception e) {
                uiHandler.post(() -> {
                    content.removeView(note);
                    overlayNote(content, "Update check failed: "
                            + e.getMessage());
                    content.addView(ui.flatRow(R.drawable.ic_refresh,
                            "Try again", null, null, ui.accent,
                            this::showUpdaterScreen));
                });
            }
        });
    }

    private void downloadUpdate(Updater.UpdateInfo info) {
        runWithProgress("Downloading update...", () -> {
            File apk = Updater.downloadApk(this, info.apkUrl,
                    pakraDownloadDir(), null);
            uiHandler.post(() -> confirmDialog("Install update?",
                    apk.getName() + " downloaded to Download/Pakra.",
                    "Install", () -> installApk(apk)));
            return "Downloaded " + apk.getName();
        });
    }

    private void exportSettingsAction() {
        runWithProgress("Exporting settings...", () -> {
            File out = MiscAdvanced.exportSettings(this,
                    pakraDownloadDir());
            return "Settings saved to " + out.getAbsolutePath();
        });
    }

    private void importSettingsAction() {
        pickFile(file -> runWithProgress("Importing settings...", () -> {
            String result = MiscAdvanced.importSettings(this, file);
            uiHandler.post(() -> {
                toast("Settings imported - restarting Pakra");
                recreate();
            });
            return result;
        }));
    }

    private void showSearchHistoryScreen() {
        LinearLayout content = overlayScreen("Search history", null);
        List<String> history = MiscAdvanced.searchHistory(this);
        if (history.isEmpty()) {
            overlayNote(content, "No searches yet.");
        }
        for (String query : history) {
            final String item = query;
            content.addView(ui.flatRow(R.drawable.ic_search, item, null,
                    null, ui.accent, () -> {
                        searchQuery = item;
                        MiscAdvanced.saveSearchHistory(this, item);
                        archiveFile = null;
                        searchMode = true;
                        selected.clear();
                        closeOverlay();
                        loadCurrent();
                    }));
        }
        if (!history.isEmpty()) {
            content.addView(ui.flatRow(R.drawable.ic_clean,
                    "Clear search history", null, null, ui.danger,
                    () -> {
                        MiscAdvanced.clearSearchHistory(this);
                        showSearchHistoryScreen();
                    }));
        }
        stagger(content);
    }

    // ---- root advanced ------------------------------------------------------------------

    private void showRemountSheet(boolean rw) {
        Ui.Sheet sheet = ui.floatingTools(this,
                rw ? "Remount read-write" : "Remount read-only",
                "Root required; dynamic partitions may refuse");
        for (String point : new String[]{"/system", "/vendor",
                "/product", "/odm", "/"}) {
            final String mountPoint = point;
            ui.sheetRow(sheet, R.drawable.ic_root, mountPoint, null,
                    () -> confirmDialog(
                            "Remount " + mountPoint + " "
                                    + (rw ? "read-write" : "read-only")
                                    + "?",
                            "This changes the live mount as root.",
                            "Remount",
                            () -> showReport("Remount " + mountPoint,
                                    () -> RootTools.remount(mountPoint,
                                            rw))));
        }
        sheet.dialog.show();
    }

    private void promptRootChmod(String childPath, String parentPath) {
        promptTwo("chmod as root", childPath, "Mode, e.g. 755 or u+x",
                "755", "Recursive? yes / no", "no", "Apply",
                (mode, recursive) -> runWithProgress("chmod...", () -> {
                    RootTools.chmod(childPath, mode,
                            recursive.equalsIgnoreCase("yes"));
                    uiHandler.post(() -> showRootDirScreen(parentPath));
                    return "chmod " + mode + " done";
                }));
    }

    private void promptRootChown(String childPath, String parentPath) {
        promptTwo("chown as root", childPath, "Owner, e.g. root:shell",
                "root:shell", "Recursive? yes / no", "no", "Apply",
                (owner, recursive) -> runWithProgress("chown...", () -> {
                    RootTools.chown(childPath, owner,
                            recursive.equalsIgnoreCase("yes"));
                    uiHandler.post(() -> showRootDirScreen(parentPath));
                    return "chown " + owner + " done";
                }));
    }

    private void promptRootCopyMove(String childPath, String parentPath,
                                    boolean move) {
        inputDialog(move ? "Move as root" : "Copy as root", childPath,
                "Destination path", parentPath, move ? "Move" : "Copy",
                dest -> {
                    if (dest.isEmpty()) return;
                    runWithProgress(move ? "Moving as root..."
                            : "Copying as root...", () -> {
                        if (move) {
                            RootTools.move(childPath, dest);
                        } else {
                            RootTools.copy(childPath, dest, true);
                        }
                        uiHandler.post(() ->
                                showRootDirScreen(parentPath));
                        return (move ? "Moved to " : "Copied to ") + dest;
                    });
                });
    }

    // ---- APK editing helpers ----------------------------------------------------------------

    private byte[] readZipEntryBytes(File apk, String entryName)
            throws IOException {
        try (ZipFile zip = new ZipFile(apk)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) {
                throw new IOException("No " + entryName + " in "
                        + apk.getName());
            }
            try (InputStream in = zip.getInputStream(entry);
                 java.io.ByteArrayOutputStream out =
                         new java.io.ByteArrayOutputStream()) {
                byte[] buffer = new byte[128 * 1024];
                int n;
                while ((n = in.read(buffer)) != -1) {
                    out.write(buffer, 0, n);
                    if (out.size() > 96 * 1024 * 1024) {
                        throw new IOException(entryName
                                + " is too large to edit in memory");
                    }
                }
                return out.toByteArray();
            }
        }
    }

    private String firstDexEntry(File apk) throws IOException {
        try (ZipFile zip = new ZipFile(apk)) {
            if (zip.getEntry("classes.dex") != null) {
                return "classes.dex";
            }
            java.util.Enumeration<? extends ZipEntry> entries =
                    zip.entries();
            while (entries.hasMoreElements()) {
                String name = entries.nextElement().getName();
                if (name.matches("classes\\d*\\.dex")) return name;
            }
        }
        throw new IOException("No classes.dex in " + apk.getName());
    }

    private byte[] readDexBytes(File apk) throws IOException {
        return readZipEntryBytes(apk, firstDexEntry(apk));
    }

    /** Write a copy of the APK with one entry replaced. Stored
     *  entries stay stored (CRC and sizes set), old signature files
     *  are dropped so the copy can be re-signed cleanly. */
    private File zipReplaceEntry(File apk, String entryName,
                                 byte[] newBytes, String suffix)
            throws IOException {
        File dest = ZipTools.uniqueFile(new File(apk.getParentFile(),
                FileOps.stem(apk.getName()) + suffix + ".apk"));
        boolean replaced = false;
        try (ZipFile zip = new ZipFile(apk);
             ZipOutputStream out = new ZipOutputStream(
                     new BufferedOutputStream(
                             new FileOutputStream(dest)))) {
            java.util.Enumeration<? extends ZipEntry> entries =
                    zip.entries();
            byte[] buffer = new byte[128 * 1024];
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                String upper = name.toUpperCase(Locale.ROOT);
                if (upper.startsWith("META-INF/")
                        && (upper.endsWith(".SF") || upper.endsWith(".RSA")
                                || upper.endsWith(".DSA")
                                || upper.endsWith(".EC")
                                || upper.endsWith("MANIFEST.MF"))) {
                    continue;
                }
                boolean isTarget = name.equals(entryName);
                ZipEntry copy = new ZipEntry(name);
                copy.setTime(entry.getTime());
                if (isTarget) {
                    replaced = true;
                    if (entry.getMethod() == ZipEntry.STORED) {
                        CRC32 crc = new CRC32();
                        crc.update(newBytes);
                        copy.setMethod(ZipEntry.STORED);
                        copy.setSize(newBytes.length);
                        copy.setCompressedSize(newBytes.length);
                        copy.setCrc(crc.getValue());
                    } else {
                        copy.setMethod(ZipEntry.DEFLATED);
                    }
                    out.putNextEntry(copy);
                    out.write(newBytes);
                    out.closeEntry();
                } else if (entry.getMethod() == ZipEntry.STORED
                        && !entry.isDirectory()) {
                    copy.setMethod(ZipEntry.STORED);
                    copy.setSize(entry.getSize());
                    copy.setCompressedSize(entry.getCompressedSize());
                    copy.setCrc(entry.getCrc());
                    out.putNextEntry(copy);
                    try (InputStream in = zip.getInputStream(entry)) {
                        int n;
                        while ((n = in.read(buffer)) != -1) {
                            out.write(buffer, 0, n);
                        }
                    }
                    out.closeEntry();
                } else {
                    copy.setMethod(ZipEntry.DEFLATED);
                    out.putNextEntry(copy);
                    if (!entry.isDirectory()) {
                        try (InputStream in = zip.getInputStream(entry)) {
                            int n;
                            while ((n = in.read(buffer)) != -1) {
                                out.write(buffer, 0, n);
                            }
                        }
                    }
                    out.closeEntry();
                }
            }
        }
        if (!replaced) {
            dest.delete();
            throw new IOException("No " + entryName + " in "
                    + apk.getName());
        }
        return dest;
    }

    private void modifiedCopyPrompt(File modified, String what) {
        loadCurrent();
        confirmDialog(what + " written",
                modified.getName() + "\n\nThe modified copy is unsigned. "
                        + "Re-sign it before installing (updates must "
                        + "keep the same key as the original).",
                "Re-sign now", () -> showSignSheet(modified));
    }

    private void promptPoolReplace(final File apk, final String entryName,
                                   final String label) {
        promptTwo("Replace " + label + " string",
                "In-place edit: the new text must be the same length "
                        + "or shorter. A modified APK copy is written.",
                "Exact old string", "", "New string (same or shorter)",
                "", "Replace", (oldText, newText) -> {
                    if (oldText.isEmpty()) {
                        toast("Enter the exact old string");
                        return;
                    }
                    io.execute(() -> {
                        try {
                            byte[] data = readZipEntryBytes(apk,
                                    entryName);
                            byte[] edited = DexEditor.replacePoolString(
                                    data, oldText, newText);
                            File out = zipReplaceEntry(apk, entryName,
                                    edited, "-modified");
                            uiHandler.post(() -> modifiedCopyPrompt(out,
                                    "Modified APK"));
                        } catch (Exception e) {
                            uiHandler.post(() -> toast("Replace failed: "
                                    + e.getMessage()));
                        }
                    });
                });
    }

    private void promptDexReplace(final File apk) {
        promptTwo("Replace DEX string",
                "DEX in-place edit needs exactly the same character "
                        + "count. A modified APK copy is written.",
                "Exact old string", "", "New string (same length)",
                "", "Replace", (oldText, newText) -> {
                    if (oldText.isEmpty()) {
                        toast("Enter the exact old string");
                        return;
                    }
                    io.execute(() -> {
                        try {
                            String dexEntry = firstDexEntry(apk);
                            byte[] dex = readZipEntryBytes(apk, dexEntry);
                            byte[] edited = DexEditor
                                    .replaceStringSameLength(dex, oldText,
                                            newText);
                            File out = zipReplaceEntry(apk, dexEntry,
                                    edited, "-modified");
                            uiHandler.post(() -> modifiedCopyPrompt(out,
                                    "Modified APK"));
                        } catch (Exception e) {
                            uiHandler.post(() -> toast("Replace failed: "
                                    + e.getMessage()));
                        }
                    });
                });
    }

    private void repairDexAction(final File apk) {
        io.execute(() -> {
            try {
                String dexEntry = firstDexEntry(apk);
                byte[] dex = readZipEntryBytes(apk, dexEntry);
                byte[] repaired = ApkAdvanced.dexRepair(dex);
                File out = zipReplaceEntry(apk, dexEntry, repaired,
                        "-dex-repaired");
                uiHandler.post(() -> modifiedCopyPrompt(out,
                        "DEX-repaired APK"));
            } catch (Exception e) {
                uiHandler.post(() -> toast("DEX repair failed: "
                        + e.getMessage()));
            }
        });
    }

    private void exportTranslationCsv(final File apk) {
        runWithProgress("Exporting translation CSV...", () -> {
            String csv = ApkAdvanced.translationCsvExport(apk);
            File dest = new File(pakraDownloadDir(),
                    FileOps.stem(apk.getName()) + "-translation.csv");
            Files.write(dest.toPath(),
                    csv.getBytes(StandardCharsets.UTF_8));
            File plain = new File(pakraDownloadDir(), "translation.csv");
            Files.write(plain.toPath(),
                    csv.getBytes(StandardCharsets.UTF_8));
            return "Saved " + dest.getAbsolutePath()
                    + " (also translation.csv for re-import). Fill the "
                    + "translation column, keep text same-or-shorter, "
                    + "then Import translation CSV.";
        });
    }

    private void importTranslationCsv(final File apk) {
        File plain = new File(pakraDownloadDir(), "translation.csv");
        if (plain.isFile()) {
            confirmDialog("Import translation.csv?",
                    plain.getAbsolutePath() + "\n\nTranslations are "
                            + "applied to resources.arsc in a modified "
                            + "copy. Each translation must fit the "
                            + "original string length.",
                    "Import", () -> applyTranslationCsv(apk, plain));
        } else {
            toast("No Download/Pakra/translation.csv - pick the CSV");
            pickFile(csv -> applyTranslationCsv(apk, csv));
        }
    }

    private void applyTranslationCsv(final File apk, final File csvFile) {
        io.execute(() -> {
            try {
                String csv = new String(Files.readAllBytes(
                        csvFile.toPath()), StandardCharsets.UTF_8);
                byte[] arsc = ApkAdvanced.translationCsvImport(apk, csv);
                File out = zipReplaceEntry(apk, "resources.arsc", arsc,
                        "-translated");
                uiHandler.post(() -> modifiedCopyPrompt(out,
                        "Translated APK"));
            } catch (Exception e) {
                uiHandler.post(() -> toast("Import failed: "
                        + e.getMessage()));
            }
        });
    }

    private void promptClone(final File apk) {
        promptTwo("Clone attempt",
                "Rewrites the package name (same length or shorter) "
                        + "and app label in a copy. "
                        + "Re-sign afterwards; some apps also check "
                        + "their identity in code and may refuse.",
                "New package, e.g. com.example.clone", "",
                "New app label", "", "Clone", (pkg, label) -> {
                    if (pkg.isEmpty()) {
                        toast("Enter a new package name");
                        return;
                    }
                    io.execute(() -> {
                        try {
                            File out = ApkAdvanced.cloneAttempt(apk,
                                    pakraDownloadDir(), pkg,
                                    label.isEmpty() ? null : label);
                            uiHandler.post(() -> modifiedCopyPrompt(out,
                                    "Clone APK"));
                        } catch (Exception e) {
                            uiHandler.post(() -> toast("Clone failed: "
                                    + e.getMessage()));
                        }
                    });
                });
    }

    private void promptShrinkCopy(final File apk) {
        inputDialog("Shrink copy",
                "Entry names to remove, separated by commas. Use the "
                        + "Shrinker report to choose; removing needed "
                        + "resources can break the app.",
                "res/drawable-xxhdpi/big.png, assets/unused.bin", "",
                "Write copy", value -> {
                    List<String> remove = new ArrayList<>();
                    for (String part : value.split(",")) {
                        String name = part.trim();
                        if (!name.isEmpty()) remove.add(name);
                    }
                    if (remove.isEmpty()) {
                        toast("Name at least one entry to remove");
                        return;
                    }
                    io.execute(() -> {
                        try {
                            File out = ApkAdvanced.shrinkCopy(apk,
                                    pakraDownloadDir(), remove);
                            uiHandler.post(() -> modifiedCopyPrompt(out,
                                    "Shrunk APK"));
                        } catch (Exception e) {
                            uiHandler.post(() -> toast("Shrink failed: "
                                    + e.getMessage()));
                        }
                    });
                });
    }

    private void extractResourcesAction(final File apk) {
        runWithProgress("Extracting resources...", () -> {
            File dir = new File(pakraDownloadDir(),
                    FileOps.stem(apk.getName()) + "-resources");
            int count = ApkParsers.extractResources(apk, dir);
            return "Extracted " + count + " resource(s) to "
                    + dir.getAbsolutePath();
        });
    }

    private void extractProjectAction(final File apk) {
        runWithProgress("Extracting project...", () -> {
            File dir = new File(pakraDownloadDir(),
                    FileOps.stem(apk.getName()) + "-project");
            File project = ApkAdvanced.extractProject(apk, dir);
            return "Project extracted to " + project.getAbsolutePath()
                    + ". Edit files, then Rebuild project.";
        });
    }

    private void promptRebuildProject(final File apk) {
        File guess = new File(pakraDownloadDir(),
                FileOps.stem(apk.getName()) + "-project");
        inputDialog("Rebuild project",
                "Project folder to pack back into an APK",
                "Project folder path", guess.getAbsolutePath(),
                "Rebuild", path -> {
                    File projectDir = new File(path);
                    if (!projectDir.isDirectory()) {
                        toast("Project folder not found: " + path);
                        return;
                    }
                    io.execute(() -> {
                        try {
                            File dest = ZipTools.uniqueFile(new File(
                                    pakraDownloadDir(),
                                    FileOps.stem(apk.getName())
                                            + "-rebuilt.apk"));
                            File out = ApkAdvanced.rebuildProject(
                                    projectDir, dest);
                            uiHandler.post(() -> modifiedCopyPrompt(out,
                                    "Rebuilt APK"));
                        } catch (Exception e) {
                            uiHandler.post(() -> toast(
                                    "Rebuild failed: "
                                            + e.getMessage()));
                        }
                    });
                });
    }

    private void mergeSplitsAction(final File bundle) {
        io.execute(() -> {
            try {
                File out = ApkAdvanced.mergeSplits(bundle,
                        pakraDownloadDir());
                uiHandler.post(() -> modifiedCopyPrompt(out,
                        "Merged APK"));
            } catch (Exception e) {
                uiHandler.post(() -> toast("Merge failed: "
                        + e.getMessage()));
            }
        });
        toast("Merging splits...");
    }

    private void showDexClasses(final File apk) {
        LinearLayout content = overlayScreen("Classes",
                apk.getName());
        TextView note = overlayNote(content, "Reading DEX...");
        io.execute(() -> {
            List<String> classes;
            String error = null;
            try {
                classes = DexEditor.classNames(readDexBytes(apk));
            } catch (Exception e) {
                classes = new ArrayList<>();
                error = e.getMessage();
            }
            List<String> finalClasses = classes;
            String finalError = error;
            uiHandler.post(() -> {
                content.removeView(note);
                if (finalError != null) {
                    overlayNote(content, "DEX read failed: "
                            + finalError);
                    return;
                }
                EditText filter = plainInput(
                        "Filter " + finalClasses.size() + " classes",
                        "");
                LinearLayout box = new LinearLayout(this);
                box.setOrientation(LinearLayout.VERTICAL);
                box.setPadding(ui.dp(18), ui.dp(4), ui.dp(18),
                        ui.dp(4));
                box.addView(filter);
                box.addView(ui.divider());
                content.addView(box);
                LinearLayout list = new LinearLayout(this);
                list.setOrientation(LinearLayout.VERTICAL);
                content.addView(list);
                Runnable rebuild = () -> {
                    list.removeAllViews();
                    String query = filter.getText().toString()
                            .toLowerCase(Locale.ROOT);
                    int shown = 0;
                    for (String name : finalClasses) {
                        if (!query.isEmpty() && !name.toLowerCase(
                                Locale.ROOT).contains(query)) {
                            continue;
                        }
                        if (shown >= 500) break;
                        shown++;
                        final String className = name;
                        list.addView(ui.flatRow(R.drawable.ic_code,
                                className, null, null, ui.accent,
                                () -> showDexClassSheet(apk,
                                        className)));
                    }
                    if (shown == 500) {
                        overlayNote(list, "Showing first 500 matches - "
                                + "filter to narrow down.");
                    }
                };
                rebuild.run();
                filter.addTextChangedListener(
                        new android.text.TextWatcher() {
                            @Override
                            public void beforeTextChanged(CharSequence s,
                                    int start, int count, int after) {
                            }

                            @Override
                            public void onTextChanged(CharSequence s,
                                    int start, int before, int count) {
                                rebuild.run();
                            }

                            @Override
                            public void afterTextChanged(
                                    android.text.Editable s) {
                            }
                        });
            });
        });
    }

    private void showDexClassSheet(final File apk,
                                   final String className) {
        Ui.Sheet sheet = ui.floatingTools(this, className, apk.getName());
        ui.sheetRow(sheet, R.drawable.ic_code, "Smali-like view", null,
                () -> showReport(className,
                        () -> DexEditor.classSmaliLike(readDexBytes(apk),
                                className)));
        ui.sheetRow(sheet, R.drawable.ic_edit, "Pseudo-Java view", null,
                () -> showReport(className + " (pseudo-Java)",
                        () -> ApkAdvanced.pseudoJava(apk, className)));
        ui.sheetRow(sheet, R.drawable.ic_list, "Method list", null,
                () -> showReport(className + " methods",
                        () -> DexEditor.methodList(readDexBytes(apk),
                                className)));
        ui.sheetRow(sheet, R.drawable.ic_grep, "Cross-references", null,
                () -> showReport("Xref: " + className,
                        () -> ApkAdvanced.xref(apk, className)));
        sheet.dialog.show();
    }

    // ---- back handling ---------------------------------------------------------------------------

    @Override
    public void onBackPressed() {
        if (drawerPanel.getVisibility() == View.VISIBLE) {
            closeDrawer();
            return;
        }
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBack();
            return;
        }
        if (!selected.isEmpty()) {
            selected.clear();
            active().adapter.notifyDataSetChanged();
            updateBottomBar();
            updateSummary();
            return;
        }
        if (archiveFile != null) {
            archiveFile = null;
            loadCurrent();
            updateHeader();
            return;
        }
        if (searchMode) {
            searchMode = false;
            loadCurrent();
            updateHeader();
            return;
        }
        File parent = currentDir().getParentFile();
        File internal = Environment.getExternalStorageDirectory();
        if (parent != null && !currentDir().getAbsolutePath()
                .equals(internal.getAbsolutePath())) {
            active().dir = parent;
            prefs.edit().putString("lastDir", parent.getAbsolutePath())
                    .apply();
            loadPane(active());
            updateHeader();
            return;
        }
        super.onBackPressed();
    }
}
