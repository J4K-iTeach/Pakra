package com.j4k.pakra;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Binary analyzer screen for PE (EXE/DLL) and ELF (.so) files.
 * Flat text section tabs (accent underline, no chips or container
 * buttons), line search inside the current section, copy section,
 * export/share the full report, jump to the hex viewer.
 */
public class AnalyzerActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private Ui ui;
    private File file;
    private BinaryAnalyzer.Report report;
    private String currentSection;
    private String[] currentLines = new String[0];

    private TextView statusText;
    private LinearLayout tabBar;
    private EditText searchInput;
    private TextView bodyText;
    private TextView matchText;
    private final List<TextView> tabLabels = new ArrayList<>();
    private final List<View> tabUnderlines = new ArrayList<>();
    private final List<String> tabNames = new ArrayList<>();

    private boolean destroyed;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        loadReport();
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private ImageButton toolButton(int res, String desc, Runnable action) {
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
        TextView title = ui.text(file == null ? "Binary analyzer"
                : file.getName(), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        statusText = ui.text("Analyzing...", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_hex, "Open hex viewer",
                this::openHex));
        top.addView(toolButton(R.drawable.ic_copy, "Copy section",
                this::copySection));
        top.addView(toolButton(R.drawable.ic_share,
                "Export and share report", this::exportAndShare));
        root.addView(top);
        root.addView(ui.divider());

        // Flat text tabs with an accent underline - no chips/containers.
        HorizontalScrollView tabScroll = new HorizontalScrollView(this);
        tabScroll.setHorizontalScrollBarEnabled(false);
        tabScroll.setBackgroundColor(ui.headerBg);
        tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(ui.dp(6), 0, ui.dp(6), 0);
        tabScroll.addView(tabBar);
        root.addView(tabScroll);
        root.addView(ui.divider());

        // Search row: icon + flat input + match count.
        LinearLayout searchRow = new LinearLayout(this);
        searchRow.setOrientation(LinearLayout.HORIZONTAL);
        searchRow.setGravity(Gravity.CENTER_VERTICAL);
        searchRow.setBackgroundColor(ui.surface);
        searchRow.setPadding(ui.dp(14), 0, ui.dp(14), 0);
        searchRow.addView(ui.icon(R.drawable.ic_search, 20, ui.muted));
        searchInput = new EditText(this);
        searchInput.setHint("Search lines in this section");
        searchInput.setSingleLine(true);
        searchInput.setTextSize(14);
        searchInput.setTextColor(ui.text);
        searchInput.setHintTextColor(ui.muted);
        searchInput.setBackgroundColor(Color.TRANSPARENT);
        searchInput.setPadding(ui.dp(10), ui.dp(11), ui.dp(6), ui.dp(11));
        searchInput.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start,
                                          int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start,
                                      int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                applyFilter();
            }
        });
        searchRow.addView(searchInput);
        matchText = ui.text("", 11, ui.muted, false);
        matchText.setSingleLine(true);
        matchText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        searchRow.addView(matchText);
        root.addView(searchRow);
        root.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        HorizontalScrollView hScroll = new HorizontalScrollView(this);
        bodyText = ui.text("Analyzing binary...", 12, ui.text, false);
        bodyText.setTypeface(Typeface.MONOSPACE);
        bodyText.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(16));
        bodyText.setTextIsSelectable(true);
        hScroll.addView(bodyText);
        scroll.addView(hScroll);
        root.addView(scroll);

        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void loadReport() {
        if (file == null || !file.isFile()) {
            statusText.setText("File not found");
            bodyText.setText("File not found");
            return;
        }
        final File target = file;
        io.execute(() -> {
            try {
                BinaryAnalyzer.Report parsed = BinaryAnalyzer.analyze(target);
                handler.post(() -> {
                    if (destroyed) return;
                    report = parsed;
                    statusText.setText(FileOps.formatSize(target.length())
                            + "  -  binary analysis");
                    buildTabs();
                    if (!tabNames.isEmpty()) selectSection(tabNames.get(0));
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (destroyed) return;
                    statusText.setText("Analysis failed");
                    bodyText.setText("Cannot analyze file: "
                            + e.getMessage());
                });
            }
        });
    }

    private void buildTabs() {
        tabBar.removeAllViews();
        tabLabels.clear();
        tabUnderlines.clear();
        tabNames.clear();
        int index = 0;
        for (String name : report.sections.keySet()) {
            final String sectionName = name;
            LinearLayout tab = new LinearLayout(this);
            tab.setOrientation(LinearLayout.VERTICAL);
            tab.setGravity(Gravity.CENTER_HORIZONTAL);
            tab.setBackground(ui.ripple());
            tab.setClickable(true);
            tab.setFocusable(true);
            TextView label = ui.text(name, 13, ui.muted, false);
            label.setSingleLine(true);
            label.setEllipsize(
                    android.text.TextUtils.TruncateAt.END);
            label.setPadding(ui.dp(12), ui.dp(11), ui.dp(12), ui.dp(8));
            tab.addView(label);
            View underline = new View(this);
            underline.setBackgroundColor(Color.TRANSPARENT);
            underline.setLayoutParams(new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(3)));
            tab.addView(underline);
            tab.setOnClickListener(v -> selectSection(sectionName));
            ui.pressable(tab);
            tabBar.addView(tab);
            tabLabels.add(label);
            tabUnderlines.add(underline);
            tabNames.add(name);
            ui.listItemIn(tab, index);
            index++;
        }
    }

    private void selectSection(String name) {
        if (report == null) return;
        currentSection = name;
        String body = report.sections.get(name);
        currentLines = (body == null ? "" : body).split("\n", -1);
        for (int i = 0; i < tabNames.size(); i++) {
            boolean selected = tabNames.get(i).equals(name);
            TextView label = tabLabels.get(i);
            label.setTextColor(selected ? ui.accent : ui.muted);
            label.setTypeface(Typeface.create("sans-serif-medium",
                    selected ? Typeface.BOLD : Typeface.NORMAL));
            tabUnderlines.get(i).setBackgroundColor(
                    selected ? ui.accent : Color.TRANSPARENT);
        }
        applyFilter();
        ui.fadeSlideIn(bodyText, 0);
    }

    private void applyFilter() {
        if (report == null || currentSection == null) return;
        String query = searchInput.getText().toString().trim()
                .toLowerCase(Locale.ROOT);
        if (query.isEmpty()) {
            String body = report.sections.get(currentSection);
            bodyText.setText(body == null ? "" : body);
            matchText.setText(currentLines.length + " lines");
            return;
        }
        StringBuilder sb = new StringBuilder();
        int matches = 0;
        for (String line : currentLines) {
            if (line.toLowerCase(Locale.ROOT).contains(query)) {
                sb.append(line).append("\n");
                matches++;
            }
        }
        bodyText.setText(matches == 0
                ? "(no lines match \"" + query + "\")"
                : sb.toString());
        matchText.setText(matches + " of " + currentLines.length);
    }

    private void openHex() {
        if (file == null) return;
        Intent intent = new Intent(this, HexActivity.class);
        intent.putExtra(HexActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
    }

    private void copySection() {
        if (report == null || currentSection == null) {
            toast("Still analyzing...");
            return;
        }
        String body = report.sections.get(currentSection);
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("Pakra",
                    currentSection + "\n" + (body == null ? "" : body)));
            toast("Copied " + currentSection);
        }
    }

    private void exportAndShare() {
        if (report == null || file == null) {
            toast("Still analyzing...");
            return;
        }
        final BinaryAnalyzer.Report snapshot = report;
        final String baseName = FileOps.stem(file.getName())
                .replaceAll("[^A-Za-z0-9._-]", "_");
        io.execute(() -> {
            try {
                File out = exportFile(baseName + "-analysis.txt",
                        snapshot.fullText());
                File htmlOut = exportFile(baseName + "-analysis.html",
                        snapshot.fullHtml());
                handler.post(() -> {
                    if (destroyed) return;
                    toast("Saved " + out.getName() + " + "
                            + htmlOut.getName() + " to Download/Pakra");
                    shareFile(out);
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (!destroyed) {
                        toast("Export failed: " + e.getMessage());
                    }
                });
            }
        });
    }

    /** Write text under Download/Pakra, with a scoped-storage fallback. */
    private File exportFile(String name, String text) throws Exception {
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
                        "Cannot create the export folder");
            }
        }
        File out = new File(dir, name);
        try (OutputStreamWriter writer = new OutputStreamWriter(
                new FileOutputStream(out), StandardCharsets.UTF_8)) {
            writer.write(text);
        }
        return out;
    }

    private void shareFile(File out) {
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/plain");
            intent.putExtra(Intent.EXTRA_STREAM, PakraProvider.uriFor(out));
            intent.putExtra(Intent.EXTRA_SUBJECT, out.getName());
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, "Share report"));
        } catch (Exception e) {
            // Export already succeeded; sharing is best-effort.
            toast("Exported, but no app can share it");
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        io.shutdownNow();
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
