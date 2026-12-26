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
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Generic plain-text report viewer: monospace body, line search,
 * copy all, export/share to Download/Pakra.
 *
 * Pass the body through EXTRA_FILE (path to a text file) whenever it
 * may be large, to stay clear of binder transaction limits;
 * EXTRA_BODY is only for small reports. EXTRA_FILE wins when both
 * are present.
 */
public class ReportActivity extends Activity {

    public static final String EXTRA_TITLE = "title";
    public static final String EXTRA_BODY = "body";
    public static final String EXTRA_FILE = "file";

    /** Cap on report text read from EXTRA_FILE (32 MB). */
    private static final long MAX_REPORT_BYTES = 32L * 1024L * 1024L;

    private Ui ui;
    private String title = "Report";
    private String body = "";
    private String[] lines = new String[0];

    private TextView statusText;
    private EditText searchInput;
    private TextView bodyText;
    private TextView matchText;

    private boolean destroyed;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String extraTitle = getIntent().getStringExtra(EXTRA_TITLE);
        if (extraTitle != null && !extraTitle.trim().isEmpty()) {
            title = extraTitle.trim();
        }
        buildUi();
        loadBody();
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
        TextView titleView = ui.text(title, 16, ui.text, true);
        titleView.setSingleLine(true);
        titleView.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        statusText = ui.text("Loading...", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(titleView);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_copy, "Copy all",
                this::copyAll));
        top.addView(toolButton(R.drawable.ic_share,
                "Export and share report", this::exportAndShare));
        root.addView(top);
        root.addView(ui.divider());

        LinearLayout searchRow = new LinearLayout(this);
        searchRow.setOrientation(LinearLayout.HORIZONTAL);
        searchRow.setGravity(Gravity.CENTER_VERTICAL);
        searchRow.setBackgroundColor(ui.surface);
        searchRow.setPadding(ui.dp(14), 0, ui.dp(14), 0);
        searchRow.addView(ui.icon(R.drawable.ic_search, 20, ui.muted));
        searchInput = new EditText(this);
        searchInput.setHint("Search lines");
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
        bodyText = ui.text("Loading report...", 12, ui.text, false);
        bodyText.setTypeface(Typeface.MONOSPACE);
        bodyText.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(16));
        bodyText.setTextIsSelectable(true);
        hScroll.addView(bodyText);
        scroll.addView(hScroll);
        root.addView(scroll);

        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void loadBody() {
        String filePath = getIntent().getStringExtra(EXTRA_FILE);
        if (filePath == null || filePath.isEmpty()) {
            String extraBody = getIntent().getStringExtra(EXTRA_BODY);
            setBody(extraBody == null ? "" : extraBody, null);
            return;
        }
        final File source = new File(filePath);
        io.execute(() -> {
            try {
                boolean truncated = source.length() > MAX_REPORT_BYTES;
                String text = readCapped(source);
                if (truncated) {
                    text += "\n\n[Report truncated at "
                            + FileOps.formatSize(MAX_REPORT_BYTES)
                            + " for display; the full file is "
                            + FileOps.formatSize(source.length()) + ".]\n";
                }
                final String loaded = text;
                handler.post(() -> {
                    if (!destroyed) setBody(loaded, source);
                });
            } catch (Exception e) {
                handler.post(() -> {
                    if (destroyed) return;
                    statusText.setText("Cannot read report file");
                    bodyText.setText("Cannot read report file: "
                            + e.getMessage());
                });
            }
        });
    }

    private String readCapped(File source) throws Exception {
        int want = (int) Math.min(source.length(), MAX_REPORT_BYTES);
        ByteArrayOutputStream out = new ByteArrayOutputStream(
                Math.max(0, Math.min(want, 1 << 20)));
        byte[] chunk = new byte[64 * 1024];
        try (InputStream in = new FileInputStream(source)) {
            int remaining = want;
            while (remaining > 0) {
                int n = in.read(chunk, 0, Math.min(chunk.length, remaining));
                if (n < 0) break;
                out.write(chunk, 0, n);
                remaining -= n;
            }
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private void setBody(String text, File source) {
        body = text;
        lines = body.split("\n", -1);
        statusText.setText(source == null
                ? lines.length + " lines"
                : FileOps.formatSize(source.length()) + "  -  "
                        + lines.length + " lines");
        applyFilter();
        ui.fadeSlideIn(bodyText, 0);
    }

    private void applyFilter() {
        String query = searchInput.getText().toString().trim()
                .toLowerCase(Locale.ROOT);
        if (query.isEmpty()) {
            bodyText.setText(body);
            matchText.setText(lines.length + " lines");
            return;
        }
        StringBuilder sb = new StringBuilder();
        int matches = 0;
        for (String line : lines) {
            if (line.toLowerCase(Locale.ROOT).contains(query)) {
                sb.append(line).append("\n");
                matches++;
            }
        }
        bodyText.setText(matches == 0
                ? "(no lines match \"" + query + "\")"
                : sb.toString());
        matchText.setText(matches + " of " + lines.length);
    }

    private void copyAll() {
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("Pakra",
                    title + "\n\n" + body));
            toast("Copied report");
        }
    }

    private void exportAndShare() {
        final String snapshot = title + "\n\n" + body;
        final String baseName = title.replaceAll("[^A-Za-z0-9._-]", "_");
        io.execute(() -> {
            try {
                File out = exportFile(
                        (baseName.isEmpty() ? "report" : baseName) + ".txt",
                        snapshot);
                handler.post(() -> {
                    if (destroyed) return;
                    toast("Saved to " + out.getAbsolutePath());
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
