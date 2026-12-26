package com.j4k.pakra;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;

/**
 * Pakra SVG viewer.
 *
 * Rendering is done by the Android WebView, honestly: this is the
 * system browser engine drawing the vector file, not a Pakra-native
 * SVG renderer. JavaScript is disabled, so scripted SVG will not run
 * and script-driven animation will not play; declarative SMIL/CSS
 * animation is whatever the WebView supports. Remote (http/https)
 * resources referenced by the file are blocked, so an SVG cannot
 * phone home; relative local files next to it (for example a linked
 * image in the same folder) still resolve through the file:// base
 * URL. Pinch to zoom uses the WebView's built-in zoom controls.
 *
 * The file is read on a background thread with a hard 10 MB cap
 * (applied to the decompressed size for .svgz) so a huge or hostile
 * file cannot exhaust memory. The canvas is white because most SVG
 * artwork is drawn for a light background and transparent areas
 * would otherwise vanish in dark theme.
 */
public class SvgActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private static final long MAX_SVG_BYTES = 10L * 1024 * 1024;
    private static final Pattern ENCODING_PATTERN = Pattern.compile(
            "encoding\\s*=\\s*[\"']([A-Za-z0-9._-]+)[\"']",
            Pattern.CASE_INSENSITIVE);

    private Ui ui;
    private File file;
    private WebView webView;
    private TextView statusText;
    private TextView messageText;
    private volatile boolean destroyed;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        loadSvg();
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- UI -----------------------------------------------------------------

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
        TextView title = ui.text(file == null ? "SVG viewer"
                : file.getName(), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
        statusText = ui.text("Opening...", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_share, "Share SVG",
                this::shareFile));
        root.addView(top);
        root.addView(ui.divider());

        webView = new WebView(this);
        webView.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        webView.setBackgroundColor(Color.WHITE);
        configureWebView(webView);
        root.addView(webView);

        messageText = ui.text("", 14, ui.muted, false);
        messageText.setGravity(Gravity.CENTER);
        messageText.setPadding(ui.dp(24), ui.dp(48), ui.dp(24), ui.dp(24));
        messageText.setVisibility(View.GONE);
        root.addView(messageText, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void configureWebView(WebView view) {
        WebSettings settings = view.getSettings();
        // Scripted SVG must not run: this is a file viewer, not a
        // browser tab.
        settings.setJavaScriptEnabled(false);
        settings.setDomStorageEnabled(false);
        // Built-in pinch zoom; on-screen +/- buttons stay hidden.
        settings.setSupportZoom(true);
        settings.setBuiltInZoomControls(true);
        settings.setDisplayZoomControls(false);
        // Fit wide artwork to the screen first, then let the user
        // pinch in for detail.
        settings.setLoadWithOverviewMode(true);
        settings.setUseWideViewPort(true);
        // Relative local references resolve through the file:// base
        // URL, but the page gets no wider file or content access.
        settings.setAllowFileAccess(true);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setBlockNetworkLoads(true);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v,
                                                    WebResourceRequest request) {
                // Links inside an SVG never navigate this viewer.
                return true;
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(
                    WebView v, WebResourceRequest request) {
                String scheme = request.getUrl().getScheme();
                if ("http".equalsIgnoreCase(scheme)
                        || "https".equalsIgnoreCase(scheme)) {
                    // No phoning home from a viewed file.
                    return new WebResourceResponse("text/plain",
                            "utf-8", new ByteArrayInputStream(
                                    new byte[0]));
                }
                return null;
            }
        });
    }

    // ---- loading --------------------------------------------------------------

    private void loadSvg() {
        if (file == null || !file.isFile()) {
            showMessage("File not found"
                    + (file == null ? "" : ": " + file.getAbsolutePath()));
            return;
        }
        final File target = file;
        io.execute(() -> {
            String svg = null;
            String error = null;
            try {
                svg = readSvg(target);
            } catch (IOException e) {
                error = e.getMessage();
            }
            final String loaded = svg;
            final String failure = error;
            handler.post(() -> {
                if (destroyed) return;
                if (failure != null || loaded == null) {
                    showMessage(failure == null
                            ? "This SVG could not be read." : failure);
                    return;
                }
                showSvg(target, loaded);
            });
        });
    }

    /**
     * Reads the SVG (gunzipping .svgz) with a 10 MB cap on the text
     * that will be handed to the WebView.
     */
    private String readSvg(File target) throws IOException {
        byte[] raw;
        try (InputStream in = new FileInputStream(target)) {
            raw = readCapped(in, MAX_SVG_BYTES, target);
        }
        if (raw.length >= 2
                && (raw[0] & 0xff) == 0x1f && (raw[1] & 0xff) == 0x8b) {
            // Gzipped SVG (.svgz): cap the decompressed size too.
            try (InputStream in = new GZIPInputStream(
                    new ByteArrayInputStream(raw))) {
                raw = readCapped(in, MAX_SVG_BYTES, target);
            }
        }
        String head = new String(raw, 0, Math.min(raw.length, 65536),
                StandardCharsets.US_ASCII);
        if (!head.toLowerCase(Locale.ROOT).contains("<svg")) {
            throw new IOException("This file does not look like an SVG "
                    + "image, so it was not rendered.");
        }
        return new String(raw, charsetOf(
                head.substring(0, Math.min(head.length(), 1024))));
    }

    private byte[] readCapped(InputStream in, long cap, File target)
            throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[64 * 1024];
        int read;
        while ((read = in.read(buffer)) != -1) {
            if (out.size() + read > cap) {
                throw new IOException("This SVG is larger than 10 MB ("
                        + target.getName() + "), so Pakra will not load "
                        + "it into the viewer. Open it in a desktop "
                        + "browser or editor instead.");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    /** Honors the XML encoding declaration; defaults to UTF-8. */
    private Charset charsetOf(String head) {
        Matcher matcher = ENCODING_PATTERN.matcher(head);
        if (matcher.find()) {
            try {
                return Charset.forName(matcher.group(1));
            } catch (Exception ignored) {
                // Unknown encoding name: fall through to UTF-8.
            }
        }
        return StandardCharsets.UTF_8;
    }

    private void showSvg(File target, String svg) {
        messageText.setVisibility(View.GONE);
        webView.setVisibility(View.VISIBLE);
        File parent = target.getAbsoluteFile().getParentFile();
        // Uri.fromFile percent-encodes spaces and other specials so
        // relative references still resolve from odd folder names.
        String baseUrl = parent == null ? "file:///"
                : Uri.fromFile(parent).toString() + "/";
        webView.loadDataWithBaseURL(baseUrl, svg, "image/svg+xml",
                "utf-8", null);
        statusText.setText(formatBytes(target.length())
                + " · WebView renderer · JavaScript off · pinch to zoom");
    }

    private void showMessage(String message) {
        webView.setVisibility(View.GONE);
        messageText.setText(message);
        messageText.setVisibility(View.VISIBLE);
        statusText.setText("SVG viewer · WebView renderer");
    }

    // ---- share / lifecycle ------------------------------------------------------

    private void shareFile() {
        if (file == null || !file.isFile()) {
            toast("File not found");
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            String name = file.getName().toLowerCase(Locale.ROOT);
            intent.setType(name.endsWith(".svg") || name.endsWith(".svgz")
                    ? "image/svg+xml" : PakraProvider.mimeFor(file.getName()));
            intent.putExtra(Intent.EXTRA_STREAM,
                    PakraProvider.uriFor(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent,
                    "Share " + file.getName()));
        } catch (Exception e) {
            toast("No app can share this file");
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        io.shutdownNow();
        if (webView != null) {
            webView.stopLoading();
            webView.setWebViewClient(null);
            webView.destroy();
            webView = null;
        }
        super.onDestroy();
    }

    private String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(Locale.US, "%.1f %s", value, units[unit]);
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
