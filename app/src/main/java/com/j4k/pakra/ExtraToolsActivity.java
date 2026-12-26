package com.j4k.pakra;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.media.MediaExtractor;
import android.media.MediaFormat;
import android.media.MediaMetadataRetriever;
import android.media.MediaPlayer;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.OpenableColumns;
import android.text.Editable;
import android.text.InputType;
import android.text.Spannable;
import android.text.SpannableStringBuilder;
import android.text.TextWatcher;
import android.text.style.BackgroundColorSpan;
import android.text.style.ForegroundColorSpan;
import android.text.style.RelativeSizeSpan;
import android.text.style.StyleSpan;
import android.text.style.TypefaceSpan;
import android.text.style.UnderlineSpan;
import android.util.Base64;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pakra extra tools: one flat screen per mode, chosen with EXTRA_TOOL.
 * Modes: hash, encode, qr, password, regex, timestamp, color,
 * textstats, markdown, font, audio, video. Unknown or missing mode
 * shows a flat list of all tools. No container buttons, no three-dots,
 * no chips: flat rows, transparent inputs, tap a result to copy it.
 */
public class ExtraToolsActivity extends Activity {

    public static final String EXTRA_TOOL = "tool";

    private static final int REQ_HASH_FILE = 4101;
    private static final int REQ_FONT_FILE = 4102;
    private static final int REQ_AUDIO_FILE = 4103;
    private static final int REQ_VIDEO_FILE = 4104;

    private Ui ui;
    private String mode = "";
    private LinearLayout content;
    private TextView statusText;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private final SecureRandom random = new SecureRandom();

    // QR state
    private Bitmap qrBitmap;
    private String qrText = "";

    // Password state
    private int passwordLength = 16;
    private final boolean[] pwUpper = {true};
    private final boolean[] pwNumbers = {true};
    private final boolean[] pwSymbols = {true};

    // Font state
    private Typeface pickedTypeface;

    // Audio state
    private MediaPlayer player;
    private boolean playerPrepared;
    private TextView audioStatus;
    private TextView audioProgress;
    private final Runnable progressTick = new Runnable() {
        @Override
        public void run() {
            updateAudioProgress();
            handler.postDelayed(this, 500);
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String tool = getIntent().getStringExtra(EXTRA_TOOL);
        mode = tool == null ? "" : tool.trim().toLowerCase(Locale.ROOT);
        buildShell();
        switch (mode) {
            case "hash": buildHash(); break;
            case "encode": buildEncode(); break;
            case "qr": buildQr(); break;
            case "password": buildPassword(); break;
            case "regex": buildRegex(); break;
            case "timestamp": buildTimestamp(); break;
            case "color": buildColor(); break;
            case "textstats": buildTextStats(); break;
            case "markdown": buildMarkdown(); break;
            case "font": buildFont(); break;
            case "audio": buildAudio(); break;
            case "video": buildVideo(); break;
            default: buildToolList(); break;
        }
        ui.fadeSlideIn(content, 0);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    @Override
    protected void onDestroy() {
        handler.removeCallbacks(progressTick);
        releasePlayer();
        io.shutdownNow();
        super.onDestroy();
    }

    // ---- shell and shared flat building blocks -------------------------------

    private String titleFor(String m) {
        switch (m) {
            case "hash": return "Hash calculator";
            case "encode": return "Encode and decode";
            case "qr": return "QR code generator";
            case "password": return "Password generator";
            case "regex": return "Regex tester";
            case "timestamp": return "Timestamp converter";
            case "color": return "Color converter";
            case "textstats": return "Text statistics";
            case "markdown": return "Markdown preview";
            case "font": return "Font preview";
            case "audio": return "Audio info and player";
            case "video": return "Video info";
            default: return "Extra tools";
        }
    }

    private String subtitleFor(String m) {
        switch (m) {
            case "hash": return "MD5, SHA-1, SHA-256, SHA-512";
            case "encode": return "Base64, hex and URL";
            case "qr": return "Text to QR image";
            case "password": return "Secure random passwords and UUIDs";
            case "regex": return "Pattern matching with groups";
            case "timestamp": return "Unix time and date, both ways";
            case "color": return "HEX, RGB, HSL and HSV";
            case "textstats": return "Counts and most common words";
            case "markdown": return "Live basic rendering";
            case "font": return "Preview a TTF or OTF file";
            case "audio": return "Metadata and playback";
            case "video": return "Metadata and thumbnail frame";
            default: return "Pick a tool";
        }
    }

    private void buildShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(ui.bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        ImageButton back = new ImageButton(this);
        back.setImageResource(R.drawable.ic_back);
        back.setColorFilter(ui.text);
        back.setBackground(ui.ripple());
        back.setContentDescription("Back");
        back.setPadding(ui.dp(9), ui.dp(9), ui.dp(9), ui.dp(9));
        back.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(42), ui.dp(42)));
        back.setOnClickListener(v -> {
            finish();
            overridePendingTransition(R.anim.screen_enter_back,
                    R.anim.screen_exit_back);
        });
        ui.pressable(back);
        top.addView(back);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView title = ui.text(titleFor(mode), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        statusText = ui.text(subtitleFor(mode), 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        root.addView(top);
        root.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, ui.dp(4), 0, ui.dp(28));
        scroll.addView(content);
        root.addView(scroll);
        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void buildToolList() {
        String[][] tools = {
                {"hash", "Hash calculator", "MD5, SHA-1, SHA-256, SHA-512"},
                {"encode", "Encode and decode", "Base64, hex and URL"},
                {"qr", "QR code generator", "Text to QR image"},
                {"password", "Password generator", "Passwords and UUIDs"},
                {"regex", "Regex tester", "Matches and groups"},
                {"timestamp", "Timestamp converter", "Unix time and date"},
                {"color", "Color converter", "HEX, RGB, HSL, HSV"},
                {"textstats", "Text statistics", "Counts and common words"},
                {"markdown", "Markdown preview", "Live basic rendering"},
                {"font", "Font preview", "TTF and OTF files"},
                {"audio", "Audio info and player", "Metadata and playback"},
                {"video", "Video info", "Metadata and thumbnail"},
        };
        int[] icons = {
                R.drawable.ic_checksum, R.drawable.ic_code,
                R.drawable.ic_image, R.drawable.ic_key,
                R.drawable.ic_grep, R.drawable.ic_history,
                R.drawable.ic_theme, R.drawable.ic_analytics,
                R.drawable.ic_lang_markdown, R.drawable.ic_font_size,
                R.drawable.ic_audio, R.drawable.ic_video,
        };
        content.addView(ui.sectionHeader("TOOLS"));
        for (int i = 0; i < tools.length; i++) {
            final String toolMode = tools[i][0];
            content.addView(ui.flatRow(icons[i], tools[i][1], tools[i][2],
                    null, ui.accent, () -> {
                        Intent intent = new Intent(this,
                                ExtraToolsActivity.class);
                        intent.putExtra(EXTRA_TOOL, toolMode);
                        startActivity(intent);
                    }));
        }
    }

    /** Transparent, box-free input matching the rest of Pakra. */
    private EditText input(String hint, boolean multiline, boolean mono) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setTextSize(multiline ? 14 : 15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(10));
        if (mono) input.setTypeface(Typeface.MONOSPACE);
        if (multiline) {
            input.setSingleLine(false);
            input.setMinLines(4);
            input.setMaxLines(12);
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

    private EditText labeledInput(LinearLayout parent, String label,
                                  String hint, boolean multiline,
                                  boolean mono) {
        parent.addView(ui.sectionHeader(label));
        EditText input = input(hint, multiline, mono);
        parent.addView(input);
        parent.addView(ui.divider());
        return input;
    }

    /**
     * Result row: small label over a selectable monospace value.
     * Tapping the row copies the current value.
     */
    private TextView valueRow(LinearLayout parent, String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(10));
        row.setBackground(ui.ripple());
        row.setClickable(true);
        row.setFocusable(true);
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView name = ui.text(label, 11, ui.accent, true);
        name.setLetterSpacing(0.1f);
        texts.addView(name);
        final TextView value = ui.text("—", 13, ui.text, false);
        value.setTypeface(Typeface.MONOSPACE);
        value.setTextIsSelectable(true);
        value.setPadding(0, ui.dp(3), ui.dp(10), 0);
        texts.addView(value);
        row.addView(texts);
        row.addView(ui.icon(R.drawable.ic_copy, 18, ui.muted));
        row.setOnClickListener(v -> {
            String text = value.getText().toString();
            if (!text.isEmpty() && !"—".equals(text)
                    && !text.startsWith("Error")) {
                copy(text);
            }
        });
        ui.pressable(row);
        parent.addView(row);
        parent.addView(ui.divider());
        return value;
    }

    private TextView noteText(LinearLayout parent, String text, int color) {
        TextView note = ui.text(text, 13, color, false);
        note.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(8));
        parent.addView(note);
        return note;
    }

    private void watch(EditText input, final Runnable action) {
        input.addTextChangedListener(new TextWatcher() {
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
                action.run();
            }
        });
    }

    private void copy(String value) {
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("Pakra", value));
            toast("Copied");
        }
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    private void pickFile(String type, String[] extraTypes, int request) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(type);
        if (extraTypes != null) {
            intent.putExtra(Intent.EXTRA_MIME_TYPES, extraTypes);
        }
        try {
            startActivityForResult(intent, request);
        } catch (Exception e) {
            toast("No file picker available");
        }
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
        return segment == null ? "Picked file" : segment;
    }

    private long displaySize(Uri uri) {
        try (Cursor cursor = getContentResolver().query(uri,
                new String[]{OpenableColumns.SIZE}, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()
                    && !cursor.isNull(0)) {
                return cursor.getLong(0);
            }
        } catch (Exception ignored) {
        }
        return -1;
    }

    private static String hexOf(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private static String formatDuration(long ms) {
        if (ms < 0) return "—";
        long totalSeconds = ms / 1000;
        long hours = totalSeconds / 3600;
        long minutes = (totalSeconds % 3600) / 60;
        long seconds = totalSeconds % 60;
        if (hours > 0) {
            return String.format(Locale.ROOT, "%d:%02d:%02d",
                    hours, minutes, seconds);
        }
        return String.format(Locale.ROOT, "%d:%02d", minutes, seconds);
    }

    private static long parseLongOr(String value, long fallback) {
        if (value == null) return fallback;
        try {
            return Long.parseLong(value.trim());
        } catch (Exception e) {
            return fallback;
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
        Uri uri = data.getData();
        switch (requestCode) {
            case REQ_HASH_FILE: hashPickedFile(uri); break;
            case REQ_FONT_FILE: loadPickedFont(uri); break;
            case REQ_AUDIO_FILE: loadPickedAudio(uri); break;
            case REQ_VIDEO_FILE: loadPickedVideo(uri); break;
            default: break;
        }
    }

    // ---- hash ------------------------------------------------------------------

    private TextView[] hashFileRows;
    private TextView hashFileStatus;

    private void buildHash() {
        final EditText input = labeledInput(content, "TEXT",
                "Type or paste text to hash", true, false);
        content.addView(ui.sectionHeader("TEXT HASHES  ·  TAP TO COPY"));
        final String[] algorithms = {"MD5", "SHA-1", "SHA-256", "SHA-512"};
        final TextView[] rows = new TextView[algorithms.length];
        for (int i = 0; i < algorithms.length; i++) {
            rows[i] = valueRow(content, algorithms[i]);
        }
        final Runnable update = () -> {
            byte[] bytes = input.getText().toString()
                    .getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < algorithms.length; i++) {
                try {
                    rows[i].setText(hexOf(MessageDigest
                            .getInstance(algorithms[i]).digest(bytes)));
                } catch (Exception e) {
                    rows[i].setText("Error: " + e.getMessage());
                }
            }
        };
        watch(input, update);
        update.run();

        content.addView(ui.sectionHeader("FILE"));
        content.addView(ui.flatRow(R.drawable.ic_file, "Hash a file",
                "Pick any file, hashed in the background", null, ui.accent,
                () -> pickFile("*/*", null, REQ_HASH_FILE)));
        hashFileStatus = noteText(content, "No file picked yet", ui.muted);
        hashFileRows = new TextView[algorithms.length];
        for (int i = 0; i < algorithms.length; i++) {
            hashFileRows[i] = valueRow(content, "FILE " + algorithms[i]);
        }
    }

    private void hashPickedFile(final Uri uri) {
        if (hashFileRows == null) return;
        final String name = displayName(uri);
        hashFileStatus.setText("Hashing " + name + " ...");
        for (TextView row : hashFileRows) row.setText("—");
        final String[] algorithms = {"MD5", "SHA-1", "SHA-256", "SHA-512"};
        io.execute(() -> {
            try {
                MessageDigest[] digests = new MessageDigest[algorithms.length];
                for (int i = 0; i < algorithms.length; i++) {
                    digests[i] = MessageDigest.getInstance(algorithms[i]);
                }
                long total = 0;
                try (InputStream in = getContentResolver()
                        .openInputStream(uri)) {
                    if (in == null) throw new IllegalStateException(
                            "Cannot open file");
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        for (MessageDigest digest : digests) {
                            digest.update(buffer, 0, read);
                        }
                        total += read;
                    }
                }
                final String[] results = new String[algorithms.length];
                for (int i = 0; i < algorithms.length; i++) {
                    results[i] = hexOf(digests[i].digest());
                }
                final long size = total;
                handler.post(() -> {
                    hashFileStatus.setText(name + "  ·  "
                            + FileOps.formatSize(size));
                    for (int i = 0; i < results.length; i++) {
                        hashFileRows[i].setText(results[i]);
                    }
                });
            } catch (Exception e) {
                final String message = e.getMessage();
                handler.post(() -> hashFileStatus.setText(
                        "Cannot hash file: " + message));
            }
        });
    }

    // ---- encode ----------------------------------------------------------------

    private void buildEncode() {
        final EditText input = labeledInput(content, "INPUT",
                "Type or paste text", true, false);
        content.addView(ui.sectionHeader("RESULTS  ·  TAP TO COPY"));
        final TextView b64Encode = valueRow(content, "BASE64 ENCODE");
        final TextView b64Decode = valueRow(content, "BASE64 DECODE");
        final TextView hexEncode = valueRow(content, "HEX ENCODE");
        final TextView hexDecode = valueRow(content, "HEX DECODE");
        final TextView urlEncode = valueRow(content, "URL ENCODE");
        final TextView urlDecode = valueRow(content, "URL DECODE");
        final Runnable update = () -> {
            String text = input.getText().toString();
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            b64Encode.setText(text.isEmpty() ? "—"
                    : Base64.encodeToString(bytes, Base64.NO_WRAP));
            try {
                String cleaned = text.replaceAll("\\s", "");
                b64Decode.setText(cleaned.isEmpty() ? "—" : new String(
                        Base64.decode(cleaned, Base64.DEFAULT),
                        StandardCharsets.UTF_8));
            } catch (Exception e) {
                b64Decode.setText("Error: not valid Base64");
            }
            hexEncode.setText(text.isEmpty() ? "—" : hexOf(bytes));
            try {
                String cleaned = text.replaceAll("[\\s:]", "")
                        .replaceFirst("(?i)^0x", "");
                if (cleaned.isEmpty()) {
                    hexDecode.setText("—");
                } else if (cleaned.length() % 2 != 0) {
                    hexDecode.setText("Error: odd number of hex digits");
                } else {
                    byte[] decoded = new byte[cleaned.length() / 2];
                    for (int i = 0; i < decoded.length; i++) {
                        decoded[i] = (byte) Integer.parseInt(
                                cleaned.substring(i * 2, i * 2 + 2), 16);
                    }
                    hexDecode.setText(new String(decoded,
                            StandardCharsets.UTF_8));
                }
            } catch (Exception e) {
                hexDecode.setText("Error: not valid hex");
            }
            try {
                urlEncode.setText(text.isEmpty() ? "—"
                        : URLEncoder.encode(text, "UTF-8")
                                .replace("+", "%20"));
            } catch (Exception e) {
                urlEncode.setText("Error: " + e.getMessage());
            }
            try {
                urlDecode.setText(text.isEmpty() ? "—"
                        : URLDecoder.decode(text, "UTF-8"));
            } catch (Exception e) {
                urlDecode.setText("Error: not valid URL encoding");
            }
        };
        watch(input, update);
        update.run();
    }

    // ---- qr ----------------------------------------------------------------------

    private void buildQr() {
        final EditText input = labeledInput(content, "TEXT OR LINK",
                "Type text, a link, Wi-Fi details...", true, false);
        final ImageView image = new ImageView(this);
        int size = Math.min(ui.dp(320),
                getResources().getDisplayMetrics().widthPixels - ui.dp(72));
        LinearLayout.LayoutParams imageParams =
                new LinearLayout.LayoutParams(size, size);
        imageParams.gravity = Gravity.CENTER_HORIZONTAL;
        imageParams.setMargins(0, ui.dp(16), 0, ui.dp(8));
        image.setLayoutParams(imageParams);
        image.setScaleType(ImageView.ScaleType.FIT_CENTER);
        image.setBackgroundColor(Color.WHITE);
        image.setPadding(ui.dp(12), ui.dp(12), ui.dp(12), ui.dp(12));
        image.setContentDescription("QR code");
        content.addView(image);
        final TextView qrStatus = noteText(content,
                "Type something to generate a QR code", ui.muted);
        qrStatus.setGravity(Gravity.CENTER);

        final Runnable update = () -> {
            String text = input.getText().toString();
            qrText = text;
            if (text.isEmpty()) {
                qrBitmap = null;
                image.setImageBitmap(null);
                qrStatus.setText("Type something to generate a QR code");
                return;
            }
            try {
                BitMatrix matrix = new QRCodeWriter().encode(text,
                        BarcodeFormat.QR_CODE, 720, 720);
                Bitmap bitmap = Bitmap.createBitmap(720, 720,
                        Bitmap.Config.ARGB_8888);
                int[] pixels = new int[720 * 720];
                for (int y = 0; y < 720; y++) {
                    for (int x = 0; x < 720; x++) {
                        pixels[y * 720 + x] = matrix.get(x, y)
                                ? Color.BLACK : Color.WHITE;
                    }
                }
                bitmap.setPixels(pixels, 0, 720, 0, 0, 720, 720);
                qrBitmap = bitmap;
                image.setImageBitmap(bitmap);
                qrStatus.setText(text.length() + " characters");
            } catch (Exception e) {
                qrBitmap = null;
                image.setImageBitmap(null);
                qrStatus.setText("Cannot make QR: " + e.getMessage());
            }
        };
        watch(input, update);

        content.addView(ui.sectionHeader("ACTIONS"));
        content.addView(ui.flatRow(R.drawable.ic_save, "Save PNG",
                "Save to Download/Pakra", null, ui.accent,
                () -> saveQr(false)));
        content.addView(ui.flatRow(R.drawable.ic_share, "Share QR code",
                "Send the PNG to another app", null, ui.accent,
                () -> saveQr(true)));
    }

    private void saveQr(final boolean share) {
        final Bitmap bitmap = qrBitmap;
        if (bitmap == null) {
            toast("Generate a QR code first");
            return;
        }
        io.execute(() -> {
            try {
                File dir = share ? getCacheDir() : new File(
                        Environment.getExternalStorageDirectory(),
                        "Download/Pakra");
                if (!share) dir.mkdirs();
                String name = share ? "pakra-qr.png"
                        : "qr-" + System.currentTimeMillis() + ".png";
                File out = new File(dir, name);
                try (OutputStream stream = new FileOutputStream(out)) {
                    bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream);
                }
                handler.post(() -> {
                    if (share) {
                        Intent intent = new Intent(Intent.ACTION_SEND);
                        intent.setType("image/png");
                        intent.putExtra(Intent.EXTRA_STREAM,
                                PakraProvider.uriFor(out));
                        intent.addFlags(
                                Intent.FLAG_GRANT_READ_URI_PERMISSION);
                        try {
                            startActivity(Intent.createChooser(intent,
                                    "Share QR code"));
                        } catch (Exception e) {
                            toast("No app can receive this");
                        }
                    } else {
                        toast("Saved to Download/Pakra/" + out.getName());
                    }
                });
            } catch (Exception e) {
                final String message = e.getMessage();
                handler.post(() -> toast("Cannot save QR: " + message));
            }
        });
    }

    // ---- password ------------------------------------------------------------------

    private TextView toggleRow(String label, String subtitle,
                               final boolean[] state,
                               final Runnable onChange) {
        final TextView[] trailing = new TextView[1];
        LinearLayout row = ui.flatRow(R.drawable.ic_check, label, subtitle,
                state[0] ? "On" : "Off", ui.accent, () -> {
                    state[0] = !state[0];
                    if (trailing[0] != null) {
                        trailing[0].setText(state[0] ? "On" : "Off");
                        trailing[0].setTextColor(
                                state[0] ? ui.accent : ui.muted);
                    }
                    onChange.run();
                });
        // flatRow's trailing view is its last child.
        trailing[0] = (TextView) row.getChildAt(row.getChildCount() - 1);
        trailing[0].setTextColor(state[0] ? ui.accent : ui.muted);
        content.addView(row);
        return trailing[0];
    }

    private void buildPassword() {
        // Length and include toggles regenerate immediately once the
        // generator exists, so shown passwords always match settings.
        final Runnable[] generateRef = new Runnable[1];
        final Runnable regenerate = () -> {
            if (generateRef[0] != null) generateRef[0].run();
        };
        content.addView(ui.sectionHeader("LENGTH"));
        LinearLayout lengthRow = new LinearLayout(this);
        lengthRow.setOrientation(LinearLayout.HORIZONTAL);
        lengthRow.setGravity(Gravity.CENTER_VERTICAL);
        lengthRow.setPadding(ui.dp(18), 0, ui.dp(18), 0);
        TextView lengthLabel = ui.text("Characters", 15, ui.text, false);
        lengthLabel.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        lengthRow.addView(lengthLabel);
        final TextView lengthValue = ui.text(
                String.valueOf(passwordLength), 16, ui.text, true);
        lengthValue.setGravity(Gravity.CENTER);
        lengthValue.setMinWidth(ui.dp(44));
        final Runnable refreshLength = () ->
                lengthValue.setText(String.valueOf(passwordLength));
        lengthRow.addView(ui.flatAction("−", ui.accent, () -> {
            passwordLength = Math.max(4, passwordLength - 1);
            refreshLength.run();
            regenerate.run();
        }));
        lengthRow.addView(lengthValue);
        lengthRow.addView(ui.flatAction("+", ui.accent, () -> {
            passwordLength = Math.min(128, passwordLength + 1);
            refreshLength.run();
            regenerate.run();
        }));
        content.addView(lengthRow);
        content.addView(ui.divider());

        content.addView(ui.sectionHeader("INCLUDE"));
        toggleRow("Uppercase letters", "A to Z", pwUpper, regenerate);
        toggleRow("Numbers", "0 to 9", pwNumbers, regenerate);
        toggleRow("Symbols", "! @ # $ % and more", pwSymbols,
                regenerate);

        content.addView(ui.sectionHeader("PASSWORDS  ·  TAP TO COPY"));
        final LinearLayout results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        content.addView(results);
        final TextView strength = noteText(content, "", ui.muted);
        final Runnable generate = () -> {
            results.removeAllViews();
            for (int i = 0; i < 5; i++) {
                TextView row = valueRow(results, "PASSWORD " + (i + 1));
                row.setText(makePassword());
            }
            int pool = 26 + (pwUpper[0] ? 26 : 0)
                    + (pwNumbers[0] ? 10 : 0) + (pwSymbols[0] ? 26 : 0);
            int bits = (int) Math.round(passwordLength
                    * (Math.log(pool) / Math.log(2)));
            String level = bits < 50 ? "Weak" : bits < 80 ? "Good"
                    : bits < 110 ? "Strong" : "Very strong";
            strength.setText(level + "  ·  about " + bits
                    + " bits of entropy  ·  " + passwordLength
                    + " characters from a pool of " + pool);
        };
        generateRef[0] = generate;
        content.addView(ui.flatRow(R.drawable.ic_refresh,
                "Generate new passwords", null, null, ui.accent, generate));
        generate.run();

        content.addView(ui.sectionHeader("UUID  ·  TAP TO COPY"));
        final LinearLayout uuidResults = new LinearLayout(this);
        uuidResults.setOrientation(LinearLayout.VERTICAL);
        content.addView(uuidResults);
        final Runnable makeUuids = () -> {
            uuidResults.removeAllViews();
            for (int i = 0; i < 3; i++) {
                TextView row = valueRow(uuidResults, "UUID " + (i + 1));
                row.setText(UUID.randomUUID().toString());
            }
        };
        content.addView(ui.flatRow(R.drawable.ic_refresh,
                "Generate new UUIDs", null, null, ui.accent, makeUuids));
        makeUuids.run();
    }

    private String makePassword() {
        String lower = "abcdefghijkmnopqrstuvwxyz";
        String upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
        String numbers = "23456789";
        String symbols = "!@#$%^&*()-_=+[]{};:,.?";
        List<String> classes = new ArrayList<>();
        classes.add(lower);
        if (pwUpper[0]) classes.add(upper);
        if (pwNumbers[0]) classes.add(numbers);
        if (pwSymbols[0]) classes.add(symbols);
        StringBuilder pool = new StringBuilder();
        for (String cls : classes) pool.append(cls);
        List<Character> chars = new ArrayList<>();
        // Guarantee at least one character from every enabled class.
        for (String cls : classes) {
            if (chars.size() < passwordLength) {
                chars.add(cls.charAt(random.nextInt(cls.length())));
            }
        }
        while (chars.size() < passwordLength) {
            chars.add(pool.charAt(random.nextInt(pool.length())));
        }
        Collections.shuffle(chars, random);
        StringBuilder sb = new StringBuilder();
        for (char c : chars) sb.append(c);
        return sb.toString();
    }

    // ---- regex -----------------------------------------------------------------------

    private void buildRegex() {
        final EditText patternInput = labeledInput(content, "PATTERN",
                "Example: (\\w+)@(\\w+)\\.com", false, true);
        final boolean[] ignoreCase = {false};
        final boolean[] multiline = {false};
        content.addView(ui.sectionHeader("FLAGS"));
        // Toggles need the update runnable, wired below via holder.
        final Runnable[] updateHolder = new Runnable[1];
        toggleRow("Ignore case", "Flag i", ignoreCase, () -> {
            if (updateHolder[0] != null) updateHolder[0].run();
        });
        toggleRow("Multiline", "Flag m, ^ and $ match line ends",
                multiline, () -> {
                    if (updateHolder[0] != null) updateHolder[0].run();
                });
        final EditText textInput = labeledInput(content, "TEST TEXT",
                "Text to search", true, false);
        textInput.setText("Contact jodey@example.com or support@pakra.app\n"
                + "Order 12345 shipped on 2026-12-26");
        content.addView(ui.sectionHeader("MATCHES"));
        final TextView summary = noteText(content, "", ui.muted);
        final LinearLayout results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        content.addView(results);
        final Runnable update = () -> {
            results.removeAllViews();
            String patternText = patternInput.getText().toString();
            String text = textInput.getText().toString();
            if (patternText.isEmpty()) {
                summary.setText("Type a pattern to test it");
                summary.setTextColor(ui.muted);
                return;
            }
            try {
                int flags = 0;
                if (ignoreCase[0]) flags |= Pattern.CASE_INSENSITIVE;
                if (multiline[0]) flags |= Pattern.MULTILINE;
                Matcher matcher = Pattern.compile(patternText, flags)
                        .matcher(text);
                int count = 0;
                while (matcher.find()) {
                    count++;
                    if (count <= 100) {
                        StringBuilder sb = new StringBuilder();
                        sb.append("#").append(count)
                                .append("  [").append(matcher.start())
                                .append("-").append(matcher.end())
                                .append("]  ").append(matcher.group());
                        for (int g = 1; g <= matcher.groupCount(); g++) {
                            sb.append("\n    group ").append(g)
                                    .append(": ")
                                    .append(matcher.group(g) == null
                                            ? "(no match)"
                                            : matcher.group(g));
                        }
                        TextView row = valueRow(results, "MATCH " + count);
                        row.setText(sb.toString());
                    }
                    // Cap runaway patterns (zero-width or huge texts).
                    if (count >= 10000) break;
                }
                summary.setText(count == 0 ? "No matches"
                        : count + (count == 1 ? " match" : " matches")
                                + (count > 100 ? " (first 100 shown)" : ""));
                summary.setTextColor(count == 0 ? ui.muted : ui.success);
            } catch (Exception e) {
                summary.setText("Pattern error: " + e.getMessage());
                summary.setTextColor(ui.danger);
            }
        };
        updateHolder[0] = update;
        watch(patternInput, update);
        watch(textInput, update);
        patternInput.setText("(\\w+)@(\\w+)\\.(\\w+)");
        update.run();
    }

    // ---- timestamp ---------------------------------------------------------------------

    private void buildTimestamp() {
        content.addView(ui.sectionHeader("NOW  ·  TAP TO COPY"));
        final TextView nowSeconds = valueRow(content, "UNIX SECONDS");
        final TextView nowMillis = valueRow(content, "UNIX MILLISECONDS");
        final TextView nowDate = valueRow(content, "CURRENT DATE AND TIME");
        final SimpleDateFormat full = new SimpleDateFormat(
                "yyyy-MM-dd HH:mm:ss", Locale.ROOT);
        final Runnable refreshNow = () -> {
            long now = System.currentTimeMillis();
            nowSeconds.setText(String.valueOf(now / 1000));
            nowMillis.setText(String.valueOf(now));
            nowDate.setText(full.format(new Date(now)) + " "
                    + TimeZone.getDefault().getID());
        };
        refreshNow.run();

        final EditText stampInput = labeledInput(content, "TIMESTAMP TO DATE",
                "Seconds or milliseconds, example 1766793600", false, true);
        stampInput.setInputType(InputType.TYPE_CLASS_NUMBER
                | InputType.TYPE_NUMBER_FLAG_SIGNED);
        final TextView stampLocal = valueRow(content, "LOCAL DATE AND TIME");
        final TextView stampUtc = valueRow(content, "UTC DATE AND TIME");
        final TextView stampIso = valueRow(content, "ISO 8601 UTC");
        final Runnable stampUpdate = () -> {
            String raw = stampInput.getText().toString().trim();
            if (raw.isEmpty() || "-".equals(raw)) {
                stampLocal.setText("—");
                stampUtc.setText("—");
                stampIso.setText("—");
                return;
            }
            try {
                long value = Long.parseLong(raw);
                // 11+ digits (or clearly past year 33658 in seconds)
                // means the value is already milliseconds.
                long millis = Math.abs(value) >= 100000000000L
                        ? value : value * 1000L;
                Date date = new Date(millis);
                stampLocal.setText(full.format(date) + " "
                        + TimeZone.getDefault().getID());
                SimpleDateFormat utc = new SimpleDateFormat(
                        "yyyy-MM-dd HH:mm:ss", Locale.ROOT);
                utc.setTimeZone(TimeZone.getTimeZone("UTC"));
                stampUtc.setText(utc.format(date) + " UTC");
                SimpleDateFormat iso = new SimpleDateFormat(
                        "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.ROOT);
                iso.setTimeZone(TimeZone.getTimeZone("UTC"));
                stampIso.setText(iso.format(date));
            } catch (Exception e) {
                stampLocal.setText("Error: not a valid timestamp");
                stampUtc.setText("—");
                stampIso.setText("—");
            }
        };
        watch(stampInput, stampUpdate);

        final EditText dateInput = labeledInput(content, "DATE TO TIMESTAMP",
                "yyyy-MM-dd HH:mm:ss", false, true);
        final TextView dateSeconds = valueRow(content, "UNIX SECONDS");
        final TextView dateMillis = valueRow(content, "UNIX MILLISECONDS");
        final Runnable dateUpdate = () -> {
            String raw = dateInput.getText().toString().trim();
            if (raw.isEmpty()) {
                dateSeconds.setText("—");
                dateMillis.setText("—");
                return;
            }
            String[] formats = {"yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm",
                    "yyyy-MM-dd"};
            Date parsed = null;
            for (String format : formats) {
                try {
                    SimpleDateFormat parser = new SimpleDateFormat(
                            format, Locale.ROOT);
                    parser.setLenient(false);
                    parsed = parser.parse(raw);
                    if (parsed != null) break;
                } catch (Exception ignored) {
                }
            }
            if (parsed == null) {
                dateSeconds.setText("Error: use yyyy-MM-dd HH:mm:ss");
                dateMillis.setText("—");
            } else {
                dateSeconds.setText(String.valueOf(parsed.getTime() / 1000));
                dateMillis.setText(String.valueOf(parsed.getTime()));
            }
        };
        watch(dateInput, dateUpdate);

        content.addView(ui.sectionHeader("ACTIONS"));
        content.addView(ui.flatRow(R.drawable.ic_history, "Use current time",
                "Fill both converters with now", null, ui.accent, () -> {
                    long now = System.currentTimeMillis();
                    refreshNow.run();
                    stampInput.setText(String.valueOf(now / 1000));
                    dateInput.setText(full.format(new Date(now)));
                }));
    }

    // ---- color ---------------------------------------------------------------------------

    private void buildColor() {
        final EditText input = labeledInput(content, "HEX COLOR",
                "#B31217, B31217, #RGB or #AARRGGBB", false, true);
        final View swatch = new View(this);
        LinearLayout.LayoutParams swatchParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(96));
        swatchParams.setMargins(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(6));
        swatch.setLayoutParams(swatchParams);
        content.addView(swatch);
        final TextView error = noteText(content, "", ui.danger);
        content.addView(ui.sectionHeader("VALUES  ·  TAP TO COPY"));
        final TextView hexRow = valueRow(content, "HEX");
        final TextView rgbRow = valueRow(content, "RGB");
        final TextView rgbaRow = valueRow(content, "RGBA");
        final TextView hslRow = valueRow(content, "HSL");
        final TextView hsvRow = valueRow(content, "HSV / HSB");
        final TextView decimalRow = valueRow(content, "DECIMAL");
        final TextView luminanceRow = valueRow(content,
                "RELATIVE LUMINANCE AND TEXT");
        final Runnable update = () -> {
            Integer color = parseHexColor(input.getText().toString());
            if (color == null) {
                error.setText(input.getText().toString().trim().isEmpty()
                        ? "" : "Not a valid hex color");
                return;
            }
            error.setText("");
            int c = color;
            int a = Color.alpha(c);
            int r = Color.red(c);
            int g = Color.green(c);
            int b = Color.blue(c);
            swatch.setBackgroundColor(c);
            hexRow.setText(a == 255
                    ? String.format(Locale.ROOT, "#%02X%02X%02X", r, g, b)
                    : String.format(Locale.ROOT, "#%02X%02X%02X%02X",
                            a, r, g, b));
            rgbRow.setText("rgb(" + r + ", " + g + ", " + b + ")");
            rgbaRow.setText(String.format(Locale.ROOT,
                    "rgba(%d, %d, %d, %.2f)", r, g, b, a / 255f));
            float[] hsl = rgbToHsl(r, g, b);
            hslRow.setText(String.format(Locale.ROOT,
                    "hsl(%.0f, %.0f%%, %.0f%%)",
                    hsl[0], hsl[1] * 100, hsl[2] * 100));
            float[] hsv = new float[3];
            Color.colorToHSV(c, hsv);
            hsvRow.setText(String.format(Locale.ROOT,
                    "hsv(%.0f, %.0f%%, %.0f%%)",
                    hsv[0], hsv[1] * 100, hsv[2] * 100));
            decimalRow.setText(String.valueOf(c & 0xFFFFFFFFL));
            double luminance = 0.2126 * linearChannel(r)
                    + 0.7152 * linearChannel(g)
                    + 0.0722 * linearChannel(b);
            luminanceRow.setText(String.format(Locale.ROOT,
                    "%.4f  ·  use %s text on this color", luminance,
                    luminance > 0.35 ? "dark" : "light"));
        };
        watch(input, update);
        input.setText("#B31217");
        update.run();
    }

    private static Integer parseHexColor(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.startsWith("#")) s = s.substring(1);
        try {
            if (s.length() == 3) {
                int r = Integer.parseInt(s.substring(0, 1), 16);
                int g = Integer.parseInt(s.substring(1, 2), 16);
                int b = Integer.parseInt(s.substring(2, 3), 16);
                return Color.rgb(r * 17, g * 17, b * 17);
            }
            if (s.length() == 6) {
                return Color.rgb(
                        Integer.parseInt(s.substring(0, 2), 16),
                        Integer.parseInt(s.substring(2, 4), 16),
                        Integer.parseInt(s.substring(4, 6), 16));
            }
            if (s.length() == 8) {
                return Color.argb(
                        Integer.parseInt(s.substring(0, 2), 16),
                        Integer.parseInt(s.substring(2, 4), 16),
                        Integer.parseInt(s.substring(4, 6), 16),
                        Integer.parseInt(s.substring(6, 8), 16));
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static float[] rgbToHsl(int r, int g, int b) {
        float rf = r / 255f;
        float gf = g / 255f;
        float bf = b / 255f;
        float max = Math.max(rf, Math.max(gf, bf));
        float min = Math.min(rf, Math.min(gf, bf));
        float lightness = (max + min) / 2f;
        float hue = 0f;
        float saturation = 0f;
        float delta = max - min;
        if (delta != 0f) {
            saturation = lightness > 0.5f
                    ? delta / (2f - max - min)
                    : delta / (max + min);
            if (max == rf) {
                hue = 60f * (((gf - bf) / delta) % 6f);
            } else if (max == gf) {
                hue = 60f * ((bf - rf) / delta + 2f);
            } else {
                hue = 60f * ((rf - gf) / delta + 4f);
            }
            if (hue < 0f) hue += 360f;
        }
        return new float[]{hue, saturation, lightness};
    }

    private static double linearChannel(int channel) {
        double v = channel / 255.0;
        return v <= 0.03928 ? v / 12.92
                : Math.pow((v + 0.055) / 1.055, 2.4);
    }

    // ---- text statistics -------------------------------------------------------------------

    private void buildTextStats() {
        final EditText input = labeledInput(content, "TEXT",
                "Type or paste text to analyze", true, false);
        content.addView(ui.sectionHeader("COUNTS  ·  TAP TO COPY"));
        final TextView charsRow = valueRow(content, "CHARACTERS");
        final TextView noSpaceRow = valueRow(content,
                "CHARACTERS WITHOUT SPACES");
        final TextView wordsRow = valueRow(content, "WORDS");
        final TextView linesRow = valueRow(content, "LINES");
        final TextView sentencesRow = valueRow(content, "SENTENCES");
        final TextView paragraphsRow = valueRow(content, "PARAGRAPHS");
        final TextView bytesRow = valueRow(content, "UTF-8 BYTES");
        final TextView readingRow = valueRow(content,
                "READING TIME AT 200 WORDS PER MINUTE");
        final TextView speakingRow = valueRow(content,
                "SPEAKING TIME AT 130 WORDS PER MINUTE");
        content.addView(ui.sectionHeader("MOST COMMON WORDS"));
        final LinearLayout common = new LinearLayout(this);
        common.setOrientation(LinearLayout.VERTICAL);
        content.addView(common);
        final Runnable update = () -> {
            String text = input.getText().toString();
            int chars = text.length();
            int noSpace = 0;
            for (int i = 0; i < text.length(); i++) {
                if (!Character.isWhitespace(text.charAt(i))) noSpace++;
            }
            Map<String, Integer> counts = new HashMap<>();
            Matcher matcher = Pattern.compile("[\\p{L}\\p{N}']+")
                    .matcher(text.toLowerCase(Locale.ROOT));
            int words = 0;
            while (matcher.find()) {
                words++;
                String word = matcher.group();
                Integer old = counts.get(word);
                counts.put(word, old == null ? 1 : old + 1);
            }
            int lines = text.isEmpty() ? 0
                    : text.split("\n", -1).length;
            int sentences = 0;
            for (String part : text.split("[.!?]+")) {
                if (!part.trim().isEmpty()) sentences++;
            }
            int paragraphs = 0;
            for (String part : text.split("\n\\s*\n")) {
                if (!part.trim().isEmpty()) paragraphs++;
            }
            charsRow.setText(String.valueOf(chars));
            noSpaceRow.setText(String.valueOf(noSpace));
            wordsRow.setText(String.valueOf(words));
            linesRow.setText(String.valueOf(lines));
            sentencesRow.setText(String.valueOf(sentences));
            paragraphsRow.setText(String.valueOf(paragraphs));
            bytesRow.setText(String.valueOf(
                    text.getBytes(StandardCharsets.UTF_8).length));
            readingRow.setText(formatMinutes(words / 200.0));
            speakingRow.setText(formatMinutes(words / 130.0));
            common.removeAllViews();
            if (counts.isEmpty()) {
                noteText(common, "No words yet", ui.muted);
                return;
            }
            List<Map.Entry<String, Integer>> sorted =
                    new ArrayList<>(counts.entrySet());
            Collections.sort(sorted, (a, b) -> {
                int byCount = Integer.compare(b.getValue(), a.getValue());
                return byCount != 0 ? byCount
                        : a.getKey().compareTo(b.getKey());
            });
            int shown = Math.min(10, sorted.size());
            for (int i = 0; i < shown; i++) {
                Map.Entry<String, Integer> entry = sorted.get(i);
                TextView row = valueRow(common,
                        "WORD " + (i + 1) + "  ·  " + entry.getValue()
                                + (entry.getValue() == 1
                                        ? " TIME" : " TIMES"));
                row.setText(entry.getKey());
            }
        };
        watch(input, update);
        update.run();
    }

    private static String formatMinutes(double minutes) {
        if (minutes <= 0) return "0 seconds";
        if (minutes < 1) {
            return Math.max(1, Math.round(minutes * 60)) + " seconds";
        }
        long whole = (long) minutes;
        long seconds = Math.round((minutes - whole) * 60);
        if (seconds == 60) {
            whole++;
            seconds = 0;
        }
        return whole + (whole == 1 ? " minute " : " minutes ")
                + seconds + " seconds";
    }

    // ---- markdown ----------------------------------------------------------------------------

    private void buildMarkdown() {
        final EditText input = labeledInput(content, "MARKDOWN",
                "Write markdown here", true, true);
        content.addView(ui.sectionHeader("PREVIEW"));
        final TextView preview = ui.text("", 15, ui.text, false);
        preview.setPadding(ui.dp(18), ui.dp(10), ui.dp(18), ui.dp(10));
        preview.setTextIsSelectable(true);
        preview.setLineSpacing(0, 1.25f);
        content.addView(preview);
        final Runnable update = () -> preview.setText(
                renderMarkdown(input.getText().toString()));
        watch(input, update);
        input.setText("# Pakra notes\n"
                + "A **bold** word, an *italic* word and `inline code`.\n\n"
                + "## Checklist\n"
                + "- First item\n"
                + "- Second item with [a link](https://example.com)\n"
                + "1. Numbered item\n\n"
                + "> A quoted line\n\n"
                + "```\ncode block line\n```\n\n"
                + "---\n"
                + "Done.");
        update.run();
    }

    private CharSequence renderMarkdown(String source) {
        SpannableStringBuilder out = new SpannableStringBuilder();
        String[] lines = source.split("\n", -1);
        boolean inCodeBlock = false;
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (i > 0) out.append("\n");
            String trimmed = line.trim();
            if (trimmed.startsWith("```")) {
                inCodeBlock = !inCodeBlock;
                continue;
            }
            if (inCodeBlock) {
                int start = out.length();
                out.append(line);
                out.setSpan(new TypefaceSpan("monospace"), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                out.setSpan(new BackgroundColorSpan(ui.accentSoft), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                continue;
            }
            if (trimmed.matches("(-{3,}|\\*{3,}|_{3,})")) {
                int start = out.length();
                out.append("────────────────────────");
                out.setSpan(new ForegroundColorSpan(ui.muted), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                continue;
            }
            int heading = 0;
            while (heading < line.length() && heading < 6
                    && line.charAt(heading) == '#') {
                heading++;
            }
            if (heading > 0 && heading < line.length()
                    && line.charAt(heading) == ' ') {
                int start = out.length();
                appendInline(out, line.substring(heading + 1).trim());
                float scale = heading == 1 ? 1.7f : heading == 2 ? 1.45f
                        : heading == 3 ? 1.25f : 1.1f;
                out.setSpan(new RelativeSizeSpan(scale), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                out.setSpan(new StyleSpan(Typeface.BOLD), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                out.setSpan(new ForegroundColorSpan(ui.accent), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                continue;
            }
            if (trimmed.startsWith("> ")) {
                int start = out.length();
                out.append("│ ");
                appendInline(out, trimmed.substring(2));
                out.setSpan(new StyleSpan(Typeface.ITALIC), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                out.setSpan(new ForegroundColorSpan(ui.muted), start,
                        out.length(), Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                continue;
            }
            if (trimmed.startsWith("- ") || trimmed.startsWith("* ")
                    || trimmed.startsWith("+ ")) {
                out.append("•  ");
                appendInline(out, trimmed.substring(2));
                continue;
            }
            Matcher numbered = Pattern.compile("^(\\d+)[.)] (.*)$")
                    .matcher(trimmed);
            if (numbered.matches()) {
                out.append(numbered.group(1)).append(".  ");
                appendInline(out, numbered.group(2));
                continue;
            }
            appendInline(out, line);
        }
        return out;
    }

    /** Inline **bold**, *italic*, `code` and [text](url) spans. */
    private void appendInline(SpannableStringBuilder out, String line) {
        int i = 0;
        while (i < line.length()) {
            if (line.startsWith("**", i)) {
                int end = line.indexOf("**", i + 2);
                if (end > i + 2) {
                    int start = out.length();
                    out.append(line.substring(i + 2, end));
                    out.setSpan(new StyleSpan(Typeface.BOLD), start,
                            out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    i = end + 2;
                    continue;
                }
            }
            if (line.charAt(i) == '*' || line.charAt(i) == '_') {
                char marker = line.charAt(i);
                int end = line.indexOf(marker, i + 1);
                if (end > i + 1) {
                    int start = out.length();
                    out.append(line.substring(i + 1, end));
                    out.setSpan(new StyleSpan(Typeface.ITALIC), start,
                            out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    i = end + 1;
                    continue;
                }
            }
            if (line.charAt(i) == '`') {
                int end = line.indexOf('`', i + 1);
                if (end > i + 1) {
                    int start = out.length();
                    out.append(line.substring(i + 1, end));
                    out.setSpan(new TypefaceSpan("monospace"), start,
                            out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    out.setSpan(new BackgroundColorSpan(ui.accentSoft),
                            start, out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    i = end + 1;
                    continue;
                }
            }
            if (line.charAt(i) == '[') {
                int close = line.indexOf("](", i + 1);
                int end = close < 0 ? -1 : line.indexOf(')', close + 2);
                if (close > i + 1 && end > close + 2) {
                    String label = line.substring(i + 1, close);
                    String url = line.substring(close + 2, end);
                    int start = out.length();
                    out.append(label).append(" (").append(url).append(")");
                    out.setSpan(new ForegroundColorSpan(ui.accent), start,
                            out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    out.setSpan(new UnderlineSpan(), start, out.length(),
                            Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
                    i = end + 1;
                    continue;
                }
            }
            out.append(line.charAt(i));
            i++;
        }
    }

    // ---- font ----------------------------------------------------------------------------------

    private TextView fontStatus;
    private LinearLayout fontPreview;
    private EditText fontCustomInput;

    private void buildFont() {
        content.addView(ui.sectionHeader("FONT FILE"));
        content.addView(ui.flatRow(R.drawable.ic_font_size,
                "Pick a font file", "TTF or OTF", null, ui.accent,
                () -> pickFile("*/*", null, REQ_FONT_FILE)));
        fontStatus = noteText(content,
                "No font picked yet, showing the system font", ui.muted);
        fontCustomInput = labeledInput(content, "CUSTOM TEXT",
                "Type your own preview text", false, false);
        content.addView(ui.sectionHeader("PREVIEW"));
        fontPreview = new LinearLayout(this);
        fontPreview.setOrientation(LinearLayout.VERTICAL);
        fontPreview.setPadding(ui.dp(18), ui.dp(6), ui.dp(18), ui.dp(6));
        content.addView(fontPreview);
        watch(fontCustomInput, this::refreshFontPreview);
        refreshFontPreview();
    }

    private void refreshFontPreview() {
        if (fontPreview == null) return;
        fontPreview.removeAllViews();
        String pangram = "The quick brown fox jumps over the lazy dog";
        String digits = "0123456789  ABCDEFG  abcdefg  !@#$%&?";
        int[] sizes = {14, 20, 28, 40};
        for (int size : sizes) {
            TextView sample = ui.text(pangram, size, ui.text, false);
            if (pickedTypeface != null) sample.setTypeface(pickedTypeface);
            sample.setPadding(0, ui.dp(8), 0, 0);
            fontPreview.addView(sample);
        }
        TextView digitSample = ui.text(digits, 18, ui.text, false);
        if (pickedTypeface != null) digitSample.setTypeface(pickedTypeface);
        digitSample.setPadding(0, ui.dp(14), 0, 0);
        fontPreview.addView(digitSample);
        String custom = fontCustomInput == null ? ""
                : fontCustomInput.getText().toString();
        if (!custom.isEmpty()) {
            TextView customSample = ui.text(custom, 26, ui.accent, false);
            if (pickedTypeface != null) {
                customSample.setTypeface(pickedTypeface);
            }
            customSample.setPadding(0, ui.dp(14), 0, 0);
            fontPreview.addView(customSample);
        }
    }

    private void loadPickedFont(final Uri uri) {
        final String name = displayName(uri);
        fontStatus.setText("Loading " + name + " ...");
        io.execute(() -> {
            try {
                String lower = name.toLowerCase(Locale.ROOT);
                String ext = lower.endsWith(".otf") ? ".otf" : ".ttf";
                File cached = new File(getCacheDir(), "pakra-preview" + ext);
                try (InputStream in = getContentResolver()
                        .openInputStream(uri);
                     OutputStream outStream = new FileOutputStream(cached)) {
                    if (in == null) throw new IllegalStateException(
                            "Cannot open file");
                    byte[] buffer = new byte[32 * 1024];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        outStream.write(buffer, 0, read);
                    }
                }
                final Typeface typeface = Typeface.createFromFile(cached);
                if (typeface == null) throw new IllegalStateException(
                        "Not a readable font file");
                handler.post(() -> {
                    pickedTypeface = typeface;
                    fontStatus.setText(name);
                    refreshFontPreview();
                    ui.fadeSlideIn(fontPreview, 0);
                });
            } catch (Exception e) {
                final String message = e.getMessage();
                handler.post(() -> fontStatus.setText(
                        "Cannot load font: " + message));
            }
        });
    }

    // ---- audio -----------------------------------------------------------------------------------

    private TextView[] audioRows;
    private String[] audioLabels;

    private void buildAudio() {
        content.addView(ui.sectionHeader("AUDIO FILE"));
        content.addView(ui.flatRow(R.drawable.ic_audio, "Pick audio",
                "MP3, M4A, WAV, FLAC and more", null, ui.accent,
                () -> pickFile("audio/*", null, REQ_AUDIO_FILE)));
        audioStatus = noteText(content, "No audio picked yet", ui.muted);
        content.addView(ui.sectionHeader("INFORMATION  ·  TAP TO COPY"));
        audioLabels = new String[]{"FILE", "TITLE", "ARTIST", "ALBUM",
                "DURATION", "BITRATE", "SAMPLE RATE", "FORMAT", "SIZE"};
        audioRows = new TextView[audioLabels.length];
        for (int i = 0; i < audioLabels.length; i++) {
            audioRows[i] = valueRow(content, audioLabels[i]);
        }
        content.addView(ui.sectionHeader("PLAYER"));
        audioProgress = noteText(content, "0:00 / 0:00", ui.muted);
        content.addView(ui.flatRow(R.drawable.ic_play, "Play", null, null,
                ui.accent, this::playAudio));
        content.addView(ui.flatRow(R.drawable.ic_pause, "Pause", null, null,
                ui.accent, this::pauseAudio));
        content.addView(ui.flatRow(R.drawable.ic_close, "Stop", null, null,
                ui.accent, this::stopAudio));
    }

    private void loadPickedAudio(final Uri uri) {
        final String name = displayName(uri);
        audioStatus.setText("Loading " + name + " ...");
        releasePlayer();
        handler.removeCallbacks(progressTick);
        audioProgress.setText("0:00 / 0:00");
        io.execute(() -> {
            final String[] values = new String[audioLabels.length];
            for (int i = 0; i < values.length; i++) values[i] = "—";
            values[0] = name;
            long size = displaySize(uri);
            if (size >= 0) values[8] = FileOps.formatSize(size);
            MediaMetadataRetriever retriever = new MediaMetadataRetriever();
            try {
                retriever.setDataSource(this, uri);
                values[1] = orDash(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_TITLE));
                values[2] = orDash(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_ARTIST));
                values[3] = orDash(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_ALBUM));
                long duration = parseLongOr(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_DURATION), -1);
                values[4] = formatDuration(duration);
                long bitrate = parseLongOr(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_BITRATE), -1);
                values[5] = bitrate < 0 ? "—"
                        : Math.round(bitrate / 1000.0) + " kbps";
                values[7] = orDash(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_MIMETYPE));
            } catch (Exception e) {
                values[1] = "Error: " + e.getMessage();
            } finally {
                try {
                    retriever.release();
                } catch (Exception ignored) {
                }
            }
            MediaExtractor extractor = new MediaExtractor();
            try {
                extractor.setDataSource(this, uri, null);
                for (int i = 0; i < extractor.getTrackCount(); i++) {
                    MediaFormat format = extractor.getTrackFormat(i);
                    if (format.containsKey(MediaFormat.KEY_SAMPLE_RATE)) {
                        values[6] = format.getInteger(
                                MediaFormat.KEY_SAMPLE_RATE) + " Hz";
                        break;
                    }
                }
            } catch (Exception ignored) {
            } finally {
                extractor.release();
            }
            handler.post(() -> {
                for (int i = 0; i < values.length; i++) {
                    audioRows[i].setText(values[i]);
                }
                preparePlayer(uri, name);
            });
        });
    }

    private static String orDash(String value) {
        return value == null || value.trim().isEmpty() ? "—" : value.trim();
    }

    private void preparePlayer(Uri uri, final String name) {
        try {
            player = new MediaPlayer();
            player.setDataSource(this, uri);
            player.setOnPreparedListener(mp -> {
                playerPrepared = true;
                audioStatus.setText(name + "  ·  ready");
                updateAudioProgress();
            });
            player.setOnCompletionListener(mp -> {
                audioStatus.setText(name + "  ·  finished");
                updateAudioProgress();
            });
            player.setOnErrorListener((mp, what, extra) -> {
                audioStatus.setText("Playback error " + what + " / " + extra);
                return true;
            });
            player.prepareAsync();
            audioStatus.setText("Preparing " + name + " ...");
        } catch (Exception e) {
            audioStatus.setText("Cannot play audio: " + e.getMessage());
            releasePlayer();
        }
    }

    private void playAudio() {
        if (player == null || !playerPrepared) {
            toast("Pick an audio file first");
            return;
        }
        try {
            player.start();
            handler.removeCallbacks(progressTick);
            handler.post(progressTick);
        } catch (Exception e) {
            toast("Cannot play: " + e.getMessage());
        }
    }

    private void pauseAudio() {
        if (player == null || !playerPrepared) return;
        try {
            if (player.isPlaying()) player.pause();
            updateAudioProgress();
        } catch (Exception ignored) {
        }
    }

    private void stopAudio() {
        if (player == null || !playerPrepared) return;
        try {
            if (player.isPlaying()) player.pause();
            player.seekTo(0);
            updateAudioProgress();
        } catch (Exception ignored) {
        }
    }

    private void updateAudioProgress() {
        if (audioProgress == null) return;
        if (player == null || !playerPrepared) {
            audioProgress.setText("0:00 / 0:00");
            return;
        }
        try {
            audioProgress.setText(formatDuration(player.getCurrentPosition())
                    + " / " + formatDuration(player.getDuration()));
        } catch (Exception ignored) {
        }
    }

    private void releasePlayer() {
        if (player != null) {
            try {
                player.release();
            } catch (Exception ignored) {
            }
            player = null;
        }
        playerPrepared = false;
    }

    // ---- video -------------------------------------------------------------------------------------

    private TextView[] videoRows;
    private String[] videoLabels;
    private ImageView videoThumb;
    private TextView videoStatus;
    private Uri pickedVideoUri;

    private void buildVideo() {
        content.addView(ui.sectionHeader("VIDEO FILE"));
        content.addView(ui.flatRow(R.drawable.ic_video, "Pick video",
                "MP4, MKV, WEBM and more", null, ui.accent,
                () -> pickFile("video/*", null, REQ_VIDEO_FILE)));
        videoStatus = noteText(content, "No video picked yet", ui.muted);
        videoThumb = new ImageView(this);
        LinearLayout.LayoutParams thumbParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(220));
        thumbParams.setMargins(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(8));
        videoThumb.setLayoutParams(thumbParams);
        videoThumb.setScaleType(ImageView.ScaleType.FIT_CENTER);
        videoThumb.setBackgroundColor(ui.surface);
        videoThumb.setContentDescription("Video thumbnail");
        content.addView(videoThumb);
        content.addView(ui.sectionHeader("INFORMATION  ·  TAP TO COPY"));
        videoLabels = new String[]{"FILE", "DURATION", "RESOLUTION",
                "ROTATION", "BITRATE", "FORMAT", "SIZE"};
        videoRows = new TextView[videoLabels.length];
        for (int i = 0; i < videoLabels.length; i++) {
            videoRows[i] = valueRow(content, videoLabels[i]);
        }
        content.addView(ui.sectionHeader("ACTIONS"));
        content.addView(ui.flatRow(R.drawable.ic_play, "Play video",
                "Open in a video player app", null, ui.accent, () -> {
                    if (pickedVideoUri == null) {
                        toast("Pick a video first");
                        return;
                    }
                    Intent intent = new Intent(Intent.ACTION_VIEW);
                    intent.setDataAndType(pickedVideoUri, "video/*");
                    intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                    try {
                        startActivity(intent);
                    } catch (Exception e) {
                        toast("No video player app found");
                    }
                }));
    }

    private void loadPickedVideo(final Uri uri) {
        pickedVideoUri = uri;
        final String name = displayName(uri);
        videoStatus.setText("Loading " + name + " ...");
        videoThumb.setImageBitmap(null);
        io.execute(() -> {
            final String[] values = new String[videoLabels.length];
            for (int i = 0; i < values.length; i++) values[i] = "—";
            values[0] = name;
            long size = displaySize(uri);
            if (size >= 0) values[6] = FileOps.formatSize(size);
            Bitmap frame = null;
            String error = null;
            MediaMetadataRetriever retriever = new MediaMetadataRetriever();
            try {
                retriever.setDataSource(this, uri);
                long duration = parseLongOr(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_DURATION), -1);
                values[1] = formatDuration(duration);
                String width = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH);
                String height = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT);
                if (width != null && height != null) {
                    values[2] = width + " x " + height;
                }
                String rotation = retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_VIDEO_ROTATION);
                values[3] = rotation == null ? "0°" : rotation + "°";
                long bitrate = parseLongOr(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_BITRATE), -1);
                values[4] = bitrate < 0 ? "—"
                        : String.format(Locale.ROOT, "%.2f Mbps",
                                bitrate / 1000000.0);
                values[5] = orDash(retriever.extractMetadata(
                        MediaMetadataRetriever.METADATA_KEY_MIMETYPE));
                long frameTimeUs = duration > 2000 ? 1000000L : 0L;
                frame = retriever.getFrameAtTime(frameTimeUs,
                        MediaMetadataRetriever.OPTION_CLOSEST_SYNC);
                if (frame == null && frameTimeUs != 0L) {
                    frame = retriever.getFrameAtTime(0L,
                            MediaMetadataRetriever.OPTION_CLOSEST_SYNC);
                }
            } catch (Exception e) {
                error = e.getMessage();
            } finally {
                try {
                    retriever.release();
                } catch (Exception ignored) {
                }
            }
            final Bitmap finalFrame = frame;
            final String finalError = error;
            handler.post(() -> {
                for (int i = 0; i < values.length; i++) {
                    videoRows[i].setText(values[i]);
                }
                if (finalFrame != null) {
                    videoThumb.setImageBitmap(finalFrame);
                    ui.fadeSlideIn(videoThumb, 0);
                }
                videoStatus.setText(finalError == null ? name
                        : "Cannot read video: " + finalError);
            });
        });
    }
}
