package com.j4k.pakra;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra hex viewer / editor-lite: paged offset + hex + ASCII,
 * jump to offset, search text or hex bytes, edit a byte at an offset.
 */
public class HexActivity extends Activity {

    public static final String EXTRA_PATH = "path";
    private static final int PAGE_SIZE = 4096;
    private static final int BYTES_PER_ROW = 16;

    private Ui ui;
    private File file;
    private TextView hexText;
    private TextView statusText;
    private long offset;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        loadPage();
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
        TextView title = ui.text(file == null ? "Hex viewer"
                : file.getName(), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        statusText = ui.text("", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_find, "Search",
                this::showSearchDialog));
        top.addView(toolButton(R.drawable.ic_edit, "Edit byte",
                this::showEditByteDialog));
        root.addView(top);
        root.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        android.widget.HorizontalScrollView hScroll =
                new android.widget.HorizontalScrollView(this);
        hexText = ui.text("", 12, ui.text, false);
        hexText.setTypeface(Typeface.MONOSPACE);
        hexText.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(12));
        hexText.setTextIsSelectable(true);
        hScroll.addView(hexText);
        scroll.addView(hScroll);
        root.addView(scroll);

        LinearLayout pager = new LinearLayout(this);
        pager.setOrientation(LinearLayout.HORIZONTAL);
        pager.setGravity(Gravity.CENTER_VERTICAL);
        pager.setBackgroundColor(ui.surface);
        pager.setPadding(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(4));
        pager.addView(ui.flatAction("Previous", ui.accent, () -> {
            offset = Math.max(0, offset - PAGE_SIZE);
            loadPage();
        }));
        TextView pageInfo = ui.text("", 12, ui.muted, false);
        pageInfo.setGravity(Gravity.CENTER);
        pageInfo.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        pageInfo.setId(View.generateViewId());
        pager.addView(pageInfo);
        pager.addView(ui.flatAction("Jump", ui.accent, this::showJumpDialog));
        pager.addView(ui.flatAction("Next", ui.accent, () -> {
            if (file != null && offset + PAGE_SIZE < file.length()) {
                offset += PAGE_SIZE;
                loadPage();
            }
        }));
        root.addView(pager);
        setContentView(root);
        ui.fadeInScreen(root);
    }

    private void loadPage() {
        if (file == null || !file.exists()) {
            hexText.setText("File not found");
            return;
        }
        io.execute(() -> {
            StringBuilder sb = new StringBuilder();
            try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
                long length = raf.length();
                long start = Math.min(offset, Math.max(0, length - 1));
                raf.seek(start);
                byte[] data = new byte[PAGE_SIZE];
                int read = raf.read(data);
                if (read < 0) read = 0;
                for (int row = 0; row < read; row += BYTES_PER_ROW) {
                    sb.append(String.format(Locale.ROOT, "%08X  ",
                            start + row));
                    StringBuilder ascii = new StringBuilder();
                    for (int i = 0; i < BYTES_PER_ROW; i++) {
                        if (row + i < read) {
                            int value = data[row + i] & 0xFF;
                            sb.append(String.format(Locale.ROOT, "%02X ",
                                    value));
                            ascii.append(value >= 32 && value < 127
                                    ? (char) value : '.');
                        } else {
                            sb.append("   ");
                            ascii.append(' ');
                        }
                        if (i == 7) sb.append(' ');
                    }
                    sb.append(" |").append(ascii).append("|\n");
                }
                String status = FileOps.formatSize(length)
                        + "  -  offset 0x"
                        + Long.toHexString(start).toUpperCase(Locale.ROOT)
                        + " / " + start;
                String body = sb.toString();
                handler.post(() -> {
                    statusText.setText(status);
                    hexText.setText(body);
                    ui.fadeSlideIn(hexText, 0);
                });
            } catch (Exception e) {
                handler.post(() -> hexText.setText(
                        "Cannot read file: " + e.getMessage()));
            }
        });
    }

    private EditText plainInput(String hint, String value) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setText(value);
        input.setSingleLine(true);
        input.setTextSize(14);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(4), ui.dp(8), ui.dp(4), ui.dp(8));
        return input;
    }

    private void inputDialog(String title, String message, EditText input,
                             String actionLabel,
                             java.util.function.Consumer<String> action) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text(title, 17, ui.text, true));
        if (message != null) {
            TextView msg = ui.text(message, 13, ui.muted, false);
            msg.setPadding(0, ui.dp(6), 0, ui.dp(4));
            content.addView(msg);
        }
        content.addView(input);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        Dialog dialog = ui.centerDialog(this, content);
        actions.addView(ui.flatAction("Cancel", ui.muted, dialog::dismiss));
        actions.addView(ui.flatAction(actionLabel, ui.accent, () -> {
            dialog.dismiss();
            action.accept(input.getText().toString().trim());
        }));
        content.addView(actions);
        dialog.show();
    }

    private void showJumpDialog() {
        inputDialog("Jump to offset",
                "Decimal or hex with 0x prefix",
                plainInput("Offset, e.g. 0x1000", ""), "Jump", value -> {
                    try {
                        offset = value.toLowerCase(Locale.ROOT)
                                .startsWith("0x")
                                ? Long.parseLong(value.substring(2), 16)
                                : Long.parseLong(value);
                        offset = Math.max(0, offset);
                        loadPage();
                    } catch (Exception e) {
                        toast("Invalid offset");
                    }
                });
    }

    private void showSearchDialog() {
        inputDialog("Search bytes",
                "Text, or hex bytes like 50 4B 03 04",
                plainInput("Search", ""), "Search", this::searchBytes);
    }

    private void searchBytes(String query) {
        if (query.isEmpty() || file == null) return;
        io.execute(() -> {
            byte[] needle = parseNeedle(query);
            long found = -1;
            try (RandomAccessFile raf = new RandomAccessFile(file, "r")) {
                byte[] data = new byte[(int) Math.min(file.length(),
                        64L * 1024 * 1024)];
                raf.readFully(data);
                outer:
                for (int i = 0; i + needle.length <= data.length; i++) {
                    for (int j = 0; j < needle.length; j++) {
                        if (data[i + j] != needle[j]) continue outer;
                    }
                    found = i;
                    break;
                }
            } catch (Exception e) {
                handler.post(() -> toast("Search failed: " + e.getMessage()));
                return;
            }
            long finalFound = found;
            handler.post(() -> {
                if (finalFound < 0) {
                    toast("Not found: " + query);
                } else {
                    offset = finalFound - (finalFound % BYTES_PER_ROW);
                    loadPage();
                    toast("Found at offset " + finalFound + " (0x"
                            + Long.toHexString(finalFound)
                            .toUpperCase(Locale.ROOT) + ")");
                }
            });
        });
    }

    private byte[] parseNeedle(String query) {
        String cleaned = query.replaceAll("[^0-9A-Fa-f]", "");
        boolean looksHex = query.matches("(?i)[0-9a-f\\s]+")
                && cleaned.length() >= 2 && cleaned.length() % 2 == 0
                && query.contains(" ");
        if (looksHex) {
            byte[] out = new byte[cleaned.length() / 2];
            for (int i = 0; i < out.length; i++) {
                out[i] = (byte) Integer.parseInt(
                        cleaned.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        }
        return query.getBytes(StandardCharsets.UTF_8);
    }

    private void showEditByteDialog() {
        inputDialog("Edit byte",
                "Format: offset = hex byte, e.g. 0x10 = FF. "
                        + "The file is edited in place.",
                plainInput("0x0 = 00", ""), "Write", value -> {
                    try {
                        String[] parts = value.split("=");
                        String offsetPart = parts[0].trim();
                        long at = offsetPart.toLowerCase(Locale.ROOT)
                                .startsWith("0x")
                                ? Long.parseLong(offsetPart.substring(2), 16)
                                : Long.parseLong(offsetPart);
                        int byteValue = Integer.parseInt(
                                parts[1].trim(), 16);
                        io.execute(() -> {
                            try (RandomAccessFile raf =
                                         new RandomAccessFile(file, "rw")) {
                                raf.seek(at);
                                raf.write(byteValue & 0xFF);
                                handler.post(() -> {
                                    toast("Wrote byte at " + at);
                                    offset = at - (at % BYTES_PER_ROW);
                                    loadPage();
                                });
                            } catch (Exception e) {
                                handler.post(() -> toast(
                                        "Write failed: " + e.getMessage()));
                            }
                        });
                    } catch (Exception e) {
                        toast("Use format: offset = hex byte");
                    }
                });
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
