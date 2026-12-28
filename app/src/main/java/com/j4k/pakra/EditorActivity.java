package com.j4k.pakra;

import android.app.Activity;
import android.app.Dialog;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.Spannable;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pakra code / text editor: syntax highlighting for major languages,
 * line numbers, find and replace, undo/redo, word-wrap toggle,
 * adjustable font size, exact-filename save. Flat rows, no boxed
 * buttons, animated entrance.
 */
public class EditorActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private Ui ui;
    private File file;
    private EditText editor;
    private TextView lineNumbers;
    private TextView titleText;
    private TextView statusText;
    private ScrollView editorScroll;
    private HorizontalScrollView editorHScroll;
    private LinearLayout findBar;
    private EditText findInput;
    private EditText replaceInput;
    private boolean wrap = true;
    private boolean showLineNumbers = true;
    private boolean highlight = true;
    private boolean dirty;
    private boolean applyingHistory;
    private int fontSize = 13;
    private final Deque<String> undoStack = new ArrayDeque<>();
    private final Deque<String> redoStack = new ArrayDeque<>();
    private String lastSnapshot = "";
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();
    private Runnable highlightTask;
    private Runnable statusTask;
    private int cachedLines = -1;

    private static final String KEYWORDS =
            "abstract|as|async|await|bool|boolean|break|case|catch|char|class|"
            + "const|continue|data|def|default|defer|delete|do|double|else|"
            + "enum|export|extends|extern|false|final|finally|float|for|from|"
            + "fun|func|function|go|goto|if|implements|import|in|include|int|"
            + "interface|internal|is|lambda|let|long|match|mut|namespace|new|"
            + "nil|null|object|override|package|private|protected|public|"
            + "raise|return|sealed|short|signed|sizeof|static|struct|super|"
            + "switch|this|throw|throws|true|try|type|typedef|typeof|uint|"
            + "union|unsigned|use|using|val|var|virtual|void|volatile|when|"
            + "where|while|with|yield|echo|print|printf|require|module|"
            + "end|then|fi|done|local|function|select|insert|update|delete|"
            + "create|table|where|join|group|order|limit";

    private static final Pattern P_KEYWORDS =
            Pattern.compile("\\b(?:" + KEYWORDS + ")\\b");
    private static final Pattern P_TYPES =
            Pattern.compile("\\b[A-Z][A-Za-z0-9_]*\\b");
    private static final Pattern P_NUMBERS =
            Pattern.compile("\\b\\d[\\d_]*(\\.\\d+)?([eE][+-]?\\d+)?\\b");
    private static final Pattern P_STRINGS = Pattern.compile(
            "\"([^\"\\\\]|\\\\.)*\"|'([^'\\\\]|\\\\.)*'"
                    + "|`([^`\\\\]|\\\\.)*`");
    private static final Pattern P_COMMENTS =
            Pattern.compile("//.*|#.*|/\\*[\\s\\S]*?\\*/|<!--.*?-->");

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        fontSize = getSharedPreferences("pakra", MODE_PRIVATE)
                .getInt("editorFont", 13);
        wrap = getSharedPreferences("pakra", MODE_PRIVATE)
                .getBoolean("editorWrap", true);
        showLineNumbers = getSharedPreferences("pakra", MODE_PRIVATE)
                .getBoolean("editorLineNumbers", true);
        highlight = getSharedPreferences("pakra", MODE_PRIVATE)
                .getBoolean("editorHighlight", true);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        loadFile();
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
        top.addView(toolButton(R.drawable.ic_back, "Back", this::confirmExit));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = ui.text(file == null ? "Editor" : file.getName(),
                16, ui.text, true);
        titleText.setSingleLine(true);
        titleText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        statusText = ui.text("", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(titleText);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_undo, "Undo", this::undo));
        top.addView(toolButton(R.drawable.ic_redo, "Redo", this::redo));
        top.addView(toolButton(R.drawable.ic_find, "Find and replace",
                this::toggleFindBar));
        top.addView(toolButton(R.drawable.ic_save, "Save", this::save));
        top.addView(toolButton(R.drawable.ic_tools, "Editor tools",
                this::showEditorMenu));
        root.addView(top);
        root.addView(ui.divider());

        findBar = new LinearLayout(this);
        findBar.setOrientation(LinearLayout.VERTICAL);
        findBar.setBackgroundColor(ui.surface);
        findBar.setPadding(ui.dp(12), ui.dp(6), ui.dp(12), ui.dp(8));
        findBar.setVisibility(View.GONE);
        findInput = plainInput("Find");
        replaceInput = plainInput("Replace with");
        findBar.addView(findInput);
        findBar.addView(replaceInput);
        LinearLayout findActions = new LinearLayout(this);
        findActions.setOrientation(LinearLayout.HORIZONTAL);
        findActions.setGravity(Gravity.END);
        findActions.addView(ui.flatAction("Find next", ui.accent,
                this::findNext));
        findActions.addView(ui.flatAction("Replace", ui.accent,
                this::replaceOne));
        findActions.addView(ui.flatAction("Replace all", ui.accent,
                this::replaceAll));
        findBar.addView(findActions);
        root.addView(findBar);

        LinearLayout editorRow = new LinearLayout(this);
        editorRow.setOrientation(LinearLayout.HORIZONTAL);
        editorRow.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        lineNumbers = ui.text("1", fontSize, ui.muted, false);
        lineNumbers.setTypeface(Typeface.MONOSPACE);
        lineNumbers.setGravity(Gravity.END | Gravity.TOP);
        lineNumbers.setPadding(ui.dp(8), ui.dp(12), ui.dp(8), ui.dp(12));
        lineNumbers.setBackgroundColor(ui.surface);
        lineNumbers.setVisibility(showLineNumbers
                ? View.VISIBLE : View.GONE);
        editorRow.addView(lineNumbers, new LinearLayout.LayoutParams(
                ui.dp(52), ViewGroup.LayoutParams.MATCH_PARENT));

        editor = new EditText(this);
        editor.setTypeface(Typeface.MONOSPACE);
        editor.setTextSize(fontSize);
        editor.setTextColor(ui.text);
        editor.setHintTextColor(ui.muted);
        editor.setBackgroundColor(ui.bg);
        editor.setGravity(Gravity.TOP | Gravity.START);
        editor.setPadding(ui.dp(12), ui.dp(12), ui.dp(12), ui.dp(12));
        editor.setSingleLine(false);
        editor.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        editor.setHorizontallyScrolling(!wrap);
        editor.addTextChangedListener(new TextWatcher() {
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
                // Per keystroke work stays tiny: no whole-file
                // toString/split, no line-number rebuild unless
                // the line count actually changed.
                if (!applyingHistory) {
                    if (!dirty) {
                        dirty = true;
                        titleText.setText((file == null ? "Editor"
                                : file.getName()) + " *");
                    }
                    scheduleStatus();
                    scheduleSnapshot();
                }
                updateLineNumbers();
                scheduleHighlight();
            }
        });

        editorHScroll = new HorizontalScrollView(this);
        editorHScroll.addView(editor, new HorizontalScrollView.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        editorScroll = new ScrollView(this);
        editorScroll.addView(editorHScroll, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        editorScroll.setOnScrollChangeListener((v, x, y, oldX, oldY) ->
                lineNumbers.setScrollY(y));
        editorRow.addView(editorScroll, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        root.addView(editorRow);

        setContentView(root);
        ui.fadeInScreen(root);
    }

    private EditText plainInput(String hint) {
        EditText input = new EditText(this);
        input.setHint(hint);
        input.setSingleLine(true);
        input.setTextSize(14);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(4), ui.dp(8), ui.dp(4), ui.dp(8));
        return input;
    }

    private void loadFile() {
        if (file == null) {
            statusText.setText("No file");
            return;
        }
        LanguageIcons.Badge badge = LanguageIcons.forFile(file.getName());
        statusText.setText((badge != null ? badge.language : "Text")
                + "  -  " + FileOps.formatSize(file.length()));
        io.execute(() -> {
            String content;
            try {
                byte[] data = Files.readAllBytes(file.toPath());
                if (data.length > 8 * 1024 * 1024) {
                    content = new String(data, 0, 8 * 1024 * 1024,
                            StandardCharsets.UTF_8)
                            + "\n\n[Pakra editor: first 8 MB shown]";
                } else {
                    content = new String(data, StandardCharsets.UTF_8);
                }
            } catch (Exception e) {
                content = "";
                handler.post(() -> toast("Cannot read file: " + e.getMessage()));
            }
            String finalContent = content;
            handler.post(() -> {
                applyingHistory = true;
                editor.setText(finalContent);
                editor.setSelection(0);
                applyingHistory = false;
                cachedLines = -1;
                lastSnapshot = finalContent;
                dirty = false;
                updateLineNumbers();
                scheduleHighlight();
                updateStatus();
            });
        });
    }

    private int countLines() {
        Editable text = editor.getText();
        int lines = 1;
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) == '\n') lines++;
        }
        return lines;
    }

    private void scheduleStatus() {
        if (statusTask != null) handler.removeCallbacks(statusTask);
        statusTask = this::updateStatus;
        handler.postDelayed(statusTask, 300);
    }

    private void updateStatus() {
        LanguageIcons.Badge badge = file == null ? null
                : LanguageIcons.forFile(file.getName());
        String language = badge != null ? badge.language : "Text";
        int lines = cachedLines > 0 ? cachedLines : countLines();
        statusText.setText(language + "  -  " + lines + " lines"
                + (dirty ? "  -  unsaved" : "  -  saved"));
        titleText.setText((file == null ? "Editor" : file.getName())
                + (dirty ? " *" : ""));
    }

    private void updateLineNumbers() {
        int lines = countLines();
        if (lines == cachedLines) return;
        cachedLines = lines;
        if (!showLineNumbers) return;
        StringBuilder sb = new StringBuilder(lines * 4);
        for (int i = 1; i <= lines; i++) {
            sb.append(i);
            if (i < lines) sb.append('\n');
        }
        lineNumbers.setText(sb.toString());
    }

    // ---- syntax highlighting --------------------------------------------------

    private void scheduleHighlight() {
        if (highlightTask != null) handler.removeCallbacks(highlightTask);
        highlightTask = this::applyHighlight;
        handler.postDelayed(highlightTask, 350);
    }

    private void applyHighlight() {
        if (!highlight) return;
        try {
            applyHighlightInner();
        } catch (Exception ignored) {
            // Highlighting must never crash the editor back home.
        }
    }

    private void applyHighlightInner() {
        Editable text = editor.getText();
        if (text.length() > 400_000) return; // keep huge files smooth
        // Highlight only a window around the cursor, never the
        // whole file: typing stays smooth on any size.
        int cursor = Math.max(0, editor.getSelectionStart());
        int from = Math.max(0, cursor - 12_000);
        while (from > 0 && text.charAt(from - 1) != '\n') from--;
        int to = Math.min(text.length(), cursor + 12_000);
        while (to < text.length() && text.charAt(to) != '\n') to++;
        ForegroundColorSpan[] spans =
                text.getSpans(from, to, ForegroundColorSpan.class);
        for (ForegroundColorSpan span : spans) text.removeSpan(span);
        String source = text.subSequence(from, to).toString();
        int keywordColor = ui.dark ? 0xFFFF7B72 : 0xFFB31217;
        int stringColor = ui.dark ? 0xFFA5D6A7 : 0xFF2E7D32;
        int commentColor = ui.muted;
        int numberColor = ui.dark ? 0xFFFFCC80 : 0xFFE65100;
        int typeColor = ui.dark ? 0xFF82B1FF : 0xFF1565C0;
        highlightPattern(text, source, from, P_KEYWORDS, keywordColor);
        highlightPattern(text, source, from, P_TYPES, typeColor);
        highlightPattern(text, source, from, P_NUMBERS, numberColor);
        highlightPattern(text, source, from, P_STRINGS, stringColor);
        highlightPattern(text, source, from, P_COMMENTS, commentColor);
    }

    private void highlightPattern(Editable text, String source,
                                  int offset, Pattern pattern, int color) {
        Matcher matcher = pattern.matcher(source);
        int guard = 0;
        while (matcher.find() && guard++ < 1200) {
            text.setSpan(new ForegroundColorSpan(color),
                    offset + matcher.start(), offset + matcher.end(),
                    Spannable.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
    }

    // ---- editing ----------------------------------------------------------------

    private void scheduleSnapshot() {
        handler.removeCallbacks(snapshotTask);
        handler.postDelayed(snapshotTask, 1500);
    }

    private final Runnable snapshotTask = () -> {
        String current = editor.getText().toString();
        if (!current.equals(lastSnapshot)) {
            undoStack.push(lastSnapshot);
            while (undoStack.size() > 30) undoStack.removeLast();
            redoStack.clear();
            lastSnapshot = current;
        }
    };

    private void undo() {
        handler.removeCallbacks(snapshotTask);
        String current = editor.getText().toString();
        if (!current.equals(lastSnapshot)) {
            undoStack.push(lastSnapshot);
            lastSnapshot = current;
        }
        if (undoStack.isEmpty()) {
            toast("Nothing to undo");
            return;
        }
        redoStack.push(editor.getText().toString());
        setEditorText(undoStack.pop());
    }

    private void redo() {
        if (redoStack.isEmpty()) {
            toast("Nothing to redo");
            return;
        }
        undoStack.push(editor.getText().toString());
        setEditorText(redoStack.pop());
    }

    private void setEditorText(String value) {
        int cursor = Math.min(editor.getSelectionStart(), value.length());
        applyingHistory = true;
        editor.setText(value);
        editor.setSelection(Math.max(0, cursor));
        applyingHistory = false;
        lastSnapshot = value;
        dirty = true;
        updateLineNumbers();
        scheduleHighlight();
        updateStatus();
    }

    private void save() {
        if (file == null) return;
        String content = editor.getText().toString();
        io.execute(() -> {
            try {
                Files.write(file.toPath(),
                        content.getBytes(StandardCharsets.UTF_8));
                handler.post(() -> {
                    dirty = false;
                    updateStatus();
                    toast("Saved " + file.getName());
                });
            } catch (Exception e) {
                handler.post(() -> toast("Save failed: " + e.getMessage()));
            }
        });
    }

    private void toggleFindBar() {
        boolean show = findBar.getVisibility() != View.VISIBLE;
        if (show) {
            findBar.setVisibility(View.VISIBLE);
            ui.fadeSlideIn(findBar, 0);
            findInput.requestFocus();
        } else {
            findBar.setVisibility(View.GONE);
        }
    }

    private void findNext() {
        String query = findInput.getText().toString();
        if (query.isEmpty()) return;
        String source = editor.getText().toString();
        int from = Math.max(editor.getSelectionEnd(), 0);
        int index = source.toLowerCase(Locale.ROOT)
                .indexOf(query.toLowerCase(Locale.ROOT), from);
        if (index < 0) {
            index = source.toLowerCase(Locale.ROOT)
                    .indexOf(query.toLowerCase(Locale.ROOT));
        }
        if (index < 0) {
            toast("Not found: " + query);
            return;
        }
        editor.requestFocus();
        editor.setSelection(index, index + query.length());
        scrollToCursor();
    }

    private void scrollToCursor() {
        Editable text = editor.getText();
        int upto = Math.min(text.length(),
                Math.max(0, editor.getSelectionStart()));
        int line = 0;
        for (int i = 0; i < upto; i++) {
            if (text.charAt(i) == '\n') line++;
        }
        final int scrollY = Math.max(0,
                line * ui.dp(fontSize + 6) - ui.dp(80));
        editorScroll.post(() -> editorScroll.smoothScrollTo(0, scrollY));
    }

    private void replaceOne() {
        String query = findInput.getText().toString();
        if (query.isEmpty()) return;
        int start = editor.getSelectionStart();
        int end = editor.getSelectionEnd();
        String selectedText = start >= 0 && end > start
                ? editor.getText().subSequence(start, end).toString() : "";
        if (selectedText.equalsIgnoreCase(query)) {
            editor.getText().replace(start, end,
                    replaceInput.getText().toString());
        }
        findNext();
    }

    private void replaceAll() {
        String query = findInput.getText().toString();
        if (query.isEmpty()) return;
        String source = editor.getText().toString();
        String replaced = Pattern.compile(Pattern.quote(query),
                        Pattern.CASE_INSENSITIVE)
                .matcher(source)
                .replaceAll(Matcher.quoteReplacement(
                        replaceInput.getText().toString()));
        int count = source.length() == replaced.length() ? 0 : 1;
        setEditorText(replaced);
        toast(count == 0 && source.equals(replaced)
                ? "Not found: " + query : "Replaced all");
    }

    private void showEditorMenu() {
        Ui.Sheet sheet = ui.floatingTools(this,
                file == null ? "Editor" : file.getName(),
                file == null ? "" : file.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_save, "Save", "Exact filename kept",
                this::save);
        ui.sheetRow(sheet, R.drawable.ic_wrap,
                wrap ? "Word wrap: on" : "Word wrap: off", null, () -> {
                    wrap = !wrap;
                    getSharedPreferences("pakra", MODE_PRIVATE).edit()
                            .putBoolean("editorWrap", wrap).apply();
                    editor.setHorizontallyScrolling(!wrap);
                    toast(wrap ? "Word wrap on" : "Word wrap off");
                });
        ui.sheetRow(sheet, R.drawable.ic_font_size, "Font size: " + fontSize,
                "Tap to cycle 11 - 20", () -> {
                    fontSize = fontSize >= 20 ? 11 : fontSize + 1;
                    getSharedPreferences("pakra", MODE_PRIVATE).edit()
                            .putInt("editorFont", fontSize).apply();
                    editor.setTextSize(fontSize);
                    lineNumbers.setTextSize(fontSize);
                });
        ui.sheetRow(sheet, R.drawable.ic_list,
                showLineNumbers ? "Line numbers: on"
                        : "Line numbers: off", null, () -> {
                    showLineNumbers = !showLineNumbers;
                    getSharedPreferences("pakra", MODE_PRIVATE).edit()
                            .putBoolean("editorLineNumbers",
                                    showLineNumbers).apply();
                    lineNumbers.setVisibility(showLineNumbers
                            ? View.VISIBLE : View.GONE);
                });
        ui.sheetRow(sheet, R.drawable.ic_code,
                highlight ? "Syntax highlighting: on"
                        : "Syntax highlighting: off", null, () -> {
                    highlight = !highlight;
                    getSharedPreferences("pakra", MODE_PRIVATE).edit()
                            .putBoolean("editorHighlight", highlight)
                            .apply();
                    if (highlight) scheduleHighlight();
                    else {
                        Editable text = editor.getText();
                        for (ForegroundColorSpan span : text.getSpans(0,
                                text.length(),
                                ForegroundColorSpan.class)) {
                            text.removeSpan(span);
                        }
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_find, "Find and replace", null,
                this::toggleFindBar);
        ui.sheetRow(sheet, R.drawable.ic_undo, "Undo", null, this::undo);
        ui.sheetRow(sheet, R.drawable.ic_redo, "Redo", null, this::redo);
        ui.sheetRow(sheet, R.drawable.ic_select_all, "Select all", null,
                () -> editor.selectAll());
        ui.sheetRow(sheet, R.drawable.ic_copy_path, "Copy path", null, () -> {
            if (file != null) copyToClipboard(file.getAbsolutePath());
        });
        sheet.dialog.show();
    }

    private void copyToClipboard(String value) {
        android.content.ClipboardManager clipboard =
                (android.content.ClipboardManager)
                        getSystemService(CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(
                    android.content.ClipData.newPlainText("Pakra", value));
            toast("Copied");
        }
    }

    private void confirmExit() {
        if (!dirty) {
            finish();
            overridePendingTransition(R.anim.screen_enter_back,
                    R.anim.screen_exit_back);
            return;
        }
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text("Unsaved changes", 17, ui.text, true));
        TextView message = ui.text("Save " + file.getName()
                + " before leaving?", 14, ui.muted, false);
        message.setPadding(0, ui.dp(8), 0, ui.dp(8));
        content.addView(message);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        Dialog dialog = ui.centerDialog(this, content);
        actions.addView(ui.flatAction("Discard", ui.danger, () -> {
            dialog.dismiss();
            finish();
        }));
        actions.addView(ui.flatAction("Cancel", ui.muted, dialog::dismiss));
        actions.addView(ui.flatAction("Save", ui.accent, () -> {
            dialog.dismiss();
            save();
            handler.postDelayed(this::finish, 350);
        }));
        content.addView(actions);
        dialog.show();
    }

    @Override
    public void onBackPressed() {
        confirmExit();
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
