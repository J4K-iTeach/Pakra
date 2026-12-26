package com.j4k.pakra;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.SpannableString;
import android.text.TextWatcher;
import android.text.style.ForegroundColorSpan;
import android.text.style.StyleSpan;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.inputmethod.EditorInfo;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Pakra terminal: a real persistent shell process (sh, or su when root
 * is requested and available) with command history, quick commands,
 * copy / clear, kill + restart and a root toggle. The same screen in
 * logcat mode streams `logcat -v time` with pause / resume, a live
 * text filter, clear (logcat -c) and copy.
 *
 * There is no pseudo-terminal, so full-screen programs (vi, top
 * interactive mode) will not behave; ordinary commands, pipes and
 * redirects work because a real shell interprets them.
 */
public class TerminalActivity extends Activity {

    public static final String EXTRA_PATH = "path";
    public static final String EXTRA_ROOT = "root";
    public static final String EXTRA_LOGCAT = "logcat";

    private static final int MAX_OUTPUT_CHARS = 240000;
    private static final int MAX_HISTORY = 100;
    private static final String[] QUICK_COMMANDS = {
            "pwd", "ls -la", "df -h", "getprop ro.product.model",
            "id", "ps -A | head", "env"
    };
    private static final String[] SU_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/su/bin/su", "/magisk/.core/bin/su", "/debug_ramdisk/su"
    };

    private Ui ui;
    private boolean logcatMode;
    private boolean rootMode;
    private File workDir;

    private TextView titleText;
    private TextView statusText;
    private TextView outputText;
    private ScrollView outputScroll;
    private EditText input;
    private TextView promptText;
    private TextView runAction;
    private ImageButton pauseButton;
    private LinearLayout quickBar;

    private Process process;
    private BufferedWriter stdin;
    private Thread readerThread;
    private volatile boolean shellAlive;
    private volatile boolean destroyed;
    private volatile boolean paused;
    private volatile int pausedLines;
    private volatile String filter = "";
    private int processGeneration;

    private final List<String> history = new ArrayList<>();
    private int historyIndex = -1;
    private String historyDraft = "";

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final StringBuilder pending = new StringBuilder();
    private volatile boolean flushScheduled;
    private final Runnable flushTask = this::flushPending;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        logcatMode = getIntent().getBooleanExtra(EXTRA_LOGCAT, false);
        rootMode = getIntent().getBooleanExtra(EXTRA_ROOT, false);
        workDir = resolveWorkDir(getIntent().getStringExtra(EXTRA_PATH));
        loadHistory();
        buildUi();
        startProcess();
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private File resolveWorkDir(String path) {
        if (path != null && !path.isEmpty()) {
            File f = new File(path);
            if (f.isDirectory()) return f;
            File parent = f.getParentFile();
            if (parent != null && parent.isDirectory()) return parent;
        }
        File sdcard = Environment.getExternalStorageDirectory();
        if (sdcard != null && sdcard.isDirectory()) return sdcard;
        return new File("/");
    }

    // ---- UI -----------------------------------------------------------------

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
        titleText = ui.text(logcatMode ? "Logcat" : "Terminal",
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
        if (logcatMode) {
            pauseButton = toolButton(R.drawable.ic_pause, "Pause logcat",
                    this::togglePause);
            top.addView(pauseButton);
        }
        top.addView(toolButton(R.drawable.ic_copy, "Copy output",
                this::copyOutput));
        top.addView(toolButton(R.drawable.ic_clean, "Clear output",
                this::clearOutput));
        top.addView(toolButton(R.drawable.ic_tools, "Terminal tools",
                this::showToolsSheet));
        root.addView(top);
        root.addView(ui.divider());

        outputScroll = new ScrollView(this);
        outputScroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        outputScroll.setFillViewport(true);
        HorizontalScrollView hScroll = new HorizontalScrollView(this);
        outputText = ui.text("", 12, ui.text, false);
        outputText.setTypeface(Typeface.MONOSPACE);
        outputText.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(16));
        outputText.setTextIsSelectable(true);
        outputText.setLineSpacing(0, 1.15f);
        hScroll.addView(outputText);
        outputScroll.addView(hScroll);
        root.addView(outputScroll);

        if (!logcatMode) {
            quickBar = buildQuickBar();
            root.addView(ui.divider());
            root.addView(quickBar);
        }

        root.addView(ui.divider());
        root.addView(buildInputBar());
        setContentView(root);
        ui.fadeInScreen(root);
        updateStatus();
    }

    private LinearLayout buildQuickBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setBackgroundColor(ui.surface);
        HorizontalScrollView scroll = new HorizontalScrollView(this);
        scroll.setHorizontalScrollBarEnabled(false);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(ui.dp(6), 0, ui.dp(6), 0);
        for (String command : QUICK_COMMANDS) {
            final String cmd = command;
            TextView action = ui.flatAction(cmd, ui.accent,
                    () -> runCommand(cmd));
            action.setTypeface(Typeface.MONOSPACE);
            action.setTextSize(12);
            action.setPadding(ui.dp(10), ui.dp(10), ui.dp(10), ui.dp(10));
            row.addView(action);
        }
        scroll.addView(row);
        bar.addView(scroll);
        return bar;
    }

    private LinearLayout buildInputBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(ui.surface);
        bar.setPadding(ui.dp(10), ui.dp(2), ui.dp(4), ui.dp(2));

        promptText = ui.text(logcatMode ? "" : (rootMode ? "#" : "$"),
                15, ui.accent, true);
        promptText.setTypeface(Typeface.MONOSPACE);
        if (!logcatMode) bar.addView(promptText);

        input = new EditText(this);
        input.setHint(logcatMode
                ? "Filter logs (live)" : "Type a command");
        input.setSingleLine(true);
        input.setTextSize(14);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setTypeface(Typeface.MONOSPACE);
        input.setPadding(ui.dp(8), ui.dp(12), ui.dp(4), ui.dp(12));
        input.setImeOptions(EditorInfo.IME_ACTION_SEND
                | EditorInfo.IME_FLAG_NO_EXTRACT_UI);
        input.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        input.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEND
                    || actionId == EditorInfo.IME_ACTION_DONE
                    || (event != null
                    && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                    && event.getAction() == KeyEvent.ACTION_DOWN)) {
                submitInput();
                return true;
            }
            return false;
        });
        if (logcatMode) {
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
                    filter = s.toString().trim()
                            .toLowerCase(Locale.ROOT);
                    updateStatus();
                }
            });
        }
        bar.addView(input);

        if (!logcatMode) {
            ImageButton up = toolButton(R.drawable.ic_chevron_left,
                    "Previous command", () -> stepHistory(-1));
            up.setRotation(90f);
            bar.addView(up);
            ImageButton down = toolButton(R.drawable.ic_chevron_right,
                    "Next command", () -> stepHistory(1));
            down.setRotation(90f);
            bar.addView(down);
        }

        runAction = ui.flatAction(logcatMode ? "Clear logs" : "Run",
                ui.accent, this::submitInput);
        bar.addView(runAction);
        return bar;
    }

    // ---- tools sheet ----------------------------------------------------------

    private void showToolsSheet() {
        Ui.Sheet sheet = ui.bottomSheet(this,
                logcatMode ? "Logcat tools" : "Terminal tools",
                logcatMode ? "logcat -v time (this app's logs)"
                        : (rootMode ? "su" : "sh") + "  -  "
                        + workDir.getAbsolutePath());
        if (logcatMode) {
            ui.sheetRow(sheet, paused ? R.drawable.ic_play
                            : R.drawable.ic_pause,
                    paused ? "Resume stream" : "Pause stream",
                    paused ? pausedLines + " lines skipped while paused"
                            : "Stop new lines arriving on screen",
                    this::togglePause);
            ui.sheetRow(sheet, R.drawable.ic_clean, "Clear log buffer",
                    "Runs logcat -c and clears this screen",
                    this::clearLogcatBuffer);
            ui.sheetRow(sheet, R.drawable.ic_copy, "Copy output",
                    "Copy everything shown", this::copyOutput);
            ui.sheetRow(sheet, R.drawable.ic_refresh, "Restart logcat",
                    "Kill and start the stream again", this::restartProcess);
        } else {
            ui.sheetRow(sheet, R.drawable.ic_terminal, "Quick commands",
                    "pwd, ls -la, df -h, id and more",
                    this::showQuickSheet);
            ui.sheetRow(sheet, R.drawable.ic_history, "Command history",
                    history.size() + " saved commands",
                    this::showHistorySheet);
            ui.sheetRow(sheet, R.drawable.ic_root,
                    rootMode ? "Switch to normal shell (sh)"
                            : "Switch to root shell (su)",
                    rootMode ? "Restart without root"
                            : "Restart with su - needs a rooted device",
                    this::toggleRoot);
            ui.sheetRow(sheet, R.drawable.ic_refresh, "Kill and restart shell",
                    "Stops the current process, starts a fresh one",
                    this::restartProcess);
            ui.sheetRow(sheet, R.drawable.ic_copy, "Copy output",
                    "Copy everything shown", this::copyOutput);
            ui.sheetRow(sheet, R.drawable.ic_clean, "Clear output",
                    "Clear this screen only", this::clearOutput);
        }
        sheet.dialog.show();
    }

    private void showQuickSheet() {
        Ui.Sheet sheet = ui.bottomSheet(this, "Quick commands",
                "Runs in " + workDir.getAbsolutePath());
        for (String command : QUICK_COMMANDS) {
            final String cmd = command;
            ui.sheetRow(sheet, R.drawable.ic_terminal, cmd, null,
                    () -> runCommand(cmd));
        }
        sheet.dialog.show();
    }

    private void showHistorySheet() {
        Ui.Sheet sheet = ui.bottomSheet(this, "Command history",
                history.isEmpty() ? "No commands yet"
                        : "Tap a command to run it again");
        for (int i = history.size() - 1; i >= 0; i--) {
            final String cmd = history.get(i);
            ui.sheetRow(sheet, R.drawable.ic_history, cmd, null,
                    () -> runCommand(cmd));
        }
        if (!history.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_clean, "Clear history",
                    "Forget all saved commands", () -> {
                        history.clear();
                        historyIndex = -1;
                        saveHistory();
                        toast("History cleared");
                    });
        }
        sheet.dialog.show();
    }

    // ---- process --------------------------------------------------------------

    private void startProcess() {
        stopProcess();
        final int generation = ++processGeneration;
        try {
            ProcessBuilder builder;
            if (logcatMode) {
                builder = new ProcessBuilder("logcat", "-v", "time");
            } else if (rootMode) {
                builder = new ProcessBuilder("su");
            } else {
                builder = new ProcessBuilder("sh");
            }
            builder.directory(workDir);
            builder.redirectErrorStream(true);
            builder.environment().put("TERM", "xterm-256color");
            builder.environment().put("HOME", workDir.getAbsolutePath());
            builder.environment().put("PWD", workDir.getAbsolutePath());
            process = builder.start();
            stdin = new BufferedWriter(new OutputStreamWriter(
                    process.getOutputStream(), StandardCharsets.UTF_8));
            shellAlive = true;
            paused = false;
            pausedLines = 0;
            if (pauseButton != null) {
                pauseButton.setImageResource(R.drawable.ic_pause);
            }
            appendSystem(logcatMode
                    ? "Streaming logcat -v time. Android only exposes "
                    + "this app's own logs to Pakra."
                    : "Pakra terminal - " + (rootMode ? "su (root)" : "sh")
                    + " in " + workDir.getAbsolutePath()
                    + ". Type help commands normally; exit ends the shell.");
            updateStatus();
            final Process started = process;
            readerThread = new Thread(() -> readLoop(started, generation),
                    "pakra-terminal-reader");
            readerThread.setDaemon(true);
            readerThread.start();
            if (!logcatMode && rootMode) {
                // Prove the root shell really came up; output shows uid.
                writeLine("id");
            }
        } catch (Exception e) {
            shellAlive = false;
            appendSystem("Could not start "
                    + (logcatMode ? "logcat" : rootMode ? "su" : "sh")
                    + ": " + e.getMessage());
            if (rootMode && !logcatMode) {
                appendSystem("Root may not be available on this device. "
                        + "Use Terminal tools to switch back to sh.");
            }
            updateStatus();
        }
    }

    private void readLoop(Process proc, int generation) {
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(proc.getInputStream(),
                        StandardCharsets.UTF_8))) {
            String line;
            while (!destroyed && generation == processGeneration
                    && (line = reader.readLine()) != null) {
                if (logcatMode && paused) {
                    pausedLines++;
                    continue;
                }
                if (logcatMode && !filter.isEmpty()
                        && !line.toLowerCase(Locale.ROOT).contains(filter)) {
                    continue;
                }
                queueOutput(line + "\n");
            }
        } catch (Exception ignored) {
            // Stream closed by kill / restart / destroy: handled below.
        }
        if (destroyed || generation != processGeneration) return;
        int exitCode = -1;
        try {
            exitCode = proc.waitFor();
        } catch (Exception ignored) {
        }
        final int code = exitCode;
        handler.post(() -> {
            if (destroyed || generation != processGeneration) return;
            shellAlive = false;
            flushPending();
            appendSystem(logcatMode
                    ? "[logcat stream ended, exit code " + code
                    + " - restart from Logcat tools]"
                    : "[shell exited, exit code " + code
                    + " - type a command or restart to start again]");
            if (rootMode && !logcatMode && code != 0) {
                appendSystem("su exited with an error. The device may "
                        + "not be rooted, or root was denied.");
            }
            updateStatus();
        });
    }

    private void stopProcess() {
        processGeneration++;
        shellAlive = false;
        if (stdin != null) {
            try {
                stdin.close();
            } catch (Exception ignored) {
            }
            stdin = null;
        }
        if (process != null) {
            try {
                process.destroy();
            } catch (Exception ignored) {
            }
            process = null;
        }
        readerThread = null;
    }

    private void restartProcess() {
        appendSystem(logcatMode ? "[restarting logcat]"
                : "[restarting shell]");
        startProcess();
    }

    private boolean writeLine(String line) {
        if (!shellAlive || stdin == null) return false;
        try {
            stdin.write(line);
            stdin.write("\n");
            stdin.flush();
            return true;
        } catch (Exception e) {
            appendSystem("Write failed: " + e.getMessage());
            return false;
        }
    }

    // ---- commands ---------------------------------------------------------------

    private void submitInput() {
        if (logcatMode) {
            clearLogcatBuffer();
            return;
        }
        String command = input.getText().toString().trim();
        if (command.isEmpty()) return;
        input.setText("");
        runCommand(command);
    }

    private void runCommand(String command) {
        if (logcatMode || command == null || command.trim().isEmpty()) {
            return;
        }
        String cmd = command.trim();
        rememberCommand(cmd);
        if (!shellAlive) {
            appendSystem("[shell was not running - starting a new one]");
            startProcess();
            if (!shellAlive) {
                appendSystem("Shell could not start, command not run: "
                        + cmd);
                return;
            }
        }
        appendEcho((rootMode ? "# " : "$ ") + cmd);
        if ("clear".equals(cmd)) {
            clearOutput();
            return;
        }
        boolean sent = writeLine(cmd);
        if (!sent) {
            appendSystem("Command was not sent - the shell is not "
                    + "accepting input. Restart it from Terminal tools.");
            return;
        }
        if ("exit".equals(cmd) || cmd.startsWith("exit ")) {
            appendSystem("[exit sent - the shell will close]");
        }
        scrollToBottom();
    }

    private void rememberCommand(String cmd) {
        if (!history.isEmpty()
                && history.get(history.size() - 1).equals(cmd)) {
            historyIndex = -1;
            return;
        }
        history.add(cmd);
        while (history.size() > MAX_HISTORY) history.remove(0);
        historyIndex = -1;
        saveHistory();
    }

    private void stepHistory(int direction) {
        if (history.isEmpty()) {
            toast("No command history yet");
            return;
        }
        if (historyIndex == -1) {
            historyDraft = input.getText().toString();
            historyIndex = history.size();
        }
        historyIndex += direction;
        if (historyIndex < 0) historyIndex = 0;
        if (historyIndex >= history.size()) {
            historyIndex = -1;
            input.setText(historyDraft);
        } else {
            input.setText(history.get(historyIndex));
        }
        input.setSelection(input.getText().length());
        ui.haptic(input);
    }

    private void loadHistory() {
        SharedPreferences prefs =
                getSharedPreferences("pakra", MODE_PRIVATE);
        String saved = prefs.getString("terminalHistory", "");
        if (saved == null || saved.isEmpty()) return;
        for (String line : saved.split("\n")) {
            if (!line.trim().isEmpty()) history.add(line);
        }
        while (history.size() > MAX_HISTORY) history.remove(0);
    }

    private void saveHistory() {
        StringBuilder sb = new StringBuilder();
        for (String cmd : history) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(cmd.replace('\n', ' '));
        }
        getSharedPreferences("pakra", MODE_PRIVATE).edit()
                .putString("terminalHistory", sb.toString()).apply();
    }

    private void toggleRoot() {
        if (!rootMode && !suLooksAvailable()) {
            appendSystem("No su binary found in the usual locations. "
                    + "Trying anyway - if the device is not rooted the "
                    + "shell will exit and you can switch back to sh.");
        }
        rootMode = !rootMode;
        if (promptText != null) promptText.setText(rootMode ? "#" : "$");
        appendSystem(rootMode ? "[switching to root shell (su)]"
                : "[switching to normal shell (sh)]");
        startProcess();
    }

    private boolean suLooksAvailable() {
        for (String path : SU_PATHS) {
            if (new File(path).exists()) return true;
        }
        return false;
    }

    // ---- logcat actions -----------------------------------------------------------

    private void togglePause() {
        if (!logcatMode) return;
        paused = !paused;
        if (pauseButton != null) {
            pauseButton.setImageResource(paused
                    ? R.drawable.ic_play : R.drawable.ic_pause);
            pauseButton.setContentDescription(paused
                    ? "Resume logcat" : "Pause logcat");
            ui.scalePop(pauseButton);
        }
        if (paused) {
            appendSystem("[logcat paused]");
        } else {
            appendSystem("[logcat resumed - " + pausedLines
                    + " lines skipped while paused]");
            pausedLines = 0;
        }
        updateStatus();
    }

    private void clearLogcatBuffer() {
        new Thread(() -> {
            try {
                Process clear = new ProcessBuilder("logcat", "-c").start();
                clear.waitFor();
            } catch (Exception ignored) {
            }
            handler.post(() -> {
                clearOutput();
                appendSystem("[log buffer cleared with logcat -c]");
            });
        }, "pakra-logcat-clear").start();
    }

    // ---- output -------------------------------------------------------------------

    private void queueOutput(String text) {
        synchronized (pending) {
            pending.append(text);
        }
        if (!flushScheduled) {
            flushScheduled = true;
            handler.postDelayed(flushTask, 90);
        }
    }

    private void flushPending() {
        flushScheduled = false;
        String chunk;
        synchronized (pending) {
            if (pending.length() == 0) return;
            chunk = pending.toString();
            pending.setLength(0);
        }
        outputText.append(chunk);
        trimOutputIfNeeded();
        scrollToBottom();
    }

    private void appendEcho(String line) {
        flushPending();
        SpannableString span = new SpannableString(line + "\n");
        span.setSpan(new ForegroundColorSpan(ui.accent), 0, span.length(),
                SpannableString.SPAN_EXCLUSIVE_EXCLUSIVE);
        span.setSpan(new StyleSpan(Typeface.BOLD), 0, span.length(),
                SpannableString.SPAN_EXCLUSIVE_EXCLUSIVE);
        outputText.append(span);
        trimOutputIfNeeded();
        scrollToBottom();
    }

    private void appendSystem(String line) {
        flushPending();
        SpannableString span = new SpannableString(line + "\n");
        span.setSpan(new ForegroundColorSpan(ui.muted), 0, span.length(),
                SpannableString.SPAN_EXCLUSIVE_EXCLUSIVE);
        outputText.append(span);
        trimOutputIfNeeded();
        scrollToBottom();
    }

    private void trimOutputIfNeeded() {
        CharSequence current = outputText.getText();
        if (current.length() <= MAX_OUTPUT_CHARS) return;
        int cut = current.length() - MAX_OUTPUT_CHARS / 2;
        String tail = current.subSequence(cut, current.length()).toString();
        int newline = tail.indexOf('\n');
        if (newline >= 0 && newline + 1 < tail.length()) {
            tail = tail.substring(newline + 1);
        }
        outputText.setText("[earlier output trimmed]\n" + tail);
    }

    private void scrollToBottom() {
        outputScroll.post(() ->
                outputScroll.fullScroll(View.FOCUS_DOWN));
    }

    private void clearOutput() {
        synchronized (pending) {
            pending.setLength(0);
        }
        outputText.setText("");
        ui.fadeSlideIn(outputText, 0);
    }

    private void copyOutput() {
        flushPending();
        String text = outputText.getText().toString();
        if (text.trim().isEmpty()) {
            toast("Nothing to copy yet");
            return;
        }
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText(
                    logcatMode ? "Pakra logcat" : "Pakra terminal", text));
            toast("Output copied (" + text.length() + " characters)");
        }
    }

    private void updateStatus() {
        if (statusText == null) return;
        if (logcatMode) {
            statusText.setText((shellAlive ? "Streaming" : "Stopped")
                    + (paused ? "  -  paused" : "")
                    + (filter.isEmpty() ? "" : "  -  filter: " + filter));
        } else {
            statusText.setText((rootMode ? "su (root)" : "sh")
                    + (shellAlive ? "  -  running" : "  -  exited")
                    + "  -  " + workDir.getAbsolutePath());
        }
        if (titleText != null) {
            titleText.setText(logcatMode ? "Logcat"
                    : rootMode ? "Terminal (root)" : "Terminal");
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        handler.removeCallbacks(flushTask);
        stopProcess();
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
