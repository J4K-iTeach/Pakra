package com.j4k.pakra;

import android.content.Context;
import android.net.DhcpInfo;
import android.net.wifi.WifiManager;

import org.mozilla.javascript.BaseFunction;
import org.mozilla.javascript.ClassShutter;
import org.mozilla.javascript.ContextAction;
import org.mozilla.javascript.ContextFactory;
import org.mozilla.javascript.EvaluatorException;
import org.mozilla.javascript.NativeArray;
import org.mozilla.javascript.RhinoException;
import org.mozilla.javascript.Scriptable;
import org.mozilla.javascript.ScriptableObject;
import org.mozilla.javascript.Undefined;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Advanced platform features for Pakra: a sandboxed JavaScript
 * script engine (Mozilla Rhino), cloud storage helpers
 * (Nextcloud/WebDAV plus honest status for the OAuth clouds), and
 * LAN host discovery.
 *
 * Script engine notes:
 * <ul>
 *   <li>Rhino runs in interpreted mode only
 *       ({@code setOptimizationLevel(-1)}). Android/ART cannot load
 *       the JVM bytecode Rhino would generate in compiled mode, so
 *       interpreted mode is mandatory on Android, not a choice.
 *       It is slower than a JIT engine but fine for file scripts.</li>
 *   <li>Language version is set to 200, which is Rhino's
 *       {@code Context.VERSION_ES6} value, written as a literal so
 *       this file compiles even against a Rhino build without that
 *       constant. ES6 support in Rhino 1.7.15 is partial (let/const,
 *       arrow functions, template literals, classes mostly work;
 *       newer syntax such as optional chaining does not).</li>
 *   <li>Scripts get {@code print(...)}, {@code console.log(...)}
 *       and a {@code pakra} file object. Every {@code pakra} path
 *       is resolved inside the given work folder and rejected if
 *       its canonical path escapes that subtree. A deny-all
 *       {@link ClassShutter} plus removal of the {@code Packages}/
 *       {@code java} style globals blocks direct Java access.</li>
 *   <li>A script is capped at {@link #SCRIPT_TIMEOUT_MS}: an
 *       instruction observer aborts runaway JS, and the whole run
 *       happens on a daemon worker thread joined with a timeout.
 *       A single long native call (for example copying a huge
 *       file) cannot be interrupted mid-call; in that case the
 *       caller still returns at the timeout with a note, and the
 *       daemon thread finishes that one call in the background.</li>
 * </ul>
 *
 * LAN discovery assumes a /24 home network (the first three
 * octets fixed, hosts .1 to .254), which matches almost all home
 * Wi-Fi. On a larger subnet only the local /24 slice is scanned.
 *
 * All blocking methods here ({@link #runScript} joins a worker,
 * {@link #scanLan} does network IO) must be called off the UI
 * thread.
 */
public final class PlatformAdvanced {

    private PlatformAdvanced() {
    }

    // ------------------------------------------------------------------
    // Script engine
    // ------------------------------------------------------------------

    /** Hard wall-clock cap for one script run, in milliseconds. */
    public static final int SCRIPT_TIMEOUT_MS = 10_000;

    /** Rhino language version 200 == Context.VERSION_ES6. */
    private static final int RHINO_LANGUAGE_VERSION_ES6 = 200;

    /** Instruction-observer granularity for the timeout check. */
    private static final int INSTRUCTION_THRESHOLD = 10_000;

    /** Refuse absurdly large script sources. */
    private static final int MAX_SCRIPT_CHARS = 1_000_000;

    /** Cap collected print output so a print loop cannot OOM. */
    private static final int MAX_OUTPUT_CHARS = 256_000;

    /** readText refuses files larger than this. */
    private static final long MAX_READ_BYTES = 4L * 1024L * 1024L;

    /** writeText refuses text longer than this many characters. */
    private static final int MAX_WRITE_CHARS = 8_000_000;

    /** Recursion cap for recursive copy/delete. */
    private static final int MAX_TREE_DEPTH = 64;

    private static final int COPY_BUFFER = 128 * 1024;

    /**
     * Ready-to-run demo script. It only touches a
     * {@code pakra-demo} folder inside the work folder.
     */
    public static final String SAMPLE_SCRIPT =
            "// Pakra script demo. Paths stay inside the work folder.\n"
            + "print('Work folder: ' + pakra.cwd);\n"
            + "\n"
            + "pakra.mkdir('pakra-demo');\n"
            + "pakra.writeText('pakra-demo/hello.txt',\n"
            + "    'Hello from a Pakra script!\\n');\n"
            + "print('Wrote pakra-demo/hello.txt');\n"
            + "print('Exists: ' + pakra.exists('pakra-demo/hello.txt'));\n"
            + "print('Content: ' + pakra.readText('pakra-demo/hello.txt'));\n"
            + "\n"
            + "var names = pakra.list('.');\n"
            + "print('Items in work folder: ' + names.length);\n"
            + "for (var i = 0; i < names.length; i++) {\n"
            + "    print('  ' + names[i]);\n"
            + "}\n";

    /**
     * Runs {@code js} with {@code workDir} as the sandbox root and
     * returns everything the script printed, plus a trailing
     * {@code => value} line if the script's last expression has a
     * value, plus an {@code [error] ...} or {@code [timeout] ...}
     * line if it failed or hit the cap. Never throws for script
     * errors; the returned text is meant to be shown as-is.
     *
     * Bindings: {@code print(a, b, ...)} and
     * {@code console.log/info/warn/error(...)} collect output.
     * {@code pakra.cwd} is the work folder path (a string
     * property). {@code pakra.list(path)} returns an array of
     * entry names (exact names, sorted, folders not marked);
     * {@code pakra.readText(path)} returns UTF-8 text;
     * {@code pakra.writeText(path, text)} writes UTF-8 text,
     * creating parent folders, and returns true;
     * {@code pakra.exists(path)}, {@code pakra.mkdir(path)},
     * {@code pakra.copy(src, dst)}, {@code pakra.move(src, dst)}
     * and {@code pakra.delete(path)} return booleans. Copy/move
     * of a folder is recursive; if the destination is an existing
     * folder the source is placed inside it. Delete of a folder
     * is recursive; the work folder itself cannot be deleted.
     * Relative paths resolve against the work folder; any path
     * whose canonical form escapes the work folder throws a
     * catchable JS error.
     */
    public static String runScript(final String js, final File workDir) {
        if (js == null || js.trim().isEmpty()) {
            return "[error] Script is empty.";
        }
        if (js.length() > MAX_SCRIPT_CHARS) {
            return "[error] Script is too large (over "
                    + MAX_SCRIPT_CHARS + " characters).";
        }
        if (workDir == null) {
            return "[error] No work folder was given.";
        }
        final File root;
        try {
            if (!workDir.exists()) {
                // Best effort: a missing work folder is created so
                // first-run scripts have somewhere to write.
                workDir.mkdirs();
            }
            root = workDir.getCanonicalFile();
        } catch (final IOException e) {
            return "[error] Cannot open work folder: " + e.getMessage();
        }
        if (!root.isDirectory()) {
            return "[error] Work folder is not a folder: "
                    + root.getAbsolutePath();
        }

        final OutputBuffer output = new OutputBuffer();
        final String[] resultBox = new String[1];
        final long deadline = System.currentTimeMillis()
                + SCRIPT_TIMEOUT_MS;

        final Thread worker = new Thread(() -> {
            resultBox[0] = runScriptOnWorker(js, root, output, deadline);
        }, "pakra-script");
        // Daemon: a script stuck in one long native call must not
        // keep the app process alive after the caller times out.
        worker.setDaemon(true);
        worker.start();
        try {
            // Small grace past the deadline so the instruction
            // observer can throw and unwind cleanly first.
            worker.join(SCRIPT_TIMEOUT_MS + 1_000L);
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            worker.interrupt();
            return joinOutput(output,
                    "[error] Script run was interrupted.");
        }
        if (worker.isAlive()) {
            worker.interrupt();
            return joinOutput(output,
                    "[timeout] Script did not finish within "
                    + (SCRIPT_TIMEOUT_MS / 1000) + " seconds and was "
                    + "abandoned. A single long file operation may "
                    + "still finish in the background.");
        }
        final String result = resultBox[0];
        return result != null ? result
                : joinOutput(output, "[error] Script produced no result.");
    }

    /** Actual Rhino run; executes on the worker thread. */
    private static String runScriptOnWorker(final String js,
                                            final File root,
                                            final OutputBuffer output,
                                            final long deadline) {
        final TimeoutContextFactory factory =
                new TimeoutContextFactory(deadline);
        try {
            final Object value = factory.call(new ContextAction() {
                @Override
                public Object run(final org.mozilla.javascript.Context cx) {
                    cx.setOptimizationLevel(-1); // interpreted: required on Android
                    cx.setLanguageVersion(RHINO_LANGUAGE_VERSION_ES6);
                    // Deny all Java class access from script code
                    // (Packages, java.*, getClass().forName, ...).
                    cx.setClassShutter(new ClassShutter() {
                        @Override
                        public boolean visibleToScripts(
                                final String fullClassName) {
                            return false;
                        }
                    });
                    final ScriptableObject scope =
                            cx.initStandardObjects();
                    installBindings(cx, scope, root, output);
                    return cx.evaluateString(scope, js, "pakra-script",
                            1, null);
                }
            });
            if (value != null && value != Undefined.instance) {
                output.line("=> "
                        + org.mozilla.javascript.Context.toString(value));
            }
            final String text = output.text();
            return text.isEmpty()
                    ? "(script finished, no output)" : text;
        } catch (final ScriptTimeoutError e) {
            return joinOutput(output,
                    "[timeout] Script stopped after "
                    + (SCRIPT_TIMEOUT_MS / 1000) + " seconds.");
        } catch (final RhinoException e) {
            return joinOutput(output, "[error] " + e.getMessage());
        } catch (final RuntimeException e) {
            final String message = e.getMessage();
            return joinOutput(output, "[error] "
                    + (message != null ? message
                            : e.getClass().getSimpleName()));
        }
    }

    private static String joinOutput(final OutputBuffer output,
                                     final String tail) {
        final String text = output.text();
        return text.isEmpty() ? tail : text + tail;
    }

    /** Installs print/console/pakra and removes Java-access globals. */
    private static void installBindings(
            final org.mozilla.javascript.Context cx,
            final ScriptableObject scope,
            final File root,
            final OutputBuffer output) {
        // Standard Rhino globals that expose Java classes.
        final String[] javaGlobals = {
                "Packages", "java", "javax", "org", "com", "edu",
                "net", "JavaAdapter", "JavaImporter", "getClass"
        };
        for (final String name : javaGlobals) {
            ScriptableObject.deleteProperty(scope, name);
        }

        final PakraFunction print = new PakraFunction("print",
                args -> {
                    final StringBuilder line = new StringBuilder();
                    for (int i = 0; i < args.length; i++) {
                        if (i > 0) line.append(' ');
                        line.append(org.mozilla.javascript.Context
                                .toString(args[i]));
                    }
                    output.line(line.toString());
                    return Undefined.instance;
                });
        ScriptableObject.putProperty(scope, "print", print);

        final Scriptable console = cx.newObject(scope);
        ScriptableObject.putProperty(console, "log", print);
        ScriptableObject.putProperty(console, "info", print);
        ScriptableObject.putProperty(console, "warn", print);
        ScriptableObject.putProperty(console, "error", print);
        ScriptableObject.putProperty(scope, "console", console);

        final Scriptable pakra = cx.newObject(scope);
        ScriptableObject.putProperty(pakra, "cwd",
                root.getAbsolutePath());

        ScriptableObject.putProperty(pakra, "list",
                new PakraFunction("list", args -> {
                    final File dir = resolve(root, argString(args, 0, "."));
                    final File[] children = dir.listFiles();
                    if (children == null) {
                        throw new EvaluatorException(
                                "Cannot list (not a folder?): "
                                + display(root, dir));
                    }
                    Arrays.sort(children, Comparator.comparing(
                            (File f) -> f.getName().toLowerCase(Locale.ROOT)));
                    final Object[] names = new Object[children.length];
                    for (int i = 0; i < children.length; i++) {
                        names[i] = children[i].getName();
                    }
                    return new NativeArray(names);
                }));

        ScriptableObject.putProperty(pakra, "readText",
                new PakraFunction("readText", args -> {
                    final File file = resolve(root, argString(args, 0, ""));
                    if (!file.isFile()) {
                        throw new EvaluatorException(
                                "Not a file: " + display(root, file));
                    }
                    if (file.length() > MAX_READ_BYTES) {
                        throw new EvaluatorException(
                                "File too large for readText (over "
                                + (MAX_READ_BYTES / (1024 * 1024))
                                + " MB): " + display(root, file));
                    }
                    try {
                        return new String(Files.readAllBytes(file.toPath()),
                                StandardCharsets.UTF_8);
                    } catch (final IOException e) {
                        throw new EvaluatorException("Cannot read "
                                + display(root, file) + ": "
                                + e.getMessage());
                    }
                }));

        ScriptableObject.putProperty(pakra, "writeText",
                new PakraFunction("writeText", args -> {
                    final File file = resolve(root, argString(args, 0, ""));
                    final String text = argString(args, 1, "");
                    if (text.length() > MAX_WRITE_CHARS) {
                        throw new EvaluatorException(
                                "Text too large for writeText.");
                    }
                    if (file.isDirectory()) {
                        throw new EvaluatorException(
                                "Path is a folder: " + display(root, file));
                    }
                    try {
                        final File parent = file.getParentFile();
                        if (parent != null && !parent.exists()) {
                            parent.mkdirs();
                        }
                        Files.write(file.toPath(),
                                text.getBytes(StandardCharsets.UTF_8));
                        return Boolean.TRUE;
                    } catch (final IOException e) {
                        throw new EvaluatorException("Cannot write "
                                + display(root, file) + ": "
                                + e.getMessage());
                    }
                }));

        ScriptableObject.putProperty(pakra, "exists",
                new PakraFunction("exists", args ->
                        resolve(root, argString(args, 0, "")).exists()
                                ? Boolean.TRUE : Boolean.FALSE));

        ScriptableObject.putProperty(pakra, "mkdir",
                new PakraFunction("mkdir", args -> {
                    final File dir = resolve(root, argString(args, 0, ""));
                    if (dir.isDirectory()) return Boolean.TRUE;
                    return dir.mkdirs() ? Boolean.TRUE : Boolean.FALSE;
                }));

        ScriptableObject.putProperty(pakra, "copy",
                new PakraFunction("copy", args -> {
                    final File src = resolve(root, argString(args, 0, ""));
                    File dst = resolve(root, argString(args, 1, ""));
                    if (!src.exists()) {
                        throw new EvaluatorException(
                                "Copy source does not exist: "
                                + display(root, src));
                    }
                    if (dst.isDirectory()) {
                        dst = new File(dst, src.getName());
                    }
                    try {
                        copyTree(src, dst, 0);
                        return Boolean.TRUE;
                    } catch (final IOException e) {
                        throw new EvaluatorException("Copy failed: "
                                + e.getMessage());
                    }
                }));

        ScriptableObject.putProperty(pakra, "move",
                new PakraFunction("move", args -> {
                    final File src = resolve(root, argString(args, 0, ""));
                    File dst = resolve(root, argString(args, 1, ""));
                    if (!src.exists()) {
                        throw new EvaluatorException(
                                "Move source does not exist: "
                                + display(root, src));
                    }
                    if (src.equals(root)) {
                        throw new EvaluatorException(
                                "The work folder itself cannot be moved.");
                    }
                    if (dst.isDirectory()) {
                        dst = new File(dst, src.getName());
                    }
                    final File parent = dst.getParentFile();
                    if (parent != null && !parent.exists()) {
                        parent.mkdirs();
                    }
                    if (src.renameTo(dst)) return Boolean.TRUE;
                    // Cross-filesystem or busy target: copy, then delete.
                    try {
                        copyTree(src, dst, 0);
                        return deleteTree(src, 0)
                                ? Boolean.TRUE : Boolean.FALSE;
                    } catch (final IOException e) {
                        throw new EvaluatorException("Move failed: "
                                + e.getMessage());
                    }
                }));

        ScriptableObject.putProperty(pakra, "delete",
                new PakraFunction("delete", args -> {
                    final File target =
                            resolve(root, argString(args, 0, ""));
                    if (target.equals(root)) {
                        throw new EvaluatorException(
                                "The work folder itself cannot be deleted.");
                    }
                    if (!target.exists()) return Boolean.FALSE;
                    return deleteTree(target, 0)
                            ? Boolean.TRUE : Boolean.FALSE;
                }));

        ScriptableObject.putProperty(scope, "pakra", pakra);
    }

    /**
     * Resolves a script path against the sandbox root and rejects
     * anything whose canonical path escapes the root subtree
     * (covers "..", absolute paths elsewhere, and symlinks that
     * point outside).
     */
    private static File resolve(final File root, final String path) {
        final String trimmed = path == null ? "" : path.trim();
        final File candidate = trimmed.isEmpty()
                ? root
                : (new File(trimmed).isAbsolute()
                        ? new File(trimmed)
                        : new File(root, trimmed));
        final File canonical;
        try {
            canonical = candidate.getCanonicalFile();
        } catch (final IOException e) {
            throw new EvaluatorException(
                    "Bad path: " + path + " (" + e.getMessage() + ")");
        }
        final String rootPath = root.getAbsolutePath();
        final String targetPath = canonical.getAbsolutePath();
        if (!targetPath.equals(rootPath)
                && !targetPath.startsWith(rootPath + File.separator)) {
            throw new EvaluatorException(
                    "Path is outside the work folder: " + path);
        }
        return canonical;
    }

    /** Path relative to the root for error messages, when possible. */
    private static String display(final File root, final File file) {
        final String rootPath = root.getAbsolutePath();
        final String path = file.getAbsolutePath();
        if (path.equals(rootPath)) return ".";
        if (path.startsWith(rootPath + File.separator)) {
            return path.substring(rootPath.length() + 1);
        }
        return path;
    }

    private static String argString(final Object[] args,
                                    final int index,
                                    final String fallback) {
        if (args == null || index >= args.length
                || args[index] == null
                || args[index] == Undefined.instance) {
            return fallback;
        }
        return org.mozilla.javascript.Context.toString(args[index]);
    }

    private static void copyTree(final File src, final File dst,
                                 final int depth) throws IOException {
        if (depth > MAX_TREE_DEPTH) {
            throw new IOException("Folder tree is too deep to copy.");
        }
        final String srcPath = src.getCanonicalPath();
        final String dstPath = dst.getCanonicalPath();
        if (dstPath.equals(srcPath)
                || dstPath.startsWith(srcPath + File.separator)) {
            throw new IOException(
                    "Cannot copy a folder into itself.");
        }
        if (src.isDirectory()) {
            if (!dst.exists() && !dst.mkdirs()) {
                throw new IOException("Cannot create folder: "
                        + dst.getName());
            }
            final File[] children = src.listFiles();
            if (children == null) {
                throw new IOException("Cannot list folder: "
                        + src.getName());
            }
            for (final File child : children) {
                copyTree(child, new File(dst, child.getName()),
                        depth + 1);
            }
            return;
        }
        final File parent = dst.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        try (InputStream in = new FileInputStream(src);
             OutputStream out = new FileOutputStream(dst)) {
            final byte[] buffer = new byte[COPY_BUFFER];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
        }
    }

    private static boolean deleteTree(final File target,
                                      final int depth) {
        if (depth > MAX_TREE_DEPTH) return false;
        if (target.isDirectory()) {
            final File[] children = target.listFiles();
            if (children != null) {
                for (final File child : children) {
                    deleteTree(child, depth + 1);
                }
            }
        }
        return target.delete();
    }

    /** One script-visible function backed by Java code. */
    private interface FnBody {
        Object run(Object[] args);
    }

    private static final class PakraFunction extends BaseFunction {
        private final String name;
        private final FnBody body;

        PakraFunction(final String name, final FnBody body) {
            this.name = name;
            this.body = body;
        }

        @Override
        public Object call(
                final org.mozilla.javascript.Context cx,
                final Scriptable scope,
                final Scriptable thisObj,
                final Object[] args) {
            final Object result = body.run(args);
            // Convert Java String/Boolean/etc. to real JS values;
            // Scriptable results (NativeArray) pass through.
            return org.mozilla.javascript.Context.javaToJS(result,
                    scope);
        }

        // No @Override: harmless whether or not this Rhino build
        // declares getFunctionName() on BaseFunction.
        public String getFunctionName() {
            return name;
        }
    }

    /** Thrown by the instruction observer when time runs out. */
    private static final class ScriptTimeoutError extends Error {
        private static final long serialVersionUID = 1L;
    }

    /**
     * ContextFactory that arms the instruction observer so a
     * runaway loop (while(true){}) is aborted at the deadline
     * instead of spinning forever. The observer only fires while
     * JS instructions execute; it cannot interrupt one long
     * native call, which is why runScript also joins with a
     * timeout on a daemon thread.
     */
    private static final class TimeoutContextFactory
            extends ContextFactory {
        private final long deadlineMs;

        TimeoutContextFactory(final long deadlineMs) {
            this.deadlineMs = deadlineMs;
        }

        @Override
        protected org.mozilla.javascript.Context makeContext() {
            final org.mozilla.javascript.Context cx =
                    super.makeContext();
            cx.setInstructionObserverThreshold(INSTRUCTION_THRESHOLD);
            return cx;
        }

        @Override
        protected void observeInstructionCount(
                final org.mozilla.javascript.Context cx,
                final int instructionCount) {
            if (System.currentTimeMillis() > deadlineMs) {
                throw new ScriptTimeoutError();
            }
        }
    }

    /** Thread-safe, size-capped print output collector. */
    private static final class OutputBuffer {
        private final StringBuilder builder = new StringBuilder();
        private boolean truncated;

        synchronized void line(final String text) {
            if (truncated) return;
            if (builder.length() + text.length() + 1
                    > MAX_OUTPUT_CHARS) {
                builder.append("[output truncated at ")
                        .append(MAX_OUTPUT_CHARS)
                        .append(" characters]\n");
                truncated = true;
                return;
            }
            builder.append(text).append('\n');
        }

        synchronized String text() {
            return builder.toString();
        }
    }

    // ------------------------------------------------------------------
    // Cloud storage
    // ------------------------------------------------------------------

    /**
     * Builds the WebDAV URL for a Nextcloud account:
     * {@code <server>/remote.php/dav/files/<user>/}. The server
     * may be given with or without scheme (https is assumed) and
     * with a subpath install (for example
     * {@code example.com/nextcloud}). If the server already
     * contains a {@code /remote.php/} path it is returned
     * normalized instead of being doubled. Returns an empty
     * string when server or user is blank. The result can be
     * handed straight to Pakra's WebDAV client
     * ({@code NetworkClients.webdavList} / {@code webdavDownload})
     * with the account username and password, ideally a
     * Nextcloud app password.
     */
    public static String nextcloudWebDavUrl(final String server,
                                            final String user) {
        if (server == null || user == null) return "";
        String base = server.trim();
        final String account = user.trim();
        if (base.isEmpty() || account.isEmpty()) return "";
        while (base.endsWith("/")) {
            base = base.substring(0, base.length() - 1);
        }
        if (!base.toLowerCase(Locale.ROOT).startsWith("http://")
                && !base.toLowerCase(Locale.ROOT)
                        .startsWith("https://")) {
            base = "https://" + base;
        }
        if (base.contains("/remote.php/")) {
            return base + "/";
        }
        return base + "/remote.php/dav/files/"
                + encodePathSegment(account) + "/";
    }

    private static String encodePathSegment(final String value) {
        try {
            // URLEncoder is form encoding: spaces become '+',
            // which is wrong inside a path segment.
            return URLEncoder.encode(value, "UTF-8")
                    .replace("+", "%20");
        } catch (final UnsupportedEncodingException e) {
            // UTF-8 is always available; keep the raw value.
            return value;
        }
    }

    /**
     * Honest status text for cloud storage in Pakra. Nextcloud
     * and generic WebDAV work today through the built-in WebDAV
     * client (browse and download; WebDAV upload is not built
     * yet). Google Drive, Dropbox and OneDrive need OAuth, which
     * is deferred: there is no fake login and no stored token,
     * only web links until a real OAuth client is registered.
     */
    public static String cloudGuide() {
        return "Cloud storage in Pakra\n"
                + "\n"
                + "WORKS NOW: Nextcloud and WebDAV\n"
                + "Pakra has a built-in WebDAV client. Any Nextcloud "
                + "server works: build the address as "
                + "https://your-server/remote.php/dav/files/"
                + "YOUR-USERNAME/ and connect with your username "
                + "and password. An app password is recommended: "
                + "in Nextcloud open Settings, then Security, then "
                + "\"Devices & sessions\" and create one for Pakra, "
                + "so your main password is never typed into the "
                + "app. Other WebDAV servers (ownCloud, many NAS "
                + "boxes) work the same way with their own WebDAV "
                + "address. Current limit, stated plainly: the "
                + "WebDAV client can browse and download; upload "
                + "over WebDAV is not built yet.\n"
                + "\n"
                + "NOT BUILT YET: Google Drive, Dropbox, OneDrive\n"
                + "These services do not accept a plain username "
                + "and password from apps. They require OAuth "
                + "sign-in with a registered developer app, which "
                + "Pakra does not have yet, so there is no Drive, "
                + "Dropbox or OneDrive login in Pakra and nothing "
                + "pretends otherwise. Until OAuth support is "
                + "added, use the web links to open each service "
                + "in the browser, download what you need, and "
                + "manage the downloaded files in Pakra. If you "
                + "self-host or can get a WebDAV address for your "
                + "storage, that path already works above.";
    }

    /**
     * Cloud web links as alternating name/URL pairs:
     * {@code [name0, url0, name1, url1, ...]}. These open each
     * service's website; they are not in-app logins.
     */
    public static String[] cloudLinks() {
        return new String[]{
                "Nextcloud", "https://nextcloud.com",
                "Google Drive", "https://drive.google.com",
                "Dropbox", "https://www.dropbox.com",
                "OneDrive", "https://onedrive.live.com"
        };
    }

    // ------------------------------------------------------------------
    // LAN discovery
    // ------------------------------------------------------------------

    /**
     * Progress callback for {@link #scanLan}. Called from scanner
     * pool threads, never the UI thread: post to a Handler before
     * touching views. {@code found} is the result line for the
     * host just finished, or null when that host had no open
     * ports. Exceptions thrown by the listener are ignored so a
     * broken listener cannot kill the scan.
     */
    public interface ProgressListener {
        void onProgress(int done, int total, String found);
    }

    /** Ports probed on every LAN host, with service names. */
    private static final int[] LAN_PORTS = {21, 22, 80, 443, 445, 8080};

    private static final int LAN_HOSTS = 254;
    private static final int LAN_POOL_SIZE = 32;
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 300;
    private static final int MIN_CONNECT_TIMEOUT_MS = 50;
    private static final int MAX_CONNECT_TIMEOUT_MS = 2_000;

    /**
     * Scans {@code <subnetPrefix>.1} to {@code .254} for hosts
     * with any of the common service ports open (21 FTP, 22 SSH,
     * 80 HTTP, 443 HTTPS, 445 SMB, 8080 HTTP-alt). The prefix may
     * be given as {@code "192.168.1"}, {@code "192.168.1."} or a
     * full host address {@code "192.168.1.5"} (last octet is
     * dropped). {@code timeoutMs} is the per-port connect
     * timeout, clamped to 50-2000 ms; pass 0 or less for the
     * 300 ms default. Hosts are probed in parallel on a pool of
     * 32 threads; ports on one host are probed in order, so the
     * worst case (every port silently filtered) is roughly
     * 8 rounds x 6 ports x timeout. Returns one line per
     * responding host, sorted by last octet, formatted like
     * {@code "192.168.1.10  [22 SSH, 80 HTTP]"}. Returns an empty
     * list for an invalid prefix. Blocks until done: call off
     * the UI thread. Only TCP connect is attempted; no data is
     * sent and no login is tried.
     */
    public static List<String> scanLan(final String subnetPrefix,
                                       final int timeoutMs,
                                       final ProgressListener listener) {
        final String prefix = normalizeSubnetPrefix(subnetPrefix);
        if (prefix == null) return new ArrayList<>();
        final int connectTimeout = timeoutMs <= 0
                ? DEFAULT_CONNECT_TIMEOUT_MS
                : Math.max(MIN_CONNECT_TIMEOUT_MS,
                        Math.min(MAX_CONNECT_TIMEOUT_MS, timeoutMs));

        final List<String> found =
                Collections.synchronizedList(new ArrayList<String>());
        final AtomicInteger done = new AtomicInteger(0);
        final ExecutorService pool = Executors.newFixedThreadPool(
                LAN_POOL_SIZE, new ThreadFactory() {
                    @Override
                    public Thread newThread(final Runnable runnable) {
                        final Thread thread =
                                new Thread(runnable, "pakra-lan-scan");
                        thread.setDaemon(true);
                        return thread;
                    }
                });
        try {
            for (int host = 1; host <= LAN_HOSTS; host++) {
                final String address = prefix + "." + host;
                pool.execute(() -> {
                    String line = null;
                    try {
                        line = probeHost(address, connectTimeout);
                    } catch (final RuntimeException ignored) {
                        // One bad host must not fail the whole scan.
                    }
                    if (line != null) found.add(line);
                    final int finished = done.incrementAndGet();
                    if (listener != null) {
                        try {
                            listener.onProgress(finished, LAN_HOSTS,
                                    line);
                        } catch (final RuntimeException ignored) {
                            // Listener errors never kill the scan.
                        }
                    }
                });
            }
            pool.shutdown();
            // Generous cap derived from the worst case above;
            // partial results are returned if it is ever hit.
            final long worstMs = (long) Math.ceil(
                    (double) LAN_HOSTS / LAN_POOL_SIZE)
                    * LAN_PORTS.length * connectTimeout + 5_000L;
            if (!pool.awaitTermination(worstMs,
                    TimeUnit.MILLISECONDS)) {
                pool.shutdownNow();
            }
        } catch (final InterruptedException e) {
            Thread.currentThread().interrupt();
            pool.shutdownNow();
        }

        final List<String> results = new ArrayList<>(found);
        results.sort(Comparator.comparingInt(
                PlatformAdvanced::lastOctetOfLine));
        return results;
    }

    /** Returns the result line for one host, or null if silent. */
    private static String probeHost(final String address,
                                    final int connectTimeoutMs) {
        final StringBuilder open = new StringBuilder();
        for (final int port : LAN_PORTS) {
            if (isPortOpen(address, port, connectTimeoutMs)) {
                if (open.length() > 0) open.append(", ");
                open.append(port).append(' ').append(serviceName(port));
            }
        }
        if (open.length() == 0) return null;
        return address + "  [" + open + "]";
    }

    private static boolean isPortOpen(final String address,
                                      final int port,
                                      final int connectTimeoutMs) {
        final Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(address, port),
                    connectTimeoutMs);
            return true;
        } catch (final IOException e) {
            // Refused, timed out, or unreachable: all mean the
            // port is not usable from here.
            return false;
        } finally {
            try {
                socket.close();
            } catch (final IOException ignored) {
                // Nothing useful to do about a failed close.
            }
        }
    }

    private static String serviceName(final int port) {
        switch (port) {
            case 21:
                return "FTP";
            case 22:
                return "SSH";
            case 80:
                return "HTTP";
            case 443:
                return "HTTPS";
            case 445:
                return "SMB";
            case 8080:
                return "HTTP-alt";
            default:
                return "TCP";
        }
    }

    /** Sort key: last octet of the address starting a result line. */
    private static int lastOctetOfLine(final String line) {
        final int space = line.indexOf(' ');
        final String address = space > 0
                ? line.substring(0, space) : line;
        final int dot = address.lastIndexOf('.');
        if (dot < 0) return 0;
        try {
            return Integer.parseInt(address.substring(dot + 1));
        } catch (final NumberFormatException e) {
            return 0;
        }
    }

    /**
     * Normalizes "192.168.1", "192.168.1." or "192.168.1.5" to
     * "192.168.1"; returns null for anything that is not a valid
     * IPv4 prefix.
     */
    private static String normalizeSubnetPrefix(final String input) {
        if (input == null) return null;
        String value = input.trim();
        while (value.endsWith(".")) {
            value = value.substring(0, value.length() - 1);
        }
        final String[] parts = value.split("\\.");
        if (parts.length != 3 && parts.length != 4) return null;
        final int[] octets = new int[3];
        for (int i = 0; i < 3; i++) {
            try {
                octets[i] = Integer.parseInt(parts[i].trim());
            } catch (final NumberFormatException e) {
                return null;
            }
            if (octets[i] < 0 || octets[i] > 255) return null;
        }
        return octets[0] + "." + octets[1] + "." + octets[2];
    }

    /**
     * Best-effort local /24 prefix such as {@code "192.168.1"}
     * (no trailing dot), ready for {@link #scanLan}, or null when
     * no usable IPv4 network is found. Network interfaces are
     * checked first (no permission needed, Wi-Fi preferred, then
     * Ethernet, then any site-local address); WifiManager DHCP
     * info is the fallback and needs ACCESS_WIFI_STATE, so its
     * failure is swallowed. {@code context} may be null, in
     * which case only interfaces are checked. Assumes a /24
     * network, as documented on the class.
     */
    public static String localSubnetPrefix(final Context context) {
        final String fromInterfaces = subnetFromInterfaces();
        if (fromInterfaces != null) return fromInterfaces;
        if (context == null) return null;
        try {
            final WifiManager wifi = (WifiManager) context
                    .getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi == null) return null;
            final DhcpInfo dhcp = wifi.getDhcpInfo();
            if (dhcp == null || dhcp.ipAddress == 0) return null;
            // DhcpInfo stores the address little-endian.
            final int ip = dhcp.ipAddress;
            return (ip & 0xff) + "." + ((ip >> 8) & 0xff) + "."
                    + ((ip >> 16) & 0xff);
        } catch (final RuntimeException e) {
            // Missing ACCESS_WIFI_STATE or a broken Wifi service.
            return null;
        }
    }

    private static String subnetFromInterfaces() {
        String best = null;
        int bestScore = -1;
        try {
            final Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) return null;
            while (interfaces.hasMoreElements()) {
                final NetworkInterface iface = interfaces.nextElement();
                if (!iface.isUp() || iface.isLoopback()) continue;
                final Enumeration<InetAddress> addresses =
                        iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    final InetAddress address = addresses.nextElement();
                    if (!(address instanceof Inet4Address)) continue;
                    if (address.isLoopbackAddress()
                            || address.isLinkLocalAddress()
                            || !address.isSiteLocalAddress()) {
                        continue;
                    }
                    final String name = iface.getName() == null
                            ? "" : iface.getName().toLowerCase(Locale.ROOT);
                    int score = 0;
                    if (name.startsWith("wlan")) score = 3;
                    else if (name.startsWith("eth")) score = 2;
                    else if (name.startsWith("ap")
                            || name.startsWith("swlan")) score = 1;
                    if (score > bestScore) {
                        final byte[] bytes = address.getAddress();
                        if (bytes.length != 4) continue;
                        best = (bytes[0] & 0xff) + "."
                                + (bytes[1] & 0xff) + "."
                                + (bytes[2] & 0xff);
                        bestScore = score;
                    }
                }
            }
        } catch (final IOException e) {
            // SocketException from interface enumeration: no result.
            return best;
        }
        return best;
    }
}
