package com.j4k.pakra;

import android.content.Context;
import android.content.pm.PackageManager;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

import rikka.shizuku.Shizuku;

/**
 * Shizuku support (dev.rikka.shizuku:api / :provider). Shizuku runs a
 * privileged service started by the user through wireless debugging
 * (shell uid 2000) or root (uid 0); apps granted permission can run
 * shell commands through it, which reaches Android/data and obb
 * without SAF grants and can perform app-ops style operations.
 * It is not full root unless the service itself was started with
 * root, and a wireless-debugging start stops on reboot.
 *
 * Every status call is guarded: a missing app, a dead binder, or an
 * old API version reports honestly instead of crashing. Shell
 * execution goes through reflection on Shizuku.newProcess so a
 * signature change in the library cannot break compilation of the
 * rest of Pakra; a reflection failure throws a clear exception.
 */
public final class ShizukuTools {

    private ShizukuTools() {
    }

    private static final String SHIZUKU_PACKAGE =
            "moe.shizuku.privileged.api";

    private static final int EXEC_TIMEOUT_SECONDS = 30;

    /** True when the Shizuku app (moe.shizuku.privileged.api) is installed. */
    public static boolean isAppInstalled(Context context) {
        if (context == null) return false;
        try {
            context.getPackageManager()
                    .getPackageInfo(SHIZUKU_PACKAGE, 0);
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    /** True when the Shizuku service binder answers (service running). */
    public static boolean binderAlive() {
        try {
            return Shizuku.pingBinder();
        } catch (Throwable t) {
            return false;
        }
    }

    /** Shizuku API version of the running service, or -1 when unknown. */
    public static int apiVersion() {
        try {
            return Shizuku.getVersion();
        } catch (Throwable t) {
            return -1;
        }
    }

    /** True when the running service predates API v11. */
    public static boolean isPreV11() {
        try {
            return Shizuku.isPreV11();
        } catch (Throwable t) {
            return false;
        }
    }

    /** True when Pakra has been granted Shizuku permission. */
    public static boolean permissionGranted() {
        try {
            if (!binderAlive()) return false;
            return Shizuku.checkSelfPermission()
                    == PackageManager.PERMISSION_GRANTED;
        } catch (Throwable t) {
            return false;
        }
    }

    /**
     * Ask Shizuku to show its grant dialog for Pakra. The result
     * arrives through Shizuku's permission-result listener / the
     * activity result for {@code code}; poll permissionGranted()
     * afterwards. No-op when the service is not running.
     */
    public static void requestPermission(int code) {
        try {
            if (!binderAlive()) return;
            Shizuku.requestPermission(code);
        } catch (Throwable ignored) {
        }
    }

    /** Honest multi-line status, setup guide, and limits. */
    public static String statusText(Context context) {
        boolean installed = isAppInstalled(context);
        boolean alive = binderAlive();
        int version = apiVersion();
        boolean preV11 = isPreV11();
        boolean granted = permissionGranted();

        StringBuilder sb = new StringBuilder();
        sb.append("Shizuku\n");
        sb.append("App installed: ").append(installed ? "Yes" : "No")
                .append(" (").append(SHIZUKU_PACKAGE).append(")\n");
        sb.append("Binder alive (service running): ")
                .append(alive ? "Yes" : "No").append('\n');
        sb.append("API version: ");
        if (version < 0) {
            sb.append("unknown");
        } else {
            sb.append(version);
            if (preV11) sb.append(" (pre-v11)");
        }
        sb.append('\n');
        sb.append("Permission granted to Pakra: ")
                .append(granted ? "Yes" : "No").append('\n');

        sb.append("\nWhat it enables\n");
        sb.append("- Privileged shell commands as shell (uid 2000) when "
                + "Shizuku was started via wireless debugging / ADB, "
                + "or as root (uid 0) only if Shizuku itself was "
                + "started with root.\n");
        sb.append("- Access to Android/data and Android/obb without "
                + "per-folder SAF grants.\n");
        sb.append("- App-ops and other shell-level operations that a "
                + "normal app cannot do.\n");

        sb.append("\nSetup\n");
        sb.append("1. Install the Shizuku app.\n");
        sb.append("2. Open Shizuku and start the service: pair and "
                + "start via wireless debugging (Android 11+), via "
                + "ADB from a computer, or via root if the phone is "
                + "rooted.\n");
        sb.append("3. Grant Pakra permission in Shizuku (or tap the "
                + "grant/request action here and allow the dialog).\n");
        sb.append("4. Check this status again: binder alive and "
                + "permission granted should both say Yes.\n");

        sb.append("\nLimits\n");
        sb.append("- Not full root unless Shizuku was started with "
                + "root: a shell start cannot remount system "
                + "partitions or read other apps' private data.\n");
        sb.append("- The service stops on reboot unless it was "
                + "started with root (wireless-debugging starts must "
                + "be repeated after each reboot).\n");
        if (!installed) {
            sb.append("- Shizuku is not installed yet, so nothing "
                    + "above can run until step 1 is done.\n");
        } else if (!alive) {
            sb.append("- Shizuku is installed but its service is not "
                    + "running: open Shizuku and start it (step 2).\n");
        } else if (!granted) {
            sb.append("- The service is running but Pakra is not "
                    + "granted yet: allow Pakra in Shizuku (step 3).\n");
        }
        return sb.toString().trim();
    }

    /**
     * Runs {@code command} as {@code sh -c} through the Shizuku
     * service and returns merged stdout + stderr. Does not throw on
     * a non-zero exit code; append {@code ; echo EXIT:$?} to the
     * command when the exit code matters. Throws after a 30 second
     * timeout, when the binder is dead, when permission is missing,
     * or when the reflective newProcess call fails.
     */
    public static String execShell(String command) throws Exception {
        if (command == null || command.trim().isEmpty()) {
            throw new IllegalArgumentException("Empty shell command");
        }
        if (!binderAlive()) {
            throw new IllegalStateException(
                    "Shizuku service is not running (binder dead). "
                            + "Open Shizuku and start it first.");
        }
        if (!permissionGranted()) {
            throw new IllegalStateException(
                    "Pakra has no Shizuku permission. Grant Pakra "
                            + "in the Shizuku app first.");
        }

        Object process = newRemoteProcess(command);
        final Object remote = process;

        InputStream stdout = streamOf(remote, "getInputStream");
        InputStream stderr = streamOf(remote, "getErrorStream");
        if (stdout == null && stderr == null) {
            destroyQuietly(remote);
            throw new IllegalStateException(
                    "Shizuku process gave no output streams "
                            + "(getInputStream/getErrorStream failed)");
        }

        final StringBuilder out = new StringBuilder();
        Thread outReader = drainThread(stdout, out);
        Thread errReader = drainThread(stderr, out);
        if (outReader != null) outReader.start();
        if (errReader != null) errReader.start();

        boolean finished = waitForRemote(remote);
        if (!finished) {
            destroyQuietly(remote);
            closeQuietly(stdout);
            closeQuietly(stderr);
            joinQuietly(outReader, 1000);
            joinQuietly(errReader, 1000);
            synchronized (out) {
                throw new IllegalStateException(
                        "Shizuku command timed out after "
                                + EXEC_TIMEOUT_SECONDS
                                + "s. Partial output: "
                                + out.toString().trim());
            }
        }
        joinQuietly(outReader, 2000);
        joinQuietly(errReader, 2000);
        synchronized (out) {
            return out.toString();
        }
    }

    /**
     * Names inside {@code path} via the Shizuku shell
     * ({@code ls -1Ap}, dotfiles included). Folder names keep their
     * trailing {@code /} and symlink names their trailing {@code @}
     * when ls reports them, so callers can tell them apart; strip
     * the last character before joining paths if needed. Folders
     * sort first, then names case-insensitively. Throws
     * IllegalStateException wrapping the shell failure.
     */
    public static List<String> listDir(String path) {
        if (path == null || path.trim().isEmpty()) {
            throw new IllegalArgumentException("Empty path");
        }
        final String output;
        try {
            output = execShell("ls -1Ap "
                    + RootTools.shellQuote(path) + " 2>/dev/null");
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Shizuku list failed for " + path + ": "
                            + e.getMessage(), e);
        }
        List<String> names = new ArrayList<>();
        for (String line : output.split("\n")) {
            String name = line.trim();
            if (name.isEmpty() || name.equals("./")
                    || name.equals("../")) {
                continue;
            }
            names.add(name);
        }
        names.sort((a, b) -> {
            boolean aDir = a.endsWith("/");
            boolean bDir = b.endsWith("/");
            if (aDir != bDir) return aDir ? -1 : 1;
            return a.compareToIgnoreCase(b);
        });
        return names;
    }

    // ---- reflective remote process plumbing ----

    private static Object newRemoteProcess(String command)
            throws Exception {
        final String[] cmd = new String[]{"sh", "-c", command};
        try {
            Class<?> shizuku = Class.forName("rikka.shizuku.Shizuku");
            Method newProcess = shizuku.getDeclaredMethod(
                    "newProcess", String[].class, String[].class,
                    String.class);
            newProcess.setAccessible(true);
            Object process = newProcess.invoke(
                    null, (Object) cmd, (Object) null, (Object) null);
            if (process == null) {
                throw new IllegalStateException(
                        "Shizuku.newProcess returned null");
            }
            return process;
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            throw new IllegalStateException(
                    "Shizuku.newProcess failed: "
                            + (cause == null ? e.getMessage()
                                    : cause.getMessage()),
                    cause == null ? e : cause);
        } catch (ReflectiveOperationException | RuntimeException e) {
            throw new IllegalStateException(
                    "Could not call Shizuku.newProcess(String[], "
                            + "String[], String) reflectively: "
                            + e.getMessage(), e);
        }
    }

    private static InputStream streamOf(Object process, String method) {
        try {
            Method m = process.getClass().getMethod(method);
            m.setAccessible(true);
            Object stream = m.invoke(process);
            return stream instanceof InputStream
                    ? (InputStream) stream : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static Thread drainThread(InputStream stream,
                                      StringBuilder out) {
        if (stream == null) return null;
        final InputStream in = stream;
        final StringBuilder sink = out;
        return new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(in,
                            StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (sink) {
                        sink.append(line).append('\n');
                    }
                }
            } catch (Exception ignored) {
            }
        });
    }

    /** True when the remote process finished within the timeout. */
    private static boolean waitForRemote(Object process)
            throws Exception {
        final Object remote = process;
        // Prefer waitFor(long, TimeUnit) when the remote process
        // class provides it; otherwise block in a waiter thread.
        try {
            Method timed = remote.getClass().getMethod(
                    "waitFor", long.class, TimeUnit.class);
            timed.setAccessible(true);
            Object result = timed.invoke(remote,
                    (long) EXEC_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            return Boolean.TRUE.equals(result);
        } catch (NoSuchMethodException ignored) {
            // fall through to the waiter thread below
        } catch (InvocationTargetException e) {
            Throwable cause = e.getCause();
            throw new IllegalStateException(
                    "Shizuku process waitFor failed: "
                            + (cause == null ? e.getMessage()
                                    : cause.getMessage()),
                    cause == null ? e : cause);
        }
        final boolean[] failed = new boolean[]{false};
        Thread waiter = new Thread(() -> {
            try {
                Method waitFor = remote.getClass()
                        .getMethod("waitFor");
                waitFor.setAccessible(true);
                waitFor.invoke(remote);
            } catch (Throwable t) {
                failed[0] = true;
            }
        });
        waiter.start();
        waiter.join(EXEC_TIMEOUT_SECONDS * 1000L);
        if (waiter.isAlive()) return false;
        if (failed[0]) {
            throw new IllegalStateException(
                    "Shizuku process has no usable waitFor() method");
        }
        return true;
    }

    private static void destroyQuietly(Object process) {
        try {
            Method destroy = process.getClass().getMethod("destroy");
            destroy.setAccessible(true);
            destroy.invoke(process);
        } catch (Throwable ignored) {
        }
    }

    private static void closeQuietly(InputStream stream) {
        if (stream == null) return;
        try {
            stream.close();
        } catch (Exception ignored) {
        }
    }

    private static void joinQuietly(Thread thread, long millis) {
        if (thread == null) return;
        try {
            thread.join(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
