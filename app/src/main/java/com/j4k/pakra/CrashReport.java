package com.j4k.pakra;

import android.content.Context;
import android.os.Build;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Saves the exact crash error so the user can copy and send it.
 * Installed once from PakraApp; the report survives the crash and
 * is shown on next launch with Copy / Share actions.
 */
public final class CrashReport {

    private CrashReport() {
    }

    public static File file(Context context) {
        return new File(context.getFilesDir(), "crash-report.txt");
    }

    public static void install(Context context) {
        final Context app = context.getApplicationContext();
        final Thread.UncaughtExceptionHandler previous =
                Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {
            try {
                save(app, thread, error);
            } catch (Exception ignored) {
            }
            if (previous != null) {
                previous.uncaughtException(thread, error);
            }
        });
    }

    private static void save(Context context, Thread thread,
                             Throwable error) throws Exception {
        StringWriter trace = new StringWriter();
        error.printStackTrace(new PrintWriter(trace));
        String version = "?";
        try {
            version = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0)
                    .versionName;
        } catch (Exception ignored) {
        }
        String report = "Pakra crash report\n"
                + "Time: " + new SimpleDateFormat(
                        "yyyy-MM-dd HH:mm:ss", Locale.US)
                        .format(new Date()) + "\n"
                + "Version: " + version + " (com.j4k.pakra)\n"
                + "Device: " + Build.MANUFACTURER + " " + Build.MODEL
                + " - Android " + Build.VERSION.RELEASE
                + " (API " + Build.VERSION.SDK_INT + ")\n"
                + "Thread: " + thread.getName() + "\n"
                + "Error: " + error + "\n\n"
                + trace;
        try (FileWriter writer = new FileWriter(file(context))) {
            writer.write(report);
        }
        context.getSharedPreferences("pakra", Context.MODE_PRIVATE)
                .edit().putBoolean("crashPending", true).apply();
    }

    public static String read(Context context) {
        try {
            File f = file(context);
            if (!f.exists()) return null;
            String text = new String(Files.readAllBytes(f.toPath()),
                    StandardCharsets.UTF_8);
            return text.trim().isEmpty() ? null : text;
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean pending(Context context) {
        return context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE)
                .getBoolean("crashPending", false)
                && read(context) != null;
    }

    public static void markShown(Context context) {
        context.getSharedPreferences("pakra", Context.MODE_PRIVATE)
                .edit().putBoolean("crashPending", false).apply();
    }

    public static void clear(Context context) {
        markShown(context);
        try {
            Files.deleteIfExists(file(context).toPath());
        } catch (Exception ignored) {
        }
    }
}
