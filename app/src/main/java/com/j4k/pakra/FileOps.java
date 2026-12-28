package com.j4k.pakra;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Environment;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Shared file operations, trash, bookmarks, history and recent files. */
public final class FileOps {

    private FileOps() {
    }

    public static void copyRecursive(File source, File dest) throws IOException {
        if (source.isDirectory()) {
            if (!dest.exists() && !dest.mkdirs()) {
                throw new IOException("Cannot create " + dest.getAbsolutePath());
            }
            File[] children = source.listFiles();
            if (children != null) {
                for (File child : children) {
                    copyRecursive(child, new File(dest, child.getName()));
                }
            }
            return;
        }
        File parent = dest.getParentFile();
        if (parent != null) parent.mkdirs();
        try (InputStream in = new BufferedInputStream(new FileInputStream(source));
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(dest))) {
            byte[] buffer = new byte[128 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        dest.setLastModified(source.lastModified());
    }

    public static void move(File source, File dest) throws IOException {
        if (source.renameTo(dest)) return;
        copyRecursive(source, dest);
        deleteRecursive(source);
    }

    public static boolean deleteRecursive(File file) {
        boolean ok = true;
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) ok &= deleteRecursive(child);
            }
        }
        return file.delete() && ok;
    }

    public static long sizeRecursive(File file) {
        if (!file.isDirectory()) return file.length();
        long total = 0;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) total += sizeRecursive(child);
        }
        return total;
    }

    public static int countRecursive(File file) {
        if (!file.isDirectory()) return 1;
        int total = 0;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) total += countRecursive(child);
        }
        return total;
    }

    public static int folderChildCount(File dir) {
        File[] children = dir.listFiles();
        return children == null ? 0 : children.length;
    }

    public static String checksum(File file, String algorithm) throws Exception {
        MessageDigest digest = MessageDigest.getInstance(algorithm);
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            byte[] buffer = new byte[128 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) digest.update(buffer, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : digest.digest()) {
            sb.append(String.format(Locale.ROOT, "%02x", b));
        }
        return sb.toString();
    }

    public static String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(Locale.ROOT, "%.2f %s", value, units[unit]);
    }

    private static final ThreadLocal<SimpleDateFormat> DATE_FORMAT =
            ThreadLocal.withInitial(() -> new SimpleDateFormat(
                    "MMM d, yyyy  HH:mm", Locale.ROOT));

    public static String formatDate(long millis) {
        if (millis <= 0) return "";
        return DATE_FORMAT.get().format(new Date(millis));
    }

    public static String stem(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    // ---- trash / recycle bin -------------------------------------------------

    public static File trashDir() {
        File dir = new File(Environment.getExternalStorageDirectory(),
                "Pakra/.trash");
        if (!dir.exists()) dir.mkdirs();
        return dir;
    }

    /** Moves a file into the trash and records its original path. */
    public static File moveToTrash(File file) throws IOException {
        File trash = trashDir();
        String stamp = new SimpleDateFormat("yyyyMMddHHmmss", Locale.ROOT)
                .format(new Date());
        File dest = ZipTools.uniqueFile(
                new File(trash, stamp + "__" + file.getName()));
        move(file, dest);
        File meta = new File(trash, dest.getName() + ".pakrameta");
        Files.write(meta.toPath(),
                file.getAbsolutePath().getBytes(StandardCharsets.UTF_8));
        return dest;
    }

    public static List<File> trashItems() {
        List<File> items = new ArrayList<>();
        File[] files = trashDir().listFiles();
        if (files != null) {
            for (File f : files) {
                if (!f.getName().endsWith(".pakrameta")) items.add(f);
            }
        }
        items.sort((a, b) -> Long.compare(b.lastModified(), a.lastModified()));
        return items;
    }

    public static String trashOriginalPath(File trashed) {
        File meta = new File(trashDir(), trashed.getName() + ".pakrameta");
        try {
            if (meta.exists()) {
                return new String(Files.readAllBytes(meta.toPath()),
                        StandardCharsets.UTF_8).trim();
            }
        } catch (IOException ignored) {
        }
        String name = trashed.getName();
        int sep = name.indexOf("__");
        return sep > 0 ? name.substring(sep + 2) : name;
    }

    public static File restoreFromTrash(File trashed) throws IOException {
        String original = trashOriginalPath(trashed);
        File dest = new File(original);
        if (!dest.isAbsolute()) {
            dest = new File(Environment.getExternalStorageDirectory(), original);
        }
        dest = ZipTools.uniqueFile(dest);
        File parent = dest.getParentFile();
        if (parent != null) parent.mkdirs();
        move(trashed, dest);
        new File(trashDir(), trashed.getName() + ".pakrameta").delete();
        return dest;
    }

    public static void emptyTrash() {
        File[] files = trashDir().listFiles();
        if (files != null) {
            for (File f : files) deleteRecursive(f);
        }
    }

    // ---- bookmarks / history / recent (persisted) ------------------------------

    private static List<String> readList(SharedPreferences prefs, String key) {
        List<String> out = new ArrayList<>();
        String raw = prefs.getString(key, "");
        if (raw != null && !raw.isEmpty()) {
            for (String line : raw.split("\n")) {
                if (!line.trim().isEmpty()) out.add(line);
            }
        }
        return out;
    }

    private static void writeList(SharedPreferences prefs, String key,
                                  List<String> values) {
        StringBuilder sb = new StringBuilder();
        for (String v : values) sb.append(v).append('\n');
        prefs.edit().putString(key, sb.toString()).apply();
    }

    public static List<String> bookmarks(Context context) {
        return readList(context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE), "bookmarks");
    }

    public static boolean isBookmarked(Context context, String path) {
        return bookmarks(context).contains(path);
    }

    public static boolean toggleBookmark(Context context, String path) {
        SharedPreferences prefs = context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE);
        List<String> list = readList(prefs, "bookmarks");
        boolean added;
        if (list.contains(path)) {
            list.remove(path);
            added = false;
        } else {
            list.add(0, path);
            added = true;
        }
        writeList(prefs, "bookmarks", list);
        return added;
    }

    public static void removeBookmark(Context context, String path) {
        SharedPreferences prefs = context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE);
        List<String> list = readList(prefs, "bookmarks");
        list.remove(path);
        writeList(prefs, "bookmarks", list);
    }

    public static void pushHistory(Context context, String path) {
        SharedPreferences prefs = context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE);
        List<String> list = readList(prefs, "history");
        list.remove(path);
        list.add(0, path);
        while (list.size() > 60) list.remove(list.size() - 1);
        writeList(prefs, "history", list);
    }

    public static List<String> history(Context context) {
        return readList(context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE), "history");
    }

    public static void pushRecent(Context context, String path) {
        SharedPreferences prefs = context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE);
        List<String> list = readList(prefs, "recent");
        list.remove(path);
        list.add(0, path);
        while (list.size() > 80) list.remove(list.size() - 1);
        writeList(prefs, "recent", list);
    }

    public static List<String> recent(Context context) {
        return readList(context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE), "recent");
    }

    public static void clearRecent(Context context) {
        context.getSharedPreferences("pakra", Context.MODE_PRIVATE)
                .edit().remove("recent").remove("history").apply();
    }
}
