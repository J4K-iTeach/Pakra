package com.j4k.pakra;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;

/**
 * ZIP and APK (zip-level) operations. All methods do file IO and must be
 * called off the UI thread. APK edits always write a new
 * "<name>_modified.apk" beside the original; the original is untouched.
 */
public final class ZipTools {

    public static final class EntryInfo {
        public final String name;
        public final long size;
        public final long compressedSize;
        public final boolean directory;

        EntryInfo(ZipEntry e) {
            this.name = e.getName();
            this.size = e.getSize();
            this.compressedSize = e.getCompressedSize();
            this.directory = e.isDirectory();
        }

        public EntryInfo(String name, long size, long compressedSize,
                         boolean directory) {
            this.name = name;
            this.size = size;
            this.compressedSize = compressedSize;
            this.directory = directory;
        }
    }

    private ZipTools() {
    }

    private static void copy(InputStream in, OutputStream out) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        int n;
        while ((n = in.read(buffer)) != -1) {
            out.write(buffer, 0, n);
        }
    }

    // ---- create ---------------------------------------------------------

    public static File createZip(List<File> sources, File dest)
            throws IOException {
        return createZip(sources, dest, 6);
    }

    public static File createZip(List<File> sources, File dest, int level)
            throws IOException {
        try (ZipOutputStream zip = new ZipOutputStream(
                new BufferedOutputStream(new FileOutputStream(dest)))) {
            zip.setLevel(Math.max(0, Math.min(9, level)));
            Set<String> used = new HashSet<>();
            for (File source : sources) {
                addToZip(zip, source, source.getName(), used);
            }
        }
        return dest;
    }

    private static void addToZip(ZipOutputStream zip, File file, String entryName,
                                 Set<String> used) throws IOException {
        if (file.isDirectory()) {
            String dirName = entryName.endsWith("/") ? entryName : entryName + "/";
            if (used.add(dirName)) {
                zip.putNextEntry(new ZipEntry(dirName));
                zip.closeEntry();
            }
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    addToZip(zip, child, dirName + child.getName(), used);
                }
            }
            return;
        }
        String unique = entryName;
        int counter = 1;
        while (!used.add(unique)) {
            int dot = entryName.lastIndexOf('.');
            unique = dot > 0
                    ? entryName.substring(0, dot) + " (" + counter + ")" + entryName.substring(dot)
                    : entryName + " (" + counter + ")";
            counter++;
        }
        ZipEntry entry = new ZipEntry(unique);
        entry.setTime(file.lastModified());
        zip.putNextEntry(entry);
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            copy(in, zip);
        }
        zip.closeEntry();
    }

    // ---- extract ----------------------------------------------------------

    public static int extract(File archive, File destDir) throws IOException {
        if (!destDir.exists() && !destDir.mkdirs()) {
            throw new IOException("Cannot create " + destDir.getAbsolutePath());
        }
        String destCanonical = destDir.getCanonicalPath();
        int count = 0;
        try (ZipInputStream zip = new ZipInputStream(
                new BufferedInputStream(new FileInputStream(archive)))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                File out = new File(destDir, entry.getName());
                // Zip-slip guard: entries must stay inside destDir.
                if (!out.getCanonicalPath().startsWith(destCanonical + File.separator)
                        && !out.getCanonicalPath().equals(destCanonical)) {
                    throw new IOException("Unsafe entry: " + entry.getName());
                }
                if (entry.isDirectory()) {
                    out.mkdirs();
                } else {
                    File parent = out.getParentFile();
                    if (parent != null) parent.mkdirs();
                    try (OutputStream os = new BufferedOutputStream(
                            new FileOutputStream(out))) {
                        copy(zip, os);
                    }
                    count++;
                }
                zip.closeEntry();
            }
        }
        return count;
    }

    public static File extractEntry(File archive, String entryName, File destDir)
            throws IOException {
        if (!destDir.exists()) destDir.mkdirs();
        try (ZipFile zip = new ZipFile(archive)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) throw new IOException("Entry not found: " + entryName);
            String base = new File(entryName).getName();
            File out = uniqueFile(new File(destDir, base));
            try (InputStream in = zip.getInputStream(entry);
                 OutputStream os = new BufferedOutputStream(new FileOutputStream(out))) {
                copy(in, os);
            }
            return out;
        }
    }

    public static String readEntryText(File archive, String entryName, int maxBytes)
            throws IOException {
        try (ZipFile zip = new ZipFile(archive)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) throw new IOException("Entry not found: " + entryName);
            try (InputStream in = new BufferedInputStream(zip.getInputStream(entry))) {
                byte[] data = new byte[maxBytes];
                int total = 0;
                int n;
                while (total < maxBytes
                        && (n = in.read(data, total, maxBytes - total)) != -1) {
                    total += n;
                }
                boolean truncated = in.read() != -1;
                String text = new String(data, 0, total, "UTF-8");
                return truncated ? text + "\n\n[truncated]" : text;
            }
        }
    }

    // ---- browse -----------------------------------------------------------

    public static List<EntryInfo> listEntries(File archive) throws IOException {
        List<EntryInfo> result = new ArrayList<>();
        try (ZipFile zip = new ZipFile(archive)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                result.add(new EntryInfo(entries.nextElement()));
            }
        }
        return result;
    }

    // ---- inject / replace / remove (zip-level APK editing) ---------------

    /**
     * Writes a modified copy of {@code archive}: entries named in
     * {@code remove} are dropped, {@code injectFile} (may be null) is added
     * or replaces the entry {@code injectEntryName}. Returns the new file.
     * Stored (uncompressed) entries such as resources.arsc and .so files
     * keep STORED method with correct CRC/size so the APK stays valid
     * at zip level; re-sign from APK tools (PowerTools.signApk).
     */
    public static File rewrite(File archive, Set<String> remove,
                               String injectEntryName, File injectFile)
            throws IOException {
        String name = archive.getName();
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        File dest = uniqueFile(new File(archive.getParentFile(),
                stem + "_modified" + ext));
        boolean injected = false;
        try (ZipFile zip = new ZipFile(archive);
             ZipOutputStream out = new ZipOutputStream(
                     new BufferedOutputStream(new FileOutputStream(dest)))) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (remove.contains(entry.getName())) continue;
                if (injectFile != null && entry.getName().equals(injectEntryName)) {
                    writeEntry(out, injectEntryName, injectFile,
                            entry.getMethod() == ZipEntry.STORED);
                    injected = true;
                    continue;
                }
                ZipEntry copyEntry = new ZipEntry(entry.getName());
                copyEntry.setTime(entry.getTime());
                if (entry.getMethod() == ZipEntry.STORED) {
                    copyEntry.setMethod(ZipEntry.STORED);
                    copyEntry.setSize(entry.getSize());
                    copyEntry.setCompressedSize(entry.getCompressedSize());
                    copyEntry.setCrc(entry.getCrc());
                }
                out.putNextEntry(copyEntry);
                if (!entry.isDirectory()) {
                    try (InputStream in = zip.getInputStream(entry)) {
                        copy(in, out);
                    }
                }
                out.closeEntry();
            }
            if (injectFile != null && !injected) {
                writeEntry(out, injectEntryName, injectFile, false);
            }
        } catch (IOException e) {
            dest.delete();
            throw e;
        }
        return dest;
    }

    private static void writeEntry(ZipOutputStream out, String entryName,
                                   File file, boolean stored) throws IOException {
        ZipEntry entry = new ZipEntry(entryName);
        entry.setTime(file.lastModified());
        if (stored) {
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(file.length());
            entry.setCompressedSize(file.length());
            entry.setCrc(crc32(file));
        }
        out.putNextEntry(entry);
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            copy(in, out);
        }
        out.closeEntry();
    }

    private static long crc32(File file) throws IOException {
        java.util.zip.CRC32 crc = new java.util.zip.CRC32();
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) crc.update(buffer, 0, n);
        }
        return crc.getValue();
    }

    public static File uniqueFile(File file) {
        if (!file.exists()) return file;
        String name = file.getName();
        int dot = name.lastIndexOf('.');
        String stem = dot > 0 ? name.substring(0, dot) : name;
        String ext = dot > 0 ? name.substring(dot) : "";
        for (int i = 1; ; i++) {
            File candidate = new File(file.getParentFile(),
                    stem + " (" + i + ")" + ext);
            if (!candidate.exists()) return candidate;
        }
    }
}
