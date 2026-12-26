package com.j4k.pakra;

import org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry;
import org.apache.commons.compress.archivers.sevenz.SevenZFile;
import org.apache.commons.compress.archivers.sevenz.SevenZOutputFile;
import org.apache.commons.compress.archivers.tar.TarArchiveEntry;
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream;
import org.apache.commons.compress.archivers.tar.TarArchiveOutputStream;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream;
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream;
import org.apache.commons.compress.compressors.gzip.GzipCompressorOutputStream;
import org.apache.commons.compress.compressors.gzip.GzipParameters;
import org.apache.commons.compress.compressors.xz.XZCompressorInputStream;
import org.apache.commons.compress.compressors.xz.XZCompressorOutputStream;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipInputStream;

/**
 * Archive engine beyond ZIP, powered by Apache Commons Compress
 * (Apache License 2.0) and XZ for Java (public domain / 0BSD):
 * TAR, TAR.GZ, TAR.BZ2, TAR.XZ, 7Z, plus single-file GZ/BZ2/XZ.
 * ZIP and APK zip-level editing stay in ZipTools.
 * All methods do file IO and must be called off the UI thread.
 */
public final class ArchiveTools {

    private ArchiveTools() {
    }

    public static String archiveKind(File file) {
        String name = file.getName().toLowerCase(Locale.ROOT);
        if (name.endsWith(".tar.gz") || name.endsWith(".tgz")) return "tar.gz";
        if (name.endsWith(".tar.bz2") || name.endsWith(".tbz2")) return "tar.bz2";
        if (name.endsWith(".tar.xz") || name.endsWith(".txz")) return "tar.xz";
        if (name.endsWith(".tar")) return "tar";
        if (name.endsWith(".7z")) return "7z";
        if (name.endsWith(".zip") || name.endsWith(".jar")
                || name.endsWith(".war")) return "zip";
        if (name.endsWith(".apk") || name.endsWith(".aab")
                || name.endsWith(".apks") || name.endsWith(".xapk")
                || name.endsWith(".apkm")) return "apk";
        if (name.endsWith(".gz")) return "gz";
        if (name.endsWith(".bz2")) return "bz2";
        if (name.endsWith(".xz")) return "xz";
        return "";
    }

    public static boolean isArchive(File file) {
        return !archiveKind(file).isEmpty();
    }

    public static boolean canBrowse(File file) {
        String kind = archiveKind(file);
        return kind.equals("zip") || kind.equals("apk") || kind.equals("tar")
                || kind.equals("tar.gz") || kind.equals("tar.bz2")
                || kind.equals("tar.xz") || kind.equals("7z");
    }

    private static void copy(InputStream in, OutputStream out)
            throws IOException {
        byte[] buffer = new byte[128 * 1024];
        int n;
        while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
    }

    private static File safeOut(File destDir, String entryName)
            throws IOException {
        File out = new File(destDir, entryName);
        String destCanonical = destDir.getCanonicalPath();
        String outCanonical = out.getCanonicalPath();
        if (!outCanonical.startsWith(destCanonical + File.separator)
                && !outCanonical.equals(destCanonical)) {
            throw new IOException("Unsafe entry: " + entryName);
        }
        return out;
    }

    // ---- list / test ---------------------------------------------------------

    public static List<ZipTools.EntryInfo> listEntries(File archive)
            throws IOException {
        String kind = archiveKind(archive);
        switch (kind) {
            case "zip":
            case "apk":
                return ZipTools.listEntries(archive);
            case "7z":
                return list7z(archive);
            case "tar":
            case "tar.gz":
            case "tar.bz2":
            case "tar.xz":
                return listTar(archive, kind);
            default:
                throw new IOException("Cannot browse " + kind + " archives");
        }
    }

    private static InputStream tarInput(File archive, String kind)
            throws IOException {
        InputStream raw = new BufferedInputStream(new FileInputStream(archive));
        switch (kind) {
            case "tar.gz":
                return new GzipCompressorInputStream(raw);
            case "tar.bz2":
                return new BZip2CompressorInputStream(raw);
            case "tar.xz":
                return new XZCompressorInputStream(raw);
            default:
                return raw;
        }
    }

    private static List<ZipTools.EntryInfo> listTar(File archive, String kind)
            throws IOException {
        List<ZipTools.EntryInfo> result = new ArrayList<>();
        try (TarArchiveInputStream tar =
                     new TarArchiveInputStream(tarInput(archive, kind))) {
            TarArchiveEntry entry;
            while ((entry = tar.getNextTarEntry()) != null) {
                result.add(new ZipTools.EntryInfo(entry.getName(),
                        entry.getSize(), entry.getSize(), entry.isDirectory()));
            }
        }
        return result;
    }

    private static List<ZipTools.EntryInfo> list7z(File archive)
            throws IOException {
        List<ZipTools.EntryInfo> result = new ArrayList<>();
        try (SevenZFile sevenZ = new SevenZFile(archive)) {
            SevenZArchiveEntry entry;
            while ((entry = sevenZ.getNextEntry()) != null) {
                result.add(new ZipTools.EntryInfo(entry.getName(),
                        entry.getSize(), entry.getSize(),
                        entry.isDirectory()));
            }
        }
        return result;
    }

    /** Reads every entry fully; returns entry count or throws. */
    public static int testArchive(File archive) throws IOException {
        String kind = archiveKind(archive);
        int count = 0;
        byte[] buffer = new byte[128 * 1024];
        switch (kind) {
            case "zip":
            case "apk": {
                try (ZipFile zip = new ZipFile(archive)) {
                    java.util.Enumeration<? extends ZipEntry> entries =
                            zip.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry entry = entries.nextElement();
                        if (!entry.isDirectory()) {
                            try (InputStream in = zip.getInputStream(entry)) {
                                while (in.read(buffer) != -1) {
                                    // drain to verify CRC and data
                                }
                            }
                        }
                        count++;
                    }
                }
                return count;
            }
            case "7z": {
                try (SevenZFile sevenZ = new SevenZFile(archive)) {
                    SevenZArchiveEntry entry;
                    while ((entry = sevenZ.getNextEntry()) != null) {
                        if (!entry.isDirectory()) {
                            while (sevenZ.read(buffer) != -1) {
                                // drain
                            }
                        }
                        count++;
                    }
                }
                return count;
            }
            case "tar":
            case "tar.gz":
            case "tar.bz2":
            case "tar.xz": {
                try (TarArchiveInputStream tar =
                             new TarArchiveInputStream(tarInput(archive, kind))) {
                    TarArchiveEntry entry;
                    while ((entry = tar.getNextTarEntry()) != null) {
                        if (!entry.isDirectory()) {
                            while (tar.read(buffer) != -1) {
                                // drain
                            }
                        }
                        count++;
                    }
                }
                return count;
            }
            case "gz":
            case "bz2":
            case "xz": {
                try (InputStream in = singleInput(archive, kind)) {
                    while (in.read(buffer) != -1) {
                        // drain
                    }
                }
                return 1;
            }
            default:
                throw new IOException("Unsupported archive: " + archive.getName());
        }
    }

    // ---- extract ---------------------------------------------------------------

    public static int extract(File archive, File destDir) throws IOException {
        String kind = archiveKind(archive);
        if (!destDir.exists() && !destDir.mkdirs()) {
            throw new IOException("Cannot create " + destDir.getAbsolutePath());
        }
        switch (kind) {
            case "zip":
            case "apk":
                return ZipTools.extract(archive, destDir);
            case "7z":
                return extract7z(archive, destDir);
            case "tar":
            case "tar.gz":
            case "tar.bz2":
            case "tar.xz":
                return extractTar(archive, kind, destDir);
            case "gz":
            case "bz2":
            case "xz": {
                String outName = archive.getName()
                        .replaceFirst("(?i)\\.(gz|bz2|xz)$", "");
                File out = ZipTools.uniqueFile(new File(destDir, outName));
                try (InputStream in = singleInput(archive, kind);
                     OutputStream os = new BufferedOutputStream(
                             new FileOutputStream(out))) {
                    copy(in, os);
                }
                return 1;
            }
            default:
                throw new IOException("Unsupported archive: " + archive.getName());
        }
    }

    private static InputStream singleInput(File archive, String kind)
            throws IOException {
        InputStream raw = new BufferedInputStream(new FileInputStream(archive));
        switch (kind) {
            case "gz":
                return new GzipCompressorInputStream(raw);
            case "bz2":
                return new BZip2CompressorInputStream(raw);
            default:
                return new XZCompressorInputStream(raw);
        }
    }

    private static int extractTar(File archive, String kind, File destDir)
            throws IOException {
        int count = 0;
        try (TarArchiveInputStream tar =
                     new TarArchiveInputStream(tarInput(archive, kind))) {
            TarArchiveEntry entry;
            while ((entry = tar.getNextTarEntry()) != null) {
                File out = safeOut(destDir, entry.getName());
                if (entry.isDirectory()) {
                    out.mkdirs();
                } else {
                    File parent = out.getParentFile();
                    if (parent != null) parent.mkdirs();
                    try (OutputStream os = new BufferedOutputStream(
                            new FileOutputStream(out))) {
                        copy(tar, os);
                    }
                    out.setLastModified(entry.getModTime().getTime());
                    count++;
                }
            }
        }
        return count;
    }

    private static int extract7z(File archive, File destDir)
            throws IOException {
        int count = 0;
        try (SevenZFile sevenZ = new SevenZFile(archive)) {
            SevenZArchiveEntry entry;
            byte[] buffer = new byte[128 * 1024];
            while ((entry = sevenZ.getNextEntry()) != null) {
                File out = safeOut(destDir, entry.getName());
                if (entry.isDirectory()) {
                    out.mkdirs();
                } else {
                    File parent = out.getParentFile();
                    if (parent != null) parent.mkdirs();
                    try (OutputStream os = new BufferedOutputStream(
                            new FileOutputStream(out))) {
                        int n;
                        while ((n = sevenZ.read(buffer)) != -1) {
                            os.write(buffer, 0, n);
                        }
                    }
                    count++;
                }
            }
        }
        return count;
    }

    public static File extractEntry(File archive, String entryName, File destDir)
            throws IOException {
        String kind = archiveKind(archive);
        if (kind.equals("zip") || kind.equals("apk")) {
            return ZipTools.extractEntry(archive, entryName, destDir);
        }
        if (!destDir.exists()) destDir.mkdirs();
        String base = new File(entryName).getName();
        File out = ZipTools.uniqueFile(new File(destDir, base));
        if (kind.equals("7z")) {
            try (SevenZFile sevenZ = new SevenZFile(archive)) {
                SevenZArchiveEntry entry;
                byte[] buffer = new byte[128 * 1024];
                while ((entry = sevenZ.getNextEntry()) != null) {
                    if (entry.getName().equals(entryName)
                            && !entry.isDirectory()) {
                        try (OutputStream os = new BufferedOutputStream(
                                new FileOutputStream(out))) {
                            int n;
                            while ((n = sevenZ.read(buffer)) != -1) {
                                os.write(buffer, 0, n);
                            }
                        }
                        return out;
                    }
                }
            }
            throw new IOException("Entry not found: " + entryName);
        }
        if (kind.startsWith("tar")) {
            try (TarArchiveInputStream tar =
                         new TarArchiveInputStream(tarInput(archive, kind))) {
                TarArchiveEntry entry;
                while ((entry = tar.getNextTarEntry()) != null) {
                    if (entry.getName().equals(entryName)
                            && !entry.isDirectory()) {
                        try (OutputStream os = new BufferedOutputStream(
                                new FileOutputStream(out))) {
                            copy(tar, os);
                        }
                        return out;
                    }
                }
            }
            throw new IOException("Entry not found: " + entryName);
        }
        throw new IOException("Cannot extract entries from " + kind);
    }

    public static String readEntryText(File archive, String entryName,
                                       int maxBytes) throws IOException {
        String kind = archiveKind(archive);
        if (kind.equals("zip") || kind.equals("apk")) {
            return ZipTools.readEntryText(archive, entryName, maxBytes);
        }
        File tempDir = new File(System.getProperty("java.io.tmpdir"),
                "pakra_entry_" + System.nanoTime());
        tempDir.mkdirs();
        try {
            File extracted = extractEntry(archive, entryName, tempDir);
            byte[] data = new byte[maxBytes];
            int total = 0;
            try (InputStream in = new BufferedInputStream(
                    new FileInputStream(extracted))) {
                int n;
                while (total < maxBytes
                        && (n = in.read(data, total, maxBytes - total)) != -1) {
                    total += n;
                }
            }
            return new String(data, 0, total, "UTF-8");
        } finally {
            FileOps.deleteRecursive(tempDir);
        }
    }

    // ---- create ------------------------------------------------------------------

    /** format: zip, tar, tar.gz, tar.bz2, tar.xz, 7z, gz, bz2, xz */
    public static File createArchive(List<File> sources, File dest,
                                     String format) throws IOException {
        return createArchive(sources, dest, format, 6);
    }

    public static File createArchive(List<File> sources, File dest,
                                     String format, int level)
            throws IOException {
        int clamped = Math.max(1, Math.min(9, level));
        switch (format) {
            case "zip":
                return ZipTools.createZip(sources, dest, clamped);
            case "7z":
                return create7z(sources, dest);
            case "tar":
            case "tar.gz":
            case "tar.bz2":
            case "tar.xz":
                return createTar(sources, dest, format, clamped);
            case "gz":
            case "bz2":
            case "xz": {
                if (sources.size() != 1 || sources.get(0).isDirectory()) {
                    throw new IOException(
                            format.toUpperCase(Locale.ROOT)
                                    + " compresses a single file; use "
                                    + "tar." + format + " for folders");
                }
                try (InputStream in = new BufferedInputStream(
                        new FileInputStream(sources.get(0)));
                     OutputStream out = singleOutput(dest, format,
                             clamped)) {
                    copy(in, out);
                }
                return dest;
            }
            default:
                throw new IOException("Unsupported format: " + format);
        }
    }

    private static GzipParameters gzipParams(int level) {
        GzipParameters params = new GzipParameters();
        params.setCompressionLevel(level);
        return params;
    }

    private static OutputStream singleOutput(File dest, String format,
                                             int level) throws IOException {
        OutputStream raw = new BufferedOutputStream(new FileOutputStream(dest));
        switch (format) {
            case "gz":
                return new GzipCompressorOutputStream(raw,
                        gzipParams(level));
            case "bz2":
                return new BZip2CompressorOutputStream(raw, level);
            default:
                return new XZCompressorOutputStream(raw, level);
        }
    }

    private static OutputStream tarOutput(File dest, String format,
                                          int level) throws IOException {
        OutputStream raw = new BufferedOutputStream(new FileOutputStream(dest));
        switch (format) {
            case "tar.gz":
                return new GzipCompressorOutputStream(raw,
                        gzipParams(level));
            case "tar.bz2":
                return new BZip2CompressorOutputStream(raw, level);
            case "tar.xz":
                return new XZCompressorOutputStream(raw, level);
            default:
                return raw;
        }
    }

    private static File createTar(List<File> sources, File dest,
                                  String format, int level)
            throws IOException {
        try (TarArchiveOutputStream tar = new TarArchiveOutputStream(
                tarOutput(dest, format, level))) {
            tar.setLongFileMode(TarArchiveOutputStream.LONGFILE_GNU);
            Set<String> used = new HashSet<>();
            for (File source : sources) {
                addToTar(tar, source, source.getName(), used);
            }
            tar.finish();
        }
        return dest;
    }

    private static void addToTar(TarArchiveOutputStream tar, File file,
                                 String entryName, Set<String> used)
            throws IOException {
        if (file.isDirectory()) {
            String dirName = entryName.endsWith("/") ? entryName : entryName + "/";
            if (used.add(dirName)) {
                TarArchiveEntry entry = new TarArchiveEntry(file, dirName);
                tar.putArchiveEntry(entry);
                tar.closeArchiveEntry();
            }
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    addToTar(tar, child, dirName + child.getName(), used);
                }
            }
            return;
        }
        String unique = uniqueName(entryName, used);
        TarArchiveEntry entry = new TarArchiveEntry(file, unique);
        entry.setSize(file.length());
        tar.putArchiveEntry(entry);
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            copy(in, tar);
        }
        tar.closeArchiveEntry();
    }

    private static File create7z(List<File> sources, File dest)
            throws IOException {
        try (SevenZOutputFile sevenZ = new SevenZOutputFile(dest)) {
            Set<String> used = new HashSet<>();
            for (File source : sources) {
                addTo7z(sevenZ, source, source.getName(), used);
            }
            sevenZ.finish();
        }
        return dest;
    }

    private static void addTo7z(SevenZOutputFile sevenZ, File file,
                                String entryName, Set<String> used)
            throws IOException {
        if (file.isDirectory()) {
            String dirName = entryName.endsWith("/") ? entryName : entryName + "/";
            if (used.add(dirName)) {
                SevenZArchiveEntry entry =
                        sevenZ.createArchiveEntry(file, dirName);
                sevenZ.putArchiveEntry(entry);
                sevenZ.closeArchiveEntry();
            }
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    addTo7z(sevenZ, child, dirName + child.getName(), used);
                }
            }
            return;
        }
        String unique = uniqueName(entryName, used);
        SevenZArchiveEntry entry = sevenZ.createArchiveEntry(file, unique);
        sevenZ.putArchiveEntry(entry);
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            byte[] buffer = new byte[128 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) sevenZ.write(buffer, 0, n);
        }
        sevenZ.closeArchiveEntry();
    }

    private static String uniqueName(String entryName, Set<String> used) {
        String unique = entryName;
        int counter = 1;
        while (!used.add(unique)) {
            int dot = entryName.lastIndexOf('.');
            unique = dot > 0
                    ? entryName.substring(0, dot) + " (" + counter + ")"
                            + entryName.substring(dot)
                    : entryName + " (" + counter + ")";
            counter++;
        }
        return unique;
    }

    // ---- zip slip-safe streaming check (used by tests) ---------------------------

    public static int countZipEntries(File archive) throws IOException {
        int count = 0;
        try (ZipInputStream zip = new ZipInputStream(new BufferedInputStream(
                new FileInputStream(archive)))) {
            while (zip.getNextEntry() != null) count++;
        }
        return count;
    }
}
