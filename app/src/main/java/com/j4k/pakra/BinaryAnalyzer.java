package com.j4k.pakra;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/**
 * Defensive PE (EXE/DLL) and ELF (.so/executable) structure analyzer.
 *
 * Pure Java, no Android dependencies. Every read is bounds-checked and
 * every count/size coming from the file is capped, so a malformed or
 * hostile binary yields a partial report with notes instead of a crash
 * or an out-of-memory error. A compiled binary contains no original
 * source code; this shows its structure, imports/exports, resources
 * and printable strings.
 */
public final class BinaryAnalyzer {

    /** Hard cap on bytes read into memory (256 MB). */
    public static final long MAX_FILE_BYTES = 256L * 1024L * 1024L;
    private static final int MAX_STRINGS = 20000;
    private static final int MAX_ASCII_STRINGS = 12000;
    private static final int MAX_UTF16_STRINGS = 8000;
    private static final int MAX_STRING_CHARS = 512;
    private static final int MAX_SECTIONS = 96;
    private static final int MAX_IMPORT_DLLS = 512;
    private static final int MAX_IMPORT_FUNCS = 20000;
    private static final int MAX_EXPORT_FUNCS = 20000;
    private static final int MAX_ELF_SECTIONS = 1024;
    private static final int MAX_ELF_SEGMENTS = 256;
    private static final int MAX_SYMBOLS = 20000;
    private static final long MAX_ENTROPY_BYTES = 4L * 1024L * 1024L;
    private static final long MAX_XREF_SCAN_BYTES = 8L * 1024L * 1024L;
    private static final int MAX_XREF_TARGETS = 200000;
    private static final int MAX_CATEGORY_LISTED = 40;

    private BinaryAnalyzer() {
    }

    /** Ordered report: section title -> plain-text body. */
    public static final class Report {
        public final String title;
        public final LinkedHashMap<String, String> sections =
                new LinkedHashMap<>();

        Report(String title) {
            this.title = title;
        }

        /** Whole report as one text document (for export/copy). */
        public String fullText() {
            StringBuilder sb = new StringBuilder();
            sb.append(title).append("\n");
            for (int i = 0; i < title.length(); i++) sb.append('=');
            sb.append("\n\n");
            for (Map.Entry<String, String> e : sections.entrySet()) {
                sb.append(e.getKey()).append("\n");
                for (int i = 0; i < e.getKey().length(); i++) sb.append('-');
                sb.append("\n").append(e.getValue());
                if (!e.getValue().endsWith("\n")) sb.append("\n");
                sb.append("\n");
            }
            return sb.toString();
        }

        /** Whole report as one standalone HTML document (for export). */
        public String fullHtml() {
            StringBuilder sb = new StringBuilder();
            sb.append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
            sb.append("<meta charset=\"utf-8\">\n");
            sb.append("<meta name=\"viewport\" content=\"width=device-width, "
                    + "initial-scale=1\">\n");
            sb.append("<title>").append(escapeHtml(title))
                    .append("</title>\n");
            sb.append("<style>\n");
            sb.append("body{background:#2B0D0D;color:#FFF3E0;"
                    + "font-family:monospace;margin:0;padding:20px;"
                    + "line-height:1.45}\n");
            sb.append("h1{color:#FFCDD2;font-size:20px;"
                    + "border-bottom:2px solid #8E2424;padding-bottom:10px;"
                    + "word-break:break-all}\n");
            sb.append("h2{color:#FFAB91;font-size:16px;margin:28px 0 8px}\n");
            sb.append("pre{background:#3E1414;border:1px solid #6D1F1F;"
                    + "border-radius:8px;padding:14px;overflow-x:auto;"
                    + "white-space:pre-wrap;word-break:break-word;"
                    + "font-size:13px}\n");
            sb.append("</style>\n</head>\n<body>\n");
            sb.append("<h1>").append(escapeHtml(title)).append("</h1>\n");
            for (Map.Entry<String, String> e : sections.entrySet()) {
                sb.append("<h2>").append(escapeHtml(e.getKey()))
                        .append("</h2>\n<pre>")
                        .append(escapeHtml(e.getValue()))
                        .append("</pre>\n");
            }
            sb.append("</body>\n</html>\n");
            return sb.toString();
        }

        private static String escapeHtml(String text) {
            if (text == null) return "";
            StringBuilder sb = new StringBuilder(text.length() + 16);
            for (int i = 0; i < text.length(); i++) {
                char c = text.charAt(i);
                switch (c) {
                    case '&': sb.append("&amp;"); break;
                    case '<': sb.append("&lt;"); break;
                    case '>': sb.append("&gt;"); break;
                    case '"': sb.append("&quot;"); break;
                    case '\'': sb.append("&#39;"); break;
                    default: sb.append(c);
                }
            }
            return sb.toString();
        }
    }

    // ---- public API -------------------------------------------------------

    public static boolean isPe(File file) {
        byte[] magic = readMagic(file, 2);
        return magic != null && magic.length == 2
                && magic[0] == 'M' && magic[1] == 'Z';
    }

    public static boolean isElf(File file) {
        byte[] magic = readMagic(file, 4);
        return magic != null && magic.length == 4
                && (magic[0] & 0xFF) == 0x7F && magic[1] == 'E'
                && magic[2] == 'L' && magic[3] == 'F';
    }

    /**
     * Analyze a PE or ELF file. Unknown formats still get an overview
     * plus strings. Never throws on malformed content; only a real IO
     * failure (unreadable file) raises IOException.
     */
    public static Report analyze(File file) throws IOException {
        if (file == null) throw new IOException("No file");
        long fileSize = file.length();
        byte[] data = readCapped(file);
        boolean truncated = fileSize > data.length;
        Parser p = new Parser(data, file, fileSize, truncated);
        try {
            if (p.isElfMagic()) return p.parseElf();
            if (p.isPeMagic()) return p.parsePe();
            return p.parseUnknown();
        } catch (Exception e) {
            // Last-resort guard: a parser bug must never crash the app.
            Report report = new Report(file.getName() + " - binary analysis");
            report.sections.put("Overview",
                    "File: " + file.getName() + "\n"
                            + "Size: " + sizeText(fileSize) + "\n"
                            + "Analysis stopped early: " + e + "\n"
                            + honestNote());
            try {
                report.sections.put("Strings", p.stringsText());
            } catch (Exception ignored) {
                // Strings are best-effort in the fallback path.
            }
            return report;
        }
    }

    private static String honestNote() {
        return "\nNote: a compiled binary has no original source code "
                + "inside it. This is a structure, imports/exports and "
                + "strings view - not decompiled source.\n";
    }

    private static byte[] readMagic(File file, int count) {
        if (file == null || !file.isFile()) return null;
        try (InputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[count];
            int read = 0;
            while (read < count) {
                int n = in.read(buf, read, count - read);
                if (n < 0) break;
                read += n;
            }
            if (read < count) {
                byte[] shortBuf = new byte[read];
                System.arraycopy(buf, 0, shortBuf, 0, read);
                return shortBuf;
            }
            return buf;
        } catch (IOException e) {
            return null;
        }
    }

    private static byte[] readCapped(File file) throws IOException {
        long size = file.length();
        int want = (int) Math.min(size, MAX_FILE_BYTES);
        ByteArrayOutputStream out =
                new ByteArrayOutputStream(Math.max(0, Math.min(want, 1 << 20)));
        byte[] chunk = new byte[64 * 1024];
        try (InputStream in = new FileInputStream(file)) {
            int remaining = want;
            while (remaining > 0) {
                int n = in.read(chunk, 0, Math.min(chunk.length, remaining));
                if (n < 0) break;
                out.write(chunk, 0, n);
                remaining -= n;
            }
        }
        return out.toByteArray();
    }

    private static String sizeText(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(Locale.ROOT, "%.2f %s (%d bytes)",
                value, units[unit], bytes);
    }

    // =======================================================================
    // Parser
    // =======================================================================

    private static final class Parser {
        final byte[] d;
        final File file;
        final long fileSize;
        final boolean truncated;
        final List<String> notes = new ArrayList<>();
        /** DLL name -> imported function names, filled by peImports. */
        final LinkedHashMap<String, List<String>> peImportMap =
                new LinkedHashMap<>();

        Parser(byte[] data, File file, long fileSize, boolean truncated) {
            this.d = data;
            this.file = file;
            this.fileSize = fileSize;
            this.truncated = truncated;
            if (truncated) {
                notes.add("File is larger than the 256 MB analysis cap; "
                        + "only the first " + sizeText(data.length)
                        + " were parsed.");
            }
        }

        boolean isPeMagic() {
            return d.length >= 2 && d[0] == 'M' && d[1] == 'Z';
        }

        boolean isElfMagic() {
            return d.length >= 4 && (d[0] & 0xFF) == 0x7F
                    && d[1] == 'E' && d[2] == 'L' && d[3] == 'F';
        }

        // ---- bounds-checked primitive readers (little-endian) -----------

        boolean has(long off, long len) {
            return off >= 0 && len >= 0 && off <= d.length
                    && len <= d.length - off;
        }

        int u8(long off) {
            return has(off, 1) ? d[(int) off] & 0xFF : 0;
        }

        int u16le(long off) {
            if (!has(off, 2)) return 0;
            int o = (int) off;
            return (d[o] & 0xFF) | ((d[o + 1] & 0xFF) << 8);
        }

        long u32le(long off) {
            if (!has(off, 4)) return 0;
            int o = (int) off;
            return (d[o] & 0xFFL) | ((d[o + 1] & 0xFFL) << 8)
                    | ((d[o + 2] & 0xFFL) << 16) | ((d[o + 3] & 0xFFL) << 24);
        }

        long u64le(long off) {
            if (!has(off, 8)) return 0;
            long v = 0;
            for (int i = 7; i >= 0; i--) {
                v = (v << 8) | (d[(int) off + i] & 0xFFL);
            }
            return v;
        }

        /** Endian-aware readers for ELF. */
        int u16(long off, boolean le) {
            if (!has(off, 2)) return 0;
            int o = (int) off;
            return le ? u16le(off)
                    : ((d[o] & 0xFF) << 8) | (d[o + 1] & 0xFF);
        }

        long u32(long off, boolean le) {
            if (!has(off, 4)) return 0;
            if (le) return u32le(off);
            int o = (int) off;
            return ((d[o] & 0xFFL) << 24) | ((d[o + 1] & 0xFFL) << 16)
                    | ((d[o + 2] & 0xFFL) << 8) | (d[o + 3] & 0xFFL);
        }

        long u64(long off, boolean le) {
            if (!has(off, 8)) return 0;
            if (le) return u64le(off);
            long v = 0;
            for (int i = 0; i < 8; i++) {
                v = (v << 8) | (d[(int) off + i] & 0xFFL);
            }
            return v;
        }

        /** NUL-terminated ASCII string at a file offset, length-capped. */
        String cstr(long off, int maxLen) {
            if (!has(off, 1)) return null;
            StringBuilder sb = new StringBuilder();
            long end = Math.min(d.length, off + maxLen);
            for (long i = off; i < end; i++) {
                int c = d[(int) i] & 0xFF;
                if (c == 0) break;
                sb.append(c >= 32 && c < 127 ? (char) c : '.');
            }
            return sb.toString();
        }

        String fixedName(long off, int len) {
            if (!has(off, 1)) return "";
            StringBuilder sb = new StringBuilder();
            long end = Math.min(d.length, off + len);
            for (long i = off; i < end; i++) {
                int c = d[(int) i] & 0xFF;
                if (c == 0) break;
                sb.append(c >= 32 && c < 127 ? (char) c : '.');
            }
            return sb.toString().trim();
        }

        double entropy(long off, long len) {
            if (!has(off, 1) || len <= 0) return 0.0;
            long use = Math.min(len, Math.min(MAX_ENTROPY_BYTES,
                    d.length - off));
            if (use <= 0) return 0.0;
            long[] counts = new long[256];
            for (long i = 0; i < use; i++) {
                counts[d[(int) (off + i)] & 0xFF]++;
            }
            double result = 0.0;
            for (long count : counts) {
                if (count == 0) continue;
                double p = (double) count / (double) use;
                result -= p * (Math.log(p) / Math.log(2.0));
            }
            return result;
        }

        static String hex(long v) {
            return "0x" + Long.toHexString(v).toUpperCase(Locale.ROOT);
        }

        static String hexPad(long v, int width) {
            String s = Long.toHexString(v).toUpperCase(Locale.ROOT);
            StringBuilder sb = new StringBuilder("0x");
            for (int i = s.length(); i < width; i++) sb.append('0');
            return sb.append(s).toString();
        }

        void addNotes(Report report) {
            if (notes.isEmpty()) return;
            StringBuilder sb = new StringBuilder();
            for (String note : notes) sb.append("- ").append(note).append("\n");
            report.sections.put("Notes", sb.toString());
        }

        Report parseUnknown() {
            Report report = new Report(file.getName() + " - binary analysis");
            StringBuilder ov = new StringBuilder();
            ov.append("File: ").append(file.getName()).append("\n");
            ov.append("Path: ").append(file.getAbsolutePath()).append("\n");
            ov.append("Size: ").append(sizeText(fileSize)).append("\n");
            ov.append("Format: not a PE (MZ) or ELF binary\n");
            if (d.length >= 4) {
                ov.append("First bytes: ");
                for (int i = 0; i < Math.min(16, d.length); i++) {
                    ov.append(String.format(Locale.ROOT, "%02X ",
                            d[i] & 0xFF));
                }
                ov.append("\n");
            }
            ov.append(honestNote());
            report.sections.put("Overview", ov.toString());
            report.sections.put("Strings", stringsText());
            addNotes(report);
            return report;
        }

        // ---- strings ------------------------------------------------------

        String stringsText() {
            StringBuilder sb = new StringBuilder();
            int ascii = 0;
            int utf16 = 0;
            boolean asciiCapped = false;
            boolean utf16Capped = false;

            // ASCII runs.
            int i = 0;
            while (i < d.length) {
                if (isPrintable(d[i] & 0xFF)) {
                    int start = i;
                    while (i < d.length && isPrintable(d[i] & 0xFF)) i++;
                    if (i - start >= 4) {
                        if (ascii >= MAX_ASCII_STRINGS) {
                            asciiCapped = true;
                            break;
                        }
                        sb.append(hexPad(start, 8)).append("  ASCII  ")
                                .append(clip(start, i - start)).append("\n");
                        ascii++;
                    }
                } else {
                    i++;
                }
            }

            // UTF-16LE runs (printable byte followed by 0x00).
            i = 0;
            while (i + 1 < d.length) {
                if (isPrintable(d[i] & 0xFF) && d[i + 1] == 0) {
                    int start = i;
                    StringBuilder run = new StringBuilder();
                    while (i + 1 < d.length && isPrintable(d[i] & 0xFF)
                            && d[i + 1] == 0) {
                        if (run.length() < MAX_STRING_CHARS) {
                            run.append((char) (d[i] & 0xFF));
                        }
                        i += 2;
                    }
                    if (run.length() >= 4) {
                        if (utf16 >= MAX_UTF16_STRINGS) {
                            utf16Capped = true;
                            break;
                        }
                        sb.append(hexPad(start, 8)).append("  UTF-16 ")
                                .append(run);
                        if ((i - start) / 2 > MAX_STRING_CHARS) {
                            sb.append("...");
                        }
                        sb.append("\n");
                        utf16++;
                    }
                } else {
                    i++;
                }
            }

            StringBuilder head = new StringBuilder();
            head.append("Printable strings (minimum 4 characters), ")
                    .append(ascii).append(" ASCII + ").append(utf16)
                    .append(" UTF-16LE");
            if (asciiCapped || utf16Capped) {
                head.append(" - list capped at ").append(MAX_STRINGS)
                        .append(", more strings exist in the file");
            }
            head.append("\nOffset      Encoding  Text\n");
            if (ascii == 0 && utf16 == 0) {
                head.append("(no printable strings found)\n");
            }
            return head.toString() + sb.toString();
        }

        private boolean isPrintable(int c) {
            return c >= 32 && c < 127;
        }

        private String clip(int start, int len) {
            int use = Math.min(len, MAX_STRING_CHARS);
            StringBuilder sb = new StringBuilder(use + 3);
            for (int i = 0; i < use; i++) {
                sb.append((char) (d[start + i] & 0xFF));
            }
            if (len > use) sb.append("...");
            return sb.toString();
        }

        // ===================================================================
        // PE / EXE / DLL
        // ===================================================================

        private static final class PeSection {
            String name;
            long virtualSize;
            long virtualAddr;
            long rawSize;
            long rawPtr;
            long characteristics;
        }

        private static final String[] DIRECTORY_NAMES = {
                "Export Table", "Import Table", "Resource Table",
                "Exception Table", "Certificate Table", "Base Relocation",
                "Debug", "Architecture", "Global Ptr", "TLS Table",
                "Load Config", "Bound Import", "IAT", "Delay Import",
                "CLR Runtime Header", "Reserved"
        };

        Report parsePe() {
            Report report = new Report(file.getName() + " - PE analysis");
            StringBuilder ov = new StringBuilder();
            ov.append("File: ").append(file.getName()).append("\n");
            ov.append("Path: ").append(file.getAbsolutePath()).append("\n");
            ov.append("Size: ").append(sizeText(fileSize)).append("\n");
            ov.append("Format: PE (Windows EXE/DLL)\n");
            ov.append("DOS header: MZ");
            if (d.length >= 0x40) {
                ov.append(", DOS stub present");
            }
            ov.append("\n");

            long peOff = d.length >= 0x40 ? u32le(0x3C) : 0;
            ov.append("PE header offset (e_lfanew): ").append(hex(peOff))
                    .append("\n");
            boolean peSig = has(peOff, 4) && d[(int) peOff] == 'P'
                    && d[(int) peOff + 1] == 'E' && d[(int) peOff + 2] == 0
                    && d[(int) peOff + 3] == 0;
            if (!peSig) {
                notes.add("MZ signature found but no valid PE signature at "
                        + hex(peOff) + " - this may be a plain DOS program "
                        + "or a truncated/corrupt PE file.");
                ov.append("PE signature: NOT FOUND at e_lfanew\n");
                ov.append(honestNote());
                report.sections.put("Overview", ov.toString());
                report.sections.put("Strings", stringsText());
                addNotes(report);
                return report;
            }
            ov.append("PE signature: PE\\0\\0 OK\n");

            long coff = peOff + 4;
            int machine = u16le(coff);
            int sectionCountRaw = u16le(coff + 2);
            long timestamp = u32le(coff + 4);
            long optSize = u16le(coff + 16);
            int characteristics = u16le(coff + 18);
            int sectionCount = Math.min(sectionCountRaw, MAX_SECTIONS);
            if (sectionCountRaw > MAX_SECTIONS) {
                notes.add("Section count " + sectionCountRaw
                        + " exceeds the sane limit; only the first "
                        + MAX_SECTIONS + " sections were parsed.");
            }
            boolean isDll = (characteristics & 0x2000) != 0;
            ov.append("Type: ").append(isDll ? "DLL (dynamic library)"
                    : "Executable (EXE)").append("\n");
            ov.append("Machine: ").append(hexPad(machine, 4)).append(" - ")
                    .append(machineName(machine)).append("\n");
            ov.append("Sections: ").append(sectionCountRaw).append("\n");
            ov.append("Timestamp: ").append(timestampText(timestamp))
                    .append(" (").append(hex(timestamp)).append(")\n");
            ov.append("Characteristics: ").append(hexPad(characteristics, 4))
                    .append(" - ").append(coffFlags(characteristics))
                    .append("\n");

            long opt = coff + 20;
            int magic = u16le(opt);
            boolean pe32Plus = magic == 0x20B;
            boolean pe32 = magic == 0x10B;
            boolean rom = magic == 0x107;
            ov.append("Optional header: ").append(hexPad(magic, 4))
                    .append(" - ").append(pe32Plus ? "PE32+ (64-bit)"
                            : pe32 ? "PE32 (32-bit)"
                            : rom ? "ROM image" : "unknown magic")
                    .append(", ").append(optSize).append(" bytes\n");
            if (!pe32 && !pe32Plus) {
                notes.add("Optional header magic is not PE32/PE32+; "
                        + "imports/exports/resources could not be located.");
            }

            long entryRva = 0;
            long imageBase = 0;
            long sizeOfImage = 0;
            long sizeOfHeaders = 0;
            long checksum = 0;
            int subsystem = 0;
            int dllCharacteristics = 0;
            long numDirs = 0;
            long[] dirRva = new long[16];
            long[] dirSize = new long[16];
            if ((pe32 || pe32Plus) && has(opt, 2)) {
                entryRva = u32le(opt + 16);
                imageBase = pe32Plus ? u64le(opt + 24) : u32le(opt + 28);
                sizeOfImage = u32le(opt + 56);
                sizeOfHeaders = u32le(opt + 60);
                checksum = u32le(opt + 64);
                subsystem = u16le(opt + 68);
                dllCharacteristics = u16le(opt + 70);
                numDirs = pe32Plus ? u32le(opt + 108) : u32le(opt + 92);
                long dirsOff = opt + (pe32Plus ? 112 : 96);
                int dirsToRead = (int) Math.min(Math.min(numDirs, 16),
                        Math.max(0, (optSize - (pe32Plus ? 112 : 96)) / 8));
                for (int i = 0; i < dirsToRead; i++) {
                    dirRva[i] = u32le(dirsOff + i * 8L);
                    dirSize[i] = u32le(dirsOff + i * 8L + 4);
                }
                ov.append("Entry point RVA: ").append(hex(entryRva))
                        .append("\n");
                ov.append("Image base: ").append(hex(imageBase)).append("\n");
                ov.append("Size of image: ").append(sizeText(sizeOfImage))
                        .append("\n");
                ov.append("Size of headers: ").append(sizeText(sizeOfHeaders))
                        .append("\n");
                ov.append("Section alignment: ")
                        .append(hex(u32le(opt + 32))).append("\n");
                ov.append("File alignment: ")
                        .append(hex(u32le(opt + 36))).append("\n");
                ov.append("Subsystem: ").append(subsystem)
                        .append(" - ").append(subsystemName(subsystem))
                        .append("\n");
                ov.append("DLL characteristics: ")
                        .append(hexPad(dllCharacteristics, 4)).append(" - ")
                        .append(dllCharFlags(dllCharacteristics)).append("\n");
                ov.append("Checksum: ").append(hexPad(checksum, 8))
                        .append(checksum == 0 ? " (not set)" : "")
                        .append("\n");
                ov.append("Data directories: ").append(numDirs).append("\n");
                ov.append("Stack reserve/commit: ")
                        .append(sizeText(pe32Plus ? u64le(opt + 72)
                                : u32le(opt + 72)))
                        .append(" / ")
                        .append(sizeText(pe32Plus ? u64le(opt + 80)
                                : u32le(opt + 76)))
                        .append("\n");
                ov.append("Heap reserve/commit: ")
                        .append(sizeText(pe32Plus ? u64le(opt + 88)
                                : u32le(opt + 80)))
                        .append(" / ")
                        .append(sizeText(pe32Plus ? u64le(opt + 96)
                                : u32le(opt + 84)))
                        .append("\n");
            }
            ov.append(honestNote());
            report.sections.put("Overview", ov.toString());

            // Sections.
            List<PeSection> sections = new ArrayList<>();
            long sectionTable = opt + optSize;
            StringBuilder secText = new StringBuilder();
            if (sectionCount == 0) {
                secText.append("(no sections declared)\n");
            }
            for (int i = 0; i < sectionCount; i++) {
                long off = sectionTable + i * 40L;
                if (!has(off, 40)) {
                    notes.add("Section table is truncated at section " + i
                            + ".");
                    secText.append("(section table truncated)\n");
                    break;
                }
                PeSection s = new PeSection();
                s.name = fixedName(off, 8);
                s.virtualSize = u32le(off + 8);
                s.virtualAddr = u32le(off + 12);
                s.rawSize = u32le(off + 16);
                s.rawPtr = u32le(off + 20);
                s.characteristics = u32le(off + 36);
                sections.add(s);
                double ent = entropy(s.rawPtr, s.rawSize);
                secText.append(s.name.isEmpty() ? "(unnamed)" : s.name)
                        .append("\n");
                secText.append("  Virtual address: ")
                        .append(hexPad(s.virtualAddr, 8))
                        .append("  Virtual size: ")
                        .append(sizeText(s.virtualSize)).append("\n");
                secText.append("  Raw pointer: ").append(hexPad(s.rawPtr, 8))
                        .append("  Raw size: ").append(sizeText(s.rawSize))
                        .append("\n");
                secText.append("  Entropy: ")
                        .append(String.format(Locale.ROOT, "%.3f", ent))
                        .append(" / 8.000")
                        .append(ent >= 7.2 ? " (high - packed or compressed?)"
                                : ent >= 6.0 ? " (medium-high)" : "")
                        .append("\n");
                secText.append("  Characteristics: ")
                        .append(hexPad(s.characteristics, 8)).append(" - ")
                        .append(sectionFlags(s.characteristics)).append("\n");
                if (s.rawSize > 0 && !has(s.rawPtr, 1)) {
                    secText.append("  WARNING: raw data points outside "
                            + "the file\n");
                }
            }
            report.sections.put("Sections", secText.toString());

            report.sections.put("Imports",
                    peImports(sections, dirRva[1], pe32Plus));
            report.sections.put("Xrefs + Risk",
                    peXrefsRisk(sections, entryRva, timestamp,
                            dirRva[4], dirSize[4]));
            report.sections.put("Exports",
                    peExports(sections, dirRva[0], dirSize[0]));
            report.sections.put("Resources",
                    peResources(sections, dirRva, dirSize));
            report.sections.put("Overlay + Certificate",
                    peOverlay(sections, dirRva[4], dirSize[4]));
            report.sections.put("Rich Header", peRich(peOff));
            report.sections.put("Strings", stringsText());
            addNotes(report);
            return report;
        }

        private long rvaToOffset(List<PeSection> sections, long rva) {
            if (rva <= 0) return -1;
            for (PeSection s : sections) {
                long span = Math.max(s.virtualSize, s.rawSize);
                if (rva >= s.virtualAddr && rva < s.virtualAddr + span) {
                    long off = s.rawPtr + (rva - s.virtualAddr);
                    return has(off, 1) ? off : -1;
                }
            }
            // RVA inside the headers maps 1:1 to a file offset.
            return has(rva, 1) ? rva : -1;
        }

        private String peImports(List<PeSection> sections, long dirRva,
                                 boolean pe32Plus) {
            peImportMap.clear();
            StringBuilder sb = new StringBuilder();
            long off = rvaToOffset(sections, dirRva);
            if (dirRva == 0 || off < 0) {
                return "(no import table)\n";
            }
            int thunkSize = pe32Plus ? 8 : 4;
            long ordinalFlag = pe32Plus ? Long.MIN_VALUE : 0x80000000L;
            int totalFuncs = 0;
            int dlls = 0;
            for (int i = 0; i < MAX_IMPORT_DLLS; i++) {
                long desc = off + i * 20L;
                if (!has(desc, 20)) {
                    notes.add("Import descriptor table is truncated.");
                    break;
                }
                long oftRva = u32le(desc);
                long nameRva = u32le(desc + 12);
                long ftRva = u32le(desc + 16);
                if (oftRva == 0 && nameRva == 0 && ftRva == 0) break;
                long nameOff = rvaToOffset(sections, nameRva);
                String dllName = nameOff >= 0 ? cstr(nameOff, 260) : null;
                String dllKey = dllName == null || dllName.isEmpty()
                        ? "(unknown DLL)" : dllName;
                sb.append(dllKey).append("\n");
                dlls++;
                List<String> dllFuncs = peImportMap.get(dllKey);
                if (dllFuncs == null) {
                    dllFuncs = new ArrayList<>();
                    peImportMap.put(dllKey, dllFuncs);
                }
                long thunkRva = oftRva != 0 ? oftRva : ftRva;
                long thunkOff = rvaToOffset(sections, thunkRva);
                if (thunkOff < 0) {
                    sb.append("  (thunk table outside the file)\n");
                    continue;
                }
                int funcs = 0;
                for (int t = 0; t < MAX_IMPORT_FUNCS; t++) {
                    long entryOff = thunkOff + t * (long) thunkSize;
                    if (!has(entryOff, thunkSize)) break;
                    long value = pe32Plus ? u64le(entryOff)
                            : u32le(entryOff);
                    if (value == 0) break;
                    if (totalFuncs >= MAX_IMPORT_FUNCS) {
                        sb.append("  ... import list capped at ")
                                .append(MAX_IMPORT_FUNCS).append("\n");
                        notes.add("Import function list capped at "
                                + MAX_IMPORT_FUNCS + ".");
                        return dlls + "+ imported DLL(s), " + totalFuncs
                                + "+ function(s) (capped)\n\n" + sb.toString();
                    }
                    if ((value & ordinalFlag) != 0) {
                        sb.append("  ordinal ")
                                .append(value & 0xFFFF).append("\n");
                        dllFuncs.add("ordinal " + (value & 0xFFFF));
                    } else {
                        long hnOff = rvaToOffset(sections,
                                value & 0x7FFFFFFFL);
                        String fn = hnOff >= 0 ? cstr(hnOff + 2, 512) : null;
                        int hint = hnOff >= 0 ? u16le(hnOff) : 0;
                        sb.append("  ")
                                .append(fn == null || fn.isEmpty()
                                        ? "(unnamed import)" : fn)
                                .append("  (hint ").append(hint)
                                .append(")\n");
                        if (fn != null && !fn.isEmpty()) dllFuncs.add(fn);
                    }
                    funcs++;
                    totalFuncs++;
                }
                if (funcs == 0) sb.append("  (no functions listed)\n");
            }
            if (dlls == 0) return "(import table present but empty)\n";
            return dlls + " imported DLL(s), " + totalFuncs
                    + " function(s)\n\n" + sb.toString();
        }

        /**
         * Suspicious-import categories: {label, pattern...}. A pattern
         * matches as a case-insensitive substring of the normalized
         * function name, unless it starts with '=', which requires an
         * exact match (optionally with a trailing A/W). These are
         * capability hints only - plenty of legitimate programs import
         * the same functions.
         */
        private static final String[][] IMPORT_CATEGORIES = {
                {"Process injection / process access",
                        "VirtualAllocEx", "WriteProcessMemory",
                        "ReadProcessMemory", "CreateRemoteThread",
                        "NtMapViewOfSection", "ZwMapViewOfSection",
                        "NtUnmapViewOfSection", "QueueUserAPC",
                        "NtCreateThreadEx", "RtlCreateUserThread",
                        "SetWindowsHookEx", "VirtualProtectEx",
                        "OpenProcess", "SuspendThread", "ResumeThread"},
                {"Network",
                        "WSAStartup", "WSASocket", "WSAConnect",
                        "InternetOpen", "InternetConnect",
                        "InternetReadFile", "HttpOpenRequest",
                        "HttpSendRequest", "WinHttp", "URLDownloadToFile",
                        "URLDownloadToCacheFile", "FtpOpenFile",
                        "gethostbyname", "getaddrinfo", "DnsQuery",
                        "=socket", "=connect", "=send", "=recv"},
                {"Crypto",
                        "CryptEncrypt", "CryptDecrypt",
                        "CryptAcquireContext", "CryptGenKey",
                        "CryptHashData", "CryptImportKey",
                        "CryptStringToBinary", "BCrypt", "NCrypt",
                        "RtlEncryptMemory"},
                {"Registry / persistence / execution",
                        "RegSetValue", "RegCreateKey", "RegOpenKey",
                        "RegDeleteValue", "SHSetValue", "CreateService",
                        "StartService", "OpenSCManager", "ShellExecute",
                        "WinExec", "CreateProcess",
                        "WritePrivateProfile"},
                {"Anti-debug",
                        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
                        "NtQueryInformationProcess",
                        "ZwQueryInformationProcess", "DebugActiveProcess",
                        "NtSetInformationThread", "OutputDebugString"},
                {"Dynamic loading",
                        "LoadLibrary", "GetProcAddress", "LdrLoadDll",
                        "GetModuleHandle", "FreeLibrary"},
                {"File drop / file IO",
                        "CreateFile", "WriteFile", "ReadFile",
                        "DeleteFile", "MoveFile", "CopyFile",
                        "GetTempPath", "GetTempFileName",
                        "SHGetFolderPath", "CreateDirectory",
                        "SetFileAttributes"},
        };

        /** Strip a leading '_' and any '@...' stdcall decoration. */
        private static String normalizeImportName(String fn) {
            String name = fn == null ? "" : fn.trim();
            if (name.startsWith("_")) name = name.substring(1);
            int at = name.indexOf('@');
            if (at > 0) name = name.substring(0, at);
            return name;
        }

        private static boolean importMatches(String fn, String pattern) {
            String name = normalizeImportName(fn);
            if (pattern.startsWith("=")) {
                String exact = pattern.substring(1);
                return name.equalsIgnoreCase(exact)
                        || name.equalsIgnoreCase(exact + "A")
                        || name.equalsIgnoreCase(exact + "W");
            }
            return name.toLowerCase(Locale.ROOT)
                    .contains(pattern.toLowerCase(Locale.ROOT));
        }

        private String peXrefsRisk(List<PeSection> sections, long entryRva,
                                   long timestamp, long certOff,
                                   long certSize) {
            StringBuilder sb = new StringBuilder();
            sb.append("Capability and structure hints only - a match "
                    + "does not prove the program is malicious, and "
                    + "absence does not prove it is safe.\n");

            // Suspicious import categories (only ones actually matched).
            sb.append("\nSuspicious import categories:\n");
            boolean anyCategory = false;
            for (String[] category : IMPORT_CATEGORIES) {
                List<String> matched = new ArrayList<>();
                for (Map.Entry<String, List<String>> dll
                        : peImportMap.entrySet()) {
                    for (String fn : dll.getValue()) {
                        for (int i = 1; i < category.length; i++) {
                            if (importMatches(fn, category[i])) {
                                matched.add(fn + " (" + dll.getKey() + ")");
                                break;
                            }
                        }
                    }
                }
                if (matched.isEmpty()) continue;
                anyCategory = true;
                sb.append("  ").append(category[0]).append(": ")
                        .append(matched.size()).append(" function(s)\n");
                int listed = Math.min(matched.size(),
                        MAX_CATEGORY_LISTED);
                for (int i = 0; i < listed; i++) {
                    sb.append("    ").append(matched.get(i)).append("\n");
                }
                if (matched.size() > listed) {
                    sb.append("    ... and ")
                            .append(matched.size() - listed)
                            .append(" more\n");
                }
            }
            if (!anyCategory) {
                sb.append("  (none of the tracked categories matched"
                        + (peImportMap.isEmpty()
                                ? " - no imports were parsed" : "")
                        + ")\n");
            }

            // DLL xref summary, busiest DLL first.
            sb.append("\nDLL xref summary (functions per DLL):\n");
            if (peImportMap.isEmpty()) {
                sb.append("  (no imports parsed)\n");
            } else {
                List<Map.Entry<String, List<String>>> dlls =
                        new ArrayList<>(peImportMap.entrySet());
                Collections.sort(dlls,
                        new Comparator<Map.Entry<String, List<String>>>() {
                            @Override
                            public int compare(
                                    Map.Entry<String, List<String>> a,
                                    Map.Entry<String, List<String>> b) {
                                int byCount = Integer.compare(
                                        b.getValue().size(),
                                        a.getValue().size());
                                return byCount != 0 ? byCount
                                        : a.getKey().compareToIgnoreCase(
                                                b.getKey());
                            }
                        });
                int listed = Math.min(dlls.size(), 100);
                for (int i = 0; i < listed; i++) {
                    sb.append("  ").append(dlls.get(i).getKey())
                            .append(": ").append(dlls.get(i).getValue()
                                    .size())
                            .append(" function(s)\n");
                }
                if (dlls.size() > listed) {
                    sb.append("  ... and ").append(dlls.size() - listed)
                            .append(" more DLL(s)\n");
                }
            }

            // Section / structure risk flags.
            sb.append("\nSection + structure risk flags:\n");
            List<String> flags = new ArrayList<>();
            for (PeSection s : sections) {
                String name = s.name.isEmpty() ? "(unnamed)" : s.name;
                boolean writable =
                        (s.characteristics & 0x80000000L) != 0;
                boolean executable =
                        (s.characteristics & 0x20000000L) != 0;
                if (writable && executable) {
                    flags.add(name + " is writable AND executable (W+X)");
                }
                if (s.rawSize > 0 && has(s.rawPtr, 1)) {
                    double ent = entropy(s.rawPtr, s.rawSize);
                    if (ent > 7.2) {
                        flags.add(name + " has high entropy "
                                + String.format(Locale.ROOT, "%.3f", ent)
                                + " / 8.000 (packed or compressed hint)");
                    }
                }
            }
            PeSection entrySection = null;
            if (entryRva != 0) {
                for (PeSection s : sections) {
                    long span = Math.max(s.virtualSize, s.rawSize);
                    if (entryRva >= s.virtualAddr
                            && entryRva < s.virtualAddr + span) {
                        entrySection = s;
                        break;
                    }
                }
            }
            if (entryRva == 0) {
                flags.add("Entry point RVA is 0 (no entry point - "
                        + "typical for a resource-only DLL)");
            } else if (entrySection == null) {
                flags.add("Entry point RVA " + hex(entryRva)
                        + " is not inside any section");
            } else {
                String name = entrySection.name.isEmpty() ? "(unnamed)"
                        : entrySection.name;
                sb.append("  Entry point section: ").append(name)
                        .append(" (RVA ").append(hex(entryRva))
                        .append(")\n");
                if (!".text".equalsIgnoreCase(entrySection.name)) {
                    flags.add("Entry point is in " + name
                            + ", not .text (common with packers/"
                            + "protectors, also seen in some linkers)");
                }
            }
            long sectionsEnd = 0;
            for (PeSection s : sections) {
                if (s.rawSize > 0) {
                    sectionsEnd = Math.max(sectionsEnd,
                            s.rawPtr + s.rawSize);
                }
            }
            boolean certPresent = certOff > 0 && certSize >= 8;
            long overlayEnd = fileSize;
            if (certPresent && certOff >= sectionsEnd
                    && certOff <= fileSize) {
                overlayEnd = certOff;
            }
            long overlaySize = sectionsEnd > 0
                    ? Math.max(0, overlayEnd - sectionsEnd) : 0;
            if (overlaySize > 0) {
                flags.add("Overlay present: " + sizeText(overlaySize)
                        + " appended after the last section at "
                        + hex(sectionsEnd)
                        + " (installers also do this)");
            }
            if (!certPresent) {
                flags.add("Unsigned: no Authenticode certificate table");
            }
            long nowSeconds = System.currentTimeMillis() / 1000L;
            if (timestamp == 0) {
                flags.add("Timestamp is zero (stripped or reproducible "
                        + "build)");
            } else if (timestamp > nowSeconds + 86400L) {
                flags.add("Timestamp is in the future: "
                        + timestampText(timestamp));
            } else if (timestamp < 631152000L) { // before 1990-01-01
                flags.add("Timestamp is very old: "
                        + timestampText(timestamp)
                        + " (likely faked or reproducible-build value)");
            }
            if (flags.isEmpty()) {
                sb.append("  (no risk flags detected)\n");
            } else {
                for (String flag : flags) {
                    sb.append("  - ").append(flag).append("\n");
                }
            }

            // Entry point bytes.
            sb.append("\nEntry point bytes (first 64):\n");
            long entryOff = entryRva == 0 ? -1
                    : rvaToOffset(sections, entryRva);
            if (entryOff < 0) {
                sb.append("  (entry point does not map into the file)\n");
            } else {
                sb.append("  RVA ").append(hex(entryRva))
                        .append(" -> file offset ").append(hex(entryOff))
                        .append("\n");
                int count = (int) Math.min(64,
                        Math.max(0, d.length - entryOff));
                for (int row = 0; row < count; row += 16) {
                    int rowCount = Math.min(16, count - row);
                    sb.append("  ").append(hexPad(entryOff + row, 8))
                            .append("  ");
                    for (int i = 0; i < 16; i++) {
                        if (i < rowCount) {
                            sb.append(String.format(Locale.ROOT, "%02X ",
                                    u8(entryOff + row + i)));
                        } else {
                            sb.append("   ");
                        }
                    }
                    sb.append(" |");
                    for (int i = 0; i < rowCount; i++) {
                        int c = u8(entryOff + row + i);
                        sb.append(c >= 32 && c < 127 ? (char) c : '.');
                    }
                    sb.append("|\n");
                }
                if (count < 64) {
                    sb.append("  (only ").append(count)
                            .append(" byte(s) available before end of "
                                    + "the parsed data)\n");
                }
            }

            // Heuristic call/jump scan (NOT disassembly).
            sb.append("\nCall/jump target scan (heuristic, not "
                    + "disassembly):\n");
            sb.append("  Raw byte scan of executable sections for "
                    + "E8 (CALL rel32) / E9 (JMP rel32). Bytes inside "
                    + "instructions, immediates or data can match by "
                    + "chance, so false positives are expected; "
                    + "indirect calls/jumps are not seen at all.\n");
            Map<Long, Integer> targets = new HashMap<>();
            long scanned = 0;
            long callHits = 0;
            long jumpHits = 0;
            boolean scanCapped = false;
            boolean targetsCapped = false;
            for (PeSection s : sections) {
                if ((s.characteristics & 0x20000000L) == 0) continue;
                if (s.rawSize <= 0 || !has(s.rawPtr, 1)) continue;
                long available = Math.min(s.rawSize, d.length - s.rawPtr);
                long budget = MAX_XREF_SCAN_BYTES - scanned;
                if (budget <= 0) {
                    scanCapped = true;
                    break;
                }
                long use = Math.min(available, budget);
                if (use < available) scanCapped = true;
                long start = s.rawPtr;
                long end = start + use;
                for (long pos = start; pos + 5 <= end; pos++) {
                    int op = d[(int) pos] & 0xFF;
                    if (op != 0xE8 && op != 0xE9) continue;
                    int rel = (int) u32le(pos + 1);
                    long instrRva = s.virtualAddr + (pos - start);
                    long target = instrRva + 5 + rel;
                    if (!rvaInSections(sections, target)) continue;
                    if (op == 0xE8) callHits++;
                    else jumpHits++;
                    Integer seen = targets.get(target);
                    if (seen != null) {
                        targets.put(target, seen + 1);
                    } else if (targets.size() < MAX_XREF_TARGETS) {
                        targets.put(target, 1);
                    } else {
                        targetsCapped = true;
                    }
                }
                scanned += use;
            }
            sb.append("  Scanned: ").append(sizeText(scanned))
                    .append(" of executable section data")
                    .append(scanCapped ? " (capped at "
                            + sizeText(MAX_XREF_SCAN_BYTES) + ")" : "")
                    .append("\n");
            sb.append("  In-image targets: ").append(callHits)
                    .append(" CALL (E8), ").append(jumpHits)
                    .append(" JMP (E9), ").append(targets.size())
                    .append(" distinct target RVA(s)")
                    .append(targetsCapped ? " (distinct list capped at "
                            + MAX_XREF_TARGETS + ")" : "")
                    .append("\n");
            if (targets.isEmpty()) {
                sb.append("  (no in-image E8/E9 targets found)\n");
            } else {
                List<Map.Entry<Long, Integer>> sorted =
                        new ArrayList<>(targets.entrySet());
                Collections.sort(sorted,
                        new Comparator<Map.Entry<Long, Integer>>() {
                            @Override
                            public int compare(
                                    Map.Entry<Long, Integer> a,
                                    Map.Entry<Long, Integer> b) {
                                int byCount = Integer.compare(
                                        b.getValue(), a.getValue());
                                return byCount != 0 ? byCount
                                        : Long.compare(a.getKey(),
                                                b.getKey());
                            }
                        });
                sb.append("  Top ").append(Math.min(20, sorted.size()))
                        .append(" target RVA(s) by frequency:\n");
                int listed = Math.min(20, sorted.size());
                for (int i = 0; i < listed; i++) {
                    long target = sorted.get(i).getKey();
                    sb.append("    ").append(hexPad(target, 8))
                            .append("  x").append(sorted.get(i).getValue());
                    String owner = sectionNameForRva(sections, target);
                    if (owner != null) {
                        sb.append("  (").append(owner).append(")");
                    }
                    sb.append("\n");
                }
            }
            return sb.toString();
        }

        private boolean rvaInSections(List<PeSection> sections, long rva) {
            return sectionNameForRva(sections, rva) != null;
        }

        private String sectionNameForRva(List<PeSection> sections,
                                         long rva) {
            if (rva < 0) return null;
            for (PeSection s : sections) {
                long span = Math.max(s.virtualSize, s.rawSize);
                if (rva >= s.virtualAddr && rva < s.virtualAddr + span) {
                    return s.name.isEmpty() ? "(unnamed)" : s.name;
                }
            }
            return null;
        }

        private String peExports(List<PeSection> sections, long dirRva,
                                 long dirSize) {
            long off = rvaToOffset(sections, dirRva);
            if (dirRva == 0 || off < 0 || !has(off, 40)) {
                return "(no export table)\n";
            }
            long nameRva = u32le(off + 12);
            long base = u32le(off + 16);
            long numFuncs = Math.min(u32le(off + 20), MAX_EXPORT_FUNCS);
            long numNames = Math.min(u32le(off + 24), MAX_EXPORT_FUNCS);
            long addrFuncs = u32le(off + 28);
            long addrNames = u32le(off + 32);
            long addrOrdinals = u32le(off + 36);
            StringBuilder sb = new StringBuilder();
            long dllNameOff = rvaToOffset(sections, nameRva);
            String dllName = dllNameOff >= 0 ? cstr(dllNameOff, 260) : null;
            sb.append("DLL name: ")
                    .append(dllName == null ? "(unknown)" : dllName)
                    .append("\n");
            sb.append("Ordinal base: ").append(base).append("\n");
            sb.append("Functions: ").append(u32le(off + 20))
                    .append(", named: ").append(u32le(off + 24)).append("\n\n");

            Map<Long, String> nameByIndex = new HashMap<>();
            long namesOff = rvaToOffset(sections, addrNames);
            long ordsOff = rvaToOffset(sections, addrOrdinals);
            for (long i = 0; i < numNames; i++) {
                if (namesOff < 0 || ordsOff < 0) break;
                long fnNameRva = u32le(namesOff + i * 4);
                int index = u16le(ordsOff + i * 2);
                long fnNameOff = rvaToOffset(sections, fnNameRva);
                String fn = fnNameOff >= 0 ? cstr(fnNameOff, 512) : null;
                if (fn != null) nameByIndex.put((long) index, fn);
            }
            long funcsOff = rvaToOffset(sections, addrFuncs);
            if (funcsOff < 0) {
                sb.append("(function address table outside the file)\n");
                return sb.toString();
            }
            for (long i = 0; i < numFuncs; i++) {
                long funcRva = u32le(funcsOff + i * 4);
                String fn = nameByIndex.get(i);
                sb.append("  ordinal ").append(base + i).append("  ")
                        .append(fn == null ? "(no name)" : fn)
                        .append("  RVA ").append(hex(funcRva));
                // Forwarded export: RVA points back into the export dir.
                if (funcRva >= dirRva && funcRva < dirRva + dirSize) {
                    long fwdOff = rvaToOffset(sections, funcRva);
                    String fwd = fwdOff >= 0 ? cstr(fwdOff, 512) : null;
                    if (fwd != null) sb.append("  -> forwarded to ")
                            .append(fwd);
                }
                sb.append("\n");
            }
            if (u32le(off + 20) > MAX_EXPORT_FUNCS) {
                sb.append("... export list capped at ")
                        .append(MAX_EXPORT_FUNCS).append("\n");
            }
            return sb.toString();
        }

        private String peResources(List<PeSection> sections,
                                   long[] dirRva, long[] dirSize) {
            StringBuilder sb = new StringBuilder();
            sb.append("Data directories:\n");
            boolean any = false;
            for (int i = 0; i < 16; i++) {
                if (dirRva[i] == 0 && dirSize[i] == 0) continue;
                any = true;
                sb.append("  ").append(DIRECTORY_NAMES[i]).append(": ");
                if (i == 4) {
                    sb.append("file offset ").append(hex(dirRva[i]));
                } else {
                    sb.append("RVA ").append(hex(dirRva[i]));
                }
                sb.append(", size ").append(sizeText(dirSize[i]))
                        .append("\n");
            }
            if (!any) sb.append("  (all empty)\n");

            sb.append("\nResource tree:\n");
            long resOff = rvaToOffset(sections, dirRva[2]);
            if (dirRva[2] == 0 || resOff < 0 || !has(resOff, 16)) {
                sb.append("(no resource table)\n");
                return sb.toString();
            }
            int named = u16le(resOff + 12);
            int ids = u16le(resOff + 14);
            int total = Math.min(named + ids, 512);
            sb.append("Top-level types: ").append(named + ids)
                    .append(" (").append(named).append(" named, ")
                    .append(ids).append(" by ID)\n");
            Set<Long> visited = new HashSet<>();
            visited.add(resOff);
            for (int i = 0; i < total; i++) {
                long entry = resOff + 16 + i * 8L;
                if (!has(entry, 8)) break;
                long nameField = u32le(entry);
                long dataField = u32le(entry + 4);
                String typeName;
                if ((nameField & 0x80000000L) != 0) {
                    typeName = resourceString(resOff,
                            nameField & 0x7FFFFFFFL);
                } else {
                    typeName = resourceTypeName((int) nameField);
                }
                sb.append("  ").append(typeName);
                if ((dataField & 0x80000000L) != 0) {
                    long subOff = resOff + (dataField & 0x7FFFFFFFL);
                    int[] counts = countResourceLeaves(resOff, subOff,
                            visited, 1);
                    sb.append(": ").append(counts[0])
                            .append(" entr").append(counts[0] == 1 ? "y" : "ies")
                            .append(", ").append(sizeText(counts[1]))
                            .append(" of data");
                    if (counts[2] > 0) sb.append(" (partial - capped)");
                }
                sb.append("\n");
            }
            return sb.toString();
        }

        /** Returns {leafCount, totalDataBytes, cappedFlag}. */
        private int[] countResourceLeaves(long resBase, long dirOff,
                                          Set<Long> visited, int depth) {
            int[] result = new int[3];
            if (depth > 4 || !has(dirOff, 16) || visited.contains(dirOff)
                    || visited.size() > 4096) {
                result[2] = 1;
                return result;
            }
            visited.add(dirOff);
            int entries = Math.min(u16le(dirOff + 12) + u16le(dirOff + 14),
                    1024);
            for (int i = 0; i < entries; i++) {
                long entry = dirOff + 16 + i * 8L;
                if (!has(entry, 8)) {
                    result[2] = 1;
                    break;
                }
                long dataField = u32le(entry + 4);
                if ((dataField & 0x80000000L) != 0) {
                    int[] sub = countResourceLeaves(resBase,
                            resBase + (dataField & 0x7FFFFFFFL),
                            visited, depth + 1);
                    result[0] += sub[0];
                    result[1] += sub[1];
                    result[2] |= sub[2];
                } else {
                    long dataEntry = resBase + dataField;
                    result[0]++;
                    if (has(dataEntry, 16)) {
                        long add = Math.min(u32le(dataEntry + 4),
                                (long) Integer.MAX_VALUE - result[1]);
                        if (add > 0) result[1] += (int) add;
                    }
                }
                if (result[0] > 100000) {
                    result[2] = 1;
                    break;
                }
            }
            return result;
        }

        private String resourceString(long resBase, long relOff) {
            long off = resBase + relOff;
            if (!has(off, 2)) return "(named type)";
            int len = Math.min(u16le(off), 128);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < len; i++) {
                int c = u16le(off + 2 + i * 2L);
                sb.append(c >= 32 && c < 127 ? (char) c : '.');
            }
            return sb.length() == 0 ? "(named type)" : sb.toString();
        }

        private String resourceTypeName(int id) {
            switch (id) {
                case 1: return "RT_CURSOR (1)";
                case 2: return "RT_BITMAP (2)";
                case 3: return "RT_ICON (3)";
                case 4: return "RT_MENU (4)";
                case 5: return "RT_DIALOG (5)";
                case 6: return "RT_STRING (6)";
                case 7: return "RT_FONTDIR (7)";
                case 8: return "RT_FONT (8)";
                case 9: return "RT_ACCELERATOR (9)";
                case 10: return "RT_RCDATA (10)";
                case 11: return "RT_MESSAGETABLE (11)";
                case 12: return "RT_GROUP_CURSOR (12)";
                case 14: return "RT_GROUP_ICON (14)";
                case 16: return "RT_VERSION (16)";
                case 17: return "RT_DLGINCLUDE (17)";
                case 19: return "RT_PLUGPLAY (19)";
                case 20: return "RT_VXD (20)";
                case 21: return "RT_ANICURSOR (21)";
                case 22: return "RT_ANIICON (22)";
                case 23: return "RT_HTML (23)";
                case 24: return "RT_MANIFEST (24)";
                default: return "Type " + id;
            }
        }

        private String peOverlay(List<PeSection> sections,
                                 long certOff, long certSize) {
            StringBuilder sb = new StringBuilder();
            long sectionsEnd = 0;
            for (PeSection s : sections) {
                if (s.rawSize > 0) {
                    sectionsEnd = Math.max(sectionsEnd, s.rawPtr + s.rawSize);
                }
            }
            sb.append("End of last section raw data: ")
                    .append(hex(sectionsEnd)).append("\n");
            sb.append("File size: ").append(sizeText(fileSize)).append("\n\n");

            boolean certPresent = certOff > 0 && certSize >= 8;
            long overlayEnd = fileSize;
            if (certPresent && certOff >= sectionsEnd
                    && certOff <= fileSize) {
                overlayEnd = certOff;
            }
            long overlaySize = Math.max(0, overlayEnd - sectionsEnd);
            sb.append("Overlay (data appended after the last section):\n");
            if (overlaySize > 0 && sectionsEnd > 0) {
                sb.append("  Offset: ").append(hex(sectionsEnd)).append("\n");
                sb.append("  Size: ").append(sizeText(overlaySize))
                        .append("\n");
                sb.append("  Entropy: ").append(String.format(Locale.ROOT,
                        "%.3f", entropy(sectionsEnd, overlaySize)))
                        .append(" / 8.000\n");
                sb.append("  First bytes: ");
                for (int i = 0; i < 16 && has(sectionsEnd + i, 1); i++) {
                    sb.append(String.format(Locale.ROOT, "%02X ",
                            u8(sectionsEnd + i)));
                }
                sb.append("\n");
                sb.append("  Installers and self-extracting archives "
                        + "often keep their payload in the overlay.\n");
            } else {
                sb.append("  None\n");
            }

            sb.append("\nCertificate table (Authenticode signature):\n");
            if (certPresent) {
                sb.append("  Present: yes\n");
                sb.append("  File offset: ").append(hex(certOff))
                        .append("\n");
                sb.append("  Size: ").append(sizeText(certSize))
                        .append("\n");
                if (has(certOff, 8)) {
                    sb.append("  Certificate length field: ")
                            .append(u32le(certOff)).append("\n");
                    sb.append("  Revision: ")
                            .append(hexPad(u16le(certOff + 4), 4))
                            .append("\n");
                    sb.append("  Certificate type: ")
                            .append(u16le(certOff + 6))
                            .append(u16le(certOff + 6) == 2
                                    ? " (WIN_CERT_TYPE_PKCS_SIGNED_DATA)"
                                    : "")
                            .append("\n");
                } else {
                    sb.append("  (certificate points outside the parsed "
                            + "bytes)\n");
                }
                sb.append("  Presence only - the signature itself is not "
                        + "verified here.\n");
            } else {
                sb.append("  Present: no (unsigned, or signature stripped)\n");
            }
            return sb.toString();
        }

        private String peRich(long peOff) {
            long scanEnd = Math.min(peOff, d.length);
            long richOff = -1;
            for (long i = 0x40; i + 8 <= scanEnd; i++) {
                if (d[(int) i] == 'R' && d[(int) i + 1] == 'i'
                        && d[(int) i + 2] == 'c' && d[(int) i + 3] == 'h') {
                    richOff = i;
                    break;
                }
            }
            if (richOff < 0) {
                return "(no Rich header - not built with the Microsoft "
                        + "linker, or the header was stripped)\n";
            }
            long key = u32le(richOff + 4);
            StringBuilder sb = new StringBuilder();
            sb.append("Rich signature at ").append(hex(richOff))
                    .append(", XOR key ").append(hexPad(key, 8)).append("\n");
            // Find the XORed "DanS" marker before Rich.
            long dansOff = -1;
            for (long i = richOff - 4; i >= 0x40; i -= 4) {
                if ((u32le(i) ^ key) == 0x536E6144L) { // "DanS" LE
                    dansOff = i;
                    break;
                }
            }
            if (dansOff < 0) {
                sb.append("(DanS start marker not found; entries cannot "
                        + "be decoded reliably)\n");
                return sb.toString();
            }
            sb.append("DanS marker at ").append(hex(dansOff)).append("\n\n");
            sb.append("Build tools recorded by the linker "
                    + "(product ID / build / use count):\n");
            int entries = 0;
            for (long i = dansOff + 16; i + 8 <= richOff && entries < 256;
                 i += 8) {
                long compId = u32le(i) ^ key;
                long count = u32le(i + 4) ^ key;
                if (compId == 0 && count == 0) continue;
                sb.append("  product ").append((compId >> 16) & 0xFFFF)
                        .append(", build ").append(compId & 0xFFFF)
                        .append(", used ").append(count).append("x\n");
                entries++;
            }
            if (entries == 0) sb.append("  (no entries decoded)\n");
            return sb.toString();
        }

        private String timestampText(long timestamp) {
            if (timestamp == 0) return "not set (0)";
            try {
                SimpleDateFormat fmt = new SimpleDateFormat(
                        "yyyy-MM-dd HH:mm:ss 'UTC'", Locale.ROOT);
                fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
                return fmt.format(new Date(timestamp * 1000L));
            } catch (Exception e) {
                return String.valueOf(timestamp);
            }
        }

        private String machineName(int machine) {
            switch (machine) {
                case 0x014C: return "Intel 386 (x86)";
                case 0x8664: return "AMD64 (x64)";
                case 0xAA64: return "ARM64";
                case 0x01C0: return "ARM";
                case 0x01C4: return "ARMv7 (Thumb-2)";
                case 0x0200: return "Intel Itanium (IA-64)";
                case 0x0166: return "MIPS";
                case 0x01A2: return "Hitachi SH3";
                case 0x01A6: return "Hitachi SH4";
                case 0x01F0: return "PowerPC";
                case 0x6232: return "LoongArch 32";
                case 0x6264: return "LoongArch 64";
                case 0x5032: return "RISC-V 32";
                case 0x5064: return "RISC-V 64";
                case 0x0: return "unknown / any";
                default: return "unknown machine";
            }
        }

        private String subsystemName(int subsystem) {
            switch (subsystem) {
                case 1: return "Native (driver)";
                case 2: return "Windows GUI";
                case 3: return "Windows console";
                case 5: return "OS/2 console";
                case 7: return "POSIX console";
                case 9: return "Windows CE GUI";
                case 10: return "EFI application";
                case 11: return "EFI boot service driver";
                case 12: return "EFI runtime driver";
                case 13: return "EFI ROM";
                case 14: return "Xbox";
                case 16: return "Windows boot application";
                default: return "unknown";
            }
        }

        private String coffFlags(int c) {
            List<String> flags = new ArrayList<>();
            if ((c & 0x0001) != 0) flags.add("RELOCS_STRIPPED");
            if ((c & 0x0002) != 0) flags.add("EXECUTABLE_IMAGE");
            if ((c & 0x0004) != 0) flags.add("LINE_NUMS_STRIPPED");
            if ((c & 0x0008) != 0) flags.add("LOCAL_SYMS_STRIPPED");
            if ((c & 0x0010) != 0) flags.add("AGGRESSIVE_WS_TRIM");
            if ((c & 0x0020) != 0) flags.add("LARGE_ADDRESS_AWARE");
            if ((c & 0x0080) != 0) flags.add("BYTES_REVERSED_LO");
            if ((c & 0x0100) != 0) flags.add("32BIT_MACHINE");
            if ((c & 0x0200) != 0) flags.add("DEBUG_STRIPPED");
            if ((c & 0x0400) != 0) flags.add("REMOVABLE_RUN_FROM_SWAP");
            if ((c & 0x0800) != 0) flags.add("NET_RUN_FROM_SWAP");
            if ((c & 0x1000) != 0) flags.add("SYSTEM");
            if ((c & 0x2000) != 0) flags.add("DLL");
            if ((c & 0x4000) != 0) flags.add("UP_SYSTEM_ONLY");
            if ((c & 0x8000) != 0) flags.add("BYTES_REVERSED_HI");
            return flags.isEmpty() ? "(none)" : join(flags);
        }

        private String dllCharFlags(int c) {
            List<String> flags = new ArrayList<>();
            if ((c & 0x0020) != 0) flags.add("HIGH_ENTROPY_VA");
            if ((c & 0x0040) != 0) flags.add("DYNAMIC_BASE (ASLR)");
            if ((c & 0x0080) != 0) flags.add("FORCE_INTEGRITY");
            if ((c & 0x0100) != 0) flags.add("NX_COMPAT (DEP)");
            if ((c & 0x0200) != 0) flags.add("NO_ISOLATION");
            if ((c & 0x0400) != 0) flags.add("NO_SEH");
            if ((c & 0x0800) != 0) flags.add("NO_BIND");
            if ((c & 0x1000) != 0) flags.add("APPCONTAINER");
            if ((c & 0x2000) != 0) flags.add("WDM_DRIVER");
            if ((c & 0x4000) != 0) flags.add("GUARD_CF (CFG)");
            if ((c & 0x8000) != 0) flags.add("TERMINAL_SERVER_AWARE");
            return flags.isEmpty() ? "(none)" : join(flags);
        }

        private String sectionFlags(long c) {
            List<String> flags = new ArrayList<>();
            if ((c & 0x00000020L) != 0) flags.add("CODE");
            if ((c & 0x00000040L) != 0) flags.add("INITIALIZED_DATA");
            if ((c & 0x00000080L) != 0) flags.add("UNINITIALIZED_DATA");
            if ((c & 0x02000000L) != 0) flags.add("DISCARDABLE");
            if ((c & 0x04000000L) != 0) flags.add("NOT_CACHED");
            if ((c & 0x08000000L) != 0) flags.add("NOT_PAGED");
            if ((c & 0x10000000L) != 0) flags.add("SHARED");
            if ((c & 0x20000000L) != 0) flags.add("EXECUTE");
            if ((c & 0x40000000L) != 0) flags.add("READ");
            if ((c & 0x80000000L) != 0) flags.add("WRITE");
            return flags.isEmpty() ? "(none)" : join(flags);
        }

        private String join(List<String> parts) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < parts.size(); i++) {
                if (i > 0) sb.append(" | ");
                sb.append(parts.get(i));
            }
            return sb.toString();
        }

        // ===================================================================
        // ELF / .so
        // ===================================================================

        private static final class ElfSection {
            String name = "";
            long nameOff;
            long type;
            long flags;
            long addr;
            long offset;
            long size;
            long link;
            long info;
            long align;
            long entSize;
        }

        private static final class ElfSegment {
            long type;
            long flags;
            long offset;
            long vaddr;
            long filesz;
            long memsz;
            long align;
        }

        Report parseElf() {
            Report report = new Report(file.getName() + " - ELF analysis");
            StringBuilder ov = new StringBuilder();
            ov.append("File: ").append(file.getName()).append("\n");
            ov.append("Path: ").append(file.getAbsolutePath()).append("\n");
            ov.append("Size: ").append(sizeText(fileSize)).append("\n");
            ov.append("Format: ELF\n");

            int elfClass = u8(4);
            int encoding = u8(5);
            boolean is64 = elfClass == 2;
            boolean le = encoding != 2;
            if (elfClass != 1 && elfClass != 2) {
                notes.add("Unknown ELF class byte " + elfClass
                        + "; assuming 64-bit layout.");
                is64 = true;
            }
            if (encoding != 1 && encoding != 2) {
                notes.add("Unknown ELF data encoding byte " + encoding
                        + "; assuming little-endian.");
                le = true;
            }
            ov.append("Class: ").append(is64 ? "ELF64 (64-bit)"
                    : "ELF32 (32-bit)").append("\n");
            ov.append("Endianness: ").append(le ? "little-endian"
                    : "big-endian").append("\n");
            ov.append("ELF version: ").append(u8(6)).append("\n");
            ov.append("OS ABI: ").append(u8(7)).append(" - ")
                    .append(osAbiName(u8(7))).append("\n");
            ov.append("ABI version: ").append(u8(8)).append("\n");

            int type = u16(16, le);
            int machine = u16(18, le);
            long version = u32(20, le);
            long entry;
            long phoff;
            long shoff;
            long flags;
            int ehsize;
            int phentsize;
            int phnumRaw;
            int shentsize;
            int shnumRaw;
            int shstrndxRaw;
            if (is64) {
                entry = u64(24, le);
                phoff = u64(32, le);
                shoff = u64(40, le);
                flags = u32(48, le);
                ehsize = u16(52, le);
                phentsize = u16(54, le);
                phnumRaw = u16(56, le);
                shentsize = u16(58, le);
                shnumRaw = u16(60, le);
                shstrndxRaw = u16(62, le);
            } else {
                entry = u32(24, le);
                phoff = u32(28, le);
                shoff = u32(32, le);
                flags = u32(36, le);
                ehsize = u16(40, le);
                phentsize = u16(42, le);
                phnumRaw = u16(44, le);
                shentsize = u16(46, le);
                shnumRaw = u16(48, le);
                shstrndxRaw = u16(50, le);
            }
            ov.append("Type: ").append(type).append(" - ")
                    .append(elfTypeName(type)).append("\n");
            ov.append("Machine: ").append(machine).append(" - ")
                    .append(elfMachineName(machine)).append("\n");
            ov.append("Version: ").append(version).append("\n");
            ov.append("Entry point: ").append(hex(entry))
                    .append(entry == 0 ? " (none - shared library)" : "")
                    .append("\n");
            ov.append("Program header offset: ").append(hex(phoff))
                    .append("\n");
            ov.append("Section header offset: ").append(hex(shoff))
                    .append("\n");
            ov.append("Flags: ").append(hex(flags)).append("\n");
            ov.append("ELF header size: ").append(ehsize).append(" bytes\n");

            // Extended numbering lives in section header 0.
            long shnum = shnumRaw;
            long phnum = phnumRaw;
            long shstrndx = shstrndxRaw;
            int expectedShentsize = is64 ? 64 : 40;
            if (shoff > 0 && shentsize >= expectedShentsize
                    && has(shoff, expectedShentsize)) {
                ElfSection zero = readElfSection(shoff, is64, le);
                if (shnumRaw == 0) shnum = zero.size;
                if (phnumRaw == 0xFFFF) phnum = zero.info;
                if (shstrndxRaw == 0xFFFF) shstrndx = zero.link;
            }
            ov.append("Program headers: ").append(phnum)
                    .append(" (").append(phentsize).append(" bytes each)\n");
            ov.append("Section headers: ").append(shnum)
                    .append(" (").append(shentsize).append(" bytes each)\n");
            ov.append("Section name string table index: ")
                    .append(shstrndx).append("\n");
            ov.append(honestNote());
            report.sections.put("Overview", ov.toString());

            // Program headers.
            List<ElfSegment> segments = new ArrayList<>();
            StringBuilder phText = new StringBuilder();
            int phToRead = (int) Math.min(phnum, MAX_ELF_SEGMENTS);
            if (phnum > MAX_ELF_SEGMENTS) {
                notes.add("Program header count " + phnum
                        + " capped at " + MAX_ELF_SEGMENTS + ".");
            }
            int expectedPhentsize = is64 ? 56 : 32;
            if (phoff == 0 || phToRead == 0) {
                phText.append("(no program headers)\n");
            } else if (phentsize < expectedPhentsize) {
                phText.append("(program header entry size ").append(phentsize)
                        .append(" is too small to parse)\n");
                notes.add("ELF program header entry size is invalid.");
            } else {
                for (int i = 0; i < phToRead; i++) {
                    long off = phoff + i * (long) phentsize;
                    if (!has(off, expectedPhentsize)) {
                        phText.append("(program header table truncated)\n");
                        notes.add("Program header table is truncated.");
                        break;
                    }
                    ElfSegment seg = new ElfSegment();
                    if (is64) {
                        seg.type = u32(off, le);
                        seg.flags = u32(off + 4, le);
                        seg.offset = u64(off + 8, le);
                        seg.vaddr = u64(off + 16, le);
                        seg.filesz = u64(off + 32, le);
                        seg.memsz = u64(off + 40, le);
                        seg.align = u64(off + 48, le);
                    } else {
                        seg.type = u32(off, le);
                        seg.offset = u32(off + 4, le);
                        seg.vaddr = u32(off + 8, le);
                        seg.filesz = u32(off + 16, le);
                        seg.memsz = u32(off + 20, le);
                        seg.flags = u32(off + 24, le);
                        seg.align = u32(off + 28, le);
                    }
                    segments.add(seg);
                    phText.append(segmentTypeName(seg.type))
                            .append("  ").append(segmentFlags(seg.flags))
                            .append("\n");
                    phText.append("  Offset: ").append(hex(seg.offset))
                            .append("  Virtual address: ")
                            .append(hex(seg.vaddr)).append("\n");
                    phText.append("  File size: ")
                            .append(sizeText(seg.filesz))
                            .append("  Memory size: ")
                            .append(sizeText(seg.memsz))
                            .append("  Align: ").append(hex(seg.align))
                            .append("\n");
                }
            }
            report.sections.put("Program Headers", phText.toString());

            // Sections.
            List<ElfSection> sections = new ArrayList<>();
            int shToRead = (int) Math.min(shnum, MAX_ELF_SECTIONS);
            if (shnum > MAX_ELF_SECTIONS) {
                notes.add("Section header count " + shnum
                        + " capped at " + MAX_ELF_SECTIONS + ".");
            }
            if (shoff > 0 && shentsize >= expectedShentsize) {
                for (int i = 0; i < shToRead; i++) {
                    long off = shoff + i * (long) shentsize;
                    if (!has(off, expectedShentsize)) {
                        notes.add("Section header table is truncated at "
                                + "section " + i + ".");
                        break;
                    }
                    sections.add(readElfSection(off, is64, le));
                }
            } else if (shnum > 0) {
                notes.add("Section headers declared but the table offset "
                        + "or entry size is invalid (stripped binary?).");
            }
            // Resolve names through .shstrtab.
            if (shstrndx > 0 && shstrndx < sections.size()) {
                ElfSection strtab = sections.get((int) shstrndx);
                for (ElfSection s : sections) {
                    if (s.nameOff > 0 && s.nameOff < strtab.size) {
                        String name = cstr(strtab.offset + s.nameOff, 256);
                        s.name = name == null ? "" : name;
                    }
                }
            }
            StringBuilder shText = new StringBuilder();
            if (sections.isEmpty()) {
                shText.append("(no section headers - stripped binary)\n");
            }
            for (int i = 0; i < sections.size(); i++) {
                ElfSection s = sections.get(i);
                shText.append("[").append(i).append("] ")
                        .append(s.name.isEmpty() ? "(unnamed)" : s.name)
                        .append("  ").append(sectionTypeName(s.type))
                        .append("  ").append(elfSectionFlags(s.flags))
                        .append("\n");
                shText.append("  Address: ").append(hex(s.addr))
                        .append("  Offset: ").append(hex(s.offset))
                        .append("  Size: ").append(sizeText(s.size))
                        .append("\n");
                if (s.type != 8 && s.size > 0) { // not SHT_NOBITS
                    shText.append("  Entropy: ").append(String.format(
                            Locale.ROOT, "%.3f",
                            entropy(s.offset, s.size))).append(" / 8.000\n");
                }
                if (s.entSize > 0 || s.link > 0 || s.info > 0) {
                    shText.append("  Link: ").append(s.link)
                            .append("  Info: ").append(s.info)
                            .append("  Entry size: ").append(s.entSize)
                            .append("  Align: ").append(s.align).append("\n");
                }
            }
            report.sections.put("Sections", shText.toString());

            // Dynamic entries: needed libraries + string/symbol tables.
            ElfSection dynstr = findSection(sections, ".dynstr");
            ElfSection dynsym = findSection(sections, ".dynsym");
            ElfSection dynamic = findSection(sections, ".dynamic");
            long dynamicOff = -1;
            long dynamicSize = 0;
            if (dynamic != null) {
                dynamicOff = dynamic.offset;
                dynamicSize = dynamic.size;
            } else {
                for (ElfSegment seg : segments) {
                    if (seg.type == 2) { // PT_DYNAMIC
                        dynamicOff = seg.offset;
                        dynamicSize = seg.filesz;
                        break;
                    }
                }
            }
            List<Long> neededOffsets = new ArrayList<>();
            long sonameOffset = -1;
            long rpathOffset = -1;
            long runpathOffset = -1;
            long dtStrtab = 0;
            long dtSymtab = 0;
            long dtStrsz = 0;
            boolean hasTextRel = false;
            StringBuilder dynText = new StringBuilder();
            if (dynamicOff >= 0 && has(dynamicOff, 1)) {
                int entSize = is64 ? 16 : 8;
                long count = Math.min(dynamicSize / entSize, 1024);
                for (long i = 0; i < count; i++) {
                    long off = dynamicOff + i * (long) entSize;
                    if (!has(off, entSize)) break;
                    long tag = is64 ? u64(off, le) : u32(off, le);
                    long value = is64 ? u64(off + 8, le) : u32(off + 4, le);
                    if (!is64 && tag >= 0x80000000L) tag -= 0x100000000L;
                    if (tag == 0) break; // DT_NULL
                    if (tag == 1) neededOffsets.add(value); // DT_NEEDED
                    else if (tag == 14) sonameOffset = value;
                    else if (tag == 15) rpathOffset = value;
                    else if (tag == 29) runpathOffset = value;
                    else if (tag == 5) dtStrtab = value;
                    else if (tag == 6) dtSymtab = value;
                    else if (tag == 10) dtStrsz = value;
                    else if (tag == 22) hasTextRel = true; // DT_TEXTREL
                    dynText.append("  ").append(dynamicTagName(tag))
                            .append(" = ").append(hex(value)).append("\n");
                }
            }
            // String table base for DT_* string offsets.
            long dynstrOff = -1;
            long dynstrSize = 0;
            if (dynstr != null) {
                dynstrOff = dynstr.offset;
                dynstrSize = dynstr.size;
            } else if (dtStrtab != 0) {
                dynstrOff = vaddrToOffset(segments, dtStrtab);
                dynstrSize = dtStrsz;
            }

            StringBuilder neededText = new StringBuilder();
            if (sonameOffset >= 0) {
                neededText.append("SONAME: ")
                        .append(dynamicString(dynstrOff, dynstrSize,
                                sonameOffset)).append("\n");
            }
            if (rpathOffset >= 0) {
                neededText.append("RPATH: ")
                        .append(dynamicString(dynstrOff, dynstrSize,
                                rpathOffset)).append("\n");
            }
            if (runpathOffset >= 0) {
                neededText.append("RUNPATH: ")
                        .append(dynamicString(dynstrOff, dynstrSize,
                                runpathOffset)).append("\n");
            }
            if (neededOffsets.isEmpty()) {
                neededText.append("(no DT_NEEDED libraries - statically "
                        + "linked, or no dynamic section)\n");
            } else {
                neededText.append(neededOffsets.size())
                        .append(" needed librar")
                        .append(neededOffsets.size() == 1 ? "y" : "ies")
                        .append(":\n");
                for (Long off : neededOffsets) {
                    neededText.append("  ").append(dynamicString(dynstrOff,
                            dynstrSize, off)).append("\n");
                }
            }
            if (dynText.length() > 0) {
                neededText.append("\nAll dynamic entries:\n")
                        .append(dynText);
            }
            report.sections.put("Needed Libraries", neededText.toString());

            report.sections.put("Dynamic Symbols",
                    elfSymbols(sections, dynsym, dynstr, segments,
                            dtSymtab, dynstrOff, dynstrSize, is64, le));
            report.sections.put("Xrefs + Risk",
                    elfXrefsRisk(segments, sections, hasTextRel));
            report.sections.put("Strings", stringsText());
            addNotes(report);
            return report;
        }

        private String elfXrefsRisk(List<ElfSegment> segments,
                                    List<ElfSection> sections,
                                    boolean hasTextRel) {
            StringBuilder sb = new StringBuilder();
            sb.append("Structure hints only - a flag does not prove "
                    + "the file is malicious, and absence does not "
                    + "prove it is safe.\n\n");
            sb.append("Risk flags:\n");
            List<String> flags = new ArrayList<>();
            for (ElfSegment seg : segments) {
                boolean writable = (seg.flags & 2) != 0;   // PF_W
                boolean executable = (seg.flags & 1) != 0; // PF_X
                if (seg.type == 1 && writable && executable) {
                    flags.add("PT_LOAD segment at offset "
                            + hex(seg.offset) + " (vaddr "
                            + hex(seg.vaddr) + ") is writable AND "
                            + "executable (W+X, flags "
                            + segmentFlags(seg.flags) + ")");
                }
                if (seg.type == 0x6474E551L && executable) {
                    flags.add("PT_GNU_STACK is executable (flags "
                            + segmentFlags(seg.flags)
                            + " - executable stack requested)");
                }
            }
            for (ElfSection s : sections) {
                boolean writable = (s.flags & 0x1) != 0;    // SHF_WRITE
                boolean executable = (s.flags & 0x4) != 0;  // SHF_EXECINSTR
                if (writable && executable) {
                    flags.add("Section "
                            + (s.name.isEmpty() ? "(unnamed)" : s.name)
                            + " is writable AND executable (W+X)");
                }
            }
            if (findSection(sections, ".symtab") == null) {
                flags.add(sections.isEmpty()
                        ? "Stripped: no section headers and no .symtab "
                                + "(symbol names unavailable)"
                        : "Stripped: no .symtab section (local symbol "
                                + "names removed; dynamic symbols may "
                                + "still be present)");
            }
            if (hasTextRel) {
                flags.add("DT_TEXTREL present: relocations modify the "
                        + "text segment at load time (non-position-"
                        + "independent code hint)");
            }
            if (flags.isEmpty()) {
                sb.append("  (no risk flags detected)\n");
            } else {
                for (String flag : flags) {
                    sb.append("  - ").append(flag).append("\n");
                }
            }
            return sb.toString();
        }

        private ElfSection readElfSection(long off, boolean is64,
                                          boolean le) {
            ElfSection s = new ElfSection();
            if (is64) {
                s.nameOff = u32(off, le);
                s.type = u32(off + 4, le);
                s.flags = u64(off + 8, le);
                s.addr = u64(off + 16, le);
                s.offset = u64(off + 24, le);
                s.size = u64(off + 32, le);
                s.link = u32(off + 40, le);
                s.info = u32(off + 44, le);
                s.align = u64(off + 48, le);
                s.entSize = u64(off + 56, le);
            } else {
                s.nameOff = u32(off, le);
                s.type = u32(off + 4, le);
                s.flags = u32(off + 8, le);
                s.addr = u32(off + 12, le);
                s.offset = u32(off + 16, le);
                s.size = u32(off + 20, le);
                s.link = u32(off + 24, le);
                s.info = u32(off + 28, le);
                s.align = u32(off + 32, le);
                s.entSize = u32(off + 36, le);
            }
            return s;
        }

        private ElfSection findSection(List<ElfSection> sections,
                                       String name) {
            for (ElfSection s : sections) {
                if (name.equals(s.name)) return s;
            }
            return null;
        }

        private long vaddrToOffset(List<ElfSegment> segments, long vaddr) {
            for (ElfSegment seg : segments) {
                if (seg.type == 1 && vaddr >= seg.vaddr
                        && vaddr < seg.vaddr + seg.filesz) {
                    long off = seg.offset + (vaddr - seg.vaddr);
                    return has(off, 1) ? off : -1;
                }
            }
            return has(vaddr, 1) ? vaddr : -1;
        }

        private String dynamicString(long strtabOff, long strtabSize,
                                     long nameOff) {
            if (strtabOff < 0 || nameOff < 0
                    || (strtabSize > 0 && nameOff >= strtabSize)) {
                return "(unreadable string offset " + nameOff + ")";
            }
            String value = cstr(strtabOff + nameOff, 1024);
            return value == null || value.isEmpty() ? "(empty)" : value;
        }

        private String elfSymbols(List<ElfSection> sections,
                                  ElfSection dynsym, ElfSection dynstr,
                                  List<ElfSegment> segments, long dtSymtab,
                                  long dynstrOff, long dynstrSize,
                                  boolean is64, boolean le) {
            long symOff = -1;
            long symSize = 0;
            long entSize = is64 ? 24 : 16;
            long strOff = dynstrOff;
            long strSize = dynstrSize;
            String source = ".dynsym";
            if (dynsym != null) {
                symOff = dynsym.offset;
                symSize = dynsym.size;
                if (dynsym.entSize >= entSize) entSize = dynsym.entSize;
                if (dynsym.link > 0 && dynsym.link < sections.size()) {
                    ElfSection linked = sections.get((int) dynsym.link);
                    strOff = linked.offset;
                    strSize = linked.size;
                } else if (dynstr != null) {
                    strOff = dynstr.offset;
                    strSize = dynstr.size;
                }
            } else if (dtSymtab != 0) {
                // No section headers: symbol count is not stored in the
                // dynamic table, so walk until the string table (the
                // usual layout) or the cap, whichever comes first.
                symOff = vaddrToOffset(segments, dtSymtab);
                source = "DT_SYMTAB (no section headers)";
                if (symOff >= 0 && strOff > symOff) {
                    symSize = strOff - symOff;
                } else {
                    symSize = MAX_SYMBOLS * entSize;
                }
                notes.add("Dynamic symbols read via DT_SYMTAB; the count "
                        + "is estimated from the table layout.");
            }
            if (symOff < 0 || !has(symOff, 1)) {
                ElfSection symtab = findSection(sections, ".symtab");
                return "(no dynamic symbol table"
                        + (symtab != null
                                ? "; a .symtab section is present ("
                                        + sizeText(symtab.size) + ")"
                                : "")
                        + ")\n";
            }
            long count = Math.min(symSize / entSize, MAX_SYMBOLS);
            StringBuilder sb = new StringBuilder();
            sb.append("Source: ").append(source).append("\n");
            int shown = 0;
            int undefined = 0;
            for (long i = 0; i < count; i++) {
                long off = symOff + i * entSize;
                if (!has(off, is64 ? 24 : 16)) break;
                long nameOff;
                int info;
                int shndx;
                long value;
                long size;
                if (is64) {
                    nameOff = u32(off, le);
                    info = u8(off + 4);
                    shndx = u16(off + 6, le);
                    value = u64(off + 8, le);
                    size = u64(off + 16, le);
                } else {
                    nameOff = u32(off, le);
                    value = u32(off + 4, le);
                    size = u32(off + 8, le);
                    info = u8(off + 12);
                    shndx = u16(off + 14, le);
                }
                if (nameOff == 0) continue;
                String name = dynamicString(strOff, strSize, nameOff);
                if (shndx == 0) undefined++;
                sb.append("  ").append(name)
                        .append("  ").append(symbolBindName(info >> 4))
                        .append("/").append(symbolTypeName(info & 0xF))
                        .append(shndx == 0 ? "  UND (imported)"
                                : "  section " + shndx)
                        .append("  value ").append(hex(value))
                        .append("  size ").append(size).append("\n");
                shown++;
            }
            StringBuilder head = new StringBuilder();
            head.append(shown).append(" named dynamic symbol(s), ")
                    .append(undefined).append(" undefined/imported");
            if (symSize / entSize > MAX_SYMBOLS) {
                head.append(" - list capped at ").append(MAX_SYMBOLS);
            }
            head.append("\n");
            return head.toString() + sb.toString();
        }

        private String osAbiName(int abi) {
            switch (abi) {
                case 0: return "System V";
                case 1: return "HP-UX";
                case 2: return "NetBSD";
                case 3: return "Linux / GNU";
                case 6: return "Solaris";
                case 7: return "AIX";
                case 8: return "IRIX";
                case 9: return "FreeBSD";
                case 10: return "Tru64";
                case 12: return "OpenBSD";
                case 64: return "ARM EABI";
                case 97: return "ARM";
                case 255: return "standalone";
                default: return "unknown";
            }
        }

        private String elfTypeName(int type) {
            switch (type) {
                case 0: return "ET_NONE";
                case 1: return "ET_REL (relocatable object)";
                case 2: return "ET_EXEC (executable)";
                case 3: return "ET_DYN (shared object / PIE executable)";
                case 4: return "ET_CORE (core dump)";
                default: return "unknown type";
            }
        }

        private String elfMachineName(int machine) {
            switch (machine) {
                case 0: return "none";
                case 2: return "SPARC";
                case 3: return "Intel 386 (x86)";
                case 4: return "Motorola 68000";
                case 8: return "MIPS";
                case 20: return "PowerPC";
                case 21: return "PowerPC64";
                case 22: return "IBM S/390";
                case 40: return "ARM";
                case 42: return "SuperH";
                case 43: return "SPARC V9";
                case 50: return "Intel IA-64";
                case 62: return "AMD64 (x86-64)";
                case 75: return "DEC VAX";
                case 88: return "Renesas H8/300";
                case 106: return "Blackfin";
                case 140: return "Tilera TILEPro";
                case 164: return "Qualcomm Hexagon";
                case 165: return "8051";
                case 183: return "ARM64 (AArch64)";
                case 188: return "Tilera TILE-Gx";
                case 191: return "ARCv2";
                case 195: return "ARC";
                case 243: return "RISC-V";
                case 247: return "BPF";
                case 252: return "CSKY";
                default: return "unknown machine";
            }
        }

        private String segmentTypeName(long type) {
            if (type == 0) return "PT_NULL";
            if (type == 1) return "PT_LOAD";
            if (type == 2) return "PT_DYNAMIC";
            if (type == 3) return "PT_INTERP";
            if (type == 4) return "PT_NOTE";
            if (type == 5) return "PT_SHLIB";
            if (type == 6) return "PT_PHDR";
            if (type == 7) return "PT_TLS";
            if (type == 0x6474E550L) return "PT_GNU_EH_FRAME";
            if (type == 0x6474E551L) return "PT_GNU_STACK";
            if (type == 0x6474E552L) return "PT_GNU_RELRO";
            if (type == 0x6474E553L) return "PT_GNU_PROPERTY";
            if (type == 0x6474E554L) return "PT_GNU_SFRAME";
            if (type == 0x70000000L) return "PT_ARM_ARCHEXT";
            if (type == 0x70000001L) return "PT_ARM_EXIDX";
            if (type == 0x70000002L) return "PT_ARM_PREEMPTMAP";
            if (type == 0x70000003L) return "PT_ARM_ATTRIBUTES";
            return "PT_" + hex(type);
        }

        private String segmentFlags(long flags) {
            StringBuilder sb = new StringBuilder();
            sb.append((flags & 4) != 0 ? 'R' : '-');
            sb.append((flags & 2) != 0 ? 'W' : '-');
            sb.append((flags & 1) != 0 ? 'E' : '-');
            return sb.toString();
        }

        private String sectionTypeName(long type) {
            if (type == 0) return "SHT_NULL";
            if (type == 1) return "SHT_PROGBITS";
            if (type == 2) return "SHT_SYMTAB";
            if (type == 3) return "SHT_STRTAB";
            if (type == 4) return "SHT_RELA";
            if (type == 5) return "SHT_HASH";
            if (type == 6) return "SHT_DYNAMIC";
            if (type == 7) return "SHT_NOTE";
            if (type == 8) return "SHT_NOBITS";
            if (type == 9) return "SHT_REL";
            if (type == 10) return "SHT_SHLIB";
            if (type == 11) return "SHT_DYNSYM";
            if (type == 14) return "SHT_INIT_ARRAY";
            if (type == 15) return "SHT_FINI_ARRAY";
            if (type == 16) return "SHT_PREINIT_ARRAY";
            if (type == 17) return "SHT_GROUP";
            if (type == 18) return "SHT_SYMTAB_SHNDX";
            if (type == 19) return "SHT_RELR";
            if (type == 0x6FFFFFF6L) return "SHT_GNU_HASH";
            if (type == 0x6FFFFFF7L) return "SHT_GNU_LIBLIST";
            if (type == 0x6FFFFFFDL) return "SHT_VERDEF";
            if (type == 0x6FFFFFFEL) return "SHT_VERNEED";
            if (type == 0x6FFFFFFFL) return "SHT_VERSYM";
            if (type == 0x70000001L) return "SHT_ARM_EXIDX";
            if (type == 0x70000003L) return "SHT_ARM_ATTRIBUTES";
            return "SHT_" + hex(type);
        }

        private String elfSectionFlags(long flags) {
            List<String> parts = new ArrayList<>();
            if ((flags & 0x1) != 0) parts.add("WRITE");
            if ((flags & 0x2) != 0) parts.add("ALLOC");
            if ((flags & 0x4) != 0) parts.add("EXECINSTR");
            if ((flags & 0x10) != 0) parts.add("MERGE");
            if ((flags & 0x20) != 0) parts.add("STRINGS");
            if ((flags & 0x40) != 0) parts.add("INFO_LINK");
            if ((flags & 0x80) != 0) parts.add("LINK_ORDER");
            if ((flags & 0x100) != 0) parts.add("OS_NONCONFORMING");
            if ((flags & 0x200) != 0) parts.add("GROUP");
            if ((flags & 0x400) != 0) parts.add("TLS");
            if ((flags & 0x800) != 0) parts.add("COMPRESSED");
            return parts.isEmpty() ? "" : join(parts);
        }

        private String dynamicTagName(long tag) {
            if (tag == 0) return "DT_NULL";
            if (tag == 1) return "DT_NEEDED";
            if (tag == 2) return "DT_PLTRELSZ";
            if (tag == 3) return "DT_PLTGOT";
            if (tag == 4) return "DT_HASH";
            if (tag == 5) return "DT_STRTAB";
            if (tag == 6) return "DT_SYMTAB";
            if (tag == 7) return "DT_RELA";
            if (tag == 8) return "DT_RELASZ";
            if (tag == 9) return "DT_RELAENT";
            if (tag == 10) return "DT_STRSZ";
            if (tag == 11) return "DT_SYMENT";
            if (tag == 12) return "DT_INIT";
            if (tag == 13) return "DT_FINI";
            if (tag == 14) return "DT_SONAME";
            if (tag == 15) return "DT_RPATH";
            if (tag == 16) return "DT_SYMBOLIC";
            if (tag == 17) return "DT_REL";
            if (tag == 18) return "DT_RELSZ";
            if (tag == 19) return "DT_RELENT";
            if (tag == 20) return "DT_PLTREL";
            if (tag == 21) return "DT_DEBUG";
            if (tag == 22) return "DT_TEXTREL";
            if (tag == 23) return "DT_JMPREL";
            if (tag == 24) return "DT_BIND_NOW";
            if (tag == 25) return "DT_INIT_ARRAY";
            if (tag == 26) return "DT_FINI_ARRAY";
            if (tag == 27) return "DT_INIT_ARRAYSZ";
            if (tag == 28) return "DT_FINI_ARRAYSZ";
            if (tag == 29) return "DT_RUNPATH";
            if (tag == 30) return "DT_FLAGS";
            if (tag == 32) return "DT_PREINIT_ARRAY";
            if (tag == 33) return "DT_PREINIT_ARRAYSZ";
            if (tag == 34) return "DT_SYMTAB_SHNDX";
            if (tag == 0x6FFFFDF8L) return "DT_GNU_XHASH";
            if (tag == 0x6FFFFEF5L) return "DT_GNU_HASH";
            if (tag == 0x6FFFFFF0L) return "DT_VERSYM";
            if (tag == 0x6FFFFFFCL) return "DT_VERDEF";
            if (tag == 0x6FFFFFFDL) return "DT_VERDEFNUM";
            if (tag == 0x6FFFFFFEL) return "DT_VERNEED";
            if (tag == 0x6FFFFFFFL) return "DT_VERNEEDNUM";
            if (tag == 0x6FFFFFFBL) return "DT_FLAGS_1";
            if (tag == 0x6FFFFFF9L) return "DT_RELACOUNT";
            if (tag == 0x6FFFFFFAL) return "DT_RELCOUNT";
            return "DT_" + tag;
        }

        private String symbolBindName(int bind) {
            switch (bind) {
                case 0: return "LOCAL";
                case 1: return "GLOBAL";
                case 2: return "WEAK";
                case 10: return "GNU_UNIQUE";
                default: return "BIND" + bind;
            }
        }

        private String symbolTypeName(int type) {
            switch (type) {
                case 0: return "NOTYPE";
                case 1: return "OBJECT";
                case 2: return "FUNC";
                case 3: return "SECTION";
                case 4: return "FILE";
                case 5: return "COMMON";
                case 6: return "TLS";
                case 10: return "IFUNC";
                default: return "TYPE" + type;
            }
        }
    }
}
