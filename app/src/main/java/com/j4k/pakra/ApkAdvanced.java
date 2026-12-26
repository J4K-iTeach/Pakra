package com.j4k.pakra;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Advanced, independent APK analysis / transformation tools for Pakra:
 * pseudo-Java rendering and cross-references from DEX tables, secret
 * and anti-tamper scanning, same-length package cloning, resource
 * string translation CSV round-trip, resource shrink reporting,
 * project extract/rebuild, DEX header repair, DEX/ARSC comparison,
 * resource-id lookup, and split-bundle (APKS/XAPK/APKM) merging.
 *
 * <p>Honest scope: this is NOT jadx/apktool. Pseudo-Java is class /
 * field / method signatures plus the strings and invoked methods a
 * basic Dalvik instruction scan finds in each code_item - there is no
 * control-flow reconstruction, no register/type inference, and no
 * expression recovery. Clone/merge/rebuild output always needs
 * re-signing (and usually zipalign) before it can install, and a
 * length-preserving string-pool rewrite can leave references behind
 * (native code, encrypted strings, split manifests, reflection).
 *
 * <p>Defensive contract: every parser is bounds-checked with hard
 * caps on entry size, table counts, decoded characters, scan work,
 * and output length, so a malformed or hostile APK degrades to an
 * error note instead of an OOM/crash. Report methods return text and
 * do not throw for bad input; file-producing methods throw
 * {@link IOException} with a plain reason when they cannot produce a
 * trustworthy output. All methods do file IO - call off the UI thread.
 * This class depends on nothing else in Pakra.
 */
public final class ApkAdvanced {

    private ApkAdvanced() {
    }

    // ---- Hard caps (defence against malformed / hostile files) ----
    private static final long MAX_DEX_BYTES = 128L * 1024 * 1024;
    private static final long MAX_ARSC_BYTES = 128L * 1024 * 1024;
    private static final long MAX_MANIFEST_BYTES = 32L * 1024 * 1024;
    private static final long MAX_ENTRY_BYTES = 256L * 1024 * 1024;
    private static final int MAX_DEX_FILES = 64;
    private static final int MAX_POOL_STRINGS = 500_000;
    private static final int MAX_SINGLE_STRING_CHARS = 100_000;
    private static final int MAX_TABLE_IDS = 2_000_000;
    private static final int MAX_CLASS_DEFS = 500_000;
    private static final int MAX_OUTPUT_CHARS = 2_000_000;
    private static final int MAX_ZIP_ENTRIES = 500_000;
    private static final int MAX_SPLIT_APKS = 64;
    private static final long MAX_SPLIT_BYTES = 512L * 1024 * 1024;
    private static final int MAX_EXTRACT_FILES = 100_000;
    private static final long MAX_EXTRACT_FILE_BYTES = 512L * 1024 * 1024;
    private static final long MAX_EXTRACT_TOTAL_BYTES = 2L * 1024 * 1024 * 1024;
    private static final int MAX_ASSET_SCAN_FILES = 200;
    private static final long MAX_ASSET_SCAN_FILE_BYTES = 2L * 1024 * 1024;
    private static final long MAX_ASSET_SCAN_TOTAL_BYTES = 20L * 1024 * 1024;
    private static final int MAX_FINDINGS = 500;
    private static final int MAX_LIST_LINES = 300;
    private static final int MAX_CSV_ROWS = 500_000;

    // ==================================================================
    // Small shared helpers
    // ==================================================================

    private static String capOutput(String s) {
        if (s.length() <= MAX_OUTPUT_CHARS) return s;
        return s.substring(0, MAX_OUTPUT_CHARS)
                + "\n... [output truncated at " + MAX_OUTPUT_CHARS + " chars]\n";
    }

    private static String oneLine(String s, int max) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(s.length(), max + 8));
        for (int i = 0; i < s.length() && sb.length() < max; i++) {
            char c = s.charAt(i);
            if (c == '\n') sb.append("\\n");
            else if (c == '\r') sb.append("\\r");
            else if (c == '\t') sb.append("\\t");
            else if (c < 0x20 || c == 0x7f) sb.append(String.format(Locale.US, "\\u%04x", (int) c));
            else sb.append(c);
        }
        if (s.length() > max) sb.append("...");
        return sb.toString();
    }

    private static String humanBytes(long n) {
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return String.format(Locale.US, "%.1f KB", n / 1024.0);
        if (n < 1024L * 1024 * 1024) return String.format(Locale.US, "%.2f MB", n / 1048576.0);
        return String.format(Locale.US, "%.2f GB", n / 1073741824.0);
    }

    private static String baseName(File f) {
        String n = f.getName();
        int dot = n.lastIndexOf('.');
        return dot > 0 ? n.substring(0, dot) : n;
    }

    private static String safeFilePart(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length() && sb.length() < 80; i++) {
            char c = s.charAt(i);
            sb.append(Character.isLetterOrDigit(c) || c == '-' || c == '_' || c == '.' ? c : '_');
        }
        return sb.length() == 0 ? "apk" : sb.toString();
    }

    private static void ensureDir(File dir) throws IOException {
        if (dir == null) throw new IOException("Destination folder is null");
        if (!dir.exists() && !dir.mkdirs() && !dir.exists()) {
            throw new IOException("Cannot create folder: " + dir.getAbsolutePath());
        }
        if (!dir.isDirectory()) throw new IOException("Not a folder: " + dir.getAbsolutePath());
    }

    private static File uniqueFile(File dir, String name) {
        File f = new File(dir, name);
        if (!f.exists()) return f;
        String base = baseName(f);
        String ext = name.length() > base.length() ? name.substring(base.length()) : "";
        for (int i = 2; i < 10000; i++) {
            File c = new File(dir, base + "_" + i + ext);
            if (!c.exists()) return c;
        }
        return new File(dir, base + "_" + System.currentTimeMillis() + ext);
    }

    private static byte[] readStreamCapped(InputStream in, long cap, String what) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        long total = 0;
        int r;
        while ((r = in.read(buf)) != -1) {
            total += r;
            if (total > cap) throw new IOException(what + " exceeds cap of " + humanBytes(cap));
            out.write(buf, 0, r);
        }
        return out.toByteArray();
    }

    /** Reads one zip entry fully, enforcing a size cap. Returns null if absent. */
    private static byte[] readEntry(ZipFile zip, String name, long cap) throws IOException {
        ZipEntry e = zip.getEntry(name);
        if (e == null) return null;
        if (e.getSize() > cap) {
            throw new IOException(name + " is " + humanBytes(e.getSize())
                    + ", over the " + humanBytes(cap) + " cap");
        }
        InputStream in = zip.getInputStream(e);
        try {
            return readStreamCapped(in, cap, name);
        } finally {
            in.close();
        }
    }

    private static List<ZipEntry> listEntries(ZipFile zip) {
        List<ZipEntry> list = new ArrayList<ZipEntry>();
        Enumeration<? extends ZipEntry> en = zip.entries();
        while (en.hasMoreElements() && list.size() < MAX_ZIP_ENTRIES) {
            list.add(en.nextElement());
        }
        return list;
    }

    private static boolean isDexName(String name) {
        if (!name.startsWith("classes") || !name.endsWith(".dex")) return false;
        String mid = name.substring(7, name.length() - 4);
        if (mid.length() == 0) return true;
        for (int i = 0; i < mid.length(); i++) {
            if (!Character.isDigit(mid.charAt(i))) return false;
        }
        return true;
    }

    private static int dexOrder(String name) {
        String mid = name.substring(7, name.length() - 4);
        if (mid.length() == 0) return 1;
        try {
            return Integer.parseInt(mid);
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }

    private static boolean isSignatureEntry(String name) {
        String up = name.toUpperCase(Locale.US);
        if (!up.startsWith("META-INF/")) return false;
        String rest = up.substring(9);
        if (rest.contains("/")) return false;
        return rest.endsWith(".SF") || rest.endsWith(".RSA") || rest.endsWith(".DSA")
                || rest.endsWith(".EC") || rest.equals("MANIFEST.MF");
    }

    // ---- little-endian primitive readers (bounds-checked) ----

    private static int u8(byte[] b, int off) {
        return (off >= 0 && off < b.length) ? b[off] & 0xff : -1;
    }

    private static int u16(byte[] b, int off) {
        if (off < 0 || off + 2 > b.length) return -1;
        return (b[off] & 0xff) | ((b[off + 1] & 0xff) << 8);
    }

    private static long u32(byte[] b, int off) {
        if (off < 0 || off + 4 > b.length) return -1;
        return (b[off] & 0xffL) | ((b[off + 1] & 0xffL) << 8)
                | ((b[off + 2] & 0xffL) << 16) | ((b[off + 3] & 0xffL) << 24);
    }

    private static void put16(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
    }

    private static void put32(byte[] b, int off, long v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    /** ULEB128 at off; returns {value, bytesConsumed} or null if malformed. */
    private static long[] uleb(byte[] b, int off) {
        long value = 0;
        int shift = 0;
        for (int i = 0; i < 5; i++) {
            int p = off + i;
            if (p < 0 || p >= b.length) return null;
            int cur = b[p] & 0xff;
            value |= (long) (cur & 0x7f) << shift;
            if ((cur & 0x80) == 0) return new long[]{value, i + 1};
            shift += 7;
        }
        return null;
    }

    // ==================================================================
    // DEX parsing
    // ==================================================================

    private static final class Proto {
        String shorty = "";
        String returnType = "V";
        final List<String> params = new ArrayList<String>();
    }

    private static final class FieldRef {
        int classIdx;
        int typeIdx;
        int nameIdx;
        String classDesc = "";
        String typeDesc = "";
        String name = "";
    }

    private static final class MethodRef {
        int classIdx;
        int protoIdx;
        int nameIdx;
        String classDesc = "";
        String name = "";
        Proto proto;

        String signature() {
            StringBuilder sb = new StringBuilder();
            sb.append(descriptorToJava(classDesc)).append('.').append(name).append('(');
            if (proto != null) {
                for (int i = 0; i < proto.params.size(); i++) {
                    if (i > 0) sb.append(", ");
                    sb.append(descriptorToJava(proto.params.get(i)));
                }
            }
            sb.append(')');
            if (proto != null) sb.append(" : ").append(descriptorToJava(proto.returnType));
            return sb.toString();
        }
    }

    private static final class EncodedField {
        int fieldIdx;
        int access;
    }

    private static final class EncodedMethod {
        int methodIdx;
        int access;
        int codeOff;
    }

    private static final class ClassDefInfo {
        int classIdx;
        int access;
        String desc = "";
        String superDesc; // null when superclass_idx == NO_INDEX
        final List<String> interfaces = new ArrayList<String>();
        String sourceFile;
        int classDataOff;
        final List<EncodedField> staticFields = new ArrayList<EncodedField>();
        final List<EncodedField> instanceFields = new ArrayList<EncodedField>();
        final List<EncodedMethod> directMethods = new ArrayList<EncodedMethod>();
        final List<EncodedMethod> virtualMethods = new ArrayList<EncodedMethod>();
    }

    /** One DEX file's tables. Lists are index-aligned with the id tables. */
    private static final class Dex {
        String name;
        byte[] bytes;
        final List<String> strings = new ArrayList<String>();
        /** Per string_id: {dataOff(uleb start), ulebBytes, mutf8ByteLen, utf16Len} or null. */
        final List<int[]> stringSlots = new ArrayList<int[]>();
        final List<String> types = new ArrayList<String>(); // descriptors
        final List<Proto> protos = new ArrayList<Proto>();
        final List<FieldRef> fields = new ArrayList<FieldRef>();
        final List<MethodRef> methods = new ArrayList<MethodRef>();
        final List<ClassDefInfo> classes = new ArrayList<ClassDefInfo>();
        final List<String> notes = new ArrayList<String>();

        String stringAt(int idx) {
            return (idx >= 0 && idx < strings.size()) ? strings.get(idx) : "";
        }

        String typeAt(int idx) {
            return (idx >= 0 && idx < types.size()) ? types.get(idx) : "";
        }
    }

    /** Decodes one MUTF-8 dex string at dataOff. Fills slotOut when non-null. */
    private static String decodeDexString(byte[] b, int dataOff, int[] slotOut) {
        long[] head = uleb(b, dataOff);
        if (head == null) return null;
        long utf16Len = head[0];
        int p = dataOff + (int) head[1];
        int start = p;
        StringBuilder sb = new StringBuilder((int) Math.min(Math.max(utf16Len, 0), 4096));
        int guard = 0;
        while (p < b.length && guard < MAX_SINGLE_STRING_CHARS + 16) {
            int c = b[p] & 0xff;
            if (c == 0) break;
            guard++;
            if (c < 0x80) {
                if (sb.length() < MAX_SINGLE_STRING_CHARS) sb.append((char) c);
                p += 1;
            } else if ((c & 0xe0) == 0xc0 && p + 1 < b.length) {
                int c2 = b[p + 1] & 0x3f;
                if (sb.length() < MAX_SINGLE_STRING_CHARS) {
                    sb.append((char) (((c & 0x1f) << 6) | c2));
                }
                p += 2;
            } else if ((c & 0xf0) == 0xe0 && p + 2 < b.length) {
                int c2 = b[p + 1] & 0x3f;
                int c3 = b[p + 2] & 0x3f;
                if (sb.length() < MAX_SINGLE_STRING_CHARS) {
                    sb.append((char) (((c & 0x0f) << 12) | (c2 << 6) | c3));
                }
                p += 3;
            } else {
                // Malformed MUTF-8 byte: skip it rather than aborting.
                p += 1;
            }
        }
        if (slotOut != null) {
            slotOut[0] = dataOff;
            slotOut[1] = (int) head[1];
            slotOut[2] = p - start;
            slotOut[3] = (int) Math.min(utf16Len, Integer.MAX_VALUE);
        }
        return sb.toString();
    }

    private static byte[] encodeMutf8(String s) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            int c = s.charAt(i);
            if (c >= 0x01 && c <= 0x7f) {
                out.write(c);
            } else if (c <= 0x7ff) {
                out.write(0xc0 | (c >> 6));
                out.write(0x80 | (c & 0x3f));
            } else {
                out.write(0xe0 | (c >> 12));
                out.write(0x80 | ((c >> 6) & 0x3f));
                out.write(0x80 | (c & 0x3f));
            }
        }
        return out.toByteArray();
    }

    private static Dex parseDex(String name, byte[] b) {
        Dex dex = new Dex();
        dex.name = name;
        dex.bytes = b;
        if (b.length < 112) {
            dex.notes.add(name + ": too small to be a dex (" + b.length + " bytes)");
            return dex;
        }
        if (!(b[0] == 'd' && b[1] == 'e' && b[2] == 'x' && b[3] == '\n')) {
            dex.notes.add(name + ": bad dex magic, tables not parsed");
            return dex;
        }
        long stringIdsSize = u32(b, 56);
        long stringIdsOff = u32(b, 60);
        long typeIdsSize = u32(b, 64);
        long typeIdsOff = u32(b, 68);
        long protoIdsSize = u32(b, 72);
        long protoIdsOff = u32(b, 76);
        long fieldIdsSize = u32(b, 80);
        long fieldIdsOff = u32(b, 84);
        long methodIdsSize = u32(b, 88);
        long methodIdsOff = u32(b, 92);
        long classDefsSize = u32(b, 96);
        long classDefsOff = u32(b, 100);

        // Strings
        int nStrings = tableCount(stringIdsSize, stringIdsOff, 4, b.length, MAX_POOL_STRINGS);
        if (nStrings < 0) {
            dex.notes.add(name + ": string_ids table out of bounds");
            nStrings = 0;
        }
        for (int i = 0; i < nStrings; i++) {
            long off = u32(b, (int) stringIdsOff + i * 4);
            int[] slot = new int[4];
            String s = (off > 0 && off < b.length) ? decodeDexString(b, (int) off, slot) : null;
            if (s == null) {
                dex.strings.add("");
                dex.stringSlots.add(null);
            } else {
                dex.strings.add(s);
                dex.stringSlots.add(slot);
            }
        }
        // Types
        int nTypes = tableCount(typeIdsSize, typeIdsOff, 4, b.length, MAX_TABLE_IDS);
        for (int i = 0; i < Math.max(nTypes, 0); i++) {
            long descIdx = u32(b, (int) typeIdsOff + i * 4);
            dex.types.add(descIdx <= Integer.MAX_VALUE ? dex.stringAt((int) descIdx) : "");
        }
        // Protos
        int nProtos = tableCount(protoIdsSize, protoIdsOff, 12, b.length, MAX_TABLE_IDS);
        for (int i = 0; i < Math.max(nProtos, 0); i++) {
            int base = (int) protoIdsOff + i * 12;
            Proto p = new Proto();
            p.shorty = dex.stringAt((int) u32(b, base));
            p.returnType = dex.typeAt(u32(b, base + 4) <= Integer.MAX_VALUE
                    ? (int) u32(b, base + 4) : -1);
            long paramsOff = u32(b, base + 8);
            if (paramsOff > 0 && paramsOff + 4 <= b.length) {
                long count = u32(b, (int) paramsOff);
                int capped = (int) Math.min(count, 256);
                for (int j = 0; j < capped; j++) {
                    int tIdx = u16(b, (int) paramsOff + 4 + j * 2);
                    if (tIdx < 0) break;
                    p.params.add(dex.typeAt(tIdx));
                }
            }
            dex.protos.add(p);
        }
        // Fields
        int nFields = tableCount(fieldIdsSize, fieldIdsOff, 8, b.length, MAX_TABLE_IDS);
        for (int i = 0; i < Math.max(nFields, 0); i++) {
            int base = (int) fieldIdsOff + i * 8;
            FieldRef f = new FieldRef();
            f.classIdx = u16(b, base);
            f.typeIdx = u16(b, base + 2);
            long nameIdx = u32(b, base + 4);
            f.nameIdx = nameIdx <= Integer.MAX_VALUE ? (int) nameIdx : -1;
            f.classDesc = dex.typeAt(f.classIdx);
            f.typeDesc = dex.typeAt(f.typeIdx);
            f.name = dex.stringAt(f.nameIdx);
            dex.fields.add(f);
        }
        // Methods
        int nMethods = tableCount(methodIdsSize, methodIdsOff, 8, b.length, MAX_TABLE_IDS);
        for (int i = 0; i < Math.max(nMethods, 0); i++) {
            int base = (int) methodIdsOff + i * 8;
            MethodRef m = new MethodRef();
            m.classIdx = u16(b, base);
            m.protoIdx = u16(b, base + 2);
            long nameIdx = u32(b, base + 4);
            m.nameIdx = nameIdx <= Integer.MAX_VALUE ? (int) nameIdx : -1;
            m.classDesc = dex.typeAt(m.classIdx);
            m.name = dex.stringAt(m.nameIdx);
            m.proto = (m.protoIdx >= 0 && m.protoIdx < dex.protos.size())
                    ? dex.protos.get(m.protoIdx) : null;
            dex.methods.add(m);
        }
        // Class defs
        int nClasses = tableCount(classDefsSize, classDefsOff, 32, b.length, MAX_CLASS_DEFS);
        if (nClasses < 0) {
            dex.notes.add(name + ": class_defs table out of bounds");
            nClasses = 0;
        }
        for (int i = 0; i < nClasses; i++) {
            int base = (int) classDefsOff + i * 32;
            ClassDefInfo c = new ClassDefInfo();
            long classIdx = u32(b, base);
            c.classIdx = classIdx <= Integer.MAX_VALUE ? (int) classIdx : -1;
            c.access = (int) u32(b, base + 4);
            long superIdx = u32(b, base + 8);
            c.desc = dex.typeAt(c.classIdx);
            c.superDesc = (superIdx == 0xffffffffL) ? null
                    : dex.typeAt(superIdx <= Integer.MAX_VALUE ? (int) superIdx : -1);
            long interfacesOff = u32(b, base + 12);
            if (interfacesOff > 0 && interfacesOff + 4 <= b.length) {
                long count = u32(b, (int) interfacesOff);
                int capped = (int) Math.min(count, 256);
                for (int j = 0; j < capped; j++) {
                    int tIdx = u16(b, (int) interfacesOff + 4 + j * 2);
                    if (tIdx < 0) break;
                    c.interfaces.add(dex.typeAt(tIdx));
                }
            }
            long sourceIdx = u32(b, base + 16);
            c.sourceFile = (sourceIdx == 0xffffffffL) ? null
                    : dex.stringAt(sourceIdx <= Integer.MAX_VALUE ? (int) sourceIdx : -1);
            long dataOff = u32(b, base + 24);
            c.classDataOff = (dataOff > 0 && dataOff < b.length) ? (int) dataOff : 0;
            if (c.classDataOff > 0) parseClassData(dex, c);
            dex.classes.add(c);
        }
        return dex;
    }

    /** Returns entry count, or -1 when the table does not fit in the file. */
    private static int tableCount(long size, long off, int entrySize, int fileLen, int cap) {
        if (size == 0) return 0;
        if (size < 0 || size > cap) return -1;
        if (off <= 0 || off > fileLen) return -1;
        if (size > (fileLen - off) / entrySize) return -1;
        return (int) size;
    }

    private static void parseClassData(Dex dex, ClassDefInfo c) {
        byte[] b = dex.bytes;
        int[] pos = new int[]{c.classDataOff};
        long staticCount = readUlebAt(b, pos);
        long instanceCount = readUlebAt(b, pos);
        long directCount = readUlebAt(b, pos);
        long virtualCount = readUlebAt(b, pos);
        if (staticCount < 0 || instanceCount < 0 || directCount < 0 || virtualCount < 0) return;
        if (staticCount + instanceCount > 100000 || directCount + virtualCount > 100000) return;
        long fieldIdx = 0;
        for (long i = 0; i < staticCount; i++) {
            long diff = readUlebAt(b, pos);
            long access = readUlebAt(b, pos);
            if (diff < 0 || access < 0) return;
            fieldIdx += diff;
            EncodedField f = new EncodedField();
            f.fieldIdx = (int) Math.min(fieldIdx, Integer.MAX_VALUE);
            f.access = (int) access;
            c.staticFields.add(f);
        }
        fieldIdx = 0;
        for (long i = 0; i < instanceCount; i++) {
            long diff = readUlebAt(b, pos);
            long access = readUlebAt(b, pos);
            if (diff < 0 || access < 0) return;
            fieldIdx += diff;
            EncodedField f = new EncodedField();
            f.fieldIdx = (int) Math.min(fieldIdx, Integer.MAX_VALUE);
            f.access = (int) access;
            c.instanceFields.add(f);
        }
        long methodIdx = 0;
        for (long i = 0; i < directCount; i++) {
            long diff = readUlebAt(b, pos);
            long access = readUlebAt(b, pos);
            long codeOff = readUlebAt(b, pos);
            if (diff < 0 || access < 0 || codeOff < 0) return;
            methodIdx += diff;
            EncodedMethod m = new EncodedMethod();
            m.methodIdx = (int) Math.min(methodIdx, Integer.MAX_VALUE);
            m.access = (int) access;
            m.codeOff = (codeOff > 0 && codeOff < b.length) ? (int) codeOff : 0;
            c.directMethods.add(m);
        }
        methodIdx = 0;
        for (long i = 0; i < virtualCount; i++) {
            long diff = readUlebAt(b, pos);
            long access = readUlebAt(b, pos);
            long codeOff = readUlebAt(b, pos);
            if (diff < 0 || access < 0 || codeOff < 0) return;
            methodIdx += diff;
            EncodedMethod m = new EncodedMethod();
            m.methodIdx = (int) Math.min(methodIdx, Integer.MAX_VALUE);
            m.access = (int) access;
            m.codeOff = (codeOff > 0 && codeOff < b.length) ? (int) codeOff : 0;
            c.virtualMethods.add(m);
        }
    }

    private static long readUlebAt(byte[] b, int[] pos) {
        long[] r = uleb(b, pos[0]);
        if (r == null) return -1;
        pos[0] += (int) r[1];
        return r[0];
    }

    /** Loads and parses every classes*.dex in the APK, in dex order. */
    private static List<Dex> loadDexes(File apk, List<String> notes) throws IOException {
        List<Dex> out = new ArrayList<Dex>();
        ZipFile zip = new ZipFile(apk);
        try {
            List<String> names = new ArrayList<String>();
            for (ZipEntry e : listEntries(zip)) {
                if (!e.isDirectory() && isDexName(e.getName())) names.add(e.getName());
            }
            Collections.sort(names, new Comparator<String>() {
                @Override
                public int compare(String a, String b) {
                    return dexOrder(a) - dexOrder(b);
                }
            });
            if (names.size() > MAX_DEX_FILES) {
                notes.add("Only first " + MAX_DEX_FILES + " dex files parsed ("
                        + names.size() + " present)");
                names = names.subList(0, MAX_DEX_FILES);
            }
            for (String name : names) {
                byte[] bytes = readEntry(zip, name, MAX_DEX_BYTES);
                if (bytes == null) continue;
                Dex dex = parseDex(name, bytes);
                notes.addAll(dex.notes);
                out.add(dex);
            }
        } finally {
            zip.close();
        }
        return out;
    }

    // ---- Dalvik instruction scan ----

    /** Instruction lengths in 16-bit code units, indexed by opcode. */
    private static final int[] INSN_LEN = buildInsnLengths();

    private static int[] buildInsnLengths() {
        int[] len = new int[256];
        Arrays.fill(len, 1);
        int[] two = {0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1a, 0x1c, 0x1f, 0x20,
                0x22, 0x23, 0x29, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35,
                0x36, 0x37, 0xfe, 0xff};
        for (int op : two) len[op] = 2;
        for (int op = 0x44; op <= 0x6d; op++) len[op] = 2;   // aget/aput/iget/iput/sget/sput
        for (int op = 0x90; op <= 0xaf; op++) len[op] = 2;   // binop
        for (int op = 0xd0; op <= 0xe2; op++) len[op] = 2;   // binop/lit16 + lit8
        int[] three = {0x03, 0x06, 0x09, 0x14, 0x17, 0x1b, 0x24, 0x25, 0x26, 0x2a,
                0x2b, 0x2c, 0xfb};
        for (int op : three) len[op] = 3;
        for (int op = 0x6e; op <= 0x72; op++) len[op] = 3;   // invoke-*
        for (int op = 0x74; op <= 0x78; op++) len[op] = 3;   // invoke-*/range
        len[0x18] = 5; // const-wide
        len[0xfa] = 4; // invoke-polymorphic
        return len;
    }

    private static final class CodeRefs {
        final List<Integer> stringIdx = new ArrayList<Integer>();
        final List<Integer> methodIdx = new ArrayList<Integer>();
        final List<Integer> fieldIdx = new ArrayList<Integer>();
        final List<Integer> typeIdx = new ArrayList<Integer>();
        boolean truncated;
    }

    /**
     * Scans one code_item's instructions with correct instruction
     * lengths (including switch/fill-array payloads) and collects the
     * string/method/field/type indices it references. This is a
     * reference scan, not a decompile: no control flow is recovered.
     */
    private static CodeRefs scanCode(Dex dex, int codeOff) {
        CodeRefs refs = new CodeRefs();
        byte[] b = dex.bytes;
        if (codeOff <= 0 || codeOff + 16 > b.length) return refs;
        long insnsSize = u32(b, codeOff + 12);
        int insnsOff = codeOff + 16;
        if (insnsSize < 0 || insnsSize > 1000000
                || insnsOff + insnsSize * 2 > b.length) {
            refs.truncated = true;
            if (insnsSize <= 0) return refs;
            insnsSize = Math.min(insnsSize, (b.length - insnsOff) / 2);
        }
        int units = (int) insnsSize;
        int pc = 0;
        int guard = 0;
        while (pc < units && guard < units + 1) {
            guard++;
            int unit = u16(b, insnsOff + pc * 2);
            if (unit < 0) break;
            // Payload pseudo-instructions (whole-unit identifiers).
            if (unit == 0x0100 || unit == 0x0200) { // packed / sparse switch payload
                int size = (pc + 1 < units) ? u16(b, insnsOff + (pc + 1) * 2) : 0;
                int payloadLen = (unit == 0x0100) ? 4 + size * 2 : 2 + size * 4;
                pc += Math.max(payloadLen, 1);
                continue;
            }
            if (unit == 0x0300) { // fill-array-data payload
                int width = (pc + 1 < units) ? u16(b, insnsOff + (pc + 1) * 2) : 0;
                long size = (pc + 3 < units) ? u32(b, insnsOff + (pc + 2) * 2) : 0;
                long payloadLen = 4 + (size * Math.max(width, 0) + 1) / 2;
                pc += (int) Math.max(Math.min(payloadLen, units), 1);
                continue;
            }
            int op = unit & 0xff;
            int next = (pc + 1 < units) ? u16(b, insnsOff + (pc + 1) * 2) : -1;
            if (op == 0x1a && next >= 0) {
                addRef(refs.stringIdx, next, refs);
            } else if (op == 0x1b && pc + 2 < units) {
                long idx = u32(b, insnsOff + (pc + 1) * 2);
                if (idx >= 0 && idx <= Integer.MAX_VALUE) addRef(refs.stringIdx, (int) idx, refs);
            } else if (((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78)
                    || op == 0xfa) && next >= 0) {
                addRef(refs.methodIdx, next, refs);
            } else if (op >= 0x52 && op <= 0x6d && next >= 0) {
                addRef(refs.fieldIdx, next, refs);
            } else if ((op == 0x1c || op == 0x1f || op == 0x20 || op == 0x22
                    || op == 0x23 || op == 0x24 || op == 0x25) && next >= 0) {
                addRef(refs.typeIdx, next, refs);
            }
            pc += INSN_LEN[op];
        }
        return refs;
    }

    private static void addRef(List<Integer> list, int idx, CodeRefs refs) {
        if (list.size() >= 20000) {
            refs.truncated = true;
            return;
        }
        list.add(idx);
    }

    // ---- descriptor / flag formatting ----

    private static String descriptorToJava(String desc) {
        if (desc == null || desc.length() == 0) return "?";
        int dims = 0;
        while (dims < desc.length() && desc.charAt(dims) == '[') dims++;
        String base = desc.substring(dims);
        String name;
        if (base.length() == 1) {
            switch (base.charAt(0)) {
                case 'V': name = "void"; break;
                case 'Z': name = "boolean"; break;
                case 'B': name = "byte"; break;
                case 'C': name = "char"; break;
                case 'S': name = "short"; break;
                case 'I': name = "int"; break;
                case 'J': name = "long"; break;
                case 'F': name = "float"; break;
                case 'D': name = "double"; break;
                default: name = base; break;
            }
        } else if (base.startsWith("L") && base.endsWith(";")) {
            name = base.substring(1, base.length() - 1).replace('/', '.');
        } else {
            name = base.replace('/', '.');
        }
        StringBuilder sb = new StringBuilder(name);
        for (int i = 0; i < dims; i++) sb.append("[]");
        return sb.toString();
    }

    private static String simpleClassName(String desc) {
        String java = descriptorToJava(desc);
        int dot = java.lastIndexOf('.');
        return dot >= 0 ? java.substring(dot + 1) : java;
    }

    private static String packageOf(String desc) {
        String java = descriptorToJava(desc);
        int dot = java.lastIndexOf('.');
        return dot >= 0 ? java.substring(0, dot) : "";
    }

    private static final int ACC_PUBLIC = 0x0001;
    private static final int ACC_PRIVATE = 0x0002;
    private static final int ACC_PROTECTED = 0x0004;
    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_FINAL = 0x0010;
    private static final int ACC_INTERFACE = 0x0200;
    private static final int ACC_ABSTRACT = 0x0400;
    private static final int ACC_ANNOTATION = 0x2000;
    private static final int ACC_ENUM = 0x4000;

    private static String classModifiers(int access) {
        StringBuilder sb = new StringBuilder();
        if ((access & ACC_PUBLIC) != 0) sb.append("public ");
        if ((access & ACC_PRIVATE) != 0) sb.append("private ");
        if ((access & ACC_PROTECTED) != 0) sb.append("protected ");
        if ((access & ACC_STATIC) != 0) sb.append("static ");
        if ((access & ACC_FINAL) != 0) sb.append("final ");
        if ((access & ACC_ABSTRACT) != 0 && (access & ACC_INTERFACE) == 0) {
            sb.append("abstract ");
        }
        return sb.toString();
    }

    private static String fieldModifiers(int access) {
        StringBuilder sb = new StringBuilder();
        if ((access & ACC_PUBLIC) != 0) sb.append("public ");
        if ((access & ACC_PRIVATE) != 0) sb.append("private ");
        if ((access & ACC_PROTECTED) != 0) sb.append("protected ");
        if ((access & ACC_STATIC) != 0) sb.append("static ");
        if ((access & ACC_FINAL) != 0) sb.append("final ");
        if ((access & 0x0040) != 0) sb.append("volatile ");
        if ((access & 0x0080) != 0) sb.append("transient ");
        if ((access & ACC_ENUM) != 0) sb.append("/* enum */ ");
        return sb.toString();
    }

    private static String methodModifiers(int access) {
        StringBuilder sb = new StringBuilder();
        if ((access & ACC_PUBLIC) != 0) sb.append("public ");
        if ((access & ACC_PRIVATE) != 0) sb.append("private ");
        if ((access & ACC_PROTECTED) != 0) sb.append("protected ");
        if ((access & ACC_STATIC) != 0) sb.append("static ");
        if ((access & ACC_FINAL) != 0) sb.append("final ");
        if ((access & 0x0020) != 0) sb.append("synchronized ");
        if ((access & 0x0040) != 0) sb.append("/* bridge */ ");
        if ((access & 0x0080) != 0) sb.append("/* varargs */ ");
        if ((access & 0x0100) != 0) sb.append("native ");
        if ((access & ACC_ABSTRACT) != 0) sb.append("abstract ");
        if ((access & 0x0800) != 0) sb.append("strictfp ");
        return sb.toString();
    }

    // ==================================================================
    // resources.arsc / AndroidManifest.xml string pools
    // ==================================================================

    /** One ResStringPool chunk with everything needed for in-place edits. */
    private static final class ArscPool {
        int chunkOff;
        int chunkSize;
        boolean utf8;
        final List<String> strings = new ArrayList<String>();
        /** Absolute offset of each string's length prefix. */
        final List<Integer> dataOff = new ArrayList<Integer>();
        /** Encoded length: length prefix + bytes/chars + terminator. */
        final List<Integer> encodedLen = new ArrayList<Integer>();
        /** Bytes used by the length prefix (utf8: both length fields). */
        final List<Integer> prefixLen = new ArrayList<Integer>();
        /** utf8 only: bytes used by the first (utf16) length field. */
        final List<Integer> firstLenBytes = new ArrayList<Integer>();
    }

    private static final class ArscData {
        final List<ArscPool> pools = new ArrayList<ArscPool>();
        final List<String> notes = new ArrayList<String>();

        int totalStrings() {
            int n = 0;
            for (ArscPool p : pools) n += p.strings.size();
            return n;
        }

        List<String> allStrings() {
            List<String> all = new ArrayList<String>();
            for (ArscPool p : pools) all.addAll(p.strings);
            return all;
        }
    }

    private static ArscData parseArscPools(byte[] b) {
        ArscData data = new ArscData();
        if (b == null || b.length < 8) {
            data.notes.add("resources data missing or too small");
            return data;
        }
        walkChunks(b, 0, b.length, 0, data);
        return data;
    }

    /** Walks ResChunk tree collecting string pools (table/package/xml containers). */
    private static void walkChunks(byte[] b, int start, int end, int depth, ArscData data) {
        if (depth > 6) return;
        int pos = start;
        int guard = 0;
        while (pos + 8 <= end && pos + 8 <= b.length && guard < 100000) {
            guard++;
            int type = u16(b, pos);
            int headerSize = u16(b, pos + 2);
            long size = u32(b, pos + 4);
            if (type < 0 || headerSize < 8 || size < headerSize
                    || pos + size > end || pos + size > b.length) {
                return; // malformed chunk: stop this level, keep what we have
            }
            if (type == 0x0001) { // RES_STRING_POOL_TYPE
                ArscPool pool = parseStringPool(b, pos, (int) size);
                if (pool != null) data.pools.add(pool);
            } else if (type == 0x0002 || type == 0x0200 || type == 0x0003) {
                // ResTable / ResTable_package / ResXMLTree containers.
                walkChunks(b, pos + headerSize, pos + (int) size, depth + 1, data);
            }
            // Other chunk types (type specs, entries, xml nodes) are leaves here.
            if (size <= 0) return;
            pos += (int) size;
            if (depth == 0 && data.pools.size() > 0 && type == 0x0002) return;
        }
    }

    private static ArscPool parseStringPool(byte[] b, int chunkOff, int chunkSize) {
        if (chunkOff + 28 > b.length) return null;
        long stringCount = u32(b, chunkOff + 8);
        long flags = u32(b, chunkOff + 16);
        long stringsStart = u32(b, chunkOff + 20);
        if (stringCount < 0 || stringCount > MAX_POOL_STRINGS) return null;
        if (stringsStart < 28 || stringsStart > chunkSize) return null;
        ArscPool pool = new ArscPool();
        pool.chunkOff = chunkOff;
        pool.chunkSize = chunkSize;
        pool.utf8 = (flags & 0x100) != 0; // UTF8_FLAG
        int offsetsBase = chunkOff + 28;
        int dataBase = chunkOff + (int) stringsStart;
        for (long i = 0; i < stringCount; i++) {
            long rel = u32(b, offsetsBase + (int) i * 4);
            int abs = (rel >= 0 && rel < chunkSize) ? dataBase + (int) rel : -1;
            int[] meta = new int[3]; // encodedLen, prefixLen, firstLenBytes
            String s = (abs >= 0 && abs < b.length)
                    ? decodePoolString(b, abs, pool.utf8, meta) : null;
            pool.strings.add(s == null ? "" : s);
            pool.dataOff.add(abs);
            pool.encodedLen.add(meta[0]);
            pool.prefixLen.add(meta[1]);
            pool.firstLenBytes.add(meta[2]);
        }
        return pool;
    }

    /** Decodes one pool string; meta = {encodedLen, prefixLen, firstLenBytes}. */
    private static String decodePoolString(byte[] b, int off, boolean utf8, int[] meta) {
        try {
            if (utf8) {
                int[] first = decodePoolLen8(b, off);
                if (first == null) return null;
                int[] second = decodePoolLen8(b, off + first[1]);
                if (second == null) return null;
                int prefix = first[1] + second[1];
                int byteLen = second[0];
                int dataStart = off + prefix;
                if (byteLen < 0 || dataStart + byteLen > b.length) return null;
                int capped = Math.min(byteLen, MAX_SINGLE_STRING_CHARS * 3);
                String s = new String(b, dataStart, capped, StandardCharsets.UTF_8);
                meta[0] = prefix + byteLen + 1; // + NUL terminator
                meta[1] = prefix;
                meta[2] = first[1];
                return s;
            } else {
                int first = u16(b, off);
                if (first < 0) return null;
                int charLen;
                int prefix;
                if ((first & 0x8000) != 0) {
                    int second = u16(b, off + 2);
                    if (second < 0) return null;
                    charLen = ((first & 0x7fff) << 16) | second;
                    prefix = 4;
                } else {
                    charLen = first;
                    prefix = 2;
                }
                if (charLen < 0 || charLen > MAX_SINGLE_STRING_CHARS * 4) return null;
                int dataStart = off + prefix;
                int capped = Math.min(charLen, MAX_SINGLE_STRING_CHARS);
                if (dataStart + capped * 2 > b.length) return null;
                StringBuilder sb = new StringBuilder(capped);
                for (int i = 0; i < capped; i++) {
                    sb.append((char) u16(b, dataStart + i * 2));
                }
                meta[0] = prefix + charLen * 2 + 2; // + NUL terminator
                meta[1] = prefix;
                meta[2] = prefix;
                return sb.toString();
            }
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Pool UTF-8 length field: {value, bytesUsed} or null. */
    private static int[] decodePoolLen8(byte[] b, int off) {
        int first = u8(b, off);
        if (first < 0) return null;
        if ((first & 0x80) == 0) return new int[]{first, 1};
        int second = u8(b, off + 1);
        if (second < 0) return null;
        return new int[]{((first & 0x7f) << 8) | second, 2};
    }

    /** Encodes a pool length into exactly {@code bytes} bytes (overlong ok). */
    private static boolean encodePoolLen8(byte[] b, int off, int value, int bytes) {
        if (bytes == 1) {
            if (value < 0 || value > 0x7f) return false;
            b[off] = (byte) value;
            return true;
        }
        if (bytes == 2) {
            if (value < 0 || value > 0x7fff) return false;
            b[off] = (byte) (0x80 | (value >> 8));
            b[off + 1] = (byte) (value & 0xff);
            return true;
        }
        return false;
    }

    /**
     * Replaces pool string {@code idx} in place. The replacement must
     * encode to no more bytes than the original encoded form; the rest
     * of the original slot is zero-filled, so every offset in the file
     * stays valid. Returns false (writing nothing) when it does not fit.
     */
    private static boolean replacePoolString(byte[] b, ArscPool pool, int idx, String newVal) {
        if (idx < 0 || idx >= pool.strings.size()) return false;
        int off = pool.dataOff.get(idx);
        int origEncoded = pool.encodedLen.get(idx);
        int prefix = pool.prefixLen.get(idx);
        if (off < 0 || origEncoded <= 0 || off + origEncoded > b.length) return false;
        if (pool.utf8) {
            byte[] encoded = newVal.getBytes(StandardCharsets.UTF_8);
            int firstBytes = pool.firstLenBytes.get(idx);
            int secondBytes = prefix - firstBytes;
            int total = prefix + encoded.length + 1;
            if (total > origEncoded) return false;
            // Length fields must be re-encodable in their original widths.
            if ((firstBytes == 1 && newVal.length() > 0x7f)
                    || (firstBytes == 2 && newVal.length() > 0x7fff)
                    || (secondBytes == 1 && encoded.length > 0x7f)
                    || (secondBytes == 2 && encoded.length > 0x7fff)) {
                return false;
            }
            Arrays.fill(b, off, off + origEncoded, (byte) 0);
            encodePoolLen8(b, off, newVal.length(), firstBytes);
            encodePoolLen8(b, off + firstBytes, encoded.length, secondBytes);
            System.arraycopy(encoded, 0, b, off + prefix, encoded.length);
            return true;
        } else {
            int total = prefix + newVal.length() * 2 + 2;
            if (total > origEncoded) return false;
            if (prefix == 2 && newVal.length() > 0x7fff) return false;
            Arrays.fill(b, off, off + origEncoded, (byte) 0);
            if (prefix == 4) {
                put16(b, off, 0x8000 | (newVal.length() >>> 16));
                put16(b, off + 2, newVal.length() & 0xffff);
            } else {
                put16(b, off, newVal.length());
            }
            for (int i = 0; i < newVal.length(); i++) {
                put16(b, off + prefix + i * 2, newVal.charAt(i));
            }
            return true;
        }
    }

    /** True when newVal would fit pool string idx under the rules above. */
    private static boolean poolStringFits(ArscPool pool, int idx, String newVal) {
        if (idx < 0 || idx >= pool.strings.size()) return false;
        int origEncoded = pool.encodedLen.get(idx);
        int prefix = pool.prefixLen.get(idx);
        if (origEncoded <= 0 || pool.dataOff.get(idx) < 0) return false;
        if (pool.utf8) {
            int byteLen = newVal.getBytes(StandardCharsets.UTF_8).length;
            int firstBytes = pool.firstLenBytes.get(idx);
            int secondBytes = prefix - firstBytes;
            if (prefix + byteLen + 1 > origEncoded) return false;
            if (firstBytes == 1 && newVal.length() > 0x7f) return false;
            if (secondBytes == 1 && byteLen > 0x7f) return false;
            return true;
        }
        if (prefix + newVal.length() * 2 + 2 > origEncoded) return false;
        return prefix != 2 || newVal.length() <= 0x7fff;
    }

    /**
     * Replaces a dex string in place (same-or-shorter MUTF-8). The
     * utf16-length ULEB is re-encoded in its original byte width
     * (overlong ULEB, which decoders accept), the new bytes and NUL
     * follow, and the remainder of the slot is zero-filled.
     */
    private static boolean replaceDexString(byte[] b, int[] slot, String newVal) {
        if (slot == null) return false;
        int off = slot[0];
        int ulebBytes = slot[1];
        int origByteLen = slot[2];
        byte[] encoded = encodeMutf8(newVal);
        if (encoded.length > origByteLen) return false;
        if (off < 0 || off + ulebBytes + origByteLen + 1 > b.length) return false;
        // utf16 length must fit in ulebBytes * 7 bits.
        if (newVal.length() >= (1 << (ulebBytes * 7))) return false;
        Arrays.fill(b, off, off + ulebBytes + origByteLen + 1, (byte) 0);
        int value = newVal.length();
        for (int i = 0; i < ulebBytes; i++) {
            if (i == ulebBytes - 1) {
                b[off + i] = (byte) (value & 0x7f);
            } else {
                b[off + i] = (byte) ((value & 0x7f) | 0x80);
                value >>>= 7;
            }
        }
        System.arraycopy(encoded, 0, b, off + ulebBytes, encoded.length);
        return true;
    }

    // ---- binary AndroidManifest.xml: package + label lookup ----

    private static final class ManifestInfo {
        String packageName;
        String labelRaw;      // raw android:label string, if it is a literal
        int labelPoolIndex = -1;
        ArscPool pool;        // manifest string pool (for in-place edits)
        final List<String> strings = new ArrayList<String>();
    }

    /**
     * Minimal AXML walk: string pool + start-element chunks, enough to
     * read manifest/@package and application/@android:label when the
     * label is a literal string (not a @string resource reference).
     */
    private static ManifestInfo parseManifestInfo(byte[] b) {
        ManifestInfo info = new ManifestInfo();
        if (b == null || b.length < 8) return info;
        ArscData pools = parseArscPools(b);
        if (!pools.pools.isEmpty()) {
            info.pool = pools.pools.get(0);
            info.strings.addAll(info.pool.strings);
        }
        int pos = 8; // skip ResXMLTree header
        int guard = 0;
        while (pos + 8 <= b.length && guard < 100000) {
            guard++;
            int type = u16(b, pos);
            int headerSize = u16(b, pos + 2);
            long size = u32(b, pos + 4);
            if (type < 0 || headerSize < 8 || size < 8 || pos + size > b.length) break;
            if (type == 0x0102 && headerSize >= 36) { // RES_XML_START_ELEMENT_TYPE
                long nameIdx = u32(b, pos + 20);
                String element = poolString(info, nameIdx);
                int attrStart = u16(b, pos + 24);
                int attrSize = u16(b, pos + 26);
                int attrCount = u16(b, pos + 28);
                if (attrSize >= 20 && attrCount >= 0 && attrCount < 10000) {
                    int attrsBase = pos + 16 + attrStart;
                    for (int i = 0; i < attrCount; i++) {
                        int a = attrsBase + i * attrSize;
                        if (a + 20 > pos + size || a + 20 > b.length) break;
                        long attrNameIdx = u32(b, a + 4);
                        long rawValueIdx = u32(b, a + 8);
                        String attrName = poolString(info, attrNameIdx);
                        if ("manifest".equals(element) && "package".equals(attrName)
                                && rawValueIdx != 0xffffffffL) {
                            info.packageName = poolString(info, rawValueIdx);
                        } else if ("application".equals(element) && "label".equals(attrName)
                                && rawValueIdx != 0xffffffffL
                                && rawValueIdx <= Integer.MAX_VALUE) {
                            info.labelRaw = poolString(info, rawValueIdx);
                            info.labelPoolIndex = (int) rawValueIdx;
                        }
                    }
                }
            }
            pos += (int) size;
        }
        return info;
    }

    private static String poolString(ManifestInfo info, long idx) {
        if (idx < 0 || idx > Integer.MAX_VALUE || idx >= info.strings.size()) return null;
        return info.strings.get((int) idx);
    }

    // ---- zip copy machinery (preserves STORED vs DEFLATED) ----

    private interface EntryFilter {
        boolean accept(String name);
    }

    /**
     * Copies a zip/APK to dest, applying in-memory replacements by
     * entry name and skipping entries the filter rejects. STORED
     * entries stay STORED (CRC/size recomputed, two-pass streaming so
     * large .so files are never held in memory); duplicate names keep
     * the first occurrence. Returns the number of entries written.
     */
    private static int copyZip(File src, File dest, Map<String, byte[]> replacements,
                               EntryFilter filter) throws IOException {
        ZipFile zip = new ZipFile(src);
        int written = 0;
        try {
            OutputStream fos = new FileOutputStream(dest);
            ZipOutputStream out = new ZipOutputStream(fos);
            try {
                Set<String> seen = new HashSet<String>();
                for (ZipEntry e : listEntries(zip)) {
                    String name = e.getName();
                    if (!seen.add(name)) continue;
                    if (filter != null && !filter.accept(name)) continue;
                    byte[] replacement = replacements == null ? null : replacements.get(name);
                    writeZipEntry(out, zip, e, replacement);
                    written++;
                }
            } finally {
                out.close();
            }
        } finally {
            zip.close();
        }
        return written;
    }

    private static void writeZipEntry(ZipOutputStream out, ZipFile zip, ZipEntry src,
                                      byte[] replacement) throws IOException {
        ZipEntry entry = new ZipEntry(src.getName());
        entry.setTime(src.getTime());
        if (src.isDirectory()) {
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(0);
            entry.setCrc(0);
            out.putNextEntry(entry);
            out.closeEntry();
            return;
        }
        boolean stored = src.getMethod() == ZipEntry.STORED;
        if (stored) {
            CRC32 crc = new CRC32();
            long size;
            if (replacement != null) {
                crc.update(replacement);
                size = replacement.length;
            } else {
                size = crcOfEntry(zip, src, crc);
            }
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(size);
            entry.setCompressedSize(size);
            entry.setCrc(crc.getValue());
            out.putNextEntry(entry);
            if (replacement != null) {
                out.write(replacement);
            } else {
                copyEntryData(zip, src, out);
            }
        } else {
            entry.setMethod(ZipEntry.DEFLATED);
            out.putNextEntry(entry);
            if (replacement != null) {
                out.write(replacement);
            } else {
                copyEntryData(zip, src, out);
            }
        }
        out.closeEntry();
    }

    private static long crcOfEntry(ZipFile zip, ZipEntry e, CRC32 crc) throws IOException {
        InputStream in = zip.getInputStream(e);
        try {
            byte[] buf = new byte[65536];
            long total = 0;
            int r;
            while ((r = in.read(buf)) != -1) {
                crc.update(buf, 0, r);
                total += r;
                if (total > MAX_ENTRY_BYTES * 4) {
                    throw new IOException(e.getName() + " is too large to copy safely");
                }
            }
            return total;
        } finally {
            in.close();
        }
    }

    private static long copyEntryData(ZipFile zip, ZipEntry e, OutputStream out)
            throws IOException {
        InputStream in = zip.getInputStream(e);
        try {
            byte[] buf = new byte[65536];
            long total = 0;
            int r;
            while ((r = in.read(buf)) != -1) {
                out.write(buf, 0, r);
                total += r;
            }
            return total;
        } finally {
            in.close();
        }
    }

    // ==================================================================
    // Pseudo-Java view
    // ==================================================================

    /**
     * Renders one class as Java-like source: package, class declaration
     * with superclass/interfaces, fields, and method signatures whose
     * bodies are comments listing the string constants and invoked
     * methods found by a basic instruction scan. This is explicitly
     * NOT a jadx decompile - no statements, branches, or expressions
     * are reconstructed. When {@code classNameOrNull} is null/empty,
     * lists the first classes instead. Accepts dotted
     * ({@code com.foo.Bar}), slash ({@code com/foo/Bar}), descriptor
     * ({@code Lcom/foo/Bar;}), or simple-name substring queries.
     */
    public static String pseudoJava(File apk, String classNameOrNull) {
        StringBuilder sb = new StringBuilder();
        sb.append("Pseudo-Java (signatures + string/invoke references only)\n");
        sb.append("NOT a jadx decompile: bodies are reference lists, no control flow\n");
        sb.append("or expressions are reconstructed.\n\n");
        List<String> notes = new ArrayList<String>();
        List<Dex> dexes;
        try {
            dexes = loadDexes(apk, notes);
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        for (String n : notes) sb.append("Note: ").append(n).append('\n');
        if (dexes.isEmpty()) {
            return sb.append("No classes*.dex found in ").append(apk.getName()).append('\n')
                    .toString();
        }
        int totalClasses = 0;
        for (Dex d : dexes) totalClasses += d.classes.size();

        String query = classNameOrNull == null ? "" : classNameOrNull.trim();
        if (query.length() == 0) {
            sb.append(totalClasses).append(" classes in ").append(dexes.size())
                    .append(" dex file(s). First classes:\n");
            int shown = 0;
            for (Dex dex : dexes) {
                for (ClassDefInfo c : dex.classes) {
                    if (shown >= 200) break;
                    sb.append("  ").append(descriptorToJava(c.desc))
                            .append("  (").append(dex.name).append(")\n");
                    shown++;
                }
                if (shown >= 200) break;
            }
            if (totalClasses > shown) {
                sb.append("  ... and ").append(totalClasses - shown)
                        .append(" more. Pass a class name to view one.\n");
            }
            return capOutput(sb.toString());
        }

        String wantedDesc = toDescriptor(query);
        List<Object[]> exact = new ArrayList<Object[]>();   // {Dex, ClassDefInfo}
        List<Object[]> partial = new ArrayList<Object[]>();
        String qLower = query.toLowerCase(Locale.US);
        for (Dex dex : dexes) {
            for (ClassDefInfo c : dex.classes) {
                if (c.desc.equals(wantedDesc)) {
                    exact.add(new Object[]{dex, c});
                } else if (descriptorToJava(c.desc).toLowerCase(Locale.US).contains(qLower)
                        && partial.size() < 50) {
                    partial.add(new Object[]{dex, c});
                }
            }
        }
        List<Object[]> targets = !exact.isEmpty() ? exact
                : (partial.size() == 1 ? partial : Collections.<Object[]>emptyList());
        if (targets.isEmpty()) {
            if (partial.isEmpty()) {
                sb.append("Class not found: ").append(query).append('\n');
                sb.append("Tip: pass no class name to list classes, or a simple-name fragment.\n");
            } else {
                sb.append("No exact match for ").append(query).append("; ")
                        .append(partial.size()).append(" partial matches:\n");
                for (Object[] pair : partial) {
                    sb.append("  ").append(descriptorToJava(((ClassDefInfo) pair[1]).desc))
                            .append("  (").append(((Dex) pair[0]).name).append(")\n");
                }
            }
            return capOutput(sb.toString());
        }
        for (Object[] pair : targets) {
            renderClass(sb, (Dex) pair[0], (ClassDefInfo) pair[1]);
            sb.append('\n');
        }
        return capOutput(sb.toString());
    }

    private static String toDescriptor(String query) {
        String q = query.trim();
        if (q.startsWith("L") && q.endsWith(";")) return q;
        return "L" + q.replace('.', '/') + ";";
    }

    private static void renderClass(StringBuilder sb, Dex dex, ClassDefInfo c) {
        String pkg = packageOf(c.desc);
        if (pkg.length() > 0) sb.append("package ").append(pkg).append(";\n\n");
        sb.append("// ").append(dex.name);
        if (c.sourceFile != null && c.sourceFile.length() > 0) {
            sb.append("  source: ").append(c.sourceFile);
        }
        sb.append('\n');
        sb.append(classModifiers(c.access));
        if ((c.access & ACC_ANNOTATION) != 0) sb.append("@interface ");
        else if ((c.access & ACC_INTERFACE) != 0) sb.append("interface ");
        else if ((c.access & ACC_ENUM) != 0) sb.append("enum ");
        else sb.append("class ");
        sb.append(simpleClassName(c.desc));
        if (c.superDesc != null && !"Ljava/lang/Object;".equals(c.superDesc)) {
            sb.append(" extends ").append(descriptorToJava(c.superDesc));
        }
        if (!c.interfaces.isEmpty()) {
            sb.append((c.access & ACC_INTERFACE) != 0 ? " extends " : " implements ");
            for (int i = 0; i < c.interfaces.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(descriptorToJava(c.interfaces.get(i)));
            }
        }
        sb.append(" {\n");

        List<EncodedField> allFields = new ArrayList<EncodedField>();
        allFields.addAll(c.staticFields);
        allFields.addAll(c.instanceFields);
        int fieldCap = 500;
        for (int i = 0; i < allFields.size() && i < fieldCap; i++) {
            EncodedField ef = allFields.get(i);
            if (ef.fieldIdx < 0 || ef.fieldIdx >= dex.fields.size()) continue;
            FieldRef f = dex.fields.get(ef.fieldIdx);
            sb.append("    ").append(fieldModifiers(ef.access))
                    .append(descriptorToJava(f.typeDesc)).append(' ').append(f.name)
                    .append(";\n");
        }
        if (allFields.size() > fieldCap) {
            sb.append("    // ... ").append(allFields.size() - fieldCap).append(" more fields\n");
        }
        if (!allFields.isEmpty()) sb.append('\n');

        List<EncodedMethod> allMethods = new ArrayList<EncodedMethod>();
        allMethods.addAll(c.directMethods);
        allMethods.addAll(c.virtualMethods);
        int methodCap = 500;
        for (int i = 0; i < allMethods.size() && i < methodCap; i++) {
            renderMethod(sb, dex, c, allMethods.get(i));
        }
        if (allMethods.size() > methodCap) {
            sb.append("    // ... ").append(allMethods.size() - methodCap)
                    .append(" more methods\n");
        }
        sb.append("}\n");
    }

    private static void renderMethod(StringBuilder sb, Dex dex, ClassDefInfo owner,
                                     EncodedMethod em) {
        if (em.methodIdx < 0 || em.methodIdx >= dex.methods.size()) return;
        MethodRef m = dex.methods.get(em.methodIdx);
        sb.append("    ").append(methodModifiers(em.access));
        boolean isCtor = "<init>".equals(m.name);
        boolean isClinit = "<clinit>".equals(m.name);
        if (isClinit) {
            sb.append("static");
        } else if (isCtor) {
            sb.append(simpleClassName(owner.desc));
        } else {
            sb.append(m.proto != null ? descriptorToJava(m.proto.returnType) : "?")
                    .append(' ').append(m.name);
        }
        sb.append('(');
        if (m.proto != null && !isClinit) {
            for (int i = 0; i < m.proto.params.size(); i++) {
                if (i > 0) sb.append(", ");
                sb.append(descriptorToJava(m.proto.params.get(i))).append(" p").append(i);
            }
        }
        sb.append(')');
        boolean noBody = em.codeOff == 0
                || (em.access & 0x0100) != 0 || (em.access & ACC_ABSTRACT) != 0;
        if (noBody) {
            sb.append(";\n");
            return;
        }
        sb.append(" {\n");
        CodeRefs refs = scanCode(dex, em.codeOff);
        Set<String> strings = new LinkedHashSet<String>();
        for (int idx : refs.stringIdx) {
            if (strings.size() >= 50) break;
            strings.add(dex.stringAt(idx));
        }
        Set<String> invoked = new LinkedHashSet<String>();
        for (int idx : refs.methodIdx) {
            if (invoked.size() >= 50) break;
            if (idx >= 0 && idx < dex.methods.size()) {
                invoked.add(dex.methods.get(idx).signature());
            }
        }
        Set<String> fields = new LinkedHashSet<String>();
        for (int idx : refs.fieldIdx) {
            if (fields.size() >= 30) break;
            if (idx >= 0 && idx < dex.fields.size()) {
                FieldRef f = dex.fields.get(idx);
                fields.add(descriptorToJava(f.classDesc) + "." + f.name
                        + " : " + descriptorToJava(f.typeDesc));
            }
        }
        if (strings.isEmpty() && invoked.isEmpty() && fields.isEmpty()) {
            sb.append("        // (no string/method/field references found)\n");
        }
        for (String s : strings) {
            sb.append("        // string: \"").append(oneLine(s, 200)).append("\"\n");
        }
        if (refs.stringIdx.size() > strings.size()) {
            sb.append("        // ... more string refs (")
                    .append(refs.stringIdx.size()).append(" total)\n");
        }
        for (String s : invoked) {
            sb.append("        // calls: ").append(s).append('\n');
        }
        if (refs.methodIdx.size() > invoked.size()) {
            sb.append("        // ... more call refs (")
                    .append(refs.methodIdx.size()).append(" total)\n");
        }
        for (String s : fields) {
            sb.append("        // field: ").append(s).append('\n');
        }
        if (refs.truncated) sb.append("        // (instruction scan truncated)\n");
        sb.append("    }\n");
    }

    // ==================================================================
    // Cross-references
    // ==================================================================

    /**
     * Finds usages of a name across all dex files: method references
     * and their call sites (with caller class/method when the call is
     * inside a defined method), string constants and their const-string
     * sites, field references and access sites, and type references.
     * Matching is case-insensitive substring on name, owning class
     * (dotted or slash form), or full signature. Counts are exact for
     * the parsed tables; site lists are capped. References built at
     * runtime (reflection strings, native code) are not visible here.
     */
    public static String xref(File apk, String query) {
        StringBuilder sb = new StringBuilder();
        String q = query == null ? "" : query.trim();
        sb.append("Cross-references for: ").append(q.length() == 0 ? "(empty)" : q).append('\n');
        if (q.length() == 0) {
            return sb.append("Enter a method, field, class, or string fragment to search.\n")
                    .toString();
        }
        List<String> notes = new ArrayList<String>();
        List<Dex> dexes;
        try {
            dexes = loadDexes(apk, notes);
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        for (String n : notes) sb.append("Note: ").append(n).append('\n');
        if (dexes.isEmpty()) return sb.append("No classes*.dex found.\n").toString();

        String qLower = q.toLowerCase(Locale.US);
        String qSlash = qLower.replace('.', '/');
        long methodRefs = 0;
        long callSites = 0;
        long fieldRefs = 0;
        long fieldSites = 0;
        long stringMatches = 0;
        long stringSites = 0;
        long typeMatches = 0;
        long typeSites = 0;
        Set<String> methodLines = new LinkedHashSet<String>();
        Set<String> callLines = new LinkedHashSet<String>();
        Set<String> fieldLines = new LinkedHashSet<String>();
        Set<String> stringLines = new LinkedHashSet<String>();
        Set<String> stringSiteLines = new LinkedHashSet<String>();
        Set<String> typeLines = new LinkedHashSet<String>();

        for (Dex dex : dexes) {
            boolean[] methodHit = new boolean[dex.methods.size()];
            for (int i = 0; i < dex.methods.size(); i++) {
                MethodRef m = dex.methods.get(i);
                if (matchesQuery(m.name, qLower, qSlash)
                        || matchesQuery(descriptorToJava(m.classDesc), qLower, qSlash)
                        || matchesQuery(m.signature(), qLower, qSlash)) {
                    methodHit[i] = true;
                    methodRefs++;
                    if (methodLines.size() < MAX_LIST_LINES) {
                        methodLines.add(dex.name + ": " + m.signature());
                    }
                }
            }
            boolean[] fieldHit = new boolean[dex.fields.size()];
            for (int i = 0; i < dex.fields.size(); i++) {
                FieldRef f = dex.fields.get(i);
                String full = descriptorToJava(f.classDesc) + "." + f.name;
                if (matchesQuery(f.name, qLower, qSlash)
                        || matchesQuery(full, qLower, qSlash)) {
                    fieldHit[i] = true;
                    fieldRefs++;
                    if (fieldLines.size() < MAX_LIST_LINES) {
                        fieldLines.add(dex.name + ": " + full + " : "
                                + descriptorToJava(f.typeDesc));
                    }
                }
            }
            boolean[] stringHit = new boolean[dex.strings.size()];
            for (int i = 0; i < dex.strings.size(); i++) {
                String s = dex.strings.get(i);
                if (s.length() > 0 && matchesQuery(s, qLower, qSlash)) {
                    stringHit[i] = true;
                    stringMatches++;
                    if (stringLines.size() < MAX_LIST_LINES) {
                        stringLines.add(dex.name + " string#" + i + ": \""
                                + oneLine(s, 200) + "\"");
                    }
                }
            }
            boolean[] typeHit = new boolean[dex.types.size()];
            for (int i = 0; i < dex.types.size(); i++) {
                String desc = dex.types.get(i);
                if (matchesQuery(desc, qLower, qSlash)
                        || matchesQuery(descriptorToJava(desc), qLower, qSlash)) {
                    typeHit[i] = true;
                    typeMatches++;
                    if (typeLines.size() < MAX_LIST_LINES) {
                        typeLines.add(dex.name + ": " + descriptorToJava(desc));
                    }
                }
            }
            // Caller scan: every defined method's code_item.
            for (ClassDefInfo c : dex.classes) {
                List<EncodedMethod> all = new ArrayList<EncodedMethod>();
                all.addAll(c.directMethods);
                all.addAll(c.virtualMethods);
                for (EncodedMethod em : all) {
                    if (em.codeOff == 0) continue;
                    String caller = descriptorToJava(c.desc) + "."
                            + (em.methodIdx >= 0 && em.methodIdx < dex.methods.size()
                            ? dex.methods.get(em.methodIdx).name : "?");
                    CodeRefs refs = scanCode(dex, em.codeOff);
                    for (int idx : refs.methodIdx) {
                        if (idx >= 0 && idx < methodHit.length && methodHit[idx]) {
                            callSites++;
                            if (callLines.size() < MAX_LIST_LINES) {
                                callLines.add(caller + "  ->  "
                                        + dex.methods.get(idx).signature());
                            }
                        }
                    }
                    for (int idx : refs.fieldIdx) {
                        if (idx >= 0 && idx < fieldHit.length && fieldHit[idx]) fieldSites++;
                    }
                    for (int idx : refs.stringIdx) {
                        if (idx >= 0 && idx < stringHit.length && stringHit[idx]) {
                            stringSites++;
                            if (stringSiteLines.size() < MAX_LIST_LINES) {
                                stringSiteLines.add(caller + "  uses \""
                                        + oneLine(dex.stringAt(idx), 120) + "\"");
                            }
                        }
                    }
                    for (int idx : refs.typeIdx) {
                        if (idx >= 0 && idx < typeHit.length && typeHit[idx]) typeSites++;
                    }
                }
            }
        }

        sb.append("\nMethods: ").append(methodRefs).append(" reference(s), ")
                .append(callSites).append(" call site(s)\n");
        appendLines(sb, methodLines, "  ref: ");
        appendLines(sb, callLines, "  call: ");
        sb.append("\nFields: ").append(fieldRefs).append(" reference(s), ")
                .append(fieldSites).append(" access site(s)\n");
        appendLines(sb, fieldLines, "  ref: ");
        sb.append("\nStrings: ").append(stringMatches).append(" matching constant(s), ")
                .append(stringSites).append(" const-string site(s)\n");
        appendLines(sb, stringLines, "  ");
        appendLines(sb, stringSiteLines, "  ");
        sb.append("\nTypes: ").append(typeMatches).append(" matching type(s), ")
                .append(typeSites).append(" type-op site(s) (new/cast/instanceof/...)\n");
        appendLines(sb, typeLines, "  ");
        sb.append("\nNote: reflection, JNI/native calls, and dynamically built names\n");
        sb.append("do not appear as dex references and are not counted here.\n");
        return capOutput(sb.toString());
    }

    private static boolean matchesQuery(String candidate, String qLower, String qSlash) {
        if (candidate == null || candidate.length() == 0) return false;
        String c = candidate.toLowerCase(Locale.US);
        return c.contains(qLower) || c.contains(qSlash);
    }

    private static void appendLines(StringBuilder sb, Set<String> lines, String prefix) {
        for (String line : lines) sb.append(prefix).append(line).append('\n');
        if (lines.size() >= MAX_LIST_LINES) {
            sb.append(prefix).append("... list capped at ").append(MAX_LIST_LINES).append('\n');
        }
    }

    // ==================================================================
    // Secret finder
    // ==================================================================

    private static final class SecretPattern {
        final String kind;
        final Pattern pattern;
        final int group; // capture group holding the value, 0 = whole match

        SecretPattern(String kind, String regex, int group) {
            this.kind = kind;
            this.pattern = Pattern.compile(regex);
            this.group = group;
        }
    }

    private static final SecretPattern[] SECRET_PATTERNS = {
            new SecretPattern("Google API key", "AIza[0-9A-Za-z_\\-]{30,45}", 0),
            new SecretPattern("AWS access key", "\\b(?:AKIA|ASIA)[0-9A-Z]{16}\\b", 0),
            new SecretPattern("GitHub token", "\\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{20,255}\\b", 0),
            new SecretPattern("GitHub fine-grained token", "github_pat_[0-9A-Za-z_]{20,255}", 0),
            new SecretPattern("GitLab token", "glpat-[0-9A-Za-z_\\-]{15,64}", 0),
            new SecretPattern("OpenAI-style key", "\\bsk-(?:proj-)?[0-9A-Za-z_\\-]{20,200}\\b", 0),
            new SecretPattern("Slack token", "\\bxox[baprs]-[0-9A-Za-z\\-]{10,80}\\b", 0),
            new SecretPattern("Firebase/FCM server key",
                    "AAAA[0-9A-Za-z_\\-]{7}:APA91b[0-9A-Za-z_\\-]{20,}", 0),
            new SecretPattern("Firebase host",
                    "[a-z0-9][a-z0-9\\-]*\\.(?:firebaseio\\.com|firebaseapp\\.com)", 0),
            new SecretPattern("Private key marker",
                    "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", 0),
            new SecretPattern("JWT", "\\beyJ[0-9A-Za-z_\\-]{8,}\\.[0-9A-Za-z_\\-]{8,}\\.[0-9A-Za-z_\\-]{8,}\\b", 0),
            new SecretPattern("Bearer token", "Bearer\\s+([0-9A-Za-z._\\-]{12,200})", 1),
            new SecretPattern("Secret assignment",
                    "(?i)(?:api[_\\-]?key|apikey|client[_\\-]?secret|access[_\\-]?token|auth[_\\-]?token|password|passwd)"
                            + "\\s*[:=]\\s*[\"']?([0-9A-Za-z._\\-/+]{12,200})", 1),
            new SecretPattern("URL", "https?://[^\\s\"'<>\\\\)\\]}]{4,300}", 0),
            new SecretPattern("Email", "[0-9A-Za-z._%+\\-]+@[0-9A-Za-z.\\-]+\\.[A-Za-z]{2,24}", 0),
            new SecretPattern("IPv4 address",
                    "\\b(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?::[0-9]{1,5})?\\b", 0),
    };

    /** Namespace/schema URLs that are noise, not secrets or endpoints. */
    private static boolean isNoiseUrl(String url) {
        String u = url.toLowerCase(Locale.US);
        return u.contains("schemas.android.com") || u.contains("www.w3.org")
                || u.contains("schemas.xmlsoap.org") || u.contains("ns.adobe.com")
                || u.contains("purl.org") || u.contains("www.apache.org/licenses")
                || u.contains("creativecommons.org/licenses");
    }

    private static boolean isPlausibleIp(String value) {
        String host = value;
        int colon = host.indexOf(':');
        if (colon >= 0) host = host.substring(0, colon);
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            try {
                int n = Integer.parseInt(part);
                if (n < 0 || n > 255) return false;
                if (part.length() > 1 && part.startsWith("0")) return false; // version-like
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return !"0.0.0.0".equals(host);
    }

    /**
     * Scans dex strings, resources.arsc strings, and text files under
     * assets/ for URLs, IPs, emails, and known API-key/token shapes
     * (AIza, AKIA, ghp_, sk-, Bearer, Firebase, private-key markers,
     * JWT, and generic secret assignments). Values are shown in full
     * (capped length) because this is the user's own file - treat the
     * report itself as sensitive. Findings are deduplicated and
     * capped; pattern hits can be false positives (test keys, public
     * client ids, version strings that look like IPs). Encrypted or
     * split/obfuscated secrets will not be found.
     */
    public static String secretFinder(File apk) {
        StringBuilder sb = new StringBuilder();
        sb.append("Secret / endpoint scan: ").append(apk.getName()).append('\n');
        sb.append("Sources: dex strings, resources.arsc strings, assets/ text files.\n");
        sb.append("Treat this report as sensitive. Hits may be false positives.\n\n");
        // kind + value -> "source (xN)"
        Map<String, String> findings = new LinkedHashMap<String, String>();
        Map<String, Integer> counts = new HashMap<String, Integer>();
        int[] filteredNoise = new int[1];
        try {
            List<String> notes = new ArrayList<String>();
            for (Dex dex : loadDexes(apk, notes)) {
                for (String s : dex.strings) {
                    scanSecrets(s, dex.name, findings, counts, filteredNoise);
                    if (findings.size() >= MAX_FINDINGS) break;
                }
            }
            ZipFile zip = new ZipFile(apk);
            try {
                byte[] arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
                if (arsc != null) {
                    for (String s : parseArscPools(arsc).allStrings()) {
                        scanSecrets(s, "resources.arsc", findings, counts, filteredNoise);
                        if (findings.size() >= MAX_FINDINGS) break;
                    }
                }
                int assetFiles = 0;
                long assetBytes = 0;
                for (ZipEntry e : listEntries(zip)) {
                    if (findings.size() >= MAX_FINDINGS) break;
                    String name = e.getName();
                    if (e.isDirectory() || !name.startsWith("assets/")) continue;
                    if (e.getSize() < 0 || e.getSize() > MAX_ASSET_SCAN_FILE_BYTES) continue;
                    if (assetFiles >= MAX_ASSET_SCAN_FILES
                            || assetBytes > MAX_ASSET_SCAN_TOTAL_BYTES) {
                        sb.append("Note: assets scan capped at ").append(MAX_ASSET_SCAN_FILES)
                                .append(" files / ").append(humanBytes(MAX_ASSET_SCAN_TOTAL_BYTES))
                                .append(".\n");
                        break;
                    }
                    byte[] bytes = readEntry(zip, name, MAX_ASSET_SCAN_FILE_BYTES);
                    if (bytes == null || looksBinary(bytes)) continue;
                    assetFiles++;
                    assetBytes += bytes.length;
                    scanSecrets(new String(bytes, StandardCharsets.UTF_8), name,
                            findings, counts, filteredNoise);
                }
            } finally {
                zip.close();
            }
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        if (findings.isEmpty()) {
            sb.append("No URLs, keys, tokens, emails, or IPs matched the patterns.\n");
        } else {
            Map<String, List<String>> byKind = new TreeMap<String, List<String>>();
            for (Map.Entry<String, String> en : findings.entrySet()) {
                int sep = en.getKey().indexOf('\n');
                String kind = en.getKey().substring(0, sep);
                String value = en.getKey().substring(sep + 1);
                List<String> list = byKind.get(kind);
                if (list == null) {
                    list = new ArrayList<String>();
                    byKind.put(kind, list);
                }
                int n = counts.containsKey(en.getKey()) ? counts.get(en.getKey()) : 1;
                list.add(oneLine(value, 200) + "   [" + en.getValue()
                        + (n > 1 ? ", x" + n : "") + "]");
            }
            for (Map.Entry<String, List<String>> en : byKind.entrySet()) {
                sb.append(en.getKey()).append(" (").append(en.getValue().size()).append("):\n");
                for (String line : en.getValue()) sb.append("  ").append(line).append('\n');
                sb.append('\n');
            }
            if (findings.size() >= MAX_FINDINGS) {
                sb.append("Findings capped at ").append(MAX_FINDINGS).append(".\n");
            }
        }
        if (filteredNoise[0] > 0) {
            sb.append("(").append(filteredNoise[0])
                    .append(" schema/namespace URLs filtered as noise.)\n");
        }
        return capOutput(sb.toString());
    }

    private static void scanSecrets(String text, String source,
                                    Map<String, String> findings,
                                    Map<String, Integer> counts, int[] filteredNoise) {
        if (text == null || text.length() < 4) return;
        String capped = text.length() > 200000 ? text.substring(0, 200000) : text;
        for (SecretPattern sp : SECRET_PATTERNS) {
            if (findings.size() >= MAX_FINDINGS) return;
            Matcher m = sp.pattern.matcher(capped);
            int guard = 0;
            while (m.find() && guard < 100) {
                guard++;
                String value = sp.group > 0 && m.groupCount() >= sp.group
                        ? m.group(sp.group) : m.group();
                if (value == null || value.length() == 0) continue;
                if ("URL".equals(sp.kind) && isNoiseUrl(value)) {
                    filteredNoise[0]++;
                    continue;
                }
                if ("IPv4 address".equals(sp.kind) && !isPlausibleIp(value)) continue;
                String key = sp.kind + "\n" + value;
                if (!findings.containsKey(key)) {
                    if (findings.size() >= MAX_FINDINGS) return;
                    findings.put(key, source);
                    counts.put(key, 1);
                } else {
                    counts.put(key, counts.get(key) + 1);
                }
            }
        }
    }

    private static boolean looksBinary(byte[] bytes) {
        int sample = Math.min(bytes.length, 4096);
        int control = 0;
        for (int i = 0; i < sample; i++) {
            int c = bytes[i] & 0xff;
            if (c == 0) return true;
            if (c < 0x09 || (c > 0x0d && c < 0x20)) control++;
        }
        return sample > 0 && control * 10 > sample;
    }

    // ==================================================================
    // Anti-tamper / packer scan
    // ==================================================================

    private static final String[] PACKER_LIB_MARKERS = {
            "libjiagu", "libshell", "libdexhelper", "libprotect", "libsecexe",
            "libsecmain", "libsecshield", "libtup", "libexec", "libexecmain",
            "libtosprotection", "libnesec", "libnqshield", "libmobisec",
            "libbaiduprotect", "libsgmain", "libsgsecuritybody", "libaliprotect",
            "libcovault", "libddog", "libxloader", "libapp-protect", "libshella",
            "libshellx", "libfdog", "libkdp", "libchaosvmp", "libvmp", "libencrypt",
            "libDexHelper", "libguard", "libshield", "libpacker", "libprotecttencent",
            "libshell-super", "libshell-jiagu", "libjiagu_x86", "libjiagu_a64",
    };

    private static final String[][] TAMPER_STRING_CATEGORIES = {
            {"Root detection", "magisk", "supersu", "superuser", "/system/xbin/su",
                    "/system/bin/su", "rootbeer", "isrooted", "checkroot", "busybox",
                    "kingroot", "su binary", "test-keys"},
            {"Debug detection", "isdebuggerconnected", "waitfordebugger", "jdwp",
                    "android.os.debug", "debug.isdebugger", "ptrace", "tracerpid"},
            {"Emulator detection", "goldfish", "ranchu", "qemu", "genymotion",
                    "sdk_gphone", "emulator", "vbox86", "nox", "bluestacks", "ldplayer"},
            {"Signature / integrity check", "getsigningcertificates", "getsignatures",
                    "signinginfo", "signature hash", "checksignature", "verify signature",
                    "play integrity", "safetynet", "integrity check", "tamper",
                    "app signature", "certificatedigest"},
            {"Hooking framework detection", "frida", "xposed", "substrate", "gum-js-loop",
                    "lsposed", "edxposed", "zygisk", "riru", "dobby", "shadowhook"},
            {"Packer / protector strings", "jiagu", "bangcle", "secneo", "tencent protect",
                    "ijiami", "apkprotect", "dexprotector", "promon", "arxan",
                    "appdome", "guardsquare", "dexguard", "obfuscator"},
    };

    /**
     * Heuristic anti-tamper/packer scan: known packer native libraries,
     * root/debug/emulator/signature-check/hooking strings in dex+arsc,
     * large or dex-like assets that may hold an encrypted payload,
     * native library inventory, multidex count, signing-block presence,
     * and the debuggable flag via PackageManager (needs a Context;
     * pass null to skip that part). String presence only suggests a
     * check exists - libraries ship these strings too, and a real
     * check can hide behind obfuscation/native code this scan misses.
     */
    public static String antiTamperScan(File apk, Context context) {
        StringBuilder sb = new StringBuilder();
        sb.append("Anti-tamper / packer scan: ").append(apk.getName()).append('\n');
        sb.append("Heuristic only: a string's presence suggests, never proves, a check.\n\n");
        int signals = 0;
        try {
            ZipFile zip = new ZipFile(apk);
            List<ZipEntry> entries;
            List<String> nativeLibs = new ArrayList<String>();
            List<String> packerLibs = new ArrayList<String>();
            List<String> suspiciousAssets = new ArrayList<String>();
            int dexCount = 0;
            boolean hasV1Signature = false;
            try {
                entries = listEntries(zip);
                for (ZipEntry e : entries) {
                    String name = e.getName();
                    String lower = name.toLowerCase(Locale.US);
                    if (isDexName(name)) dexCount++;
                    if (isSignatureEntry(name) && !name.toUpperCase(Locale.US)
                            .endsWith("MANIFEST.MF")) {
                        hasV1Signature = true;
                    }
                    if (lower.startsWith("lib/") && lower.endsWith(".so")) {
                        nativeLibs.add(name + " (" + humanBytes(Math.max(e.getSize(), 0)) + ")");
                        for (String marker : PACKER_LIB_MARKERS) {
                            if (lower.contains(marker.toLowerCase(Locale.US))) {
                                packerLibs.add(name);
                                break;
                            }
                        }
                    }
                    if (lower.startsWith("assets/") && !e.isDirectory()) {
                        boolean payloadLike = lower.endsWith(".dat") || lower.endsWith(".bin")
                                || lower.endsWith(".dex") || lower.endsWith(".jar")
                                || lower.endsWith(".zip") || lower.endsWith(".so")
                                || lower.endsWith(".enc") || lower.endsWith(".payload");
                        if (payloadLike && e.getSize() > 100 * 1024) {
                            suspiciousAssets.add(name + " (" + humanBytes(e.getSize())
                                    + ") - possible encrypted/packed payload");
                        } else if (lower.endsWith(".dex") || lower.endsWith(".jar")) {
                            suspiciousAssets.add(name + " (" + humanBytes(Math.max(e.getSize(), 0))
                                    + ") - code outside classes*.dex");
                        }
                    }
                }
            } finally {
                zip.close();
            }

            sb.append("Dex files: ").append(dexCount)
                    .append(dexCount > 1 ? " (multidex)" : "").append('\n');
            sb.append("V1 (JAR) signature files: ").append(hasV1Signature ? "present" : "none")
                    .append('\n');
            sb.append("APK signing block (V2/V3): ")
                    .append(hasSigningBlock(apk) ? "magic found in file tail" : "not found")
                    .append('\n');

            if (context != null) {
                try {
                    PackageManager pm = context.getPackageManager();
                    PackageInfo info = pm.getPackageArchiveInfo(apk.getAbsolutePath(), 0);
                    if (info != null && info.applicationInfo != null) {
                        ApplicationInfo ai = info.applicationInfo;
                        boolean debuggable = (ai.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;
                        sb.append("Package: ").append(info.packageName)
                                .append("  version: ").append(info.versionName)
                                .append("  targetSdk: ").append(ai.targetSdkVersion).append('\n');
                        sb.append("Debuggable: ").append(debuggable ? "YES" : "no").append('\n');
                        if (debuggable) signals++;
                    } else {
                        sb.append("PackageManager could not parse this APK archive.\n");
                    }
                } catch (RuntimeException e) {
                    sb.append("Debuggable check failed: ").append(e.getMessage()).append('\n');
                }
            } else {
                sb.append("Debuggable: unknown (no Context supplied)\n");
            }

            sb.append("\nNative libraries (").append(nativeLibs.size()).append("):\n");
            if (nativeLibs.isEmpty()) sb.append("  (none - pure Java/Kotlin app)\n");
            for (int i = 0; i < nativeLibs.size() && i < 100; i++) {
                sb.append("  ").append(nativeLibs.get(i)).append('\n');
            }
            if (nativeLibs.size() > 100) {
                sb.append("  ... and ").append(nativeLibs.size() - 100).append(" more\n");
            }
            if (!packerLibs.isEmpty()) {
                signals += packerLibs.size();
                sb.append("\nKnown packer/protector libraries:\n");
                for (String lib : packerLibs) sb.append("  ").append(lib).append('\n');
            }
            if (!suspiciousAssets.isEmpty()) {
                signals += suspiciousAssets.size();
                sb.append("\nSuspicious assets:\n");
                for (int i = 0; i < suspiciousAssets.size() && i < 50; i++) {
                    sb.append("  ").append(suspiciousAssets.get(i)).append('\n');
                }
            }

            // String categories across dex + arsc.
            List<String> allStrings = new ArrayList<String>();
            List<String> notes = new ArrayList<String>();
            for (Dex dex : loadDexes(apk, notes)) allStrings.addAll(dex.strings);
            ZipFile zip2 = new ZipFile(apk);
            try {
                byte[] arsc = readEntry(zip2, "resources.arsc", MAX_ARSC_BYTES);
                if (arsc != null) allStrings.addAll(parseArscPools(arsc).allStrings());
                byte[] manifest = readEntry(zip2, "AndroidManifest.xml", MAX_MANIFEST_BYTES);
                if (manifest != null) allStrings.addAll(parseManifestInfo(manifest).strings);
            } finally {
                zip2.close();
            }
            sb.append("\nString signals (scanned ").append(allStrings.size()).append(" strings):\n");
            for (String[] category : TAMPER_STRING_CATEGORIES) {
                Set<String> examples = new LinkedHashSet<String>();
                int hits = 0;
                for (String s : allStrings) {
                    if (s.length() == 0 || s.length() > 500) continue;
                    String lower = s.toLowerCase(Locale.US);
                    for (int k = 1; k < category.length; k++) {
                        if (lower.contains(category[k])) {
                            hits++;
                            if (examples.size() < 8) examples.add(oneLine(s, 140));
                            break;
                        }
                    }
                }
                sb.append("  ").append(category[0]).append(": ").append(hits)
                        .append(" matching string(s)\n");
                for (String ex : examples) sb.append("      \"").append(ex).append("\"\n");
                if (hits > 0) signals++;
            }
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        sb.append("\nSummary: ").append(signals).append(" signal group(s) found. ");
        if (signals == 0) {
            sb.append("No packer/root/debug/emulator/signature-check traces matched.\n");
        } else {
            sb.append("Review the items above; library code can cause false positives,\n");
            sb.append("and obfuscated/native checks can still be present unseen.\n");
        }
        return capOutput(sb.toString());
    }

    /** Searches the file tail for the APK Signing Block magic. */
    private static boolean hasSigningBlock(File apk) {
        byte[] magic = "APK Sig Block 42".getBytes(StandardCharsets.US_ASCII);
        RandomAccessFile raf = null;
        try {
            raf = new RandomAccessFile(apk, "r");
            long len = raf.length();
            long window = Math.min(len, 2L * 1024 * 1024);
            byte[] tail = new byte[(int) window];
            raf.seek(len - window);
            raf.readFully(tail);
            outer:
            for (int i = 0; i + magic.length <= tail.length; i++) {
                for (int j = 0; j < magic.length; j++) {
                    if (tail[i + j] != magic[j]) continue outer;
                }
                return true;
            }
            return false;
        } catch (IOException e) {
            return false;
        } finally {
            if (raf != null) {
                try {
                    raf.close();
                } catch (IOException ignored) {
                    // nothing useful to do on close failure
                }
            }
        }
    }

    // ==================================================================
    // Clone (same-length-or-shorter package rename)
    // ==================================================================

    private static final Pattern PACKAGE_PATTERN =
            Pattern.compile("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+");

    /**
     * Attempts a package rename by length-preserving string-pool
     * rewriting: every boundary-delimited occurrence of the old package
     * (dotted and slash forms) in AndroidManifest.xml, resources.arsc,
     * and each dex string pool is replaced in place, dex checksums are
     * repaired, and stale V1 signature entries are dropped. The new
     * package must be the same length or shorter than the old one -
     * longer names cannot fit the existing pools and throw.
     *
     * <p>{@code newLabel} replaces the manifest application label when
     * it is a literal string that fits, plus identical app-name strings
     * in resources.arsc; when the label is a @string reference or does
     * not fit, it is left unchanged (use the translation CSV tools to
     * edit the referenced string). The result MUST be re-signed (and
     * zipaligned) before installing, and may still fail or misbehave
     * if the old package survives in native code, encrypted strings,
     * provider authorities built at runtime, or split manifests. Dex
     * string sort order is not re-established, which ART usually
     * tolerates but strict verifiers may not.
     */
    public static File cloneAttempt(File apk, File destDir, String newPackage,
                                    String newLabel) throws IOException {
        if (newPackage == null || !PACKAGE_PATTERN.matcher(newPackage.trim()).matches()) {
            throw new IOException("New package name is not valid: " + newPackage
                    + " (expected like com.example.app)");
        }
        String target = newPackage.trim();
        ensureDir(destDir);
        Map<String, byte[]> replacements = new LinkedHashMap<String, byte[]>();
        String oldPackage;
        int totalReplaced = 0;
        ZipFile zip = new ZipFile(apk);
        try {
            byte[] manifest = readEntry(zip, "AndroidManifest.xml", MAX_MANIFEST_BYTES);
            if (manifest == null) throw new IOException("No AndroidManifest.xml in APK");
            ManifestInfo info = parseManifestInfo(manifest);
            oldPackage = info.packageName;
            if (oldPackage == null || oldPackage.length() == 0) {
                throw new IOException("Could not read the current package name from "
                        + "AndroidManifest.xml; clone aborted");
            }
            if (target.length() > oldPackage.length()) {
                throw new IOException("New package \"" + target + "\" (" + target.length()
                        + " chars) is longer than the current package \"" + oldPackage
                        + "\" (" + oldPackage.length() + " chars). Length-preserving pool "
                        + "rewriting needs a same-length or shorter name - pick a shorter "
                        + "package name.");
            }
            if (target.equals(oldPackage) && (newLabel == null || newLabel.length() == 0)) {
                throw new IOException("New package equals the current package; nothing to clone");
            }
            String oldSlash = oldPackage.replace('.', '/');
            String newSlash = target.replace('.', '/');

            // Manifest pool
            byte[] newManifest = manifest.clone();
            if (info.pool != null) {
                totalReplaced += rewritePool(newManifest, info.pool, oldPackage, target,
                        oldSlash, newSlash);
                if (newLabel != null && newLabel.length() > 0
                        && info.labelPoolIndex >= 0 && info.labelRaw != null
                        && !newLabel.equals(info.labelRaw)) {
                    // Only if the pool slot still holds the label text
                    // (package rewrite may have touched it in odd cases).
                    if (poolStringFits(info.pool, info.labelPoolIndex, newLabel)) {
                        replacePoolString(newManifest, info.pool, info.labelPoolIndex, newLabel);
                    }
                }
            }
            replacements.put("AndroidManifest.xml", newManifest);

            // resources.arsc pools
            byte[] arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
            if (arsc != null) {
                byte[] newArsc = arsc.clone();
                ArscData data = parseArscPools(newArsc);
                for (ArscPool pool : data.pools) {
                    totalReplaced += rewritePool(newArsc, pool, oldPackage, target,
                            oldSlash, newSlash);
                    if (newLabel != null && newLabel.length() > 0
                            && info.labelRaw != null && !newLabel.equals(info.labelRaw)) {
                        Set<Integer> doneOffsets = new HashSet<Integer>();
                        for (int i = 0; i < pool.strings.size(); i++) {
                            if (info.labelRaw.equals(pool.strings.get(i))
                                    && doneOffsets.add(pool.dataOff.get(i))
                                    && poolStringFits(pool, i, newLabel)) {
                                replacePoolString(newArsc, pool, i, newLabel);
                            }
                        }
                    }
                }
                replacements.put("resources.arsc", newArsc);
            }

            // Dex string pools + header repair
            List<String> dexNames = new ArrayList<String>();
            for (ZipEntry e : listEntries(zip)) {
                if (!e.isDirectory() && isDexName(e.getName())) dexNames.add(e.getName());
            }
            if (dexNames.size() > MAX_DEX_FILES) {
                throw new IOException("Too many dex files (" + dexNames.size() + ") to clone safely");
            }
            for (String dexName : dexNames) {
                byte[] dexBytes = readEntry(zip, dexName, MAX_DEX_BYTES);
                if (dexBytes == null) continue;
                Dex dex = parseDex(dexName, dexBytes);
                byte[] newDex = dexBytes.clone();
                Set<Integer> doneOffsets = new HashSet<Integer>();
                for (int i = 0; i < dex.strings.size(); i++) {
                    String s = dex.strings.get(i);
                    String replaced = replacePackageOccurrences(s, oldPackage, target,
                            oldSlash, newSlash);
                    if (replaced.equals(s)) continue;
                    int[] slot = i < dex.stringSlots.size() ? dex.stringSlots.get(i) : null;
                    if (slot == null || !doneOffsets.add(slot[0])) continue;
                    if (replaceDexString(newDex, slot, replaced)) totalReplaced++;
                }
                replacements.put(dexName, dexRepair(newDex));
            }
        } finally {
            zip.close();
        }
        if (totalReplaced == 0) {
            throw new IOException("No occurrences of package " + oldPackage
                    + " could be rewritten; clone aborted");
        }
        File dest = uniqueFile(destDir, safeFilePart(baseName(apk)) + "_clone.apk");
        copyZip(apk, dest, replacements, new EntryFilter() {
            @Override
            public boolean accept(String name) {
                return !isSignatureEntry(name);
            }
        });
        return dest;
    }

    /** Rewrites package occurrences in one pool; returns replacement count. */
    private static int rewritePool(byte[] data, ArscPool pool, String oldPkg, String newPkg,
                                   String oldSlash, String newSlash) {
        int count = 0;
        Set<Integer> doneOffsets = new HashSet<Integer>();
        for (int i = 0; i < pool.strings.size(); i++) {
            String s = pool.strings.get(i);
            String replaced = replacePackageOccurrences(s, oldPkg, newPkg, oldSlash, newSlash);
            if (replaced.equals(s)) continue;
            if (!doneOffsets.add(pool.dataOff.get(i))) continue;
            if (replacePoolString(data, pool, i, replaced)) count++;
        }
        return count;
    }

    /**
     * Replaces boundary-delimited occurrences of the old package in
     * dotted and slash form. A boundary is a character that cannot be
     * part of a package segment, so com.example inside com.example2 is
     * left alone, while Lcom/example/Foo; and content://com.example.x
     * are rewritten.
     */
    private static String replacePackageOccurrences(String s, String oldPkg, String newPkg,
                                                    String oldSlash, String newSlash) {
        String out = replaceBounded(s, oldPkg, newPkg);
        out = replaceBounded(out, oldSlash, newSlash);
        return out;
    }

    private static String replaceBounded(String s, String oldPart, String newPart) {
        if (oldPart.length() == 0 || !s.contains(oldPart)) return s;
        StringBuilder sb = new StringBuilder(s.length());
        int from = 0;
        while (true) {
            int at = s.indexOf(oldPart, from);
            if (at < 0) {
                sb.append(s.substring(from));
                break;
            }
            int after = at + oldPart.length();
            boolean leftOk = at == 0 || !isPackageChar(s.charAt(at - 1))
                    || s.charAt(at - 1) == 'L' && at == 1;
            boolean rightOk = after >= s.length() || !isPackageChar(s.charAt(after));
            if (leftOk && rightOk) {
                sb.append(s, from, at).append(newPart);
                from = after;
            } else {
                sb.append(s, from, at + 1);
                from = at + 1;
            }
        }
        return sb.toString();
    }

    private static boolean isPackageChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$';
    }

    // ==================================================================
    // Translation CSV export / import
    // ==================================================================

    /**
     * Exports every resources.arsc pool string as CSV:
     * {@code index,original,translation} with translation empty.
     * Index is the global position across all pools in file order and
     * is the key {@link #translationCsvImport} uses - do not reorder
     * rows or edit the original column. Note this includes resource
     * key/type names and file paths, not only user-visible text;
     * translate only the rows that are real UI strings.
     */
    public static String translationCsvExport(File apk) {
        StringBuilder sb = new StringBuilder();
        sb.append("index,original,translation\n");
        try {
            ZipFile zip = new ZipFile(apk);
            try {
                byte[] arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
                if (arsc == null) {
                    sb.append("# no resources.arsc in this APK\n");
                    return sb.toString();
                }
                ArscData data = parseArscPools(arsc);
                int index = 0;
                for (ArscPool pool : data.pools) {
                    for (String s : pool.strings) {
                        if (index >= MAX_CSV_ROWS) {
                            sb.append("# truncated at ").append(MAX_CSV_ROWS).append(" rows\n");
                            return capOutput(sb.toString());
                        }
                        sb.append(index).append(',')
                                .append(csvField(s)).append(",\n");
                        index++;
                    }
                }
            } finally {
                zip.close();
            }
        } catch (IOException e) {
            sb.append("# cannot read APK: ").append(oneLine(e.getMessage(), 200)).append('\n');
        }
        return capOutput(sb.toString());
    }

    /**
     * Applies a translation CSV (as produced by
     * {@link #translationCsvExport}) to the APK's resources.arsc and
     * returns the modified arsc bytes (same length as the original).
     * Rows with an empty translation are skipped. Every non-empty
     * translation must fit the original string's encoded pool slot
     * (same-or-shorter encoded length) - if any row does not fit, or
     * its original column no longer matches this APK, the whole import
     * throws and nothing is applied, so a partial translation is never
     * silently produced. The caller writes the bytes back into the
     * APK (replacing resources.arsc) and re-signs.
     */
    public static byte[] translationCsvImport(File apk, String csv) throws IOException {
        if (csv == null || csv.trim().length() == 0) {
            throw new IOException("Translation CSV is empty");
        }
        byte[] arsc;
        ZipFile zip = new ZipFile(apk);
        try {
            arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
        } finally {
            zip.close();
        }
        if (arsc == null) throw new IOException("No resources.arsc in this APK");
        ArscData data = parseArscPools(arsc);
        // Flatten pools with a global index -> (pool, local index) map.
        List<ArscPool> flatPools = new ArrayList<ArscPool>();
        List<Integer> flatLocal = new ArrayList<Integer>();
        for (ArscPool pool : data.pools) {
            for (int i = 0; i < pool.strings.size(); i++) {
                flatPools.add(pool);
                flatLocal.add(i);
            }
        }
        List<List<String>> rows = parseCsv(csv);
        if (rows.size() > MAX_CSV_ROWS + 1) {
            throw new IOException("CSV has too many rows (" + rows.size() + ")");
        }
        // Validate everything before modifying a single byte.
        Map<Integer, String> planned = new LinkedHashMap<Integer, String>();
        List<String> problems = new ArrayList<String>();
        for (List<String> row : rows) {
            if (row.size() < 3) continue;
            String first = row.get(0).trim();
            if (first.length() == 0 || first.startsWith("#")
                    || "index".equalsIgnoreCase(first)) {
                continue;
            }
            int index;
            try {
                index = Integer.parseInt(first);
            } catch (NumberFormatException e) {
                problems.add("bad index \"" + oneLine(first, 40) + "\"");
                continue;
            }
            String translation = row.get(2);
            if (translation.length() == 0) continue;
            if (index < 0 || index >= flatPools.size()) {
                problems.add("index " + index + " out of range (0.."
                        + (flatPools.size() - 1) + ")");
                continue;
            }
            ArscPool pool = flatPools.get(index);
            int local = flatLocal.get(index);
            String original = row.get(1);
            if (!original.equals(pool.strings.get(local))) {
                problems.add("index " + index + " original does not match this APK (CSV: \""
                        + oneLine(original, 60) + "\", APK: \""
                        + oneLine(pool.strings.get(local), 60)
                        + "\") - re-export from this APK first");
                continue;
            }
            if (!poolStringFits(pool, local, translation)) {
                problems.add("index " + index + " translation \"" + oneLine(translation, 60)
                        + "\" does not fit the original slot (\""
                        + oneLine(original, 60)
                        + "\"); shorten it to the same encoded length or less");
                continue;
            }
            planned.put(index, translation);
        }
        if (!problems.isEmpty()) {
            StringBuilder msg = new StringBuilder("Translation import aborted, nothing applied. ");
            msg.append(problems.size()).append(" problem row(s):");
            for (int i = 0; i < problems.size() && i < 10; i++) {
                msg.append("\n- ").append(problems.get(i));
            }
            if (problems.size() > 10) msg.append("\n- ... and ").append(problems.size() - 10).append(" more");
            throw new IOException(msg.toString());
        }
        if (planned.isEmpty()) {
            throw new IOException("No rows with a translation to apply");
        }
        // Detect shared pool slots (deduplicated strings) with conflicts.
        Map<Integer, String> byOffset = new HashMap<Integer, String>();
        for (Map.Entry<Integer, String> en : planned.entrySet()) {
            ArscPool pool = flatPools.get(en.getKey());
            int offset = pool.dataOff.get(flatLocal.get(en.getKey()));
            String prev = byOffset.get(offset);
            if (prev != null && !prev.equals(en.getValue())) {
                throw new IOException("Rows sharing one pooled string (offset " + offset
                        + ") have different translations; make them identical");
            }
            byOffset.put(offset, en.getValue());
        }
        byte[] out = arsc.clone();
        Set<Integer> doneOffsets = new HashSet<Integer>();
        for (Map.Entry<Integer, String> en : planned.entrySet()) {
            ArscPool pool = flatPools.get(en.getKey());
            int local = flatLocal.get(en.getKey());
            if (!doneOffsets.add(pool.dataOff.get(local))) continue;
            if (!replacePoolString(out, pool, local, en.getValue())) {
                throw new IOException("Failed to write translation at index " + en.getKey());
            }
        }
        return out;
    }

    private static String csvField(String s) {
        boolean needsQuotes = s.contains(",") || s.contains("\"")
                || s.contains("\n") || s.contains("\r");
        if (!needsQuotes) return s;
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    /** RFC-4180-style CSV parser (quoted fields, embedded commas/newlines). */
    private static List<List<String>> parseCsv(String csv) {
        List<List<String>> rows = new ArrayList<List<String>>();
        List<String> row = new ArrayList<String>();
        StringBuilder field = new StringBuilder();
        boolean inQuotes = false;
        int i = 0;
        int n = csv.length();
        while (i < n) {
            char c = csv.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < n && csv.charAt(i + 1) == '"') {
                        field.append('"');
                        i += 2;
                    } else {
                        inQuotes = false;
                        i++;
                    }
                } else {
                    field.append(c);
                    i++;
                }
            } else if (c == '"' && field.length() == 0) {
                inQuotes = true;
                i++;
            } else if (c == ',') {
                row.add(field.toString());
                field.setLength(0);
                i++;
            } else if (c == '\r' || c == '\n') {
                if (c == '\r' && i + 1 < n && csv.charAt(i + 1) == '\n') i++;
                row.add(field.toString());
                field.setLength(0);
                rows.add(row);
                row = new ArrayList<String>();
                i++;
                if (rows.size() > MAX_CSV_ROWS + 1) return rows;
            } else {
                field.append(c);
                i++;
            }
        }
        if (field.length() > 0 || !row.isEmpty()) {
            row.add(field.toString());
            rows.add(row);
        }
        return rows;
    }

    // ==================================================================
    // Resource shrinker report / copy
    // ==================================================================

    /**
     * Reports res/ entries grouped by resource type with sizes, the
     * largest entries, and a heuristic likely-unused list: res files
     * whose resource name (and full path) appear nowhere in the
     * resources.arsc strings. Compiled resources normally have their
     * key name in arsc, so this mainly flags orphan files that are not
     * in the resource table at all. It is NOT a reference-graph
     * analysis (that is what R8/aapt shrink does): a file flagged here
     * could still be loaded by path/reflection, and truly unused
     * compiled resources will not be flagged. The reclaimable total
     * is a heuristic estimate of compressed bytes.
     */
    public static String shrinkerReport(File apk) {
        StringBuilder sb = new StringBuilder();
        sb.append("Resource shrink report: ").append(apk.getName()).append('\n');
        sb.append("Likely-unused = heuristic (name/path absent from arsc strings),\n");
        sb.append("not a reference-graph analysis. Verify before removing.\n\n");
        try {
            ZipFile zip = new ZipFile(apk);
            try {
                List<ZipEntry> entries = listEntries(zip);
                Map<String, long[]> byType = new TreeMap<String, long[]>(); // count, raw, compressed
                List<ZipEntry> resEntries = new ArrayList<ZipEntry>();
                long apkRaw = 0;
                for (ZipEntry e : entries) {
                    if (e.isDirectory()) continue;
                    apkRaw += Math.max(e.getSize(), 0);
                    String name = e.getName();
                    if (!name.startsWith("res/")) continue;
                    resEntries.add(e);
                    String type = resourceTypeOf(name);
                    long[] agg = byType.get(type);
                    if (agg == null) {
                        agg = new long[3];
                        byType.put(type, agg);
                    }
                    agg[0]++;
                    agg[1] += Math.max(e.getSize(), 0);
                    agg[2] += Math.max(e.getCompressedSize(), 0);
                }
                sb.append("APK entries: ").append(entries.size())
                        .append(", uncompressed total ").append(humanBytes(apkRaw)).append('\n');
                sb.append("res/ entries: ").append(resEntries.size()).append("\n\n");
                sb.append("By resource type (count, raw, compressed):\n");
                for (Map.Entry<String, long[]> en : byType.entrySet()) {
                    long[] a = en.getValue();
                    sb.append(String.format(Locale.US, "  %-16s %6d  %10s  %10s%n",
                            en.getKey(), a[0], humanBytes(a[1]), humanBytes(a[2])));
                }

                List<ZipEntry> largest = new ArrayList<ZipEntry>(resEntries);
                Collections.sort(largest, new Comparator<ZipEntry>() {
                    @Override
                    public int compare(ZipEntry a, ZipEntry b) {
                        long d = Math.max(b.getCompressedSize(), 0)
                                - Math.max(a.getCompressedSize(), 0);
                        return d > 0 ? 1 : (d < 0 ? -1 : 0);
                    }
                });
                sb.append("\nLargest res entries (compressed):\n");
                for (int i = 0; i < largest.size() && i < 30; i++) {
                    ZipEntry e = largest.get(i);
                    sb.append("  ").append(humanBytes(Math.max(e.getCompressedSize(), 0)))
                            .append("  ").append(e.getName())
                            .append("  (raw ").append(humanBytes(Math.max(e.getSize(), 0)))
                            .append(")\n");
                }

                Set<String> arscStrings = new HashSet<String>();
                byte[] arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
                if (arsc != null) arscStrings.addAll(parseArscPools(arsc).allStrings());
                List<ZipEntry> likelyUnused = new ArrayList<ZipEntry>();
                long reclaimable = 0;
                for (ZipEntry e : resEntries) {
                    String name = e.getName();
                    String resName = resourceNameOf(name);
                    if (resName.length() == 0) continue;
                    if (!arscStrings.contains(resName) && !arscStrings.contains(name)) {
                        likelyUnused.add(e);
                        reclaimable += Math.max(e.getCompressedSize(), 0);
                    }
                }
                sb.append("\nLikely unused (heuristic): ").append(likelyUnused.size())
                        .append(" file(s), estimated reclaimable ")
                        .append(humanBytes(reclaimable)).append(" compressed\n");
                Collections.sort(likelyUnused, new Comparator<ZipEntry>() {
                    @Override
                    public int compare(ZipEntry a, ZipEntry b) {
                        long d = Math.max(b.getCompressedSize(), 0)
                                - Math.max(a.getCompressedSize(), 0);
                        return d > 0 ? 1 : (d < 0 ? -1 : 0);
                    }
                });
                for (int i = 0; i < likelyUnused.size() && i < 100; i++) {
                    ZipEntry e = likelyUnused.get(i);
                    sb.append("  ").append(e.getName()).append("  (")
                            .append(humanBytes(Math.max(e.getCompressedSize(), 0)))
                            .append(")\n");
                }
                if (likelyUnused.size() > 100) {
                    sb.append("  ... and ").append(likelyUnused.size() - 100).append(" more\n");
                }
                if (arsc == null) {
                    sb.append("\nNote: no resources.arsc, so every res name looks unused -\n");
                    sb.append("the heuristic is meaningless for this file.\n");
                }
            } finally {
                zip.close();
            }
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        return capOutput(sb.toString());
    }

    private static String resourceTypeOf(String resPath) {
        // res/drawable-xxhdpi/icon.png -> drawable
        String rest = resPath.substring(4);
        int slash = rest.indexOf('/');
        String dir = slash >= 0 ? rest.substring(0, slash) : rest;
        int dash = dir.indexOf('-');
        return dash >= 0 ? dir.substring(0, dash) : dir;
    }

    private static String resourceNameOf(String resPath) {
        int slash = resPath.lastIndexOf('/');
        String file = slash >= 0 ? resPath.substring(slash + 1) : resPath;
        if (file.endsWith(".9.png")) return file.substring(0, file.length() - 6);
        int dot = file.lastIndexOf('.');
        return dot > 0 ? file.substring(0, dot) : file;
    }

    /**
     * Writes a copy of the APK without the named entries (exact zip
     * entry names, e.g. from {@link #shrinkerReport}). Compression
     * method of remaining entries is preserved. The copy must be
     * re-signed before installing; removing a referenced resource
     * will crash the app when that resource is loaded.
     */
    public static File shrinkCopy(File apk, File destDir, List<String> removeEntries)
            throws IOException {
        ensureDir(destDir);
        final Set<String> remove = new HashSet<String>();
        if (removeEntries != null) {
            for (String name : removeEntries) {
                if (name != null && name.trim().length() > 0) remove.add(name.trim());
            }
        }
        if (remove.isEmpty()) throw new IOException("No entries selected for removal");
        // Refuse to strip the structural essentials by accident.
        for (String name : remove) {
            if ("AndroidManifest.xml".equals(name) || "resources.arsc".equals(name)
                    || isDexName(name)) {
                throw new IOException("Refusing to remove essential entry: " + name);
            }
        }
        File dest = uniqueFile(destDir, safeFilePart(baseName(apk)) + "_shrunk.apk");
        int written = copyZip(apk, dest, null, new EntryFilter() {
            @Override
            public boolean accept(String name) {
                return !remove.contains(name);
            }
        });
        if (written == 0) {
            // Should not happen after the essential-entry guard.
            dest.delete();
            throw new IOException("Shrink copy would be empty; aborted");
        }
        return dest;
    }

    // ==================================================================
    // Project extract / rebuild
    // ==================================================================

    /**
     * Unzips the APK into a project folder (zip-slip safe, capped)
     * and writes {@code pakra-project.txt} metadata beside the
     * extracted files. {@code destDir} is the project folder itself;
     * if it already exists and is non-empty, a fresh subfolder named
     * after the APK is created inside it instead of overwriting.
     * Returns the actual project folder. Extracted resources are the
     * compiled forms (binary XML, arsc) - this is not an apktool
     * decode, and {@link #rebuildProject} output needs re-signing.
     */
    public static File extractProject(File apk, File destDir) throws IOException {
        ensureDir(destDir);
        File project = destDir;
        String[] existing = destDir.list();
        if (existing != null && existing.length > 0) {
            project = uniqueFile(destDir, safeFilePart(baseName(apk)) + "_project");
            ensureDir(project);
        }
        String canonicalRoot = project.getCanonicalPath();
        int files = 0;
        long totalBytes = 0;
        List<String> topEntries = new ArrayList<String>();
        ZipFile zip = new ZipFile(apk);
        try {
            for (ZipEntry e : listEntries(zip)) {
                String name = e.getName().replace('\\', '/');
                if (name.length() == 0) continue;
                if (topEntries.size() < 200) topEntries.add(name);
                File out = new File(project, name);
                String canonicalOut = out.getCanonicalPath();
                if (!canonicalOut.equals(canonicalRoot)
                        && !canonicalOut.startsWith(canonicalRoot + File.separator)) {
                    throw new IOException("Unsafe zip entry path rejected: " + e.getName());
                }
                if (e.isDirectory() || name.endsWith("/")) {
                    ensureDir(out);
                    continue;
                }
                if (files >= MAX_EXTRACT_FILES) {
                    throw new IOException("Too many entries to extract safely (>"
                            + MAX_EXTRACT_FILES + ")");
                }
                if (e.getSize() > MAX_EXTRACT_FILE_BYTES) {
                    throw new IOException(name + " exceeds the per-file extract cap ("
                            + humanBytes(MAX_EXTRACT_FILE_BYTES) + ")");
                }
                File parent = out.getParentFile();
                if (parent != null) ensureDir(parent);
                InputStream in = zip.getInputStream(e);
                try {
                    OutputStream fos = new FileOutputStream(out);
                    try {
                        byte[] buf = new byte[65536];
                        long fileBytes = 0;
                        int r;
                        while ((r = in.read(buf)) != -1) {
                            fileBytes += r;
                            totalBytes += r;
                            if (fileBytes > MAX_EXTRACT_FILE_BYTES
                                    || totalBytes > MAX_EXTRACT_TOTAL_BYTES) {
                                throw new IOException("Extract size cap exceeded at " + name);
                            }
                            fos.write(buf, 0, r);
                        }
                    } finally {
                        fos.close();
                    }
                } finally {
                    in.close();
                }
                if (e.getTime() > 0) out.setLastModified(e.getTime());
                files++;
            }
        } finally {
            zip.close();
        }
        StringBuilder meta = new StringBuilder();
        meta.append("Pakra project\n");
        meta.append("Source APK: ").append(apk.getName())
                .append(" (").append(humanBytes(apk.length())).append(")\n");
        meta.append("Extracted: ").append(new Date()).append('\n');
        meta.append("Files: ").append(files)
                .append(", total ").append(humanBytes(totalBytes)).append('\n');
        meta.append("Note: compiled resources (binary XML / resources.arsc), not an\n");
        meta.append("apktool decode. Rebuilt APKs must be re-signed before installing.\n");
        meta.append("This metadata file is excluded when rebuilding.\n\nEntries:\n");
        for (String name : topEntries) meta.append("  ").append(name).append('\n');
        File metaFile = new File(project, "pakra-project.txt");
        Files.write(metaFile.toPath(), meta.toString().getBytes(StandardCharsets.UTF_8));
        return project;
    }

    /**
     * Zips a project folder back into an APK at {@code destApk}.
     * AndroidManifest.xml, resources.arsc, and dex files come first;
     * {@code .so} libraries are STORED uncompressed (so they can be
     * mapped/extracted as before), everything else is DEFLATED, and
     * {@code pakra-project.txt} metadata is excluded. The result is
     * unsigned - re-sign (and zipalign) before installing. Symlinks
     * are skipped rather than followed.
     */
    public static File rebuildProject(File projectDir, File destApk) throws IOException {
        if (projectDir == null || !projectDir.isDirectory()) {
            throw new IOException("Project folder does not exist: " + projectDir);
        }
        if (destApk == null) throw new IOException("Destination APK is null");
        File parent = destApk.getAbsoluteFile().getParentFile();
        if (parent != null) ensureDir(parent);
        // Collect files iteratively (no recursion depth surprises).
        List<File> files = new ArrayList<File>();
        List<File> stack = new ArrayList<File>();
        stack.add(projectDir);
        long totalBytes = 0;
        while (!stack.isEmpty()) {
            File dir = stack.remove(stack.size() - 1);
            File[] children = dir.listFiles();
            if (children == null) continue;
            Arrays.sort(children, new Comparator<File>() {
                @Override
                public int compare(File a, File b) {
                    return a.getName().compareTo(b.getName());
                }
            });
            for (File child : children) {
                if (Files.isSymbolicLink(child.toPath())) continue;
                if (child.isDirectory()) {
                    stack.add(child);
                } else if (child.isFile()) {
                    String rel = relativePath(projectDir, child);
                    if ("pakra-project.txt".equals(rel)) continue;
                    if (destApk.getCanonicalPath().equals(child.getCanonicalPath())) continue;
                    files.add(child);
                    totalBytes += child.length();
                    if (files.size() > MAX_EXTRACT_FILES
                            || totalBytes > MAX_EXTRACT_TOTAL_BYTES) {
                        throw new IOException("Project exceeds rebuild caps ("
                                + MAX_EXTRACT_FILES + " files / "
                                + humanBytes(MAX_EXTRACT_TOTAL_BYTES) + ")");
                    }
                }
            }
        }
        if (files.isEmpty()) throw new IOException("Project folder contains no files");
        final String rootPath = projectDir.getCanonicalPath();
        Collections.sort(files, new Comparator<File>() {
            @Override
            public int compare(File a, File b) {
                String ra = relativePath(new File(rootPath), a);
                String rb = relativePath(new File(rootPath), b);
                int pa = rebuildPriority(ra);
                int pb = rebuildPriority(rb);
                if (pa != pb) return pa - pb;
                return ra.compareTo(rb);
            }
        });
        OutputStream fos = new FileOutputStream(destApk);
        ZipOutputStream out = new ZipOutputStream(fos);
        try {
            Set<String> seen = new HashSet<String>();
            for (File file : files) {
                String rel = relativePath(projectDir, file);
                if (!seen.add(rel)) continue;
                ZipEntry entry = new ZipEntry(rel);
                entry.setTime(file.lastModified());
                if (rel.toLowerCase(Locale.US).endsWith(".so")) {
                    CRC32 crc = new CRC32();
                    InputStream in = new FileInputStream(file);
                    try {
                        byte[] buf = new byte[65536];
                        int r;
                        while ((r = in.read(buf)) != -1) crc.update(buf, 0, r);
                    } finally {
                        in.close();
                    }
                    entry.setMethod(ZipEntry.STORED);
                    entry.setSize(file.length());
                    entry.setCompressedSize(file.length());
                    entry.setCrc(crc.getValue());
                    out.putNextEntry(entry);
                    copyFileData(file, out);
                } else {
                    entry.setMethod(ZipEntry.DEFLATED);
                    out.putNextEntry(entry);
                    copyFileData(file, out);
                }
                out.closeEntry();
            }
        } finally {
            out.close();
        }
        return destApk;
    }

    private static int rebuildPriority(String rel) {
        if ("AndroidManifest.xml".equals(rel)) return 0;
        if ("resources.arsc".equals(rel)) return 1;
        if (isDexName(rel)) return 2;
        return 3;
    }

    private static String relativePath(File root, File file) {
        try {
            String rootPath = root.getCanonicalPath();
            String filePath = file.getCanonicalPath();
            if (filePath.startsWith(rootPath + File.separator)) {
                return filePath.substring(rootPath.length() + 1)
                        .replace(File.separatorChar, '/');
            }
        } catch (IOException ignored) {
            // fall through to name-only path
        }
        return file.getName();
    }

    private static void copyFileData(File file, OutputStream out) throws IOException {
        InputStream in = new FileInputStream(file);
        try {
            byte[] buf = new byte[65536];
            int r;
            while ((r = in.read(buf)) != -1) out.write(buf, 0, r);
        } finally {
            in.close();
        }
    }

    // ==================================================================
    // DEX header repair
    // ==================================================================

    /**
     * Repairs the dex header fields that can be recomputed from the
     * file itself: file_size (set to the actual length), header_size
     * (112), endian_tag (0x12345678), the SHA-1 signature over
     * bytes[32..], and the Adler32 checksum over bytes[12..]. Returns
     * a repaired copy; the input is not modified. This fixes headers
     * after in-place string edits - it cannot resurrect truncated or
     * corrupted data sections. Throws when the input is too small or
     * lacks dex magic.
     */
    public static byte[] dexRepair(byte[] dex) throws IOException {
        if (dex == null || dex.length < 112) {
            throw new IOException("Dex data too small to repair ("
                    + (dex == null ? 0 : dex.length) + " bytes, need at least 112)");
        }
        if (!(dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'x' && dex[3] == '\n'
                && dex[7] == 0)) {
            throw new IOException("Not a dex file (bad magic)");
        }
        byte[] out = dex.clone();
        put32(out, 32, out.length);      // file_size
        put32(out, 36, 112);             // header_size
        put32(out, 40, 0x12345678L);     // endian_tag
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(out, 32, out.length - 32);
            byte[] signature = sha1.digest();
            System.arraycopy(signature, 0, out, 12, 20);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("SHA-1 unavailable: " + e.getMessage());
        }
        Adler32 adler = new Adler32();
        adler.update(out, 12, out.length - 12);
        put32(out, 8, adler.getValue()); // checksum
        return out;
    }

    /** Describes what {@link #dexRepair} would change, without applying it. */
    public static String dexRepairReport(byte[] dex) {
        StringBuilder sb = new StringBuilder();
        sb.append("Dex header repair report\n");
        if (dex == null || dex.length < 112) {
            return sb.append("Too small to be a dex (")
                    .append(dex == null ? 0 : dex.length).append(" bytes).\n").toString();
        }
        boolean magicOk = dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'x'
                && dex[3] == '\n' && dex[7] == 0;
        sb.append("Magic: ").append(magicOk ? "dex\\n" : "BAD")
                .append(new String(dex, 4, 3, StandardCharsets.US_ASCII))
                .append("  length: ").append(dex.length).append(" bytes\n");
        if (!magicOk) {
            return sb.append("Repair would refuse this input.\n").toString();
        }
        long fileSize = u32(dex, 32);
        long headerSize = u32(dex, 36);
        long endian = u32(dex, 40);
        sb.append("file_size: ").append(fileSize)
                .append(fileSize == dex.length ? " (ok)" : " -> " + dex.length).append('\n');
        sb.append("header_size: ").append(headerSize)
                .append(headerSize == 112 ? " (ok)" : " -> 112").append('\n');
        sb.append("endian_tag: ").append(String.format(Locale.US, "0x%08x", endian))
                .append(endian == 0x12345678L ? " (ok)" : " -> 0x12345678").append('\n');
        try {
            byte[] repaired = dexRepair(dex);
            boolean sigOk = Arrays.equals(
                    Arrays.copyOfRange(dex, 12, 32), Arrays.copyOfRange(repaired, 12, 32));
            boolean sumOk = u32(dex, 8) == u32(repaired, 8);
            sb.append("SHA-1 signature: ").append(sigOk ? "ok" : "stale -> recomputed").append('\n');
            sb.append("Adler32 checksum: ").append(sumOk ? "ok" : "stale -> recomputed").append('\n');
        } catch (IOException e) {
            sb.append("Repair failed: ").append(e.getMessage()).append('\n');
        }
        // Section sanity: table offsets must land inside the file.
        String[] sections = {"string_ids", "type_ids", "proto_ids", "field_ids",
                "method_ids", "class_defs"};
        int[] offsetsAt = {60, 68, 76, 84, 92, 100};
        int[] sizesAt = {56, 64, 72, 80, 88, 96};
        int[] entrySizes = {4, 4, 12, 8, 8, 32};
        for (int i = 0; i < sections.length; i++) {
            long size = u32(dex, sizesAt[i]);
            long off = u32(dex, offsetsAt[i]);
            boolean ok = size == 0 || (off > 0 && off + size * entrySizes[i] <= dex.length);
            sb.append(sections[i]).append(": ").append(size).append(" entries @")
                    .append(off).append(ok ? " (ok)" : " (OUT OF BOUNDS - repair cannot fix)")
                    .append('\n');
        }
        sb.append("Note: repair recomputes header fields only; truncated or corrupt\n");
        sb.append("data sections stay broken.\n");
        return sb.toString();
    }

    // ==================================================================
    // DEX / ARSC comparison
    // ==================================================================

    /**
     * Compares the dex contents of two APKs: string/type/method/field/
     * class counts and the capped sets added in B / removed from A.
     * Comparison is by content (signatures and descriptors), so dex
     * reordering alone does not show up as churn.
     */
    public static String dexCompare(File apkA, File apkB) {
        StringBuilder sb = new StringBuilder();
        sb.append("Dex compare\n  A: ").append(apkA.getName())
                .append("\n  B: ").append(apkB.getName()).append("\n\n");
        try {
            List<String> notesA = new ArrayList<String>();
            List<String> notesB = new ArrayList<String>();
            List<Dex> a = loadDexes(apkA, notesA);
            List<Dex> b = loadDexes(apkB, notesB);
            sb.append("Dex files: A=").append(a.size()).append("  B=").append(b.size()).append('\n');
            compareSets(sb, "Classes", classSet(a), classSet(b));
            compareSets(sb, "Methods", methodSet(a), methodSet(b));
            compareSets(sb, "Fields", fieldSet(a), fieldSet(b));
            compareSets(sb, "Types", typeSet(a), typeSet(b));
            compareSets(sb, "Strings", stringSet(a), stringSet(b));
        } catch (IOException e) {
            sb.append("Cannot read APK: ").append(e.getMessage()).append('\n');
        }
        return capOutput(sb.toString());
    }

    private static Set<String> classSet(List<Dex> dexes) {
        Set<String> set = new TreeSet<String>();
        for (Dex d : dexes) {
            for (ClassDefInfo c : d.classes) {
                if (set.size() >= MAX_POOL_STRINGS) return set;
                set.add(descriptorToJava(c.desc));
            }
        }
        return set;
    }

    private static Set<String> methodSet(List<Dex> dexes) {
        Set<String> set = new TreeSet<String>();
        for (Dex d : dexes) {
            for (MethodRef m : d.methods) {
                if (set.size() >= MAX_POOL_STRINGS) return set;
                set.add(m.signature());
            }
        }
        return set;
    }

    private static Set<String> fieldSet(List<Dex> dexes) {
        Set<String> set = new TreeSet<String>();
        for (Dex d : dexes) {
            for (FieldRef f : d.fields) {
                if (set.size() >= MAX_POOL_STRINGS) return set;
                set.add(descriptorToJava(f.classDesc) + "." + f.name
                        + " : " + descriptorToJava(f.typeDesc));
            }
        }
        return set;
    }

    private static Set<String> typeSet(List<Dex> dexes) {
        Set<String> set = new TreeSet<String>();
        for (Dex d : dexes) {
            for (String t : d.types) {
                if (set.size() >= MAX_POOL_STRINGS) return set;
                set.add(descriptorToJava(t));
            }
        }
        return set;
    }

    private static Set<String> stringSet(List<Dex> dexes) {
        Set<String> set = new TreeSet<String>();
        for (Dex d : dexes) {
            for (String s : d.strings) {
                if (set.size() >= MAX_POOL_STRINGS) return set;
                if (s.length() > 0) set.add(s);
            }
        }
        return set;
    }

    private static void compareSets(StringBuilder sb, String label,
                                    Set<String> a, Set<String> b) {
        Set<String> added = new TreeSet<String>(b);
        added.removeAll(a);
        Set<String> removed = new TreeSet<String>(a);
        removed.removeAll(b);
        sb.append(label).append(": A=").append(a.size()).append("  B=").append(b.size())
                .append("  added in B=").append(added.size())
                .append("  removed from A=").append(removed.size()).append('\n');
        int shown = 0;
        for (String s : added) {
            if (shown++ >= 100) break;
            sb.append("  + ").append(oneLine(s, 200)).append('\n');
        }
        if (added.size() > 100) sb.append("  + ... ").append(added.size() - 100).append(" more\n");
        shown = 0;
        for (String s : removed) {
            if (shown++ >= 100) break;
            sb.append("  - ").append(oneLine(s, 200)).append('\n');
        }
        if (removed.size() > 100) {
            sb.append("  - ... ").append(removed.size() - 100).append(" more\n");
        }
        sb.append('\n');
    }

    /**
     * Compares resources.arsc string pools of two APKs: pool/string
     * counts and capped added/removed string sets. This compares pool
     * contents, not resource ids or values per configuration.
     */
    public static String arscCompare(File apkA, File apkB) {
        StringBuilder sb = new StringBuilder();
        sb.append("resources.arsc compare\n  A: ").append(apkA.getName())
                .append("\n  B: ").append(apkB.getName()).append("\n\n");
        try {
            ArscData a = loadArsc(apkA);
            ArscData b = loadArsc(apkB);
            if (a == null) sb.append("A has no resources.arsc\n");
            if (b == null) sb.append("B has no resources.arsc\n");
            if (a == null || b == null) return sb.toString();
            sb.append("Pools: A=").append(a.pools.size())
                    .append("  B=").append(b.pools.size()).append('\n');
            Set<String> setA = new TreeSet<String>();
            for (String s : a.allStrings()) {
                if (setA.size() >= MAX_POOL_STRINGS) break;
                if (s.length() > 0) setA.add(s);
            }
            Set<String> setB = new TreeSet<String>();
            for (String s : b.allStrings()) {
                if (setB.size() >= MAX_POOL_STRINGS) break;
                if (s.length() > 0) setB.add(s);
            }
            compareSets(sb, "Arsc strings (unique)", setA, setB);
            sb.append("Total pool strings (with duplicates): A=").append(a.totalStrings())
                    .append("  B=").append(b.totalStrings()).append('\n');
        } catch (IOException e) {
            sb.append("Cannot read APK: ").append(e.getMessage()).append('\n');
        }
        return capOutput(sb.toString());
    }

    private static ArscData loadArsc(File apk) throws IOException {
        ZipFile zip = new ZipFile(apk);
        try {
            byte[] arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
            return arsc == null ? null : parseArscPools(arsc);
        } finally {
            zip.close();
        }
    }

    // ==================================================================
    // Resource-id / arsc string search
    // ==================================================================

    /**
     * Searches resources.arsc. With a text query, lists pool strings
     * containing it. With a hex resource id (e.g. {@code 0x7f0a001f}),
     * additionally walks the resource table (package/type/entry) on a
     * best-effort basis to resolve the id to its type, key name, and
     * value for the configurations present. The id mapping is partial:
     * complex (bag) values, style/attr references, and library package
     * overlays are reported raw rather than fully resolved.
     */
    public static String arscSearchById(File apk, String query) {
        StringBuilder sb = new StringBuilder();
        String q = query == null ? "" : query.trim();
        sb.append("resources.arsc search: ").append(q.length() == 0 ? "(empty)" : q).append('\n');
        if (q.length() == 0) {
            return sb.append("Enter text, or a hex id like 0x7f0a001f.\n").toString();
        }
        byte[] arsc;
        try {
            ZipFile zip = new ZipFile(apk);
            try {
                arsc = readEntry(zip, "resources.arsc", MAX_ARSC_BYTES);
            } finally {
                zip.close();
            }
        } catch (IOException e) {
            return sb.append("Cannot read APK: ").append(e.getMessage()).append('\n').toString();
        }
        if (arsc == null) return sb.append("No resources.arsc in this APK.\n").toString();
        ArscData data = parseArscPools(arsc);

        Long resourceId = parseResourceId(q);
        if (resourceId != null) {
            long id = resourceId;
            int pkgId = (int) (id >>> 24) & 0xff;
            int typeId = (int) (id >>> 16) & 0xff;
            int entryId = (int) id & 0xffff;
            sb.append(String.format(Locale.US,
                    "Id 0x%08x = package 0x%02x, type 0x%02x, entry 0x%04x (%d)%n",
                    id, pkgId, typeId, entryId, entryId));
            resolveResourceId(sb, arsc, data, pkgId, typeId, entryId);
            sb.append('\n');
        }
        // Text search across pools (also catches the hex text itself).
        String qLower = q.toLowerCase(Locale.US);
        int matches = 0;
        int globalIndex = 0;
        StringBuilder hits = new StringBuilder();
        for (int p = 0; p < data.pools.size(); p++) {
            ArscPool pool = data.pools.get(p);
            for (int i = 0; i < pool.strings.size(); i++) {
                String s = pool.strings.get(i);
                if (s.length() > 0 && s.toLowerCase(Locale.US).contains(qLower)) {
                    matches++;
                    if (matches <= MAX_LIST_LINES) {
                        hits.append("  pool ").append(p).append(" index ").append(i)
                                .append(" (global ").append(globalIndex).append("): \"")
                                .append(oneLine(s, 200)).append("\"\n");
                    }
                }
                globalIndex++;
            }
        }
        sb.append("Pool strings containing \"").append(q).append("\": ")
                .append(matches).append('\n');
        sb.append(hits);
        if (matches > MAX_LIST_LINES) {
            sb.append("  ... list capped at ").append(MAX_LIST_LINES).append('\n');
        }
        if (resourceId == null) {
            sb.append("\nTip: a hex id like 0x7f0a001f also resolves package/type/entry.\n");
        }
        return capOutput(sb.toString());
    }

    private static Long parseResourceId(String q) {
        String t = q.trim().toLowerCase(Locale.US);
        if (t.startsWith("@")) t = t.substring(1);
        if (t.startsWith("0x")) t = t.substring(2);
        if (t.length() < 6 || t.length() > 8) return null;
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return null;
        }
        try {
            return Long.parseLong(t, 16);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /**
     * Best-effort ResTable walk: finds the package chunk with the
     * requested id, then its type/key pools and ResTable_type chunks
     * for the requested type, and decodes the entry value(s).
     */
    private static void resolveResourceId(StringBuilder sb, byte[] b, ArscData data,
                                          int pkgId, int typeId, int entryId) {
        // Global value pool is the first pool in the table.
        ArscPool globalPool = data.pools.isEmpty() ? null : data.pools.get(0);
        int tableHeader = u16(b, 2);
        long tableSize = u32(b, 4);
        if (tableHeader < 8 || tableSize > b.length) {
            sb.append("Resource table header malformed; id mapping unavailable.\n");
            return;
        }
        int pos = tableHeader;
        boolean foundPackage = false;
        int guard = 0;
        while (pos + 8 <= tableSize && guard < 10000) {
            guard++;
            int type = u16(b, pos);
            int headerSize = u16(b, pos + 2);
            long size = u32(b, pos + 4);
            if (headerSize < 8 || size < 8 || pos + size > b.length) break;
            if (type == 0x0200 && headerSize >= 288) { // ResTable_package
                long id = u32(b, pos + 8);
                if (id == pkgId) {
                    foundPackage = true;
                    resolveInPackage(sb, b, pos, (int) size, headerSize,
                            globalPool, typeId, entryId);
                }
            }
            pos += (int) size;
        }
        if (!foundPackage) {
            sb.append("No package chunk with id 0x")
                    .append(Integer.toHexString(pkgId))
                    .append(" (library/framework ids resolve in their own package).\n");
        }
    }

    private static void resolveInPackage(StringBuilder sb, byte[] b, int pkgOff, int pkgSize,
                                         int pkgHeaderSize, ArscPool globalPool,
                                         int typeId, int entryId) {
        // Package name: 128 UTF-16 chars at +12.
        StringBuilder pkgName = new StringBuilder();
        for (int i = 0; i < 128; i++) {
            int ch = u16(b, pkgOff + 12 + i * 2);
            if (ch <= 0) break;
            pkgName.append((char) ch);
        }
        long typeStringsOff = u32(b, pkgOff + 268);
        long keyStringsOff = u32(b, pkgOff + 276);
        long typeIdOffset = pkgHeaderSize >= 288 ? u32(b, pkgOff + 284) : 0;
        sb.append("Package: ").append(pkgName.length() == 0 ? "(unnamed)" : pkgName)
                .append("  typeIdOffset=").append(typeIdOffset).append('\n');
        ArscPool typePool = poolAt(b, pkgOff + (int) typeStringsOff);
        ArscPool keyPool = poolAt(b, pkgOff + (int) keyStringsOff);
        int effectiveType = typeId - (int) typeIdOffset;
        String typeName = (typePool != null && effectiveType >= 1
                && effectiveType - 1 < typePool.strings.size())
                ? typePool.strings.get(effectiveType - 1) : null;
        sb.append("Type: ").append(typeName == null ? "(unknown)" : typeName)
                .append(" (id ").append(typeId).append(")\n");

        int pos = pkgOff + pkgHeaderSize;
        int end = pkgOff + pkgSize;
        int configs = 0;
        int guard = 0;
        while (pos + 8 <= end && guard < 100000) {
            guard++;
            int type = u16(b, pos);
            int headerSize = u16(b, pos + 2);
            long size = u32(b, pos + 4);
            if (headerSize < 8 || size < 8 || pos + size > end) break;
            if (type == 0x0201 && headerSize >= 20) { // ResTable_type
                int chunkTypeId = u8(b, pos + 8);
                if (chunkTypeId == effectiveType) {
                    long entryCount = u32(b, pos + 12);
                    long entriesStart = u32(b, pos + 16);
                    if (entryId < entryCount) {
                        long rel = u32(b, pos + headerSize + entryId * 4);
                        if (rel != 0xffffffffL && rel >= 0) {
                            int entryOff = pos + (int) entriesStart + (int) rel;
                            if (configs < 10) {
                                describeEntry(sb, b, entryOff, keyPool, globalPool, configs);
                            }
                            configs++;
                        }
                    }
                }
            }
            pos += (int) size;
        }
        if (configs == 0) {
            sb.append("Entry ").append(entryId)
                    .append(" not present for this type in any configuration.\n");
        } else if (configs > 10) {
            sb.append("... and ").append(configs - 10).append(" more configuration(s).\n");
        }
    }

    private static ArscPool poolAt(byte[] b, int off) {
        if (off < 0 || off + 8 > b.length || u16(b, off) != 0x0001) return null;
        long size = u32(b, off + 4);
        if (size < 28 || off + size > b.length) return null;
        return parseStringPool(b, off, (int) size);
    }

    private static void describeEntry(StringBuilder sb, byte[] b, int entryOff,
                                      ArscPool keyPool, ArscPool globalPool, int configIndex) {
        if (entryOff < 0 || entryOff + 8 > b.length) {
            sb.append("  config ").append(configIndex).append(": entry out of bounds\n");
            return;
        }
        int entrySize = u16(b, entryOff);
        int flags = u16(b, entryOff + 2);
        long keyIndex = u32(b, entryOff + 4);
        String key = (keyPool != null && keyIndex >= 0
                && keyIndex < keyPool.strings.size())
                ? keyPool.strings.get((int) keyIndex) : "(key#" + keyIndex + ")";
        sb.append("  config ").append(configIndex).append(": key=").append(key);
        if ((flags & 0x0001) != 0) { // FLAG_COMPLEX (bag: style/array/attr)
            long parent = u32(b, entryOff + 8);
            long count = u32(b, entryOff + 12);
            sb.append(String.format(Locale.US,
                    "  complex/bag value (parent=0x%08x, %d map entries; not fully resolved)%n",
                    parent, count));
            return;
        }
        int valueOff = entryOff + Math.max(entrySize, 8);
        if (valueOff + 8 > b.length) {
            sb.append("  value out of bounds\n");
            return;
        }
        int dataType = u8(b, valueOff + 3);
        long data = u32(b, valueOff + 4);
        sb.append("  value=").append(describeValue(dataType, data, globalPool)).append('\n');
    }

    private static String describeValue(int dataType, long data, ArscPool globalPool) {
        switch (dataType) {
            case 0x00:
                return "(null/undefined)";
            case 0x01:
                return String.format(Locale.US, "@0x%08x (reference)", data);
            case 0x02:
                return String.format(Locale.US, "?0x%08x (attribute reference)", data);
            case 0x03:
                if (globalPool != null && data >= 0 && data < globalPool.strings.size()) {
                    return "\"" + oneLine(globalPool.strings.get((int) data), 200) + "\"";
                }
                return "string#" + data + " (pool index out of range)";
            case 0x04:
                return Float.intBitsToFloat((int) data) + " (float)";
            case 0x05:
                return String.format(Locale.US, "0x%08x (dimension, raw)", data);
            case 0x06:
                return String.format(Locale.US, "0x%08x (fraction, raw)", data);
            case 0x10:
                return data + " (int)";
            case 0x11:
                return String.format(Locale.US, "0x%x (int hex)", data);
            case 0x12:
                return (data != 0) + " (boolean)";
            case 0x1c:
            case 0x1d:
            case 0x1e:
            case 0x1f:
                return String.format(Locale.US, "#%08x (color)", data);
            default:
                return String.format(Locale.US, "type 0x%02x data 0x%08x (raw)",
                        dataType, data);
        }
    }

    // ==================================================================
    // Split bundle merge (APKS / XAPK / APKM)
    // ==================================================================

    /**
     * Merges a split bundle (APKS/XAPK/APKM: a zip of base + split
     * APKs) into one APK. The base APK is identified by name
     * (contains "base" without config/abi/dpi/lang markers) or, failing
     * that, as the largest contained APK. Entries are taken base-first
     * with splits overlaying duplicates, except AndroidManifest.xml
     * and resources.arsc, which always come from the base (a split's
     * copies would break the merged package). V1 signature entries are
     * dropped; {@code .obb} expansion files and bundle metadata are
     * not merged.
     *
     * <p>The result MUST be re-signed before installing. Honest
     * limits: the base manifest may still declare split requirements
     * ({@code requiredSplitTypes} / {@code splitTypes}) that make
     * Android refuse a single-APK install, language/density split
     * resources referenced only from a split's arsc will be missing,
     * and native libraries for other ABIs are included as-is. When it
     * installs, it behaves as the base app with split payloads folded
     * in - it is not identical to a bundletool universal APK.
     */
    public static File mergeSplits(File bundle, File destDir) throws IOException {
        ensureDir(destDir);
        // 1) Inventory contained APKs.
        List<String> apkNames = new ArrayList<String>();
        Map<String, Long> apkSizes = new HashMap<String, Long>();
        ZipFile bundleZip = new ZipFile(bundle);
        try {
            for (ZipEntry e : listEntries(bundleZip)) {
                String lower = e.getName().toLowerCase(Locale.US);
                if (!e.isDirectory() && lower.endsWith(".apk")) {
                    apkNames.add(e.getName());
                    apkSizes.put(e.getName(), Math.max(e.getSize(), 0));
                }
            }
        } finally {
            bundleZip.close();
        }
        if (apkNames.isEmpty()) {
            throw new IOException("No .apk files inside " + bundle.getName()
                    + " - not an APKS/XAPK/APKM split bundle");
        }
        if (apkNames.size() == 1) {
            throw new IOException("Bundle contains a single APK (" + apkNames.get(0)
                    + "); nothing to merge - extract and use it directly");
        }
        if (apkNames.size() > MAX_SPLIT_APKS) {
            throw new IOException("Too many split APKs (" + apkNames.size()
                    + " > " + MAX_SPLIT_APKS + ")");
        }
        String baseName = pickBaseApk(apkNames, apkSizes);
        List<String> ordered = new ArrayList<String>();
        ordered.add(baseName);
        List<String> splits = new ArrayList<String>(apkNames);
        splits.remove(baseName);
        Collections.sort(splits);
        ordered.addAll(splits);

        // 2) Extract splits to temp files so each can be opened as a zip.
        File tmpDir = new File(destDir, ".pakra-merge-" + System.currentTimeMillis());
        ensureDir(tmpDir);
        List<File> splitFiles = new ArrayList<File>();
        List<ZipFile> splitZips = new ArrayList<ZipFile>();
        try {
            ZipFile src = new ZipFile(bundle);
            try {
                int i = 0;
                for (String name : ordered) {
                    ZipEntry e = src.getEntry(name);
                    if (e == null) continue;
                    if (e.getSize() > MAX_SPLIT_BYTES) {
                        throw new IOException(name + " exceeds the split size cap ("
                                + humanBytes(MAX_SPLIT_BYTES) + ")");
                    }
                    File tmp = new File(tmpDir, "split_" + (i++) + ".apk");
                    InputStream in = src.getInputStream(e);
                    try {
                        OutputStream fos = new FileOutputStream(tmp);
                        try {
                            byte[] buf = new byte[65536];
                            long total = 0;
                            int r;
                            while ((r = in.read(buf)) != -1) {
                                total += r;
                                if (total > MAX_SPLIT_BYTES) {
                                    throw new IOException(name + " exceeds the split size cap");
                                }
                                fos.write(buf, 0, r);
                            }
                        } finally {
                            fos.close();
                        }
                    } finally {
                        in.close();
                    }
                    splitFiles.add(tmp);
                }
            } finally {
                src.close();
            }
            for (File f : splitFiles) splitZips.add(new ZipFile(f));

            // 3) Decide the winning source per entry: base first, splits
            // overlay, but manifest/arsc always from the base.
            Map<String, Integer> winner = new LinkedHashMap<String, Integer>();
            Map<String, ZipEntry> winnerEntry = new HashMap<String, ZipEntry>();
            for (int s = 0; s < splitZips.size(); s++) {
                for (ZipEntry e : listEntries(splitZips.get(s))) {
                    String name = e.getName();
                    if (e.isDirectory() || isSignatureEntry(name)) continue;
                    boolean baseOnly = "AndroidManifest.xml".equals(name)
                            || "resources.arsc".equals(name);
                    if (baseOnly && s != 0) continue;
                    if (baseOnly && winner.containsKey(name)) continue;
                    winner.put(name, s); // later splits overlay earlier ones
                    winnerEntry.put(name, e);
                }
            }
            if (!winner.containsKey("AndroidManifest.xml")) {
                throw new IOException("Base APK " + baseName + " has no AndroidManifest.xml");
            }
            if (winner.size() > MAX_ZIP_ENTRIES) {
                throw new IOException("Merged APK would have too many entries");
            }
            // Deterministic order: manifest, arsc, dex, then the rest.
            List<String> names = new ArrayList<String>(winner.keySet());
            Collections.sort(names, new Comparator<String>() {
                @Override
                public int compare(String a, String b) {
                    int pa = rebuildPriority(a);
                    int pb = rebuildPriority(b);
                    if (pa != pb) return pa - pb;
                    return a.compareTo(b);
                }
            });
            File dest = uniqueFile(destDir, safeFilePart(baseName(bundle)) + "_merged.apk");
            OutputStream fos = new FileOutputStream(dest);
            ZipOutputStream out = new ZipOutputStream(fos);
            try {
                for (String name : names) {
                    int s = winner.get(name);
                    writeZipEntry(out, splitZips.get(s), winnerEntry.get(name), null);
                }
            } finally {
                out.close();
            }
            return dest;
        } finally {
            for (ZipFile z : splitZips) {
                try {
                    z.close();
                } catch (IOException ignored) {
                    // best-effort cleanup
                }
            }
            for (File f : splitFiles) f.delete();
            tmpDir.delete();
        }
    }

    private static String pickBaseApk(List<String> apkNames, Map<String, Long> sizes) {
        String best = null;
        for (String name : apkNames) {
            String lower = name.toLowerCase(Locale.US);
            String file = lower.substring(lower.lastIndexOf('/') + 1);
            boolean looksSplit = file.contains("config.") || file.contains("split_config")
                    || file.contains(".config") || file.contains("abi") && file.contains("split");
            if (file.contains("base") && !looksSplit) {
                if (best == null
                        || sizes.get(name) > sizes.get(best)) {
                    best = name;
                }
            }
        }
        if (best != null) return best;
        // Fallback: the largest APK is almost always the base.
        for (String name : apkNames) {
            if (best == null || sizes.get(name) > sizes.get(best)) best = name;
        }
        return best;
    }
}
