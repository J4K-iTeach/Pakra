package com.j4k.pakra;

import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PermissionInfo;
import android.content.pm.ProviderInfo;
import android.content.pm.ServiceInfo;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Defensive, read-only APK / bundle parsers for Pakra's APK tools:
 * binary AndroidManifest.xml (AXML) decoding, resources.arsc string
 * pools, DEX headers/classes/strings, native library ELF headers,
 * permission risk and component reports (PackageManager archive
 * info), AAB/APKS/XAPK/APKM bundle listings, zipalign checking,
 * APK-to-APK comparison, and safe resource extraction.
 *
 * <p>Contract: every report method returns human-readable text and
 * never throws for a malformed, truncated, or hostile file - bad
 * input produces an error note inside the returned text instead of
 * a crash. All parsing is bounds-checked with hard caps on entry
 * size, counts, decoded characters, and output length, so a crafted
 * APK cannot OOM the app. Only {@link #extractResources} throws
 * {@link IOException}, because the caller needs to know whether
 * files actually landed on disk.
 *
 * <p>All methods do file IO and must be called off the UI thread.
 * This class is intentionally independent: it does not reuse any
 * other Pakra analyzer, so it can be dropped in on its own.
 */
public final class ApkParsers {

    private ApkParsers() {
    }

    // ---- Hard caps (defence against malformed / hostile files) ----
    private static final long MAX_MANIFEST_BYTES = 32L * 1024 * 1024;
    private static final long MAX_ARSC_BYTES = 128L * 1024 * 1024;
    private static final long MAX_DEX_BYTES = 128L * 1024 * 1024;
    private static final int MAX_POOL_STRINGS = 500_000;
    private static final int MAX_POOL_CHARS = 32_000_000;
    private static final int MAX_SINGLE_STRING_CHARS = 200_000;
    private static final int MAX_OUTPUT_CHARS = 4_000_000;
    private static final int MAX_ARSC_LINES = 20_000;
    private static final int MAX_DEX_CLASS_LINES = 10_000;
    private static final int MAX_DEX_STRING_LINES = 10_000;
    private static final int MAX_LIST_LINES = 5_000;
    private static final int MAX_DIFF_LINES = 200;
    private static final int MAX_ZIP_ENTRIES = 500_000;
    private static final int MAX_EXTRACT_FILES = 100_000;
    private static final long MAX_EXTRACT_FILE_BYTES = 256L * 1024 * 1024;
    private static final long MAX_EXTRACT_TOTAL_BYTES = 512L * 1024 * 1024;

    private static final String ANDROID_NS =
            "http://schemas.android.com/apk/res/android";

    // ==================================================================
    // 1. Binary AndroidManifest.xml (AXML) -> readable XML text
    // ==================================================================

    /**
     * Decodes the binary {@code AndroidManifest.xml} inside an APK
     * into indented, readable XML text. Handles UTF-8 and UTF-16
     * string pools, the resource map, namespace prefixes, and typed
     * attribute values (string / int / bool / reference / dimension /
     * fraction / float / color). View-only: the returned text is a
     * decoding for inspection, editing it does not change the APK.
     * Never throws; malformed input yields an error note.
     */
    public static String manifestXml(File apk) {
        try {
            byte[] data = readEntryBytes(apk, "AndroidManifest.xml",
                    MAX_MANIFEST_BYTES);
            if (looksLikeTextXml(data)) {
                String text = new String(data, StandardCharsets.UTF_8);
                return manifestHeader(apk, -1, -1)
                        + "\nNote: this manifest is already plain text "
                        + "XML (not binary AXML), shown as stored.\n\n"
                        + truncateText(text, MAX_OUTPUT_CHARS);
            }
            return parseAxml(apk, data);
        } catch (Exception e) {
            return errorText("AndroidManifest.xml", apk, e)
                    + "\nHint: AAB files store the manifest as protobuf "
                    + "(base/manifest/AndroidManifest.xml), not binary "
                    + "AXML, so it cannot be decoded here.\n";
        }
    }

    private static String manifestHeader(File apk, int poolStrings,
                                         int resourceMapEntries) {
        StringBuilder out = new StringBuilder();
        out.append("<!-- Pakra view-only decoding of the binary ")
                .append("AndroidManifest.xml in ")
                .append(apk == null ? "?" : apk.getName())
                .append(". Editing this text does not change the APK; ")
                .append("use APK edit/inject + re-sign to modify it. -->\n");
        if (poolStrings >= 0) {
            out.append("<!-- String pool: ").append(poolStrings)
                    .append(" strings; resource map: ")
                    .append(resourceMapEntries).append(" entries. -->\n");
        }
        return out.toString();
    }

    private static boolean looksLikeTextXml(byte[] data) {
        int i = 0;
        // Skip a UTF-8 BOM if present.
        if (data.length >= 3
                && (data[0] & 0xFF) == 0xEF
                && (data[1] & 0xFF) == 0xBB
                && (data[2] & 0xFF) == 0xBF) {
            i = 3;
        }
        while (i < data.length && (data[i] == ' ' || data[i] == '\t'
                || data[i] == '\r' || data[i] == '\n')) {
            i++;
        }
        return i < data.length && data[i] == '<';
    }

    private static String parseAxml(File apk, byte[] data)
            throws IOException {
        if (data.length < 8) {
            throw new IOException("Manifest is only " + data.length
                    + " bytes, too small for binary XML.");
        }
        int fileType = u16(data, 0);
        if (fileType != 0x0003) {
            throw new IOException(String.format(Locale.US,
                    "Not binary AXML: first chunk type is 0x%04x, "
                            + "expected 0x0003.", fileType));
        }
        long declaredSize = u32(data, 4);
        int limit = data.length;
        if (declaredSize >= 8 && declaredSize < limit) {
            limit = (int) declaredSize;
        }

        StringPool pool = null;
        long[] resourceMap = new long[0];
        Map<String, String> prefixByUri = new HashMap<String, String>();
        List<String> pendingNamespaces = new ArrayList<String>();
        StringBuilder body = new StringBuilder();
        int depth = 0;
        int elements = 0;
        int unknownChunks = 0;
        boolean truncated = false;
        String parseNote = null;

        int offset = u16(data, 2); // file header size, normally 8
        if (offset < 8 || offset > limit) {
            offset = 8;
        }
        int iterations = 0;
        while (offset + 8 <= limit) {
            if (++iterations > 200_000) {
                parseNote = "Stopped after 200000 chunks (cap).";
                break;
            }
            int chunkType = u16(data, offset);
            int headerSize = u16(data, offset + 2);
            long chunkSizeLong = u32(data, offset + 4);
            if (chunkSizeLong < 8 || headerSize < 8
                    || headerSize > chunkSizeLong) {
                parseNote = "Malformed chunk header at offset " + offset
                        + " (type 0x" + Integer.toHexString(chunkType)
                        + ", headerSize " + headerSize + ", size "
                        + chunkSizeLong + "); stopped there.";
                break;
            }
            int chunkSize = (int) Math.min(chunkSizeLong,
                    (long) (limit - offset));
            if (chunkSizeLong > limit - offset) {
                parseNote = "Chunk at offset " + offset + " claims "
                        + chunkSizeLong + " bytes but only "
                        + (limit - offset) + " remain; parsed what fits.";
            }

            if (body.length() > MAX_OUTPUT_CHARS) {
                truncated = true;
                break;
            }

            switch (chunkType) {
                case 0x0001: // string pool
                    pool = parseStringPool(data, offset, chunkSize,
                            MAX_POOL_STRINGS);
                    break;
                case 0x0180: // resource map
                    resourceMap = parseResourceMap(data, offset,
                            headerSize, chunkSize);
                    break;
                case 0x0100: { // namespace start
                    if (chunkSize >= 24 && pool != null) {
                        String prefix = pool.get(i32(data, offset + 16));
                        String uri = pool.get(i32(data, offset + 20));
                        if (prefix != null && uri != null) {
                            prefixByUri.put(uri, prefix);
                            pendingNamespaces.add("xmlns:" + prefix
                                    + "=\"" + escapeXmlAttr(uri) + "\"");
                        }
                    }
                    break;
                }
                case 0x0101: { // namespace end
                    if (chunkSize >= 24 && pool != null) {
                        String uri = pool.get(i32(data, offset + 20));
                        if (uri != null) {
                            prefixByUri.remove(uri);
                        }
                    }
                    break;
                }
                case 0x0102: { // start element
                    if (pool == null) {
                        parseNote = "Element chunk before any string "
                                + "pool; cannot decode names.";
                        offset = limit;
                        break;
                    }
                    if (chunkSize < 36) {
                        parseNote = "Start-element chunk too small ("
                                + chunkSize + " bytes) at offset "
                                + offset + ".";
                        offset = limit;
                        break;
                    }
                    elements++;
                    if (depth > 500) {
                        parseNote = "Element nesting deeper than 500; "
                                + "treating the file as malformed.";
                        offset = limit;
                        break;
                    }
                    String tag = elementName(data, offset, pool,
                            prefixByUri);
                    List<String> attrs = new ArrayList<String>(
                            pendingNamespaces);
                    pendingNamespaces.clear();
                    int attrStart = u16(data, offset + 24);
                    int attrSize = u16(data, offset + 26);
                    int attrCount = u16(data, offset + 28);
                    if (attrSize < 20) {
                        attrSize = 20;
                    }
                    if (attrCount > 10_000) {
                        parseNote = "Element <" + tag + "> claims "
                                + attrCount + " attributes; capped.";
                        attrCount = 10_000;
                    }
                    int attrBase = offset + 16 + attrStart;
                    for (int i = 0; i < attrCount; i++) {
                        int at = attrBase + i * attrSize;
                        if (at < offset || at + 20 > offset + chunkSize
                                || at + 20 > limit) {
                            parseNote = "Attribute " + i + " of <" + tag
                                    + "> runs past its chunk; stopped "
                                    + "reading attributes.";
                            break;
                        }
                        attrs.add(attributeText(data, at, pool,
                                resourceMap, prefixByUri));
                    }
                    appendIndent(body, depth);
                    body.append('<').append(tag);
                    if (attrs.size() <= 2) {
                        for (String attr : attrs) {
                            body.append(' ').append(attr);
                        }
                        body.append(">\n");
                    } else {
                        for (String attr : attrs) {
                            body.append('\n');
                            appendIndent(body, depth + 2);
                            body.append(attr);
                        }
                        body.append(">\n");
                    }
                    depth++;
                    break;
                }
                case 0x0103: { // end element
                    if (pool != null && chunkSize >= 24) {
                        String tag = elementName(data, offset, pool,
                                prefixByUri);
                        depth = Math.max(0, depth - 1);
                        appendIndent(body, depth);
                        body.append("</").append(tag).append(">\n");
                    } else {
                        depth = Math.max(0, depth - 1);
                    }
                    break;
                }
                case 0x0104: { // CDATA text
                    if (pool != null && chunkSize >= 28) {
                        String text = pool.get(i32(data, offset + 16));
                        if (text != null && text.trim().length() > 0) {
                            appendIndent(body, depth);
                            body.append(escapeXmlText(text.trim()))
                                    .append('\n');
                        }
                    }
                    break;
                }
                default:
                    unknownChunks++;
                    break;
            }
            if (offset >= limit) {
                break;
            }
            offset += chunkSize;
        }

        StringBuilder out = new StringBuilder();
        out.append(manifestHeader(apk,
                pool == null ? 0 : pool.strings.size(),
                resourceMap.length));
        out.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        out.append(body);
        if (depth != 0) {
            out.append("<!-- Note: ").append(depth)
                    .append(" element(s) were never closed; the ")
                    .append("manifest may be truncated. -->\n");
        }
        if (truncated) {
            out.append("<!-- Output truncated at ")
                    .append(MAX_OUTPUT_CHARS)
                    .append(" characters (cap). -->\n");
        }
        if (parseNote != null) {
            out.append("<!-- Parse note: ").append(parseNote)
                    .append(" -->\n");
        }
        if (unknownChunks > 0) {
            out.append("<!-- Skipped ").append(unknownChunks)
                    .append(" unknown chunk(s). -->\n");
        }
        if (elements == 0) {
            out.append("<!-- No elements could be decoded. -->\n");
        }
        return out.toString();
    }

    /** Qualified element name for a start/end element chunk. */
    private static String elementName(byte[] data, int offset,
                                      StringPool pool,
                                      Map<String, String> prefixByUri)
            throws IOException {
        int nsIndex = i32(data, offset + 16);
        int nameIndex = i32(data, offset + 20);
        String name = pool.get(nameIndex);
        if (name == null || name.length() == 0) {
            name = "element_" + nameIndex;
        }
        String prefix = prefixForNs(pool.get(nsIndex), prefixByUri);
        return prefix == null ? name : prefix + ":" + name;
    }

    private static String prefixForNs(String uri,
                                      Map<String, String> prefixByUri) {
        if (uri == null || uri.length() == 0) {
            return null;
        }
        String prefix = prefixByUri.get(uri);
        if (prefix != null) {
            return prefix;
        }
        if (ANDROID_NS.equals(uri)) {
            return "android";
        }
        return null;
    }

    /** One {@code name="value"} attribute from a 20-byte attr record. */
    private static String attributeText(byte[] data, int at,
                                        StringPool pool,
                                        long[] resourceMap,
                                        Map<String, String> prefixByUri)
            throws IOException {
        int nsIndex = i32(data, at);
        int nameIndex = i32(data, at + 4);
        int rawIndex = i32(data, at + 8);
        int dataType = data[at + 15] & 0xFF;
        int valueData = i32(data, at + 16);

        String name = pool.get(nameIndex);
        if (name == null || name.length() == 0) {
            long resId = (nameIndex >= 0 && nameIndex < resourceMap.length)
                    ? resourceMap[nameIndex] : 0;
            String known = knownAndroidAttr(resId);
            if (known != null) {
                name = known;
            } else if (resId != 0) {
                name = String.format(Locale.US, "attr_0x%08x", resId);
            } else {
                name = "attr_" + nameIndex;
            }
        }
        String prefix = prefixForNs(pool.get(nsIndex), prefixByUri);
        String qualified = prefix == null ? name : prefix + ":" + name;
        String value = formatTypedValue(dataType, valueData,
                pool.get(rawIndex), pool);
        return qualified + "=\"" + escapeXmlAttr(value) + "\"";
    }

    private static long[] parseResourceMap(byte[] data, int offset,
                                           int headerSize, int chunkSize)
            throws IOException {
        int count = (chunkSize - headerSize) / 4;
        if (count < 0) {
            return new long[0];
        }
        if (count > MAX_POOL_STRINGS) {
            count = MAX_POOL_STRINGS;
        }
        long[] map = new long[count];
        for (int i = 0; i < count; i++) {
            map[i] = u32(data, offset + headerSize + i * 4);
        }
        return map;
    }

    /** A few android.R.attr ids, used only when the pool has no name. */
    private static String knownAndroidAttr(long resId) {
        if (resId == 0x01010001L) return "label";
        if (resId == 0x01010002L) return "icon";
        if (resId == 0x01010003L) return "name";
        if (resId == 0x0101000eL) return "enabled";
        if (resId == 0x0101000fL) return "debuggable";
        if (resId == 0x01010010L) return "exported";
        if (resId == 0x0101020cL) return "minSdkVersion";
        if (resId == 0x0101021bL) return "versionCode";
        if (resId == 0x0101021cL) return "versionName";
        if (resId == 0x01010270L) return "targetSdkVersion";
        return null;
    }

    /**
     * Formats a Res_value typed value. When the raw string form is
     * present for scalar types it is preferred, because that is the
     * text the author wrote (for example "16dp" or "true").
     */
    private static String formatTypedValue(int dataType, int data,
                                           String raw, StringPool pool) {
        switch (dataType) {
            case 0x00: // null
                return data == 1 ? "@empty" : "@null";
            case 0x01: // reference
                return formatReference(data, "@");
            case 0x02: // attribute reference
                return formatReference(data, "?");
            case 0x03: { // string
                String value = pool == null ? null : pool.get(data);
                if (value != null) {
                    return value;
                }
                return raw == null ? "" : raw;
            }
            case 0x04: // float
                if (raw != null) return raw;
                return trimFloat(Float.intBitsToFloat(data));
            case 0x05: // dimension
                if (raw != null) return raw;
                return formatComplex(data, DIMENSION_UNITS, false);
            case 0x06: // fraction
                if (raw != null) return raw;
                return formatComplex(data, FRACTION_UNITS, true);
            case 0x07: // dynamic reference
                return formatReference(data, "@");
            case 0x08: // dynamic attribute
                return formatReference(data, "?");
            case 0x10: // int decimal
                if (raw != null) return raw;
                return Integer.toString(data);
            case 0x11: // int hex
                if (raw != null) return raw;
                return String.format(Locale.US, "0x%08x", data);
            case 0x12: // boolean
                if (raw != null) return raw;
                return data != 0 ? "true" : "false";
            case 0x1c: // color ARGB8
                if (raw != null) return raw;
                return String.format(Locale.US, "#%08x", data);
            case 0x1d: // color RGB8
                if (raw != null) return raw;
                return String.format(Locale.US, "#%06x", data & 0xFFFFFF);
            case 0x1e: { // color ARGB4
                if (raw != null) return raw;
                return "#" + expandNibble(data >> 12)
                        + expandNibble(data >> 8)
                        + expandNibble(data >> 4)
                        + expandNibble(data);
            }
            case 0x1f: { // color RGB4
                if (raw != null) return raw;
                return "#" + expandNibble(data >> 8)
                        + expandNibble(data >> 4)
                        + expandNibble(data);
            }
            default:
                if (raw != null) return raw;
                return String.format(Locale.US,
                        "(type 0x%02x) 0x%08x", dataType, data);
        }
    }

    private static String expandNibble(int value) {
        int nibble = value & 0xF;
        return String.format(Locale.US, "%02x", (nibble << 4) | nibble);
    }

    private static String formatReference(int data, String sigil) {
        long id = data & 0xFFFFFFFFL;
        long pkg = (id >> 24) & 0xFF;
        String scope = pkg == 0x01 ? " (android)"
                : pkg == 0x7F ? " (app)" : "";
        return String.format(Locale.US, "%s0x%08x%s", sigil, id, scope);
    }

    private static final String[] DIMENSION_UNITS =
            {"px", "dp", "sp", "pt", "in", "mm"};
    private static final String[] FRACTION_UNITS = {"%", "%p"};
    private static final float[] RADIX_MULTS = {
            1.0f / (1 << 8), 1.0f / (1 << 15),
            1.0f / (1 << 23), 1.0f / (1 << 31)};

    private static String formatComplex(int data, String[] units,
                                        boolean fraction) {
        int unit = data & 0xF;
        int radix = (data >> 4) & 0x3;
        float value = (data & 0xFFFFFF00) * RADIX_MULTS[radix];
        if (fraction) {
            value *= 100.0f;
        }
        String unitText = unit < units.length ? units[unit]
                : "unit" + unit;
        return trimFloat(value) + unitText;
    }

    private static String trimFloat(float value) {
        if (Float.isNaN(value) || Float.isInfinite(value)) {
            return Float.toString(value);
        }
        String text = String.format(Locale.US, "%.4f", value);
        if (text.indexOf('.') >= 0) {
            int end = text.length();
            while (end > 0 && text.charAt(end - 1) == '0') {
                end--;
            }
            if (end > 0 && text.charAt(end - 1) == '.') {
                end--;
            }
            text = text.substring(0, end);
        }
        return text.length() == 0 || "-0".equals(text) ? "0" : text;
    }

    // ==================================================================
    // 2. resources.arsc string pools
    // ==================================================================

    /**
     * Lists the strings in {@code resources.arsc}: the global value
     * pool first, then each package's type-name and key-name pools
     * when present. One search-friendly line per string
     * ({@code [index] text}), capped at 20000 printed lines with a
     * truncation note; totals always reflect the real counts.
     * Never throws.
     */
    public static String arscStrings(File apk) {
        try {
            byte[] data = readEntryBytes(apk, "resources.arsc",
                    MAX_ARSC_BYTES);
            return parseArsc(apk, data);
        } catch (Exception e) {
            return errorText("resources.arsc strings", apk, e)
                    + "\nNote: some APKs have no resources.arsc at all "
                    + "(no compiled resources), and AAB files keep it "
                    + "at base/resources.pb instead.\n";
        }
    }

    private static String parseArsc(File apk, byte[] data)
            throws IOException {
        if (data.length < 12) {
            throw new IOException("resources.arsc is only "
                    + data.length + " bytes, too small to parse.");
        }
        int fileType = u16(data, 0);
        if (fileType != 0x0002) {
            throw new IOException(String.format(Locale.US,
                    "Not a resources.arsc table: first chunk type is "
                            + "0x%04x, expected 0x0002.", fileType));
        }
        int headerSize = u16(data, 2);
        long packageCount = u32(data, 8);
        int limit = data.length;
        long declared = u32(data, 4);
        if (declared >= 12 && declared < limit) {
            limit = (int) declared;
        }
        if (headerSize < 12 || headerSize > limit) {
            headerSize = 12;
        }

        List<String> sectionTitles = new ArrayList<String>();
        List<StringPool> sectionPools = new ArrayList<StringPool>();
        String parseNote = null;

        int offset = headerSize;
        int iterations = 0;
        while (offset + 8 <= limit) {
            if (++iterations > 100_000) {
                parseNote = "Stopped after 100000 top-level chunks "
                        + "(cap).";
                break;
            }
            int chunkType = u16(data, offset);
            int chunkHeader = u16(data, offset + 2);
            long chunkSizeLong = u32(data, offset + 4);
            if (chunkSizeLong < 8 || chunkHeader < 8
                    || chunkHeader > chunkSizeLong) {
                parseNote = "Malformed chunk header at offset "
                        + offset + "; stopped there.";
                break;
            }
            int chunkSize = (int) Math.min(chunkSizeLong,
                    (long) (limit - offset));
            if (chunkType == 0x0001) {
                sectionTitles.add("Global string pool (resource values)");
                sectionPools.add(parseStringPool(data, offset,
                        chunkSize, MAX_POOL_STRINGS));
            } else if (chunkType == 0x0200) {
                collectPackagePools(data, offset, chunkHeader,
                        chunkSize, sectionTitles, sectionPools);
            }
            offset += chunkSize;
        }

        StringBuilder out = new StringBuilder();
        out.append("resources.arsc strings - ")
                .append(apk == null ? "?" : apk.getName()).append('\n');
        out.append("File size: ").append(humanSize(data.length))
                .append("  Packages declared: ").append(packageCount)
                .append("  String pools found: ")
                .append(sectionPools.size()).append("\n\n");
        if (sectionPools.isEmpty()) {
            out.append("No string pools could be decoded.\n");
        }
        int linesLeft = MAX_ARSC_LINES;
        long totalStrings = 0;
        for (int s = 0; s < sectionPools.size(); s++) {
            StringPool pool = sectionPools.get(s);
            totalStrings += pool.declaredCount;
            out.append("== ").append(sectionTitles.get(s))
                    .append(" - ").append(pool.declaredCount)
                    .append(" strings");
            if (pool.utf8) {
                out.append(" (UTF-8 pool)");
            } else {
                out.append(" (UTF-16 pool)");
            }
            if (pool.errors > 0) {
                out.append(", ").append(pool.errors)
                        .append(" unreadable");
            }
            out.append(" ==\n");
            int printed = 0;
            for (int i = 0; i < pool.strings.size()
                    && linesLeft > 0; i++) {
                String value = pool.strings.get(i);
                out.append('[').append(i).append("] ");
                if (value == null || value.length() == 0) {
                    out.append("(empty)");
                } else {
                    out.append(singleLine(value, 1000));
                }
                out.append('\n');
                printed++;
                linesLeft--;
            }
            long hidden = pool.declaredCount - printed;
            if (hidden > 0) {
                out.append("... ").append(hidden)
                        .append(" more strings in this pool not shown")
                        .append(pool.truncated
                                ? " (pool decoding was capped)"
                                : " (output line cap)")
                        .append(".\n");
            }
            out.append('\n');
        }
        out.append("Total strings across pools: ").append(totalStrings)
                .append(". Printed lines capped at ")
                .append(MAX_ARSC_LINES).append(".\n");
        if (parseNote != null) {
            out.append("Parse note: ").append(parseNote).append('\n');
        }
        return out.toString();
    }

    /** Collects the type-name / key-name pools inside one package. */
    private static void collectPackagePools(byte[] data, int offset,
                                            int headerSize,
                                            int chunkSize,
                                            List<String> titles,
                                            List<StringPool> pools) {
        int chunkEnd = offset + chunkSize;
        String packageName = readPackageName(data, offset, chunkEnd);
        long typeStringsOff = -1;
        long keyStringsOff = -1;
        try {
            if (chunkSize >= 288) {
                typeStringsOff = u32(data, offset + 268);
                keyStringsOff = u32(data, offset + 276);
            }
        } catch (IOException ignored) {
            // Labels fall back to generic pool names below.
        }
        int pos = offset + Math.max(headerSize, 8);
        int iterations = 0;
        while (pos + 8 <= chunkEnd) {
            if (++iterations > 100_000) {
                return;
            }
            int type;
            int subHeader;
            long subSizeLong;
            try {
                type = u16(data, pos);
                subHeader = u16(data, pos + 2);
                subSizeLong = u32(data, pos + 4);
            } catch (IOException e) {
                return;
            }
            if (subSizeLong < 8 || subHeader < 8
                    || subHeader > subSizeLong) {
                return;
            }
            int subSize = (int) Math.min(subSizeLong,
                    (long) (chunkEnd - pos));
            if (type == 0x0001) {
                long rel = pos - offset;
                String kind = rel == typeStringsOff ? "type names"
                        : rel == keyStringsOff ? "key names"
                        : "string pool";
                titles.add("Package " + packageName + " - " + kind);
                try {
                    pools.add(parseStringPool(data, pos, subSize,
                            MAX_POOL_STRINGS));
                } catch (IOException e) {
                    titles.remove(titles.size() - 1);
                }
            }
            pos += subSize;
        }
    }

    /** ResTable_package name: 128 UTF-16 chars at offset + 12. */
    private static String readPackageName(byte[] data, int offset,
                                          int chunkEnd) {
        try {
            int start = offset + 12;
            int maxChars = Math.min(128, (chunkEnd - start) / 2);
            if (maxChars <= 0) {
                return "(unnamed)";
            }
            StringBuilder name = new StringBuilder();
            for (int i = 0; i < maxChars; i++) {
                int ch = u16(data, start + i * 2);
                if (ch == 0) {
                    break;
                }
                name.append((char) ch);
            }
            return name.length() == 0 ? "(unnamed)" : name.toString();
        } catch (IOException e) {
            return "(unnamed)";
        }
    }

    // ==================================================================
    // 3. DEX report (classes*.dex)
    // ==================================================================

    /**
     * Reports every {@code classes*.dex} entry: header magic and
     * version, declared vs actual size, string / type / proto /
     * field / method / class counts, the class list decoded from
     * class_defs to readable names, and a capped searchable string
     * list. Never throws.
     */
    public static String dexReport(File apk) {
        try {
            List<ZipEntry> dexEntries = new ArrayList<ZipEntry>();
            try (ZipFile zip = openZip(apk)) {
                Enumeration<? extends ZipEntry> entries = zip.entries();
                int scanned = 0;
                while (entries.hasMoreElements()) {
                    if (++scanned > MAX_ZIP_ENTRIES) {
                        break;
                    }
                    ZipEntry entry = entries.nextElement();
                    if (isDexEntryName(entry.getName())) {
                        dexEntries.add(entry);
                    }
                }
                Collections.sort(dexEntries,
                        new Comparator<ZipEntry>() {
                            @Override
                            public int compare(ZipEntry a, ZipEntry b) {
                                return dexIndex(a.getName())
                                        - dexIndex(b.getName());
                            }
                        });
                if (dexEntries.isEmpty()) {
                    return "DEX report - " + apk.getName()
                            + "\nNo classes*.dex entries found. This "
                            + "may be a resource-only APK, a split, "
                            + "or a bundle that keeps dex elsewhere.\n";
                }
                StringBuilder out = new StringBuilder();
                out.append("DEX report - ").append(apk.getName())
                        .append("\nDEX files: ").append(dexEntries.size())
                        .append("\n");
                for (ZipEntry entry : dexEntries) {
                    out.append('\n');
                    try {
                        byte[] data = readEntryBytes(zip, entry,
                                MAX_DEX_BYTES);
                        appendDexReport(out, entry.getName(), data);
                    } catch (Exception e) {
                        out.append("== ").append(entry.getName())
                                .append(" ==\nError: ")
                                .append(message(e)).append('\n');
                    }
                    if (out.length() > MAX_OUTPUT_CHARS) {
                        out.append("\nOutput truncated at ")
                                .append(MAX_OUTPUT_CHARS)
                                .append(" characters (cap).\n");
                        break;
                    }
                }
                return out.toString();
            }
        } catch (Exception e) {
            return errorText("DEX report", apk, e);
        }
    }

    private static boolean isDexEntryName(String name) {
        if (name == null || name.indexOf('/') >= 0) {
            return false;
        }
        return dexIndex(name) >= 0;
    }

    /** classes.dex -> 1, classes2.dex -> 2, anything else -> -1. */
    private static int dexIndex(String name) {
        if (name == null || !name.startsWith("classes")
                || !name.endsWith(".dex")) {
            return -1;
        }
        String middle = name.substring(7, name.length() - 4);
        if (middle.length() == 0) {
            return 1;
        }
        for (int i = 0; i < middle.length(); i++) {
            if (!Character.isDigit(middle.charAt(i))) {
                return -1;
            }
        }
        try {
            return Integer.parseInt(middle);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static void appendDexReport(StringBuilder out, String name,
                                        byte[] data) throws IOException {
        out.append("== ").append(name).append(" ==\n");
        if (data.length < 112) {
            out.append("Error: only ").append(data.length)
                    .append(" bytes, smaller than a DEX header.\n");
            return;
        }
        String magic = new String(data, 0, 4, StandardCharsets.US_ASCII);
        String version = new String(data, 4, 3, StandardCharsets.US_ASCII);
        if (!"dex\n".equals(magic) || data[7] != 0) {
            out.append("Error: bad DEX magic \"")
                    .append(singleLine(magic + version, 16))
                    .append("\"; not a standard dex file.\n");
            return;
        }
        long fileSize = u32(data, 32);
        long headerSize = u32(data, 36);
        long endian = u32(data, 40);
        if (endian != 0x12345678L) {
            out.append("Error: endian tag 0x")
                    .append(Long.toHexString(endian))
                    .append(" is not the standard little-endian tag; "
                            + "refusing to guess the layout.\n");
            return;
        }
        long stringCount = u32(data, 56);
        long stringOff = u32(data, 60);
        long typeCount = u32(data, 64);
        long typeOff = u32(data, 68);
        long protoCount = u32(data, 72);
        long fieldCount = u32(data, 80);
        long methodCount = u32(data, 88);
        long classCount = u32(data, 96);
        long classOff = u32(data, 100);

        out.append("Magic: dex\\n").append(version)
                .append("  Header size: ").append(headerSize)
                .append("\nFile size: ").append(humanSize(data.length))
                .append(" (").append(data.length).append(" bytes)");
        if (fileSize != data.length) {
            out.append("  WARNING: header declares ").append(fileSize)
                    .append(" bytes");
        }
        out.append("\nSHA-1 signature: ")
                .append(hexBytes(data, 12, 20)).append('\n');
        out.append("Strings: ").append(stringCount)
                .append("  Types: ").append(typeCount)
                .append("  Protos: ").append(protoCount)
                .append("\nFields: ").append(fieldCount)
                .append("  Methods: ").append(methodCount)
                .append("  Classes: ").append(classCount).append('\n');

        List<String> strings = readDexStrings(data, stringCount,
                stringOff);
        List<String> typeDescriptors = readDexTypes(data, typeCount,
                typeOff, strings);

        out.append("\nClasses (").append(classCount).append("):\n");
        long shownClasses = 0;
        if (classCount > 0) {
            checkTable(data, classOff, classCount, 32, "class_defs");
            long toShow = Math.min(classCount, MAX_DEX_CLASS_LINES);
            for (long i = 0; i < toShow; i++) {
                int at = (int) (classOff + i * 32);
                long classIdx = u32(data, at);
                String descriptor = classIdx < typeDescriptors.size()
                        ? typeDescriptors.get((int) classIdx) : null;
                out.append("  ")
                        .append(descriptor == null
                                ? "(type " + classIdx + " unreadable)"
                                : readableTypeName(descriptor))
                        .append('\n');
                shownClasses++;
            }
        }
        if (classCount > shownClasses) {
            out.append("  ... ").append(classCount - shownClasses)
                    .append(" more classes not shown (cap).\n");
        }

        out.append("\nStrings (").append(stringCount)
                .append(", first ").append(MAX_DEX_STRING_LINES)
                .append(" shown):\n");
        int shownStrings = 0;
        for (int i = 0; i < strings.size()
                && shownStrings < MAX_DEX_STRING_LINES; i++) {
            String value = strings.get(i);
            out.append('[').append(i).append("] ");
            if (value == null) {
                out.append("(unreadable or beyond decode cap)");
            } else if (value.length() == 0) {
                out.append("(empty)");
            } else {
                out.append(singleLine(value, 500));
            }
            out.append('\n');
            shownStrings++;
        }
        if (stringCount > shownStrings) {
            out.append("... ").append(stringCount - shownStrings)
                    .append(" more strings not shown (cap).\n");
        }
    }

    private static void checkTable(byte[] data, long offset, long count,
                                   int itemSize, String what)
            throws IOException {
        if (count < 0 || count > 5_000_000L) {
            throw new IOException(what + " count " + count
                    + " is implausible; treating the dex as malformed.");
        }
        if (count == 0) {
            return;
        }
        if (offset < 0 || offset > data.length
                || count > (data.length - offset) / itemSize) {
            throw new IOException(what + " table (" + count
                    + " items at offset " + offset
                    + ") runs past the end of the dex ("
                    + data.length + " bytes).");
        }
    }

    /**
     * Decodes string_ids. Storage is capped; entries past the cap
     * (or individually malformed) come back as null placeholders so
     * indexes stay aligned with the file.
     */
    private static List<String> readDexStrings(byte[] data, long count,
                                               long offset)
            throws IOException {
        checkTable(data, offset, count, 4, "string_ids");
        int total = (int) count;
        List<String> strings = new ArrayList<String>(
                Math.min(total, MAX_POOL_STRINGS));
        long totalChars = 0;
        for (int i = 0; i < total && i < MAX_POOL_STRINGS; i++) {
            if (totalChars > MAX_POOL_CHARS) {
                strings.add(null);
                continue;
            }
            long stringDataOff = u32(data, (int) (offset + i * 4L));
            String value = null;
            if (stringDataOff >= 0 && stringDataOff < data.length) {
                try {
                    value = decodeDexString(data, (int) stringDataOff);
                } catch (Exception ignored) {
                    value = null;
                }
            }
            if (value != null) {
                totalChars += value.length();
            }
            strings.add(value);
        }
        return strings;
    }

    /** ULEB128 UTF-16 length, then MUTF-8 bytes, NUL terminated. */
    private static String decodeDexString(byte[] data, int offset)
            throws IOException {
        int[] cursor = new int[]{offset};
        long utf16Length = readUleb128(data, cursor);
        int pos = cursor[0];
        int maxChars = (int) Math.min(
                Math.max(utf16Length, 0), MAX_SINGLE_STRING_CHARS);
        StringBuilder out = new StringBuilder(
                Math.min(maxChars, 4096));
        int scanned = 0;
        int maxScan = MAX_SINGLE_STRING_CHARS * 3 + 16;
        while (pos < data.length && scanned < maxScan
                && out.length() < MAX_SINGLE_STRING_CHARS) {
            int b = data[pos] & 0xFF;
            if (b == 0) {
                break;
            }
            if (b < 0x80) {
                out.append((char) b);
                pos += 1;
                scanned += 1;
            } else if ((b & 0xE0) == 0xC0 && pos + 1 < data.length) {
                int b2 = data[pos + 1] & 0xFF;
                if ((b2 & 0xC0) != 0x80) {
                    out.append('\uFFFD');
                    pos += 1;
                    scanned += 1;
                    continue;
                }
                out.append((char) (((b & 0x1F) << 6) | (b2 & 0x3F)));
                pos += 2;
                scanned += 2;
            } else if ((b & 0xF0) == 0xE0 && pos + 2 < data.length) {
                int b2 = data[pos + 1] & 0xFF;
                int b3 = data[pos + 2] & 0xFF;
                if ((b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) {
                    out.append('\uFFFD');
                    pos += 1;
                    scanned += 1;
                    continue;
                }
                // Surrogate pairs arrive as two 3-byte sequences and
                // are appended as-is, rebuilding the Java string.
                out.append((char) (((b & 0x0F) << 12)
                        | ((b2 & 0x3F) << 6) | (b3 & 0x3F)));
                pos += 3;
                scanned += 3;
            } else {
                out.append('\uFFFD');
                pos += 1;
                scanned += 1;
            }
        }
        return out.toString();
    }

    private static long readUleb128(byte[] data, int[] cursor)
            throws IOException {
        long result = 0;
        int shift = 0;
        for (int i = 0; i < 5; i++) {
            if (cursor[0] >= data.length) {
                throw new IOException("ULEB128 runs past end of dex.");
            }
            int b = data[cursor[0]++] & 0xFF;
            result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        throw new IOException("ULEB128 longer than 5 bytes.");
    }

    private static List<String> readDexTypes(byte[] data, long count,
                                             long offset,
                                             List<String> strings)
            throws IOException {
        checkTable(data, offset, count, 4, "type_ids");
        int total = (int) count;
        List<String> descriptors = new ArrayList<String>(
                Math.min(total, MAX_POOL_STRINGS));
        for (int i = 0; i < total && i < MAX_POOL_STRINGS; i++) {
            long descriptorIdx = u32(data, (int) (offset + i * 4L));
            descriptors.add(descriptorIdx < strings.size()
                    ? strings.get((int) descriptorIdx) : null);
        }
        return descriptors;
    }

    /** Lcom/example/Foo$Bar; -> com.example.Foo$Bar, [I -> int[] etc. */
    private static String readableTypeName(String descriptor) {
        if (descriptor == null || descriptor.length() == 0) {
            return "(unknown type)";
        }
        int dims = 0;
        while (dims < descriptor.length()
                && descriptor.charAt(dims) == '[') {
            dims++;
        }
        String base = descriptor.substring(dims);
        String readable;
        if (base.length() >= 2 && base.charAt(0) == 'L'
                && base.charAt(base.length() - 1) == ';') {
            readable = base.substring(1, base.length() - 1)
                    .replace('/', '.');
        } else if (base.length() == 1) {
            switch (base.charAt(0)) {
                case 'V': readable = "void"; break;
                case 'Z': readable = "boolean"; break;
                case 'B': readable = "byte"; break;
                case 'C': readable = "char"; break;
                case 'S': readable = "short"; break;
                case 'I': readable = "int"; break;
                case 'J': readable = "long"; break;
                case 'F': readable = "float"; break;
                case 'D': readable = "double"; break;
                default: readable = base; break;
            }
        } else {
            readable = base.replace('/', '.');
        }
        StringBuilder out = new StringBuilder(readable);
        for (int i = 0; i < dims; i++) {
            out.append("[]");
        }
        return out.toString();
    }

    // ==================================================================
    // 4. Native libraries (lib/<abi>/*.so) with minimal ELF parsing
    // ==================================================================

    /**
     * Lists {@code lib/<abi>/*.so} entries with sizes and a minimal
     * ELF header read (class, endianness, type, machine, entry
     * point, program/section header counts). Only the first 64
     * bytes of each library are read. Never throws.
     */
    public static String nativeLibs(File apk) {
        try {
            List<ZipEntry> libs = new ArrayList<ZipEntry>();
            try (ZipFile zip = openZip(apk)) {
                Enumeration<? extends ZipEntry> entries = zip.entries();
                int scanned = 0;
                while (entries.hasMoreElements()) {
                    if (++scanned > MAX_ZIP_ENTRIES) {
                        break;
                    }
                    ZipEntry entry = entries.nextElement();
                    if (isNativeLibEntry(entry.getName())) {
                        libs.add(entry);
                    }
                }
                Collections.sort(libs, new Comparator<ZipEntry>() {
                    @Override
                    public int compare(ZipEntry a, ZipEntry b) {
                        return a.getName().compareTo(b.getName());
                    }
                });
                StringBuilder out = new StringBuilder();
                out.append("Native libraries - ").append(apk.getName())
                        .append('\n');
                if (libs.isEmpty()) {
                    out.append("No lib/<abi>/*.so entries. This APK "
                            + "ships no native code (or keeps it in a "
                            + "split APK).\n");
                    return out.toString();
                }
                Map<String, long[]> byAbi =
                        new TreeMap<String, long[]>();
                long totalSize = 0;
                for (ZipEntry lib : libs) {
                    String abi = abiOf(lib.getName());
                    long[] agg = byAbi.get(abi);
                    if (agg == null) {
                        agg = new long[2];
                        byAbi.put(abi, agg);
                    }
                    agg[0]++;
                    long size = Math.max(0, lib.getSize());
                    agg[1] += size;
                    totalSize += size;
                }
                out.append("Libraries: ").append(libs.size())
                        .append("  Total size: ")
                        .append(humanSize(totalSize))
                        .append("\nABIs: ");
                boolean first = true;
                for (Map.Entry<String, long[]> e : byAbi.entrySet()) {
                    if (!first) {
                        out.append(", ");
                    }
                    first = false;
                    out.append(e.getKey()).append(" (")
                            .append(e.getValue()[0]).append(" libs, ")
                            .append(humanSize(e.getValue()[1]))
                            .append(')');
                }
                out.append("\n\n");
                int shown = 0;
                for (ZipEntry lib : libs) {
                    if (shown >= MAX_LIST_LINES) {
                        out.append("... ")
                                .append(libs.size() - shown)
                                .append(" more libraries not shown "
                                        + "(cap).\n");
                        break;
                    }
                    shown++;
                    out.append(lib.getName()).append("  ")
                            .append(humanSize(Math.max(0,
                                    lib.getSize())));
                    if (lib.getMethod() == ZipEntry.STORED) {
                        out.append("  [stored]");
                    } else if (lib.getMethod() == ZipEntry.DEFLATED) {
                        out.append("  [deflated]");
                    }
                    out.append("\n    ");
                    try {
                        byte[] head = readEntryHead(zip, lib, 64);
                        out.append(describeElfHead(head));
                    } catch (Exception e) {
                        out.append("ELF header unreadable: ")
                                .append(message(e));
                    }
                    out.append('\n');
                }
                return out.toString();
            }
        } catch (Exception e) {
            return errorText("Native libraries", apk, e);
        }
    }

    private static boolean isNativeLibEntry(String name) {
        if (name == null || !name.startsWith("lib/")
                || !name.endsWith(".so")) {
            return false;
        }
        String rest = name.substring(4);
        int slash = rest.indexOf('/');
        return slash > 0 && slash < rest.length() - 1
                && rest.indexOf('/', slash + 1) < 0;
    }

    private static String abiOf(String entryName) {
        int start = 4;
        int slash = entryName.indexOf('/', start);
        return slash > start ? entryName.substring(start, slash)
                : "(unknown)";
    }

    /** Minimal ELF header description from the first 64 bytes. */
    private static String describeElfHead(byte[] head) {
        if (head.length < 16 || head[0] != 0x7F || head[1] != 'E'
                || head[2] != 'L' || head[3] != 'F') {
            return "Not an ELF file (bad magic); it may be a script, "
                    + "placeholder, or packed data.";
        }
        int elfClass = head[4] & 0xFF;
        int encoding = head[5] & 0xFF;
        boolean littleEndian = encoding != 2;
        boolean is64 = elfClass == 2;
        StringBuilder out = new StringBuilder();
        out.append(is64 ? "ELF64" : elfClass == 1 ? "ELF32"
                        : "ELF class " + elfClass)
                .append(littleEndian ? " little-endian"
                        : " big-endian");
        try {
            int type = elfU16(head, 16, littleEndian);
            int machine = elfU16(head, 18, littleEndian);
            out.append(", ").append(elfTypeName(type))
                    .append(", machine ").append(elfMachineName(machine))
                    .append(" (").append(machine).append(')');
            if (is64 && head.length >= 64) {
                long entry = elfU64(head, 24, littleEndian);
                long shoff = elfU64(head, 40, littleEndian);
                int phnum = elfU16(head, 56, littleEndian);
                int shnum = elfU16(head, 60, littleEndian);
                out.append(", entry 0x")
                        .append(Long.toHexString(entry))
                        .append(", program headers ").append(phnum)
                        .append(", sections ")
                        .append(shnum == 0 && shoff != 0
                                ? "extended (in section header 0)"
                                : Integer.toString(shnum));
            } else if (!is64 && head.length >= 52) {
                long entry = elfU32(head, 24, littleEndian);
                long shoff = elfU32(head, 32, littleEndian);
                int phnum = elfU16(head, 44, littleEndian);
                int shnum = elfU16(head, 48, littleEndian);
                out.append(", entry 0x")
                        .append(Long.toHexString(entry))
                        .append(", program headers ").append(phnum)
                        .append(", sections ")
                        .append(shnum == 0 && shoff != 0
                                ? "extended (in section header 0)"
                                : Integer.toString(shnum));
            } else {
                out.append(", header truncated at ")
                        .append(head.length).append(" bytes");
            }
        } catch (IOException e) {
            out.append(", header truncated");
        }
        return out.toString();
    }

    private static String elfTypeName(int type) {
        switch (type) {
            case 0: return "ET_NONE";
            case 1: return "ET_REL (relocatable)";
            case 2: return "ET_EXEC (executable)";
            case 3: return "ET_DYN (shared object)";
            case 4: return "ET_CORE";
            default: return "type " + type;
        }
    }

    private static String elfMachineName(int machine) {
        switch (machine) {
            case 3: return "x86";
            case 8: return "MIPS";
            case 20: return "PowerPC";
            case 21: return "PowerPC64";
            case 40: return "ARM";
            case 50: return "IA-64";
            case 62: return "x86-64";
            case 75: return "VAX";
            case 88: return "Renesas H8/300";
            case 164: return "Qualcomm DSP6";
            case 165: return "8051";
            case 183: return "AArch64";
            case 188: return "Tilera TILEPro";
            case 191: return "ARCv2";
            case 195: return "ARC";
            case 243: return "RISC-V";
            default: return "unknown";
        }
    }

    private static int elfU16(byte[] d, int off, boolean littleEndian)
            throws IOException {
        checkRange(d, off, 2);
        if (littleEndian) {
            return (d[off] & 0xFF) | ((d[off + 1] & 0xFF) << 8);
        }
        return ((d[off] & 0xFF) << 8) | (d[off + 1] & 0xFF);
    }

    private static long elfU32(byte[] d, int off, boolean littleEndian)
            throws IOException {
        checkRange(d, off, 4);
        long value = 0;
        if (littleEndian) {
            for (int i = 3; i >= 0; i--) {
                value = (value << 8) | (d[off + i] & 0xFFL);
            }
        } else {
            for (int i = 0; i < 4; i++) {
                value = (value << 8) | (d[off + i] & 0xFFL);
            }
        }
        return value;
    }

    private static long elfU64(byte[] d, int off, boolean littleEndian)
            throws IOException {
        checkRange(d, off, 8);
        long value = 0;
        if (littleEndian) {
            for (int i = 7; i >= 0; i--) {
                value = (value << 8) | (d[off + i] & 0xFFL);
            }
        } else {
            for (int i = 0; i < 8; i++) {
                value = (value << 8) | (d[off + i] & 0xFFL);
            }
        }
        return value;
    }

    // ==================================================================
    // 5. Permissions with risk labels (PackageManager archive info)
    // ==================================================================

    /**
     * Lists requested permissions from PackageManager archive info,
     * each labelled dangerous / signature / normal / unknown with a
     * plain-language meaning for common permissions, dangerous
     * first. Also lists permissions the app itself defines.
     * Never throws; a null context or unparseable APK yields an
     * error note.
     */
    public static String permissionsRisk(File apk, Context ctx) {
        try {
            PackageInfo info = archiveInfo(ctx, apk,
                    PackageManager.GET_PERMISSIONS);
            PackageManager pm = ctx.getPackageManager();
            String[] requested = info.requestedPermissions == null
                    ? new String[0] : info.requestedPermissions;
            int[] requestedFlags = info.requestedPermissionsFlags;

            List<PermRow> rows = new ArrayList<PermRow>();
            int dangerous = 0;
            int signature = 0;
            int normal = 0;
            int unknown = 0;
            for (int i = 0; i < requested.length; i++) {
                String name = requested[i];
                if (name == null) {
                    continue;
                }
                PermRow row = new PermRow();
                row.name = name;
                row.meaning = permissionMeaning(name);
                row.grantedFlag = requestedFlags != null
                        && i < requestedFlags.length
                        && (requestedFlags[i]
                        & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                try {
                    PermissionInfo perm = pm.getPermissionInfo(name, 0);
                    int base = perm.protectionLevel & 0xF;
                    row.group = perm.group;
                    if (base == PermissionInfo.PROTECTION_DANGEROUS) {
                        row.risk = "DANGEROUS";
                        row.rank = 0;
                        dangerous++;
                    } else if (base
                            == PermissionInfo.PROTECTION_SIGNATURE) {
                        row.risk = "SIGNATURE";
                        row.rank = 1;
                        signature++;
                    } else if (base
                            == PermissionInfo.PROTECTION_NORMAL) {
                        row.risk = "normal";
                        row.rank = 2;
                        normal++;
                    } else {
                        row.risk = "protection level " + base;
                        row.rank = 3;
                        unknown++;
                    }
                } catch (PackageManager.NameNotFoundException e) {
                    row.risk = "unknown/custom";
                    row.rank = 3;
                    unknown++;
                }
                rows.add(row);
            }
            Collections.sort(rows, new Comparator<PermRow>() {
                @Override
                public int compare(PermRow a, PermRow b) {
                    if (a.rank != b.rank) {
                        return a.rank - b.rank;
                    }
                    return a.name.compareTo(b.name);
                }
            });

            StringBuilder out = new StringBuilder();
            out.append("Permissions - ").append(apk.getName()).append('\n');
            appendPackageHeader(out, info, apk);
            out.append("\nRequested: ").append(rows.size())
                    .append("  Dangerous (runtime prompt): ")
                    .append(dangerous)
                    .append("  Signature/system: ").append(signature)
                    .append("  Normal: ").append(normal)
                    .append("  Unknown/custom: ").append(unknown)
                    .append("\nNote: this APK is not installed, so "
                            + "grant state is unknown; dangerous "
                            + "permissions still need the user's "
                            + "runtime approval after install.\n");
            if (rows.isEmpty()) {
                out.append("\nThis app requests no permissions.\n");
            }
            int shown = 0;
            for (PermRow row : rows) {
                if (shown >= MAX_LIST_LINES) {
                    out.append("... ").append(rows.size() - shown)
                            .append(" more permissions not shown "
                                    + "(cap).\n");
                    break;
                }
                shown++;
                out.append("\n[").append(row.risk).append("] ")
                        .append(row.name);
                if (row.group != null) {
                    out.append("\n    Group: ").append(row.group);
                }
                if (row.meaning != null) {
                    out.append("\n    ").append(row.meaning);
                }
                if (row.grantedFlag) {
                    out.append("\n    Archive info marks it granted "
                            + "(only meaningful if already installed).");
                }
                out.append('\n');
            }
            if (info.permissions != null && info.permissions.length > 0) {
                out.append("\nPermissions defined by this app (")
                        .append(info.permissions.length).append("):\n");
                int definedShown = 0;
                for (PermissionInfo defined : info.permissions) {
                    if (defined == null) {
                        continue;
                    }
                    if (definedShown >= MAX_LIST_LINES) {
                        out.append("  ... more not shown (cap).\n");
                        break;
                    }
                    definedShown++;
                    int base = defined.protectionLevel & 0xF;
                    out.append("  ").append(defined.name)
                            .append("  (protection level ")
                            .append(base).append(")\n");
                }
            }
            return out.toString();
        } catch (Exception e) {
            return errorText("Permissions", apk, e);
        }
    }

    private static final class PermRow {
        String name;
        String risk;
        String meaning;
        String group;
        int rank;
        boolean grantedFlag;
    }

    /** Plain-language meaning for common permissions, else null. */
    private static String permissionMeaning(String name) {
        String s = name;
        String prefix = "android.permission.";
        if (name.startsWith(prefix)) {
            s = name.substring(prefix.length());
        }
        if (s.equals("SEND_SMS")) return "Can send SMS (may cost money).";
        if (s.equals("READ_SMS")) return "Can read SMS, incl. one-time codes.";
        if (s.equals("RECEIVE_SMS")) return "Can receive/read incoming SMS.";
        if (s.equals("RECEIVE_MMS")) return "Can receive MMS messages.";
        if (s.equals("WRITE_SMS")) return "Can write/delete SMS messages.";
        if (s.equals("READ_CONTACTS")) return "Can read your contacts.";
        if (s.equals("WRITE_CONTACTS")) return "Can add/change/delete contacts.";
        if (s.equals("GET_ACCOUNTS")) return "Can list device accounts.";
        if (s.equals("READ_CALL_LOG")) return "Can read call history.";
        if (s.equals("WRITE_CALL_LOG")) return "Can change call history.";
        if (s.equals("CALL_PHONE")) return "Can place calls directly.";
        if (s.equals("READ_PHONE_STATE")) return "Phone state, number, call status.";
        if (s.equals("READ_PHONE_NUMBERS")) return "Can read phone number(s).";
        if (s.equals("ANSWER_PHONE_CALLS")) return "Can answer incoming calls.";
        if (s.equals("PROCESS_OUTGOING_CALLS")) return "Sees/redirects outgoing calls.";
        if (s.equals("ACCESS_FINE_LOCATION")) return "Precise GPS location.";
        if (s.equals("ACCESS_COARSE_LOCATION")) return "Approximate location.";
        if (s.equals("ACCESS_BACKGROUND_LOCATION")) return "Location in background too.";
        if (s.equals("CAMERA")) return "Can use the camera.";
        if (s.equals("RECORD_AUDIO")) return "Can record the microphone.";
        if (s.equals("READ_EXTERNAL_STORAGE")) return "Read shared storage (older Android).";
        if (s.equals("WRITE_EXTERNAL_STORAGE")) return "Write shared storage (older Android).";
        if (s.equals("MANAGE_EXTERNAL_STORAGE")) return "All-files storage access. Very broad.";
        if (s.equals("READ_MEDIA_IMAGES")) return "Can read gallery photos/images.";
        if (s.equals("READ_MEDIA_VIDEO")) return "Can read gallery videos.";
        if (s.equals("READ_MEDIA_AUDIO")) return "Can read device audio files.";
        if (s.equals("READ_MEDIA_VISUAL_USER_SELECTED")) return "Only user-picked photos/videos.";
        if (s.equals("POST_NOTIFICATIONS")) return "Can post notifications.";
        if (s.equals("REQUEST_INSTALL_PACKAGES")) return "Can ask to install other APKs. Watch this.";
        if (s.equals("INSTALL_PACKAGES")) return "Silent installs (system/signature).";
        if (s.equals("DELETE_PACKAGES")) return "Can delete packages (system/signature).";
        if (s.equals("REQUEST_DELETE_PACKAGES")) return "Can ask to uninstall apps.";
        if (s.equals("QUERY_ALL_PACKAGES")) return "Can list every installed app.";
        if (s.equals("BIND_ACCESSIBILITY_SERVICE")) return "Accessibility: reads screen, taps for you. Extremely powerful.";
        if (s.equals("SYSTEM_ALERT_WINDOW")) return "Overlay windows over other apps.";
        if (s.equals("WRITE_SETTINGS")) return "Can change system settings.";
        if (s.equals("BIND_DEVICE_ADMIN")) return "Device admin: policies, lock, wipe.";
        if (s.equals("BIND_VPN_SERVICE")) return "Can run a VPN, routing traffic.";
        if (s.equals("BIND_NOTIFICATION_LISTENER_SERVICE")) return "Reads all other apps' notifications.";
        if (s.equals("PACKAGE_USAGE_STATS")) return "Sees which apps you use, and how long.";
        if (s.equals("READ_CALENDAR")) return "Can read calendar events.";
        if (s.equals("WRITE_CALENDAR")) return "Can add/change calendar events.";
        if (s.equals("BODY_SENSORS")) return "Body sensors, e.g. heart rate.";
        if (s.equals("BODY_SENSORS_BACKGROUND")) return "Body sensors in background.";
        if (s.equals("ACTIVITY_RECOGNITION")) return "Detects walking/driving etc.";
        if (s.equals("BLUETOOTH_CONNECT")) return "Connect to paired Bluetooth devices.";
        if (s.equals("BLUETOOTH_SCAN")) return "Scan for Bluetooth devices.";
        if (s.equals("BLUETOOTH_ADVERTISE")) return "Advertise over Bluetooth.";
        if (s.equals("NEARBY_WIFI_DEVICES")) return "Discover/connect nearby Wi-Fi devices.";
        if (s.equals("ACCESS_WIFI_STATE")) return "Read Wi-Fi state/network info.";
        if (s.equals("CHANGE_WIFI_STATE")) return "Toggle Wi-Fi, connect to networks.";
        if (s.equals("INTERNET")) return "Full network access.";
        if (s.equals("ACCESS_NETWORK_STATE")) return "Check network connectivity.";
        if (s.equals("RECEIVE_BOOT_COMPLETED")) return "Starts at device boot.";
        if (s.equals("WAKE_LOCK")) return "Keeps CPU awake (battery).";
        if (s.equals("FOREGROUND_SERVICE")) return "Foreground service with notification.";
        if (s.startsWith("FOREGROUND_SERVICE_")) return "Foreground service, type " + s.substring(19).toLowerCase(Locale.US) + ".";
        if (s.equals("REQUEST_IGNORE_BATTERY_OPTIMIZATIONS")) return "Asks out of battery optimization.";
        if (s.equals("SCHEDULE_EXACT_ALARM") || s.equals("USE_EXACT_ALARM")) return "Exact alarms.";
        if (s.equals("USE_FULL_SCREEN_INTENT")) return "Full-screen alerts over lock screen.";
        if (s.equals("USE_BIOMETRIC") || s.equals("USE_FINGERPRINT")) return "Fingerprint/biometric prompt.";
        if (s.equals("NFC")) return "Can use NFC.";
        if (s.equals("VIBRATE")) return "Can vibrate the device.";
        if (s.equals("FLASHLIGHT")) return "Controls the flashlight.";
        if (s.equals("MODIFY_AUDIO_SETTINGS")) return "Changes audio settings/routing.";
        if (s.equals("SET_WALLPAPER")) return "Can set wallpaper.";
        if (s.equals("EXPAND_STATUS_BAR")) return "Expand/collapse status bar.";
        if (s.equals("KILL_BACKGROUND_PROCESSES")) return "Kills other apps' background processes.";
        if (s.equals("DISABLE_KEYGUARD")) return "Can disable the lock screen.";
        if (s.equals("BIND_INPUT_METHOD")) return "Keyboard: sees everything typed.";
        if (s.equals("BIND_WALLPAPER")) return "Live wallpaper service.";
        if (s.equals("BIND_QUICK_SETTINGS_TILE")) return "Quick Settings tile.";
        if (s.equals("BIND_AUTOFILL_SERVICE")) return "Autofill: can see form fields.";
        if (s.equals("READ_LOGS")) return "Reads system logs (system/signature).";
        if (s.equals("WRITE_SECURE_SETTINGS")) return "Writes secure settings (system/signature).";
        if (s.equals("MASTER_CLEAR")) return "Factory reset (system). Very dangerous if granted.";
        if (s.equals("REBOOT") || s.equals("SHUTDOWN")) return "Reboot/shutdown (system).";
        if (s.equals("UWB_RANGING")) return "Ultra-wideband precise ranging.";
        if (s.equals("HIGH_SAMPLING_RATE_SENSORS")) return "High-rate motion sensors.";
        if (s.equals("MANAGE_OWN_CALLS")) return "Manages its own VoIP calls.";
        if (s.equals("READ_VOICEMAIL")) return "Can read voicemail.";
        if (s.equals("WRITE_VOICEMAIL")) return "Can write voicemail.";
        if (s.equals("ADD_VOICEMAIL")) return "Can add voicemail.";
        if (s.equals("TRANSMIT_IR")) return "Infrared transmitter.";
        if (s.equals("SET_TIME_ZONE")) return "Can set time zone.";
        if (s.equals("SET_TIME")) return "Can set system clock.";
        if (name.contains("ACCESSIBILITY")) return "Accessibility-related. Review carefully.";
        if (name.contains("SMS")) return "SMS-related permission.";
        if (name.contains("LOCATION")) return "Location-related permission.";
        if (name.contains("CONTACTS")) return "Contacts-related permission.";
        if (name.contains("CAMERA")) return "Camera-related permission.";
        if (name.contains("AUDIO") || name.contains("MICROPHONE")) return "Audio/microphone-related.";
        if (name.contains("STORAGE") || name.contains("MEDIA")) return "Storage/media-related.";
        if (name.contains("INSTALL")) return "Package-installation-related.";
        if (name.contains("OVERLAY") || name.contains("ALERT_WINDOW")) return "Overlay-window-related.";
        return null;
    }

    // ==================================================================
    // 6. Components (activities / services / receivers / providers)
    // ==================================================================

    /**
     * Lists activities, services, receivers, and providers from
     * PackageManager archive info with exported/enabled flags and
     * guarding permissions. Intent filters (launcher entry, deep
     * links) are not exposed through archive info, so the report
     * says so and only offers a name-based launcher guess; use
     * {@link #manifestXml} to inspect intent-filters. Never throws.
     */
    public static String componentsReport(File apk, Context ctx) {
        try {
            int flags = PackageManager.GET_ACTIVITIES
                    | PackageManager.GET_SERVICES
                    | PackageManager.GET_RECEIVERS
                    | PackageManager.GET_PROVIDERS;
            PackageInfo info = archiveInfo(ctx, apk, flags);
            ActivityInfo[] activities = info.activities == null
                    ? new ActivityInfo[0] : info.activities;
            ServiceInfo[] services = info.services == null
                    ? new ServiceInfo[0] : info.services;
            ActivityInfo[] receivers = info.receivers == null
                    ? new ActivityInfo[0] : info.receivers;
            ProviderInfo[] providers = info.providers == null
                    ? new ProviderInfo[0] : info.providers;
            int exportedTotal = countExportedActivities(activities)
                    + countExportedServices(services)
                    + countExportedActivities(receivers)
                    + countExportedProviders(providers);

            StringBuilder out = new StringBuilder();
            out.append("Components - ").append(apk.getName()).append('\n');
            appendPackageHeader(out, info, apk);
            ApplicationInfo app = info.applicationInfo;
            if (app != null) {
                out.append("Application class: ")
                        .append(app.className == null
                                ? "(default)" : app.className)
                        .append("\nProcess: ")
                        .append(app.processName == null
                                ? info.packageName : app.processName)
                        .append("\nDebuggable: ")
                        .append((app.flags
                                & ApplicationInfo.FLAG_DEBUGGABLE) != 0)
                        .append("  Allow backup: ")
                        .append((app.flags
                                & ApplicationInfo.FLAG_ALLOW_BACKUP) != 0)
                        .append("  Cleartext traffic: ")
                        .append((app.flags & ApplicationInfo
                                .FLAG_USES_CLEARTEXT_TRAFFIC) != 0)
                        .append("  Large heap: ")
                        .append((app.flags
                                & ApplicationInfo.FLAG_LARGE_HEAP) != 0)
                        .append('\n');
            }
            out.append("\nActivities: ").append(activities.length)
                    .append("  Services: ").append(services.length)
                    .append("  Receivers: ").append(receivers.length)
                    .append("  Providers: ").append(providers.length)
                    .append("\nExported components (reachable by "
                            + "other apps): ").append(exportedTotal)
                    .append("\n\nMain/launcher activity: not exposed "
                            + "by archive info (intent filters are "
                            + "not returned).");
            List<String> guesses = launcherGuesses(activities);
            if (guesses.isEmpty()) {
                out.append(" No obvious MainActivity-style name "
                        + "found either.");
            } else {
                out.append(" Name-based guess(es) only: ");
                for (int i = 0; i < guesses.size(); i++) {
                    if (i > 0) {
                        out.append(", ");
                    }
                    out.append(guesses.get(i));
                }
                out.append('.');
            }
            out.append("\nDeep links: also not exposed by archive "
                    + "info. Open the decoded AndroidManifest.xml "
                    + "view and look for intent-filter / action / "
                    + "category / data entries to see launcher and "
                    + "deep-link filters.\n");
            appendActivities(out, "Activities", activities);
            appendServices(out, services);
            appendActivities(out, "Broadcast receivers", receivers);
            appendProviders(out, providers);
            return out.toString();
        } catch (Exception e) {
            return errorText("Components", apk, e);
        }
    }

    private static List<String> launcherGuesses(
            ActivityInfo[] activities) {
        List<String> guesses = new ArrayList<String>();
        for (ActivityInfo activity : activities) {
            if (activity == null || activity.name == null) {
                continue;
            }
            String simple = activity.name;
            int dot = simple.lastIndexOf('.');
            if (dot >= 0) {
                simple = simple.substring(dot + 1);
            }
            if ("MainActivity".equals(simple)
                    || "Main".equals(simple)
                    || simple.contains("Launcher")) {
                guesses.add(activity.name);
                if (guesses.size() >= 5) {
                    break;
                }
            }
        }
        return guesses;
    }

    private static int countExportedActivities(ActivityInfo[] items) {
        int count = 0;
        for (ActivityInfo item : items) {
            if (item != null && item.exported) {
                count++;
            }
        }
        return count;
    }

    private static int countExportedServices(ServiceInfo[] items) {
        int count = 0;
        for (ServiceInfo item : items) {
            if (item != null && item.exported) {
                count++;
            }
        }
        return count;
    }

    private static int countExportedProviders(ProviderInfo[] items) {
        int count = 0;
        for (ProviderInfo item : items) {
            if (item != null && item.exported) {
                count++;
            }
        }
        return count;
    }

    private static void appendActivities(StringBuilder out,
                                         String title,
                                         ActivityInfo[] items) {
        List<ActivityInfo> sorted = new ArrayList<ActivityInfo>();
        for (ActivityInfo item : items) {
            if (item != null) {
                sorted.add(item);
            }
        }
        Collections.sort(sorted, new Comparator<ActivityInfo>() {
            @Override
            public int compare(ActivityInfo a, ActivityInfo b) {
                if (a.exported != b.exported) {
                    return a.exported ? -1 : 1;
                }
                return safeName(a.name).compareTo(safeName(b.name));
            }
        });
        out.append("\n== ").append(title).append(" (")
                .append(sorted.size()).append(", ")
                .append(countExportedActivities(items))
                .append(" exported) ==\n");
        int shown = 0;
        for (ActivityInfo item : sorted) {
            if (shown >= MAX_LIST_LINES) {
                out.append("  ... ").append(sorted.size() - shown)
                        .append(" more not shown (cap).\n");
                break;
            }
            shown++;
            out.append("  ").append(item.exported ? "[exported] "
                            : "[private]  ")
                    .append(safeName(item.name));
            if (!item.enabled) {
                out.append("  (disabled)");
            }
            if (item.permission != null) {
                out.append("\n      Permission: ").append(item.permission);
            }
            if (item.targetActivity != null) {
                out.append("\n      Alias for: ")
                        .append(item.targetActivity);
            }
            if (item.processName != null
                    && !item.processName.equals(item.packageName)) {
                out.append("\n      Process: ").append(item.processName);
            }
            out.append('\n');
        }
        if (sorted.isEmpty()) {
            out.append("  (none)\n");
        }
    }

    private static void appendServices(StringBuilder out,
                                       ServiceInfo[] items) {
        List<ServiceInfo> sorted = new ArrayList<ServiceInfo>();
        for (ServiceInfo item : items) {
            if (item != null) {
                sorted.add(item);
            }
        }
        Collections.sort(sorted, new Comparator<ServiceInfo>() {
            @Override
            public int compare(ServiceInfo a, ServiceInfo b) {
                if (a.exported != b.exported) {
                    return a.exported ? -1 : 1;
                }
                return safeName(a.name).compareTo(safeName(b.name));
            }
        });
        out.append("\n== Services (").append(sorted.size())
                .append(", ").append(countExportedServices(items))
                .append(" exported) ==\n");
        int shown = 0;
        for (ServiceInfo item : sorted) {
            if (shown >= MAX_LIST_LINES) {
                out.append("  ... ").append(sorted.size() - shown)
                        .append(" more not shown (cap).\n");
                break;
            }
            shown++;
            out.append("  ").append(item.exported ? "[exported] "
                            : "[private]  ")
                    .append(safeName(item.name));
            if (!item.enabled) {
                out.append("  (disabled)");
            }
            if (item.permission != null) {
                out.append("\n      Permission: ").append(item.permission);
            }
            if (item.processName != null
                    && !item.processName.equals(item.packageName)) {
                out.append("\n      Process: ").append(item.processName);
            }
            out.append('\n');
        }
        if (sorted.isEmpty()) {
            out.append("  (none)\n");
        }
    }

    private static void appendProviders(StringBuilder out,
                                        ProviderInfo[] items) {
        List<ProviderInfo> sorted = new ArrayList<ProviderInfo>();
        for (ProviderInfo item : items) {
            if (item != null) {
                sorted.add(item);
            }
        }
        Collections.sort(sorted, new Comparator<ProviderInfo>() {
            @Override
            public int compare(ProviderInfo a, ProviderInfo b) {
                if (a.exported != b.exported) {
                    return a.exported ? -1 : 1;
                }
                return safeName(a.name).compareTo(safeName(b.name));
            }
        });
        out.append("\n== Content providers (").append(sorted.size())
                .append(", ").append(countExportedProviders(items))
                .append(" exported) ==\n");
        int shown = 0;
        for (ProviderInfo item : sorted) {
            if (shown >= MAX_LIST_LINES) {
                out.append("  ... ").append(sorted.size() - shown)
                        .append(" more not shown (cap).\n");
                break;
            }
            shown++;
            out.append("  ").append(item.exported ? "[exported] "
                            : "[private]  ")
                    .append(safeName(item.name));
            if (!item.enabled) {
                out.append("  (disabled)");
            }
            if (item.authority != null) {
                out.append("\n      Authority: ").append(item.authority);
            }
            if (item.readPermission != null) {
                out.append("\n      Read permission: ")
                        .append(item.readPermission);
            }
            if (item.writePermission != null) {
                out.append("\n      Write permission: ")
                        .append(item.writePermission);
            }
            if (item.grantUriPermissions) {
                out.append("\n      Grants URI permissions: true");
            }
            out.append('\n');
        }
        if (sorted.isEmpty()) {
            out.append("  (none)\n");
        }
    }

    // ==================================================================
    // 7. Bundle report (AAB / APKS / XAPK / APKM)
    // ==================================================================

    /**
     * Lists a bundle-style zip (AAB, APKS, XAPK, APKM): split APK
     * entries with sizes, base.apk / base module detection,
     * manifest presence, AAB modules, BundleConfig.pb / toc.pb /
     * manifest.json presence, top-level folders, largest entries,
     * and total entries/size. Never throws.
     */
    public static String bundleReport(File file) {
        try {
            BundleStats stats = scanBundle(file);
            StringBuilder out = new StringBuilder();
            out.append("Bundle report - ").append(file.getName())
                    .append("\nDetected kind: ").append(stats.kind)
                    .append("\nFile size: ")
                    .append(humanSize(file.length()))
                    .append("\nEntries: ").append(stats.totalEntries)
                    .append(" (").append(stats.fileEntries)
                    .append(" files, ").append(stats.dirEntries)
                    .append(" folders)")
                    .append("\nUncompressed total: ")
                    .append(humanSize(stats.uncompressedTotal))
                    .append("  Compressed total: ")
                    .append(humanSize(stats.compressedTotal));
            if (stats.unknownSizes > 0) {
                out.append("  (").append(stats.unknownSizes)
                        .append(" entries report no size)");
            }
            if (stats.truncatedScan) {
                out.append("\nNote: entry scan stopped at ")
                        .append(MAX_ZIP_ENTRIES)
                        .append(" entries (cap); totals are partial.");
            }
            out.append("\n\nBase APK: ")
                    .append(stats.baseApk == null
                            ? "not found" : stats.baseApk);
            if (!stats.modules.isEmpty()) {
                out.append("\nAAB modules (folders with a manifest): ");
                boolean first = true;
                for (String module : stats.modules) {
                    if (!first) {
                        out.append(", ");
                    }
                    first = false;
                    out.append(module);
                }
            }
            out.append("\nBundleConfig.pb: ")
                    .append(stats.hasBundleConfig ? "present" : "absent")
                    .append("  toc.pb (APKS contents): ")
                    .append(stats.hasToc ? "present" : "absent")
                    .append("  manifest.json (XAPK/APKM): ")
                    .append(stats.hasManifestJson ? "present" : "absent")
                    .append("  BUNDLE-METADATA: ")
                    .append(stats.hasBundleMetadata ? "present"
                            : "absent");
            out.append("\nManifest entries (")
                    .append(stats.manifestPaths.size()).append("):");
            if (stats.manifestPaths.isEmpty()) {
                out.append(" none found");
            } else {
                for (String path : stats.manifestPaths) {
                    out.append("\n  ").append(path);
                }
                if (stats.manifestOverflow > 0) {
                    out.append("\n  ... ")
                            .append(stats.manifestOverflow)
                            .append(" more not shown (cap).");
                }
            }
            out.append("\n\nSplit / inner APKs (")
                    .append(stats.splitApks.size()).append("):");
            if (stats.splitApks.isEmpty()) {
                out.append(" none. Single APK or plain zip, not a "
                        + "split bundle.");
            } else {
                for (String line : stats.splitApks) {
                    out.append("\n  ").append(line);
                }
                if (stats.splitOverflow > 0) {
                    out.append("\n  ... ").append(stats.splitOverflow)
                            .append(" more not shown (cap).");
                }
            }
            out.append("\n\nTop-level folders:");
            if (stats.topLevel.isEmpty()) {
                out.append(" (everything at the root)");
            } else {
                for (Map.Entry<String, long[]> e
                        : stats.topLevel.entrySet()) {
                    out.append("\n  ").append(e.getKey()).append("/  ")
                            .append(e.getValue()[0]).append(" entries, ")
                            .append(humanSize(e.getValue()[1]));
                }
                if (stats.topLevelOverflow > 0) {
                    out.append("\n  ... ")
                            .append(stats.topLevelOverflow)
                            .append(" entries in further folders "
                                    + "not shown (cap).");
                }
            }
            out.append("\n\nLargest entries:");
            if (stats.largest.isEmpty()) {
                out.append(" (none)");
            } else {
                for (String line : stats.largest) {
                    out.append("\n  ").append(line);
                }
            }
            out.append("\n\nInstall note: ");
            if (stats.kind.startsWith("AAB")) {
                out.append("an AAB is not directly installable; it "
                        + "must be turned into APKs first (Play, or "
                        + "bundletool).");
            } else if (!stats.splitApks.isEmpty()) {
                out.append("split bundles need an installer that "
                        + "installs all splits together; installing "
                        + "only the base APK usually fails or crashes.");
            } else {
                out.append("no inner splits detected.");
            }
            out.append('\n');
            return out.toString();
        } catch (Exception e) {
            return errorText("Bundle report", file, e);
        }
    }

    private static final class BundleStats {
        String kind = "zip";
        int totalEntries;
        int fileEntries;
        int dirEntries;
        long uncompressedTotal;
        long compressedTotal;
        int unknownSizes;
        boolean truncatedScan;
        String baseApk;
        final Set<String> modules = new TreeSet<String>();
        boolean hasBundleConfig;
        boolean hasToc;
        boolean hasManifestJson;
        boolean hasBundleMetadata;
        final List<String> manifestPaths = new ArrayList<String>();
        int manifestOverflow;
        final List<String> splitApks = new ArrayList<String>();
        int splitOverflow;
        final Map<String, long[]> topLevel = new TreeMap<String, long[]>();
        int topLevelOverflow;
        final List<String> largest = new ArrayList<String>();
    }

    private static BundleStats scanBundle(File file) throws IOException {
        BundleStats stats = new BundleStats();
        List<ZipEntry> largestEntries = new ArrayList<ZipEntry>();
        Comparator<ZipEntry> bySizeDesc = new Comparator<ZipEntry>() {
            @Override
            public int compare(ZipEntry a, ZipEntry b) {
                return Long.compare(b.getSize(), a.getSize());
            }
        };
        try (ZipFile zip = openZip(file)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                if (stats.totalEntries >= MAX_ZIP_ENTRIES) {
                    stats.truncatedScan = true;
                    break;
                }
                ZipEntry entry = entries.nextElement();
                stats.totalEntries++;
                String name = entry.getName();
                if (name == null) {
                    continue;
                }
                if (entry.isDirectory()) {
                    stats.dirEntries++;
                } else {
                    stats.fileEntries++;
                }
                long size = entry.getSize();
                long compressed = entry.getCompressedSize();
                if (size >= 0) {
                    stats.uncompressedTotal += size;
                } else if (!entry.isDirectory()) {
                    stats.unknownSizes++;
                }
                if (compressed >= 0) {
                    stats.compressedTotal += compressed;
                }
                String lower = name.toLowerCase(Locale.US);
                String baseName = name;
                int slash = name.lastIndexOf('/');
                if (slash >= 0) {
                    baseName = name.substring(slash + 1);
                }
                if ("base.apk".equals(baseName)
                        || "base-master.apk".equals(baseName)) {
                    stats.baseApk = name;
                }
                if (lower.endsWith(".apk") && !entry.isDirectory()) {
                    if (stats.splitApks.size() < 1000) {
                        stats.splitApks.add(name + "  "
                                + humanSize(Math.max(0, size))
                                + " (compressed "
                                + humanSize(Math.max(0, compressed))
                                + ")");
                    } else {
                        stats.splitOverflow++;
                    }
                }
                if ("AndroidManifest.xml".equals(baseName)) {
                    if (stats.manifestPaths.size() < 100) {
                        stats.manifestPaths.add(name + "  "
                                + humanSize(Math.max(0, size)));
                    } else {
                        stats.manifestOverflow++;
                    }
                    String[] parts = name.split("/");
                    if (parts.length == 3 && "manifest".equals(parts[1])) {
                        stats.modules.add(parts[0]);
                    }
                }
                if ("BundleConfig.pb".equals(name)) {
                    stats.hasBundleConfig = true;
                }
                if ("toc.pb".equals(baseName)) {
                    stats.hasToc = true;
                }
                if ("manifest.json".equals(name)) {
                    stats.hasManifestJson = true;
                }
                if (name.startsWith("BUNDLE-METADATA/")) {
                    stats.hasBundleMetadata = true;
                }
                int firstSlash = name.indexOf('/');
                if (firstSlash > 0) {
                    String top = name.substring(0, firstSlash);
                    long[] agg = stats.topLevel.get(top);
                    if (agg == null && stats.topLevel.size() < 200) {
                        agg = new long[2];
                        stats.topLevel.put(top, agg);
                    }
                    if (agg == null) {
                        stats.topLevelOverflow++;
                    } else {
                        agg[0]++;
                        agg[1] += Math.max(0, size);
                    }
                }
                if (!entry.isDirectory() && size > 0) {
                    largestEntries.add(entry);
                    if (largestEntries.size() > 64) {
                        Collections.sort(largestEntries, bySizeDesc);
                        while (largestEntries.size() > 20) {
                            largestEntries.remove(
                                    largestEntries.size() - 1);
                        }
                    }
                }
            }
        }
        Collections.sort(largestEntries, bySizeDesc);
        for (int i = 0; i < largestEntries.size() && i < 20; i++) {
            ZipEntry entry = largestEntries.get(i);
            stats.largest.add(entry.getName() + "  "
                    + humanSize(Math.max(0, entry.getSize())));
        }
        Collections.sort(stats.splitApks);
        Collections.sort(stats.manifestPaths);
        String fileLower = file.getName().toLowerCase(Locale.US);
        if (stats.hasBundleConfig || fileLower.endsWith(".aab")
                || !stats.modules.isEmpty()) {
            stats.kind = "AAB (Android App Bundle)";
        } else if (fileLower.endsWith(".apks") || stats.hasToc) {
            stats.kind = "APKS (split APK set)";
        } else if (fileLower.endsWith(".xapk")) {
            stats.kind = "XAPK (split APK + expansion data)";
        } else if (fileLower.endsWith(".apkm")) {
            stats.kind = "APKM (split APK bundle)";
        } else if (!stats.splitApks.isEmpty()) {
            stats.kind = "zip containing split APKs";
        } else if (fileLower.endsWith(".apk")) {
            stats.kind = "single APK (no inner splits)";
        } else {
            stats.kind = "plain zip";
        }
        return stats;
    }

    // ==================================================================
    // 8. Zipalign check (sequential local-header parse)
    // ==================================================================

    /**
     * Walks zip local file headers in order and checks the data
     * offset of every stored (uncompressed) entry: 4-byte alignment
     * generally, 4096-byte page alignment for {@code .so} files
     * (with a 16384 note for 16 KB page devices). Deflated entries
     * do not need alignment and are only counted. Handles zip64
     * extra fields and data-descriptor entries by scanning for the
     * next plausible header. Partial/malformed files produce a
     * partial report with the problem noted. Never throws.
     */
    public static String zipalignReport(File apk) {
        StringBuilder out = new StringBuilder();
        out.append("Zipalign check - ")
                .append(apk == null ? "?" : apk.getName()).append('\n');
        if (apk == null || !apk.isFile()) {
            out.append("Error: file not found.\n");
            return out.toString();
        }
        long fileLength = apk.length();
        int entries = 0;
        int stored = 0;
        int deflated = 0;
        int otherMethod = 0;
        int encrypted = 0;
        int descriptorEntries = 0;
        int aligned4 = 0;
        List<String> misaligned = new ArrayList<String>();
        int misalignedTotal = 0;
        int soStored = 0;
        int soAligned4096 = 0;
        int soAligned16384 = 0;
        List<String> soMisaligned = new ArrayList<String>();
        int soMisalignedTotal = 0;
        String stopNote = null;

        try (RandomAccessFile raf = new RandomAccessFile(apk, "r")) {
            long pos = 0;
            while (pos + 4 <= fileLength) {
                if (entries >= MAX_ZIP_ENTRIES) {
                    stopNote = "Stopped at " + MAX_ZIP_ENTRIES
                            + " entries (cap).";
                    break;
                }
                byte[] sig = readAt(raf, pos, 4);
                if (isSig(sig, 0x02, 0x01)) {
                    stopNote = "Reached the central directory at "
                            + "offset " + pos + " (normal end of the "
                            + "local entries).";
                    break;
                }
                if (isSig(sig, 0x06, 0x05)) {
                    stopNote = "Reached the end-of-central-directory "
                            + "record at offset " + pos + ".";
                    break;
                }
                if (!isSig(sig, 0x04, 0x03)) {
                    stopNote = "Expected a local file header at offset "
                            + pos + " but found bytes "
                            + hexBytes(sig, 0, 4)
                            + "; stopping. The file may have a prefix "
                            + "(self-extracting stub) or be damaged.";
                    break;
                }
                if (pos + 30 > fileLength) {
                    stopNote = "Truncated local header at offset "
                            + pos + ".";
                    break;
                }
                byte[] header = readAt(raf, pos, 30);
                int flags = u16(header, 6);
                int method = u16(header, 8);
                long compressedSize = u32(header, 18);
                long uncompressedSize = u32(header, 22);
                int nameLength = u16(header, 26);
                int extraLength = u16(header, 28);
                long dataOffset = pos + 30L + nameLength + extraLength;
                if (dataOffset > fileLength) {
                    stopNote = "Entry at offset " + pos
                            + " claims name+extra past the end of "
                            + "the file; stopping.";
                    break;
                }
                byte[] nameBytes = readAt(raf, pos + 30, nameLength);
                String name = new String(nameBytes,
                        StandardCharsets.UTF_8);
                if (compressedSize == 0xFFFFFFFFL
                        || uncompressedSize == 0xFFFFFFFFL) {
                    byte[] extra = readAt(raf, pos + 30 + nameLength,
                            extraLength);
                    long[] sizes = zip64Sizes(extra, uncompressedSize,
                            compressedSize);
                    uncompressedSize = sizes[0];
                    compressedSize = sizes[1];
                }
                entries++;
                boolean hasDescriptor = (flags & 0x08) != 0;
                if (hasDescriptor) {
                    descriptorEntries++;
                }
                if ((flags & 0x01) != 0) {
                    encrypted++;
                }
                if (method == ZipEntry.STORED) {
                    stored++;
                    long remainder = dataOffset % 4;
                    if (remainder == 0) {
                        aligned4++;
                    } else {
                        misalignedTotal++;
                        if (misaligned.size() < MAX_DIFF_LINES) {
                            misaligned.add(name + "  data offset "
                                    + dataOffset + " (off by "
                                    + remainder + ", needs "
                                    + (4 - remainder)
                                    + " padding bytes)");
                        }
                    }
                    if (name.toLowerCase(Locale.US).endsWith(".so")) {
                        soStored++;
                        if (dataOffset % 4096 == 0) {
                            soAligned4096++;
                        } else {
                            soMisalignedTotal++;
                            if (soMisaligned.size() < MAX_DIFF_LINES) {
                                soMisaligned.add(name
                                        + "  data offset " + dataOffset
                                        + " (offset % 4096 = "
                                        + (dataOffset % 4096) + ")");
                            }
                        }
                        if (dataOffset % 16384 == 0) {
                            soAligned16384++;
                        }
                    }
                } else if (method == ZipEntry.DEFLATED) {
                    deflated++;
                } else {
                    otherMethod++;
                }

                // Advance to the next local header.
                boolean sizeKnown = !(hasDescriptor
                        && compressedSize == 0);
                if (sizeKnown && compressedSize >= 0
                        && compressedSize != 0xFFFFFFFFL) {
                    long next = dataOffset + compressedSize;
                    if (next > fileLength) {
                        stopNote = "Entry \"" + name
                                + "\" data runs past the end of the "
                                + "file; stopping.";
                        break;
                    }
                    if (hasDescriptor) {
                        next = skipDescriptor(raf, next, fileLength);
                    }
                    if (next <= pos) {
                        stopNote = "Entry \"" + name
                                + "\" does not advance the offset; "
                                + "stopping to avoid a loop.";
                        break;
                    }
                    pos = next;
                } else {
                    long next = findNextHeader(raf, dataOffset,
                            fileLength);
                    if (next < 0) {
                        stopNote = "Could not find the next header "
                                + "after data-descriptor entry \""
                                + name + "\"; stopping.";
                        break;
                    }
                    pos = next;
                }
            }
        } catch (Exception e) {
            stopNote = "Read error: " + message(e);
        }

        out.append("File size: ").append(humanSize(fileLength))
                .append("\nLocal entries parsed: ").append(entries)
                .append("  Stored: ").append(stored)
                .append("  Deflated: ").append(deflated);
        if (otherMethod > 0) {
            out.append("  Other method: ").append(otherMethod);
        }
        if (encrypted > 0) {
            out.append("  Encrypted: ").append(encrypted);
        }
        if (descriptorEntries > 0) {
            out.append("  Data-descriptor entries: ")
                    .append(descriptorEntries);
        }
        out.append("\n\nStored entries 4-byte aligned: ")
                .append(aligned4).append(" / ").append(stored);
        if (stored > 0 && misalignedTotal == 0) {
            out.append("  -> zipaligned (stored entries).");
        } else if (misalignedTotal > 0) {
            out.append("  -> ").append(misalignedTotal)
                    .append(" misaligned; run zipalign -f -p 4.");
        }
        out.append('\n');
        for (String line : misaligned) {
            out.append("  MISALIGNED ").append(line).append('\n');
        }
        if (misalignedTotal > misaligned.size()) {
            out.append("  ... ")
                    .append(misalignedTotal - misaligned.size())
                    .append(" more misaligned not shown (cap).\n");
        }
        out.append("\nStored .so page alignment: ")
                .append(soAligned4096).append(" / ").append(soStored)
                .append(" at 4096 bytes, ").append(soAligned16384)
                .append(" / ").append(soStored)
                .append(" at 16384 bytes (16 KB page devices).");
        if (soStored == 0) {
            out.append(" No stored .so entries; page alignment "
                    + "only matters for stored native libraries "
                    + "(extractNativeLibs=false).");
        } else if (soMisalignedTotal == 0) {
            out.append(" All stored .so files are page aligned.");
        }
        out.append('\n');
        for (String line : soMisaligned) {
            out.append("  NOT PAGE ALIGNED ").append(line).append('\n');
        }
        if (soMisalignedTotal > soMisaligned.size()) {
            out.append("  ... ")
                    .append(soMisalignedTotal - soMisaligned.size())
                    .append(" more not shown (cap).\n");
        }
        out.append("\nNote: only stored entries need alignment; "
                + "deflated entries are inflated at install/load "
                + "time. Alignment lets Android mmap stored files "
                + "directly instead of copying them.\n");
        if (stopNote != null) {
            out.append("Parse note: ").append(stopNote).append('\n');
        }
        return out.toString();
    }

    private static boolean isSig(byte[] sig, int third, int fourth) {
        return sig.length >= 4 && sig[0] == 'P' && sig[1] == 'K'
                && (sig[2] & 0xFF) == third
                && (sig[3] & 0xFF) == fourth;
    }

    private static byte[] readAt(RandomAccessFile raf, long pos,
                                 int length) throws IOException {
        byte[] buffer = new byte[length];
        raf.seek(pos);
        raf.readFully(buffer);
        return buffer;
    }

    /** Zip64 extra field (0x0001): sizes for 0xFFFFFFFF placeholders. */
    private static long[] zip64Sizes(byte[] extra, long uncompressed,
                                     long compressed) {
        long[] result = new long[]{uncompressed, compressed};
        int pos = 0;
        while (pos + 4 <= extra.length) {
            int id;
            int size;
            try {
                id = u16(extra, pos);
                size = u16(extra, pos + 2);
            } catch (IOException e) {
                break;
            }
            int body = pos + 4;
            if (body + size > extra.length) {
                break;
            }
            if (id == 0x0001) {
                int cursor = body;
                try {
                    if (uncompressed == 0xFFFFFFFFL
                            && cursor + 8 <= body + size) {
                        result[0] = u64(extra, cursor);
                        cursor += 8;
                    }
                    if (compressed == 0xFFFFFFFFL
                            && cursor + 8 <= body + size) {
                        result[1] = u64(extra, cursor);
                    }
                } catch (IOException ignored) {
                    // Keep placeholder values; caller stops safely.
                }
                break;
            }
            pos = body + size;
        }
        return result;
    }

    /**
     * Skips a data descriptor after entry data. With signature it
     * is 16 bytes (24 for zip64 sizes); without, 12 (20 zip64).
     * The following bytes decide which shape fits.
     */
    private static long skipDescriptor(RandomAccessFile raf, long pos,
                                       long fileLength)
            throws IOException {
        if (pos + 4 <= fileLength) {
            byte[] sig = readAt(raf, pos, 4);
            if (isSig(sig, 0x08, 0x07)) {
                if (pos + 16 <= fileLength
                        && looksLikeHeaderAt(raf, pos + 16,
                        fileLength)) {
                    return pos + 16;
                }
                if (pos + 24 <= fileLength
                        && looksLikeHeaderAt(raf, pos + 24,
                        fileLength)) {
                    return pos + 24;
                }
                return Math.min(pos + 16, fileLength);
            }
        }
        if (pos + 12 <= fileLength
                && looksLikeHeaderAt(raf, pos + 12, fileLength)) {
            return pos + 12;
        }
        if (pos + 20 <= fileLength
                && looksLikeHeaderAt(raf, pos + 20, fileLength)) {
            return pos + 20;
        }
        return pos;
    }

    private static boolean looksLikeHeaderAt(RandomAccessFile raf,
                                             long pos, long fileLength)
            throws IOException {
        if (pos >= fileLength) {
            return true;
        }
        if (pos + 4 > fileLength) {
            return false;
        }
        byte[] sig = readAt(raf, pos, 4);
        return isSig(sig, 0x04, 0x03) || isSig(sig, 0x02, 0x01)
                || isSig(sig, 0x06, 0x05);
    }

    /**
     * Fallback for data-descriptor entries whose compressed size
     * is not in the local header: scan for the next plausible
     * PK signature. A local-header candidate must also parse as a
     * sane header with a printable name, which keeps false hits
     * inside compressed data rare; the report counts these entries
     * so the uncertainty is visible.
     */
    private static long findNextHeader(RandomAccessFile raf, long from,
                                       long fileLength)
            throws IOException {
        byte[] chunk = new byte[64 * 1024];
        long pos = from;
        int carry = 0;
        byte[] carryBytes = new byte[3];
        while (pos < fileLength) {
            int toRead = (int) Math.min(chunk.length - carry,
                    fileLength - pos);
            if (toRead <= 0) {
                break;
            }
            System.arraycopy(carryBytes, 0, chunk, 0, carry);
            raf.seek(pos);
            raf.readFully(chunk, carry, toRead);
            int available = carry + toRead;
            long chunkStart = pos - carry;
            for (int i = 0; i + 4 <= available; i++) {
                if (chunk[i] != 'P' || chunk[i + 1] != 'K') {
                    continue;
                }
                int third = chunk[i + 2] & 0xFF;
                int fourth = chunk[i + 3] & 0xFF;
                long candidate = chunkStart + i;
                if (candidate <= from) {
                    continue;
                }
                if (third == 0x08 && fourth == 0x07) {
                    long after = skipDescriptor(raf, candidate,
                            fileLength);
                    if (after > candidate) {
                        return after;
                    }
                } else if (third == 0x02 && fourth == 0x01) {
                    return candidate;
                } else if (third == 0x06 && fourth == 0x05) {
                    return candidate;
                } else if (third == 0x04 && fourth == 0x03
                        && plausibleLocalHeader(raf, candidate,
                        fileLength)) {
                    return candidate;
                }
            }
            carry = Math.min(3, available);
            System.arraycopy(chunk, available - carry, carryBytes, 0,
                    carry);
            pos += toRead;
        }
        return -1;
    }

    private static boolean plausibleLocalHeader(RandomAccessFile raf,
                                                long pos,
                                                long fileLength)
            throws IOException {
        if (pos + 30 > fileLength) {
            return false;
        }
        byte[] header = readAt(raf, pos, 30);
        int method = u16(header, 8);
        int nameLength = u16(header, 26);
        int extraLength = u16(header, 28);
        if (method > 99 || nameLength == 0 || nameLength > 4096
                || pos + 30L + nameLength + extraLength > fileLength) {
            return false;
        }
        byte[] name = readAt(raf, pos + 30, nameLength);
        for (byte b : name) {
            int value = b & 0xFF;
            if (value == 0 || value < 0x09
                    || (value > 0x0D && value < 0x20)) {
                return false;
            }
        }
        return true;
    }

    // ==================================================================
    // 9. Compare two APKs
    // ==================================================================

    /**
     * Compares two APKs: file size, package, version, min/target
     * SDK, permissions added/removed, zip entries added / removed /
     * changed (size or CRC) with capped lists, dex count, and
     * native library differences. Package details need a context;
     * pass null to compare zip structure only. Never throws.
     */
    public static String compareApks(File a, File b, Context ctx) {
        try {
            StringBuilder out = new StringBuilder();
            out.append("Compare APKs\nA: ")
                    .append(a == null ? "?" : a.getName())
                    .append("  ").append(humanSize(lengthOf(a)))
                    .append("\nB: ")
                    .append(b == null ? "?" : b.getName())
                    .append("  ").append(humanSize(lengthOf(b)));
            long sizeDiff = lengthOf(b) - lengthOf(a);
            out.append("\nSize change B-A: ")
                    .append(sizeDiff >= 0 ? "+" : "-")
                    .append(humanSize(Math.abs(sizeDiff)));
            if (lengthOf(a) > 0) {
                out.append(String.format(Locale.US, " (%+.1f%%)",
                        sizeDiff * 100.0 / lengthOf(a)));
            }
            out.append('\n');

            PackageInfo infoA = null;
            PackageInfo infoB = null;
            if (ctx != null) {
                try {
                    infoA = archiveInfo(ctx, a,
                            PackageManager.GET_PERMISSIONS);
                } catch (Exception e) {
                    out.append("\nPackage info A unavailable: ")
                            .append(message(e)).append('\n');
                }
                try {
                    infoB = archiveInfo(ctx, b,
                            PackageManager.GET_PERMISSIONS);
                } catch (Exception e) {
                    out.append("\nPackage info B unavailable: ")
                            .append(message(e)).append('\n');
                }
            } else {
                out.append("\n(No context supplied; package, version, "
                        + "SDK and permission comparison skipped.)\n");
            }
            if (infoA != null || infoB != null) {
                out.append("\nPackage A: ").append(packageLine(infoA))
                        .append("\nPackage B: ")
                        .append(packageLine(infoB)).append('\n');
                if (infoA != null && infoB != null) {
                    boolean samePackage = safeName(infoA.packageName)
                            .equals(safeName(infoB.packageName));
                    out.append("Same package: ").append(samePackage);
                    long codeA = versionCodeOf(infoA);
                    long codeB = versionCodeOf(infoB);
                    out.append("  Version code: ").append(codeA)
                            .append(" -> ").append(codeB);
                    if (codeB > codeA) {
                        out.append(" (B is newer)");
                    } else if (codeB < codeA) {
                        out.append(" (B is OLDER; Android will refuse "
                                + "it as an update)");
                    } else {
                        out.append(" (same version code)");
                    }
                    out.append("\nVersion name: ")
                            .append(safeName(infoA.versionName))
                            .append(" -> ")
                            .append(safeName(infoB.versionName))
                            .append("\nMin SDK: ").append(minSdkOf(infoA))
                            .append(" -> ").append(minSdkOf(infoB))
                            .append("  Target SDK: ")
                            .append(targetSdkOf(infoA)).append(" -> ")
                            .append(targetSdkOf(infoB)).append('\n');
                    appendSetDiff(out, "Permissions",
                            permissionSet(infoA), permissionSet(infoB));
                }
            }

            EntryMap mapA = readEntryMap(a);
            EntryMap mapB = readEntryMap(b);
            out.append("\nEntries: A ").append(mapA.total)
                    .append(", B ").append(mapB.total);
            if (mapA.truncated || mapB.truncated) {
                out.append(" (scan capped at ").append(MAX_ZIP_ENTRIES)
                        .append("; diff may be partial)");
            }
            out.append('\n');
            List<String> added = new ArrayList<String>();
            List<String> removed = new ArrayList<String>();
            List<String> changed = new ArrayList<String>();
            int unchanged = 0;
            for (Map.Entry<String, long[]> e : mapB.map.entrySet()) {
                long[] inA = mapA.map.get(e.getKey());
                if (inA == null) {
                    added.add(e.getKey() + "  "
                            + humanSize(Math.max(0, e.getValue()[0])));
                } else if (inA[0] != e.getValue()[0]
                        || inA[1] != e.getValue()[1]) {
                    changed.add(e.getKey() + "  "
                            + humanSize(Math.max(0, inA[0]))
                            + " -> "
                            + humanSize(Math.max(0, e.getValue()[0]))
                            + (inA[0] == e.getValue()[0]
                            ? " (same size, CRC differs)" : ""));
                } else {
                    unchanged++;
                }
            }
            for (String name : mapA.map.keySet()) {
                if (!mapB.map.containsKey(name)) {
                    removed.add(name + "  "
                            + humanSize(Math.max(0,
                            mapA.map.get(name)[0])));
                }
            }
            out.append("Added in B: ").append(added.size())
                    .append("  Removed from A: ").append(removed.size())
                    .append("  Changed: ").append(changed.size())
                    .append("  Unchanged: ").append(unchanged)
                    .append('\n');
            appendCappedList(out, "Added entries", added);
            appendCappedList(out, "Removed entries", removed);
            appendCappedList(out, "Changed entries", changed);

            appendSubsetDiff(out, "DEX files", mapA, mapB, true);
            appendSubsetDiff(out, "Native libraries", mapA, mapB,
                    false);
            out.append("\nNote: entry change detection uses size + "
                    + "CRC from the zip directory, not a full hash.\n");
            return out.toString();
        } catch (Exception e) {
            return "Compare APKs\nError: " + message(e) + "\n";
        }
    }

    private static long lengthOf(File file) {
        return file == null ? 0 : Math.max(0, file.length());
    }

    private static String packageLine(PackageInfo info) {
        if (info == null) {
            return "(unavailable)";
        }
        return safeName(info.packageName) + "  version "
                + safeName(info.versionName) + " (" + versionCodeOf(info)
                + ")  minSdk " + minSdkOf(info) + "  targetSdk "
                + targetSdkOf(info);
    }

    private static Set<String> permissionSet(PackageInfo info) {
        Set<String> set = new TreeSet<String>();
        if (info != null && info.requestedPermissions != null) {
            for (String permission : info.requestedPermissions) {
                if (permission != null) {
                    set.add(permission);
                }
            }
        }
        return set;
    }

    private static void appendSetDiff(StringBuilder out, String title,
                                      Set<String> a, Set<String> b) {
        List<String> added = new ArrayList<String>();
        List<String> removed = new ArrayList<String>();
        for (String item : b) {
            if (!a.contains(item)) {
                added.add(item);
            }
        }
        for (String item : a) {
            if (!b.contains(item)) {
                removed.add(item);
            }
        }
        out.append(title).append(": A ").append(a.size())
                .append(", B ").append(b.size())
                .append(", added ").append(added.size())
                .append(", removed ").append(removed.size())
                .append('\n');
        appendCappedList(out, title + " added in B", added);
        appendCappedList(out, title + " removed from A", removed);
    }

    private static void appendCappedList(StringBuilder out,
                                         String title,
                                         List<String> lines) {
        if (lines.isEmpty()) {
            return;
        }
        out.append(title).append(" (").append(lines.size())
                .append("):\n");
        int shown = Math.min(lines.size(), MAX_DIFF_LINES);
        for (int i = 0; i < shown; i++) {
            out.append("  ").append(lines.get(i)).append('\n');
        }
        if (lines.size() > shown) {
            out.append("  ... ").append(lines.size() - shown)
                    .append(" more not shown (cap).\n");
        }
    }

    private static void appendSubsetDiff(StringBuilder out,
                                         String title, EntryMap mapA,
                                         EntryMap mapB, boolean dex) {
        Map<String, Long> a = subsetSizes(mapA, dex);
        Map<String, Long> b = subsetSizes(mapB, dex);
        out.append("\n").append(title).append(": A ")
                .append(a.size()).append(", B ").append(b.size());
        long totalA = 0;
        long totalB = 0;
        for (Long size : a.values()) {
            totalA += Math.max(0, size);
        }
        for (Long size : b.values()) {
            totalB += Math.max(0, size);
        }
        out.append("  Size: ").append(humanSize(totalA))
                .append(" -> ").append(humanSize(totalB)).append('\n');
        List<String> lines = new ArrayList<String>();
        for (Map.Entry<String, Long> e : b.entrySet()) {
            Long inA = a.get(e.getKey());
            if (inA == null) {
                lines.add("+ " + e.getKey() + "  "
                        + humanSize(Math.max(0, e.getValue())));
            } else if (!inA.equals(e.getValue())) {
                lines.add("~ " + e.getKey() + "  "
                        + humanSize(Math.max(0, inA)) + " -> "
                        + humanSize(Math.max(0, e.getValue())));
            }
        }
        for (Map.Entry<String, Long> e : a.entrySet()) {
            if (!b.containsKey(e.getKey())) {
                lines.add("- " + e.getKey() + "  "
                        + humanSize(Math.max(0, e.getValue())));
            }
        }
        if (lines.isEmpty()) {
            out.append("  (identical set and sizes)\n");
        } else {
            appendCappedList(out, title + " differences", lines);
        }
    }

    private static Map<String, Long> subsetSizes(EntryMap map,
                                                 boolean dex) {
        Map<String, Long> subset = new TreeMap<String, Long>();
        for (Map.Entry<String, long[]> e : map.map.entrySet()) {
            boolean match = dex ? isDexEntryName(e.getKey())
                    : isNativeLibEntry(e.getKey());
            if (match) {
                subset.put(e.getKey(), e.getValue()[0]);
            }
        }
        return subset;
    }

    private static final class EntryMap {
        final Map<String, long[]> map = new TreeMap<String, long[]>();
        int total;
        boolean truncated;
    }

    /** name -> {uncompressed size, crc, compressed size}. */
    private static EntryMap readEntryMap(File apk) throws IOException {
        EntryMap result = new EntryMap();
        try (ZipFile zip = openZip(apk)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                if (result.total >= MAX_ZIP_ENTRIES) {
                    result.truncated = true;
                    break;
                }
                ZipEntry entry = entries.nextElement();
                result.total++;
                if (entry.getName() == null || entry.isDirectory()) {
                    continue;
                }
                result.map.put(entry.getName(), new long[]{
                        entry.getSize(), entry.getCrc(),
                        entry.getCompressedSize()});
            }
        }
        return result;
    }

    // ==================================================================
    // 10. Extract resources safely
    // ==================================================================

    /**
     * Extracts {@code res/} (icons included), {@code assets/},
     * {@code AndroidManifest.xml}, and {@code resources.arsc} into
     * {@code destDir}, preserving paths. Zip-slip guarded: every
     * target's canonical path must stay inside the destination, and
     * pre-existing symlinks at a target are removed rather than
     * followed. Caps file count and total/per-file bytes against
     * zip bombs; exceeding a cap throws after the files written so
     * far (the message says how many). Returns the number of files
     * extracted.
     *
     * @throws IOException on IO failure, unsafe paths, or cap hits
     */
    public static int extractResources(File apk, File destDir)
            throws IOException {
        if (apk == null || !apk.isFile()) {
            throw new FileNotFoundException("APK not found: " + apk);
        }
        if (destDir == null) {
            throw new IOException("Destination folder is null.");
        }
        if (!destDir.isDirectory()
                && !destDir.mkdirs() && !destDir.isDirectory()) {
            throw new IOException("Cannot create destination folder: "
                    + destDir);
        }
        String destCanonical = destDir.getCanonicalPath();
        int extracted = 0;
        long totalBytes = 0;
        int scanned = 0;
        try (ZipFile zip = openZip(apk)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                if (++scanned > MAX_ZIP_ENTRIES) {
                    throw new IOException("Entry scan cap ("
                            + MAX_ZIP_ENTRIES + ") hit after extracting "
                            + extracted + " files.");
                }
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (name == null || entry.isDirectory()
                        || !isResourceEntry(name)) {
                    continue;
                }
                if (extracted >= MAX_EXTRACT_FILES) {
                    throw new IOException("Extract file cap ("
                            + MAX_EXTRACT_FILES + ") hit.");
                }
                File target = new File(destDir, name);
                String targetCanonical = target.getCanonicalPath();
                if (!targetCanonical.startsWith(
                        destCanonical + File.separator)) {
                    throw new IOException("Unsafe zip entry path "
                            + "refused (zip-slip guard): " + name);
                }
                File parent = target.getParentFile();
                if (parent != null && !parent.isDirectory()
                        && !parent.mkdirs() && !parent.isDirectory()) {
                    throw new IOException("Cannot create folder: "
                            + parent);
                }
                // Re-check after creating parents: a symlinked
                // parent must not redirect the write outside.
                String parentCanonical = parent == null
                        ? destCanonical : parent.getCanonicalPath();
                if (!parentCanonical.equals(destCanonical)
                        && !parentCanonical.startsWith(
                        destCanonical + File.separator)) {
                    throw new IOException("Unsafe destination path "
                            + "refused (symlink guard): " + name);
                }
                if (Files.isSymbolicLink(target.toPath())) {
                    Files.delete(target.toPath());
                }
                long fileBytes = 0;
                try (InputStream in = zip.getInputStream(entry);
                     OutputStream outStream =
                             new FileOutputStream(target)) {
                    if (in == null) {
                        throw new IOException("Cannot open entry: "
                                + name);
                    }
                    byte[] buffer = new byte[64 * 1024];
                    int read;
                    while ((read = in.read(buffer)) != -1) {
                        fileBytes += read;
                        totalBytes += read;
                        if (fileBytes > MAX_EXTRACT_FILE_BYTES) {
                            throw new IOException("Entry " + name
                                    + " exceeds the per-file cap ("
                                    + humanSize(
                                    MAX_EXTRACT_FILE_BYTES)
                                    + "); extracted " + extracted
                                    + " files before it.");
                        }
                        if (totalBytes > MAX_EXTRACT_TOTAL_BYTES) {
                            throw new IOException("Extraction exceeds "
                                    + "the total cap ("
                                    + humanSize(
                                    MAX_EXTRACT_TOTAL_BYTES)
                                    + "); extracted " + extracted
                                    + " files before this one.");
                        }
                        outStream.write(buffer, 0, read);
                    }
                }
                extracted++;
            }
        }
        return extracted;
    }

    private static boolean isResourceEntry(String name) {
        return name.startsWith("res/")
                || name.startsWith("assets/")
                || name.equals("AndroidManifest.xml")
                || name.equals("resources.arsc");
    }

    // ==================================================================
    // Shared: ResStringPool parsing (AXML + resources.arsc)
    // ==================================================================

    private static final class StringPool {
        final List<String> strings = new ArrayList<String>();
        long declaredCount;
        boolean utf8;
        boolean truncated;
        int errors;

        String get(int index) {
            if (index < 0 || index >= strings.size()) {
                return null;
            }
            return strings.get(index);
        }
    }

    /**
     * Parses one ResStringPool chunk (UTF-8 or UTF-16). Individual
     * bad strings become empty placeholders and bump the error
     * count instead of failing the whole pool; count and total
     * character caps bound memory.
     */
    private static StringPool parseStringPool(byte[] data, int offset,
                                              int chunkSize,
                                              int maxStrings)
            throws IOException {
        int chunkEnd = offset + chunkSize;
        if (chunkSize < 28 || chunkEnd > data.length) {
            throw new IOException("String pool chunk at offset "
                    + offset + " is truncated (" + chunkSize
                    + " bytes).");
        }
        int headerSize = u16(data, offset + 2);
        if (headerSize < 28 || headerSize > chunkSize) {
            throw new IOException("String pool header size "
                    + headerSize + " is invalid.");
        }
        StringPool pool = new StringPool();
        pool.declaredCount = u32(data, offset + 8);
        long flags = u32(data, offset + 16);
        pool.utf8 = (flags & 0x100) != 0;
        long stringsStart = u32(data, offset + 20);
        if (stringsStart < headerSize || stringsStart > chunkSize) {
            throw new IOException("String pool data offset "
                    + stringsStart + " is outside its chunk.");
        }
        int stringsBase = offset + (int) stringsStart;
        long toParse = Math.min(pool.declaredCount, maxStrings);
        if (pool.declaredCount > maxStrings) {
            pool.truncated = true;
        }
        int offsetsBase = offset + headerSize;
        if (offsetsBase + toParse * 4 > chunkEnd) {
            // Offset table itself is truncated; parse what fits.
            toParse = Math.max(0, (chunkEnd - offsetsBase) / 4);
            pool.truncated = true;
        }
        long totalChars = 0;
        for (long i = 0; i < toParse; i++) {
            long relative = u32(data, offsetsBase + (int) (i * 4));
            long posLong = (long) stringsBase + relative;
            String value = "";
            if (posLong < stringsBase || posLong >= chunkEnd) {
                pool.errors++;
            } else if (totalChars > MAX_POOL_CHARS) {
                pool.truncated = true;
            } else {
                try {
                    value = pool.utf8
                            ? decodePoolUtf8(data, (int) posLong,
                            chunkEnd)
                            : decodePoolUtf16(data, (int) posLong,
                            chunkEnd);
                } catch (Exception e) {
                    value = "";
                    pool.errors++;
                }
            }
            totalChars += value.length();
            pool.strings.add(value);
        }
        return pool;
    }

    /** UTF-8 pool entry: varlen UTF-16 length, varlen UTF-8 length. */
    private static String decodePoolUtf8(byte[] data, int pos,
                                         int chunkEnd)
            throws IOException {
        int[] cursor = new int[]{pos};
        readPoolVarLen8(data, cursor, chunkEnd); // UTF-16 length
        int byteLength = readPoolVarLen8(data, cursor, chunkEnd);
        int start = cursor[0];
        if (byteLength < 0 || start + byteLength > chunkEnd) {
            throw new IOException("UTF-8 pool string overruns chunk.");
        }
        int capped = Math.min(byteLength, MAX_SINGLE_STRING_CHARS * 3);
        String value = new String(data, start, capped,
                StandardCharsets.UTF_8);
        if (value.length() > MAX_SINGLE_STRING_CHARS) {
            value = value.substring(0, MAX_SINGLE_STRING_CHARS);
        }
        return value;
    }

    private static int readPoolVarLen8(byte[] data, int[] cursor,
                                       int chunkEnd)
            throws IOException {
        if (cursor[0] >= chunkEnd) {
            throw new IOException("String length overruns chunk.");
        }
        int first = data[cursor[0]++] & 0xFF;
        if ((first & 0x80) == 0) {
            return first;
        }
        if (cursor[0] >= chunkEnd) {
            throw new IOException("String length overruns chunk.");
        }
        int second = data[cursor[0]++] & 0xFF;
        return ((first & 0x7F) << 8) | second;
    }

    /** UTF-16 pool entry: varlen char count, then UTF-16LE chars. */
    private static String decodePoolUtf16(byte[] data, int pos,
                                          int chunkEnd)
            throws IOException {
        if (pos + 2 > chunkEnd) {
            throw new IOException("UTF-16 pool string overruns chunk.");
        }
        int first = u16(data, pos);
        int cursor = pos + 2;
        long charLength;
        if ((first & 0x8000) != 0) {
            if (cursor + 2 > chunkEnd) {
                throw new IOException(
                        "UTF-16 pool string overruns chunk.");
            }
            int second = u16(data, cursor);
            cursor += 2;
            charLength = ((long) (first & 0x7FFF) << 16) | second;
        } else {
            charLength = first;
        }
        if (charLength < 0
                || cursor + charLength * 2 > chunkEnd) {
            throw new IOException("UTF-16 pool string of "
                    + charLength + " chars overruns chunk.");
        }
        int capped = (int) Math.min(charLength,
                MAX_SINGLE_STRING_CHARS);
        return new String(data, cursor, capped * 2,
                StandardCharsets.UTF_16LE);
    }

    // ==================================================================
    // Shared: PackageManager archive info
    // ==================================================================

    private static PackageInfo archiveInfo(Context ctx, File apk,
                                           int flags)
            throws IOException {
        if (ctx == null) {
            throw new IOException("No Android context supplied, so "
                    + "PackageManager archive info is unavailable.");
        }
        if (apk == null || !apk.isFile()) {
            throw new FileNotFoundException("APK not found: " + apk);
        }
        // The int-flags overload is deprecated on newer Android but
        // still supported and keeps this compile-safe at minSdk 26
        // without an API-33 branch.
        PackageInfo info = ctx.getPackageManager()
                .getPackageArchiveInfo(apk.getAbsolutePath(), flags);
        if (info == null) {
            throw new IOException("PackageManager could not parse "
                    + "this file as an APK (corrupt manifest, split "
                    + "without base, or not an APK).");
        }
        if (info.applicationInfo != null) {
            info.applicationInfo.sourceDir = apk.getAbsolutePath();
            info.applicationInfo.publicSourceDir =
                    apk.getAbsolutePath();
        }
        return info;
    }

    private static void appendPackageHeader(StringBuilder out,
                                            PackageInfo info, File apk) {
        out.append("Package: ").append(safeName(info.packageName))
                .append("\nVersion: ").append(safeName(info.versionName))
                .append(" (code ").append(versionCodeOf(info))
                .append(")")
                .append("\nMin SDK: ").append(minSdkOf(info))
                .append("  Target SDK: ").append(targetSdkOf(info))
                .append("\nAPK size: ").append(humanSize(lengthOf(apk)))
                .append('\n');
    }

    private static long versionCodeOf(PackageInfo info) {
        if (info == null) {
            return 0;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return info.getLongVersionCode();
        }
        return info.versionCode;
    }

    private static int minSdkOf(PackageInfo info) {
        return info == null || info.applicationInfo == null
                ? 0 : info.applicationInfo.minSdkVersion;
    }

    private static int targetSdkOf(PackageInfo info) {
        return info == null || info.applicationInfo == null
                ? 0 : info.applicationInfo.targetSdkVersion;
    }

    // ==================================================================
    // Shared: zip / IO helpers
    // ==================================================================

    private static ZipFile openZip(File file) throws IOException {
        if (file == null || !file.isFile()) {
            throw new FileNotFoundException("File not found: " + file);
        }
        return new ZipFile(file);
    }

    private static byte[] readEntryBytes(File apk, String entryName,
                                         long maxBytes)
            throws IOException {
        try (ZipFile zip = openZip(apk)) {
            ZipEntry entry = zip.getEntry(entryName);
            if (entry == null) {
                throw new FileNotFoundException("Entry \"" + entryName
                        + "\" not found in " + apk.getName() + ".");
            }
            return readEntryBytes(zip, entry, maxBytes);
        }
    }

    private static byte[] readEntryBytes(ZipFile zip, ZipEntry entry,
                                         long maxBytes)
            throws IOException {
        long declared = entry.getSize();
        if (declared > maxBytes) {
            throw new IOException("Entry \"" + entry.getName()
                    + "\" is " + humanSize(declared)
                    + ", over the " + humanSize(maxBytes)
                    + " safety cap; refusing to load it into memory.");
        }
        try (InputStream in = zip.getInputStream(entry)) {
            if (in == null) {
                throw new IOException("Cannot open entry \""
                        + entry.getName() + "\".");
            }
            ByteArrayOutputStream out = new ByteArrayOutputStream(
                    declared > 0 && declared < 8 * 1024 * 1024
                            ? (int) declared : 64 * 1024);
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > maxBytes) {
                    throw new IOException("Entry \"" + entry.getName()
                            + "\" expands past the "
                            + humanSize(maxBytes) + " safety cap.");
                }
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    /** First {@code maxBytes} of an entry (ELF headers etc.). */
    private static byte[] readEntryHead(ZipFile zip, ZipEntry entry,
                                        int maxBytes)
            throws IOException {
        try (InputStream in = zip.getInputStream(entry)) {
            if (in == null) {
                throw new IOException("Cannot open entry \""
                        + entry.getName() + "\".");
            }
            ByteArrayOutputStream out =
                    new ByteArrayOutputStream(maxBytes);
            byte[] buffer = new byte[Math.min(maxBytes, 8192)];
            int remaining = maxBytes;
            while (remaining > 0) {
                int read = in.read(buffer, 0,
                        Math.min(buffer.length, remaining));
                if (read == -1) {
                    break;
                }
                out.write(buffer, 0, read);
                remaining -= read;
            }
            return out.toByteArray();
        }
    }

    // ==================================================================
    // Shared: little-endian readers (bounds-checked)
    // ==================================================================

    private static void checkRange(byte[] data, int offset, int length)
            throws IOException {
        if (offset < 0 || length < 0 || offset > data.length - length) {
            throw new IOException("Read of " + length + " bytes at "
                    + "offset " + offset + " is outside the "
                    + data.length + "-byte buffer.");
        }
    }

    private static int u16(byte[] data, int offset) throws IOException {
        checkRange(data, offset, 2);
        return (data[offset] & 0xFF)
                | ((data[offset + 1] & 0xFF) << 8);
    }

    private static long u32(byte[] data, int offset)
            throws IOException {
        checkRange(data, offset, 4);
        return (data[offset] & 0xFFL)
                | ((data[offset + 1] & 0xFFL) << 8)
                | ((data[offset + 2] & 0xFFL) << 16)
                | ((data[offset + 3] & 0xFFL) << 24);
    }

    private static int i32(byte[] data, int offset) throws IOException {
        return (int) u32(data, offset);
    }

    private static long u64(byte[] data, int offset)
            throws IOException {
        checkRange(data, offset, 8);
        long value = 0;
        for (int i = 7; i >= 0; i--) {
            value = (value << 8) | (data[offset + i] & 0xFFL);
        }
        return value;
    }

    // ==================================================================
    // Shared: text helpers
    // ==================================================================

    private static String errorText(String title, File file,
                                    Exception e) {
        return title + " - "
                + (file == null ? "?" : file.getName())
                + "\nError: " + message(e) + "\n";
    }

    private static String message(Exception e) {
        if (e == null) {
            return "unknown error";
        }
        String text = e.getMessage();
        return e.getClass().getSimpleName()
                + (text == null || text.length() == 0
                ? "" : ": " + text);
    }

    private static String safeName(String name) {
        return name == null ? "(unknown)" : name;
    }

    private static String humanSize(long bytes) {
        if (bytes < 0) {
            return "unknown size";
        }
        if (bytes < 1024) {
            return bytes + " B";
        }
        double value = bytes;
        String[] units = {"KB", "MB", "GB", "TB"};
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(Locale.US, "%.2f %s", value, units[unit]);
    }

    private static String hexBytes(byte[] data, int offset, int length) {
        StringBuilder out = new StringBuilder();
        int end = Math.min(data.length, offset + length);
        for (int i = offset; i < end; i++) {
            out.append(String.format(Locale.US, "%02x", data[i]));
        }
        return out.toString();
    }

    private static void appendIndent(StringBuilder out, int depth) {
        for (int i = 0; i < depth * 2; i++) {
            out.append(' ');
        }
    }

    private static String truncateText(String text, int maxChars) {
        if (text.length() <= maxChars) {
            return text;
        }
        return text.substring(0, maxChars)
                + "\n... truncated at " + maxChars
                + " characters (cap).\n";
    }

    /** One search-friendly line: control chars escaped, capped. */
    private static String singleLine(String value, int maxChars) {
        StringBuilder out = new StringBuilder(
                Math.min(value.length(), maxChars));
        for (int i = 0; i < value.length()
                && out.length() < maxChars; i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (ch < 0x20 || ch == 0x7F) {
                        out.append(String.format(Locale.US,
                                "\\u%04x", (int) ch));
                    } else {
                        out.append(ch);
                    }
                    break;
            }
        }
        if (value.length() > maxChars) {
            out.append("... [").append(value.length())
                    .append(" chars total]");
        }
        return out.toString();
    }

    private static String escapeXmlAttr(String value) {
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '&':
                    out.append("&amp;");
                    break;
                case '<':
                    out.append("&lt;");
                    break;
                case '>':
                    out.append("&gt;");
                    break;
                case '"':
                    out.append("&quot;");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    out.append(ch);
                    break;
            }
        }
        return out.toString();
    }

    private static String escapeXmlText(String value) {
        return value.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;");
    }
}
