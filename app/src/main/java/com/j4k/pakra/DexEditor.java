package com.j4k.pakra;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.Adler32;

/**
 * Defensive DEX inspection / safe string editing, plus binary
 * AndroidManifest.xml / resources.arsc string-pool string editing.
 *
 * <p>Pure logic only (no Android APIs, no file IO): the caller reads
 * {@code classes.dex} / {@code AndroidManifest.xml} /
 * {@code resources.arsc} bytes out of an APK, calls these methods off
 * the UI thread, and writes any returned bytes into a modified APK
 * copy (which then needs re-signing before it will install).
 *
 * <p>Read methods never throw for a malformed, truncated, or hostile
 * file: they return an empty list or a report whose first line says
 * what was wrong. The two edit methods DO throw
 * {@link IllegalArgumentException} with a user-readable reason when
 * the edit cannot be done safely, and never return a half-edited
 * array (all work happens on a copy that is discarded on failure).
 *
 * <p>Honest scope of {@link #classSmaliLike}: it is a
 * signatures/structure view (class, superclass, interfaces, source
 * file, fields, method signatures with access flags, and code size
 * when present). It is NOT full instruction-level smali - method
 * bodies are not disassembled.
 *
 * <p>All parsing is bounds-checked with hard caps on file size,
 * table counts, decoded string length, scan work, and output size,
 * so a crafted file cannot OOM or hang the app. Both DEX endian
 * tags (little-endian {@code 0x12345678} and reversed
 * {@code 0x78563412}) are honoured for every multi-byte field.
 * Compact DEX ({@code cdex}) and ODEX ({@code dey}) are different
 * formats and are rejected with an explanation.
 */
public final class DexEditor {

    private DexEditor() {
    }

    // ---- Hard caps (defence against malformed / hostile files) ----
    private static final int MAX_INPUT_BYTES = 128 * 1024 * 1024;
    private static final int MAX_STRING_IDS = 4_000_000;
    private static final int MAX_TYPE_IDS = 2_000_000;
    private static final int MAX_PROTO_IDS = 2_000_000;
    private static final int MAX_FIELD_IDS = 4_000_000;
    private static final int MAX_METHOD_IDS = 4_000_000;
    private static final int MAX_CLASS_DEFS = 2_000_000;
    private static final int MAX_CLASS_NAMES = 500_000;
    private static final int MAX_POOL_STRINGS = 2_000_000;
    private static final int MAX_SINGLE_STRING_CHARS = 200_000;
    private static final int MAX_CLASS_DATA_ENTRIES = 500_000;
    private static final int MAX_TYPE_LIST = 10_000;
    private static final int MAX_SEARCH_HITS_SHOWN = 100;
    private static final long MAX_SEARCH_DECODED_CHARS = 64_000_000L;
    private static final int MAX_OUTPUT_CHARS = 2_000_000;
    private static final int MAX_DISPLAY_CHARS = 240;
    private static final int MAX_CHUNK_WALK = 100_000;

    private static final int NO_INDEX = 0xFFFFFFFF;
    private static final int DEX_HEADER_SIZE = 0x70;

    // Access-flag bits (DEX spec); meaning depends on context.
    private static final int ACC_PUBLIC = 0x0001;
    private static final int ACC_PRIVATE = 0x0002;
    private static final int ACC_PROTECTED = 0x0004;
    private static final int ACC_STATIC = 0x0008;
    private static final int ACC_FINAL = 0x0010;
    private static final int ACC_SYNCHRONIZED = 0x0020;
    private static final int ACC_VOLATILE = 0x0040;
    private static final int ACC_BRIDGE = 0x0040;
    private static final int ACC_TRANSIENT = 0x0080;
    private static final int ACC_VARARGS = 0x0080;
    private static final int ACC_NATIVE = 0x0100;
    private static final int ACC_INTERFACE = 0x0200;
    private static final int ACC_ABSTRACT = 0x0400;
    private static final int ACC_STRICTFP = 0x0800;
    private static final int ACC_SYNTHETIC = 0x1000;
    private static final int ACC_ANNOTATION = 0x2000;
    private static final int ACC_ENUM = 0x4000;
    private static final int ACC_CONSTRUCTOR = 0x10000;
    private static final int ACC_DECLARED_SYNCHRONIZED = 0x20000;

    // ==================================================================
    // Public DEX read API
    // ==================================================================

    /** True if the bytes start with a DEX magic ({@code dex\nNNN\0}). */
    public static boolean isDex(final byte[] data) {
        return data != null && data.length >= 8
                && data[0] == 'd' && data[1] == 'e' && data[2] == 'x'
                && data[3] == '\n' && data[7] == 0;
    }

    /**
     * Human-readable DEX header summary (version, counts, stored vs
     * computed checksum/signature). Never throws; a bad file yields a
     * one-line explanation instead.
     */
    public static String dexInfo(final byte[] dex) {
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return "Not a readable DEX file: " + e.getMessage() + "\n";
        }
        final StringBuilder out = new StringBuilder();
        out.append("DEX version: ").append(parsed.version).append('\n');
        out.append("File size: ").append(dex.length).append(" bytes");
        if (parsed.fileSizeField != dex.length) {
            out.append(" (header file_size says ")
                    .append(parsed.fileSizeField).append(')');
        }
        out.append('\n');
        out.append("Endian: ").append(parsed.bigEndian
                ? "reversed (big-endian fields)" : "little-endian")
                .append('\n');
        out.append("Strings: ").append(parsed.stringIdsSize)
                .append(", types: ").append(parsed.typeIdsSize)
                .append(", protos: ").append(parsed.protoIdsSize)
                .append('\n');
        out.append("Fields: ").append(parsed.fieldIdsSize)
                .append(", methods: ").append(parsed.methodIdsSize)
                .append(", defined classes: ").append(parsed.classDefsSize)
                .append('\n');
        final long storedChecksum = u32(parsed, 8);
        final long computedChecksum = adler32(dex, 12, dex.length - 12);
        out.append("Adler32 checksum: ")
                .append(storedChecksum == computedChecksum
                        ? "valid" : "MISMATCH (stored 0x"
                        + Long.toHexString(storedChecksum)
                        + ", computed 0x"
                        + Long.toHexString(computedChecksum) + ")")
                .append('\n');
        final byte[] computedSig = sha1(dex, 32, dex.length - 32);
        final boolean sigOk = computedSig != null
                && Arrays.equals(computedSig,
                        Arrays.copyOfRange(dex, 12, 32));
        out.append("SHA-1 signature: ")
                .append(sigOk ? "valid" : "MISMATCH").append('\n');
        return out.toString();
    }

    /**
     * Readable names of every defined class, in class_defs order
     * (e.g. {@code com.example.MainActivity}, inner classes keep
     * {@code $}). Empty list for a non-DEX / malformed file - use
     * {@link #dexInfo} to tell the user why. Capped at
     * {@value #MAX_CLASS_NAMES} names.
     */
    public static List<String> classNames(final byte[] dex) {
        final List<String> names = new ArrayList<>();
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return names;
        }
        final int count = Math.min(parsed.classDefsSize, MAX_CLASS_NAMES);
        for (int i = 0; i < count; i++) {
            final int defOff = parsed.classDefsOff + i * 32;
            final long classIdx = u32(parsed, defOff);
            final String descriptor = typeDescriptor(parsed, classIdx);
            names.add(descriptor == null
                    ? "<bad class_idx " + classIdx + ">"
                    : readableType(descriptor));
        }
        return names;
    }

    /**
     * Smali-like structure view of one defined class. Accepts a
     * readable name ({@code com.example.Foo}), a slash name
     * ({@code com/example/Foo}), or a descriptor
     * ({@code Lcom/example/Foo;}). Signatures/structure only - method
     * bodies are reported by code size, not disassembled. Never
     * throws; "not found" comes back with similar-name suggestions.
     */
    public static String classSmaliLike(final byte[] dex,
                                        final String className) {
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return "Not a readable DEX file: " + e.getMessage() + "\n";
        }
        if (className == null || className.trim().isEmpty()) {
            return "No class name given.\n";
        }
        final int defIndex = findClassDef(parsed, className.trim());
        if (defIndex < 0) {
            return notFoundReport(parsed, className.trim());
        }
        final int defOff = parsed.classDefsOff + defIndex * 32;
        final String descriptor =
                typeDescriptor(parsed, u32(parsed, defOff));
        final long access = u32(parsed, defOff + 4);
        final long superclassIdx = u32(parsed, defOff + 8);
        final long interfacesOff = u32(parsed, defOff + 12);
        final long sourceFileIdx = u32(parsed, defOff + 16);
        final long annotationsOff = u32(parsed, defOff + 20);
        final long classDataOff = u32(parsed, defOff + 24);
        final long staticValuesOff = u32(parsed, defOff + 28);

        final StringBuilder out = new StringBuilder();
        out.append("# Pakra DEX structure view - signatures only, ")
                .append("not full instruction smali\n");
        final String classFlagText = classFlags(access);
        out.append(".class ");
        if (!classFlagText.isEmpty()) {
            out.append(classFlagText).append(' ');
        }
        out.append(descriptor == null ? "<bad descriptor>" : descriptor)
                .append('\n');
        if (superclassIdx != NO_INDEX) {
            final String superDesc =
                    typeDescriptor(parsed, superclassIdx);
            out.append(".super ")
                    .append(superDesc == null
                            ? "<bad superclass_idx " + superclassIdx + ">"
                            : superDesc)
                    .append('\n');
        }
        if (sourceFileIdx != NO_INDEX) {
            final String source = stringAt(parsed, sourceFileIdx);
            if (source != null) {
                out.append(".source \"").append(escape(source, 200))
                        .append("\"\n");
            }
        }
        final List<String> interfaces =
                typeList(parsed, interfacesOff);
        for (final String iface : interfaces) {
            out.append(".implements ").append(iface).append('\n');
        }
        out.append(annotationsNote(parsed, annotationsOff));
        if (staticValuesOff != 0) {
            out.append("# static initial values present at 0x")
                    .append(Long.toHexString(staticValuesOff))
                    .append(" (encoded array, values not decoded)\n");
        }

        final ClassData data = parseClassData(parsed, classDataOff);
        if (data.error != null) {
            out.append("# class_data problem: ").append(data.error)
                    .append('\n');
        }
        appendFields(out, parsed, data.staticFields, "static fields");
        appendFields(out, parsed, data.instanceFields,
                "instance fields");
        appendMethods(out, parsed, data.directMethods,
                "direct methods", true);
        appendMethods(out, parsed, data.virtualMethods,
                "virtual methods", true);
        return capOutput(out);
    }

    /**
     * One line per method defined by the class:
     * {@code flags name(params)return  # code: N insns} (or
     * {@code # no code}). Same name forms as
     * {@link #classSmaliLike}. Never throws.
     */
    public static String methodList(final byte[] dex,
                                    final String className) {
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return "Not a readable DEX file: " + e.getMessage() + "\n";
        }
        if (className == null || className.trim().isEmpty()) {
            return "No class name given.\n";
        }
        final int defIndex = findClassDef(parsed, className.trim());
        if (defIndex < 0) {
            return notFoundReport(parsed, className.trim());
        }
        final long classDataOff =
                u32(parsed, parsed.classDefsOff + defIndex * 32 + 24);
        final ClassData data = parseClassData(parsed, classDataOff);
        final StringBuilder out = new StringBuilder();
        if (data.error != null) {
            out.append("# class_data problem: ").append(data.error)
                    .append('\n');
        }
        appendMethods(out, parsed, data.directMethods,
                "direct methods", false);
        appendMethods(out, parsed, data.virtualMethods,
                "virtual methods", false);
        if (data.directMethods.isEmpty()
                && data.virtualMethods.isEmpty()
                && data.error == null) {
            out.append("No methods defined by this class ")
                    .append("(abstract/interface or no class_data).\n");
        }
        return capOutput(out);
    }

    /**
     * Case-insensitive substring search over the string pool, defined
     * class names, and method references. Shows at most
     * {@value #MAX_SEARCH_HITS_SHOWN} hits per category but always
     * reports the true total match count per category. Never throws.
     */
    public static String searchDex(final byte[] dex,
                                   final String query) {
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return "Not a readable DEX file: " + e.getMessage() + "\n";
        }
        if (query == null || query.trim().isEmpty()) {
            return "Empty search query.\n";
        }
        final String needle = query.trim().toLowerCase(Locale.ROOT);
        if (needle.length() > 500) {
            return "Search query too long (max 500 characters).\n";
        }
        final StringBuilder out = new StringBuilder();
        out.append("Search \"").append(escape(query.trim(), 120))
                .append("\" in DEX (case-insensitive)\n");

        // Strings.
        final List<String> stringHits = new ArrayList<>();
        long stringTotal = 0;
        long decodedChars = 0;
        boolean scanTruncated = false;
        for (int i = 0; i < parsed.stringIdsSize; i++) {
            final String value = stringAt(parsed, i);
            if (value == null) {
                continue;
            }
            decodedChars += value.length();
            if (decodedChars > MAX_SEARCH_DECODED_CHARS) {
                scanTruncated = true;
                break;
            }
            if (value.toLowerCase(Locale.ROOT).contains(needle)) {
                stringTotal++;
                if (stringHits.size() < MAX_SEARCH_HITS_SHOWN) {
                    stringHits.add("#" + i + "  \""
                            + escape(value, MAX_DISPLAY_CHARS) + "\"");
                }
            }
        }
        appendSearchSection(out, "Strings", stringTotal, stringHits);
        if (scanTruncated) {
            out.append("  (string scan stopped early at the safety ")
                    .append("cap; totals may be incomplete)\n");
        }

        // Defined classes.
        final List<String> classHits = new ArrayList<>();
        long classTotal = 0;
        for (int i = 0; i < parsed.classDefsSize; i++) {
            final String descriptor = typeDescriptor(parsed,
                    u32(parsed, parsed.classDefsOff + i * 32));
            if (descriptor == null) {
                continue;
            }
            final String readable = readableType(descriptor);
            if (readable.toLowerCase(Locale.ROOT).contains(needle)
                    || descriptor.toLowerCase(Locale.ROOT)
                            .contains(needle)) {
                classTotal++;
                if (classHits.size() < MAX_SEARCH_HITS_SHOWN) {
                    classHits.add(readable);
                }
            }
        }
        appendSearchSection(out, "Defined classes", classTotal,
                classHits);

        // Method references (method_ids).
        final List<String> methodHits = new ArrayList<>();
        long methodTotal = 0;
        for (int i = 0; i < parsed.methodIdsSize; i++) {
            final String display = methodDisplay(parsed, i);
            if (display == null) {
                continue;
            }
            if (display.toLowerCase(Locale.ROOT).contains(needle)) {
                methodTotal++;
                if (methodHits.size() < MAX_SEARCH_HITS_SHOWN) {
                    methodHits.add(display);
                }
            }
        }
        appendSearchSection(out, "Method references", methodTotal,
                methodHits);
        return capOutput(out);
    }

    // ==================================================================
    // Public DEX edit API
    // ==================================================================

    /**
     * How many string-pool entries exactly equal {@code value}
     * (0 for a bad DEX). Use before {@link #replaceStringSameLength}
     * to warn the user how many entries will change.
     */
    public static int countDexString(final byte[] dex,
                                     final String value) {
        if (value == null) {
            return 0;
        }
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            return 0;
        }
        final byte[] encoded = encodeMutf8(value);
        int count = 0;
        for (int i = 0; i < parsed.stringIdsSize; i++) {
            if (stringEntryMatches(parsed, i, value, encoded) >= 0) {
                count++;
            }
        }
        return count;
    }

    /**
     * Replace a DEX string-pool entry in place and return a modified
     * COPY (the input array is never touched).
     *
     * <p><b>Exact edit rule (the only safe in-place rule):</b> the
     * replacement must have the SAME number of UTF-16 code units
     * ({@code newStr.length() == oldStr.length()}) AND the same
     * MUTF-8 byte length. Then the ULEB128 utf16-length prefix, the
     * null terminator, and every offset in the file stay valid
     * untouched; only the string bytes change. Anything else is
     * refused with an explanation - a different length would need a
     * full DEX rebuild (re-laying out the string pool and every
     * offset that points into it), which this method deliberately
     * does not fake.
     *
     * <p>Every pool entry exactly equal to {@code oldStr} is
     * replaced (a well-formed DEX has at most one). Afterwards the
     * SHA-1 signature (bytes 12..32, over bytes 32..end) and then
     * the Adler32 checksum (bytes 8..12, over bytes 12..end) are
     * recomputed, in that order, so the result passes DEX header
     * verification. The APK still needs re-signing (APK signature
     * covers the DEX bytes).
     *
     * <p>Warnings for the caller to surface: replacing a string that
     * is really a type descriptor / method or field name renames that
     * symbol everywhere it is referenced by index, which usually
     * breaks the app; and a replacement can disturb the spec's
     * sorted order of string_ids (runtimes look strings up by index,
     * so this is tolerated in practice, but strict validators may
     * complain).
     *
     * @throws IllegalArgumentException if the DEX is malformed, the
     *         lengths differ, or {@code oldStr} is not in the pool
     */
    public static byte[] replaceStringSameLength(final byte[] dex,
                                                 final String oldStr,
                                                 final String newStr) {
        if (oldStr == null || newStr == null) {
            throw new IllegalArgumentException(
                    "Old and new strings must not be null.");
        }
        if (oldStr.isEmpty()) {
            throw new IllegalArgumentException(
                    "Old string must not be empty.");
        }
        if (oldStr.equals(newStr)) {
            throw new IllegalArgumentException(
                    "New string is identical to the old string.");
        }
        if (newStr.length() != oldStr.length()) {
            throw new IllegalArgumentException(
                    "DEX in-place edit needs exactly the same character "
                    + "count: old is " + oldStr.length()
                    + " chars, new is " + newStr.length()
                    + " chars. Pad or trim the new text to "
                    + oldStr.length() + " characters.");
        }
        final byte[] oldEncoded = encodeMutf8(oldStr);
        final byte[] newEncoded = encodeMutf8(newStr);
        if (newEncoded.length != oldEncoded.length) {
            throw new IllegalArgumentException(
                    "DEX in-place edit needs the same encoded byte "
                    + "length too: old encodes to " + oldEncoded.length
                    + " MUTF-8 bytes, new to " + newEncoded.length
                    + " bytes (non-ASCII characters take 2-3 bytes "
                    + "each). Adjust the new text so both match.");
        }
        final Dex parsed;
        try {
            parsed = parseDex(dex);
        } catch (final DexException e) {
            throw new IllegalArgumentException(
                    "Not a readable DEX file: " + e.getMessage());
        }
        if (parsed.fileSizeField != dex.length) {
            throw new IllegalArgumentException(
                    "DEX header file_size (" + parsed.fileSizeField
                    + ") does not match the actual size ("
                    + dex.length + "); refusing to edit a possibly "
                    + "truncated file.");
        }
        final byte[] copy = Arrays.copyOf(dex, dex.length);
        int replaced = 0;
        for (int i = 0; i < parsed.stringIdsSize; i++) {
            final int dataStart =
                    stringEntryMatches(parsed, i, oldStr, oldEncoded);
            if (dataStart >= 0) {
                System.arraycopy(newEncoded, 0, copy, dataStart,
                        newEncoded.length);
                replaced++;
            }
        }
        if (replaced == 0) {
            throw new IllegalArgumentException(
                    "String not found in the DEX string pool: \""
                    + escape(oldStr, 120) + "\"");
        }
        // Signature first (over bytes 32..end), then checksum (over
        // bytes 12..end, which includes the new signature).
        final byte[] signature = sha1(copy, 32, copy.length - 32);
        if (signature == null) {
            throw new IllegalStateException(
                    "SHA-1 is unavailable on this device.");
        }
        System.arraycopy(signature, 0, copy, 12, 20);
        final long checksum = adler32(copy, 12, copy.length - 12);
        writeU32(copy, 8, checksum, parsed.bigEndian);
        return copy;
    }

    // ==================================================================
    // Public string-pool (AXML / resources.arsc) API
    // ==================================================================

    /**
     * Strings from every string pool found in a binary
     * AndroidManifest.xml or resources.arsc, de-duplicated in
     * first-seen order, capped at {@code max} (clamped to
     * 1..100000). Empty list if no pool is found. Never throws.
     */
    public static List<String> poolStrings(final byte[] data,
                                           final int max) {
        final List<String> result = new ArrayList<>();
        if (data == null || data.length > MAX_INPUT_BYTES) {
            return result;
        }
        final int cap = Math.max(1, Math.min(max, 100_000));
        final Set<String> seen = new HashSet<>();
        for (final Pool pool : findPools(data)) {
            for (int i = 0; i < pool.stringCount
                    && result.size() < cap; i++) {
                final String value = poolStringAt(data, pool, i);
                if (value != null && seen.add(value)) {
                    result.add(value);
                }
            }
            if (result.size() >= cap) {
                break;
            }
        }
        return result;
    }

    /**
     * How many pool entries (across all pools in the file) exactly
     * equal {@code value}. Use before {@link #replacePoolString}.
     */
    public static int countPoolString(final byte[] data,
                                      final String value) {
        if (data == null || value == null
                || data.length > MAX_INPUT_BYTES) {
            return 0;
        }
        int count = 0;
        for (final Pool pool : findPools(data)) {
            for (int i = 0; i < pool.stringCount; i++) {
                if (value.equals(poolStringAt(data, pool, i))) {
                    count++;
                }
            }
        }
        return count;
    }

    /**
     * Replace a string-pool entry in a binary AndroidManifest.xml or
     * resources.arsc and return a modified COPY (input untouched).
     * Every entry exactly equal to {@code oldStr}, in every pool in
     * the file, is replaced; if any matching entry cannot hold the
     * replacement, nothing is returned and an exception explains
     * why. The APK must be re-signed afterwards. There is no
     * internal checksum in AXML/ARSC to update.
     *
     * <p><b>Exact edit rules implemented:</b>
     * <ul>
     *   <li>UTF-16 pool: {@code newStr} may have the same or FEWER
     *       UTF-16 code units than {@code oldStr}. The length prefix
     *       is rewritten in its original width (1 or 2 words), the
     *       new chars and a null terminator are written, and the
     *       leftover old slots are zero-filled. Offsets and pool
     *       size never change, so every index stays valid.</li>
     *   <li>UTF-8 pool: {@code newStr} must fit BOTH limits - UTF-16
     *       code units &lt;= old, and standard UTF-8 bytes &lt;= old
     *       byte length. Both length prefixes are rewritten in their
     *       original widths (1 or 2 bytes each), then bytes, null
     *       terminator, zero padding. Unpaired surrogates are
     *       refused (they have no valid UTF-8 encoding).</li>
     *   <li>A pool with styles ({@code styleCount &gt; 0}) only
     *       accepts an EXACT-length replacement, because style spans
     *       index into the string and a shorter string could leave
     *       span ends out of range.</li>
     *   <li>{@code newStr} must not contain a NUL character, and
     *       longer-than-old replacements are always refused (they
     *       would need a full pool rebuild).</li>
     * </ul>
     * Note: a replacement can disturb a sorted pool's ordering;
     * readers look strings up by index, so this is tolerated in
     * practice, but strict validators may complain.
     *
     * @throws IllegalArgumentException if no pool / no matching
     *         string is found, or the replacement does not fit
     */
    public static byte[] replacePoolString(final byte[] data,
                                           final String oldStr,
                                           final String newStr) {
        if (data == null || data.length > MAX_INPUT_BYTES) {
            throw new IllegalArgumentException(
                    "File is missing or larger than the "
                    + (MAX_INPUT_BYTES / (1024 * 1024)) + " MB limit.");
        }
        if (oldStr == null || newStr == null) {
            throw new IllegalArgumentException(
                    "Old and new strings must not be null.");
        }
        if (oldStr.isEmpty()) {
            throw new IllegalArgumentException(
                    "Old string must not be empty.");
        }
        if (oldStr.equals(newStr)) {
            throw new IllegalArgumentException(
                    "New string is identical to the old string.");
        }
        if (newStr.indexOf('\0') >= 0) {
            throw new IllegalArgumentException(
                    "New string must not contain a NUL character.");
        }
        if (newStr.length() > oldStr.length()) {
            throw new IllegalArgumentException(
                    "In-place pool edit cannot grow a string: old is "
                    + oldStr.length() + " chars, new is "
                    + newStr.length() + " chars. Use the same or "
                    + "fewer characters.");
        }
        final List<Pool> pools = findPools(data);
        if (pools.isEmpty()) {
            throw new IllegalArgumentException(
                    "No string pool found - is this a binary "
                    + "AndroidManifest.xml or resources.arsc?");
        }
        final byte[] copy = Arrays.copyOf(data, data.length);
        int replaced = 0;
        for (final Pool pool : pools) {
            for (int i = 0; i < pool.stringCount; i++) {
                if (!oldStr.equals(poolStringAt(data, pool, i))) {
                    continue;
                }
                // Throws (discarding the copy) if this entry cannot
                // hold the replacement - the edit is all-or-nothing.
                writePoolEntry(copy, pool, i, oldStr, newStr);
                replaced++;
            }
        }
        if (replaced == 0) {
            throw new IllegalArgumentException(
                    "String not found in any string pool: \""
                    + escape(oldStr, 120) + "\"");
        }
        return copy;
    }

    // ==================================================================
    // DEX parsing internals
    // ==================================================================

    private static final class DexException extends Exception {
        private static final long serialVersionUID = 1L;

        DexException(final String message) {
            super(message);
        }
    }

    /** Parsed DEX header + lazy string cache. */
    private static final class Dex {
        final byte[] data;
        final boolean bigEndian;
        final String version;
        final long fileSizeField;
        final int stringIdsSize;
        final int stringIdsOff;
        final int typeIdsSize;
        final int typeIdsOff;
        final int protoIdsSize;
        final int protoIdsOff;
        final int fieldIdsSize;
        final int fieldIdsOff;
        final int methodIdsSize;
        final int methodIdsOff;
        final int classDefsSize;
        final int classDefsOff;
        final String[] stringCache;

        Dex(final byte[] data, final boolean bigEndian,
            final String version, final long fileSizeField,
            final int stringIdsSize, final int stringIdsOff,
            final int typeIdsSize, final int typeIdsOff,
            final int protoIdsSize, final int protoIdsOff,
            final int fieldIdsSize, final int fieldIdsOff,
            final int methodIdsSize, final int methodIdsOff,
            final int classDefsSize, final int classDefsOff) {
            this.data = data;
            this.bigEndian = bigEndian;
            this.version = version;
            this.fileSizeField = fileSizeField;
            this.stringIdsSize = stringIdsSize;
            this.stringIdsOff = stringIdsOff;
            this.typeIdsSize = typeIdsSize;
            this.typeIdsOff = typeIdsOff;
            this.protoIdsSize = protoIdsSize;
            this.protoIdsOff = protoIdsOff;
            this.fieldIdsSize = fieldIdsSize;
            this.fieldIdsOff = fieldIdsOff;
            this.methodIdsSize = methodIdsSize;
            this.methodIdsOff = methodIdsOff;
            this.classDefsSize = classDefsSize;
            this.classDefsOff = classDefsOff;
            this.stringCache = new String[stringIdsSize];
        }
    }

    private static Dex parseDex(final byte[] dex) throws DexException {
        if (dex == null) {
            throw new DexException("no data");
        }
        if (dex.length > MAX_INPUT_BYTES) {
            throw new DexException("file larger than the "
                    + (MAX_INPUT_BYTES / (1024 * 1024)) + " MB limit");
        }
        if (dex.length < DEX_HEADER_SIZE) {
            throw new DexException("file too small (" + dex.length
                    + " bytes, a DEX header alone is "
                    + DEX_HEADER_SIZE + ")");
        }
        if (dex[0] == 'c' && dex[1] == 'd' && dex[2] == 'e'
                && dex[3] == 'x') {
            throw new DexException("this is Compact DEX (cdex), a "
                    + "different format Pakra does not edit");
        }
        if (dex[0] == 'd' && dex[1] == 'e' && dex[2] == 'y') {
            throw new DexException("this is ODEX (dey), not a plain "
                    + "DEX file");
        }
        if (!isDex(dex)) {
            throw new DexException("bad magic - not a DEX file");
        }
        final String version = new String(dex, 4, 3,
                StandardCharsets.US_ASCII);
        // Endian tag at offset 40, read as raw bytes so the check
        // itself is endian-independent.
        final boolean bigEndian;
        if ((dex[40] & 0xFF) == 0x78 && (dex[41] & 0xFF) == 0x56
                && (dex[42] & 0xFF) == 0x34
                && (dex[43] & 0xFF) == 0x12) {
            bigEndian = false;
        } else if ((dex[40] & 0xFF) == 0x12
                && (dex[41] & 0xFF) == 0x34
                && (dex[42] & 0xFF) == 0x56
                && (dex[43] & 0xFF) == 0x78) {
            bigEndian = true;
        } else {
            throw new DexException("bad endian tag at offset 40");
        }
        // Temporary holder so u32() can apply the right byte order
        // while the real header fields are read.
        final Dex probe = new Dex(dex, bigEndian, version, 0,
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
        final long fileSizeField = u32(probe, 32);
        final long headerSize = u32(probe, 36);
        if (headerSize < DEX_HEADER_SIZE || headerSize > dex.length) {
            throw new DexException("bad header_size " + headerSize);
        }
        final int stringIdsSize = sectionSize(probe, 56,
                MAX_STRING_IDS, "string_ids");
        final int stringIdsOff = sectionOff(probe, 60, stringIdsSize,
                4, "string_ids");
        final int typeIdsSize = sectionSize(probe, 64,
                MAX_TYPE_IDS, "type_ids");
        final int typeIdsOff = sectionOff(probe, 68, typeIdsSize,
                4, "type_ids");
        final int protoIdsSize = sectionSize(probe, 72,
                MAX_PROTO_IDS, "proto_ids");
        final int protoIdsOff = sectionOff(probe, 76, protoIdsSize,
                12, "proto_ids");
        final int fieldIdsSize = sectionSize(probe, 80,
                MAX_FIELD_IDS, "field_ids");
        final int fieldIdsOff = sectionOff(probe, 84, fieldIdsSize,
                8, "field_ids");
        final int methodIdsSize = sectionSize(probe, 88,
                MAX_METHOD_IDS, "method_ids");
        final int methodIdsOff = sectionOff(probe, 92, methodIdsSize,
                8, "method_ids");
        final int classDefsSize = sectionSize(probe, 96,
                MAX_CLASS_DEFS, "class_defs");
        final int classDefsOff = sectionOff(probe, 100, classDefsSize,
                32, "class_defs");
        return new Dex(dex, bigEndian, version, fileSizeField,
                stringIdsSize, stringIdsOff, typeIdsSize, typeIdsOff,
                protoIdsSize, protoIdsOff, fieldIdsSize, fieldIdsOff,
                methodIdsSize, methodIdsOff, classDefsSize,
                classDefsOff);
    }

    private static int sectionSize(final Dex dex, final int at,
                                   final int cap, final String name)
            throws DexException {
        final long size = u32(dex, at);
        if (size > cap) {
            throw new DexException(name + " count " + size
                    + " exceeds the safety cap " + cap);
        }
        return (int) size;
    }

    private static int sectionOff(final Dex dex, final int at,
                                  final int count, final int itemSize,
                                  final String name)
            throws DexException {
        final long off = u32(dex, at);
        if (count == 0) {
            return 0;
        }
        final long end = off + (long) count * itemSize;
        if (off < DEX_HEADER_SIZE || end > dex.data.length) {
            throw new DexException(name + " section (offset " + off
                    + ", " + count + " entries) does not fit in the "
                    + "file");
        }
        return (int) off;
    }

    private static int u16(final Dex dex, final int at) {
        final byte[] d = dex.data;
        if (at < 0 || at + 2 > d.length) {
            return 0;
        }
        final int b0 = d[at] & 0xFF;
        final int b1 = d[at + 1] & 0xFF;
        return dex.bigEndian ? (b0 << 8) | b1 : (b1 << 8) | b0;
    }

    private static long u32(final Dex dex, final int at) {
        final byte[] d = dex.data;
        if (at < 0 || at + 4 > d.length) {
            return 0;
        }
        final long b0 = d[at] & 0xFFL;
        final long b1 = d[at + 1] & 0xFFL;
        final long b2 = d[at + 2] & 0xFFL;
        final long b3 = d[at + 3] & 0xFFL;
        return dex.bigEndian
                ? (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
                : (b3 << 24) | (b2 << 16) | (b1 << 8) | b0;
    }

    private static void writeU32(final byte[] out, final int at,
                                 final long value,
                                 final boolean bigEndian) {
        if (bigEndian) {
            out[at] = (byte) (value >>> 24);
            out[at + 1] = (byte) (value >>> 16);
            out[at + 2] = (byte) (value >>> 8);
            out[at + 3] = (byte) value;
        } else {
            out[at] = (byte) value;
            out[at + 1] = (byte) (value >>> 8);
            out[at + 2] = (byte) (value >>> 16);
            out[at + 3] = (byte) (value >>> 24);
        }
    }

    /**
     * Read a ULEB128 at {@code cursor[0]}, advancing the cursor.
     * Returns -1 on truncation / overlong encoding (more than 5
     * bytes, or bits set above bit 31).
     */
    private static long readUleb128(final byte[] data,
                                    final int[] cursor) {
        long result = 0;
        int shift = 0;
        for (int i = 0; i < 5; i++) {
            final int pos = cursor[0];
            if (pos < 0 || pos >= data.length) {
                return -1;
            }
            final int b = data[pos] & 0xFF;
            cursor[0] = pos + 1;
            if (i == 4 && (b & 0xF0) != 0) {
                return -1;
            }
            result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
            shift += 7;
        }
        return -1;
    }

    // ---- DEX strings (MUTF-8) ----

    /** Decoded string by index, or null if the entry is invalid. */
    private static String stringAt(final Dex dex, final long index) {
        if (index < 0 || index >= dex.stringIdsSize) {
            return null;
        }
        final int idx = (int) index;
        final String cached = dex.stringCache[idx];
        if (cached != null) {
            return cached;
        }
        final long dataOff = u32(dex, dex.stringIdsOff + idx * 4);
        if (dataOff >= dex.data.length) {
            return null;
        }
        final int[] cursor = {(int) dataOff};
        final long utf16Size = readUleb128(dex.data, cursor);
        if (utf16Size < 0) {
            return null;
        }
        final int wantChars = (int) Math.min(utf16Size,
                MAX_SINGLE_STRING_CHARS);
        final StringBuilder sb = new StringBuilder(
                Math.min(wantChars, 4096));
        int pos = cursor[0];
        final int byteLimit = (int) Math.min(dex.data.length,
                (long) pos + (long) wantChars * 3 + 8);
        while (sb.length() < wantChars && pos < byteLimit) {
            final int b = dex.data[pos] & 0xFF;
            if (b == 0) {
                break;
            }
            if (b < 0x80) {
                sb.append((char) b);
                pos += 1;
            } else if ((b & 0xE0) == 0xC0 && pos + 1 < dex.data.length
                    && isContinuation(dex.data[pos + 1])) {
                sb.append((char) (((b & 0x1F) << 6)
                        | (dex.data[pos + 1] & 0x3F)));
                pos += 2;
            } else if ((b & 0xF0) == 0xE0 && pos + 2 < dex.data.length
                    && isContinuation(dex.data[pos + 1])
                    && isContinuation(dex.data[pos + 2])) {
                sb.append((char) (((b & 0x0F) << 12)
                        | ((dex.data[pos + 1] & 0x3F) << 6)
                        | (dex.data[pos + 2] & 0x3F)));
                pos += 3;
            } else {
                sb.append('\uFFFD');
                pos += 1;
            }
        }
        final String value = sb.toString();
        dex.stringCache[idx] = value;
        return value;
    }

    private static boolean isContinuation(final byte b) {
        return (b & 0xC0) == 0x80;
    }

    /**
     * If string-pool entry {@code index} is exactly {@code value}
     * (same utf16 length prefix, same MUTF-8 bytes, null terminator
     * present), return the offset of its encoded bytes; else -1.
     * Raw-byte comparison, so a malformed entry that merely decodes
     * similarly is never edited.
     */
    private static int stringEntryMatches(final Dex dex,
                                          final int index,
                                          final String value,
                                          final byte[] encoded) {
        final long dataOff = u32(dex, dex.stringIdsOff + index * 4);
        if (dataOff >= dex.data.length) {
            return -1;
        }
        final int[] cursor = {(int) dataOff};
        final long utf16Size = readUleb128(dex.data, cursor);
        if (utf16Size != value.length()) {
            return -1;
        }
        final int start = cursor[0];
        final long end = (long) start + encoded.length;
        if (end >= dex.data.length || dex.data[(int) end] != 0) {
            return -1;
        }
        for (int i = 0; i < encoded.length; i++) {
            if (dex.data[start + i] != encoded[i]) {
                return -1;
            }
        }
        return start;
    }

    /** MUTF-8 encoding: NUL as C0 80, surrogates as 3 bytes each. */
    private static byte[] encodeMutf8(final String value) {
        int byteCount = 0;
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            if (c >= 0x0001 && c <= 0x007F) {
                byteCount += 1;
            } else if (c <= 0x07FF) {
                byteCount += 2;
            } else {
                byteCount += 3;
            }
        }
        final byte[] out = new byte[byteCount];
        int pos = 0;
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            if (c >= 0x0001 && c <= 0x007F) {
                out[pos++] = (byte) c;
            } else if (c <= 0x07FF) {
                out[pos++] = (byte) (0xC0 | (c >> 6));
                out[pos++] = (byte) (0x80 | (c & 0x3F));
            } else {
                out[pos++] = (byte) (0xE0 | (c >> 12));
                out[pos++] = (byte) (0x80 | ((c >> 6) & 0x3F));
                out[pos++] = (byte) (0x80 | (c & 0x3F));
            }
        }
        return out;
    }

    // ---- DEX types / protos / members ----

    private static String typeDescriptor(final Dex dex,
                                         final long typeIdx) {
        if (typeIdx < 0 || typeIdx >= dex.typeIdsSize) {
            return null;
        }
        final long stringIdx =
                u32(dex, dex.typeIdsOff + (int) typeIdx * 4);
        return stringAt(dex, stringIdx);
    }

    /** {@code Lcom/foo/Bar;} to {@code com.foo.Bar}, etc. */
    private static String readableType(final String descriptor) {
        if (descriptor == null || descriptor.isEmpty()) {
            return String.valueOf(descriptor);
        }
        int dims = 0;
        int pos = 0;
        while (pos < descriptor.length()
                && descriptor.charAt(pos) == '[') {
            dims++;
            pos++;
        }
        final String base;
        if (pos >= descriptor.length()) {
            base = descriptor;
        } else if (descriptor.charAt(pos) == 'L'
                && descriptor.endsWith(";")
                && descriptor.length() > pos + 2) {
            base = descriptor.substring(pos + 1,
                    descriptor.length() - 1).replace('/', '.');
        } else if (descriptor.length() - pos == 1) {
            switch (descriptor.charAt(pos)) {
                case 'V': base = "void"; break;
                case 'Z': base = "boolean"; break;
                case 'B': base = "byte"; break;
                case 'C': base = "char"; break;
                case 'S': base = "short"; break;
                case 'I': base = "int"; break;
                case 'J': base = "long"; break;
                case 'F': base = "float"; break;
                case 'D': base = "double"; break;
                default: base = descriptor.substring(pos); break;
            }
        } else {
            base = descriptor.substring(pos);
        }
        final StringBuilder out = new StringBuilder(base);
        for (int i = 0; i < dims; i++) {
            out.append("[]");
        }
        return out.toString();
    }

    /** Descriptors from a type_list at {@code off} (0 = none). */
    private static List<String> typeList(final Dex dex,
                                         final long off) {
        final List<String> result = new ArrayList<>();
        if (off == 0 || off + 4 > dex.data.length) {
            return result;
        }
        final long size = u32(dex, (int) off);
        if (size > MAX_TYPE_LIST) {
            return result;
        }
        for (int i = 0; i < size; i++) {
            final int entryOff = (int) off + 4 + i * 2;
            if (entryOff + 2 > dex.data.length) {
                break;
            }
            final String descriptor =
                    typeDescriptor(dex, u16(dex, entryOff));
            result.add(descriptor == null
                    ? "<bad type_idx>" : descriptor);
        }
        return result;
    }

    /** {@code (ParamDescriptors)ReturnDescriptor} for a proto. */
    private static String protoSignature(final Dex dex,
                                         final long protoIdx) {
        if (protoIdx < 0 || protoIdx >= dex.protoIdsSize) {
            return "(<bad proto_idx " + protoIdx + ">)V";
        }
        final int at = dex.protoIdsOff + (int) protoIdx * 12;
        final String returnDesc = typeDescriptor(dex, u32(dex, at + 4));
        final long paramsOff = u32(dex, at + 8);
        final StringBuilder out = new StringBuilder("(");
        for (final String param : typeList(dex, paramsOff)) {
            out.append(param);
        }
        out.append(')').append(returnDesc == null
                ? "<bad return type>" : returnDesc);
        return out.toString();
    }

    /** {@code com.foo.Bar.name(Params)Return} for a method_id. */
    private static String methodDisplay(final Dex dex,
                                        final int methodIdx) {
        if (methodIdx < 0 || methodIdx >= dex.methodIdsSize) {
            return null;
        }
        final int at = dex.methodIdsOff + methodIdx * 8;
        final String classDesc = typeDescriptor(dex, u16(dex, at));
        final int protoIdx = u16(dex, at + 2);
        final String name = stringAt(dex, u32(dex, at + 4));
        if (name == null) {
            return null;
        }
        return (classDesc == null ? "<bad class>"
                : readableType(classDesc))
                + "." + name + protoSignature(dex, protoIdx);
    }

    private static int findClassDef(final Dex dex,
                                    final String className) {
        final String wantedDescriptor;
        if (className.startsWith("L") && className.endsWith(";")) {
            wantedDescriptor = className;
        } else {
            wantedDescriptor = "L"
                    + className.replace('.', '/') + ";";
        }
        for (int i = 0; i < dex.classDefsSize; i++) {
            final String descriptor = typeDescriptor(dex,
                    u32(dex, dex.classDefsOff + i * 32));
            if (wantedDescriptor.equals(descriptor)) {
                return i;
            }
        }
        return -1;
    }

    private static String notFoundReport(final Dex dex,
                                         final String className) {
        final StringBuilder out = new StringBuilder();
        out.append("Class not found in this DEX: ")
                .append(escape(className, 200)).append('\n');
        out.append("Defined classes: ").append(dex.classDefsSize)
                .append('\n');
        final String needle = className.toLowerCase(Locale.ROOT)
                .replace('/', '.');
        final String simple = needle.contains(".")
                ? needle.substring(needle.lastIndexOf('.') + 1)
                : needle;
        int shown = 0;
        for (int i = 0; i < dex.classDefsSize && shown < 20; i++) {
            final String descriptor = typeDescriptor(dex,
                    u32(dex, dex.classDefsOff + i * 32));
            if (descriptor == null) {
                continue;
            }
            final String readable = readableType(descriptor);
            if (readable.toLowerCase(Locale.ROOT).contains(simple)) {
                if (shown == 0) {
                    out.append("Similar defined classes:\n");
                }
                out.append("  ").append(readable).append('\n');
                shown++;
            }
        }
        return out.toString();
    }

    // ---- class_data (ULEB128 diff decoding) ----

    /** One encoded field/method: {idIndex, accessFlags, codeOff}. */
    private static final class ClassData {
        final List<int[]> staticFields = new ArrayList<>();
        final List<int[]> instanceFields = new ArrayList<>();
        final List<int[]> directMethods = new ArrayList<>();
        final List<int[]> virtualMethods = new ArrayList<>();
        String error;
    }

    private static ClassData parseClassData(final Dex dex,
                                            final long classDataOff) {
        final ClassData result = new ClassData();
        if (classDataOff == 0) {
            return result;
        }
        if (classDataOff >= dex.data.length) {
            result.error = "class_data_off 0x"
                    + Long.toHexString(classDataOff)
                    + " is outside the file";
            return result;
        }
        final int[] cursor = {(int) classDataOff};
        final long staticCount = readUleb128(dex.data, cursor);
        final long instanceCount = readUleb128(dex.data, cursor);
        final long directCount = readUleb128(dex.data, cursor);
        final long virtualCount = readUleb128(dex.data, cursor);
        if (staticCount < 0 || instanceCount < 0 || directCount < 0
                || virtualCount < 0) {
            result.error = "truncated class_data header";
            return result;
        }
        if (staticCount > MAX_CLASS_DATA_ENTRIES
                || instanceCount > MAX_CLASS_DATA_ENTRIES
                || directCount > MAX_CLASS_DATA_ENTRIES
                || virtualCount > MAX_CLASS_DATA_ENTRIES) {
            result.error = "class_data member count exceeds the "
                    + "safety cap";
            return result;
        }
        if (!readEncodedFields(dex, cursor, (int) staticCount,
                result.staticFields, result)) {
            return result;
        }
        if (!readEncodedFields(dex, cursor, (int) instanceCount,
                result.instanceFields, result)) {
            return result;
        }
        if (!readEncodedMethods(dex, cursor, (int) directCount,
                result.directMethods, result)) {
            return result;
        }
        readEncodedMethods(dex, cursor, (int) virtualCount,
                result.virtualMethods, result);
        return result;
    }

    private static boolean readEncodedFields(final Dex dex,
                                             final int[] cursor,
                                             final int count,
                                             final List<int[]> into,
                                             final ClassData result) {
        long fieldIdx = 0;
        for (int i = 0; i < count; i++) {
            final long diff = readUleb128(dex.data, cursor);
            final long access = readUleb128(dex.data, cursor);
            if (diff < 0 || access < 0) {
                result.error = "truncated encoded_field #" + i;
                return false;
            }
            fieldIdx += diff;
            if (fieldIdx >= dex.fieldIdsSize) {
                result.error = "encoded_field index " + fieldIdx
                        + " out of range (" + dex.fieldIdsSize
                        + " field_ids)";
                return false;
            }
            into.add(new int[]{(int) fieldIdx, (int) access, 0});
        }
        return true;
    }

    private static boolean readEncodedMethods(final Dex dex,
                                              final int[] cursor,
                                              final int count,
                                              final List<int[]> into,
                                              final ClassData result) {
        long methodIdx = 0;
        for (int i = 0; i < count; i++) {
            final long diff = readUleb128(dex.data, cursor);
            final long access = readUleb128(dex.data, cursor);
            final long codeOff = readUleb128(dex.data, cursor);
            if (diff < 0 || access < 0 || codeOff < 0) {
                result.error = "truncated encoded_method #" + i;
                return false;
            }
            methodIdx += diff;
            if (methodIdx >= dex.methodIdsSize) {
                result.error = "encoded_method index " + methodIdx
                        + " out of range (" + dex.methodIdsSize
                        + " method_ids)";
                return false;
            }
            into.add(new int[]{(int) methodIdx, (int) access,
                    (int) Math.min(codeOff, Integer.MAX_VALUE)});
        }
        return true;
    }

    private static void appendFields(final StringBuilder out,
                                     final Dex dex,
                                     final List<int[]> fields,
                                     final String title) {
        out.append("\n# ").append(title).append(" (")
                .append(fields.size()).append(")\n");
        for (final int[] field : fields) {
            final int at = dex.fieldIdsOff + field[0] * 8;
            final String typeDesc =
                    typeDescriptor(dex, u16(dex, at + 2));
            final String name = stringAt(dex, u32(dex, at + 4));
            final String fieldFlagText = fieldFlags(field[1]);
            out.append(".field ");
            if (!fieldFlagText.isEmpty()) {
                out.append(fieldFlagText).append(' ');
            }
            out.append(name == null ? "<bad name>" : escape(name, 200))
                    .append(':')
                    .append(typeDesc == null
                            ? "<bad type>" : typeDesc)
                    .append('\n');
            if (out.length() > MAX_OUTPUT_CHARS) {
                return;
            }
        }
    }

    private static void appendMethods(final StringBuilder out,
                                      final Dex dex,
                                      final List<int[]> methods,
                                      final String title,
                                      final boolean smaliStyle) {
        out.append("\n# ").append(title).append(" (")
                .append(methods.size()).append(")\n");
        for (final int[] method : methods) {
            final int at = dex.methodIdsOff + method[0] * 8;
            final int protoIdx = u16(dex, at + 2);
            final String name = stringAt(dex, u32(dex, at + 4));
            if (smaliStyle) {
                out.append(".method ");
            }
            final String methodFlagText = methodFlags(method[1]);
            out.append(methodFlagText);
            if (!methodFlagText.isEmpty()) {
                out.append(' ');
            }
            out.append(name == null ? "<bad name>"
                            : escape(name, 200))
                    .append(protoSignature(dex, protoIdx))
                    .append("  # ")
                    .append(codeNote(dex, method[2], method[1]))
                    .append('\n');
            if (smaliStyle) {
                out.append(".end method\n");
            }
            if (out.length() > MAX_OUTPUT_CHARS) {
                return;
            }
        }
    }

    /** Code presence/size note for an encoded method's code_off. */
    private static String codeNote(final Dex dex, final long codeOff,
                                   final int access) {
        if (codeOff == 0) {
            if ((access & ACC_ABSTRACT) != 0) {
                return "no code (abstract)";
            }
            if ((access & ACC_NATIVE) != 0) {
                return "no code (native)";
            }
            return "no code (code_off = 0)";
        }
        if (codeOff + 16 > dex.data.length) {
            return "code_off 0x" + Long.toHexString(codeOff)
                    + " outside the file";
        }
        final int at = (int) codeOff;
        final int registers = u16(dex, at);
        final int ins = u16(dex, at + 2);
        final int outs = u16(dex, at + 4);
        final int tries = u16(dex, at + 6);
        final long insnsSize = u32(dex, at + 12);
        final boolean fits = codeOff + 16 + insnsSize * 2
                <= dex.data.length;
        return "code: " + insnsSize + " insns ("
                + (insnsSize * 2) + " bytes"
                + (fits ? "" : ", TRUNCATED in file")
                + "), registers=" + registers + ", ins=" + ins
                + ", outs=" + outs + ", tries=" + tries;
    }

    private static String annotationsNote(final Dex dex,
                                          final long annotationsOff) {
        if (annotationsOff == 0) {
            return "# annotations: none\n";
        }
        if (annotationsOff + 16 > dex.data.length) {
            return "# annotations: directory offset 0x"
                    + Long.toHexString(annotationsOff)
                    + " outside the file\n";
        }
        final int at = (int) annotationsOff;
        final long classAnnotationsOff = u32(dex, at);
        final long fieldsSize = u32(dex, at + 4);
        final long methodsSize = u32(dex, at + 8);
        final long paramsSize = u32(dex, at + 12);
        if (fieldsSize > MAX_CLASS_DATA_ENTRIES
                || methodsSize > MAX_CLASS_DATA_ENTRIES
                || paramsSize > MAX_CLASS_DATA_ENTRIES) {
            return "# annotations: present at 0x"
                    + Long.toHexString(annotationsOff)
                    + " but directory counts look corrupt\n";
        }
        return "# annotations: present (class annotations "
                + (classAnnotationsOff == 0 ? "none" : "at 0x"
                        + Long.toHexString(classAnnotationsOff))
                + ", annotated fields=" + fieldsSize
                + ", methods=" + methodsSize
                + ", parameters=" + paramsSize
                + "; contents not decoded)\n";
    }

    // ---- Access flag decoding ----

    private static String classFlags(final long access) {
        final StringBuilder out = new StringBuilder();
        appendFlag(out, access, ACC_PUBLIC, "public");
        appendFlag(out, access, ACC_PRIVATE, "private");
        appendFlag(out, access, ACC_PROTECTED, "protected");
        appendFlag(out, access, ACC_STATIC, "static");
        appendFlag(out, access, ACC_FINAL, "final");
        appendFlag(out, access, ACC_INTERFACE, "interface");
        appendFlag(out, access, ACC_ABSTRACT, "abstract");
        appendFlag(out, access, ACC_SYNTHETIC, "synthetic");
        appendFlag(out, access, ACC_ANNOTATION, "annotation");
        appendFlag(out, access, ACC_ENUM, "enum");
        return out.toString();
    }

    private static String fieldFlags(final long access) {
        final StringBuilder out = new StringBuilder();
        appendFlag(out, access, ACC_PUBLIC, "public");
        appendFlag(out, access, ACC_PRIVATE, "private");
        appendFlag(out, access, ACC_PROTECTED, "protected");
        appendFlag(out, access, ACC_STATIC, "static");
        appendFlag(out, access, ACC_FINAL, "final");
        appendFlag(out, access, ACC_VOLATILE, "volatile");
        appendFlag(out, access, ACC_TRANSIENT, "transient");
        appendFlag(out, access, ACC_SYNTHETIC, "synthetic");
        appendFlag(out, access, ACC_ENUM, "enum");
        return out.toString();
    }

    private static String methodFlags(final long access) {
        final StringBuilder out = new StringBuilder();
        appendFlag(out, access, ACC_PUBLIC, "public");
        appendFlag(out, access, ACC_PRIVATE, "private");
        appendFlag(out, access, ACC_PROTECTED, "protected");
        appendFlag(out, access, ACC_STATIC, "static");
        appendFlag(out, access, ACC_FINAL, "final");
        appendFlag(out, access, ACC_SYNCHRONIZED, "synchronized");
        appendFlag(out, access, ACC_BRIDGE, "bridge");
        appendFlag(out, access, ACC_VARARGS, "varargs");
        appendFlag(out, access, ACC_NATIVE, "native");
        appendFlag(out, access, ACC_ABSTRACT, "abstract");
        appendFlag(out, access, ACC_STRICTFP, "strictfp");
        appendFlag(out, access, ACC_SYNTHETIC, "synthetic");
        appendFlag(out, access, ACC_CONSTRUCTOR, "constructor");
        appendFlag(out, access, ACC_DECLARED_SYNCHRONIZED,
                "declared-synchronized");
        return out.toString();
    }

    private static void appendFlag(final StringBuilder out,
                                   final long access, final int bit,
                                   final String word) {
        if ((access & bit) != 0) {
            if (out.length() > 0) {
                out.append(' ');
            }
            out.append(word);
        }
    }

    // ==================================================================
    // String-pool (AXML / ARSC) internals. All pool fields are
    // little-endian (ResStringPool is always LE on disk).
    // ==================================================================

    private static final int RES_STRING_POOL_TYPE = 0x0001;
    private static final int RES_TABLE_TYPE = 0x0002;
    private static final int RES_XML_TYPE = 0x0003;
    private static final int RES_TABLE_PACKAGE_TYPE = 0x0200;
    private static final int POOL_UTF8_FLAG = 0x00000100;
    private static final int POOL_SORTED_FLAG = 0x00000001;

    private static final class Pool {
        final int chunkOff;
        final int headerSize;
        final int chunkSize;
        final int stringCount;
        final int styleCount;
        final int stringsStart;
        final boolean utf8;

        Pool(final int chunkOff, final int headerSize,
             final int chunkSize, final int stringCount,
             final int styleCount, final int flags,
             final int stringsStart) {
            this.chunkOff = chunkOff;
            this.headerSize = headerSize;
            this.chunkSize = chunkSize;
            this.stringCount = stringCount;
            this.styleCount = styleCount;
            this.stringsStart = stringsStart;
            this.utf8 = (flags & POOL_UTF8_FLAG) != 0;
        }
    }

    private static int le16(final byte[] data, final int at) {
        if (at < 0 || at + 2 > data.length) {
            return 0;
        }
        return (data[at] & 0xFF) | ((data[at + 1] & 0xFF) << 8);
    }

    private static long le32(final byte[] data, final int at) {
        if (at < 0 || at + 4 > data.length) {
            return 0;
        }
        return (data[at] & 0xFFL)
                | ((data[at + 1] & 0xFFL) << 8)
                | ((data[at + 2] & 0xFFL) << 16)
                | ((data[at + 3] & 0xFFL) << 24);
    }

    private static void writeLe16(final byte[] out, final int at,
                                  final int value) {
        out[at] = (byte) value;
        out[at + 1] = (byte) (value >>> 8);
    }

    /**
     * Locate every string pool by walking the chunk tree (table /
     * XML / package chunks contain sub-chunks; pools are leaves).
     * If the walk finds nothing (unusual container layout), fall
     * back to a 4-byte-aligned scan for strictly-validated pool
     * headers.
     */
    private static List<Pool> findPools(final byte[] data) {
        final List<Pool> pools = new ArrayList<>();
        if (data.length >= 8) {
            walkChunks(data, 0, data.length, 0, pools,
                    new int[]{0});
        }
        if (pools.isEmpty()) {
            for (int at = 0; at + 28 <= data.length; at += 4) {
                if (le16(data, at) != RES_STRING_POOL_TYPE) {
                    continue;
                }
                final Pool pool = validatePool(data, at, true);
                if (pool != null) {
                    pools.add(pool);
                    at += Math.max(0, pool.chunkSize - 4);
                }
            }
        }
        return pools;
    }

    private static void walkChunks(final byte[] data, final int start,
                                   final int end, final int depth,
                                   final List<Pool> pools,
                                   final int[] budget) {
        int pos = start;
        while (pos + 8 <= end && budget[0] < MAX_CHUNK_WALK) {
            budget[0]++;
            final int type = le16(data, pos);
            final int headerSize = le16(data, pos + 2);
            final long size = le32(data, pos + 4);
            if (headerSize < 8 || size < headerSize
                    || pos + size > end) {
                return;
            }
            if (type == RES_STRING_POOL_TYPE) {
                final Pool pool = validatePool(data, pos, false);
                if (pool != null) {
                    pools.add(pool);
                }
            } else if (depth < 4
                    && (type == RES_TABLE_TYPE
                            || type == RES_XML_TYPE
                            || type == RES_TABLE_PACKAGE_TYPE)) {
                walkChunks(data, pos + headerSize,
                        (int) (pos + size), depth + 1, pools, budget);
            }
            pos += (int) size;
        }
    }

    private static Pool validatePool(final byte[] data,
                                     final int chunkOff,
                                     final boolean strict) {
        if (chunkOff + 28 > data.length) {
            return null;
        }
        final int headerSize = le16(data, chunkOff + 2);
        final long chunkSize = le32(data, chunkOff + 4);
        final long stringCount = le32(data, chunkOff + 8);
        final long styleCount = le32(data, chunkOff + 12);
        final long flags = le32(data, chunkOff + 16);
        final long stringsStart = le32(data, chunkOff + 20);
        if (headerSize < 28 || chunkSize < headerSize
                || chunkOff + chunkSize > data.length) {
            return null;
        }
        if (stringCount > MAX_POOL_STRINGS
                || styleCount > MAX_POOL_STRINGS) {
            return null;
        }
        final long offsetsEnd = (long) headerSize
                + (stringCount + styleCount) * 4L;
        if (stringsStart < offsetsEnd || stringsStart > chunkSize) {
            return null;
        }
        if (strict && (flags & ~(POOL_UTF8_FLAG | POOL_SORTED_FLAG))
                != 0) {
            return null;
        }
        return new Pool(chunkOff, headerSize, (int) chunkSize,
                (int) stringCount, (int) styleCount, (int) flags,
                (int) stringsStart);
    }

    /** Absolute offset of pool entry {@code index}'s length prefix. */
    private static int poolEntryOffset(final byte[] data,
                                       final Pool pool,
                                       final int index) {
        final int offsetAt = pool.chunkOff + pool.headerSize
                + index * 4;
        final long rel = le32(data, offsetAt);
        final long abs = (long) pool.chunkOff + pool.stringsStart
                + rel;
        if (abs < 0 || abs >= (long) pool.chunkOff + pool.chunkSize
                || abs >= data.length) {
            return -1;
        }
        return (int) abs;
    }

    /** Decoded pool string, or null if the entry is invalid. */
    private static String poolStringAt(final byte[] data,
                                       final Pool pool,
                                       final int index) {
        final int at = poolEntryOffset(data, pool, index);
        if (at < 0) {
            return null;
        }
        final int chunkEnd = pool.chunkOff + pool.chunkSize;
        if (pool.utf8) {
            final int[] cursor = {at};
            final int charLen = readPoolLen8(data, cursor, chunkEnd);
            final int byteLen = readPoolLen8(data, cursor, chunkEnd);
            if (charLen < 0 || byteLen < 0
                    || byteLen > MAX_SINGLE_STRING_CHARS * 4
                    || cursor[0] + byteLen > chunkEnd
                    || cursor[0] + byteLen > data.length) {
                return null;
            }
            return new String(data, cursor[0], byteLen,
                    StandardCharsets.UTF_8);
        }
        final int[] cursor = {at};
        final int charLen = readPoolLen16(data, cursor, chunkEnd);
        if (charLen < 0 || charLen > MAX_SINGLE_STRING_CHARS
                || (long) cursor[0] + (long) charLen * 2 > chunkEnd
                || (long) cursor[0] + (long) charLen * 2
                        > data.length) {
            return null;
        }
        final char[] chars = new char[charLen];
        for (int i = 0; i < charLen; i++) {
            chars[i] = (char) le16(data, cursor[0] + i * 2);
        }
        return new String(chars);
    }

    /** UTF-8-pool length: 1 byte, or 2 if the high bit is set. */
    private static int readPoolLen8(final byte[] data,
                                    final int[] cursor,
                                    final int limit) {
        final int pos = cursor[0];
        if (pos < 0 || pos >= limit || pos >= data.length) {
            return -1;
        }
        final int first = data[pos] & 0xFF;
        if ((first & 0x80) == 0) {
            cursor[0] = pos + 1;
            return first;
        }
        if (pos + 1 >= limit || pos + 1 >= data.length) {
            return -1;
        }
        cursor[0] = pos + 2;
        return ((first & 0x7F) << 8) | (data[pos + 1] & 0xFF);
    }

    /** UTF-16-pool length: 1 word, or 2 if the high bit is set. */
    private static int readPoolLen16(final byte[] data,
                                     final int[] cursor,
                                     final int limit) {
        final int pos = cursor[0];
        if (pos < 0 || pos + 2 > limit || pos + 2 > data.length) {
            return -1;
        }
        final int first = le16(data, pos);
        if ((first & 0x8000) == 0) {
            cursor[0] = pos + 2;
            return first;
        }
        if (pos + 4 > limit || pos + 4 > data.length) {
            return -1;
        }
        cursor[0] = pos + 4;
        return ((first & 0x7FFF) << 16) | le16(data, pos + 2);
    }

    /**
     * Write {@code newStr} over pool entry {@code index} in
     * {@code copy}, per the rules documented on
     * {@link #replacePoolString}. The entry is re-measured from
     * {@code copy} (identical layout to the original).
     */
    private static void writePoolEntry(final byte[] copy,
                                       final Pool pool,
                                       final int index,
                                       final String oldStr,
                                       final String newStr) {
        final int at = poolEntryOffset(copy, pool, index);
        if (at < 0) {
            throw new IllegalArgumentException(
                    "String pool entry #" + index + " is corrupt; "
                    + "refusing to edit.");
        }
        if (pool.styleCount > 0
                && newStr.length() != oldStr.length()) {
            throw new IllegalArgumentException(
                    "This string pool has styles, so only an "
                    + "exact-length replacement is safe (old "
                    + oldStr.length() + " chars, new "
                    + newStr.length() + " chars).");
        }
        final int chunkEnd = pool.chunkOff + pool.chunkSize;
        if (pool.utf8) {
            writePoolEntryUtf8(copy, at, chunkEnd, oldStr, newStr);
        } else {
            writePoolEntryUtf16(copy, at, chunkEnd, oldStr, newStr);
        }
    }

    private static void writePoolEntryUtf16(final byte[] copy,
                                            final int at,
                                            final int chunkEnd,
                                            final String oldStr,
                                            final String newStr) {
        final int[] cursor = {at};
        final int oldCharLen = readPoolLen16(copy, cursor, chunkEnd);
        final int prefixBytes = cursor[0] - at;
        if (oldCharLen != oldStr.length()) {
            throw new IllegalArgumentException(
                    "String pool entry length does not match the "
                    + "expected string; refusing to edit.");
        }
        final int charsAt = cursor[0];
        final int allocEnd = charsAt + (oldCharLen + 1) * 2;
        if (allocEnd > chunkEnd || allocEnd > copy.length) {
            throw new IllegalArgumentException(
                    "String pool entry runs past the pool; refusing "
                    + "to edit.");
        }
        // Length prefix, same width as the original.
        if (prefixBytes == 2) {
            writeLe16(copy, at, newStr.length());
        } else {
            writeLe16(copy, at, 0x8000 | (newStr.length() >>> 16));
            writeLe16(copy, at + 2, newStr.length() & 0xFFFF);
        }
        for (int i = 0; i < newStr.length(); i++) {
            writeLe16(copy, charsAt + i * 2, newStr.charAt(i));
        }
        // Null terminator + zero-fill the leftover old slots.
        for (int pos = charsAt + newStr.length() * 2;
                pos < allocEnd; pos += 2) {
            writeLe16(copy, pos, 0);
        }
    }

    private static void writePoolEntryUtf8(final byte[] copy,
                                           final int at,
                                           final int chunkEnd,
                                           final String oldStr,
                                           final String newStr) {
        if (hasUnpairedSurrogate(newStr)) {
            throw new IllegalArgumentException(
                    "New string contains an unpaired surrogate, "
                    + "which has no valid UTF-8 encoding for this "
                    + "pool.");
        }
        final byte[] oldBytes =
                oldStr.getBytes(StandardCharsets.UTF_8);
        final byte[] newBytes =
                newStr.getBytes(StandardCharsets.UTF_8);
        final int[] cursor = {at};
        final int oldCharLen = readPoolLen8(copy, cursor, chunkEnd);
        final int charLenPrefixBytes = cursor[0] - at;
        final int byteLenAt = cursor[0];
        final int oldByteLen = readPoolLen8(copy, cursor, chunkEnd);
        final int byteLenPrefixBytes = cursor[0] - byteLenAt;
        if (oldCharLen != oldStr.length()
                || oldByteLen != oldBytes.length) {
            throw new IllegalArgumentException(
                    "String pool entry length does not match the "
                    + "expected string; refusing to edit.");
        }
        if (newBytes.length > oldByteLen) {
            throw new IllegalArgumentException(
                    "UTF-8 pool edit must fit the old byte length: "
                    + "old is " + oldByteLen + " bytes, new is "
                    + newBytes.length + " bytes (non-ASCII "
                    + "characters take 2-4 bytes each).");
        }
        final int bytesAt = cursor[0];
        final int allocEnd = bytesAt + oldByteLen + 1;
        if (allocEnd > chunkEnd || allocEnd > copy.length) {
            throw new IllegalArgumentException(
                    "String pool entry runs past the pool; refusing "
                    + "to edit.");
        }
        // Both length prefixes, same widths as the original.
        writePoolLen8(copy, at, charLenPrefixBytes, newStr.length());
        writePoolLen8(copy, byteLenAt, byteLenPrefixBytes,
                newBytes.length);
        System.arraycopy(newBytes, 0, copy, bytesAt,
                newBytes.length);
        // Null terminator + zero padding.
        Arrays.fill(copy, bytesAt + newBytes.length, allocEnd,
                (byte) 0);
    }

    private static void writePoolLen8(final byte[] out, final int at,
                                      final int width,
                                      final int value) {
        if (width == 1) {
            out[at] = (byte) value;
        } else {
            out[at] = (byte) (0x80 | (value >>> 8));
            out[at + 1] = (byte) value;
        }
    }

    private static boolean hasUnpairedSurrogate(final String value) {
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= value.length()
                        || !Character.isLowSurrogate(
                                value.charAt(i + 1))) {
                    return true;
                }
                i++;
            } else if (Character.isLowSurrogate(c)) {
                return true;
            }
        }
        return false;
    }

    // ==================================================================
    // Small shared helpers
    // ==================================================================

    private static long adler32(final byte[] data, final int off,
                                final int len) {
        final Adler32 adler = new Adler32();
        adler.update(data, off, len);
        return adler.getValue();
    }

    private static byte[] sha1(final byte[] data, final int off,
                               final int len) {
        try {
            final MessageDigest digest =
                    MessageDigest.getInstance("SHA-1");
            digest.update(data, off, len);
            return digest.digest();
        } catch (final NoSuchAlgorithmException e) {
            return null;
        }
    }

    private static void appendSearchSection(
            final StringBuilder out, final String title,
            final long total, final List<String> hits) {
        out.append('\n').append(title).append(": ").append(total)
                .append(total == 1 ? " match" : " matches");
        if (total > hits.size()) {
            out.append(" (showing first ").append(hits.size())
                    .append(')');
        }
        out.append('\n');
        for (final String hit : hits) {
            out.append("  ").append(hit).append('\n');
        }
    }

    /** Single-line, length-capped rendering of arbitrary text. */
    private static String escape(final String value,
                                 final int maxChars) {
        final StringBuilder out = new StringBuilder();
        final int limit = Math.min(value.length(), maxChars);
        for (int i = 0; i < limit; i++) {
            final char c = value.charAt(i);
            switch (c) {
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                default:
                    if (c < 0x20 || c == 0x7F) {
                        out.append(String.format(Locale.ROOT,
                                "\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                    break;
            }
        }
        if (value.length() > maxChars) {
            out.append("... (").append(value.length())
                    .append(" chars total)");
        }
        return out.toString();
    }

    private static String capOutput(final StringBuilder out) {
        if (out.length() <= MAX_OUTPUT_CHARS) {
            return out.toString();
        }
        return out.substring(0, MAX_OUTPUT_CHARS)
                + "\n... (output truncated at the safety cap)\n";
    }
}
