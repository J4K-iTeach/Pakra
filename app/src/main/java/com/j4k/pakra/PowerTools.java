package com.j4k.pakra;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.util.DisplayMetrics;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Power tools for Pakra V0.3.0: authenticated file encryption,
 * split/merge, text diff, JSON/XML formatting, image resize/convert,
 * device information, APK signing and signature inspection, and a
 * plain HTTP(S) downloader.
 *
 * Every method here does file or network IO (except the pure text
 * formatters) and must be called off the UI thread.
 */
public final class PowerTools {

    private PowerTools() {
    }

    // ------------------------------------------------------------------
    // Shared helpers
    // ------------------------------------------------------------------

    private static final int BUFFER = 128 * 1024;

    /** First free file: {@code name}, then {@code name (1)}, {@code (2)}... */
    static File uniqueFile(File dir, String name) {
        File candidate = new File(dir, name);
        if (!candidate.exists()) return candidate;
        String base = name;
        String ext = "";
        int dot = name.lastIndexOf('.');
        if (dot > 0) {
            base = name.substring(0, dot);
            ext = name.substring(dot);
        }
        for (int i = 1; i < 10000; i++) {
            candidate = new File(dir, base + " (" + i + ")" + ext);
            if (!candidate.exists()) return candidate;
        }
        return new File(dir, base + " " + System.currentTimeMillis() + ext);
    }

    private static File parentOf(File file) {
        File parent = file.getAbsoluteFile().getParentFile();
        return parent != null ? parent : new File(".");
    }

    private static void requireFile(File file, String what) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException(what + " not found: "
                    + (file == null ? "(null)" : file.getAbsolutePath()));
        }
    }

    /** Lowercase hex SHA-256 of {@code data}. */
    public static String sha256Hex(byte[] data) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(data), false);
        } catch (Exception e) {
            return "";
        }
    }

    private static String hex(byte[] data, boolean colons) {
        StringBuilder out = new StringBuilder(data.length * (colons ? 3 : 2));
        for (int i = 0; i < data.length; i++) {
            if (colons && i > 0) out.append(':');
            out.append(String.format(Locale.US, "%02X", data[i] & 0xff));
        }
        return colons ? out.toString() : out.toString().toLowerCase(Locale.US);
    }

    private static String humanSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(Locale.US, "%.2f %s", value, units[unit]);
    }

    // ------------------------------------------------------------------
    // AES-256-GCM file encryption with a PBKDF2-derived key
    //
    // On-disk layout (all lengths big-endian via DataOutputStream):
    //   magic "PAKRAENC" (8 bytes) | version byte (1)
    //   int iterations | byte saltLen | salt | byte ivLen | iv
    //   AES-GCM ciphertext with the 128-bit tag appended by the cipher
    // ------------------------------------------------------------------

    private static final byte[] ENC_MAGIC = "PAKRAENC".getBytes(StandardCharsets.US_ASCII);
    private static final int ENC_VERSION = 1;
    private static final int PBKDF2_ITERATIONS = 150_000;
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    public static final String ENC_SUFFIX = ".pakraenc";

    private static SecretKeySpec deriveKey(String password, byte[] salt, int iterations)
            throws Exception {
        if (password == null || password.isEmpty()) {
            throw new IOException("Password must not be empty");
        }
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, iterations, 256);
        try {
            byte[] key = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(spec).getEncoded();
            return new SecretKeySpec(key, "AES");
        } finally {
            spec.clearPassword();
        }
    }

    /**
     * Encrypts {@code input} to {@code <name>.pakraenc} beside it
     * (a {@code (1)} suffix is added if that name is taken).
     * Streaming: the whole file is never held in memory.
     */
    public static File encryptFile(File input, String password) throws Exception {
        requireFile(input, "File to encrypt");
        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        random.nextBytes(salt);
        random.nextBytes(iv);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,
                deriveKey(password, salt, PBKDF2_ITERATIONS),
                new GCMParameterSpec(GCM_TAG_BITS, iv));

        File output = uniqueFile(parentOf(input), input.getName() + ENC_SUFFIX);
        boolean ok = false;
        try (InputStream in = new BufferedInputStream(new FileInputStream(input));
             DataOutputStream out = new DataOutputStream(
                     new BufferedOutputStream(new FileOutputStream(output)))) {
            out.write(ENC_MAGIC);
            out.writeByte(ENC_VERSION);
            out.writeInt(PBKDF2_ITERATIONS);
            out.writeByte(salt.length);
            out.write(salt);
            out.writeByte(iv.length);
            out.write(iv);
            byte[] buffer = new byte[BUFFER];
            int n;
            while ((n = in.read(buffer)) != -1) {
                byte[] chunk = cipher.update(buffer, 0, n);
                if (chunk != null && chunk.length > 0) out.write(chunk);
            }
            byte[] tail = cipher.doFinal();
            if (tail != null && tail.length > 0) out.write(tail);
            out.flush();
            ok = true;
        } finally {
            if (!ok && output.exists() && !output.delete()) {
                output.deleteOnExit();
            }
        }
        return output;
    }

    /**
     * Decrypts a {@code .pakraenc} file. The output name strips the
     * suffix, or gains {@code .decrypted} when there is no suffix.
     * A wrong password (or tampered data) throws and leaves no
     * partial output behind: plaintext goes to a temp file first and
     * is only renamed after the GCM tag verifies.
     */
    public static File decryptFile(File input, String password) throws Exception {
        requireFile(input, "File to decrypt");
        String name = input.getName();
        String outName;
        if (name.toLowerCase(Locale.US).endsWith(ENC_SUFFIX)
                && name.length() > ENC_SUFFIX.length()) {
            outName = name.substring(0, name.length() - ENC_SUFFIX.length());
        } else {
            outName = name + ".decrypted";
        }
        File dir = parentOf(input);
        File output = uniqueFile(dir, outName);
        File temp = File.createTempFile("pakra-dec-", ".tmp", dir);
        boolean ok = false;
        try (DataInputStream in = new DataInputStream(
                new BufferedInputStream(new FileInputStream(input)));
             OutputStream out = new BufferedOutputStream(new FileOutputStream(temp))) {
            byte[] magic = new byte[ENC_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(magic, ENC_MAGIC)) {
                throw new IOException("Not a Pakra encrypted file (bad header)");
            }
            int version = in.readByte();
            if (version != ENC_VERSION) {
                throw new IOException("Unsupported Pakra encryption version " + version);
            }
            int iterations = in.readInt();
            if (iterations < 1_000 || iterations > 5_000_000) {
                throw new IOException("Corrupt encryption header (iterations)");
            }
            int saltLen = in.readByte() & 0xff;
            if (saltLen < 8 || saltLen > 64) {
                throw new IOException("Corrupt encryption header (salt)");
            }
            byte[] salt = new byte[saltLen];
            in.readFully(salt);
            int ivLen = in.readByte() & 0xff;
            if (ivLen < 8 || ivLen > 32) {
                throw new IOException("Corrupt encryption header (IV)");
            }
            byte[] iv = new byte[ivLen];
            in.readFully(iv);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deriveKey(password, salt, iterations),
                    new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] buffer = new byte[BUFFER];
            int n;
            while ((n = in.read(buffer)) != -1) {
                byte[] chunk = cipher.update(buffer, 0, n);
                if (chunk != null && chunk.length > 0) out.write(chunk);
            }
            // Throws AEADBadTagException on a wrong password / tampering.
            byte[] tail = cipher.doFinal();
            if (tail != null && tail.length > 0) out.write(tail);
            out.flush();
            ok = true;
        } catch (Exception e) {
            if (e instanceof javax.crypto.AEADBadTagException
                    || e instanceof javax.crypto.BadPaddingException) {
                throw new IOException("Wrong password or corrupted encrypted file", e);
            }
            throw e;
        } finally {
            if (!ok && temp.exists() && !temp.delete()) {
                temp.deleteOnExit();
            }
        }
        if (!temp.renameTo(output)) {
            // Same directory, so rename should work; fall back to copy.
            try (InputStream in = new BufferedInputStream(new FileInputStream(temp));
                 OutputStream out = new BufferedOutputStream(new FileOutputStream(output))) {
                byte[] buffer = new byte[BUFFER];
                int n;
                while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            }
            if (!temp.delete()) temp.deleteOnExit();
        }
        return output;
    }

    // ------------------------------------------------------------------
    // Split / merge
    // ------------------------------------------------------------------

    /**
     * Splits {@code input} into {@code <name>.001}, {@code .002}, ...
     * parts of at most {@code partSizeBytes} beside the input.
     * Existing parts with the same names are overwritten.
     */
    public static List<File> splitFile(File input, long partSizeBytes) throws Exception {
        requireFile(input, "File to split");
        if (partSizeBytes <= 0) throw new IOException("Part size must be positive");
        long total = input.length();
        long partCount = total == 0 ? 1 : (total + partSizeBytes - 1) / partSizeBytes;
        if (partCount > 9999) {
            throw new IOException("That part size would create " + partCount
                    + " parts (maximum 9999); choose a larger part size");
        }
        List<File> parts = new ArrayList<>();
        File dir = parentOf(input);
        try (InputStream in = new BufferedInputStream(new FileInputStream(input))) {
            byte[] buffer = new byte[BUFFER];
            for (long index = 1; index <= partCount; index++) {
                File part = new File(dir, String.format(Locale.US, "%s.%03d",
                        input.getName(), index));
                long remaining = Math.min(partSizeBytes,
                        Math.max(0, total - (index - 1) * partSizeBytes));
                try (OutputStream out = new BufferedOutputStream(
                        new FileOutputStream(part))) {
                    while (remaining > 0) {
                        int want = (int) Math.min(buffer.length, remaining);
                        int n = in.read(buffer, 0, want);
                        if (n == -1) break;
                        out.write(buffer, 0, n);
                        remaining -= n;
                    }
                }
                parts.add(part);
            }
        } catch (Exception e) {
            for (File part : parts) {
                if (part.exists() && !part.delete()) part.deleteOnExit();
            }
            throw e;
        }
        return parts;
    }

    private static final Pattern PART_PATTERN = Pattern.compile("^(.+)\\.(\\d{3,4})$");

    /**
     * Merges numbered parts back into one file. {@code firstPart} may
     * be any {@code .NNN} part; siblings are found in the same folder
     * and joined in numeric order. The output strips the numeric
     * suffix (unique name if that file already exists). A gap in the
     * numbering is an error rather than a silently truncated file.
     */
    public static File mergeParts(File firstPart) throws Exception {
        requireFile(firstPart, "Part file");
        Matcher matcher = PART_PATTERN.matcher(firstPart.getName());
        if (!matcher.matches()) {
            throw new IOException("Not a numbered part file (expected name.001): "
                    + firstPart.getName());
        }
        String baseName = matcher.group(1);
        File dir = parentOf(firstPart);
        File[] siblings = dir.listFiles();
        List<File> parts = new ArrayList<>();
        if (siblings != null) {
            for (File sibling : siblings) {
                Matcher m = PART_PATTERN.matcher(sibling.getName());
                if (sibling.isFile() && m.matches() && baseName.equals(m.group(1))) {
                    parts.add(sibling);
                }
            }
        }
        if (parts.isEmpty()) throw new IOException("No parts found for " + baseName);
        Collections.sort(parts, (a, b) -> {
            int na = partNumber(a.getName());
            int nb = partNumber(b.getName());
            return na != nb ? Integer.compare(na, nb)
                    : a.getName().compareTo(b.getName());
        });
        for (int i = 0; i < parts.size(); i++) {
            int expected = i + 1;
            int actual = partNumber(parts.get(i).getName());
            if (actual != expected) {
                throw new IOException("Missing part " + String.format(Locale.US,
                        "%s.%03d", baseName, expected) + " (found "
                        + parts.get(i).getName() + " instead)");
            }
        }
        File output = uniqueFile(dir, baseName);
        boolean ok = false;
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(output))) {
            byte[] buffer = new byte[BUFFER];
            for (File part : parts) {
                try (InputStream in = new BufferedInputStream(new FileInputStream(part))) {
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                }
            }
            out.flush();
            ok = true;
        } finally {
            if (!ok && output.exists() && !output.delete()) output.deleteOnExit();
        }
        return output;
    }

    private static int partNumber(String name) {
        Matcher m = PART_PATTERN.matcher(name);
        if (!m.matches()) return Integer.MAX_VALUE;
        try {
            return Integer.parseInt(m.group(2));
        } catch (NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }

    // ------------------------------------------------------------------
    // Line diff
    // ------------------------------------------------------------------

    private static final int DIFF_MAX_LINES = 4000;
    private static final int DIFF_MAX_OUTPUT_LINES = 8000;

    private static List<String> readLinesCapped(File file, boolean[] truncated)
            throws IOException {
        List<String> lines = new ArrayList<>();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new BufferedInputStream(new FileInputStream(file)),
                StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (lines.size() >= DIFF_MAX_LINES) {
                    truncated[0] = true;
                    break;
                }
                lines.add(line);
            }
        }
        return lines;
    }

    /**
     * Unified-style line diff: {@code -} lines only in {@code a},
     * {@code +} lines only in {@code b}, two-space context lines.
     * Each side is capped at 4000 lines; common head/tail lines are
     * trimmed before an LCS table is built over the differing middle,
     * with a set-based fallback for very large middles.
     */
    public static String diffFiles(File a, File b) throws Exception {
        requireFile(a, "First file");
        requireFile(b, "Second file");
        boolean[] truncA = {false};
        boolean[] truncB = {false};
        List<String> left = readLinesCapped(a, truncA);
        List<String> right = readLinesCapped(b, truncB);

        int prefix = 0;
        while (prefix < left.size() && prefix < right.size()
                && left.get(prefix).equals(right.get(prefix))) {
            prefix++;
        }
        int suffix = 0;
        while (suffix < left.size() - prefix && suffix < right.size() - prefix
                && left.get(left.size() - 1 - suffix)
                        .equals(right.get(right.size() - 1 - suffix))) {
            suffix++;
        }
        List<String> midA = left.subList(prefix, left.size() - suffix);
        List<String> midB = right.subList(prefix, right.size() - suffix);

        StringBuilder out = new StringBuilder();
        out.append("--- ").append(a.getName())
                .append(" (").append(left.size()).append(" lines")
                .append(truncA[0] ? ", capped at " + DIFF_MAX_LINES : "")
                .append(")\n");
        out.append("+++ ").append(b.getName())
                .append(" (").append(right.size()).append(" lines")
                .append(truncB[0] ? ", capped at " + DIFF_MAX_LINES : "")
                .append(")\n");

        int[] counts = new int[3]; // removed, added, context
        StringBuilder body = new StringBuilder();
        int shownPrefix = Math.min(prefix, 3);
        if (prefix > shownPrefix) {
            body.append("  ... ").append(prefix - shownPrefix)
                    .append(" unchanged lines ...\n");
        }
        for (int i = prefix - shownPrefix; i < prefix; i++) {
            appendDiffLine(body, "  ", left.get(i), counts, 2);
        }

        long cells = (long) (midA.size() + 1) * (midB.size() + 1);
        if (cells <= 9_000_000L) {
            diffWithLcs(midA, midB, body, counts);
        } else {
            diffWithSets(midA, midB, body, counts);
        }

        int shownSuffix = Math.min(suffix, 3);
        for (int i = 0; i < shownSuffix; i++) {
            appendDiffLine(body, "  ", left.get(left.size() - suffix + i), counts, 2);
        }
        if (suffix > shownSuffix) {
            body.append("  ... ").append(suffix - shownSuffix)
                    .append(" unchanged lines ...\n");
        }

        out.append("@@ -").append(counts[0]).append(" +").append(counts[1])
                .append(" (").append(prefix + suffix)
                .append(" unchanged lines total) @@\n");
        out.append(body);
        if (counts[0] == 0 && counts[1] == 0) {
            out.append("Files are identical")
                    .append(truncA[0] || truncB[0]
                            ? " within the compared line cap.\n" : ".\n");
        }
        return out.toString();
    }

    private static void appendDiffLine(StringBuilder body, String marker,
                                       String line, int[] counts, int countIndex) {
        counts[countIndex]++;
        // Count every change, but cap how much text is returned.
        int shown = counts[0] + counts[1] + counts[2];
        if (shown <= DIFF_MAX_OUTPUT_LINES) {
            body.append(marker).append(line).append('\n');
        } else if (shown == DIFF_MAX_OUTPUT_LINES + 1) {
            body.append("  ... diff output truncated ...\n");
        }
    }

    private static void diffWithLcs(List<String> a, List<String> b,
                                    StringBuilder body, int[] counts) {
        int n = a.size();
        int m = b.size();
        int[][] lcs = new int[n + 1][m + 1];
        for (int i = n - 1; i >= 0; i--) {
            for (int j = m - 1; j >= 0; j--) {
                lcs[i][j] = a.get(i).equals(b.get(j))
                        ? lcs[i + 1][j + 1] + 1
                        : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
            }
        }
        int i = 0;
        int j = 0;
        while (i < n && j < m) {
            if (a.get(i).equals(b.get(j))) {
                appendDiffLine(body, "  ", a.get(i), counts, 2);
                i++;
                j++;
            } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
                appendDiffLine(body, "- ", a.get(i), counts, 0);
                i++;
            } else {
                appendDiffLine(body, "+ ", b.get(j), counts, 1);
                j++;
            }
        }
        while (i < n) appendDiffLine(body, "- ", a.get(i++), counts, 0);
        while (j < m) appendDiffLine(body, "+ ", b.get(j++), counts, 1);
    }

    private static void diffWithSets(List<String> a, List<String> b,
                                     StringBuilder body, int[] counts) {
        java.util.HashMap<String, Integer> inB = new java.util.HashMap<>();
        for (String line : b) inB.merge(line, 1, Integer::sum);
        for (String line : a) {
            Integer left = inB.get(line);
            if (left != null && left > 0) {
                inB.put(line, left - 1);
                appendDiffLine(body, "  ", line, counts, 2);
            } else {
                appendDiffLine(body, "- ", line, counts, 0);
            }
        }
        java.util.HashMap<String, Integer> inA = new java.util.HashMap<>();
        for (String line : a) inA.merge(line, 1, Integer::sum);
        for (String line : b) {
            Integer left = inA.get(line);
            if (left != null && left > 0) {
                inA.put(line, left - 1);
            } else {
                appendDiffLine(body, "+ ", line, counts, 1);
            }
        }
    }

    // ------------------------------------------------------------------
    // JSON formatting (Gson)
    // ------------------------------------------------------------------

    private static JsonElement parseJson(String text) throws IOException {
        if (text == null || text.trim().isEmpty()) {
            throw new IOException("JSON text is empty");
        }
        try {
            JsonElement element = JsonParser.parseString(text);
            if (element == null || element.isJsonNull()) {
                // "null" is valid JSON but useless to format; keep it.
                return element;
            }
            return element;
        } catch (RuntimeException e) {
            throw new IOException("Invalid JSON: " + e.getMessage(), e);
        }
    }

    /** Pretty-prints JSON with two-space indent. Throws on invalid JSON. */
    public static String formatJson(String text) throws Exception {
        JsonElement element = parseJson(text);
        Gson gson = new GsonBuilder().setPrettyPrinting()
                .disableHtmlEscaping().create();
        return gson.toJson(element) + "\n";
    }

    /** Compacts JSON to a single line. Throws on invalid JSON. */
    public static String minifyJson(String text) throws Exception {
        JsonElement element = parseJson(text);
        return new GsonBuilder().disableHtmlEscaping().create().toJson(element);
    }

    /**
     * Validates JSON without throwing: returns an {@code OK: ...}
     * summary (root type and size) or an {@code Invalid JSON: ...}
     * message with Gson's position detail when available.
     */
    public static String validateJson(String text) {
        if (text == null || text.trim().isEmpty()) return "Invalid JSON: text is empty";
        try {
            JsonElement element = JsonParser.parseString(text);
            if (element == null || element.isJsonNull()) return "OK: JSON null";
            if (element.isJsonObject()) {
                return "OK: JSON object with "
                        + element.getAsJsonObject().size() + " key(s)";
            }
            if (element.isJsonArray()) {
                return "OK: JSON array with "
                        + element.getAsJsonArray().size() + " item(s)";
            }
            if (element.isJsonPrimitive()) {
                return "OK: JSON primitive " + element.toString();
            }
            return "OK: valid JSON";
        } catch (RuntimeException e) {
            String message = e.getMessage();
            return "Invalid JSON: " + (message == null ? e.toString() : message);
        }
    }

    // ------------------------------------------------------------------
    // XML formatting (small self-contained tokenizer; Android's XSLT
    // indent support is inconsistent, so this avoids it entirely)
    // ------------------------------------------------------------------

    private static final class XmlToken {
        final String text;
        final boolean tag;

        XmlToken(String text, boolean tag) {
            this.text = text;
            this.tag = tag;
        }
    }

    private static List<XmlToken> tokenizeXml(String text) throws IOException {
        List<XmlToken> tokens = new ArrayList<>();
        int i = 0;
        int len = text.length();
        while (i < len) {
            int lt = text.indexOf('<', i);
            if (lt == -1) {
                tokens.add(new XmlToken(text.substring(i), false));
                break;
            }
            if (lt > i) tokens.add(new XmlToken(text.substring(i, lt), false));
            int end;
            if (text.startsWith("<!--", lt)) {
                int close = text.indexOf("-->", lt + 4);
                if (close == -1) throw new IOException("Unterminated XML comment");
                end = close + 3;
            } else if (text.startsWith("<![CDATA[", lt)) {
                int close = text.indexOf("]]>", lt + 9);
                if (close == -1) throw new IOException("Unterminated CDATA section");
                end = close + 3;
            } else if (text.startsWith("<?", lt)) {
                int close = text.indexOf("?>", lt + 2);
                if (close == -1) throw new IOException("Unterminated processing instruction");
                end = close + 2;
            } else if (text.regionMatches(true, lt, "<!DOCTYPE", 0, 9)) {
                // A DOCTYPE may carry an internal subset in [ ... ]
                // whose declarations contain their own '>' characters.
                int j = lt + 9;
                int brackets = 0;
                char quote = 0;
                while (j < len) {
                    char c = text.charAt(j);
                    if (quote != 0) {
                        if (c == quote) quote = 0;
                    } else if (c == '"' || c == '\'') {
                        quote = c;
                    } else if (c == '[') {
                        brackets++;
                    } else if (c == ']') {
                        brackets = Math.max(0, brackets - 1);
                    } else if (c == '>' && brackets == 0) {
                        break;
                    }
                    j++;
                }
                if (j >= len) throw new IOException("Unterminated DOCTYPE");
                end = j + 1;
            } else {
                // Scan to '>' respecting quoted attribute values.
                int j = lt + 1;
                char quote = 0;
                while (j < len) {
                    char c = text.charAt(j);
                    if (quote != 0) {
                        if (c == quote) quote = 0;
                    } else if (c == '"' || c == '\'') {
                        quote = c;
                    } else if (c == '>') {
                        break;
                    }
                    j++;
                }
                if (j >= len) throw new IOException("Unterminated XML tag");
                end = j + 1;
            }
            tokens.add(new XmlToken(text.substring(lt, end), true));
            i = end;
        }
        return tokens;
    }

    private static boolean isClosingTag(String tag) {
        return tag.startsWith("</");
    }

    private static boolean isSelfClosingOrSpecial(String tag) {
        return tag.endsWith("/>") || tag.startsWith("<?")
                || tag.startsWith("<!") || tag.startsWith("<!--");
    }

    private static String tagName(String tag) {
        String inner = tag.replaceAll("^</?", "").replaceAll("/?>$", "").trim();
        int space = inner.indexOf(' ');
        if (space == -1) space = inner.indexOf('\t');
        if (space == -1) space = inner.indexOf('\n');
        return space == -1 ? inner : inner.substring(0, space);
    }

    /** Pretty-prints XML with two-space indent, one element per line. */
    public static String formatXml(String text) throws Exception {
        if (text == null || text.trim().isEmpty()) {
            throw new IOException("XML text is empty");
        }
        List<XmlToken> tokens = tokenizeXml(text);
        StringBuilder out = new StringBuilder(text.length() + 256);
        int depth = 0;
        List<String> openTags = new ArrayList<>();
        for (int t = 0; t < tokens.size(); t++) {
            XmlToken token = tokens.get(t);
            if (!token.tag) {
                String content = token.text.trim();
                if (!content.isEmpty()) {
                    appendIndent(out, depth);
                    out.append(content).append('\n');
                }
                continue;
            }
            String tag = token.text.trim();
            if (isClosingTag(tag)) {
                depth = Math.max(0, depth - 1);
                if (!openTags.isEmpty()) {
                    String expected = openTags.remove(openTags.size() - 1);
                    if (!expected.equals(tagName(tag))) {
                        throw new IOException("Mismatched XML closing tag " + tag
                                + " (expected </" + expected + ">)");
                    }
                }
                // Keep "<a>text</a>" compact when the previous line is
                // plain text at this depth: it is already on its own
                // line, so just write the closing tag normally.
                appendIndent(out, depth);
                out.append(tag).append('\n');
            } else if (isSelfClosingOrSpecial(tag)) {
                appendIndent(out, depth);
                out.append(tag).append('\n');
            } else {
                // Inline short text content: <name>value</name>
                if (t + 2 < tokens.size()
                        && !tokens.get(t + 1).tag
                        && tokens.get(t + 2).tag
                        && isClosingTag(tokens.get(t + 2).text.trim())
                        && tagName(tag).equals(tagName(tokens.get(t + 2).text.trim()))
                        && !tokens.get(t + 1).text.trim().isEmpty()
                        && !tokens.get(t + 1).text.contains("\n\n")) {
                    appendIndent(out, depth);
                    out.append(tag).append(tokens.get(t + 1).text.trim())
                            .append(tokens.get(t + 2).text.trim()).append('\n');
                    t += 2;
                } else {
                    appendIndent(out, depth);
                    out.append(tag).append('\n');
                    openTags.add(tagName(tag));
                    depth++;
                }
            }
        }
        if (!openTags.isEmpty()) {
            throw new IOException("Unclosed XML tag <"
                    + openTags.get(openTags.size() - 1) + ">");
        }
        return out.toString();
    }

    private static void appendIndent(StringBuilder out, int depth) {
        for (int i = 0; i < depth; i++) out.append("  ");
    }

    /** Removes whitespace between tags and trims text nodes' edges. */
    public static String minifyXml(String text) throws Exception {
        if (text == null || text.trim().isEmpty()) {
            throw new IOException("XML text is empty");
        }
        List<XmlToken> tokens = tokenizeXml(text);
        StringBuilder out = new StringBuilder(text.length());
        for (XmlToken token : tokens) {
            if (token.tag) {
                out.append(collapseTagWhitespace(token.text.trim()));
            } else {
                String content = token.text.trim().replaceAll("\\s+", " ");
                if (!content.isEmpty()) out.append(content);
            }
        }
        return out.toString();
    }

    /** Collapses whitespace runs in a tag, preserving quoted values. */
    private static String collapseTagWhitespace(String tag) {
        StringBuilder out = new StringBuilder(tag.length());
        char quote = 0;
        boolean pendingSpace = false;
        for (int i = 0; i < tag.length(); i++) {
            char c = tag.charAt(i);
            if (quote != 0) {
                out.append(c);
                if (c == quote) quote = 0;
            } else if (c == '"' || c == '\'') {
                if (pendingSpace && out.length() > 0) out.append(' ');
                pendingSpace = false;
                quote = c;
                out.append(c);
            } else if (Character.isWhitespace(c)) {
                pendingSpace = true;
            } else {
                if (pendingSpace && out.length() > 0
                        && c != '>' && !(c == '/' && tag.endsWith("/>"))) {
                    out.append(' ');
                }
                pendingSpace = false;
                out.append(c);
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------
    // Images
    // ------------------------------------------------------------------

    private static Bitmap decodeBounded(File input, int maxDimension) throws IOException {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(input.getAbsolutePath(), bounds);
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) {
            throw new IOException("Cannot decode image: " + input.getName());
        }
        int sample = 1;
        int limit = Math.max(256, maxDimension);
        while (bounds.outWidth / (sample * 2) >= limit
                || bounds.outHeight / (sample * 2) >= limit) {
            sample *= 2;
            if (sample > 64) break;
        }
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inSampleSize = sample;
        Bitmap bitmap = BitmapFactory.decodeFile(input.getAbsolutePath(), options);
        if (bitmap == null) throw new IOException("Cannot decode image: " + input.getName());
        return bitmap;
    }

    private static String extensionOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(dot + 1).toLowerCase(Locale.US) : "";
    }

    private static String baseNameOf(String name) {
        int dot = name.lastIndexOf('.');
        return dot > 0 ? name.substring(0, dot) : name;
    }

    private static int clampQuality(int quality) {
        return Math.max(1, Math.min(100, quality <= 0 ? 90 : quality));
    }

    private static File writeBitmap(Bitmap bitmap, File dir, String name,
                                    Bitmap.CompressFormat format, int quality)
            throws IOException {
        File output = uniqueFile(dir, name);
        boolean ok = false;
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(output))) {
            if (!bitmap.compress(format, clampQuality(quality), out)) {
                throw new IOException("Image encoder failed for " + name);
            }
            out.flush();
            ok = true;
        } finally {
            if (!ok && output.exists() && !output.delete()) output.deleteOnExit();
        }
        return output;
    }

    /**
     * Resizes so the longest side is at most {@code maxDimension}
     * (never upscales), keeping PNG as PNG and everything else as
     * JPEG. Output is {@code <base>_resized.<ext>} beside the input.
     */
    public static File resizeImage(File input, int maxDimension, int quality)
            throws Exception {
        requireFile(input, "Image");
        if (maxDimension <= 0) throw new IOException("Max dimension must be positive");
        Bitmap source = decodeBounded(input, maxDimension);
        try {
            int width = source.getWidth();
            int height = source.getHeight();
            int longest = Math.max(width, height);
            Bitmap result = source;
            if (longest > maxDimension) {
                double scale = (double) maxDimension / longest;
                int newWidth = Math.max(1, (int) Math.round(width * scale));
                int newHeight = Math.max(1, (int) Math.round(height * scale));
                result = Bitmap.createScaledBitmap(source, newWidth, newHeight, true);
            }
            boolean png = "png".equals(extensionOf(input.getName()));
            String outName = baseNameOf(input.getName()) + "_resized."
                    + (png ? "png" : "jpg");
            try {
                return writeBitmap(result, parentOf(input), outName,
                        png ? Bitmap.CompressFormat.PNG : Bitmap.CompressFormat.JPEG,
                        quality);
            } finally {
                if (result != source) result.recycle();
            }
        } finally {
            source.recycle();
        }
    }

    /**
     * Converts an image to {@code "jpg"}, {@code "png"} or
     * {@code "webp"}; output is {@code <base>.<format>} beside the
     * input (unique name if taken). JPEG output is flattened onto
     * white so transparent pixels do not turn black.
     */
    public static File convertImage(File input, String format, int quality)
            throws Exception {
        requireFile(input, "Image");
        String fmt = format == null ? "" : format.trim().toLowerCase(Locale.US);
        if (fmt.startsWith(".")) fmt = fmt.substring(1);
        if ("jpeg".equals(fmt)) fmt = "jpg";
        Bitmap.CompressFormat compress;
        switch (fmt) {
            case "jpg":
                compress = Bitmap.CompressFormat.JPEG;
                break;
            case "png":
                compress = Bitmap.CompressFormat.PNG;
                break;
            case "webp":
                // WEBP (not WEBP_LOSSY) keeps minSdk 26 compatibility.
                compress = Bitmap.CompressFormat.WEBP;
                break;
            default:
                throw new IOException("Unsupported image format \"" + format
                        + "\" (use jpg, png or webp)");
        }
        Bitmap source = decodeBounded(input, 6000);
        try {
            Bitmap toWrite = source;
            if (compress == Bitmap.CompressFormat.JPEG && source.hasAlpha()) {
                toWrite = Bitmap.createBitmap(source.getWidth(), source.getHeight(),
                        Bitmap.Config.ARGB_8888);
                android.graphics.Canvas canvas = new android.graphics.Canvas(toWrite);
                canvas.drawColor(android.graphics.Color.WHITE);
                canvas.drawBitmap(source, 0, 0, null);
            }
            try {
                return writeBitmap(toWrite, parentOf(input),
                        baseNameOf(input.getName()) + "." + fmt, compress, quality);
            } finally {
                if (toWrite != source) toWrite.recycle();
            }
        } finally {
            source.recycle();
        }
    }

    // ------------------------------------------------------------------
    // Device information
    // ------------------------------------------------------------------

    /** Human-readable device, Android, CPU, RAM, storage, battery and display summary. */
    public static String deviceInfo(Context context) {
        StringBuilder out = new StringBuilder();
        out.append("Device\n");
        out.append("  Manufacturer: ").append(Build.MANUFACTURER).append('\n');
        out.append("  Brand: ").append(Build.BRAND).append('\n');
        out.append("  Model: ").append(Build.MODEL).append('\n');
        out.append("  Device: ").append(Build.DEVICE).append('\n');
        out.append("  Product: ").append(Build.PRODUCT).append('\n');
        out.append("  Hardware: ").append(Build.HARDWARE).append('\n');
        out.append("  Board: ").append(Build.BOARD).append('\n');
        out.append('\n');

        out.append("Android\n");
        out.append("  Version: ").append(Build.VERSION.RELEASE)
                .append(" (API ").append(Build.VERSION.SDK_INT).append(")\n");
        out.append("  Security patch: ")
                .append(Build.VERSION.SECURITY_PATCH == null
                        ? "unknown" : Build.VERSION.SECURITY_PATCH)
                .append('\n');
        out.append("  Build ID: ").append(Build.ID).append('\n');
        out.append("  Fingerprint: ").append(Build.FINGERPRINT).append('\n');
        out.append('\n');

        out.append("CPU\n");
        out.append("  ABIs: ").append(Arrays.toString(Build.SUPPORTED_ABIS)).append('\n');
        out.append("  64-bit ABIs: ")
                .append(Arrays.toString(Build.SUPPORTED_64_BIT_ABIS)).append('\n');
        out.append("  32-bit ABIs: ")
                .append(Arrays.toString(Build.SUPPORTED_32_BIT_ABIS)).append('\n');
        out.append("  Cores: ").append(Runtime.getRuntime().availableProcessors())
                .append('\n');
        out.append('\n');

        out.append("Memory\n");
        try {
            ActivityManager manager = (ActivityManager)
                    context.getSystemService(Context.ACTIVITY_SERVICE);
            if (manager != null) {
                ActivityManager.MemoryInfo info = new ActivityManager.MemoryInfo();
                manager.getMemoryInfo(info);
                out.append("  Total RAM: ").append(humanSize(info.totalMem)).append('\n');
                out.append("  Available RAM: ").append(humanSize(info.availMem))
                        .append('\n');
                out.append("  Low memory: ").append(info.lowMemory ? "yes" : "no")
                        .append('\n');
            }
        } catch (RuntimeException ignored) {
            // Memory section is best-effort.
        }
        out.append("  App heap limit: ")
                .append(humanSize(Runtime.getRuntime().maxMemory())).append('\n');
        out.append('\n');

        out.append("Storage\n");
        appendStorage(out, "Internal (data)", Environment.getDataDirectory());
        try {
            appendStorage(out, "External",
                    Environment.getExternalStorageDirectory());
        } catch (RuntimeException ignored) {
            // External storage may be unavailable.
        }
        out.append('\n');

        out.append("Battery\n");
        try {
            Intent battery = context.registerReceiver(null,
                    new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (battery != null) {
                int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
                if (level >= 0 && scale > 0) {
                    out.append("  Level: ")
                            .append(Math.round(level * 100f / scale)).append("%\n");
                }
                int status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                out.append("  Status: ").append(batteryStatus(status)).append('\n');
                int plugged = battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
                out.append("  Plugged: ").append(batteryPlugged(plugged)).append('\n');
                int temperature = battery.getIntExtra(
                        BatteryManager.EXTRA_TEMPERATURE, Integer.MIN_VALUE);
                if (temperature != Integer.MIN_VALUE) {
                    out.append(String.format(Locale.US,
                            "  Temperature: %.1f °C%n", temperature / 10.0));
                }
                int voltage = battery.getIntExtra(BatteryManager.EXTRA_VOLTAGE, -1);
                if (voltage > 0) {
                    out.append("  Voltage: ").append(voltage).append(" mV\n");
                }
                String technology = battery.getStringExtra(
                        BatteryManager.EXTRA_TECHNOLOGY);
                if (technology != null && !technology.isEmpty()) {
                    out.append("  Technology: ").append(technology).append('\n');
                }
            } else {
                out.append("  Unknown\n");
            }
        } catch (RuntimeException e) {
            out.append("  Unknown (").append(e.getMessage()).append(")\n");
        }
        out.append('\n');

        out.append("Display\n");
        try {
            DisplayMetrics metrics = context.getResources().getDisplayMetrics();
            out.append("  Resolution: ").append(metrics.widthPixels)
                    .append(" x ").append(metrics.heightPixels).append(" px\n");
            out.append("  Density: ").append(metrics.densityDpi).append(" dpi (")
                    .append(String.format(Locale.US, "%.2fx", metrics.density))
                    .append(")\n");
            out.append("  Font scale: ")
                    .append(String.format(Locale.US, "%.2f",
                            context.getResources().getConfiguration().fontScale))
                    .append('\n');
        } catch (RuntimeException ignored) {
            // Display section is best-effort.
        }
        return out.toString();
    }

    private static void appendStorage(StringBuilder out, String label, File dir) {
        if (dir == null) return;
        try {
            StatFs stat = new StatFs(dir.getAbsolutePath());
            long total = stat.getTotalBytes();
            long free = stat.getAvailableBytes();
            out.append("  ").append(label).append(": ")
                    .append(humanSize(free)).append(" free of ")
                    .append(humanSize(total)).append('\n');
            out.append("    Path: ").append(dir.getAbsolutePath()).append('\n');
        } catch (RuntimeException ignored) {
            // Skip unreadable volumes.
        }
    }

    private static String batteryStatus(int status) {
        switch (status) {
            case BatteryManager.BATTERY_STATUS_CHARGING:
                return "Charging";
            case BatteryManager.BATTERY_STATUS_DISCHARGING:
                return "Discharging";
            case BatteryManager.BATTERY_STATUS_FULL:
                return "Full";
            case BatteryManager.BATTERY_STATUS_NOT_CHARGING:
                return "Not charging";
            default:
                return "Unknown";
        }
    }

    private static String batteryPlugged(int plugged) {
        if (plugged == 0) return "Not plugged in";
        List<String> sources = new ArrayList<>();
        if ((plugged & BatteryManager.BATTERY_PLUGGED_AC) != 0) sources.add("AC");
        if ((plugged & BatteryManager.BATTERY_PLUGGED_USB) != 0) sources.add("USB");
        if ((plugged & BatteryManager.BATTERY_PLUGGED_WIRELESS) != 0) {
            sources.add("Wireless");
        }
        return sources.isEmpty() ? "Plugged in" : String.join(", ", sources);
    }

    // ------------------------------------------------------------------
    // APK signing (apksig) and keystore generation (BouncyCastle)
    // ------------------------------------------------------------------

    private static KeyStore loadKeystore(File keystore, char[] password) throws Exception {
        Exception last = null;
        for (String type : new String[]{"PKCS12", "JKS"}) {
            try {
                KeyStore store = KeyStore.getInstance(type);
                try (InputStream in = new BufferedInputStream(
                        new FileInputStream(keystore))) {
                    store.load(in, password);
                }
                return store;
            } catch (Exception e) {
                last = e;
            }
        }
        throw new IOException("Cannot open keystore (tried PKCS12 and JKS); "
                + "check the store password. Cause: "
                + (last == null ? "unknown" : last.getMessage()), last);
    }

    /**
     * Signs {@code apk} with the key {@code alias} from {@code keystore}
     * (PKCS12 or JKS) using apksig with V1 + V2 + V3 schemes enabled.
     * Output is {@code <base>_signed.apk} beside the input APK.
     */
    public static File signApk(File apk, File keystore, String storePassword,
                               String alias, String keyPassword) throws Exception {
        requireFile(apk, "APK to sign");
        requireFile(keystore, "Keystore");
        if (alias == null || alias.trim().isEmpty()) {
            throw new IOException("Key alias must not be empty");
        }
        char[] storePass = storePassword == null
                ? new char[0] : storePassword.toCharArray();
        char[] keyPass = keyPassword == null || keyPassword.isEmpty()
                ? storePass : keyPassword.toCharArray();
        KeyStore store = loadKeystore(keystore, storePass);
        java.security.Key key = store.getKey(alias, keyPass);
        if (key == null) {
            throw new IOException("No key entry for alias \"" + alias
                    + "\" in this keystore");
        }
        if (!(key instanceof PrivateKey)) {
            throw new IOException("Alias \"" + alias + "\" is not a private key entry");
        }
        List<X509Certificate> chain = new ArrayList<>();
        Certificate[] certificates = store.getCertificateChain(alias);
        if (certificates != null) {
            for (Certificate certificate : certificates) {
                if (certificate instanceof X509Certificate) {
                    chain.add((X509Certificate) certificate);
                }
            }
        }
        if (chain.isEmpty()) {
            Certificate single = store.getCertificate(alias);
            if (single instanceof X509Certificate) {
                chain.add((X509Certificate) single);
            }
        }
        if (chain.isEmpty()) {
            throw new IOException("No X.509 certificate chain for alias \"" + alias + "\"");
        }

        File output = uniqueFile(parentOf(apk),
                baseNameOf(apk.getName()) + "_signed.apk");
        ApkSigner.SignerConfig signerConfig =
                new ApkSigner.SignerConfig.Builder(alias, (PrivateKey) key, chain)
                        .build();
        ApkSigner signer = new ApkSigner.Builder(
                Collections.singletonList(signerConfig))
                .setInputApk(apk)
                .setOutputApk(output)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .build();
        boolean ok = false;
        try {
            signer.sign();
            ok = output.isFile() && output.length() > 0;
            if (!ok) throw new IOException("Signing produced no output APK");
        } finally {
            if (!ok && output.exists() && !output.delete()) output.deleteOnExit();
        }
        return output;
    }

    /**
     * Creates a PKCS12 keystore at {@code out} holding a fresh
     * RSA-2048 key pair and a self-signed certificate (30 years)
     * under {@code alias}. The certificate is built with the
     * BouncyCastle bcpkix builder; the platform JCA providers handle
     * key generation, content signing and the PKCS12 store itself,
     * so no provider registration is needed (Android already ships a
     * provider named "BC", and re-registering the bundled one would
     * be ignored anyway).
     */
    public static void generateKeystore(File out, String password, String alias)
            throws Exception {
        if (out == null) throw new IOException("Keystore output file is required");
        if (password == null || password.isEmpty()) {
            throw new IOException("Keystore password must not be empty");
        }
        String cleanAlias = alias == null || alias.trim().isEmpty()
                ? "pakra" : alias.trim();

        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048, new SecureRandom());
        KeyPair keyPair = generator.generateKeyPair();

        long now = System.currentTimeMillis();
        Date notBefore = new Date(now - 24L * 60 * 60 * 1000);
        Date notAfter = new Date(now + 30L * 365 * 24 * 60 * 60 * 1000);
        BigInteger serial = new BigInteger(64, new SecureRandom()).abs()
                .add(BigInteger.ONE);
        X500Name name = new X500Name("CN=Pakra, O=J4K iTeach, C=PH");

        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                name, serial, notBefore, notAfter, name, keyPair.getPublic());
        ContentSigner contentSigner = new JcaContentSignerBuilder("SHA256withRSA")
                .build(keyPair.getPrivate());
        X509CertificateHolder holder = builder.build(contentSigner);
        Certificate certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(holder.getEncoded()));

        File parent = out.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("Cannot create folder " + parent.getAbsolutePath());
        }
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, password.toCharArray());
        store.setKeyEntry(cleanAlias, keyPair.getPrivate(),
                password.toCharArray(), new Certificate[]{certificate});
        boolean ok = false;
        try (OutputStream stream = new BufferedOutputStream(
                new FileOutputStream(out))) {
            store.store(stream, password.toCharArray());
            stream.flush();
            ok = true;
        } finally {
            if (!ok && out.exists() && !out.delete()) out.deleteOnExit();
        }
    }

    /**
     * Signing certificate details for an APK: subject, issuer,
     * serial, validity, SHA-256 / SHA-1 fingerprints, and which of
     * the V1/V2/V3 signature schemes verify (via apksig's verifier).
     * Never throws; problems are reported in the returned text.
     */
    public static String apkSignatureDetails(Context context, File apk) {
        StringBuilder out = new StringBuilder();
        if (apk == null || !apk.isFile()) {
            return "APK not found: " + (apk == null ? "(null)" : apk.getAbsolutePath());
        }
        out.append("APK: ").append(apk.getName())
                .append(" (").append(humanSize(apk.length())).append(")\n\n");

        // Scheme verification via apksig.
        try {
            ApkVerifier.Result result = new ApkVerifier.Builder(apk).build().verify();
            out.append("Signature verification: ")
                    .append(result.isVerified() ? "VERIFIED" : "NOT VERIFIED")
                    .append('\n');
            out.append("  V1 (JAR): ")
                    .append(result.isVerifiedUsingV1Scheme() ? "yes" : "no").append('\n');
            out.append("  V2: ")
                    .append(result.isVerifiedUsingV2Scheme() ? "yes" : "no").append('\n');
            out.append("  V3: ")
                    .append(result.isVerifiedUsingV3Scheme() ? "yes" : "no").append('\n');
            List<X509Certificate> certs = result.getSignerCertificates();
            if (certs != null && !certs.isEmpty()) {
                out.append('\n');
                for (int i = 0; i < certs.size(); i++) {
                    appendCertificate(out, "Signer certificate " + (i + 1), certs.get(i));
                }
                return out.toString();
            }
            out.append('\n');
        } catch (Throwable e) {
            out.append("Signature verification: could not run (")
                    .append(e.getMessage()).append(")\n\n");
        }

        // Fallback: certificates from PackageManager's archive parsing.
        try {
            PackageManager pm = context.getPackageManager();
            List<X509Certificate> certs = new ArrayList<>();
            if (Build.VERSION.SDK_INT >= 28) {
                PackageInfo info = pm.getPackageArchiveInfo(apk.getAbsolutePath(),
                        PackageManager.GET_SIGNING_CERTIFICATES);
                if (info != null && info.signingInfo != null) {
                    Signature[] signatures = info.signingInfo.getApkContentsSigners();
                    if (signatures != null) {
                        for (Signature signature : signatures) {
                            X509Certificate cert = parseCertificate(signature.toByteArray());
                            if (cert != null) certs.add(cert);
                        }
                    }
                }
            } else {
                @SuppressWarnings("deprecation")
                PackageInfo info = pm.getPackageArchiveInfo(apk.getAbsolutePath(),
                        PackageManager.GET_SIGNATURES);
                if (info != null && info.signatures != null) {
                    for (Signature signature : info.signatures) {
                        X509Certificate cert = parseCertificate(signature.toByteArray());
                        if (cert != null) certs.add(cert);
                    }
                }
            }
            if (certs.isEmpty()) {
                out.append("No signing certificates found. "
                        + "The APK may be unsigned or unreadable.\n");
            } else {
                for (int i = 0; i < certs.size(); i++) {
                    appendCertificate(out, "Signer certificate " + (i + 1), certs.get(i));
                }
            }
        } catch (Throwable e) {
            out.append("Could not read signing certificates: ")
                    .append(e.getMessage()).append('\n');
        }
        return out.toString();
    }

    private static X509Certificate parseCertificate(byte[] encoded) {
        try {
            Certificate certificate = CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(encoded));
            return certificate instanceof X509Certificate
                    ? (X509Certificate) certificate : null;
        } catch (Exception e) {
            return null;
        }
    }

    private static void appendCertificate(StringBuilder out, String title,
                                          X509Certificate cert) {
        SimpleDateFormat dateFormat = new SimpleDateFormat("yyyy-MM-dd", Locale.US);
        out.append(title).append('\n');
        out.append("  Subject: ").append(cert.getSubjectX500Principal().getName())
                .append('\n');
        out.append("  Issuer: ").append(cert.getIssuerX500Principal().getName())
                .append('\n');
        out.append("  Serial: ").append(cert.getSerialNumber().toString(16)
                .toUpperCase(Locale.US)).append('\n');
        out.append("  Valid from: ").append(dateFormat.format(cert.getNotBefore()))
                .append('\n');
        out.append("  Valid until: ").append(dateFormat.format(cert.getNotAfter()))
                .append('\n');
        out.append("  Signature algorithm: ").append(cert.getSigAlgName()).append('\n');
        try {
            byte[] encoded = cert.getEncoded();
            out.append("  SHA-256: ")
                    .append(hex(MessageDigest.getInstance("SHA-256").digest(encoded), true))
                    .append('\n');
            out.append("  SHA-1: ")
                    .append(hex(MessageDigest.getInstance("SHA-1").digest(encoded), true))
                    .append('\n');
            out.append("  MD5: ")
                    .append(hex(MessageDigest.getInstance("MD5").digest(encoded), true))
                    .append('\n');
        } catch (Exception e) {
            out.append("  Fingerprints unavailable: ").append(e.getMessage()).append('\n');
        }
        out.append('\n');
    }

    // ------------------------------------------------------------------
    // HTTP(S) download
    // ------------------------------------------------------------------

    /**
     * Downloads {@code url} into {@code destDir}. Redirects are
     * followed manually (up to 5, including http to https), the file
     * name comes from Content-Disposition or the final URL path, and
     * an existing file is never overwritten. Partial downloads are
     * deleted on failure.
     */
    public static File downloadFile(String url, File destDir) throws Exception {
        if (url == null || url.trim().isEmpty()) {
            throw new IOException("Download URL is empty");
        }
        if (destDir == null) throw new IOException("Destination folder is required");
        if (!destDir.exists() && !destDir.mkdirs()) {
            throw new IOException("Cannot create folder " + destDir.getAbsolutePath());
        }
        String current = url.trim();
        for (int redirect = 0; redirect <= 5; redirect++) {
            URL parsed = new URL(current);
            String protocol = parsed.getProtocol().toLowerCase(Locale.US);
            if (!"http".equals(protocol) && !"https".equals(protocol)) {
                throw new IOException("Only http/https downloads are supported: " + current);
            }
            HttpURLConnection connection = (HttpURLConnection) parsed.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(20_000);
            connection.setReadTimeout(60_000);
            connection.setRequestProperty("User-Agent", "Pakra/0.3.0 (Android)");
            connection.setRequestProperty("Accept-Encoding", "identity");
            try {
                int code = connection.getResponseCode();
                if (code == HttpURLConnection.HTTP_MOVED_PERM
                        || code == HttpURLConnection.HTTP_MOVED_TEMP
                        || code == HttpURLConnection.HTTP_SEE_OTHER
                        || code == 307 || code == 308) {
                    String location = connection.getHeaderField("Location");
                    if (location == null || location.isEmpty()) {
                        throw new IOException("Redirect without a Location header");
                    }
                    current = new URL(parsed, location).toString();
                    continue;
                }
                if (code < 200 || code >= 300) {
                    throw new IOException("Download failed: HTTP " + code
                            + " " + connection.getResponseMessage());
                }
                String fileName = fileNameFromDisposition(
                        connection.getHeaderField("Content-Disposition"));
                if (fileName == null) fileName = fileNameFromUrl(parsed);
                File output = uniqueFile(destDir, sanitizeFileName(fileName));
                boolean ok = false;
                try (InputStream in = new BufferedInputStream(
                        connection.getInputStream());
                     OutputStream out = new BufferedOutputStream(
                             new FileOutputStream(output))) {
                    byte[] buffer = new byte[BUFFER];
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                    out.flush();
                    ok = true;
                } finally {
                    if (!ok && output.exists() && !output.delete()) {
                        output.deleteOnExit();
                    }
                }
                return output;
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException("Too many redirects (more than 5)");
    }

    private static String fileNameFromDisposition(String disposition) {
        if (disposition == null) return null;
        // filename*=UTF-8''name%20here.txt wins over filename="name.txt".
        Matcher star = Pattern.compile("filename\\*\\s*=\\s*[^']*'[^']*'([^;]+)",
                Pattern.CASE_INSENSITIVE).matcher(disposition);
        if (star.find()) {
            try {
                return URLDecoder.decode(star.group(1).trim(), "UTF-8");
            } catch (Exception ignored) {
                return star.group(1).trim();
            }
        }
        Matcher plain = Pattern.compile("filename\\s*=\\s*\"([^\"]+)\"",
                Pattern.CASE_INSENSITIVE).matcher(disposition);
        if (plain.find()) return plain.group(1);
        Matcher bare = Pattern.compile("filename\\s*=\\s*([^;]+)",
                Pattern.CASE_INSENSITIVE).matcher(disposition);
        if (bare.find()) return bare.group(1).trim();
        return null;
    }

    private static String fileNameFromUrl(URL url) {
        String path = url.getPath();
        if (path != null && !path.isEmpty() && !path.endsWith("/")) {
            String last = path.substring(path.lastIndexOf('/') + 1);
            try {
                last = URLDecoder.decode(last, "UTF-8");
            } catch (Exception ignored) {
                // Keep the raw segment.
            }
            if (!last.isEmpty()) return last;
        }
        String host = url.getHost();
        return (host == null || host.isEmpty() ? "download" : host) + ".bin";
    }

    private static String sanitizeFileName(String name) {
        String clean = name == null ? "" : name.trim();
        clean = clean.replaceAll("[\\\\/:*?\"<>|\\p{Cntrl}]", "_");
        while (clean.startsWith(".")) clean = clean.substring(1);
        if (clean.isEmpty()) clean = "download.bin";
        if (clean.length() > 180) {
            String ext = extensionOf(clean);
            clean = clean.substring(0, 180 - (ext.isEmpty() ? 0 : ext.length() + 1))
                    + (ext.isEmpty() ? "" : "." + ext);
        }
        return clean;
    }
}
