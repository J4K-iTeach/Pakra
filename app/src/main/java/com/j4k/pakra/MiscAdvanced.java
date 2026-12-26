package com.j4k.pakra;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Miscellaneous advanced helpers for Pakra: settings backup/restore,
 * batch-rename templates and history, search history, an offline
 * dictionary translator, an honest archive-format note and a SHA-256
 * read-speed test. Everything here is local and offline; nothing is
 * uploaded anywhere by this class.
 */
public final class MiscAdvanced {

    /** SharedPreferences file every Pakra screen already uses. */
    public static final String PREFS_NAME = "pakra";

    /** File name written by {@link #exportSettings}. */
    public static final String SETTINGS_FILE_NAME = "pakra-settings.json";

    private static final String KEY_RENAME_HISTORY = "renameTemplateHistory";
    private static final String KEY_SEARCH_HISTORY = "searchHistory";
    private static final int RENAME_HISTORY_CAP = 20;
    private static final int SEARCH_HISTORY_CAP = 30;
    private static final long MAX_IMPORT_BYTES = 5L * 1024 * 1024;

    private MiscAdvanced() {
    }

    private static SharedPreferences prefs(Context context) {
        return context.getSharedPreferences(PREFS_NAME,
                Context.MODE_PRIVATE);
    }

    // ---- settings backup / restore -----------------------------------------

    /**
     * Plain-language note for the settings backup screen. Pakra has no
     * cloud account and uploads nothing: the exported JSON file is the
     * backup, and putting it in a cloud is the user's own action.
     */
    public static String settingsBackupNote() {
        return "Settings backup is a single JSON file ("
                + SETTINGS_FILE_NAME + ") saved on this device. "
                + "Pakra has no cloud account and uploads nothing by "
                + "itself. To keep a cloud copy, upload that file "
                + "yourself with Pakra's WebDAV client, Google Drive, "
                + "or any other storage you trust, then download it "
                + "again on the new device and import it here.\n\n"
                + "Keep the file private: it contains every Pakra "
                + "setting exactly as saved, including any server "
                + "usernames and passwords you stored in Pakra, in "
                + "plain readable text.\n\n"
                + "Importing merges into the current settings: keys in "
                + "the file overwrite the same keys on this device, "
                + "and settings that are not in the file are left "
                + "unchanged. Nothing is deleted by an import.";
    }

    /**
     * Writes every entry of the "pakra" SharedPreferences to
     * {@code destDir/pakra-settings.json} and returns that file.
     * Each value is stored with its type so booleans, ints, longs,
     * floats and string sets come back as the same type on import:
     *
     * <pre>
     * {"app":"Pakra","format":"pakra-settings","version":1,
     *  "exportedAt":1735689600000,"note":"...",
     *  "settings":{"theme":{"type":"string","value":"dark"},
     *              "animations":{"type":"boolean","value":true}}}
     * </pre>
     *
     * The destination directory is created if needed. An existing
     * pakra-settings.json in it is overwritten. Runs synchronously;
     * call it off the main thread.
     */
    public static File exportSettings(Context context, File destDir)
            throws IOException {
        if (context == null) throw new IOException("No context");
        if (destDir == null) throw new IOException("No destination folder");
        if (!destDir.isDirectory() && !destDir.mkdirs()
                && !destDir.isDirectory()) {
            throw new IOException("Cannot create folder: "
                    + destDir.getAbsolutePath());
        }
        Map<String, ?> all = prefs(context).getAll();
        List<String> keys = new ArrayList<>(all.keySet());
        Collections.sort(keys);
        try {
            JSONObject settings = new JSONObject();
            for (String key : keys) {
                settings.put(key, typedValue(all.get(key)));
            }
            JSONObject root = new JSONObject();
            root.put("app", "Pakra");
            root.put("format", "pakra-settings");
            root.put("version", 1);
            root.put("exportedAt", System.currentTimeMillis());
            root.put("note", "Pakra settings backup. Contains saved "
                    + "server usernames/passwords in plain text if any "
                    + "were stored. Keep this file private.");
            root.put("settings", settings);
            File out = new File(destDir, SETTINGS_FILE_NAME);
            byte[] bytes = root.toString(2)
                    .getBytes(StandardCharsets.UTF_8);
            try (FileOutputStream stream = new FileOutputStream(out)) {
                stream.write(bytes);
                stream.flush();
            }
            return out;
        } catch (JSONException e) {
            throw new IOException("Could not build settings JSON: "
                    + e.getMessage(), e);
        }
    }

    private static JSONObject typedValue(Object value) throws JSONException {
        JSONObject entry = new JSONObject();
        if (value instanceof Boolean) {
            entry.put("type", "boolean");
            entry.put("value", value);
        } else if (value instanceof Integer) {
            entry.put("type", "int");
            entry.put("value", value);
        } else if (value instanceof Long) {
            entry.put("type", "long");
            entry.put("value", value);
        } else if (value instanceof Float) {
            float f = (Float) value;
            entry.put("type", "float");
            // JSON has no NaN/Infinity; keep those as text.
            if (Float.isNaN(f) || Float.isInfinite(f)) {
                entry.put("value", String.valueOf(f));
            } else {
                entry.put("value", (double) f);
            }
        } else if (value instanceof Set) {
            List<String> sorted = new ArrayList<>();
            for (Object item : (Set<?>) value) {
                if (item != null) sorted.add(String.valueOf(item));
            }
            Collections.sort(sorted);
            entry.put("type", "stringSet");
            entry.put("value", new JSONArray(sorted));
        } else {
            entry.put("type", "string");
            entry.put("value", value == null ? "" : String.valueOf(value));
        }
        return entry;
    }

    /**
     * Imports a settings file written by {@link #exportSettings} and
     * returns a human-readable summary. Values are applied with their
     * saved types. A flat hand-written JSON object is also accepted
     * ({"theme":"dark","animations":true,"fontSize":14}); flat numbers
     * become int, long or float by shape, and a flat array of strings
     * becomes a string set. Import merges: it overwrites keys present
     * in the file and leaves every other current setting untouched.
     * Runs synchronously; call it off the main thread.
     */
    public static String importSettings(Context context, File json)
            throws IOException {
        if (context == null) throw new IOException("No context");
        if (json == null || !json.isFile()) {
            throw new IOException("Settings file not found: "
                    + (json == null ? "" : json.getAbsolutePath()));
        }
        if (json.length() > MAX_IMPORT_BYTES) {
            throw new IOException("Settings file is too large ("
                    + json.length() + " bytes, limit "
                    + MAX_IMPORT_BYTES + ")");
        }
        String text = new String(readAll(json), StandardCharsets.UTF_8);
        JSONObject root;
        try {
            root = new JSONObject(text);
        } catch (JSONException e) {
            throw new IOException("Not a valid JSON settings file: "
                    + e.getMessage(), e);
        }
        JSONObject settings = root.optJSONObject("settings");
        boolean wrapped = settings != null;
        if (!wrapped) settings = root;

        SharedPreferences.Editor editor = prefs(context).edit();
        Map<String, Integer> counts = new LinkedHashMap<>();
        int imported = 0;
        int skipped = 0;
        Iterator<String> keys = settings.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            if (key == null || key.isEmpty()
                    || (!wrapped && isMetadataKey(key))) {
                skipped++;
                continue;
            }
            Object raw = settings.opt(key);
            if (raw == null || raw == JSONObject.NULL) {
                skipped++;
                continue;
            }
            String type = applyValue(editor, key, raw);
            if (type == null) {
                skipped++;
            } else {
                imported++;
                Integer count = counts.get(type);
                counts.put(type, count == null ? 1 : count + 1);
            }
        }
        if (!editor.commit()) {
            throw new IOException("Settings could not be saved");
        }
        StringBuilder summary = new StringBuilder();
        summary.append("Imported ").append(imported)
                .append(imported == 1 ? " setting" : " settings");
        if (!counts.isEmpty()) {
            summary.append(" (");
            boolean first = true;
            for (Map.Entry<String, Integer> e : counts.entrySet()) {
                if (!first) summary.append(", ");
                first = false;
                summary.append(e.getValue()).append(' ')
                        .append(e.getKey());
                if (e.getValue() != 1) summary.append('s');
            }
            summary.append(')');
        }
        summary.append(" from ").append(json.getName()).append('.');
        if (skipped > 0) {
            summary.append(" Skipped ").append(skipped)
                    .append(skipped == 1 ? " entry" : " entries")
                    .append(" that had no usable value.");
        }
        summary.append(" Settings not in the file were left unchanged.");
        return summary.toString();
    }

    private static boolean isMetadataKey(String key) {
        return "app".equals(key) || "format".equals(key)
                || "version".equals(key) || "exportedAt".equals(key)
                || "note".equals(key);
    }

    /** Applies one value; returns its type label, or null to skip it. */
    private static String applyValue(SharedPreferences.Editor editor,
                                     String key, Object raw) {
        if (raw instanceof JSONObject) {
            JSONObject entry = (JSONObject) raw;
            String type = entry.optString("type", "");
            if (!entry.has("value") || entry.isNull("value")) return null;
            Object value = entry.opt("value");
            switch (type) {
                case "boolean":
                    if (value instanceof Boolean) {
                        editor.putBoolean(key, (Boolean) value);
                        return "boolean";
                    }
                    return null;
                case "int":
                    if (value instanceof Number) {
                        editor.putInt(key, ((Number) value).intValue());
                        return "int";
                    }
                    return null;
                case "long":
                    if (value instanceof Number) {
                        editor.putLong(key, ((Number) value).longValue());
                        return "long";
                    }
                    return null;
                case "float":
                    if (value instanceof Number) {
                        editor.putFloat(key,
                                ((Number) value).floatValue());
                        return "float";
                    }
                    if (value instanceof String) {
                        try {
                            editor.putFloat(key,
                                    Float.parseFloat((String) value));
                            return "float";
                        } catch (NumberFormatException e) {
                            return null;
                        }
                    }
                    return null;
                case "stringSet": {
                    Set<String> set = stringSet(value);
                    if (set == null) return null;
                    editor.putStringSet(key, set);
                    return "string set";
                }
                case "string":
                    editor.putString(key, String.valueOf(value));
                    return "string";
                default:
                    return null;
            }
        }
        // Flat hand-written JSON value: infer the type from its shape.
        if (raw instanceof Boolean) {
            editor.putBoolean(key, (Boolean) raw);
            return "boolean";
        }
        if (raw instanceof Integer) {
            editor.putInt(key, (Integer) raw);
            return "int";
        }
        if (raw instanceof Long) {
            editor.putLong(key, (Long) raw);
            return "long";
        }
        if (raw instanceof Double || raw instanceof Float) {
            editor.putFloat(key, ((Number) raw).floatValue());
            return "float";
        }
        if (raw instanceof JSONArray) {
            Set<String> set = stringSet(raw);
            if (set == null) return null;
            editor.putStringSet(key, set);
            return "string set";
        }
        if (raw instanceof String) {
            editor.putString(key, (String) raw);
            return "string";
        }
        return null;
    }

    private static Set<String> stringSet(Object value) {
        if (!(value instanceof JSONArray)) return null;
        JSONArray array = (JSONArray) value;
        Set<String> set = new HashSet<>();
        for (int i = 0; i < array.length(); i++) {
            Object item = array.opt(i);
            if (item instanceof String) set.add((String) item);
        }
        return set;
    }

    private static byte[] readAll(File file) throws IOException {
        try (InputStream in = new BufferedInputStream(
                new FileInputStream(file));
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int read;
            while ((read = in.read(buffer)) != -1) {
                out.write(buffer, 0, read);
            }
            return out.toByteArray();
        }
    }

    // ---- batch rename templates and history --------------------------------

    private static final Pattern PLACEHOLDER = Pattern.compile(
            "\\{(name|ext|parent|date|time|n(?::0\\d{1,2})?)\\}");

    /**
     * Applies a batch-rename template to one file name.
     *
     * <ul>
     *   <li>{@code {name}} original base name without extension
     *       ("photo" for "photo.jpg"; "archive.tar" for
     *       "archive.tar.gz"; ".gitignore" stays whole)</li>
     *   <li>{@code {ext}} extension without the dot ("jpg"), empty
     *       when the file has none. Write "{name}.{ext}" to keep it.</li>
     *   <li>{@code {n}} the given index as-is; the caller decides
     *       whether counting starts at 0 or 1</li>
     *   <li>{@code {n:03}} the index zero-padded to that width
     *       ({n:02}, {n:04} and so on work the same way)</li>
     *   <li>{@code {date}} modified date as yyyy-MM-dd</li>
     *   <li>{@code {time}} modified time as HH-mm-ss (hyphens, so the
     *       result is a legal file name)</li>
     *   <li>{@code {parent}} parent folder name, taken from
     *       {@code name} when it is a path ("/sdcard/DCIM/photo.jpg"
     *       gives "DCIM"); empty for a bare file name</li>
     * </ul>
     *
     * Unknown placeholders such as {size} are left untouched, and
     * placeholder-looking text inside the original name is never
     * substituted. A null/empty template returns the file name
     * unchanged. {@code modified} is epoch milliseconds; a value of
     * 0 or less means "now". The result is not sanitized or checked
     * for collisions; the caller validates it before renaming.
     */
    public static String applyTemplate(String template, String name,
                                       int index, long modified) {
        String fileName = name == null ? "" : name;
        // Split parent folder off when a path was passed.
        String parent = "";
        String base = fileName;
        int slash = Math.max(fileName.lastIndexOf('/'),
                fileName.lastIndexOf('\\'));
        if (slash >= 0) {
            base = fileName.substring(slash + 1);
            String before = fileName.substring(0, slash);
            int parentSlash = Math.max(before.lastIndexOf('/'),
                    before.lastIndexOf('\\'));
            parent = parentSlash >= 0
                    ? before.substring(parentSlash + 1) : before;
        }
        if (template == null || template.isEmpty()) return base;

        String stem = base;
        String ext = "";
        int dot = base.lastIndexOf('.');
        if (dot > 0) {
            stem = base.substring(0, dot);
            ext = base.substring(dot + 1);
        }
        Date when = new Date(modified > 0
                ? modified : System.currentTimeMillis());
        String date = new SimpleDateFormat("yyyy-MM-dd", Locale.US)
                .format(when);
        String time = new SimpleDateFormat("HH-mm-ss", Locale.US)
                .format(when);

        Matcher matcher = PLACEHOLDER.matcher(template);
        StringBuffer out = new StringBuffer();
        while (matcher.find()) {
            String token = matcher.group(1);
            String replacement;
            if ("name".equals(token)) {
                replacement = stem;
            } else if ("ext".equals(token)) {
                replacement = ext;
            } else if ("parent".equals(token)) {
                replacement = parent;
            } else if ("date".equals(token)) {
                replacement = date;
            } else if ("time".equals(token)) {
                replacement = time;
            } else if (token.startsWith("n:")) {
                int width = Integer.parseInt(token.substring(3));
                replacement = padIndex(index, width);
            } else { // {n}
                replacement = String.valueOf(index);
            }
            matcher.appendReplacement(out,
                    Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(out);
        return out.toString();
    }

    private static String padIndex(int index, int width) {
        String digits = String.valueOf(index);
        if (index < 0 || digits.length() >= width) return digits;
        StringBuilder sb = new StringBuilder();
        for (int i = digits.length(); i < width; i++) sb.append('0');
        return sb.append(digits).toString();
    }

    /**
     * Remembers a batch-rename template, newest first, de-duplicated,
     * capped at 20. Blank templates are ignored.
     */
    public static void saveRenameHistory(Context context, String template) {
        pushHistory(context, KEY_RENAME_HISTORY, template,
                RENAME_HISTORY_CAP, false);
    }

    /** Saved batch-rename templates, newest first (at most 20). */
    public static List<String> renameHistory(Context context) {
        return readHistory(context, KEY_RENAME_HISTORY);
    }

    /** Forgets all saved batch-rename templates. */
    public static void clearRenameHistory(Context context) {
        prefs(context).edit().remove(KEY_RENAME_HISTORY).apply();
    }

    // ---- search history ------------------------------------------------------

    /**
     * Remembers a search query, newest first, de-duplicated ignoring
     * case (the newest spelling is kept), capped at 30. Blank queries
     * are ignored.
     */
    public static void saveSearchHistory(Context context, String query) {
        pushHistory(context, KEY_SEARCH_HISTORY, query,
                SEARCH_HISTORY_CAP, true);
    }

    /** Saved search queries, newest first (at most 30). */
    public static List<String> searchHistory(Context context) {
        return readHistory(context, KEY_SEARCH_HISTORY);
    }

    /** Forgets all saved search queries. */
    public static void clearSearchHistory(Context context) {
        prefs(context).edit().remove(KEY_SEARCH_HISTORY).apply();
    }

    // History lists are stored newline-joined, the same shape FileOps
    // uses for bookmarks/recent, so they export with the settings too.
    private static void pushHistory(Context context, String key,
                                    String value, int cap,
                                    boolean ignoreCaseDedupe) {
        if (context == null || value == null) return;
        String cleaned = value.replace('\n', ' ').replace('\r', ' ')
                .trim();
        if (cleaned.isEmpty()) return;
        SharedPreferences prefs = prefs(context);
        List<String> list = readHistory(context, key);
        Iterator<String> it = list.iterator();
        while (it.hasNext()) {
            String existing = it.next();
            if (ignoreCaseDedupe
                    ? existing.equalsIgnoreCase(cleaned)
                    : existing.equals(cleaned)) {
                it.remove();
            }
        }
        list.add(0, cleaned);
        while (list.size() > cap) list.remove(list.size() - 1);
        StringBuilder sb = new StringBuilder();
        for (String item : list) sb.append(item).append('\n');
        prefs.edit().putString(key, sb.toString()).apply();
    }

    private static List<String> readHistory(Context context, String key) {
        List<String> out = new ArrayList<>();
        if (context == null) return out;
        String raw = prefs(context).getString(key, "");
        if (raw != null && !raw.isEmpty()) {
            for (String line : raw.split("\n")) {
                if (!line.trim().isEmpty()) out.add(line);
            }
        }
        return out;
    }

    // ---- offline dictionary translator ---------------------------------------

    /**
     * Starter CSV the user can edit into their own dictionary.
     * One entry per line: source,target. Phrases work, lines starting
     * with # are comments, and a field containing a comma goes in
     * double quotes.
     */
    public static String dictionaryTemplate() {
        return "# Pakra translator dictionary\n"
                + "# One entry per line: source,target\n"
                + "# Phrases are fine. Longest match wins.\n"
                + "# Put a field in double quotes if it contains a comma.\n"
                + "source,target\n"
                + "hello,kamusta\n"
                + "thank you,salamat\n"
                + "good morning,magandang umaga\n"
                + "file,talaksan\n"
                + "folder,pol-der\n"
                + "\"yes, please\",\"oo, sige\"\n";
    }

    /**
     * Parses dictionary CSV text into a source-to-target map, in file
     * order. Blank lines and lines starting with # are skipped, as is
     * a header row (source,target / from,to / word,translation and
     * similar). Fields may be double-quoted, with "" for a literal
     * quote and commas/newlines allowed inside quotes. Extra unquoted
     * columns are joined back into the target with ", ". When the
     * same source appears twice (ignoring case), the later line wins.
     * Null or empty input gives an empty map.
     */
    public static Map<String, String> loadDictionaryCsv(String csv) {
        Map<String, String> dict = new LinkedHashMap<>();
        if (csv == null || csv.trim().isEmpty()) return dict;
        String text = csv.startsWith("\uFEFF") ? csv.substring(1) : csv;
        boolean firstRow = true;
        for (List<String> row : parseCsv(text)) {
            if (row.isEmpty()) continue;
            String source = row.get(0).trim();
            if (source.isEmpty() || source.startsWith("#")) continue;
            if (row.size() < 2) continue;
            StringBuilder target = new StringBuilder(row.get(1).trim());
            for (int i = 2; i < row.size(); i++) {
                target.append(", ").append(row.get(i).trim());
            }
            if (firstRow && isHeaderRow(source, target.toString())) {
                firstRow = false;
                continue;
            }
            firstRow = false;
            if (target.length() == 0) continue;
            // Later line wins, even with different capitalization.
            Iterator<String> it = dict.keySet().iterator();
            while (it.hasNext()) {
                if (it.next().equalsIgnoreCase(source)) it.remove();
            }
            dict.put(source, target.toString());
        }
        return dict;
    }

    private static boolean isHeaderRow(String source, String target) {
        String s = source.toLowerCase(Locale.ROOT);
        String t = target.toLowerCase(Locale.ROOT);
        boolean sourceHeader = s.equals("source") || s.equals("from")
                || s.equals("word") || s.equals("original")
                || s.equals("phrase");
        boolean targetHeader = t.equals("target") || t.equals("to")
                || t.equals("translation") || t.equals("translated")
                || t.equals("meaning");
        return sourceHeader && targetHeader;
    }

    /** Minimal RFC-4180-style CSV row parser. */
    private static List<List<String>> parseCsv(String text) {
        List<List<String>> rows = new ArrayList<>();
        List<String> row = new ArrayList<>();
        StringBuilder field = new StringBuilder();
        boolean inQuotes = false;
        boolean fieldStarted = false;
        int i = 0;
        while (i < text.length()) {
            char c = text.charAt(i);
            if (inQuotes) {
                if (c == '"') {
                    if (i + 1 < text.length()
                            && text.charAt(i + 1) == '"') {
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
            } else if (c == '"' && field.toString().trim().isEmpty()) {
                // Opening quote, possibly after spaces: "a, b",c
                field.setLength(0);
                inQuotes = true;
                fieldStarted = true;
                i++;
            } else if (c == ',') {
                row.add(field.toString());
                field.setLength(0);
                fieldStarted = false;
                i++;
            } else if (c == '\n' || c == '\r') {
                if (c == '\r' && i + 1 < text.length()
                        && text.charAt(i + 1) == '\n') {
                    i++;
                }
                row.add(field.toString());
                field.setLength(0);
                fieldStarted = false;
                rows.add(row);
                row = new ArrayList<>();
                i++;
            } else {
                field.append(c);
                fieldStarted = true;
                i++;
            }
        }
        if (fieldStarted || field.length() > 0 || !row.isEmpty()) {
            row.add(field.toString());
            rows.add(row);
        }
        return rows;
    }

    /**
     * Translates text with a dictionary from
     * {@link #loadDictionaryCsv}. Matching is case-insensitive, whole
     * words/phrases only (a "cat" entry never fires inside "catalog"),
     * and longest entry first, so "good morning" beats "good".
     * Words with no entry are kept exactly as written, and spacing
     * and punctuation are preserved. A capitalized match capitalizes
     * the translation and an ALL-CAPS match upper-cases it.
     */
    public static String translateText(String text,
                                       Map<String, String> dict) {
        if (text == null || text.isEmpty()
                || dict == null || dict.isEmpty()) {
            return text == null ? "" : text;
        }
        // Group entries by first letter so scanning stays fast even
        // with a large dictionary; longest entry first in each group.
        Map<Character, List<Map.Entry<String, String>>> byFirst =
                new HashMap<>();
        for (Map.Entry<String, String> e : dict.entrySet()) {
            String source = e.getKey();
            if (source == null || source.isEmpty()
                    || e.getValue() == null) {
                continue;
            }
            char first = Character.toLowerCase(source.charAt(0));
            List<Map.Entry<String, String>> group = byFirst.get(first);
            if (group == null) {
                group = new ArrayList<>();
                byFirst.put(first, group);
            }
            group.add(e);
        }
        for (List<Map.Entry<String, String>> group : byFirst.values()) {
            Collections.sort(group, (a, b) -> Integer.compare(
                    b.getKey().length(), a.getKey().length()));
        }

        StringBuilder out = new StringBuilder(text.length());
        int i = 0;
        while (i < text.length()) {
            boolean atWordStart = i == 0
                    || !isWordChar(text.charAt(i - 1));
            Map.Entry<String, String> match = null;
            if (atWordStart) {
                List<Map.Entry<String, String>> group = byFirst.get(
                        Character.toLowerCase(text.charAt(i)));
                if (group != null) {
                    for (Map.Entry<String, String> e : group) {
                        String source = e.getKey();
                        int end = i + source.length();
                        if (end <= text.length()
                                && text.regionMatches(true, i, source,
                                        0, source.length())
                                && (end == text.length()
                                        || !isWordChar(
                                                text.charAt(end)))) {
                            match = e;
                            break;
                        }
                    }
                }
            }
            if (match == null) {
                out.append(text.charAt(i));
                i++;
            } else {
                String matched = text.substring(i,
                        i + match.getKey().length());
                out.append(matchCase(matched, match.getValue()));
                i += match.getKey().length();
            }
        }
        return out.toString();
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    private static String matchCase(String matched, String target) {
        boolean hasLetter = false;
        boolean allUpper = true;
        for (int i = 0; i < matched.length(); i++) {
            char c = matched.charAt(i);
            if (Character.isLetter(c)) {
                hasLetter = true;
                if (!Character.isUpperCase(c)) allUpper = false;
            }
        }
        if (hasLetter && allUpper && matched.length() > 1) {
            return target.toUpperCase(Locale.ROOT);
        }
        if (!matched.isEmpty()
                && Character.isUpperCase(matched.charAt(0))
                && !target.isEmpty()) {
            return Character.toUpperCase(target.charAt(0))
                    + target.substring(1);
        }
        return target;
    }

    // ---- archive format support note -----------------------------------------

    /**
     * Honest archive-format support, matching what Pakra actually
     * opens/creates today (ArchiveTools / ZipTools on Apache Commons
     * Compress 1.25.0 + XZ for Java) and what the library itself
     * cannot do. Shown to the user instead of a fake "supports
     * everything" claim.
     */
    public static String archiveSupportNote() {
        return "Supported in Pakra (open, browse, extract and create):\n"
                + "• ZIP (including JAR/APK-style zip files)\n"
                + "• TAR, TAR.GZ / TGZ, TAR.BZ2, TAR.XZ\n"
                + "• 7Z\n"
                + "• Single-file GZ, BZ2 and XZ compression\n\n"
                + "Not supported:\n"
                + "• RAR, LZH/LHA, WIM, CAB and ISO disc images. "
                + "Apache Commons Compress, the archive library Pakra "
                + "uses, has no reader for these formats at all, so "
                + "Pakra cannot open them.\n"
                + "• Zstandard (.zst, .tar.zst). Commons Compress "
                + "1.25 can read it only with an extra optional "
                + "zstd-jni library, which Pakra does not bundle, so "
                + "these files will not open either.\n\n"
                + "For honesty about the library: Commons Compress "
                + "also contains code for the older ar, arj, cpio and "
                + "dump archive formats (some read-only) and the "
                + "lzma, Z (.Z), deflate and legacy Pack200 "
                + "compressors, but Pakra does not expose those yet, "
                + "so do not expect such files to open today.\n\n"
                + "Workaround: convert or repack the file to ZIP, 7Z "
                + "or TAR.XZ on a computer or with another app, or "
                + "extract it there and copy the extracted files to "
                + "this device. Pakra can then browse, extract and "
                + "re-archive them normally.";
    }

    // ---- SHA-256 speed test ----------------------------------------------------

    /**
     * Hashes a file with SHA-256 in one streaming pass and reports
     * the digest, size, elapsed time and read+hash speed. The speed
     * includes reading from storage, so a second run on the same
     * file is often faster because the system cache already holds
     * it; treat it as a practical device check, not a benchmark.
     * Runs synchronously; call it off the main thread.
     */
    public static String sha256SpeedTest(File file) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("File not found: "
                    + (file == null ? "" : file.getAbsolutePath()));
        }
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 is not available", e);
        }
        long bytes = 0;
        long start = System.nanoTime();
        try (InputStream in = new BufferedInputStream(
                new FileInputStream(file), 128 * 1024)) {
            byte[] buffer = new byte[128 * 1024];
            int read;
            while ((read = in.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
                bytes += read;
            }
        }
        double seconds = (System.nanoTime() - start) / 1_000_000_000.0;
        StringBuilder hex = new StringBuilder(64);
        for (byte b : digest.digest()) {
            hex.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        StringBuilder out = new StringBuilder();
        out.append("File: ").append(file.getName()).append('\n');
        out.append("Size: ").append(formatBytes(bytes))
                .append(" (").append(bytes).append(" bytes)\n");
        out.append("SHA-256: ").append(hex).append('\n');
        out.append("Time: ").append(String.format(Locale.US,
                "%.1f ms", seconds * 1000)).append('\n');
        if (bytes == 0 || seconds <= 0) {
            out.append("Speed: n/a (empty file)");
        } else {
            double mbPerSec = bytes / seconds / 1_000_000.0;
            double mibPerSec = bytes / seconds / (1024.0 * 1024.0);
            out.append("Speed: ").append(String.format(Locale.US,
                    "%.1f MB/s (%.1f MiB/s)", mbPerSec, mibPerSec));
        }
        out.append("\nNote: speed includes reading from storage; a "
                + "repeat run may be faster from the system cache.");
        return out.toString();
    }

    private static String formatBytes(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(Locale.US, "%.1f %s", value, units[unit]);
    }
}
