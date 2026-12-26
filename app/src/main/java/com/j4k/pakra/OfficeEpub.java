package com.j4k.pakra;

import android.util.Xml;

import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;
import org.xmlpull.v1.XmlPullParserFactory;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure text extraction for Office Open XML and EPUB files.
 *
 * <p>DOCX/XLSX/PPTX/EPUB are all ZIP containers of XML, so this class
 * needs no third-party library: it reads the relevant entries with
 * {@link ZipFile} and walks them with a namespace-aware
 * {@link XmlPullParser}. DTD processing is disabled and external
 * entities are never resolved, so a hostile document cannot trigger
 * XXE or entity-expansion attacks. Every entry read is capped
 * ({@link #MAX_ENTRY_BYTES}) and every result is capped
 * ({@link #MAX_TEXT_CHARS} / {@link #MAX_EPUB_CHARS}); truncated
 * output ends with {@link #TRUNCATED_MARKER}.
 *
 * <p>All methods do file IO and must be called off the UI thread.
 * Formatting, images, embedded objects and (for XLSX) number/date
 * formats are not reproduced: this is a readable-text viewer backend,
 * not a renderer.
 */
public final class OfficeEpub {

    /** Hard cap on one decompressed ZIP entry (zip-bomb guard). */
    public static final long MAX_ENTRY_BYTES = 20L * 1024 * 1024;
    /** Hard cap on extracted text for docx/xlsx/pptx. */
    public static final int MAX_TEXT_CHARS = 2_000_000;
    /** Hard cap on total extracted EPUB chapter text. */
    public static final int MAX_EPUB_CHARS = 4_000_000;
    /** Hard cap on one EPUB chapter. */
    public static final int MAX_CHAPTER_CHARS = 500_000;
    public static final int MAX_CHAPTERS = 500;
    public static final int MAX_SLIDES = 500;
    public static final int MAX_SHEETS = 64;
    public static final int MAX_SHARED_STRINGS = 200_000;
    public static final int MAX_COLUMNS = 256;
    private static final int MAX_ZIP_ENTRIES = 10_000;
    public static final String TRUNCATED_MARKER = "\n\n[Truncated]";

    private OfficeEpub() {
    }

    /** Parsed EPUB: metadata plus spine-ordered chapters. */
    public static final class EpubBook {
        /** dc:title, or the file name when the book declares none. */
        public final String title;
        /** First dc:creator, or "" when absent. */
        public final String author;
        /**
         * Chapters in spine (reading) order. Each element is a
         * two-item array: {@code [0]} chapter title, {@code [1]} text.
         */
        public final List<String[]> chapters;

        EpubBook(final String title, final String author,
                 final List<String[]> chapters) {
            this.title = title;
            this.author = author;
            this.chapters = Collections.unmodifiableList(chapters);
        }
    }

    // ---------------------------------------------------------------- DOCX

    /**
     * Extracts body text from a .docx file: {@code w:t} runs in
     * document order, tabs for {@code w:tab}, line breaks for
     * {@code w:br}/{@code w:cr}, and a blank line between paragraphs
     * ({@code w:p}). Headers, footers, footnotes and text boxes are
     * not included.
     *
     * @throws IOException if the file is not a readable ZIP, has no
     *                     {@code word/document.xml}, or an entry
     *                     exceeds {@link #MAX_ENTRY_BYTES}
     */
    public static String docxText(final File file) throws IOException {
        try (ZipFile zip = openZip(file)) {
            final ZipEntry entry = requireEntry(zip, "word/document.xml");
            final StringBuilder out = new StringBuilder();
            boolean inText = false;
            boolean truncated = false;
            try (InputStream in = cappedEntryStream(zip, entry)) {
                final XmlPullParser parser = newParser(in);
                int event = parser.getEventType();
                while (event != XmlPullParser.END_DOCUMENT) {
                    if (event == XmlPullParser.START_TAG) {
                        final String local = localName(parser);
                        if (isWordTag(parser, local, "t")) {
                            inText = true;
                        } else if (isWordTag(parser, local, "tab")) {
                            truncated = appendCapped(out, "\t",
                                    MAX_TEXT_CHARS);
                        } else if (isWordTag(parser, local, "br")
                                || isWordTag(parser, local, "cr")) {
                            truncated = appendCapped(out, "\n",
                                    MAX_TEXT_CHARS);
                        }
                    } else if (event == XmlPullParser.TEXT && inText) {
                        truncated = appendCapped(out, parser.getText(),
                                MAX_TEXT_CHARS);
                    } else if (event == XmlPullParser.END_TAG) {
                        final String local = localName(parser);
                        if (isWordTag(parser, local, "t")) {
                            inText = false;
                        } else if (isWordTag(parser, local, "p")) {
                            truncated = appendCapped(out, "\n\n",
                                    MAX_TEXT_CHARS);
                        }
                    }
                    if (truncated) break;
                    event = parser.next();
                }
            } catch (final XmlPullParserException e) {
                throw new IOException("Invalid DOCX XML: "
                        + e.getMessage(), e);
            }
            return finish(out, truncated);
        }
    }

    // ---------------------------------------------------------------- XLSX

    /**
     * Extracts cell values from a .xlsx file as tab-separated rows,
     * one block per worksheet under a {@code --- SheetName ---}
     * header. Shared strings ({@code t="s"}), inline strings
     * ({@code t="inlineStr"}), formula string results
     * ({@code t="str"}), booleans, errors and plain numbers are
     * supported; column gaps from the cell reference are preserved
     * as empty cells. Values are raw: dates appear as Excel serial
     * numbers and formulas as their last calculated value.
     *
     * @throws IOException if the file is not a readable ZIP, has no
     *                     worksheet, or an entry exceeds the cap
     */
    public static String xlsxText(final File file) throws IOException {
        try (ZipFile zip = openZip(file)) {
            final List<String> shared = readSharedStrings(zip);
            final Map<String, String> sheetNames = readSheetNames(zip);
            final List<ZipEntry> sheets = entriesMatching(zip,
                    "xl/worksheets/sheet", ".xml");
            if (sheets.isEmpty()) {
                throw new IOException("No worksheet found in XLSX file");
            }
            final StringBuilder out = new StringBuilder();
            boolean truncated = false;
            int sheetNumber = 0;
            for (final ZipEntry sheet : sheets) {
                if (sheetNumber >= MAX_SHEETS || truncated) {
                    truncated = true;
                    break;
                }
                sheetNumber++;
                final String name = sheetNames.containsKey(sheet.getName())
                        ? sheetNames.get(sheet.getName())
                        : "Sheet " + sheetNumber;
                truncated = appendCapped(out,
                        "--- " + name + " ---\n", MAX_TEXT_CHARS);
                if (!truncated) {
                    truncated = readSheet(zip, sheet, shared, out);
                }
                if (!truncated) {
                    truncated = appendCapped(out, "\n", MAX_TEXT_CHARS);
                }
            }
            return finish(out, truncated);
        }
    }

    private static List<String> readSharedStrings(final ZipFile zip)
            throws IOException {
        final List<String> shared = new ArrayList<>();
        final ZipEntry entry = zip.getEntry("xl/sharedStrings.xml");
        if (entry == null) return shared;
        try (InputStream in = cappedEntryStream(zip, entry)) {
            final XmlPullParser parser = newParser(in);
            StringBuilder current = null;
            boolean inText = false;
            int phoneticDepth = 0;
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG) {
                    final String local = localName(parser);
                    if ("si".equals(local)) {
                        current = new StringBuilder();
                    } else if ("rPh".equals(local)) {
                        phoneticDepth++;
                    } else if ("t".equals(local) && current != null
                            && phoneticDepth == 0) {
                        inText = true;
                    }
                } else if (event == XmlPullParser.TEXT && inText
                        && current != null) {
                    if (current.length() < MAX_TEXT_CHARS) {
                        current.append(parser.getText());
                    }
                } else if (event == XmlPullParser.END_TAG) {
                    final String local = localName(parser);
                    if ("t".equals(local)) {
                        inText = false;
                    } else if ("rPh".equals(local) && phoneticDepth > 0) {
                        phoneticDepth--;
                    } else if ("si".equals(local) && current != null) {
                        shared.add(current.toString());
                        current = null;
                        if (shared.size() >= MAX_SHARED_STRINGS) break;
                    }
                }
                event = parser.next();
            }
        } catch (final XmlPullParserException e) {
            throw new IOException("Invalid XLSX shared strings: "
                    + e.getMessage(), e);
        }
        return shared;
    }

    /**
     * Maps worksheet entry paths to display names via
     * {@code xl/workbook.xml} (sheet name + r:id) and
     * {@code xl/_rels/workbook.xml.rels} (Id -&gt; Target).
     * Best-effort: any failure yields an empty map and the caller
     * falls back to "Sheet N".
     */
    private static Map<String, String> readSheetNames(final ZipFile zip) {
        final Map<String, String> byPath = new HashMap<>();
        try {
            final Map<String, String> targets = new HashMap<>();
            final ZipEntry rels = zip.getEntry("xl/_rels/workbook.xml.rels");
            if (rels != null) {
                try (InputStream in = cappedEntryStream(zip, rels)) {
                    final XmlPullParser parser = newParser(in);
                    int event = parser.getEventType();
                    while (event != XmlPullParser.END_DOCUMENT) {
                        if (event == XmlPullParser.START_TAG
                                && "Relationship".equals(localName(parser))) {
                            final String id = attr(parser, "Id");
                            final String target = attr(parser, "Target");
                            if (id != null && target != null) {
                                targets.put(id, normalizeZipPath(
                                        "xl", target));
                            }
                        }
                        event = parser.next();
                    }
                }
            }
            final ZipEntry workbook = zip.getEntry("xl/workbook.xml");
            if (workbook == null) return byPath;
            try (InputStream in = cappedEntryStream(zip, workbook)) {
                final XmlPullParser parser = newParser(in);
                int event = parser.getEventType();
                while (event != XmlPullParser.END_DOCUMENT) {
                    if (event == XmlPullParser.START_TAG
                            && "sheet".equals(localName(parser))) {
                        final String name = attr(parser, "name");
                        final String rid = attr(parser, "id");
                        final String path = rid == null
                                ? null : targets.get(rid);
                        if (name != null && path != null) {
                            byPath.put(path, name);
                        }
                    }
                    event = parser.next();
                }
            }
        } catch (final IOException | XmlPullParserException ignored) {
            // Sheet names are cosmetic; never fail the whole read.
            return new HashMap<>();
        }
        return byPath;
    }

    /** Returns true when output hit the cap and reading stopped. */
    private static boolean readSheet(final ZipFile zip,
                                     final ZipEntry sheet,
                                     final List<String> shared,
                                     final StringBuilder out)
            throws IOException {
        try (InputStream in = cappedEntryStream(zip, sheet)) {
            final XmlPullParser parser = newParser(in);
            boolean truncated = false;
            boolean inRow = false;
            boolean inValue = false;
            boolean inInlineText = false;
            String cellType = null;
            int nextColumn = 0;
            boolean firstCellInRow = true;
            StringBuilder cell = new StringBuilder();
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT && !truncated) {
                if (event == XmlPullParser.START_TAG) {
                    final String local = localName(parser);
                    if ("row".equals(local)) {
                        inRow = true;
                        nextColumn = 0;
                        firstCellInRow = true;
                    } else if ("c".equals(local) && inRow) {
                        cellType = attr(parser, "t");
                        cell = new StringBuilder();
                        final int column = columnIndex(attr(parser, "r"));
                        if (column > nextColumn
                                && column <= MAX_COLUMNS) {
                            for (int i = nextColumn; i < column; i++) {
                                truncated = appendCapped(out, "\t",
                                        MAX_TEXT_CHARS);
                                if (truncated) break;
                            }
                            nextColumn = column;
                        }
                    } else if ("v".equals(local) && inRow) {
                        inValue = true;
                    } else if ("t".equals(local) && inRow
                            && "inlineStr".equals(cellType)) {
                        inInlineText = true;
                    }
                } else if (event == XmlPullParser.TEXT
                        && (inValue || inInlineText)) {
                    final String text = parser.getText();
                    if (text != null
                            && cell.length() < MAX_TEXT_CHARS) {
                        cell.append(text);
                    }
                } else if (event == XmlPullParser.END_TAG) {
                    final String local = localName(parser);
                    if ("v".equals(local)) {
                        inValue = false;
                    } else if ("t".equals(local)) {
                        inInlineText = false;
                    } else if ("c".equals(local) && inRow) {
                        if (!firstCellInRow) {
                            truncated = appendCapped(out, "\t",
                                    MAX_TEXT_CHARS);
                        }
                        firstCellInRow = false;
                        if (!truncated) {
                            truncated = appendCapped(out,
                                    cellValue(cellType, cell.toString(),
                                            shared),
                                    MAX_TEXT_CHARS);
                        }
                        nextColumn++;
                        cellType = null;
                    } else if ("row".equals(local) && inRow) {
                        inRow = false;
                        truncated = appendCapped(out, "\n",
                                MAX_TEXT_CHARS);
                    }
                }
                if (!truncated) event = parser.next();
            }
            return truncated;
        } catch (final XmlPullParserException e) {
            throw new IOException("Invalid XLSX worksheet XML: "
                    + e.getMessage(), e);
        }
    }

    private static String cellValue(final String type, final String raw,
                                    final List<String> shared) {
        String value = raw == null ? "" : raw;
        if ("s".equals(type)) {
            try {
                final int index = Integer.parseInt(value.trim());
                value = index >= 0 && index < shared.size()
                        ? shared.get(index) : "";
            } catch (final NumberFormatException e) {
                value = "";
            }
        } else if ("b".equals(type)) {
            value = "1".equals(value.trim()) ? "TRUE" : "FALSE";
        }
        // Keep the tab-separated grid intact.
        return value.replace('\t', ' ')
                .replace('\r', ' ').replace('\n', ' ');
    }

    /** "BC12" -&gt; 54 (0-based column), or -1 when unparsable. */
    private static int columnIndex(final String reference) {
        if (reference == null) return -1;
        int column = 0;
        boolean any = false;
        for (int i = 0; i < reference.length(); i++) {
            final char c = reference.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                column = column * 26 + (c - 'A' + 1);
                any = true;
            } else if (c >= 'a' && c <= 'z') {
                column = column * 26 + (c - 'a' + 1);
                any = true;
            } else {
                break;
            }
        }
        return any ? column - 1 : -1;
    }

    // ---------------------------------------------------------------- PPTX

    /**
     * Extracts slide text from a .pptx file: {@code a:t} runs per
     * slide in slide-number order, a line break per paragraph
     * ({@code a:p}), under {@code --- Slide N ---} headers.
     * Speaker notes are not included.
     *
     * @throws IOException if the file is not a readable ZIP, has no
     *                     slides, or an entry exceeds the cap
     */
    public static String pptxText(final File file) throws IOException {
        try (ZipFile zip = openZip(file)) {
            final List<ZipEntry> slides = entriesMatching(zip,
                    "ppt/slides/slide", ".xml");
            if (slides.isEmpty()) {
                throw new IOException("No slides found in PPTX file");
            }
            final StringBuilder out = new StringBuilder();
            boolean truncated = false;
            int number = 0;
            for (final ZipEntry slide : slides) {
                if (number >= MAX_SLIDES || truncated) {
                    truncated = true;
                    break;
                }
                number++;
                truncated = appendCapped(out,
                        "--- Slide " + number + " ---\n", MAX_TEXT_CHARS);
                if (truncated) break;
                try (InputStream in = cappedEntryStream(zip, slide)) {
                    final XmlPullParser parser = newParser(in);
                    boolean inText = false;
                    int event = parser.getEventType();
                    while (event != XmlPullParser.END_DOCUMENT
                            && !truncated) {
                        if (event == XmlPullParser.START_TAG
                                && "t".equals(localName(parser))) {
                            inText = true;
                        } else if (event == XmlPullParser.TEXT && inText) {
                            truncated = appendCapped(out,
                                    parser.getText(), MAX_TEXT_CHARS);
                        } else if (event == XmlPullParser.END_TAG) {
                            final String local = localName(parser);
                            if ("t".equals(local)) {
                                inText = false;
                            } else if ("p".equals(local)) {
                                truncated = appendCapped(out, "\n",
                                        MAX_TEXT_CHARS);
                            }
                        }
                        if (!truncated) event = parser.next();
                    }
                } catch (final XmlPullParserException e) {
                    throw new IOException("Invalid PPTX slide XML: "
                            + e.getMessage(), e);
                }
                if (!truncated) {
                    truncated = appendCapped(out, "\n", MAX_TEXT_CHARS);
                }
            }
            return finish(out, truncated);
        }
    }

    // ---------------------------------------------------------------- EPUB

    /**
     * Parses an EPUB: {@code META-INF/container.xml} locates the
     * OPF package document, whose metadata gives title/author and
     * whose manifest + spine give the chapters in reading order.
     * Chapter XHTML is reduced to plain text (tags stripped, block
     * elements become line breaks, script/style/head content
     * dropped, common HTML entities decoded). Chapter titles come
     * from the first {@code h1}/{@code h2}, then {@code <title>},
     * then "Chapter N" — the NCX/nav table of contents is not read.
     * Missing spine entries are skipped; DRM-encrypted books will
     * fail or yield no chapters.
     *
     * @throws IOException if the container/OPF is missing or
     *                     invalid, no readable chapter exists, or an
     *                     entry exceeds {@link #MAX_ENTRY_BYTES}
     */
    public static EpubBook epub(final File file) throws IOException {
        try (ZipFile zip = openZip(file)) {
            final String opfPath = readContainer(zip);
            final Opf opf = readOpf(zip, opfPath);
            final String opfDir = parentDir(opfPath);
            final List<String[]> chapters = new ArrayList<>();
            int totalChars = 0;
            for (final String idref : opf.spine) {
                if (chapters.size() >= MAX_CHAPTERS
                        || totalChars >= MAX_EPUB_CHARS) {
                    break;
                }
                final String[] item = opf.manifest.get(idref);
                if (item == null) continue;
                final String href = item[0];
                final String mediaType = item[1];
                if (!isChapterItem(href, mediaType)) continue;
                final String path = normalizeZipPath(opfDir,
                        percentDecode(href));
                final ZipEntry entry = zip.getEntry(path);
                if (entry == null) continue;
                final String xhtml = readEntryText(zip, entry);
                final String[] chapter = xhtmlText(xhtml,
                        chapters.size() + 1);
                if (chapter[1].isEmpty()) continue;
                totalChars += chapter[1].length();
                chapters.add(chapter);
            }
            if (chapters.isEmpty()) {
                throw new IOException(
                        "No readable chapters found in EPUB file");
            }
            final String title = opf.title.isEmpty()
                    ? file.getName() : opf.title;
            return new EpubBook(title, opf.author, chapters);
        }
    }

    private static final class Opf {
        String title = "";
        String author = "";
        /** id -> [href, media-type] */
        final Map<String, String[]> manifest = new HashMap<>();
        final List<String> spine = new ArrayList<>();
    }

    private static String readContainer(final ZipFile zip)
            throws IOException {
        final ZipEntry entry = requireEntry(zip,
                "META-INF/container.xml");
        try (InputStream in = cappedEntryStream(zip, entry)) {
            final XmlPullParser parser = newParser(in);
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG
                        && "rootfile".equals(localName(parser))) {
                    final String fullPath = attr(parser, "full-path");
                    if (fullPath != null && !fullPath.isEmpty()) {
                        return fullPath;
                    }
                }
                event = parser.next();
            }
        } catch (final XmlPullParserException e) {
            throw new IOException("Invalid EPUB container.xml: "
                    + e.getMessage(), e);
        }
        throw new IOException("EPUB container.xml has no rootfile");
    }

    private static Opf readOpf(final ZipFile zip, final String opfPath)
            throws IOException {
        final ZipEntry entry = requireEntry(zip, opfPath);
        final Opf opf = new Opf();
        try (InputStream in = cappedEntryStream(zip, entry)) {
            final XmlPullParser parser = newParser(in);
            String capture = null;
            final StringBuilder text = new StringBuilder();
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT) {
                if (event == XmlPullParser.START_TAG) {
                    final String local = localName(parser);
                    if ("title".equals(local) && opf.title.isEmpty()) {
                        capture = "title";
                        text.setLength(0);
                    } else if ("creator".equals(local)
                            && opf.author.isEmpty()) {
                        capture = "creator";
                        text.setLength(0);
                    } else if ("item".equals(local)) {
                        final String id = attr(parser, "id");
                        final String href = attr(parser, "href");
                        final String mediaType =
                                attr(parser, "media-type");
                        if (id != null && href != null) {
                            opf.manifest.put(id, new String[]{href,
                                    mediaType == null ? "" : mediaType});
                        }
                    } else if ("itemref".equals(local)) {
                        final String idref = attr(parser, "idref");
                        final String linear = attr(parser, "linear");
                        if (idref != null && !"no".equals(linear)) {
                            opf.spine.add(idref);
                        }
                    }
                } else if (event == XmlPullParser.TEXT
                        && capture != null) {
                    final String value = parser.getText();
                    if (value != null) text.append(value);
                } else if (event == XmlPullParser.END_TAG
                        && capture != null
                        && capture.equals(localName(parser))) {
                    final String value = text.toString().trim();
                    if ("title".equals(capture)) {
                        opf.title = value;
                    } else {
                        opf.author = value;
                    }
                    capture = null;
                }
                event = parser.next();
            }
        } catch (final XmlPullParserException e) {
            throw new IOException("Invalid EPUB package document: "
                    + e.getMessage(), e);
        }
        if (opf.spine.isEmpty()) {
            throw new IOException("EPUB package document has no spine");
        }
        return opf;
    }

    private static boolean isChapterItem(final String href,
                                         final String mediaType) {
        final String type = mediaType.toLowerCase(Locale.ROOT);
        if (type.contains("xhtml") || type.contains("html")) return true;
        if (!type.isEmpty()) return false;
        final String lower = href.toLowerCase(Locale.ROOT);
        return lower.endsWith(".xhtml") || lower.endsWith(".html")
                || lower.endsWith(".htm");
    }

    /** Returns [title, text] for one XHTML chapter document. */
    private static String[] xhtmlText(final String xhtml,
                                      final int number) {
        final StringBuilder out = new StringBuilder();
        String heading = "";
        String docTitle = "";
        int skipDepth = 0;
        String capture = null;
        final StringBuilder captureText = new StringBuilder();
        try {
            final XmlPullParser parser = newParser();
            parser.setInput(new StringReader(
                    decodeHtmlEntities(xhtml)));
            int event = parser.getEventType();
            while (event != XmlPullParser.END_DOCUMENT
                    && out.length() < MAX_CHAPTER_CHARS) {
                if (event == XmlPullParser.START_TAG) {
                    final String local = localName(parser)
                            .toLowerCase(Locale.ROOT);
                    if ("script".equals(local) || "style".equals(local)
                            || "head".equals(local)) {
                        // <title> lives in <head>; it is captured
                        // below even while the rest is skipped.
                        skipDepth++;
                    } else if ("title".equals(local)
                            && docTitle.isEmpty()) {
                        capture = "title";
                        captureText.setLength(0);
                    } else if (skipDepth == 0
                            && ("h1".equals(local)
                            || "h2".equals(local))
                            && heading.isEmpty()) {
                        capture = "heading";
                        captureText.setLength(0);
                        appendLineBreak(out);
                    } else if (skipDepth == 0 && isBlockTag(local)) {
                        appendLineBreak(out);
                    }
                } else if (event == XmlPullParser.TEXT) {
                    final String text = parser.getText();
                    if (text != null) {
                        if (capture != null) {
                            captureText.append(text);
                        }
                        if (skipDepth == 0) {
                            appendNormalized(out, text);
                        }
                    }
                } else if (event == XmlPullParser.END_TAG) {
                    final String local = localName(parser)
                            .toLowerCase(Locale.ROOT);
                    if ("script".equals(local) || "style".equals(local)
                            || "head".equals(local)) {
                        if (skipDepth > 0) skipDepth--;
                    } else if (capture != null
                            && (("title".equals(capture)
                            && "title".equals(local))
                            || ("heading".equals(capture)
                            && ("h1".equals(local)
                            || "h2".equals(local))))) {
                        final String value =
                                collapseWhitespace(
                                        captureText.toString());
                        if ("title".equals(capture)) {
                            docTitle = value;
                        } else {
                            heading = value;
                        }
                        capture = null;
                        if (skipDepth == 0) appendLineBreak(out);
                    } else if (skipDepth == 0 && isBlockTag(local)) {
                        appendLineBreak(out);
                    }
                }
                event = parser.next();
            }
        } catch (final XmlPullParserException | IOException e) {
            // Malformed chapter XHTML: keep whatever text was read.
            // A chapter with no text at all is skipped by the caller.
        }
        final String title = !heading.isEmpty() ? heading
                : !docTitle.isEmpty() ? docTitle
                : "Chapter " + number;
        return new String[]{title, cleanLines(out.toString())};
    }

    private static boolean isBlockTag(final String local) {
        switch (local) {
            case "p":
            case "div":
            case "h1":
            case "h2":
            case "h3":
            case "h4":
            case "h5":
            case "h6":
            case "li":
            case "ul":
            case "ol":
            case "tr":
            case "table":
            case "blockquote":
            case "section":
            case "article":
            case "header":
            case "footer":
            case "br":
            case "hr":
            case "pre":
                return true;
            default:
                return false;
        }
    }

    // ------------------------------------------------------------- helpers

    private static ZipFile openZip(final File file) throws IOException {
        if (file == null || !file.isFile()) {
            throw new IOException("File not found: "
                    + (file == null ? "null" : file.getAbsolutePath()));
        }
        return new ZipFile(file);
    }

    private static ZipEntry requireEntry(final ZipFile zip,
                                         final String name)
            throws IOException {
        final ZipEntry entry = zip.getEntry(name);
        if (entry == null) {
            throw new IOException("Missing " + name + " in file");
        }
        return entry;
    }

    /** Entries named {@code prefix + digits + suffix}, numeric order. */
    private static List<ZipEntry> entriesMatching(final ZipFile zip,
                                                  final String prefix,
                                                  final String suffix) {
        final List<ZipEntry> matches = new ArrayList<>();
        final Enumeration<? extends ZipEntry> entries = zip.entries();
        int scanned = 0;
        while (entries.hasMoreElements()
                && scanned < MAX_ZIP_ENTRIES) {
            scanned++;
            final ZipEntry entry = entries.nextElement();
            final String name = entry.getName();
            if (name.startsWith(prefix) && name.endsWith(suffix)
                    && name.length() > prefix.length()
                    + suffix.length()) {
                final String middle = name.substring(prefix.length(),
                        name.length() - suffix.length());
                if (isAllDigits(middle)) matches.add(entry);
            }
        }
        matches.sort(Comparator.comparingInt(
                e -> trailingNumber(e.getName())));
        return matches;
    }

    private static boolean isAllDigits(final String value) {
        if (value.isEmpty()) return false;
        for (int i = 0; i < value.length(); i++) {
            if (!Character.isDigit(value.charAt(i))) return false;
        }
        return true;
    }

    private static int trailingNumber(final String name) {
        int end = name.length();
        while (end > 0 && !Character.isDigit(name.charAt(end - 1))) {
            end--;
        }
        int start = end;
        while (start > 0 && Character.isDigit(name.charAt(start - 1))) {
            start--;
        }
        if (start == end) return Integer.MAX_VALUE;
        try {
            return Integer.parseInt(name.substring(start, end));
        } catch (final NumberFormatException e) {
            return Integer.MAX_VALUE;
        }
    }

    /**
     * Stream over one entry that fails past {@link #MAX_ENTRY_BYTES}
     * decompressed bytes, whatever the header claims.
     */
    private static InputStream cappedEntryStream(final ZipFile zip,
                                                 final ZipEntry entry)
            throws IOException {
        final long declared = entry.getSize();
        if (declared > MAX_ENTRY_BYTES) {
            throw new IOException("Entry too large: " + entry.getName());
        }
        final InputStream raw = zip.getInputStream(entry);
        if (raw == null) {
            throw new IOException("Cannot read entry: "
                    + entry.getName());
        }
        return new FilterInputStream(raw) {
            private long total;

            @Override
            public int read() throws IOException {
                final int value = super.read();
                if (value != -1 && ++total > MAX_ENTRY_BYTES) {
                    throw new IOException("Entry too large: "
                            + entry.getName());
                }
                return value;
            }

            @Override
            public int read(final byte[] buffer, final int offset,
                            final int length) throws IOException {
                final int count = super.read(buffer, offset, length);
                if (count > 0) {
                    total += count;
                    if (total > MAX_ENTRY_BYTES) {
                        throw new IOException("Entry too large: "
                                + entry.getName());
                    }
                }
                return count;
            }
        };
    }

    private static String readEntryText(final ZipFile zip,
                                        final ZipEntry entry)
            throws IOException {
        try (InputStream in = cappedEntryStream(zip, entry)) {
            final ByteArrayOutputStream bytes =
                    new ByteArrayOutputStream();
            final byte[] buffer = new byte[32 * 1024];
            int count;
            while ((count = in.read(buffer)) != -1) {
                bytes.write(buffer, 0, count);
            }
            // EPUB content documents are UTF-8 (or UTF-16, which the
            // pull parser would sniff from a stream; UTF-8 covers
            // effectively every real book).
            return new String(bytes.toByteArray(),
                    StandardCharsets.UTF_8);
        }
    }

    /**
     * Namespace-aware pull parser with DTD processing off: no
     * external entities are ever fetched or expanded (XXE-safe).
     */
    private static XmlPullParser newParser()
            throws XmlPullParserException {
        final XmlPullParser parser;
        try {
            final XmlPullParserFactory factory =
                    XmlPullParserFactory.newInstance();
            factory.setNamespaceAware(true);
            parser = factory.newPullParser();
        } catch (final XmlPullParserException e) {
            parser = Xml.newPullParser();
        }
        try {
            parser.setFeature(
                    XmlPullParser.FEATURE_PROCESS_NAMESPACES, true);
        } catch (final XmlPullParserException ignored) {
            // Parser is already namespace-aware or localName()
            // strips prefixes itself; either way parsing is safe.
        }
        try {
            parser.setFeature(
                    XmlPullParser.FEATURE_PROCESS_DOCDECL, false);
        } catch (final XmlPullParserException ignored) {
            // Android's KXmlParser never resolves external entities,
            // so an unsupported feature flag is not a hole.
        }
        return parser;
    }

    private static XmlPullParser newParser(final InputStream in)
            throws XmlPullParserException {
        final XmlPullParser parser = newParser();
        parser.setInput(in, null);
        return parser;
    }

    /** Local tag name with any namespace prefix stripped. */
    private static String localName(final XmlPullParser parser) {
        final String name = parser.getName();
        if (name == null) return "";
        final int colon = name.indexOf(':');
        return colon >= 0 ? name.substring(colon + 1) : name;
    }

    /** Attribute by local name, ignoring its namespace prefix. */
    private static String attr(final XmlPullParser parser,
                               final String local) {
        for (int i = 0; i < parser.getAttributeCount(); i++) {
            final String name = parser.getAttributeName(i);
            if (name == null) continue;
            final int colon = name.indexOf(':');
            final String attrLocal = colon >= 0
                    ? name.substring(colon + 1) : name;
            if (local.equals(attrLocal)) {
                return parser.getAttributeValue(i);
            }
        }
        return null;
    }

    /** True for {@code w:local} (or an unprefixed local, leniently). */
    private static boolean isWordTag(final XmlPullParser parser,
                                     final String local,
                                     final String wanted) {
        if (!wanted.equals(local)) return false;
        final String prefix = parser.getPrefix();
        if (prefix == null || prefix.isEmpty()
                || "w".equals(prefix)) {
            return true;
        }
        final String namespace = parser.getNamespace();
        return namespace != null
                && namespace.contains("wordprocessingml");
    }

    /** Appends up to the cap; returns true when truncated. */
    private static boolean appendCapped(final StringBuilder out,
                                        final String text,
                                        final int cap) {
        if (text == null || text.isEmpty()) return false;
        if (out.length() + text.length() <= cap) {
            out.append(text);
            return false;
        }
        final int room = cap - out.length();
        if (room > 0) out.append(text, 0, room);
        return true;
    }

    private static String finish(final StringBuilder out,
                                 final boolean truncated) {
        String result = out.toString().trim();
        if (truncated) result += TRUNCATED_MARKER;
        return result;
    }

    private static void appendLineBreak(final StringBuilder out) {
        final int length = out.length();
        if (length == 0) return;
        if (out.charAt(length - 1) != '\n') out.append('\n');
    }

    /** Appends text with whitespace runs collapsed to one space. */
    private static void appendNormalized(final StringBuilder out,
                                         final String text) {
        for (int i = 0; i < text.length(); i++) {
            final char c = text.charAt(i);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n'
                    || c == (char) 0x00A0) {
                final int length = out.length();
                if (length > 0) {
                    final char last = out.charAt(length - 1);
                    if (last != ' ' && last != '\n') out.append(' ');
                }
            } else {
                out.append(c);
            }
            if (out.length() >= MAX_CHAPTER_CHARS) return;
        }
    }

    private static String collapseWhitespace(final String text) {
        final StringBuilder out = new StringBuilder();
        appendNormalized(out, text);
        return out.toString().trim();
    }

    /** Trims lines and collapses 3+ blank lines to one blank line. */
    private static String cleanLines(final String text) {
        final StringBuilder out = new StringBuilder();
        int blankRun = 0;
        for (final String rawLine : text.split("\n", -1)) {
            final String line = rawLine.trim();
            if (line.isEmpty()) {
                blankRun++;
                if (blankRun <= 1 && out.length() > 0) {
                    out.append('\n');
                }
            } else {
                blankRun = 0;
                if (out.length() > 0
                        && out.charAt(out.length() - 1) != '\n') {
                    out.append('\n');
                }
                out.append(line).append('\n');
            }
        }
        return out.toString().trim();
    }

    private static String parentDir(final String path) {
        final int slash = path.lastIndexOf('/');
        return slash >= 0 ? path.substring(0, slash) : "";
    }

    /**
     * Resolves {@code target} against a ZIP directory, handling
     * leading "/" (archive root), "./" and "../" segments. The
     * result can never escape the archive root.
     */
    private static String normalizeZipPath(final String baseDir,
                                           final String target) {
        final String combined;
        if (target.startsWith("/")) {
            combined = target.substring(1);
        } else if (baseDir == null || baseDir.isEmpty()) {
            combined = target;
        } else {
            combined = baseDir + "/" + target;
        }
        final List<String> parts = new ArrayList<>();
        for (final String part : combined.split("/")) {
            if (part.isEmpty() || ".".equals(part)) {
                continue;
            } else if ("..".equals(part)) {
                if (!parts.isEmpty()) {
                    parts.remove(parts.size() - 1);
                }
            } else {
                parts.add(part);
            }
        }
        return String.join("/", parts);
    }

    /** Decodes %XX escapes as UTF-8; "+" stays a literal plus. */
    private static String percentDecode(final String value) {
        if (!value.contains("%")) return value;
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        int i = 0;
        while (i < value.length()) {
            final char c = value.charAt(i);
            if (c == '%' && i + 2 < value.length()) {
                final int hi = Character.digit(value.charAt(i + 1), 16);
                final int lo = Character.digit(value.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    bytes.write(hi * 16 + lo);
                    i += 3;
                    continue;
                }
            }
            final byte[] encoded = String.valueOf(c)
                    .getBytes(StandardCharsets.UTF_8);
            bytes.write(encoded, 0, encoded.length);
            i++;
        }
        return new String(bytes.toByteArray(), StandardCharsets.UTF_8);
    }

    private static final Map<String, String> HTML_ENTITIES =
            buildHtmlEntities();

    private static Map<String, String> buildHtmlEntities() {
        final Map<String, String> map = new HashMap<>();
        map.put("nbsp", String.valueOf((char) 0x00A0));
        map.put("amp", "&amp;");
        map.put("lt", "&lt;");
        map.put("gt", "&gt;");
        map.put("quot", "&quot;");
        map.put("apos", "&apos;");
        map.put("mdash", String.valueOf((char) 0x2014));
        map.put("ndash", String.valueOf((char) 0x2013));
        map.put("hellip", String.valueOf((char) 0x2026));
        map.put("lsquo", String.valueOf((char) 0x2018));
        map.put("rsquo", String.valueOf((char) 0x2019));
        map.put("ldquo", String.valueOf((char) 0x201C));
        map.put("rdquo", String.valueOf((char) 0x201D));
        map.put("sbquo", String.valueOf((char) 0x201A));
        map.put("bdquo", String.valueOf((char) 0x201E));
        map.put("laquo", String.valueOf((char) 0x00AB));
        map.put("raquo", String.valueOf((char) 0x00BB));
        map.put("copy", String.valueOf((char) 0x00A9));
        map.put("reg", String.valueOf((char) 0x00AE));
        map.put("trade", String.valueOf((char) 0x2122));
        map.put("deg", String.valueOf((char) 0x00B0));
        map.put("middot", String.valueOf((char) 0x00B7));
        map.put("bull", String.valueOf((char) 0x2022));
        map.put("dagger", String.valueOf((char) 0x2020));
        map.put("Dagger", String.valueOf((char) 0x2021));
        map.put("permil", String.valueOf((char) 0x2030));
        map.put("prime", String.valueOf((char) 0x2032));
        map.put("Prime", String.valueOf((char) 0x2033));
        map.put("euro", String.valueOf((char) 0x20AC));
        map.put("pound", String.valueOf((char) 0x00A3));
        map.put("yen", String.valueOf((char) 0x00A5));
        map.put("cent", String.valueOf((char) 0x00A2));
        map.put("sect", String.valueOf((char) 0x00A7));
        map.put("para", String.valueOf((char) 0x00B6));
        map.put("eacute", String.valueOf((char) 0x00E9));
        map.put("egrave", String.valueOf((char) 0x00E8));
        map.put("agrave", String.valueOf((char) 0x00E0));
        map.put("ccedil", String.valueOf((char) 0x00E7));
        map.put("uuml", String.valueOf((char) 0x00FC));
        map.put("ouml", String.valueOf((char) 0x00F6));
        map.put("auml", String.valueOf((char) 0x00E4));
        map.put("szlig", String.valueOf((char) 0x00DF));
        map.put("ntilde", String.valueOf((char) 0x00F1));
        map.put("iacute", String.valueOf((char) 0x00ED));
        map.put("oacute", String.valueOf((char) 0x00F3));
        map.put("uacute", String.valueOf((char) 0x00FA));
        map.put("aacute", String.valueOf((char) 0x00E1));
        map.put("aring", String.valueOf((char) 0x00E5));
        map.put("oslash", String.valueOf((char) 0x00F8));
        map.put("ae", String.valueOf((char) 0x00E6));
        map.put("oe", String.valueOf((char) 0x0153));
        map.put("alpha", String.valueOf((char) 0x03B1));
        map.put("beta", String.valueOf((char) 0x03B2));
        map.put("pi", String.valueOf((char) 0x03C0));
        map.put("infin", String.valueOf((char) 0x221E));
        map.put("ne", String.valueOf((char) 0x2260));
        map.put("le", String.valueOf((char) 0x2264));
        map.put("ge", String.valueOf((char) 0x2265));
        map.put("times", String.valueOf((char) 0x00D7));
        map.put("divide", String.valueOf((char) 0x00F7));
        map.put("minus", String.valueOf((char) 0x2212));
        map.put("plusmn", String.valueOf((char) 0x00B1));
        map.put("frac12", String.valueOf((char) 0x00BD));
        map.put("frac14", String.valueOf((char) 0x00BC));
        map.put("frac34", String.valueOf((char) 0x00BE));
        map.put("iexcl", String.valueOf((char) 0x00A1));
        map.put("iquest", String.valueOf((char) 0x00BF));
        map.put("shy", "");
        map.put("zwnj", "");
        map.put("zwj", "");
        return map;
    }

    /**
     * Replaces named HTML entities (undefined in XML, and common in
     * EPUB XHTML) with their characters before pull parsing, so the
     * parser never chokes on {@code &nbsp;} and friends. The five
     * XML entities and numeric references pass through untouched;
     * unknown names become a space. Regex-free single scan.
     */
    private static String decodeHtmlEntities(final String xhtml) {
        if (!xhtml.contains("&")) return xhtml;
        final StringBuilder out =
                new StringBuilder(xhtml.length());
        int i = 0;
        while (i < xhtml.length()) {
            final char c = xhtml.charAt(i);
            if (c != '&') {
                out.append(c);
                i++;
                continue;
            }
            final int semi = xhtml.indexOf(';', i + 1);
            if (semi < 0 || semi - i > 12) {
                out.append(c);
                i++;
                continue;
            }
            final String name = xhtml.substring(i + 1, semi);
            if (name.startsWith("#")) {
                out.append(xhtml, i, semi + 1);
            } else if (HTML_ENTITIES.containsKey(name)) {
                out.append(HTML_ENTITIES.get(name));
            } else if (isEntityName(name)) {
                out.append(' ');
            } else {
                out.append(c);
                i++;
                continue;
            }
            i = semi + 1;
        }
        return out.toString();
    }

    private static boolean isEntityName(final String name) {
        if (name.isEmpty()) return false;
        for (int i = 0; i < name.length(); i++) {
            if (!Character.isLetterOrDigit(name.charAt(i))) {
                return false;
            }
        }
        return true;
    }
}
