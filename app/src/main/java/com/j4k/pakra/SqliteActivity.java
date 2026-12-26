package com.j4k.pakra;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra SQLite viewer: opens a database read-only (falling back to a
 * private copy in cache when the original cannot be opened), lists
 * tables and views with row counts, shows schema plus rows paged 100
 * at a time, runs custom SELECT / PRAGMA queries only, and exports a
 * whole table to CSV under Download/Pakra.
 */
public class SqliteActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private static final int PAGE_SIZE = 100;
    private static final int MAX_QUERY_ROWS = 500;
    private static final int MAX_CELL_CHARS = 60;

    private static final int SCREEN_TABLES = 0;
    private static final int SCREEN_TABLE = 1;
    private static final int SCREEN_QUERY = 2;

    private Ui ui;
    private File file;
    private File openedFile;
    private boolean openedCopy;
    private SQLiteDatabase db;
    private volatile boolean destroyed;

    private TextView statusText;
    private LinearLayout content;
    private LinearLayout pagerBar;
    private TextView pagerInfo;
    private TextView exportAction;

    private int screen = SCREEN_TABLES;
    private final List<TableInfo> tables = new ArrayList<>();
    private TableInfo currentTable;
    private int pageOffset;
    private long currentRowTotal = -1;
    private EditText queryInput;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    private static final class TableInfo {
        final String type;
        final String name;
        final String sql;
        long rowCount = -1;

        TableInfo(String type, String name, String sql) {
            this.type = type;
            this.name = name;
            this.sql = sql;
        }

        boolean isView() {
            return "view".equals(type);
        }
    }

    private static final class GridData {
        String[] columns = new String[0];
        final List<String[]> rows = new ArrayList<>();
        boolean truncated;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        openDatabase();
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- UI shell ---------------------------------------------------------------

    private ImageButton toolButton(int res, String desc, Runnable action) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(res);
        b.setColorFilter(ui.text);
        b.setBackground(ui.ripple());
        b.setContentDescription(desc);
        b.setPadding(ui.dp(9), ui.dp(9), ui.dp(9), ui.dp(9));
        b.setLayoutParams(new LinearLayout.LayoutParams(ui.dp(42), ui.dp(42)));
        b.setOnClickListener(v -> action.run());
        ui.pressable(b);
        return b;
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(ui.bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        top.addView(toolButton(R.drawable.ic_back, "Back",
                this::handleBack));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView title = ui.text(file == null ? "SQLite viewer"
                : file.getName(), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        statusText = ui.text("Opening database...", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_search, "Custom query",
                this::showQueryScreen));
        top.addView(toolButton(R.drawable.ic_refresh, "Reload tables",
                this::reloadTables));
        top.addView(toolButton(R.drawable.ic_tools, "Database tools",
                this::showToolsSheet));
        root.addView(top);
        root.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        scroll.setFillViewport(true);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, 0, 0, ui.dp(18));
        scroll.addView(content);
        root.addView(scroll);

        pagerBar = buildPagerBar();
        pagerBar.setVisibility(View.GONE);
        root.addView(ui.divider());
        root.addView(pagerBar);
        setContentView(root);
        ui.fadeInScreen(root);
    }

    private LinearLayout buildPagerBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(ui.surface);
        bar.setPadding(ui.dp(4), ui.dp(2), ui.dp(4), ui.dp(2));
        bar.addView(toolButton(R.drawable.ic_chevron_left, "Previous page",
                () -> stepPage(-PAGE_SIZE)));
        pagerInfo = ui.text("", 12, ui.muted, false);
        pagerInfo.setGravity(Gravity.CENTER);
        pagerInfo.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        bar.addView(pagerInfo);
        exportAction = ui.flatAction("Export CSV", ui.accent,
                this::exportCurrentTable);
        bar.addView(exportAction);
        bar.addView(toolButton(R.drawable.ic_chevron_right, "Next page",
                () -> stepPage(PAGE_SIZE)));
        return bar;
    }

    private void handleBack() {
        if (screen != SCREEN_TABLES) {
            showTablesScreen();
            return;
        }
        finish();
        overridePendingTransition(R.anim.screen_enter_back,
                R.anim.screen_exit_back);
    }

    @Override
    public void onBackPressed() {
        handleBack();
    }

    private void showToolsSheet() {
        Ui.Sheet sheet = ui.bottomSheet(this, "Database tools",
                file == null ? "" : file.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_list, "Tables and views",
                tables.size() + " objects", this::showTablesScreen);
        ui.sheetRow(sheet, R.drawable.ic_search, "Custom query",
                "SELECT and PRAGMA only, read-only",
                this::showQueryScreen);
        ui.sheetRow(sheet, R.drawable.ic_info, "Database information",
                "Size, page size, version, encoding",
                this::showDatabaseInfo);
        ui.sheetRow(sheet, R.drawable.ic_refresh, "Reload",
                "Re-read tables and row counts", this::reloadTables);
        ui.sheetRow(sheet, R.drawable.ic_share, "Share database file",
                "Send the original file to another app",
                this::shareFile);
        sheet.dialog.show();
    }

    // ---- opening ------------------------------------------------------------------

    private void openDatabase() {
        if (file == null || !file.isFile()) {
            statusText.setText("File not found");
            showMessage("File not found"
                    + (file == null ? "." : ":\n" + file.getAbsolutePath()));
            return;
        }
        showMessage("Opening database...");
        io.execute(() -> {
            String error = null;
            try {
                db = openReadOnly(file);
                openedFile = file;
                openedCopy = false;
                // Force a real read now: opening alone succeeds even
                // for files that are not databases at all.
                readTables();
            } catch (Exception first) {
                closeDbQuietly();
                try {
                    File copy = copyToCache(file);
                    db = openReadOnly(copy);
                    openedFile = copy;
                    openedCopy = true;
                    readTables();
                } catch (Exception second) {
                    closeDbQuietly();
                    error = second.getMessage() == null
                            ? String.valueOf(second)
                            : second.getMessage();
                }
            }
            final String openError = error;
            handler.post(() -> {
                if (destroyed) return;
                if (openError != null) {
                    statusText.setText("Cannot open this database");
                    showMessage("This file could not be opened as a "
                            + "SQLite database. It may be damaged, "
                            + "encrypted (for example SQLCipher), or not "
                            + "a database at all.\n\nDetails: "
                            + openError);
                    return;
                }
                updateStatus();
                showTablesScreen();
            });
        });
    }

    private SQLiteDatabase openReadOnly(File target) {
        return SQLiteDatabase.openDatabase(target.getAbsolutePath(), null,
                SQLiteDatabase.OPEN_READONLY);
    }

    private File copyToCache(File source) throws Exception {
        File dir = new File(getCacheDir(), "sqlite-viewer");
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("Cannot create cache folder");
        }
        File copy = new File(dir, source.getName());
        copyFile(source, copy);
        // Keep WAL sidecars with the copy so recent rows are visible.
        copySidecar(source, copy, "-wal");
        copySidecar(source, copy, "-shm");
        copySidecar(source, copy, "-journal");
        return copy;
    }

    private void copySidecar(File source, File copy, String suffix)
            throws Exception {
        File side = new File(source.getAbsolutePath() + suffix);
        if (side.isFile()) {
            copyFile(side, new File(copy.getAbsolutePath() + suffix));
        }
    }

    private void copyFile(File source, File dest) throws Exception {
        try (InputStream in = new FileInputStream(source);
             OutputStream out = new FileOutputStream(dest)) {
            byte[] buffer = new byte[65536];
            int read;
            while ((read = in.read(buffer)) > 0) {
                out.write(buffer, 0, read);
            }
        }
    }

    private void closeDbQuietly() {
        if (db != null) {
            try {
                db.close();
            } catch (Exception ignored) {
            }
            db = null;
        }
    }

    private void reloadTables() {
        if (db == null) {
            toast("Database is not open");
            return;
        }
        io.execute(() -> {
            String error = null;
            try {
                readTables();
            } catch (Exception e) {
                error = e.getMessage();
            }
            final String reloadError = error;
            handler.post(() -> {
                if (destroyed) return;
                if (reloadError != null) {
                    toast("Reload failed: " + reloadError);
                    return;
                }
                updateStatus();
                if (screen == SCREEN_TABLES) {
                    showTablesScreen();
                } else {
                    toast("Tables reloaded");
                }
            });
        });
    }

    private void updateStatus() {
        int tableCount = 0;
        int viewCount = 0;
        for (TableInfo info : tables) {
            if (info.isView()) viewCount++;
            else tableCount++;
        }
        statusText.setText(tableCount + " tables  -  " + viewCount
                + " views  -  " + FileOps.formatSize(file.length())
                + (openedCopy ? "  -  opened from a cache copy" : ""));
    }

    // ---- reading --------------------------------------------------------------------

    /** Runs on the io thread. Fills {@link #tables} with row counts. */
    private void readTables() {
        List<TableInfo> found = new ArrayList<>();
        Cursor cursor = db.rawQuery(
                "SELECT type, name, sql FROM sqlite_master "
                        + "WHERE type IN ('table', 'view') "
                        + "AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' "
                        + "ORDER BY type, name", null);
        try {
            while (cursor.moveToNext()) {
                found.add(new TableInfo(cursor.getString(0),
                        cursor.getString(1), cursor.getString(2)));
            }
        } finally {
            cursor.close();
        }
        for (TableInfo info : found) {
            info.rowCount = countRows(info.name);
        }
        tables.clear();
        tables.addAll(found);
    }

    private long countRows(String table) {
        Cursor cursor = null;
        try {
            cursor = db.rawQuery("SELECT COUNT(*) FROM "
                    + quoteIdentifier(table), null);
            if (cursor.moveToFirst()) return cursor.getLong(0);
        } catch (Exception ignored) {
            // A view over a missing table, for example.
        } finally {
            if (cursor != null) cursor.close();
        }
        return -1;
    }

    private static String quoteIdentifier(String name) {
        return "\"" + name.replace("\"", "\"\"") + "\"";
    }

    private GridData readGrid(String sql, int maxRows) {
        GridData grid = new GridData();
        Cursor cursor = db.rawQuery(sql, null);
        try {
            grid.columns = cursor.getColumnNames();
            while (cursor.moveToNext()) {
                if (grid.rows.size() >= maxRows) {
                    grid.truncated = true;
                    break;
                }
                String[] row = new String[grid.columns.length];
                for (int i = 0; i < grid.columns.length; i++) {
                    row[i] = cellText(cursor, i);
                }
                grid.rows.add(row);
            }
        } finally {
            cursor.close();
        }
        return grid;
    }

    private String cellText(Cursor cursor, int column) {
        int type = cursor.getType(column);
        switch (type) {
            case Cursor.FIELD_TYPE_NULL:
                return null;
            case Cursor.FIELD_TYPE_BLOB:
                byte[] blob = cursor.getBlob(column);
                return "<blob " + (blob == null ? 0 : blob.length)
                        + " bytes>";
            case Cursor.FIELD_TYPE_FLOAT:
                return String.valueOf(cursor.getDouble(column));
            case Cursor.FIELD_TYPE_INTEGER:
                return String.valueOf(cursor.getLong(column));
            default:
                return cursor.getString(column);
        }
    }

    // ---- tables screen ----------------------------------------------------------------

    private void showMessage(String message) {
        content.removeAllViews();
        TextView text = ui.text(message, 14, ui.muted, false);
        text.setGravity(Gravity.CENTER);
        text.setPadding(ui.dp(24), ui.dp(48), ui.dp(24), ui.dp(24));
        content.addView(text);
        ui.fadeSlideIn(text, 0);
    }

    private void showTablesScreen() {
        screen = SCREEN_TABLES;
        currentTable = null;
        pagerBar.setVisibility(View.GONE);
        content.removeAllViews();

        if (openedCopy) {
            content.addView(ui.flatRow(R.drawable.ic_info,
                    "Opened from a cache copy",
                    "The original could not be opened read-only, so "
                            + "Pakra copied it first. Nothing was changed.",
                    null, ui.accent, null));
            content.addView(ui.divider());
        }

        content.addView(ui.sectionHeader("DATABASE"));
        content.addView(ui.flatRow(R.drawable.ic_search, "Custom query",
                "Run a SELECT or PRAGMA statement", null, ui.accent,
                this::showQueryScreen));
        content.addView(ui.flatRow(R.drawable.ic_info,
                "Database information",
                "Size, page size, version, encoding", null, ui.accent,
                this::showDatabaseInfo));
        content.addView(ui.divider());

        content.addView(ui.sectionHeader("TABLES AND VIEWS"));
        if (tables.isEmpty()) {
            TextView empty = ui.text(
                    "This database has no tables or views.",
                    14, ui.muted, false);
            empty.setPadding(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(14));
            content.addView(empty);
            return;
        }
        int position = 0;
        for (TableInfo info : tables) {
            final TableInfo table = info;
            String subtitle = (table.isView() ? "View" : "Table")
                    + "  -  " + (table.rowCount < 0
                    ? "row count unavailable"
                    : table.rowCount + (table.rowCount == 1
                    ? " row" : " rows"));
            LinearLayout row = ui.flatRow(
                    table.isView() ? R.drawable.ic_eye
                            : R.drawable.ic_list,
                    table.name, subtitle,
                    table.rowCount < 0 ? "" : String.valueOf(table.rowCount),
                    ui.accent, () -> openTable(table));
            content.addView(row);
            ui.listItemIn(row, position++);
        }
    }

    // ---- table detail -------------------------------------------------------------------

    private void openTable(TableInfo table) {
        currentTable = table;
        pageOffset = 0;
        currentRowTotal = table.rowCount;
        screen = SCREEN_TABLE;
        loadTablePage();
    }

    private void stepPage(int delta) {
        if (screen != SCREEN_TABLE || currentTable == null) return;
        int next = pageOffset + delta;
        if (next < 0) {
            toast("Already on the first page");
            return;
        }
        if (currentRowTotal >= 0 && next >= currentRowTotal) {
            toast("Already on the last page");
            return;
        }
        pageOffset = next;
        loadTablePage();
    }

    private void loadTablePage() {
        final TableInfo table = currentTable;
        if (table == null || db == null) return;
        final int offset = pageOffset;
        showMessage("Loading " + table.name + "...");
        pagerBar.setVisibility(View.VISIBLE);
        exportAction.setVisibility(table.isView()
                ? View.GONE : View.VISIBLE);
        pagerInfo.setText("Loading...");
        io.execute(() -> {
            GridData schema = null;
            GridData rows = null;
            String error = null;
            try {
                schema = readGrid("PRAGMA table_info('"
                        + table.name.replace("'", "''") + "')", 500);
                rows = readGrid("SELECT * FROM "
                        + quoteIdentifier(table.name)
                        + " LIMIT " + PAGE_SIZE + " OFFSET " + offset,
                        PAGE_SIZE);
            } catch (Exception e) {
                error = e.getMessage() == null
                        ? String.valueOf(e) : e.getMessage();
            }
            final GridData finalSchema = schema;
            final GridData finalRows = rows;
            final String finalError = error;
            handler.post(() -> {
                if (destroyed || screen != SCREEN_TABLE
                        || currentTable != table) {
                    return;
                }
                if (finalError != null) {
                    showMessage("Could not read " + table.name
                            + ".\n\nDetails: " + finalError);
                    pagerInfo.setText("");
                    return;
                }
                renderTableDetail(table, finalSchema, finalRows, offset);
            });
        });
    }

    private void renderTableDetail(TableInfo table, GridData schema,
                                   GridData rows, int offset) {
        content.removeAllViews();
        content.addView(ui.sectionHeader(
                (table.isView() ? "VIEW  -  " : "TABLE  -  ")
                        + table.name.toUpperCase(Locale.ROOT)));
        content.addView(ui.flatRow(R.drawable.ic_download,
                "Export table to CSV",
                "Whole table, saved under Download/Pakra",
                null, ui.accent, this::exportCurrentTable));
        if (table.sql != null && !table.sql.trim().isEmpty()) {
            content.addView(ui.flatRow(R.drawable.ic_info,
                    "CREATE statement", "Tap to read the full SQL",
                    null, ui.accent, () -> showSqlSheet(table)));
        }
        content.addView(ui.divider());

        content.addView(ui.sectionHeader("SCHEMA"));
        if (schema == null || schema.rows.isEmpty()) {
            TextView none = ui.text("No column information available.",
                    13, ui.muted, false);
            none.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(8));
            content.addView(none);
        } else {
            int nameCol = columnIndex(schema, "name");
            int typeCol = columnIndex(schema, "type");
            int notNullCol = columnIndex(schema, "notnull");
            int pkCol = columnIndex(schema, "pk");
            int defaultCol = columnIndex(schema, "dflt_value");
            int position = 0;
            for (String[] column : schema.rows) {
                String name = valueAt(column, nameCol);
                String type = valueAt(column, typeCol);
                StringBuilder detail = new StringBuilder();
                detail.append(type == null || type.isEmpty()
                        ? "no type" : type);
                if ("1".equals(valueAt(column, pkCol))) {
                    detail.append("  -  primary key");
                }
                if ("1".equals(valueAt(column, notNullCol))) {
                    detail.append("  -  NOT NULL");
                }
                String fallback = valueAt(column, defaultCol);
                if (fallback != null) {
                    detail.append("  -  default ").append(fallback);
                }
                LinearLayout row = ui.flatRow(R.drawable.ic_grid,
                        name == null ? "(unnamed)" : name,
                        detail.toString(), null, ui.accent, null);
                content.addView(row);
                ui.listItemIn(row, position++);
            }
        }
        content.addView(ui.divider());

        content.addView(ui.sectionHeader("ROWS"));
        if (rows == null || rows.rows.isEmpty()) {
            TextView empty = ui.text(offset == 0
                    ? "This " + table.type + " has no rows."
                    : "No more rows on this page.",
                    13, ui.muted, false);
            empty.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(8));
            content.addView(empty);
        } else {
            content.addView(buildGridView(rows));
        }

        long total = currentRowTotal;
        int from = rows == null || rows.rows.isEmpty() ? 0 : offset + 1;
        int to = rows == null ? offset : offset + rows.rows.size();
        pagerInfo.setText("Rows " + from + "-" + to
                + (total >= 0 ? " of " + total : ""));
        ui.fadeSlideIn(content, 0);
    }

    private int columnIndex(GridData grid, String name) {
        for (int i = 0; i < grid.columns.length; i++) {
            if (name.equalsIgnoreCase(grid.columns[i])) return i;
        }
        return -1;
    }

    private String valueAt(String[] row, int index) {
        if (index < 0 || index >= row.length) return null;
        return row[index];
    }

    private void showSqlSheet(TableInfo table) {
        Ui.Sheet sheet = ui.bottomSheet(this, table.name,
                "CREATE statement");
        TextView sql = ui.text(table.sql, 12, ui.text, false);
        sql.setTypeface(Typeface.MONOSPACE);
        sql.setTextIsSelectable(true);
        sql.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(8));
        sheet.content.addView(sql);
        ui.sheetRow(sheet, R.drawable.ic_copy, "Copy SQL", null, () -> {
            android.content.ClipboardManager clipboard =
                    (android.content.ClipboardManager)
                            getSystemService(CLIPBOARD_SERVICE);
            if (clipboard != null) {
                clipboard.setPrimaryClip(android.content.ClipData
                        .newPlainText("SQL", table.sql));
                toast("SQL copied");
            }
        });
        sheet.dialog.show();
    }

    /** Flat grid: header row plus one row per record, sideways scroll. */
    private View buildGridView(GridData grid) {
        HorizontalScrollView hScroll = new HorizontalScrollView(this);
        hScroll.setHorizontalScrollBarEnabled(true);
        LinearLayout table = new LinearLayout(this);
        table.setOrientation(LinearLayout.VERTICAL);
        table.setPadding(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(8));

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setBackgroundColor(ui.accentSoft);
        for (String column : grid.columns) {
            header.addView(gridCell(column, true, false));
        }
        table.addView(header);
        table.addView(ui.divider());

        int position = 0;
        for (String[] row : grid.rows) {
            LinearLayout line = new LinearLayout(this);
            line.setOrientation(LinearLayout.HORIZONTAL);
            if (position % 2 == 1) {
                line.setBackgroundColor(ui.surface);
            }
            for (int i = 0; i < grid.columns.length; i++) {
                String value = i < row.length ? row[i] : null;
                line.addView(gridCell(value, false, value == null));
            }
            table.addView(line);
            ui.listItemIn(line, position++);
        }
        if (grid.truncated) {
            TextView note = ui.text("Showing the first "
                    + grid.rows.size() + " rows only.",
                    12, ui.muted, false);
            note.setPadding(ui.dp(10), ui.dp(10), ui.dp(10), ui.dp(4));
            table.addView(note);
        }
        hScroll.addView(table);
        return hScroll;
    }

    private TextView gridCell(String value, boolean header, boolean isNull) {
        TextView cell = ui.text(isNull ? "NULL"
                        : truncate(value == null ? "" : value),
                12, header ? ui.accent : isNull ? ui.muted : ui.text,
                header);
        cell.setTypeface(Typeface.MONOSPACE);
        cell.setSingleLine(true);
        cell.setEllipsize(TextUtils.TruncateAt.END);
        cell.setPadding(ui.dp(10), ui.dp(7), ui.dp(10), ui.dp(7));
        cell.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(150), ViewGroup.LayoutParams.WRAP_CONTENT));
        return cell;
    }

    private String truncate(String value) {
        String flat = value.replace('\n', ' ').replace('\r', ' ');
        if (flat.length() <= MAX_CELL_CHARS) return flat;
        return flat.substring(0, MAX_CELL_CHARS) + "...";
    }

    // ---- custom query ---------------------------------------------------------------------

    private void showQueryScreen() {
        if (db == null) {
            toast("Database is not open yet");
            return;
        }
        screen = SCREEN_QUERY;
        pagerBar.setVisibility(View.GONE);
        content.removeAllViews();

        content.addView(ui.sectionHeader("CUSTOM QUERY"));
        TextView note = ui.text("Read-only. Only SELECT and PRAGMA "
                        + "statements run; anything that could change "
                        + "the database is refused.",
                13, ui.muted, false);
        note.setPadding(ui.dp(18), ui.dp(2), ui.dp(18), ui.dp(8));
        content.addView(note);

        queryInput = new EditText(this);
        queryInput.setHint("SELECT * FROM table_name LIMIT 20");
        queryInput.setTextSize(14);
        queryInput.setTextColor(ui.text);
        queryInput.setHintTextColor(ui.muted);
        queryInput.setBackgroundColor(ui.surface);
        queryInput.setTypeface(Typeface.MONOSPACE);
        queryInput.setMinLines(3);
        queryInput.setGravity(Gravity.TOP | Gravity.START);
        queryInput.setPadding(ui.dp(14), ui.dp(12), ui.dp(14), ui.dp(12));
        LinearLayout.LayoutParams inputParams =
                new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT,
                        ViewGroup.LayoutParams.WRAP_CONTENT);
        inputParams.setMargins(ui.dp(12), ui.dp(4), ui.dp(12), ui.dp(4));
        content.addView(queryInput, inputParams);

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        actions.setPadding(ui.dp(8), 0, ui.dp(8), 0);
        actions.addView(ui.flatAction("Clear", ui.muted,
                () -> queryInput.setText("")));
        actions.addView(ui.flatAction("Run query", ui.accent,
                this::runCustomQuery));
        content.addView(actions);
        content.addView(ui.divider());

        content.addView(ui.sectionHeader("EXAMPLES"));
        String[] examples = {
                "SELECT type, name FROM sqlite_master ORDER BY name",
                "PRAGMA integrity_check",
                "PRAGMA foreign_key_check",
                "PRAGMA user_version"
        };
        for (String example : examples) {
            final String sql = example;
            content.addView(ui.flatRow(R.drawable.ic_search, sql, null,
                    null, ui.accent, () -> {
                        queryInput.setText(sql);
                        queryInput.setSelection(sql.length());
                        runCustomQuery();
                    }));
        }
        if (!tables.isEmpty()) {
            final String first = "SELECT * FROM "
                    + quoteIdentifier(tables.get(0).name) + " LIMIT 20";
            content.addView(ui.flatRow(R.drawable.ic_list, first, null,
                    null, ui.accent, () -> {
                        queryInput.setText(first);
                        queryInput.setSelection(first.length());
                        runCustomQuery();
                    }));
        }

        LinearLayout resultsHolder = new LinearLayout(this);
        resultsHolder.setOrientation(LinearLayout.VERTICAL);
        resultsHolder.setTag("queryResults");
        content.addView(resultsHolder);
        ui.fadeSlideIn(content, 0);
    }

    private LinearLayout queryResultsHolder() {
        for (int i = 0; i < content.getChildCount(); i++) {
            View child = content.getChildAt(i);
            if ("queryResults".equals(child.getTag())
                    && child instanceof LinearLayout) {
                return (LinearLayout) child;
            }
        }
        return null;
    }

    /** Returns an error message, or null when the query may run. */
    private String validateQuery(String raw) {
        String sql = raw == null ? "" : raw.trim();
        if (sql.isEmpty()) return "Type a query first.";
        String body = sql.endsWith(";")
                ? sql.substring(0, sql.length() - 1).trim() : sql;
        if (body.contains(";")) {
            return "Only one statement at a time, please.";
        }
        String upper = body.toUpperCase(Locale.ROOT);
        boolean select = upper.startsWith("SELECT ")
                || upper.startsWith("SELECT\n")
                || upper.equals("SELECT");
        boolean pragma = upper.startsWith("PRAGMA ")
                || upper.startsWith("PRAGMA\n");
        if (!select && !pragma) {
            return "Only SELECT and PRAGMA queries are allowed. "
                    + "This database is opened read-only, so INSERT, "
                    + "UPDATE, DELETE, DROP and similar statements "
                    + "are refused.";
        }
        if (pragma && body.contains("=")) {
            return "That PRAGMA would change a database setting, "
                    + "so it is refused in read-only mode.";
        }
        return null;
    }

    private void runCustomQuery() {
        if (db == null || queryInput == null) return;
        String sql = queryInput.getText().toString().trim();
        String problem = validateQuery(sql);
        LinearLayout holder = queryResultsHolder();
        if (holder == null) return;
        holder.removeAllViews();
        if (problem != null) {
            holder.addView(ui.sectionHeader("NOT RUN"));
            TextView message = ui.text(problem, 13, ui.danger, false);
            message.setPadding(ui.dp(18), ui.dp(4), ui.dp(18), ui.dp(8));
            holder.addView(message);
            ui.fadeSlideIn(holder, 0);
            return;
        }
        holder.addView(ui.sectionHeader("RESULTS"));
        TextView running = ui.text("Running...", 13, ui.muted, false);
        running.setPadding(ui.dp(18), ui.dp(4), ui.dp(18), ui.dp(8));
        holder.addView(running);
        final String statement = sql.endsWith(";")
                ? sql.substring(0, sql.length() - 1) : sql;
        io.execute(() -> {
            GridData grid = null;
            String error = null;
            try {
                grid = readGrid(statement, MAX_QUERY_ROWS);
            } catch (Exception e) {
                error = e.getMessage() == null
                        ? String.valueOf(e) : e.getMessage();
            }
            final GridData finalGrid = grid;
            final String finalError = error;
            handler.post(() -> {
                if (destroyed || screen != SCREEN_QUERY) return;
                LinearLayout target = queryResultsHolder();
                if (target == null) return;
                target.removeAllViews();
                target.addView(ui.sectionHeader("RESULTS"));
                if (finalError != null) {
                    TextView message = ui.text("Query failed.\n\n"
                            + finalError, 13, ui.danger, false);
                    message.setPadding(ui.dp(18), ui.dp(4),
                            ui.dp(18), ui.dp(8));
                    target.addView(message);
                } else if (finalGrid == null
                        || finalGrid.rows.isEmpty()) {
                    TextView message = ui.text(
                            "Query ran and returned no rows.",
                            13, ui.muted, false);
                    message.setPadding(ui.dp(18), ui.dp(4),
                            ui.dp(18), ui.dp(8));
                    target.addView(message);
                } else {
                    TextView count = ui.text(finalGrid.rows.size()
                            + (finalGrid.rows.size() == 1
                            ? " row" : " rows")
                            + (finalGrid.truncated
                            ? " (first " + MAX_QUERY_ROWS + " shown)"
                            : ""),
                            12, ui.muted, false);
                    count.setPadding(ui.dp(18), ui.dp(2),
                            ui.dp(18), ui.dp(4));
                    target.addView(count);
                    target.addView(buildGridView(finalGrid));
                }
                ui.fadeSlideIn(target, 0);
            });
        });
    }

    // ---- database info / export / share ------------------------------------------------------

    private void showDatabaseInfo() {
        if (db == null) {
            toast("Database is not open yet");
            return;
        }
        io.execute(() -> {
            List<String[]> facts = new ArrayList<>();
            facts.add(new String[]{"File", file.getAbsolutePath()});
            facts.add(new String[]{"Size",
                    FileOps.formatSize(file.length())});
            facts.add(new String[]{"Opened",
                    openedCopy ? "Cache copy (original unchanged)"
                            : "Original file, read-only"});
            facts.add(new String[]{"Tables and views",
                    String.valueOf(tables.size())});
            addPragmaFact(facts, "Page size", "PRAGMA page_size");
            addPragmaFact(facts, "Page count", "PRAGMA page_count");
            addPragmaFact(facts, "User version", "PRAGMA user_version");
            addPragmaFact(facts, "Encoding", "PRAGMA encoding");
            addPragmaFact(facts, "Journal mode", "PRAGMA journal_mode");
            handler.post(() -> {
                if (destroyed) return;
                Ui.Sheet sheet = ui.bottomSheet(this,
                        "Database information", file.getName());
                for (String[] fact : facts) {
                    ui.sheetRow(sheet, R.drawable.ic_info, fact[0],
                            fact[1], null);
                }
                sheet.dialog.show();
            });
        });
    }

    private void addPragmaFact(List<String[]> facts, String label,
                               String pragma) {
        Cursor cursor = null;
        try {
            cursor = db.rawQuery(pragma, null);
            if (cursor.moveToFirst() && cursor.getColumnCount() > 0) {
                String value = cellText(cursor, 0);
                facts.add(new String[]{label,
                        value == null ? "unknown" : value});
            }
        } catch (Exception ignored) {
            facts.add(new String[]{label, "unavailable"});
        } finally {
            if (cursor != null) cursor.close();
        }
    }

    private void exportCurrentTable() {
        final TableInfo table = currentTable;
        if (table == null || db == null) {
            toast("Open a table first");
            return;
        }
        toast("Exporting " + table.name + "...");
        io.execute(() -> {
            String result;
            try {
                File out = exportCsv(table);
                result = "Saved to " + out.getAbsolutePath();
            } catch (Exception e) {
                result = "Export failed: " + e.getMessage();
            }
            final String message = result;
            handler.post(() -> {
                if (!destroyed) toast(message);
            });
        });
    }

    private File exportCsv(TableInfo table) throws Exception {
        File dir = new File(Environment.getExternalStoragePublicDirectory(
                Environment.DIRECTORY_DOWNLOADS), "Pakra");
        if (!dir.exists() && !dir.mkdirs()) {
            dir = null;
        }
        if (dir != null && !dir.canWrite()) dir = null;
        if (dir == null) {
            // Scoped storage can refuse the public Download folder;
            // fall back to Pakra's own external folder and say so in
            // the toast through the returned path.
            File base = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            if (base == null) base = getFilesDir();
            dir = new File(base, "Pakra");
            if (!dir.exists() && !dir.mkdirs()) {
                throw new IllegalStateException(
                        "Cannot create the export folder");
            }
        }
        String safeName = table.name.replaceAll("[^A-Za-z0-9._-]", "_");
        File out = new File(dir, safeName + ".csv");
        Cursor cursor = db.rawQuery("SELECT * FROM "
                + quoteIdentifier(table.name), null);
        try (BufferedWriter writer = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(out),
                        StandardCharsets.UTF_8))) {
            String[] columns = cursor.getColumnNames();
            writeCsvRow(writer, columns, false);
            while (cursor.moveToNext()) {
                String[] row = new String[columns.length];
                for (int i = 0; i < columns.length; i++) {
                    row[i] = cellText(cursor, i);
                }
                writeCsvRow(writer, row, true);
            }
        } finally {
            cursor.close();
        }
        return out;
    }

    private void writeCsvRow(BufferedWriter writer, String[] values,
                             boolean nullsAsEmpty) throws Exception {
        for (int i = 0; i < values.length; i++) {
            if (i > 0) writer.write(',');
            String value = values[i];
            if (value == null) {
                if (!nullsAsEmpty) writer.write("");
                continue;
            }
            boolean quote = value.contains(",") || value.contains("\"")
                    || value.contains("\n") || value.contains("\r");
            if (quote) {
                writer.write('"');
                writer.write(value.replace("\"", "\"\""));
                writer.write('"');
            } else {
                writer.write(value);
            }
        }
        writer.write("\r\n");
    }

    private void shareFile() {
        if (file == null || !file.isFile()) {
            toast("File not found");
            return;
        }
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType(PakraProvider.mimeFor(file.getName()));
            intent.putExtra(Intent.EXTRA_STREAM,
                    PakraProvider.uriFor(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent,
                    "Share " + file.getName()));
        } catch (Exception e) {
            toast("No app can share this file");
        }
    }

    @Override
    protected void onDestroy() {
        destroyed = true;
        io.shutdownNow();
        closeDbQuietly();
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }
}
