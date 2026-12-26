package com.j4k.pakra;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.StatFs;
import android.provider.Settings;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridView;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra V0.1 - file manager + archiver + APK tools (zip level).
 * Programmatic compact UI, red/cream identity, dark/light same layout.
 * All file IO runs on a background executor.
 */
public class MainActivity extends Activity {

    private static final int REQ_INJECT = 41;
    private static final int REQ_PERM = 42;

    // view modes
    private static final int VIEW_DETAILED = 0;
    private static final int VIEW_COMPACT = 1;
    private static final int VIEW_GRID = 2;
    // sort modes
    private static final int SORT_NAME = 0;
    private static final int SORT_SIZE = 1;
    private static final int SORT_DATE = 2;
    private static final int SORT_TYPE = 3;

    private static final String[] CHIPS =
            {"All", "APK", "Archive", "Audio", "Document", "Image", "Video", "Code"};

    private final ExecutorService io = Executors.newFixedThreadPool(3);
    private final Handler ui = new Handler(Looper.getMainLooper());

    private SharedPreferences prefs;
    private boolean dark;
    private int cBg, cSurface, cText, cMuted, cAccent, cCream, cDivider;

    private File currentDir;
    private final List<Item> items = new ArrayList<>();
    private final Set<String> selected = new LinkedHashSet<>();
    private final List<File> clipboard = new ArrayList<>();
    private boolean clipboardCut;

    private int viewMode = VIEW_DETAILED;
    private int sortMode = SORT_NAME;
    private boolean sortDesc;
    private boolean showHidden;
    private String chip = "All";
    private boolean searchMode;
    private String searchQuery = "";
    private File archiveFile; // non-null while browsing zip/apk entries

    private String pendingInjectEntry; // entry to replace, or null = add new
    private File pendingInjectArchive;

    private TextView titleText;
    private TextView pathText;
    private TextView emptyText;
    private ListView listView;
    private GridView gridView;
    private ItemAdapter adapter;
    private FrameLayout drawerScrim;
    private LinearLayout drawerPanel;
    private LinearLayout bottomBar;
    private LinearLayout chipRow;
    private ImageButton fab;

    private static final class Item {
        final File file;
        final ZipTools.EntryInfo entry;
        final String name;
        final boolean dir;
        final long size;
        final long modified;

        Item(File file) {
            this.file = file;
            this.entry = null;
            this.name = file.getName().isEmpty() ? file.getPath() : file.getName();
            this.dir = file.isDirectory();
            this.size = dir ? 0 : file.length();
            this.modified = file.lastModified();
        }

        Item(ZipTools.EntryInfo entry) {
            this.file = null;
            this.entry = entry;
            String n = entry.name;
            this.name = n.endsWith("/") ? n.substring(0, n.length() - 1) : n;
            this.dir = entry.directory;
            this.size = entry.size;
            this.modified = 0;
        }
    }

    // ---- lifecycle ---------------------------------------------------------

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("pakra", MODE_PRIVATE);
        viewMode = prefs.getInt("viewMode", VIEW_DETAILED);
        sortMode = prefs.getInt("sortMode", SORT_NAME);
        sortDesc = prefs.getBoolean("sortDesc", false);
        showHidden = prefs.getBoolean("showHidden", false);
        currentDir = Environment.getExternalStorageDirectory();
        if (currentDir == null || !currentDir.exists()) {
            currentDir = new File("/storage/emulated/0");
        }
        setupColors();
        buildUi();
        checkPermission(true);
        loadCurrent();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (hasStorageAccess() && items.isEmpty() && archiveFile == null) {
            loadCurrent();
        }
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    private void setupColors() {
        String theme = prefs.getString("theme", "system");
        if ("dark".equals(theme)) {
            dark = true;
        } else if ("light".equals(theme)) {
            dark = false;
        } else {
            dark = (getResources().getConfiguration().uiMode
                    & Configuration.UI_MODE_NIGHT_MASK)
                    == Configuration.UI_MODE_NIGHT_YES;
        }
        if (dark) {
            cBg = 0xFF161114;
            cSurface = 0xFF241A1E;
            cText = 0xFFF6EDE4;
            cMuted = 0xFFB8A6A0;
            cAccent = 0xFFE5484D;
            cCream = 0xFFFFF3D6;
            cDivider = 0xFF38262B;
        } else {
            cBg = 0xFFFFF9EE;
            cSurface = 0xFFFFFFFF;
            cText = 0xFF2B1A17;
            cMuted = 0xFF8A736A;
            cAccent = 0xFFB31217;
            cCream = 0xFFFFF3D6;
            cDivider = 0xFFF0DFCE;
        }
        getWindow().setStatusBarColor(cSurface);
        getWindow().setNavigationBarColor(cSurface);
        if (Build.VERSION.SDK_INT >= 23) {
            int flags = getWindow().getDecorView().getSystemUiVisibility();
            if (!dark) {
                flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            } else {
                flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
            }
            getWindow().getDecorView().setSystemUiVisibility(flags);
        }
    }

    // ---- permission ---------------------------------------------------------

    private boolean hasStorageAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            return Environment.isExternalStorageManager();
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void checkPermission(boolean prompt) {
        if (hasStorageAccess() || !prompt) return;
        new AlertDialog.Builder(this)
                .setTitle("All-files access")
                .setMessage("Pakra needs all-files access to browse, copy, "
                        + "archive and edit files. Grant it in system Settings. "
                        + "Pakra sends no file or personal data anywhere.")
                .setPositiveButton("Open Settings", (d, w) -> requestStorageAccess())
                .setNegativeButton("Later", null)
                .show();
    }

    private void requestStorageAccess() {
        try {
            if (Build.VERSION.SDK_INT >= 30) {
                Intent intent = new Intent(
                        Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName()));
                startActivity(intent);
            } else {
                requestPermissions(new String[]{
                        Manifest.permission.READ_EXTERNAL_STORAGE,
                        Manifest.permission.WRITE_EXTERNAL_STORAGE}, REQ_PERM);
            }
        } catch (Exception e) {
            toast("Open Settings > Apps > Pakra > All-files access");
        }
    }

    // ---- UI construction -----------------------------------------------------

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int color, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private TextView text(String value, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(sp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private ImageButton iconButton(int res, String desc) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(res);
        b.setColorFilter(cText);
        b.setBackgroundColor(Color.TRANSPARENT);
        b.setContentDescription(desc);
        b.setPadding(dp(9), dp(9), dp(9), dp(9));
        b.setLayoutParams(new LinearLayout.LayoutParams(dp(42), dp(42)));
        return b;
    }

    private void buildUi() {
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(cBg);

        LinearLayout main = new LinearLayout(this);
        main.setOrientation(LinearLayout.VERTICAL);
        root.addView(main, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        // Top bar
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(cSurface);
        top.setPadding(dp(4), dp(4), dp(4), dp(4));
        ImageButton menu = iconButton(R.drawable.ic_menu, "Menu");
        menu.setOnClickListener(v -> openDrawer());
        top.addView(menu);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = text("Pakra", 18, cText, true);
        titleText.setSingleLine(true);
        pathText = text("", 11, cMuted, false);
        pathText.setSingleLine(true);
        titles.addView(titleText);
        titles.addView(pathText);
        titles.setOnClickListener(v -> showPathDialog());
        top.addView(titles);

        ImageButton search = iconButton(R.drawable.ic_search, "Search");
        search.setOnClickListener(v -> showSearchDialog());
        top.addView(search);
        ImageButton sort = iconButton(R.drawable.ic_sort, "View and sort");
        sort.setOnClickListener(v -> showViewSortDialog());
        top.addView(sort);
        ImageButton more = iconButton(R.drawable.ic_dots, "More");
        more.setOnClickListener(v -> showMainMenu());
        top.addView(more);
        main.addView(top);

        // Type chips
        HorizontalScrollView chipScroll = new HorizontalScrollView(this);
        chipScroll.setHorizontalScrollBarEnabled(false);
        chipScroll.setBackgroundColor(cSurface);
        chipRow = new LinearLayout(this);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        chipRow.setPadding(dp(8), dp(2), dp(8), dp(8));
        chipScroll.addView(chipRow);
        main.addView(chipScroll);
        buildChips();

        // Lists
        FrameLayout listHolder = new FrameLayout(this);
        listHolder.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        adapter = new ItemAdapter();
        listView = new ListView(this);
        listView.setDivider(new android.graphics.drawable.ColorDrawable(cDivider));
        listView.setDividerHeight(1);
        listView.setAdapter(adapter);
        gridView = new GridView(this);
        gridView.setNumColumns(4);
        gridView.setAdapter(adapter);
        gridView.setVisibility(View.GONE);
        emptyText = text("", 14, cMuted, false);
        emptyText.setGravity(Gravity.CENTER);
        emptyText.setVisibility(View.GONE);
        listHolder.addView(listView);
        listHolder.addView(gridView);
        listHolder.addView(emptyText, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        main.addView(listHolder);

        AdapterView.OnItemClickListener click = (parent, view, pos, id) ->
                onItemClick(items.get(pos));
        AdapterView.OnItemLongClickListener longClick = (parent, view, pos, id) -> {
            Item item = items.get(pos);
            if (item.file != null) {
                toggleSelect(item);
                return true;
            }
            showEntryMenu(item);
            return true;
        };
        listView.setOnItemClickListener(click);
        gridView.setOnItemClickListener(click);
        listView.setOnItemLongClickListener(longClick);
        gridView.setOnItemLongClickListener(longClick);

        // Bottom selection / clipboard bar
        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setGravity(Gravity.CENTER_VERTICAL);
        bottomBar.setBackgroundColor(cSurface);
        bottomBar.setPadding(dp(8), dp(4), dp(8), dp(4));
        bottomBar.setVisibility(View.GONE);
        main.addView(bottomBar);

        // FAB
        fab = new ImageButton(this);
        fab.setImageResource(R.drawable.ic_plus);
        fab.setColorFilter(Color.WHITE);
        fab.setBackground(rounded(cAccent, 16));
        fab.setContentDescription("Create");
        fab.setPadding(dp(14), dp(14), dp(14), dp(14));
        FrameLayout.LayoutParams fabParams = new FrameLayout.LayoutParams(dp(54), dp(54));
        fabParams.gravity = Gravity.BOTTOM | Gravity.END;
        fabParams.setMargins(0, 0, dp(16), dp(16));
        fab.setLayoutParams(fabParams);
        fab.setOnClickListener(v -> showCreateMenu());
        root.addView(fab);

        // Drawer
        drawerScrim = new FrameLayout(this);
        drawerScrim.setBackgroundColor(0x88000000);
        drawerScrim.setVisibility(View.GONE);
        drawerScrim.setOnClickListener(v -> closeDrawer());
        root.addView(drawerScrim, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        drawerPanel = new LinearLayout(this);
        drawerPanel.setOrientation(LinearLayout.VERTICAL);
        drawerPanel.setBackgroundColor(cBg);
        FrameLayout.LayoutParams drawerParams = new FrameLayout.LayoutParams(
                dp(300), ViewGroup.LayoutParams.MATCH_PARENT);
        drawerParams.gravity = Gravity.START;
        drawerPanel.setLayoutParams(drawerParams);
        drawerPanel.setVisibility(View.GONE);
        root.addView(drawerPanel);

        setContentView(root);
        applyViewMode();
    }

    private void buildChips() {
        chipRow.removeAllViews();
        for (String name : CHIPS) {
            TextView chipView = text(name, 12,
                    name.equals(chip) ? Color.WHITE : cText, name.equals(chip));
            chipView.setPadding(dp(12), dp(6), dp(12), dp(6));
            chipView.setBackground(rounded(
                    name.equals(chip) ? cAccent : cDivider, 14));
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT);
            p.setMargins(dp(3), 0, dp(3), 0);
            chipView.setLayoutParams(p);
            chipView.setOnClickListener(v -> {
                chip = name;
                buildChips();
                loadCurrent();
            });
            chipRow.addView(chipView);
        }
    }

    private void applyViewMode() {
        boolean grid = viewMode == VIEW_GRID;
        gridView.setVisibility(grid ? View.VISIBLE : View.GONE);
        listView.setVisibility(grid ? View.GONE : View.VISIBLE);
        adapter.notifyDataSetChanged();
    }

    // ---- adapter -----------------------------------------------------------

    private final class ItemAdapter extends BaseAdapter {
        @Override
        public int getCount() {
            return items.size();
        }

        @Override
        public Object getItem(int position) {
            return items.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            Item item = items.get(position);
            boolean grid = viewMode == VIEW_GRID;
            boolean compact = viewMode == VIEW_COMPACT;
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(grid
                    ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
            row.setGravity(grid ? Gravity.CENTER : Gravity.CENTER_VERTICAL);
            int padV = grid ? dp(10) : dp(compact ? 5 : 8);
            row.setPadding(dp(12), padV, dp(12), padV);
            boolean isSelected = item.file != null
                    && selected.contains(item.file.getAbsolutePath());
            row.setBackgroundColor(isSelected
                    ? (dark ? 0xFF4A1E22 : 0xFFFFE3D6) : Color.TRANSPARENT);

            row.addView(iconView(item, grid ? 52 : (compact ? 36 : 44)));

            LinearLayout texts = new LinearLayout(MainActivity.this);
            texts.setOrientation(LinearLayout.VERTICAL);
            if (grid) {
                texts.setGravity(Gravity.CENTER_HORIZONTAL);
            } else {
                texts.setPadding(dp(12), 0, 0, 0);
                texts.setLayoutParams(new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            }
            TextView name = text(shortName(item.name), grid ? 11 : 14, cText, false);
            name.setSingleLine(true);
            if (grid) name.setGravity(Gravity.CENTER);
            texts.addView(name);
            if (!grid && !compact) {
                texts.addView(text(subtitle(item), 11, cMuted, false));
            }
            row.addView(texts);

            if (isSelected && !grid) {
                ImageView check = new ImageView(MainActivity.this);
                check.setImageResource(R.drawable.ic_check);
                check.setColorFilter(cAccent);
                check.setLayoutParams(new LinearLayout.LayoutParams(dp(22), dp(22)));
                row.addView(check);
            }
            return row;
        }
    }

    private String shortName(String name) {
        int slash = name.lastIndexOf('/');
        return slash >= 0 ? name.substring(slash + 1) : name;
    }

    private String subtitle(Item item) {
        if (item.entry != null) {
            return item.dir ? "Folder in archive"
                    : formatSize(item.size) + "  -  compressed "
                    + formatSize(item.entry.compressedSize);
        }
        if (item.dir) {
            return "Folder  -  " + formatDate(item.modified);
        }
        LanguageIcons.Badge badge = LanguageIcons.forFile(item.name);
        String type = badge != null ? badge.language : category(item.name);
        return formatSize(item.size) + "  -  " + type
                + "  -  " + formatDate(item.modified);
    }

    private View iconView(Item item, int sizeDp) {
        FrameLayout holder = new FrameLayout(this);
        holder.setLayoutParams(new LinearLayout.LayoutParams(dp(sizeDp), dp(sizeDp)));
        holder.setBackground(rounded(cCream, 12));

        String displayName = shortName(item.name);
        LanguageIcons.Badge badge = item.dir ? null
                : LanguageIcons.forFile(displayName);
        int iconRes = 0;
        int tint = cAccent;
        String badgeLabel = null;
        int badgeColor = cAccent;

        if (item.dir) {
            iconRes = R.drawable.ic_folder;
            tint = 0xFFF2A93B;
        } else if (badge != null && badge.drawable != 0) {
            iconRes = badge.drawable;
            tint = 0; // real logo colors, no tint
        } else if (badge != null) {
            badgeLabel = badge.label;
            badgeColor = badge.color;
        } else {
            String cat = category(displayName);
            switch (cat) {
                case "APK":
                    iconRes = R.drawable.ic_apk;
                    tint = 0xFF3DDC84;
                    break;
                case "Archive":
                    iconRes = R.drawable.ic_archive;
                    tint = 0xFFF2A93B;
                    break;
                case "Image":
                    iconRes = R.drawable.ic_image;
                    tint = 0xFF4A90D9;
                    break;
                case "Video":
                    iconRes = R.drawable.ic_video;
                    tint = 0xFF9B59B6;
                    break;
                case "Audio":
                    iconRes = R.drawable.ic_audio;
                    tint = 0xFFE5484D;
                    break;
                case "PDF":
                    iconRes = R.drawable.ic_pdf;
                    tint = 0xFFD32F2F;
                    break;
                case "Document":
                    iconRes = R.drawable.ic_file;
                    tint = 0xFF4A90D9;
                    break;
                default:
                    String ext = LanguageIcons.extension(displayName);
                    if (!ext.isEmpty() && ext.length() <= 4) {
                        badgeLabel = ext.toUpperCase(Locale.ROOT);
                        badgeColor = 0xFF8A736A;
                    } else {
                        iconRes = R.drawable.ic_file;
                        tint = cMuted;
                    }
                    break;
            }
        }

        if (badgeLabel != null) {
            TextView label = text(badgeLabel, sizeDp > 44 ? 13 : 10,
                    Color.WHITE, true);
            label.setGravity(Gravity.CENTER);
            label.setBackground(rounded(badgeColor, 10));
            FrameLayout.LayoutParams p = new FrameLayout.LayoutParams(
                    dp(sizeDp - 10), dp(sizeDp - 16));
            p.gravity = Gravity.CENTER;
            holder.addView(label, p);
        } else {
            ImageView icon = new ImageView(this);
            icon.setImageResource(iconRes);
            if (tint != 0) icon.setColorFilter(tint);
            int inner = dp(sizeDp - 14);
            FrameLayout.LayoutParams p = new FrameLayout.LayoutParams(inner, inner);
            p.gravity = Gravity.CENTER;
            holder.addView(icon, p);
        }
        return holder;
    }

    // ---- categories ---------------------------------------------------------

    private String category(String fileName) {
        String ext = LanguageIcons.extension(fileName);
        switch (ext) {
            case "apk":
            case "aab":
            case "apks":
            case "xapk":
            case "apkm":
                return "APK";
            case "zip":
            case "7z":
            case "rar":
            case "tar":
            case "gz":
            case "bz2":
            case "xz":
            case "zst":
            case "tgz":
            case "jar":
            case "war":
                return "Archive";
            case "mp3":
            case "wav":
            case "flac":
            case "ogg":
            case "m4a":
            case "aac":
            case "opus":
            case "wma":
            case "mid":
            case "midi":
                return "Audio";
            case "jpg":
            case "jpeg":
            case "png":
            case "gif":
            case "webp":
            case "bmp":
            case "heic":
            case "heif":
            case "avif":
            case "ico":
            case "tiff":
            case "raw":
                return "Image";
            case "mp4":
            case "mkv":
            case "avi":
            case "mov":
            case "webm":
            case "3gp":
            case "flv":
            case "wmv":
            case "m4v":
            case "ts":
                // .ts is TypeScript when it is code; video chips use the
                // language mapping first in matchesChip.
                return LanguageIcons.isCode(fileName) ? "Code" : "Video";
            case "pdf":
                return "PDF";
            case "doc":
            case "docx":
            case "xls":
            case "xlsx":
            case "ppt":
            case "pptx":
            case "odt":
            case "ods":
            case "odp":
            case "rtf":
            case "epub":
            case "mobi":
                return "Document";
            default:
                return LanguageIcons.isCode(fileName) ? "Code" : "File";
        }
    }

    private boolean matchesChip(String fileName, boolean dir) {
        if ("All".equals(chip)) return true;
        if (dir) return !searchMode; // folders stay visible while browsing
        String cat = category(fileName);
        if ("Document".equals(chip)) {
            return "Document".equals(cat) || "PDF".equals(cat)
                    || "txt".equals(LanguageIcons.extension(fileName))
                    || "md".equals(LanguageIcons.extension(fileName));
        }
        return chip.equals(cat);
    }

    // ---- loading -------------------------------------------------------------

    private void loadCurrent() {
        if (archiveFile != null) {
            loadArchive();
        } else if (searchMode) {
            loadSearch();
        } else {
            loadDir(currentDir);
        }
        updateBottomBar();
    }

    private void setItems(List<Item> newItems, String title, String path) {
        items.clear();
        items.addAll(newItems);
        titleText.setText(title);
        pathText.setText(path);
        emptyText.setText(items.isEmpty()
                ? (hasStorageAccess() ? "Empty" : "Grant all-files access to browse")
                : "");
        emptyText.setVisibility(items.isEmpty() ? View.VISIBLE : View.GONE);
        adapter.notifyDataSetChanged();
    }

    private Comparator<Item> itemComparator() {
        Comparator<Item> byName = Comparator.comparing(
                (Item i) -> i.name.toLowerCase(Locale.ROOT));
        Comparator<Item> cmp;
        switch (sortMode) {
            case SORT_SIZE:
                cmp = Comparator.comparingLong((Item i) -> i.size)
                        .thenComparing(byName);
                break;
            case SORT_DATE:
                cmp = Comparator.comparingLong((Item i) -> i.modified)
                        .thenComparing(byName);
                break;
            case SORT_TYPE:
                cmp = Comparator.comparing(
                                (Item i) -> LanguageIcons.extension(i.name))
                        .thenComparing(byName);
                break;
            default:
                cmp = byName;
                break;
        }
        if (sortDesc) cmp = cmp.reversed();
        // Folders first, always.
        return Comparator.comparing((Item i) -> !i.dir).thenComparing(cmp);
    }

    private void loadDir(File dir) {
        currentDir = dir;
        io.execute(() -> {
            List<Item> result = new ArrayList<>();
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (!showHidden && f.getName().startsWith(".")) continue;
                    if (!matchesChip(f.getName(), f.isDirectory())) continue;
                    result.add(new Item(f));
                }
            }
            Collections.sort(result, itemComparator());
            ui.post(() -> setItems(result,
                    dir.getName().isEmpty() ? "Pakra" : dir.getName(),
                    dir.getAbsolutePath()));
        });
    }

    private void loadSearch() {
        File root = currentDir;
        String query = searchQuery.toLowerCase(Locale.ROOT);
        io.execute(() -> {
            List<Item> result = new ArrayList<>();
            searchRecursive(root, query, result, 0);
            Collections.sort(result, itemComparator());
            ui.post(() -> setItems(result,
                    "Search: " + searchQuery,
                    result.size() + " results in " + root.getAbsolutePath()));
        });
    }

    private void searchRecursive(File dir, String query, List<Item> out, int depth) {
        if (depth > 12 || out.size() >= 2000) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (out.size() >= 2000) return;
            if (!showHidden && f.getName().startsWith(".")) continue;
            if (f.getName().toLowerCase(Locale.ROOT).contains(query)
                    && matchesChip(f.getName(), f.isDirectory())) {
                out.add(new Item(f));
            }
            if (f.isDirectory()) searchRecursive(f, query, out, depth + 1);
        }
    }

    private void loadArchive() {
        File archive = archiveFile;
        io.execute(() -> {
            try {
                List<Item> result = new ArrayList<>();
                for (ZipTools.EntryInfo e : ZipTools.listEntries(archive)) {
                    if (!matchesChip(shortName(e.name), e.directory)) continue;
                    result.add(new Item(e));
                }
                Collections.sort(result, itemComparator());
                ui.post(() -> setItems(result, archive.getName(),
                        archive.getAbsolutePath() + "  -  " + result.size() + " entries"));
            } catch (IOException e) {
                ui.post(() -> {
                    toast("Cannot open archive: " + e.getMessage());
                    archiveFile = null;
                    loadCurrent();
                });
            }
        });
    }

    // ---- drawer ---------------------------------------------------------------

    private void openDrawer() {
        buildDrawer();
        drawerScrim.setVisibility(View.VISIBLE);
        drawerPanel.setVisibility(View.VISIBLE);
    }

    private void closeDrawer() {
        drawerScrim.setVisibility(View.GONE);
        drawerPanel.setVisibility(View.GONE);
    }

    private View drawerRow(int iconRes, String label, String sub, Runnable action) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(10), dp(16), dp(10));
        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        icon.setColorFilter(cAccent);
        icon.setLayoutParams(new LinearLayout.LayoutParams(dp(24), dp(24)));
        row.addView(icon);
        LinearLayout texts = new LinearLayout(this);
        texts.setOrientation(LinearLayout.VERTICAL);
        texts.setPadding(dp(14), 0, 0, 0);
        texts.addView(text(label, 14, cText, false));
        if (sub != null && !sub.isEmpty()) {
            texts.addView(text(sub, 11, cMuted, false));
        }
        row.addView(texts);
        row.setOnClickListener(v -> {
            closeDrawer();
            action.run();
        });
        return row;
    }

    private View drawerHeader(String label) {
        TextView t = text(label, 11, cMuted, true);
        t.setPadding(dp(16), dp(14), dp(16), dp(4));
        return t;
    }

    private String storageInfo(File dir) {
        try {
            StatFs stat = new StatFs(dir.getAbsolutePath());
            long free = stat.getAvailableBytes();
            long total = stat.getTotalBytes();
            return formatSize(free) + " free of " + formatSize(total);
        } catch (Exception e) {
            return "";
        }
    }

    private void goTo(File dir) {
        archiveFile = null;
        searchMode = false;
        selected.clear();
        if (dir.exists() && dir.isDirectory()) {
            loadDir(dir);
        } else {
            toast("Not accessible: " + dir.getAbsolutePath());
            loadDir(currentDir);
        }
        updateBottomBar();
    }

    private void buildDrawer() {
        drawerPanel.removeAllViews();
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);

        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setBackgroundColor(cAccent);
        brand.setPadding(dp(16), dp(18), dp(16), dp(18));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setLayoutParams(new LinearLayout.LayoutParams(dp(44), dp(44)));
        brand.addView(logo);
        LinearLayout brandTexts = new LinearLayout(this);
        brandTexts.setOrientation(LinearLayout.VERTICAL);
        brandTexts.setPadding(dp(12), 0, 0, 0);
        brandTexts.addView(text("Pakra", 20, Color.WHITE, true));
        brandTexts.addView(text("Files, archives, APK tools", 11,
                0xFFFFE3D6, false));
        brand.addView(brandTexts);
        content.addView(brand);

        File internal = Environment.getExternalStorageDirectory();
        content.addView(drawerHeader("STORAGE"));
        content.addView(drawerRow(R.drawable.ic_phone, "Root", "/",
                () -> goTo(new File("/"))));
        content.addView(drawerRow(R.drawable.ic_storage, "Internal Storage",
                storageInfo(internal), () -> goTo(internal)));
        content.addView(drawerRow(R.drawable.ic_terminal, "Termux",
                "/data/data/com.termux/files/home",
                () -> goTo(new File("/data/data/com.termux/files/home"))));
        content.addView(drawerRow(R.drawable.ic_plus, "Add storage...",
                "Android/data, obb, external, FTP, SFTP, SMB, WebDAV",
                this::showAddStorage));

        Set<String> servers = prefs.getStringSet("servers", Collections.emptySet());
        for (String server : servers) {
            content.addView(drawerRow(R.drawable.ic_server, server,
                    "Saved server - client arrives in a later phase",
                    () -> toast(server + ": network client is a later phase")));
        }

        content.addView(drawerHeader("PLACES"));
        String[][] places = {
                {"DCIM", "DCIM"},
                {"Downloads", "Download"},
                {"Movies", "Movies"},
                {"Music", "Music"},
                {"Pictures", "Pictures"},
                {"Screenshots", "Pictures/Screenshots"},
        };
        for (String[] place : places) {
            File dir = new File(internal, place[1]);
            content.addView(drawerRow(R.drawable.ic_folder, place[0],
                    dir.getAbsolutePath(), () -> goTo(dir)));
        }

        content.addView(drawerHeader("PAKRA"));
        content.addView(drawerRow(R.drawable.ic_server, "FTP server",
                "Later phase", () -> toast("FTP server is a later phase")));
        content.addView(drawerRow(R.drawable.ic_settings, "Settings", "",
                this::showSettings));
        content.addView(drawerRow(R.drawable.ic_info, "About", "Pakra V0.1.0",
                this::showAbout));

        scroll.addView(content);
        drawerPanel.addView(scroll);
    }

    private void showAddStorage() {
        String[] options = {"Android/data", "Android/obb", "External storage",
                "FTP server", "SFTP server", "SMB server", "WebDAV server"};
        new AlertDialog.Builder(this)
                .setTitle("Add storage")
                .setItems(options, (d, which) -> {
                    File internal = Environment.getExternalStorageDirectory();
                    switch (which) {
                        case 0:
                            goTo(new File(internal, "Android/data"));
                            break;
                        case 1:
                            goTo(new File(internal, "Android/obb"));
                            break;
                        case 2:
                            showExternalStorage();
                            break;
                        default:
                            promptAddServer(options[which]);
                            break;
                    }
                })
                .show();
    }

    private void showExternalStorage() {
        File storage = new File("/storage");
        File[] volumes = storage.listFiles();
        List<File> dirs = new ArrayList<>();
        if (volumes != null) {
            for (File v : volumes) {
                if (v.isDirectory() && !"self".equals(v.getName())) dirs.add(v);
            }
        }
        if (dirs.isEmpty()) {
            toast("No external storage found");
            return;
        }
        String[] names = new String[dirs.size()];
        for (int i = 0; i < dirs.size(); i++) {
            names[i] = dirs.get(i).getName() + "  -  " + storageInfo(dirs.get(i));
        }
        new AlertDialog.Builder(this)
                .setTitle("External storage")
                .setItems(names, (d, which) -> goTo(dirs.get(which)))
                .show();
    }

    private void promptAddServer(String kind) {
        EditText input = new EditText(this);
        input.setHint(kind + " - name or host, e.g. ftp.example.com");
        input.setSingleLine(true);
        new AlertDialog.Builder(this)
                .setTitle("Add " + kind)
                .setMessage("Saved as a structured storage entry. "
                        + "The network client arrives in a later phase.")
                .setView(input)
                .setPositiveButton("Save", (d, w) -> {
                    String value = input.getText().toString().trim();
                    if (value.isEmpty()) return;
                    Set<String> servers = new HashSet<>(
                            prefs.getStringSet("servers", Collections.emptySet()));
                    servers.add(kind.replace(" server", "") + ": " + value);
                    prefs.edit().putStringSet("servers", servers).apply();
                    toast("Saved " + kind + " entry");
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ---- menus ------------------------------------------------------------------

    private void showMainMenu() {
        List<String> options = new ArrayList<>(Arrays.asList(
                "Multi-select", "Create", "View / Sort", "Search",
                showHidden ? "Hide hidden files" : "Show hidden files",
                "Refresh", "Settings", "About", "Exit"));
        if (!clipboard.isEmpty()) {
            options.add(1, "Paste (" + clipboard.size() + ")");
        }
        new AlertDialog.Builder(this)
                .setTitle("Pakra")
                .setItems(options.toArray(new String[0]), (d, which) -> {
                    String choice = options.get(which);
                    switch (choice) {
                        case "Multi-select":
                            toast("Long-press files to select");
                            break;
                        case "Create":
                            showCreateMenu();
                            break;
                        case "View / Sort":
                            showViewSortDialog();
                            break;
                        case "Search":
                            showSearchDialog();
                            break;
                        case "Show hidden files":
                        case "Hide hidden files":
                            showHidden = !showHidden;
                            prefs.edit().putBoolean("showHidden", showHidden).apply();
                            loadCurrent();
                            break;
                        case "Refresh":
                            loadCurrent();
                            break;
                        case "Settings":
                            showSettings();
                            break;
                        case "About":
                            showAbout();
                            break;
                        case "Exit":
                            finish();
                            break;
                        default:
                            if (choice.startsWith("Paste")) pasteClipboard();
                            break;
                    }
                })
                .show();
    }

    private void showViewSortDialog() {
        String[] views = {"Detailed", "Compact", "Grid"};
        new AlertDialog.Builder(this)
                .setTitle("View")
                .setSingleChoiceItems(views, viewMode, (d, which) -> {
                    viewMode = which;
                    prefs.edit().putInt("viewMode", viewMode).apply();
                    applyViewMode();
                    d.dismiss();
                    showSortDialog();
                })
                .setNegativeButton("Sort only", (d, w) -> showSortDialog())
                .show();
    }

    private void showSortDialog() {
        String[] sorts = {"Name", "Size", "Date", "Type",
                sortDesc ? "Descending: on" : "Descending: off",
                showHidden ? "Hidden files: shown" : "Hidden files: hidden"};
        new AlertDialog.Builder(this)
                .setTitle("Sort")
                .setItems(sorts, (d, which) -> {
                    if (which < 4) {
                        sortMode = which;
                        prefs.edit().putInt("sortMode", sortMode).apply();
                    } else if (which == 4) {
                        sortDesc = !sortDesc;
                        prefs.edit().putBoolean("sortDesc", sortDesc).apply();
                    } else {
                        showHidden = !showHidden;
                        prefs.edit().putBoolean("showHidden", showHidden).apply();
                    }
                    loadCurrent();
                })
                .show();
    }

    private void showSearchDialog() {
        EditText input = new EditText(this);
        input.setHint("Search in " + currentDir.getName());
        input.setSingleLine(true);
        input.setText(searchQuery);
        new AlertDialog.Builder(this)
                .setTitle("Search")
                .setView(input)
                .setPositiveButton("Search", (d, w) -> {
                    searchQuery = input.getText().toString().trim();
                    if (searchQuery.isEmpty()) return;
                    archiveFile = null;
                    searchMode = true;
                    selected.clear();
                    loadCurrent();
                })
                .setNeutralButton("Clear", (d, w) -> {
                    searchMode = false;
                    searchQuery = "";
                    loadCurrent();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showPathDialog() {
        if (archiveFile != null) return;
        EditText input = new EditText(this);
        input.setText(currentDir.getAbsolutePath());
        input.setSingleLine(true);
        new AlertDialog.Builder(this)
                .setTitle("Go to path")
                .setView(input)
                .setPositiveButton("Go", (d, w) -> {
                    File dir = new File(input.getText().toString().trim());
                    if (dir.isDirectory()) {
                        goTo(dir);
                    } else if (dir.isFile()) {
                        goTo(dir.getParentFile());
                    } else {
                        toast("Path not found");
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showCreateMenu() {
        if (archiveFile != null) {
            startInject(null);
            return;
        }
        String[] options = {"New folder", "New file",
                selected.isEmpty() ? "Zip this folder" : "Zip selected"};
        new AlertDialog.Builder(this)
                .setTitle("Create")
                .setItems(options, (d, which) -> {
                    if (which == 0) promptCreate(true);
                    else if (which == 1) promptCreate(false);
                    else zipSelectionOrFolder();
                })
                .show();
    }

    private void promptCreate(boolean folder) {
        EditText input = new EditText(this);
        input.setHint(folder ? "Folder name" : "File name, e.g. main.py");
        input.setSingleLine(true);
        new AlertDialog.Builder(this)
                .setTitle(folder ? "New folder" : "New file")
                .setView(input)
                .setPositiveButton("Create", (d, w) -> {
                    String name = input.getText().toString().trim();
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File target = new File(currentDir, name);
                    io.execute(() -> {
                        try {
                            boolean ok = folder ? target.mkdirs()
                                    : target.createNewFile();
                            ui.post(() -> {
                                toast(ok ? "Created " + name : "Already exists");
                                loadCurrent();
                            });
                        } catch (IOException e) {
                            ui.post(() -> toast("Failed: " + e.getMessage()));
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showSettings() {
        String theme = prefs.getString("theme", "system");
        String[] options = {
                "Theme: " + theme,
                "View: " + new String[]{"Detailed", "Compact", "Grid"}[viewMode],
                "Sort: " + new String[]{"Name", "Size", "Date", "Type"}[sortMode]
                        + (sortDesc ? " (desc)" : ""),
                "Hidden files: " + (showHidden ? "shown" : "hidden"),
                "All-files access: " + (hasStorageAccess() ? "granted" : "not granted"),
                "General / Interface / File list / Compression / ROOT / Plugins",
        };
        new AlertDialog.Builder(this)
                .setTitle("Settings")
                .setItems(options, (d, which) -> {
                    switch (which) {
                        case 0:
                            showThemeDialog();
                            break;
                        case 1:
                            showViewSortDialog();
                            break;
                        case 2:
                            showSortDialog();
                            break;
                        case 3:
                            showHidden = !showHidden;
                            prefs.edit().putBoolean("showHidden", showHidden).apply();
                            loadCurrent();
                            break;
                        case 4:
                            requestStorageAccess();
                            break;
                        default:
                            toast("Full settings sections arrive in later phases");
                            break;
                    }
                })
                .show();
    }

    private void showThemeDialog() {
        String[] themes = {"System", "Light", "Dark"};
        String current = prefs.getString("theme", "system");
        int checked = "light".equals(current) ? 1 : "dark".equals(current) ? 2 : 0;
        new AlertDialog.Builder(this)
                .setTitle("Theme")
                .setSingleChoiceItems(themes, checked, (d, which) -> {
                    prefs.edit().putString("theme",
                            themes[which].toLowerCase(Locale.ROOT)).apply();
                    d.dismiss();
                    recreate();
                })
                .show();
    }

    private void showAbout() {
        new AlertDialog.Builder(this)
                .setTitle("Pakra V0.1.0")
                .setMessage("File manager, archiver and APK tools.\n\n"
                        + "V0.1: browsing with language icons, Detailed/Compact/Grid, "
                        + "search with type chips, multi-select, copy/move/delete, "
                        + "ZIP create and extract, APK info, APK browse and "
                        + "zip-level inject/replace/remove.\n\n"
                        + "Later phases add the full editor and network tool system.\n\n"
                        + "Powered by J4K iTeach, Inc.")
                .setPositiveButton("OK", null)
                .show();
    }

    // ---- item actions -------------------------------------------------------------

    private void onItemClick(Item item) {
        if (item.entry != null) {
            showEntryMenu(item);
            return;
        }
        if (!selected.isEmpty()) {
            toggleSelect(item);
            return;
        }
        File file = item.file;
        if (file.isDirectory()) {
            searchMode = false;
            loadDir(file);
            return;
        }
        String cat = category(file.getName());
        if ("APK".equals(cat)) {
            showApkMenu(file);
        } else if ("Archive".equals(cat)
                && "zip".equals(LanguageIcons.extension(file.getName()))) {
            showZipMenu(file);
        } else {
            openFile(file);
        }
    }

    private void toggleSelect(Item item) {
        String path = item.file.getAbsolutePath();
        if (selected.contains(path)) selected.remove(path);
        else selected.add(path);
        adapter.notifyDataSetChanged();
        updateBottomBar();
    }

    private List<File> selectedFiles() {
        List<File> files = new ArrayList<>();
        for (String path : selected) files.add(new File(path));
        return files;
    }

    private void updateBottomBar() {
        bottomBar.removeAllViews();
        if (!selected.isEmpty()) {
            bottomBar.setVisibility(View.VISIBLE);
            bottomBar.addView(text(selected.size() + " selected", 13, cText, true));
            addBarButton("Copy", () -> setClipboard(false));
            addBarButton("Cut", () -> setClipboard(true));
            addBarButton("Zip", this::zipSelectionOrFolder);
            addBarButton("Delete", () -> confirmDelete(selectedFiles()));
            addBarButton("More", this::showSelectionMenu);
            addBarButton("Clear", () -> {
                selected.clear();
                adapter.notifyDataSetChanged();
                updateBottomBar();
            });
        } else if (!clipboard.isEmpty() && archiveFile == null) {
            bottomBar.setVisibility(View.VISIBLE);
            bottomBar.addView(text(clipboard.size()
                    + (clipboardCut ? " to move" : " to copy"), 13, cText, true));
            addBarButton("Paste here", this::pasteClipboard);
            addBarButton("Cancel", () -> {
                clipboard.clear();
                updateBottomBar();
            });
        } else {
            bottomBar.setVisibility(View.GONE);
        }
    }

    private void addBarButton(String label, Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setTextColor(cAccent);
        b.setBackgroundColor(Color.TRANSPARENT);
        b.setPadding(dp(6), dp(2), dp(6), dp(2));
        b.setOnClickListener(v -> action.run());
        bottomBar.addView(b);
    }

    private void showSelectionMenu() {
        List<File> files = selectedFiles();
        List<String> options = new ArrayList<>(Arrays.asList(
                "Select all", "Properties"));
        if (files.size() == 1) {
            options.add(0, "Rename");
            options.add(1, "Share");
            options.add(2, "Open");
        }
        new AlertDialog.Builder(this)
                .setTitle(selected.size() + " selected")
                .setItems(options.toArray(new String[0]), (d, which) -> {
                    String choice = options.get(which);
                    switch (choice) {
                        case "Rename":
                            promptRename(files.get(0));
                            break;
                        case "Share":
                            shareFile(files.get(0));
                            break;
                        case "Open":
                            selected.clear();
                            updateBottomBar();
                            onItemClick(new Item(files.get(0)));
                            break;
                        case "Select all":
                            for (Item item : items) {
                                if (item.file != null) {
                                    selected.add(item.file.getAbsolutePath());
                                }
                            }
                            adapter.notifyDataSetChanged();
                            updateBottomBar();
                            break;
                        case "Properties":
                            showProperties(files);
                            break;
                        default:
                            break;
                    }
                })
                .show();
    }

    private void setClipboard(boolean cut) {
        clipboard.clear();
        clipboard.addAll(selectedFiles());
        clipboardCut = cut;
        selected.clear();
        adapter.notifyDataSetChanged();
        updateBottomBar();
        toast(cut ? "Cut - open a folder and Paste" : "Copied - open a folder and Paste");
    }

    private void pasteClipboard() {
        List<File> sources = new ArrayList<>(clipboard);
        boolean cut = clipboardCut;
        File destDir = currentDir;
        runWithProgress(cut ? "Moving..." : "Copying...", () -> {
            for (File source : sources) {
                File dest = ZipTools.uniqueFile(new File(destDir, source.getName()));
                if (cut && source.renameTo(dest)) continue;
                copyRecursive(source, dest);
                if (cut) deleteRecursive(source);
            }
            clipboard.clear();
            return (cut ? "Moved " : "Copied ") + sources.size() + " item(s)";
        });
    }

    private void confirmDelete(List<File> files) {
        new AlertDialog.Builder(this)
                .setTitle("Delete " + files.size() + " item(s)?")
                .setMessage("This permanently deletes the selected files and folders.")
                .setPositiveButton("Delete", (d, w) -> runWithProgress("Deleting...", () -> {
                    for (File f : files) deleteRecursive(f);
                    selected.clear();
                    return "Deleted " + files.size() + " item(s)";
                }))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptRename(File file) {
        EditText input = new EditText(this);
        input.setText(file.getName());
        input.setSingleLine(true);
        input.setSelectAllOnFocus(true);
        new AlertDialog.Builder(this)
                .setTitle("Rename")
                .setView(input)
                .setPositiveButton("Rename", (d, w) -> {
                    String name = input.getText().toString().trim();
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File dest = new File(file.getParentFile(), name);
                    io.execute(() -> {
                        boolean ok = !dest.exists() && file.renameTo(dest);
                        ui.post(() -> {
                            toast(ok ? "Renamed to " + name : "Rename failed");
                            selected.clear();
                            loadCurrent();
                        });
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showProperties(List<File> files) {
        io.execute(() -> {
            long total = 0;
            int count = 0;
            for (File f : files) {
                total += sizeRecursive(f);
                count += countRecursive(f);
            }
            StringBuilder sb = new StringBuilder();
            if (files.size() == 1) {
                File f = files.get(0);
                sb.append("Name: ").append(f.getName()).append('\n');
                sb.append("Path: ").append(f.getAbsolutePath()).append('\n');
                LanguageIcons.Badge badge = LanguageIcons.forFile(f.getName());
                sb.append("Type: ").append(f.isDirectory() ? "Folder"
                        : badge != null ? badge.language : category(f.getName()))
                        .append('\n');
                sb.append("Modified: ").append(formatDate(f.lastModified()))
                        .append('\n');
                sb.append("Permissions: ")
                        .append(f.canRead() ? "r" : "-")
                        .append(f.canWrite() ? "w" : "-")
                        .append(f.canExecute() ? "x" : "-").append('\n');
            } else {
                sb.append(files.size()).append(" items\n");
            }
            sb.append("Size: ").append(formatSize(total)).append('\n');
            sb.append("Files: ").append(count);
            String message = sb.toString();
            ui.post(() -> new AlertDialog.Builder(this)
                    .setTitle("Properties")
                    .setMessage(message)
                    .setPositiveButton("OK", null)
                    .show());
        });
    }

    private void shareFile(File file) {
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType(PakraProvider.mimeFor(file.getName()));
            intent.putExtra(Intent.EXTRA_STREAM, PakraProvider.uriFor(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, "Share " + file.getName()));
        } catch (Exception e) {
            toast("No app can share this file");
        }
    }

    private void openFile(File file) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(PakraProvider.uriFor(file),
                    PakraProvider.mimeFor(file.getName()));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, "Open " + file.getName()));
        } catch (Exception e) {
            toast("No app can open this file");
        }
    }

    // ---- ZIP ------------------------------------------------------------------------

    private void showZipMenu(File file) {
        String[] options = {"Browse contents", "Extract here",
                "Extract to folder", "Properties", "Open with..."};
        new AlertDialog.Builder(this)
                .setTitle(file.getName())
                .setItems(options, (d, which) -> {
                    switch (which) {
                        case 0:
                            archiveFile = file;
                            selected.clear();
                            loadCurrent();
                            break;
                        case 1:
                            extractZip(file, file.getParentFile());
                            break;
                        case 2: {
                            String stem = file.getName().replaceFirst("\\.[^.]+$", "");
                            extractZip(file, new File(file.getParentFile(), stem));
                            break;
                        }
                        case 3:
                            showProperties(Collections.singletonList(file));
                            break;
                        default:
                            openFile(file);
                            break;
                    }
                })
                .show();
    }

    private void extractZip(File file, File destDir) {
        runWithProgress("Extracting...", () -> {
            int count = ZipTools.extract(file, destDir);
            return "Extracted " + count + " file(s) to " + destDir.getName();
        });
    }

    private void zipSelectionOrFolder() {
        List<File> sources = selected.isEmpty()
                ? Collections.singletonList(currentDir) : selectedFiles();
        String base = sources.size() == 1
                ? sources.get(0).getName().replaceFirst("\\.[^.]+$", "")
                : "archive";
        EditText input = new EditText(this);
        input.setText(base + ".zip");
        input.setSingleLine(true);
        input.setSelectAllOnFocus(true);
        new AlertDialog.Builder(this)
                .setTitle("Create ZIP")
                .setView(input)
                .setPositiveButton("Create", (d, w) -> {
                    String name = input.getText().toString().trim();
                    if (name.isEmpty()) return;
                    if (!name.toLowerCase(Locale.ROOT).endsWith(".zip")) {
                        name += ".zip";
                    }
                    File dest = ZipTools.uniqueFile(new File(currentDir, name));
                    runWithProgress("Zipping...", () -> {
                        ZipTools.createZip(sources, dest);
                        selected.clear();
                        return "Created " + dest.getName()
                                + " (" + formatSize(dest.length()) + ")";
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // ---- APK ---------------------------------------------------------------------------

    private void showApkMenu(File file) {
        String[] options = {"APK info", "Browse contents", "Install",
                "Extract here", "Properties", "Open with..."};
        new AlertDialog.Builder(this)
                .setTitle(file.getName())
                .setItems(options, (d, which) -> {
                    switch (which) {
                        case 0:
                            showApkInfo(file);
                            break;
                        case 1:
                            archiveFile = file;
                            selected.clear();
                            loadCurrent();
                            break;
                        case 2:
                            installApk(file);
                            break;
                        case 3:
                            extractZip(file, file.getParentFile());
                            break;
                        case 4:
                            showProperties(Collections.singletonList(file));
                            break;
                        default:
                            openFile(file);
                            break;
                    }
                })
                .show();
    }

    private void installApk(File file) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(PakraProvider.uriFor(file),
                    "application/vnd.android.package-archive");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_ACTIVITY_NEW_TASK);
            startActivity(intent);
        } catch (Exception e) {
            toast("Cannot start installer: " + e.getMessage());
        }
    }

    private void showApkInfo(File file) {
        io.execute(() -> {
            String message;
            try {
                int flags = PackageManager.GET_PERMISSIONS
                        | PackageManager.GET_ACTIVITIES;
                if (Build.VERSION.SDK_INT >= 28) {
                    flags |= PackageManager.GET_SIGNING_CERTIFICATES;
                } else {
                    flags |= PackageManager.GET_SIGNATURES;
                }
                PackageInfo info = getPackageManager()
                        .getPackageArchiveInfo(file.getAbsolutePath(), flags);
                if (info == null) {
                    message = "Not a valid APK, or Android cannot parse it.";
                } else {
                    StringBuilder sb = new StringBuilder();
                    sb.append("Package: ").append(info.packageName).append('\n');
                    long versionCode = Build.VERSION.SDK_INT >= 28
                            ? info.getLongVersionCode() : info.versionCode;
                    sb.append("Version: ").append(info.versionName)
                            .append(" (").append(versionCode)
                            .append(")\n");
                    if (info.applicationInfo != null) {
                        sb.append("Min SDK: ").append(info.applicationInfo.minSdkVersion)
                                .append('\n');
                        sb.append("Target SDK: ")
                                .append(info.applicationInfo.targetSdkVersion)
                                .append('\n');
                    }
                    sb.append("Size: ").append(formatSize(file.length())).append('\n');
                    String[] perms = info.requestedPermissions;
                    sb.append("\nPermissions (")
                            .append(perms == null ? 0 : perms.length).append("):\n");
                    if (perms != null) {
                        for (String p : perms) sb.append("  ").append(p).append('\n');
                    }
                    ActivityInfo[] activities = info.activities;
                    sb.append("\nActivities (")
                            .append(activities == null ? 0 : activities.length)
                            .append("):\n");
                    if (activities != null) {
                        int shown = Math.min(activities.length, 30);
                        for (int i = 0; i < shown; i++) {
                            sb.append("  ").append(activities[i].name).append('\n');
                        }
                        if (activities.length > shown) {
                            sb.append("  ... and ")
                                    .append(activities.length - shown).append(" more\n");
                        }
                    }
                    sb.append("\nSignature SHA-256:\n")
                            .append(signatureHash(info));
                    message = sb.toString();
                }
            } catch (Exception e) {
                message = "APK info failed: " + e.getMessage();
            }
            String finalMessage = message;
            ui.post(() -> {
                TextView view = text(finalMessage, 12, cText, false);
                view.setPadding(dp(20), dp(12), dp(20), dp(12));
                view.setTextIsSelectable(true);
                ScrollView scroll = new ScrollView(this);
                scroll.addView(view);
                new AlertDialog.Builder(this)
                        .setTitle(file.getName())
                        .setView(scroll)
                        .setPositiveButton("OK", null)
                        .setNeutralButton("Install", (d, w) -> installApk(file))
                        .show();
            });
        });
    }

    private String signatureHash(PackageInfo info) {
        try {
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= 28
                    && info.signingInfo != null) {
                signatures = info.signingInfo.getApkContentsSigners();
            } else {
                signatures = info.signatures;
            }
            if (signatures == null || signatures.length == 0) return "none";
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(signatures[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) sb.append(String.format("%02X", b));
            return sb.toString();
        } catch (Exception e) {
            return "unavailable";
        }
    }

    // ---- archive entries -----------------------------------------------------------------

    private void showEntryMenu(Item item) {
        ZipTools.EntryInfo entry = item.entry;
        List<String> options = new ArrayList<>();
        if (!entry.directory) {
            options.add("Extract entry");
            options.add("View as text");
            options.add("Replace / inject file");
        }
        options.add("Remove entry");
        options.add("Add new entry");
        options.add("Entry properties");
        new AlertDialog.Builder(this)
                .setTitle(entry.name)
                .setItems(options.toArray(new String[0]), (d, which) -> {
                    String choice = options.get(which);
                    switch (choice) {
                        case "Extract entry": {
                            File archive = archiveFile;
                            runWithProgress("Extracting entry...", () -> {
                                File out = ZipTools.extractEntry(
                                        archive, entry.name, currentDir);
                                return "Extracted " + out.getName();
                            });
                            break;
                        }
                        case "View as text":
                            viewEntryText(entry);
                            break;
                        case "Replace / inject file":
                            startInject(entry.name);
                            break;
                        case "Remove entry":
                            confirmRemoveEntry(entry);
                            break;
                        case "Add new entry":
                            startInject(null);
                            break;
                        default:
                            new AlertDialog.Builder(this)
                                    .setTitle(entry.name)
                                    .setMessage("Size: " + formatSize(entry.size)
                                            + "\nCompressed: "
                                            + formatSize(entry.compressedSize))
                                    .setPositiveButton("OK", null)
                                    .show();
                            break;
                    }
                })
                .show();
    }

    private void viewEntryText(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        io.execute(() -> {
            String text;
            try {
                text = ZipTools.readEntryText(archive, entry.name, 200 * 1024);
            } catch (IOException e) {
                text = "Cannot read entry: " + e.getMessage();
            }
            String finalText = text;
            ui.post(() -> {
                TextView view = text(finalText, 12, cText, false);
                view.setTypeface(Typeface.MONOSPACE);
                view.setPadding(dp(16), dp(12), dp(16), dp(12));
                view.setTextIsSelectable(true);
                ScrollView scroll = new ScrollView(this);
                scroll.addView(view);
                new AlertDialog.Builder(this)
                        .setTitle(entry.name)
                        .setView(scroll)
                        .setPositiveButton("OK", null)
                        .show();
            });
        });
    }

    private void confirmRemoveEntry(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        new AlertDialog.Builder(this)
                .setTitle("Remove entry?")
                .setMessage(entry.name + "\n\nA modified copy is written beside "
                        + "the original; the original stays untouched. "
                        + "Modified APKs need re-signing before install "
                        + "(later phase).")
                .setPositiveButton("Remove", (d, w) ->
                        runWithProgress("Writing modified copy...", () -> {
                            File out = ZipTools.rewrite(archive,
                                    Collections.singleton(entry.name), null, null);
                            return "Created " + out.getName();
                        }))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void startInject(String entryName) {
        pendingInjectEntry = entryName;
        pendingInjectArchive = archiveFile;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_INJECT);
        } catch (Exception e) {
            toast("No file picker available");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_INJECT || resultCode != RESULT_OK
                || data == null || data.getData() == null
                || pendingInjectArchive == null) {
            return;
        }
        Uri uri = data.getData();
        File archive = pendingInjectArchive;
        String entryName = pendingInjectEntry;
        io.execute(() -> {
            try {
                String pickedName = queryDisplayName(uri);
                File temp = new File(getCacheDir(),
                        "inject_" + System.currentTimeMillis());
                try (InputStream in = new BufferedInputStream(
                        getContentResolver().openInputStream(uri));
                     OutputStream out = new BufferedOutputStream(
                             new FileOutputStream(temp))) {
                    byte[] buffer = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                }
                String targetEntry = entryName != null ? entryName : pickedName;
                File out = ZipTools.rewrite(archive, Collections.emptySet(),
                        targetEntry, temp);
                temp.delete();
                ui.post(() -> {
                    toast("Injected " + targetEntry + " into " + out.getName());
                    loadCurrent();
                });
            } catch (Exception e) {
                ui.post(() -> toast("Inject failed: " + e.getMessage()));
            }
        });
    }

    private String queryDisplayName(Uri uri) {
        try (android.database.Cursor cursor = getContentResolver().query(
                uri, null, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                int index = cursor.getColumnIndex(
                        android.provider.OpenableColumns.DISPLAY_NAME);
                if (index >= 0) return cursor.getString(index);
            }
        } catch (Exception ignored) {
        }
        return "injected_file";
    }

    // ---- background work helpers -------------------------------------------------------------

    private interface Work {
        String run() throws Exception;
    }

    private void runWithProgress(String label, Work work) {
        ProgressBar bar = new ProgressBar(this);
        bar.setPadding(dp(24), dp(24), dp(24), dp(24));
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(label)
                .setView(bar)
                .setCancelable(false)
                .show();
        io.execute(() -> {
            String result;
            try {
                result = work.run();
            } catch (Exception e) {
                result = "Failed: " + e.getMessage();
            }
            String finalResult = result;
            ui.post(() -> {
                dialog.dismiss();
                toast(finalResult);
                loadCurrent();
            });
        });
    }

    private void copyRecursive(File source, File dest) throws IOException {
        if (source.isDirectory()) {
            if (!dest.exists() && !dest.mkdirs()) {
                throw new IOException("Cannot create " + dest.getAbsolutePath());
            }
            File[] children = source.listFiles();
            if (children != null) {
                for (File child : children) {
                    copyRecursive(child, new File(dest, child.getName()));
                }
            }
            return;
        }
        File parent = dest.getParentFile();
        if (parent != null) parent.mkdirs();
        try (InputStream in = new BufferedInputStream(new FileInputStream(source));
             OutputStream out = new BufferedOutputStream(new FileOutputStream(dest))) {
            byte[] buffer = new byte[64 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        dest.setLastModified(source.lastModified());
    }

    private void deleteRecursive(File file) {
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) deleteRecursive(child);
            }
        }
        file.delete();
    }

    private long sizeRecursive(File file) {
        if (!file.isDirectory()) return file.length();
        long total = 0;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) total += sizeRecursive(child);
        }
        return total;
    }

    private int countRecursive(File file) {
        if (!file.isDirectory()) return 1;
        int total = 0;
        File[] children = file.listFiles();
        if (children != null) {
            for (File child : children) total += countRecursive(child);
        }
        return total;
    }

    // ---- formatting / misc ----------------------------------------------------------------------

    private String formatSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return String.format(Locale.ROOT, "%.2f %s", value, units[unit]);
    }

    private String formatDate(long millis) {
        if (millis <= 0) return "";
        return new SimpleDateFormat("MMM d, yyyy HH:mm", Locale.ROOT)
                .format(new Date(millis));
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    @Override
    public void onBackPressed() {
        if (drawerPanel.getVisibility() == View.VISIBLE) {
            closeDrawer();
            return;
        }
        if (!selected.isEmpty()) {
            selected.clear();
            adapter.notifyDataSetChanged();
            updateBottomBar();
            return;
        }
        if (archiveFile != null) {
            archiveFile = null;
            loadCurrent();
            return;
        }
        if (searchMode) {
            searchMode = false;
            loadCurrent();
            return;
        }
        File parent = currentDir.getParentFile();
        File internal = Environment.getExternalStorageDirectory();
        if (parent != null
                && !currentDir.getAbsolutePath().equals(internal.getAbsolutePath())) {
            loadDir(parent);
            return;
        }
        super.onBackPressed();
    }
}
