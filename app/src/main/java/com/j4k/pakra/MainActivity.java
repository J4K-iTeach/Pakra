package com.j4k.pakra;

import android.Manifest;
import android.app.Activity;
import android.app.Dialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pakra V0.2 - huge rich file manager, archiver and APK tools.
 *
 * Professional flat UI: no container/boxed/pill buttons, no sliding
 * category chips. Long-press opens a rich bottom-sheet context menu.
 * Animations everywhere: drawer, sheets, dialogs, list stagger,
 * selection bar, storage bars, screen transitions, press springs.
 * Built-in code editor, hex viewer, image viewer, TAR/7Z/XZ/BZIP2
 * archives, tools suite, trash, bookmarks, app manager, dual pane.
 * All file IO runs on background executors.
 */
public class MainActivity extends Activity {

    private static final int REQ_INJECT = 41;
    private static final int REQ_PERM = 42;

    private static final int VIEW_DETAILED = 0;
    private static final int VIEW_COMPACT = 1;
    private static final int VIEW_GRID = 2;

    private static final int SORT_NAME = 0;
    private static final int SORT_SIZE = 1;
    private static final int SORT_DATE = 2;
    private static final int SORT_TYPE = 3;

    private final ExecutorService io = Executors.newFixedThreadPool(4);
    private final Handler uiHandler = new Handler(Looper.getMainLooper());

    private Ui ui;
    private SharedPreferences prefs;

    private int viewMode = VIEW_DETAILED;
    private int sortMode = SORT_NAME;
    private boolean sortDesc;
    private boolean showHidden;
    private boolean thumbnails = true;
    private boolean dualPane;
    private int activePane;

    private final Set<String> selected = new LinkedHashSet<>();
    private final List<File> clipboard = new ArrayList<>();
    private boolean clipboardCut;

    private File archiveFile;
    private boolean searchMode;
    private String searchQuery = "";
    private String searchFilter = "All types";
    private boolean grepMode;

    private String pendingInjectEntry;
    private File pendingInjectArchive;

    private TextView titleText;
    private TextView summaryText;
    private LinearLayout breadcrumbRow;
    private LinearLayout storageBarHolder;
    private TextView storageText;
    private LinearLayout bottomBar;
    private ImageButton fab;
    private FrameLayout drawerScrim;
    private LinearLayout drawerPanel;
    private FrameLayout overlayHolder;
    private final List<Runnable> overlayBackStack = new ArrayList<>();
    private boolean animateNextLoad = true;

    private static final class Item {
        final File file;
        final ZipTools.EntryInfo entry;
        final String name;
        final boolean dir;
        final long size;
        final long modified;
        int childCount = -1;
        String extra;

        Item(File file) {
            this.file = file;
            this.entry = null;
            this.name = file.getName().isEmpty()
                    ? file.getPath() : file.getName();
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

    private final class Pane {
        File dir;
        final List<Item> items = new ArrayList<>();
        ItemAdapter adapter;
        ListView listView;
        GridView gridView;
        TextView emptyText;
        TextView paneLabel;
        LinearLayout container;
        final Set<Integer> animatedPositions = new HashSet<>();

        Pane(File dir) {
            this.dir = dir;
        }
    }

    private Pane paneA;
    private Pane paneB;

    private Pane active() {
        return activePane == 1 && dualPane ? paneB : paneA;
    }

    private File currentDir() {
        return active().dir;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("pakra", MODE_PRIVATE);
        viewMode = prefs.getInt("viewMode", VIEW_DETAILED);
        sortMode = prefs.getInt("sortMode", SORT_NAME);
        sortDesc = prefs.getBoolean("sortDesc", false);
        showHidden = prefs.getBoolean("showHidden", false);
        thumbnails = prefs.getBoolean("thumbnails", true);
        dualPane = prefs.getBoolean("dualPane", false);
        ui = new Ui(this);
        File internal = Environment.getExternalStorageDirectory();
        if (internal == null || !internal.exists()) {
            internal = new File("/storage/emulated/0");
        }
        paneA = new Pane(internal);
        String second = prefs.getString("paneBDir", null);
        paneB = new Pane(second != null && new File(second).isDirectory()
                ? new File(second) : new File(internal, "Download"));
        buildUi();
        checkPermission(true);
        loadPane(paneA);
        if (dualPane) loadPane(paneB);
        updateHeader();
        updateBottomBar();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (hasStorageAccess() && active().items.isEmpty()
                && archiveFile == null && !searchMode) {
            loadPane(active());
        }
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    private boolean hasStorageAccess() {
        if (Build.VERSION.SDK_INT >= 30) {
            return Environment.isExternalStorageManager();
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private void checkPermission(boolean prompt) {
        if (hasStorageAccess() || !prompt) return;
        LinearLayout content = dialogContent("All-files access",
                "Pakra needs all-files access to browse, copy, archive "
                        + "and edit files. Grant it in system Settings. "
                        + "Pakra sends no file or personal data anywhere.");
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Later", "Open Settings"},
                new Runnable[]{null, this::requestStorageAccess});
        dialog.show();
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

    private LinearLayout dialogContent(String title, String message) {
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text(title, 17, ui.text, true));
        if (message != null && !message.isEmpty()) {
            TextView msg = ui.text(message, 14, ui.muted, false);
            msg.setPadding(0, ui.dp(8), 0, ui.dp(4));
            content.addView(msg);
        }
        return content;
    }

    private void addDialogActions(LinearLayout content, Dialog dialog,
                                  String[] labels, Runnable[] actions) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.END);
        for (int i = 0; i < labels.length; i++) {
            final Runnable action = actions[i];
            int color = i == labels.length - 1 ? ui.accent : ui.muted;
            if (labels[i].equals("Delete")
                    || labels[i].equals("Delete forever")) {
                color = ui.danger;
            }
            row.addView(ui.flatAction(labels[i], color, () -> {
                dialog.dismiss();
                if (action != null) action.run();
            }));
        }
        content.addView(row);
    }

    private EditText plainInput(String hint, String value) {
        EditText input = new EditText(this);
        input.setHint(hint);
        if (value != null) input.setText(value);
        input.setSingleLine(true);
        input.setTextSize(15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(2), ui.dp(10), ui.dp(2), ui.dp(10));
        return input;
    }

    private void inputDialog(String title, String message, String hint,
                             String value, String actionLabel,
                             java.util.function.Consumer<String> action) {
        LinearLayout content = dialogContent(title, message);
        EditText input = plainInput(hint, value);
        input.setSelectAllOnFocus(true);
        content.addView(input);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", actionLabel},
                new Runnable[]{null,
                        () -> action.accept(input.getText().toString().trim())});
        dialog.show();
        input.requestFocus();
    }

    private void confirmDialog(String title, String message,
                               String actionLabel, Runnable action) {
        LinearLayout content = dialogContent(title, message);
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", actionLabel},
                new Runnable[]{null, action});
        dialog.show();
    }

    private void infoDialog(String title, String message) {
        LinearLayout content = dialogContent(title, null);
        ScrollView scroll = new ScrollView(this);
        TextView body = ui.text(message, 13, ui.text, false);
        body.setTextIsSelectable(true);
        body.setPadding(0, ui.dp(8), 0, ui.dp(8));
        scroll.addView(body);
        content.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ui.dp(380)));
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog, new String[]{"OK"},
                new Runnable[]{null});
        dialog.show();
    }

    private ImageButton iconButton(int res, String desc, Runnable action) {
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
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(ui.bg);

        LinearLayout main = new LinearLayout(this);
        main.setOrientation(LinearLayout.VERTICAL);
        root.addView(main, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(6), ui.dp(4), ui.dp(2));
        top.addView(iconButton(R.drawable.ic_menu, "Menu", this::openDrawer));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = ui.text("Pakra", 19, ui.text, true);
        titleText.setSingleLine(true);
        summaryText = ui.text("", 11, ui.muted, false);
        summaryText.setSingleLine(true);
        titles.addView(titleText);
        titles.addView(summaryText);
        top.addView(titles);
        top.addView(iconButton(R.drawable.ic_search, "Search",
                this::showSearchScreen));
        top.addView(iconButton(R.drawable.ic_tools, "Tools",
                this::showToolsScreen));
        top.addView(iconButton(R.drawable.ic_sort, "View and sort",
                this::showViewSortSheet));
        top.addView(iconButton(R.drawable.ic_dots, "More",
                this::showMainMenu));
        main.addView(top);

        HorizontalScrollView breadcrumbScroll = new HorizontalScrollView(this);
        breadcrumbScroll.setHorizontalScrollBarEnabled(false);
        breadcrumbScroll.setBackgroundColor(ui.headerBg);
        breadcrumbRow = new LinearLayout(this);
        breadcrumbRow.setOrientation(LinearLayout.HORIZONTAL);
        breadcrumbRow.setGravity(Gravity.CENTER_VERTICAL);
        breadcrumbRow.setPadding(ui.dp(10), ui.dp(2), ui.dp(10), ui.dp(2));
        breadcrumbScroll.addView(breadcrumbRow);
        main.addView(breadcrumbScroll);

        LinearLayout storageRow = new LinearLayout(this);
        storageRow.setOrientation(LinearLayout.VERTICAL);
        storageRow.setBackgroundColor(ui.headerBg);
        storageRow.setPadding(ui.dp(16), ui.dp(2), ui.dp(16), ui.dp(10));
        storageBarHolder = new LinearLayout(this);
        storageBarHolder.setOrientation(LinearLayout.VERTICAL);
        storageRow.addView(storageBarHolder);
        storageText = ui.text("", 11, ui.muted, false);
        storageText.setPadding(0, ui.dp(4), 0, 0);
        storageRow.addView(storageText);
        main.addView(storageRow);
        main.addView(ui.divider());

        LinearLayout panesRow = new LinearLayout(this);
        panesRow.setOrientation(LinearLayout.HORIZONTAL);
        panesRow.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        buildPane(paneA, 0);
        buildPane(paneB, 1);
        panesRow.addView(paneA.container, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        View paneDivider = new View(this);
        paneDivider.setBackgroundColor(ui.divider);
        paneDivider.setLayoutParams(new LinearLayout.LayoutParams(
                1, ViewGroup.LayoutParams.MATCH_PARENT));
        paneDivider.setTag("paneDivider");
        panesRow.addView(paneDivider);
        panesRow.addView(paneB.container, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.MATCH_PARENT, 1));
        paneB.container.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        paneDivider.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        main.addView(panesRow);

        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setGravity(Gravity.CENTER_VERTICAL);
        bottomBar.setBackgroundColor(ui.surface);
        bottomBar.setPadding(ui.dp(6), ui.dp(2), ui.dp(6), ui.dp(2));
        bottomBar.setVisibility(View.GONE);
        main.addView(bottomBar);

        fab = new ImageButton(this);
        fab.setImageResource(R.drawable.ic_plus);
        fab.setColorFilter(Color.WHITE);
        GradientDrawable fabBg = new GradientDrawable();
        fabBg.setShape(GradientDrawable.OVAL);
        fabBg.setColor(ui.accent);
        fab.setBackground(fabBg);
        fab.setElevation(ui.dp(6));
        fab.setContentDescription("Create");
        fab.setPadding(ui.dp(15), ui.dp(15), ui.dp(15), ui.dp(15));
        FrameLayout.LayoutParams fabParams =
                new FrameLayout.LayoutParams(ui.dp(56), ui.dp(56));
        fabParams.gravity = Gravity.BOTTOM | Gravity.END;
        fabParams.setMargins(0, 0, ui.dp(18), ui.dp(18));
        fab.setLayoutParams(fabParams);
        fab.setOnClickListener(v -> {
            if (ui.animations) {
                fab.animate().rotationBy(45f).setDuration(240).start();
                uiHandler.postDelayed(() -> fab.animate().rotation(0f)
                        .setDuration(240).start(), 320);
            }
            showCreateSheet();
        });
        ui.pressable(fab);
        root.addView(fab);

        overlayHolder = new FrameLayout(this);
        overlayHolder.setBackgroundColor(ui.bg);
        overlayHolder.setVisibility(View.GONE);
        root.addView(overlayHolder, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        drawerScrim = new FrameLayout(this);
        drawerScrim.setBackgroundColor(0x88000000);
        drawerScrim.setVisibility(View.GONE);
        drawerScrim.setOnClickListener(v -> closeDrawer());
        root.addView(drawerScrim, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        drawerPanel = new LinearLayout(this);
        drawerPanel.setOrientation(LinearLayout.VERTICAL);
        drawerPanel.setBackgroundColor(ui.bg);
        drawerPanel.setElevation(ui.dp(10));
        FrameLayout.LayoutParams drawerParams = new FrameLayout.LayoutParams(
                ui.dp(310), ViewGroup.LayoutParams.MATCH_PARENT);
        drawerParams.gravity = Gravity.START;
        drawerPanel.setLayoutParams(drawerParams);
        drawerPanel.setVisibility(View.GONE);
        root.addView(drawerPanel);

        setContentView(root);
        applyViewMode(false);
        ui.fadeInScreen(main);
    }

    private void buildPane(final Pane pane, final int paneIndex) {
        pane.container = new LinearLayout(this);
        pane.container.setOrientation(LinearLayout.VERTICAL);

        pane.paneLabel = ui.text("", 11, ui.muted, true);
        pane.paneLabel.setSingleLine(true);
        pane.paneLabel.setPadding(ui.dp(14), ui.dp(6), ui.dp(14), ui.dp(6));
        pane.paneLabel.setBackground(ui.ripple());
        pane.paneLabel.setOnClickListener(v -> {
            activePane = paneIndex;
            updateHeader();
            updatePaneLabels();
        });
        pane.container.addView(pane.paneLabel);

        FrameLayout holder = new FrameLayout(this);
        holder.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        pane.adapter = new ItemAdapter(pane);
        pane.listView = new ListView(this);
        pane.listView.setDivider(
                new android.graphics.drawable.ColorDrawable(ui.divider));
        pane.listView.setDividerHeight(1);
        pane.listView.setAdapter(pane.adapter);
        pane.listView.setFastScrollEnabled(true);
        pane.gridView = new GridView(this);
        pane.gridView.setNumColumns(dualPane ? 3 : 4);
        pane.gridView.setAdapter(pane.adapter);
        pane.gridView.setVisibility(View.GONE);
        pane.emptyText = ui.text("", 14, ui.muted, false);
        pane.emptyText.setGravity(Gravity.CENTER);
        pane.emptyText.setVisibility(View.GONE);
        holder.addView(pane.listView);
        holder.addView(pane.gridView);
        holder.addView(pane.emptyText, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        pane.container.addView(holder);

        AdapterView.OnItemClickListener click = (parent, view, pos, id) -> {
            activePane = paneIndex;
            updatePaneLabels();
            if (pos < pane.items.size()) onItemClick(pane.items.get(pos));
        };
        AdapterView.OnItemLongClickListener longClick =
                (parent, view, pos, id) -> {
                    activePane = paneIndex;
                    updatePaneLabels();
                    if (pos >= pane.items.size()) return true;
                    ui.haptic(view);
                    ui.scalePop(view);
                    onItemLongPress(pane.items.get(pos));
                    return true;
                };
        pane.listView.setOnItemClickListener(click);
        pane.gridView.setOnItemClickListener(click);
        pane.listView.setOnItemLongClickListener(longClick);
        pane.gridView.setOnItemLongClickListener(longClick);
    }

    private void updatePaneLabels() {
        paneA.paneLabel.setText((activePane == 0 ? "● " : "○ ")
                + paneA.dir.getAbsolutePath());
        paneA.paneLabel.setTextColor(activePane == 0 ? ui.accent : ui.muted);
        paneB.paneLabel.setText((activePane == 1 ? "● " : "○ ")
                + paneB.dir.getAbsolutePath());
        paneB.paneLabel.setTextColor(activePane == 1 ? ui.accent : ui.muted);
        paneA.paneLabel.setVisibility(dualPane ? View.VISIBLE : View.GONE);
        paneB.paneLabel.setVisibility(dualPane ? View.VISIBLE : View.GONE);
    }

    private void applyViewMode(boolean animate) {
        boolean grid = viewMode == VIEW_GRID;
        for (Pane pane : new Pane[]{paneA, paneB}) {
            View show = grid ? pane.gridView : pane.listView;
            View hide = grid ? pane.listView : pane.gridView;
            if (animate && show.getVisibility() != View.VISIBLE) {
                ui.crossfade(hide, show);
            } else {
                show.setVisibility(View.VISIBLE);
                hide.setVisibility(View.GONE);
            }
            pane.animatedPositions.clear();
            pane.adapter.notifyDataSetChanged();
        }
    }

    private void setDualPane(boolean enabled) {
        dualPane = enabled;
        prefs.edit().putBoolean("dualPane", enabled).apply();
        View divider = ((ViewGroup) paneB.container.getParent())
                .findViewWithTag("paneDivider");
        if (enabled) {
            paneB.container.setVisibility(View.VISIBLE);
            if (divider != null) divider.setVisibility(View.VISIBLE);
            ui.fadeSlideIn(paneB.container, 0);
            loadPane(paneB);
        } else {
            activePane = 0;
            paneB.container.setVisibility(View.GONE);
            if (divider != null) divider.setVisibility(View.GONE);
        }
        paneA.gridView.setNumColumns(enabled ? 3 : 4);
        paneB.gridView.setNumColumns(enabled ? 3 : 4);
        updatePaneLabels();
        updateHeader();
        updateBottomBar();
        toast(enabled ? "Dual pane on" : "Dual pane off");
    }

    private void updateHeader() {
        updatePaneLabels();
        File dir = currentDir();
        if (archiveFile != null) {
            titleText.setText(archiveFile.getName());
        } else if (searchMode) {
            titleText.setText("Search: " + searchQuery);
        } else {
            titleText.setText(dir.getName().isEmpty()
                    ? "Pakra" : dir.getName());
        }
        buildBreadcrumb();
        updateStorageBar();
        updateSummary();
    }

    private void updateSummary() {
        List<Item> items = active().items;
        int folders = 0;
        int files = 0;
        long total = 0;
        for (Item item : items) {
            if (item.dir) folders++;
            else {
                files++;
                total += item.size;
            }
        }
        summaryText.setText(folders + " folders  -  " + files + " files  -  "
                + FileOps.formatSize(total)
                + (selected.isEmpty() ? ""
                        : "  -  " + selected.size() + " selected"));
    }

    private void buildBreadcrumb() {
        breadcrumbRow.removeAllViews();
        if (archiveFile != null) {
            addCrumb(archiveFile.getName(), true, null);
            addCrumbSeparator();
            addCrumb(active().items.size() + " entries", false, null);
            return;
        }
        File dir = currentDir();
        List<File> chain = new ArrayList<>();
        File cursor = dir;
        while (cursor != null) {
            chain.add(0, cursor);
            cursor = cursor.getParentFile();
        }
        for (int i = 0; i < chain.size(); i++) {
            final File segment = chain.get(i);
            String label = segment.getName().isEmpty()
                    ? "/" : segment.getName();
            boolean last = i == chain.size() - 1;
            addCrumb(label, last, () -> goTo(segment));
            if (!last) addCrumbSeparator();
        }
        breadcrumbRow.setOnLongClickListener(v -> {
            showPathDialog();
            return true;
        });
    }

    private void addCrumb(String label, boolean current, Runnable action) {
        TextView crumb = ui.text(label, 13,
                current ? ui.accent : ui.muted, current);
        crumb.setSingleLine(true);
        crumb.setPadding(ui.dp(6), ui.dp(6), ui.dp(6), ui.dp(6));
        crumb.setBackground(ui.ripple());
        if (action != null) {
            crumb.setClickable(true);
            crumb.setOnClickListener(v -> action.run());
            ui.pressable(crumb);
        }
        breadcrumbRow.addView(crumb);
        ui.fadeSlideIn(crumb, breadcrumbRow.getChildCount() * 24L);
    }

    private void addCrumbSeparator() {
        breadcrumbRow.addView(
                ui.icon(R.drawable.ic_chevron_right, 16, ui.muted));
    }

    private void updateStorageBar() {
        storageBarHolder.removeAllViews();
        try {
            File dir = archiveFile != null
                    ? archiveFile.getParentFile() : currentDir();
            StatFs stat = new StatFs(dir.getAbsolutePath());
            long total = stat.getTotalBytes();
            long free = stat.getAvailableBytes();
            long used = total - free;
            float fraction = total > 0 ? (float) used / total : 0f;
            storageBarHolder.addView(ui.animatedBar(fraction, ui.accent, 6));
            storageText.setText(FileOps.formatSize(free) + " free of "
                    + FileOps.formatSize(total) + "  -  "
                    + Math.round(fraction * 100) + "% used");
        } catch (Exception e) {
            storageText.setText("");
        }
    }

    private String storageInfo(File dir) {
        try {
            StatFs stat = new StatFs(dir.getAbsolutePath());
            return FileOps.formatSize(stat.getAvailableBytes())
                    + " free of " + FileOps.formatSize(stat.getTotalBytes());
        } catch (Exception e) {
            return "";
        }
    }

    // ---- adapter: flat rows, thumbnails, stagger animation --------------------

    private final class ItemAdapter extends BaseAdapter {
        private final Pane pane;

        ItemAdapter(Pane pane) {
            this.pane = pane;
        }

        @Override
        public int getCount() {
            return pane.items.size();
        }

        @Override
        public Object getItem(int position) {
            return pane.items.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View convertView, ViewGroup parent) {
            Item item = pane.items.get(position);
            boolean grid = viewMode == VIEW_GRID;
            boolean compact = viewMode == VIEW_COMPACT;
            LinearLayout row = new LinearLayout(MainActivity.this);
            row.setOrientation(grid
                    ? LinearLayout.VERTICAL : LinearLayout.HORIZONTAL);
            row.setGravity(grid ? Gravity.CENTER : Gravity.CENTER_VERTICAL);
            int padV = grid ? ui.dp(12) : ui.dp(compact ? 6 : 10);
            row.setPadding(ui.dp(14), padV, ui.dp(14), padV);
            boolean isSelected = item.file != null
                    && selected.contains(item.file.getAbsolutePath());
            row.setBackground(isSelected
                    ? ui.rippleOn(ui.selectedBg) : ui.ripple());

            int iconSize = grid ? 64 : (compact ? 38 : 48);
            FrameLayout iconHolder = new FrameLayout(MainActivity.this);
            iconHolder.setLayoutParams(new LinearLayout.LayoutParams(
                    ui.dp(iconSize), ui.dp(iconSize)));
            iconHolder.addView(iconView(item, iconSize),
                    new FrameLayout.LayoutParams(
                            ViewGroup.LayoutParams.MATCH_PARENT,
                            ViewGroup.LayoutParams.MATCH_PARENT));
            if (isSelected) {
                ImageView check = new ImageView(MainActivity.this);
                check.setImageResource(R.drawable.ic_check);
                check.setColorFilter(Color.WHITE);
                GradientDrawable checkBg = new GradientDrawable();
                checkBg.setShape(GradientDrawable.OVAL);
                checkBg.setColor(ui.accent);
                check.setBackground(checkBg);
                check.setPadding(ui.dp(3), ui.dp(3), ui.dp(3), ui.dp(3));
                FrameLayout.LayoutParams checkParams =
                        new FrameLayout.LayoutParams(ui.dp(20), ui.dp(20));
                checkParams.gravity = Gravity.BOTTOM | Gravity.END;
                iconHolder.addView(check, checkParams);
                ui.scalePop(check);
            }
            row.addView(iconHolder);

            LinearLayout texts = new LinearLayout(MainActivity.this);
            texts.setOrientation(LinearLayout.VERTICAL);
            if (grid) {
                texts.setGravity(Gravity.CENTER_HORIZONTAL);
                texts.setPadding(0, ui.dp(6), 0, 0);
            } else {
                texts.setPadding(ui.dp(14), 0, 0, 0);
                texts.setLayoutParams(new LinearLayout.LayoutParams(
                        0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            }
            TextView name = ui.text(shortName(item.name),
                    grid ? 11 : 15, ui.text, false);
            name.setSingleLine(true);
            name.setEllipsize(android.text.TextUtils.TruncateAt.MIDDLE);
            if (grid) name.setGravity(Gravity.CENTER);
            texts.addView(name);
            if (!grid && !compact) {
                TextView sub = ui.text(subtitle(item), 12, ui.muted, false);
                sub.setSingleLine(true);
                sub.setPadding(0, ui.dp(2), 0, 0);
                texts.addView(sub);
            } else if (grid && !item.dir) {
                TextView sub = ui.text(FileOps.formatSize(item.size),
                        10, ui.muted, false);
                sub.setGravity(Gravity.CENTER);
                texts.addView(sub);
            }
            row.addView(texts);

            if (!grid && item.file != null && !isSelected) {
                ImageButton more = new ImageButton(MainActivity.this);
                more.setImageResource(R.drawable.ic_dots);
                more.setColorFilter(ui.muted);
                more.setBackground(ui.ripple());
                more.setContentDescription("More actions");
                more.setPadding(ui.dp(8), ui.dp(8), ui.dp(8), ui.dp(8));
                more.setLayoutParams(new LinearLayout.LayoutParams(
                        ui.dp(38), ui.dp(38)));
                more.setOnClickListener(v -> {
                    ui.haptic(v);
                    onItemLongPress(item);
                });
                ui.pressable(more);
                row.addView(more);
            }

            if (animateNextLoad && !pane.animatedPositions.contains(position)) {
                pane.animatedPositions.add(position);
                ui.listItemIn(row, position);
            }
            return row;
        }
    }

    private String shortName(String name) {
        int slash = name.lastIndexOf('/');
        return slash >= 0 ? name.substring(slash + 1) : name;
    }

    private String subtitle(Item item) {
        if (item.extra != null) return item.extra;
        if (item.entry != null) {
            return item.dir ? "Folder in archive"
                    : FileOps.formatSize(item.size) + "  -  compressed "
                    + FileOps.formatSize(item.entry.compressedSize);
        }
        if (item.dir) {
            String count = item.childCount >= 0
                    ? item.childCount + " items  -  " : "";
            return count + FileOps.formatDate(item.modified);
        }
        LanguageIcons.Badge badge = LanguageIcons.forFile(item.name);
        String type = badge != null ? badge.language : category(item.name);
        return FileOps.formatSize(item.size) + "  -  " + type
                + "  -  " + FileOps.formatDate(item.modified);
    }

    /** Flat icon: real thumbnail, real language logo, or Material icon. */
    private View iconView(Item item, int sizeDp) {
        String displayName = shortName(item.name);
        if (thumbnails && item.file != null && !item.dir) {
            ImageView thumb = new ImageView(this);
            thumb.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            GradientDrawable clip = new GradientDrawable();
            clip.setColor(Color.TRANSPARENT);
            clip.setCornerRadius(ui.dp(10));
            thumb.setBackground(clip);
            thumb.setClipToOutline(true);
            if (Thumbs.load(this, item.file, ui.dp(sizeDp), thumb)) {
                return thumb;
            }
        }
        LanguageIcons.Badge badge = item.dir ? null
                : LanguageIcons.forFile(displayName);
        if (badge != null && badge.drawable != 0) {
            ImageView icon = new ImageView(this);
            icon.setImageResource(badge.drawable);
            icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
            int pad = ui.dp(4);
            icon.setPadding(pad, pad, pad, pad);
            return icon;
        }
        if (badge != null) {
            return badgeView(badge.label, badge.color, sizeDp);
        }
        int iconRes;
        int tint;
        if (item.dir) {
            iconRes = R.drawable.ic_folder;
            tint = 0xFFF2A93B;
        } else {
            switch (category(displayName)) {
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
                case "Code":
                    iconRes = R.drawable.ic_file_code;
                    tint = ui.accent;
                    break;
                default:
                    String ext = LanguageIcons.extension(displayName);
                    if (!ext.isEmpty() && ext.length() <= 4) {
                        return badgeView(ext.toUpperCase(Locale.ROOT),
                                0xFF8A736A, sizeDp);
                    }
                    iconRes = R.drawable.ic_file;
                    tint = ui.muted;
                    break;
            }
        }
        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        icon.setColorFilter(tint);
        icon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        int pad = ui.dp(3);
        icon.setPadding(pad, pad, pad, pad);
        return icon;
    }

    private View badgeView(String label, int color, int sizeDp) {
        TextView badge = ui.text(label, sizeDp > 44 ? 13 : 10,
                Color.WHITE, true);
        badge.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(ui.dp(8));
        badge.setBackground(bg);
        FrameLayout holder = new FrameLayout(this);
        FrameLayout.LayoutParams params = new FrameLayout.LayoutParams(
                ui.dp(sizeDp - 8), ui.dp(sizeDp - 18));
        params.gravity = Gravity.CENTER;
        holder.addView(badge, params);
        return holder;
    }

    // ---- categories (search filter only, never home chips) ---------------------

    private String category(String fileName) {
        String ext = LanguageIcons.extension(fileName);
        switch (ext) {
            case "apk": case "aab": case "apks": case "xapk": case "apkm":
                return "APK";
            case "zip": case "7z": case "rar": case "tar": case "gz":
            case "bz2": case "xz": case "zst": case "tgz": case "jar":
            case "war":
                return "Archive";
            case "mp3": case "wav": case "flac": case "ogg": case "m4a":
            case "aac": case "opus": case "wma": case "mid": case "midi":
                return "Audio";
            case "jpg": case "jpeg": case "png": case "gif": case "webp":
            case "bmp": case "heic": case "heif": case "avif": case "ico":
            case "tiff": case "raw":
                return "Image";
            case "mp4": case "mkv": case "avi": case "mov": case "webm":
            case "3gp": case "flv": case "wmv": case "m4v": case "ts":
                return LanguageIcons.isCode(fileName) ? "Code" : "Video";
            case "pdf":
                return "PDF";
            case "doc": case "docx": case "xls": case "xlsx": case "ppt":
            case "pptx": case "odt": case "ods": case "odp": case "rtf":
            case "epub": case "mobi":
                return "Document";
            default:
                return LanguageIcons.isCode(fileName) ? "Code" : "File";
        }
    }

    private boolean matchesSearchFilter(String fileName, boolean dir) {
        if ("All types".equals(searchFilter)) return true;
        if (dir) return false;
        String cat = category(fileName);
        if ("Document".equals(searchFilter)) {
            return "Document".equals(cat) || "PDF".equals(cat)
                    || "txt".equals(LanguageIcons.extension(fileName))
                    || "md".equals(LanguageIcons.extension(fileName));
        }
        return searchFilter.equals(cat);
    }

    private boolean isTextLike(File file) {
        if (LanguageIcons.isCode(file.getName())) return true;
        String ext = LanguageIcons.extension(file.getName());
        switch (ext) {
            case "txt": case "md": case "log": case "ini": case "cfg":
            case "conf": case "properties": case "csv": case "tsv":
            case "json": case "xml": case "yaml": case "yml": case "toml":
            case "gitignore": case "env": case "":
                return file.length() <= 16 * 1024 * 1024;
            default:
                return false;
        }
    }

    // ---- loading ------------------------------------------------------------------

    private void loadCurrent() {
        if (archiveFile != null) {
            loadArchive(active());
        } else if (searchMode) {
            loadSearch();
        } else {
            loadPane(active());
        }
        updateBottomBar();
    }

    private void setItems(Pane pane, List<Item> newItems) {
        pane.items.clear();
        pane.items.addAll(newItems);
        pane.animatedPositions.clear();
        animateNextLoad = true;
        pane.emptyText.setText(pane.items.isEmpty()
                ? (hasStorageAccess() ? "Empty folder"
                        : "Grant all-files access to browse")
                : "");
        pane.emptyText.setVisibility(
                pane.items.isEmpty() ? View.VISIBLE : View.GONE);
        pane.adapter.notifyDataSetChanged();
        if (pane == active()) {
            updateHeader();
        } else {
            updatePaneLabels();
        }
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
        return Comparator.comparing((Item i) -> !i.dir).thenComparing(cmp);
    }

    private void loadPane(final Pane pane) {
        final File dir = pane.dir;
        io.execute(() -> {
            List<Item> result = new ArrayList<>();
            File[] files = dir.listFiles();
            if (files != null) {
                for (File f : files) {
                    if (!showHidden && f.getName().startsWith(".")) continue;
                    Item item = new Item(f);
                    if (item.dir) {
                        item.childCount = FileOps.folderChildCount(f);
                    }
                    result.add(item);
                }
            }
            Collections.sort(result, itemComparator());
            uiHandler.post(() -> setItems(pane, result));
        });
    }

    private void loadSearch() {
        final Pane pane = active();
        final File root = pane.dir;
        final String query = searchQuery.toLowerCase(Locale.ROOT);
        final boolean grep = grepMode;
        io.execute(() -> {
            List<Item> result = new ArrayList<>();
            searchRecursive(root, query, grep, result, 0,
                    new AtomicBoolean(false));
            Collections.sort(result, itemComparator());
            uiHandler.post(() -> {
                setItems(pane, result);
                summaryText.setText(result.size() + " results in "
                        + root.getAbsolutePath()
                        + (grep ? "  -  content search" : ""));
            });
        });
    }

    private void searchRecursive(File dir, String query, boolean grep,
                                 List<Item> out, int depth,
                                 AtomicBoolean cancelled) {
        if (depth > 14 || out.size() >= 3000 || cancelled.get()) return;
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (out.size() >= 3000 || cancelled.get()) return;
            if (!showHidden && f.getName().startsWith(".")) continue;
            boolean nameMatch = f.getName().toLowerCase(Locale.ROOT)
                    .contains(query);
            if (nameMatch && matchesSearchFilter(f.getName(), f.isDirectory())) {
                out.add(new Item(f));
            } else if (grep && f.isFile() && isTextLike(f)
                    && f.length() <= 2 * 1024 * 1024
                    && matchesSearchFilter(f.getName(), false)) {
                String hit = grepFile(f, query);
                if (hit != null) {
                    Item item = new Item(f);
                    item.extra = hit;
                    out.add(item);
                }
            }
            if (f.isDirectory()) {
                searchRecursive(f, query, grep, out, depth + 1, cancelled);
            }
        }
    }

    private String grepFile(File file, String queryLower) {
        try {
            List<String> lines = Files.readAllLines(file.toPath(),
                    StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                if (lines.get(i).toLowerCase(Locale.ROOT).contains(queryLower)) {
                    String line = lines.get(i).trim();
                    if (line.length() > 90) line = line.substring(0, 90) + "...";
                    return "Line " + (i + 1) + ": " + line;
                }
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private void loadArchive(final Pane pane) {
        final File archive = archiveFile;
        io.execute(() -> {
            try {
                List<Item> result = new ArrayList<>();
                for (ZipTools.EntryInfo e : ArchiveTools.listEntries(archive)) {
                    result.add(new Item(e));
                }
                Collections.sort(result, itemComparator());
                uiHandler.post(() -> setItems(pane, result));
            } catch (IOException e) {
                uiHandler.post(() -> {
                    toast("Cannot open archive: " + e.getMessage());
                    archiveFile = null;
                    loadCurrent();
                });
            }
        });
    }

    private void goTo(File dir) {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        archiveFile = null;
        searchMode = false;
        selected.clear();
        Pane pane = active();
        if (dir.exists() && dir.isDirectory()) {
            pane.dir = dir;
            if (pane == paneB) {
                prefs.edit().putString("paneBDir", dir.getAbsolutePath())
                        .apply();
            }
            FileOps.pushHistory(this, dir.getAbsolutePath());
            loadPane(pane);
        } else {
            toast("Not accessible: " + dir.getAbsolutePath());
            loadPane(pane);
        }
        updateHeader();
        updateBottomBar();
    }

    // ---- drawer (animated, flat rows, storage bar) --------------------------------

    private void openDrawer() {
        buildDrawer();
        ui.animateDrawerIn(drawerPanel, drawerScrim, ui.dp(310));
    }

    private void closeDrawer() {
        if (drawerPanel.getVisibility() == View.VISIBLE) {
            ui.animateDrawerOut(drawerPanel, drawerScrim, ui.dp(310));
        }
    }

    private View drawerRow(int iconRes, String label, String sub,
                           Runnable action) {
        return ui.flatRow(iconRes, label, sub, null, ui.accent, () -> {
            closeDrawer();
            action.run();
        });
    }

    private void buildDrawer() {
        drawerPanel.removeAllViews();
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, 0, 0, ui.dp(20));

        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.HORIZONTAL);
        brand.setGravity(Gravity.CENTER_VERTICAL);
        brand.setBackgroundColor(ui.accent);
        brand.setPadding(ui.dp(18), ui.dp(20), ui.dp(18), ui.dp(16));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher);
        logo.setLayoutParams(new LinearLayout.LayoutParams(
                ui.dp(48), ui.dp(48)));
        brand.addView(logo);
        LinearLayout brandTexts = new LinearLayout(this);
        brandTexts.setOrientation(LinearLayout.VERTICAL);
        brandTexts.setPadding(ui.dp(14), 0, 0, 0);
        brandTexts.addView(ui.text("Pakra", 22, Color.WHITE, true));
        brandTexts.addView(ui.text("Files, archives, APK tools  -  V0.2.0",
                11, 0xFFFFE3D6, false));
        brand.addView(brandTexts);
        content.addView(brand);

        File internal = Environment.getExternalStorageDirectory();
        LinearLayout storageBox = new LinearLayout(this);
        storageBox.setOrientation(LinearLayout.VERTICAL);
        storageBox.setPadding(ui.dp(18), ui.dp(14), ui.dp(18), ui.dp(4));
        try {
            StatFs stat = new StatFs(internal.getAbsolutePath());
            long total = stat.getTotalBytes();
            long free = stat.getAvailableBytes();
            float fraction = total > 0 ? (float) (total - free) / total : 0f;
            storageBox.addView(ui.animatedBar(fraction, ui.accent, 8));
            TextView info = ui.text(storageInfo(internal) + "  -  "
                    + Math.round(fraction * 100) + "% used",
                    12, ui.muted, false);
            info.setPadding(0, ui.dp(6), 0, 0);
            storageBox.addView(info);
        } catch (Exception ignored) {
        }
        content.addView(storageBox);

        content.addView(ui.sectionHeader("STORAGE"));
        content.addView(drawerRow(R.drawable.ic_root, "Root", "/",
                () -> goTo(new File("/"))));
        content.addView(drawerRow(R.drawable.ic_storage, "Internal Storage",
                storageInfo(internal), () -> goTo(internal)));
        content.addView(drawerRow(R.drawable.ic_sd, "External storage",
                "SD card and USB volumes", this::showExternalStorage));
        content.addView(drawerRow(R.drawable.ic_termux, "Termux",
                "/data/data/com.termux/files/home",
                () -> goTo(new File("/data/data/com.termux/files/home"))));
        content.addView(drawerRow(R.drawable.ic_plus, "Add storage",
                "Android/data, obb, FTP, SFTP, SMB, WebDAV",
                this::showAddStorage));

        Set<String> servers = prefs.getStringSet("servers",
                Collections.emptySet());
        for (String server : servers) {
            content.addView(drawerRow(R.drawable.ic_server, server,
                    "Saved server entry",
                    () -> toast(server + ": network client is a later phase")));
        }

        content.addView(ui.sectionHeader("PLACES"));
        Object[][] places = {
                {R.drawable.ic_camera, "DCIM", "DCIM"},
                {R.drawable.ic_downloads, "Downloads", "Download"},
                {R.drawable.ic_movies, "Movies", "Movies"},
                {R.drawable.ic_music, "Music", "Music"},
                {R.drawable.ic_pictures, "Pictures", "Pictures"},
                {R.drawable.ic_screenshots, "Screenshots",
                        "Pictures/Screenshots"},
        };
        for (Object[] place : places) {
            File dir = new File(internal, (String) place[2]);
            content.addView(drawerRow((Integer) place[0],
                    (String) place[1], dir.getAbsolutePath(),
                    () -> goTo(dir)));
        }

        content.addView(ui.sectionHeader("LIBRARY"));
        content.addView(drawerRow(R.drawable.ic_bookmarks, "Bookmarks",
                FileOps.bookmarks(this).size() + " saved",
                this::showBookmarksScreen));
        content.addView(drawerRow(R.drawable.ic_recent, "Recent files", "",
                this::showRecentScreen));
        content.addView(drawerRow(R.drawable.ic_history, "History", "",
                this::showHistoryScreen));
        content.addView(drawerRow(R.drawable.ic_trash_bin, "Trash",
                FileOps.trashItems().size() + " items",
                this::showTrashScreen));

        content.addView(ui.sectionHeader("PAKRA"));
        content.addView(drawerRow(R.drawable.ic_tools, "Tools",
                "Analyzer, duplicates, batch rename and more",
                this::showToolsScreen));
        content.addView(drawerRow(R.drawable.ic_apps, "App manager",
                "Installed apps, extract APK", this::showAppManagerScreen));
        content.addView(drawerRow(R.drawable.ic_dual,
                dualPane ? "Dual pane: on" : "Dual pane: off",
                "Two folders side by side",
                () -> setDualPane(!dualPane)));
        content.addView(drawerRow(R.drawable.ic_settings, "Settings", "",
                this::showSettingsScreen));
        content.addView(drawerRow(R.drawable.ic_info, "About", "Pakra V0.2.0",
                this::showAbout));

        scroll.addView(content);
        drawerPanel.addView(scroll);
        for (int i = 0; i < content.getChildCount(); i++) {
            ui.fadeSlideIn(content.getChildAt(i), i * 22L);
        }
    }

    private void showAddStorage() {
        Ui.Sheet sheet = ui.bottomSheet(this, "Add storage", null);
        File internal = Environment.getExternalStorageDirectory();
        ui.sheetRow(sheet, R.drawable.ic_folder, "Android/data", null,
                () -> goTo(new File(internal, "Android/data")));
        ui.sheetRow(sheet, R.drawable.ic_folder, "Android/obb", null,
                () -> goTo(new File(internal, "Android/obb")));
        ui.sheetRow(sheet, R.drawable.ic_sd, "External storage", null,
                this::showExternalStorage);
        for (String kind : new String[]{"FTP server", "SFTP server",
                "SMB server", "WebDAV server"}) {
            ui.sheetRow(sheet, R.drawable.ic_server, kind, null,
                    () -> promptAddServer(kind));
        }
        sheet.dialog.show();
    }

    private void showExternalStorage() {
        File storage = new File("/storage");
        File[] volumes = storage.listFiles();
        List<File> dirs = new ArrayList<>();
        if (volumes != null) {
            for (File v : volumes) {
                if (v.isDirectory() && !"self".equals(v.getName())) {
                    dirs.add(v);
                }
            }
        }
        if (dirs.isEmpty()) {
            toast("No external storage found");
            return;
        }
        Ui.Sheet sheet = ui.bottomSheet(this, "External storage", null);
        for (File dir : dirs) {
            ui.sheetRow(sheet, R.drawable.ic_sd, dir.getName(),
                    storageInfo(dir), () -> goTo(dir));
        }
        sheet.dialog.show();
    }

    private void promptAddServer(String kind) {
        inputDialog("Add " + kind,
                "Saved as a structured storage entry. "
                        + "The network client arrives in a later phase.",
                kind + " - name or host, e.g. ftp.example.com", "",
                "Save", value -> {
                    if (value.isEmpty()) return;
                    Set<String> servers = new HashSet<>(
                            prefs.getStringSet("servers",
                                    Collections.emptySet()));
                    servers.add(kind.replace(" server", "") + ": " + value);
                    prefs.edit().putStringSet("servers", servers).apply();
                    toast("Saved " + kind + " entry");
                });
    }

    // ---- main menu / view-sort / create sheets --------------------------------

    private void showMainMenu() {
        Ui.Sheet sheet = ui.bottomSheet(this, "Pakra", currentDir()
                .getAbsolutePath());
        if (!clipboard.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_paste,
                    "Paste (" + clipboard.size() + ")",
                    clipboardCut ? "Move here" : "Copy here",
                    this::pasteClipboard);
        }
        ui.sheetRow(sheet, R.drawable.ic_select, "Multi-select",
                "Or long-press any file", () -> {
                    if (!active().items.isEmpty()) {
                        toggleSelect(active().items.get(0));
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_plus, "Create", null,
                this::showCreateSheet);
        ui.sheetRow(sheet, R.drawable.ic_sort, "View / Sort", null,
                this::showViewSortSheet);
        ui.sheetRow(sheet, R.drawable.ic_search, "Search", null,
                this::showSearchScreen);
        ui.sheetRow(sheet, R.drawable.ic_tools, "Tools", null,
                this::showToolsScreen);
        ui.sheetRow(sheet, R.drawable.ic_dual,
                dualPane ? "Dual pane: on" : "Dual pane: off", null,
                () -> setDualPane(!dualPane));
        ui.sheetRow(sheet, R.drawable.ic_eye,
                showHidden ? "Hide hidden files" : "Show hidden files", null,
                () -> {
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden).apply();
                    loadCurrent();
                });
        ui.sheetRow(sheet, R.drawable.ic_refresh, "Refresh", null,
                this::loadCurrent);
        ui.sheetRow(sheet, R.drawable.ic_settings, "Settings", null,
                this::showSettingsScreen);
        ui.sheetRow(sheet, R.drawable.ic_info, "About", "Pakra V0.2.0",
                this::showAbout);
        ui.sheetRowTinted(sheet, R.drawable.ic_close, "Exit", null,
                ui.danger, this::finish);
        sheet.dialog.show();
    }

    private void showViewSortSheet() {
        Ui.Sheet sheet = ui.bottomSheet(this, "View and sort", null);
        sheet.content.addView(ui.sectionHeader("VIEW"));
        String[] views = {"Detailed", "Compact", "Grid"};
        int[] viewIcons = {R.drawable.ic_list, R.drawable.ic_list,
                R.drawable.ic_grid};
        for (int i = 0; i < views.length; i++) {
            final int mode = i;
            sheet.content.addView(ui.flatRow(viewIcons[i], views[i], null,
                    viewMode == mode ? "✓" : null, ui.accent, () -> {
                        sheet.dismiss();
                        viewMode = mode;
                        prefs.edit().putInt("viewMode", viewMode).apply();
                        applyViewMode(true);
                    }));
        }
        sheet.content.addView(ui.sectionHeader("SORT"));
        String[] sorts = {"Name", "Size", "Date", "Type"};
        for (int i = 0; i < sorts.length; i++) {
            final int mode = i;
            sheet.content.addView(ui.flatRow(R.drawable.ic_sort, sorts[i],
                    null, sortMode == mode ? "✓" : null, ui.accent, () -> {
                        sheet.dismiss();
                        sortMode = mode;
                        prefs.edit().putInt("sortMode", sortMode).apply();
                        loadCurrent();
                    }));
        }
        sheet.content.addView(ui.flatRow(R.drawable.ic_arrow_up,
                "Descending", null, sortDesc ? "On" : "Off", ui.accent,
                () -> {
                    sheet.dismiss();
                    sortDesc = !sortDesc;
                    prefs.edit().putBoolean("sortDesc", sortDesc).apply();
                    loadCurrent();
                }));
        sheet.content.addView(ui.flatRow(R.drawable.ic_eye, "Hidden files",
                null, showHidden ? "Shown" : "Hidden", ui.accent, () -> {
                    sheet.dismiss();
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden).apply();
                    loadCurrent();
                }));
        sheet.dialog.show();
    }

    private void showCreateSheet() {
        if (archiveFile != null) {
            String kind = ArchiveTools.archiveKind(archiveFile);
            if (kind.equals("zip") || kind.equals("apk")) {
                startInject(null);
            } else {
                toast("Inject is available for ZIP and APK archives");
            }
            return;
        }
        Ui.Sheet sheet = ui.bottomSheet(this, "Create",
                currentDir().getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_new_folder, "New folder", null,
                () -> promptCreate(true));
        ui.sheetRow(sheet, R.drawable.ic_new_file, "New file",
                "Language icon applies automatically",
                () -> promptCreate(false));
        ui.sheetRow(sheet, R.drawable.ic_compress,
                selected.isEmpty() ? "Compress this folder"
                        : "Compress selected (" + selected.size() + ")",
                "ZIP, TAR.GZ, 7Z, TAR.XZ and more",
                this::showCompressDialog);
        if (!clipboard.isEmpty()) {
            ui.sheetRow(sheet, R.drawable.ic_paste,
                    "Paste (" + clipboard.size() + ")", null,
                    this::pasteClipboard);
        }
        ui.sheetRow(sheet, R.drawable.ic_bookmark, "Bookmark this folder",
                null, () -> {
                    boolean added = FileOps.toggleBookmark(this,
                            currentDir().getAbsolutePath());
                    toast(added ? "Bookmarked" : "Bookmark removed");
                });
        sheet.dialog.show();
    }

    private void promptCreate(boolean folder) {
        inputDialog(folder ? "New folder" : "New file", null,
                folder ? "Folder name" : "File name, e.g. main.py", "",
                "Create", name -> {
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File target = new File(currentDir(), name);
                    io.execute(() -> {
                        try {
                            boolean ok = folder ? target.mkdirs()
                                    : target.createNewFile();
                            uiHandler.post(() -> {
                                toast(ok ? "Created " + name
                                        : "Already exists");
                                loadCurrent();
                                if (ok && !folder && isTextLike(target)) {
                                    openEditor(target);
                                }
                            });
                        } catch (IOException e) {
                            uiHandler.post(() -> toast(
                                    "Failed: " + e.getMessage()));
                        }
                    });
                });
    }

    private void showPathDialog() {
        if (archiveFile != null) return;
        inputDialog("Go to path", null, "/storage/emulated/0",
                currentDir().getAbsolutePath(), "Go", value -> {
                    File dir = new File(value);
                    if (dir.isDirectory()) {
                        goTo(dir);
                    } else if (dir.isFile()) {
                        goTo(dir.getParentFile());
                    } else {
                        toast("Path not found");
                    }
                });
    }

    private void showAbout() {
        infoDialog("Pakra V0.2.0",
                "Advanced file manager, archiver and APK tools.\n\n"
                        + "V0.2 huge rich build: flat professional UI with "
                        + "animations everywhere, long-press context menus, "
                        + "thumbnails and APK icons, breadcrumb and storage "
                        + "bar, code editor with syntax highlighting, hex "
                        + "viewer, image viewer with EXIF, ZIP / TAR / "
                        + "TAR.GZ / TAR.BZ2 / TAR.XZ / 7Z archives, storage "
                        + "analyzer, duplicate and large-file finders, batch "
                        + "rename, checksums, empty-folder cleaner, trash "
                        + "with restore, bookmarks, history, recent files, "
                        + "app manager, dual pane, content grep search, and "
                        + "automatic coding-language icons for all major "
                        + "languages.\n\n"
                        + "Later phases: network storage clients, APK "
                        + "re-signing, manifest/dex editors, root and "
                        + "Shizuku tools.\n\n"
                        + "Powered by J4K iTeach, Inc.");
    }

    // ---- item click / long-press context menu -----------------------------------

    private void onItemClick(Item item) {
        if (item.entry != null) {
            showEntrySheet(item);
            return;
        }
        if (!selected.isEmpty()) {
            toggleSelect(item);
            return;
        }
        openItem(item);
    }

    private void openItem(Item item) {
        File file = item.file;
        if (file == null) return;
        if (file.isDirectory()) {
            searchMode = false;
            FileOps.pushHistory(this, file.getAbsolutePath());
            active().dir = file;
            if (active() == paneB) {
                prefs.edit().putString("paneBDir", file.getAbsolutePath())
                        .apply();
            }
            loadPane(active());
            updateHeader();
            return;
        }
        FileOps.pushRecent(this, file.getAbsolutePath());
        String kind = ArchiveTools.archiveKind(file);
        if (kind.equals("apk")) {
            showApkSheet(file);
        } else if (ArchiveTools.isArchive(file)) {
            showArchiveSheet(file);
        } else if (Thumbs.isImage(file.getName())) {
            openImageViewer(file);
        } else if (isTextLike(file)) {
            openEditor(file);
        } else {
            openFileExternal(file);
        }
    }

    /** Long-press: haptic + scale already applied by caller. */
    private void onItemLongPress(Item item) {
        if (item.entry != null) {
            showEntrySheet(item);
            return;
        }
        if (!selected.isEmpty()) {
            toggleSelect(item);
            return;
        }
        showFileContextSheet(item.file);
    }

    private void showFileContextSheet(final File file) {
        String subtitle = file.isDirectory()
                ? FileOps.folderChildCount(file) + " items  -  "
                        + file.getAbsolutePath()
                : FileOps.formatSize(file.length()) + "  -  "
                        + file.getAbsolutePath();
        Ui.Sheet sheet = ui.bottomSheet(this, file.getName(), subtitle);
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open", null,
                () -> openItem(new Item(file)));
        if (!file.isDirectory()) {
            ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with", null,
                    () -> openFileExternal(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_select, "Select",
                "Enter multi-select", () -> toggleSelect(new Item(file)));
        ui.sheetRow(sheet, R.drawable.ic_copy, "Copy", null,
                () -> setClipboard(Collections.singletonList(file), false));
        ui.sheetRow(sheet, R.drawable.ic_move, "Move / Cut", null,
                () -> setClipboard(Collections.singletonList(file), true));
        if (dualPane) {
            Pane other = active() == paneA ? paneB : paneA;
            ui.sheetRow(sheet, R.drawable.ic_dual,
                    "Copy to other pane", other.dir.getAbsolutePath(),
                    () -> copyMoveTo(
                            Collections.singletonList(file), other.dir, false));
            ui.sheetRow(sheet, R.drawable.ic_dual,
                    "Move to other pane", other.dir.getAbsolutePath(),
                    () -> copyMoveTo(
                            Collections.singletonList(file), other.dir, true));
        }
        ui.sheetRow(sheet, R.drawable.ic_rename, "Rename", null,
                () -> promptRename(file));
        ui.sheetRow(sheet, R.drawable.ic_share, "Share", null,
                () -> shareFiles(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_compress, "Compress",
                "ZIP, TAR.GZ, 7Z and more", () -> {
                    selected.clear();
                    selected.add(file.getAbsolutePath());
                    showCompressDialog();
                });
        if (ArchiveTools.isArchive(file)) {
            ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here", null,
                    () -> extractArchive(file, file.getParentFile()));
            ui.sheetRow(sheet, R.drawable.ic_folder_open, "Browse contents",
                    null, () -> browseArchive(file));
            ui.sheetRow(sheet, R.drawable.ic_test_archive, "Test archive",
                    null, () -> testArchive(file));
        }
        if (!file.isDirectory() && isTextLike(file)) {
            ui.sheetRow(sheet, R.drawable.ic_edit, "Edit",
                    "Code editor with syntax highlighting",
                    () -> openEditor(file));
        }
        if (!file.isDirectory()) {
            ui.sheetRow(sheet, R.drawable.ic_hex, "Hex view", null,
                    () -> openHex(file));
            ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum",
                    "MD5, SHA-1, SHA-256, SHA-512",
                    () -> showChecksum(file));
        }
        if (ArchiveTools.archiveKind(file).equals("apk")) {
            ui.sheetRow(sheet, R.drawable.ic_apk, "APK tools",
                    "Info, browse, inject, install",
                    () -> showApkSheet(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_copy_path, "Copy path", null,
                () -> copyToClipboard(file.getAbsolutePath()));
        boolean bookmarked = FileOps.isBookmarked(this,
                file.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_bookmark,
                bookmarked ? "Remove bookmark" : "Add bookmark", null, () -> {
                    boolean added = FileOps.toggleBookmark(this,
                            file.getAbsolutePath());
                    toast(added ? "Bookmarked" : "Bookmark removed");
                });
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRowTinted(sheet, R.drawable.ic_trash, "Delete",
                "Moves to Pakra trash", ui.danger,
                () -> confirmTrash(Collections.singletonList(file)));
        sheet.dialog.show();
    }

    private void openEditor(File file) {
        Intent intent = new Intent(this, EditorActivity.class);
        intent.putExtra(EditorActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openHex(File file) {
        Intent intent = new Intent(this, HexActivity.class);
        intent.putExtra(HexActivity.EXTRA_PATH, file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private void openImageViewer(File file) {
        Intent intent = new Intent(this, ImageViewerActivity.class);
        intent.putExtra(ImageViewerActivity.EXTRA_PATH,
                file.getAbsolutePath());
        startActivity(intent);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- selection ------------------------------------------------------------------

    private void toggleSelect(Item item) {
        if (item.file == null) return;
        String path = item.file.getAbsolutePath();
        if (selected.contains(path)) selected.remove(path);
        else selected.add(path);
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private List<File> selectedFiles() {
        List<File> files = new ArrayList<>();
        for (String path : selected) files.add(new File(path));
        return files;
    }

    private void updateBottomBar() {
        boolean wasVisible = bottomBar.getVisibility() == View.VISIBLE;
        bottomBar.removeAllViews();
        if (!selected.isEmpty()) {
            long total = 0;
            for (File f : selectedFiles()) {
                if (f.isFile()) total += f.length();
            }
            TextView count = ui.text(selected.size() + " selected\n"
                    + FileOps.formatSize(total), 11, ui.text, true);
            count.setPadding(ui.dp(8), 0, ui.dp(4), 0);
            bottomBar.addView(count);
            HorizontalScrollView scroll = new HorizontalScrollView(this);
            scroll.setHorizontalScrollBarEnabled(false);
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            actions.setGravity(Gravity.CENTER_VERTICAL);
            addBarAction(actions, R.drawable.ic_copy, "Copy",
                    () -> setClipboard(selectedFiles(), false));
            addBarAction(actions, R.drawable.ic_move, "Move",
                    () -> setClipboard(selectedFiles(), true));
            if (dualPane) {
                Pane other = active() == paneA ? paneB : paneA;
                addBarAction(actions, R.drawable.ic_dual, "To pane",
                        () -> copyMoveTo(selectedFiles(), other.dir, false));
            }
            addBarAction(actions, R.drawable.ic_compress, "Compress",
                    this::showCompressDialog);
            addBarAction(actions, R.drawable.ic_share, "Share",
                    () -> shareFiles(selectedFiles()));
            addBarAction(actions, R.drawable.ic_select_all, "All",
                    this::selectAll);
            addBarAction(actions, R.drawable.ic_select_invert, "Invert",
                    this::invertSelection);
            addBarAction(actions, R.drawable.ic_batch, "Rename",
                    this::showBatchRename);
            addBarAction(actions, R.drawable.ic_properties, "Info",
                    () -> showProperties(selectedFiles()));
            addBarAction(actions, R.drawable.ic_trash, "Delete",
                    () -> confirmTrash(selectedFiles()));
            addBarAction(actions, R.drawable.ic_close, "Clear", () -> {
                selected.clear();
                active().adapter.notifyDataSetChanged();
                updateBottomBar();
                updateSummary();
            });
            scroll.addView(actions);
            bottomBar.addView(scroll, new LinearLayout.LayoutParams(
                    0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            if (!wasVisible) ui.slideBarIn(bottomBar);
            else bottomBar.setVisibility(View.VISIBLE);
        } else if (!clipboard.isEmpty() && archiveFile == null) {
            TextView count = ui.text(clipboard.size()
                    + (clipboardCut ? " to move" : " to copy"),
                    13, ui.text, true);
            count.setPadding(ui.dp(10), 0, ui.dp(6), 0);
            bottomBar.addView(count);
            addBarAction(bottomBar, R.drawable.ic_paste, "Paste here",
                    this::pasteClipboard);
            addBarAction(bottomBar, R.drawable.ic_close, "Cancel", () -> {
                clipboard.clear();
                updateBottomBar();
            });
            if (!wasVisible) ui.slideBarIn(bottomBar);
            else bottomBar.setVisibility(View.VISIBLE);
        } else if (wasVisible) {
            ui.slideBarOut(bottomBar);
        } else {
            bottomBar.setVisibility(View.GONE);
        }
    }

    private void addBarAction(LinearLayout parent, int iconRes, String label,
                              Runnable action) {
        LinearLayout button = new LinearLayout(this);
        button.setOrientation(LinearLayout.VERTICAL);
        button.setGravity(Gravity.CENTER);
        button.setPadding(ui.dp(10), ui.dp(6), ui.dp(10), ui.dp(6));
        button.setBackground(ui.ripple());
        button.setClickable(true);
        button.addView(ui.icon(iconRes, 22, ui.accent));
        TextView text = ui.text(label, 10, ui.text, false);
        text.setGravity(Gravity.CENTER);
        button.addView(text);
        button.setOnClickListener(v -> action.run());
        ui.pressable(button);
        parent.addView(button);
    }

    private void selectAll() {
        for (Item item : active().items) {
            if (item.file != null) {
                selected.add(item.file.getAbsolutePath());
            }
        }
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private void invertSelection() {
        Set<String> next = new LinkedHashSet<>();
        for (Item item : active().items) {
            if (item.file != null
                    && !selected.contains(item.file.getAbsolutePath())) {
                next.add(item.file.getAbsolutePath());
            }
        }
        selected.clear();
        selected.addAll(next);
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
    }

    private void setClipboard(List<File> files, boolean cut) {
        clipboard.clear();
        clipboard.addAll(files);
        clipboardCut = cut;
        selected.clear();
        active().adapter.notifyDataSetChanged();
        updateBottomBar();
        updateSummary();
        toast(cut ? "Cut - open a folder and Paste"
                : "Copied - open a folder and Paste");
    }

    private void pasteClipboard() {
        copyMoveTo(new ArrayList<>(clipboard), currentDir(), clipboardCut);
        clipboard.clear();
    }

    private void copyMoveTo(List<File> sources, File destDir, boolean move) {
        runWithProgress(move ? "Moving..." : "Copying...", () -> {
            for (File source : sources) {
                if (source.getAbsolutePath().equals(destDir.getAbsolutePath())
                        || destDir.getAbsolutePath().startsWith(
                                source.getAbsolutePath() + File.separator)) {
                    throw new IOException("Cannot copy a folder into itself");
                }
                File dest = ZipTools.uniqueFile(
                        new File(destDir, source.getName()));
                if (move) FileOps.move(source, dest);
                else FileOps.copyRecursive(source, dest);
            }
            selected.clear();
            return (move ? "Moved " : "Copied ") + sources.size()
                    + " item(s) to " + destDir.getName();
        });
    }

    private void confirmTrash(List<File> files) {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        confirmDialog("Delete " + files.size() + " item(s)?",
                "Items move to Pakra trash and can be restored. "
                        + "Permanent delete is inside Trash.",
                "Delete", () -> runWithProgress("Moving to trash...", () -> {
                    for (File f : files) FileOps.moveToTrash(f);
                    selected.clear();
                    return "Moved " + files.size() + " item(s) to trash";
                }));
    }

    private void promptRename(File file) {
        inputDialog("Rename", null, "New name", file.getName(), "Rename",
                name -> {
                    if (name.isEmpty() || name.contains("/")) {
                        toast("Invalid name");
                        return;
                    }
                    File dest = new File(file.getParentFile(), name);
                    io.execute(() -> {
                        boolean ok = !dest.exists() && file.renameTo(dest);
                        uiHandler.post(() -> {
                            toast(ok ? "Renamed to " + name
                                    : "Rename failed");
                            selected.clear();
                            loadCurrent();
                        });
                    });
                });
    }

    private void showProperties(List<File> files) {
        io.execute(() -> {
            long total = 0;
            int count = 0;
            for (File f : files) {
                total += FileOps.sizeRecursive(f);
                count += FileOps.countRecursive(f);
            }
            StringBuilder sb = new StringBuilder();
            if (files.size() == 1) {
                File f = files.get(0);
                sb.append("Name: ").append(f.getName()).append('\n');
                sb.append("Path: ").append(f.getAbsolutePath()).append('\n');
                LanguageIcons.Badge badge = LanguageIcons.forFile(f.getName());
                sb.append("Type: ").append(f.isDirectory() ? "Folder"
                        : badge != null ? badge.language
                                : category(f.getName())).append('\n');
                sb.append("Modified: ")
                        .append(FileOps.formatDate(f.lastModified()))
                        .append('\n');
                sb.append("Permissions: ")
                        .append(f.canRead() ? "r" : "-")
                        .append(f.canWrite() ? "w" : "-")
                        .append(f.canExecute() ? "x" : "-").append('\n');
                sb.append("Bookmarked: ")
                        .append(FileOps.isBookmarked(this,
                                f.getAbsolutePath()) ? "yes" : "no")
                        .append('\n');
            } else {
                sb.append(files.size()).append(" items\n");
            }
            sb.append("Size: ").append(FileOps.formatSize(total))
                    .append(" (").append(total).append(" bytes)\n");
            sb.append("Files: ").append(count);
            String message = sb.toString();
            uiHandler.post(() -> infoDialog("Properties", message));
        });
    }

    private void showChecksum(File file) {
        runWithProgress("Computing checksums...", () -> {
            StringBuilder sb = new StringBuilder();
            for (String algorithm : new String[]{"MD5", "SHA-1",
                    "SHA-256", "SHA-512"}) {
                sb.append(algorithm).append(":\n")
                        .append(FileOps.checksum(file, algorithm))
                        .append("\n\n");
            }
            String message = sb.toString().trim();
            uiHandler.post(() -> {
                LinearLayout content = dialogContent(
                        "Checksum - " + file.getName(), null);
                ScrollView scroll = new ScrollView(this);
                TextView body = ui.text(message, 12, ui.text, false);
                body.setTypeface(Typeface.MONOSPACE);
                body.setTextIsSelectable(true);
                body.setPadding(0, ui.dp(8), 0, ui.dp(8));
                scroll.addView(body);
                content.addView(scroll);
                Dialog dialog = ui.centerDialog(this, content);
                addDialogActions(content, dialog,
                        new String[]{"Close", "Copy SHA-256"},
                        new Runnable[]{null, () -> io.execute(() -> {
                            try {
                                String hash = FileOps.checksum(file, "SHA-256");
                                uiHandler.post(() -> copyToClipboard(hash));
                            } catch (Exception e) {
                                uiHandler.post(() -> toast(
                                        "Checksum failed"));
                            }
                        })});
                dialog.show();
            });
            return null;
        });
    }

    private void shareFiles(List<File> files) {
        try {
            if (files.size() == 1) {
                File file = files.get(0);
                Intent intent = new Intent(Intent.ACTION_SEND);
                intent.setType(PakraProvider.mimeFor(file.getName()));
                intent.putExtra(Intent.EXTRA_STREAM,
                        PakraProvider.uriFor(file));
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(Intent.createChooser(intent,
                        "Share " + file.getName()));
            } else {
                ArrayList<Uri> uris = new ArrayList<>();
                for (File f : files) {
                    if (f.isFile()) uris.add(PakraProvider.uriFor(f));
                }
                Intent intent = new Intent(Intent.ACTION_SEND_MULTIPLE);
                intent.setType("*/*");
                intent.putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris);
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
                startActivity(Intent.createChooser(intent,
                        "Share " + uris.size() + " files"));
            }
        } catch (Exception e) {
            toast("No app can share these files");
        }
    }

    private void openFileExternal(File file) {
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW);
            intent.setDataAndType(PakraProvider.uriFor(file),
                    PakraProvider.mimeFor(file.getName()));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent,
                    "Open " + file.getName()));
        } catch (Exception e) {
            toast("No app can open this file");
        }
    }

    private void copyToClipboard(String value) {
        ClipboardManager clipboard = (ClipboardManager)
                getSystemService(CLIPBOARD_SERVICE);
        if (clipboard != null) {
            clipboard.setPrimaryClip(ClipData.newPlainText("Pakra", value));
            toast("Copied");
        }
    }

    // ---- archives -----------------------------------------------------------------

    private void browseArchive(File file) {
        archiveFile = file;
        searchMode = false;
        selected.clear();
        loadArchive(active());
        updateHeader();
        updateBottomBar();
    }

    private void showArchiveSheet(final File file) {
        String kind = ArchiveTools.archiveKind(file);
        Ui.Sheet sheet = ui.bottomSheet(this, file.getName(),
                kind.toUpperCase(Locale.ROOT) + " archive  -  "
                        + FileOps.formatSize(file.length()));
        if (ArchiveTools.canBrowse(file)) {
            ui.sheetRow(sheet, R.drawable.ic_folder_open, "Browse contents",
                    null, () -> browseArchive(file));
        }
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here", null,
                () -> extractArchive(file, file.getParentFile()));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract to folder", null,
                () -> extractArchive(file, new File(file.getParentFile(),
                        FileOps.stem(file.getName()
                                .replaceAll("(?i)\\.tar$", "")))));
        ui.sheetRow(sheet, R.drawable.ic_test_archive, "Test archive", null,
                () -> testArchive(file));
        ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum", null,
                () -> showChecksum(file));
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with", null,
                () -> openFileExternal(file));
        sheet.dialog.show();
    }

    private void extractArchive(File file, File destDir) {
        runWithProgress("Extracting...", () -> {
            int count = ArchiveTools.extract(file, destDir);
            return "Extracted " + count + " file(s) to " + destDir.getName();
        });
    }

    private void testArchive(File file) {
        runWithProgress("Testing archive...", () -> {
            int count = ArchiveTools.testArchive(file);
            return "Archive OK: " + count + " entries verified";
        });
    }

    private void showCompressDialog() {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        List<File> sources = selected.isEmpty()
                ? Collections.singletonList(currentDir()) : selectedFiles();
        String base = sources.size() == 1
                ? FileOps.stem(sources.get(0).getName()) : "archive";
        String[] formats = {"zip", "tar.gz", "7z", "tar", "tar.xz",
                "tar.bz2"};
        String[] labels = {"ZIP", "TAR.GZ", "7Z", "TAR", "TAR.XZ",
                "TAR.BZ2"};
        LinearLayout content = dialogContent("Compress",
                sources.size() + " item(s) from "
                        + currentDir().getAbsolutePath());
        EditText nameInput = plainInput("Archive name", base);
        content.addView(nameInput);
        content.addView(ui.divider());
        final String[] chosen = {"zip"};
        LinearLayout formatRows = new LinearLayout(this);
        formatRows.setOrientation(LinearLayout.VERTICAL);
        content.addView(formatRows);
        Dialog dialog = ui.centerDialog(this, content);
        Runnable rebuildFormats = () -> {
            formatRows.removeAllViews();
            for (int i = 0; i < formats.length; i++) {
                final String format = formats[i];
                formatRows.addView(ui.flatRow(R.drawable.ic_archive,
                        labels[i], "." + format,
                        chosen[0].equals(format) ? "✓" : " ", ui.accent,
                        () -> {
                            chosen[0] = format;
                            // Rebuild check marks in place.
                            for (int j = 0; j < formatRows.getChildCount();
                                 j++) {
                                View row = formatRows.getChildAt(j);
                                if (row instanceof LinearLayout) {
                                    LinearLayout rowLayout =
                                            (LinearLayout) row;
                                    View last = rowLayout.getChildAt(
                                            rowLayout.getChildCount() - 1);
                                    if (last instanceof TextView) {
                                        ((TextView) last).setText(
                                                formats[j].equals(format)
                                                        ? "✓" : "");
                                    }
                                }
                            }
                        }));
            }
        };
        rebuildFormats.run();
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Compress"},
                new Runnable[]{null, () -> {
                    String name = nameInput.getText().toString().trim();
                    if (name.isEmpty()) name = base;
                    String format = chosen[0];
                    if (!name.toLowerCase(Locale.ROOT)
                            .endsWith("." + format)) {
                        name = FileOps.stem(name) + "." + format;
                    }
                    File dest = ZipTools.uniqueFile(
                            new File(currentDir(), name));
                    List<File> finalSources = new ArrayList<>(sources);
                    runWithProgress("Compressing...", () -> {
                        ArchiveTools.createArchive(finalSources, dest, format);
                        selected.clear();
                        return "Created " + dest.getName() + " ("
                                + FileOps.formatSize(dest.length()) + ")";
                    });
                }});
        dialog.show();
    }

    // ---- APK tools ------------------------------------------------------------------

    private void showApkSheet(final File file) {
        Ui.Sheet sheet = ui.bottomSheet(this, file.getName(),
                "APK  -  " + FileOps.formatSize(file.length()));
        ui.sheetRow(sheet, R.drawable.ic_info, "APK info",
                "Package, version, SDK, permissions, signature",
                () -> showApkInfo(file));
        ui.sheetRow(sheet, R.drawable.ic_folder_open, "Browse contents",
                "Inject, replace or remove entries",
                () -> browseArchive(file));
        ui.sheetRow(sheet, R.drawable.ic_install, "Install", null,
                () -> installApk(file));
        ui.sheetRow(sheet, R.drawable.ic_extract, "Extract here", null,
                () -> extractArchive(file, file.getParentFile()));
        ui.sheetRow(sheet, R.drawable.ic_test_archive, "Test archive", null,
                () -> testArchive(file));
        ui.sheetRow(sheet, R.drawable.ic_checksum, "Checksum", null,
                () -> showChecksum(file));
        ui.sheetRow(sheet, R.drawable.ic_properties, "Properties", null,
                () -> showProperties(Collections.singletonList(file)));
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open with", null,
                () -> openFileExternal(file));
        sheet.dialog.show();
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
                        | PackageManager.GET_ACTIVITIES
                        | PackageManager.GET_SERVICES
                        | PackageManager.GET_RECEIVERS
                        | PackageManager.GET_PROVIDERS;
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
                    sb.append("Package: ").append(info.packageName)
                            .append('\n');
                    long versionCode = Build.VERSION.SDK_INT >= 28
                            ? info.getLongVersionCode() : info.versionCode;
                    sb.append("Version: ").append(info.versionName)
                            .append(" (").append(versionCode).append(")\n");
                    if (info.applicationInfo != null) {
                        ApplicationInfo app = info.applicationInfo;
                        app.sourceDir = file.getAbsolutePath();
                        app.publicSourceDir = file.getAbsolutePath();
                        sb.append("Label: ")
                                .append(app.loadLabel(getPackageManager()))
                                .append('\n');
                        sb.append("Min SDK: ").append(app.minSdkVersion)
                                .append('\n');
                        sb.append("Target SDK: ")
                                .append(app.targetSdkVersion).append('\n');
                    }
                    sb.append("Size: ")
                            .append(FileOps.formatSize(file.length()))
                            .append('\n');
                    String[] perms = info.requestedPermissions;
                    sb.append("\nPermissions (")
                            .append(perms == null ? 0 : perms.length)
                            .append("):\n");
                    if (perms != null) {
                        for (String p : perms) {
                            sb.append("  ").append(p).append('\n');
                        }
                    }
                    appendComponents(sb, "Activities", info.activities);
                    appendComponents(sb, "Services", info.services);
                    appendComponents(sb, "Receivers", info.receivers);
                    if (info.providers != null) {
                        sb.append("\nProviders (")
                                .append(info.providers.length).append("):\n");
                        int shown = Math.min(info.providers.length, 20);
                        for (int i = 0; i < shown; i++) {
                            sb.append("  ").append(info.providers[i].name)
                                    .append('\n');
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
            uiHandler.post(() -> infoDialog(file.getName(), finalMessage));
        });
    }

    private void appendComponents(StringBuilder sb, String label,
                                  android.content.pm.ComponentInfo[] items) {
        sb.append('\n').append(label).append(" (")
                .append(items == null ? 0 : items.length).append("):\n");
        if (items != null) {
            int shown = Math.min(items.length, 30);
            for (int i = 0; i < shown; i++) {
                sb.append("  ").append(items[i].name).append('\n');
            }
            if (items.length > shown) {
                sb.append("  ... and ").append(items.length - shown)
                        .append(" more\n");
            }
        }
    }

    private String signatureHash(PackageInfo info) {
        try {
            Signature[] signatures;
            if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
                signatures = info.signingInfo.getApkContentsSigners();
            } else {
                signatures = info.signatures;
            }
            if (signatures == null || signatures.length == 0) return "none";
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(signatures[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : hash) {
                sb.append(String.format(Locale.ROOT, "%02X", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "unavailable";
        }
    }

    // ---- archive entries / inject ------------------------------------------------------

    private void showEntrySheet(Item item) {
        ZipTools.EntryInfo entry = item.entry;
        String kind = ArchiveTools.archiveKind(archiveFile);
        boolean zipLike = kind.equals("zip") || kind.equals("apk");
        Ui.Sheet sheet = ui.bottomSheet(this, entry.name,
                entry.directory ? "Folder in archive"
                        : FileOps.formatSize(entry.size) + "  -  compressed "
                        + FileOps.formatSize(entry.compressedSize));
        if (!entry.directory) {
            ui.sheetRow(sheet, R.drawable.ic_extract, "Extract entry", null,
                    () -> {
                        File archive = archiveFile;
                        runWithProgress("Extracting entry...", () -> {
                            File out = ArchiveTools.extractEntry(archive,
                                    entry.name, currentDir());
                            return "Extracted " + out.getName();
                        });
                    });
            ui.sheetRow(sheet, R.drawable.ic_eye, "View as text", null,
                    () -> viewEntryText(entry));
            if (zipLike) {
                ui.sheetRow(sheet, R.drawable.ic_edit,
                        "Replace / inject file", null,
                        () -> startInject(entry.name));
            }
        }
        if (zipLike) {
            ui.sheetRow(sheet, R.drawable.ic_plus, "Add new entry", null,
                    () -> startInject(null));
            ui.sheetRowTinted(sheet, R.drawable.ic_trash, "Remove entry",
                    "Writes a modified copy", ui.danger,
                    () -> confirmRemoveEntry(entry));
        }
        ui.sheetRow(sheet, R.drawable.ic_properties, "Entry properties",
                null, () -> infoDialog(entry.name,
                        "Size: " + FileOps.formatSize(entry.size)
                                + "\nCompressed: "
                                + FileOps.formatSize(entry.compressedSize)
                                + "\nArchive: " + archiveFile.getName()));
        sheet.dialog.show();
    }

    private void viewEntryText(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        io.execute(() -> {
            String text;
            try {
                text = ArchiveTools.readEntryText(archive, entry.name,
                        200 * 1024);
            } catch (IOException e) {
                text = "Cannot read entry: " + e.getMessage();
            }
            String finalText = text;
            uiHandler.post(() -> infoDialog(entry.name, finalText));
        });
    }

    private void confirmRemoveEntry(ZipTools.EntryInfo entry) {
        File archive = archiveFile;
        confirmDialog("Remove entry?",
                entry.name + "\n\nA modified copy is written beside the "
                        + "original; the original stays untouched. Modified "
                        + "APKs need re-signing before install (later phase).",
                "Delete", () -> runWithProgress("Writing modified copy...",
                        () -> {
                            File out = ZipTools.rewrite(archive,
                                    Collections.singleton(entry.name),
                                    null, null);
                            return "Created " + out.getName();
                        }));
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
    protected void onActivityResult(int requestCode, int resultCode,
                                    Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_INJECT || resultCode != RESULT_OK
                || data == null || data.getData() == null
                || pendingInjectArchive == null) {
            return;
        }
        Uri uri = data.getData();
        File archive = pendingInjectArchive;
        String entryName = pendingInjectEntry;
        runWithProgress("Injecting...", () -> {
            String pickedName = queryDisplayName(uri);
            File temp = new File(getCacheDir(),
                    "inject_" + System.currentTimeMillis());
            try (InputStream in = new BufferedInputStream(
                    getContentResolver().openInputStream(uri));
                 OutputStream out = new BufferedOutputStream(
                         new FileOutputStream(temp))) {
                byte[] buffer = new byte[128 * 1024];
                int n;
                while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            }
            String targetEntry = entryName != null ? entryName : pickedName;
            File out = ZipTools.rewrite(archive, Collections.emptySet(),
                    targetEntry, temp);
            temp.delete();
            return "Injected " + targetEntry + " into " + out.getName()
                    + " (re-sign modified APKs before install)";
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

    // ---- background work with animated progress -----------------------------------------

    private interface Work {
        String run() throws Exception;
    }

    private void runWithProgress(String label, Work work) {
        LinearLayout content = dialogContent(label, null);
        ProgressBar bar = new ProgressBar(this);
        bar.setIndeterminate(true);
        bar.getIndeterminateDrawable().setColorFilter(ui.accent,
                android.graphics.PorterDuff.Mode.SRC_IN);
        LinearLayout barHolder = new LinearLayout(this);
        barHolder.setGravity(Gravity.CENTER);
        barHolder.setPadding(0, ui.dp(16), 0, ui.dp(16));
        barHolder.addView(bar, new LinearLayout.LayoutParams(
                ui.dp(48), ui.dp(48)));
        content.addView(barHolder);
        Dialog dialog = ui.centerDialog(this, content);
        dialog.setCancelable(false);
        dialog.show();
        ui.pulse(barHolder);
        io.execute(() -> {
            String result;
            try {
                result = work.run();
            } catch (Exception e) {
                result = "Failed: " + e.getMessage();
            }
            String finalResult = result;
            uiHandler.post(() -> {
                dialog.dismiss();
                if (finalResult != null) toast(finalResult);
                loadCurrent();
                if (dualPane) loadPane(paneB);
                updateBottomBar();
            });
        });
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    // ---- overlay screen framework -----------------------------------------------------

    private LinearLayout overlayScreen(String title, String subtitle) {
        overlayHolder.removeAllViews();
        LinearLayout screen = new LinearLayout(this);
        screen.setOrientation(LinearLayout.VERTICAL);
        screen.setBackgroundColor(ui.bg);

        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        top.setBackgroundColor(ui.headerBg);
        top.setPadding(ui.dp(4), ui.dp(6), ui.dp(4), ui.dp(6));
        top.addView(iconButton(R.drawable.ic_back, "Back",
                this::overlayBack));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView titleView = ui.text(title, 18, ui.text, true);
        titleView.setSingleLine(true);
        titles.addView(titleView);
        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = ui.text(subtitle, 11, ui.muted, false);
            sub.setSingleLine(true);
            titles.addView(sub);
        }
        top.addView(titles);
        screen.addView(top);
        screen.addView(ui.divider());

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(0, ui.dp(6), 0, ui.dp(24));
        scroll.addView(content);
        screen.addView(scroll);

        overlayHolder.addView(screen, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));
        boolean wasHidden = overlayHolder.getVisibility() != View.VISIBLE;
        overlayHolder.setVisibility(View.VISIBLE);
        fab.setVisibility(View.GONE);
        if (wasHidden && ui.animations) {
            overlayHolder.setTranslationX(ui.dp(80));
            overlayHolder.setAlpha(0f);
            overlayHolder.animate().translationX(0).alpha(1f)
                    .setDuration(340).start();
        } else {
            ui.fadeInScreen(screen);
        }
        return content;
    }

    private void overlayBack() {
        if (!overlayBackStack.isEmpty()) {
            Runnable previous = overlayBackStack.remove(
                    overlayBackStack.size() - 1);
            previous.run();
            return;
        }
        closeOverlay();
    }

    private void closeOverlay() {
        overlayBackStack.clear();
        if (ui.animations) {
            overlayHolder.animate().translationX(ui.dp(80)).alpha(0f)
                    .setDuration(260)
                    .withEndAction(() -> {
                        overlayHolder.setVisibility(View.GONE);
                        overlayHolder.setTranslationX(0);
                        overlayHolder.setAlpha(1f);
                        fab.setVisibility(View.VISIBLE);
                        ui.scalePop(fab);
                    }).start();
        } else {
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        loadCurrent();
    }

    private void pushOverlay(Runnable currentScreen) {
        overlayBackStack.add(currentScreen);
    }

    private TextView overlayNote(LinearLayout content, String message) {
        TextView note = ui.text(message, 13, ui.muted, false);
        note.setPadding(ui.dp(18), ui.dp(12), ui.dp(18), ui.dp(12));
        content.addView(note);
        return note;
    }

    private void stagger(LinearLayout content) {
        for (int i = 0; i < content.getChildCount(); i++) {
            ui.fadeSlideIn(content.getChildAt(i), Math.min(i, 14) * 30L);
        }
    }

    // ---- search screen (filter rows inside search, never home chips) -------------------

    private void showSearchScreen() {
        LinearLayout content = overlayScreen("Search",
                "In " + currentDir().getAbsolutePath());
        LinearLayout searchBox = new LinearLayout(this);
        searchBox.setOrientation(LinearLayout.VERTICAL);
        searchBox.setPadding(ui.dp(18), ui.dp(8), ui.dp(18), ui.dp(4));
        EditText input = plainInput("Search files and folders", searchQuery);
        input.setTextSize(17);
        searchBox.addView(input);
        searchBox.addView(ui.divider());
        content.addView(searchBox);

        content.addView(ui.flatRow(R.drawable.ic_filter, "Type filter",
                "Applies to search results only", searchFilter, ui.accent,
                () -> {
                    Ui.Sheet sheet = ui.bottomSheet(this, "Type filter", null);
                    for (String filter : new String[]{"All types", "APK",
                            "Archive", "Audio", "Document", "Image",
                            "Video", "Code"}) {
                        sheet.content.addView(ui.flatRow(
                                R.drawable.ic_filter, filter, null,
                                searchFilter.equals(filter) ? "✓" : null,
                                ui.accent, () -> {
                                    sheet.dismiss();
                                    searchFilter = filter;
                                    showSearchScreen();
                                }));
                    }
                    sheet.dialog.show();
                }));
        content.addView(ui.flatRow(R.drawable.ic_grep, "Content search",
                "Grep inside text and code files",
                grepMode ? "On" : "Off", ui.accent, () -> {
                    grepMode = !grepMode;
                    showSearchScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_search, "Search now",
                "Recursive from current folder", null, ui.accent, () -> {
                    searchQuery = input.getText().toString().trim();
                    if (searchQuery.isEmpty()) {
                        toast("Type a search query");
                        return;
                    }
                    archiveFile = null;
                    searchMode = true;
                    selected.clear();
                    closeOverlay();
                    loadCurrent();
                }));
        if (searchMode) {
            content.addView(ui.flatRow(R.drawable.ic_close,
                    "Clear search", null, null, ui.danger, () -> {
                        searchMode = false;
                        searchQuery = "";
                        closeOverlay();
                        loadCurrent();
                    }));
        }
        content.addView(ui.sectionHeader("QUICK SEARCHES"));
        for (String quick : new String[]{".apk", ".zip", ".py", ".jpg",
                ".mp4", ".pdf"}) {
            content.addView(ui.flatRow(R.drawable.ic_search, quick, null,
                    null, ui.accent, () -> {
                        searchQuery = quick;
                        archiveFile = null;
                        searchMode = true;
                        selected.clear();
                        closeOverlay();
                        loadCurrent();
                    }));
        }
        stagger(content);
        input.requestFocus();
    }

    // ---- tools suite ----------------------------------------------------------------------

    private void showToolsScreen() {
        LinearLayout content = overlayScreen("Tools",
                "Power tools for " + currentDir().getName());
        content.addView(ui.sectionHeader("STORAGE"));
        content.addView(ui.flatRow(R.drawable.ic_analytics,
                "Storage analyzer", "Top folders and category breakdown",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showStorageAnalyzer();
                }));
        content.addView(ui.flatRow(R.drawable.ic_duplicate,
                "Duplicate finder", "Same size and hash in this folder",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showDuplicateFinder();
                }));
        content.addView(ui.flatRow(R.drawable.ic_large, "Large files",
                "Biggest files under this folder", null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showLargeFiles();
                }));
        content.addView(ui.flatRow(R.drawable.ic_empty_folder,
                "Empty folders", "Find and clean empty folders", null,
                ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showEmptyFolders();
                }));
        content.addView(ui.sectionHeader("FILES"));
        content.addView(ui.flatRow(R.drawable.ic_batch, "Batch rename",
                selected.isEmpty() ? "Rename files in this folder"
                        : "Rename " + selected.size() + " selected",
                null, ui.accent, this::showBatchRename));
        content.addView(ui.flatRow(R.drawable.ic_checksum, "Checksum tool",
                "Pick a file from the list, long-press, Checksum", null,
                ui.accent, () -> toast(
                        "Long-press a file, then tap Checksum")));
        content.addView(ui.flatRow(R.drawable.ic_compress,
                "Compress folder", "ZIP, TAR.GZ, 7Z, TAR.XZ, TAR.BZ2",
                null, ui.accent, this::showCompressDialog));
        content.addView(ui.sectionHeader("LIBRARY"));
        content.addView(ui.flatRow(R.drawable.ic_trash_bin, "Trash",
                FileOps.trashItems().size() + " items, restore or empty",
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showTrashScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_bookmarks, "Bookmarks",
                FileOps.bookmarks(this).size() + " saved", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showBookmarksScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_recent, "Recent files",
                null, null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showRecentScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_history, "History", null,
                null, ui.accent, () -> {
                    pushOverlay(this::showToolsScreen);
                    showHistoryScreen();
                }));
        content.addView(ui.sectionHeader("ANDROID"));
        content.addView(ui.flatRow(R.drawable.ic_apps, "App manager",
                "Installed apps, extract APK, uninstall", null, ui.accent,
                () -> {
                    pushOverlay(this::showToolsScreen);
                    showAppManagerScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_dual,
                dualPane ? "Dual pane: on" : "Dual pane: off",
                "Two folders side by side", null, ui.accent,
                () -> setDualPane(!dualPane)));
        stagger(content);
    }

    private void scanFiles(File root, List<File> out, int depth, int cap) {
        if (depth > 12 || out.size() >= cap) return;
        File[] files = root.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (out.size() >= cap) return;
            if (f.isDirectory()) {
                if (!f.getName().startsWith(".")) {
                    scanFiles(f, out, depth + 1, cap);
                }
            } else {
                out.add(f);
            }
        }
    }

    private void showStorageAnalyzer() {
        LinearLayout content = overlayScreen("Storage analyzer",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Analyzing...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 60000);
            Map<String, Long> byCategory = new LinkedHashMap<>();
            Map<String, Long> byFolder = new HashMap<>();
            long total = 0;
            for (File f : files) {
                long size = f.length();
                total += size;
                byCategory.merge(category(f.getName()), size, Long::sum);
                File parent = f.getParentFile();
                String folder = parent == null ? "/" : parent.getName();
                byFolder.merge(folder, size, Long::sum);
            }
            List<Map.Entry<String, Long>> categories =
                    new ArrayList<>(byCategory.entrySet());
            categories.sort((a, b) -> Long.compare(b.getValue(),
                    a.getValue()));
            List<Map.Entry<String, Long>> folders =
                    new ArrayList<>(byFolder.entrySet());
            folders.sort((a, b) -> Long.compare(b.getValue(), a.getValue()));
            long finalTotal = total;
            int fileCount = files.size();
            uiHandler.post(() -> {
                content.removeView(note);
                overlayNote(content, fileCount + " files  -  "
                        + FileOps.formatSize(finalTotal) + " total");
                content.addView(ui.sectionHeader("BY CATEGORY"));
                int[] colors = {ui.accent, 0xFFF2A93B, 0xFF4A90D9,
                        0xFF9B59B6, 0xFF2E9E5B, 0xFF8A736A};
                int colorIndex = 0;
                for (Map.Entry<String, Long> entry : categories) {
                    float fraction = finalTotal > 0
                            ? (float) entry.getValue() / finalTotal : 0f;
                    LinearLayout block = new LinearLayout(this);
                    block.setOrientation(LinearLayout.VERTICAL);
                    block.setPadding(ui.dp(18), ui.dp(8), ui.dp(18),
                            ui.dp(8));
                    LinearLayout labelRow = new LinearLayout(this);
                    labelRow.setOrientation(LinearLayout.HORIZONTAL);
                    TextView label = ui.text(entry.getKey(), 14, ui.text,
                            false);
                    label.setLayoutParams(new LinearLayout.LayoutParams(
                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                    labelRow.addView(label);
                    labelRow.addView(ui.text(
                            FileOps.formatSize(entry.getValue()) + "  -  "
                                    + Math.round(fraction * 100) + "%",
                            12, ui.muted, false));
                    block.addView(labelRow);
                    LinearLayout barHolder = new LinearLayout(this);
                    barHolder.setOrientation(LinearLayout.VERTICAL);
                    barHolder.setPadding(0, ui.dp(6), 0, 0);
                    barHolder.addView(ui.animatedBar(fraction,
                            colors[colorIndex++ % colors.length], 8));
                    block.addView(barHolder);
                    content.addView(block);
                }
                content.addView(ui.sectionHeader("TOP FOLDERS"));
                int shown = Math.min(folders.size(), 20);
                for (int i = 0; i < shown; i++) {
                    Map.Entry<String, Long> entry = folders.get(i);
                    content.addView(ui.flatRow(R.drawable.ic_folder,
                            entry.getKey(), null,
                            FileOps.formatSize(entry.getValue()),
                            0xFFF2A93B, null));
                }
                stagger(content);
            });
        });
    }

    private void showDuplicateFinder() {
        LinearLayout content = overlayScreen("Duplicate finder",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content,
                "Scanning by size, then MD5 hash...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 30000);
            Map<Long, List<File>> bySize = new HashMap<>();
            for (File f : files) {
                if (f.length() > 0) {
                    bySize.computeIfAbsent(f.length(),
                            k -> new ArrayList<>()).add(f);
                }
            }
            Map<String, List<File>> byHash = new LinkedHashMap<>();
            for (List<File> group : bySize.values()) {
                if (group.size() < 2) continue;
                for (File f : group) {
                    try {
                        String hash = FileOps.checksum(f, "MD5");
                        byHash.computeIfAbsent(hash,
                                k -> new ArrayList<>()).add(f);
                    } catch (Exception ignored) {
                    }
                }
            }
            List<List<File>> duplicates = new ArrayList<>();
            long wasted = 0;
            for (List<File> group : byHash.values()) {
                if (group.size() > 1) {
                    duplicates.add(group);
                    wasted += group.get(0).length() * (group.size() - 1);
                }
            }
            long finalWasted = wasted;
            uiHandler.post(() -> {
                content.removeView(note);
                if (duplicates.isEmpty()) {
                    overlayNote(content, "No duplicates found. Clean.");
                    return;
                }
                overlayNote(content, duplicates.size()
                        + " duplicate groups  -  "
                        + FileOps.formatSize(finalWasted) + " wasted. "
                        + "Tap a copy to move it to trash.");
                for (List<File> group : duplicates) {
                    content.addView(ui.sectionHeader(
                            group.get(0).getName() + "  -  "
                                    + FileOps.formatSize(
                                            group.get(0).length())
                                    + " x " + group.size()));
                    for (int i = 0; i < group.size(); i++) {
                        final File f = group.get(i);
                        final boolean keep = i == 0;
                        content.addView(ui.flatRow(
                                keep ? R.drawable.ic_check
                                        : R.drawable.ic_duplicate,
                                f.getName(),
                                f.getParentFile() == null ? ""
                                        : f.getParentFile()
                                                .getAbsolutePath(),
                                keep ? "keep" : "trash", ui.accent,
                                () -> {
                                    if (keep) {
                                        toast("This is the kept copy");
                                        return;
                                    }
                                    confirmTrash(
                                            Collections.singletonList(f));
                                }));
                    }
                }
                stagger(content);
            });
        });
    }

    private void showLargeFiles() {
        LinearLayout content = overlayScreen("Large files",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Scanning...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> files = new ArrayList<>();
            scanFiles(root, files, 0, 60000);
            files.sort((a, b) -> Long.compare(b.length(), a.length()));
            List<File> top = files.subList(0, Math.min(100, files.size()));
            uiHandler.post(() -> {
                content.removeView(note);
                if (top.isEmpty()) {
                    overlayNote(content, "No files found.");
                    return;
                }
                for (File f : top) {
                    content.addView(ui.flatRow(R.drawable.ic_large,
                            f.getName(),
                            f.getParentFile() == null ? ""
                                    : f.getParentFile().getAbsolutePath(),
                            FileOps.formatSize(f.length()), ui.accent,
                            () -> {
                                closeOverlay();
                                goTo(f.getParentFile());
                                showFileContextSheet(f);
                            }));
                }
                stagger(content);
            });
        });
    }

    private void showEmptyFolders() {
        LinearLayout content = overlayScreen("Empty folders",
                currentDir().getAbsolutePath());
        TextView note = overlayNote(content, "Scanning...");
        ui.pulse(note);
        final File root = currentDir();
        io.execute(() -> {
            List<File> empty = new ArrayList<>();
            findEmptyFolders(root, empty, 0);
            uiHandler.post(() -> {
                content.removeView(note);
                if (empty.isEmpty()) {
                    overlayNote(content, "No empty folders. Clean.");
                    return;
                }
                overlayNote(content, empty.size() + " empty folders");
                content.addView(ui.flatRow(R.drawable.ic_clean,
                        "Delete all empty folders",
                        "Moves them to trash", null, ui.danger,
                        () -> confirmTrash(new ArrayList<>(empty))));
                for (File f : empty) {
                    content.addView(ui.flatRow(
                            R.drawable.ic_empty_folder, f.getName(),
                            f.getAbsolutePath(), null, 0xFFF2A93B,
                            () -> confirmTrash(
                                    Collections.singletonList(f))));
                }
                stagger(content);
            });
        });
    }

    private void findEmptyFolders(File dir, List<File> out, int depth) {
        if (depth > 12 || out.size() >= 500) return;
        File[] children = dir.listFiles();
        if (children == null) return;
        if (children.length == 0 && depth > 0) {
            out.add(dir);
            return;
        }
        for (File child : children) {
            if (child.isDirectory()
                    && !child.getName().startsWith(".")) {
                findEmptyFolders(child, out, depth + 1);
            }
        }
    }

    private void showBatchRename() {
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBackStack.clear();
            overlayHolder.setVisibility(View.GONE);
            fab.setVisibility(View.VISIBLE);
        }
        List<File> targets = selected.isEmpty()
                ? filesInCurrentDir() : selectedFiles();
        if (targets.isEmpty()) {
            toast("No files to rename");
            return;
        }
        LinearLayout content = dialogContent("Batch rename",
                targets.size() + " file(s). Empty fields are skipped.");
        EditText prefix = plainInput("Prefix", "");
        EditText suffix = plainInput("Suffix (before extension)", "");
        EditText find = plainInput("Find in name", "");
        EditText replace = plainInput("Replace with", "");
        EditText numbering = plainInput(
                "Numbering start (blank = off), e.g. 1", "");
        content.addView(prefix);
        content.addView(suffix);
        content.addView(find);
        content.addView(replace);
        content.addView(numbering);
        content.addView(ui.divider());
        Dialog dialog = ui.centerDialog(this, content);
        addDialogActions(content, dialog,
                new String[]{"Cancel", "Rename"},
                new Runnable[]{null, () -> {
                    String prefixText = prefix.getText().toString();
                    String suffixText = suffix.getText().toString();
                    String findText = find.getText().toString();
                    String replaceText = replace.getText().toString();
                    String numberingText = numbering.getText().toString()
                            .trim();
                    runWithProgress("Renaming...", () -> {
                        int number = numberingText.isEmpty() ? -1
                                : Integer.parseInt(numberingText);
                        int renamed = 0;
                        List<File> sorted = new ArrayList<>(targets);
                        sorted.sort(Comparator.comparing(
                                f -> f.getName().toLowerCase(Locale.ROOT)));
                        for (File f : sorted) {
                            if (!f.isFile()) continue;
                            String name = f.getName();
                            String stem = FileOps.stem(name);
                            String ext = name.length() > stem.length()
                                    ? name.substring(stem.length()) : "";
                            String next = stem;
                            if (!findText.isEmpty()) {
                                next = next.replace(findText, replaceText);
                            }
                            next = prefixText + next + suffixText;
                            if (number >= 0) {
                                next = next + " " + number;
                                number++;
                            }
                            String finalName = next + ext;
                            if (!finalName.equals(name)) {
                                File dest = ZipTools.uniqueFile(
                                        new File(f.getParentFile(),
                                                finalName));
                                if (f.renameTo(dest)) renamed++;
                            }
                        }
                        selected.clear();
                        return "Renamed " + renamed + " file(s)";
                    });
                }});
        dialog.show();
    }

    private List<File> filesInCurrentDir() {
        List<File> files = new ArrayList<>();
        File[] children = currentDir().listFiles();
        if (children != null) {
            for (File f : children) {
                if (f.isFile()) files.add(f);
            }
        }
        return files;
    }

    // ---- trash / bookmarks / recent / history -----------------------------------------

    private void showTrashScreen() {
        LinearLayout content = overlayScreen("Trash",
                "Restore or permanently delete");
        List<File> items = FileOps.trashItems();
        if (items.isEmpty()) {
            overlayNote(content, "Trash is empty.");
            return;
        }
        long total = 0;
        for (File f : items) total += FileOps.sizeRecursive(f);
        overlayNote(content, items.size() + " items  -  "
                + FileOps.formatSize(total));
        content.addView(ui.flatRow(R.drawable.ic_clean, "Empty trash",
                "Permanently delete everything", null, ui.danger,
                () -> confirmDialog("Empty trash?",
                        "All " + items.size()
                                + " item(s) will be permanently deleted.",
                        "Delete forever",
                        () -> runWithProgress("Emptying trash...", () -> {
                            FileOps.emptyTrash();
                            uiHandler.post(this::showTrashScreen);
                            return "Trash emptied";
                        }))));
        for (File f : items) {
            String original = FileOps.trashOriginalPath(f);
            String display = new File(original).getName();
            content.addView(ui.flatRow(
                    f.isDirectory() ? R.drawable.ic_folder
                            : R.drawable.ic_file,
                    display, "From " + original,
                    FileOps.formatSize(FileOps.sizeRecursive(f)),
                    ui.accent, () -> {
                        Ui.Sheet sheet = ui.bottomSheet(this, display,
                                original);
                        ui.sheetRow(sheet, R.drawable.ic_trash_restore,
                                "Restore", null,
                                () -> runWithProgress("Restoring...",
                                        () -> {
                                            File restored =
                                                    FileOps.restoreFromTrash(f);
                                            uiHandler.post(
                                                    this::showTrashScreen);
                                            return "Restored to "
                                                    + restored.getAbsolutePath();
                                        }));
                        ui.sheetRowTinted(sheet, R.drawable.ic_trash,
                                "Delete forever", null, ui.danger,
                                () -> confirmDialog("Delete forever?",
                                        display, "Delete forever",
                                        () -> runWithProgress("Deleting...",
                                                () -> {
                                                    FileOps.deleteRecursive(f);
                                                    new File(FileOps.trashDir(),
                                                            f.getName()
                                                                    + ".pakrameta")
                                                            .delete();
                                                    uiHandler.post(
                                                            this::showTrashScreen);
                                                    return "Deleted forever";
                                                })));
                        sheet.dialog.show();
                    }));
        }
        stagger(content);
    }

    private void showPathListScreen(String title, List<String> paths,
                                    boolean bookmarks) {
        LinearLayout content = overlayScreen(title, paths.size() + " items");
        if (paths.isEmpty()) {
            overlayNote(content, "Nothing here yet.");
            return;
        }
        for (String path : paths) {
            File f = new File(path);
            content.addView(ui.flatRow(
                    f.isDirectory() ? R.drawable.ic_folder
                            : R.drawable.ic_file,
                    f.getName().isEmpty() ? path : f.getName(), path,
                    f.exists() ? null : "missing", ui.accent, () -> {
                        if (!f.exists()) {
                            toast("No longer exists: " + path);
                            return;
                        }
                        closeOverlay();
                        if (f.isDirectory()) goTo(f);
                        else {
                            goTo(f.getParentFile());
                            showFileContextSheet(f);
                        }
                    }));
            if (bookmarks) {
                content.addView(ui.flatRow(R.drawable.ic_close,
                        "Remove bookmark", path, null, ui.danger, () -> {
                            FileOps.removeBookmark(this, path);
                            showBookmarksScreen();
                        }));
            }
        }
        stagger(content);
    }

    private void showBookmarksScreen() {
        showPathListScreen("Bookmarks", FileOps.bookmarks(this), true);
    }

    private void showRecentScreen() {
        LinearLayout content = overlayScreen("Recent files", null);
        List<String> recent = FileOps.recent(this);
        if (!recent.isEmpty()) {
            content.addView(ui.flatRow(R.drawable.ic_clean,
                    "Clear recent and history", null, null, ui.danger,
                    () -> {
                        FileOps.clearRecent(this);
                        showRecentScreen();
                    }));
        }
        // Reuse the list rendering below the clear row.
        if (recent.isEmpty()) {
            overlayNote(content, "No recent files yet. Open a file first.");
            return;
        }
        for (String path : recent) {
            File f = new File(path);
            content.addView(ui.flatRow(R.drawable.ic_recent_file,
                    f.getName(), path, f.exists() ? null : "missing",
                    ui.accent, () -> {
                        if (!f.exists()) {
                            toast("No longer exists: " + path);
                            return;
                        }
                        closeOverlay();
                        openItem(new Item(f));
                    }));
        }
        stagger(content);
    }

    private void showHistoryScreen() {
        showPathListScreen("History", FileOps.history(this), false);
    }

    // ---- app manager ----------------------------------------------------------------------

    private void showAppManagerScreen() {
        LinearLayout content = overlayScreen("App manager",
                "Installed applications");
        TextView note = overlayNote(content, "Loading apps...");
        ui.pulse(note);
        io.execute(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> apps = pm.getInstalledApplications(0);
            apps.sort(Comparator.comparing(
                    a -> a.loadLabel(pm).toString().toLowerCase(Locale.ROOT)));
            uiHandler.post(() -> {
                content.removeView(note);
                overlayNote(content, apps.size() + " installed apps");
                for (ApplicationInfo app : apps) {
                    String label = app.loadLabel(pm).toString();
                    boolean system = (app.flags
                            & ApplicationInfo.FLAG_SYSTEM) != 0;
                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(ui.dp(18), ui.dp(9), ui.dp(18), ui.dp(9));
                    row.setBackground(ui.ripple());
                    row.setClickable(true);
                    ImageView icon = new ImageView(this);
                    Drawable drawable = app.loadIcon(pm);
                    icon.setImageDrawable(drawable);
                    icon.setLayoutParams(new LinearLayout.LayoutParams(
                            ui.dp(42), ui.dp(42)));
                    row.addView(icon);
                    LinearLayout texts = new LinearLayout(this);
                    texts.setOrientation(LinearLayout.VERTICAL);
                    texts.setPadding(ui.dp(14), 0, 0, 0);
                    texts.setLayoutParams(new LinearLayout.LayoutParams(
                            0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
                    TextView name = ui.text(label, 15, ui.text, false);
                    name.setSingleLine(true);
                    texts.addView(name);
                    TextView sub = ui.text(app.packageName
                            + (system ? "  -  system" : ""), 12, ui.muted,
                            false);
                    sub.setSingleLine(true);
                    texts.addView(sub);
                    row.addView(texts);
                    row.setOnClickListener(v -> showAppSheet(app, label));
                    ui.pressable(row);
                    content.addView(row);
                }
                stagger(content);
            });
        });
    }

    private void showAppSheet(ApplicationInfo app, String label) {
        Ui.Sheet sheet = ui.bottomSheet(this, label, app.packageName);
        ui.sheetRow(sheet, R.drawable.ic_extract_apk, "Extract APK",
                "Copy to Download/Pakra", () -> {
                    File source = new File(app.sourceDir);
                    File destDir = new File(
                            Environment.getExternalStorageDirectory(),
                            "Download/Pakra");
                    runWithProgress("Extracting APK...", () -> {
                        destDir.mkdirs();
                        File dest = ZipTools.uniqueFile(new File(destDir,
                                label.replaceAll("[^A-Za-z0-9._-]", "_")
                                        + ".apk"));
                        FileOps.copyRecursive(source, dest);
                        return "Extracted to " + dest.getAbsolutePath();
                    });
                });
        ui.sheetRow(sheet, R.drawable.ic_info, "App info",
                "System settings page", () -> {
                    try {
                        Intent intent = new Intent(
                                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                Uri.parse("package:" + app.packageName));
                        startActivity(intent);
                    } catch (Exception e) {
                        toast("Cannot open app info");
                    }
                });
        ui.sheetRow(sheet, R.drawable.ic_open_with, "Open app", null,
                () -> {
                    Intent intent = getPackageManager()
                            .getLaunchIntentForPackage(app.packageName);
                    if (intent != null) startActivity(intent);
                    else toast("This app has no launcher screen");
                });
        ui.sheetRowTinted(sheet, R.drawable.ic_uninstall, "Uninstall",
                null, ui.danger, () -> {
                    try {
                        Intent intent = new Intent(Intent.ACTION_DELETE,
                                Uri.parse("package:" + app.packageName));
                        startActivity(intent);
                    } catch (Exception e) {
                        toast("Cannot start uninstall");
                    }
                });
        sheet.dialog.show();
    }

    // ---- settings ----------------------------------------------------------------------------

    private void showSettingsScreen() {
        LinearLayout content = overlayScreen("Settings", "Pakra V0.2.0");
        String theme = prefs.getString("theme", "system");
        content.addView(ui.sectionHeader("INTERFACE"));
        content.addView(ui.flatRow(R.drawable.ic_theme, "Theme",
                "Same layout in light and dark", theme, ui.accent, () -> {
                    Ui.Sheet sheet = ui.bottomSheet(this, "Theme", null);
                    for (String option : new String[]{"system", "light",
                            "dark"}) {
                        sheet.content.addView(ui.flatRow(
                                option.equals("dark") ? R.drawable.ic_dark
                                        : option.equals("light")
                                                ? R.drawable.ic_light
                                                : R.drawable.ic_theme,
                                option.substring(0, 1).toUpperCase(
                                        Locale.ROOT) + option.substring(1),
                                null, theme.equals(option) ? "✓" : null,
                                ui.accent, () -> {
                                    sheet.dismiss();
                                    prefs.edit().putString("theme", option)
                                            .apply();
                                    recreate();
                                }));
                    }
                    sheet.dialog.show();
                }));
        content.addView(ui.flatRow(R.drawable.ic_animation, "Animations",
                "Drawer, sheets, lists, transitions",
                ui.animations ? "On" : "Off", ui.accent, () -> {
                    boolean next = !ui.animations;
                    prefs.edit().putBoolean("animations", next).apply();
                    ui.animations = next;
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_thumbnail, "Thumbnails",
                "Image, video and APK icons",
                thumbnails ? "On" : "Off", ui.accent, () -> {
                    thumbnails = !thumbnails;
                    prefs.edit().putBoolean("thumbnails", thumbnails)
                            .apply();
                    if (!thumbnails) Thumbs.clearCache();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_grid, "Default view",
                null, new String[]{"Detailed", "Compact", "Grid"}[viewMode],
                ui.accent, this::showViewSortSheet));
        content.addView(ui.flatRow(R.drawable.ic_sort, "Default sort",
                null, new String[]{"Name", "Size", "Date", "Type"}[sortMode]
                        + (sortDesc ? " desc" : ""), ui.accent,
                this::showViewSortSheet));
        content.addView(ui.flatRow(R.drawable.ic_eye, "Hidden files",
                null, showHidden ? "Shown" : "Hidden", ui.accent, () -> {
                    showHidden = !showHidden;
                    prefs.edit().putBoolean("showHidden", showHidden).apply();
                    showSettingsScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_dual, "Dual pane",
                "Two folders side by side", dualPane ? "On" : "Off",
                ui.accent, () -> {
                    setDualPane(!dualPane);
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("EDITOR"));
        int editorFont = prefs.getInt("editorFont", 13);
        content.addView(ui.flatRow(R.drawable.ic_font_size,
                "Editor font size", null, String.valueOf(editorFont),
                ui.accent, () -> {
                    int next = editorFont >= 20 ? 11 : editorFont + 1;
                    prefs.edit().putInt("editorFont", next).apply();
                    showSettingsScreen();
                }));
        boolean editorWrap = prefs.getBoolean("editorWrap", true);
        content.addView(ui.flatRow(R.drawable.ic_wrap, "Editor word wrap",
                null, editorWrap ? "On" : "Off", ui.accent, () -> {
                    prefs.edit().putBoolean("editorWrap", !editorWrap)
                            .apply();
                    showSettingsScreen();
                }));

        content.addView(ui.sectionHeader("STORAGE AND PRIVACY"));
        content.addView(ui.flatRow(R.drawable.ic_storage,
                "All-files access",
                hasStorageAccess() ? "Granted" : "Not granted", null,
                ui.accent, this::requestStorageAccess));
        content.addView(ui.flatRow(R.drawable.ic_trash_bin, "Trash",
                FileOps.trashItems().size() + " items", null, ui.accent,
                () -> {
                    pushOverlay(this::showSettingsScreen);
                    showTrashScreen();
                }));
        content.addView(ui.flatRow(R.drawable.ic_clean,
                "Clear thumbnail cache", null, null, ui.accent, () -> {
                    Thumbs.clearCache();
                    toast("Thumbnail cache cleared");
                }));
        content.addView(ui.flatRow(R.drawable.ic_history,
                "Clear recent and history", null, null, ui.accent, () -> {
                    FileOps.clearRecent(this);
                    toast("Cleared");
                }));
        content.addView(ui.sectionHeader("ABOUT"));
        content.addView(ui.flatRow(R.drawable.ic_info, "About Pakra",
                "V0.2.0 - powered by J4K iTeach, Inc.", null, ui.accent,
                this::showAbout));
        stagger(content);
    }

    // ---- back handling ---------------------------------------------------------------------------

    @Override
    public void onBackPressed() {
        if (drawerPanel.getVisibility() == View.VISIBLE) {
            closeDrawer();
            return;
        }
        if (overlayHolder.getVisibility() == View.VISIBLE) {
            overlayBack();
            return;
        }
        if (!selected.isEmpty()) {
            selected.clear();
            active().adapter.notifyDataSetChanged();
            updateBottomBar();
            updateSummary();
            return;
        }
        if (archiveFile != null) {
            archiveFile = null;
            loadCurrent();
            updateHeader();
            return;
        }
        if (searchMode) {
            searchMode = false;
            loadCurrent();
            updateHeader();
            return;
        }
        File parent = currentDir().getParentFile();
        File internal = Environment.getExternalStorageDirectory();
        if (parent != null && !currentDir().getAbsolutePath()
                .equals(internal.getAbsolutePath())) {
            active().dir = parent;
            loadPane(active());
            updateHeader();
            return;
        }
        super.onBackPressed();
    }
}
