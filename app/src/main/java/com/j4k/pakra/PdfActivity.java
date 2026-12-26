package com.j4k.pakra;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.pdf.PdfRenderer;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra PDF viewer built on the framework PdfRenderer: pages rendered
 * to bitmaps at the screen width (capped), previous / next, page jump,
 * zoom from 1x to 3x by re-rendering at a higher resolution inside a
 * two-direction scroll area, share and file information. Encrypted or
 * damaged files show a clear message instead of crashing.
 */
public class PdfActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private static final int MAX_BITMAP_WIDTH = 1600;
    private static final float[] ZOOM_STEPS = {1f, 1.5f, 2f, 2.5f, 3f};

    private Ui ui;
    private File file;

    private TextView statusText;
    private TextView infoRowText;
    private TextView pageText;
    private TextView zoomText;
    private ImageView pageImage;
    private TextView messageText;
    private ScrollView verticalScroll;
    private HorizontalScrollView horizontalScroll;

    private ParcelFileDescriptor descriptor;
    private PdfRenderer renderer;
    private int pageCount;
    private int currentPage;
    private int zoomIndex;
    private int pageWidthPoints;
    private int pageHeightPoints;
    private Bitmap currentBitmap;
    private int renderGeneration;
    private volatile boolean destroyed;
    private String openError;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        file = path == null ? null : new File(path);
        buildUi();
        openPdf();
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    // ---- UI -----------------------------------------------------------------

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
        top.addView(toolButton(R.drawable.ic_back, "Back", () -> {
            finish();
            overridePendingTransition(R.anim.screen_enter_back,
                    R.anim.screen_exit_back);
        }));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        TextView title = ui.text(file == null ? "PDF viewer"
                : file.getName(), 16, ui.text, true);
        title.setSingleLine(true);
        title.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        statusText = ui.text("Opening...", 11, ui.muted, false);
        statusText.setSingleLine(true);
        statusText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        titles.addView(title);
        titles.addView(statusText);
        top.addView(titles);
        top.addView(toolButton(R.drawable.ic_share, "Share PDF",
                this::shareFile));
        top.addView(toolButton(R.drawable.ic_info, "File information",
                this::showInfoSheet));
        root.addView(top);
        root.addView(ui.divider());

        LinearLayout infoRow = ui.flatRow(R.drawable.ic_pdf,
                file == null ? "No file" : file.getName(),
                "Tap for file information", null, ui.accent,
                this::showInfoSheet);
        // Keep a handle on the subtitle through the row's second text.
        infoRowText = findSubtitle(infoRow);
        root.addView(infoRow);
        root.addView(ui.divider());

        verticalScroll = new ScrollView(this);
        verticalScroll.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        verticalScroll.setFillViewport(true);
        horizontalScroll = new HorizontalScrollView(this);
        horizontalScroll.setFillViewport(true);
        LinearLayout pageHolder = new LinearLayout(this);
        pageHolder.setOrientation(LinearLayout.VERTICAL);
        pageHolder.setGravity(Gravity.CENTER_HORIZONTAL);
        pageHolder.setPadding(ui.dp(10), ui.dp(12), ui.dp(10), ui.dp(16));

        messageText = ui.text("", 14, ui.muted, false);
        messageText.setGravity(Gravity.CENTER);
        messageText.setPadding(ui.dp(24), ui.dp(48), ui.dp(24), ui.dp(24));
        messageText.setVisibility(View.GONE);
        pageHolder.addView(messageText);

        pageImage = new ImageView(this);
        pageImage.setAdjustViewBounds(true);
        pageImage.setScaleType(ImageView.ScaleType.FIT_CENTER);
        pageImage.setContentDescription("PDF page");
        pageImage.setBackgroundColor(Color.WHITE);
        pageHolder.addView(pageImage);

        horizontalScroll.addView(pageHolder);
        verticalScroll.addView(horizontalScroll);
        root.addView(verticalScroll);

        root.addView(ui.divider());
        root.addView(buildPagerBar());
        setContentView(root);
        ui.fadeInScreen(root);
    }

    private TextView findSubtitle(LinearLayout row) {
        // flatRow layout: [icon, texts[title, subtitle], trailing?]
        for (int i = 0; i < row.getChildCount(); i++) {
            View child = row.getChildAt(i);
            if (child instanceof LinearLayout) {
                LinearLayout texts = (LinearLayout) child;
                if (texts.getChildCount() > 1
                        && texts.getChildAt(1) instanceof TextView) {
                    return (TextView) texts.getChildAt(1);
                }
            }
        }
        return null;
    }

    private LinearLayout buildPagerBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setBackgroundColor(ui.surface);
        bar.setPadding(ui.dp(4), ui.dp(2), ui.dp(4), ui.dp(2));

        bar.addView(toolButton(R.drawable.ic_chevron_left, "Previous page",
                () -> goToPage(currentPage - 1)));

        pageText = ui.text("- / -", 13, ui.text, true);
        pageText.setGravity(Gravity.CENTER);
        pageText.setPadding(ui.dp(10), ui.dp(12), ui.dp(10), ui.dp(12));
        pageText.setBackground(ui.ripple());
        pageText.setClickable(true);
        pageText.setFocusable(true);
        pageText.setContentDescription("Jump to page");
        pageText.setOnClickListener(v -> showJumpDialog());
        ui.pressable(pageText);
        bar.addView(pageText);

        bar.addView(toolButton(R.drawable.ic_chevron_right, "Next page",
                () -> goToPage(currentPage + 1)));

        View spacer = new View(this);
        spacer.setLayoutParams(new LinearLayout.LayoutParams(
                0, 1, 1));
        bar.addView(spacer);

        ImageView zoomIcon = ui.icon(R.drawable.ic_zoom, 20, ui.muted);
        bar.addView(zoomIcon);
        bar.addView(ui.flatAction("-", ui.accent, () -> stepZoom(-1)));
        zoomText = ui.text("100%", 13, ui.text, true);
        zoomText.setGravity(Gravity.CENTER);
        zoomText.setPadding(ui.dp(2), ui.dp(12), ui.dp(2), ui.dp(12));
        zoomText.setBackground(ui.ripple());
        zoomText.setClickable(true);
        zoomText.setFocusable(true);
        zoomText.setContentDescription("Reset zoom");
        zoomText.setOnClickListener(v -> setZoomIndex(0));
        ui.pressable(zoomText);
        bar.addView(zoomText);
        bar.addView(ui.flatAction("+", ui.accent, () -> stepZoom(1)));
        return bar;
    }

    // ---- opening --------------------------------------------------------------

    private void openPdf() {
        if (file == null || !file.isFile()) {
            showMessage("File not found"
                    + (file == null ? "." : ":\n" + file.getAbsolutePath()));
            statusText.setText("File not found");
            return;
        }
        io.execute(() -> {
            try {
                descriptor = ParcelFileDescriptor.open(file,
                        ParcelFileDescriptor.MODE_READ_ONLY);
                renderer = new PdfRenderer(descriptor);
                pageCount = renderer.getPageCount();
                if (pageCount <= 0) {
                    throw new IllegalStateException(
                            "This PDF has no pages.");
                }
                handler.post(() -> {
                    if (destroyed) return;
                    statusText.setText(pageCount
                            + (pageCount == 1 ? " page" : " pages")
                            + "  -  " + FileOps.formatSize(file.length()));
                    if (infoRowText != null) {
                        infoRowText.setText(FileOps.formatSize(file.length())
                                + "  -  " + pageCount
                                + (pageCount == 1 ? " page" : " pages")
                                + "  -  tap for details");
                    }
                    renderPage();
                });
            } catch (Exception e) {
                openError = friendlyError(e);
                handler.post(() -> {
                    if (destroyed) return;
                    statusText.setText("Cannot open this PDF");
                    showMessage(openError);
                });
            }
        });
    }

    private String friendlyError(Exception e) {
        String message = e.getMessage() == null
                ? "" : e.getMessage().toLowerCase(Locale.ROOT);
        if (message.contains("password") || message.contains("encrypt")
                || message.contains("security")
                || e instanceof SecurityException) {
            return "This PDF is password-protected or encrypted.\n\n"
                    + "Pakra cannot open encrypted PDFs. Remove the "
                    + "password in another app, then open the copy here.";
        }
        if (message.contains("no pages")) {
            return "This PDF has no pages to show.";
        }
        return "This PDF could not be opened. It may be damaged, "
                + "incomplete, or not really a PDF file."
                + (e.getMessage() == null ? ""
                : "\n\nDetails: " + e.getMessage());
    }

    private void showMessage(String message) {
        messageText.setText(message);
        messageText.setVisibility(View.VISIBLE);
        pageImage.setVisibility(View.GONE);
        ui.fadeSlideIn(messageText, 0);
        pageText.setText("- / -");
    }

    // ---- rendering --------------------------------------------------------------

    private int targetBitmapWidth() {
        int screenWidth = getResources().getDisplayMetrics().widthPixels;
        int base = Math.max(320, screenWidth - ui.dp(20));
        int zoomed = Math.round(base * ZOOM_STEPS[zoomIndex]);
        return Math.min(MAX_BITMAP_WIDTH, zoomed);
    }

    private void renderPage() {
        if (renderer == null || pageCount <= 0) return;
        final int pageIndex = Math.max(0,
                Math.min(currentPage, pageCount - 1));
        currentPage = pageIndex;
        final int width = targetBitmapWidth();
        final int generation = ++renderGeneration;
        pageText.setText((pageIndex + 1) + " / " + pageCount);
        zoomText.setText(Math.round(ZOOM_STEPS[zoomIndex] * 100) + "%");
        io.execute(() -> {
            Bitmap bitmap = null;
            int widthPoints = 0;
            int heightPoints = 0;
            String error = null;
            PdfRenderer.Page page = null;
            try {
                synchronized (PdfActivity.this) {
                    if (renderer == null) return;
                    page = renderer.openPage(pageIndex);
                    widthPoints = page.getWidth();
                    heightPoints = page.getHeight();
                    int height = Math.max(1, Math.round(
                            (float) width * heightPoints
                                    / Math.max(1, widthPoints)));
                    int bitmapWidth = width;
                    if (height > 4096) {
                        // Very tall page: shrink both sides so the
                        // bitmap stays a sane size instead of OOMing.
                        bitmapWidth = Math.max(1,
                                Math.round(width * 4096f / height));
                        height = 4096;
                    }
                    bitmap = Bitmap.createBitmap(bitmapWidth, height,
                            Bitmap.Config.ARGB_8888);
                    Canvas canvas = new Canvas(bitmap);
                    canvas.drawColor(Color.WHITE);
                    page.render(bitmap, null, null,
                            PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY);
                }
            } catch (Exception e) {
                error = friendlyError(e);
                if (bitmap != null) {
                    bitmap.recycle();
                    bitmap = null;
                }
            } finally {
                if (page != null) {
                    try {
                        page.close();
                    } catch (Exception ignored) {
                    }
                }
            }
            final Bitmap rendered = bitmap;
            final String renderError = error;
            final int wPts = widthPoints;
            final int hPts = heightPoints;
            handler.post(() -> {
                if (destroyed || generation != renderGeneration) {
                    if (rendered != null) rendered.recycle();
                    return;
                }
                if (renderError != null || rendered == null) {
                    showMessage(renderError == null
                            ? "This page could not be rendered."
                            : renderError);
                    return;
                }
                pageWidthPoints = wPts;
                pageHeightPoints = hPts;
                messageText.setVisibility(View.GONE);
                pageImage.setVisibility(View.VISIBLE);
                Bitmap previous = currentBitmap;
                currentBitmap = rendered;
                pageImage.setImageBitmap(rendered);
                pageImage.setLayoutParams(new LinearLayout.LayoutParams(
                        rendered.getWidth(), rendered.getHeight()));
                if (previous != null && previous != rendered) {
                    previous.recycle();
                }
                verticalScroll.scrollTo(0, 0);
                horizontalScroll.scrollTo(0, 0);
                ui.fadeSlideIn(pageImage, 0);
                statusText.setText("Page " + (pageIndex + 1) + " of "
                        + pageCount + "  -  "
                        + FileOps.formatSize(file.length()));
            });
        });
    }

    private void goToPage(int page) {
        if (pageCount <= 0) return;
        int target = Math.max(0, Math.min(page, pageCount - 1));
        if (target == currentPage) {
            toast(page <= 0 ? "Already on the first page"
                    : "Already on the last page");
            return;
        }
        currentPage = target;
        renderPage();
    }

    private void stepZoom(int direction) {
        setZoomIndex(zoomIndex + direction);
    }

    private void setZoomIndex(int index) {
        int target = Math.max(0,
                Math.min(index, ZOOM_STEPS.length - 1));
        if (target == zoomIndex) {
            toast(target == 0 ? "Already at 100%"
                    : "Maximum zoom is 300%");
            return;
        }
        zoomIndex = target;
        renderPage();
    }

    // ---- dialogs / actions -------------------------------------------------------

    private void showJumpDialog() {
        if (pageCount <= 0) {
            toast("No pages loaded");
            return;
        }
        EditText input = new EditText(this);
        input.setHint("Page number, 1 to " + pageCount);
        input.setText(String.valueOf(currentPage + 1));
        input.setSelection(input.getText().length());
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setTextSize(15);
        input.setTextColor(ui.text);
        input.setHintTextColor(ui.muted);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setPadding(ui.dp(4), ui.dp(8), ui.dp(4), ui.dp(8));

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(ui.dp(20), ui.dp(18), ui.dp(20), ui.dp(10));
        content.addView(ui.text("Jump to page", 17, ui.text, true));
        TextView message = ui.text("This PDF has " + pageCount
                + (pageCount == 1 ? " page." : " pages."),
                13, ui.muted, false);
        message.setPadding(0, ui.dp(6), 0, ui.dp(4));
        content.addView(message);
        content.addView(input);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.END);
        Dialog dialog = ui.centerDialog(this, content);
        actions.addView(ui.flatAction("Cancel", ui.muted, dialog::dismiss));
        actions.addView(ui.flatAction("Go", ui.accent, () -> {
            dialog.dismiss();
            try {
                int page = Integer.parseInt(
                        input.getText().toString().trim());
                if (page < 1 || page > pageCount) {
                    toast("Enter a page from 1 to " + pageCount);
                    return;
                }
                currentPage = page - 1;
                renderPage();
            } catch (Exception e) {
                toast("Enter a valid page number");
            }
        }));
        content.addView(actions);
        dialog.show();
    }

    private void showInfoSheet() {
        if (file == null) {
            toast("No file loaded");
            return;
        }
        Ui.Sheet sheet = ui.bottomSheet(this, file.getName(),
                file.getAbsolutePath());
        ui.sheetRow(sheet, R.drawable.ic_pdf, "Pages",
                pageCount > 0 ? String.valueOf(pageCount)
                        : "Not loaded", null);
        ui.sheetRow(sheet, R.drawable.ic_storage, "Size",
                FileOps.formatSize(file.length()), null);
        ui.sheetRow(sheet, R.drawable.ic_info, "Modified",
                FileOps.formatDate(file.lastModified()), null);
        if (pageWidthPoints > 0) {
            ui.sheetRow(sheet, R.drawable.ic_eye, "Current page size",
                    pageWidthPoints + " x " + pageHeightPoints
                            + " points", null);
        }
        if (openError != null) {
            ui.sheetRow(sheet, R.drawable.ic_lock, "Open problem",
                    "Encrypted or damaged PDF", null);
        }
        ui.sheetRow(sheet, R.drawable.ic_share, "Share PDF",
                "Send this file to another app", this::shareFile);
        sheet.dialog.show();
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
        renderGeneration++;
        io.shutdownNow();
        synchronized (this) {
            if (renderer != null) {
                try {
                    renderer.close();
                } catch (Exception ignored) {
                }
                renderer = null;
            }
            if (descriptor != null) {
                try {
                    descriptor.close();
                } catch (Exception ignored) {
                }
                descriptor = null;
            }
        }
        if (currentBitmap != null) {
            pageImage.setImageBitmap(null);
            currentBitmap.recycle();
            currentBitmap = null;
        }
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
