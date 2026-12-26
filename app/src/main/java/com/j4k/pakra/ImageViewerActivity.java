package com.j4k.pakra;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Matrix;
import android.media.ExifInterface;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.GestureDetector;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.ScaleGestureDetector;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Pakra image viewer: fullscreen, pinch zoom, drag pan, swipe between
 * images in the same folder, share and EXIF info. Animated transitions.
 */
public class ImageViewerActivity extends Activity {

    public static final String EXTRA_PATH = "path";

    private Ui ui;
    private final List<File> images = new ArrayList<>();
    private int index;
    private ImageView imageView;
    private TextView titleText;
    private TextView counterText;
    private LinearLayout topBar;
    private LinearLayout bottomBar;
    private boolean chromeVisible = true;
    private float scale = 1f;
    private float translateX;
    private float translateY;
    private final Matrix matrix = new Matrix();
    private ScaleGestureDetector scaleDetector;
    private GestureDetector gestureDetector;
    private float lastTouchX;
    private float lastTouchY;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService io = Executors.newSingleThreadExecutor();

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ui = new Ui(this);
        String path = getIntent().getStringExtra(EXTRA_PATH);
        File start = path == null ? null : new File(path);
        if (start != null && start.getParentFile() != null) {
            File[] siblings = start.getParentFile().listFiles();
            if (siblings != null) {
                for (File sibling : siblings) {
                    if (sibling.isFile() && Thumbs.isImage(sibling.getName())) {
                        images.add(sibling);
                    }
                }
            }
            Collections.sort(images, (a, b) -> a.getName()
                    .compareToIgnoreCase(b.getName()));
            index = Math.max(0, images.indexOf(start));
            if (images.isEmpty() && start.exists()) images.add(start);
        }
        buildUi();
        showImage(0);
        overridePendingTransition(R.anim.screen_enter, R.anim.screen_exit);
    }

    private ImageButton toolButton(int res, String desc, Runnable action) {
        ImageButton b = new ImageButton(this);
        b.setImageResource(res);
        b.setColorFilter(0xFFFFFFFF);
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
        root.setBackgroundColor(0xFF000000);

        imageView = new ImageView(this);
        imageView.setScaleType(ImageView.ScaleType.MATRIX);
        root.addView(imageView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT));

        topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(0x99000000);
        topBar.setPadding(ui.dp(4), ui.dp(4), ui.dp(4), ui.dp(4));
        topBar.addView(toolButton(R.drawable.ic_back, "Back", () -> {
            finish();
            overridePendingTransition(R.anim.screen_enter_back,
                    R.anim.screen_exit_back);
        }));
        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setLayoutParams(new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        titleText = ui.text("", 15, 0xFFFFFFFF, true);
        titleText.setSingleLine(true);
        titleText.setEllipsize(
                android.text.TextUtils.TruncateAt.END);
        counterText = ui.text("", 11, 0xFFCCCCCC, false);
        titles.addView(titleText);
        titles.addView(counterText);
        topBar.addView(titles);
        topBar.addView(toolButton(R.drawable.ic_share, "Share",
                this::shareCurrent));
        topBar.addView(toolButton(R.drawable.ic_info, "Image info",
                this::showInfo));
        FrameLayout.LayoutParams topParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        topParams.gravity = Gravity.TOP;
        root.addView(topBar, topParams);

        bottomBar = new LinearLayout(this);
        bottomBar.setOrientation(LinearLayout.HORIZONTAL);
        bottomBar.setGravity(Gravity.CENTER);
        bottomBar.setBackgroundColor(0x99000000);
        bottomBar.setPadding(ui.dp(8), ui.dp(4), ui.dp(8), ui.dp(4));
        bottomBar.addView(toolButton(R.drawable.ic_chevron_left, "Previous",
                () -> step(-1)));
        bottomBar.addView(toolButton(R.drawable.ic_zoom, "Reset zoom",
                this::resetTransform));
        bottomBar.addView(toolButton(R.drawable.ic_chevron_right, "Next",
                () -> step(1)));
        FrameLayout.LayoutParams bottomParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT);
        bottomParams.gravity = Gravity.BOTTOM;
        root.addView(bottomBar, bottomParams);

        scaleDetector = new ScaleGestureDetector(this,
                new ScaleGestureDetector.SimpleOnScaleGestureListener() {
                    @Override
                    public boolean onScale(ScaleGestureDetector detector) {
                        scale = Math.max(0.5f, Math.min(8f,
                                scale * detector.getScaleFactor()));
                        applyMatrix();
                        return true;
                    }
                });
        gestureDetector = new GestureDetector(this,
                new GestureDetector.SimpleOnGestureListener() {
                    @Override
                    public boolean onSingleTapConfirmed(MotionEvent e) {
                        toggleChrome();
                        return true;
                    }

                    @Override
                    public boolean onDoubleTap(MotionEvent e) {
                        scale = scale > 1.2f ? 1f : 2.5f;
                        if (scale == 1f) {
                            translateX = 0;
                            translateY = 0;
                        }
                        applyMatrixAnimated();
                        return true;
                    }

                    @Override
                    public boolean onFling(MotionEvent e1, MotionEvent e2,
                                           float velocityX, float velocityY) {
                        if (scale <= 1.05f && Math.abs(velocityX) > 700
                                && Math.abs(velocityX)
                                > Math.abs(velocityY) * 1.6f) {
                            step(velocityX < 0 ? 1 : -1);
                            return true;
                        }
                        return false;
                    }
                });

        imageView.setOnTouchListener((v, event) -> {
            scaleDetector.onTouchEvent(event);
            gestureDetector.onTouchEvent(event);
            if (event.getAction() == MotionEvent.ACTION_DOWN) {
                lastTouchX = event.getX();
                lastTouchY = event.getY();
            } else if (event.getAction() == MotionEvent.ACTION_MOVE
                    && event.getPointerCount() == 1 && scale > 1.05f) {
                translateX += event.getX() - lastTouchX;
                translateY += event.getY() - lastTouchY;
                lastTouchX = event.getX();
                lastTouchY = event.getY();
                applyMatrix();
            }
            return true;
        });

        setContentView(root);
    }

    private File current() {
        return images.isEmpty() ? null : images.get(index);
    }

    private void step(int direction) {
        if (images.size() < 2) return;
        int next = index + direction;
        if (next < 0 || next >= images.size()) {
            toast(direction > 0 ? "Last image" : "First image");
            return;
        }
        index = next;
        showImage(direction);
    }

    private void showImage(int direction) {
        File file = current();
        if (file == null) {
            titleText.setText("No image");
            return;
        }
        titleText.setText(file.getName());
        counterText.setText((index + 1) + " / " + images.size()
                + "  -  " + FileOps.formatSize(file.length()));
        resetTransformValues();
        io.execute(() -> {
            Bitmap bitmap = decodeForScreen(file);
            handler.post(() -> {
                if (bitmap == null) {
                    toast("Cannot decode " + file.getName());
                    return;
                }
                imageView.setImageBitmap(bitmap);
                imageView.post(this::fitToScreen);
                if (ui.animations) {
                    imageView.setAlpha(0f);
                    imageView.setTranslationX(direction * ui.dp(60));
                    imageView.animate().alpha(1f).translationX(0)
                            .setDuration(320).start();
                }
            });
        });
    }

    private Bitmap decodeForScreen(File file) {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(file.getAbsolutePath(), bounds);
        int maxDim = Math.max(getResources().getDisplayMetrics().widthPixels,
                getResources().getDisplayMetrics().heightPixels) * 2;
        int sample = 1;
        while (bounds.outWidth / (sample * 2) >= maxDim
                || bounds.outHeight / (sample * 2) >= maxDim) {
            sample *= 2;
            if (sample > 64) break;
        }
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inSampleSize = sample;
        return BitmapFactory.decodeFile(file.getAbsolutePath(), options);
    }

    private void fitToScreen() {
        if (imageView.getDrawable() == null) return;
        int viewW = imageView.getWidth();
        int viewH = imageView.getHeight();
        int imgW = imageView.getDrawable().getIntrinsicWidth();
        int imgH = imageView.getDrawable().getIntrinsicHeight();
        if (viewW == 0 || viewH == 0 || imgW <= 0 || imgH <= 0) return;
        float fit = Math.min((float) viewW / imgW, (float) viewH / imgH);
        scale = fit;
        translateX = (viewW - imgW * fit) / 2f;
        translateY = (viewH - imgH * fit) / 2f;
        applyMatrix();
    }

    private void resetTransformValues() {
        scale = 1f;
        translateX = 0;
        translateY = 0;
    }

    private void resetTransform() {
        imageView.post(this::fitToScreen);
    }

    private void applyMatrix() {
        matrix.reset();
        matrix.postScale(scale, scale);
        matrix.postTranslate(translateX, translateY);
        imageView.setImageMatrix(matrix);
    }

    private void applyMatrixAnimated() {
        if (!ui.animations) {
            fitOrCenter();
            return;
        }
        imageView.animate().scaleX(0.98f).scaleY(0.98f).setDuration(120)
                .withEndAction(() -> {
                    fitOrCenter();
                    imageView.animate().scaleX(1f).scaleY(1f)
                            .setDuration(220).start();
                }).start();
    }

    private void fitOrCenter() {
        if (scale <= 1.05f) {
            fitToScreen();
        } else {
            // Zoom around center from fitted position.
            if (imageView.getDrawable() != null) {
                int imgW = imageView.getDrawable().getIntrinsicWidth();
                int imgH = imageView.getDrawable().getIntrinsicHeight();
                translateX = (imageView.getWidth() - imgW * scale) / 2f;
                translateY = (imageView.getHeight() - imgH * scale) / 2f;
            }
            applyMatrix();
        }
    }

    private void toggleChrome() {
        chromeVisible = !chromeVisible;
        if (chromeVisible) {
            topBar.setVisibility(View.VISIBLE);
            bottomBar.setVisibility(View.VISIBLE);
            if (ui.animations) {
                topBar.setTranslationY(-ui.dp(56));
                topBar.animate().translationY(0).setDuration(280).start();
                bottomBar.setTranslationY(ui.dp(56));
                bottomBar.animate().translationY(0).setDuration(280).start();
            }
        } else if (ui.animations) {
            topBar.animate().translationY(-ui.dp(56)).setDuration(240)
                    .withEndAction(() -> topBar.setVisibility(View.GONE))
                    .start();
            bottomBar.animate().translationY(ui.dp(56)).setDuration(240)
                    .withEndAction(() -> bottomBar.setVisibility(View.GONE))
                    .start();
        } else {
            topBar.setVisibility(View.GONE);
            bottomBar.setVisibility(View.GONE);
        }
    }

    private void shareCurrent() {
        File file = current();
        if (file == null) return;
        try {
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType(PakraProvider.mimeFor(file.getName()));
            intent.putExtra(Intent.EXTRA_STREAM, PakraProvider.uriFor(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent,
                    "Share " + file.getName()));
        } catch (Exception e) {
            toast("No app can share this image");
        }
    }

    private void showInfo() {
        File file = current();
        if (file == null) return;
        io.execute(() -> {
            StringBuilder sb = new StringBuilder();
            sb.append("Name: ").append(file.getName()).append('\n');
            sb.append("Path: ").append(file.getAbsolutePath()).append('\n');
            sb.append("Size: ").append(FileOps.formatSize(file.length()))
                    .append('\n');
            sb.append("Modified: ")
                    .append(FileOps.formatDate(file.lastModified()))
                    .append('\n');
            BitmapFactory.Options bounds = new BitmapFactory.Options();
            bounds.inJustDecodeBounds = true;
            BitmapFactory.decodeFile(file.getAbsolutePath(), bounds);
            if (bounds.outWidth > 0) {
                sb.append("Dimensions: ").append(bounds.outWidth)
                        .append(" x ").append(bounds.outHeight).append('\n');
                sb.append("Type: ").append(bounds.outMimeType).append('\n');
            }
            try {
                ExifInterface exif = new ExifInterface(file.getAbsolutePath());
                appendExif(sb, exif, ExifInterface.TAG_MAKE, "Camera make");
                appendExif(sb, exif, ExifInterface.TAG_MODEL, "Camera model");
                appendExif(sb, exif, ExifInterface.TAG_DATETIME, "Taken");
                appendExif(sb, exif, ExifInterface.TAG_F_NUMBER, "Aperture");
                appendExif(sb, exif, ExifInterface.TAG_EXPOSURE_TIME,
                        "Exposure");
                appendExif(sb, exif, "ISOSpeedRatings", "ISO");
                appendExif(sb, exif, ExifInterface.TAG_FOCAL_LENGTH,
                        "Focal length");
                appendExif(sb, exif, ExifInterface.TAG_ORIENTATION,
                        "Orientation");
                float[] latLong = new float[2];
                if (exif.getLatLong(latLong)) {
                    sb.append("GPS: ").append(latLong[0]).append(", ")
                            .append(latLong[1]).append('\n');
                }
            } catch (Exception ignored) {
                sb.append("EXIF: not available\n");
            }
            String message = sb.toString();
            handler.post(() -> {
                Ui.Sheet sheet = ui.bottomSheet(this, file.getName(),
                        "Image information");
                TextView body = ui.text(message, 13, ui.text, false);
                body.setPadding(ui.dp(18), ui.dp(6), ui.dp(18), ui.dp(10));
                body.setTextIsSelectable(true);
                sheet.content.addView(body);
                ui.sheetRow(sheet, R.drawable.ic_share, "Share", null,
                        this::shareCurrent);
                sheet.dialog.show();
            });
        });
    }

    private void appendExif(StringBuilder sb, ExifInterface exif,
                            String tag, String label) {
        String value = exif.getAttribute(tag);
        if (value != null && !value.isEmpty()) {
            sb.append(label).append(": ").append(value).append('\n');
        }
    }

    @Override
    protected void onDestroy() {
        io.shutdownNow();
        super.onDestroy();
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }
}
