package com.j4k.pakra;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Canvas;
import android.graphics.drawable.Drawable;
import android.media.ThumbnailUtils;
import android.os.Handler;
import android.os.Looper;
import android.provider.MediaStore;
import android.util.LruCache;
import android.widget.ImageView;

import java.io.File;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Real thumbnails: images decoded with sampling, videos through
 * ThumbnailUtils, APK icons from PackageManager. Everything is cached
 * in an LRU memory cache and loaded off the UI thread; recycled rows
 * are protected by a path tag check.
 */
public final class Thumbs {

    private static final ExecutorService POOL = Executors.newFixedThreadPool(4);
    private static final Handler UI = new Handler(Looper.getMainLooper());
    private static final LruCache<String, Bitmap> CACHE =
            new LruCache<String, Bitmap>(24 * 1024 * 1024) {
                @Override
                protected int sizeOf(String key, Bitmap value) {
                    return value.getByteCount();
                }
            };

    private static final Set<String> FAILED =
            ConcurrentHashMap.newKeySet();
    private static final Set<String> IN_FLIGHT =
            ConcurrentHashMap.newKeySet();

    private Thumbs() {
    }

    public static boolean isImage(String name) {
        String ext = LanguageIcons.extension(name);
        switch (ext) {
            case "jpg": case "jpeg": case "png": case "gif": case "webp":
            case "bmp": case "heic": case "heif": case "avif":
                return true;
            default:
                return false;
        }
    }

    public static boolean isVideo(String name) {
        String ext = LanguageIcons.extension(name);
        switch (ext) {
            case "mp4": case "mkv": case "avi": case "mov": case "webm":
            case "3gp": case "flv": case "wmv": case "m4v":
                return true;
            default:
                return false;
        }
    }

    public static boolean isApk(String name) {
        String ext = LanguageIcons.extension(name);
        return ext.equals("apk") || ext.equals("apks") || ext.equals("xapk")
                || ext.equals("aab") || ext.equals("apkm");
    }

    /** Loads a thumbnail into the ImageView; returns false if not thumbable. */
    public static boolean load(Context context, File file, int sizePx,
                               ImageView target) {
        return load(context, file, sizePx, target, file.lastModified());
    }

    public static boolean load(Context context, File file, int sizePx,
                               ImageView target, long modified) {
        String name = file.getName();
        if (!isImage(name) && !isVideo(name) && !isApk(name)) return false;
        String key = file.getAbsolutePath() + "@" + sizePx + ":"
                + modified;
        target.setTag(key);
        target.animate().cancel();
        target.setAlpha(1f);
        target.setImageDrawable(null);
        Bitmap cached = CACHE.get(key);
        if (cached != null) {
            target.setImageBitmap(cached);
            target.setScaleType(ImageView.ScaleType.CENTER_CROP);
            return true;
        }
        if (FAILED.contains(key)) return false;
        if (!IN_FLIGHT.add(key)) return true;
        final Context appContext = context.getApplicationContext();
        POOL.execute(() -> {
            Bitmap bitmap = null;
            try {
                if (isImage(name)) {
                    bitmap = decodeSampled(file, sizePx);
                } else if (isVideo(name)) {
                    bitmap = ThumbnailUtils.createVideoThumbnail(
                            file.getAbsolutePath(),
                            MediaStore.Images.Thumbnails.MINI_KIND);
                } else {
                    bitmap = apkIcon(appContext, file, sizePx);
                }
            } catch (Exception ignored) {
            }
            IN_FLIGHT.remove(key);
            if (bitmap == null) {
                FAILED.add(key);
                return;
            }
            Bitmap scaled = scaleTo(bitmap, sizePx);
            CACHE.put(key, scaled);
            UI.post(() -> {
                if (key.equals(target.getTag())) {
                    // Normal speed only: show it the moment it
                    // is ready, no fade delay.
                    target.setImageBitmap(scaled);
                    target.setScaleType(ImageView.ScaleType.CENTER_CROP);
                    target.setAlpha(1f);
                }
            });
        });
        return true;
    }

    private static Bitmap decodeSampled(File file, int sizePx) {
        BitmapFactory.Options bounds = new BitmapFactory.Options();
        bounds.inJustDecodeBounds = true;
        BitmapFactory.decodeFile(file.getAbsolutePath(), bounds);
        int sample = 1;
        while (bounds.outWidth / (sample * 2) >= sizePx
                && bounds.outHeight / (sample * 2) >= sizePx) {
            sample *= 2;
        }
        BitmapFactory.Options options = new BitmapFactory.Options();
        options.inSampleSize = sample;
        return BitmapFactory.decodeFile(file.getAbsolutePath(), options);
    }

    private static Bitmap apkIcon(Context context, File file, int sizePx) {
        PackageManager pm = context.getPackageManager();
        PackageInfo info = pm.getPackageArchiveInfo(file.getAbsolutePath(), 0);
        if (info == null || info.applicationInfo == null) return null;
        ApplicationInfo appInfo = info.applicationInfo;
        appInfo.sourceDir = file.getAbsolutePath();
        appInfo.publicSourceDir = file.getAbsolutePath();
        Drawable drawable = appInfo.loadIcon(pm);
        if (drawable == null) return null;
        Bitmap bitmap = Bitmap.createBitmap(sizePx, sizePx,
                Bitmap.Config.ARGB_8888);
        Canvas canvas = new Canvas(bitmap);
        drawable.setBounds(0, 0, sizePx, sizePx);
        drawable.draw(canvas);
        return bitmap;
    }

    private static Bitmap scaleTo(Bitmap bitmap, int sizePx) {
        int w = bitmap.getWidth();
        int h = bitmap.getHeight();
        if (w <= sizePx && h <= sizePx) return bitmap;
        float scale = Math.min((float) sizePx / w, (float) sizePx / h);
        return Bitmap.createScaledBitmap(bitmap,
                Math.max(1, Math.round(w * scale)),
                Math.max(1, Math.round(h * scale)), true);
    }

    public static void clearCache() {
        CACHE.evictAll();
    }
}
