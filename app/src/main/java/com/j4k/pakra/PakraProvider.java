package com.j4k.pakra;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;

import java.io.File;
import java.io.FileNotFoundException;
import java.util.Locale;

/**
 * Read-only provider so files opened or installed from Pakra can be
 * handed to other apps as content:// URIs (no file:// exposure).
 * URI form: content://com.j4k.pakra.files/file/<url-encoded path>
 */
public class PakraProvider extends ContentProvider {

    public static Uri uriFor(File file) {
        return new Uri.Builder()
                .scheme("content")
                .authority("com.j4k.pakra.files")
                .appendPath("file")
                .appendPath(file.getAbsolutePath())
                .build();
    }

    private File fileFor(Uri uri) {
        String path = uri.getLastPathSegment();
        if (path == null) return null;
        return new File(path);
    }

    @Override
    public boolean onCreate() {
        return true;
    }

    @Override
    public ParcelFileDescriptor openFile(Uri uri, String mode)
            throws FileNotFoundException {
        File file = fileFor(uri);
        if (file == null || !file.isFile()) {
            throw new FileNotFoundException(String.valueOf(uri));
        }
        int m = ParcelFileDescriptor.MODE_READ_ONLY;
        if (mode != null && mode.contains("w")) {
            m = ParcelFileDescriptor.MODE_READ_WRITE;
        }
        return ParcelFileDescriptor.open(file, m);
    }

    @Override
    public String getType(Uri uri) {
        File file = fileFor(uri);
        if (file == null) return "*/*";
        String ext = LanguageIcons.extension(file.getName());
        String type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
        if (type != null) return type;
        if ("apk".equals(ext)) return "application/vnd.android.package-archive";
        if ("zip".equals(ext)) return "application/zip";
        return "*/*";
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        File file = fileFor(uri);
        MatrixCursor cursor = new MatrixCursor(
                new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
        if (file != null) {
            cursor.addRow(new Object[]{file.getName(), file.length()});
        }
        return cursor;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection,
                      String[] selectionArgs) {
        return 0;
    }

    static String mimeFor(String fileName) {
        String ext = LanguageIcons.extension(fileName.toLowerCase(Locale.ROOT));
        String type = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
        if (type != null) return type;
        switch (ext) {
            case "apk":
                return "application/vnd.android.package-archive";
            case "zip":
            case "tar.gz": case "tar.bz2": case "tar.xz":
            case "tar.zst":
                return "application/x-tar";
            case "jar":
                return "application/zip";
            case "md":
            case "txt":
            case "log":
            case "smali":
                return "text/plain";
            case "json":
                return "application/json";
            case "xml":
                return "text/xml";
            default:
                return LanguageIcons.isCode(fileName) ? "text/plain" : "*/*";
        }
    }
}
