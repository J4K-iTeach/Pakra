package com.j4k.pakra;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.DocumentsContract;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Storage Access Framework storage: external SD/USB volumes,
 * Android/data, Android/obb and any folder the user grants through
 * the system picker. Persistable URI permissions survive reboots.
 * Browse, open (copy out), copy in, create folder/file, delete and
 * rename are all real DocumentsContract operations.
 */
public final class SafStorage {

    private SafStorage() {
    }

    public static final class Entry {
        public final String documentId;
        public final String name;
        public final String mimeType;
        public final boolean dir;
        public final long size;
        public final long modified;

        Entry(String documentId, String name, String mimeType,
              long size, long modified) {
            this.documentId = documentId;
            this.name = name == null ? documentId : name;
            this.mimeType = mimeType == null ? "" : mimeType;
            this.dir = DocumentsContract.Document.MIME_TYPE_DIR
                    .equals(this.mimeType);
            this.size = size;
            this.modified = modified;
        }
    }

    /** Saved SAF storage: label + tree URI string. */
    public static final class Saved {
        public final String label;
        public final String treeUri;

        Saved(String label, String treeUri) {
            this.label = label;
            this.treeUri = treeUri;
        }
    }

    public static void takePersistable(Context context, Intent data) {
        if (data == null || data.getData() == null) return;
        int flags = data.getFlags()
                & (Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        if (flags == 0) {
            flags = Intent.FLAG_GRANT_READ_URI_PERMISSION
                    | Intent.FLAG_GRANT_WRITE_URI_PERMISSION;
        }
        try {
            context.getContentResolver().takePersistableUriPermission(
                    data.getData(), flags);
        } catch (SecurityException ignored) {
            // Some providers grant read only; browsing still works.
            try {
                context.getContentResolver()
                        .takePersistableUriPermission(data.getData(),
                                Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (SecurityException ignoredAgain) {
            }
        }
    }

    public static List<Saved> saved(Context context) {
        List<Saved> out = new ArrayList<>();
        String raw = context.getSharedPreferences("pakra",
                Context.MODE_PRIVATE).getString("safStorages", "");
        if (raw == null || raw.isEmpty()) return out;
        for (String line : raw.split("\n")) {
            int split = line.indexOf('\t');
            if (split > 0) {
                out.add(new Saved(line.substring(0, split),
                        line.substring(split + 1)));
            }
        }
        return out;
    }

    public static void save(Context context, String label, String treeUri) {
        List<Saved> list = saved(context);
        for (Saved s : list) {
            if (s.treeUri.equals(treeUri)) return;
        }
        list.add(new Saved(label, treeUri));
        writeSaved(context, list);
    }

    public static void remove(Context context, String treeUri) {
        List<Saved> list = saved(context);
        list.removeIf(s -> s.treeUri.equals(treeUri));
        writeSaved(context, list);
        try {
            context.getContentResolver().releasePersistableUriPermission(
                    Uri.parse(treeUri),
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                            | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        } catch (Exception ignored) {
        }
    }

    private static void writeSaved(Context context, List<Saved> list) {
        StringBuilder sb = new StringBuilder();
        for (Saved s : list) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(s.label.replace('\t', ' ').replace('\n', ' '))
                    .append('\t').append(s.treeUri);
        }
        context.getSharedPreferences("pakra", Context.MODE_PRIVATE)
                .edit().putString("safStorages", sb.toString()).apply();
    }

    public static String rootDocumentId(String treeUri) {
        return DocumentsContract.getTreeDocumentId(Uri.parse(treeUri));
    }

    public static Uri documentUri(String treeUri, String documentId) {
        return DocumentsContract.buildDocumentUriUsingTree(
                Uri.parse(treeUri), documentId);
    }

    public static String displayName(Context context, String treeUri,
                                     String documentId) {
        Cursor cursor = null;
        try {
            cursor = context.getContentResolver().query(
                    documentUri(treeUri, documentId),
                    new String[]{DocumentsContract.Document.COLUMN_DISPLAY_NAME},
                    null, null, null);
            if (cursor != null && cursor.moveToFirst()) {
                String name = cursor.getString(0);
                if (name != null) return name;
            }
        } catch (Exception ignored) {
        } finally {
            if (cursor != null) cursor.close();
        }
        int slash = documentId.lastIndexOf('/');
        return slash >= 0 ? documentId.substring(slash + 1) : documentId;
    }

    public static List<Entry> list(Context context, String treeUri,
                                   String parentDocumentId) {
        List<Entry> out = new ArrayList<>();
        Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(
                Uri.parse(treeUri), parentDocumentId);
        String[] projection = {
                DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                DocumentsContract.Document.COLUMN_MIME_TYPE,
                DocumentsContract.Document.COLUMN_SIZE,
                DocumentsContract.Document.COLUMN_LAST_MODIFIED};
        Cursor cursor = null;
        try {
            cursor = context.getContentResolver().query(children,
                    projection, null, null, null);
            if (cursor != null) {
                while (cursor.moveToNext()) {
                    out.add(new Entry(cursor.getString(0),
                            cursor.getString(1), cursor.getString(2),
                            cursor.isNull(3) ? 0 : cursor.getLong(3),
                            cursor.isNull(4) ? 0 : cursor.getLong(4)));
                }
            }
        } catch (Exception ignored) {
        } finally {
            if (cursor != null) cursor.close();
        }
        Collections.sort(out, (a, b) -> {
            if (a.dir != b.dir) return a.dir ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return out;
    }

    /** Copy a SAF document out to a real file (open/edit/share). */
    public static File copyOut(Context context, String treeUri,
                               Entry entry, File destDir) throws Exception {
        destDir.mkdirs();
        File dest = ZipTools.uniqueFile(new File(destDir, entry.name));
        ContentResolver resolver = context.getContentResolver();
        try (InputStream in = resolver.openInputStream(
                documentUri(treeUri, entry.documentId));
             OutputStream out = new FileOutputStream(dest)) {
            if (in == null) throw new IllegalStateException(
                    "Provider returned no stream");
            byte[] buffer = new byte[128 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        return dest;
    }

    /** Copy a real file into a SAF folder. Returns new document name. */
    public static String copyIn(Context context, String treeUri,
                                String parentDocumentId, File local)
            throws Exception {
        String mime = mimeFor(local.getName());
        Uri created = DocumentsContract.createDocument(
                context.getContentResolver(),
                documentUri(treeUri, parentDocumentId),
                local.isDirectory()
                        ? DocumentsContract.Document.MIME_TYPE_DIR : mime,
                local.getName());
        if (created == null) {
            throw new IllegalStateException("Provider refused create");
        }
        if (!local.isDirectory()) {
            try (InputStream in = new java.io.FileInputStream(local);
                 OutputStream out = context.getContentResolver()
                         .openOutputStream(created, "wt")) {
                if (out == null) throw new IllegalStateException(
                        "Provider returned no output stream");
                byte[] buffer = new byte[128 * 1024];
                int n;
                while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            }
        }
        return local.getName();
    }

    public static boolean delete(Context context, String treeUri,
                                 Entry entry) {
        try {
            return DocumentsContract.deleteDocument(
                    context.getContentResolver(),
                    documentUri(treeUri, entry.documentId));
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean rename(Context context, String treeUri,
                                 Entry entry, String newName) {
        try {
            return DocumentsContract.renameDocument(
                    context.getContentResolver(),
                    documentUri(treeUri, entry.documentId),
                    newName) != null;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean createFolder(Context context, String treeUri,
                                       String parentDocumentId, String name) {
        try {
            return DocumentsContract.createDocument(
                    context.getContentResolver(),
                    documentUri(treeUri, parentDocumentId),
                    DocumentsContract.Document.MIME_TYPE_DIR, name) != null;
        } catch (Exception e) {
            return false;
        }
    }

    public static boolean createFile(Context context, String treeUri,
                                     String parentDocumentId, String name) {
        try {
            return DocumentsContract.createDocument(
                    context.getContentResolver(),
                    documentUri(treeUri, parentDocumentId),
                    mimeFor(name), name) != null;
        } catch (Exception e) {
            return false;
        }
    }

    public static String mimeFor(String name) {
        String ext = LanguageIcons.extension(name);
        switch (ext) {
            case "txt": case "md": case "log": return "text/plain";
            case "json": return "application/json";
            case "xml": return "text/xml";
            case "html": case "htm": return "text/html";
            case "jpg": case "jpeg": return "image/jpeg";
            case "png": return "image/png";
            case "gif": return "image/gif";
            case "webp": return "image/webp";
            case "mp4": return "video/mp4";
            case "mp3": return "audio/mpeg";
            case "pdf": return "application/pdf";
            case "zip": return "application/zip";
            case "apk":
                return "application/vnd.android.package-archive";
            default: return "application/octet-stream";
        }
    }
}
