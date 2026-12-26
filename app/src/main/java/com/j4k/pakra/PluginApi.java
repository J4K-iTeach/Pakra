package com.j4k.pakra;

import android.content.ComponentName;
import android.content.ClipData;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Intent-based plugin API. Any installed app can offer itself as a
 * Pakra plugin by declaring an exported activity for {@link #ACTION}
 * (see {@code docs/PLUGINS.md} for the developer contract). Pakra
 * discovers those activities with {@link #discover(Context)} and,
 * when the user picks one for a file, launches it with
 * {@link #buildInvokeIntent(Plugin, File, String)}.
 *
 * <p>Security model: the user explicitly picks the plugin, the file
 * is handed over as a read-only {@code content://} URI grant via
 * {@link PakraProvider} (never a raw {@code file://} URI), and no
 * write grant is ever given. The absolute path is included as an
 * informational extra only — plugins must read through the URI.
 */
public final class PluginApi {

    /** Intent action a plugin activity must handle. */
    public static final String ACTION = "com.j4k.pakra.action.PLUGIN";

    /** Plugin API contract version sent with every invocation. */
    public static final int API_VERSION = 1;

    /** Meta-data: human-readable plugin description (String). */
    public static final String META_DESCRIPTION =
            "com.j4k.pakra.plugin.DESCRIPTION";
    /** Meta-data: plugin API version the plugin targets (int). */
    public static final String META_API_VERSION =
            "com.j4k.pakra.plugin.API_VERSION";

    /** Extra (String): absolute path of the file, informational. */
    public static final String EXTRA_FILE_PATH =
            "com.j4k.pakra.extra.FILE_PATH";
    /** Extra (String): file display name. */
    public static final String EXTRA_FILE_NAME =
            "com.j4k.pakra.extra.FILE_NAME";
    /** Extra (String): MIME type of the file. */
    public static final String EXTRA_MIME_TYPE =
            "com.j4k.pakra.extra.MIME_TYPE";
    /** Extra (String): what Pakra asks the plugin to do. */
    public static final String EXTRA_ACTION_REQUESTED =
            "com.j4k.pakra.extra.ACTION_REQUESTED";
    /** Extra (int): {@link #API_VERSION} of the invoking Pakra. */
    public static final String EXTRA_API_VERSION =
            "com.j4k.pakra.extra.API_VERSION";

    /** Result extra (String): optional message from the plugin. */
    public static final String EXTRA_RESULT_MESSAGE =
            "com.j4k.pakra.extra.RESULT_MESSAGE";
    /** Result extra (Uri): optional output file from the plugin. */
    public static final String EXTRA_RESULT_URI =
            "com.j4k.pakra.extra.RESULT_URI";

    /** {@link #EXTRA_ACTION_REQUESTED} value: open/view the file. */
    public static final String REQUEST_VIEW = "view";
    /** {@link #EXTRA_ACTION_REQUESTED} value: edit the file. */
    public static final String REQUEST_EDIT = "edit";
    /** {@link #EXTRA_ACTION_REQUESTED} value: process/convert it. */
    public static final String REQUEST_PROCESS = "process";

    private PluginApi() {
    }

    /** One discovered plugin activity. */
    public static final class Plugin {
        /** User-visible label from the plugin activity. */
        public final String label;
        public final String packageName;
        public final String activityName;
        /** {@link #META_DESCRIPTION} value, or "" when absent. */
        public final String description;
        /**
         * {@link #META_API_VERSION} value, or 0 when the plugin
         * does not declare one (treated as version 1).
         */
        public final int apiVersion;
        /** Source record, e.g. for {@code loadIcon(PackageManager)}. */
        public final ResolveInfo resolveInfo;

        Plugin(final String label, final String packageName,
               final String activityName, final String description,
               final int apiVersion, final ResolveInfo resolveInfo) {
            this.label = label;
            this.packageName = packageName;
            this.activityName = activityName;
            this.description = description;
            this.apiVersion = apiVersion;
            this.resolveInfo = resolveInfo;
        }

        public ComponentName component() {
            return new ComponentName(packageName, activityName);
        }

        @Override
        public String toString() {
            return label;
        }
    }

    /**
     * Finds every installed plugin activity, sorted by label.
     * Pakra itself is excluded. Requires package visibility for the
     * plugin action: Pakra already declares
     * {@code QUERY_ALL_PACKAGES}; if that is ever removed, a
     * {@code <queries>} element for {@link #ACTION} must replace it
     * or discovery silently returns an empty list on Android 11+.
     */
    public static List<Plugin> discover(final Context context) {
        final PackageManager pm = context.getPackageManager();
        final Intent query = new Intent(ACTION);
        final List<ResolveInfo> resolved;
        if (Build.VERSION.SDK_INT >= 33) {
            resolved = pm.queryIntentActivities(query,
                    PackageManager.ResolveInfoFlags.of(
                            PackageManager.GET_META_DATA));
        } else {
            resolved = pm.queryIntentActivities(query,
                    PackageManager.GET_META_DATA);
        }
        final List<Plugin> plugins = new ArrayList<>();
        final Set<String> seen = new HashSet<>();
        final String ownPackage = context.getPackageName();
        for (final ResolveInfo info : resolved) {
            final ActivityInfo activity = info.activityInfo;
            if (activity == null
                    || ownPackage.equals(activity.packageName)) {
                continue;
            }
            final String key = activity.packageName + "/"
                    + activity.name;
            if (!seen.add(key)) continue;
            final Bundle meta = metaDataOf(activity);
            String description = "";
            int apiVersion = 0;
            if (meta != null) {
                final String value = meta.getString(META_DESCRIPTION);
                if (value != null) description = value.trim();
                apiVersion = meta.getInt(META_API_VERSION, 0);
            }
            final CharSequence label = info.loadLabel(pm);
            plugins.add(new Plugin(
                    label == null ? activity.packageName
                            : label.toString(),
                    activity.packageName, activity.name,
                    description, apiVersion, info));
        }
        plugins.sort(Comparator.comparing(
                (Plugin plugin) -> plugin.label,
                String.CASE_INSENSITIVE_ORDER));
        return Collections.unmodifiableList(plugins);
    }

    private static Bundle metaDataOf(final ActivityInfo activity) {
        if (activity.metaData != null) return activity.metaData;
        if (activity.applicationInfo != null) {
            return activity.applicationInfo.metaData;
        }
        return null;
    }

    /** View-request invocation; see the 4-arg overload. */
    public static Intent buildInvokeIntent(final Plugin plugin,
                                           final File file,
                                           final String mime) {
        return buildInvokeIntent(plugin, file, mime, REQUEST_VIEW);
    }

    /**
     * Builds the explicit intent that launches {@code plugin} on
     * {@code file}. The file is exposed as a read-only
     * {@code content://} URI from {@link PakraProvider} with
     * {@link Intent#FLAG_GRANT_READ_URI_PERMISSION} (also placed in
     * the intent {@link ClipData} so the grant survives on all
     * OEM builds); no write grant is included. Launch it with
     * {@code startActivity} or an activity-result launcher to
     * receive the optional result extras.
     *
     * @param mime MIME type, or null to infer it from the file name
     * @param requestedAction one of {@link #REQUEST_VIEW},
     *                        {@link #REQUEST_EDIT},
     *                        {@link #REQUEST_PROCESS}
     */
    public static Intent buildInvokeIntent(final Plugin plugin,
                                           final File file,
                                           final String mime,
                                           final String requestedAction) {
        final Uri uri = PakraProvider.uriFor(file);
        final String type = mime != null && !mime.isEmpty()
                ? mime : PakraProvider.mimeFor(file.getName());
        final Intent intent = new Intent(ACTION);
        intent.setComponent(plugin.component());
        intent.setDataAndType(uri, type);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        intent.setClipData(ClipData.newRawUri(file.getName(), uri));
        intent.putExtra(EXTRA_FILE_PATH, file.getAbsolutePath());
        intent.putExtra(EXTRA_FILE_NAME, file.getName());
        intent.putExtra(EXTRA_MIME_TYPE, type);
        intent.putExtra(EXTRA_ACTION_REQUESTED,
                requestedAction == null || requestedAction.isEmpty()
                        ? REQUEST_VIEW : requestedAction);
        intent.putExtra(EXTRA_API_VERSION, API_VERSION);
        return intent;
    }
}
