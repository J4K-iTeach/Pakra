package com.j4k.pakra;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * Update check against the public GitHub release that Pakra ships
 * from. {@link #checkLatest()} reads the {@code pakra-latest}
 * release, {@link #downloadApk} streams its {@code Pakra.apk} asset
 * to disk with progress. Installing is deliberately not done here:
 * the caller builds the install intent (via {@link PakraProvider})
 * so the user always confirms in the system installer.
 *
 * <p>All methods do network/file IO and must be called off the UI
 * thread. Only HTTPS URLs are accepted for the download.
 */
public final class Updater {

    public static final String RELEASE_API_URL =
            "https://api.github.com/repos/J4K-iTeach/Pakra"
                    + "/releases/tags/pakra-latest";
    public static final String APK_ASSET_NAME = "Pakra.apk";

    private static final int CONNECT_TIMEOUT_MS = 15_000;
    private static final int READ_TIMEOUT_MS = 30_000;
    private static final int MAX_RESPONSE_BYTES = 1024 * 1024;
    private static final long MAX_APK_BYTES = 500L * 1024 * 1024;
    private static final String FALLBACK_USER_AGENT =
            "Pakra (Android; +https://github.com/J4K-iTeach/Pakra)";

    private Updater() {
    }

    /** One GitHub release, reduced to what the update UI needs. */
    public static final class UpdateInfo {
        /** Release tag, e.g. "pakra-latest". */
        public final String tagName;
        /** Release title, e.g. "Pakra V0.3.0". */
        public final String name;
        /** Release notes (Markdown), may be "". */
        public final String body;
        /** ISO-8601 publish time, may be "". */
        public final String publishedAt;
        /**
         * Version extracted from the release title (falling back to
         * the tag), e.g. "0.3.0"; "" when none is present.
         */
        public final String version;
        /** Direct Pakra.apk download URL, or null when no APK asset. */
        public final String apkUrl;
        /** APK size in bytes, or -1 when unknown/no APK asset. */
        public final long apkSize;

        UpdateInfo(final String tagName, final String name,
                   final String body, final String publishedAt,
                   final String version, final String apkUrl,
                   final long apkSize) {
            this.tagName = tagName;
            this.name = name;
            this.body = body;
            this.publishedAt = publishedAt;
            this.version = version;
            this.apkUrl = apkUrl;
            this.apkSize = apkSize;
        }

        /** True when this release is newer than {@code current}. */
        public boolean isNewerThan(final String currentVersion) {
            return !version.isEmpty()
                    && compareVersions(version, currentVersion) > 0;
        }
    }

    /** Download progress; {@code totalBytes} is -1 when unknown. */
    public interface ProgressListener {
        void onProgress(long downloadedBytes, long totalBytes);
    }

    /**
     * Fetches the latest published Pakra release from GitHub.
     *
     * @throws IOException   on network failure, a non-200 response
     *                       (including GitHub rate limiting), or an
     *                       oversized response
     * @throws JSONException if GitHub returns malformed JSON
     */
    public static UpdateInfo checkLatest()
            throws IOException, JSONException {
        final HttpURLConnection connection = openHttps(RELEASE_API_URL);
        try {
            connection.setRequestProperty("Accept",
                    "application/vnd.github+json");
            connection.setRequestProperty("X-GitHub-Api-Version",
                    "2022-11-28");
            final int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IOException(httpErrorMessage(
                        "Update check failed", code, connection));
            }
            final String json = readCapped(connection.getInputStream(),
                    MAX_RESPONSE_BYTES);
            return parseRelease(new JSONObject(json));
        } finally {
            connection.disconnect();
        }
    }

    private static UpdateInfo parseRelease(final JSONObject root) {
        final String tagName = root.optString("tag_name", "");
        final String name = root.optString("name", "");
        final String body = root.optString("body", "");
        final String publishedAt = root.optString("published_at", "");
        String version = extractVersion(name);
        if (version.isEmpty()) version = extractVersion(tagName);

        String apkUrl = null;
        long apkSize = -1;
        String fallbackUrl = null;
        long fallbackSize = -1;
        final JSONArray assets = root.optJSONArray("assets");
        if (assets != null) {
            for (int i = 0; i < assets.length(); i++) {
                final JSONObject asset = assets.optJSONObject(i);
                if (asset == null) continue;
                final String assetName = asset.optString("name", "");
                final String url =
                        asset.optString("browser_download_url", "");
                if (url.isEmpty()) continue;
                final long size = asset.optLong("size", -1);
                if (APK_ASSET_NAME.equals(assetName)) {
                    apkUrl = url;
                    apkSize = size;
                    break;
                }
                if (fallbackUrl == null
                        && assetName.toLowerCase().endsWith(".apk")) {
                    fallbackUrl = url;
                    fallbackSize = size;
                }
            }
        }
        if (apkUrl == null) {
            apkUrl = fallbackUrl;
            apkSize = fallbackSize;
        }
        return new UpdateInfo(tagName, name, body, publishedAt,
                version, apkUrl, apkSize);
    }

    /**
     * Compares dotted versions by their numeric runs only, so
     * "V0.3.0", "0.3.0" and "Pakra 0.3" all compare equal-ish:
     * missing segments count as 0. Returns a negative value when
     * {@code a} is older, 0 when equal, positive when newer.
     * Pre-release suffixes are ignored ("1.0-beta" == "1.0").
     */
    public static int compareVersions(final String a, final String b) {
        final List<Long> left = numericRuns(a);
        final List<Long> right = numericRuns(b);
        final int count = Math.max(left.size(), right.size());
        for (int i = 0; i < count; i++) {
            final long l = i < left.size() ? left.get(i) : 0L;
            final long r = i < right.size() ? right.get(i) : 0L;
            if (l != r) return l < r ? -1 : 1;
        }
        return 0;
    }

    /**
     * "Pakra V0.3.0" -&gt; "0.3.0"; "" when no digits are present.
     * Only the first dotted number group counts, so a trailing
     * build number in the title cannot inflate the version.
     */
    static String extractVersion(final String text) {
        if (text == null) return "";
        int i = 0;
        while (i < text.length()
                && !Character.isDigit(text.charAt(i))) {
            i++;
        }
        if (i >= text.length()) return "";
        final StringBuilder out = new StringBuilder();
        while (i < text.length()) {
            final char c = text.charAt(i);
            if (Character.isDigit(c)) {
                out.append(c);
                i++;
            } else if (c == '.' && i + 1 < text.length()
                    && Character.isDigit(text.charAt(i + 1))) {
                out.append('.');
                i++;
            } else {
                break;
            }
        }
        return out.toString();
    }

    private static List<Long> numericRuns(final String text) {
        final List<Long> runs = new ArrayList<>();
        if (text == null) return runs;
        long current = -1;
        for (int i = 0; i < text.length(); i++) {
            final char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                if (current < 0) current = 0;
                // Saturate instead of overflowing on absurd input.
                if (current < 1_000_000_000L) {
                    current = current * 10 + (c - '0');
                }
            } else if (current >= 0) {
                runs.add(current);
                current = -1;
            }
        }
        if (current >= 0) runs.add(current);
        return runs;
    }

    /**
     * Downloads an APK (normally {@link UpdateInfo#apkUrl}) into
     * {@code destDir/Pakra.apk}, streaming with progress. The file
     * is written to {@code Pakra.apk.part} first and renamed only
     * on success, so a failed download never leaves a half APK that
     * looks installable. Redirects are followed by
     * {@link HttpURLConnection} (GitHub assets redirect to its CDN).
     *
     * @param context  used only for the User-Agent version; may be
     *                 null
     * @param listener progress callback on the calling thread, or
     *                 null
     * @return the downloaded {@code Pakra.apk} file
     * @throws IOException on a non-HTTPS URL, network failure,
     *                     non-200 response, an oversized download,
     *                     or a local write failure
     */
    public static File downloadApk(final Context context,
                                   final String url,
                                   final File destDir,
                                   final ProgressListener listener)
            throws IOException {
        if (destDir == null) {
            throw new IOException("No download directory");
        }
        if (!destDir.isDirectory() && !destDir.mkdirs()
                && !destDir.isDirectory()) {
            throw new IOException("Cannot create download directory: "
                    + destDir.getAbsolutePath());
        }
        final File destination = new File(destDir, APK_ASSET_NAME);
        final File partial = new File(destDir, APK_ASSET_NAME + ".part");
        final HttpURLConnection connection = openHttps(url);
        try {
            connection.setRequestProperty("User-Agent",
                    userAgent(context));
            final int code = connection.getResponseCode();
            if (code != HttpURLConnection.HTTP_OK) {
                throw new IOException(httpErrorMessage(
                        "Download failed", code, connection));
            }
            final long total = connection.getContentLengthLong();
            if (total > MAX_APK_BYTES) {
                throw new IOException("APK download too large: "
                        + total + " bytes");
            }
            long downloaded = 0;
            try (InputStream in = connection.getInputStream();
                 OutputStream out = new FileOutputStream(partial)) {
                final byte[] buffer = new byte[64 * 1024];
                int count;
                while ((count = in.read(buffer)) != -1) {
                    downloaded += count;
                    if (downloaded > MAX_APK_BYTES) {
                        throw new IOException(
                                "APK download too large");
                    }
                    out.write(buffer, 0, count);
                    if (listener != null) {
                        listener.onProgress(downloaded, total);
                    }
                }
            }
            if (total > 0 && downloaded != total) {
                throw new IOException("Download incomplete: "
                        + downloaded + " of " + total + " bytes");
            }
            if (destination.exists() && !destination.delete()) {
                throw new IOException("Cannot replace existing "
                        + destination.getName());
            }
            if (!partial.renameTo(destination)) {
                throw new IOException("Cannot finish download to "
                        + destination.getAbsolutePath());
            }
            if (listener != null) {
                listener.onProgress(downloaded, total);
            }
            return destination;
        } catch (final IOException e) {
            // Never leave a partial file behind on failure.
            if (partial.exists() && !partial.delete()) {
                // Best effort only; the .part suffix keeps it inert.
            }
            throw e;
        } finally {
            connection.disconnect();
        }
    }

    private static HttpURLConnection openHttps(final String url)
            throws IOException {
        if (url == null || !url.startsWith("https://")) {
            throw new IOException("Refusing non-HTTPS URL: " + url);
        }
        final HttpURLConnection connection =
                (HttpURLConnection) new URL(url).openConnection();
        connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
        connection.setReadTimeout(READ_TIMEOUT_MS);
        connection.setInstanceFollowRedirects(true);
        connection.setRequestProperty("User-Agent",
                FALLBACK_USER_AGENT);
        return connection;
    }

    private static String userAgent(final Context context) {
        if (context == null) return FALLBACK_USER_AGENT;
        try {
            final PackageInfo info = context.getPackageManager()
                    .getPackageInfo(context.getPackageName(), 0);
            if (info.versionName != null
                    && !info.versionName.isEmpty()) {
                return "Pakra/" + info.versionName
                        + " (Android; +https://github.com"
                        + "/J4K-iTeach/Pakra)";
            }
        } catch (final PackageManager.NameNotFoundException ignored) {
            // Fall through to the generic agent string.
        }
        return FALLBACK_USER_AGENT;
    }

    private static String httpErrorMessage(
            final String prefix, final int code,
            final HttpURLConnection connection) {
        final StringBuilder message = new StringBuilder(prefix)
                .append(" (HTTP ").append(code).append(')');
        if (code == 403 || code == 429) {
            message.append(": GitHub rate limit may be reached, "
                    + "try again later");
        }
        final String remaining = connection.getHeaderField(
                "X-RateLimit-Remaining");
        if (remaining != null) {
            message.append(" [rate limit remaining: ")
                    .append(remaining).append(']');
        }
        return message.toString();
    }

    private static String readCapped(final InputStream in,
                                     final int maxBytes)
            throws IOException {
        try (InputStream stream = in) {
            final ByteArrayOutputStream bytes =
                    new ByteArrayOutputStream();
            final byte[] buffer = new byte[16 * 1024];
            int count;
            while ((count = stream.read(buffer)) != -1) {
                if (bytes.size() + count > maxBytes) {
                    throw new IOException("Response too large");
                }
                bytes.write(buffer, 0, count);
            }
            return new String(bytes.toByteArray(),
                    StandardCharsets.UTF_8);
        }
    }
}
