package com.j4k.pakra;

import jcifs.CIFSContext;
import jcifs.config.PropertyConfiguration;
import jcifs.context.BaseContext;
import jcifs.smb.NtlmPasswordAuthenticator;
import jcifs.smb.SmbFile;
import jcifs.smb.SmbFileInputStream;
import jcifs.smb.SmbFileOutputStream;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Properties;

/**
 * SMB2/SMB3 client for Pakra V0.3.0, backed by jcifs-ng 2.1.10
 * ({@code eu.agno3.jcifs:jcifs-ng:2.1.10}), mirroring the shape of
 * {@link NetworkClients} (FTP/SFTP/WebDAV).
 *
 * Every method does network and file IO and must be called off the
 * UI thread. Paths are raw (not URL-encoded) and relative to the
 * share root: {@code ""} or {@code "/"} means the share root itself,
 * and both {@code /} and {@code \} separators are accepted. An empty
 * user means anonymous access. Each call builds a fresh context, so
 * no credentials are retained between calls.
 */
public final class SmbClient {

    private SmbClient() {
    }

    private static final int BUFFER = 128 * 1024;
    private static final int CONNECT_TIMEOUT_MS = 20_000;
    private static final int DATA_TIMEOUT_MS = 60_000;

    // ==================================================================
    // Context and URL building
    // ==================================================================

    private static CIFSContext context(final String user, final String pass)
            throws Exception {
        final Properties props = new Properties();
        // SMB2.0.2 through SMB3.1.1 only: SMB1 is refused on purpose,
        // it is insecure and disabled by default on modern servers.
        props.setProperty("jcifs.smb.client.minVersion", "SMB202");
        props.setProperty("jcifs.smb.client.maxVersion", "SMB311");
        // No DFS referral resolution: direct host/share paths only.
        props.setProperty("jcifs.smb.client.dfs.disabled", "true");
        props.setProperty("jcifs.smb.client.connTimeout",
                String.valueOf(CONNECT_TIMEOUT_MS));
        props.setProperty("jcifs.smb.client.responseTimeout",
                String.valueOf(DATA_TIMEOUT_MS));
        props.setProperty("jcifs.smb.client.soTimeout",
                String.valueOf(DATA_TIMEOUT_MS));
        final CIFSContext base =
                new BaseContext(new PropertyConfiguration(props));
        final String cleanUser = user == null ? "" : user.trim();
        if (cleanUser.isEmpty()) {
            return base.withAnonymousCredentials();
        }
        return base.withCredentials(new NtlmPasswordAuthenticator(
                "", cleanUser, pass == null ? "" : pass));
    }

    /** Minimal segment encoding so names survive URL parsing. */
    private static String encodeSegment(final String segment) {
        return segment.replace("%", "%25")
                .replace(" ", "%20")
                .replace("#", "%23")
                .replace("?", "%3F");
    }

    private static String cleanHost(final String host) throws IOException {
        String clean = host == null ? "" : host.trim();
        if (clean.toLowerCase(Locale.US).startsWith("smb://")) {
            clean = clean.substring("smb://".length());
        }
        while (clean.endsWith("/")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        if (clean.isEmpty()) {
            throw new IOException("SMB host is empty");
        }
        if (clean.contains("/") || clean.contains("\\")
                || clean.contains(" ") || clean.contains("@")) {
            throw new IOException("SMB host must be a hostname or IP only"
                    + " (put the share in the share field): " + host);
        }
        return clean;
    }

    private static String cleanShare(final String share) throws IOException {
        String clean = share == null ? "" : share.trim().replace('\\', '/');
        while (clean.startsWith("/")) clean = clean.substring(1);
        while (clean.endsWith("/")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        if (clean.isEmpty()) {
            throw new IOException("SMB share name is empty"
                    + " (browsing a server's shares is not supported)");
        }
        if (clean.contains("/")) {
            throw new IOException("SMB share must be the share name only"
                    + " (put folders in the path): " + share);
        }
        return encodeSegment(clean);
    }

    /**
     * Builds {@code smb://host/share/path} (with a trailing slash when
     * {@code directory} is true, which jcifs-ng needs to treat the
     * target as a folder for listing, mkdir and folder delete).
     */
    private static String smbUrl(final String host, final String share,
                                 final String path, final boolean directory)
            throws IOException {
        final StringBuilder url = new StringBuilder("smb://")
                .append(cleanHost(host)).append('/')
                .append(cleanShare(share)).append('/');
        final String cleanPath =
                path == null ? "" : path.trim().replace('\\', '/');
        for (final String segment : cleanPath.split("/")) {
            if (segment.isEmpty() || ".".equals(segment)) continue;
            if ("..".equals(segment)) {
                throw new IOException(
                        "SMB path must stay inside the share: " + path);
            }
            url.append(encodeSegment(segment)).append('/');
        }
        if (!directory && url.length() > 0
                && url.charAt(url.length() - 1) == '/'
                && cleanPath.replace("/", "").length() > 0) {
            url.setLength(url.length() - 1);
        }
        return url.toString();
    }

    /** Human-readable {@code //host/share/path} for error messages. */
    private static String displayPath(final String host, final String share,
                                      final String path) {
        final String cleanPath =
                path == null ? "" : path.trim().replace('\\', '/');
        final StringBuilder display = new StringBuilder("//")
                .append(host == null ? "" : host.trim()).append('/')
                .append(share == null ? "" : share.trim());
        if (!cleanPath.isEmpty() && !"/".equals(cleanPath)) {
            if (!cleanPath.startsWith("/")) display.append('/');
            display.append(cleanPath);
        }
        return display.toString();
    }

    /** One context (one authentication) is shared per operation. */
    private static SmbFile open(final CIFSContext ctx, final String host,
                                final String share, final String path,
                                final boolean directory) throws Exception {
        return new SmbFile(smbUrl(host, share, path, directory), ctx);
    }

    /** Rejects empty/root paths where a file or folder name is needed. */
    private static void requirePath(final String path, final String what)
            throws IOException {
        final String clean =
                path == null ? "" : path.trim().replace('\\', '/');
        if (clean.replace("/", "").isEmpty()) {
            throw new IOException("SMB " + what
                    + " path is empty (the share root cannot be used here)");
        }
    }

    private static void ensureParent(final File dest) throws IOException {
        final File parent = dest.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException(
                    "Cannot create folder " + parent.getAbsolutePath());
        }
    }

    private static void deletePartial(final File dest) {
        if (dest != null && dest.exists() && !dest.delete()) {
            dest.deleteOnExit();
        }
    }

    // ==================================================================
    // Operations
    // ==================================================================

    /**
     * Lists {@code path} inside the share (empty or "/" for the share
     * root). Each entry is {@code [name, isDir ("1"/"0"), sizeBytes,
     * modifiedMillis]}; folder sizes are reported as 0. Sorted
     * folders first, then by name, like {@link NetworkClients}.
     */
    public static List<String[]> list(final String host, final String share,
                                      final String path, final String user,
                                      final String pass) throws Exception {
        final SmbFile dir = open(context(user, pass), host, share, path, true);
        if (!dir.exists()) {
            throw new IOException("SMB folder not found: "
                    + displayPath(host, share, path));
        }
        if (!dir.isDirectory()) {
            throw new IOException("SMB path is not a folder: "
                    + displayPath(host, share, path));
        }
        final SmbFile[] children = dir.listFiles();
        final List<String[]> entries = new ArrayList<>();
        if (children != null) {
            for (final SmbFile child : children) {
                String name = child.getName();
                if (name == null) continue;
                // jcifs-ng returns folder names with a trailing slash.
                while (name.endsWith("/")) {
                    name = name.substring(0, name.length() - 1);
                }
                if (name.isEmpty() || ".".equals(name)
                        || "..".equals(name)) {
                    continue;
                }
                final boolean isDir = child.isDirectory();
                entries.add(new String[]{
                        name,
                        isDir ? "1" : "0",
                        String.valueOf(isDir ? 0 : child.length()),
                        String.valueOf(child.lastModified()),
                });
            }
        }
        Collections.sort(entries, Comparator
                .comparing((String[] e) -> !"1".equals(e[1]))
                .thenComparing(e -> e[0].toLowerCase(Locale.US)));
        return entries;
    }

    /** Downloads {@code remotePath} to the local file {@code dest}. */
    public static void download(final String host, final String share,
                                final String remotePath, final String user,
                                final String pass, final File dest)
            throws Exception {
        if (dest == null) throw new IOException("Download destination is null");
        requirePath(remotePath, "download");
        final SmbFile remote =
                open(context(user, pass), host, share, remotePath, false);
        if (!remote.exists()) {
            throw new IOException("SMB file not found: "
                    + displayPath(host, share, remotePath));
        }
        if (remote.isDirectory()) {
            throw new IOException("SMB path is a folder, not a file: "
                    + displayPath(host, share, remotePath));
        }
        ensureParent(dest);
        boolean ok = false;
        try (InputStream in = new BufferedInputStream(
                     new SmbFileInputStream(remote));
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(dest))) {
            final byte[] buffer = new byte[BUFFER];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            out.flush();
            ok = true;
        } finally {
            if (!ok) deletePartial(dest);
        }
    }

    /**
     * Uploads {@code local} into the remote folder {@code remoteDir}
     * (empty or "/" for the share root), keeping its file name and
     * overwriting a same-named remote file.
     */
    public static void upload(final String host, final String share,
                              final String remoteDir, final String user,
                              final String pass, final File local)
            throws Exception {
        if (local == null || !local.isFile()) {
            throw new IOException("Local file not found: "
                    + (local == null ? "(null)" : local.getAbsolutePath()));
        }
        final CIFSContext ctx = context(user, pass);
        final SmbFile dir = open(ctx, host, share, remoteDir, true);
        if (!dir.exists()) {
            throw new IOException("SMB folder not found: "
                    + displayPath(host, share, remoteDir));
        }
        if (!dir.isDirectory()) {
            throw new IOException("SMB path is not a folder: "
                    + displayPath(host, share, remoteDir));
        }
        final String targetPath = remoteDir == null
                || remoteDir.trim().isEmpty() || "/".equals(remoteDir.trim())
                ? local.getName()
                : remoteDir.trim().replace('\\', '/').replaceAll("/+$", "")
                        + "/" + local.getName();
        final SmbFile target = open(ctx, host, share, targetPath, false);
        if (target.exists() && target.isDirectory()) {
            throw new IOException("SMB upload target is a folder: "
                    + displayPath(host, share, targetPath));
        }
        try (InputStream in = new BufferedInputStream(
                     new FileInputStream(local));
             OutputStream out = new BufferedOutputStream(
                     new SmbFileOutputStream(target))) {
            final byte[] buffer = new byte[BUFFER];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
            out.flush();
        }
    }

    /**
     * Deletes the file or empty folder at {@code remotePath}.
     * Non-empty folders are refused by the server; delete their
     * contents first.
     */
    public static void delete(final String host, final String share,
                              final String remotePath, final String user,
                              final String pass) throws Exception {
        requirePath(remotePath, "delete");
        final CIFSContext ctx = context(user, pass);
        final SmbFile probe = open(ctx, host, share, remotePath, false);
        if (!probe.exists()) {
            throw new IOException("SMB path not found: "
                    + displayPath(host, share, remotePath));
        }
        // Folder delete needs the trailing-slash form of the URL.
        final SmbFile target = probe.isDirectory()
                ? open(ctx, host, share, remotePath, true)
                : probe;
        target.delete();
    }

    /**
     * Creates one folder at {@code remotePath}; its parent must
     * already exist. Succeeds silently if the folder is already
     * there.
     */
    public static void mkdir(final String host, final String share,
                             final String remotePath, final String user,
                             final String pass) throws Exception {
        requirePath(remotePath, "mkdir");
        final SmbFile dir =
                open(context(user, pass), host, share, remotePath, true);
        if (dir.exists()) {
            if (dir.isDirectory()) return;
            throw new IOException("SMB path exists and is not a folder: "
                    + displayPath(host, share, remotePath));
        }
        dir.mkdir();
    }

    /**
     * Returns true when the share is reachable with these credentials
     * and exists. Authentication and network failures throw, so the
     * caller can show the real reason instead of a bare "failed".
     */
    public static boolean testConnection(final String host,
                                         final String share,
                                         final String user,
                                         final String pass)
            throws Exception {
        final SmbFile root = open(context(user, pass), host, share, "", true);
        return root.exists() && root.isDirectory();
    }

    /** Honest, user-facing notes on what this SMB client can do. */
    public static String statusText() {
        return "SMB2/SMB3 via jcifs-ng (SMB 2.0.2 to 3.1.1 negotiated;\n"
                + "SMB1-only servers and old NAS boxes will not connect).\n"
                + "Sign in with a Windows/Samba username and password.\n"
                + "Empty username = anonymous/guest, which most modern\n"
                + "Windows and Samba servers block by default.\n"
                + "Domain accounts may fail: no domain is sent, and\n"
                + "Kerberos-only, smart-card and PIN sign-in are not\n"
                + "supported. Enter the share name directly; browsing\n"
                + "a server's shares and DFS namespaces are not\n"
                + "supported. Servers that require SMB encryption may\n"
                + "refuse this client. Timeouts: connect 20s, data 60s.";
    }
}
