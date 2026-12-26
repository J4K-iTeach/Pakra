package com.j4k.pakra;

import com.jcraft.jsch.ChannelSftp;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.Session;
import com.jcraft.jsch.SftpATTRS;

import org.apache.commons.net.ftp.FTP;
import org.apache.commons.net.ftp.FTPClient;
import org.apache.commons.net.ftp.FTPFile;
import org.apache.commons.net.ftp.FTPReply;
import org.xmlpull.v1.XmlPullParser;

import android.util.Xml;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.StringReader;
import java.net.HttpURLConnection;
import java.net.Socket;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Vector;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Network file clients for Pakra V0.3.0: FTP (Apache Commons Net),
 * SFTP (JSch) and WebDAV (PROPFIND over a raw socket, because
 * Android's HttpURLConnection rejects the PROPFIND method).
 *
 * Every method does network and file IO and must be called off the
 * UI thread. Listings skip "." and ".." and are sorted folders
 * first, then by name.
 */
public final class NetworkClients {

    private NetworkClients() {
    }

    private static final int BUFFER = 128 * 1024;
    private static final int CONNECT_TIMEOUT_MS = 20_000;
    private static final int DATA_TIMEOUT_MS = 60_000;

    /** One remote entry in an FTP, SFTP or WebDAV listing. */
    public static final class Entry {
        public final String name;
        public final boolean dir;
        public final long size;
        /** Full remote path (FTP/SFTP) or href (WebDAV) for follow-ups. */
        public final String path;

        public Entry(String name, boolean dir, long size, String path) {
            this.name = name;
            this.dir = dir;
            this.size = size;
            this.path = path;
        }

        @Override
        public String toString() {
            return (dir ? "[dir] " : "") + name + " (" + size + ") " + path;
        }
    }

    private static void sortEntries(List<Entry> entries) {
        Collections.sort(entries, Comparator
                .comparing((Entry e) -> !e.dir)
                .thenComparing(e -> e.name.toLowerCase(Locale.US)));
    }

    /** Joins a remote directory and a child name with single slashes. */
    private static String joinRemote(String dir, String name) {
        String cleanDir = dir == null ? "" : dir.trim();
        if (cleanDir.isEmpty()) return name;
        if ("/".equals(cleanDir)) return "/" + name;
        return cleanDir.endsWith("/") ? cleanDir + name : cleanDir + "/" + name;
    }

    private static String remoteName(String remotePath) {
        String path = remotePath == null ? "" : remotePath.trim();
        while (path.endsWith("/") && path.length() > 1) {
            path = path.substring(0, path.length() - 1);
        }
        int slash = path.lastIndexOf('/');
        return slash >= 0 ? path.substring(slash + 1) : path;
    }

    private static void ensureParent(File dest) throws IOException {
        File parent = dest.getAbsoluteFile().getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IOException("Cannot create folder " + parent.getAbsolutePath());
        }
    }

    private static void deletePartial(File dest) {
        if (dest != null && dest.exists() && !dest.delete()) dest.deleteOnExit();
    }

    // ==================================================================
    // FTP (Apache Commons Net, passive binary)
    // ==================================================================

    private static FTPClient connectFtp(String host, int port, String user,
                                        String pass) throws Exception {
        FTPClient client = new FTPClient();
        client.setConnectTimeout(CONNECT_TIMEOUT_MS);
        client.setDataTimeout(DATA_TIMEOUT_MS);
        client.setControlEncoding("UTF-8");
        client.connect(host, port <= 0 ? 21 : port);
        int reply = client.getReplyCode();
        if (!FTPReply.isPositiveCompletion(reply)) {
            String message = client.getReplyString();
            try {
                client.disconnect();
            } catch (IOException ignored) {
                // Already disconnected.
            }
            throw new IOException("FTP server refused connection: " + message);
        }
        String loginUser = user == null || user.isEmpty() ? "anonymous" : user;
        String loginPass = pass == null ? "" : pass;
        if (!client.login(loginUser, loginPass)) {
            String message = client.getReplyString();
            try {
                client.disconnect();
            } catch (IOException ignored) {
                // Already disconnected.
            }
            throw new IOException("FTP login failed for user \"" + loginUser
                    + "\": " + message);
        }
        client.enterLocalPassiveMode();
        client.setFileType(FTP.BINARY_FILE_TYPE);
        return client;
    }

    private static void disconnectFtp(FTPClient client) {
        if (client == null) return;
        try {
            if (client.isConnected()) {
                client.logout();
                client.disconnect();
            }
        } catch (IOException ignored) {
            try {
                client.disconnect();
            } catch (IOException ignoredAgain) {
                // Nothing more to do.
            }
        }
    }

    /** Lists {@code path} (empty or "/" for the login directory). */
    public static List<Entry> ftpList(String host, int port, String user,
                                      String pass, String path) throws Exception {
        FTPClient client = connectFtp(host, port, user, pass);
        try {
            String dir = path == null || path.trim().isEmpty() ? "/" : path.trim();
            FTPFile[] files = client.listFiles(dir);
            if (files == null || files.length == 0) {
                int reply = client.getReplyCode();
                if (!FTPReply.isPositiveCompletion(reply)
                        && reply != FTPReply.FILE_ACTION_OK) {
                    // Some servers answer 550 for an empty/missing dir;
                    // only treat it as an error when the dir is absent.
                    if (!client.changeWorkingDirectory(dir)) {
                        throw new IOException("FTP cannot list " + dir + ": "
                                + client.getReplyString());
                    }
                }
                return new ArrayList<>();
            }
            List<Entry> entries = new ArrayList<>();
            for (FTPFile file : files) {
                String name = file.getName();
                if (name == null || ".".equals(name) || "..".equals(name)) continue;
                entries.add(new Entry(name, file.isDirectory(),
                        file.isDirectory() ? 0 : file.getSize(),
                        joinRemote(dir, name)));
            }
            sortEntries(entries);
            return entries;
        } finally {
            disconnectFtp(client);
        }
    }

    /** Downloads {@code remotePath} to the local file {@code dest}. */
    public static void ftpDownload(String host, int port, String user, String pass,
                                   String remotePath, File dest) throws Exception {
        ensureParent(dest);
        FTPClient client = connectFtp(host, port, user, pass);
        boolean ok = false;
        try (OutputStream out = new BufferedOutputStream(new FileOutputStream(dest))) {
            if (!client.retrieveFile(remotePath, out)) {
                throw new IOException("FTP download failed for " + remotePath
                        + ": " + client.getReplyString());
            }
            out.flush();
            ok = true;
        } finally {
            disconnectFtp(client);
            if (!ok) deletePartial(dest);
        }
    }

    /** Uploads {@code local} into the remote directory {@code remoteDir}. */
    public static void ftpUpload(String host, int port, String user, String pass,
                                 String remoteDir, File local) throws Exception {
        if (local == null || !local.isFile()) {
            throw new IOException("Local file not found: "
                    + (local == null ? "(null)" : local.getAbsolutePath()));
        }
        FTPClient client = connectFtp(host, port, user, pass);
        try {
            String dir = remoteDir == null ? "" : remoteDir.trim();
            if (!dir.isEmpty() && !"/".equals(dir)
                    && !client.changeWorkingDirectory(dir)) {
                throw new IOException("FTP cannot enter folder " + dir + ": "
                        + client.getReplyString());
            }
            try (InputStream in = new BufferedInputStream(new FileInputStream(local))) {
                if (!client.storeFile(local.getName(), in)) {
                    throw new IOException("FTP upload failed for " + local.getName()
                            + ": " + client.getReplyString());
                }
            }
        } finally {
            disconnectFtp(client);
        }
    }

    // ==================================================================
    // SFTP (JSch)
    // ==================================================================

    private static final class SftpConnection {
        final Session session;
        final ChannelSftp channel;

        SftpConnection(Session session, ChannelSftp channel) {
            this.session = session;
            this.channel = channel;
        }

        void close() {
            try {
                channel.disconnect();
            } catch (Exception ignored) {
                // Already disconnected.
            }
            try {
                session.disconnect();
            } catch (Exception ignored) {
                // Already disconnected.
            }
        }
    }

    private static SftpConnection connectSftp(String host, int port, String user,
                                              String pass) throws Exception {
        JSch jsch = new JSch();
        Session session = jsch.getSession(user, host, port <= 0 ? 22 : port);
        session.setPassword(pass == null ? "" : pass);
        java.util.Properties config = new java.util.Properties();
        // Pakra is a file manager, not an SSH trust manager; host keys
        // are not pinned, matching common mobile SFTP clients.
        config.put("StrictHostKeyChecking", "no");
        session.setConfig(config);
        session.setTimeout(DATA_TIMEOUT_MS);
        session.connect(CONNECT_TIMEOUT_MS);
        ChannelSftp channel = (ChannelSftp) session.openChannel("sftp");
        channel.connect(CONNECT_TIMEOUT_MS);
        return new SftpConnection(session, channel);
    }

    /** Lists {@code path} (empty or "." for the home directory). */
    public static List<Entry> sftpList(String host, int port, String user,
                                       String pass, String path) throws Exception {
        SftpConnection connection = connectSftp(host, port, user, pass);
        try {
            String dir = path == null || path.trim().isEmpty() ? "." : path.trim();
            Vector<?> listing = connection.channel.ls(dir);
            List<Entry> entries = new ArrayList<>();
            if (listing != null) {
                for (Object item : listing) {
                    ChannelSftp.LsEntry entry = (ChannelSftp.LsEntry) item;
                    String name = entry.getFilename();
                    if (name == null || ".".equals(name) || "..".equals(name)) {
                        continue;
                    }
                    SftpATTRS attrs = entry.getAttrs();
                    boolean dirEntry = attrs != null && attrs.isDir();
                    long size = attrs == null || dirEntry ? 0 : attrs.getSize();
                    String base = ".".equals(dir) ? "" : dir;
                    entries.add(new Entry(name, dirEntry, size,
                            joinRemote(base, name)));
                }
            }
            sortEntries(entries);
            return entries;
        } finally {
            connection.close();
        }
    }

    /** Downloads {@code remotePath} to the local file {@code dest}. */
    public static void sftpDownload(String host, int port, String user, String pass,
                                    String remotePath, File dest) throws Exception {
        ensureParent(dest);
        SftpConnection connection = connectSftp(host, port, user, pass);
        boolean ok = false;
        try {
            connection.channel.get(remotePath, dest.getAbsolutePath());
            ok = dest.isFile();
            if (!ok) throw new IOException("SFTP download produced no file");
        } finally {
            connection.close();
            if (!ok) deletePartial(dest);
        }
    }

    /** Uploads {@code local} into the remote directory {@code remoteDir}. */
    public static void sftpUpload(String host, int port, String user, String pass,
                                  String remoteDir, File local) throws Exception {
        if (local == null || !local.isFile()) {
            throw new IOException("Local file not found: "
                    + (local == null ? "(null)" : local.getAbsolutePath()));
        }
        SftpConnection connection = connectSftp(host, port, user, pass);
        try {
            String dir = remoteDir == null ? "" : remoteDir.trim();
            String destination = dir.isEmpty() || ".".equals(dir)
                    ? local.getName()
                    : joinRemote(dir, local.getName());
            connection.channel.put(local.getAbsolutePath(), destination);
        } finally {
            connection.close();
        }
    }

    // ==================================================================
    // WebDAV
    // ==================================================================

    private static String basicAuth(String user, String pass) {
        if (user == null || user.isEmpty()) return null;
        String credentials = user + ":" + (pass == null ? "" : pass);
        return "Basic " + Base64.getEncoder()
                .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Lists a WebDAV collection with PROPFIND Depth: 1. Entry paths
     * are the hrefs returned by the server, ready to pass back to
     * {@link #webdavList} or {@link #webdavDownload} (relative hrefs
     * are resolved against {@code url}).
     */
    public static List<Entry> webdavList(String url, String user, String pass)
            throws Exception {
        return webdavList(url, user, pass, 0);
    }

    private static List<Entry> webdavList(String url, String user, String pass,
                                          int redirects) throws Exception {
        if (url == null || url.trim().isEmpty()) {
            throw new IOException("WebDAV URL is empty");
        }
        String body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                + "<propfind xmlns=\"DAV:\"><prop>"
                + "<displayname/><resourcetype/><getcontentlength/>"
                + "<getlastmodified/></prop></propfind>";
        HttpResult result = rawHttpRequest("PROPFIND", url.trim(), user, pass,
                new String[][]{
                        {"Depth", "1"},
                        {"Content-Type", "application/xml; charset=utf-8"},
                }, body.getBytes(StandardCharsets.UTF_8));
        if (isRedirect(result.status) && result.location != null
                && redirects < 5) {
            return webdavList(new URL(new URL(url.trim()), result.location)
                    .toString(), user, pass, redirects + 1);
        }
        if (result.status != 207 && result.status != 200) {
            throw new IOException("WebDAV PROPFIND failed: HTTP " + result.status
                    + " " + result.reason);
        }
        List<Entry> entries = parsePropfind(
                new String(result.body, StandardCharsets.UTF_8), url.trim());
        sortEntries(entries);
        return entries;
    }

    private static boolean isRedirect(int status) {
        return status == 301 || status == 302 || status == 303
                || status == 307 || status == 308;
    }

    private static List<Entry> parsePropfind(String xml, String requestUrl)
            throws Exception {
        String requestPath = normalizeDavPath(new URL(requestUrl).getPath());
        List<Entry> entries = new ArrayList<>();
        XmlPullParser parser = Xml.newPullParser();
        parser.setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false);
        parser.setInput(new StringReader(xml));

        String href = null;
        String displayName = null;
        String contentLength = null;
        boolean collection = false;
        boolean inResponse = false;
        boolean inResourceType = false;
        String currentTag = null;

        int event = parser.getEventType();
        while (event != XmlPullParser.END_DOCUMENT) {
            if (event == XmlPullParser.START_TAG) {
                String tag = localTag(parser.getName());
                currentTag = tag;
                if ("response".equals(tag)) {
                    inResponse = true;
                    href = null;
                    displayName = null;
                    contentLength = null;
                    collection = false;
                } else if ("resourcetype".equals(tag)) {
                    inResourceType = true;
                } else if (inResourceType && "collection".equals(tag)) {
                    collection = true;
                }
            } else if (event == XmlPullParser.TEXT && inResponse
                    && currentTag != null) {
                String text = parser.getText();
                if (text != null && !text.trim().isEmpty()) {
                    if ("href".equals(currentTag) && href == null) {
                        href = text.trim();
                    } else if ("displayname".equals(currentTag)) {
                        displayName = text.trim();
                    } else if ("getcontentlength".equals(currentTag)) {
                        contentLength = text.trim();
                    }
                }
            } else if (event == XmlPullParser.END_TAG) {
                String tag = localTag(parser.getName());
                if ("resourcetype".equals(tag)) {
                    inResourceType = false;
                } else if ("response".equals(tag) && inResponse) {
                    inResponse = false;
                    if (href != null && !href.isEmpty()) {
                        addDavEntry(entries, requestUrl, requestPath, href,
                                displayName, contentLength, collection);
                    }
                }
                currentTag = null;
            }
            event = parser.next();
        }
        // If the server returned only the collection itself, the list
        // is genuinely empty; addDavEntry already skipped the self row.
        return entries;
    }

    private static void addDavEntry(List<Entry> entries, String requestUrl,
                                    String requestPath, String href,
                                    String displayName, String contentLength,
                                    boolean collection) throws Exception {
        URL resolved = new URL(new URL(requestUrl), href);
        String hrefPath = normalizeDavPath(resolved.getPath());
        if (hrefPath.equals(requestPath)) return; // the collection itself
        String decodedPath = urlDecode(resolved.getPath());
        String name = displayName;
        if (name == null || name.isEmpty()) {
            name = urlDecode(remoteName(decodedPath));
        }
        if (name.isEmpty()) return;
        long size = 0;
        if (!collection && contentLength != null) {
            try {
                size = Long.parseLong(contentLength);
            } catch (NumberFormatException ignored) {
                size = 0;
            }
        }
        entries.add(new Entry(name, collection, size, resolved.toString()));
    }

    private static String localTag(String tag) {
        if (tag == null) return "";
        int colon = tag.lastIndexOf(':');
        return (colon >= 0 ? tag.substring(colon + 1) : tag)
                .toLowerCase(Locale.US);
    }

    private static String normalizeDavPath(String path) {
        String decoded = urlDecode(path == null ? "" : path);
        while (decoded.length() > 1 && decoded.endsWith("/")) {
            decoded = decoded.substring(0, decoded.length() - 1);
        }
        return decoded;
    }

    private static String urlDecode(String value) {
        try {
            return URLDecoder.decode(value.replace("+", "%2B"), "UTF-8");
        } catch (Exception e) {
            return value;
        }
    }

    /** Downloads a WebDAV file (plain GET with Basic auth) to {@code dest}. */
    public static void webdavDownload(String url, String user, String pass,
                                      File dest) throws Exception {
        ensureParent(dest);
        String current = url == null ? "" : url.trim();
        if (current.isEmpty()) throw new IOException("WebDAV URL is empty");
        for (int redirect = 0; redirect <= 5; redirect++) {
            URL parsed = new URL(current);
            HttpURLConnection connection =
                    (HttpURLConnection) parsed.openConnection();
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(CONNECT_TIMEOUT_MS);
            connection.setReadTimeout(DATA_TIMEOUT_MS);
            connection.setRequestProperty("User-Agent", "Pakra/0.3.0 (Android)");
            String auth = basicAuth(user, pass);
            if (auth != null) connection.setRequestProperty("Authorization", auth);
            try {
                int code = connection.getResponseCode();
                if (isRedirect(code)) {
                    String location = connection.getHeaderField("Location");
                    if (location == null || location.isEmpty()) {
                        throw new IOException("WebDAV redirect without Location");
                    }
                    current = new URL(parsed, location).toString();
                    continue;
                }
                if (code < 200 || code >= 300) {
                    throw new IOException("WebDAV download failed: HTTP " + code
                            + " " + connection.getResponseMessage());
                }
                boolean ok = false;
                try (InputStream in = new BufferedInputStream(
                        connection.getInputStream());
                     OutputStream out = new BufferedOutputStream(
                             new FileOutputStream(dest))) {
                    byte[] buffer = new byte[BUFFER];
                    int n;
                    while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
                    out.flush();
                    ok = true;
                } finally {
                    if (!ok) deletePartial(dest);
                }
                return;
            } finally {
                connection.disconnect();
            }
        }
        throw new IOException("Too many WebDAV redirects (more than 5)");
    }

    // ------------------------------------------------------------------
    // Raw HTTP(S) request for methods HttpURLConnection rejects
    // ------------------------------------------------------------------

    private static final class HttpResult {
        int status;
        String reason = "";
        String location;
        byte[] body = new byte[0];
    }

    private static HttpResult rawHttpRequest(String method, String url, String user,
                                             String pass, String[][] headers,
                                             byte[] body) throws Exception {
        URL parsed = new URL(url);
        String protocol = parsed.getProtocol().toLowerCase(Locale.US);
        boolean https = "https".equals(protocol);
        if (!https && !"http".equals(protocol)) {
            throw new IOException("Only http/https WebDAV URLs are supported");
        }
        String host = parsed.getHost();
        int port = parsed.getPort() > 0 ? parsed.getPort() : (https ? 443 : 80);
        String target = parsed.getPath();
        if (target == null || target.isEmpty()) target = "/";
        if (parsed.getQuery() != null) target += "?" + parsed.getQuery();

        Socket socket;
        if (https) {
            SSLSocket ssl = (SSLSocket) SSLSocketFactory.getDefault()
                    .createSocket();
            SSLParameters parameters = ssl.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            parameters.setServerNames(Collections.singletonList(
                    new javax.net.ssl.SNIHostName(host)));
            ssl.setSSLParameters(parameters);
            ssl.connect(new java.net.InetSocketAddress(host, port),
                    CONNECT_TIMEOUT_MS);
            ssl.startHandshake();
            socket = ssl;
        } else {
            socket = new Socket();
            socket.connect(new java.net.InetSocketAddress(host, port),
                    CONNECT_TIMEOUT_MS);
        }
        try {
            socket.setSoTimeout(DATA_TIMEOUT_MS);
            OutputStream out = new BufferedOutputStream(socket.getOutputStream());
            StringBuilder request = new StringBuilder();
            request.append(method).append(' ').append(target)
                    .append(" HTTP/1.1\r\n");
            request.append("Host: ").append(host);
            if (parsed.getPort() > 0) request.append(':').append(port);
            request.append("\r\n");
            request.append("User-Agent: Pakra/0.3.0 (Android)\r\n");
            request.append("Accept: */*\r\n");
            String auth = basicAuth(user, pass);
            if (auth != null) {
                request.append("Authorization: ").append(auth).append("\r\n");
            }
            for (String[] header : headers) {
                request.append(header[0]).append(": ").append(header[1])
                        .append("\r\n");
            }
            request.append("Content-Length: ")
                    .append(body == null ? 0 : body.length).append("\r\n");
            request.append("Connection: close\r\n\r\n");
            out.write(request.toString().getBytes(StandardCharsets.US_ASCII));
            if (body != null && body.length > 0) out.write(body);
            out.flush();

            BufferedInputStream in =
                    new BufferedInputStream(socket.getInputStream(), BUFFER);
            HttpResult result = new HttpResult();
            String statusLine = readRawLine(in);
            if (statusLine == null) {
                throw new IOException("WebDAV server closed the connection");
            }
            String[] statusParts = statusLine.split(" ", 3);
            if (statusParts.length < 2) {
                throw new IOException("Bad WebDAV response: " + statusLine);
            }
            result.status = Integer.parseInt(statusParts[1]);
            result.reason = statusParts.length > 2 ? statusParts[2] : "";

            Map<String, String> responseHeaders = new HashMap<>();
            String line;
            while ((line = readRawLine(in)) != null && !line.isEmpty()) {
                int colon = line.indexOf(':');
                if (colon > 0) {
                    responseHeaders.put(line.substring(0, colon).trim()
                                    .toLowerCase(Locale.US),
                            line.substring(colon + 1).trim());
                }
            }
            result.location = responseHeaders.get("location");
            result.body = readRawBody(in, responseHeaders);
            return result;
        } finally {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Already closed.
            }
        }
    }

    private static String readRawLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream(256);
        int b;
        boolean any = false;
        while ((b = in.read()) != -1) {
            any = true;
            if (b == '\n') break;
            if (b != '\r') line.write(b);
            if (line.size() > 16_384) throw new IOException("HTTP line too long");
        }
        if (!any && line.size() == 0) return null;
        return line.toString(StandardCharsets.UTF_8.name());
    }

    private static byte[] readRawBody(InputStream in,
                                      Map<String, String> headers)
            throws IOException {
        String encoding = headers.get("transfer-encoding");
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        byte[] buffer = new byte[BUFFER];
        if (encoding != null && encoding.toLowerCase(Locale.US)
                .contains("chunked")) {
            while (true) {
                String sizeLine = readRawLine(in);
                if (sizeLine == null) break;
                int semicolon = sizeLine.indexOf(';');
                String sizeText = (semicolon >= 0
                        ? sizeLine.substring(0, semicolon) : sizeLine).trim();
                long chunkSize;
                try {
                    chunkSize = Long.parseLong(sizeText, 16);
                } catch (NumberFormatException e) {
                    throw new IOException("Bad chunked response from WebDAV server");
                }
                if (chunkSize == 0) {
                    // Trailer headers end with a blank line.
                    String trailer;
                    while ((trailer = readRawLine(in)) != null
                            && !trailer.isEmpty()) {
                        // Discard trailers.
                    }
                    break;
                }
                long remaining = chunkSize;
                while (remaining > 0) {
                    int n = in.read(buffer, 0,
                            (int) Math.min(buffer.length, remaining));
                    if (n == -1) throw new IOException("Truncated WebDAV response");
                    body.write(buffer, 0, n);
                    remaining -= n;
                }
                readRawLine(in); // CRLF after the chunk
            }
            return body.toByteArray();
        }
        String lengthText = headers.get("content-length");
        if (lengthText != null) {
            long remaining;
            try {
                remaining = Long.parseLong(lengthText.trim());
            } catch (NumberFormatException e) {
                remaining = 0;
            }
            while (remaining > 0) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if (n == -1) break;
                body.write(buffer, 0, n);
                remaining -= n;
            }
            return body.toByteArray();
        }
        int n;
        while ((n = in.read(buffer)) != -1) body.write(buffer, 0, n);
        return body.toByteArray();
    }
}
