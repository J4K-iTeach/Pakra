package com.j4k.pakra;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;

/**
 * Built-in sharing servers for Pakra V0.3.0.
 *
 * FTP: a real socket FTP server (passive + active data connections,
 * list/download/upload/delete/mkdir/rename) rooted at one folder.
 * HTTP: a Wi-Fi transfer server with an HTML file listing and a
 * multipart upload form, also rooted at one folder.
 *
 * Both guard every requested path so clients cannot escape the
 * shared root. Start/stop/info methods are safe to call from any
 * thread; each client is served on its own daemon thread.
 */
public final class Servers {

    private Servers() {
    }

    private static final int BUFFER = 128 * 1024;

    // ------------------------------------------------------------------
    // Shared helpers
    // ------------------------------------------------------------------

    /** First non-loopback IPv4 address, preferring site-local ones. */
    public static String localIp() {
        String fallback = null;
        try {
            Enumeration<NetworkInterface> interfaces =
                    NetworkInterface.getNetworkInterfaces();
            while (interfaces != null && interfaces.hasMoreElements()) {
                NetworkInterface iface = interfaces.nextElement();
                if (!iface.isUp() || iface.isLoopback() || iface.isVirtual()) continue;
                Enumeration<InetAddress> addresses = iface.getInetAddresses();
                while (addresses.hasMoreElements()) {
                    InetAddress address = addresses.nextElement();
                    if (!(address instanceof Inet4Address)
                            || address.isLoopbackAddress()) {
                        continue;
                    }
                    if (address.isSiteLocalAddress()) {
                        return address.getHostAddress();
                    }
                    if (fallback == null) fallback = address.getHostAddress();
                }
            }
        } catch (Exception ignored) {
            // Fall through to loopback.
        }
        return fallback != null ? fallback : "127.0.0.1";
    }

    private static File requireRoot(File root) throws IOException {
        if (root == null) throw new IOException("Shared folder is required");
        File canonical = root.getCanonicalFile();
        if (!canonical.isDirectory()) {
            throw new IOException("Shared folder does not exist: "
                    + canonical.getAbsolutePath());
        }
        return canonical;
    }

    /**
     * Resolves a client-supplied relative path inside {@code root},
     * returning null when it would escape the root (path traversal).
     */
    private static File resolveInside(File root, String relative) {
        try {
            String clean = relative == null ? "" : relative.replace('\\', '/');
            while (clean.startsWith("/")) clean = clean.substring(1);
            File target = clean.isEmpty() ? root : new File(root, clean);
            File canonical = target.getCanonicalFile();
            String rootPath = root.getCanonicalPath();
            String targetPath = canonical.getCanonicalPath();
            if (targetPath.equals(rootPath)
                    || targetPath.startsWith(rootPath + File.separator)) {
                return canonical;
            }
            return null;
        } catch (IOException e) {
            return null;
        }
    }

    private static String humanSize(long bytes) {
        if (bytes < 1024) return bytes + " B";
        String[] units = {"KB", "MB", "GB", "TB"};
        double value = bytes;
        int unit = -1;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024.0;
            unit++;
        }
        return String.format(Locale.US, "%.1f %s", value, units[unit]);
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Already closed.
            }
        }
    }

    private static void closeQuietly(ServerSocket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // Already closed.
            }
        }
    }

    private static Thread daemonThread(Runnable runnable, String name) {
        Thread thread = new Thread(runnable, name);
        thread.setDaemon(true);
        return thread;
    }

    // ==================================================================
    // FTP server
    // ==================================================================

    private static final Object FTP_LOCK = new Object();
    private static ServerSocket ftpSocket;
    private static Thread ftpThread;
    private static File ftpRoot;
    private static int ftpPort;
    private static String ftpUser = "";
    private static String ftpPassword = "";
    private static final Set<Socket> FTP_CLIENTS =
            Collections.synchronizedSet(new HashSet<>());

    /**
     * Starts the FTP server sharing {@code root} on {@code port}
     * (0 picks a free port). When {@code user} is empty, anonymous
     * login is accepted; otherwise USER/PASS must match exactly.
     * Returns the {@code ftp://ip:port/} address. Starting again
     * stops the previous server first.
     */
    public static String startFtp(File root, int port, String user, String password)
            throws Exception {
        File canonicalRoot = requireRoot(root);
        stopFtp();
        ServerSocket socket = new ServerSocket(port);
        synchronized (FTP_LOCK) {
            ftpSocket = socket;
            ftpRoot = canonicalRoot;
            ftpPort = socket.getLocalPort();
            ftpUser = user == null ? "" : user;
            ftpPassword = password == null ? "" : password;
            final ServerSocket acceptSocket = socket;
            ftpThread = daemonThread(() -> acceptFtpLoop(acceptSocket), "pakra-ftp");
            ftpThread.start();
        }
        return "ftp://" + localIp() + ":" + socket.getLocalPort() + "/";
    }

    public static void stopFtp() {
        ServerSocket socket;
        synchronized (FTP_LOCK) {
            socket = ftpSocket;
            ftpSocket = null;
            ftpThread = null;
            ftpRoot = null;
            ftpPort = 0;
        }
        closeQuietly(socket);
        List<Socket> clients;
        synchronized (FTP_CLIENTS) {
            clients = new ArrayList<>(FTP_CLIENTS);
            FTP_CLIENTS.clear();
        }
        for (Socket client : clients) closeQuietly(client);
    }

    public static boolean isFtpRunning() {
        synchronized (FTP_LOCK) {
            return ftpSocket != null && !ftpSocket.isClosed();
        }
    }

    public static String ftpInfo() {
        synchronized (FTP_LOCK) {
            if (ftpSocket == null || ftpSocket.isClosed()) return "FTP server off";
            return "FTP server on: ftp://" + localIp() + ":" + ftpPort + "/\n"
                    + "Sharing: " + (ftpRoot == null ? "" : ftpRoot.getAbsolutePath())
                    + "\nLogin: " + (ftpUser.isEmpty() ? "anonymous" : ftpUser)
                    + "\nConnected clients: " + FTP_CLIENTS.size();
        }
    }

    private static void acceptFtpLoop(ServerSocket socket) {
        while (!socket.isClosed()) {
            try {
                final Socket client = socket.accept();
                FTP_CLIENTS.add(client);
                daemonThread(() -> handleFtpClient(client), "pakra-ftp-client")
                        .start();
            } catch (IOException e) {
                if (socket.isClosed()) return;
                // Transient accept failure: keep listening.
            }
        }
    }

    private static void handleFtpClient(Socket client) {
        FtpSession session = null;
        try {
            File root;
            String user;
            String password;
            synchronized (FTP_LOCK) {
                root = ftpRoot;
                user = ftpUser;
                password = ftpPassword;
            }
            if (root == null) return;
            session = new FtpSession(client, root, user, password);
            session.run();
        } catch (IOException ignored) {
            // Client went away mid-session.
        } finally {
            if (session != null) session.closeDataSockets();
            FTP_CLIENTS.remove(client);
            closeQuietly(client);
        }
    }

    /** One FTP control connection. */
    private static final class FtpSession {
        private final Socket control;
        private final File root;
        private final String expectedUser;
        private final String expectedPassword;
        private BufferedReader in;
        private Writer out;
        private String pendingUser;
        private boolean authenticated;
        private String cwd = "/";
        private ServerSocket passiveSocket;
        private String activeHost;
        private int activePort = -1;
        private File renameFrom;

        FtpSession(Socket control, File root, String user, String password) {
            this.control = control;
            this.root = root;
            this.expectedUser = user;
            this.expectedPassword = password;
        }

        void run() throws IOException {
            control.setSoTimeout(0);
            in = new BufferedReader(new InputStreamReader(
                    new BufferedInputStream(control.getInputStream()),
                    StandardCharsets.UTF_8));
            out = new OutputStreamWriter(
                    new BufferedOutputStream(control.getOutputStream()),
                    StandardCharsets.UTF_8);
            reply(220, "Pakra FTP server ready");
            String line;
            while ((line = in.readLine()) != null) {
                if (line.isEmpty()) continue;
                String command;
                String arg;
                int space = line.indexOf(' ');
                if (space == -1) {
                    command = line.trim().toUpperCase(Locale.US);
                    arg = "";
                } else {
                    command = line.substring(0, space).trim()
                            .toUpperCase(Locale.US);
                    arg = line.substring(space + 1).trim();
                }
                if (!dispatch(command, arg)) return; // QUIT
            }
        }

        /** Returns false when the session should end. */
        private boolean dispatch(String command, String arg) throws IOException {
            switch (command) {
                case "USER":
                    pendingUser = arg;
                    authenticated = false;
                    if (expectedUser.isEmpty()) {
                        authenticated = true;
                        reply(230, "Anonymous login accepted");
                    } else {
                        reply(331, "Password required");
                    }
                    return true;
                case "PASS":
                    if (expectedUser.isEmpty()) {
                        authenticated = true;
                        reply(230, "Anonymous login accepted");
                    } else if (expectedUser.equals(pendingUser)
                            && expectedPassword.equals(arg)) {
                        authenticated = true;
                        reply(230, "Login successful");
                    } else {
                        authenticated = false;
                        reply(530, "Login incorrect");
                    }
                    return true;
                case "QUIT":
                    reply(221, "Goodbye");
                    return false;
                case "NOOP":
                    reply(200, "OK");
                    return true;
                case "SYST":
                    reply(215, "UNIX Type: L8");
                    return true;
                case "FEAT":
                    out.write("211-Features:\r\n");
                    out.write(" UTF8\r\n");
                    out.write(" SIZE\r\n");
                    out.write(" MDTM\r\n");
                    out.write("211 End\r\n");
                    out.flush();
                    return true;
                case "OPTS":
                    reply(200, "OK");
                    return true;
                case "AUTH":
                case "PBSZ":
                case "PROT":
                    reply(502, "TLS is not supported by this server");
                    return true;
                default:
                    break;
            }
            if (!authenticated) {
                reply(530, "Please login with USER and PASS");
                return true;
            }
            switch (command) {
                case "TYPE":
                    reply(200, "Type set to " + (arg.isEmpty() ? "I" : arg));
                    break;
                case "MODE":
                case "STRU":
                    reply(200, "OK");
                    break;
                case "PWD":
                case "XPWD":
                    reply(257, "\"" + cwd.replace("\"", "\"\"")
                            + "\" is the current directory");
                    break;
                case "CWD":
                    changeDirectory(arg);
                    break;
                case "CDUP":
                case "XCUP":
                    changeDirectory("..");
                    break;
                case "PASV":
                    openPassive(false);
                    break;
                case "EPSV":
                    openPassive(true);
                    break;
                case "PORT":
                    openActive(arg);
                    break;
                case "EPRT":
                    reply(502, "EPRT not supported; use PASV or EPSV");
                    break;
                case "LIST":
                    list(arg, false);
                    break;
                case "NLST":
                    list(arg, true);
                    break;
                case "RETR":
                    retrieve(arg);
                    break;
                case "STOR":
                    store(arg, false);
                    break;
                case "APPE":
                    store(arg, true);
                    break;
                case "DELE":
                    deleteFile(arg);
                    break;
                case "MKD":
                case "XMKD":
                    makeDirectory(arg);
                    break;
                case "RMD":
                case "XRMD":
                    removeDirectory(arg);
                    break;
                case "RNFR":
                    renameFrom(arg);
                    break;
                case "RNTO":
                    renameTo(arg);
                    break;
                case "SIZE":
                    fileSize(arg);
                    break;
                case "MDTM":
                    fileTime(arg);
                    break;
                default:
                    reply(502, "Command not implemented");
                    break;
            }
            return true;
        }

        private void reply(int code, String message) throws IOException {
            out.write(code + " " + message + "\r\n");
            out.flush();
        }

        /** Virtual absolute path for a client argument, normalized. */
        private String virtualPath(String arg) {
            String path = arg == null ? "" : arg.trim();
            String combined;
            if (path.isEmpty()) {
                combined = cwd;
            } else if (path.startsWith("/")) {
                combined = path;
            } else {
                combined = cwd.endsWith("/") ? cwd + path : cwd + "/" + path;
            }
            List<String> parts = new ArrayList<>();
            for (String part : combined.split("/")) {
                if (part.isEmpty() || ".".equals(part)) continue;
                if ("..".equals(part)) {
                    if (!parts.isEmpty()) parts.remove(parts.size() - 1);
                } else {
                    parts.add(part);
                }
            }
            return "/" + String.join("/", parts);
        }

        private File resolve(String arg) {
            String virtual = virtualPath(arg);
            return resolveInside(root, virtual.substring(1));
        }

        private void changeDirectory(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && target.isDirectory()) {
                cwd = virtualPath(arg);
                reply(250, "Directory changed to " + cwd);
            } else {
                reply(550, "Failed to change directory");
            }
        }

        private void openPassive(boolean extended) throws IOException {
            closeDataSockets();
            passiveSocket = new ServerSocket(0);
            passiveSocket.setSoTimeout(30_000);
            int port = passiveSocket.getLocalPort();
            if (extended) {
                reply(229, "Entering Extended Passive Mode (|||" + port + "|)");
            } else {
                String ip = localIp();
                // Prefer the address the client actually reached us on.
                InetAddress local = control.getLocalAddress();
                if (local != null && !local.isAnyLocalAddress()) {
                    ip = local.getHostAddress();
                }
                String[] octets = ip.split("\\.");
                if (octets.length != 4) octets = new String[]{"127", "0", "0", "1"};
                reply(227, "Entering Passive Mode (" + octets[0] + "," + octets[1]
                        + "," + octets[2] + "," + octets[3] + ","
                        + (port / 256) + "," + (port % 256) + ")");
            }
        }

        private void openActive(String arg) throws IOException {
            String[] fields = arg.split(",");
            if (fields.length != 6) {
                reply(501, "Bad PORT argument");
                return;
            }
            try {
                activeHost = fields[0].trim() + "." + fields[1].trim() + "."
                        + fields[2].trim() + "." + fields[3].trim();
                activePort = Integer.parseInt(fields[4].trim()) * 256
                        + Integer.parseInt(fields[5].trim());
                closeQuietly(passiveSocket);
                passiveSocket = null;
                reply(200, "PORT command successful");
            } catch (NumberFormatException e) {
                reply(501, "Bad PORT argument");
            }
        }

        /** Opens the negotiated data connection, or null after a 425. */
        private Socket openData() throws IOException {
            try {
                if (passiveSocket != null) {
                    Socket data = passiveSocket.accept();
                    closeQuietly(passiveSocket);
                    passiveSocket = null;
                    data.setSoTimeout(60_000);
                    return data;
                }
                if (activeHost != null && activePort > 0) {
                    Socket data = new Socket(activeHost, activePort);
                    data.setSoTimeout(60_000);
                    return data;
                }
            } catch (IOException e) {
                closeQuietly(passiveSocket);
                passiveSocket = null;
                reply(425, "Cannot open data connection");
                return null;
            }
            reply(425, "Use PASV, EPSV or PORT first");
            return null;
        }

        void closeDataSockets() {
            closeQuietly(passiveSocket);
            passiveSocket = null;
        }

        private void list(String arg, boolean namesOnly) throws IOException {
            String path = arg;
            // Strip common list flags such as -a, -la.
            while (path.startsWith("-")) {
                int space = path.indexOf(' ');
                if (space == -1) {
                    path = "";
                    break;
                }
                path = path.substring(space + 1).trim();
            }
            File target = resolve(path);
            if (target == null || !target.exists()) {
                reply(550, "No such file or directory");
                closeDataSockets();
                return;
            }
            reply(150, "Opening data connection for listing");
            Socket data = openData();
            if (data == null) return;
            try (Writer writer = new OutputStreamWriter(
                    new BufferedOutputStream(data.getOutputStream()),
                    StandardCharsets.UTF_8)) {
                if (target.isDirectory()) {
                    File[] children = target.listFiles();
                    if (children != null) {
                        Arrays.sort(children, Comparator
                                .comparing((File f) -> !f.isDirectory())
                                .thenComparing(f -> f.getName()
                                        .toLowerCase(Locale.US)));
                        for (File child : children) {
                            writer.write(namesOnly ? child.getName()
                                    : listLine(child));
                            writer.write("\r\n");
                        }
                    }
                } else {
                    writer.write(namesOnly ? target.getName() : listLine(target));
                    writer.write("\r\n");
                }
                writer.flush();
            } finally {
                closeQuietly(data);
            }
            reply(226, "Listing complete");
        }

        private String listLine(File file) {
            SimpleDateFormat recent =
                    new SimpleDateFormat("MMM dd HH:mm", Locale.US);
            SimpleDateFormat old =
                    new SimpleDateFormat("MMM dd  yyyy", Locale.US);
            long modified = file.lastModified();
            boolean isRecent = Math.abs(System.currentTimeMillis() - modified)
                    < 180L * 24 * 60 * 60 * 1000;
            String date = (isRecent ? recent : old).format(new Date(modified));
            return String.format(Locale.US, "%s 1 pakra pakra %12d %s %s",
                    file.isDirectory() ? "drwxr-xr-x" : "-rw-r--r--",
                    file.isDirectory() ? 0 : file.length(), date, file.getName());
        }

        private void retrieve(String arg) throws IOException {
            File target = resolve(arg);
            if (target == null || !target.isFile()) {
                reply(550, "File not found");
                closeDataSockets();
                return;
            }
            reply(150, "Opening data connection for " + target.getName()
                    + " (" + target.length() + " bytes)");
            Socket data = openData();
            if (data == null) return;
            try (InputStream fileIn = new BufferedInputStream(
                    new FileInputStream(target));
                 OutputStream dataOut = new BufferedOutputStream(
                         data.getOutputStream())) {
                byte[] buffer = new byte[BUFFER];
                int n;
                while ((n = fileIn.read(buffer)) != -1) dataOut.write(buffer, 0, n);
                dataOut.flush();
            } finally {
                closeQuietly(data);
            }
            reply(226, "Transfer complete");
        }

        private void store(String arg, boolean append) throws IOException {
            File target = resolve(arg);
            if (target == null || target.isDirectory()
                    || target.getParentFile() == null
                    || !target.getParentFile().isDirectory()) {
                reply(550, "Cannot create file here");
                closeDataSockets();
                return;
            }
            reply(150, "Opening data connection for upload");
            Socket data = openData();
            if (data == null) return;
            try (InputStream dataIn = new BufferedInputStream(data.getInputStream());
                 OutputStream fileOut = new BufferedOutputStream(
                         new FileOutputStream(target, append))) {
                byte[] buffer = new byte[BUFFER];
                int n;
                while ((n = dataIn.read(buffer)) != -1) fileOut.write(buffer, 0, n);
                fileOut.flush();
            } finally {
                closeQuietly(data);
            }
            reply(226, "Transfer complete");
        }

        private void deleteFile(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && target.isFile() && target.delete()) {
                reply(250, "File deleted");
            } else {
                reply(550, "Delete failed");
            }
        }

        private void makeDirectory(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && !target.exists() && target.mkdirs()) {
                reply(257, "\"" + virtualPath(arg) + "\" created");
            } else {
                reply(550, "Create directory failed");
            }
        }

        private void removeDirectory(String arg) throws IOException {
            File target = resolve(arg);
            boolean isRoot = target != null
                    && target.getCanonicalPath().equals(root.getCanonicalPath());
            if (target != null && !isRoot && target.isDirectory()
                    && target.delete()) {
                reply(250, "Directory removed");
            } else {
                reply(550, "Remove directory failed (must be empty)");
            }
        }

        private void renameFrom(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && target.exists()
                    && !target.getCanonicalPath().equals(root.getCanonicalPath())) {
                renameFrom = target;
                reply(350, "Ready for RNTO");
            } else {
                renameFrom = null;
                reply(550, "File not found");
            }
        }

        private void renameTo(String arg) throws IOException {
            File target = resolve(arg);
            if (renameFrom != null && target != null
                    && renameFrom.renameTo(target)) {
                reply(250, "Rename successful");
            } else {
                reply(550, "Rename failed");
            }
            renameFrom = null;
        }

        private void fileSize(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && target.isFile()) {
                reply(213, String.valueOf(target.length()));
            } else {
                reply(550, "File not found");
            }
        }

        private void fileTime(String arg) throws IOException {
            File target = resolve(arg);
            if (target != null && target.exists()) {
                SimpleDateFormat format =
                        new SimpleDateFormat("yyyyMMddHHmmss", Locale.US);
                format.setTimeZone(TimeZone.getTimeZone("UTC"));
                reply(213, format.format(new Date(target.lastModified())));
            } else {
                reply(550, "File not found");
            }
        }
    }

    // ==================================================================
    // HTTP Wi-Fi transfer server
    // ==================================================================

    private static final Object HTTP_LOCK = new Object();
    private static ServerSocket httpSocket;
    private static Thread httpThread;
    private static File httpRoot;
    private static int httpPort;
    private static final Set<Socket> HTTP_CLIENTS =
            Collections.synchronizedSet(new HashSet<>());

    /**
     * Starts the Wi-Fi transfer HTTP server sharing {@code root} on
     * {@code port} (0 picks a free port) and returns the
     * {@code http://ip:port/} address to open in a browser.
     * Starting again stops the previous server first.
     */
    public static String startHttp(File root, int port) throws Exception {
        File canonicalRoot = requireRoot(root);
        stopHttp();
        ServerSocket socket = new ServerSocket(port);
        synchronized (HTTP_LOCK) {
            httpSocket = socket;
            httpRoot = canonicalRoot;
            httpPort = socket.getLocalPort();
            final ServerSocket acceptSocket = socket;
            httpThread = daemonThread(() -> acceptHttpLoop(acceptSocket), "pakra-http");
            httpThread.start();
        }
        return "http://" + localIp() + ":" + socket.getLocalPort() + "/";
    }

    public static void stopHttp() {
        ServerSocket socket;
        synchronized (HTTP_LOCK) {
            socket = httpSocket;
            httpSocket = null;
            httpThread = null;
            httpRoot = null;
            httpPort = 0;
        }
        closeQuietly(socket);
        List<Socket> clients;
        synchronized (HTTP_CLIENTS) {
            clients = new ArrayList<>(HTTP_CLIENTS);
            HTTP_CLIENTS.clear();
        }
        for (Socket client : clients) closeQuietly(client);
    }

    public static boolean isHttpRunning() {
        synchronized (HTTP_LOCK) {
            return httpSocket != null && !httpSocket.isClosed();
        }
    }

    public static String httpInfo() {
        synchronized (HTTP_LOCK) {
            if (httpSocket == null || httpSocket.isClosed()) {
                return "Wi-Fi transfer server off";
            }
            return "Wi-Fi transfer on: http://" + localIp() + ":" + httpPort + "/\n"
                    + "Sharing: " + (httpRoot == null ? "" : httpRoot.getAbsolutePath())
                    + "\nConnected clients: " + HTTP_CLIENTS.size();
        }
    }

    private static void acceptHttpLoop(ServerSocket socket) {
        while (!socket.isClosed()) {
            try {
                final Socket client = socket.accept();
                HTTP_CLIENTS.add(client);
                daemonThread(() -> handleHttpClient(client), "pakra-http-client")
                        .start();
            } catch (IOException e) {
                if (socket.isClosed()) return;
            }
        }
    }

    private static void handleHttpClient(Socket client) {
        try {
            File root;
            synchronized (HTTP_LOCK) {
                root = httpRoot;
            }
            if (root == null) return;
            client.setSoTimeout(120_000);
            BufferedInputStream in =
                    new BufferedInputStream(client.getInputStream(), BUFFER);
            OutputStream out = new BufferedOutputStream(client.getOutputStream());

            String requestLine = readHttpLine(in);
            if (requestLine == null || requestLine.isEmpty()) return;
            String[] requestParts = requestLine.split(" ");
            if (requestParts.length < 2) {
                sendText(out, 400, "Bad Request", "Bad request line");
                return;
            }
            String method = requestParts[0].toUpperCase(Locale.US);
            String rawTarget = requestParts[1];

            Map<String, String> headers = new HashMap<>();
            String headerLine;
            while ((headerLine = readHttpLine(in)) != null
                    && !headerLine.isEmpty()) {
                int colon = headerLine.indexOf(':');
                if (colon > 0) {
                    headers.put(headerLine.substring(0, colon).trim()
                                    .toLowerCase(Locale.US),
                            headerLine.substring(colon + 1).trim());
                }
            }
            String expect = headers.get("expect");
            if (expect != null && expect.toLowerCase(Locale.US)
                    .contains("100-continue")) {
                out.write("HTTP/1.1 100 Continue\r\n\r\n"
                        .getBytes(StandardCharsets.US_ASCII));
                out.flush();
            }

            String pathPart = rawTarget;
            String query = "";
            int question = rawTarget.indexOf('?');
            if (question >= 0) {
                pathPart = rawTarget.substring(0, question);
                query = rawTarget.substring(question + 1);
            }
            Map<String, String> params = parseQuery(query);
            String decodedPath = urlDecode(pathPart);

            if ("POST".equals(method)) {
                if ("/upload".equals(decodedPath)) {
                    handleUpload(in, out, root, headers, params.get("path"));
                } else {
                    drainBody(in, headers);
                    sendText(out, 404, "Not Found", "Unknown upload endpoint");
                }
                return;
            }
            if (!"GET".equals(method) && !"HEAD".equals(method)) {
                sendText(out, 405, "Method Not Allowed", "Method not allowed");
                return;
            }
            boolean headOnly = "HEAD".equals(method);

            if ("/".equals(decodedPath) || decodedPath.isEmpty()) {
                sendListing(out, root, root, "", headOnly);
            } else if ("/list".equals(decodedPath)) {
                String relative = params.getOrDefault("path", "");
                File dir = resolveInside(root, relative);
                if (dir == null || !dir.isDirectory()) {
                    sendText(out, 404, "Not Found", "Folder not found");
                } else {
                    sendListing(out, root, dir, relativePath(root, dir), headOnly);
                }
            } else if ("/file".equals(decodedPath)
                    || "/download".equals(decodedPath)) {
                String relative = params.getOrDefault("path", "");
                File file = resolveInside(root, relative);
                if (file == null || !file.isFile()) {
                    sendText(out, 404, "Not Found", "File not found");
                } else {
                    sendFile(out, file, headers.get("range"), headOnly);
                }
            } else {
                // Direct paths: /some/folder or /some/file.txt
                File target = resolveInside(root, decodedPath);
                if (target == null || !target.exists()) {
                    sendText(out, 404, "Not Found", "Not found: " + decodedPath);
                } else if (target.isDirectory()) {
                    sendListing(out, root, target, relativePath(root, target),
                            headOnly);
                } else {
                    sendFile(out, target, headers.get("range"), headOnly);
                }
            }
            out.flush();
        } catch (IOException ignored) {
            // Client disconnected; nothing useful to report.
        } finally {
            HTTP_CLIENTS.remove(client);
            closeQuietly(client);
        }
    }

    private static String readHttpLine(InputStream in) throws IOException {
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

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> params = new HashMap<>();
        if (query == null || query.isEmpty()) return params;
        for (String pair : query.split("&")) {
            int equals = pair.indexOf('=');
            if (equals > 0) {
                params.put(urlDecode(pair.substring(0, equals)),
                        urlDecode(pair.substring(equals + 1)));
            } else if (!pair.isEmpty()) {
                params.put(urlDecode(pair), "");
            }
        }
        return params;
    }

    private static String urlDecode(String value) {
        if (value == null) return "";
        try {
            return URLDecoder.decode(value, "UTF-8");
        } catch (Exception e) {
            return value;
        }
    }

    /** URL-encodes one path segment (space becomes %20, not +). */
    private static String urlEncodeSegment(String segment) {
        try {
            return java.net.URLEncoder.encode(segment, "UTF-8")
                    .replace("+", "%20");
        } catch (Exception e) {
            return segment;
        }
    }

    private static String urlEncodePath(String relative) {
        if (relative == null || relative.isEmpty()) return "";
        String[] segments = relative.split("/");
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < segments.length; i++) {
            if (i > 0) out.append('/');
            out.append(urlEncodeSegment(segments[i]));
        }
        return out.toString();
    }

    private static String relativePath(File root, File file) {
        String rootPath = root.getAbsolutePath();
        String filePath = file.getAbsolutePath();
        if (filePath.equals(rootPath)) return "";
        if (filePath.startsWith(rootPath + File.separator)) {
            return filePath.substring(rootPath.length() + 1)
                    .replace(File.separatorChar, '/');
        }
        return file.getName();
    }

    private static String escapeHtml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;")
                .replace(">", "&gt;").replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static void sendListing(OutputStream out, File root, File dir,
                                    String relative, boolean headOnly)
            throws IOException {
        File[] children = dir.listFiles();
        List<File> entries = new ArrayList<>();
        if (children != null) entries.addAll(Arrays.asList(children));
        entries.sort(Comparator.comparing((File f) -> !f.isDirectory())
                .thenComparing(f -> f.getName().toLowerCase(Locale.US)));

        String title = relative.isEmpty() ? root.getName() : relative;
        StringBuilder html = new StringBuilder(4096);
        html.append("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width,")
                .append("initial-scale=1\"><title>Pakra Wi-Fi Transfer - ")
                .append(escapeHtml(title)).append("</title><style>")
                .append("body{font-family:system-ui,sans-serif;margin:0;padding:20px;")
                .append("background:#101418;color:#e8edf2}")
                .append("h1{font-size:20px;margin:0 0 4px}")
                .append(".path{color:#9fb0c0;font-size:13px;margin-bottom:16px;")
                .append("word-break:break-all}")
                .append("a{color:#7cc4ff;text-decoration:none}")
                .append("table{width:100%;border-collapse:collapse}")
                .append("td,th{padding:10px 8px;border-bottom:1px solid #26303a;")
                .append("text-align:left;font-size:14px}")
                .append("th{color:#9fb0c0;font-weight:600}")
                .append(".size,.date{color:#9fb0c0;white-space:nowrap}")
                .append(".upload{background:#182029;border:1px solid #26303a;")
                .append("border-radius:12px;padding:16px;margin:0 0 20px}")
                .append("button{background:#1f6feb;color:#fff;border:0;")
                .append("border-radius:8px;padding:10px 18px;font-size:14px}")
                .append("input[type=file]{color:#e8edf2;margin:0 8px 10px 0}")
                .append("</style></head><body>");
        html.append("<h1>Pakra Wi-Fi Transfer</h1>");
        html.append("<div class=\"path\">/").append(escapeHtml(relative))
                .append("</div>");

        html.append("<form class=\"upload\" method=\"post\" ")
                .append("enctype=\"multipart/form-data\" action=\"/upload")
                .append(relative.isEmpty() ? ""
                        : "?path=" + urlEncodePath(relative))
                .append("\"><div><strong>Upload to this folder</strong></div>")
                .append("<input type=\"file\" name=\"file\" multiple required>")
                .append("<button type=\"submit\">Upload</button></form>");

        html.append("<table><tr><th>Name</th><th>Size</th><th>Modified</th></tr>");
        if (!relative.isEmpty()) {
            String parent = relative.contains("/")
                    ? relative.substring(0, relative.lastIndexOf('/')) : "";
            html.append("<tr><td><a href=\"/list?path=")
                    .append(urlEncodePath(parent))
                    .append("\">.. (parent folder)</a></td>")
                    .append("<td class=\"size\">-</td><td class=\"date\">-</td></tr>");
        }
        SimpleDateFormat dateFormat =
                new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US);
        for (File entry : entries) {
            String childRelative = relative.isEmpty()
                    ? entry.getName() : relative + "/" + entry.getName();
            html.append("<tr><td>");
            if (entry.isDirectory()) {
                html.append("<a href=\"/list?path=")
                        .append(urlEncodePath(childRelative)).append("\">")
                        .append(escapeHtml(entry.getName())).append("/</a>");
            } else {
                html.append("<a href=\"/file?path=")
                        .append(urlEncodePath(childRelative)).append("\">")
                        .append(escapeHtml(entry.getName())).append("</a>");
            }
            html.append("</td><td class=\"size\">")
                    .append(entry.isDirectory() ? "-" : humanSize(entry.length()))
                    .append("</td><td class=\"date\">")
                    .append(dateFormat.format(new Date(entry.lastModified())))
                    .append("</td></tr>");
        }
        if (entries.isEmpty()) {
            html.append("<tr><td colspan=\"3\">This folder is empty.</td></tr>");
        }
        html.append("</table></body></html>");

        byte[] body = html.toString().getBytes(StandardCharsets.UTF_8);
        writeHttpHead(out, 200, "OK", "text/html; charset=utf-8", body.length, null);
        if (!headOnly) out.write(body);
    }

    private static void sendFile(OutputStream out, File file, String rangeHeader,
                                 boolean headOnly) throws IOException {
        long length = file.length();
        long start = 0;
        long end = length - 1;
        boolean partial = false;
        if (rangeHeader != null && rangeHeader.startsWith("bytes=")
                && length > 0) {
            String spec = rangeHeader.substring("bytes=".length()).trim();
            int dash = spec.indexOf('-');
            if (dash >= 0) {
                try {
                    String from = spec.substring(0, dash).trim();
                    String to = spec.substring(dash + 1).trim();
                    if (from.isEmpty()) {
                        long suffix = Long.parseLong(to);
                        start = Math.max(0, length - suffix);
                    } else {
                        start = Long.parseLong(from);
                        if (!to.isEmpty()) {
                            end = Math.min(Long.parseLong(to), length - 1);
                        }
                    }
                    if (start > end || start >= length) {
                        writeHttpHead(out, 416, "Range Not Satisfiable",
                                "text/plain; charset=utf-8", 0,
                                "Content-Range: bytes */" + length + "\r\n");
                        return;
                    }
                    partial = true;
                } catch (NumberFormatException ignored) {
                    start = 0;
                    end = length - 1;
                    partial = false;
                }
            }
        }
        long count = length == 0 ? 0 : end - start + 1;
        StringBuilder extra = new StringBuilder();
        extra.append("Content-Disposition: attachment; filename=\"")
                .append(file.getName().replace("\"", "_")).append("\"\r\n");
        extra.append("Accept-Ranges: bytes\r\n");
        if (partial) {
            extra.append("Content-Range: bytes ").append(start).append('-')
                    .append(end).append('/').append(length).append("\r\n");
        }
        writeHttpHead(out, partial ? 206 : 200, partial ? "Partial Content" : "OK",
                contentTypeOf(file.getName()), count, extra.toString());
        if (headOnly || count == 0) return;
        try (InputStream in = new BufferedInputStream(new FileInputStream(file))) {
            long skipped = 0;
            while (skipped < start) {
                long step = in.skip(start - skipped);
                if (step <= 0) {
                    if (in.read() == -1) break;
                    step = 1;
                }
                skipped += step;
            }
            byte[] buffer = new byte[BUFFER];
            long remaining = count;
            while (remaining > 0) {
                int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
                if (n == -1) break;
                out.write(buffer, 0, n);
                remaining -= n;
            }
        }
    }

    private static String contentTypeOf(String name) {
        String lower = name.toLowerCase(Locale.US);
        int dot = lower.lastIndexOf('.');
        String ext = dot >= 0 ? lower.substring(dot + 1) : "";
        switch (ext) {
            case "html":
            case "htm":
                return "text/html; charset=utf-8";
            case "txt":
            case "log":
            case "md":
                return "text/plain; charset=utf-8";
            case "json":
                return "application/json";
            case "xml":
                return "application/xml";
            case "jpg":
            case "jpeg":
                return "image/jpeg";
            case "png":
                return "image/png";
            case "gif":
                return "image/gif";
            case "webp":
                return "image/webp";
            case "svg":
                return "image/svg+xml";
            case "mp3":
                return "audio/mpeg";
            case "wav":
                return "audio/wav";
            case "mp4":
                return "video/mp4";
            case "webm":
                return "video/webm";
            case "pdf":
                return "application/pdf";
            case "zip":
                return "application/zip";
            case "apk":
                return "application/vnd.android.package-archive";
            default:
                return "application/octet-stream";
        }
    }

    private static void writeHttpHead(OutputStream out, int code, String reason,
                                      String contentType, long contentLength,
                                      String extraHeaders) throws IOException {
        StringBuilder head = new StringBuilder();
        head.append("HTTP/1.1 ").append(code).append(' ').append(reason)
                .append("\r\n");
        head.append("Content-Type: ").append(contentType).append("\r\n");
        head.append("Content-Length: ").append(contentLength).append("\r\n");
        if (extraHeaders != null) head.append(extraHeaders);
        head.append("Connection: close\r\n");
        head.append("Server: Pakra\r\n");
        head.append("\r\n");
        out.write(head.toString().getBytes(StandardCharsets.US_ASCII));
    }

    private static void sendText(OutputStream out, int code, String reason,
                                 String message) throws IOException {
        byte[] body = (message + "\n").getBytes(StandardCharsets.UTF_8);
        writeHttpHead(out, code, reason, "text/plain; charset=utf-8",
                body.length, null);
        out.write(body);
        out.flush();
    }

    private static void drainBody(InputStream in, Map<String, String> headers)
            throws IOException {
        long length = contentLength(headers);
        byte[] buffer = new byte[BUFFER];
        long remaining = Math.min(length, 64L * 1024 * 1024);
        while (remaining > 0) {
            int n = in.read(buffer, 0, (int) Math.min(buffer.length, remaining));
            if (n == -1) break;
            remaining -= n;
        }
    }

    private static long contentLength(Map<String, String> headers) {
        String value = headers.get("content-length");
        if (value == null) return 0;
        try {
            return Math.max(0, Long.parseLong(value.trim()));
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    // ------------------------------------------------------------------
    // Multipart upload (streaming boundary parser)
    // ------------------------------------------------------------------

    private static void handleUpload(BufferedInputStream in, OutputStream out,
                                     File root, Map<String, String> headers,
                                     String targetPath) throws IOException {
        String contentType = headers.get("content-type");
        String boundary = null;
        if (contentType != null) {
            for (String part : contentType.split(";")) {
                String trimmed = part.trim();
                if (trimmed.toLowerCase(Locale.US).startsWith("boundary=")) {
                    boundary = trimmed.substring("boundary=".length()).trim();
                    if (boundary.startsWith("\"") && boundary.endsWith("\"")
                            && boundary.length() >= 2) {
                        boundary = boundary.substring(1, boundary.length() - 1);
                    }
                }
            }
        }
        if (boundary == null || boundary.isEmpty()) {
            drainBody(in, headers);
            sendText(out, 400, "Bad Request",
                    "Upload must be multipart/form-data with a boundary");
            return;
        }
        File targetDir = resolveInside(root, targetPath == null ? "" : targetPath);
        if (targetDir == null || !targetDir.isDirectory()) targetDir = root;

        List<String> saved = new ArrayList<>();
        String firstBoundary = "--" + boundary;
        // Skip preamble lines until the first boundary.
        String line;
        boolean found = false;
        while ((line = readHttpLine(in)) != null) {
            if (line.equals(firstBoundary) || line.equals(firstBoundary + "--")) {
                found = !line.endsWith("--");
                break;
            }
        }
        byte[] delimiter = ("\r\n--" + boundary).getBytes(StandardCharsets.US_ASCII);
        while (found) {
            // Part headers.
            String disposition = null;
            String partLine;
            while ((partLine = readHttpLine(in)) != null && !partLine.isEmpty()) {
                int colon = partLine.indexOf(':');
                if (colon > 0 && partLine.substring(0, colon).trim()
                        .equalsIgnoreCase("Content-Disposition")) {
                    disposition = partLine.substring(colon + 1).trim();
                }
            }
            String fileName = dispositionFileName(disposition);
            if (fileName == null || fileName.isEmpty()) {
                // Plain form field: discard its value.
                int next = copyUntilDelimiter(in, delimiter, null);
                if (next <= 0) break;
                continue;
            }
            String safeName = new File(fileName.replace('\\', '/')).getName();
            File destination = uniqueUploadFile(targetDir, safeName);
            boolean complete;
            try (OutputStream fileOut = new BufferedOutputStream(
                    new FileOutputStream(destination))) {
                complete = copyUntilDelimiter(in, delimiter, fileOut) >= 0;
                fileOut.flush();
            }
            if (complete) {
                saved.add(destination.getName() + " ("
                        + humanSize(destination.length()) + ")");
            } else {
                if (destination.exists() && !destination.delete()) {
                    destination.deleteOnExit();
                }
                break;
            }
            // After the delimiter: either "--" (end) or CRLF + next part.
            int b1 = in.read();
            int b2 = in.read();
            if (b1 == '-' && b2 == '-') {
                // Consume the trailing CRLF if present.
                readHttpLine(in);
                break;
            }
            if (b1 == -1 || b2 == -1) break;
            // b1/b2 were the CRLF before the next part's headers.
        }

        String relative = relativePath(root, targetDir);
        StringBuilder html = new StringBuilder();
        html.append("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width,")
                .append("initial-scale=1\"><title>Upload complete</title><style>")
                .append("body{font-family:system-ui,sans-serif;margin:0;padding:20px;")
                .append("background:#101418;color:#e8edf2}")
                .append("a{color:#7cc4ff}</style></head><body>")
                .append("<h1>Upload complete</h1>");
        if (saved.isEmpty()) {
            html.append("<p>No files were received.</p>");
        } else {
            html.append("<ul>");
            for (String name : saved) {
                html.append("<li>").append(escapeHtml(name)).append("</li>");
            }
            html.append("</ul>");
        }
        html.append("<p><a href=\"/list?path=").append(urlEncodePath(relative))
                .append("\">Back to folder</a></p></body></html>");
        byte[] body = html.toString().getBytes(StandardCharsets.UTF_8);
        writeHttpHead(out, 200, "OK", "text/html; charset=utf-8", body.length, null);
        out.write(body);
        out.flush();
    }

    private static String dispositionFileName(String disposition) {
        if (disposition == null) return null;
        String lower = disposition.toLowerCase(Locale.US);
        int index = lower.indexOf("filename=");
        if (index == -1) return null;
        String rest = disposition.substring(index + "filename=".length()).trim();
        if (rest.startsWith("\"")) {
            int close = rest.indexOf('"', 1);
            return close > 0 ? rest.substring(1, close) : rest.substring(1);
        }
        int semicolon = rest.indexOf(';');
        return (semicolon >= 0 ? rest.substring(0, semicolon) : rest).trim();
    }

    private static File uniqueUploadFile(File dir, String name) {
        String clean = name == null || name.trim().isEmpty()
                ? "upload.bin" : name.trim();
        File candidate = new File(dir, clean);
        if (!candidate.exists()) return candidate;
        String base = clean;
        String ext = "";
        int dot = clean.lastIndexOf('.');
        if (dot > 0) {
            base = clean.substring(0, dot);
            ext = clean.substring(dot);
        }
        for (int i = 1; i < 10000; i++) {
            candidate = new File(dir, base + " (" + i + ")" + ext);
            if (!candidate.exists()) return candidate;
        }
        return new File(dir, base + " " + System.currentTimeMillis() + ext);
    }

    /**
     * Copies bytes to {@code sink} (or discards them when null) until
     * the multipart delimiter {@code \r\n--boundary}. Returns 1 when
     * the delimiter was found, -1 on end of stream. The delimiter
     * itself is consumed; the two bytes after it ("--" or CRLF) are
     * left for the caller... except the discard path, which consumes
     * them to decide whether another part follows (returning 0 at
     * the final boundary).
     */
    private static int copyUntilDelimiter(InputStream in, byte[] delimiter,
                                          OutputStream sink) throws IOException {
        int matched = 0;
        int b;
        ByteArrayOutputStream pending = new ByteArrayOutputStream(delimiter.length);
        while ((b = in.read()) != -1) {
            if (b == (delimiter[matched] & 0xff)) {
                pending.write(b);
                matched++;
                if (matched == delimiter.length) {
                    if (sink == null) {
                        int b1 = in.read();
                        int b2 = in.read();
                        if (b1 == '-' && b2 == '-') {
                            readHttpLine(in);
                            return 0;
                        }
                        return 1;
                    }
                    return 1;
                }
            } else {
                if (matched > 0) {
                    if (sink != null) sink.write(pending.toByteArray());
                    pending.reset();
                    matched = 0;
                    // The current byte may itself start the delimiter.
                    if (b == (delimiter[0] & 0xff)) {
                        pending.write(b);
                        matched = 1;
                        continue;
                    }
                }
                if (sink != null) sink.write(b);
            }
        }
        if (sink != null && pending.size() > 0) sink.write(pending.toByteArray());
        return -1;
    }
}
