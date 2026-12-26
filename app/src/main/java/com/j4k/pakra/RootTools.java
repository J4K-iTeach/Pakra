package com.j4k.pakra;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Real root support through the device su binary (Magisk / KernelSU /
 * APatch). Detection runs `su -c id` and checks uid=0. Browsing lists
 * any path with su, files copy out to internal storage for opening,
 * and delete/copy-in run through su. On a non-rooted phone every call
 * reports the honest status instead of pretending.
 */
public final class RootTools {

    private RootTools() {
    }

    private static final String[] SU_PATHS = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/su/bin/su", "/data/adb/magisk/su", "/system/bin/.ext/.su",
            "/vendor/bin/su", "/odm/bin/su"};

    public static final class Status {
        public final boolean suPresent;
        public final boolean rooted;
        public final String detail;

        Status(boolean suPresent, boolean rooted, String detail) {
            this.suPresent = suPresent;
            this.rooted = rooted;
            this.detail = detail;
        }
    }

    public static final class Entry {
        public final String name;
        public final boolean dir;
        public final boolean link;

        Entry(String name, boolean dir, boolean link) {
            this.name = name;
            this.dir = dir;
            this.link = link;
        }
    }

    public static String findSu() {
        for (String path : SU_PATHS) {
            if (new File(path).exists()) return path;
        }
        String pathEnv = System.getenv("PATH");
        if (pathEnv != null) {
            for (String dir : pathEnv.split(":")) {
                File candidate = new File(dir, "su");
                if (candidate.exists()) return candidate.getAbsolutePath();
            }
        }
        return null;
    }

    /** Runs su -c id (may show the root manager grant prompt). */
    public static Status detect() {
        String su = findSu();
        if (su == null) {
            return new Status(false, false,
                    "No su binary found. This phone is not rooted, or "
                            + "the root manager hides su from apps.");
        }
        try {
            String out = exec(new String[]{su, "-c", "id"}, 20);
            if (out.contains("uid=0")) {
                return new Status(true, true,
                        "Root granted: " + out.trim());
            }
            return new Status(true, false,
                    "su exists at " + su + " but root was not granted. "
                            + "Allow Pakra in your root manager, then "
                            + "check again. Output: " + out.trim());
        } catch (Exception e) {
            return new Status(true, false,
                    "su exists at " + su + " but the request failed: "
                            + e.getMessage());
        }
    }

    public static String shellQuote(String value) {
        return "'" + value.replace("'", "'\\''") + "'";
    }

    public static String execSu(String command) throws Exception {
        String su = findSu();
        if (su == null) throw new IllegalStateException("No su binary");
        return exec(new String[]{su, "-c", command}, 60);
    }

    public static String exec(String[] command, int timeoutSeconds)
            throws Exception {
        Process process = Runtime.getRuntime().exec(command);
        StringBuilder out = new StringBuilder();
        Thread reader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(process.getInputStream(),
                            StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (out) {
                        out.append(line).append('\n');
                    }
                }
            } catch (Exception ignored) {
            }
        });
        Thread errReader = new Thread(() -> {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(process.getErrorStream(),
                            StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) {
                    synchronized (out) {
                        out.append(line).append('\n');
                    }
                }
            } catch (Exception ignored) {
            }
        });
        reader.start();
        errReader.start();
        boolean done = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
        if (!done) {
            process.destroyForcibly();
            throw new IllegalStateException("Command timed out");
        }
        reader.join(2000);
        errReader.join(2000);
        synchronized (out) {
            return out.toString();
        }
    }

    /** List a directory as root. Trailing / = folder, @ = symlink. */
    public static List<Entry> list(String path) throws Exception {
        String out = execSu("ls -1Ap " + shellQuote(path) + " 2>/dev/null");
        List<Entry> entries = new ArrayList<>();
        for (String line : out.split("\n")) {
            String name = line.trim();
            if (name.isEmpty() || name.equals("./")
                    || name.equals("../")) {
                continue;
            }
            boolean dir = name.endsWith("/");
            boolean link = name.endsWith("@");
            if (dir || link) name = name.substring(0, name.length() - 1);
            if (!name.isEmpty()) entries.add(new Entry(name, dir, link));
        }
        entries.sort((a, b) -> {
            if (a.dir != b.dir) return a.dir ? -1 : 1;
            return a.name.compareToIgnoreCase(b.name);
        });
        return entries;
    }

    public static boolean isDirectory(String path) {
        try {
            String out = execSu("test -d " + shellQuote(path)
                    + " && echo DIR || echo FILE");
            return out.contains("DIR");
        } catch (Exception e) {
            return false;
        }
    }

    /** Copy a root-only file out to internal storage for opening. */
    public static File copyOut(String rootPath, File destDir)
            throws Exception {
        destDir.mkdirs();
        String name = new File(rootPath).getName();
        if (name.isEmpty()) name = "root_file";
        File dest = ZipTools.uniqueFile(new File(destDir, name));
        execSu("cp " + shellQuote(rootPath) + " "
                + shellQuote(dest.getAbsolutePath())
                + " && chmod 644 " + shellQuote(dest.getAbsolutePath()));
        if (!dest.exists() || dest.length() == 0) {
            throw new IllegalStateException(
                    "Copy out failed for " + rootPath);
        }
        return dest;
    }

    public static void copyIn(File local, String rootDir) throws Exception {
        execSu("cp " + shellQuote(local.getAbsolutePath()) + " "
                + shellQuote(rootDir.endsWith("/")
                        ? rootDir + local.getName()
                        : rootDir + "/" + local.getName()));
    }

    public static void delete(String rootPath) throws Exception {
        execSu("rm -rf " + shellQuote(rootPath));
    }

    public static void mkdir(String rootPath) throws Exception {
        execSu("mkdir -p " + shellQuote(rootPath));
    }

    public static String info(String rootPath) {
        try {
            return execSu("ls -ld " + shellQuote(rootPath)
                    + "; stat " + shellQuote(rootPath)
                    + " 2>/dev/null | head -n 12").trim();
        } catch (Exception e) {
            return "Info failed: " + e.getMessage();
        }
    }

    // ---- permissions, ownership, mounts, root file operations ----

    private static final String OK_MARKER = "__PAKRA_OK__";

    private static String requirePath(String path, String what) {
        if (path == null || path.trim().isEmpty()) {
            throw new IllegalArgumentException("Empty " + what + " path");
        }
        return path;
    }

    /** Runs a root command and throws unless it exits successfully. */
    private static String execSuChecked(String command, String what)
            throws Exception {
        String out = execSu(command + " && echo " + OK_MARKER);
        if (!out.contains(OK_MARKER)) {
            throw new IllegalStateException(what + " failed"
                    + (out.trim().isEmpty() ? ""
                            : ": " + out.trim()));
        }
        return out.replace(OK_MARKER, "").trim();
    }

    /**
     * Permission details for a path as root: {@code ls -ld},
     * {@code stat}, SELinux enforcing state, and the SELinux
     * context ({@code ls -Zd}) when the device provides it.
     */
    public static String permissionsInfo(String path) {
        if (path == null || path.trim().isEmpty()) {
            return "No path given.";
        }
        final String quoted = shellQuote(path);
        try {
            String out = execSu(
                    "ls -ld " + quoted + " 2>&1"
                            + "; echo"
                            + "; stat " + quoted
                            + " 2>&1 | head -n 20"
                            + "; echo"
                            + "; echo SELinux mode:"
                            + "; getenforce 2>/dev/null"
                            + " || echo unavailable"
                            + "; echo SELinux context:"
                            + "; ls -Zd " + quoted
                            + " 2>/dev/null"
                            + " || echo unavailable");
            return out.trim();
        } catch (Exception e) {
            return "Permissions info failed for " + path + ": "
                    + e.getMessage()
                    + " (root is required for protected paths)";
        }
    }

    /**
     * chmod as root. {@code mode} must be octal (3-4 digits, e.g.
     * 755 or 4755) or symbolic (e.g. u+x, go-w, u=rw,go=r).
     */
    public static void chmod(String path, String mode,
                             boolean recursive) throws Exception {
        requirePath(path, "chmod");
        if (mode == null || !(mode.matches("[0-7]{3,4}")
                || mode.matches("[ugoa]*[+\\-=][rwxXstugo]+"
                        + "(,[ugoa]*[+\\-=][rwxXstugo]+)*"))) {
            throw new IllegalArgumentException(
                    "Invalid chmod mode: " + mode
                            + " (use octal like 755 or symbolic "
                            + "like u+x)");
        }
        execSuChecked("chmod " + (recursive ? "-R " : "")
                + shellQuote(mode) + " " + shellQuote(path)
                + " 2>&1", "chmod " + mode + " " + path);
    }

    /**
     * chown as root. {@code owner} must be a user name or numeric
     * uid, optionally followed by {@code :group} / {@code :gid}.
     */
    public static void chown(String path, String owner,
                             boolean recursive) throws Exception {
        requirePath(path, "chown");
        if (owner == null || !owner.matches(
                "[A-Za-z0-9_.\\-]+(:[A-Za-z0-9_.\\-]+)?")) {
            throw new IllegalArgumentException(
                    "Invalid owner: " + owner
                            + " (use user, user:group, or numeric "
                            + "uid[:gid])");
        }
        execSuChecked("chown " + (recursive ? "-R " : "")
                + shellQuote(owner) + " " + shellQuote(path)
                + " 2>&1", "chown " + owner + " " + path);
    }

    /**
     * Mount table summary: ro/rw state of /, /system, /vendor,
     * /product, /odm and /data, then the first 60 mount lines.
     * Tries root first, falls back to a plain shell (mount is
     * usually readable without root) and says which was used.
     */
    public static String mountInfo() {
        String out;
        String source;
        try {
            out = execSu("mount 2>/dev/null");
            source = "root";
        } catch (Exception rootError) {
            try {
                out = exec(new String[]{"sh", "-c",
                        "mount 2>/dev/null"}, 15);
                source = "plain shell (no root: "
                        + rootError.getMessage() + ")";
            } catch (Exception e) {
                return "Mount info failed: " + e.getMessage();
            }
        }
        String[] points = {"/", "/system", "/vendor", "/product",
                "/odm", "/data"};
        StringBuilder sb = new StringBuilder();
        sb.append("Mounts (read via ").append(source).append(")\n");
        for (String point : points) {
            String line = mountLineFor(out, point);
            sb.append(point).append(": ");
            if (line == null) {
                sb.append("not a separate mount point\n");
            } else {
                sb.append(mountMode(line)).append('\n');
                sb.append("  ").append(line.trim()).append('\n');
            }
        }
        sb.append("\n--- mount (first 60 lines) ---\n");
        String[] lines = out.split("\n");
        for (int i = 0; i < lines.length && i < 60; i++) {
            sb.append(lines[i]).append('\n');
        }
        if (lines.length > 60) {
            sb.append("... ").append(lines.length - 60)
                    .append(" more lines\n");
        }
        return sb.toString().trim();
    }

    /** Mount line whose mount point is exactly {@code point}. */
    private static String mountLineFor(String mountOutput,
                                       String point) {
        for (String line : mountOutput.split("\n")) {
            // toybox format: <dev> on <point> type <fs> (<opts>)
            // proc format:   <dev> <point> <fs> <opts> 0 0
            if (line.contains(" on " + point + " type ")
                    || line.contains(" " + point + " ")) {
                return line;
            }
        }
        return null;
    }

    /** "read-only (ro)" / "read-write (rw)" / "mode unknown". */
    private static String mountMode(String mountLine) {
        if (mountLine.contains("(ro") || mountLine.contains(",ro,")
                || mountLine.contains(",ro)") || mountLine
                        .contains(" ro ") || mountLine
                        .contains(" ro,")) {
            return "read-only (ro)";
        }
        if (mountLine.contains("(rw") || mountLine.contains(",rw,")
                || mountLine.contains(",rw)") || mountLine
                        .contains(" rw ") || mountLine
                        .contains(" rw,")) {
            return "read-write (rw)";
        }
        return "mode unknown";
    }

    /**
     * Remount an allowlisted mount point read-write or read-only
     * as root and report the honest result. Dynamic partitions
     * (super), erofs and verified boot often refuse rw remounts
     * even with root; that refusal is reported, not hidden.
     */
    public static String remount(String mountPoint, boolean rw) {
        boolean allowed = "/system".equals(mountPoint)
                || "/vendor".equals(mountPoint)
                || "/product".equals(mountPoint)
                || "/odm".equals(mountPoint)
                || "/".equals(mountPoint);
        if (!allowed) {
            return "Refused: remount is only allowed for /system, "
                    + "/vendor, /product, /odm and / (got: "
                    + mountPoint + ").";
        }
        final String mode = rw ? "rw" : "ro";
        StringBuilder sb = new StringBuilder();
        sb.append("Remount ").append(mountPoint).append(' ')
                .append(mode).append(" as root...\n");
        try {
            String out = execSu("mount -o remount," + mode + " "
                    + shellQuote(mountPoint)
                    + " 2>&1; echo EXIT:$?");
            sb.append(out.trim()).append('\n');
            boolean exitOk = out.contains("EXIT:0");
            String line = null;
            try {
                line = mountLineFor(execSu("mount 2>/dev/null"),
                        mountPoint);
            } catch (Exception ignored) {
            }
            if (line != null) {
                sb.append("Current state: ").append(mountMode(line))
                        .append('\n');
                sb.append("  ").append(line.trim()).append('\n');
                boolean nowRw = mountMode(line).contains("(rw)");
                if (exitOk && nowRw == rw) {
                    sb.append("Remount succeeded.\n");
                } else {
                    sb.append("Remount did not take effect.\n");
                }
            } else if (exitOk) {
                sb.append("mount reported success, but ")
                        .append(mountPoint)
                        .append(" is not listed as a separate mount "
                                + "point, so the result cannot be "
                                + "verified here.\n");
            } else {
                sb.append("Remount failed.\n");
            }
        } catch (Exception e) {
            sb.append("Remount failed: ").append(e.getMessage())
                    .append('\n');
        }
        sb.append("Note: on dynamic-partition devices /system, "
                + "/vendor and /product usually live in the super "
                + "partition as read-only erofs/ext4 images, so rw "
                + "remount is often refused even with root.");
        return sb.toString().trim();
    }

    /**
     * Move/rename as root (root-to-root). If {@code dst} is an
     * existing folder, {@code src} is moved inside it.
     */
    public static void move(String src, String dst) throws Exception {
        requirePath(src, "move source");
        requirePath(dst, "move destination");
        if (src.equals(dst)) {
            throw new IllegalArgumentException(
                    "Source and destination are the same: " + src);
        }
        execSuChecked("mv " + shellQuote(src) + " "
                + shellQuote(dst) + " 2>&1",
                "move " + src + " -> " + dst);
    }

    /**
     * Copy as root (root-to-root). Recursive copies use
     * {@code cp -a} (keeps mode and timestamps); a plain copy of a
     * folder without {@code recursive} fails and throws. If
     * {@code dst} is an existing folder, the copy lands inside it.
     */
    public static void copy(String src, String dst,
                            boolean recursive) throws Exception {
        requirePath(src, "copy source");
        requirePath(dst, "copy destination");
        if (src.equals(dst)) {
            throw new IllegalArgumentException(
                    "Source and destination are the same: " + src);
        }
        execSuChecked("cp " + (recursive ? "-a " : "")
                + shellQuote(src) + " " + shellQuote(dst) + " 2>&1",
                "copy " + src + " -> " + dst);
    }

    /**
     * Disk usage ({@code df -h}). Tries root first so protected
     * mounts are included, falls back to a plain shell and says
     * which was used.
     */
    public static String diskInfo() {
        try {
            return execSu("df -h 2>&1").trim();
        } catch (Exception rootError) {
            try {
                String out = exec(new String[]{"sh", "-c",
                        "df -h 2>&1"}, 15);
                return "(no root: " + rootError.getMessage()
                        + ")\n" + out.trim();
            } catch (Exception e) {
                return "Disk info failed: " + e.getMessage();
            }
        }
    }
}
