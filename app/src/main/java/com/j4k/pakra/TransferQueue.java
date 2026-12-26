package com.j4k.pakra;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Pakra queued copy / move engine.
 *
 * One static FIFO queue drained by a single daemon worker thread, so
 * transfers never fight each other for storage bandwidth. Jobs can be
 * paused, resumed and cancelled individually or all at once; the worker
 * checks those flags between 128 KB chunks, so a pause or cancel lands
 * within one chunk even in the middle of a huge file.
 *
 * Conflict policy is per job and applies to every file in it:
 * OVERWRITE replaces the destination, SKIP leaves the destination (and,
 * for a move, the source) untouched, KEEP_BOTH writes to a unique
 * "name (1).ext" destination. Directories merge into an existing
 * destination directory, except a top-level KEEP_BOTH directory, which
 * gets its own unique folder so both trees stay whole.
 *
 * A move first tries a same-filesystem rename of each top-level source
 * (instant, no bytes copied); when rename is not possible it copies and
 * then deletes the source, file by file, so skipped files stay behind.
 *
 * Listener callbacks fire on the worker thread only. The UI must post
 * to the main thread before touching views. Control calls (enqueue,
 * pause, resume, cancel) return immediately and do not notify; the
 * caller can refresh its own row right away, and the worker notifies
 * when it next observes the change.
 */
public final class TransferQueue {

    public enum ConflictPolicy { OVERWRITE, SKIP, KEEP_BOTH }

    public enum Status { QUEUED, RUNNING, PAUSED, DONE, FAILED, CANCELLED }

    /** Called on the worker thread; post to the UI thread before use. */
    public interface Listener {
        void onJobChanged(Job job);
    }

    /** One queued copy/move. Progress fields are safe to read anywhere. */
    public static final class Job {
        public final long id;
        public final List<File> sources;
        public final File destDir;
        public final boolean move;
        public final ConflictPolicy conflictPolicy;
        public final long createdAt;

        public volatile Status status = Status.QUEUED;
        public volatile long bytesDone;
        /** Precomputed total; a lower bound when {@link #totalCapped}. */
        public volatile long totalBytes;
        public volatile boolean totalCapped;
        public volatile int filesDone;
        public volatile int totalFiles;
        /** Absolute path being transferred right now, or null. */
        public volatile String currentFile;
        /** Failure message when status is FAILED, else null. */
        public volatile String error;
        public volatile long startedAt;
        public volatile long finishedAt;

        volatile boolean started;
        volatile boolean pauseRequested;
        volatile boolean cancelRequested;
        long lastNotifyAt;
        long lastNotifyBytes;

        Job(long id, List<File> sources, File destDir, boolean move,
            ConflictPolicy conflictPolicy) {
            this.id = id;
            this.sources = Collections.unmodifiableList(
                    new ArrayList<>(sources));
            this.destDir = destDir;
            this.move = move;
            this.conflictPolicy = conflictPolicy;
            this.createdAt = System.currentTimeMillis();
        }

        public boolean isTerminal() {
            return status == Status.DONE || status == Status.FAILED
                    || status == Status.CANCELLED;
        }

        /** 0..100, or 0 while the total is not known yet. */
        public int percent() {
            if (status == Status.DONE) return 100;
            if (totalBytes <= 0) return 0;
            long pct = bytesDone * 100L / totalBytes;
            if (pct > 99) pct = 99;
            if (pct < 0) pct = 0;
            return (int) pct;
        }

        public String title() {
            String verb = move ? "Move" : "Copy";
            if (sources.size() == 1) {
                return verb + " " + sources.get(0).getName();
            }
            return verb + " " + sources.size() + " items";
        }
    }

    private static final int BUFFER_SIZE = 128 * 1024;
    /** Cap on the pre-scan so a huge tree cannot stall the job start. */
    private static final int MAX_SCAN_NODES = 100_000;
    private static final long NOTIFY_INTERVAL_MS = 200;
    private static final long NOTIFY_INTERVAL_BYTES = 1024 * 1024;

    private static final Object LOCK = new Object();
    private static final LinkedList<Job> QUEUE = new LinkedList<>();
    private static final LinkedHashMap<Long, Job> JOBS =
            new LinkedHashMap<>();
    private static final CopyOnWriteArrayList<Listener> LISTENERS =
            new CopyOnWriteArrayList<>();
    private static final AtomicLong NEXT_ID = new AtomicLong(1);
    private static Thread worker;

    private TransferQueue() {
    }

    // ---- public API ---------------------------------------------------------

    /**
     * Queues a copy or move of {@code sources} into {@code destDir}.
     * Returns the job id, or -1 when there is nothing to transfer.
     */
    public static long enqueue(List<File> sources, File destDir,
                               boolean move, ConflictPolicy policy) {
        if (sources == null || sources.isEmpty() || destDir == null) {
            return -1;
        }
        List<File> clean = new ArrayList<>();
        for (File source : sources) {
            if (source != null) clean.add(source);
        }
        if (clean.isEmpty()) return -1;
        Job job = new Job(NEXT_ID.getAndIncrement(), clean, destDir, move,
                policy == null ? ConflictPolicy.KEEP_BOTH : policy);
        synchronized (LOCK) {
            QUEUE.addLast(job);
            JOBS.put(job.id, job);
            ensureWorkerLocked();
            LOCK.notifyAll();
        }
        return job.id;
    }

    public static long enqueueCopy(List<File> sources, File destDir,
                                   ConflictPolicy policy) {
        return enqueue(sources, destDir, false, policy);
    }

    public static long enqueueMove(List<File> sources, File destDir,
                                   ConflictPolicy policy) {
        return enqueue(sources, destDir, true, policy);
    }

    public static Job getJob(long id) {
        synchronized (LOCK) {
            return JOBS.get(id);
        }
    }

    /** Snapshot of every known job, oldest first. */
    public static List<Job> jobs() {
        synchronized (LOCK) {
            return new ArrayList<>(JOBS.values());
        }
    }

    /** Snapshot of queued / running / paused jobs, oldest first. */
    public static List<Job> activeJobs() {
        List<Job> out = new ArrayList<>();
        synchronized (LOCK) {
            for (Job job : JOBS.values()) {
                if (!job.isTerminal()) out.add(job);
            }
        }
        return out;
    }

    public static boolean isBusy() {
        synchronized (LOCK) {
            for (Job job : JOBS.values()) {
                if (!job.isTerminal()) return true;
            }
            return false;
        }
    }

    public static void addListener(Listener listener) {
        if (listener != null) LISTENERS.addIfAbsent(listener);
    }

    public static void removeListener(Listener listener) {
        LISTENERS.remove(listener);
    }

    /** Drops finished jobs from history; active jobs are kept. */
    public static void clearFinished() {
        synchronized (LOCK) {
            List<Long> done = new ArrayList<>();
            for (Job job : JOBS.values()) {
                if (job.isTerminal()) done.add(job.id);
            }
            for (Long id : done) JOBS.remove(id);
        }
    }

    // ---- pause / resume / cancel ---------------------------------------------

    public static boolean pause(long id) {
        synchronized (LOCK) {
            Job job = JOBS.get(id);
            if (job == null || job.isTerminal()) return false;
            return pauseLocked(job);
        }
    }

    public static boolean resume(long id) {
        synchronized (LOCK) {
            Job job = JOBS.get(id);
            if (job == null || job.isTerminal()) return false;
            return resumeLocked(job);
        }
    }

    public static boolean cancel(long id) {
        synchronized (LOCK) {
            Job job = JOBS.get(id);
            if (job == null || job.isTerminal()) return false;
            return cancelLocked(job);
        }
    }

    public static void pauseAll() {
        synchronized (LOCK) {
            for (Job job : JOBS.values()) {
                if (!job.isTerminal()) pauseLocked(job);
            }
        }
    }

    public static void resumeAll() {
        synchronized (LOCK) {
            for (Job job : JOBS.values()) {
                if (!job.isTerminal()) resumeLocked(job);
            }
        }
    }

    public static void cancelAll() {
        synchronized (LOCK) {
            for (Job job : JOBS.values()) {
                if (!job.isTerminal()) cancelLocked(job);
            }
        }
    }

    private static boolean pauseLocked(Job job) {
        if (job.cancelRequested || job.pauseRequested) return false;
        job.pauseRequested = true;
        if (!job.started) job.status = Status.PAUSED;
        // A started job flips to PAUSED at the worker's next checkpoint.
        return true;
    }

    private static boolean resumeLocked(Job job) {
        if (job.cancelRequested) return false;
        boolean wasPaused = job.pauseRequested
                || job.status == Status.PAUSED;
        job.pauseRequested = false;
        if (!job.started && job.status == Status.PAUSED) {
            job.status = Status.QUEUED;
        }
        ensureWorkerLocked();
        LOCK.notifyAll();
        return wasPaused;
    }

    private static boolean cancelLocked(Job job) {
        if (job.cancelRequested) return false;
        job.cancelRequested = true;
        job.pauseRequested = false;
        // The worker marks it CANCELLED and notifies, even when this
        // job is still queued behind a running one.
        ensureWorkerLocked();
        LOCK.notifyAll();
        return true;
    }

    // ---- worker ---------------------------------------------------------------

    private static void ensureWorkerLocked() {
        if (worker == null || !worker.isAlive()) {
            worker = new Thread(TransferQueue::workerLoop, "pakra-transfer");
            worker.setDaemon(true);
            worker.start();
        }
    }

    private static void workerLoop() {
        while (true) {
            Job next = null;
            List<Job> cancelledQueued = new ArrayList<>();
            synchronized (LOCK) {
                while (true) {
                    cancelledQueued.clear();
                    next = null;
                    for (Job job : QUEUE) {
                        if (!job.started && job.cancelRequested
                                && !job.isTerminal()) {
                            job.status = Status.CANCELLED;
                            job.finishedAt = System.currentTimeMillis();
                            job.currentFile = null;
                            cancelledQueued.add(job);
                        } else if (next == null && !job.started
                                && job.status == Status.QUEUED
                                && !job.cancelRequested) {
                            next = job;
                        }
                    }
                    QUEUE.removeAll(cancelledQueued);
                    if (next != null || !cancelledQueued.isEmpty()) break;
                    try {
                        LOCK.wait();
                    } catch (InterruptedException e) {
                        // Nobody interrupts the worker; keep waiting.
                    }
                }
                if (next != null) {
                    QUEUE.remove(next);
                    next.started = true;
                    next.status = Status.RUNNING;
                    next.startedAt = System.currentTimeMillis();
                }
            }
            for (Job job : cancelledQueued) notifyListeners(job);
            if (next != null) {
                notifyListeners(next);
                runJob(next);
            }
        }
    }

    private static void notifyListeners(Job job) {
        job.lastNotifyAt = System.currentTimeMillis();
        job.lastNotifyBytes = job.bytesDone;
        for (Listener listener : LISTENERS) {
            try {
                listener.onJobChanged(job);
            } catch (RuntimeException ignored) {
                // A broken UI listener must not kill the worker.
            }
        }
    }

    private static void notifyProgress(Job job, boolean force) {
        long now = System.currentTimeMillis();
        if (!force
                && now - job.lastNotifyAt < NOTIFY_INTERVAL_MS
                && job.bytesDone - job.lastNotifyBytes
                        < NOTIFY_INTERVAL_BYTES) {
            return;
        }
        notifyListeners(job);
    }

    /** Blocks while paused; throws when cancelled. Worker thread only. */
    private static void checkpoint(Job job) throws CancelledException {
        if (job.cancelRequested) throw new CancelledException();
        if (!job.pauseRequested) return;
        job.status = Status.PAUSED;
        notifyListeners(job);
        synchronized (LOCK) {
            while (job.pauseRequested && !job.cancelRequested) {
                try {
                    LOCK.wait(500);
                } catch (InterruptedException e) {
                    // Re-check the flags and keep waiting.
                }
            }
        }
        if (job.cancelRequested) throw new CancelledException();
        job.status = Status.RUNNING;
        notifyListeners(job);
    }

    private static final class CancelledException extends Exception {
    }

    // ---- job execution ----------------------------------------------------------

    private static void runJob(Job job) {
        try {
            if (!job.destDir.exists() && !job.destDir.mkdirs()) {
                throw new IOException("Cannot create destination folder "
                        + job.destDir.getAbsolutePath());
            }
            if (!job.destDir.isDirectory()) {
                throw new IOException("Destination is not a folder: "
                        + job.destDir.getAbsolutePath());
            }
            // Precompute totals with a capped scan, keeping per-source
            // sizes for the rename fast path's progress accounting.
            Scan scan = new Scan();
            List<Long> sourceSizes = new ArrayList<>();
            for (File source : job.sources) {
                checkpoint(job);
                if (!source.exists()
                        && !Files.isSymbolicLink(source.toPath())) {
                    throw new IOException("Source no longer exists: "
                            + source.getAbsolutePath());
                }
                sourceSizes.add(scanSize(job, source, scan));
            }
            job.totalBytes = scan.bytes;
            job.totalFiles = scan.files;
            job.totalCapped = scan.capped;
            notifyListeners(job);

            for (int i = 0; i < job.sources.size(); i++) {
                checkpoint(job);
                File source = job.sources.get(i);
                transferTopLevel(job, source, sourceSizes.get(i));
            }
            job.currentFile = null;
            if (!job.totalCapped && job.bytesDone > job.totalBytes) {
                job.bytesDone = job.totalBytes;
            }
            job.status = Status.DONE;
        } catch (CancelledException e) {
            job.currentFile = null;
            job.status = Status.CANCELLED;
        } catch (Exception e) {
            job.currentFile = null;
            job.error = e.getMessage() == null
                    ? e.getClass().getSimpleName() : e.getMessage();
            job.status = Status.FAILED;
        }
        job.finishedAt = System.currentTimeMillis();
        notifyListeners(job);
    }

    private static final class Scan {
        long bytes;
        int files;
        int nodes;
        boolean capped;
    }

    /**
     * Iterative size scan. Symlinks are counted as zero-byte entries and
     * never followed. Stops counting at the node cap and flags the
     * total as a lower bound instead of walking forever.
     */
    private static long scanSize(Job job, File root, Scan scan)
            throws CancelledException {
        long size = 0;
        LinkedList<File> stack = new LinkedList<>();
        stack.push(root);
        while (!stack.isEmpty()) {
            if (scan.nodes >= MAX_SCAN_NODES) {
                scan.capped = true;
                break;
            }
            File file = stack.pop();
            scan.nodes++;
            if ((scan.nodes & 0x3FF) == 0) checkpoint(job);
            if (Files.isSymbolicLink(file.toPath())) {
                scan.files++;
            } else if (file.isDirectory()) {
                File[] children = file.listFiles();
                if (children != null) {
                    for (File child : children) stack.push(child);
                }
            } else if (file.isFile()) {
                long len = file.length();
                size += len;
                scan.bytes += len;
                scan.files++;
            }
        }
        return size;
    }

    private static void transferTopLevel(Job job, File source, long size)
            throws IOException, CancelledException {
        String sourcePath = canonical(source);
        String destDirPath = canonical(job.destDir);
        File dest = new File(job.destDir, source.getName());
        String destPath = canonical(dest);

        if (destPath.equals(sourcePath)) {
            // Copying or moving an item onto itself: already there.
            job.bytesDone += size;
            job.filesDone++;
            notifyProgress(job, true);
            return;
        }
        if (source.isDirectory()
                && !Files.isSymbolicLink(source.toPath())
                && (destDirPath.equals(sourcePath)
                        || destDirPath.startsWith(sourcePath + "/"))) {
            throw new IOException("Cannot "
                    + (job.move ? "move" : "copy") + " a folder into itself: "
                    + source.getName());
        }

        boolean destExists = dest.exists()
                || Files.isSymbolicLink(dest.toPath());
        if (destExists && job.conflictPolicy == ConflictPolicy.KEEP_BOTH) {
            dest = uniqueDest(dest);
            destExists = false;
        }

        // Same-filesystem rename fast path for moves. renameTo simply
        // returns false across filesystems, then we copy + delete.
        if (job.move && !destExists) {
            job.currentFile = source.getAbsolutePath();
            notifyProgress(job, true);
            if (source.renameTo(dest)) {
                job.bytesDone += size;
                job.filesDone++;
                notifyProgress(job, true);
                return;
            }
        }

        transferNode(job, source, dest, true);
    }

    /**
     * Copies one node (file, directory or symlink) to {@code dest}.
     * For a move, each successfully copied file's source is deleted
     * right away and emptied source directories are removed, so a
     * cancel or failure never loses data that was not copied yet.
     */
    private static void transferNode(Job job, File source, File dest,
                                     boolean topLevel)
            throws IOException, CancelledException {
        checkpoint(job);
        Path sourcePath = source.toPath();

        if (Files.isSymbolicLink(sourcePath)) {
            transferSymlink(job, source, dest);
            return;
        }

        if (source.isDirectory()) {
            boolean destExists = dest.exists()
                    || Files.isSymbolicLink(dest.toPath());
            if (destExists && !dest.isDirectory()) {
                if (job.conflictPolicy == ConflictPolicy.SKIP) {
                    skipNode(job, source);
                    return;
                }
                if (job.conflictPolicy == ConflictPolicy.KEEP_BOTH
                        && !topLevel) {
                    dest = uniqueDest(dest);
                } else if (!deleteTree(dest)) {
                    throw new IOException("Cannot replace "
                            + dest.getAbsolutePath());
                }
            }
            if (!dest.exists() && !dest.mkdirs()) {
                throw new IOException("Cannot create folder "
                        + dest.getAbsolutePath());
            }
            File[] children = source.listFiles();
            if (children != null) {
                List<File> sorted = new ArrayList<>();
                Collections.addAll(sorted, children);
                sorted.sort(Comparator.comparing(
                        f -> f.getName().toLowerCase(Locale.ROOT)));
                for (File child : sorted) {
                    transferNode(job, child,
                            new File(dest, child.getName()), false);
                }
            }
            dest.setLastModified(source.lastModified());
            if (job.move) {
                // Only succeeds once every child was moved out; skipped
                // children keep the source folder alive, as they should.
                source.delete();
            }
            return;
        }

        // Regular file.
        boolean destExists = dest.exists()
                || Files.isSymbolicLink(dest.toPath());
        if (destExists) {
            if (job.conflictPolicy == ConflictPolicy.SKIP) {
                skipNode(job, source);
                return;
            }
            if (job.conflictPolicy == ConflictPolicy.KEEP_BOTH) {
                dest = uniqueDest(dest);
            } else if (dest.isDirectory()
                    && !Files.isSymbolicLink(dest.toPath())) {
                if (!deleteTree(dest)) {
                    throw new IOException("Cannot replace folder "
                            + dest.getAbsolutePath());
                }
            }
        }
        copyFile(job, source, dest);
        job.filesDone++;
        if (job.move && !source.delete()) {
            throw new IOException("Copied, but cannot delete source "
                    + source.getAbsolutePath());
        }
    }

    private static void transferSymlink(Job job, File source, File dest)
            throws IOException, CancelledException {
        boolean destExists = dest.exists()
                || Files.isSymbolicLink(dest.toPath());
        if (destExists) {
            if (job.conflictPolicy == ConflictPolicy.SKIP) {
                job.filesDone++;
                notifyProgress(job, false);
                return;
            }
            if (job.conflictPolicy == ConflictPolicy.KEEP_BOTH) {
                dest = uniqueDest(dest);
            } else if (!deleteTree(dest)) {
                throw new IOException("Cannot replace "
                        + dest.getAbsolutePath());
            }
        }
        job.currentFile = source.getAbsolutePath();
        Path target = Files.readSymbolicLink(source.toPath());
        File parent = dest.getParentFile();
        if (parent != null) parent.mkdirs();
        Files.createSymbolicLink(dest.toPath(), target);
        job.filesDone++;
        notifyProgress(job, false);
        if (job.move && !source.delete()) {
            throw new IOException("Copied link, but cannot delete source "
                    + source.getAbsolutePath());
        }
    }

    /** Counts a skipped file's bytes as done so progress can finish. */
    private static void skipNode(Job job, File source)
            throws CancelledException {
        Scan scan = new Scan();
        long size = scanSize(job, source, scan);
        job.bytesDone += size;
        job.filesDone += Math.max(1, scan.files);
        notifyProgress(job, false);
    }

    private static void copyFile(Job job, File source, File dest)
            throws IOException, CancelledException {
        job.currentFile = source.getAbsolutePath();
        notifyProgress(job, true);
        File parent = dest.getParentFile();
        if (parent != null && !parent.exists()) parent.mkdirs();
        byte[] buffer = new byte[BUFFER_SIZE];
        boolean finished = false;
        try (InputStream in = new BufferedInputStream(
                     new FileInputStream(source), BUFFER_SIZE);
             OutputStream out = new BufferedOutputStream(
                     new FileOutputStream(dest), BUFFER_SIZE)) {
            int n;
            while ((n = in.read(buffer)) != -1) {
                checkpoint(job);
                out.write(buffer, 0, n);
                job.bytesDone += n;
                notifyProgress(job, false);
            }
            out.flush();
            finished = true;
        } finally {
            if (!finished) {
                // Never leave a half-written file looking complete.
                dest.delete();
            }
        }
        dest.setLastModified(source.lastModified());
        notifyProgress(job, false);
    }

    /** "name.ext" -> "name (1).ext", "name (2).ext", ... until free. */
    static File uniqueDest(File dest) {
        File parent = dest.getParentFile();
        String name = dest.getName();
        String stem = name;
        String ext = "";
        int dot = name.lastIndexOf('.');
        if (dot > 0) {
            stem = name.substring(0, dot);
            ext = name.substring(dot);
        }
        for (int i = 1; i < 100_000; i++) {
            File candidate = new File(parent, stem + " (" + i + ")" + ext);
            if (!candidate.exists()
                    && !Files.isSymbolicLink(candidate.toPath())) {
                return candidate;
            }
        }
        return new File(parent, stem + " (" + System.currentTimeMillis()
                + ")" + ext);
    }

    /** Recursive delete that never follows symlinks into their target. */
    static boolean deleteTree(File file) {
        boolean ok = true;
        if (file.isDirectory()
                && !Files.isSymbolicLink(file.toPath())) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) ok &= deleteTree(child);
            }
        }
        return file.delete() && ok;
    }

    private static String canonical(File file) {
        try {
            return file.getCanonicalPath();
        } catch (IOException e) {
            return file.getAbsolutePath();
        }
    }
}
