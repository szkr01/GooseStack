package goosestack;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.util.concurrent.*;

import ghidra.framework.Application;
import ghidra.framework.Platform;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A framed subprocess keeps native failures isolated and program snapshots off disk. */
final class NativeBatch {
    private static final int IDLE_SECONDS = 5;
    private static final Object POOL = new Object();
    private static Idle idle;

    private record Idle(Session session, long expires) {}
    private record Engine(File file, long size, FileTime modified, Object fileKey) {}

    private static Engine engine() throws IOException {
        File file = executable();
        var attrs = Files.readAttributes(file.toPath(), BasicFileAttributes.class);
        return new Engine(file, attrs.size(), attrs.lastModifiedTime(), attrs.fileKey());
    }

    private static File executable() throws IOException {
        String name = "goosestack" + Platform.CURRENT_PLATFORM.getExecutableExtension();
        File file = Application.getOSFile("GooseStack", name);
        if (!file.isFile() || !file.canExecute() || file.length() == 0) {
            throw new IOException("Missing or non-executable GooseStack engine: " + file);
        }
        return file;
    }

    static boolean available() {
        try {
            executable();
            return true;
        }
        catch (IOException | SecurityException e) {
            return false;
        }
    }

    static byte[] run(Packet input, TaskMonitor monitor) throws IOException, CancelledException {
        try (var session = new Session()) {
            return session.run(input, monitor);
        }
    }

    static Lease lease() {
        Idle candidate;
        synchronized (POOL) {
            candidate = idle;
            idle = null;
        }
        if (candidate != null) {
            Session session = candidate.session();
            if (System.nanoTime() - candidate.expires() < 0 && session.matchesInstalledEngine()) {
                return new Lease(session);
            }
            session.close();
        }
        return new Lease(new Session());
    }

    private static void recycle(Session session) {
        Idle next = new Idle(session, System.nanoTime() + TimeUnit.SECONDS.toNanos(IDLE_SECONDS));
        Idle previous;
        synchronized (POOL) {
            previous = idle;
            idle = next;
        }
        if (previous != null) {
            previous.session().close();
        }
        CompletableFuture.delayedExecutor(IDLE_SECONDS, TimeUnit.SECONDS, Runnable::run).execute(() -> {
            synchronized (POOL) {
                if (idle != next) {
                    return; // A borrower or a newer lease already owns it.
                }
                idle = null;
            }
            session.close();
        });
    }

    static final class Lease implements AutoCloseable {
        private Session session;
        private boolean keep;

        Lease(Session session) {
            this.session = session;
        }

        Session session() {
            return session;
        }

        void keep() {
            keep = true;
        }

        @Override
        public void close() {
            Session released = session;
            if (released == null) {
                return;
            }
            session = null;
            if (keep && released.running()) {
                recycle(released);
            }
            else {
                released.close();
            }
        }
    }

    static final class Session implements AutoCloseable {
        private Process child;
        private Engine started;
        private boolean closed;

        private boolean running() {
            return !closed && child != null && child.isAlive();
        }

        private boolean matchesInstalledEngine() {
            try {
                return running() && started.equals(engine());
            }
            catch (IOException | SecurityException e) {
                return false;
            }
        }

        long processId() {
            return child == null ? -1 : child.pid();
        }

        byte[] run(Packet input, TaskMonitor monitor) throws IOException, CancelledException {
            monitor.checkCancelled();
            if (closed) {
                throw new IOException("GooseStack session is closed");
            }
            if (child == null) {
                started = engine();
                child = new ProcessBuilder(started.file().getAbsolutePath())
                    .redirectError(ProcessBuilder.Redirect.INHERIT).start();
            }
            Process process = child;
            FutureTask<byte[]> exchange = new FutureTask<>(() -> {
                OutputStream stdin = process.getOutputStream();
                int len = input.size() * 4;
                stdin.write(new byte[] { (byte) len, (byte)(len >>> 8), (byte)(len >>> 16),
                    (byte)(len >>> 24) });
                stdin.write(input.bytes(), 0, len);
                stdin.flush();
                InputStream stdout = process.getInputStream();
                byte[] header = stdout.readNBytes(4);
                if (header.length != 4) {
                    throw new EOFException("Missing GooseStack frame");
                }
                int size = (header[0] & 255) | ((header[1] & 255) << 8) |
                    ((header[2] & 255) << 16) | ((header[3] & 255) << 24);
                if (size < 8 || size > Packet.MAX_BYTES || (size & 3) != 0) {
                    throw new IOException("Invalid GooseStack reply size: " + size);
                }
                byte[] reply = stdout.readNBytes(size);
                if (reply.length != size) {
                    throw new EOFException("Truncated GooseStack reply");
                }
                return reply;
            });
            Thread.startVirtualThread(exchange);
            long start = System.nanoTime();
            boolean done = false;
            try {
                while (true) {
                    monitor.checkCancelled();
                    try {
                        byte[] reply = exchange.get(100, TimeUnit.MILLISECONDS);
                        done = true;
                        return reply;
                    }
                    catch (TimeoutException e) {
                        if (System.nanoTime() - start > TimeUnit.MINUTES.toNanos(2)) {
                            throw new IOException("GooseStack batch timed out");
                        }
                    }
                }
            }
            catch (ExecutionException e) {
                throw new IOException("GooseStack I/O failed", e.getCause());
            }
            catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new CancelledException();
            }
            finally {
                if (!done) {
                    close();
                    exchange.cancel(true);
                }
            }
        }

        @Override
        public void close() {
            closed = true;
            if (child != null) {
                if (child.isAlive()) {
                    child.destroyForcibly();
                }
                child = null;
            }
        }
    }
}
