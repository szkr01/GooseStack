package goosestack;

import java.io.*;
import java.util.concurrent.*;

import ghidra.framework.Application;
import ghidra.framework.Platform;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A framed subprocess keeps native failures isolated and program snapshots off disk. */
final class NativeBatch {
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

    static final class Session implements AutoCloseable {
        private Process child;
        private boolean closed;

        byte[] run(Packet input, TaskMonitor monitor) throws IOException, CancelledException {
            monitor.checkCancelled();
            if (closed) {
                throw new IOException("GooseStack session is closed");
            }
            if (child == null) {
                child = new ProcessBuilder(executable().getAbsolutePath())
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
