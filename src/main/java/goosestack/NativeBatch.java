package goosestack;

import java.io.*;
import java.util.concurrent.*;

import ghidra.framework.Application;
import ghidra.framework.Platform;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** A process per bounded batch isolates native failures and keeps the program off disk. */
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
        File executable = executable();
        monitor.checkCancelled();
        Process child = new ProcessBuilder(executable.getAbsolutePath())
            .redirectError(ProcessBuilder.Redirect.INHERIT).start();
        FutureTask<byte[]> exchange = new FutureTask<>(() -> {
            try (OutputStream stdin = child.getOutputStream()) {
                stdin.write(input.bytes(), 0, input.size() * 4);
            }
            try (InputStream stdout = child.getInputStream()) {
                byte[] reply = stdout.readNBytes(Packet.MAX_BYTES + 1);
                if (reply.length > Packet.MAX_BYTES) {
                    throw new IOException("GooseStack reply too large");
                }
                if (child.waitFor() != 0) {
                    throw new IOException("GooseStack exited with code " + child.exitValue());
                }
                return reply;
            }
        });
        Thread.startVirtualThread(exchange);
        long start = System.nanoTime();
        try {
            while (true) {
                monitor.checkCancelled();
                try {
                    return exchange.get(100, TimeUnit.MILLISECONDS);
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
            if (child.isAlive()) {
                child.destroyForcibly();
            }
            exchange.cancel(true);
        }
    }
}
