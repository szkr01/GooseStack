package goosestack;

import java.io.IOException;
import java.util.*;

import ghidra.program.model.listing.VariableFilter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Fill calculated RAM reads from Ghidra, without copying its address space to the engine. */
final class ResolveMemory {
    private static final int MAX_PASSES = 16;
    private static final int MAX_REQUESTS_PER_JOB = 4096;

    static WriteBack.Result[] run(NativeBatch.Session session, Snapshot snapshot, Packet first,
            List<Snapshot.Job> jobs, int workers, TaskMonitor monitor)
            throws IOException, CancelledException {
        var results = WriteBack.decode(session.run(first, monitor), jobs);
        Map<Integer, Set<WriteBack.Probe>> supplied = new HashMap<>();
        for (int pass = 0; pass < MAX_PASSES; pass++) {
            List<Integer> ordered = new ArrayList<>();
            for (int i = 0; i < results.length; i++) {
                if (results[i].status() == 2 && !results[i].probes().isEmpty()) {
                    ordered.add(i);
                }
            }
            if (ordered.isEmpty()) {
                return results;
            }
            monitor.checkCancelled();
            Packet retry = packet(workers);
            List<Integer> indices = new ArrayList<>();
            List<Snapshot.Job> revised = new ArrayList<>();
            boolean advanced = false;
            for (int id : ordered) {
                Set<WriteBack.Probe> probes = supplied.computeIfAbsent(id, k -> new LinkedHashSet<>());
                int old = probes.size();
                probes.addAll(results[id].probes());
                if (probes.size() == old || probes.size() > MAX_REQUESTS_PER_JOB) {
                    continue;
                }
                if (!indices.isEmpty() && retry.size() >= Packet.MAX_BYTES / 8) {
                    update(session, retry, revised, indices, results, monitor);
                    retry = packet(workers);
                    revised.clear();
                    indices.clear();
                }
                int pos = retry.size();
                try {
                    retry.put(0);
                    var function = jobs.get(id).function();
                    var stack = function.getVariables(VariableFilter.STACK_VARIABLE_FILTER);
                    revised.add(snapshot.write(retry, function, stack, monitor, probes));
                    retry.set(pos, retry.size() - pos - 1);
                    indices.add(id);
                    advanced = true;
                }
                catch (Snapshot.Unsupported e) {
                    retry.truncate(pos);
                }
            }
            if (!indices.isEmpty()) {
                update(session, retry, revised, indices, results, monitor);
            }
            if (!advanced) {
                break;
            }
        }
        return results;
    }

    private static Packet packet(int workers) {
        Packet input = new Packet();
        input.put(Packet.MAGIC);
        input.put(workers);
        input.put(0);
        return input;
    }

    private static void update(NativeBatch.Session session, Packet input, List<Snapshot.Job> jobs,
            List<Integer> indices, WriteBack.Result[] results, TaskMonitor monitor)
            throws IOException, CancelledException {
        input.set(2, jobs.size());
        var reply = WriteBack.decode(session.run(input, monitor), jobs);
        for (int i = 0; i < reply.length; i++) {
            results[indices.get(i)] = reply[i];
        }
    }
}
