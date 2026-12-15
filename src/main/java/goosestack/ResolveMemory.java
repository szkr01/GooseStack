package goosestack;

import java.io.IOException;
import java.util.*;

import ghidra.program.model.listing.VariableFilter;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Refine only the calculated RAM reads and compiler payloads encountered by the native trace. */
final class ResolveMemory {
    private static final int MAX_PASSES = 16;
    private static final int MAX_REQUESTS_PER_JOB = 4096;

    static WriteBack.Result[] run(NativeBatch.Session session, Snapshot snapshot, Packet first,
            List<Snapshot.Job> jobs, int workers, TaskMonitor monitor)
            throws IOException, CancelledException {
        var results = WriteBack.decode(session.run(first, monitor), jobs);
        Map<Integer, Set<WriteBack.Probe>> supplied = new HashMap<>();
        Map<Integer, Set<WriteBack.DynamicProbe>> resolved = new HashMap<>();
        for (int pass = 0; pass < MAX_PASSES; pass++) {
            List<Integer> ordered = new ArrayList<>();
            for (int i = 0; i < results.length; i++) {
                if (!results[i].probes().isEmpty() || !results[i].dynamic().isEmpty()) {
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
                Set<WriteBack.DynamicProbe> dynamic = resolved.computeIfAbsent(id, k -> new LinkedHashSet<>());
                int old = probes.size() + dynamic.size();
                probes.addAll(results[id].probes());
                dynamic.addAll(results[id].dynamic());
                int total = probes.size() + dynamic.size();
                if (total == old || total > MAX_REQUESTS_PER_JOB) {
                    continue;
                }
                if (!indices.isEmpty() && retry.size() >= Packet.BATCH_WORDS) {
                    update(session, retry, revised, indices, results, monitor);
                    retry = packet(workers);
                    revised.clear();
                    indices.clear();
                }
                var function = jobs.get(id).function();
                var stack = function.getVariables(VariableFilter.STACK_VARIABLE_FILTER);
                while (true) {
                    int pos = retry.size();
                    try {
                        retry.put(0);
                        revised.add(snapshot.write(retry, function, stack, monitor, probes, dynamic));
                        retry.set(pos, retry.size() - pos - 1);
                        indices.add(id);
                        advanced = true;
                        break;
                    }
                    catch (Snapshot.Unsupported e) {
                        retry.truncate(pos);
                        if (!Packet.LIMIT.equals(e.getMessage()) || indices.isEmpty()) {
                            break;
                        }
                        update(session, retry, revised, indices, results, monitor);
                        retry = packet(workers);
                        revised.clear();
                        indices.clear();
                        // Retry the oversized job alone before falling back.
                    }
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
