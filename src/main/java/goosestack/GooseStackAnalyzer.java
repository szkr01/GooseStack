package goosestack;

import java.io.IOException;
import java.util.*;

import ghidra.app.cmd.function.NewFunctionStackAnalysisCmd;
import ghidra.app.plugin.core.function.StackVariableAnalyzer;
import ghidra.app.services.*;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.Options;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public final class GooseStackAnalyzer extends AbstractAnalyzer {
    private static final String LOCALS = "Create Local Variables";
    private static final String PARAMS = "Create Param Variables";
    private static final String THREADS = "Max Threads";
    private boolean locals = true;
    private boolean params;
    private int workers = 2;

    public GooseStackAnalyzer() {
        super("GooseStack", "Analyze stack references with Goose. Disable Stack when enabling this analyzer.",
            AnalyzerType.FUNCTION_ANALYZER);
        setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after().after().after());
        setDefaultEnablement(false);
        setSupportsOneTimeAnalysis();
    }

    @Override
    public boolean canAnalyze(Program program) {
        return program.getCompilerSpec().getStackPointer() != null && NativeBatch.available();
    }

    @Override
    public void registerOptions(Options options, Program program) {
        options.registerOption(LOCALS, true, null, "Create stack locals");
        options.registerOption(PARAMS, false, null, "Create stack parameters");
        options.registerOption(THREADS, 2, null, "Maximum parallel Goose workers per batch");
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        locals = options.getBoolean(LOCALS, true);
        params = options.getBoolean(PARAMS, false);
        workers = Math.clamp(options.getInt(THREADS, 2), 1, 64);
    }

    public record Statistics(int nativeFunctions, int skipped, int batches, Map<String, Integer> fallback) {}
    private volatile Statistics last = new Statistics(0, 0, 0, Map.of());

    public Statistics statistics() {
        return last;
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        last = new Statistics(0, 0, 0, Map.of());
        monitor.checkCancelled();
        // Inline callees are analyzed in the caller's context. The stock analyzer
        // can write to other functions during that pass, so its scheduling order
        // matters and function-local snapshots cannot safely be mixed with it.
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            monitor.checkCancelled();
            if (f.isInline()) {
                var stock = new StackVariableAnalyzer();
                stock.optionsChanged(program.getOptions(Program.ANALYSIS_PROPERTIES)
                    .getOptions(getName()), program);
                int count = 0;
                var selected = program.getFunctionManager().getFunctionsOverlapping(set);
                while (selected.hasNext()) {
                    monitor.checkCancelled();
                    selected.next();
                    count++;
                }
                boolean ok = stock.added(program, set, monitor, log);
                monitor.checkCancelled();
                last = new Statistics(0, 0, 0, Map.of("inline dependency", count));
                Msg.info(this, "Standard stack analysis used for " + last.fallback());
                return ok;
            }
        }
        var snapshot = new Snapshot(program, locals, params);
        var functions = program.getFunctionManager().getFunctionsOverlapping(set);
        monitor.initialize(program.getFunctionManager().getFunctionCount());
        Map<String, Integer> fallback = new TreeMap<>();
        int completed = 0, skipped = 0, batches = 0;
        while (functions.hasNext()) {
            monitor.checkCancelled();
            monitor.setMessage("GooseStack: collecting P-code");
            List<Snapshot.Job> jobs = new ArrayList<>();
            List<Function> compatibility = new ArrayList<>();
            Packet packet = new Packet();
            packet.put(Packet.MAGIC);
            packet.put(workers);
            packet.put(0);
            while (jobs.size() + compatibility.size() < 1024 &&
                    packet.size() < Packet.MAX_BYTES / 8 && functions.hasNext()) {
                monitor.checkCancelled();
                Function f = functions.next();
                Variable[] stack = f.getVariables(VariableFilter.STACK_VARIABLE_FILTER);
                if (f.isThunk() || hasReferences(program, stack)) {
                    skipped++;
                    continue;
                }
                int pos = packet.size();
                try {
                    packet.put(0);
                    jobs.add(snapshot.write(packet, f, stack, monitor));
                    packet.set(pos, packet.size() - pos - 1);
                }
                catch (Snapshot.Unsupported e) {
                    packet.truncate(pos);
                    compatibility.add(f);
                    fallback.merge(e.getMessage(), 1, Integer::sum);
                }
            }
            if (!jobs.isEmpty()) {
                packet.set(2, jobs.size());
                monitor.setMessage("GooseStack: analyzing " + jobs.size() + " functions");
                WriteBack.Result[] results;
                try {
                    results = WriteBack.decode(NativeBatch.run(packet, monitor), jobs);
                }
                catch (IOException e) {
                    log.appendMsg(getName(), e.toString());
                    // AutoAnalysisManager ignores a false return value from an analyzer.
                    // Raise the error so a broken package cannot look like a successful run.
                    throw new IllegalStateException("Native batch failed. Check the GooseStack installation.", e);
                }
                batches++;
                monitor.checkCancelled();
                monitor.setMessage("GooseStack: applying stack references");
                for (int i = 0; i < results.length; i++) {
                    monitor.checkCancelled();
                    Function f = jobs.get(i).function();
                    if (results[i].unsupported()) {
                        fallback.merge(results[i].reason(), 1, Integer::sum);
                        compatibility.add(f);
                    }
                    else {
                        WriteBack.apply(f, results[i], monitor);
                        completed++;
                    }
                }
            }
            for (Function f : compatibility) {
                monitor.checkCancelled();
                Address entry = f.getEntryPoint();
                var cmd = new NewFunctionStackAnalysisCmd(new AddressSet(entry), params, locals, false);
                if (!cmd.applyTo(program, monitor)) {
                    monitor.checkCancelled();
                    log.appendMsg(getName(), cmd.getStatusMsg());
                    return false;
                }
            }
            monitor.setProgress(completed + skipped + fallback.values().stream().mapToInt(i -> i).sum());
        }
        monitor.checkCancelled();
        last = new Statistics(completed, skipped, batches, Map.copyOf(fallback));
        if (!fallback.isEmpty()) {
            Msg.info(this, "Standard stack analysis used for " + fallback);
        }
        return true;
    }

    private static boolean hasReferences(Program program, Variable[] stack) {
        for (Variable v : stack) {
            if (program.getReferenceManager().getReferencesTo(v).length != 0) {
                return true;
            }
        }
        return false;
    }
}
