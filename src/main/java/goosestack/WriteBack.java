package goosestack;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.PrototypeModel;
import ghidra.program.model.listing.*;
import ghidra.program.model.listing.Function.FunctionUpdateType;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.symbol.*;
import ghidra.program.util.VariableStorageConflicts;
import ghidra.util.Msg;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;

/** Validate a complete reply before allowing the first edit. Ghidra owns types and storage. */
final class WriteBack {
    private static final int MAX_PROBES_PER_REPLY = 512;
    record Ref(Instruction instruction, int operand, int offset) {}
    record Slot(int offset, DataType type, boolean parameter) {}
    record Probe(int space, long address, int width) {}
    record DynamicProbe(Address address, int ordinal, int kind, int model, List<Long> values) {}
    record Result(List<Ref> refs, List<Slot> slots, int[] depths, int status,
            List<Probe> probes, List<DynamicProbe> dynamic) {
        boolean unsupported() {
            return status != 0;
        }

        String reason() {
            return switch (status) {
                case 2 -> "unmapped RAM input";
                case 3 -> "inline nesting limit";
                case 4 -> "unresolved runtime injection";
                default -> "native limit";
            };
        }
    }

    static Result[] decode(byte[] bytes, List<Snapshot.Job> jobs) throws IOException {
        ByteBuffer data = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        Result[] decoded = new Result[jobs.size()];
        if (data.remaining() < 8 || data.getInt() != Packet.MAGIC || data.getInt() != jobs.size()) {
            throw new IOException("Invalid GooseStack reply header");
        }
        for (int count = 0; count < jobs.size(); count++) {
            if (data.remaining() < 20) {
                throw new IOException("Truncated function result");
            }
            int id = data.getInt(), status = data.getInt();
            int n = data.getInt(), m = data.getInt(), d = data.getInt();
            if (id < 0 || id >= jobs.size() || decoded[id] != null ||
                n < 0 || m < 0 || d < 0 || (status == 0 && d != ((jobs.get(id).flags() & 16) == 0
                    ? 0 : jobs.get(id).instructions().size())) ||
                n * (status == 2 ? 16L : status == 4 ? 28L : 12L) + m * 16L + d * 4L > data.remaining() ||
                (status != 0 && ((status < 1 || status > 4) || m != 0 || d != 0 ||
                    (status == 2 || status == 4 ? n < 1 || n > MAX_PROBES_PER_REPLY : n != 0)))) {
                throw new IOException("Invalid function result");
            }
            if (status == 2) {
                var probes = new LinkedHashSet<Probe>();
                var factory = jobs.get(id).function().getProgram().getAddressFactory();
                for (int i = 0; i < n; i++) {
                    int space = data.getInt();
                    var requestedSpace = factory.getAddressSpace(space);
                    long address = data.getLong();
                    int width = data.getInt();
                    if (requestedSpace == null || !requestedSpace.isMemorySpace() ||
                        address == 0 || address == -1L || address == 0xffffffffL ||
                        (width != 1 && width != 2 && width != 4 && width != 8) ||
                        !probes.add(new Probe(space, address, width))) {
                        throw new IOException("Invalid RAM input request");
                    }
                }
                decoded[id] = new Result(List.of(), List.of(), new int[0], status, List.copyOf(probes), List.of());
                continue;
            }
            if (status == 4) {
                var code = jobs.get(id).instructions();
                var probes = new LinkedHashSet<DynamicProbe>();
                for (int i = 0; i < n; i++) {
                    if (data.remaining() < 20) {
                        throw new IOException("Truncated runtime injection request");
                    }
                    int pc = data.getInt(), ordinal = data.getInt(), kind = data.getInt();
                    int model = data.getInt(), countValues = data.getInt();
                    if (pc < 0 || pc >= code.size() || ordinal < 0 || kind < 0 || kind > 2 ||
                        (kind == 2 ? model != 0 : model < 1 || model > 4096 || countValues != 1) ||
                        countValues < 1 || countValues > 8 || data.remaining() < countValues * 8) {
                        throw new IOException("Invalid runtime injection request");
                    }
                    Instruction instruction = code.get(pc);
                    PcodeOp[] pcode = instruction.getPcode(true);
                    if (ordinal >= pcode.length || pcode[ordinal].getOpcode() !=
                            (kind == 2 ? PcodeOp.CALLOTHER : PcodeOp.CALLIND) ||
                        (kind == 2 && countValues != pcode[ordinal].getNumInputs() - 1)) {
                        throw new IOException("Invalid runtime injection site");
                    }
                    var values = new ArrayList<Long>(countValues);
                    boolean changed = false;
                    for (int arg = 0; arg < countValues; arg++) {
                        long value = data.getLong();
                        if (kind == 2) {
                            var node = pcode[ordinal].getInput(arg + 1);
                            changed |= !node.isConstant();
                            if (node.isConstant() && node.getOffset() != value) {
                                throw new IOException("Changed literal compiler input");
                            }
                        }
                        values.add(value);
                    }
                    if ((kind == 2 && !changed) ||
                        !probes.add(new DynamicProbe(instruction.getMinAddress(), ordinal, kind, model,
                            List.copyOf(values)))) {
                        throw new IOException("Unexpected runtime injection request");
                    }
                }
                decoded[id] = new Result(List.of(), List.of(), new int[0], status, List.of(), List.copyOf(probes));
                continue;
            }
            Snapshot.Job job = jobs.get(id);
            List<Instruction> code = job.instructions();
            List<Ref> refs = new ArrayList<>(n);
            Set<Long> seen = new HashSet<>();
            for (int i = 0; i < n; i++) {
                int pc = data.getInt(), operand = data.getInt(), offset = data.getInt();
                if (pc < 0 || pc >= code.size() || operand < 0 ||
                    operand >= code.get(pc).getNumOperands() || !Snapshot.inRange(offset) ||
                    !seen.add(((long) pc << 32) | operand)) {
                    throw new IOException("Invalid stack reference");
                }
                refs.add(new Ref(code.get(pc), operand, offset));
            }
            List<Slot> slots = new ArrayList<>(m);
            long previous = (long) Integer.MIN_VALUE - 1;
            for (int i = 0; i < m; i++) {
                int offset = data.getInt(), size = data.getInt(), kind = data.getInt(), original = data.getInt();
                if (offset <= previous ||
                    (!Snapshot.inRange(offset) && !job.inheritedOffsets().contains(offset)) ||
                    size < 0 || size > 262144 ||
                        (offset < 0 && offset + size > 0) || kind < 0 || kind > 1 ||
                        original < -1 || original >= job.existing().size()) {
                    throw new IOException("Invalid stack variable");
                }
                DataType type;
                if (original >= 0) {
                    Variable prior = job.existing().get(original);
                    if (prior.getStackOffset() != offset || prior.getLength() != size ||
                            (prior instanceof Parameter) != (kind == 1)) {
                        throw new IOException("Invalid preserved slot");
                    }
                    type = prior.getDataType();
                }
                else {
                    if ((job.flags() & (1 << kind)) == 0) {
                        throw new IOException("Unexpected slot for disabled option");
                    }
                    type = Undefined.getUndefinedDataType(size);
                }
                slots.add(new Slot(offset, type, kind == 1));
                previous = offset;
            }
            int[] depths = new int[d];
            for (int i = 0; i < d; i++) {
                depths[i] = data.getInt();
            }
            decoded[id] = new Result(refs, slots, depths, status, List.of(), List.of());
        }
        if (data.hasRemaining()) {
            throw new IOException("Trailing GooseStack data");
        }
        return decoded;
    }

    static boolean protectedVariable(Variable v) {
        return !v.isStackVariable() || v.isCompoundVariable() ||
            !Undefined.isUndefined(v.getDataType()) ||
            v.getSource().isHigherOrEqualPriorityThan(SourceType.IMPORTED);
    }

    static void apply(Function f, Result result, TaskMonitor monitor) throws CancelledException {
        // Once a reference resolves to a variable, subsequent Stack runs intentionally
        // skip this function. Complete each write-back before honoring the next cancel.
        monitor.checkCancelled();
        Program program = f.getProgram();
        SourceType signature = f.getSignatureSource();
        ReferenceManager manager = program.getReferenceManager();
        for (Ref ref : result.refs()) {
            Instruction ins = ref.instruction();
            if (ins.getPrimaryReference(ref.operand()) == null) {
                manager.addStackReference(ins.getMinAddress(), ref.operand(), ref.offset(),
                    RefTypeFactory.getDefaultStackRefType(ins, ref.operand()), SourceType.ANALYSIS);
            }
        }
        if (result.slots().isEmpty()) {
            return;
        }
        List<Variable> proposed = new ArrayList<>();
        for (Slot slot : result.slots()) {
            DataType type = slot.type();
            try {
                proposed.add(slot.parameter()
                    ? new ParameterImpl(null, type, slot.offset(), program)
                    : new LocalVariableImpl(null, type, slot.offset(), program));
            }
            catch (InvalidInputException e) {
                Msg.debug(WriteBack.class, e.getMessage());
            }
        }
        List<Variable> locked = new ArrayList<>();
        List<Variable> replaceable = new ArrayList<>();
        for (Variable v : f.getAllVariables()) {
            if (protectedVariable(v)) {
                locked.add(v);
            }
            else if (v instanceof LocalVariable) {
                replaceable.add(v);
            }
        }
        var conflicts = new VariableStorageConflicts(proposed, locked, false, TaskMonitor.DUMMY);
        try {
            boolean emptyFrame = replaceable.isEmpty() && locked.stream().noneMatch(Variable::hasStackStorage)
                && proposed.stream().noneMatch(v -> v instanceof Parameter);
            long appendedEnd = Long.MIN_VALUE;
            if (signature != SourceType.USER_DEFINED && signature != SourceType.IMPORTED) {
                parameters(f, proposed, conflicts);
            }
            for (Variable v : proposed) {
                if (v instanceof Parameter || conflicts.isConflicted(v, null)) {
                    continue;
                }
                for (Variable old : replaceable) {
                    if (old.getVariableStorage().intersects(v.getVariableStorage())) {
                        f.removeVariable(old);
                    }
                }
                try {
                    // Locals are received in offset order. In an initially empty
                    // stack frame a disjoint append cannot conflict with earlier
                    // entries, so avoid scanning all variables twice.
                    if (!emptyFrame || v.getStackOffset() < appendedEnd) {
                        VariableUtilities.checkVariableConflict(f, null, v.getVariableStorage(), false);
                    }
                    f.addLocalVariable(v, SourceType.DEFAULT);
                    appendedEnd = Math.max(appendedEnd, (long) v.getStackOffset() + v.getLength());
                }
                catch (InvalidInputException | DuplicateNameException e) {
                    Msg.debug(WriteBack.class, e.getMessage());
                }
            }
        }
        finally {
            if (f.getSignatureSource() != signature) {
                f.setSignatureSource(signature);
            }
        }
    }

    private static void parameters(Function f, List<Variable> proposed,
            VariableStorageConflicts conflicts) {
        List<Variable> stack = new ArrayList<>();
        for (Variable v : proposed) {
            if (v instanceof Parameter && !conflicts.isConflicted(v, null)) {
                stack.add(v);
            }
        }
        if (stack.isEmpty()) {
            return;
        }
        PrototypeModel model = f.getCallingConvention();
        if (model == null) {
            model = f.getProgram().getCompilerSpec().getDefaultCallingConvention();
        }
        if (model == null || model.getStackParameterOffset() == null) {
            return;
        }
        if (!f.getStackFrame().growsNegative()) {
            Collections.reverse(stack);
        }
        List<Variable> merged = new ArrayList<>();
        Deque<Parameter> old = new ArrayDeque<>(Arrays.asList(f.getParameters()));
        for (Variable v : stack) {
            int off = v.getStackOffset();
            while (!old.isEmpty()) {
                Parameter p = old.peek();
                if (p.isStackVariable()) {
                    int at = p.getStackOffset();
                    if (off == at) {
                        old.remove();
                        break;
                    }
                    if (off >= 0 && off <= at || off <= 0 && off >= at) {
                        break;
                    }
                }
                merged.add(old.remove());
            }
            merged.add(v);
        }
        merged.addAll(old);
        try {
            f.replaceParameters(merged, f.hasCustomVariableStorage()
                ? FunctionUpdateType.CUSTOM_STORAGE : FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                true, f.getSignatureSource());
            if (!VariableUtilities.storageMatches(merged, f.getParameters())) {
                f.replaceParameters(merged, FunctionUpdateType.CUSTOM_STORAGE, true, f.getSignatureSource());
            }
        }
        catch (InvalidInputException | DuplicateNameException e) {
            Msg.debug(WriteBack.class, e.getMessage());
        }
    }
}
