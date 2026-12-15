package goosestack;

import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;

/** Materialize compiler-provided P-code, keeping relative jumps local to each emitted snippet. */
final class Injection {
    record InstructionCode(PcodeOp[] ops, Set<PcodeOp> inserted, Map<PcodeOp, Resume> resumes,
        Map<PcodeOp, Integer> returnEnds, Map<PcodeOp, Guard> guards,
        Map<PcodeOp, List<ComputedFixup>> computed, Set<PcodeOp> commits) {}
    record ComputedFixup(Address target, int start) {}
    record Guard(List<Varnode> arguments, int end, Varnode symbolicFallback) {}
    record Resume(int fallthrough, int taken) {}
    private record Branch(int output, int target, PcodeOp op) {}

    static final int SCRATCH_BASE = 0x3f0000;
    private final AddressSpace scratch = new GenericAddressSpace("GooseUserOp", 32,
        AddressSpace.TYPE_UNIQUE, Short.MAX_VALUE);
    private final Program program;
    private final PcodeInjectLibrary library;
    private final PrototypeModel defaultModel;
    private final boolean modeMarkerIsNoop;
    private final InjectPayload defaultReturn;
    private final boolean sharedIndirectReturn;
    private final boolean hasReturnPayload;
    private final Map<PrototypeModel, Optional<InjectPayload>> returns = new IdentityHashMap<>();
    private final Map<Integer, Optional<InjectPayload>> userops = new HashMap<>();
    private final List<Function> fixups = new ArrayList<>();

    Injection(Program program, PrototypeModel defaultModel, boolean modeMarkerIsNoop) {
        this.program = program;
        this.defaultModel = defaultModel;
        this.modeMarkerIsNoop = modeMarkerIsNoop;
        library = program.getCompilerSpec().getPcodeInjectLibrary();
        defaultReturn = returnPayload(defaultModel);
        hasReturnPayload = defaultReturn != null ||
            Arrays.stream(program.getCompilerSpec().getCallingConventions()).anyMatch(model -> returnPayload(model) != null);
        sharedIndirectReturn = (defaultReturn == null || defaultReturn.getClass() == InjectPayloadSleigh.class)
            && Arrays.stream(program.getCompilerSpec().getCallingConventions())
                .allMatch(model -> returnPayload(model) == null || returnPayload(model) == defaultReturn);
    }

    void registerFixup(Function function) {
        if (function.getCallFixup() != null &&
            library.getPayload(InjectPayload.CALLFIXUP_TYPE, function.getCallFixup()) != null) {
            fixups.add(function);
        }
    }

    InstructionCode expand(Instruction ins, PcodeOp[] original) {
        // Common path: no P-code replacement means no lists or metadata to maintain.
        boolean needs = false;
        for (PcodeOp op : original) {
            int opcode = op.getOpcode();
            if ((opcode == PcodeOp.CALLOTHER && userPayload(op) != null) ||
                (opcode == PcodeOp.CALL && (hasReturnPayload || !fixups.isEmpty())) ||
                (opcode == PcodeOp.CALLIND && (defaultReturn != null || !fixups.isEmpty()))) {
                needs = true;
                break;
            }
        }
        if (!needs) {
            return new InstructionCode(original, Set.of(), Map.of(), Map.of(), Map.of(), Map.of(),
                Set.of());
        }
        var output = new ArrayList<PcodeOp>(original.length);
        Set<PcodeOp> inserted = Collections.newSetFromMap(new IdentityHashMap<>());
        Map<PcodeOp, Resume> rawResumes = new IdentityHashMap<>();
        Map<PcodeOp, Integer> returnEnds = new IdentityHashMap<>();
        Map<PcodeOp, Guard> guards = new IdentityHashMap<>();
        Map<PcodeOp, List<ComputedFixup>> computed = new IdentityHashMap<>();
        Set<PcodeOp> commits = Collections.newSetFromMap(new IdentityHashMap<>());
        int[] positions = emit(ins, original, output, inserted, rawResumes, returnEnds,
            guards, computed, commits, new int[] { SCRATCH_BASE }, new HashSet<>(), 0);
        Map<PcodeOp, Resume> resumes = new IdentityHashMap<>();
        for (var entry : rawResumes.entrySet()) {
            var raw = entry.getValue();
            resumes.put(entry.getKey(), new Resume(
                raw.fallthrough() < 0 ? -1 : positions[Math.min(raw.fallthrough(), original.length)],
                raw.taken() < 0 ? -1 : positions[Math.min(raw.taken(), original.length)]));
        }
        return new InstructionCode(output.toArray(PcodeOp[]::new), inserted, resumes, returnEnds, guards, computed,
            commits);
    }

    private int[] emit(Instruction ins, PcodeOp[] chunk, List<PcodeOp> output, Set<PcodeOp> inserted,
            Map<PcodeOp, Resume> resumes, Map<PcodeOp, Integer> returnEnds,
            Map<PcodeOp, Guard> guards, Map<PcodeOp, List<ComputedFixup>> computed, Set<PcodeOp> commits,
            int[] scratchAt, Set<Address> activeFixups, int depth) {
        if (depth > 32 || output.size() > 16384) {
            throw new Snapshot.Unsupported("injection expansion limit");
        }
        int[] positions = new int[chunk.length + 1];
        var branches = new ArrayList<Branch>();
        int stockOrigin = 0;
        for (int index = 0; index < chunk.length; index++) {
            PcodeOp op = chunk[index];
            positions[index] = output.size();
            switch (op.getOpcode()) {
                case PcodeOp.CALL -> {
                    Address dest = op.getInput(0).getAddress();
                    Function target = program.getFunctionManager().getFunctionAt(dest);
                    if (target != null && target.getCallFixup() != null && activeFixups.add(dest)) {
                        InjectPayload fixup = library.getPayload(InjectPayload.CALLFIXUP_TYPE, target.getCallFixup());
                        PcodeOp[] replacement = materialize(fixup, ins, target.getEntryPoint(), null, List.of());
                        if (replacement != null && replacement.length != 0) {
                            if (dest.isMemoryAddress()) {
                                var commit = new PcodeOp(op.getSeqnum(), PcodeOp.UNIMPLEMENTED, new Varnode[0], null);
                                output.add(commit);
                                commits.add(commit);
                            }
                            emit(ins, replacement, output, inserted, resumes, returnEnds, guards, computed, commits, scratchAt, activeFixups, depth + 1);
                            stockOrigin = index + 1 - replacement.length;
                            activeFixups.remove(dest);
                            continue;
                        }
                        activeFixups.remove(dest);
                    }
                    output.add(op);
                    if (target == null || !target.isInline()) {
                        PrototypeModel model = target == null ? null : target.getCallingConvention();
                        InjectPayload payload = returnPayload(model == null ? defaultModel : model);
                        PcodeOp[] replacement = materialize(payload, ins, dest, null, List.of());
                        if (replacement != null && replacement.length != 0) {
                            emit(ins, replacement, output, inserted, resumes, returnEnds, guards, computed, commits, scratchAt, activeFixups, depth + 1);
                            stockOrigin = index + 1 - replacement.length;
                        }
                    }
                }
                case PcodeOp.CALLIND -> {
                    output.add(op);
                    if (defaultReturn != null) {
                        // A static SLEIGH payload using inst_ref or inst_dest cannot
                        // materialize with both addresses null. Use the same body
                        // for every computed target only when the compiler agrees.
                        PcodeOp[] replacement = sharedIndirectReturn
                            ? materialize(defaultReturn, ins, null, null, List.of()) : null;
                        if (replacement == null) {
                            throw new Snapshot.Unsupported("target-dependent call mechanism injection");
                        }
                        if (replacement.length != 0) {
                            emit(ins, replacement, output, inserted, resumes, returnEnds, guards, computed, commits, scratchAt, activeFixups, depth + 1);
                            stockOrigin = index + 1 - replacement.length;
                            returnEnds.put(op, output.size());
                        }
                    }
                    List<ComputedFixup> alternatives = new ArrayList<>();
                    List<Integer> exits = new ArrayList<>();
                    for (Function f : fixups) {
                        Address target = f.getEntryPoint();
                        if ((!target.isExternalAddress() &&
                            !target.getAddressSpace().equals(ins.getAddress().getAddressSpace())) ||
                            !activeFixups.add(target)) {
                            continue;
                        }
                        InjectPayload fixup = library.getPayload(InjectPayload.CALLFIXUP_TYPE, f.getCallFixup());
                        PcodeOp[] alternate = materialize(fixup, ins, target, null, List.of());
                        if (alternate != null && alternate.length != 0) {
                            for (int j = index + 1; j < chunk.length; j++) {
                                if (chunk[j].getOpcode() == PcodeOp.CBRANCH) {
                                    throw new Snapshot.Unsupported("conditional suffix after computed call fixup");
                                }
                            }
                            if (alternatives.isEmpty()) {
                                exits.add(output.size());
                                output.add(op); // Filled with a local jump after laying out the alternatives.
                            }
                            alternatives.add(new ComputedFixup(target, output.size()));
                            emit(ins, alternate, output, inserted, resumes, returnEnds, guards, computed, commits,
                                scratchAt, activeFixups, depth + 1);
                            exits.add(output.size());
                            output.add(op);
                        }
                        activeFixups.remove(target);
                    }
                    if (!alternatives.isEmpty()) {
                        computed.put(op, List.copyOf(alternatives));
                        var constant = program.getAddressFactory().getConstantSpace();
                        for (int exit : exits) {
                            var end = new Varnode(constant.getAddress(output.size() - exit), 8);
                            output.set(exit, new PcodeOp(op.getSeqnum(), PcodeOp.BRANCH, new Varnode[]{end}, null));
                        }
                    }
                }
                case PcodeOp.CALLOTHER -> {
                    InjectPayload payload = userPayload(op);
                    if (payload == null) {
                        output.add(op);
                        continue;
                    }
                    boolean segment = payload instanceof InjectPayloadSegment;
                    List<Varnode> arguments = new ArrayList<>(op.getNumInputs() - 1);
                    List<Varnode> dynamic = new ArrayList<>();
                    List<PcodeOp> copies = new ArrayList<>();
                    for (int i = 1; i < op.getNumInputs(); i++) {
                        Varnode value = op.getInput(i);
                        if (value.isConstant()) {
                            arguments.add(value);
                        }
                        else {
                            if ((!segment && payload.getClass() != InjectPayloadCallother.class) ||
                                value.getSize() < 1 || value.getSize() > 255 || scratchAt[0] >= 0x400000) {
                                throw new Snapshot.Unsupported("dynamic compiler userop");
                            }
                            Varnode temporary = new Varnode(scratch.getAddress(scratchAt[0]), value.getSize());
                            scratchAt[0] += 256;
                            copies.add(new PcodeOp(op.getSeqnum(), PcodeOp.COPY, new Varnode[]{value}, temporary));
                            arguments.add(temporary);
                            dynamic.add(value);
                        }
                    }
                    PcodeOp[] replacement = materialize(payload, ins, null, op, arguments);
                    if (replacement == null) {
                        if (!dynamic.isEmpty()) {
                            throw new Snapshot.Unsupported("unmaterialized compiler userop");
                        }
                        output.add(op);
                        continue;
                    }
                    if (!dynamic.isEmpty()) {
                        output.add(op);
                        output.addAll(copies);
                    }
                    emit(ins, replacement, output, inserted, resumes, returnEnds, guards, computed, commits,
                        scratchAt, activeFixups, depth + 1);
                    stockOrigin = index + 1 - replacement.length;
                    if (!dynamic.isEmpty()) {
                        Varnode symbolicFallback = segment && op.getNumInputs() == 3 &&
                            program.getRegister(op.getInput(1)) != null ? op.getInput(2) : null;
                        guards.put(op, new Guard(List.copyOf(dynamic), output.size(), symbolicFallback));
                    }
                }
                case PcodeOp.BRANCH, PcodeOp.CBRANCH -> {
                    Varnode dest = op.getInput(0);
                    if (dest.isConstant()) {
                        int target = index + (int) dest.getOffset();
                        if (target >= 0 && target <= chunk.length) {
                            branches.add(new Branch(output.size(), target, op));
                        }
                    }
                    output.add(op);
                    if (op.getOpcode() == PcodeOp.CBRANCH && (depth != 0 || stockOrigin != 0)) {
                        // Ghidra keeps the replacement only on the running path.
                        // A queued path resumes at the same raw index in the original P-code.
                        resumes.put(op, new Resume(index + 1 - stockOrigin,
                            dest.isConstant() ? index + (int) dest.getOffset() - stockOrigin : -1));
                    }
                }
                default -> {
                    output.add(op);
                    if (depth != 0 && (op.getOpcode() == PcodeOp.LOAD || op.getOpcode() == PcodeOp.STORE)) {
                        inserted.add(op);
                    }
                }
            }
        }
        positions[chunk.length] = output.size();
        for (Branch branch : branches) {
            PcodeOp op = branch.op();
            Varnode[] inputs = op.getInputs().clone();
            Varnode dest = inputs[0];
            long relative = positions[branch.target()] - branch.output();
            inputs[0] = new Varnode(dest.getAddress().getAddressSpace().getAddress(relative), dest.getSize());
            var relocated = new PcodeOp(op.getSeqnum(), op.getOpcode(), inputs, op.getOutput());
            output.set(branch.output(), relocated);
            var resume = resumes.remove(op);
            if (resume != null) {
                resumes.put(relocated, resume);
            }
        }
        return positions;
    }

    boolean isScratch(Varnode node) {
        return node.getAddress().getAddressSpace() == scratch;
    }

    boolean handlesIndirectReturn(PrototypeModel model) {
        return sharedIndirectReturn && returnPayload(model) == defaultReturn;
    }

    boolean usesIndirectReturn(PrototypeModel model) {
        return defaultReturn != null && handlesIndirectReturn(model);
    }

    InjectPayload returnPayload(PrototypeModel model) {
        if (model == null) {
            return null;
        }
        return returns.computeIfAbsent(model, m -> Optional.ofNullable(library.getPayload(
            InjectPayload.CALLMECHANISM_TYPE, m.getName() + "@@inject_uponreturn"))).orElse(null);
    }

    private InjectPayload userPayload(PcodeOp op) {
        int id = (int) op.getInput(0).getOffset();
        if (id < 0 || id >= program.getLanguage().getNumberOfUserDefinedOpNames()) {
            return null;
        }
        return userops.computeIfAbsent(id, i -> {
            String name = program.getLanguage().getUserDefinedOpName(i);
            // The stock ARM/MIPS mode markers are self-copies. A program
            // compiler extension can replace them with a different payload.
            if (modeMarkerIsNoop && name.equals("setISAMode") &&
                !library.hasProgramPayload(name, InjectPayload.CALLOTHERFIXUP_TYPE)) {
                return Optional.empty();
            }
            return Optional.ofNullable(name.equals("segment")
                ? library.getPayload(InjectPayload.EXECUTABLEPCODE_TYPE, "segment_pcode")
                : library.getPayload(InjectPayload.CALLOTHERFIXUP_TYPE, name));
        }).orElse(null);
    }

    private PcodeOp[] materialize(InjectPayload payload, Instruction ins, Address target, PcodeOp userop,
            List<Varnode> arguments) {
        if (payload == null) {
            return null;
        }
        InjectContext context = library.buildInjectContext();
        context.baseAddr = ins.getMinAddress();
        context.nextAddr = context.baseAddr.add(ins.getDefaultFallThroughOffset());
        context.callAddr = context.refAddr = target;
        if (userop != null) {
            context.inputlist = new ArrayList<>(arguments);
            context.output = new ArrayList<>();
            if (userop.getOutput() != null) {
                context.output.add(userop.getOutput());
            }
        }
        try {
            return payload.getPcode(program, context);
        }
        catch (Exception e) {
            // Ghidra rejects an unavailable injection and keeps the original op.
            return null;
        }
    }
}
