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
        Map<PcodeOp, List<ComputedFixup>> computed, Map<PcodeOp, List<ReturnSite>> returnSites,
        Map<PcodeOp, DynamicSite> dynamic, Set<PcodeOp> commits) {}
    record ComputedFixup(Address target, int start) {}
    record ReturnSite(int id, int start) {}
    record DynamicChoice(int kind, int model, int start, List<Long> values) {}
    record DynamicSite(long key, List<Integer> models, List<Varnode> arguments,
        List<DynamicChoice> choices) {}
    record Guard(List<Varnode> arguments, int end, Varnode symbolicFallback) {}
    record Resume(int fallthrough, int taken) {}
    private record Branch(int output, int target, PcodeOp op) {}
    private record Tail(PcodeOp[] code, int start, Tail parent) {}

    private static final class Expansion {
        final List<PcodeOp> output;
        final Set<PcodeOp> inserted = Collections.newSetFromMap(new IdentityHashMap<>());
        final Map<PcodeOp, Resume> rawResumes = new IdentityHashMap<>();
        final Map<PcodeOp, Integer> returnEnds = new IdentityHashMap<>();
        final Map<PcodeOp, Guard> guards = new IdentityHashMap<>();
        final Map<PcodeOp, List<ComputedFixup>> computed = new IdentityHashMap<>();
        final Map<PcodeOp, List<ReturnSite>> returnSites = new IdentityHashMap<>();
        final Map<PcodeOp, DynamicSite> dynamic = new IdentityHashMap<>();
        final Set<Long> dynamicKeys = new HashSet<>();
        final Map<Integer, PcodeOp> endJumps = new HashMap<>();
        final Set<PcodeOp> commits = Collections.newSetFromMap(new IdentityHashMap<>());
        final List<WriteBack.DynamicProbe> learned;
        final Set<Address> activeFixups = new HashSet<>();
        int scratchAt = SCRATCH_BASE;

        Expansion(int size, List<WriteBack.DynamicProbe> learned) {
            output = new ArrayList<>(size);
            this.learned = learned;
        }
    }

    static final int SCRATCH_BASE = 0x3f0000;
    private final AddressSpace scratch = new GenericAddressSpace("GooseUserOp", 32,
        AddressSpace.TYPE_UNIQUE, Short.MAX_VALUE);
    private final Program program;
    private final PcodeInjectLibrary library;
    private final PrototypeModel defaultModel;
    private final boolean modeMarkerIsNoop;
    private final InjectPayload defaultReturn;
    private final boolean sharedIndirectReturn;
    private final List<InjectPayload> returnVariants = new ArrayList<>();
    private final Map<InjectPayload, Integer> returnIds = new IdentityHashMap<>();
    private final Map<PrototypeModel, Optional<InjectPayload>> returns = new IdentityHashMap<>();
    private final Map<Integer, Optional<InjectPayload>> userops = new HashMap<>();
    private final List<Function> fixups = new ArrayList<>();

    Injection(Program program, PrototypeModel defaultModel, boolean modeMarkerIsNoop) {
        this.program = program;
        this.defaultModel = defaultModel;
        this.modeMarkerIsNoop = modeMarkerIsNoop;
        library = program.getCompilerSpec().getPcodeInjectLibrary();
        defaultReturn = returnPayload(defaultModel);
        addReturnVariant(defaultReturn);
        for (PrototypeModel model : program.getCompilerSpec().getCallingConventions()) {
            addReturnVariant(returnPayload(model));
        }
        sharedIndirectReturn = defaultReturn != null && returnVariants.size() == 1 &&
            defaultReturn.getClass() == InjectPayloadSleigh.class;
    }

    private void addReturnVariant(InjectPayload payload) {
        if (payload != null && !returnIds.containsKey(payload)) {
            returnVariants.add(payload);
            returnIds.put(payload, returnVariants.size());
        }
    }

    boolean hasReturnInjections() {
        return !returnVariants.isEmpty();
    }

    int indirectReturnId(PrototypeModel model) {
        InjectPayload payload = returnPayload(model == null ? defaultModel : model);
        return payload == null ? 0 : returnIds.getOrDefault(payload, 0);
    }

    void registerFixup(Function function) {
        if (function.getCallFixup() != null &&
            library.getPayload(InjectPayload.CALLFIXUP_TYPE, function.getCallFixup()) != null) {
            fixups.add(function);
        }
    }

    InstructionCode expand(Instruction ins, PcodeOp[] original, List<WriteBack.DynamicProbe> learned) {
        // Common path: no P-code replacement means no lists or metadata to maintain.
        boolean needs = false;
        for (PcodeOp op : original) {
            int opcode = op.getOpcode();
            if ((opcode == PcodeOp.CALLOTHER && userPayload(op) != null) ||
                ((opcode == PcodeOp.CALL || opcode == PcodeOp.CALLIND) &&
                    (!returnVariants.isEmpty() || !fixups.isEmpty()))) {
                needs = true;
                break;
            }
        }
        if (!needs) {
            return new InstructionCode(original, Set.of(), Map.of(), Map.of(), Map.of(), Map.of(),
                Map.of(), Map.of(), Set.of());
        }
        Expansion expansion = new Expansion(original.length, learned);
        int[] positions = emit(ins, original, expansion, 0, 0xcbf29ce484222325L, null);
        for (var jump : expansion.endJumps.entrySet()) {
            jumpTo(jump.getValue(), expansion, jump.getKey(), expansion.output.size());
        }
        Map<PcodeOp, Resume> resumes = new IdentityHashMap<>();
        for (var entry : expansion.rawResumes.entrySet()) {
            var raw = entry.getValue();
            resumes.put(entry.getKey(), new Resume(
                raw.fallthrough() < 0 ? -1 : positions[Math.min(raw.fallthrough(), original.length)],
                raw.taken() < 0 ? -1 : positions[Math.min(raw.taken(), original.length)]));
        }
        return new InstructionCode(expansion.output.toArray(PcodeOp[]::new), expansion.inserted, resumes,
            expansion.returnEnds, expansion.guards, expansion.computed, expansion.returnSites,
            expansion.dynamic, expansion.commits);
    }

    private int[] emit(Instruction ins, PcodeOp[] chunk, Expansion expansion, int depth, long scope, Tail tail) {
        var output = expansion.output;
        var resumes = expansion.rawResumes;
        if (depth > 32 || output.size() > 16384) {
            throw new Snapshot.Unsupported("injection expansion limit");
        }
        int[] positions = new int[chunk.length + 1];
        var branches = new ArrayList<Branch>();
        int stockOrigin = 0;
        for (int index = 0; index < chunk.length; index++) {
            PcodeOp op = chunk[index];
            positions[index] = output.size();
            long key = mix(scope, index);
            switch (op.getOpcode()) {
                case PcodeOp.CALL -> {
                    Address dest = op.getInput(0).getAddress();
                    Function target = program.getFunctionManager().getFunctionAt(dest);
                    if (target != null && target.getCallFixup() != null && expansion.activeFixups.add(dest)) {
                        InjectPayload fixup = library.getPayload(InjectPayload.CALLFIXUP_TYPE, target.getCallFixup());
                        PcodeOp[] replacement = materialize(fixup, ins, target.getEntryPoint(), null, List.of());
                        if (replacement != null && replacement.length != 0) {
                            if (dest.isMemoryAddress()) {
                                var commit = new PcodeOp(op.getSeqnum(), PcodeOp.UNIMPLEMENTED, new Varnode[0], null);
                                output.add(commit);
                                expansion.commits.add(commit);
                            }
                            emitBody(ins, op, replacement, expansion, depth, variant(key, 10, 0),
                                new Tail(chunk, index + 1, tail));
                            stockOrigin = index + 1 - replacement.length;
                            expansion.activeFixups.remove(dest);
                            continue;
                        }
                        expansion.activeFixups.remove(dest);
                    }
                    output.add(op);
                    if (target == null || !target.isInline()) {
                        PrototypeModel model = target == null ? null : target.getCallingConvention();
                        InjectPayload payload = returnPayload(model == null ? defaultModel : model);
                        PcodeOp[] replacement = materialize(payload, ins, dest, null, List.of());
                        if (replacement != null && replacement.length != 0) {
                            emitBody(ins, op, replacement, expansion, depth, variant(key, 20, 0),
                                new Tail(chunk, index + 1, tail));
                            stockOrigin = index + 1 - replacement.length;
                        }
                    }
                }
                case PcodeOp.CALLIND -> {
                    output.add(op);
                    PcodeOp[] shared = sharedIndirectReturn
                        ? materialize(defaultReturn, ins, null, null, List.of()) : null;
                    if (shared != null && shared.length != 0) {
                        emitBody(ins, op, shared, expansion, depth, variant(key, 30, 0),
                            new Tail(chunk, index + 1, tail));
                        stockOrigin = index + 1 - shared.length;
                        expansion.returnEnds.put(op, output.size());
                    }
                    List<ComputedFixup> alternatives = new ArrayList<>();
                    List<Integer> exits = new ArrayList<>();
                    if (shared == null && !returnVariants.isEmpty()) {
                        List<ReturnSite> sites = new ArrayList<>();
                        List<Integer> dynamicModels = new ArrayList<>();
                        List<DynamicChoice> resolved = new ArrayList<>();
                        for (int i = 0; i < returnVariants.size(); i++) {
                            int model = i + 1;
                            InjectPayload payload = returnVariants.get(i);
                            PcodeOp[] replacement = sharedIndirectReturn ? null
                                : materialize(payload, ins, null, null, List.of());
                            if (replacement == null || payload.getClass() != InjectPayloadSleigh.class) {
                                dynamicModels.add(model);
                                for (var probe : expansion.learned) {
                                    if (probe.key() != key || probe.model() != model) {
                                        continue;
                                    }
                                    Address dest = returnTarget(ins, probe);
                                    PcodeOp[] body = materialize(payload, ins, dest, null, List.of());
                                    int target = -1;
                                    if (body != null && body.length != 0) {
                                        target = appendAlternative(ins, op, body, expansion, exits, depth,
                                            runtimeVariant(key, probe), new Tail(chunk, index + 1, tail));
                                    }
                                    resolved.add(new DynamicChoice(probe.kind(), model, target, probe.values()));
                                }
                            }
                            if (replacement != null && replacement.length != 0) {
                                int target = appendAlternative(ins, op, replacement, expansion, exits, depth,
                                    variant(key, 40, model), new Tail(chunk, index + 1, tail));
                                sites.add(new ReturnSite(model, target));
                            }
                        }
                        if (!sites.isEmpty()) {
                            expansion.returnSites.put(op, List.copyOf(sites));
                        }
                        if (!dynamicModels.isEmpty()) {
                            dynamicSite(expansion, op, new DynamicSite(key, List.copyOf(dynamicModels), List.of(),
                                List.copyOf(resolved)));
                        }
                    }
                    for (Function f : fixups) {
                        Address target = f.getEntryPoint();
                        if ((!target.isExternalAddress() && !ins.getAddress()
                            .getNewTruncatedAddress(target.getAddressableWordOffset(), true).equals(target)) ||
                            !expansion.activeFixups.add(target)) {
                            continue;
                        }
                        InjectPayload fixup = library.getPayload(InjectPayload.CALLFIXUP_TYPE, f.getCallFixup());
                        PcodeOp[] alternate = materialize(fixup, ins, target, null, List.of());
                        if (alternate != null && alternate.length != 0) {
                            int entry = appendAlternative(ins, op, alternate, expansion, exits, depth,
                                mix(variant(key, 50, target.getOffset()), target.getAddressSpace().getSpaceID()),
                                new Tail(chunk, index + 1, tail));
                            alternatives.add(new ComputedFixup(target, entry));
                        }
                        expansion.activeFixups.remove(target);
                    }
                    if (!alternatives.isEmpty()) {
                        expansion.computed.put(op, List.copyOf(alternatives));
                    }
                    finishAlternatives(op, expansion, exits);
                }
                case PcodeOp.CALLOTHER -> {
                    InjectPayload payload = userPayload(op);
                    if (payload == null) {
                        output.add(op);
                        continue;
                    }
                    boolean segment = payload instanceof InjectPayloadSegment;
                    if (!segment && payload.getClass() != InjectPayloadCallother.class &&
                        Arrays.stream(op.getInputs(), 1, op.getNumInputs()).anyMatch(node -> !node.isConstant())) {
                        emitRuntimeUserop(ins, op, payload, expansion, depth, key,
                            new Tail(chunk, index + 1, tail));
                        continue;
                    }
                    List<Varnode> arguments = new ArrayList<>(op.getNumInputs() - 1);
                    List<Varnode> dynamic = new ArrayList<>();
                    List<PcodeOp> copies = new ArrayList<>();
                    for (int i = 1; i < op.getNumInputs(); i++) {
                        Varnode value = op.getInput(i);
                        if (value.isConstant()) {
                            arguments.add(value);
                        }
                        else {
                            if (value.getSize() < 1 || value.getSize() > 255 || expansion.scratchAt >= 0x400000) {
                                throw new Snapshot.Unsupported("dynamic compiler userop");
                            }
                            Varnode temporary = new Varnode(scratch.getAddress(expansion.scratchAt), value.getSize());
                            expansion.scratchAt += 256;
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
                    emitBody(ins, op, replacement, expansion, depth, variant(key, 80, 0),
                        new Tail(chunk, index + 1, tail));
                    stockOrigin = index + 1 - replacement.length;
                    if (!dynamic.isEmpty()) {
                        Varnode symbolicFallback = segment && op.getNumInputs() == 3 &&
                            program.getRegister(op.getInput(1)) != null ? op.getInput(2) : null;
                        expansion.guards.put(op, new Guard(List.copyOf(dynamic), output.size(), symbolicFallback));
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
                        expansion.inserted.add(op);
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

    private static long mix(long path, long element) {
        return (path ^ element) * 0x100000001b3L;
    }

    private static long variant(long key, int kind, long discriminator) {
        return mix(mix(key, kind), discriminator);
    }

    private static long runtimeVariant(long key, WriteBack.DynamicProbe probe) {
        long scope = variant(key, 60 + probe.kind(), probe.model());
        for (long value : probe.values()) {
            scope = mix(scope, value);
        }
        return scope;
    }

    private static void dynamicSite(Expansion expansion, PcodeOp op, DynamicSite definition) {
        // A path through compiler snippets identifies the original operation,
        // even when retries insert alternatives and shift the flattened stream.
        if (!expansion.dynamicKeys.add(definition.key())) {
            throw new Snapshot.Unsupported("runtime injection site collision");
        }
        expansion.dynamic.put(op, definition);
    }

    private void emitRuntimeUserop(Instruction ins, PcodeOp original, InjectPayload payload,
            Expansion expansion, int depth, long key, Tail tail) {
        var arguments = List.copyOf(Arrays.asList(original.getInputs()).subList(1, original.getNumInputs()));
        if (arguments.size() > WriteBack.MAX_RUNTIME_ARGUMENTS || arguments.stream().anyMatch(node -> node.getSize() < 1 || node.getSize() > 255)) {
            throw new Snapshot.Unsupported("runtime userop argument limit");
        }
        var constant = program.getAddressFactory().getConstantSpace();
        List<DynamicChoice> choices = new ArrayList<>();
        List<Integer> exits = new ArrayList<>();
        expansion.output.add(original);
        for (var probe : expansion.learned) {
            if (probe.key() != key || probe.kind() != 2) {
                continue;
            }
            List<Varnode> values = new ArrayList<>(arguments.size());
            for (int i = 0; i < arguments.size(); i++) {
                Varnode argument = arguments.get(i);
                values.add(argument.isConstant() ? argument
                    : new Varnode(constant.getAddress(probe.values().get(i)), argument.getSize()));
            }
            PcodeOp[] body = materialize(payload, ins, null, original, values);
            int target = -1; // An unavailable body clears the output in Stock.
            if (body != null) {
                target = -3; // A present, empty body replaces the operation without changes.
                if (body.length != 0) {
                    target = appendAlternative(ins, original, body, expansion, exits, depth,
                        runtimeVariant(key, probe), tail);
                }
            }
            choices.add(new DynamicChoice(2, 0, target, probe.values()));
        }
        dynamicSite(expansion, original, new DynamicSite(key, List.of(), arguments, List.copyOf(choices)));
        finishAlternatives(original, expansion, exits);
    }

    private void jumpTo(PcodeOp original, Expansion expansion, int exit, int destination) {
        var constant = program.getAddressFactory().getConstantSpace();
        var end = new Varnode(constant.getAddress(destination - exit), 8);
        expansion.output.set(exit, new PcodeOp(original.getSeqnum(), PcodeOp.BRANCH, new Varnode[]{end}, null));
    }

    private void finishAlternatives(PcodeOp original, Expansion expansion, List<Integer> exits) {
        for (int exit : exits) {
            jumpTo(original, expansion, exit, expansion.output.size());
        }
    }

    private boolean emitBody(Instruction ins, PcodeOp original, PcodeOp[] body, Expansion expansion,
            int depth, long scope, Tail tail) {
        if (!conditional(tail)) {
            emit(ins, body, expansion, depth + 1, scope, tail);
            return false;
        }
        // Stock restarts at operation zero of replacement + all remaining
        // operations. A queued branch then uses that index in the ORIGINAL
        // instruction. Keep a private continuation for each possible injection
        // so both the live relative jumps and queued raw indices stay exact.
        int size = body.length;
        for (Tail part = tail; part != null; part = part.parent()) {
            size += part.code().length - part.start();
            if (size > 16384) {
                throw new Snapshot.Unsupported("injected P-code continuation limit");
            }
        }
        PcodeOp[] continuation = Arrays.copyOf(body, size);
        int next = body.length;
        for (Tail part = tail; part != null; part = part.parent()) {
            for (int i = part.start(); i < part.code().length; i++) {
                PcodeOp op = part.code()[i];
                // The raw restart path also emits these ops, independently.
                continuation[next++] = new PcodeOp(op.getSeqnum(), op.getOpcode(), op.getInputs().clone(),
                    op.getOutput());
            }
        }
        emit(ins, continuation, expansion, depth + 1, scope, null);
        expansion.endJumps.put(expansion.output.size(), original);
        expansion.output.add(original);
        return true;
    }

    private int appendAlternative(Instruction ins, PcodeOp original, PcodeOp[] body,
            Expansion expansion, List<Integer> exits, int depth, long scope, Tail tail) {
        var output = expansion.output;
        if (exits.isEmpty()) {
            exits.add(output.size());
            output.add(original); // The original fallthrough skips every alternative.
        }
        int start = output.size();
        if (!emitBody(ins, original, body, expansion, depth, scope, tail)) {
            exits.add(output.size());
            output.add(original);
        }
        return start;
    }

    private Address returnTarget(Instruction instruction, WriteBack.DynamicProbe probe) {
        long offset = probe.values().getFirst();
        Address target = probe.kind() == 1 ? AddressSpace.EXTERNAL_SPACE.getAddress(offset)
            : instruction.getMinAddress().getNewTruncatedAddress(offset, true);
        var functions = program.getFunctionManager();
        Function f = functions.getFunctionAt(target);
        if (f == null && target.isMemoryAddress()) {
            var references = instruction.getReferencesFrom();
            if (references.length > 0 && (references[0].getReferenceType().isData() ||
                    references[0].getReferenceType().isIndirect())) {
                target = references[0].getToAddress();
                f = functions.getFunctionAt(target);
            }
        }
        if (indirectReturnId(f == null ? null : f.getCallingConvention()) != probe.model()) {
            throw new Snapshot.Unsupported("unresolved runtime call convention");
        }
        return target;
    }

    boolean isScratch(Varnode node) {
        return node.getAddress().getAddressSpace() == scratch;
    }

    private static boolean conditional(Tail tail) {
        for (Tail part = tail; part != null; part = part.parent()) {
            for (int i = part.start(); i < part.code().length; i++) {
                if (part.code()[i].getOpcode() == PcodeOp.CBRANCH) {
                    return true;
                }
            }
        }
        return false;
    }

    private InjectPayload returnPayload(PrototypeModel model) {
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
