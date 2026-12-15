package goosestack;

import java.util.*;

import ghidra.app.cmd.function.CallDepthChangeInfo;
import ghidra.program.model.address.*;
import ghidra.program.model.data.Undefined;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Extract Ghidra objects on the analyzer thread. The child sees only function-local indices. */
final class Snapshot {
    static final int NO_REFERENCE = Integer.MIN_VALUE;
    static final int BLOCKED = Integer.MAX_VALUE;
    // Only a cheap early memory guard. The serialized frame size is the
    // limiting resource for decoded functions and inlined bodies.
    static final int MAX_INSTRUCTIONS = Packet.MAX_BYTES / 32;
    private static final int OPERANDS_ONLY = 8;
    private static final int MULTIPLE_VIEWS = 256;

    static final class Unsupported extends RuntimeException {
        Unsupported(String reason) {
            super(reason, null, false, false);
        }
    }

    record RuntimeLocation(int instruction, long key) {}

    record Job(Function function, List<Instruction> instructions, List<Variable> existing, int flags,
            boolean inlineScope, boolean detachedOperands, int tracedInstructions, Set<Integer> inheritedOffsets,
            Map<RuntimeLocation, Injection.DynamicSite> runtimeSites) {
        boolean sharedWrites() {
            return inlineScope || detachedOperands;
        }
    }

    private final Program program;
    private final Register sp;
    private final boolean x86;
    private final Injection injection;
    private final int flags;
    private final PrototypeModel defaultModel;
    private final Register[] context;
    private record Bounds(long low, long high) {
        Bounds merge(Bounds other) {
            return new Bounds(Long.compareUnsigned(low, other.low) <= 0 ? low : other.low,
                Long.compareUnsigned(high, other.high) >= 0 ? high : other.high);
        }
    }
    private final Map<AddressSpace, Bounds> memoryBounds = new HashMap<>();
    private final Set<AddressSpace> declaredSpaces = new LinkedHashSet<>();
    private final List<Register> mappedRegisters = new ArrayList<>();
    private final Map<Address, Integer> registerPages = new HashMap<>();
    private final Map<PrototypeModel, Varnode[]> returns = new HashMap<>();
    private final Map<Address, Integer> pages = new HashMap<>();
    private final Map<Integer, Varnode> memoryInputs = new LinkedHashMap<>();
    private final Set<Long> pointers = new LinkedHashSet<>();
    private final List<Function> inlineFunctions;
    private final List<Address> distinctReturnTargets = new ArrayList<>();
    private final Map<Address, Integer> inlineEntries = new HashMap<>();
    private boolean loadsPointers;
    private boolean hasIndirectCalls;
    private boolean inGuardedInstruction;
    private boolean detachedOperands;
    private Set<Integer> inheritedOffsets;

    Snapshot(Program program, boolean locals, boolean params) {
        this(program, locals, params, false);
    }

    Snapshot(Program program, boolean locals, boolean params, boolean traceDepths) {
        this.program = program;
        sp = program.getCompilerSpec().getStackPointer();
        defaultModel = program.getCompilerSpec().getDefaultCallingConvention();
        String processor = program.getLanguage().getProcessor().toString();
        injection = new Injection(program, defaultModel, processor.equals("ARM") || processor.equals("MIPS"));
        x86 = processor.equals("x86");
        flags = (locals ? 1 : 0) | (params ? 2 : 0) | (program.getLanguage().isBigEndian() ? 8 : 0)
            | (traceDepths ? 16 : 0);
        context = program.getProgramContext().getRegistersWithValues();
        inlineFunctions = new ArrayList<>();
        int defaultReturnId = injection.indirectReturnId(defaultModel);
        for (Function f : program.getFunctionManager().getFunctions(true)) {
            if (injection.hasReturnInjections() &&
                injection.indirectReturnId(f.getCallingConvention()) != defaultReturnId) {
                distinctReturnTargets.add(f.getEntryPoint());
            }
            if (f.isInline()) {
                inlineFunctions.add(f);
            }
            injection.registerFixup(f);
        }
        for (Function f : program.getFunctionManager().getExternalFunctions()) {
            injection.registerFixup(f);
        }
        for (Register reg : program.getLanguage().getRegisters()) {
            if (reg.getAddress().isMemoryAddress() && !reg.isProcessorContext()) {
                mappedRegisters.add(reg);
            }
        }
        mappedRegisters.sort(Comparator.comparing(Register::getAddress));
        for (Register reg : mappedRegisters) {
            Address address = reg.getAddress();
            Address page = address.subtract(address.getOffset() & 4095);
            registerPages.computeIfAbsent(page, k -> registerPages.size());
            if ((address.getOffset() & 4095) + reg.getMinimumByteSize() > 4096) {
                registerPages.computeIfAbsent(page.addWrap(4096), k -> registerPages.size());
            }
        }
        for (var block : program.getMemory().getBlocks()) {
            Address low = block.getStart();
            memoryBounds.merge(low.getAddressSpace(), new Bounds(low.getOffset(), block.getEnd().getOffset()),
                Bounds::merge);
        }
    }

    // Positive tokens pack register/unique byte offset and width. Negative tokens precede
    // 64-bit constants. Zero represents an unavailable input or discarded output.
    private static int location(long offset, int size, boolean unique) {
        if (offset < 0 || offset >= (unique ? 0x400000 : 0x200000) || size < 1 || size > 255) {
            throw new Unsupported("storage range");
        }
        return (unique ? 0x40000000 : 0) | ((int) offset << 8) | size;
    }

    private int register(Register reg) {
        if (reg == null) {
            return 0;
        }
        return registerLocation(reg.getAddress(), reg.getMinimumByteSize());
    }

    private int registerLocation(Address address, int size) {
        final int mappedStart = 0x100000;
        if (address.isRegisterAddress()) {
            if (!mappedRegisters.isEmpty() && address.getOffset() >= mappedStart) {
                throw new Unsupported("register range overlaps mapped storage");
            }
            return location(address.getOffset(), size, false);
        }
        int offset = (int) address.getOffset() & 4095;
        Address page = address.subtract(offset);
        Integer index = registerPages.get(page);
        if (index == null || (offset + size > 4096 &&
            !Objects.equals(registerPages.get(page.addWrap(4096)), index + 1))) {
            throw new Unsupported("unrepresentable mapped register");
        }
        return location(mappedStart + (long) index * 4096 + offset, size, false);
    }

    private int storage(Varnode node) {
        if (node == null) {
            return 0;
        }
        if (node.isUnique()) {
            if (inGuardedInstruction && !injection.isScratch(node) &&
                node.getOffset() + node.getSize() > Injection.SCRATCH_BASE) {
                throw new Unsupported("unique overlaps injection scratch");
            }
            return location(node.getOffset(), node.getSize(), true);
        }
        if (node.isRegister()) {
            return registerLocation(node.getAddress(), node.getSize());
        }
        if (node.isAddress()) {
            if (node.getAddress().getAddressSpace().hasMappedRegisters() && program.getRegister(node) != null) {
                return registerLocation(node.getAddress(), node.getSize());
            }
            declaredSpaces.add(node.getAddress().getAddressSpace());
            int index = (int) node.getOffset() & 4095;
            Address page = node.getAddress().subtract(index);
            int id = pages.computeIfAbsent(page, k -> pages.size());
            if (index + node.getSize() > 4096) {
                // Adjacent addresses need not have adjacent compact page IDs.
                pages.computeIfAbsent(page.addWrap(4096), k -> pages.size());
            }
            return 0x20000000 | location((long) id * 4096 + index, node.getSize(), false);
        }
        return 0;
    }

    private void input(Packet out, Varnode node) {
        if (node != null && node.isConstant()) {
            if (node.getSize() < 1 || node.getSize() > 255) {
                throw new Unsupported("constant width");
            }
            out.put(-node.getSize());
            out.wide(node.getOffset());
        }
        else {
            int id = storage(node);
            if (id >= 0x20000000 && id < 0x40000000) {
                memoryInputs.putIfAbsent(id, node);
            }
            out.put(id);
        }
    }

    // Initial values for fixed RAM operands. Writes within the function and path
    // restoration are handled by the same byte store as registers in Goose.
    private void memoryValue(Packet out, Varnode node, AddressSpace view) {
        Address address = view.getOverlayAddress(node.getAddress());
        if (address.getOffset() == 0 || address.getOffset() == -1L || address.getOffset() == 0xffffffffL) {
            out.put(0);
            return;
        }
        ReferenceManager refs = program.getReferenceManager();
        Reference[] from = refs.getReferencesFrom(address);
        if (from.length != 0 && from[0].isExternalReference()) {
            Function target = program.getFunctionManager().getFunctionAt(from[0].getToAddress());
            if (target != null && node.getSize() == program.getDefaultPointerSize()) {
                out.put(-256 - node.getSize());
                convention(out, target, true, false);
                out.wide(target.getEntryPoint().getOffset());
                return;
            }
            out.put(0);
            return;
        }
        var memory = program.getMemory();
        var block = memory.getBlock(address);
        if (block == null || block.isWrite()) {
            out.put(0);
            return;
        }
        ReferenceIterator to = refs.getReferencesTo(address);
        for (int i = 0; i < 100 && to.hasNext(); i++) {
            if (to.next().getReferenceType().isWrite()) {
                out.put(0);
                return;
            }
        }
        try {
            long offset = switch (node.getSize()) {
                case 1 -> Byte.toUnsignedLong(memory.getByte(address));
                case 2 -> Short.toUnsignedLong(memory.getShort(address));
                case 4 -> Integer.toUnsignedLong(memory.getInt(address));
                case 8 -> memory.getLong(address);
                default -> 0;
            };
            if (offset != 0) {
                out.put(-node.getSize());
                out.wide(offset);
                if (node.getSize() == program.getDefaultPointerSize()) {
                    pointers.add(offset);
                }
                return;
            }
        }
        catch (MemoryAccessException e) {
            // Uninitialized storage.
        }
        out.put(0);
    }

    boolean hasInlineFunctions() {
        return !inlineFunctions.isEmpty();
    }

    boolean mayWriteAnotherFunction() {
        return hasInlineFunctions() || detachedOperands;
    }

    private List<Function> collectBodies(Function root, TaskMonitor monitor,
            Map<Address, List<WriteBack.DynamicProbe>> payloadInputs) throws CancelledException {
        List<Function> bodies = new ArrayList<>();
        bodies.add(root);
        if (!hasInlineFunctions()) {
            return bodies;
        }
        Set<Function> seen = new HashSet<>(bodies);
        var manager = program.getFunctionManager();
        for (int i = 0; i < bodies.size(); i++) {
            int checked = 0;
            for (Instruction ins : program.getListing().getInstructions(bodies.get(i).getBody(), true)) {
                if ((checked++ & 255) == 0) {
                    monitor.checkCancelled();
                }
                for (PcodeOp op : injection.expand(ins, ins.getPcode(true),
                        payloadInputs.getOrDefault(ins.getMinAddress(), List.of())).ops()) {
                    if (op.getOpcode() == PcodeOp.CALLIND) {
                        // A computed address can resolve without a listing reference.
                        for (Function callee : inlineFunctions) {
                            if (seen.add(callee)) {
                                bodies.add(callee);
                            }
                        }
                    }
                    else if (op.getOpcode() == PcodeOp.CALL) {
                        Function callee = manager.getFunctionAt(op.getInput(0).getAddress());
                        if (callee != null && callee.isInline() && seen.add(callee)) {
                            bodies.add(callee);
                        }
                    }
                }
            }
        }
        return bodies;
    }

    Job write(Packet out, Function f, Variable[] stack, TaskMonitor monitor)
            throws CancelledException {
        return write(out, f, stack, monitor, List.of(), List.of());
    }

    Job write(Packet out, Function f, Variable[] stack, TaskMonitor monitor,
            Collection<WriteBack.Probe> probes,
            Collection<WriteBack.DynamicProbe> dynamic) throws CancelledException {
        Map<Address, List<WriteBack.DynamicProbe>> payloadInputs = new HashMap<>();
        for (var probe : dynamic) {
            payloadInputs.computeIfAbsent(probe.address(), k -> new ArrayList<>()).add(probe);
        }
        pages.clear();
        declaredSpaces.clear();
        Map<AddressSpace, Integer> views = new LinkedHashMap<>();
        views.put(f.getEntryPoint().getAddressSpace(), 0);
        inlineEntries.clear();
        memoryInputs.clear();
        pointers.clear();
        loadsPointers = false;
        hasIndirectCalls = false;
        inGuardedInstruction = false;
        detachedOperands = false;
        inheritedOffsets = null;
        if (sp == null || sp.getBitLength() > 64 || defaultModel == null ||
                !program.getLanguage().supportsPcode()) {
            throw new Unsupported("language");
        }
        List<Instruction> code = new ArrayList<>();
        Map<Address, Integer> indices = new HashMap<>();
        List<Function> bodies = collectBodies(f, monitor, payloadInputs);
        List<Integer> starts = new ArrayList<>(bodies.size());
        boolean inlineScope = f.isInline() || bodies.size() != 1;
        boolean checkRuns = false, hasDelay = false;
        for (Function body : bodies) {
            monitor.checkCancelled();
            starts.add(code.size());
            int previous = 0, repeated = 0;
            for (Instruction ins : program.getListing().getInstructions(body.getBody(), true)) {
                if ((code.size() & 255) == 0) {
                    monitor.checkCancelled();
                }
                if (code.size() == MAX_INSTRUCTIONS) {
                    throw new Unsupported("instruction limit");
                }
                views.computeIfAbsent(ins.getAddress().getAddressSpace(), key -> views.size());
                if (views.size() > 4096) {
                    throw new Unsupported("inline address space limit");
                }
                hasDelay |= ins.getPrototype().hasDelaySlots();
                int prototype = ins.getPrototype().hashCode();
                repeated = previous == prototype ? repeated + 1 : 1;
                previous = prototype;
                // Only potential long runs need byte hashes. Explicit fallthrough
                // overrides can put non-adjacent instructions on the same path.
                checkRuns |= repeated >= 102 || ins.isFallThroughOverridden();
                indices.put(ins.getMinAddress(), code.size());
                code.add(ins);
            }
            if (body.isInline()) {
                Integer target = indices.get(body.getEntryPoint());
                if (target != null) {
                    inlineEntries.put(body.getEntryPoint(), target);
                }
            }
        }
        int traced = code.size();
        Map<Address, Integer> detached = new HashMap<>();
        if (hasDelay) {
            // Stock may use the next instruction's operands even though that
            // instruction belongs to another function and is not walked here.
            for (int i = 0; i < traced; i++) {
                if ((i & 255) == 0) {
                    monitor.checkCancelled();
                }
                Instruction owner = code.get(i);
                if (!owner.getPrototype().hasDelaySlots() || owner.getFlowType().isTerminal()) {
                    continue;
                }
                Instruction slot = owner.getNext();
                if (slot == null || !slot.getMinAddress().equals(owner.getMaxAddress().next()) ||
                    slot.getNumOperands() == 0 || indices.containsKey(slot.getMinAddress()) ||
                    detached.containsKey(slot.getMinAddress()) ||
                    program.getFunctionManager().getFunctionContaining(slot.getMinAddress()) == null) {
                    continue;
                }
                if (code.size() == MAX_INSTRUCTIONS) {
                    throw new Unsupported("instruction limit");
                }
                detached.put(slot.getMinAddress(), code.size());
                code.add(slot);
                detachedOperands = true;
            }
        }
        Integer entry = indices.get(f.getEntryPoint());
        if (entry == null) {
            throw new Unsupported("missing entry");
        }
        StackFrame frame = f.getStackFrame();
        boolean mixed = views.size() > 1;
        int jobFlags = flags | (frame.growsNegative() ? 4 : 0) | (checkRuns ? 32 : 0) |
            (hasDelay ? 64 : 0) | (inlineScope ? 128 : 0) | (mixed ? MULTIPLE_VIEWS : 0);
        out.put(jobFlags);
        out.put(register(sp));
        out.put(frame.getParameterOffset());
        out.put(entry);
        out.put(code.size());
        int count = out.size();
        out.put(0);
        List<Variable> existing = new ArrayList<>();
        for (Variable v : stack) {
            if (!WriteBack.protectedVariable(v)) {
                if (v.getLength() > 131072) {
                    throw new Unsupported("oversized existing slot");
                }
                inheritOffset(v.getStackOffset());
                existing.add(v);
                out.put(v.getStackOffset());
                out.put(v instanceof Parameter ? -v.getLength() : v.getLength());
            }
        }
        out.set(count, (out.size() - count - 1) / 2);
        count = out.size();
        out.put(0);
        for (Register reg : context) {
            if (reg.isProcessorContext()) {
                continue;
            }
            RegisterValue value = program.getProgramContext().getRegisterValue(reg, f.getEntryPoint());
            if (value != null && value.hasValue()) {
                out.put(register(reg));
                out.wide(value.getUnsignedValue().longValue());
            }
        }
        out.set(count, (out.size() - count - 1) / 3);
        int region = 0;
        Map<RuntimeLocation, Injection.DynamicSite> runtimeSites = new HashMap<>();
        for (int i = 0; i < code.size(); i++) {
            while (region + 1 < starts.size() && starts.get(region + 1) == i) {
                region++;
            }
            Instruction ins = code.get(i);
            if (mixed) {
                out.put(views.get(ins.getAddress().getAddressSpace()));
            }
            if (inlineScope) {
                out.put(region);
            }
            if ((i & 127) == 0) {
                monitor.checkCancelled();
            }
            if (checkRuns) {
                out.put(ins.getPrototype().hashCode());
                try {
                    out.put(Arrays.hashCode(ins.getParsedBytes()));
                }
                catch (MemoryAccessException e) {
                    out.put(ins.toString().hashCode());
                }
            }
            if (i >= traced) {
                operandOnly(out, ins);
            }
            else {
                instruction(out, ins, indices, detached, hasDelay,
                    payloadInputs.getOrDefault(ins.getMinAddress(), List.of()), i, runtimeSites);
            }
        }
        for (var probe : probes) {
            var space = program.getAddressFactory().getAddressSpace(probe.space());
            if (space == null || !declaredSpaces.contains(space)) {
                throw new Unsupported("invalid RAM space");
            }
            Address address = space.getTruncatedAddress(probe.address(), false);
            if (address.getOffset() != probe.address()) {
                throw new Unsupported("unrepresentable RAM input");
            }
            Varnode node = new Varnode(address, probe.width());
            int id = storage(node);
            if (id >= 0x20000000 && id < 0x40000000) {
                memoryInputs.putIfAbsent(id, node);
            }
        }
        int spaces = out.size();
        out.put(0);
        int inputs = out.size();
        out.put(0);
        for (var entryValue : memoryInputs.entrySet()) {
            memoryValues(out, entryValue.getKey(), entryValue.getValue(), views, mixed);
        }
        // A literal pointer or the value of a read-only cell can identify an
        // import slot. Follow just one additional indirection, never a full dump.
        if (loadsPointers) {
            int width = program.getDefaultPointerSize();
            List<Long> initialPointers = List.copyOf(pointers);
            for (AddressSpace view : views.keySet()) {
                for (long value : initialPointers) {
                    Address address = view.getTruncatedAddress(value, true);
                    if ((address.getOffset() & 4095) + width > 4096 ||
                            !program.getMemory().contains(address)) {
                        continue;
                    }
                    Address raw = address.getAddressSpace() instanceof OverlayAddressSpace overlay
                        ? overlay.getOverlayedSpace().getAddress(address.getOffset()) : address;
                    Varnode node = new Varnode(raw, width);
                    int id = storage(node);
                    if (id >= 0x20000000 && id < 0x40000000 && memoryInputs.putIfAbsent(id, node) == null) {
                        memoryValues(out, id, node, views, mixed);
                    }
                }
            }
        }
        out.set(inputs, memoryInputs.size() * views.size());
        // Output pages before their associated addressing metadata; the engine
        // needs complete raw keys before looking up a split input.
        out.put(pages.size());
        for (var page : pages.entrySet()) {
            out.wide(page.getKey().getOffset());
            out.put(page.getKey().getAddressSpace().getSpaceID());
            out.put(page.getValue());
        }
        out.set(spaces, declaredSpaces.size());
        for (AddressSpace space : declaredSpaces) {
            out.put(space.getSpaceID());
            out.put(space.getAddressableUnitSize());
            out.wide(space.getSize() == 64 ? -1L : (1L << space.getSize()) - 1);
            Bounds limit = memoryBounds.get(space);
            for (AddressSpace view : views.keySet()) {
                if (view instanceof OverlayAddressSpace overlay && overlay.getOverlayedSpace().equals(space)) {
                    Bounds bounds = memoryBounds.get(view);
                    if (bounds != null) {
                        limit = limit == null ? bounds : limit.merge(bounds);
                    }
                }
            }
            out.put(space.getType() == AddressSpace.TYPE_CONSTANT ? 2 : limit == null ? 0 : 1);
            out.wide(limit == null ? 0 : limit.low());
            out.wide(limit == null ? 0 : limit.high());
        }
        int aliases = out.size();
        out.put(0);
        for (Register reg : mappedRegisters) {
            Address address = reg.getAddress();
            if (declaredSpaces.contains(address.getAddressSpace())) {
                out.put(address.getAddressSpace().getSpaceID());
                out.wide(address.getOffset());
                out.put(register(reg));
            }
        }
        out.set(aliases, (out.size() - aliases - 1) / 4);
        // Keep numerically known function pointers usable in comparisons as well
        // as through register and memory copies leading to an indirect call.
        int table = out.size();
        out.put(0);
        int targets = 0;
        if (hasIndirectCalls) {
            for (Address address : inlineEntries.keySet()) {
                pointers.add(address.getAddressableWordOffset());
            }
            // A computed address need not appear as a literal or a listing
            // reference. Include conventions whose return payload differs.
            if (distinctReturnTargets.size() > 8192) {
                throw new Unsupported("indirect return target limit");
            }
            for (Address target : distinctReturnTargets) {
                pointers.add(target.getAddressableWordOffset());
            }
            for (var view : views.entrySet()) {
                for (long value : pointers) {
                    Address address = view.getKey().getTruncatedAddress(value, true);
                    if (!program.getMemory().contains(address)) {
                        continue;
                    }
                    Function target = program.getFunctionManager().getFunctionAt(address);
                    if (target != null) {
                        if (mixed) {
                            out.put(view.getValue());
                        }
                        out.wide(value);
                        convention(out, target, true, false);
                        targets++;
                    }
                }
            }
        }
        out.set(table, targets);
        return new Job(f, code, existing, jobFlags, inlineScope, detachedOperands, traced,
            inheritedOffsets == null ? Set.of() : Set.copyOf(inheritedOffsets), Map.copyOf(runtimeSites));
    }

    private void memoryValues(Packet out, int token, Varnode node, Map<AddressSpace, Integer> views,
            boolean mixed) {
        for (var view : views.entrySet()) {
            if (mixed) {
                out.put(view.getValue());
            }
            out.put(token);
            memoryValue(out, node, view.getKey());
        }
    }

    private void inheritOffset(int offset) {
        if (!inRange(offset)) {
            if (inheritedOffsets == null) {
                inheritedOffsets = new HashSet<>();
            }
            inheritedOffsets.add(offset);
        }
    }

    static boolean inRange(int offset) {
        return offset >= -65536 && offset <= 2048;
    }

    private void instruction(Packet out, Instruction ins, Map<Address, Integer> indices,
            Map<Address, Integer> detached, boolean hasDelay, List<WriteBack.DynamicProbe> payloadInputs,
            int pc, Map<RuntimeLocation, Injection.DynamicSite> runtimeSites) {
        FlowType flow = ins.getFlowType();
        Address fall = ins.getFallThrough();
        out.put(fall == null ? -1 : indices.getOrDefault(fall, -1));
        int insFlags = out.size();
        out.put((flow.isTerminal() ? 1 : 0) | (flow.isCall() ? 2 : 0));
        if (hasDelay) {
            delaySlots(out, ins, indices, detached, flow);
        }
        String mnemonic = x86 ? ins.getMnemonicString() : "";
        boolean lea = mnemonic.equals("LEA");
        out.put(lea ? register(ins.getRegister(0)) : 0);
        PcodeOp[] original = ins.getPcode(true);
        Injection.InstructionCode expanded = injection.expand(ins, original, payloadInputs);
        PcodeOp[] ops = expanded.ops();
        inGuardedInstruction = !expanded.guards().isEmpty();
        boolean memory = lea;
        int loadWidth = 0;
        boolean hasConditional = false;
        for (PcodeOp op : ops) {
            hasConditional |= op.getOpcode() == PcodeOp.CBRANCH;
            if (op.getOpcode() == PcodeOp.LOAD) {
                loadWidth = op.getOutput().getSize();
                memory = true;
            }
            if (op.getOpcode() == PcodeOp.STORE) {
                memory = true;
            }
        }
        if (hasConditional) {
            out.set(insFlags, (flow.isTerminal() ? 1 : 0) | (flow.isCall() ? 2 : 0) | 4);
        }
        // A loop can have several concrete reads on the same operand. Seed all
        // known destinations; the engine still computes the actual load address.
        if (loadWidth > 0) {
            for (Reference ref : ins.getReferencesFrom()) {
                if (ref.getReferenceType().isRead() && ref.getToAddress().isMemoryAddress()) {
                    Varnode node = new Varnode(ref.getToAddress(), loadWidth);
                    int id = storage(node);
                    if (id >= 0x20000000 && id < 0x40000000) {
                        memoryInputs.putIfAbsent(id, node);
                    }
                }
            }
        }
        int operands = memory && !flow.isTerminal() ? ins.getNumOperands() : 0;
        writeOperands(out, ins, mnemonic, operands);
        out.put(ops.length);
        for (PcodeOp op : ops) {
            int type = op.getOpcode();
            boolean injected = expanded.inserted().contains(op);
            var resume = expanded.resumes().get(op);
            Integer returnEnd = expanded.returnEnds().get(op);
            var guard = expanded.guards().get(op);
            var computed = expanded.computed().get(op);
            var returnSites = expanded.returnSites().get(op);
            var dynamic = expanded.dynamic().get(op);
            out.put(type | (injected ? 128 : 0) | (resume != null ? 256 : 0) |
                (returnEnd != null ? 512 : 0) | (guard != null ? 1024 : 0) | (computed != null ? 2048 : 0) |
                (expanded.commits().contains(op) ? 4096 : 0) | (returnSites != null ? 8192 : 0) |
                (dynamic != null ? 16384 : 0));
            if (dynamic != null) {
                runtimeSites.put(new RuntimeLocation(pc, dynamic.key()), dynamic);
                out.wide(dynamic.key());
                out.put(dynamic.models().size());
                for (int model : dynamic.models()) {
                    out.put(model);
                }
                out.put(dynamic.arguments().size());
                for (Varnode argument : dynamic.arguments()) {
                    input(out, argument);
                }
                out.put(dynamic.choices().size());
                for (var choice : dynamic.choices()) {
                    out.put(choice.kind());
                    out.put(choice.model());
                    out.put(choice.start());
                    out.put(choice.values().size());
                    for (long value : choice.values()) {
                        out.wide(value);
                    }
                }
            }
            if (guard != null) {
                out.put(storage(op.getOutput()));
                out.put(guard.end());
                input(out, guard.symbolicFallback());
                out.put(guard.arguments().size());
                for (Varnode argument : guard.arguments()) {
                    input(out, argument);
                }
                continue;
            }
            switch (type) {
                case PcodeOp.BRANCH, PcodeOp.CBRANCH -> {
                    Varnode dest = op.getInput(0);
                    out.put(dest.isConstant() ? 1 : 0);
                    out.put(dest.isConstant() ? (int) dest.getOffset() :
                        indices.getOrDefault(ins.getAddress().getAddressSpace().getOverlayAddress(dest.getAddress()),
                            -1));
                    if (type == PcodeOp.CBRANCH) {
                        input(out, op.getInput(1));
                        if (resume != null) {
                            out.put(resume.fallthrough());
                            out.put(resume.taken());
                        }
                    }
                }
                case PcodeOp.BRANCHIND -> {
                    int at = out.size();
                    out.put(0);
                    for (Reference ref : ins.getReferencesFrom()) {
                        RefType rt = ref.getReferenceType();
                        if (rt.isJump() && rt.isComputed()) {
                            out.put(indices.getOrDefault(ref.getToAddress(), -1));
                        }
                    }
                    out.set(at, out.size() - at - 1);
                }
                case PcodeOp.CALL, PcodeOp.CALLIND -> {
                    if (computed != null) {
                        out.put(computed.size());
                        for (var alternative : computed) {
                            var target = alternative.target();
                            out.put(target.isExternalAddress() ? 1 : 0);
                            out.wide(target.getAddressableWordOffset());
                            out.put(alternative.start());
                        }
                    }
                    if (returnSites != null) {
                        out.put(returnSites.size());
                        for (var site : returnSites) {
                            out.put(site.id());
                            out.put(site.start());
                        }
                    }
                    if (returnEnd != null) {
                        out.put(returnEnd);
                    }
                    call(out, op, ins, fall);
                }
                case PcodeOp.LOAD, PcodeOp.STORE -> {
                    int spaceId = (int) op.getInput(0).getOffset();
                    var space = program.getAddressFactory().getAddressSpace(spaceId);
                    if (space == null || (!space.isMemorySpace() && space.getType() != AddressSpace.TYPE_CONSTANT)) {
                        throw new Unsupported("load/store in " +
                            (space == null ? "unregistered space " + spaceId : space.getName()));
                    }
                    declaredSpaces.add(space);
                    out.put(spaceId);
                    loadsPointers |= type == PcodeOp.LOAD &&
                        op.getOutput().getSize() == program.getDefaultPointerSize();
                    input(out, op.getInput(1));
                    input(out, type == PcodeOp.LOAD ? op.getOutput() : op.getInput(2));
                }
                default -> {
                    if (type == PcodeOp.COPY && op.getInput(0).isConstant() &&
                            op.getInput(0).getSize() == program.getDefaultPointerSize()) {
                        pointers.add(op.getInput(0).getOffset());
                    }
                    out.put(storage(op.getOutput()));
                    input(out, op.getInput(type == PcodeOp.SEGMENTOP ? 2 : 0));
                    input(out, op.getInput(1));
                }
            }
        }
        inGuardedInstruction = false;
    }

    private void writeOperands(Packet out, Instruction ins, String mnemonic, int operands) {
        out.put(operands);
        for (int i = 0; i < operands; i++) {
            Reference ref = ins.getPrimaryReference(i);
            Register pop = mnemonic.equals("POP") ? ins.getRegister(i) : null;
            if (pop != null && pop.getName().contains("BP")) {
                out.put(BLOCKED);
            }
            else if (ref instanceof StackReference sr &&
                    program.getReferenceManager().getReferencedVariable(ref) == null) {
                int prior = sr.getStackOffset();
                if (prior == NO_REFERENCE || prior == BLOCKED) {
                    throw new Unsupported("sentinel-valued existing reference");
                }
                inheritOffset(prior);
                out.put(prior);
            }
            else {
                out.put(ref == null ? NO_REFERENCE : BLOCKED);
            }
            int at = out.size();
            out.put(0);
            for (Object part : ins.getOpObjects(i)) {
                if (part instanceof Register r) {
                    out.put(register(r));
                }
                else if (part instanceof Scalar s) {
                    out.put(0);
                    out.put((int) s.getSignedValue());
                }
            }
            out.set(at, out.size() - at - 1);
        }
    }

    private void operandOnly(Packet out, Instruction instruction) {
        // No control-flow edge targets this synthetic record.
        out.put(-1);          // next
        out.put(OPERANDS_ONLY);
        out.put(-1);          // first attached delay
        out.put(0);           // delay list length
        out.put(0);           // LEA register
        writeOperands(out, instruction, x86 ? instruction.getMnemonicString() : "", instruction.getNumOperands());
        out.put(0);           // no executable P-code
        int access = 0;
        for (PcodeOp op : instruction.getPcode(true)) {
            if (op.getOpcode() == PcodeOp.LOAD) {
                access = op.getOutput().getSize();
            }
            else if (op.getOpcode() == PcodeOp.STORE) {
                access = op.getInput(2).getSize();
            }
        }
        out.put(access);      // Stock uses the last raw LOAD/STORE to size the slot.
    }

    private void delaySlots(Packet out, Instruction ins, Map<Address, Integer> indices,
            Map<Address, Integer> detached, FlowType flow) {
        int first = out.size();
        out.put(-1);
        out.put(0);
        if (!ins.getPrototype().hasDelaySlots()) {
            return;
        }
        int depth = ins.getDelaySlotDepth();
        Address expected = ins.getMaxAddress().next();
        Instruction slot = ins.getNext();
        for (int j = 0; j < depth; j++) {
            if (slot == null || !slot.getMinAddress().equals(expected)) {
                throw new Unsupported("undecoded delay slot");
            }
            Integer index = indices.get(slot.getMinAddress());
            if (index != null) {
                if (j == 0) {
                    out.set(first, index);
                }
                out.put(index);
            }
            else if (j == 0 && !flow.isTerminal() && slot.getNumOperands() != 0) {
                Integer operandIndex = detached.get(slot.getMinAddress());
                if (operandIndex == null) {
                    // Ghidra cannot attach a stack reference to an unowned instruction.
                    throw new Unsupported("unowned nonterminal delay operand");
                }
                out.set(first, operandIndex);
            }
            expected = slot.getMaxAddress().next();
            slot = slot.getNext();
        }
        if (depth == 0) {
            throw new Unsupported("undecoded delay slot");
        }
        out.set(first + 1, out.size() - first - 2);
    }

    private void call(Packet out, PcodeOp op, Instruction ins, Address fall) {
        Address dest = op.getOpcode() == PcodeOp.CALL ? op.getInput(0).getAddress() : null;
        Function target = dest == null ? null : program.getFunctionManager().getFunctionAt(dest);
        if (dest == null) {
            hasIndirectCalls = true;
            input(out, op.getInput(0));
        }
        Integer override = CallDepthChangeInfo.getStackDepthChange(program, ins.getMinAddress());
        out.put(override == null ? Function.UNKNOWN_STACK_DEPTH_CHANGE : override);
        out.put(ins.getLength());
        convention(out, target, dest == null || !dest.equals(fall), dest != null);
    }

    private void convention(Packet out, Function target, boolean clobber, boolean resolvedSite) {
        if (target != null && target.isInline() && (resolvedSite || target.getCallFixup() == null)) {
            // Fixed-size record: kind 2 identifies an inline entry, not a purge.
            out.put(inlineEntries.getOrDefault(target.getEntryPoint(), -1));
            out.put(2);
            out.put(0);
            out.put(0);
            return;
        }
        PrototypeModel model = target == null ? null : target.getCallingConvention();
        if (model == null) {
            model = defaultModel;
        }
        out.put(model.getStackshift());
        out.put((model.getExtrapop() == PrototypeModel.UNKNOWN_EXTRAPOP ? 0 : 1) |
            (injection.indirectReturnId(model) << 2));
        out.put(target != null && target.isStackPurgeSizeValid() ? target.getStackPurgeSize() :
            Function.UNKNOWN_STACK_DEPTH_CHANGE);
        int at = out.size();
        out.put(0);
        if (clobber) {
            Varnode[] result = target != null && target.hasCustomVariableStorage()
                ? target.getReturn().getVariableStorage().getVarnodes()
                : returns.computeIfAbsent(model, m -> {
                    VariableStorage store = m.getReturnLocation(
                        Undefined.getUndefinedDataType(program.getDefaultPointerSize()), program);
                    return store != null && store.isValid() ? store.getVarnodes() : new Varnode[0];
                });
            for (Varnode node : result) {
                out.put(storage(node));
            }
            for (Varnode node : model.getKilledByCallList()) {
                out.put(storage(node));
            }
        }
        out.set(at, out.size() - at - 1);
    }
}
