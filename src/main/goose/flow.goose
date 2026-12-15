import frame;

// A saved path owns a checkpoint in the undo log. Depth-first evaluation makes
// restoration LIFO, so branches do not copy full register files or memory maps.
struct Scope { region: i32, invocation: i32, depth: i32 }
struct Edge { source: i32, target: i32, invocation: i32 }
fn hash(key: Edge) -> u64 {
    return hash((key.invocation as i64 << 32) + key.target) ^ hash(key.source);
}
struct Flow {
    source: i32, pc: i32, resume: i64, epoch: i32, mark: i64, extra: i32, scope: Scope,
    temp_start: i64, temp_count: i64
}

fn committed(mem: Memory&) {
    mem.temporary.pop_n(mem.temporary.len);
}

fn fork(pending: Flow[>..<]&, saved: Change[>..<]&, mem: Memory&, source: i32, pc: i32,
        resume: i64, extra: i32, scope: Scope) {
    if pc < 0 { return; }
    let temp_start = saved.len;
    if resume >= 0 { saved.append(mem.temporary); }
    pending.push(Flow { source, pc, resume, mem.epoch, mem.trail.len, extra, scope,
        temp_start, saved.len - temp_start });
    mem.saving = true;
}

struct CallResult { inline_entry: i32 = -1, return_id: i32 = 0 }

struct CallTarget { kind: i32 = -1, address: u64 }

fn computed_target(mem: Memory&, words: const i32[:], op: Op) -> CallTarget {
    let callee = read(mem, op.a);
    if callee.kind == CALLEE {
        let at = callee.bits as i64;
        var id = Reader { words, at + 4 + words[at + 3] };
        return CallTarget { 1, id.wide() };
    }
    if numeric(callee) { return CallTarget { 0, callee.bits }; }
    return CallTarget { .. };
}

fn computed_fixup(words: const i32[:], op: Op, callee: CallTarget) -> i32 {
    if op.dispatch < 0 || callee.kind < 0 { return -1; }
    var entries = Reader { words, op.dispatch };
    let count = entries.word();
    for i in count {
        let kind = entries.word();
        let target = entries.wide();
        let start = entries.word();
        if callee.kind == kind && callee.address == target { return start; }
    }
    return -1;
}

fn computed_return(words: const i32[:], at: i64, id: i32) -> i32 {
    if at < 0 || id <= 0 { return -1; }
    var sites = Reader { words, at };
    let count = sites.word();
    for i in count {
        let candidate = sites.word();
        let start = sites.word();
        if candidate == id { return start; }
    }
    return -1;
}

fn call(mem: Memory&, sp: i32, words: const i32[:], op: Op) -> CallResult {
    let callee = read(mem, op.a);
    var at = op.data + 2;
    if callee.kind == CALLEE { at = callee.bits as i64; }
    if numeric(callee) {
        let found = mem.callees.get(CallAddress { callee.bits, mem.view });
        if found { at = found; }
    }
    let data = words[at..];
    if data[1] == 2 { return CallResult { data[0], .. }; }
    let result = CallResult { return_id: data[1] >> 2, .. };
    let shift = data[0];
    let fixed = (data[1] & 1) != 0;
    let purge = data[2];
    let override = words[op.data];
    let unknown = 2147483647;
    for i in data[3] { write(mem, data[4 + i], Value { .. }); }
    // Ghidra uses stackshift for fixed extrapop, plus the callee's purge only for
    // variable extrapop. An explicit depth change can resolve an unknown purge.
    if !fixed && purge == unknown && override == unknown {
        if words[op.data + 1] != 1 { write(mem, sp, Value { .. }); }
        return result;
    }
    var delta: i64 = shift;
    if !fixed {
        if purge == unknown { delta = 0; } else { delta += purge; }
    }
    if override != unknown { delta += override; }
    if delta != 0 {
        var v = read(mem, Input { sp });
        v.bits = (v.bits + delta as! u64) & mask(width(sp));
        write(mem, sp, v);
    }
    return result;
}

struct MemoryProbe { address: u64, space: i32, size: i32 }
struct DynamicRequest { pc: i32, key: u64, kind: i32, model: i32, values: u64[] }
struct WalkBudget {
    probes: MemoryProbe[>..]&, requests: DynamicRequest[>..]&,
    inline_limit: bool = false, probe_limit: bool = false
}

fn matching_values(a: const u64[:], b: const u64[:]) -> bool {
    if a.len != b.len { return false; }
    for i in a.len { if a[i] != b[i] { return false; } }
    return true;
}

// -2 means this operation does not need dynamic resolution. -1 means the
// target has no emitted body, or the function must be retried with a new body.
// -3 means a userop was replaced by an empty body.
fn dynamic_body(mem: Memory&, words: const i32[:], op: Op, pc: i32,
        callee: CallTarget, model: i32, budget: WalkBudget&) -> i32 {
    if op.dynamic < 0 { return -2; }
    var data = Reader { words, op.dynamic };
    let key = data.wide();
    let models = data.word();
    var needs_target = false;
    for i in models {
        if data.word() == model { needs_target = true; }
    }
    var values: u64[>..] = [];
    var kind = callee.kind;
    let args = data.word();
    if op.code == 8 {
        if !needs_target || kind < 0 { return -2; }
        values.push(callee.address);
    } else {
        kind = 2;
        for i in args {
            let arg = data.input();
            let v = read(mem, arg);
            if !numeric(v) { return -2; }
            values.push(if arg.id < 0 { arg.immediate } else { v.bits });
        }
    }
    let choices = data.word();
    for i in choices {
        let choice_kind = data.word();
        let choice_model = data.word();
        let start = data.word();
        let count = data.word();
        var same = choice_kind == kind && choice_model == model && count == values.len;
        for k in count {
            let v = data.wide();
            if same && v != values[k] { same = false; }
        }
        if same { return start; }
    }
    for prior in budget.requests {
        if prior.pc == pc && prior.key == key && prior.kind == kind && prior.model == model &&
            matching_values(prior.values, values) { return -1; }
    }
    if budget.requests.len < 512 {
        budget.requests.push(DynamicRequest { pc, key, kind, model, copy(values) });
    }
    return -1;
}

fn access(mem: Memory&, frame: Frame&, words: const i32[:], code: Instruction[:], pc: i32,
        op: Op, budget: WalkBudget&) {
    let addr = read(mem, op.a);
    let size = width(op.b.id);
    if numeric(addr) {
        // Concrete RAM aliases the fixed operands in the input packet. Keep full
        // page addresses as keys, not the low 32 bits of a host pointer.
        let space = op.data as i32;
        let bounds = mem.addressing.get(space);
        guard bounds else { abort("unknown RAM space"); }
        let physical = (addr.bits & bounds.mask) * bounds.unit;
        if bounds.kind == 2 {
            // VarnodeContext reads a varnode in constant space as its own value;
            // a write to such a node has no effect.
            if op.code == 2 { write(mem, op.b.id, number(physical & mask(size))); }
            return;
        }
        if mem.mapped_registers.count > 0 {
            let token = mem.mapped_registers.get(MappedRegister { physical, space, size });
            if token {
                if op.code == 2 { write(mem, op.b.id, read(mem, Input { token })); }
                else { write(mem, token, read(mem, op.b)); }
                return;
            }
        }
        if physical == 0 || physical == 0xffffffff || physical == 0xffffffffffffffff {
            if op.code == 2 { write(mem, op.b.id, Value { .. }); }
            return;
        }
        let offset = (physical & 4095) as i64;
        let key = RamPage { physical - offset as u64, space };
        let page = mem.pages.get_or_insert(key, 0x800000 + mem.pages.count * 4096);
        let span = ram_span(mem, page, key, offset, size);
        if op.code == 3 {
            let v = read(mem, op.b);
            store_span(mem, span, size, 0, v);
        } else {
            let check_missing = bounds.kind == 1 && physical >= bounds.low && physical <= bounds.high;
            let v = ram_load(mem, span, size, check_missing);
            if mem.missing_ram {
                mem.missing_ram = false;
                let probe = MemoryProbe { physical, space, size };
                var seen = false;
                for prior in budget.probes {
                    if prior == probe { seen = true; break; }
                }
                if !seen {
                    if budget.probes.len == 512 { budget.probe_limit = true; }
                    else { budget.probes.push(probe); }
                }
            }
            write(mem, op.b.id, v);
        }
        return;
    }
    if !symbolic(addr) {
        if op.code == 2 { write(mem, op.b.id, Value { .. }); }
        return;
    }
    if addr.kind == STACK { reference(frame, mem, words, code, pc, addr.bits); }
    let span = symbolic_span(mem, addr, size);
    if op.code == 2 {
        var v = load_span(mem, span, size, 0);
        if numeric(v) && (v.bits == 0 || v.bits == 0xffffffffffffffff) {
            v = Value { .. };
        }
        write(mem, op.b.id, v);
    } else {
        let v = read(mem, op.b);
        store_span(mem, span, size, 0, v);
    }
}

// Ghidra permits two identical prototypes before comparing instruction bytes.
// The counters belong to a single fallthrough trace, not to the entire function.
struct Run { prototype: i32 = -1, hash: i32 = 0, count: i32 = 0 }

fn excessive(run: Run&, ins: Instruction) -> bool {
    if run.prototype != ins.prototype {
        run.prototype = ins.prototype;
        run.hash = 0;
        run.count = 0;
    } else if run.hash == 0 {
        run.hash = -1;
    } else if run.hash == -1 || run.hash == ins.byte_hash {
        run.hash = ins.byte_hash;
        run.count++;
    } else {
        run.hash = 0;
        run.count = 0;
    }
    return run.count > 100;
}

fn walk(words: const i32[:], code: Instruction[:], ops: Op[:], entry: i32, sp: i32,
        mem: Memory&, frame: Frame&, depths: i32[:], budget: WalkBudget&) -> bool {
    // Each inline invocation has its own visited set and edge history. Use a
    // shared work stack so a large call graph does not consume the host stack.
    var invocation: i32 = 0;
    var epoch: i32 = 0;
    var fuel = 10000 + ops.len * 64;
    var inlineVisits = dictionary<i64, bool> {};
    var visited: bool[>..] = [];
    visited.resize(code.len, false);
    var edges = dictionary<Edge, bool> {};
    var pending: Flow[>..<] = [];
    var saved: Change[>..<] = [];
    fork(pending, saved, mem, -1, entry, -1, -1, Scope { code[entry].region, 0, 0 });
    while pending.len > 0 {
        let flow = pending.pop();
        restore(mem, flow.mark);
        mem.saving = pending.len != 0;
        // Ghidra keeps instruction-local unique and memory writes in a saved
        // P-code continuation but drops register writes not yet committed.
        for i in flow.temp_count {
            let change = saved[flow.temp_start + flow.temp_count - i - 1];
            var cell .= mem.cells.get_or_insert(change.key, Cell { .. });
            if mem.saving { mem.trail.push(Change { change.key, cell }); }
            cell = change.old;
        }
        saved.pop_n(flow.temp_count);
        var pc = flow.pc;
        let scope = flow.scope;
        if code[pc].region != scope.region { continue; }
        if !edges.insert(Edge { flow.source, pc, scope.invocation }, true) { continue; }
        var extra = flow.extra;
        let isInline = scope.invocation != 0;
        let traceKey: i64 = scope.invocation as i64 << 32;
        if (if isInline { inlineVisits.contains(traceKey + pc) } else { visited[pc] }) && extra < 0 {
            extra = 0;
        }
        var first = true;
        var run = Run {};
        while pc >= 0 && code[pc].region == scope.region {
            let ins = code[pc];
            mem.view = ins.view;
            committed(mem);
            mem.track_temporary = (ins.flags & 4) != 0;
            if (frame.flags & 32) != 0 && excessive(run, ins) { break; }
            let prior = if isInline { inlineVisits.contains(traceKey + pc) } else { visited[pc] };
            if !prior { extra = -1; }
            epoch++;
            var at = ins.first;
            mem.epoch = epoch;
            if first && flow.resume >= 0 {
                at = flow.resume;
                mem.epoch = flow.epoch;
            }
            if depths.len != 0 {
                let ptr = read(mem, Input { sp });
                if ptr.kind == STACK { depths[pc] = signed(ptr.bits, width(sp)) as! i32; }
            }
            var next = ins.next;
            fuel--;
            if fuel < 0 { return false; }
            while at < ins.end {
                fuel--;
                if fuel < 0 || mem.trail.len > 1000000 { return false; }
                let op = ops[at];
                at++;
                if op.commit {
                    committed(mem);
                } else if op.code == 2 || op.code == 3 {
                    access(mem, frame, words, code, pc, op, budget);
                    if budget.probe_limit { return false; }
                } else if op.code == 4 || op.code == 5 {
                    let cond = read(mem, op.a);
                    let taken = op.code == 4 || (numeric(cond) && cond.bits != 0);
                    if op.data == 1 {
                        // Relative branches address P-code operations within this instruction.
                        if op.dest <= 0 {
                            if op.code == 4 { break; }
                            continue;
                        }
                        let target = min(ins.end, at - 1 + op.dest);
                        if op.code == 5 {
                            if target == ins.end { committed(mem); }
                            let resume = if taken {
                                if op.raw_fall < 0 { at } else { ins.first + op.raw_fall }
                            } else {
                                if op.raw_taken < 0 { target } else { ins.first + op.raw_taken }
                            };
                            fork(pending, saved, mem, pc, pc, resume, extra, scope);
                        }
                        if taken { at = target; }
                    } else {
                        committed(mem);
                        if taken && op.code == 5 {
                            let resume = if op.raw_fall < 0 { at } else { ins.first + op.raw_fall };
                            fork(pending, saved, mem, pc, pc, resume, extra, scope);
                        }
                        fork(pending, saved, mem, pc, op.dest, -1, extra, scope);
                        if taken { next = -1; break; }
                    }
                } else if op.code == 6 {
                    for i in words[op.data] {
                        fork(pending, saved, mem, pc, words[op.data + 1 + i], -1, extra, scope);
                    }
                } else if op.code == 7 || op.code == 8 {
                    if op.code == 7 || numeric(read(mem, op.a)) { committed(mem); }
                    let callee = if op.dispatch >= 0 || op.dynamic >= 0 {
                        computed_target(mem, words, op)
                    } else { CallTarget { .. } };
                    let replacement = computed_fixup(words, op, callee);
                    if replacement >= 0 {
                        at = ins.first + replacement;
                        continue;
                    }
                    let effect = call(mem, sp, words, op);
                    let target = effect.inline_entry;
                    let runtime_body = dynamic_body(mem, words, op, pc, callee, effect.return_id, budget);
                    let upon_return = if runtime_body == -2 {
                        computed_return(words, op.return_dispatch, effect.return_id)
                    } else { runtime_body };
                    if upon_return >= 0 { at = ins.first + upon_return; }
                    else if effect.return_id == 0 && op.dest >= 0 { at = ins.first + op.dest; }
                    if target >= 0 {
                        if scope.depth >= 64 {
                            budget.inline_limit = true;
                            return false;
                        }
                        // Inline traces share the root's slot builder and reference
                        // order, but their register and RAM writes are path-local.
                        invocation++;
                        fork(pending, saved, mem, pc, target, -1, -1,
                            Scope { code[target].region, invocation, scope.depth + 1 });
                        // The stock continuation resumes at the callee's entry,
                        // outside the caller's restricted function body.
                        next = -1;
                        break;
                    }
                } else if op.code == 9 && op.dynamic >= 0 {
                    let body = dynamic_body(mem, words, op, pc, CallTarget { .. }, 0, budget);
                    if body >= 0 { at = ins.first + body; }
                    else if body != -3 { write(mem, op.dest, Value { .. }); }
                } else if op.guard_count != 0 {
                    var arguments = Reader { words, op.data };
                    var ready = true;
                    for i in op.guard_count {
                        if !numeric(read(mem, arguments.input())) { ready = false; break; }
                    }
                    if !ready {
                        let segment = read(mem, op.a);
                        // The segment translation widens the offset to the linear address size.
                        write(mem, op.dest, if symbolic(segment) {
                            Value { segment.bits, segment.kind, width(op.dest) }
                        } else { Value { .. } });
                        at = ins.first + op.raw_fall;
                    }
                } else if op.dest != 0 {
                    let a = read(mem, op.a);
                    let b = read(mem, op.b);
                    let same_register = op.code == 26 && op.a.id > 0 && op.a.id < 0x20000000 &&
                        (op.a.id < 0x10000000 || mem.mapped_registers.count == 0) && op.a.id == op.b.id;
                    let v = calculate(op.code, a, b, op.a, op.b, width(op.dest), width(sp), same_register);
                    write(mem, op.dest, v);
                }
            }
            if ins.lea != 0 && ins.count > 0 {
                let v = read(mem, Input { ins.lea });
                if v.kind == STACK { record(frame, pc, 0, v.bits, ins.access, words[ins.operands]); }
            }
            // Match SymbolicPropogator's short follow-through on re-entered paths.
            if prior && !first {
                extra++;
                if extra >= 16 || (ins.flags & 2) != 0 { break; }
            }
            if isInline {
                inlineVisits.insert(traceKey + pc, true);
                for i in ins.delay_count { inlineVisits.insert(traceKey + words[ins.delay_list + i], true); }
            } else {
                visited[pc] = true;
                for i in ins.delay_count { visited[words[ins.delay_list + i]] = true; }
            }
            first = false;
            pc = next;
        }
    }
    return true;
}

fn analyze(words: const i32[:], result: i32[>..]&) {
    var r = Reader { words, 0 };
    let flags = r.word();
    let sp = r.word();
    let boundary = r.word();
    let entry = r.word();
    let count = r.word();
    var slots: Slot[>..<] = [];
    var refs: Reference[>..] = [];
    var seen = dictionary<i64, i32> {};
    let old = r.word();
    for i in old {
        let offset = r.word();
        let size = r.word();
        merge(slots, Slot { offset, if size < 0 { -size } else { size }, size < 0, i });
    }
    var cells = dictionary<i64, Cell> {};
    var trail: Change[>..<] = [];
    var temporary: Change[>..<] = [];
    var callees = dictionary<CallAddress, i64> {};
    var pages = dictionary<RamPage, i64> {};
    var addressing = dictionary<i32, RamSpace> {};
    var ram_initial = dictionary<i64, Value> {};
    var ram_bytes = dictionary<i64, u8> {};
    var symbolic_pages = dictionary<SymbolicPage, i64> {};
    let context = r.word();
    let context_at = r.at;
    r.at += context as i64 * 3;
    var code: Instruction[>..] = [];
    var ops: Op[>..] = [];
    instructions(r, count, flags, code, ops);
    let spaces = r.word();
    let initial = r.word();
    let initial_at = r.at;
    for i in initial {
        if (flags & 256) != 0 { r.word(); }
        r.word();
        r.input();
    }
    let mapped = r.word();
    var page_addresses: RamPage[>..] = [];
    page_addresses.resize(mapped, RamPage { .. });
    for i in mapped {
        let key = RamPage { r.wide(), r.word() };
        let page = r.word();
        page_addresses[page] = key;
        pages.insert(key, 0x200000 + (page as i64 << 12));
    }
    for i in spaces {
        let id = r.word();
        let unit = r.word() as u64;
        addressing.insert(id, RamSpace { unit, r.wide(), r.word(), r.wide(), r.wide() });
    }
    var mapped_registers = dictionary<MappedRegister, i32> {};
    let aliases = r.word();
    for i in aliases {
        let space = r.word();
        let address = r.wide();
        let token = r.word();
        mapped_registers.insert(MappedRegister { address, space, width(token) }, token);
    }
    let targets = r.word();
    for i in targets {
        let view = if (flags & 256) != 0 { r.word() } else { 0 };
        let address = r.wide();
        callees.insert(CallAddress { address, view }, r.at);
        r.at += 3;
        let killed = r.word();
        r.at += killed;
    }
    if r.at != words.len { abort("bad instruction packet"); }
    var mem = Memory { (flags & 8) != 0, 0, false, 0x30000000, cells, trail, temporary, callees, pages,
        page_addresses, addressing, mapped_registers, ram_initial, ram_bytes, symbolic_pages, .. };
    write(mem, sp, Value { 0, STACK });
    r.at = context_at;
    for i in context {
        let id = r.word();
        write(mem, id, number(r.wide()));
    }
    r.at = initial_at;
    for i in initial {
        mem.view = if (flags & 256) != 0 { r.word() } else { 0 };
        let id = r.word();
        ram_initialize(mem, id, read(mem, r.input()));
    }
    mem.view = 0;
    var frame = Frame { flags, boundary, width(sp), refs, slots, seen };
    var depths: i32[>..] = [];
    if (flags & 16) != 0 { depths.resize(count, 2147483647); }
    // Isolate the reader's borrowed slice from the mutable state passed to walk.
    var payload: i32[>..] = [];
    payload.append(words);
    var probes: MemoryProbe[>..] = [];
    var requests: DynamicRequest[>..] = [];
    var budget = WalkBudget { probes, requests, .. };
    let complete = walk(payload, code, ops, entry, sp, mem, frame, depths, budget);
    if probes.len > 0 {
        result.append([2, probes.len as i32, 0, 0]);
        for probe in probes {
            result.append([probe.space, probe.address as! i32, (probe.address >> 32) as! i32, probe.size]);
        }
        return;
    }
    if requests.len > 0 {
        result.append([4, requests.len as i32, 0, 0]);
        for request in requests {
            result.append([request.pc, request.key as! i32, (request.key >> 32) as! i32,
                request.kind, request.model, request.values.len as i32]);
            for value in request.values {
                result.append([value as! i32, (value >> 32) as! i32]);
            }
        }
        return;
    }
    if !complete {
        result.append([if budget.inline_limit { 3 } else { 1 }, 0, 0, 0]);
        return;
    }
    result.append([0, refs.len as i32, slots.len as i32, depths.len as i32]);
    for ref in refs { result.append([ref.pc, ref.operand, ref.offset]); }
    for slot in slots {
        result.append([slot.offset, slot.size, if slot.parameter { 1 } else { 0 }, slot.original]);
    }
    result.append(depths);
}
