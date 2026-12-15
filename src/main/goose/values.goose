// Abstract P-code values. A stack value is the entry SP plus a modular byte displacement.
import std;
import dictionary;

let UNKNOWN = 0;
let NUMBER = 1;
let STACK = 2;
let CALLEE = 3;
// Each other symbolic base denotes a separate register-relative address space.
let SUSPECT = 4;
let SYMBOL = 5;

// Positive width belongs to a symbolic Varnode, not its destination.
// A negative width distinguishes an unbound hardware-register Varnode.
struct Value { bits: u64, kind: i32, size: i32 = 0 }
struct Input { id: i32, immediate: u64 = 0 }
struct Cell { value: Value, base: i64, size: i32, epoch: i32, written: i32 }
struct Change { key: i64, old: Cell }
struct Span { base: i64, split: i64 = 256, next: i64 = 0 }

fn byte_key(span: Span, index: i64) -> i64 {
    if index < span.split { span.base + index } else { span.next + index - span.split }
}
struct RamPage { offset: u64 = 0, space: i32 = 0 }
fn hash(key: RamPage) -> u64 { return hash(key.offset) ^ hash(key.space); }
struct RamSpace { unit: u64, mask: u64, kind: i32, low: u64, high: u64 }
struct SymbolicPage { offset: u64, kind: i32 }
fn hash(key: SymbolicPage) -> u64 { return hash(key.offset) ^ hash(key.kind); }
struct MappedRegister { offset: u64, space: i32, size: i32 }
fn hash(key: MappedRegister) -> u64 { return hash(key.offset) ^ hash(key.space) ^ hash(key.size); }
struct CallAddress { offset: u64, view: i32 }
fn hash(key: CallAddress) -> u64 { return hash(key.offset) ^ hash(key.view); }
struct Memory {
    big: bool, epoch: i32, saving: bool, next_symbol: i32,
    cells: dictionary<i64, Cell>&, trail: Change[>..<]&, temporary: Change[>..<]&,
    callees: dictionary<CallAddress, i64>&,
    pages: dictionary<RamPage, i64>&, page_addresses: const RamPage[:],
    addressing: dictionary<i32, RamSpace>&, mapped_registers: dictionary<MappedRegister, i32>&,
    ram_initial: dictionary<i64, Value>&, ram_bytes: dictionary<i64, u8>&,
    symbolic_pages: dictionary<SymbolicPage, i64>&,
    missing_ram: bool = false, track_temporary: bool = false, view: i32 = 0
}

fn number(x: u64) -> Value { Value { x, NUMBER } }
fn numeric(value: Value) -> bool { value.kind == NUMBER || value.kind == SUSPECT }
fn width(id: i32) -> i32 { if id < 0 { (-id) & 255 } else { id & 255 } }
fn mask(size: i32) -> u64 {
    if size >= 8 { 0xffffffffffffffff } else { (1 as u64 << (size * 8)) - 1 }
}
fn signed(x: u64, size: i32) -> i64 {
    if size <= 0 || size >= 8 { return x as! i64; }
    let shift = 64 - 8 * size;
    return (x << shift) as! i64 >> shift;
}

// Registers, instruction-local uniques and stack memory have disjoint key ranges.
// Only a complete symbolic write can reconstitute a pointer. Constants can be
// recovered piecemeal, including from an overlapping subregister.
fn load_span(mem: Memory&, span: Span, size: i32, epoch: i32) -> Value {
    let base = span.base;
    if size <= 0 { return Value { .. }; }
    var result = Value { .. };
    var origin = base;
    var version = 0;
    for i in size {
        let cell = mem.cells.get(byte_key(span, i));
        guard cell else { return Value { .. }; }
        if cell.epoch != epoch || cell.value.kind == UNKNOWN { return Value { .. }; }
        if cell.value.kind != NUMBER {
            let stored_size = if cell.value.size < 0 { -cell.value.size } else { cell.value.size };
            let fits = if stored_size == 0 { cell.base == base && cell.size == size } else { stored_size == size };
            if !fits || (i != 0 && (result != cell.value || origin != cell.base || version != cell.written)) {
                return Value { .. };
            }
            result = cell.value;
            origin = cell.base;
            version = cell.written;
        } else {
            if result.kind != UNKNOWN && result.kind != NUMBER { return Value { .. }; }
            let pos = if mem.big { size - i - 1 } else { i };
            // VarnodeContext assembles even vector constants in a Java long.
            // Its shift count wraps every 64 bits, OR-ing overlapping lanes.
            result.bits |= cell.value.bits << (8 * (pos & 7));
            result.kind = NUMBER;
        }
    }
    return result;
}

fn load(mem: Memory&, base: i64, size: i32, epoch: i32) -> Value {
    return load_span(mem, Span { base, .. }, size, epoch);
}

fn store_span(mem: Memory&, span: Span, size: i32, epoch: i32, value: Value) {
    let base = span.base;
    let stored = if symbolic(value) && value.size == 0 { Value { value.bits, value.kind, size } } else { value };
    for i in size {
        let key = byte_key(span, i);
        var cell .= mem.cells.get_or_insert(key, Cell { .. });
        if mem.saving { mem.trail.push(Change { key, cell }); }
        if mem.track_temporary && (key >= 0 && key < 0x200000) {
            mem.temporary.push(Change { key, cell });
        }
        var v = stored;
        if v.kind == NUMBER {
            let pos = if mem.big { size - i - 1 } else { i };
            // splitToBytes uses the same long shift when writing wide values.
            v.bits = (v.bits >> (8 * (pos & 7))) & 255;
        }
        cell = Cell { v, base, size, epoch, mem.epoch };
    }
}

fn store(mem: Memory&, base: i64, size: i32, epoch: i32, value: Value) {
    store_span(mem, Span { base, .. }, size, epoch, value);
}

fn ram_span(mem: Memory&, page: i64, raw: RamPage, offset: i64, size: i32) -> Span {
    let base = page + offset;
    let available = 4096 - offset;
    if size <= available { return Span { base, .. }; }
    let bounds = mem.addressing.get(raw.space);
    guard bounds else { abort("unknown RAM space"); }
    let nextRaw = raw.offset + 4096;
    let next = mem.pages.get_or_insert(RamPage {
        if nextRaw > bounds.mask * bounds.unit + bounds.unit - 1 { 0 } else { nextRaw },
        raw.space
    }, 0x800000 + mem.pages.count * 4096);
    return Span { base, available, next };
}

fn fixed_span(mem: Memory&, id: i32) -> Span {
    let base = (id >> 8) as i64;
    let page = base & ~4095;
    let offset = base - page;
    if offset + width(id) <= 4096 { return Span { base, .. }; }
    return ram_span(mem, page, mem.page_addresses[(page - 0x200000) >> 12], offset, width(id));
}

// Stock shares transient Varnode writes but reads original bytes through
// the instruction's overlay. Compact RAM/probe keys use less than 48 bits.
fn seed_key(mem: Memory&, loc: i64) -> i64 {
    return loc + ((mem.view as i64) << 48);
}

fn ram_initialize(mem: Memory&, id: i32, v: Value) {
    let span = fixed_span(mem, id);
    let size = width(id);
    mem.ram_initial.insert(seed_key(mem, (span.base << 8) + size), v);
    if v.kind != NUMBER { return; }
    for i in size {
        let pos = if mem.big { size - i - 1 } else { i };
        mem.ram_bytes.insert(seed_key(mem, byte_key(span, i)), (v.bits >> (8 * (pos & 7))) as! u8);
    }
}

fn ram_load(mem: Memory&, span: Span, size: i32, check_missing: bool) -> Value {
    let base = span.base;
    let current = load_span(mem, span, size, 0);
    if current.kind != UNKNOWN { return current; }

    // A whole write of an unknown value also replaces the contents. Otherwise
    // Ghidra falls back to original RAM, not a mix of initial and written bytes.
    let first = mem.cells.get(base);
    if first && first.value.kind == UNKNOWN && first.base == base && first.size == size {
        var intact = true;
        for i in 1..size {
            let c = mem.cells.get(byte_key(span, i));
            if !c || c.written != first.written || c.base != base || c.value.kind != UNKNOWN {
                intact = false;
                break;
            }
        }
        if intact { return Value { .. }; }
    }
    let initial = mem.ram_initial.get(seed_key(mem, (base << 8) + size));
    if initial { return initial; }
    if size != 1 && size != 2 && size != 4 && size != 8 { return Value { .. }; }

    // A different-width read can reuse bytes from a trusted read-only cell,
    // but an all-zero value fetched from the image is never a known constant.
    var bits: u64 = 0;
    for i in size {
        let byte = mem.ram_bytes.get(seed_key(mem, byte_key(span, i)));
        if !byte {
            if check_missing { mem.missing_ram = true; }
            return Value { .. };
        }
        let pos = if mem.big { size - i - 1 } else { i };
        bits |= (byte as u64) << (8 * pos);
    }
    return if bits != 0 { number(bits) } else { Value { .. } };
}

fn restore(mem: Memory&, mark: i64) {
    while mem.trail.len > mark {
        let change = mem.trail.pop();
        mem.cells.insert(change.key, change.old);
    }
}

fn read(mem: Memory&, arg: Input) -> Value {
    if arg.id < -256 { return Value { arg.immediate, CALLEE }; }
    if arg.id < 0 { return number(arg.immediate & mask(width(arg.id))); }
    if arg.id == 0 { return Value { .. }; }
    let epoch: i32 = if arg.id >= 0x40000000 { mem.epoch } else { 0 };
    if arg.id >= 0x20000000 && arg.id < 0x40000000 {
        let span = fixed_span(mem, arg.id);
        return ram_load(mem, span, width(arg.id), false);
    }
    let v = load(mem, arg.id >> 8, width(arg.id), epoch);
    // VarnodeContext marks register zero and -1 as suspect on the next
    // instruction. Copies of those values can be read whole but not split.
    if arg.id < 0x20000000 && v.kind == NUMBER && (v.bits == 0 || v.bits == 0xffffffffffffffff) {
        let first = mem.cells.get(arg.id >> 8);
        if first && first.written != mem.epoch { return Value { v.bits, SUSPECT }; }
    }
    if v.kind == UNKNOWN && arg.id < 0x20000000 && width(arg.id) >= 2 {
        return Value { 0, SYMBOL + arg.id, -width(arg.id) };
    }
    return v;
}

fn write(mem: Memory&, id: i32, value: Value) {
    if id <= 0 { return; }
    let epoch: i32 = if id >= 0x40000000 { mem.epoch } else { 0 };
    if id >= 0x20000000 && id < 0x40000000 {
        let span = fixed_span(mem, id);
        store_span(mem, span, width(id), 0, value);
        return;
    }
    if value.kind == UNKNOWN && id < 0x20000000 && width(id) >= 2 {
        // An overwritten register starts a new base. Its previous stores must
        // never be visible through an unrelated value of the same register.
        mem.next_symbol++;
        store(mem, id >> 8, width(id), epoch, Value { 0, mem.next_symbol });
    } else {
        store(mem, id >> 8, width(id), epoch, value);
    }
}

fn symbolic(v: Value) -> bool { v.kind == STACK || v.kind >= SYMBOL }
fn symbolic_page(mem: Memory&, offset: u64, kind: i32) -> i64 {
    // Normal stack offsets use a disjoint, direct-addressed range.
    let signed_offset = offset as! i64;
    if kind == STACK && signed_offset >= -2147483648 && signed_offset <= 2147483647 {
        return -0x1000000000000 + signed_offset;
    }
    // Keep the full offset and symbol identity: a 4 GiB displacement
    // must not load a pointer previously stored at its low 32-bit alias.
    return mem.symbolic_pages.get_or_insert(SymbolicPage { offset, kind },
        -0x10000000 - mem.symbolic_pages.count * 4096);
}

fn symbolic_span(mem: Memory&, pointer: Value, size: i32) -> Span {
    let offset = (pointer.bits & 4095) as i64;
    let page = pointer.bits - offset as u64;
    let base = symbolic_page(mem, page, pointer.kind) + offset;
    let available = 4096 - offset;
    if size <= available { return Span { base, .. }; }
    let next = symbolic_page(mem, page + 4096, pointer.kind);
    return Span { base, available, next };
}

fn boolean(b: bool) -> Value { number(if b { 1 } else { 0 }) }

fn comparison_signed(arg: Input, value: Value) -> i64 {
    let size = width(arg.id);
    // Stock passes through literal and suspect varnodes unchanged. Ordinary
    // reconstructed byte values come from a 0..255 cache, even on signed reads.
    if arg.id < 0 { return arg.immediate as! i64; }
    if size == 1 || value.kind == SUSPECT { return value.bits as! i64; }
    return signed(value.bits, size);
}

// Opcodes are Ghidra PcodeOp values. Operations that cannot preserve a
// displacement invalidate their output instead of fabricating an address.
fn calculate(op: i32, a: Value, b: Value, left: Input, right: Input, out: i32, sp_size: i32,
        same_register: bool) -> Value {
    let size = width(left.id);
    let unknown = Value { .. };
    if out == 0 { return unknown; }
    // Stock's XOR shortcut compares the input registers themselves.
    // Unresolved memory/unique values do not become zero by sharing storage.
    if op == 26 && same_register { return number(0); }
    if op == 1 { return a; }
    if op == 67 {
        // SEGMENTOP explicitly gives an existing symbolic offset the output width.
        return if symbolic(a) && a.size >= 0 { Value { a.bits, a.kind, out } } else { a };
    }
    if op == 20 && a.kind != UNKNOWN && a == b { return number(0); }
    if a.kind == UNKNOWN || a.kind == CALLEE || b.kind == CALLEE { return unknown; }
    let x = a.bits;
    let y = b.bits;
    let m = mask(out);
    if op == 17 || op == 18 {
        if symbolic(a) {
            // Extending an unresolved register creates a named symbolic space.
            // An existing symbol keeps its actual width, even when written to
            // a larger register and subsequently read back through a subregister.
            return if a.size < 0 && -a.size < out { Value { a.bits, a.kind, out } } else { a };
        }
        if op == 18 { return Value { (signed(x, size) as! u64) & m, a.kind }; }
        return Value { x & m, a.kind };
    }
    if numeric(a) {
        if op == 24 { return number((0 - x) & m); }
        if op == 25 { return number(~x & m); }
        if op == 37 { return boolean(x == 0); }
    }
    if b.kind == UNKNOWN { return unknown; }
    if op == 63 {
        if !numeric(b) || out > 8 { return unknown; }
        if symbolic(a) {
            if a.size >= 0 && y == 0 && out == sp_size { return a; }
            return unknown;
        }
        // SymbolicPropogator models even wide constants with a Java long.
        // In particular a high-half SUBPIECE of a 16-byte product shifts by 64.
        return number(((signed(x, size) >> (8 * (y & 7))) as! u64) & m);
    }
    if symbolic(a) || symbolic(b) {
        if symbolic(a) && symbolic(b) {
            if a == b && (op == 27 || op == 28) { return a; }
            return unknown;
        }
        let base = if symbolic(a) { a } else { b };
        let k = if symbolic(a) { y } else { x };
        let actual = if base.size == 0 { out } else if base.size < 0 { -base.size } else { base.size };
        let limit = mask(actual);
        if op == 19 { return Value { (base.bits + k) & limit, base.kind, actual }; }
        if op == 20 && symbolic(a) { return Value { (base.bits - k) & limit, base.kind, actual }; }
        if op == 27 && (base.size < 0 || (k & 1) == 0) { return Value { base.bits & k & limit, base.kind, actual }; }
        if op == 28 && k == 0 { return base; }
        return unknown;
    }
    let suspect = a.kind == SUSPECT || b.kind == SUSPECT;
    let sx = signed(x, size);
    let sign: u64 = 1 as u64 << (8 * min(8, max(1, size)) - 1);
    let shift = y & 63;
    match op {
        11 => boolean(x == y),
        12 => boolean(x != y),
        13 => boolean(comparison_signed(left, a) < comparison_signed(right, b)),
        14 => boolean(comparison_signed(left, a) <= comparison_signed(right, b)),
        15 => boolean(x < y),
        16 => boolean(x <= y),
        19 => Value { (x + y) & m, if suspect && a != b { SUSPECT } else { NUMBER } },
        20 => Value { (x - y) & m, if suspect && a != b { SUSPECT } else { NUMBER } },
        21 => boolean(((x + y) & mask(size)) < x),
        22 => boolean(((x ^ (x + y)) & (y ^ (x + y)) & sign) != 0),
        23 => boolean(((x ^ y) & (x ^ (x - y)) & sign) != 0),
        26 => number((x ^ y) & m),
        27 => {
            // Stock treats suspect constants as swappable inputs, but only a
            // true constant (or symbol) can be the selected base after swapping.
            if a == b { a } else if b.kind == SUSPECT { unknown } else { number(x & y & m) }
        },
        28 => {
            // VarnodeContext swaps numeric arguments, retaining the right
            // operand's space, except that OR with suspect zero taints it.
            let kind = if x == 0 && a.kind == SUSPECT { SUSPECT } else { b.kind };
            Value { (x | y) & m, kind }
        },
        29 => Value { (x << shift) & m, a.kind },
        // Stock uses Java's >> for INT_RIGHT and >>> after signed input
        // recovery for INT_SRIGHT; retain that behavior rather than emulating the opcode names.
        30 => number(((x as! i64 >> shift) as! u64) & m),
        31 => number((sx as! u64 >> shift) & m),
        32 => number((x * y) & m),
        33..37 => {
            // Stock evaluates even INT_DIV/REM using Java's signed long.
            // Only the input reads differ: signed opcodes request sign extension.
            let signed_inputs = op == 34 || op == 36;
            let dividend = if signed_inputs { comparison_signed(left, a) }
                else if left.id < 0 { left.immediate as! i64 } else { x as! i64 };
            let divisor = if signed_inputs { comparison_signed(right, b) }
                else if right.id < 0 { right.immediate as! i64 } else { y as! i64 };
            if divisor == 0 { return unknown; }
            let quotient = op < 35;
            let smallest: i64 = -9223372036854775807 - 1;
            if dividend == smallest && divisor == -1 {
                // Java wraps here; do not emit an overflowing C division.
                return number(if quotient { (smallest as! u64) & m } else { 0 });
            }
            let truncated = dividend / divisor;
            // Goose's % is Euclidean; Java leaves a negative remainder negative.
            let result = if quotient { truncated } else { dividend - truncated * divisor };
            number((result as! u64) & m)
        },
        38 => number(x ^ y),
        39 => number(x & y),
        40 => number(x | y),
        _ => unknown
    }
}
