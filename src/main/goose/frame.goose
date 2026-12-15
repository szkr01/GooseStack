import packet;
import dictionary;

struct Reference { pc: i32, operand: i32, offset: i32 }
// size 0 is Ghidra's default undefined type, occupying one byte.
// Retain a type identity only for untouched entries from the original database.
struct Slot { offset: i32, size: i32, parameter: bool, original: i32 = -1 }
struct Frame {
    flags: i32, boundary: i32, pointer_size: i32,
    refs: Reference[>..]&, slots: Slot[>..<]&, seen: dictionary<i64, i32>&
}

fn extent(slot: Slot) -> i64 { slot.offset as i64 + max(1, slot.size) }

// Find the last slot starting at or before the cursor, as Stack does when
// finding a containing variable. Candidate storage may overlap until write-back.
fn preceding(slots: const Slot[:], cursor: i64) -> i64 {
    var lo = 0;
    var hi = slots.len;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if slots[mid].offset <= cursor { lo = mid + 1; } else { hi = mid; }
    }
    return lo - 1;
}

fn merge(slots: Slot[>..<]&, next: Slot) {
    let end = extent(next);
    var cursor: i64 = next.offset;
    var first = preceding(slots, cursor);
    if first < 0 || extent(slots[first]) <= cursor { first++; }
    if first == slots.len || slots[first].offset >= end {
        // Ghidra refuses a variable spanning stack offset zero *at creation*.
        if next.offset < 0 && end > 0 { return; }
        slots.push(next);
        var i = slots.len - 1;
        while i > first { slots[i] = slots[i - 1]; i--; }
        slots[first] = next;
        return;
    }
    if max(1, slots[first].size) == max(1, next.size) { return; }
    // Stack advances by the entire length of each hit, even if the access
    // began in its middle. A skipped neighbour remains a separate candidate.
    var last = first;
    var drop = 0;
    loop {
        cursor = max(cursor, slots[last].offset) + max(1, slots[last].size);
        if cursor >= end { break; }
        var hit = preceding(slots, cursor);
        if extent(slots[hit]) <= cursor { hit++; }
        if hit == slots.len || slots[hit].offset >= end { break; }
        for i in last + 1..hit { slots[i - drop] = slots[i]; }
        last = hit;
        drop++;
    }
    let start = min(next.offset, slots[first].offset);
    let length = (max(end, extent(slots[last])) - start) as i32;
    if drop > 0 {
        for i in last + 1..slots.len { slots[i - drop] = slots[i]; }
        slots.pop_n(drop);
    }
    // The intersecting candidates were already removed before Ghidra rejected
    // the combined variable. A later, narrower access must see the empty range.
    if start < 0 && (start as i64) + length > 0 {
        for i in first + 1..slots.len { slots[i - 1] = slots[i]; }
        slots.pop();
        return;
    }
    slots[first] = Slot { start, length, next.parameter };
}

fn record(frame: Frame&, pc: i32, operand: i32, raw: u64, size: i32, primary: i32) {
    if primary == 2147483647 { return; }
    var offset = signed(raw, frame.pointer_size) as! i32;
    if offset < -65536 || offset > 2048 { return; }
    let key = (pc as i64 << 32) + operand;
    if primary != -2147483648 {
        offset = primary;
    } else {
        let prior = frame.seen.get(key);
        if prior {
            offset = prior;
        } else {
            frame.seen.insert(key, offset);
            frame.refs.push(Reference { pc, operand, offset });
        }
    }
    let param = if (frame.flags & 4) != 0 { offset >= frame.boundary } else { offset <= frame.boundary };
    if (frame.flags & (if param { 2 } else { 1 })) == 0 { return; }
    merge(frame.slots, Slot { offset, size, param });
}

fn reference_operand(frame: Frame&, mem: Memory&, words: const i32[:], ins: Instruction, pc: i32, raw: u64) -> bool {
    var pos = ins.operands;
    let target = raw as! i32;
    for operand: i32 in 0..ins.count {
        let primary = words[pos];
        let end = pos + 2 + words[pos + 1];
        pos += 2;
        var total: u32 = 0;
        while pos < end {
            let id = words[pos];
            pos++;
            if id == 0 {
                total += words[pos] as! u32;
                pos++;
            } else {
                let v = read(mem, Input { id });
                if v.kind != STACK { continue; }
                total += v.bits as! u32;
            }
            if total as! i32 == target || (total & 65535) as i32 == target {
                record(frame, pc, operand, raw, ins.access, primary);
                return true;
            }
        }
    }
    return false;
}

fn reference(frame: Frame&, mem: Memory&, words: const i32[:], code: Instruction[:], pc: i32, raw: u64) {
    let ins = code[pc];
    if (ins.flags & 1) != 0 { return; }
    // SLEIGH includes the slot's P-code in its owner. If the owner has no
    // matching operand, Stack associates the reference with the following slot.
    if !reference_operand(frame, mem, words, ins, pc, raw) && ins.delayed >= 0 {
        reference_operand(frame, mem, words, code[ins.delayed], ins.delayed, raw);
    }
}
