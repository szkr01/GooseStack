import values;

// Instructions share one flat operation array. Variable-length operand lists,
// call metadata and indirect destinations remain in the immutable input.
struct Reader { words: const i32[:], at: i64 }
struct Op {
    code: i32, dest: i32, a: Input, b: Input, data: i64,
    raw_fall: i32 = -1, raw_taken: i32 = -1, guard_count: i32 = 0, dispatch: i64 = -1,
    return_dispatch: i64 = -1, dynamic: i64 = -1, commit: bool = false
}
struct Instruction {
    first: i64, end: i64, next: i32, flags: i32, lea: i32,
    operands: i64, count: i32, access: i32, prototype: i32, byte_hash: i32,
    delayed: i32 = -1, region: i32 = 0, delay_count: i32 = 0, delay_list: i64 = 0, view: i32 = 0
}

fn word(r: Reader&) -> i32 {
    let result = r.words[r.at];
    r.at++;
    return result;
}

fn wide(r: Reader&) -> u64 {
    let lo = r.word() as! u32;
    let hi = r.word() as! u32;
    return lo | (hi as u64 << 32);
}

fn input(r: Reader&) -> Input {
    let id = r.word();
    if id < -511 || id == -256 { abort("bad constant width"); }
    if id < -256 {
        let record_at = r.at;
        r.at += 3;
        let killed = r.word();
        r.at += killed + 2; // External function offset follows the call effect.
        return Input { id, record_at as u64 };
    }
    if id < 0 { return Input { id, r.wide() }; }
    return Input { id };
}

fn instructions(r: Reader&, n: i32, flags: i32, code: Instruction[>..]&, ops: Op[>..]&) {
    for i in n {
        var ins = Instruction { first: ops.len, .. };
        if (flags & 256) != 0 { ins.view = r.word(); }
        if (flags & 128) != 0 { ins.region = r.word(); }
        if (flags & 32) != 0 {
            ins.prototype = r.word();
            ins.byte_hash = r.word();
        }
        ins.next = r.word();
        ins.flags = r.word();
        if (flags & 64) != 0 {
            ins.delayed = r.word();
            ins.delay_count = r.word();
            ins.delay_list = r.at;
            r.at += ins.delay_count;
        }
        ins.lea = r.word();
        ins.count = r.word();
        ins.operands = r.at;
        for j in ins.count {
            r.word(); // existing primary reference
            let length = r.word();
            r.at += length;
        }
        let count = r.word();
        for j in count {
            let tag = r.word();
            let kind = tag & 127;
            var op = Op { code: kind, commit: (tag & 4096) != 0, .. };
            if (tag & 16384) != 0 {
                op.dynamic = r.at;
                r.wide(); // Stable path through the instruction and its compiler snippets.
                let models = r.word();
                r.at += models;
                let args = r.word();
                for k in args { r.input(); }
                let choices = r.word();
                for k in choices {
                    r.at += 3;
                    let values = r.word();
                    r.at += values * 2;
                }
            }
            op.data = r.at;
            match kind {
                2..4 => {
                    op.data = r.word();
                    op.a = r.input();
                    op.b = r.input();
                    // Use the last memory access from the original instruction.
                    if (tag & 128) == 0 { ins.access = width(op.b.id); }
                },
                4..6 => {
                    op.data = r.word();
                    op.dest = r.word();
                    if kind == 5 {
                        op.a = r.input();
                        if (tag & 256) != 0 {
                            op.raw_fall = r.word();
                            op.raw_taken = r.word();
                        }
                    }
                },
                6 => {
                    let targets = r.word();
                    r.at += targets;
                },
                7..9 => {
                    if (tag & 2048) != 0 {
                        op.dispatch = r.at;
                        let choices = r.word();
                        r.at += choices * 4;
                    }
                    if (tag & 8192) != 0 {
                        op.return_dispatch = r.at;
                        let choices = r.word();
                        r.at += choices * 2;
                    }
                    op.dest = if (tag & 512) != 0 { r.word() } else { -1 };
                    if kind == 8 { op.a = r.input(); }
                    op.data = r.at;
                    r.at += 5;
                    let killed = r.word();
                    r.at += killed;
                },
                _ => {
                    op.dest = r.word();
                    if (tag & 1024) != 0 {
                        op.raw_fall = r.word();
                        op.a = r.input();
                        op.guard_count = r.word();
                        op.data = r.at;
                        for k in op.guard_count { r.input(); }
                    } else {
                        op.a = r.input();
                        op.b = r.input();
                    }
                }
            }
            ops.push(op);
        }
        if (ins.flags & 8) != 0 { ins.access = r.word(); }  // detached delay operands only
        ins.end = ops.len;
        code.push(ins);
    }
}
