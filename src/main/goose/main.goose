import os;
import flow;

extern fn stack_binary_stdio();
let MAGIC = 0x33535347;
struct Job { id: i32, words: i32[] }
struct Reply { words: i32[] }

thread_fn worker() {
    loop {
        let job = qget<Job>();
        if job.id < 0 { break; }
        var result: i32[>..] = [job.id];
        analyze(job.words, result);
        if !qput(Reply { copy(result) }) { abort("result queue full"); }
    }
}

fn main() {
    stack_binary_stdio();
    var bytes: u8[>..] = [];
    read_stdin(bytes);
    if bytes.len < 12 || bytes.len > 33554432 || bytes.len % 4 != 0 { abort("bad packet length"); }
    var words: i32[>..] = [];
    for i in bytes.len / 4 {
        let p = i * 4;
        let w = bytes[p] | (bytes[p + 1] as u32 << 8) |
            (bytes[p + 2] as u32 << 16) | (bytes[p + 3] as u32 << 24);
        words.push(w as! i32);
    }
    let count = words[2];
    if words[0] != MAGIC || count < 1 || count > 1024 || words[1] < 1 || words[1] > 64 {
        abort("bad header");
    }
    let n = min(hardware_threads(), min(count, words[1]));
    var ids: i64[>..] = [];
    var out: i32[>..] = [MAGIC, count];
    if n > 1 {
        qlimit<Job>(count + n);
        qlimit<Reply>(count);
        for i in n { ids.push(thread_spawn(worker)); }
    }
    var pos = 3;
    for id: i32 in 0..count {
        if pos >= words.len { abort("missing function length"); }
        let length = words[pos];
        pos++;
        if length < 9 || length > words.len - pos { abort("bad function length"); }
        let input_words = words[pos..pos + length];
        if n > 1 {
            if !qput(Job { id, input_words }) { abort("job queue full"); }
        } else {
            out.push(id);
            analyze(input_words, out);
        }
        pos += length;
    }
    if pos != words.len { abort("trailing input"); }
    if n > 1 {
        for i in n {
            if !qput(Job { -1, [] }) { abort("job queue full"); }
        }
        for i in count {
            let reply = qget<Reply>();
            out.append(reply.words);
        }
        for id in ids { thread_wait(id); }
    }
    write_stdout(bytes_of(out));
    flush_stdout();
}
