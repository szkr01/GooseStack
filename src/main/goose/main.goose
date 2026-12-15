import os;
import flow;

extern fn stack_binary_stdio();
extern fn stack_read_frame_size() -> i32;
extern fn stack_read_frame(data: u8[:]) -> bool;
extern fn stack_write_frame_size(size: i32) -> bool;

let MAGIC = 0x40535347;
let MAX_PACKET = 67108864; // Matches Packet.MAX_BYTES in the Java transport.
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

fn run_frame(bytes: const u8[:]) {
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
    let reply = bytes_of(out);
    if reply.len > MAX_PACKET || !stack_write_frame_size(reply.len as i32) {
        abort("unable to send reply");
    }
    write_stdout(reply);
    flush_stdout();
}

fn main() {
    stack_binary_stdio();
    var bytes: u8[>..] = [];
    loop {
        let size = stack_read_frame_size();
        if size == -1 { break; }
        if size < 12 || size > MAX_PACKET || size % 4 != 0 { abort("bad packet length"); }
        bytes.resize(size, 0);
        if !stack_read_frame(bytes) { abort("truncated packet"); }
        run_frame(bytes);
    }
}
