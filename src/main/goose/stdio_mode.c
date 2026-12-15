#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

void stack_binary_stdio(void) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
}

/* Goose's slice ABI is a pointer and a signed 64-bit element count. */
struct stack_bytes {
    unsigned char *data;
    int64_t len;
};

int32_t stack_read_frame_size(void) {
    unsigned char h[4];
    size_t n = fread(h, 1, 4, stdin);
    if (!n && feof(stdin)) return -1;
    if (n != 4) return -2;
    uint32_t size = (uint32_t)h[0] | (uint32_t)h[1] << 8 |
        (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
    /* main.goose enforces the native frame limit before allocating. */
    return size <= INT32_MAX ? (int32_t)size : -2;
}

bool stack_read_frame(struct stack_bytes s) {
    return fread(s.data, 1, (size_t)s.len, stdin) == (size_t)s.len;
}

bool stack_write_frame_size(int32_t size) {
    uint32_t n = (uint32_t)size;
    unsigned char h[4] = { n & 255, (n >> 8) & 255, (n >> 16) & 255, n >> 24 };
    return fwrite(h, 1, 4, stdout) == 4;
}
