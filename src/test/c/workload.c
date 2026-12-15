// Generate 1,200 exported, distinct functions without a C library or a large driver.
// Unsigned arithmetic makes the workload reproducible for all input values.
#if defined(_WIN32)
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

typedef unsigned long long word;

__attribute__((noinline)) static word sum(const volatile word *p, word step) {
    return p[0] + step * p[1];
}

#define SAMPLE(id)                                                          \
    EXPORT word sample_##id(word x, word y, word n) {                        \
        volatile word pair[2] = {x + id, y ^ id};                           \
        for (word i = 0; i < (n & 7); i++) {                               \
            if (pair[0] & 1) {                                             \
                pair[1] += pair[0] ^ (i + id);                             \
            } else {                                                       \
                pair[0] += pair[1] * (id + 1);                             \
            }                                                              \
        }                                                                  \
        return sum(pair, id) + pair[0];                                    \
    }

#define TEN(M, prefix) M(prefix##0) M(prefix##1) M(prefix##2) M(prefix##3) \
    M(prefix##4) M(prefix##5) M(prefix##6) M(prefix##7) M(prefix##8) M(prefix##9)
#define ROW(prefix) TEN(SAMPLE, prefix)
#define BLOCK(p) ROW(p##0) ROW(p##1) ROW(p##2) ROW(p##3) ROW(p##4) \
    ROW(p##5) ROW(p##6) ROW(p##7) ROW(p##8) ROW(p##9)

BLOCK(1) BLOCK(2) BLOCK(3) BLOCK(4) BLOCK(5) BLOCK(6)
BLOCK(7) BLOCK(8) BLOCK(9) BLOCK(10) BLOCK(11) BLOCK(12)
