/* Real C99 ground-truth oracle for Ival_core verification.
   Compiled with both gcc and clang under -std=c99 (-O2 and -O0) inside
   framac-analysis:latest. Executes concrete C99 operations across all 8
   fixed-width integer types (int8_t, uint8_t, int16_t, uint16_t, int32_t,
   uint32_t, int64_t, uint64_t) on boundary grids plus seeded random values,
   strictly excluding C99 undefined behavior (y == 0, signed MIN / -1, signed
   arithmetic overflow). Emits deterministic line-oriented records to stdout. */

#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

static uint64_t rng_state = UINT64_C(0x9e3779b97f4a7c15);

static uint64_t next_u64(void) {
    uint64_t x = rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_state = x;
    return x * UINT64_C(0x2545F4914F6CDD1D);
}

static bool safe_add_i64(int64_t a, int64_t b, int64_t lo, int64_t hi) {
    if (b > 0 && a > INT64_MAX - b) return false;
    if (b < 0 && a < INT64_MIN - b) return false;
    int64_t s = a + b;
    return s >= lo && s <= hi;
}

static bool safe_sub_i64(int64_t a, int64_t b, int64_t lo, int64_t hi) {
    if (b < 0 && a > INT64_MAX + b) return false;
    if (b > 0 && a < INT64_MIN + b) return false;
    int64_t d = a - b;
    return d >= lo && d <= hi;
}

static bool safe_mul_i64(int64_t a, int64_t b, int64_t lo, int64_t hi) {
    if (a == 0 || b == 0) return true;
    if (a == INT64_MIN || b == INT64_MIN) {
        if (a == 1 && b >= lo && b <= hi) return true;
        if (b == 1 && a >= lo && a <= hi) return true;
        return false;
    }
    if (a > 0) {
        if (b > 0) {
            if (a > INT64_MAX / b) return false;
        } else {
            if (b < INT64_MIN / a) return false;
        }
    } else {
        if (b > 0) {
            if (a < INT64_MIN / b) return false;
        } else {
            if (a < INT64_MAX / b) return false;
        }
    }
    int64_t p = a * b;
    return p >= lo && p <= hi;
}

/* Helper macros for signed fixed-width types (exact non-overflowing C99 ops) */
#define DEFINE_SIGNED_SWEEP(NAME, TYPE, UTYPE, BITS, TMIN, TMAX)               \
static void sweep_##NAME(const TYPE *vals, size_t n) {                         \
    static const int shifts[8] = { 0, 1, 2, 3, 7, 15, 31, 63 };                \
    for (size_t i = 0; i < n; i++) {                                           \
        TYPE a = vals[i];                                                      \
        int64_t ia = (int64_t)a;                                               \
        if (a != (TMIN)) {                                                     \
            TYPE rneg = (TYPE)(-a);                                            \
            printf("UN %s neg %" PRId64 " %" PRId64 "\n", #NAME, ia,           \
                   (int64_t)rneg);                                             \
        }                                                                      \
        {                                                                      \
            TYPE rnot = (TYPE)(~(UTYPE)a);                                     \
            printf("UN %s bnot %" PRId64 " %" PRId64 "\n", #NAME, ia,          \
                   (int64_t)rnot);                                             \
        }                                                                      \
        for (size_t k = 0; k < 8; k++) {                                       \
            int s = shifts[k];                                                 \
            if (s >= (BITS)) continue;                                         \
            if (a >= 0 && ia <= ((int64_t)(TMAX) >> s)) {                      \
                TYPE rshl = (TYPE)((int64_t)a << s);                           \
                printf("BIN %s shl %" PRId64 " %d %" PRId64 "\n", #NAME, ia,   \
                       s, (int64_t)rshl);                                      \
            }                                                                  \
            {                                                                  \
                TYPE rshr = (TYPE)(a >> s);                                    \
                printf("BIN %s shr %" PRId64 " %d %" PRId64 "\n", #NAME, ia,   \
                       s, (int64_t)rshr);                                      \
            }                                                                  \
        }                                                                      \
        for (size_t j = 0; j < n; j++) {                                       \
            TYPE b = vals[j];                                                  \
            int64_t ib = (int64_t)b;                                           \
            if (safe_add_i64(ia, ib, (int64_t)(TMIN), (int64_t)(TMAX))) {      \
                TYPE r = (TYPE)(a + b);                                        \
                printf("BIN %s add %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)r);                             \
            }                                                                  \
            if (safe_sub_i64(ia, ib, (int64_t)(TMIN), (int64_t)(TMAX))) {      \
                TYPE r = (TYPE)(a - b);                                        \
                printf("BIN %s sub %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)r);                             \
            }                                                                  \
            if (safe_mul_i64(ia, ib, (int64_t)(TMIN), (int64_t)(TMAX))) {      \
                TYPE r = (TYPE)(a * b);                                        \
                printf("BIN %s mul %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)r);                             \
            }                                                                  \
            if (b != 0 && !(a == (TMIN) && b == (TYPE)(-1))) {                 \
                TYPE q = (TYPE)(a / b);                                        \
                TYPE m = (TYPE)(a % b);                                        \
                printf("BIN %s div %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)q);                             \
                printf("BIN %s rem %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)m);                             \
            }                                                                  \
            {                                                                  \
                TYPE randv = (TYPE)((UTYPE)a & (UTYPE)b);                      \
                TYPE rorv  = (TYPE)((UTYPE)a | (UTYPE)b);                      \
                TYPE rxorv = (TYPE)((UTYPE)a ^ (UTYPE)b);                      \
                printf("BIN %s band %" PRId64 " %" PRId64 " %" PRId64 "\n",    \
                       #NAME, ia, ib, (int64_t)randv);                         \
                printf("BIN %s bor %" PRId64 " %" PRId64 " %" PRId64 "\n",     \
                       #NAME, ia, ib, (int64_t)rorv);                          \
                printf("BIN %s bxor %" PRId64 " %" PRId64 " %" PRId64 "\n",    \
                       #NAME, ia, ib, (int64_t)rxorv);                         \
            }                                                                  \
            printf("CMP %s lt %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a < b) ? 1 : 0);                                           \
            printf("CMP %s le %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a <= b) ? 1 : 0);                                          \
            printf("CMP %s gt %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a > b) ? 1 : 0);                                           \
            printf("CMP %s ge %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a >= b) ? 1 : 0);                                          \
            printf("CMP %s eq %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a == b) ? 1 : 0);                                          \
            printf("CMP %s ne %" PRId64 " %" PRId64 " %d\n", #NAME, ia, ib,    \
                   (a != b) ? 1 : 0);                                          \
        }                                                                      \
    }                                                                          \
}

/* Helper macros for unsigned fixed-width types (C99 modulo-2^N wrap-around) */
#define DEFINE_UNSIGNED_SWEEP(NAME, TYPE, BITS)                                \
static void sweep_##NAME(const TYPE *vals, size_t n) {                         \
    static const int shifts[8] = { 0, 1, 2, 3, 7, 15, 31, 63 };                \
    for (size_t i = 0; i < n; i++) {                                           \
        TYPE a = vals[i];                                                      \
        uint64_t ua = (uint64_t)a;                                             \
        TYPE rneg = (TYPE)(0u - (uint64_t)a);                                  \
        TYPE rnot = (TYPE)(~ua);                                               \
        printf("UN %s neg %" PRIu64 " %" PRIu64 "\n", #NAME, ua,               \
               (uint64_t)rneg);                                                \
        printf("UN %s bnot %" PRIu64 " %" PRIu64 "\n", #NAME, ua,              \
               (uint64_t)rnot);                                                \
        for (size_t k = 0; k < 8; k++) {                                       \
            int s = shifts[k];                                                 \
            if (s >= (BITS)) continue;                                         \
            TYPE rshl = (TYPE)(ua << s);                                       \
            TYPE rshr = (TYPE)(ua >> s);                                       \
            printf("BIN %s shl %" PRIu64 " %d %" PRIu64 "\n", #NAME, ua, s,    \
                   (uint64_t)rshl);                                            \
            printf("BIN %s shr %" PRIu64 " %d %" PRIu64 "\n", #NAME, ua, s,    \
                   (uint64_t)rshr);                                            \
        }                                                                      \
        for (size_t j = 0; j < n; j++) {                                       \
            TYPE b = vals[j];                                                  \
            uint64_t ub = (uint64_t)b;                                         \
            TYPE radd = (TYPE)((uint64_t)a + (uint64_t)b);                     \
            TYPE rsub = (TYPE)((uint64_t)a - (uint64_t)b);                     \
            TYPE rmul = (TYPE)((uint64_t)a * (uint64_t)b);                     \
            TYPE randv = (TYPE)(a & b);                                        \
            TYPE rorv  = (TYPE)(a | b);                                        \
            TYPE rxorv = (TYPE)(a ^ b);                                        \
            printf("BIN %s add %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME,  \
                   ua, ub, (uint64_t)radd);                                    \
            printf("BIN %s sub %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME,  \
                   ua, ub, (uint64_t)rsub);                                    \
            printf("BIN %s mul %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME,  \
                   ua, ub, (uint64_t)rmul);                                    \
            printf("BIN %s band %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME, \
                   ua, ub, (uint64_t)randv);                                   \
            printf("BIN %s bor %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME,  \
                   ua, ub, (uint64_t)rorv);                                    \
            printf("BIN %s bxor %" PRIu64 " %" PRIu64 " %" PRIu64 "\n", #NAME, \
                   ua, ub, (uint64_t)rxorv);                                   \
            if (b != 0) {                                                      \
                TYPE q = (TYPE)(a / b);                                        \
                TYPE m = (TYPE)(a % b);                                        \
                printf("BIN %s div %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",     \
                       #NAME, ua, ub, (uint64_t)q);                            \
                printf("BIN %s rem %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",     \
                       #NAME, ua, ub, (uint64_t)m);                            \
            }                                                                  \
            printf("CMP %s lt %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a < b) ? 1 : 0);                                           \
            printf("CMP %s le %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a <= b) ? 1 : 0);                                          \
            printf("CMP %s gt %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a > b) ? 1 : 0);                                           \
            printf("CMP %s ge %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a >= b) ? 1 : 0);                                          \
            printf("CMP %s eq %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a == b) ? 1 : 0);                                          \
            printf("CMP %s ne %" PRIu64 " %" PRIu64 " %d\n", #NAME, ua, ub,    \
                   (a != b) ? 1 : 0);                                          \
        }                                                                      \
    }                                                                          \
}

DEFINE_SIGNED_SWEEP(i8, int8_t, uint8_t, 8, INT8_MIN, INT8_MAX)
DEFINE_SIGNED_SWEEP(i16, int16_t, uint16_t, 16, INT16_MIN, INT16_MAX)
DEFINE_SIGNED_SWEEP(i32, int32_t, uint32_t, 32, INT32_MIN, INT32_MAX)
DEFINE_SIGNED_SWEEP(i64, int64_t, uint64_t, 64, INT64_MIN, INT64_MAX)

DEFINE_UNSIGNED_SWEEP(u8, uint8_t, 8)
DEFINE_UNSIGNED_SWEEP(u16, uint16_t, 16)
DEFINE_UNSIGNED_SWEEP(u32, uint32_t, 32)
DEFINE_UNSIGNED_SWEEP(u64, uint64_t, 64)

static void sweep_casts(void) {
    int64_t svals[40] = {
        INT64_MIN, INT64_MIN + 1,
        INT64_C(-4294967297), INT64_C(-4294967296), INT64_C(-4294967295),
        INT64_C(-2147483649), INT64_C(-2147483648), INT64_C(-2147483647),
        INT64_C(-65537), INT64_C(-65536), INT64_C(-65535),
        INT64_C(-32769), INT64_C(-32768), INT64_C(-32767),
        INT64_C(-257), INT64_C(-256), INT64_C(-255),
        INT64_C(-129), INT64_C(-128), INT64_C(-127),
        INT64_C(-13), INT64_C(-7), INT64_C(-2), INT64_C(-1),
        INT64_C(0), INT64_C(1), INT64_C(2), INT64_C(7), INT64_C(13),
        INT64_C(127), INT64_C(128), INT64_C(255), INT64_C(256),
        INT64_C(32767), INT64_C(32768), INT64_C(65535),
        INT64_C(2147483647), INT64_C(2147483648),
        INT64_MAX - 1, INT64_MAX
    };
    for (size_t i = 0; i < 40; i++) {
        int64_t x = svals[i];
        printf("CAST 8 1 %" PRId64 " %" PRId64 "\n", x, (int64_t)(int8_t)x);
        printf("CAST 8 0 %" PRId64 " %" PRIu64 "\n", x, (uint64_t)(uint8_t)x);
        printf("CAST 16 1 %" PRId64 " %" PRId64 "\n", x, (int64_t)(int16_t)x);
        printf("CAST 16 0 %" PRId64 " %" PRIu64 "\n", x, (uint64_t)(uint16_t)x);
        printf("CAST 32 1 %" PRId64 " %" PRId64 "\n", x, (int64_t)(int32_t)x);
        printf("CAST 32 0 %" PRId64 " %" PRIu64 "\n", x, (uint64_t)(uint32_t)x);
        printf("CAST 64 1 %" PRId64 " %" PRId64 "\n", x, (int64_t)(int64_t)x);
        printf("CAST 64 0 %" PRId64 " %" PRIu64 "\n", x, (uint64_t)(uint64_t)x);
    }

    uint64_t uvals[24] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(2), UINT64_C(7), UINT64_C(13),
        UINT64_C(127), UINT64_C(128), UINT64_C(255), UINT64_C(256),
        UINT64_C(32767), UINT64_C(32768), UINT64_C(65535), UINT64_C(65536),
        UINT64_C(2147483647), UINT64_C(2147483648),
        UINT64_C(4294967295), UINT64_C(4294967296),
        UINT64_C(9223372036854775807), UINT64_C(9223372036854775808),
        UINT64_MAX - 1, UINT64_MAX,
        UINT64_C(0x123456789abcdef0),
        UINT64_C(0xfedcba9876543210),
        UINT64_C(0x8000000080000080)
    };
    for (size_t i = 0; i < 24; i++) {
        uint64_t x = uvals[i];
        printf("CAST 8 1 %" PRIu64 " %" PRId64 "\n", x, (int64_t)(int8_t)x);
        printf("CAST 8 0 %" PRIu64 " %" PRIu64 "\n", x, (uint64_t)(uint8_t)x);
        printf("CAST 16 1 %" PRIu64 " %" PRId64 "\n", x, (int64_t)(int16_t)x);
        printf("CAST 16 0 %" PRIu64 " %" PRIu64 "\n", x, (uint64_t)(uint16_t)x);
        printf("CAST 32 1 %" PRIu64 " %" PRId64 "\n", x, (int64_t)(int32_t)x);
        printf("CAST 32 0 %" PRIu64 " %" PRIu64 "\n", x, (uint64_t)(uint32_t)x);
        printf("CAST 64 1 %" PRIu64 " %" PRId64 "\n", x, (int64_t)(int64_t)x);
        printf("CAST 64 0 %" PRIu64 " %" PRIu64 "\n", x, (uint64_t)(uint64_t)x);
    }

    /* Seeded random casts */
    for (size_t i = 0; i < 64; i++) {
        uint64_t u = next_u64();
        int64_t s = (int64_t)u;
        printf("CAST 8 1 %" PRId64 " %" PRId64 "\n", s, (int64_t)(int8_t)s);
        printf("CAST 8 0 %" PRId64 " %" PRIu64 "\n", s, (uint64_t)(uint8_t)s);
        printf("CAST 16 1 %" PRId64 " %" PRId64 "\n", s, (int64_t)(int16_t)s);
        printf("CAST 16 0 %" PRId64 " %" PRIu64 "\n", s, (uint64_t)(uint16_t)s);
        printf("CAST 32 1 %" PRId64 " %" PRId64 "\n", s, (int64_t)(int32_t)s);
        printf("CAST 32 0 %" PRId64 " %" PRIu64 "\n", s, (uint64_t)(uint32_t)s);
        printf("CAST 64 1 %" PRIu64 " %" PRId64 "\n", u, (int64_t)(int64_t)u);
        printf("CAST 64 0 %" PRId64 " %" PRIu64 "\n", s, (uint64_t)(uint64_t)s);
    }

    /* Bit-field extraction (start..stop inclusive) on signed & unsigned 64-bit values */
    static const int ranges[7][2] = {
        {0, 0}, {0, 7}, {4, 11}, {8, 15}, {16, 31}, {0, 31}, {32, 63}
    };
    for (size_t i = 0; i < 40; i++) {
        int64_t x = svals[i];
        uint64_t ux = (uint64_t)x;
        for (size_t k = 0; k < 7; k++) {
            int start = ranges[k][0];
            int stop = ranges[k][1];
            int width = stop - start + 1;
            uint64_t mask = (width == 64) ? UINT64_MAX : ((UINT64_C(1) << width) - 1u);
            uint64_t res = (ux >> start) & mask;
            printf("EXTR %d %d %" PRId64 " %" PRIu64 "\n", start, stop, x, res);
        }
    }
    for (size_t i = 0; i < 24; i++) {
        uint64_t ux = uvals[i];
        for (size_t k = 0; k < 7; k++) {
            int start = ranges[k][0];
            int stop = ranges[k][1];
            int width = stop - start + 1;
            uint64_t mask = (width == 64) ? UINT64_MAX : ((UINT64_C(1) << width) - 1u);
            uint64_t res = (ux >> start) & mask;
            printf("EXTR %d %d %" PRIu64 " %" PRIu64 "\n", start, stop, ux, res);
        }
    }
}

int main(void) {
    int8_t i8_vals[20] = {
        INT8_MIN, INT8_MIN + 1, -65, -64, -17, -7, -3, -2, -1, 0,
        1, 2, 3, 7, 17, 63, 64, INT8_MAX - 1, INT8_MAX, 0
    };
    i8_vals[19] = (int8_t)next_u64();
    sweep_i8(i8_vals, 20);

    uint8_t u8_vals[18] = {
        0, 1, 2, 3, 7, 13, 63, 64, 127, 128, 129, 191, 253, 254, 255,
        0, 0, 0
    };
    for (size_t i = 15; i < 18; i++) u8_vals[i] = (uint8_t)next_u64();
    sweep_u8(u8_vals, 18);

    int16_t i16_vals[20] = {
        INT16_MIN, INT16_MIN + 1, -257, -256, -128, -17, -7, -2, -1, 0,
        1, 2, 7, 17, 127, 255, 256, INT16_MAX - 1, INT16_MAX, 0
    };
    i16_vals[19] = (int16_t)next_u64();
    sweep_i16(i16_vals, 20);

    uint16_t u16_vals[18] = {
        0, 1, 2, 3, 7, 13, 127, 128, 255, 256, 32767, 32768, 65534, 65535,
        0, 0, 0, 0
    };
    for (size_t i = 14; i < 18; i++) u16_vals[i] = (uint16_t)next_u64();
    sweep_u16(u16_vals, 18);

    int32_t i32_vals[20] = {
        INT32_MIN, INT32_MIN + 1, -65536, -32768, -256, -17, -7, -2, -1, 0,
        1, 2, 7, 17, 255, 32767, 65535, INT32_MAX - 1, INT32_MAX, 0
    };
    i32_vals[19] = (int32_t)next_u64();
    sweep_i32(i32_vals, 20);

    uint32_t u32_vals[18] = {
        0u, 1u, 2u, 3u, 7u, 13u, 255u, 65535u, 65536u,
        2147483647u, 2147483648u, 4294967294u, 4294967295u,
        0u, 0u, 0u, 0u, 0u
    };
    for (size_t i = 13; i < 18; i++) u32_vals[i] = (uint32_t)next_u64();
    sweep_u32(u32_vals, 18);

    int64_t i64_vals[22] = {
        INT64_MIN, INT64_MIN + 1,
        INT64_C(-4294967296), INT64_C(-2147483648), INT64_C(-65536),
        INT64_C(-17), INT64_C(-7), INT64_C(-3), INT64_C(-2), INT64_C(-1),
        INT64_C(0), INT64_C(1), INT64_C(2), INT64_C(3), INT64_C(7), INT64_C(17),
        INT64_C(65535), INT64_C(2147483647), INT64_C(4294967295),
        INT64_MAX - 1, INT64_MAX, 0
    };
    i64_vals[21] = (int64_t)next_u64();
    sweep_i64(i64_vals, 22);

    uint64_t u64_vals[20] = {
        UINT64_C(0), UINT64_C(1), UINT64_C(2), UINT64_C(3), UINT64_C(7),
        UINT64_C(13), UINT64_C(255), UINT64_C(65535),
        UINT64_C(2147483647), UINT64_C(4294967295), UINT64_C(4294967296),
        UINT64_C(9223372036854775807), UINT64_C(9223372036854775808),
        UINT64_MAX - 1, UINT64_MAX,
        0, 0, 0, 0, 0
    };
    for (size_t i = 15; i < 20; i++) u64_vals[i] = next_u64();
    sweep_u64(u64_vals, 20);

    sweep_casts();
    return 0;
}
