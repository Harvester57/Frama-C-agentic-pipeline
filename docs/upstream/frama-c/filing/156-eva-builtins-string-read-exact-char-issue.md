# [Eva] Builtins_string.read_exact_char truncates periodic offsets above max(from) and non-singleton lengths

<!-- Everything below this line is the issue description. -->

### Summary

In `plugins/eva/src/domains/cvalue/builtins_string.ml`, `read_exact_char` computes `let min = Z.max (the_max_int from) (pos_min_int offset)` and restricts `offset` with `backward_comp_left Rle offset min` instead of rounding `min` up to the smallest element of `offset` greater than or equal to `min`. When scanning periodic offsetmaps, this drops matching offsets strictly above `max(from)`, causing `strlen`, `strnlen`, `strchr`, `memchr`, and ACSL `strlen` (evaluated in `eval_terms.ml` even under `-eva-no-builtins-auto`) to omit valid concrete return values and prove false assertions valid. In addition, the length cap for non-singleton offsets uses `Rlt` with `Z.max start_length modu`, which drops `start_length` itself whenever `start_length >= modu`.

### Steps to reproduce the issue

`repro.c`:

```c
#include <string.h>
#include <__fc_builtin.h>

size_t res_strlen_a;
size_t res_strnlen_a;
char *res_strchr_a;
void *res_memchr_a;

size_t res_strlen_b;
size_t res_strnlen_b;

size_t res_strlen_c;

#ifdef TEST_INT128
size_t res_strlen_128;
size_t res_strnlen_128;
char *res_strchr_128;
#endif

volatile int v;

int main(void) {
  int a[5] = {0x01020300, 0x01020300, 0x01020300, 0x01020300, 0x01020300};
  size_t i = Frama_C_size_t_interval(0, 10);
  res_strlen_a = strlen((char *)a + i);
  res_strnlen_a = strnlen((char *)a + i, 10);
  res_strchr_a = strchr((char *)a + i, 0);
  res_memchr_a = memchr((char *)a + i, 0, 10);

  size_t j = Frama_C_size_t_interval(8, 11);
  res_strlen_b = strlen((char *)a + j);
  res_strnlen_b = strnlen((char *)a + j, 10);
  /*@ check strlen((char *)a + j) <= 3; */
  /*@ check strlen((char *)a + j) == 0; */

  int c[5] = {0x01020304, 0x01020304, 0x01020300, 0x01020300, 0x01020300};
  size_t k = Frama_C_size_t_interval(0, 13);
  res_strlen_c = strlen((char *)c + k);

#ifdef TEST_INT128
  unsigned __int128 w =
    ((unsigned __int128)0x0102030405060708ULL << 64) | 0x0102030405060700ULL;
  unsigned __int128 d[4] = {w, w, w, w};
  size_t m = Frama_C_size_t_interval(16, 25);
  res_strlen_128 = strlen((char *)d + m);
  res_strnlen_128 = strnlen((char *)d + m, 20);
  res_strchr_128 = strchr((char *)d + m, 0);
#endif

  return v ? (int)res_strlen_a : (int)res_strlen_c;
}
```

```sh
frama-c -eva -eva-builtins-auto repro.c
frama-c -eva -eva-builtins-auto -eva-ilevel 2 repro.c
frama-c -machdep gcc_x86_64 -cpp-extra-args="-DTEST_INT128" -eva -eva-builtins-auto repro.c
```

With `-eva-no-builtins-auto -eva-ilevel 2`, the ACSL check `strlen((char *)a + j) == 0` is still reached via `eval_terms.ml`.

### Expected behaviour

In concrete C99 (verified with `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address` on `strlen`, `strchr`, and `memchr`):

- When `i = 9`, the first NUL byte in `a` after `(char *)a + 9` is at `&a[3]` (byte 12), so `strchr` and `memchr` return `&a[3]`.
- When `j = 9`, `strlen((char *)a + 9) == 3`, so `res_strlen_b` and `res_strnlen_b` must include 3 and the check `strlen((char *)a + j) == 0` must remain unknown.
- When `k = 0`, `strlen((char *)c + 0) == 8`, so `res_strlen_c` must be `[0..8]`.
- Under `-machdep gcc_x86_64` with `m` in `[16..25]`, `m = 17` gives `res_strlen_128 == 15` (`[0..15]`) and `res_strchr_128` includes `&d[2]`.

```text
  res_strchr_a ∈ {{ (char *)&a{[0], [1], [2], [3]} }}
  res_memchr_a ∈ {{ NULL ; (void *)&a{[0], [1], [2], [3]} }}
  res_strlen_b ∈ [0..3]
  res_strnlen_b ∈ [0..3]
  res_strlen_c ∈ [0..8]
  res_strlen_128 ∈ [0..15]
  res_strchr_128 ∈ {{ (char *)&d{[1], [2]} }}
```

### Actual behaviour

1. With default flags (`frama-c -eva -eva-builtins-auto repro.c`), `res_strchr_a` and `res_memchr_a` drop `&a[3]`, and `res_strlen_c` drops 8 (`{0; 1; 2; 3; 4; 5; 6; 7}`):

```text
[eva:alarm] repro.c:34: Warning: 
  check got status unknown.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  Frama_C_entropy_source ∈ [--..--]
  res_strlen_a ∈ {0; 1; 2; 3}
  res_strnlen_a ∈ [0..10]
  res_strchr_a ∈ {{ (char *)&a{[0], [1], [2]} }}
  res_memchr_a ∈ {{ NULL ; (void *)&a{[0], [1], [2]} }}
  res_strlen_b ∈ {0; 1; 2; 3}
  res_strnlen_b ∈ {0; 1; 2; 3}
  res_strlen_c ∈ {0; 1; 2; 3; 4; 5; 6; 7}
```

2. With `-eva-ilevel 2` (so `j` is represented as an interval `[8..11]` rather than a small set), `res_strlen_b` and `res_strnlen_b` collapse to `{0}`, and both ACSL checks (including the false `strlen((char *)a + j) == 0`) are marked valid (same even with `-eva-no-builtins-auto`):

```text
[eva:final-states] Values at end of function main:
  Frama_C_entropy_source ∈ [--..--]
  res_strlen_a ∈ [0..3]
  res_strnlen_a ∈ [0..10]
  res_strchr_a ∈ {{ &a + [0..8],0%4 }}
  res_memchr_a ∈ {{ NULL ; &a + [0..8],0%4 }}
  res_strlen_b ∈ {0}
  res_strnlen_b ∈ {0}
  res_strlen_c ∈ [0..7]
[eva:summary] ====== ANALYSIS SUMMARY ======
  Evaluation of the logical properties reached by the analysis:
    Assertions        2 valid     0 unknown     0 invalid      2 total
    Preconditions    12 valid     0 unknown     0 invalid     12 total
```

3. With `-machdep gcc_x86_64 -cpp-extra-args="-DTEST_INT128"`, `res_strlen_128` collapses to `{0}` and `res_strchr_128` drops `&d[2]`:

```text
  res_strlen_128 ∈ {0}
  res_strnlen_128 ∈ [0..20]
  res_strchr_128 ∈ {{ (char *)&d[1] }}
```

The same unsound results occur on both 34.0~beta (Selenium) and master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`Builtins_string.read_exact_char`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `plugins/eva/src/domains/cvalue/builtins_string.ml` (lines 66 to 77 on `438c6df4`), `read_exact_char` computes `min = Z.max (the_max_int from) (pos_min_int offset)` and applies `backward_comp_left Rle offset min`. That truncates `offset` to values `<= min`, discarding the first matching periodic offset `>= min` whenever `min` is not itself congruent to `offset` (for example, `min = 80` bits with `offset = {0, 32, 64, 96, 128}` drops 96). Second, for non-singleton `offset`, line 75 applies `backward_comp_left Rlt length (Z.max start_length modu)`, which excludes `start_length` whenever `start_length >= modu` (such as `start_length = 64` bits and `modu = 32` bits for `c` and `k` in `[0..13]`).

**Fix.** When `offset` is not a singleton (`not (Ival.is_singleton_int offset)`, so `modu >= 1`), round `min` up to the smallest congruent integer via `Z.round_up_to_r ~min ~r:rem ~modu` before `backward_comp_left Rle`, and cap non-singleton lengths with `backward_comp_left Rle length (Z.max start_length (Z.pred modu))`. A merge request follows.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
