# [Kernel] Packed struct bit-field layout and designated brace re-initialization diverge from C99, GCC, and Clang

<!-- Everything below this line is the issue description. -->

### Summary

Two default-mode soundness defects in the kernel's struct layout and initializer elaboration (`src/kernel/services/ast_queries/cil.ml` and `src/kernel/internals/typing/cabs2cil.ml`) produce wrong sizes, offsets, bit positions, and initial values compared to GCC and Clang on x86_64:

1. `Cil.offsetOfFieldAcc_GCC` computes bit-field alignment for `packed` structs from `bytesAlignOfField`, which returns 1 byte for every member of a packed struct. As a result, zero-width bit-fields pad only to the next byte instead of the alignment of their declared type, and nonzero bit-fields that span more bytes than their type are pushed to the next byte instead of being packed at the next bit.
2. When a designated brace-enclosed initializer for a subobject follows an earlier element designator inside the same subobject (such as `.b[1] = 5, .b = { 7 }`), `Cabs2cil.doInit` merges the brace initializer on top of the existing `preinit` instead of resetting the subobject, leaving stale values in members that C99/C11 6.7.9p19 zero-initializes.

### Steps to reproduce the issue

1. Packed struct bit-field layout — `packed.c`:

```c
#include <stddef.h>

struct __attribute__((packed)) P1 { char a; int : 0; char b; };
struct __attribute__((packed)) P2 { char a : 3; long long : 0; char b; };
struct __attribute__((packed)) P3 { unsigned char a : 7; unsigned b : 31; unsigned char c : 2; };

struct P1 g1;
struct P3 g3;

int main(void) {
  g1.b = 7;
  g3.c = 3;
  size_t sz1 = sizeof(struct P1);
  size_t ob1 = offsetof(struct P1, b);
  size_t sz2 = sizeof(struct P2);
  size_t ob2 = offsetof(struct P2, b);
  size_t sz3 = sizeof(struct P3);
  unsigned char byte1 = ((unsigned char *)&g1)[1];
  unsigned char c3 = ((unsigned char *)&g3)[4] >> 6;
  /*@ check ok: sz1 == 5 && ob1 == 4 && sz2 == 9 && ob2 == 8 && sz3 == 5 && byte1 == 0 && c3 == 3; */
  return (sz1 == 5 && ob1 == 4 && sz2 == 9 && ob2 == 8 && sz3 == 5 && byte1 == 0 && c3 == 3) ? 0 : 1;
}
```

```sh
gcc -std=c99 packed.c -o packed_gcc && ./packed_gcc
clang -std=c99 packed.c -o packed_clang && ./packed_clang
frama-c -no-unicode -eva packed.c
```

2. Designated brace initializer following an element designator — `desig.c`:

```c
struct I { int a; int b[3]; };
struct P { int x; int y; };
struct Q { struct P p; int z; };

struct I g1 = { .b[1] = 5, .b = { 7 } };
struct Q g2 = { .p.y = 4, .p = { 1 } };
int g3[2][2] = { [0][1] = 6, [0] = { 2 } };

int main(void) {
  struct I l1 = { .b[1] = 5, .b = { 7 } };
  int g1b0 = g1.b[0];
  int g1b1 = g1.b[1];
  int g2py = g2.p.y;
  int g3_01 = g3[0][1];
  int l1b1 = l1.b[1];
  /*@ check ok: g1b0 == 7 && g1b1 == 0 && g2py == 0 && g3_01 == 0 && l1b1 == 0; */
  return (g1b0 == 7 && g1b1 == 0 && g2py == 0 && g3_01 == 0 && l1b1 == 0) ? 0 : 1;
}
```

```sh
gcc -std=c99 -Wall desig.c -o desig_gcc && ./desig_gcc
clang -std=c99 -Wall desig.c -o desig_clang && ./desig_clang
frama-c -no-unicode -eva desig.c
```

### Expected behaviour

1. `packed.c`: under GCC and Clang on x86_64 (the ABI modelled by `gcc_x86_64`), a zero-width bit-field pads to the alignment of its declared type even inside a `packed` struct, while nonzero bit-fields in a `packed` struct are placed at the very next bit without byte-spanning padding. Both `gcc -std=c99` and `clang -std=c99` exit 0 with `sz1 = 5`, `ob1 = 4`, `sz2 = 9`, `ob2 = 8`, `sz3 = 5`, `byte1 = 0` (byte 1 of `g1` is padding), and `c3 = 3` (bits 38 to 39 of `P3`). Frama-C should compute those exact values and prove check `ok` valid.
2. `desig.c`: by ISO C99/C11 6.7.9p19, the later designated brace list initializes the entire subobject, zeroing any elements not explicitly listed. Both `gcc -std=c99` and `clang -std=c99` exit 0 with `g1b0 = 7` and `g1b1 = g2py = g3_01 = l1b1 = 0` (and clang emits `-Winitializer-overrides` warnings). Frama-C should compute the same values and prove check `ok` valid.

### Actual behaviour

1. `packed.c`: both `gcc -std=c99` and `clang -std=c99` compile and run cleanly with exit code 0. Frama-C computes wrong sizes, offsets, and bit positions (`sz1 = 2`, `ob1 = 1`, `sz2 = 2`, `ob2 = 1`, `sz3 = 6`, `byte1 = 7`, `c3 = 0`, inserting padding at bits 7 and 39 of `P3`), marking check `ok` invalid (exit 0):

```text
[kernel] Parsing packed.c (with preprocessing)
[kernel:typing:addr-of-packed-field] Warning: 
  taking address of packed member of 'P1' may result in an unaligned pointer value
[kernel:typing:addr-of-packed-field] Warning: 
  taking address of packed member of 'P2' may result in an unaligned pointer value
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g1 IN {0}
  g3 IN {0}
[eva:alarm] packed.c:20: Warning: check 'ok' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  g1.a IN {0}
    .b IN {7}
  g3{.a; .b; .[bits 7 to 7]; .[bits 39 to 39]} IN {0}
    .c IN {3}
    .[bits 42 to 47] IN {0}
  sz1 IN {2}
  ob1 IN {1}
  sz2 IN {2}
  ob2 IN {1}
  sz3 IN {6}
  byte1 IN {7}
  c3 IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 13 statements reached (out of 26): 50% coverage.
  ----------------------------------------------------------------------------
  Some errors and warnings have been raised during the analysis:
    by the Eva analyzer:      0 errors    0 warnings
    by the Frama-C kernel:    0 errors    2 warnings
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

2. `desig.c`: both `gcc -std=c99` and `clang -std=c99` run and exit 0 (clang reports four `-Winitializer-overrides` warnings confirming each brace list overrides the earlier subobject initializer):

```text
desig.c:5:33: warning: initializer overrides prior initialization of this subobject [-Winitializer-overrides]
    5 | struct I g1 = { .b[1] = 5, .b = { 7 } };
      |                                 ^~~~~
desig.c:5:19: note: previous initialization is here
    5 | struct I g1 = { .b[1] = 5, .b = { 7 } };
      |                   ^~~~~~~
desig.c:6:32: warning: initializer overrides prior initialization of this subobject [-Winitializer-overrides]
    6 | struct Q g2 = { .p.y = 4, .p = { 1 } };
      |                                ^~~~~
desig.c:6:19: note: previous initialization is here
    6 | struct Q g2 = { .p.y = 4, .p = { 1 } };
      |                   ^~~~~~
desig.c:7:36: warning: initializer overrides prior initialization of this subobject [-Winitializer-overrides]
    7 | int g3[2][2] = { [0][1] = 6, [0] = { 2 } };
      |                                    ^~~~~
desig.c:7:21: note: previous initialization is here
    7 | int g3[2][2] = { [0][1] = 6, [0] = { 2 } };
      |                     ^~~~~~~
desig.c:10:35: warning: initializer overrides prior initialization of this subobject [-Winitializer-overrides]
   10 |   struct I l1 = { .b[1] = 5, .b = { 7 } };
      |                                   ^~~~~
desig.c:10:21: note: previous initialization is here
   10 |   struct I l1 = { .b[1] = 5, .b = { 7 } };
      |                     ^~~~~~~
4 warnings generated.
```

Frama-C retains every stale prior element value (`g1.b[1] = 5`, `g2.p.y = 4`, `g3[0][1] = 6`, `l1.b[1] = 5`) and marks check `ok` invalid (exit 0):

```text
[kernel] Parsing desig.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g1.a IN {0}
    .b[0] IN {7}
    .b[1] IN {5}
    .b[2] IN {0}
  g2.p.x IN {1}
    .p.y IN {4}
    .z IN {0}
  g3[0][0] IN {2}
    [0][1] IN {6}
    [1][0..1] IN {0}
[eva:alarm] desig.c:16: Warning: check 'ok' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  l1.a IN {0}
    .b[0] IN {7}
    .b[1] IN {5}
    .b[2] IN {0}
  g1b0 IN {7}
  g1b1 IN {5}
  g2py IN {4}
  g3_01 IN {6}
  l1b1 IN {5}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 11 statements reached (out of 19): 58% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

### Contextual information

- Frama-C installation mode: from source (`master` built inside Docker)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Kernel (`Cil.offsetOfFieldAcc_GCC`, `Cabs2cil.doInit`; observed with Eva)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.**

1. **Packed struct bit-fields** (`src/kernel/services/ast_queries/cil.ml`, lines 3244 to 3248 and 3352 to 3385 on `438c6df4c2`): `offsetOfFieldAcc_GCC` computes `ftypeAlign = 8 * bytesAlignOfField ~standard_or_gcc:`Standard fi`, and `bytesAlignOfField` returns 1 whenever the field or enclosing struct carries the `packed` attribute. Consequently:
   - in the `_, Some 0` case (lines 3361 to 3366), `addTrailing sofar.oaFirstFree ftypeAlign` pads only to 8 bits (1 byte) instead of the natural alignment of `fi.ftype`;
   - in the `_, Some wdthis` spanning guard (lines 3370 to 3377), `ftypeAlign = 8` causes any bit-field whose unaligned bit range crosses more bytes than `ftypeBits / 8` (such as a 31-bit `unsigned` starting at bit 7, spanning 5 bytes > 4 bytes) to be pushed to the next byte boundary.
2. **Designated brace re-initialization** (`src/kernel/internals/typing/cabs2cil.ml`, lines 8201 to 8228 and 8262 to 8283 on `438c6df4c2`): when `doInit` enters a non-empty `COMPOUND_INIT initl` for an array (`TArray`) or struct (`TComp`), it passes the existing `preinit` unchanged into the recursive `doInit` call instead of clearing the subobject at `so'.curOff` first (by contrast, the empty-brace `[]` branches on lines 8215 and 8273 already call `setOneInit preinit so'.curOff (empty_preinit ())`).

**Fix.**

1. In `Cil.offsetOfFieldAcc_GCC`, detect whether the bit-field is packed (`Ast_attributes.(contains "packed" fi.fattr || contains "packed" fi.fcomp.cattr)`). For a zero-width bit-field, pad to `8 * bytesAlignOf ~standard_or_gcc:`Standard fi.ftype` (ignoring `packed`); for a nonzero packed bit-field, skip the alignment-boundary spanning check and place it directly at `sofar.oaFirstFree`.
2. In `Cabs2cil.doInit`, before recursing into a non-empty `COMPOUND_INIT` for `TArray` or `TComp`, reset the target subobject in `preinit` via `setOneInit preinit so'.curOff NoInitPre` (or `empty_preinit ()`, emitting `Kernel.wkey_initializer_overrides` when overwriting prior initialization).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
