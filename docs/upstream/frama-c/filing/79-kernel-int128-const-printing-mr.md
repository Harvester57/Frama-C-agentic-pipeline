# [kernel] print __int128 constants without out-of-range LL/ULL suffixes

- Source branch: `fix/kernel-int128-const-printing` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/79-kernel-int128-const-printing.patch`](../patches/79-kernel-int128-const-printing.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Cil_printer.constant` (`src/kernel/services/ast_printing/cil_printer.ml`) printed signed and unsigned 128-bit integer constants with LL and ULL suffixes. Because neither ISO C nor GCC/Clang provides a 128-bit integer literal suffix, whenever `-constfold` (enabled by default in `e-acsl-gcc`) synthesizes a 128-bit constant outside 64-bit range, GCC silently truncates it to 64 bits with only a warning, Clang fails to compile, and Frama-C rejects its own output on re-parse with `Cannot represent the integer`.

## Reproducer

Host headers on Debian 13 (glibc 2.41, gcc 14.2.0, clang 19.1.7); reproduces on master (438c6df4) and 34.0~beta:

```c
/* i128.c */
#include <stdio.h>
int main(void) {
  __int128 v = ((__int128)1 << 100) + 5;
  unsigned __int128 u = ~(unsigned __int128)0;
  printf("%llx %llx | %llx %llx\n",
         (unsigned long long)((unsigned __int128)v >> 64), (unsigned long long)v,
         (unsigned long long)(u >> 64), (unsigned long long)u);
  return 0;
}
```

```sh
frama-c -machdep gcc_x86_64 -no-frama-c-stdlib -constfold i128.c -print -ocode i128_out.c
gcc i128_out.c -o i128_out && ./i128_out
frama-c -machdep gcc_x86_64 -no-frama-c-stdlib i128_out.c
```

- **Before:** i128_out.c emits 128-bit decimals with LL/ULL suffixes; i128_out prints truncated 64-bit values (`0 5 | 0 ffffffffffffffff` instead of `1000000000 5 | ffffffffffffffff ffffffffffffffff`), and Frama-C fails to re-parse i128_out.c (exit 1).
- **Expected / after:** i128_out.c compiles cleanly with zero warnings under GCC and Clang, prints the exact 128-bit values, and re-parses cleanly in Frama-C.

## Change

- Added `pretty_int128_constant` in `src/kernel/services/ast_printing/cil_printer.ml`: cast 64-bit-fitting values explicitly to signed or unsigned `__int128` to preserve type, and split out-of-range values (including the minimum signed 128-bit value) into two 64-bit unsigned halves shifted and combined via bit shift and bitwise OR.
- Added regression test `tests/pretty_printing/int128_const.c` (plus oracle) and updated the 2 affected lines in `plugins/e-acsl/tests/constructs/oracle/gen_typedef.0.c`.

Stacks cleanly via `git am --3way` with !43 (#2812) and sibling `cil_printer.ml` fixes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0, clang 19.1.7), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/pretty_printing/int128_const.c plugins/e-acsl/tests/constructs/typedef.c` passes cleanly.
- **New test on unpatched master:** fails with exit 1 (`Cannot represent the integer`); passes with the patch and re-parses idempotently.
- **ptests suites:** the pretty_printing, syntax, and e-acsl suites pass with only the 2 expected lines updated in `gen_typedef.0.c`.
- **Standalone reproducer (4 cases):** flips from 4 of 4 failing (GCC/E-ACSL truncation, Clang error, re-parse error) to 4 of 4 passing with zero warnings.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** 32-bit targets (128-bit integers require 64-bit GCC-like machdeps) and suites outside those listed above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
