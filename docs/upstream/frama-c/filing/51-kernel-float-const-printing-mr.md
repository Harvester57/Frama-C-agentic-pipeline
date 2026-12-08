# [kernel] print synthesized CReal constants with exact precision and valid C inf/nan

- Source branch: `fix/kernel-float-const-printing` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/51-kernel-float-const-printing.patch`](../patches/51-kernel-float-const-printing.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Cil_printer.constant` in `src/kernel/services/ast_printing/cil_printer.ml` delegates synthesized floating-point constants without original source text (produced by `-constfold`, `-scf`, or E-ACSL) directly to `Floating_point.pretty`. That formatter prints only 12 significant digits in default mode and emits non-C tokens (inf, -inf, nan, NaN) for non-finite values in all `-float-print` modes:

- Synthesized double constants lose up to five significant decimal digits, so programs pretty-printed under `-constfold` (enabled by default in `e-acsl-gcc`) or `-scf` compute wrong values, and true E-ACSL assertions abort at run time even with `--no-constfold`.
- Folded infinities and NaNs are printed as undeclared C identifiers (such as inf, inff, nan, or NaN), failing both C compilation and Frama-C re-parsing even under `-float-print hex`.

## Reproducer

Host headers on Debian 13 (glibc 2.41, gcc 14.2.0); reproduces on master (438c6df4) and 34.0~beta:

```c
/* fold.c */
#include <stdio.h>
double scale(unsigned char c) { return c * (1.0 / 255.0); }
int main(void) {
  double t = 1.0 / 3.0;
  printf("%a %a\n", scale(255), t);
  return 0;
}
```

```c
/* inf.c */
int main(void) {
  double a = 1.0 / 0.0;
  double c = 0.0 / 0.0;
  return (a > 0) + (c != c);
}
```

```sh
frama-c -machdep gcc_x86_64 -no-frama-c-stdlib -constfold fold.c -print -ocode fold_out.c
gcc fold_out.c -o fold_out && ./fold_out
frama-c -constfold -print inf.c
```

- **Before:** fold_out.c prints 12-digit constants (`0.333333333333`), so `scale(255)` is no longer 1.0 (0x1.ffffffffff735p-1). inf.c prints `double a = inf;` and `double c = -nan;`, which fail C compilation and Frama-C re-parsing.
- **Expected / after:** fold_out prints the exact IEEE 754 doubles (`0x1p+0 0x1.5555555555555p-2`), and inf.c emits valid C constant expressions (`(1.0 / 0.0)`, `(0.0 / 0.0)`) that compile cleanly and re-parse in Frama-C.

## Change

- Added `pretty_c_real` in `src/kernel/services/ast_printing/cil_printer.ml` while leaving `Floating_point.pretty` unchanged for Eva/WP display:
  - Non-finite synthesized constants emit parenthesized constant expressions (`(1.0 / 0.0)`, `(-1.0 / 0.0)`, `(0.0 / 0.0)`) with the suffix matching their float kind in all `-float-print` modes.
  - Finite synthesized constants in default mode keep 12-digit output whenever it round-trips bit-identically under nearest-even rounding (preserving existing oracles), and otherwise increase precision up to 17 significant digits.
- Added regression test `tests/pretty_printing/float_const.c` (plus 2 oracles covering `-constfold` and `-float-print hex` with re-parse). No existing oracle changes.

Disjoint from !43 (#2812) in `cil_printer.ml`.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0, clang 19.1.7), refreshed and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/pretty_printing/float_const.c` passes cleanly (oracles refreshed for commit e2fd4d38).
- **New test on unpatched master:** fails in both configurations (`Cannot resolve variable inf`, truncated 12-digit constants); passes in both with the patch.
- **ptests suites:** pretty_printing, constant_propagation, syntax, e-acsl, and eva/float suites pass with zero diffs on existing oracles.
- **Standalone reproducer (11 cases):** flips from 11 of 11 failing to 11 of 11 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passed on 189053d4a2 (4 files; only oracle lines changed on refresh).
- **Not run:** 32-bit targets and suites outside those listed above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
