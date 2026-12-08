# [e-acsl] round rational casts to double and float to nearest-even

- Source branch: `fix/eacsl-rational-cast-double-rounding` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/52-eacsl-rational-cast-double-rounding.patch`](../patches/52-eacsl-rational-cast-double-rounding.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Gmp.Q.add_cast` in `plugins/e-acsl/src/code_generator/gmp.ml` translates ACSL casts from mathematical reals to double and float by calling `__gmpq_get_d` (and narrowing the double result to float for single-precision casts). GMP's `mpq_get_d` always truncates toward zero regardless of the active rounding mode, violating ACSL Section 2.2.5 (IEEE 754 round-to-nearest-even) and additionally introducing double rounding for float casts.

As a result, valid assertions such as `d == (double)0.1` abort at run time, while false assertions such as `(double)0.1 < 0.1` or comparisons against the truncated double pass silently without any warning.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* rational_cast.c */
int main(void) {
  double d = 0.1;
  double d_below = 0x1.9999999999999p-4;
  /*@ assert true_eq: d == (double)0.1; */
  /*@ assert false_eq: d_below == (double)0.1; */
  /*@ assert false_lt: (double)0.1 < 0.1; */
  float f = 16777218.0f;
  /*@ assert true_f_dr: f == (float)16777217.0000000001; */
  return 0;
}
```

```sh
e-acsl-gcc --keep-going -c -o rational_cast.gen.c -O rational_cast rational_cast.c
./rational_cast.e-acsl
```

- **Before:** both true assertions (true_eq and true_f_dr) fail at run time, while both false assertions (false_eq and false_lt) pass silently with no warning for double casts.
- **Expected / after:** the two true assertions hold and the two false assertions fail at run time, matching IEEE 754 round-to-nearest-even in a single rounding step.

## Change

- Declared exported RTL builtins `eacsl_mpq_get_d` and `eacsl_mpq_get_f` in `e_acsl_gmp_api.h` and implemented them in `e_acsl_floating_point.c` via a shared exact integer-division helper, handling zero, sign, ties-to-even, subnormals, exponent carry, underflow to signed zero, and overflow to infinity in a single rounding step.
- Updated `Gmp.Q.add_cast` in `plugins/e-acsl/src/code_generator/gmp.ml` to emit calls to those RTL builtins for double and float targets, removing the obsolete double-rounding warning.
- Added regression test `plugins/e-acsl/tests/arith/rational_cast.c` (plus 2 oracles) and refreshed the 5 existing E-ACSL oracles referencing `__gmpq_get_d` or the removed warning (gen_rte, gen_rationals, rationals, and gen_functions 0 and 1).

Stacks cleanly via `git am --3way` with the real-constant parsing fix (`fix/eacsl-real-constants`) in either order.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), rebased and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** full `./dev/test.sh -p plugins/e-acsl` passes cleanly with only the 5 expected existing oracle updates.
- **New test on unpatched master:** `plugins/e-acsl/tests/arith/rational_cast.c` fails in both default and dev configurations (aborting with exit 134 on `d == (double)0.1`); passes in both with the patch.
- **ptests dev configuration:** both `rationals.c` and `rational_cast.c` pass.
- **Standalone reproducer (7 cases):** flips from 7 of 7 failing (5 true aborting, 2 false passing) to 7 of 7 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passed on 189053d4a2 (11 files; only oracle lines changed on rebase to 438c6df4).
- **Not run:** 32-bit targets and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
