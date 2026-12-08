# [e-acsl] guard __gmpq_set_d against non-finite floats

- Source branch: `fix/eacsl-non-finite-float-gmp-set-d` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/104-eacsl-non-finite-float-gmp-set-d.patch`](../patches/104-eacsl-non-finite-float-gmp-set-d.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

When a C float or double variable holds a non-finite value (positive/negative infinity or NaN) at run time and is promoted to a GMP rational inside an ACSL annotation (for example in a comparison with a decimal real literal or a real cast), E-ACSL emits a direct call to `__gmpq_set_d`. Because GMP's `mpq_set_d` cannot represent infinity or NaN, the instrumented program crashes with a raw SIGFPE (exit 136) and no E-ACSL diagnostic.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* repro.c */
int main(void) {
  double d = __builtin_inf();
  /*@ assert d > 0.1; */
  return 0;
}
```

```sh
e-acsl-gcc -c -o repro.gen.c -O repro repro.c
./repro.e-acsl
```

The same crash occurs with negative infinity, NaN, float variants, `(real)d > 0.1`, and `d + 0.1 > 0`.

- **Before:** `./repro.e-acsl` crashes immediately with `Floating point exception` (SIGFPE, exit 136) and no E-ACSL message.
- **Expected / after:** E-ACSL checks finiteness before calling `__gmpq_set_d` and aborts cleanly via `private_abort` (SIGABRT, exit 134) with a diagnostic naming the non-finite value, while short-circuited expressions and pure C floating-point comparisons continue normally.

## Change

- Added RTL wrapper `eacsl_mpq_set_d` in `plugins/e-acsl/share/e-acsl/numerical_model/e_acsl_floating_point.{h,c}` checking `isfinite(d)` before calling `__gmpq_set_d`.
- Routed non-constant float and double assignments to GMP rationals in `Gmp.generic_assign` (`plugins/e-acsl/src/code_generator/gmp.ml`) through the wrapper while leaving finite constants on direct `__gmpq_set_d`.
- Added regression test `plugins/e-acsl/tests/arith/non_finite_float.c` (plus 3 oracles) and updated the 7 existing generated-C oracles where runtime float variables convert to GMP rationals (zero `.res.oracle` changes).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 382121def1):

- **ptests on master (438c6df4):** full `./dev/test.sh -p plugins/e-acsl` passes cleanly with zero unintended diffs.
- **New test on unpatched master:** `plugins/e-acsl/tests/arith/non_finite_float.c` fails in both default and dev configurations (SIGFPE instead of SIGABRT); passes in both with the patch.
- **ptests dev configuration:** `plugins/e-acsl/tests/arith` passes cleanly.
- **Standalone reproducer (8 cases):** flips from 6 of 8 crashing with SIGFPE to all 8 passing (6 clean SIGABRT diagnostics, 2 clean exits).
- **Not run:** `./dev/check-files.sh -p HEAD~1` (lint tools absent in the build container), 32-bit targets, and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
