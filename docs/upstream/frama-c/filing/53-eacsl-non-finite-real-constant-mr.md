# [e-acsl] reject non-finite floating-point constants as not yet supported

- Source branch: `fix/eacsl-non-finite-real-constant` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/53-eacsl-non-finite-real-constant.patch`](../patches/53-eacsl-non-finite-real-constant.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

When an ACSL annotation contains a suffixed floating-point literal that overflows its format (such as 1e40f, 1e400d, or 0x1p2000d), `Logic_utils.parse_float` constructs a real constant whose lower, upper, and nearest bounds are all infinity. Both `Interval.infer_term` in `interval.ml` and `Translate_terms.constant_to_exp_old` in `translate_terms.ml` check only whether the lower and upper bounds are equal, without verifying finiteness.

Because infinity compares equal to itself in OCaml, E-ACSL emits a non-finite `CReal` constant:

- In float comparisons, the generated C prints bare `inf` (even with `-float-print hex`), causing `e-acsl-gcc` compilation to fail with an undeclared identifier error.
- In rational contexts (such as `0.1 < 1e40f`), E-ACSL passes infinity to `__gmpq_set_d`, which raises SIGFPE (exit 136) at run time even if the kernel printer emits a valid C infinity expression.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* non_finite.c */
int main(void) {
  double x = 0.5;
  /*@ assert x < 1e40f; */
  return 0;
}
```

```c
/* non_finite_gmp.c */
int main(void) {
  /*@ assert 0.1 < 1e40f; */
  return 0;
}
```

```sh
e-acsl-gcc -c -o non_finite.gen.c -O non_finite non_finite.c
frama-c non_finite_gmp.c -e-acsl -then-last -print
```

- **Before:** `e-acsl-gcc -c` fails to compile (`error: 'inf' undeclared`, exit 1), both by default and with `-float-print hex`. On non_finite_gmp.c, E-ACSL passes infinity to `__gmpq_set_d`, which crashes with SIGFPE at run time.
- **Expected / after:** E-ACSL reports the non-finite constant as not yet supported, ignores that annotation cleanly, compiles with exit 0, and continues checking remaining annotations.

## Change

- Guarded the exact-bound real-literal branches in `plugins/e-acsl/src/analyses/interval.ml` and `plugins/e-acsl/src/code_generator/translate_terms.ml` with `Floating_point.is_finite`, calling `Error.not_yet` for non-finite constants. Unsuffixed overflowing reals (such as 1e400) keep distinct lower and upper bounds and remain on the rational path unchanged.
- Added regression test `plugins/e-acsl/tests/arith/non_finite_real.c` (plus 2 oracles) covering 1e40f, 1e400d, 0x1p2000d, mixed rational comparisons, and a subsequent valid assertion. No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/e-acsl/tests/arith/non_finite_real.c` passes cleanly.
- **New test on unpatched master:** fails in both default and dev configurations (`error: 'inf' undeclared`); passes in both with the patch.
- **ptests suites:** full `plugins/e-acsl` default suite passes with zero diffs on existing oracles.
- **Standalone reproducer (5 cases):** flips from 5 of 5 failing to compile to 5 of 5 passing with exit 0.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (5 files).
- **Not run:** 32-bit targets and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
