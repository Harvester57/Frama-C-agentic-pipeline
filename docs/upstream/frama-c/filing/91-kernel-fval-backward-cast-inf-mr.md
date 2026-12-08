# [kernel] preserve infinities in Float_interval.backward_cast

- Source branch: `fix/kernel-fval-backward-cast-inf` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/91-kernel-fval-backward-cast-inf.patch`](../patches/91-kernel-fval-backward-cast-inf.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/float_interval.ml` (lines 1094-1102), when `src` is more
precise than `dst` (for example `Double` cast to `Single`), `Float_interval.backward_cast`
computed the widened bounds unconditionally as:

```ocaml
        let round = F.round_to_precision Near src in
        let b = F.prev_float dst b |> round |> F.next_float src in
        let e = F.next_float dst e |> round |> F.prev_float src in
```

Because `F.prev_float dst (-inf)` saturates at `-inf` while `F.next_float src (-inf)` steps up to
the minimum finite value in `src` (and symmetrically for `+inf`), `-inf` was dropped from the
lower bound and `+inf` from the upper bound. Under `-warn-special-float none` or
`-warn-special-float nan`, Eva could falsely prove assertions such as `d != -INFINITY` or
`d != INFINITY` and drop reachable NULL-pointer dereferences as dead code.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <math.h>

volatile int v;

int main(void) {
  double d1 = v ? -INFINITY : 0.0;
  if ((float)d1 <= -1.0f) {
    /*@ check d1 != -INFINITY; */
    if (d1 == -INFINITY) {
      int *p = 0;
      *p = 1;
    }
  }
  double d2 = v ? INFINITY : 0.0;
  if ((float)d2 >= 1.0f) {
    /*@ check d2 != INFINITY; */
    if (d2 == INFINITY) {
      int *q = 0;
      *q = 1;
    }
  }
  return 0;
}
```

```sh
frama-c -eva -warn-special-float none repro.c
```

- **Before (also with `-warn-special-float nan`):** 0 alarms, both false checks proved valid, 20 of 24 statements reached (both NULL dereferences dropped as dead code).
- **Expected / after:** 2 sure invalid memory access alarms (`\valid(p)` and `\valid(q)`), 0 valid and 2 unknown checks, 24 of 24 statements reached.

## Change

- `src/kernel/services/abstract_interp/float_interval.ml`: in the `cmp > 0` branch of
  `backward_cast`, keep `Cst.neg_infinity src` when `Cmp.is_neg_infinity b` and
  `Cst.pos_infinity src` when `Cmp.is_pos_infinity e`. Finite bounds (such as `-FLT_MAX` and
  `+FLT_MAX`) and opposite-sign infinities (such as lower bound `+inf` when testing equality with
  `+inf`, which must still include finite doubles overflowing to single-precision `+inf`) continue
  to use the existing formula.
- `plugins/eva/tests/float/fval_test.ml`: add `test_backward_cast` testing soundness of
  `Fval.backward_cast` across precision combinations (`Double`/`Single`, `Single`/`Double`,
  identical precisions, and `Long_Double`), covering infinities, `+-FLT_MAX`, overflow thresholds,
  subnormals, signed zeros, and NaN.
- `plugins/eva/tests/float/backward_cast_inf.c` (with oracles for `-warn-special-float none` and
  `-warn-special-float nan`): end-to-end Eva regression test covering inequality guards, equality
  with `+-INFINITY` (preserving both true infinities and finite overflowing doubles), finite
  `+-FLT_MAX` bounds still excluding infinities, and `long double` casts. No existing oracle
  changes.

## Soundness

- **Z3 4.13.3 SMT proof (`QF_FPBV`):** verified six lemmas (all `unsat`) over all IEEE 754
  binary64 values and all binary32 interval bounds under total order (`-0.0 < +0.0`), establishing
  lower-bound soundness, upper-bound soundness, and interval well-formedness (`b' <= e'`).
- **Programmatic `Fval` check (`fval_test.ml`):** fails with 168 witness failures on unpatched
  `master` and passes with 0 failures after the fix across all tested precision pairs.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), verified on upstream `master` at `28dbd8c23b` (originally drafted on `382121def1`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p plugins/eva/tests/float` passes cleanly with zero diffs on existing oracles. Stacks cleanly via `git am --3way` with the sibling `float_interval.ml` fix (`fix/kernel-fval-backward-add-inf-crash`).

- **Standalone reproducer (`91-kernel-fval-backward-cast-inf.c` with `-eva -warn-special-float none`):**
  - Before (`master` `382121def1` and `34.0~beta`): 0 alarms, 2 false checks valid, 20 of 24
    statements reached (`RESULT: bug present`, exit 1).
  - After (installed patched `master`): 2 sure invalid memory access alarms, 0 valid and 2 unknown
    checks, 24 of 24 statements reached (`RESULT: fixed`, exit 0).
- **New tests on unpatched `master`:** `plugins/eva/tests/float/fval_test.i` fails (168
  `BUG BWD_CAST` lines) and `plugins/eva/tests/float/backward_cast_inf.c` fails (86 diff lines
  across both configurations); both pass with the patch.
- **ptests:** `./dev/test.sh -p plugins/eva/tests/float` (default configuration) passes completely
  with zero diffs on existing oracles; `backward_cast_inf.c` also passes under `-c equality` and
  `-c octagon`.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 5 file(s)` with `ocp-indent` 1.9.0 and
  `headache` 1.08 in the scratch container).
- **Not run:** `make default-tests` outside `plugins/eva/tests/float`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
