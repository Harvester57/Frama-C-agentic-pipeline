# [kernel] avoid NaN bounds in Float_interval.backward_add_one

- Source branch: `fix/kernel-fval-backward-add-inf-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/99-kernel-fval-backward-add-inf-crash.patch`](../patches/99-kernel-fval-backward-add-inf-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/float_interval.ml` (lines 795-806),
`Float_interval.Make.backward_add_one` (called by both `Fval.backward_add` and `Fval.backward_sub`)
crashed with `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"` whenever `result` was
finite with lower bound `-DBL_MAX` or `-FLT_MAX` and `other` was `{-inf}` or `{-inf; NaN}` (or
`{+inf}` / `{+inf; NaN}` as the right operand of `backward_sub`).

Because `Cmp.prev_float_ieee` steps `-DBL_MAX`/`-FLT_MAX` down to `-inf`, subtracting `eother = -inf`
produced `-nan`, and `Cmp.le` (total order, where `-nan < -inf < ... < +inf < +nan`) evaluated
`Cmp.le (-nan) (+inf)` to true before passing `(-nan, +inf)` to `FRange.inject`. On architectures
with a positive default NaN, the symmetric `+DBL_MAX`/`+FLT_MAX` with `{+inf}` case hits the same
crash with `-inf .. nan`. The crash is reachable directly from Eva under `-warn-special-float none`
or `-warn-special-float nan`.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <float.h>
#include <math.h>

volatile int nondet;
volatile double any_double;

void main(void) {
  double x = any_double;
  double y = nondet ? -INFINITY : 0.0;
  if ((y == -INFINITY) + ((x + y) == -DBL_MAX) == 2) {
  }
}
```

```sh
frama-c -eva -warn-special-float none repro.c
```

- **Before (also with `-warn-special-float nan`):** crashes with exit status 4 (`Kernel.fatal: Invalid bounds for float interval: -nan .. inf` in `Float_interval.Make.FRange.inject`, called from `backward_add_one`).
- **Expected / after:** finishes cleanly with exit status 0 and the branch dead.

## Change

- In `src/kernel/services/abstract_interp/float_interval.ml`, narrow `other` inside
  `reduced_for_finite_values` with `backward_is_finite ~positive:true prec other` before computing
  the subtracted bounds. An infinite or NaN operand can never produce a finite sum, while NaN
  results (such as `(+inf) + (-inf)`) remain handled independently by `reduced_for_nan` on the
  original unnarrowed `other`.
- Add standalone regression test `tests/misc/fval_backward_add_inf.i`,
  `tests/misc/fval_backward_add_inf.ml`, and
  `tests/misc/oracle/fval_backward_add_inf.0.res.oracle` covering single, double, long double, and
  real precisions, addition and subtraction, singleton and mixed infinite operands, NaN-containing
  results, and exhaustive grid soundness and no-crash checks. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), verified on upstream `master` at `28dbd8c23b` (originally drafted on `382121def1`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p tests/misc` passes cleanly with zero diffs on existing oracles. Stacks cleanly via `git am --3way` with the sibling `float_interval.ml` fix (`fix/kernel-fval-backward-cast-inf`).

- **Standalone OCaml reproducer (10 cases across Single/Double, add/sub, singleton infinity with and without NaN):**
  - Before (`master` `382121def1` and 34.0~beta): all 10 cases abort with `Invalid bounds for float interval: -nan .. inf` (exit 1).
  - After (installed patched `master`): all 10 cases pass (`RESULT: fixed`, exit 0).
- **Pure-C Eva reproducer (`frama-c -eva -warn-special-float none` and `nan`):**
  - Before (`master` `382121def1` and 34.0~beta): crashes with exit status 4 and `Invalid bounds for float interval: -nan .. inf`.
  - After (installed patched `master`): completes cleanly with exit status 0 under both modes.
- **New test on unpatched `master`:** `tests/misc/fval_backward_add_inf.i` fails (11 of 20 targeted
  cases crash; 36 crashes out of 5329 pairs for both `Double` and `Single`); passes with the patch
  (0 crashes and 0 unsound results across all 5329 `Double` and 5329 `Single` add/sub pairs).
- **ptests, default configuration:** `./dev/test.sh -p tests/misc -- -j 2` and
  `./dev/test.sh -p plugins/eva/tests/float -- -j 2` pass with zero diffs on any existing oracle.
- **Z3 5.4.1 (`QF_FPBV`):** verified all three governing lemmas (`unsat`) over the full IEEE 754
  binary32 and binary64 domains (finite sum implies finite operands, finite narrowed bounds never
  produce NaN in subtraction, and `reduce_for_nan` soundness).
- **Not run:** `./dev/check-files.sh -p HEAD~1` could not run in this container image because
  `ocp-indent` and `headache` are not installed; touched files were checked manually for UTF-8, LF
  endings, header preservation, and `ocp-indent` normal indentation. Test suites outside
  `tests/misc` and `plugins/eva/tests/float` were not run.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
