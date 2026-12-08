# Eva Numerors: `IEEE754.ml` Drops Rounding Errors Below `2^-53` and on Real-Exact Additions/Subtractions

- **Package:** `179`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (computed `numerors` absolute error intervals exclude the true IEEE-754 rounding error)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml` (`machine_epsilon`, lines 176–181; `machine_delta`, lines 186–193; `elementary`, lines 217–238; `is_linear_exact`/`is_addition_exact`/`is_subtraction_exact`, lines 390–401)
- **Filing text:** [`./filing/179-eva-numerors-ieee754-rounding-error-soundness-issue.md`](./filing/179-eva-numerors-ieee754-rounding-error-soundness-issue.md)
- **Reproducer:** [`./repro/179-eva-numerors-ieee754-rounding-error-soundness.sh`](./repro/179-eva-numerors-ieee754-rounding-error-soundness.sh) ([`179-eva-numerors-ieee754-rounding-error-soundness-threshold.c`](./repro/179-eva-numerors-ieee754-rounding-error-soundness-threshold.c), [`179-eva-numerors-ieee754-rounding-error-soundness-exactness.c`](./repro/179-eva-numerors-ieee754-rounding-error-soundness-exactness.c))
- **Patch:** none (draft issue package; consolidates `Frama-C-verification` GH `#108` and `#109` from `builtins-float-verified/`)

## Diagnosis

### 1. `machine_epsilon` and `machine_delta` threshold bug (GH `#108`)

In `plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml:176–193`, both `machine_epsilon` and `machine_delta` compare `[lower; upper]` against `Typed_float.unit_in_the_last_place_of ~format` (`2^-53` in binary64, `2^-24` in binary32) instead of the smallest positive normal number (`2^-1022` in binary64, `2^-126` in binary32). For any result with magnitude in `[2^-1022, 2^-53)` — such as `1e-20 * 3.0 = 3e-20` — and for subnormals away from `2^-53`, both return 0, so `elementary` omits the rounding error.

For `y = 1e-20 * 3.0`, `numerors` reports `Absolute : [-1.64540185637e-36 .. -1.64540185637e-36]` (propagated input error only), excluding the true absolute error `-3.150034625426241e-36`.

### 2. `is_linear_exact` tests real bounds instead of float bounds (GH `#109`)

In `IEEE754.ml:390–401`, `is_addition_exact` and `is_subtraction_exact` call `is_linear_exact` on `exact l` and `exact r` (the real-value intervals). Floating-point exactness (Sterbenz lemma or zero operand) depends on the floating-point operands (`exact + absolute`), not the real operands.

For `r = 0.1 - (double)0.1f` and `s = 1e10 + r`, `r` has real value 0 but float value `-1.4901161138336505e-09`. Because `exact r = [0. .. 0.]`, `is_addition_exact` returns true and drops the rounding error of `1e10 + r`, claiming `Absolute : [-1.49011611383e-09 .. -1.49011611383e-09]` even though `fl(1e10 + r) == 1e10` (true error 0).

## Proposed Fix

1. Compare against the smallest positive normal number of `format` in `machine_epsilon` (`smallest_normal <= upper`) and `machine_delta` (`lower < smallest_normal`, using the unsigned magnitude bounds from `abs_exact_bounds`).
2. Pass the floating-point intervals (`exact + absolute`) into `is_linear_exact` in `is_addition_exact` and `is_subtraction_exact`.

## Duplicate Search

Checked [`./README.md`](./README.md) (package `55` covers literal parsing in `rational.ml`/`IEEE754.ml`, distinct from `machine_epsilon`/`is_linear_exact`) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicates found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- Both `numerors_threshold.c` and `numerors_exactness.c` produce the exact unsound singleton absolute error intervals on both images.
- `179-eva-numerors-ieee754-rounding-error-soundness.sh` exits 1 on `master` `438c6df4`.
