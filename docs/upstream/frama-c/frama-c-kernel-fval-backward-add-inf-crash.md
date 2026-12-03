# Kernel: `Float_interval.backward_add_one` crashes with `Invalid bounds for float interval: -nan .. inf`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 99 of this folder, drafted on 2026-12-03. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/99-kernel-fval-backward-add-inf-crash-issue.md),
[MR text](./filing/99-kernel-fval-backward-add-inf-crash-mr.md),
[reproducer](./repro/99-kernel-fval-backward-add-inf-crash.sh) with its
[OCaml driver](./repro/99-kernel-fval-backward-add-inf-crash.ml), and
[patch](./patches/99-kernel-fval-backward-add-inf-crash.patch) (validated on `master` `382121def1`).

## Summary

In `src/kernel/services/abstract_interp/float_interval.ml:795-806`,
`Float_interval.Make.backward_add_one` (called by both `Fval.backward_add` and `Fval.backward_sub`)
crashes with `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"` (`Fclib.Log.AbortFatal`)
when:

1. `result` is finite (so line 777 `contains_infinity result` is false) with lower bound `-DBL_MAX`
   or `-FLT_MAX`, making line 799 `Cmp.prev_float_ieee prec bres` step down to `-inf`;
2. `other` is `{-inf}` or `{-inf; NaN}` (`bother = eother = -inf`), so line 802 computes
   `b = F.sub round prec (-inf) (-inf) = -nan` and line 804 computes
   `e = F.sub round prec eres (-inf) = +inf`;
3. Line 805 guards `FRange.inject` with `Cmp.le b e`. Because `Cmp.le` uses `float_compare_total`
   (`src/lib/floating_point/floating_point.c:115`, where `-nan < -inf < ... < +inf < +nan`),
   `Cmp.le (-nan) (+inf)` evaluates to `true` and passes `(-nan, +inf)` into `FRange.inject`.

`Fval.backward_sub` negates `right` (line 815) and delegates to `backward_add`, hitting the exact
same crash whenever `right` is `{+inf}` or `{+inf; NaN}` (or `left` is `{-inf}` or `{-inf; NaN}`)
and `result` has lower bound `-DBL_MAX`/`-FLT_MAX`. On architectures whose default NaN has a
positive sign bit (such as ARM64), the symmetric case (`eres = +DBL_MAX`/`+FLT_MAX`,
`other = {+inf}`) hits `Cmp.le (-inf) (+nan) = true` and crashes with `-inf .. nan`.

The crash is also reachable end-to-end from Eva on a 12-line pure-C program under
`-warn-special-float none` or `-warn-special-float nan` when a single expression narrows `y` to
`{-inf}` and reduces `(x + y) == -DBL_MAX` in the same backward evaluation pass
(for example `if ((y == -INFINITY) + ((x + y) == -DBL_MAX) == 2)`).

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-03) | **crash** (`10 crashes, 0 wrong out of 10 cases` in standalone OCaml reproducer, exit 1; pure-C Eva reproducer aborts with `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"`, exit 4) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-12-03) | **crash**, identical output on both standalone OCaml reproducer (`10 crashes`, exit 1) and pure-C Eva reproducer under `-warn-special-float none` and `nan` (exit 4); `36 crashes` out of `5329` pairs for both `Double` and `Single` in `fval_backward_add_inf.ml` |
| `master` `382121def1` + [`./patches/99-kernel-fval-backward-add-inf-crash.patch`](./patches/99-kernel-fval-backward-add-inf-crash.patch) | **fixed** (`RESULT: fixed`, exit 0 on standalone reproducer; exit 0 on pure-C Eva reproducer under both `none` and `nan`; `0 crashes, 0 unsound` out of `5329` pairs for both `Double` and `Single`) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-03 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md),
[`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and the live
read-only GitLab API for `pub/frama-c` (issues and merge requests, all states):

- `issues?search=backward_add&state=all`: 0 results
- `issues?search=backward_sub&state=all`: 0 results
- `issues?search=backward_add_one&state=all`: 0 results
- `issues?search=float_interval&state=all`: 0 results
- `issues?search=Invalid+bounds+for+float+interval&state=all`: 1 unrelated open issue (`#2832`, overview discussion)
- `merge_requests?state=all` for all five queries: 0 results

No duplicates found.

## Root cause and precision analysis

In `Float_interval.Make.backward_add_one` (`src/kernel/services/abstract_interp/float_interval.ml:774-808`):

- Line 777 returns `` `Value (top prec) `` when `contains_infinity result` or
  `contains_nan other && contains_nan result`. Therefore, on entry to `reduced_for_finite_values`,
  any `FRange.Itv (bres, eres, _)` in `result` has finite bounds `bres` and `eres`.
- `reduced_for_nan` (lines 791-793) is computed independently using the original unnarrowed `other`,
  capturing `NaN` results from `NaN + y` or `(±inf) + (∓inf)`.
- `reduced_for_finite_values` (lines 795-806) previously matched directly on `other`:
  - Because `x + y` can only be finite when both `x` and `y` are finite, infinite or `NaN` values in
    `other` can never contribute to `reduced_for_finite_values`.
  - When `other` was `{-inf}` or `{-inf; NaN}` and `bres = -DBL_MAX` (or `-FLT_MAX`),
    `Cmp.prev_float_ieee prec bres` produced `-inf`, so `F.sub round prec (-inf) (-inf)` returned
    `-nan` while `F.sub round prec eres (-inf)` returned `+inf`.
  - Because `Cmp.le` uses `Fc_float.total_compare` (`float_compare_total`), `-nan < +inf`, so
    `Cmp.le b e` passed `(-nan, +inf)` to `FRange.inject`, triggering `Kernel.fatal`.
  - For `Long_Double` and `Real` (where `F.is_exact prec = false`), `F.prev_float` is the identity,
    so `(-DBL_MAX) - (-inf) = +inf` did not produce `NaN`, but still returned `{+inf}` instead of
    `` `Bottom `` on impossible singleton-infinity additions.
- Narrowing `other` inside `reduced_for_finite_values` via
  `backward_is_finite ~positive:true prec other`:
  - Returns `` `Bottom `` whenever `other` is `NaN`, `{-inf}`, `{+inf}`, `{-inf; NaN}`, or
    `{+inf; NaN}` (even for `Long_Double` and `Real`, via `if Cmp.equal b e && F.is_infinite b` in
    `backward_is_finite`).
  - For `Single` and `Double` (`F.is_exact prec = true`), narrows mixed intervals like `[-inf .. 0.]`
    to `[-MAX .. 0.]`, ensuring `bother` and `eother` are both finite; hence `bres - eother` and
    `eres - bother` can never encounter `∞ - ∞` or `(-∞) - (-∞)` and can never produce `NaN`.
  - For `Long_Double` and `Real` (`F.is_exact prec = false`), `bres` and `eres` stay finite while
    singleton infinities are rejected, so `eother != -inf` and `bother != +inf`, likewise preventing
    `NaN`.
  - Preserves exact handling of `NaN`-containing results because `reduced_for_nan` still reads the
    original `other`.

## Soundness verification

- **Z3 5.4.1 (`QF_FPBV`):** proved all three governing lemmas (`unsat`) over the full IEEE 754
  `Float16`, `Float32` (binary32), and `Float64` (binary64) domains:
  - Lemma 1: `is_finite(x +_RNE y) ==> is_finite(x) /\ is_finite(y)` (`unsat` for `Float16`, `Float32`, `Float64`).
  - Lemma 2: for finite `bres_orig`, `eres_orig`, `bother`, `eother`, neither
    `prev_ieee(bres_orig) -_RTP eother` nor `next_ieee(eres_orig) -_RTN bother` is `NaN`
    (`unsat` for `Float16`, `Float32`, `Float64`).
  - Lemma 4: for non-`NaN` `y`, `is_nan(x +_RNE y)` implies `is_nan(x)` or `(y = +inf /\ x = -inf)`
    or `(y = -inf /\ x = +inf)` (`unsat` for `Float16`, `Float32`, `Float64`).
- **Programmatic OCaml check (`tests/misc/fval_backward_add_inf.ml`):** exhaustively tested `5,329`
  `(other, result)` interval pairs for both `backward_add` and `backward_sub` across `Double` and
  `Single` (including `±inf`, `±MAX`, `next(-MAX)`, `prev(+MAX)`, subnormals, `±0.0`, and `NaN`):
  - Before fix: `36 crashes, 0 unsound` for `Double` and `36 crashes, 0 unsound` for `Single`.
  - After fix: `0 crashes, 0 unsound` for `Double` and `0 crashes, 0 unsound` for `Single`.

## Fix and validation

Patch [`./patches/99-kernel-fval-backward-add-inf-crash.patch`](./patches/99-kernel-fval-backward-add-inf-crash.patch):
one commit (`93bf7f33`) on `master` `382121def1`, 4 files (191 insertions, 3 deletions:
`src/kernel/services/abstract_interp/float_interval.ml`, new `tests/misc/fval_backward_add_inf.i`,
`tests/misc/fval_backward_add_inf.ml`, and `tests/misc/oracle/fval_backward_add_inf.0.res.oracle`,
all new files mode `100644`).

Validated on 2026-12-03 in clean throwaway containers of `framac-eva-audit-trial:382121d`
(`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`):

- **Patch hygiene:** `git am --keep-non-patch` applies cleanly on stock `382121def1`; LF line
  endings; zero file-mode changes (all new files `100644`); stacks cleanly with zero conflicts on
  top of [`./patches/91-kernel-fval-backward-cast-inf.patch`](./patches/91-kernel-fval-backward-cast-inf.patch)
  and passes both `tests/misc/fval_backward_add_inf.i` and `plugins/eva/tests/float` combined.
- **Fail-before / pass-after:** on unpatched `master` `382121def1`, `tests/misc/fval_backward_add_inf.i`
  fails (11 targeted cases crash; `36 crashes` each for `Double` and `Single` in the exhaustive
  grid); passes with the patch (`0 crashes, 0 unsound`).
- **ptests:** `./dev/test.sh -p tests/misc -- -j 2` and
  `./dev/test.sh -p plugins/eva/tests/float -- -j 2` pass with zero diffs on all existing oracles.
- **Standalone reproducer & Eva C trigger:**
  - `99-kernel-fval-backward-add-inf-crash.sh` flips from exit 1 (`10 crashes, 0 wrong out of 10 cases`)
    on both `34.0~beta` and `master` `382121def1` to exit 0 (`RESULT: fixed`) on installed patched
    `master`.
  - Pure-C Eva reproducer flips from exit 4 (`Kernel.fatal`) to exit 0 under both
    `-warn-special-float none` and `-warn-special-float nan`.
- **Not run:** `./dev/check-files.sh -p HEAD~1` (`ocp-indent` and `headache` are not installed in
  `framac-eva-audit-trial:382121d`); UTF-8, LF endings, header preservation, and `ocp-indent` normal
  style were verified manually. Test suites outside `tests/misc` and `plugins/eva/tests/float` were
  not run.

## For the pipeline

This is a real Frama-C Eva crash (`Kernel.fatal`) reachable from C code under
`-warn-special-float none` or `-warn-special-float nan`. Recommended candidate (**YES**, low-risk
3-line fix, stacks cleanly with patch `91`) for the local `opam/` patch queue when synced by the
maintainers.
