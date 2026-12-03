# Kernel: `Float_interval.backward_cast` drops `-inf` and `+inf` on precision-narrowing casts

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 91 of this folder, drafted on 2026-12-02. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/91-kernel-fval-backward-cast-inf-issue.md),
[MR text](./filing/91-kernel-fval-backward-cast-inf-mr.md),
[reproducer](./repro/91-kernel-fval-backward-cast-inf.sh) with its
[C file](./repro/91-kernel-fval-backward-cast-inf.c), and
[patch](./patches/91-kernel-fval-backward-cast-inf.patch) (validated on `master` `382121def1`).

## Summary

In `src/kernel/services/abstract_interp/float_interval.ml:1094-1102`, when `src` is strictly more
precise than `dst` (e.g., `Double` cast to `Single`), `Float_interval.backward_cast` widens the
target interval bounds via:

```ocaml
let round = F.round_to_precision Near src in
let b = F.prev_float dst b |> round |> F.next_float src in
let e = F.next_float dst e |> round |> F.prev_float src in
```

Because `F.prev_float dst (-inf) = -inf` and `F.next_float Double (-inf) = -DBL_MAX` (and
symmetrically `F.next_float dst (+inf) = +inf` and `F.prev_float Double (+inf) = +DBL_MAX`), this
unsoundly drops `-inf` from the lower bound and `+inf` from the upper bound. Under
`-warn-special-float none` or `-warn-special-float nan`, Eva proves false assertions
(`d1 != -INFINITY`, `d2 != INFINITY`) valid and drops reachable NULL-pointer dereferences as dead
code.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-02) | **unsound** (`0 alarms`, `2 valid 0 unknown`, 20/24 statements; `RESULT: bug present (2 false checks valid, 0 of 2 alarms reported)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-12-02) | **unsound**, identical output under both `-warn-special-float none` and `-warn-special-float nan` (`168` `BUG BWD_CAST` lines in `fval_test.ml`, exit 1) |
| `master` `382121def1` + [`./patches/91-kernel-fval-backward-cast-inf.patch`](./patches/91-kernel-fval-backward-cast-inf.patch) | **fixed** (`2 alarms`, `0 valid 2 unknown`, 24/24 statements; `0` failures in `fval_test.ml`; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2. Concrete C execution verified with
`gcc -O2 -Wall -Wextra` (`d1=-inf (float)d1<=-1.0f: 1 d1==-INFINITY: 1`,
`d2=inf (float)d2>=1.0f: 1 d2==INFINITY: 1`).

## Root cause and precision analysis

In `Float_interval.Make.backward_cast` (`src/kernel/services/abstract_interp/float_interval.ml:1088-1104`),
for `FRange.Itv (b, e, nan)`:

- `cmp = 0` (`src = dst`): returns `` `Value itv `` (exact).
- `cmp < 0` (`src` less precise than `dst`, e.g., `Single <- Double`, `Double <- Long_Double`,
  `Single <- Long_Double`): calls `FRange.inject_after_tighten src ~nan b e`, which rounds `b` Up
  and `e` Down in `src` precision. Sound across all finite values, subnormals, signed zeros,
  infinities, and NaN (0 witness failures across 8,223 intervals for `Single <- Double`).
- `cmp > 0` (`src` more precise than `dst`):
  - For any non-`-inf` lower bound `b` (including finite bounds such as `-FLT_MAX`, `+0.0`,
    subnormals, and `+inf` for `(float)d == +inf`), `p = F.prev_float dst b` satisfies `p < b`
    strictly in total order, so every `src`-precision value `v` with `(dst)v >= b` satisfies
    `v > p`, hence `v >= F.next_float src (round p)`.
  - Specifically for `b = +inf` (`(float)d == INFINITY`): `F.prev_float Single (+inf) = +FLT_MAX`,
    and `F.next_float Double (+FLT_MAX)` retains all finite doubles `>= 3.4028235677973366e+38`
    that overflow to `+inf` when cast to `float`. Guarding `b` only on `Cmp.is_neg_infinity b` (not
    `F.is_infinite b`) is essential so finite overflowing doubles are not dropped.
  - When `b = -inf`, `F.prev_float dst (-inf)` saturates at `-inf` instead of moving strictly below
    `b`, so `F.next_float src (-inf)` steps up to `-MAX_FINITE(src)` and unsoundly excludes `-inf`.
    Symmetrically, when `e = +inf`, `F.next_float dst (+inf)` saturates at `+inf`, and
    `F.prev_float src (+inf)` steps down to `+MAX_FINITE(src)` and unsoundly excludes `+inf`.
  - For `src = Long_Double` in `Fc_float` (`Long_Double <- Single`, `Long_Double <- Double`),
    `Fc_float.is_exact Long_Double = false`, so `next_float`/`prev_float` return their argument
    unchanged and mask the bug. Any exact `Float_sig.S` implementation for `Long_Double` would
    exhibit the same soundness bug without the guard; returning `Cst.neg_infinity src` and
    `Cst.pos_infinity src` keeps the functor sound for all `Float_sig.S` implementations and
    preserves `src` precision.
  - `FRange.NaN` and the `nan` flag are preserved exactly (IEEE 754 float-to-float casts produce
    NaN iff the source operand is NaN).

Other callers of `F.prev_float` / `F.next_float` in `float_interval.ml` (`top_finite`,
`backward_lt`, `backward_gt`, `positive_fmod`, `atan2`, `subdivide`) were inspected and handle
infinities appropriately. `backward_add_one` does not drop infinities like `backward_cast`, but has
a separate `Kernel.fatal` crash when `result` has lower bound `-DBL_MAX`/`-FLT_MAX` and `other` is
`{-inf}` or `{-inf; NaN}` (because `prev_float_ieee` yields `-inf` and `(-inf) - (-inf) = -nan`
satisfies total-order `Cmp.le (-nan) (+inf)`); that crash is tracked separately in package `99`
([`./frama-c-kernel-fval-backward-add-inf-crash.md`](./frama-c-kernel-fval-backward-add-inf-crash.md)).

## Soundness verification

- **Z3 4.13.3 (`QF_FPBV`):** verified six lemmas (all `unsat`) over the full IEEE 754 binary64 and
  binary32 domains under total order (`-0.0 < +0.0`):
  - Lemma A1: for all non-NaN `b32 != -inf` and `v64`, `(float)v64 >= b32 ==> v64 > (double)(prev32 b32)`.
  - Lemma A2: for all non-NaN `e32 != +inf` and `v64`, `(float)v64 <= e32 ==> v64 < (double)(next32 e32)`.
  - Lemma B1/B2: `p64 < v64 ==> next64(p64) <= v64` and `v64 < q64 ==> v64 <= prev64(q64)`.
  - Lemma C1/C2: `(double)(prev32 b32) < (double)b32` for `b32 != -inf` and
    `(double)e32 < (double)(next32 e32)` for `e32 != +inf` (together with B1/B2, guaranteeing
    `b' <= (double)b32 <= (double)e32 <= e'` for every valid interval).
- **Programmatic OCaml check:** tested `Double <- Single` (421 intervals), `Single <- Double`
  (8,223 intervals), identical precisions, and `Long_Double` combinations across infinities,
  `+-FLT_MAX`, overflow thresholds, subnormals, signed zeros, and NaN: `Double <- Single` drops
  from 240 witness failures (168 in `fval_test.ml`'s grid) to 0.

## Fix and validation

Patch [`./patches/91-kernel-fval-backward-cast-inf.patch`](./patches/91-kernel-fval-backward-cast-inf.patch):
one commit (`d3241259`) on `master` `382121def1`, 5 files (379 insertions, 2 deletions:
`src/kernel/services/abstract_interp/float_interval.ml`, `plugins/eva/tests/float/fval_test.ml`,
new `plugins/eva/tests/float/backward_cast_inf.c` and its `.0`/`.1` oracles).

Validated on 2026-12-02 in clean throwaway containers of `framac-eva-audit-trial:382121d`
(`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`):

- **Patch hygiene:** `git apply --check` and `git am --keep-non-patch` apply cleanly on stock
  `382121def1`; LF line endings; zero file-mode changes (all new files `100644`).
- **Fail-before / pass-after:** on unpatched `master` `382121def1`, `fval_test.i` fails with 168
  `BUG BWD_CAST` lines and `backward_cast_inf.c` fails with 86 diff lines across both configs; both
  pass with the patch.
- **ptests:** `./dev/test.sh -p plugins/eva/tests/float` (default config) passes with zero diffs on
  all existing oracles; `backward_cast_inf.c` also passes under `-c equality` and `-c octagon`.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 5 file(s)` with `ocp-indent` 1.9.0 and
  `headache` 1.08 in the ephemeral container).
- **Standalone reproducer:** flips from exit 1 (`RESULT: bug present (2 false checks valid, 0 of 2 alarms reported)`)
  on both `34.0~beta` and unpatched `master` `382121def1` to exit 0 (`RESULT: fixed`) on installed
  patched `master`.

Not run: `make default-tests` outside `plugins/eva/tests/float`.

## Duplicates

Checked [`./README.md`](./README.md), [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md),
and live read-only `pub/frama-c` GitLab API across all states (issues and merge requests) for
`backward_cast`, `Float_interval`, `prev_float`, `next_float`, `fval`, `float_interval`,
`infinity`, `warn-special-float`, `backward cast`, `round_to_precision`, and `FLT_MAX` on
2026-12-02: 0 duplicates found.

## For the pipeline

This is a real Eva soundness bug whenever `-warn-special-float none` or `-warn-special-float nan`
is enabled on C code narrowing `double` to `float`: Eva can falsely discharge assertions and hide
reachable memory-safety bugs as dead code. Recommended candidate (`YES`) for the local `opam/`
patch queue when synced by the maintainers.
