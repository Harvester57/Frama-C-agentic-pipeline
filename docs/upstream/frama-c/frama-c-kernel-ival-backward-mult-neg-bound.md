# Kernel: `Ival.backward_mult_int_left` passes `Z.one` instead of `Z.minus_one` to `backward_mult_neg_left` when `right` straddles zero

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 89 of this folder, drafted on 2026-11-30. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/89-kernel-ival-backward-mult-neg-bound-issue.md),
[MR text](./filing/89-kernel-ival-backward-mult-neg-bound-mr.md),
[reproducer](./repro/89-kernel-ival-backward-mult-neg-bound.sh) with its
[OCaml driver](./repro/89-kernel-ival-backward-mult-neg-bound.ml), and
[patch](./patches/89-kernel-ival-backward-mult-neg-bound.patch) (validated on `master` `382121def1`).

## Summary

In `src/kernel/services/abstract_interp/ival.ml:639-645`, when `right` straddles zero and `result`
does not contain zero, `Ival.backward_mult_int_left` splits `right` into positive and negative
parts and joins `backward_mult_pos_left Z.one max result` with
`backward_mult_neg_left min Z.one result`. The negative branch passes `Z.one` instead of
`Z.minus_one`, which causes `backward_mult_neg_left` to call `backward_mult_pos_left` with
`min_right = -1`, collapsing the negative-`right` branch to `Bottom` and unsoundly dropping all
solutions with `right < 0`.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-11-30) | **unsound** (`pos_result: [0..10]` drops `-5`, `neg_result: [-10..-1]` drops `5`, `RESULT: bug present (2 of 2 cases fail)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-11-30) | **unsound**, identical output (`180` unsound pairs out of `1849` in exhaustive small-domain check, `RESULT: bug present (2 of 2 cases fail)`) |
| `master` `382121def1` + [`./patches/89-kernel-ival-backward-mult-neg-bound.patch`](./patches/89-kernel-ival-backward-mult-neg-bound.patch) | **fixed** (`[-10..10]` for both cases, `0` unsound pairs out of `1849`, `RESULT: fixed`) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Root cause

Line 645 of `src/kernel/services/abstract_interp/ival.ml` passes `Z.one` as the upper bound
`max_right` to `backward_mult_neg_left` (unlike line 637 for the `b = Z.zero` branch, which
correctly passes `Z.minus_one`). Because `backward_mult_neg_left min_right max_right result`
delegates to `backward_mult_pos_left (Z.neg max_right) (Infty.neg min_right) (neg_int result)`,
passing `Z.one` sets `min_right = -1`. In `backward_mult_pos_left`, dividing by `Some (-1)`
flips the sign of the computed bound, producing inverted bounds (`min_left > max_left`, hence
`Ival.bottom`) for every finite non-zero `result`, and joining with `bottom` discards every
solution with `right < 0`.

Callers: `Ival.backward_mult_int_left` and `Cvalue.V.backward_mult_int_left` are exported kernel
APIs (`ival.mli:267`, `cvalue.mli:63`); Eva's `_backward_mult` in
`plugins/eva/src/values/cvalue_backward.ml:177` also calls it (currently disabled/unused).

## Fix and validation

Patch [`./patches/89-kernel-ival-backward-mult-neg-bound.patch`](./patches/89-kernel-ival-backward-mult-neg-bound.patch):
one commit (`8639d5f729`) on `master` `382121def1`, 4 files (`src/kernel/services/abstract_interp/ival.ml`
1 line changed, plus regression test `tests/misc/ival_backward_mult.i`,
`tests/misc/ival_backward_mult.ml`, and `tests/misc/oracle/ival_backward_mult.0.res.oracle`).

- Changes line 645 from `(backward_mult_neg_left min Z.one result)` to
  `(backward_mult_neg_left min Z.minus_one result)`.
- Validated on 2026-11-30 in `framac-eva-audit-trial:382121d`:
  - New test `tests/misc/ival_backward_mult.i` fails on unpatched `master` (all 4 straddling
    cases wrong and `180 unsound pairs out of 1849`), passes with patch (`0 unsound pairs out
    of 1849`).
  - Full `./dev/test.sh -p tests/misc -- -j 2` passes with zero diffs on existing oracles.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
  - `git am --keep-non-patch` applies cleanly on clean `master` `382121def1`.
  - Standalone reproducer flips from `RESULT: bug present (2 of 2 cases fail)` (exit 1) on both
    `34.0~beta` and `master` `382121def1` to `RESULT: fixed` (exit 0) on patched `master`.
- Local `opam/` queue recommendation: **NO** (Eva's `_backward_mult` is currently unused, so the
  bug does not affect default Eva analyses, only direct callers of the `Ival`/`Cvalue.V` API or
  future activation of backward multiplication).
