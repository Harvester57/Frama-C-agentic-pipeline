# Kernel: `Int_interval.complement_under` and `Int_set.complement_under` return out-of-range integers

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 92 of this folder, drafted on 2026-12-02. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/92-kernel-ival-complement-under-clamp-issue.md),
[MR text](./filing/92-kernel-ival-complement-under-clamp-mr.md),
[reproducer](./repro/92-kernel-ival-complement-under-clamp.sh) with its
[OCaml driver](./repro/92-kernel-ival-complement-under-clamp.ml), and
[patch](./patches/92-kernel-ival-complement-under-clamp.patch) (validated on `master` `382121def1`).

## Summary

Both `Int_interval.complement_under` (`src/kernel/services/abstract_interp/int_interval.ml:387-402`)
and `Int_set.complement_under` (`src/kernel/services/abstract_interp/int_set.ml:594-615`), exposed
through `Int_val.complement_under` and `Ival.complement_int_under`, compute candidate complement
bounds without clamping them to `[min..max]`. Whenever the input contains bounds or elements outside
`[min..max]`, the returned under-approximation includes integers outside `[min..max]` (and for
`Int_set`, can select a gap wholly outside `[min..max]`), violating the contracts in
`int_interval.mli` and `ival.mli`. Both functions also return non-bottom values when `min > max`.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-02) | **unsound** (all 7 cases return out-of-range intervals, e.g. `{-2} -> [-1..255]`, `{257} -> [0..256]`, `{-2000; -500} -> [-1999..-501]`, `RESULT: bug present (7 of 7 cases fail)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-12-02) | **unsound**, identical output (exhaustive small-domain check: `683/2550` unsound for `Int_interval`, `3327/4080` unsound for `Int_set`, `73/168` unsound for `Ival`; `RESULT: bug present (7 of 7 cases fail)`, exit 1) |
| `master` `382121def1` + [`./patches/92-kernel-ival-complement-under-clamp.patch`](./patches/92-kernel-ival-complement-under-clamp.patch) | **fixed** (`[0..255]` on all 7 cases; `0/2550` unsound for `Int_interval`, `0/4080` unsound and `0` suboptimal for `Int_set`, `0/168` unsound for `Ival`; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-02 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and the live read-only GitLab API for
`pub/frama-c` (issues and merge requests, all states):

- `issues?search=complement_under&state=all`: 3 unrelated closed issues (`#2792`, `#105`, `#1045`)
- `issues?search=complement_int_under&state=all`: 0 results
- `issues?search=Int_interval&state=all`: 2 unrelated closed issues (`#2575`, `#346`)
- `merge_requests?search=complement_under&state=all`: 0 results
- `merge_requests?search=complement_int_under&state=all`: 0 results
- `merge_requests?search=Int_interval&state=all`: 0 results

No duplicates found.

## Root cause

1. **`src/kernel/services/abstract_interp/int_interval.ml:387-402`**: `complement_under ~min ~max t`
   shadows `min` and `max` inside its local `inject_range` helper and checks only `Z.leq min max` on
   the candidate bounds without clamping them against the outer `[min..max]`:
   - `Some b, None` passes `min` and `Z.pred b`: when `b > max + 1`, `Z.pred b > max` leaks values
     above `max` (for example `[257..--]` on `[0..255]` yields `[0..256]`).
   - `None, Some e` passes `Z.succ e` and `max`: when `e < min - 1`, `Z.succ e < min` leaks values
     below `min` (for example `[--..-2]` on `[0..255]` yields `[-1..255]`).
   - `Some b, Some e` picks either `(Z.succ e, max)` or `(min, Z.pred b)` depending on
     `b - min <= max - e`, leaking values below `min` when `e < min - 1` or above `max` when
     `b > max + 1`.
   - When `min > max`, any of those three branches can still satisfy `lo <= hi` and return a
     non-bottom interval.
2. **`src/kernel/services/abstract_interp/int_set.ml:594-615`**: `complement_under ~min ~max set`
   defines a virtual accessor `get idx` returning `Z.pred min` for `idx < 0`, `Z.succ max` for
   `idx >= l`, and the raw `set.(idx)` otherwise. Because `set.(idx)` is not clamped to
   `[min - 1 .. max + 1]`:
   - A singleton below `min` (`{-2}` on `[0..255]`) gives `b = -1, e = 255`, returning `[-1..255]`.
   - A singleton above `max` (`{257}` on `[0..255]`) gives `b = 0, e = 256`, returning `[0..256]`.
   - Multiple out-of-range elements (`{-2000; -500}` on `[0..255]`, or `{-5; -1; 0; 1}` on `[0..1]`)
     create out-of-range gaps whose raw `delta` can exceed every in-range gap, returning intervals
     wholly outside `[min..max]` (`[-1999..-501]` or `{-4; -3; -2}` when the true complement is
     empty).
   - Mixed sets such as `{-1000; 100}` on `[0..255]` pick the unclamped gap `[-999..99]` instead of
     the true largest in-range gap `[101..255]`.
   - Inverted ranges (`min > max`) with spanning set elements (`{0; 20}` on `[10..5]`) return
     `Top([1..19],1)` instead of `Bottom`.

Callers: `Int_interval.complement_under`, `Int_set.complement_under`, `Int_val.complement_under`,
and `Ival.complement_int_under` are all exported by `Frama_c_kernel`. The only in-tree caller of
`Ival.complement_int_under` is Eva's `Auto_loop_unroll.cvalue_complement`
(`plugins/eva/src/partitioning/auto_loop_unroll.ml:354`), which is an unrolling heuristic and does
not affect Eva's value-analysis soundness.

## Fix and validation

Patch [`./patches/92-kernel-ival-complement-under-clamp.patch`](./patches/92-kernel-ival-complement-under-clamp.patch):
one commit (`7570d54a32`) on `master` `382121def1`, 5 files (`int_interval.ml`, `int_set.ml`, plus
regression test `tests/misc/ival_complement_under.i`, `tests/misc/ival_complement_under.ml`, and
`tests/misc/oracle/ival_complement_under.0.res.oracle`, all mode `100644`):

- `int_interval.ml`: clamp `b = Z.max min b` and `e = Z.min max e` inside `complement_under`'s
  local `inject_range` helper before testing `Z.leq b e`. Because clamping `x -> max(0, min(W, x))`
  is monotone in `x`, the existing `delta_min <= delta_max` test continues to pick the larger
  in-range side on `Some b, Some e`.
- `int_set.ml`: return `` `Bottom `` when `Z.gt min max`, and clamp `set.(idx)` to
  `[Z.pred min .. Z.succ max]` in `get idx`, preserving monotonicity of `get` and selecting the
  exact largest contiguous gap inside `[min..max] \ set`.
- Validated on 2026-12-02 in `framac-eva-audit-trial:382121d`:
  - `git apply --check` and `git am --keep-non-patch` apply cleanly on stock `master` `382121def1`
    with zero mode changes or `100755` files.
  - New test `tests/misc/ival_complement_under.i` fails on unpatched `master` (all 14 targeted cases
    wrong; `683/2550` unsound for `Int_interval`, `3327/4080` unsound for `Int_set`, `73/168`
    unsound for `Ival`) and passes with the patch (`0/2550`, `0/4080` with `0` suboptimal, `0/168`).
  - Full `./dev/test.sh -p tests/misc -- -j 2` and full `./dev/test.sh -p plugins/eva/tests/value -- -j 2`
    (including `auto_loop_unroll.c`) pass with zero diffs on existing oracles.
  - Standalone reproducer flips from `RESULT: bug present (7 of 7 cases fail)` (exit 1) on both
    `34.0~beta` and `master` `382121def1` to `RESULT: fixed` (exit 0) on installed patched `master`.
  - Note: `./dev/check-files.sh -p HEAD~1` could not run inside `framac-eva-audit-trial:382121d`
    because neither `ocp-indent` nor `headache` is installed in that image; UTF-8, LF endings,
    existing file headers, and `ocp-indent` normal indentation were verified manually.
- Local `opam/` queue recommendation: **NO** (the only in-tree caller is Eva's `auto_loop_unroll`
  heuristic, so the defect does not affect Eva value-analysis soundness in pipeline runs).
