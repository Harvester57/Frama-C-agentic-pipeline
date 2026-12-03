# Kernel: `Int_interval.c_rem` returns `Bottom` whenever the divisor upper bound is zero

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 98 of this folder, drafted on 2026-12-03. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/98-kernel-ival-c-rem-max-zero-issue.md),
[MR text](./filing/98-kernel-ival-c-rem-max-zero-mr.md),
[reproducer](./repro/98-kernel-ival-c-rem-max-zero.sh) with its
[C input](./repro/98-kernel-ival-c-rem-max-zero.c), and
[patch](./patches/98-kernel-ival-c-rem-max-zero.patch) (validated on `master` `382121def1`).

## Summary

`Int_interval.c_rem` (`src/kernel/services/abstract_interp/int_interval.ml:637-660`), exposed
through `Int_val.c_rem` and `Ival.c_rem`, checks only ``if Z.is_zero max2 then `Bottom`` instead of
checking that both bounds of the divisor interval are zero (`Z.is_zero min2 && Z.is_zero max2`).
Whenever the divisor is a bounded `Int_interval` with `min2 < 0` and `max2 = 0` (for example
`[-10..0]` or `[-1000000..0]`, i.e., more than `small_cardinal` elements so it is represented as
`Itv` rather than `Set`), `Int_interval.c_rem` and `Ival.c_rem` unsoundly return `Bottom`,
discarding all valid negative divisors.

End-to-end impact in E-ACSL: `plugins/e-acsl/src/analyses/interval.ml:340` calls `Ival.c_rem`
directly for `%` in ACSL annotations. On a clean, division-by-zero-free existential quantifier
`-1000000 <= y < 0`, E-ACSL extends the loop variable's interval by `+1` to `[-1000000..0]`,
receives `Ival.bottom` from `Ival.c_rem`, maps `Ival.bottom` to 32-bit `IInt` via
`Interval_utils.ikind_of_ival`, elides 64-bit/GMP promotion on `(x % y) * 3000000`, and emits
wrapping 32-bit C arithmetic that silently passes a mathematically false assertion.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-03) | **unsound** (default `e-acsl-gcc` emits wrapping 32-bit `(int)((unsigned int)(x % __gen_e_acsl_y) * 3000000U) < 0` and exits 0; `-F -e-acsl-gmp-only` aborts with `Assertion failed`, exit 134; `RESULT: bug present (default silently passed false assertion, exit 0)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-12-03) | **unsound**, identical E-ACSL output (`RESULT: bug present`, exit 1); unit/exhaustive check on `tests/misc/ival_c_rem.i`: all 9 non-positive divisor cases return `Bottom` / `BottomMod`, `749/11449` unsound for `Int_interval.c_rem`, `42/484` unsound for `Ival.c_rem` |
| `master` `382121def1` + [`./patches/98-kernel-ival-c-rem-max-zero.patch`](./patches/98-kernel-ival-c-rem-max-zero.patch) | **fixed** (default `e-acsl-gcc` emits 64-bit `(long)(x % __gen_e_acsl_y) * 3000000L < 0L` and aborts with `Assertion failed`, exit 134, matching `-e-acsl-gmp-only`; `RESULT: fixed`, exit 0; `0/11449` unsound for `Int_interval.c_rem`, `0/484` unsound for `Ival.c_rem`) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-03 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md),
[`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and the live
read-only GitLab API for `pub/frama-c` (issues and merge requests, all states):

- `issues?search=c_rem&state=all`: 13 unrelated results (`#2821`, `#2820`, `#2819`, `#2748`,
  `#2736`, `#2731`, `#2580`, `#2571`, `#60`, `#273`, `#2059`, `#2487`, `#2532` — substring matches)
- `merge_requests?search=c_rem&state=all`: 0 results
- `issues?search=Int_interval&state=all`: 2 unrelated closed issues (`#2575`, `#346`)
- `merge_requests?search=Int_interval&state=all`: 0 results

No duplicates found.

## Root cause

In `src/kernel/services/abstract_interp/int_interval.ml:637-660`:

```ocaml
let c_rem t1 t2 =
  match t2.min, t2.max with
  | None, _ | _, None -> `Value top
  | Some min2, Some max2 ->
    if Z.is_zero max2
    then `Bottom (* completely undefined. *)
    else
      ...
      let pos_rem = Z.max (Z.abs min2) (Z.abs max2) in
      let bound = Z.pred pos_rem in
```

Line 641 tests only `Z.is_zero max2`, which treats any bounded non-positive divisor interval
`[min2..0]` with `min2 < 0` as if it were the singleton `{0}`. The rest of the function already
handles negative bounds correctly via `pos_rem = Z.max (Z.abs min2) (Z.abs max2)` (which is `>= 1`
whenever `min2` and `max2` are not both zero, ensuring `bound = Z.pred pos_rem >= 0`).

Sibling check across `src/kernel/services/abstract_interp/`:

- `Int_interval.div_generic` (`int_interval.ml:701-727`): checks `Z.gt max Z.zero` for the positive
  side and `Z.lt min Z.zero` for the negative side separately, then joins them. Safe on `[min..0]`
  and `[0..0]`.
- `Int_set.c_rem` (`int_set.ml:674`): calls `apply2_notzero Z.rem`, which skips `Z.is_zero v2`
  element-by-element and returns `` `Bottom `` only when all divisors are zero. Safe.
- `Int_val.c_rem` (`int_val.ml:484-494`): delegates `Set` divisors to `Int_set.c_rem` or
  `scale_rem_or_bottom`, and delegates `Itv` divisors directly to `Int_interval.c_rem`. Safe once
  `Int_interval.c_rem` is fixed.

Callers of `Ival.c_rem` / `Cvalue.V.c_rem`:

- `plugins/e-acsl/src/analyses/interval.ml:340`: calls `Ival.c_rem` directly for `%` without
  excluding `0` from the divisor interval. For any bounded quantifier `-N <= y < 0`, E-ACSL extends
  the loop variable's upper bound by `+1` to `[-N..0]`. When `N >= 8` (exceeding `small_cardinal`),
  the divisor is an `Itv` with `max = 0`, so `Ival.c_rem` returns `Ival.bottom`. `Ival.mul` then
  propagates `Ival.bottom`, and `Interval_utils.ikind_of_ival Ival.bottom`
  (`plugins/e-acsl/src/libraries/interval_utils.ml:277`) returns `IInt` (32-bit `int`), causing
  E-ACSL to emit wrapping 32-bit arithmetic instead of promoting to `long` or GMP.
- `plugins/eva/src/values/cvalue_forward.ml:421`: on C `%` expressions, Eva normally masks the bug
  because division-by-zero reduction calls `Int_interval.remove Z.zero` first, shrinking `max = 0`
  to `-modu < 0` before calling `Cvalue.V.c_rem`.

## Fix and validation

Patch [`./patches/98-kernel-ival-c-rem-max-zero.patch`](./patches/98-kernel-ival-c-rem-max-zero.patch):
one commit (`8edbef5154`) on `master` `382121def1`, 4 files (`int_interval.ml`, plus regression
test `tests/misc/ival_c_rem.i`, `tests/misc/ival_c_rem.ml`, and
`tests/misc/oracle/ival_c_rem.0.res.oracle`, all mode `100644`):

- `int_interval.ml:641`: change `if Z.is_zero max2` to `if Z.is_zero min2 && Z.is_zero max2`.
- Validated on 2026-12-03 in `framac-eva-audit-trial:382121d`:
  - `git apply --check` and `git am --keep-non-patch` apply cleanly on stock `master` `382121def1`
    with zero mode changes or `100755` files, and stack cleanly with
    [`./patches/92-kernel-ival-complement-under-clamp.patch`](./patches/92-kernel-ival-complement-under-clamp.patch)
    in both orders (`92` then `98`, and `98` then `92`).
  - New test `tests/misc/ival_c_rem.i` fails on unpatched `master` (all 9 non-positive divisor
    cases return `Bottom` / `BottomMod`; `749/11449` unsound for `Int_interval.c_rem`, `42/484`
    unsound for `Ival.c_rem`) and passes with the patch (`0/11449` and `0/484`).
  - Full `./dev/test.sh -p tests/misc -- -j 2`, full `./dev/test.sh -p plugins/e-acsl/tests -- -j 2`,
    and `./dev/test.sh -p plugins/eva/tests/value/modulo.i` pass with zero diffs on existing
    oracles.
  - Standalone reproducer flips from `RESULT: bug present (default silently passed false assertion,
    exit 0)` (exit 1) on both `34.0~beta` and `master` `382121def1` to `RESULT: fixed` (exit 0,
    default and `-e-acsl-gmp-only` both abort with `Assertion failed`, exit 134) on installed
    patched `master`.
  - Note: `./dev/check-files.sh -p HEAD~1` could not run inside `framac-eva-audit-trial:382121d`
    because neither `ocp-indent` nor `headache` is installed in that image; UTF-8, LF endings,
    existing file headers, and `ocp-indent` normal indentation were verified manually.
- Local `opam/` queue recommendation: **YES** (affects E-ACSL runtime-verification soundness in
  Phase 1 whenever a quantified or inferred modulo divisor has an interval upper bound of `0`;
  1-line fix in `int_interval.ml`).
