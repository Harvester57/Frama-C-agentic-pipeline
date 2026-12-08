# Kernel: `Int_val.forward_eq_int` checks `intersects i2 i2` instead of `intersects i1 i2`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 110 of this folder, drafted on 2026-12-05 (discovered during formal
verification and differential testing of `Ival` and `Cvalue` against `Frama_c_kernel`).

**Package:**
[issue text](./filing/110-kernel-int-val-forward-eq-intersects-typo-issue.md) and
[reproducer](./repro/110-kernel-int-val-forward-eq-intersects-typo.sh) with its
[OCaml driver](./repro/110-kernel-int-val-forward-eq-intersects-typo.ml) (validated on `master`
`438c6df4` and `34.0~beta`).

## Summary

In `src/kernel/services/abstract_interp/int_val.ml` (lines 547-550), `Int_val.forward_eq_int`
checks `intersects i2 i2` instead of `intersects i1 i2`. Because `Int_val.t` values are non-empty,
`intersects i2 i2` always evaluates to `true`, making the `else False` branch dead code and causing
`Ival.forward_comp_int` on `Req` and `Rneq` to return `Unknown` on all disjoint integer intervals
and congruence classes.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **bug present** (all 4 disjoint `Req`/`Rneq` cases return `Unknown`; `RESULT: bug present (4 of 4 cases fail)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **bug present**, identical output (`RESULT: bug present (4 of 4 cases fail)`, exit 1) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md) and
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md). No duplicate package exists.

## Root cause

In `src/kernel/services/abstract_interp/int_val.ml:547-550`:

```ocaml
let forward_eq_int i1 i2 =
  if cardinal_zero_or_one i1 && equal i1 i2 then True
  else if intersects i2 i2 then Unknown
  else False
```

Replacing `intersects i2 i2` with `intersects i1 i2` restores exact `False`/`True` results on
disjoint intervals and congruences.
