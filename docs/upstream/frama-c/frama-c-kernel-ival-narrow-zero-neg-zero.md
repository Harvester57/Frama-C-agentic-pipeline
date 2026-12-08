# Kernel: `Ival.narrow` narrows zero against `Fval.zeros` instead of `Fval.plus_zero`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 111 of this folder, drafted on 2026-12-05 (discovered during formal
verification and differential testing of `Cvalue_core` against `Frama_c_kernel`).

**Package:**
[issue text](./filing/111-kernel-ival-narrow-zero-neg-zero-issue.md) and
[reproducer](./repro/111-kernel-ival-narrow-zero-neg-zero.sh) with its
[OCaml driver](./repro/111-kernel-ival-narrow-zero-neg-zero.ml) (validated on `master` `438c6df4`
and `34.0~beta`).

## Summary

In `src/kernel/services/abstract_interp/ival.ml` (lines 353-357), `Ival.narrow` handles the mixed
zero/float case with `Fval.narrow f Fval.zeros` instead of `Fval.plus_zero`. Because `Ival.zero`
identifies strictly with +0.0 everywhere else in `ival.ml` (`project_float` line 136, `join`
line 374, `is_included` line 414), `Ival.narrow Ival.zero (Ival.inject_float Fval.minus_zero)`
returns `{-0.}` even though `Ival.is_included {-0.} {0} = false`, violating `narrow a b <= a`.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **unsound / lattice violation** (all 4 cases return a float interval containing `-0.` that is not included in `Ival.zero`; `RESULT: bug present (4 of 4 cases fail)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **unsound / lattice violation**, identical output (`RESULT: bug present (4 of 4 cases fail)`, exit 1) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md) and
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md). No duplicate package exists.

## Root cause

In `src/kernel/services/abstract_interp/ival.ml:353-357`:

```ocaml
    | Float f, (Int _ as s) | (Int _ as s), Float f when is_zero s -> begin
        match Fval.narrow f Fval.zeros with
        | `Value f -> inject_float f
        | `Bottom -> bottom
      end
```

Using `Fval.plus_zero` instead of `Fval.zeros` restores consistency with `is_included`, `join`,
and `project_float`.
