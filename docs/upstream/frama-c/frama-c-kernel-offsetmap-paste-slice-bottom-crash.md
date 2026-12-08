# Kernel: `Offsetmap.paste_slice` crashes with `Error_Bottom` on `Ival.bottom` and ignores `Base.Invalid` when `size = 0`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 106 of this folder, drafted on 2026-12-05 (discovered during formal
verification and differential testing of `Offsetmap` against `Frama_c_kernel`).

**Package:**
[issue text](./filing/106-kernel-offsetmap-paste-slice-bottom-crash-issue.md),
[MR text](./filing/106-kernel-offsetmap-paste-slice-bottom-crash-mr.md),
[reproducer](./repro/106-kernel-offsetmap-paste-slice-bottom-crash.sh) with its
[OCaml driver](./repro/106-kernel-offsetmap-paste-slice-bottom-crash.ml), and
[patch](./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch) (validated on `master` `438c6df4`).

## Summary

In `src/kernel/services/abstract_interp/offsetmap.ml` (lines 2018-2024), `Offsetmap.Make.paste_slice`
checks `Z.is_zero size` before checking `validity`, and when `size` is nonzero evaluates
`Ival.min_max_r_mod offsets` unconditionally without checking `Ival.is_bottom offsets`.

1. Calling `V_Offsetmap.paste_slice` with `offsets = Ival.bottom` and any nonzero `size` raises an
   unhandled `Frama_c_kernel_base.Abstract_interp.Error_Bottom` exception from `Ival.min_max_r_mod`
   (`ival.ml:247`) instead of returning `` `Bottom ``.
2. Calling `V_Offsetmap.paste_slice` with `validity = Base.Invalid` (or `offsets = Ival.bottom`) and
   `size = 0` returns `` `Value dst `` instead of `` `Bottom ``, disagreeing with `V_Offsetmap.update`
   (which delegates to `Tr_offset.trim_by_validity` and returns `` `Bottom `` on `Base.Invalid`).

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **crash / inconsistent** (`bottom_offsets_iso` and `bottom_offsets_noniso` raise `Abstract_interp.Error_Bottom`; `invalid_validity_zero_size` and `bottom_offsets_zero_size` return `` `Value dst ``; `RESULT: bug present (2 crashes, 2 wrong out of 4 cases)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **crash / inconsistent**, identical output (unguarded `-debug 1` run aborts with `[kernel] Unexpected error (Frama_c_kernel_base.Abstract_interp.Error_Bottom)`, exit 125) |
| `master` `438c6df4` + [`./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch`](./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch) | **fixed** (all 4 cases return `` `Bottom ``; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and the live read-only GitLab API for
`pub/frama-c` (issues and merge requests, all states):

- `issues?search=paste_slice&state=all`: 0 results
- `issues?search=offsetmap&state=all`: 2 unrelated closed issues (`#2623`, `#1884`)
- `merge_requests?search=paste_slice&state=all`: 0 results
- `merge_requests?search=offsetmap&state=all`: 0 results

No duplicates found.

## Root cause

In `src/kernel/services/abstract_interp/offsetmap.ml:2018-2024`:

```ocaml
  let paste_slice ~validity ~exact ~from:src ~size ~offsets dst =
    if Z.is_zero size then (* nothing to do *) `Value dst
    else
      let size_ok =
        Ival.is_singleton_int offsets
        || let _, _, _, modu = Ival.min_max_r_mod offsets in size =~ modu
      in
```

- When `offsets = Ival.bottom` and `size > 0`, `Ival.is_singleton_int Ival.bottom` is `false`, so the
  right-hand side of `||` runs `Ival.min_max_r_mod Ival.bottom`, which raises
  `Abstract_interp.Error_Bottom` (`src/kernel/services/abstract_interp/ival.ml:247`). By contrast,
  `paste_slice_not_contiguous` (line 1988) and `update` (via `Tr_offset.trim_by_validity`) both
  handle empty offset sets cleanly and return `` `Bottom ``.
- When `size = 0`, line 2019 returns `` `Value dst `` before checking whether `validity` is
  `Base.Invalid` or `offsets` is `Ival.bottom`, whereas `V_Offsetmap.update` returns `` `Bottom ``
  for `Base.Invalid` regardless of `size` (`tr_offset.ml:46`).

Callers audited (`src/kernel/services/abstract_interp/lmap.ml:481`,
`plugins/eva/src/domains/cvalue/builtins_memory.ml:438`, and
`plugins/eva/src/values/offsm_value.ml:43`): `Lmap.paste_offsetmap` already handles `` `Bottom ``,
and the two Eva callers only pass valid non-empty offsets, so returning `` `Bottom `` on
`Base.Invalid` or `Ival.is_bottom offsets` is fully compatible with all in-tree callers.

## Fix and validation

Patch [`./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch`](./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch):
one commit (`f3dc2ddfe4`) on `master` `438c6df4`, 4 files (`offsetmap.ml`, plus regression test
`tests/misc/offsetmap_paste_slice_bottom.i`, `tests/misc/offsetmap_paste_slice_bottom.ml`, and
`tests/misc/oracle/offsetmap_paste_slice_bottom.0.res.oracle`, all mode `100644`):

- Return `` `Bottom `` immediately in `Offsetmap.Make.paste_slice` when `validity` is `Base.Invalid`
  or `Ival.is_bottom offsets` holds, before checking `Z.is_zero size` and calling
  `Ival.min_max_r_mod`.
- Validated on 2026-12-05 in `framac-master-audit:438c6df4`:
  - `git am --keep-non-patch` applies cleanly on stock `master` `438c6df4` with zero mode changes.
  - New test `tests/misc/offsetmap_paste_slice_bottom.i` fails on unpatched `master` (all 5 bug
    cases fail: 3 `Error_Bottom`, 2 `Value`) and passes with the patch.
  - Full `./dev/test.sh -p tests/misc` and full `./dev/test.sh -p plugins/eva/tests/value` pass
    with zero diffs on existing oracles.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
  - Stacks cleanly via `git am --3way --keep-non-patch` with sibling `offsetmap.ml` patches `107`
    and `109`.
  - Standalone reproducer flips from `RESULT: bug present (2 crashes, 2 wrong out of 4 cases)`
    (exit 1) on both `34.0~beta` and `master` `438c6df4` to `RESULT: fixed` (exit 0) on installed
    patched `master`.
- Local `opam/` queue recommendation: **NO** (public kernel API defect; in-tree Eva callers filter
  bottom offsets and invalid bases before calling `paste_slice`).
