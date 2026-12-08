# Kernel: `Offsetmap.update_under` over-approximates `Tr_offset.Overlap` offsets with topified values

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 107 of this folder, drafted on 2026-12-05 (discovered during formal
verification and differential testing of `Offsetmap` against `Frama_c_kernel`).

**Package:**
[issue text](./filing/107-kernel-offsetmap-update-under-overlap-issue.md),
[MR text](./filing/107-kernel-offsetmap-update-under-overlap-mr.md),
[reproducer](./repro/107-kernel-offsetmap-update-under-overlap.sh) with its
[OCaml driver](./repro/107-kernel-offsetmap-update-under-overlap.ml), and
[patch](./patches/107-kernel-offsetmap-update-under-overlap.patch) (validated on `master` `438c6df4`).

## Summary

In `src/kernel/services/abstract_interp/offsetmap.ml` (line 1795),
`update_aux_tr_offsets_approximates` returns `false` for `Tr_offset.Overlap _`. Consequently,
`Offsetmap.Make.update_under` (lines 1878-1889) does not bail out and instead calls
`update_aux_tr_offsets`, which topifies the written value via `V.topify_with_origin` and overwrites
the entire contiguous range `[mn..mx]` with `[--..--]`. This directly violates the documented
contract of `Offsetmap_sig.S.update_under` (`offsetmap_sig.ml:239-241`): no over-approximation on
the set of offsets or on the value written may occur, and in case of imprecision the offsetmap must
be left unchanged.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **unsound** (all 3 `Overlap` cases overwrite the zero offsetmap with `[--..--]`; `RESULT: bug present (3 of 3 cases fail)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **unsound**, identical output (`RESULT: bug present (3 of 3 cases fail)`, exit 1) |
| `master` `438c6df4` + [`./patches/107-kernel-offsetmap-update-under-overlap.patch`](./patches/107-kernel-offsetmap-update-under-overlap.patch) | **fixed** (all 3 `Overlap` cases return the offsetmap unchanged; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and the live read-only GitLab API for
`pub/frama-c` (issues and merge requests, all states):

- `issues?search=update_under&state=all`: 20 unrelated issues (token match on `update`/`under`)
- `issues?search=offsetmap&state=all`: 2 unrelated closed issues (`#2623`, `#1884`)
- `merge_requests?search=update_under&state=all`: 0 results
- `merge_requests?search=offsetmap&state=all`: 0 results

No duplicates found.

## Root cause

In `src/kernel/services/abstract_interp/offsetmap.ml:1791-1818`:

```ocaml
  (* Returns [true] iff [update_aux_tr_offsets] will approximate the set
     of offsets written *)
  let update_aux_tr_offsets_approximates offsets size =
    match offsets with
    | Tr_offset.Overlap _ -> false
    | Tr_offset.Interval(mn, mx, period) -> ...
    | Tr_offset.Set _
    | Tr_offset.Invalid  -> false

  let update_aux_tr_offsets ~exact ~offsets ~size v curr_off t =
    match offsets with
    | Tr_offset.Overlap (mn, mx, origin) ->
      let origin = ... in
      let v = V.topify_with_origin origin v in
      (* TODO: check *)
      update_itv ~exact ~offset:mn ~abs_max:mx ~size:Z.one v curr_off t
```

`Tr_offset.Overlap (mn, mx, origin)` performs two over-approximations: it topifies `v` via
`V.topify_with_origin`, and it writes across every bit of `[mn..mx]` at granularity 1 even when the
original offset interval had stride larger than 1 (for example `[0..64]` modulo 4 with write size 8).
Because `update_aux_tr_offsets_approximates` returned `false` for `Tr_offset.Overlap _`,
`update_under` executed that branch instead of returning `` `Value t `` unchanged.

Callers audited: `update_under` is exported by `Offsetmap_sig.S` and `Cvalue.V_Offsetmap` with no
in-tree callers outside `offsetmap.ml`, so fixing it affects only external/plug-in consumers of the
public kernel API.

## Fix and validation

Patch [`./patches/107-kernel-offsetmap-update-under-overlap.patch`](./patches/107-kernel-offsetmap-update-under-overlap.patch):
one commit (`44da3d4d8f`) on `master` `438c6df4`, 4 files (`offsetmap.ml`, plus regression test
`tests/misc/offsetmap_update_under_overlap.i`, `tests/misc/offsetmap_update_under_overlap.ml`, and
`tests/misc/oracle/offsetmap_update_under_overlap.0.res.oracle`, all mode `100644`):

- Return `true` for `Tr_offset.Overlap _` in `update_aux_tr_offsets_approximates` and update its
  comment to mention both offset and value approximation.
- Validated on 2026-12-05 in `framac-master-audit:438c6df4`:
  - `git am --keep-non-patch` applies cleanly on stock `master` `438c6df4` with zero mode changes.
  - New test `tests/misc/offsetmap_update_under_overlap.i` fails on unpatched `master` (all 3
    `overlap_*` cases report `unchanged=false`) and passes with the patch.
  - Full `./dev/test.sh -p tests/misc` passes with zero diffs on existing oracles.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
  - Stacks cleanly via `git am --3way --keep-non-patch` with sibling `offsetmap.ml` patches `106`
    and `109`.
  - Standalone reproducer flips from `RESULT: bug present (3 of 3 cases fail)` (exit 1) on both
    `34.0~beta` and `master` `438c6df4` to `RESULT: fixed` (exit 0) on installed patched `master`.
- Local `opam/` queue recommendation: **NO** (no in-tree Eva callers; public kernel API fix).
