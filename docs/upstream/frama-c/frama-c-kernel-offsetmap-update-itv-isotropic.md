# Kernel / Eva: Unsound weak isotropic update in `Offsetmap.update_itv_with_rem` loses mixed bit values

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 109 of this folder, drafted on 2026-12-05 (newly discovered soundness bug found
during formal verification of `Offsetmap` against `Frama_c_kernel`, directly reproducible in pure C
via `frama-c -eva` with zero alarms and default options).

**Package:**
[issue text](./filing/109-kernel-offsetmap-update-itv-isotropic-issue.md),
[MR text](./filing/109-kernel-offsetmap-update-itv-isotropic-mr.md),
[reproducer](./repro/109-kernel-offsetmap-update-itv-isotropic.sh) with its
[C program](./repro/109-kernel-offsetmap-update-itv-isotropic.c) and
[OCaml driver](./repro/109-kernel-offsetmap-update-itv-isotropic.ml), and
[patch](./patches/109-kernel-offsetmap-update-itv-isotropic.patch) (validated on `master` `438c6df4`).

## Summary

In `src/kernel/services/abstract_interp/offsetmap.ml` (lines 1666 and 1683), `update_itv_with_rem`
skips topification on weak (`exact = false`, `once = false`) writes of an isotropic value (such as
`0`) whenever `size > write_max - new_offset`. This has two interacting soundness flaws:

1. `new_node_size = write_max -~ new_offset` is off by one (the inclusive bit length is
   `write_max - new_offset + 1`).
2. Even when an existing non-isotropic slice is strictly narrower than `size` (for example a 7-bit
   bitfield at bits `[4..10]` with 8-bit writes at bit offsets `0, 16, ...`), a write of width
   `size` starting at `offset + k * size` can straddle the slice boundary and overwrite only part of
   the slice, leaving the remaining bits unchanged. The resulting concrete value mixes old and new
   bits (`0xF0 = 240` for an 8-bit bitfield `0xFF` at `[4..11]`; `0x70 = 112` for a 7-bit bitfield
   `0x7F` at `[4..10]`) and is **not** contained in `V.join v_node v` (`{0; 255}` / `{0; 127}`).

As a result, default `frama-c -eva` proves false ACSL assertions (`v8 == 0u || v8 == 255u` and
`v7 == 0u || v7 == 127u`) as **Valid** with **zero alarms** on a standard ISO C99 program whose
compiled execution (`gcc -Wall -Wextra`) concretely produces `v8 == 240u` and `v7 == 112u`.

In addition, in `update_aux_tr_offsets` (lines 1833-1843), when a `Tr_offset.Interval` exceeds
`plevel` with `period mod size <> 0`, Frama-C topifies `v` but still passes the original `size` to
`update_itv`; if `v_node` holds a non-isotropic pointer (`{&g}`) and `v'` is `Top_int` (isotropic),
treating the writes as `size`-aligned allows a misaligned write to partially overwrite the pointer
without topifying it into a garbled mix.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **unsound** (Eva proves both false assertions `Valid` with 0 alarms while `gcc` concretely produces `v8 = 240`, `v7 = 112`; OCaml API returns `{0; 255}` and `{0; 127}`; `RESULT: bug present (eva_sound_unknown=0, ml_fail=2 of 2)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **unsound**, identical output (`Assertions 2 valid 0 unknown 0 invalid 2 total`, 0 alarms; `RESULT: bug present (eva_sound_unknown=0, ml_fail=2 of 2)`, exit 1) |
| `master` `438c6df4` + [`./patches/109-kernel-offsetmap-update-itv-isotropic.patch`](./patches/109-kernel-offsetmap-update-itv-isotropic.patch) | **fixed** (Eva reports `0 valid, 2 unknown`; OCaml API topifies straddling 8-bit and 7-bit slices and misaligned-period pointers while preserving exact precision `{0; 15}` / `{0; 255}` on aligned sub-slices; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and the live read-only GitLab API for
`pub/frama-c` (issues and merge requests, all states):

- `issues?search=update_itv&state=all`: 0 results
- `issues?search=isotropic&state=all`: 0 results
- `issues?search=offsetmap&state=all`: 2 unrelated closed issues (`#2623`, `#1884`)
- `merge_requests?search=update_itv&state=all`: 0 results
- `merge_requests?search=isotropic&state=all`: 0 results

No duplicates found.

## Root cause

In `src/kernel/services/abstract_interp/offsetmap.ml:1666-1693`:

```ocaml
            let new_node_size = write_max -~ new_offset in
            let new_r, new_m, new_v =
              let joined_value = V.join v_node v in
              if Rel.equal rem r_node && m_node =~ size
              then rem, size, joined_value
              else if V.is_isotropic v_node
              then rem, size, V.anisotropic_cast ~size joined_value
              (* If the new node is smaller than the write size, then either it
                 contains only the new value, or only the previous node value.
                 If the new value is isotropic, we can then reuse the alignment
                 and size of the existing node. *)
              else if v_is_isotropic && (once || size >~ new_node_size)
              then r_node, m_node, V.anisotropic_cast ~size:m_node joined_value
              else ...
```

The comment's premise ("If the new node is smaller than the write size, then either it contains only
the new value, or only the previous node value") is false whenever `once = false` and the slice
`[new_offset..write_max]` crosses a write boundary `offset + k * size`:

- A write at `offset + (k - 1) * size` covers bits up to `offset + k * size - 1` and stops inside
  the slice, mixing bits of `v` with the untouched bits of `v_node`.
- Because `new_node_size` also omitted `+ 1`, even an 8-bit slice (`[4..11]`, `new_node_size = 7`)
  satisfied `8 > 7`.
- When `once = false`, writes occur at aligned slots `[offset + k * size .. offset + (k + 1) * size - 1]`
  (provided `period mod size = 0`). The slice `[new_offset..write_max]` is guaranteed never to be
  split by any write if and only if both endpoints lie in the same write slot:
  `Z.ediv (new_offset -~ offset) size = Z.ediv (write_max -~ offset) size`.
- In `update_aux_tr_offsets` (`offsetmap.ml:1833-1843`), when `period mod size <> 0` exceeds
  `plevel`, writes are not aligned to `size`, so passing `size = Z.one` alongside the topified value
  (matching `Tr_offset.Overlap` on line 1817) ensures non-isotropic nodes wider than 1 bit (such as
  pointers) are also topified.

## Fix and validation

Patch [`./patches/109-kernel-offsetmap-update-itv-isotropic.patch`](./patches/109-kernel-offsetmap-update-itv-isotropic.patch):
one commit (`b201fe3d11`) on `master` `438c6df4`, 6 files (`offsetmap.ml`, plus regression tests
`tests/misc/offsetmap_update_itv_isotropic.{i,ml}`,
`tests/misc/oracle/offsetmap_update_itv_isotropic.0.res.oracle`,
`plugins/eva/tests/value/weak_isotropic_update.c`, and
`plugins/eva/tests/value/oracle/weak_isotropic_update.0.res.oracle`, all mode `100644`):

- Replace `new_node_size` / `size >~ new_node_size` in `update_itv_with_rem` with
  `same_write_slot ()`: `Z.equal (Z.ediv (new_offset -~ offset) size) (Z.ediv (write_max -~ offset) size)`.
- Pass `Z.one` as the write size alongside the topified value in `update_aux_tr_offsets` when
  `not (Z.is_zero (period %~ size))`.
- Validated on 2026-12-05 in `framac-master-audit:438c6df4`:
  - `git am --keep-non-patch` applies cleanly on stock `master` `438c6df4` with zero mode changes.
  - Both new tests fail on unpatched `master` (`weak_isotropic_update.c` falsely proves 2/2
    assertions `Valid`; `offsetmap_update_itv_isotropic.i` drops 240 and 112) and pass with the
    patch (while preserving exact `{0; 15}` and `{0; 255}` on aligned sub-slices).
  - Full `./dev/test.sh -p tests/misc` and full `./dev/test.sh -p plugins/eva/tests/value` pass with
    zero diffs on any existing oracle.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 6 file(s)`).
  - Stacks cleanly via `git am --3way --keep-non-patch` with sibling `offsetmap.ml` patches `106`
    and `107`.
  - Standalone reproducer flips from `RESULT: bug present (eva_sound_unknown=0, ml_fail=2 of 2)`
    (exit 1) on both `34.0~beta` and `master` `438c6df4` to `RESULT: fixed` (exit 0) on installed
    patched `master`.
- Local `opam/` queue recommendation: **YES** (direct default-flags Eva soundness bug on standard C
  bitfields/unions; zero precision regressions across `plugins/eva/tests/value`).
