# Kernel: `Locations.overlaps ~partial:true` Misses Locations of Different Sizes at the Same Address

- **Package:** `116`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Wrong answer of a kernel API function (an existing overlap is answered `false`); not reachable from C with the plug-ins of the tree
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/locations.ml` (`overlaps`, lines 275-279), through `src/kernel/services/abstract_interp/addresses.ml` (`Bits.overlaps`, line 285)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_locations_overlaps_partial_prefix`)
- **Filing text:** [`./filing/116-kernel-locations-overlaps-partial-sizes-issue.md`](./filing/116-kernel-locations-overlaps-partial-sizes-issue.md)
- **MR text:** [`./filing/116-kernel-locations-overlaps-partial-sizes-mr.md`](./filing/116-kernel-locations-overlaps-partial-sizes-mr.md)
- **Reproducer:** [`./repro/116-kernel-locations-overlaps-partial-sizes.sh`](./repro/116-kernel-locations-overlaps-partial-sizes.sh) ([`116-kernel-locations-overlaps-partial-sizes.ml`](./repro/116-kernel-locations-overlaps-partial-sizes.ml))
- **Patch:** [`./patches/116-kernel-locations-overlaps-partial-sizes.patch`](./patches/116-kernel-locations-overlaps-partial-sizes.patch)

## Symptom

`Locations.overlaps ~partial:true l1 l2` answers `false` when `l1` and `l2` start at the same address and have different sizes, for instance bits 0 to 7 and bits 0 to 15 of the same variable. The second location strictly contains the first, so the two overlap and are not the same location: the answer must be `true`, as it is when the smaller location starts anywhere else inside the larger one.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = false expected=true (ok: false)
prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = false expected=true (ok: false)
prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = false expected=true (ok: false)
prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
```

The three `prefix` cases answer `false`. The same pairs answer `true` with `~partial:false`, and the `inner` case (the smaller location does not start at the same bit) answers `true`.

After the fix:

```text
prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = true expected=true (ok: true)
prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = true expected=true (ok: true)
prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
```

## Diagnosis

`Locations.overlaps` (`src/kernel/services/abstract_interp/locations.ml`, lines 275 to 279 on `438c6df4`) calls `Addresses.Bits.overlaps ~partial ~size` with the larger of the two sizes. With `~partial:true`, `Addresses.Bits.overlaps` excludes the pairs of equal addresses, which is the right meaning of "partial" only when both locations have the same size. For different sizes, equal addresses are a strict inclusion.

**Reach.** The only caller with `~partial:true` in the tree is the check of overlapping assignments `lv1 = lv2` in Eva (`plugins/eva/src/engine/transfer_stmt.ml`, line 192), where both locations have the size of the assigned type. I found no C program on which an analysis of the tree gives a wrong result because of this; the defect is on the kernel API, as seen by an external plug-in.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Ask `Addresses.Bits.overlaps` for a partial overlap only when both sizes are equal. Two non-empty locations of different sizes that overlap always overlap partially. The answers for a location of size 0 are unchanged.

- In `src/kernel/services/abstract_interp/locations.ml`, pass `~partial:true` to `Addresses.Bits.overlaps` only when the two sizes are equal (or one is 0, which keeps the current answers for empty locations).
- Add regression test `tests/misc/locations_overlaps_partial_sizes.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 116` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/locations_overlaps_partial_sizes.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (3 of 9 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
