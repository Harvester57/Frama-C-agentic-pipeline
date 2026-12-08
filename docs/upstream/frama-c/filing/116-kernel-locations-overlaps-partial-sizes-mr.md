# [kernel] Locations.overlaps: locations of different sizes overlap partially

- Source branch: `fix/kernel-locations-overlaps-partial-sizes` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/116-kernel-locations-overlaps-partial-sizes.patch`](../patches/116-kernel-locations-overlaps-partial-sizes.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Locations.overlaps ~partial:true` answers `false` for two locations of different sizes that start at the same address (bits 0 to 7 and bits 0 to 15 of one variable), although one strictly contains the other. `Locations.overlaps` gives the larger size to `Addresses.Bits.overlaps`, whose `~partial:true` excludes equal addresses; that exclusion is only right when the sizes are equal.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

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

After this change:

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

The only caller with `~partial:true` in the tree is the check of overlapping assignments `lv1 = lv2` in Eva (`plugins/eva/src/engine/transfer_stmt.ml`, line 192), where both locations have the size of the assigned type. I found no C program on which an analysis of the tree gives a wrong result because of this; the defect is on the kernel API, as seen by an external plug-in.

## Change

- In `src/kernel/services/abstract_interp/locations.ml`, pass `~partial:true` to `Addresses.Bits.overlaps` only when the two sizes are equal (or one is 0, which keeps the current answers for empty locations).
- Add regression test `tests/misc/locations_overlaps_partial_sizes.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 9 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/locations_overlaps_partial_sizes.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
