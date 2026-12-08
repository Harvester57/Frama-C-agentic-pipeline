# [eva] multidim: require strictly ordered bounds in array_partition

- Source branch: `fix/eva-multidim-partition-empty-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/137-eva-multidim-partition-empty-crash.patch`](../patches/137-eva-multidim-partition-empty-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/multidim/typed_memory.ml`, `Typed_memory.ProtoMemory.add_segmentation_bounds` applied an `array_partition` hint to a `Raw` array by calling `Segmentation.single` on the first two bounds without verifying that the lower bound was strictly less than the upper bound. When the bounds were equal (for example `array_partition a, 0, i;` with `i` equal to 0), this built a single empty segment; the subsequent call to `remove_empty_segments` emptied the segment list and triggered `Assert_failure` at `segmentation.ml:517` (exit 125).

## Change

- Expose `Bound.lt` in `plugins/eva/src/domains/multidim/segmentation.mli` and `segmentation.ml`.
- In `Typed_memory.ProtoMemory.add_segmentation_bounds`, search the hint bounds for a strictly ordered pair before calling `A.single`, leaving the `Raw` memory unchanged if no such pair exists.
- Add regression test `plugins/eva/tests/value/multidim_partition_empty_crash.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`Assert_failure` at `segmentation.ml:517`, exit 125, repro script exit 1); passes after installing the patch (`__retres ∈ {0}`, 5/5 statements reached, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_partition_empty_crash.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/multidim.c` and `multidim-relations.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
