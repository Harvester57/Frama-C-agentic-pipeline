# [eva] builtins: guard Frama_C_is_base_aligned against non-positive alignment

- Source branch: `fix/eva-builtins-is-base-aligned-div-zero` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/155-eva-builtins-is-base-aligned-div-zero.patch`](../patches/155-eva-builtins-is-base-aligned-div-zero.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_memory.ml`, `is_aligned_by` computed `Z.erem (Z.of_int (Base.alignof base)) alignment` without verifying that `alignment` is positive. Calling `Frama_C_is_base_aligned` with 0 or an interval containing 0 raised an uncaught `Division_by_zero` exception and aborted Frama-C with exit status 125.

## Change

- In `plugins/eva/src/domains/cvalue/builtins_memory.ml`, guard `is_aligned_by` with `Z.gt alignment Z.zero` so zero or negative alignments return false and `frama_C_is_base_aligned` falls back to `{0; 1}` cleanly.
- Add regression test `plugins/eva/tests/builtins/is_base_aligned.c` and its oracle covering valid alignments, zero, and intervals containing zero.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (uncaught `Division_by_zero`, exit 125); passes after installing the patch (`r_zero` and `r_itv` in `{0; 1}`, `r_four` in `{1}`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/is_base_aligned.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins` and `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles (with the companion `builtins_memory.ml` and `builtins_string.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
