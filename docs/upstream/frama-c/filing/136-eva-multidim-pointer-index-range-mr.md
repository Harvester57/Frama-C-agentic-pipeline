# [eva] multidim: check inner array bounds in Abstract_offset.add_index

- Source branch: `fix/eva-multidim-pointer-index-range` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/136-eva-multidim-pointer-index-range.patch`](../patches/136-eva-multidim-pointer-index-range.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/multidim/abstract_offset.ml`, `Abstract_offset.add_index` shifted the innermost `Index` bounds by a pointer index expression without checking whether the new index stayed inside the enclosing inner array bounds. Indexing a byte pointer past an inner subarray (for example `p[5] = 7` on `unsigned char m[2][4]`) updated the wrong abstract cell and left `m[1][1]` at 0, causing Eva to intersect to bottom without alarms and report `main` as non-terminating on valid ISO C99 code.

## Change

- Pass `base_typ` from `Cell_location.append_offset` (`plugins/eva/src/domains/multidim/cell_location.ml`) to `Abstract_offset.add_index` (`abstract_offset.mli` and `abstract_offset.ml`).
- Walk `base_typ` alongside the offset in `add_index` and validate the shifted index range against the inner array size using `assert_valid_index`, returning top when out of bounds.
- Add regression test `plugins/eva/tests/value/multidim_pointer_index_range.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`NON TERMINATING FUNCTION` with 0 alarms, exit 1); passes after installing the patch (`m[1][1] ∈ {7}`, `__retres ∈ {0}`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_pointer_index_range.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/multidim.c` and `multidim-relations.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
