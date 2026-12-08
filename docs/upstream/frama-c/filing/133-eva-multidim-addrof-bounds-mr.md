# [eva] multidim: reject AddrOf and StartOf in Bound.linearity

- Source branch: `fix/eva-multidim-addrof-bounds` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/133-eva-multidim-addrof-bounds.patch`](../patches/133-eva-multidim-addrof-bounds.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/multidim/segmentation.ml`, `Bound.linearity` returned 0 for `AddrOf`
and `StartOf` expressions without inspecting their offsets. Because `Bound.of_exp` relies on
`Bound.linearity` to check whether an index expression is supported as a symbolic bound, this
caused two defects:

- Index expressions containing variable offsets inside `AddrOf` (such as `&b[j] - &b[0]`) were
  accepted as symbolic bounds with linearity 0 in `j`, leaving the bound stale after assigning `j`
  and causing a subsequent read to collapse to bottom without alarms.
- Index expressions containing `AddrOf` or `StartOf` (such as `i + (p - b)`) were accepted as
  symbolic bounds and later triggered a fatal internal error in `Cell_oracle.default_oracle` when
  comparing bounds.

## Change

- In `plugins/eva/src/domains/multidim/segmentation.ml`, move `AddrOf _` and `StartOf _` in
  `Bound.linearity` to raise `UnsupportedBoundExpression`, so `Typed_memory` callers fall back to
  constant interval bounds via the oracle.
- Add regression test `plugins/eva/tests/value/multidim_addrof_bounds.c` and its oracle covering
  both triggers.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (soundness
  trigger reports `NON TERMINATING FUNCTION` with 0 alarms; crash trigger aborts with exit 4;
  reproducer exits 1); passes after installing the patch (both triggers reach expected final states
  with exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_addrof_bounds.c` fails on
  unpatched `master` (exit 4, hitting both triggers) and passes with the patch;
  `./dev/test.sh -p` and `-c multidim` on `plugins/eva/tests/value/multidim.c` and
  `plugins/eva/tests/value/multidim-relations.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducers and
tests described above.
