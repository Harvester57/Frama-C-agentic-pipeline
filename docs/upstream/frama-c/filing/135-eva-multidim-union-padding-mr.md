# [eva] multidim: include union padding in Typed_memory.raw

- Source branch: `fix/eva-multidim-union-padding` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/135-eva-multidim-union-padding.patch`](../patches/135-eva-multidim-union-padding.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/multidim/typed_memory.ml`, `Typed_memory.ProtoMemory.raw` returned only `raw u.union_value` for a `Union` node and dropped `u.union_padding`. After refining a smaller union member (such as `u.c == 0`), reading a larger member (`u.i`) fell back to `raw` and ignored the non-zero padding bytes, causing the product with cvalue to evaluate to bottom without alarms and mark a reachable branch dead on valid ISO C99 code.

## Change

- Join `u.union_padding` with `raw u.union_value` in the `Union` branch of `Typed_memory.ProtoMemory.raw`.
- Add regression test `plugins/eva/tests/value/multidim_union_padding.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`u.i` evaluates to bottom without alarms, 7/10 statements reached, exit 1); passes after installing the patch (`__retres ∈ {0; 1}`, 10/10 statements reached, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_union_padding.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/multidim.c` and `multidim-relations.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
