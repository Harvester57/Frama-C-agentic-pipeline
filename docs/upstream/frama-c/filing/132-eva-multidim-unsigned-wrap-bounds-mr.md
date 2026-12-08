# [eva] multidim: check for integer wraparound in symbolic bounds

- Source branch: `fix/eva-multidim-unsigned-wrap-bounds` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/132-eva-multidim-unsigned-wrap-bounds.patch`](../patches/132-eva-multidim-unsigned-wrap-bounds.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In the Eva multidim domain, symbolic array segmentation bounds evaluate `Exp (e, c)` as an
unbounded mathematical sum, but three places assumed C integer arithmetic never wraps around:
`Bound.of_exp` normalized wrapping `x + c`, `c + x`, and `x - c` expressions into mathematical
offsets; `Bound.linearity` treated wrapping negation, addition, and subtraction as linear; and
`Cell_memory.Model.update_var_references` shifted bounds linearly on `i = i + c` without checking
for wraparound. On valid ISO C99 unsigned wraparound (such as `a[i + 4294967295u]` with `i == 1`
or `i--` at `i == 0`), multidim disagreed with cvalue and reduced a valid array read to bottom
with zero alarms, marking reachable functions as non-terminating.

## Change

- In `plugins/eva/src/domains/multidim/segmentation.ml` and `segmentation.mli`, add a range check
  `Bound.may_overflow` respecting `-warn-unsigned-overflow` and `-warn-signed-overflow`, pass
  `~oracle` to `Bound.of_exp` (updated at all call sites in `typed_memory.ml`) so normalization
  only splits non-wrapping additions and subtractions, and reject wrapping integer operators in
  `Bound.linearity` when the subexpression depends on the target variable.
- In `plugins/eva/src/domains/multidim/cell_memory.ml`, guard `Model.update_var_references` with
  `Bound.may_overflow` on both the operation type and the destination variable type so wrapping
  increments fall back to constantifying or dropping bounds instead of shifting them linearly.
- Add regression test `plugins/eva/tests/value/multidim_unsigned_wrap.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (reduces
  `a[0]` to bottom without alarms and marks both functions non-terminating, exit 1); passes after
  installing the patch (both functions terminate with `__retres ∈ {7}`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_unsigned_wrap.c` fails on
  unpatched `master` and passes with the patch; existing multidim tests (`multidim.c` and
  `multidim-relations.c` in default and `-c multidim` configurations) pass with zero diffs on
  existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
