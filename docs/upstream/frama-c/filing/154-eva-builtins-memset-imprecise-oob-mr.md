# [eva] builtins: keep pre-state when imprecise memset tail is OOB

- Source branch: `fix/eva-builtins-memset-imprecise-oob` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/154-eva-builtins-memset-imprecise-oob.patch`](../patches/154-eva-builtins-memset-imprecise-oob.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_memory.ml`, `frama_c_memset_imprecise` writes the guaranteed prefix of size `size_min` and then calls `Cvalue.Model.add_binding ~exact:false state loc v` for the optional bytes between `size_min` and `size_max - 1`. Unlike `imprecise_copy`, it did not guard the result with `Cvalue.Model.is_reachable`, so when all offsets in the optional tail are out of bounds, `add_binding` returns bottom and Eva collapses valid C99 continuations (such as `memset(b, 0, n)` with `n = 2` on a 2-byte array, or `memset(b + 2, 0, 0)`) to dead code.

## Change

- In `plugins/eva/src/domains/cvalue/builtins_memory.ml`, check `Cvalue.Model.is_reachable` on the result of `Cvalue.Model.add_binding` for the optional imprecise tail in `frama_c_memset_imprecise` and keep the pre-tail state when it is bottom, matching `imprecise_copy`.
- Add regression test `plugins/eva/tests/builtins/memset_imprecise_oob.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 functions marked `NON TERMINATING FUNCTION`, 9 of 19 statements reached, exit 1); passes after installing the patch (`reached_a` and `reached_b` both `{1}`, 19 of 19 statements reached, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/memset_imprecise_oob.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins` and `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles (with the companion `builtins_memory.ml` and `builtins_string.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
