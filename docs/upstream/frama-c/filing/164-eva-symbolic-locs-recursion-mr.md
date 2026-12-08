# [eva] symbolic-locs: clear recursion base dependencies on call start and return

- Source branch: `fix/eva-symbolic-locs-recursion` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/164-eva-symbolic-locs-recursion.patch`](../patches/164-eva-symbolic-locs-recursion.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/symbolic_locs.ml`, `D.start_call` on recursive calls used `Memory.remove_variables`, which consulted only `syntactic_deps`, leaving bindings such as `*p -> {5}` whose zone covers caller locals alive when an alias modifies them in the callee and proving true checks invalid. On return, `D.finalize_call` ignored `recursion`, keeping inner-instance bindings over reverted shadow copies (`\copy<x>[1]`) alive to contradict subsequent caller writes and derive bottom without alarms.

## Change

- Update `Memory.remove_variables` to remove bindings referencing a variable in either `deps` or `syntactic_deps`.
- Add `remove_recursion_vars` and invoke it on `Some recursion` in both `D.start_call` and `D.finalize_call` over all substituted locals/formals, shadow copies, and withdrawn variables.
- Add regression test `plugins/eva/tests/value/symbolic_locs_recursion.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`res == 7` proved invalid and `rec_finalize` / `main` marked non-terminating without alarms, exit 1); passes after installing the patch (`res == 7` unknown, `res == 9` valid, 100% statement coverage, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/symbolic_locs_recursion.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`); `./dev/test.sh -p plugins/eva/tests/value`, `plugins/eva/tests/builtins`, and `-c symblocs` on `symbolic_locs.i`, `alloc_weak.c`, and `malloc-optimistic.c` pass with zero diffs on existing oracles when stacked with the companion `symbolic_locs.ml` fixes.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
