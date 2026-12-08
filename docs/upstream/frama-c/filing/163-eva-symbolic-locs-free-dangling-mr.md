# [eva] symbolic-locs: invalidate bindings referencing freed bases

- Source branch: `fix/eva-symbolic-locs-free-dangling` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/163-eva-symbolic-locs-free-dangling.patch`](../patches/163-eva-symbolic-locs-free-dangling.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/symbolic_locs.ml`, `Memory.v_deps` records `Base.Allocated` bases from stored pointer values in `syntactic_deps`, but `D.logic_assign` ignored the logic clause and only called `Memory.kill`. Because `Memory.kill` checks only zone dependencies in `deps`, bindings such as `t[i] -> {p}` whose dependency zone does not include the allocated block survived `free(p)` and masked the cvalue domain's `!\dangling(&t[i])` alarm.

## Change

- In `D.logic_assign`, handle `Some (Eval.Frees _, _)` by extracting the bases of the freed location (`Addresses.Bits.get_bases loc.addr`) and removing every binding referencing any of those bases in either `deps` or `syntactic_deps` (or resetting to `Memory.top` if the base set is top).
- Add regression test `plugins/eva/tests/value/symbolic_locs_free.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (only 1 escaping-address alarm, missing `!\dangling(&t[i])`, exit 1); passes after installing the patch (2 escaping-address alarms including `!\dangling(&t[i])`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/symbolic_locs_free.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`); `./dev/test.sh -p plugins/eva/tests/value`, `plugins/eva/tests/builtins`, and `-c symblocs` on `symbolic_locs.i`, `alloc_weak.c`, and `malloc-optimistic.c` pass with zero diffs on existing oracles when stacked with the companion `symbolic_locs.ml` fixes.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
