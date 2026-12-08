# [eva] symbolic-locs: restrict MemExec filter to zone bases and make K2V.merge total

- Source branch: `fix/eva-symbolic-locs-memexec` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/162-eva-symbolic-locs-memexec-soundness-crash.patch`](../patches/162-eva-symbolic-locs-memexec-soundness-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/symbolic_locs.ml`, `Memory.filter` selected keys using `gather_keys`, which merges `deps` and `syntactic_deps`. Because `v_deps` records bases referenced by stored pointer values in `syntactic_deps`, a binding whose own dependency zone lies outside the callee's bases (such as `t[i] -> {&x}` when the callee writes `*g` = `x`) was retained in the cached output. On a MemExec cache hit, `D.reuse` then re-injected the stale binding after the caller modified `t`, deriving bottom without alarms on valid C code, or hit a conflict with `current_input` where `K2V.merge` aborted with `assert false` at line 62.

## Change

- Factor out `fold_deps` in `Memory` and update `Memory.filter` to keep only keys present in `values` whose entire dependency zone lies within `bases`.
- Update `K2V.merge` to use the dedicated `.merge` cache name and a right-biased `decide` function matching `HCEToZone.merge`, removing `assert false`.
- Add regression test `plugins/eva/tests/value/symbolic_locs_memexec.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`led to bottom without alarms` in `test_stale_reuse` and `Assertion failed` at `symbolic_locs.ml`, line 62, exit 125); passes after installing the patch (2 valid checks, 0 alarms, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/symbolic_locs_memexec.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`); `./dev/test.sh -p plugins/eva/tests/value`, `plugins/eva/tests/builtins`, and `-c symblocs` on `symbolic_locs.i`, `alloc_weak.c`, and `malloc-optimistic.c` pass with zero diffs on existing oracles when stacked with the companion `symbolic_locs.ml` fixes.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
