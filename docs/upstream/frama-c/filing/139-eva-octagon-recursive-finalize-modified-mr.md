# [eva] octagon: revert recursive copy bases in finalize_call

- Source branch: `fix/eva-octagon-recursive-finalize-modified` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/139-eva-octagon-recursive-finalize-modified.patch`](../patches/139-eva-octagon-recursive-finalize-modified.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/octagons.ml`, `Domain.finalize_call` ignored its `recursion` argument and passed `post.modified` directly to `kill` when restoring `pre`. When a recursive callee modified a caller local through a pointer, `post.modified` contained the recursive copy base (`\copy<x>[k]`) rather than `x`, so `kill post.modified pre` failed to invalidate pre-call octagonal relations on `x`. Evaluating expressions depending on `x` after the recursive call could then derive bottom without alarms on clean ISO C99 code.

## Change

- In `plugins/eva/src/domains/octagons.ml`, add `revert_modified` to substitute copy bases back to their original caller bases in `post.modified` via `recursion.substitution`, and apply it in `Domain.finalize_call` before `kill` (and before joining `modified` in interprocedural mode).
- Add regression test `plugins/eva/tests/value/octagon_recursive_modified.c` and its oracles for both default and `-eva-octagon-through-calls` configurations.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (evaluates `x - y` to bottom without alarms and marks `main` non-terminating, exit 1); passes after installing the patch (`reached ∈ {0; 1}`, 100% statement coverage, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/octagon_recursive_modified.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p` on `octagons.c`, `octagons-pointers.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`, and `recursion.c` under `plugins/eva/tests/value` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside the targeted `plugins/eva/tests/value` tests above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
