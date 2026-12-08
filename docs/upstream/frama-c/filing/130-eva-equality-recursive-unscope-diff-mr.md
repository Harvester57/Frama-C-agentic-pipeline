# [eva] equality: keep modified_zone across Deleted kills in kill

- Source branch: `fix/eva-equality-recursive-unscope-diff` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/130-eva-equality-recursive-unscope-diff.patch`](../patches/130-eva-equality-recursive-unscope-diff.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/equality/equality_domain.ml`, `Make.kill` subtracted unscoped
variables' zones from `modified_zone` on `Hcexprs.Deleted`. On a recursive call where the callee
modifies a caller's local variable through a pointer, leaving the callee scope unscoped the same
`varinfo` and erased that write from `modified_zone`. `finalize_call` then failed to invalidate
stale caller equalities under `-eva-equality-through-calls formals` or `none`, deriving bottom
without alarms on valid ISO C99 code.

## Change

- In `plugins/eva/src/domains/equality/equality_domain.ml`, keep `modified_zone` unchanged on
  `Hcexprs.Deleted` in `Make.kill`.
- Add regression test `plugins/eva/tests/value/equality_recursive_unscope.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (derives bottom
  without alarms and marks `main` non-terminating, exit 1); passes after installing the patch
  (check valid, `out_diff ∈ {97; 98}`, `__retres ∈ {0}`, 100% statement coverage, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/equality_recursive_unscope.c` fails on
  unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/equality.c`
  and `-c equality plugins/eva/tests/value/equality.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
