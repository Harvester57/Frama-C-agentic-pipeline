# [eva] octagon: evaluate Ne comparisons through octagons

- Source branch: `fix/eva-octagon-eval-ne-missing` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/114-eva-octagon-eval-ne-missing.patch`](../patches/114-eva-octagon-eval-ne-missing.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/octagons.ml` (lines 520 to 530), `Rewriting.evaluate_through_octagons`
handled `Lt`, `Gt`, `Le`, `Ge`, and `Eq`, but omitted `Ne`. When an octagon proved `x - y == -1`
or `x - z == 0`, Eva evaluated `x != y` and `x != z` as `{0; 1}` instead of 1 and 0.

## Change

- Add a `BinOp (Ne, e1, e2, _)` case to `Rewriting.evaluate_through_octagons` returning `Ival.one`
  when `e1 - e2` does not contain 0 and `Ival.zero` when `e1 - e2` is `{0}`.
- Add regression test `plugins/eva/tests/value/octagon_eval_ne.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (0 valid, 2
  unknown, exit 1); passes after installing the patch (2 valid, 0 unknown, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/octagon_eval_ne.c` and all existing
  octagon tests (`octagons.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`,
  `octagons-pointers.c`) pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
