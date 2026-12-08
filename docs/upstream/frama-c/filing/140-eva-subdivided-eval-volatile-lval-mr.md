# [eva] subdivided-eval: exclude volatile lvalues from non-linear subdivision

- Source branch: `fix/eva-subdivided-eval-volatile-lval` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/140-eva-subdivided-eval-volatile-lval.patch`](../patches/140-eva-subdivided-eval-volatile-lval.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/engine/subdivided_evaluation.ml`, `Make.make_info_list` filtered non-linear lvalue candidates only with `can_be_subdivided` and did not check `info.lv_record.volatile_expr`. Subdividing a volatile lvalue that occurs multiple times in an expression forced all reads to share each split subvalue in `cleared_valuation`, causing false Valid proofs, dropped signed-overflow and `\is_finite` alarms, and unsound interval narrowing.

## Change

- In `plugins/eva/src/engine/subdivided_evaluation.ml`, exclude any candidate with `info.lv_record.volatile_expr` in `Make.make_info_list`.
- Add regression test `plugins/eva/tests/value/subdiv_volatile.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`r0 ∈ {0}`, check proved Valid, 4 alarms dropped, exit 1); passes after installing the patch (`r0 ∈ [-255..255]`, check unknown, all 7 alarms preserved, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/subdiv_volatile.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value` (all 419 default-config tests, including `nonlin.c`, `volatile.c`, `volatile2.i`, and `volatilestruct.c`) passes with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
