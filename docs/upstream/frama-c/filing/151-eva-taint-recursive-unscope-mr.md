# [eva] taint: handle recursive call scoping and substitution

- Source branch: `fix/eva-taint-recursive-unscope` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/151-eva-taint-recursive-unscope.patch`](../patches/151-eva-taint-recursive-unscope.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Taint_domain` ignored the `recursion` descriptor in `TransferSingleTaint.start_call` and
`TransferSingleTaint.finalize_call`. Because `Domain.leave_scope` removes all formals and locals
of the callee before `finalize_call`, leaving a recursive call erased caller locals' and formals'
taint in the enclosing frame, and pointer writes through recursive copy bases were neither
translated on entry nor reverted on exit.

## Change

- Add helpers in `plugins/eva/src/domains/taint_domain.ml` to substitute bases in a
  `Memory_zone.t` and revert recursive copy varinfos when looking up call-site lvalue locations.
- In `TransferSingleTaint.start_call`, apply `recursion.substitution` to taint zones, withdraw
  `recursion.base_withdrawal` after evaluating actual arguments against the pre-withdrawal state,
  and update formal taint zones independently.
- In `TransferSingleTaint.finalize_call`, revert `recursion.substitution` on `post` taint zones
  and restore `recursion.base_withdrawal` taint from `pre`.
- Add regression test `plugins/eva/tests/value/taint_recursive_unscope.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (proves
  `!\tainted(out)` valid with zero alarms, exit 1); passes after installing the patch (check
  status unknown, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/taint_recursive_unscope.c` fails on
  unpatched `master` and passes with the patch; full `plugins/eva/tests/value` and
  `plugins/eva/tests/secure_flow` suites pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
