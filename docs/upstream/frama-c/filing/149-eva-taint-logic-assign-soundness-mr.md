# [eva] taint: fix control-scope, LHS dependency, and indirect taint in logic_assign

- Source branch: `fix/eva-taint-logic-assign-soundness` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/149-eva-taint-logic-assign-soundness.patch`](../patches/149-eva-taint-logic-assign-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/taint_domain.ml`, `Domain.logic_assign_per_taint` had three soundness defects when interpreting ACSL `assigns` clauses:

1. It ignored active tainted control scope (`tainted_call` and `assume_stmts`), leaving assigned locations untainted when a specification ran under a tainted branch or tainted indirect call.
2. It ignored tainted address or index dependencies of the assigned LHS term itself (for example, `assigns a[k] \from \nothing` with tainted `k`).
3. It merged every tainted `\from` dependency into `locs_data` only, leaving `locs_control` empty even when the dependency was control-tainted or declared indirect, causing `!\tainted_indirectly(...)` checks to be proved valid.

## Change

- In `Domain.logic_assign_per_taint`, propagate direct taint (`locs_data`) only from direct `\from` dependencies intersecting `pre_state.locs_data`, and propagate control taint (`locs_control`) whenever `is_in_tainted_scope state` holds, a `\from` dependency intersects `pre_state.locs_control`, or a non-direct `\from` dependency intersects `pre_state.locs_data`.
- In `interpret_taint_logic.logic_assign`, evaluate LHS lvalue dependencies for `Eval.Assigns` clauses via `Eval_terms.tlval_deps` and add the assigned zone to `locs_control` when they intersect the pre-state taint.
- Add regression test `plugins/eva/tests/value/taint_logic_assign.c` and its oracle.
- Update `plugins/eva/tests/value/oracle/secureflow.0.res.oracle`, where calling `assigns_from(ptr)` with control-tainted `ptr` now produces an indirect non-interference warning instead of a direct one.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 soundness checks proved valid, exit 1); passes after installing the patch (3 soundness checks unknown and direct-taint check valid, exit 0).
- **ptests:** `./dev/test.sh plugins/eva/tests/value/taint_logic_assign.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -a plugins/eva/tests/value/secureflow.c`, `./dev/test.sh plugins/eva/tests/secure_flow`, and `./dev/test.sh plugins/eva/tests/value` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
