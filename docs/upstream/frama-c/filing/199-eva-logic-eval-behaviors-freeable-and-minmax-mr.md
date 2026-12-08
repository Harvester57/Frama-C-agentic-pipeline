# [eva] fix logic evaluation, behavior statuses, \freeable, \max/\min, and under-approx

- Source branch: `fix/eva-logic-eval-behaviors-freeable-and-minmax` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch`](../patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Seven defects across Eva's ACSL evaluation and specification-transfer modules cause false valid statuses, false invalid statuses, dead-code pruning, or an internal crash:

1. In `plugins/eva/src/legacy/logic_inout.ml`, `check_from` queries From dependencies at the under-approximated assigns zone instead of the over-approximated zone, so an imprecise lvalue whose under-approximation is empty validates a false `\from` clause.
2. In `plugins/eva/src/engine/transfer_logic.ml`, postconditions evaluated under `-eva-use-spec` emit hypothesis-free valid statuses even though the post-state is constructed solely from the unverified assigns clauses without analyzing the function body.
3. In `plugins/eva/src/engine/transfer_logic.ml`, `refine_active` marks behaviors with unknown assumes clauses as active on the per-behavior route and `emit_contract_status` emits raw invalid statuses when a behavior may be inactive.
4. In `plugins/eva/src/engine/transfer_logic.ml`, `interp_annot` disables state reduction for behavior-scoped assertions and loop invariants when the behavior's assumes clause is unknown, but still emits raw invalid statuses.
5. In `plugins/eva/src/legacy/eval_terms.ml` and `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, `\freeable` checks only membership in the monotonic dynamic allocation table without checking whether the base is still live in the memory state, so a freed pointer remains freeable and a negated postcondition prunes the caller's continuation.
6. In `plugins/eva/src/legacy/eval_terms.ml`, `eval_quantifier_extremum` evaluates empty sub-ranges outside exact integer bounds and calls `backward_left` on bottom values, crashing `Ival.project_float` on real arithmetic bodies.
7. In `plugins/eva/src/legacy/eval_op.ml`, `find_offsm_under` in the interval offset branch ignores the binding end offset and stride-to-size alignment, allowing truncated or misaligned bindings into the under-approximation used by `\subset`.

## Change

- Evaluate both under- and over-approximated assigns zones in `logic_inout.ml`, keeping the under-approximation for assigns inclusion and stated dependencies while passing the over-approximation to `check_from`.
- Update `transfer_logic.ml` to weaken true postcondition statuses to unknown under `-eva-use-spec`, separate definite behavior activity from per-behavior reduction in `refine_active` so potentially inactive behaviors weaken invalid statuses to unknown in `emit_contract_status`, and apply the same weakening in `interp_annot` for behavior-scoped code annotations.
- Pass the current memory state to `Builtins_malloc.freeable` and verify base liveness with `Cvalue.Model.find_base`.
- Guard `eval_quantifier_extremum` and `compute_extremum` in `eval_terms.ml` against empty sub-ranges and bottom values before invoking `backward_left`, and preserve bound dependencies via `return`.
- Check binding end offsets and aligned read positions in `Eval_op.find_offsm_under` before adding interval bindings to the under-approximation.
- Add regression test `plugins/eva/tests/value/logic_eval_soundness.c` with its oracle, and update four existing oracles whose previous outputs reflected the fixed unsoundness (`assigns_from`, `behaviors1`, `postcond_leaf`, and `tests/spec/behavior_assert`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all 7 sub-cases reproduce, including `Ival.project_float` exit 125 on the real extremum case); passes after installing the patch (all 7 sub-cases fixed, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/logic_eval_soundness.c` fails on unpatched `master` and passes with the patch. `./dev/test.sh -p plugins/eva/tests/value plugins/eva/tests/builtins plugins/eva/tests/float tests/spec` passes with zero unexpected diffs (only the four soundness-corrected oracles listed above). `./dev/test.sh -p plugins/eva/tests/idct plugins/eva/tests/traces plugins/eva/tests/secure_flow` also passes with zero diffs.
- **Patch round-trip and lint:** `git am --3way --keep-non-patch` applies cleanly on `master` `438c6df4` with zero mode changes, and `./dev/check-files.sh -p HEAD~1` passes on all 12 touched files.
- **Not run:** test suites outside `plugins/eva/tests` and `tests/spec`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
