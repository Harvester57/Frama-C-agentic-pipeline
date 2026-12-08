# [eva] Fix queries, results, widen, split annotations, and red-status defects

- Source branch: `fix/eva-queries-results-widen-annotations` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/197-eva-queries-results-widen-and-annotations.patch`](../patches/197-eva-queries-results-widen-and-annotations.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Six defects across Eva's widening, annotation, cvalue-query, result-serialization, query-API, and red-status modules cause crashes, unsound results, and dropped diagnostics:

1. In `plugins/eva/src/utils/widen.ml`, `dynamic_bases_of_lval` folded over `Addresses.Bits` without catching `Abstract_interp.Error_Top`, crashing Eva on dynamic widening hints in a `Top` state.
2. In `plugins/eva/src/utils/eva_annotations.ml`, `SplitTermAnnotation` encoded `\cases` as the string literal `"\\cases"`, colliding with user string literals in `split` annotations and rewriting them into `\eva::split \cases;`.
3. In `plugins/eva/src/domains/cvalue/cvalue_queries.ml`, `backward_location` called `Cvalue.Model.find` with default bottom conflation on aggregate lvalues, collapsing initialized structs with uninitialized padding bytes to bottom.
4. In `plugins/eva/src/utils/eva_results.ml`, `get_results` skipped `Property.IPReachable` properties, so a `set_results (get_results ())` round-trip promoted dead properties from `Valid_but_dead` to unconditionally `Valid`.
5. In `plugins/eva/src/utils/results.ml`, `is_empty` returned true on `Top` and `in_cvalue_state` requests, `Response.consolidated` returned `Ok` on `Top` instead of `Error Top`, `is_bottom` checked only the outer response layer rather than the inner evaluation result, `by_callstack` asserted false on `in_cvalue_state`, and `callee` dropped call arguments when filtering compatible function pointers.
6. In `plugins/eva/src/utils/red_statuses.ml` and `plugins/eva/src/legacy/eval_annots.ml`, `is_red` missed global-initializer alarms stored under `Kglobal`, and `mark_green_and_red` emitted `False_if_reachable` for invalid `\at(_, L)` assertions without registering them as red statuses.

## Change

- Catch `Abstract_interp.Error_Top` in `Widen.dynamic_bases_of_lval`.
- Encode `ConditionalCases` as an empty term list in `SplitTermAnnotation`, and warn and ignore ACSL string literals in `Partitioning_parameters.translate_flow_annotation` instead of aborting during term-to-expression conversion.
- Pass `~conflate_bottom:(Ast_types.C.is_scalar lval.Eva_ast.typ)` in `Cvalue_queries.backward_location`.
- Stop skipping `Property.IPReachable` in `Eva_results.get_results` so reachability hypotheses round-trip through `set_results`.
- In `plugins/eva/src/utils/results.ml`: map `` `Top `` to `Response.Top` in `Response.consolidated` (while evaluating `eval_lval`, `eval_exp`, `eval_address`, and `eval_callee` in `Engine.Dom.top` when the response is `Top` to preserve syntactic address and direct-callee precision for `inout`), define `is_empty` via `Response.is_bottom (get req)`, return an empty list from `by_callstack` on `Cvalue _`, inspect the inner evaluation value/location in `is_bottom`, and forward call arguments from `callee` to `Engine.Eval.eval_function`.
- Check `Kglobal` (for both alarm and property entries) in `Red_statuses.is_red`, and register newly invalidated annotations in `Eval_annots.mark_green_and_red` when not already recorded as red.
- Add regression tests `plugins/eva/tests/value/split_cases_literal.c`, `plugins/eva/tests/value/backward_padded_struct.c`, and `plugins/eva/tests/utils/queries-results-widen-red.t`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all 6 groups fail, including exit 125 on `widen_top.c` and 6/6 failures in `results.ml`); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** the three new regression tests (`split_cases_literal.c`, `backward_padded_struct.c`, and `queries-results-widen-red.t`) fail on unpatched `master` and pass with the patch; `./dev/test.sh -p` passes with zero diffs on existing oracles across `plugins/eva/tests/value`, `plugins/eva/tests/float`, `plugins/eva/tests/builtins`, and `plugins/eva/tests/utils`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
