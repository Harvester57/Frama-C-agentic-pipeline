# [eva] Fix builtin clobbered_set, typedef dispatch, extra args, and Frama_C_assert

- Source branch: `fix/eva-builtins-dispatch-scoping-assert` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/198-eva-builtins-dispatch-scoping-and-assert.patch`](../patches/198-eva-builtins-dispatch-scoping-and-assert.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Four defects in Eva's cvalue builtin dispatch and `Frama_C_assert` cause missed escaping-local alarms, an internal assertion failure, a spurious user-error abort, and unsound or crashing behavior on aggregate arguments:

1. In `plugins/eva/src/engine/compute_functions.ml` and `plugins/eva/src/domains/cvalue/builtins.ml`, `compute_builtin` extracted only the memory model from the specification's post-state and `Builtins.process_result` replaced the `Cvalue_domain` clobbered-locals set with a fresh empty set. For `Result` builtins such as `Frama_C_offset`, this erased bases clobbered by the function specification and suppressed both `locals-escaping` warnings and dangling-pointer alarms.
2. `Builtins.inconsistent_builtin_typ` inspected the function type node without unrolling typedefs, raising an internal assertion failure on functions declared through a function-type typedef.
3. `Builtins.compute_arguments` unconditionally appended trailing `call.rest` arguments onto `call.arguments`. When a non-variadic builtin such as `malloc` was called through a weakly compatible function pointer with extra arguments, `apply_builtin` aborted the analysis under default `-eva-builtins-auto`.
4. In `plugins/eva/src/domains/cvalue/builtins_misc.ml`, `Frama_C_assert` did not check whether its argument had scalar type or was bottom: passing an uninitialized struct silently reported `Frama_C_assert: true` with zero alarms, while passing a struct containing zero crashed Eva with a fatal `non-scalar type` error.

## Change

- Pass the full cvalue post-state (memory model and clobbered set) from `Compute_functions.compute_builtin` into `Builtins.apply_builtin` and propagate the specification's clobbered bases into the returned clobbered set for `Result` builtins in `Builtins.process_result`.
- Unroll `Kernel_function.get_type kf` via `Ast_types.C.unroll_node` in `Builtins.inconsistent_builtin_typ`.
- In `Builtins.compute_arguments`, omit trailing `call.rest` arguments when the callee has a fixed non-variadic prototype (`TFun (_, Some _, false)`).
- In `Builtins_misc.frama_C_assert`, warn and ignore non-scalar arguments instead of passing them to `Cvalue_queries.reduce`, and treat `Cvalue.V.is_bottom` arguments as false/bottom rather than falling through to `Frama_C_assert: true`.
- Add regression test `plugins/eva/tests/builtins/dispatch_scoping_and_assert.c` and its five oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all 5 checks fail, including exit 125 on `typedef.c`, exit 1 on `extra-args.c`, and exit 4 on `struct.c`); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/dispatch_scoping_and_assert.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p` passes with zero diffs on existing oracles across `plugins/eva/tests/builtins`, `plugins/eva/tests/value`, `plugins/eva/tests/float`, and `plugins/eva/tests/utils`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
