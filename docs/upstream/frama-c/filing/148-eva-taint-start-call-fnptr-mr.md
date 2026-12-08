# [eva] taint: propagate tainted_call across indirect function pointer calls

- Source branch: `fix/eva-taint-start-call-fnptr` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/148-eva-taint-start-call-fnptr.patch`](../patches/148-eva-taint-start-call-fnptr.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/taint_domain.ml`, `TransferSingleTaint.start_call` computed `tainted_call` solely from `is_in_tainted_scope state`, ignoring whether the indirect callee expression in the call statement was tainted. Calls through a tainted function pointer or a function pointer array with a tainted index therefore entered the callee with `tainted_call = false`, failing to taint side effects and return values.

## Change

- In `TransferSingleTaint.start_call`, inspect `stmt.skind` for `Instr (Call (_, Mem callee_exp, _, _))`, evaluate its memory dependencies via `Eva_ast.PreciseDepsOf.zone_of_exp`, and set `tainted_call` when either `is_in_tainted_scope state` holds or the callee expression zone intersects `state`.
- Add regression test `plugins/eva/tests/value/taint_call_fnptr.c` and its oracle.
- Update `plugins/eva/tests/secure_flow/oracle/funcall12.0.res.oracle`, where the indirect call `ptr(arg)` now propagates taint to `result` and `global_x` instead of failing the assertion as invalid and marking `main` non-terminating.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (both checks proved valid, exit 1); passes after installing the patch (both checks reported unknown, exit 0).
- **ptests:** `./dev/test.sh plugins/eva/tests/value/taint_call_fnptr.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -a plugins/eva/tests/secure_flow/funcall12.c`, `./dev/test.sh plugins/eva/tests/secure_flow`, and `./dev/test.sh plugins/eva/tests/value` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
