# [eva] cvalue: handle Float values at Base.null in assume_pointer

- Source branch: `fix/eva-cvalue-assume-pointer-float` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/138-eva-cvalue-assume-pointer-float.patch`](../patches/138-eva-cvalue-assume-pointer-float.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/values/cvalue_forward.ml`, `assume_pointer` converted its byte-indexed `Cvalue.V.t` argument via `Addresses.Bits.of_bytes`, which applies `Ival.scale`. Because `Ival.scale` widens any `Float _` interval to `Ival.top`, floating-point values bound to `Base.null` lost their bounds and collapsed to `Unknown({0})` instead of `False` on non-zero floats such as 1.0 or -0.0 (and spuriously injected `NULL` into mixed values such as `{1.0; &x}`).

## Change

- In `plugins/eva/src/values/cvalue_forward.ml`, inspect `Cvalue.V.find Base.null value` before `Addresses.Bits.of_bytes`. When it is a float interval, replace `Base.null`'s binding with `Ival.zero` if `Fval.contains_plus_zero` holds and `Ival.bottom` otherwise, and report `Unknown` rather than `True` when the reduced result is non-bottom.
- Add regression test `plugins/eva/tests/value/cvalue_assume_pointer_float.i`, its module `cvalue_assume_pointer_float.ml`, and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 5 checks fail, exit 1); passes after installing the patch (5 of 5 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/cvalue_assume_pointer_float.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/unit_tests.i` and `./dev/test.sh -p plugins/eva/tests/value/invalid_pointer.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** full test suites outside the targeted tests above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
