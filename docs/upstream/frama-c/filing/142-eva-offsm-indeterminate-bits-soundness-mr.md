# [eva] offsm: preserve uninitialized and escaping flags in read_bit and sign extension

- Source branch: `fix/eva-offsm-indeterminate-bits-soundness` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/142-eva-offsm-indeterminate-bits-soundness.patch`](../patches/142-eva-offsm-indeterminate-bits-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

Two functions in `plugins/eva/src/values/offsm_value.ml` stripped `V_Or_Uninitialized` flags via `V_Or_Uninitialized.get_v`:

1. `read_bit` discarded initialization and escaping flags and mapped bottom (`contains_zero = false, contains_non_zero = false`) to `` `Zero ``, causing `explode_range` to overwrite `UNINITIALIZED`, `ESCAPINGADDR`, `BOTVALUE`, and possibly uninitialized zero slices with initialized `{0}`.
2. `sign_bit` discarded flags via `get_v` and `signed_default` re-wrapped the result with `V_Or_Uninitialized.initialized`, turning `UNINITIALIZED` and `ESCAPINGADDR` sign bits into initialized `BOTVALUE` during signed casts and signed right shifts.

## Change

- In `plugins/eva/src/values/offsm_value.ml` (`read_bit`), return `` `ZeroOne `` when `V_Or_Uninitialized.is_indeterminate` holds or when the projected `Ival` is bottom.
- In `sign_bit` and `signed_default`, pass the `V_Or_Uninitialized.t` sign bit directly to `V_Offsetmap.create` without stripping or re-wrapping its flags.
- Add regression test `plugins/eva/tests/value/offsm_indeterminate.i`, its module `offsm_indeterminate.ml`, and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (8 of 9 checks fail, exit 1); passes after installing the patch (9 of 9 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/offsm_indeterminate.i` fails on unpatched `master` and passes with the patch; `bitwise.i`, `bitwise_reduction.i`, `bitwise_pointer.i`, `bitwise_float.c`, and `unit_tests.i` pass in default config and `-c bitwise` with zero oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
