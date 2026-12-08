# [eva] offsm: reinterpret float slices in bnot

- Source branch: `fix/eva-offsm-bnot-float-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/144-eva-offsm-bnot-float-crash.patch`](../patches/144-eva-offsm-bnot-float-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/values/offsm_value.ml`, `bnot` applies `V_Or_Uninitialized.map V.bitwise_signed_not` directly to every slice of an offsetmap. When a slice holds a floating-point `Ival.Float` value, `Ival.bitwise_signed_not` (`src/kernel/services/abstract_interp/ival.ml`, line 979) fails with `assert false`.

## Change

- In `plugins/eva/src/values/offsm_value.ml`, update `bnot` to detect float slices via `Ival.is_float` (preserving non-float integer and pointer slices untouched so integer interval precision is unchanged) and reinterpret float slices with `V.reinterpret_as_int` at the slice width before calling `V.bitwise_signed_not`.
- Add regression test `plugins/eva/tests/value/offsm_bnot_float.i`, its module `offsm_bnot_float.ml`, and its oracle covering 32-bit and 64-bit float singletons, float ranges, negative zero, non-IEEE slice widths, mixed float/int offsetmaps, and integer intervals.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 4 checks fail, exit 1); passes after installing the patch (4 of 4 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/offsm_bnot_float.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value` (default config) and `./dev/test.sh -p -c bitwise` on `bitwise.i` and `bitwise_reduction.i` pass with zero diffs on existing oracles (with the companion `offsm_value.ml` and `offsm_domain.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
