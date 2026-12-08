# [eva] offsm: normalize slice remainder modulo size_v in merge_list

- Source branch: `fix/eva-offsm-merge-list-negative-rem` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/141-eva-offsm-merge-list-negative-rem.patch`](../patches/141-eva-offsm-merge-list-negative-rem.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

When `Offsm_value.merge_list` in `plugins/eva/src/values/offsm_value.ml` splits an offsetmap slice whose interval extends past the partner slice, it shifts the remainder by a negative offset `d` without reducing modulo the slice period (`s2` or `s1`). This violates the `Rel.check ~rem ~modu` invariant on resulting `V_Offsetmap.t` nodes, breaks `V_Offsetmap.equal` and `Offsm.equal` antisymmetry against canonical offsetmaps, and causes `Rel.is_zero` to return false when `-s mod s = 0`.

## Change

- In `plugins/eva/src/values/offsm_value.ml` (`merge_list`), reduce the shifted remainder modulo the slice period via `Rel.erem` in both splitting branches, matching `Offsetmap.realign`.
- Add regression test `plugins/eva/tests/value/offsm_merge_list_rem.i`, its module `offsm_merge_list_rem.ml`, and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (5 of 6 checks fail, exit 1); passes after installing the patch (6 of 6 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/offsm_merge_list_rem.i` fails on unpatched `master` and passes with the patch; `bitwise.i`, `bitwise_reduction.i`, `bitwise_pointer.i`, `bitwise_float.c`, and `unit_tests.i` pass in default config and `-c bitwise` with zero oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
