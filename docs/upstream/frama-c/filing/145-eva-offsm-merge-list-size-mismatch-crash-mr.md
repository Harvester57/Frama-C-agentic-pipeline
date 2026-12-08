# [eva] offsm: return Top on width mismatch in merge_list

- Source branch: `fix/eva-offsm-merge-list-size-mismatch-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/145-eva-offsm-merge-list-size-mismatch-crash.patch`](../patches/145-eva-offsm-merge-list-size-mismatch-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/values/offsm_value.ml`, `merge_list` asserts that both offsetmap range lists have equal starting offsets and equal total length, crashing with `assert false` at line 160 when `Offsm.forward_binop` is called on two `O` offsetmaps of different bit-widths.

## Change

- In `plugins/eva/src/values/offsm_value.ml`, replace the assertions in `merge_list` on length and start-offset mismatch with a local `Size_mismatch` exception, catch it in `map2` to return `None` (`V_Offsetmap.t option`), update `CacheOr`, `CacheAnd`, and `CacheXor` to store `V_Offsetmap.t option`, and return `Top` in `Offsm.forward_binop` when `None` is returned.
- Add regression test `plugins/eva/tests/value/offsm_merge_list_size_mismatch.i`, its module `offsm_merge_list_size_mismatch.ml`, and its oracle covering mismatched-width `BOr`, `BAnd`, and `BXor` calls alongside equal-width multi-slice operations.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 4 checks fail, exit 1); passes after installing the patch (4 of 4 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/offsm_merge_list_size_mismatch.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value` (default config) and `./dev/test.sh -p -c bitwise` on `bitwise.i` and `bitwise_reduction.i` pass with zero diffs on existing oracles (with the companion `offsm_value.ml` and `offsm_domain.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
