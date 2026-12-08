# [kernel] Lmap_bitwise.is_included: no empty-map shortcut unless default is bottom

- Source branch: `fix/kernel-lmap-bitwise-is-included-fast-path` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/117-kernel-lmap-bitwise-is-included-fast-path.patch`](../patches/117-kernel-lmap-bitwise-is-included-fast-path.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Lmap_bitwise.Make_bitwise (V).is_included empty m` is always `true`, also when `V.default_is_bottom` is `false`. A base that is not bound then stands for `V.default`, which need not be included in the value bound in `m`. `is_included_map` unconditionally uses Hptmap's `decide_fast_inclusion`, which answers `PTrue` for an empty left map.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = true expected=false (ok: false)
l_true_in_g_false: is_included = true expected=false (ok: false)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

After this change:

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = false expected=false (ok: true)
l_true_in_g_false: is_included = false expected=false (ok: true)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

The only instance of the tree with `default_is_bottom = false` is the dependency map of Eva's assigns (`DepsOrUnassigned`), whose default is the least element of its lattice, so the shortcut happens to be right there (`Unassigned` is included in every value, `plugins/eva/src/types/assigns.ml`). With the fix, that instance no longer gets the constant-time answer for an empty left map: the comparison goes through the bindings of the other map, with the same result. I found no C program on which an analysis of the tree gives a wrong result; the defect is in the functor, as seen by any other instance.

## Change

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, use `LBase.decide_fast_inclusion` only when `V.default_is_bottom` (as `join_on_map` does); otherwise answer `PTrue` for physically equal maps and `PUnknown` for the rest.
- Add regression test `tests/misc/lmap_bitwise_is_included_default.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (2 of 6 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/lmap_bitwise_is_included_default.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
