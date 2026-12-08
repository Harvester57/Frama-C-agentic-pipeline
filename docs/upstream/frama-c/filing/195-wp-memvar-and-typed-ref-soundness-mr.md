# [wp] MemVar: fix 2D range_check, loc_compare ordering, CREF init, and local const valid_base

- Source branch: `fix/wp-memvar-and-typed-ref-soundness` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/195-wp-memvar-and-typed-ref-soundness.patch`](../patches/195-wp-memvar-and-typed-ref-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Four soundness defects in `plugins/wp/src/MemVar.ml` allow WP to prove false validity, pointer-ordering, and postcondition properties under the default Typed and `Typed+ref` memory models:

- In `range_check`, after checking the outer index of a multi-dimensional array, the recursive call passes the outer dimension `n` instead of 1, multiplying it into the inner array size and proving out-of-bounds ranges valid.
- In `loc_compare`, comparing distinct variables returns `p_not same` for all comparison operators; because `loc_lt` passes false for `same`, Qed proves `&x < &y && &y < &x` valid on distinct globals.
- Under `Typed+ref`, `Cvalues.always_initialized` is applied to `CREF` formal pointer parameters, conflating initialization of the pointer with initialization of its pointee and proving false from `!\initialized(p)`.
- In `valid_base`, the `const` qualifier check is restricted to globals, so local `const` variables are treated as writable by `MemVar` while `MemTyped` assigns them negative read-only bases.

## Change

- Recurse with inner block size 1 instead of `n` in `MemVar.range_check` once the outer shift has been checked.
- Split distinct-variable handling in `MemVar.loc_compare` so `loc_eq` and `loc_neq` keep their boolean results while `loc_lt` and `loc_leq` delegate to `M.loc_lt` and `M.loc_leq`.
- Gate `Cvalues.always_initialized` on `m <> CREF` in `load_init`, `initialized`, `monotonic_initialized`, and `domain`, and use `vtype m x` in `assigned_loc` and `assigned_array`.
- Return false in `MemVar.valid_base` for non-global `CVAL` and `HEAP` variables with a `const` qualifier under read-write access, matching `MemTyped.Base.generate`.
- Add regression test `plugins/wp/tests/wp_typed/memvar_soundness.i` and its default and `+ref` oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0, Alt-Ergo 2.6.4) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all four false properties proved valid, exit 1); passes after installing the patch (none of the four false properties proved valid, exit 0).
- **ptests:** `./dev/test.sh -p plugins/wp/tests/wp_typed/memvar_soundness.i` fails on unpatched `master` and passes with the patch in both default and `+ref` configurations. Default configurations of `plugins/wp/tests/wp_typed`, `plugins/wp/tests/wp_acsl`, `plugins/wp/tests/wp_bts`, `plugins/wp/tests/wp_plugin`, and `plugins/wp/tests/wp` pass with zero diffs on existing oracles.
- **Stacking:** applies cleanly via `git am --3way --keep-non-patch` together with the companion Qed and `MemTyped`/`MemLoader`/`MemAddr` patches, and all six core WP test suites pass on the combined stack.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** `-c qualif` suites and test suites outside `plugins/wp/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
