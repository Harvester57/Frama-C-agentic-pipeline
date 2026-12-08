# [kernel] Lmap_bitwise.add_binding_loc: no strong update on an imprecise location

- Source branch: `fix/kernel-lmap-bitwise-add-binding-loc-exact-imprecise` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.patch`](../patches/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Lmap_bitwise.add_binding_loc ~exact:true` overwrites every candidate destination of a location that spans several offsets or several bases, so the previous value of the destinations that are not written is lost. The flag is passed unchanged to `LOffset.add_binding_ival` for each base.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
range_g64_bit0 (ok: false)
two_bases_g32_bit0 (ok: false)
two_bases_g64_bit0 (ok: false)
two_offsets_g64_bit0 (ok: false)
two_offsets_g64_bit32 (ok: false)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

After this change:

```text
range_g64_bit0 (ok: true)
two_bases_g32_bit0 (ok: true)
two_bases_g64_bit0 (ok: true)
two_offsets_g64_bit0 (ok: true)
two_offsets_g64_bit32 (ok: true)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

Every caller I checked in the tree computes `exact` from the cardinality of the location, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API, as seen by an external plug-in.

## Change

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, make `add_binding_loc` perform a strong update only when `Locations.cardinal_zero_or_one loc` holds.
- Add regression test `tests/misc/lmap_bitwise_add_binding_loc_exact.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (5 of 7 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/lmap_bitwise_add_binding_loc_exact.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
