# [kernel] Lmap.add_binding: no strong update on an imprecise location

- Source branch: `fix/kernel-lmap-add-binding-exact-imprecise` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/118-kernel-lmap-add-binding-exact-imprecise.patch`](../patches/118-kernel-lmap-add-binding-exact-imprecise.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Lmap.add_binding ~exact:true` overwrites every candidate destination of a location that spans two bases or two offsets, so the previous value of the destinations that are not written is lost. The flag is passed unchanged to `Offsetmap.update` for each base. `paste_offsetmap` in the same module already guards against this.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {5}, must contain 1 (ok: false)
two_bases_b0: read {5}, must contain 1 (ok: false)
two_offsets_a0: read {5}, must contain 1 (ok: false)
two_offsets_a1: read {5}, must contain 0 (ok: false)
precise_a0: read {5}, must be {5} (ok: true)
```

After this change:

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {1; 5}, must contain 1 (ok: true)
two_bases_b0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a1: read {0; 5}, must contain 0 (ok: true)
precise_a0: read {5}, must be {5} (ok: true)
```

Every caller I checked in Eva and From computes `exact` from the cardinality of the location before calling `add_binding`, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API: a plug-in that passes `~exact:true` with a location it has not checked gets an unsound state without any warning.

## Change

- In `src/kernel/services/abstract_interp/lmap.ml`, make `add_binding` perform a strong update only when `Locations.cardinal_zero_or_one loc` holds.
- Add regression test `tests/misc/lmap_add_binding_exact_imprecise.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (4 of 5 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/lmap_add_binding_exact_imprecise.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
