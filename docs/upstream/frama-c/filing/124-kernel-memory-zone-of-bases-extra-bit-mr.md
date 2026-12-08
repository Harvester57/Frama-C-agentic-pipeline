# [kernel] Memory_zone.of_bases: do not include the bit past the end of each base

- Source branch: `fix/kernel-memory-zone-of-bases-extra-bit` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/124-kernel-memory-zone-of-bases-extra-bit.patch`](../patches/124-kernel-memory-zone-of-bases-extra-bit.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Memory_zone.of_bases` binds `[0..size]` for a base of `size` bits: `Int_Intervals.inject_bounds` takes inclusive bounds, so the zone holds one bit past the end of each base (`x[0..32]` for an `int x`).

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
int: of_bases = of_bases_g32{[0..32]}
int: expected = of_bases_g32{[0..31]} (ok: false)
char: of_bases = of_bases_g8{[0..8]}
char: expected = of_bases_g8{[0..7]} (ok: false)
both: of_bases = of_bases_g32{[0..32]} of_bases_g8{[0..8]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: false)
```

After this change:

```text
int: of_bases = of_bases_g32{[0..31]}
int: expected = of_bases_g32{[0..31]} (ok: true)
char: of_bases = of_bases_g8{[0..7]}
char: expected = of_bases_g8{[0..7]} (ok: true)
both: of_bases = of_bases_g32{[0..31]} of_bases_g8{[0..7]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: true)
```

`of_bases` has two callers in the tree, both in Eva: the `overwrite` functions of the equality domain (`plugins/eva/src/domains/equality/equality_domain.ml`, line 548) and of the experimental inout domain (`plugins/eva/src/domains/inout_domain.ml`, line 257). The zone is used there as an over-approximation of what is modified, so the extra bit can only cost precision. I did not look for a C program that shows a difference; the whole test suite has no oracle change with the fix.

## Change

- In `src/kernel/services/abstract_interp/memory_zone.ml`, use `size - 1` as upper bound, and bind nothing for a base of size 0 (the zone is built with `join` and `inject` instead of `M.from_shape`, which cannot skip a base).
- Add regression test `tests/misc/memory_zone_of_bases.i` (kernel API test through `MODULE:`). The test has no base of size 0: that case follows from `inject`, which gives the bottom zone for an empty interval.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 3 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/memory_zone_of_bases.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
