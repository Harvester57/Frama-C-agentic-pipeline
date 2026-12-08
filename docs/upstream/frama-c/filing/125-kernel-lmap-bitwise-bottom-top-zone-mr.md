# [kernel] Lmap_bitwise: the bottom map stays bottom for a top zone

- Source branch: `fix/kernel-lmap-bitwise-bottom-top-zone` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/125-kernel-lmap-bitwise-bottom-top-zone.patch`](../patches/125-kernel-lmap-bitwise-bottom-top-zone.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `Lmap_bitwise`, `find`, `add_binding` and `add_binding_loc` match a top zone before a bottom map: `find bottom top` is the top value and `add_binding bottom top v` is the top map, whereas the same functions answer bottom for the bottom map and any other zone.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
find_bottom_top_zone: true expected=bottom (ok: false)
add_binding_bottom_top_zone: top expected=bottom (ok: false)
add_binding_loc_bottom_top_loc: top expected=bottom (ok: false)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

After this change:

```text
find_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_loc_bottom_top_loc: bottom expected=bottom (ok: true)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

The answer is an over-approximation, so no analysis becomes unsound. I found no C program on which an analysis of the tree shows a difference; the whole test suite has no oracle change with the fix.

## Change

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, match the bottom map first in `find`, `add_binding` and `add_binding_loc`.
- Add regression test `tests/misc/lmap_bitwise_bottom_top_zone.i` (kernel API test through `MODULE:`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (3 of 7 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/lmap_bitwise_bottom_top_zone.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
