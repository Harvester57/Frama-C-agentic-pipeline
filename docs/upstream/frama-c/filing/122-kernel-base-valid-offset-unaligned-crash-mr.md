# [kernel] Ival.inject_interval: bottom when no integer matches the congruence

- Source branch: `fix/kernel-base-valid-offset-unaligned-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/122-kernel-base-valid-offset-unaligned-crash.patch`](../patches/122-kernel-base-valid-offset-unaligned-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Ival.inject_interval ~min ~max ~rem ~modu` fails the assertion of `Int_val.make` (`int_val.ml`, line 77) when `[min..max]` is not empty but holds no integer equal to `rem` modulo `modu`: the bounds are compared before they are rounded to the congruence. `Base.valid_offset ~bitfield:false` and `Locations.valid_part ~bitfield:false` reach it for a base whose validity holds no multiple of 8, such as `Known (1, 6)`.

Before this change, on `master` at `438c6df4` and on 34.0~beta, the test module of this merge request prints:

```text
inject_interval_1_6_mod_8: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
inject_interval_9_14_mod_8: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
valid_offset_known_1_6: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
valid_offset_known_9_14: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
valid_part_known_1_6: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=bottom (ok: false)
inject_interval_6_1_mod_8: BottomMod expected=BottomMod (ok: true)
inject_interval_1_22_mod_8: {8; 16} expected={8; 16} (ok: true)
inject_interval_8_8_mod_8: {8} expected={8} (ok: true)
valid_offset_known_1_22: {8; 16} expected={8; 16} (ok: true)
valid_offset_known_0_31: {0; 8; 16; 24} expected={0; 8; 16; 24} (ok: true)
```

After this change:

```text
inject_interval_1_6_mod_8: BottomMod expected=BottomMod (ok: true)
inject_interval_9_14_mod_8: BottomMod expected=BottomMod (ok: true)
valid_offset_known_1_6: BottomMod expected=BottomMod (ok: true)
valid_offset_known_9_14: BottomMod expected=BottomMod (ok: true)
valid_part_known_1_6: bottom expected=bottom (ok: true)
inject_interval_6_1_mod_8: BottomMod expected=BottomMod (ok: true)
inject_interval_1_22_mod_8: {8; 16} expected={8; 16} (ok: true)
inject_interval_8_8_mod_8: {8} expected={8} (ok: true)
valid_offset_known_1_22: {8; 16} expected={8; 16} (ok: true)
valid_offset_known_0_31: {0; 8; 16; 24} expected={0; 8; 16; 24} (ok: true)
```

The validities that the kernel creates start at a multiple of 8 (bit 0 for variables, allocations, strings and the ranges of `-absolute-valid-range`), and a range whose lower bound fits the congruence either is empty before the rounding or holds its lower bound. The two other callers of `Ival.inject_interval` with bounds (Eva's string and memory builtins) pass a lower bound that fits the congruence. A validity such as `Known (1, 6)` needs `Base.register_memory_var`, that is a plug-in that creates its own bases. I found no C program that triggers the crash with the plug-ins of the tree.

## Change

- In `src/kernel/services/abstract_interp/ival.ml`, make `inject_interval` round the bounds to the congruence before comparing them, so that an empty rounded range gives `bottom`.
- Add regression test `tests/misc/ival_inject_interval_empty_congruence.i` (kernel API test through `MODULE:`), which covers `Ival.inject_interval`, `Base.valid_offset` and `Locations.valid_part`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (5 of 10 cases, exit 1); passes after installing the patch (exit 0).
- **New test:** `tests/misc/ival_inject_interval_empty_congruence.i` fails with the sources of `master` and passes with the patch.
- **ptests:** the whole default configuration (`./dev/test.sh -p`, every test directory of the tree) passes with zero diffs on existing oracles, on a tree that holds this patch together with the nine other patches of the same series on `src/kernel/services/abstract_interp`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** the non-default test configurations.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
