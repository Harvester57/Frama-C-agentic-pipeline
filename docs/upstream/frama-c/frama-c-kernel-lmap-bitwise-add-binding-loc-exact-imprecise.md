# Kernel: `Lmap_bitwise.add_binding_loc ~exact:true` Performs a Strong Update on an Imprecise Location

- **Package:** `119`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Unsound result of a kernel functor (the previous value of a destination that may not be written is lost); not reachable from C with the callers of the tree
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap_bitwise.ml` (`add_binding_loc`, lines 269-277)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_bitwise_add_binding_loc_exact_imprecise`)
- **Filing text:** [`./filing/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise-issue.md`](./filing/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise-issue.md)
- **MR text:** [`./filing/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise-mr.md`](./filing/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise-mr.md)
- **Reproducer:** [`./repro/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.sh`](./repro/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.sh) ([`119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.ml`](./repro/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.ml))
- **Patch:** [`./patches/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.patch`](./patches/119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.patch)

## Symptom

For a map built with `Lmap_bitwise.Make_bitwise`, `add_binding_loc ~exact:true m loc v` overwrites every candidate destination when `loc` is not a single location (a range of offsets, two offsets, or two bases). Only one destination is written by the concrete execution, so the others must keep their previous value. This is the same defect as the one of `Lmap.add_binding`, in the bitwise maps.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
range_g64_bit0 (ok: false)
two_bases_g32_bit0 (ok: false)
two_bases_g64_bit0 (ok: false)
two_offsets_g64_bit0 (ok: false)
two_offsets_g64_bit32 (ok: false)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

The five imprecise cases read `false` only: the previous value is lost. The two `precise` cases, where the location is a single one, are strong updates as expected.

After the fix:

```text
range_g64_bit0 (ok: true)
two_bases_g32_bit0 (ok: true)
two_bases_g64_bit0 (ok: true)
two_offsets_g64_bit0 (ok: true)
two_offsets_g64_bit32 (ok: true)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

## Diagnosis

`add_binding_loc` (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 269 to 277 on `438c6df4`) passes `~exact` unchanged to `LOffset.add_binding_ival` for each base of the location, without checking that the location is a single one.

**Reach.** Every caller I checked in the tree computes `exact` from the cardinality of the location, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API, as seen by an external plug-in.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

A strong update only when `Locations.cardinal_zero_or_one loc` holds.

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, make `add_binding_loc` perform a strong update only when `Locations.cardinal_zero_or_one loc` holds.
- Add regression test `tests/misc/lmap_bitwise_add_binding_loc_exact.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 119` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_bitwise_add_binding_loc_exact.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (5 of 7 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
