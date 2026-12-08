# Kernel: `Lmap.add_binding ~exact:true` Performs a Strong Update on an Imprecise Location

- **Package:** `118`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Unsound result of a kernel API function (the previous value of a destination that may not be written is lost); not reachable from C with the callers of the tree
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap.ml` (`add_binding`, lines 131-166)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_add_binding_exact_multibase`)
- **Filing text:** [`./filing/118-kernel-lmap-add-binding-exact-imprecise-issue.md`](./filing/118-kernel-lmap-add-binding-exact-imprecise-issue.md)
- **MR text:** [`./filing/118-kernel-lmap-add-binding-exact-imprecise-mr.md`](./filing/118-kernel-lmap-add-binding-exact-imprecise-mr.md)
- **Reproducer:** [`./repro/118-kernel-lmap-add-binding-exact-imprecise.sh`](./repro/118-kernel-lmap-add-binding-exact-imprecise.sh) ([`118-kernel-lmap-add-binding-exact-imprecise.ml`](./repro/118-kernel-lmap-add-binding-exact-imprecise.ml))
- **Patch:** [`./patches/118-kernel-lmap-add-binding-exact-imprecise.patch`](./patches/118-kernel-lmap-add-binding-exact-imprecise.patch)

## Symptom

`Cvalue.Model.add_binding ~exact:true state loc v` overwrites every candidate destination when `loc` is not a single location (two bases, or two offsets in one base). Only one of the destinations is written by the concrete execution, so the others must keep their previous value: the result must be a weak update, and reading any destination afterwards must give the join of the old and the new value. `paste_offsetmap`, in the same module, already downgrades `exact` in this case.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {5}, must contain 1 (ok: false)
two_bases_b0: read {5}, must contain 1 (ok: false)
two_offsets_a0: read {5}, must contain 1 (ok: false)
two_offsets_a1: read {5}, must contain 0 (ok: false)
precise_a0: read {5}, must be {5} (ok: true)
```

Each destination reads `{5}`: the previous values are lost. `Locations.cardinal_zero_or_one` is `false` for these locations (first line of the output).

After the fix:

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {1; 5}, must contain 1 (ok: true)
two_bases_b0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a1: read {0; 5}, must contain 0 (ok: true)
precise_a0: read {5}, must be {5} (ok: true)
```

## Diagnosis

`Lmap.add_binding` (`src/kernel/services/abstract_interp/lmap.ml`, lines 131 to 166 on `438c6df4`) passes `~exact` unchanged to `Offsetmap.update` for each base of the location. `Offsetmap.update` cannot know that other bases are also candidates, and for several offsets in one base it follows the flag it is given. `paste_offsetmap` (lines 468 to 506) starts with `let exact = exact && Locations.cardinal_zero_or_one loc_dst`; `add_binding` has no such guard.

**Reach.** Every caller I checked in Eva and From computes `exact` from the cardinality of the location before calling `add_binding`, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API: a plug-in that passes `~exact:true` with a location it has not checked gets an unsound state without any warning.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Start `add_binding` with the same guard: a strong update only when `Locations.cardinal_zero_or_one loc` holds.

- In `src/kernel/services/abstract_interp/lmap.ml`, make `add_binding` perform a strong update only when `Locations.cardinal_zero_or_one loc` holds.
- Add regression test `tests/misc/lmap_add_binding_exact_imprecise.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 118` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_add_binding_exact_imprecise.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (4 of 5 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
