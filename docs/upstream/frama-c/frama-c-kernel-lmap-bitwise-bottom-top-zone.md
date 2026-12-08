# Kernel: `Lmap_bitwise` Answers Top for the Bottom Map and a Top Zone

- **Package:** `125`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Precision defect of a kernel functor (bottom is answered as top; an over-approximation)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap_bitwise.ml` (`add_binding`, lines 261-266, `add_binding_loc`, lines 269-277, `find`, lines 287-300)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_bitwise_bottom_top_zone`)
- **Filing text:** [`./filing/125-kernel-lmap-bitwise-bottom-top-zone-issue.md`](./filing/125-kernel-lmap-bitwise-bottom-top-zone-issue.md)
- **MR text:** [`./filing/125-kernel-lmap-bitwise-bottom-top-zone-mr.md`](./filing/125-kernel-lmap-bitwise-bottom-top-zone-mr.md)
- **Reproducer:** [`./repro/125-kernel-lmap-bitwise-bottom-top-zone.sh`](./repro/125-kernel-lmap-bitwise-bottom-top-zone.sh) ([`125-kernel-lmap-bitwise-bottom-top-zone.ml`](./repro/125-kernel-lmap-bitwise-bottom-top-zone.ml))
- **Patch:** [`./patches/125-kernel-lmap-bitwise-bottom-top-zone.patch`](./patches/125-kernel-lmap-bitwise-bottom-top-zone.patch)

## Symptom

For a map built with `Lmap_bitwise.Make_bitwise`, the bottom map stands for no state at all: reading it gives bottom and writing to it gives bottom. This is what `find`, `add_binding` and `add_binding_loc` answer for any zone except the top zone, for which `find bottom top` is `` `Value V.top `` and `add_binding bottom top v` is the top map.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
find_bottom_top_zone: true expected=bottom (ok: false)
add_binding_bottom_top_zone: top expected=bottom (ok: false)
add_binding_loc_bottom_top_loc: top expected=bottom (ok: false)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

`find` answers the top value, `add_binding` and `add_binding_loc` answer the top map.

After the fix:

```text
find_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_loc_bottom_top_loc: bottom expected=bottom (ok: true)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

## Diagnosis

In the three functions (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 261 to 300 on `438c6df4`) the pattern for a top zone, `Memory_zone.Top _, _ | _, Top`, comes before the pattern `_, Bottom`.

**Reach.** The answer is an over-approximation, so no analysis becomes unsound. I found no C program on which an analysis of the tree shows a difference; the whole test suite has no oracle change with the fix.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Match the bottom map first in the three functions.

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, match the bottom map first in `find`, `add_binding` and `add_binding_loc`.
- Add regression test `tests/misc/lmap_bitwise_bottom_top_zone.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 125` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_bitwise_bottom_top_zone.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (3 of 7 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
