# Kernel: `Lmap.paste_offsetmap` to an Entirely Invalid Destination Returns the State Unchanged

- **Package:** `126`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Precision defect of a kernel API function (an impossible write leaves the state reachable; an over-approximation), inconsistent with `add_binding`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap.ml` (`paste_offsetmap`, lines 468-506)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_paste_all_invalid_unchanged`)
- **Filing text:** [`./filing/126-kernel-lmap-paste-all-invalid-unchanged-issue.md`](./filing/126-kernel-lmap-paste-all-invalid-unchanged-issue.md)
- **MR text:** [`./filing/126-kernel-lmap-paste-all-invalid-unchanged-mr.md`](./filing/126-kernel-lmap-paste-all-invalid-unchanged-mr.md)
- **Reproducer:** [`./repro/126-kernel-lmap-paste-all-invalid-unchanged.sh`](./repro/126-kernel-lmap-paste-all-invalid-unchanged.sh) ([`126-kernel-lmap-paste-all-invalid-unchanged.ml`](./repro/126-kernel-lmap-paste-all-invalid-unchanged.ml))
- **Patch:** [`./patches/126-kernel-lmap-paste-all-invalid-unchanged.patch`](./patches/126-kernel-lmap-paste-all-invalid-unchanged.patch)

## Symptom

`Cvalue.Model.paste_offsetmap` with a destination that is entirely invalid (8 bits at bit 800 of a 32-bit variable) returns the state unchanged and reachable. No execution can perform that write, and `Cvalue.Model.add_binding` on the same location returns the bottom state. The function has a flag for exactly this ("at least one destination could be written"), but the flag is set too early.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
paste_invalid_offset: reachable expected=bottom (ok: false)
add_binding_invalid_offset: bottom expected=bottom (ok: true)
paste_valid_offset: reachable expected=reachable (ok: true)
paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
```

The state is returned unchanged and reachable. A copy to a destination that is partly valid (offset 8 or offset 800) keeps the state reachable, as expected.

After the fix:

```text
paste_invalid_offset: bottom expected=bottom (ok: true)
add_binding_invalid_offset: bottom expected=bottom (ok: true)
paste_valid_offset: reachable expected=reachable (ok: true)
paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
```

## Diagnosis

In `treat_dst` (`src/kernel/services/abstract_interp/lmap.ml`, lines 474 to 490 on `438c6df4`), `had_non_bottom := true` is executed right after the call to `Offsetmap.paste_slice` and before its result is examined. When `paste_slice` returns `` `Bottom `` (no valid destination in this base) the flag is already set, so the wrapper (lines 733 to 741) does not return bottom. `add_binding` (lines 131 to 166) sets its flag only in the `` `Value `` branch.

**Reach.** The result is an over-approximation, so no analysis becomes unsound. I found no C program on which an analysis of the tree shows a difference; the whole test suite has no oracle change with the fix.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest one is `106` (`Offsetmap.paste_slice` with a size of 0 on an `Invalid` base or bottom offsets, opened as `!111`): it makes `paste_slice` answer bottom in more cases, and this package makes `Lmap.paste_offsetmap` take that answer into account. The test of this package also passes on a tree that holds the patch of `106`, the one of `121` and this patch.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Set the flag only when `paste_slice` returns an offsetmap.

- In `src/kernel/services/abstract_interp/lmap.ml`, set the flag of `paste_offsetmap` only when `paste_slice` returns an offsetmap, as `add_binding` does.
- Add regression test `tests/misc/lmap_paste_all_invalid.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 126` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_paste_all_invalid.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (1 of 4 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
