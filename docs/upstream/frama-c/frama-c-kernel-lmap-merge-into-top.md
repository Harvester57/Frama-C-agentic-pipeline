# Kernel: `Lmap.merge ~into:top` Returns the Merged Map Instead of Top

- **Package:** `120`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Unsound result of a kernel API function (top becomes a precise state); not reachable from C through Eva, which stops on a top state
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap.ml` (`merge`, lines 703-706)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_merge_into_top`)
- **Filing text:** [`./filing/120-kernel-lmap-merge-into-top-issue.md`](./filing/120-kernel-lmap-merge-into-top-issue.md)
- **MR text:** [`./filing/120-kernel-lmap-merge-into-top-mr.md`](./filing/120-kernel-lmap-merge-into-top-mr.md)
- **Reproducer:** [`./repro/120-kernel-lmap-merge-into-top.sh`](./repro/120-kernel-lmap-merge-into-top.sh) ([`120-kernel-lmap-merge-into-top.ml`](./repro/120-kernel-lmap-merge-into-top.ml))
- **Patch:** [`./patches/120-kernel-lmap-merge-into-top.patch`](./patches/120-kernel-lmap-merge-into-top.patch)

## Symptom

`Cvalue.Model.merge ~into:Cvalue.Model.top m` returns `m`. `merge ~into m` replaces in `into` the bindings of the bases bound in `m` and keeps the others; when `into` is top, the bases that `m` does not bind are unknown, so the result must be top. With `m` the empty map, the result is the empty map: all the information that top stood for is replaced by "every base has its default value". The symmetric call `merge ~into:m top` returns top.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
empty_into_top: empty map expected=top (ok: false)
map_into_top: map expected=top (ok: false)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

They are the empty map and `state`. The four other cases (top or bottom as second argument, bottom into top, map into map) give the expected result.

After the fix:

```text
empty_into_top: top expected=top (ok: true)
map_into_top: top expected=top (ok: true)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

## Diagnosis

`merge` (`src/kernel/services/abstract_interp/lmap.ml`, lines 703 to 706 on `438c6df4`) is `match into, t with | Bottom, _ | _, Bottom | Top, _ | _, Top -> t | Map into, Map m -> Map (M.merge into m)`. The case `Top, _` returns `t`, which is right for `Bottom` but not for `Top`.

**Reach.** Eva stops the analysis when the cvalue state becomes top, so I found no C program that reaches `merge` with `~into:top`. The defect is on the kernel API, as seen by an external plug-in.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Return `Top` when either argument is `Top`, after the case of a `Bottom` second argument, which still gives `Bottom`.

- In `src/kernel/services/abstract_interp/lmap.ml`, make `merge` return `Top` when either argument is `Top` (a `Bottom` second argument still gives `Bottom`, and `merge ~into:Bottom m` is still `m`).
- Add regression test `tests/misc/lmap_merge_into_top.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 120` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_merge_into_top.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (2 of 6 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
