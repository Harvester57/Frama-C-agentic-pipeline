# Kernel: `Lmap_bitwise.is_included` Takes the Empty-Map Shortcut When the Default Is Not Bottom

- **Package:** `117`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Wrong answer of a kernel functor (`is_included` holds between maps whose values are not included); not reachable from C with the instances of the tree
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `src/kernel/services/abstract_interp/lmap_bitwise.ml` (`is_included_map`, lines 323-331), through `src/lib/utils/hptmap.ml` (`decide_fast_inclusion`, line 490)
- **Origin:** `Model_core` differential probe of the sibling verification repository (`model-verified/diff/diff_report.json`, `bug_lmap_bitwise_is_included_fast_path`)
- **Filing text:** [`./filing/117-kernel-lmap-bitwise-is-included-fast-path-issue.md`](./filing/117-kernel-lmap-bitwise-is-included-fast-path-issue.md)
- **MR text:** [`./filing/117-kernel-lmap-bitwise-is-included-fast-path-mr.md`](./filing/117-kernel-lmap-bitwise-is-included-fast-path-mr.md)
- **Reproducer:** [`./repro/117-kernel-lmap-bitwise-is-included-fast-path.sh`](./repro/117-kernel-lmap-bitwise-is-included-fast-path.sh) ([`117-kernel-lmap-bitwise-is-included-fast-path.ml`](./repro/117-kernel-lmap-bitwise-is-included-fast-path.ml))
- **Patch:** [`./patches/117-kernel-lmap-bitwise-is-included-fast-path.patch`](./patches/117-kernel-lmap-bitwise-is-included-fast-path.patch)

## Symptom

For a map built with `Lmap_bitwise.Make_bitwise (V)` where `V.default_is_bottom` is `false`, `is_included empty m` is always `true`. In such a map a base that is not bound stands for `V.default`, so the empty map binds every base to `V.default`, which is not included in `m` when `m` binds a base to a smaller value. `find` on the two maps shows the contradiction: the empty map answers `true` (top), `m` answers `false`.

Output of the reproducer before the fix (identical on `master` `438c6df4` and 34.0~beta):

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = true expected=false (ok: false)
l_true_in_g_false: is_included = true expected=false (ok: false)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

Both are `true`. The reproducer first prints the values read in the two maps (`find empty g = true; find g_false g = false`), which shows that the first is not included in the second.

After the fix:

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = false expected=false (ok: true)
l_true_in_g_false: is_included = false expected=false (ok: true)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

## Diagnosis

`is_included_map` (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 323 to 331 on `438c6df4`) always passes `~decide_fast:LBase.decide_fast_inclusion`. That function (`src/lib/utils/hptmap.ml`, line 490) is `if s == t || s == Empty then PTrue else PUnknown`: an empty map is declared included in any map before `decide_snd`, which compares `LOffset.default` with the value bound on the other side, is consulted. This is only right when the default is bottom. `join_on_map`, a few lines above, already distinguishes the two cases with `V.default_is_bottom`.

**Reach.** The only instance of the tree with `default_is_bottom = false` is the dependency map of Eva's assigns (`DepsOrUnassigned`), whose default is the least element of its lattice, so the shortcut happens to be right there (`Unassigned` is included in every value, `plugins/eva/src/types/assigns.ml`). With the fix, that instance no longer gets the constant-time answer for an empty left map: the comparison goes through the bindings of the other map, with the same result. I found no C program on which an analysis of the tree gives a wrong result; the defect is in the functor, as seen by any other instance.

## Duplicate Search

- **Local packages:** no package of this directory covers this function (searched the analysis documents and filing texts for the function and module names). The nearest ones are `106` to `109` (`Offsetmap` and `V_Or_Uninitialized`, opened as `!111` to `!114`), which are in other modules.
- **Live tracker (read-only, 2026-12-05):** searched the issues and merge requests of `pub/frama-c`, all states, for `overlaps`, `Lmap_bitwise`, `lmap`, `add_binding`, `paste_offsetmap`, `inject_interval`, `valid_offset`, `of_bases`, `Memory_zone`, `register_memory_var` and `int_val.ml`. No issue or merge request describes this defect.

## Fix & Validation

Use `decide_fast_inclusion` only when `V.default_is_bottom`; otherwise only physically equal maps are decided without looking at the bindings.

- In `src/kernel/services/abstract_interp/lmap_bitwise.ml`, use `LBase.decide_fast_inclusion` only when `V.default_is_bottom` (as `join_on_map` does); otherwise answer `PTrue` for physically equal maps and `PUnknown` for the rest.
- Add regression test `tests/misc/lmap_bitwise_is_included_default.i` (kernel API test through `MODULE:`).

Validated with `tools/upstream_audit/revalidate.sh package 117` in a fresh offline container of `framac-master-audit:438c6df4`:

- The patch applies with `git am` on `438c6df4` as a single commit.
- The new test `tests/misc/lmap_bitwise_is_included_default.i` fails with the sources of `master` and passes with the patch.
- The reproducer exits 1 before (2 of 6 cases fail) on `master` `438c6df4` and on 34.0~beta, and exits 0 once the patched Frama-C is installed.
- `./dev/check-files.sh -p HEAD~1` passes.
- The whole default ptests configuration (`./dev/test.sh -p`) passes with zero diffs on a tree that holds the ten patches `116` to `122` and `124` to `126` together. The non-default configurations were not run.

## Pipeline Impact

None. The pipeline does not call this function itself, and no result of Eva or WP on a C program was found to depend on the defect. The package exists because the function is part of the kernel API that external plug-ins use.
