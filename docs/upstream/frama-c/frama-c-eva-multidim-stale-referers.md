# Eva Multidim: Stale Bound-Variable Referers Across Struct Copy, Scope, and Memexec

- **Package:** `134`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms; reachable array reads evaluate to bottom and valid ISO C99 functions/branches are marked dead)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/multidim/cell_memory.ml` (`set_tracking` lines 212–217, `write'`/`replace` lines 310–343, `overwrite` lines 446–452, `interpret_acsl_extension` lines 741–747, `relate`/`reuse` lines 774–780)
- **Filing text:** [`./filing/134-eva-multidim-stale-referers-issue.md`](./filing/134-eva-multidim-stale-referers-issue.md)
- **MR text:** [`./filing/134-eva-multidim-stale-referers-mr.md`](./filing/134-eva-multidim-stale-referers-mr.md)
- **Reproducer:** [`./repro/134-eva-multidim-stale-referers.sh`](./repro/134-eva-multidim-stale-referers.sh) ([`134-eva-multidim-stale-referers.c`](./repro/134-eva-multidim-stale-referers.c))
- **Patch:** [`./patches/134-eva-multidim-stale-referers.patch`](./patches/134-eva-multidim-stale-referers.patch)

## Diagnosis

The Eva multidim domain stores per-base symbolic array segmentations in `MemoryMap` together with
a `Referers` set on each bound variable base, so that `update_var_references` can shift or
invalidate every array bound mentioning that variable when it is modified. Three operations in
`plugins/eva/src/domains/multidim/cell_memory.ml` break this invariant:

1. **Struct copy (`bug_multidim_copy_loses_referers`, lines 310–343, 626–637):** `Model.replace`
   copies the extracted `BaseModel.t` (including its symbolic bounds) from `src` to `dst` via
   `write`. `write'` only adds variables from `Location.references dst` as dependencies, never
   the variables referenced inside `src`'s copied bounds. When the bound variable is later
   assigned (`i = 5`), `t` is absent from `referers(i)`, so `t.a`'s bounds remain anchored at `i`
   and reading `t.a[3]` yields 0 in multidim vs. 7 in cvalue, collapsing the product to bottom.
2. **Domain scope (`bug_multidim_scope_drops_referers`, lines 212–217, 741–747):**
   `eva_domain_scope multidim, a;` calls `Model.set_tracking`, which runs
   `MemoryMap.inter_with_shape tracked base_map` over only the explicitly named bases. Any bound
   variable already referenced by `a` is evicted from `base_map` together with its `Referers` set,
   so subsequent writes to that variable no longer update `a`.
3. **Memexec replay (`bug_multidim_memexec_stale_bounds`, lines 446–452, 774, 779–780):**
   `Make_Generic_Domain.relate` unconditionally returns `Base.SetLattice.empty` and
   `Model.overwrite` replaces `bases` in `on` with `by` without invalidating bounds in remaining
   referers. When memexec replays a cached call (`inc()`) that modifies a bound variable (`g`),
   `g` is updated while the caller's array (`g_a`) retains its pre-call symbolic bounds.

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address`
compile [`./repro/134-eva-multidim-stale-referers.c`](./repro/134-eva-multidim-stale-referers.c)
without warnings and exit with status 0. Without `-eva-domains multidim`, Eva proves all 3 checks
valid with 0 alarms.

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=multidim` and
`projects/780/merge_requests?search=multidim`, 2026-12-06), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv),
and [`./README.md`](./README.md); zero matching issues or merge requests found.

## Fix & Validation

In `plugins/eva/src/domains/multidim/cell_memory.ml`:

- Add `referees_of_bases` and an optional `?extra_deps` parameter on `write'`/`write`, passing the
  referees of `Location.bases src` from `replace` so destination bases are registered in the
  referer sets and tracked consistently.
- Extend `set_tracking` to include any referee whose `Referers` intersect `tracked` and prune
  dropped bases from the remaining `Referers` sets.
- Implement `Model.relate` (reporting both referers and referees of `bases`) and wire
  `Make_Generic_Domain.relate = Model.relate`; in `Model.overwrite`, invalidate bounds mentioning
  each overwritten base in any kept referer outside `bases` (also covering sure-output calls where
  memexec omits the written base from `input_bases`).

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer exits 1 before on both `34.0~beta` and `master` `438c6df4` (3 bottoms, 0
  valid checks) and exits 0 after applying and building
  [`./patches/134-eva-multidim-stale-referers.patch`](./patches/134-eva-multidim-stale-referers.patch)
  (0 bottoms, 3 valid checks).
- `git am --keep-non-patch` applies cleanly with zero file-mode changes.
- Regression test `plugins/eva/tests/value/multidim_stale_referers.c` fails on unpatched `master`
  and passes with the patch (with memexec still reusing `inc`).
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and
  `plugins/eva/tests/value/multidim-relations.c`) pass in both default and `-c multidim`
  configurations with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes (`Lint 3 file(s)`).
