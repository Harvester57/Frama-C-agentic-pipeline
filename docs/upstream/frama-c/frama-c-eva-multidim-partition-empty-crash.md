# Eva Multidim: `Assert_failure` Crash on `array_partition` with Equal Bounds

- **Package:** `137`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Crash (`Assert_failure` at `segmentation.ml:517`, exit status 125)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/multidim/typed_memory.ml` (`ProtoMemory.add_segmentation_bounds`, lines 531–537), `segmentation.ml` (`check` and `remove_empty_segments`, lines 515–534), `segmentation.mli`
- **Filing text:** [`./filing/137-eva-multidim-partition-empty-crash-issue.md`](./filing/137-eva-multidim-partition-empty-crash-issue.md)
- **MR text:** [`./filing/137-eva-multidim-partition-empty-crash-mr.md`](./filing/137-eva-multidim-partition-empty-crash-mr.md)
- **Reproducer:** [`./repro/137-eva-multidim-partition-empty-crash.sh`](./repro/137-eva-multidim-partition-empty-crash.sh) ([`./repro/137-eva-multidim-partition-empty-crash.c`](./repro/137-eva-multidim-partition-empty-crash.c))
- **Patch:** [`./patches/137-eva-multidim-partition-empty-crash.patch`](./patches/137-eva-multidim-partition-empty-crash.patch)

## Diagnosis

In `plugins/eva/src/domains/multidim/typed_memory.ml` (lines 531–537), `ProtoMemory.add_segmentation_bounds` handles an `array_partition` hint on a `Raw b` array by taking the first two converted bounds `l :: u :: t` and calling `A.single b l u m` without checking that `l < u` under the oracle.

When `/*@ array_partition a, 0, i; */` executes with `i == 0`, `A.single` builds a segmentation with `start = 0` and `segments = [(Raw Zero, i)]` — a single empty segment. On the subsequent assignment `i = 1`, `Segmentation.Make.incr_bound` calls `remove_empty_segments` (`segmentation.ml`, lines 521–534), which drops the empty segment (`0 == i`), leaving `segments = []`. `check` (lines 515–518) then raises `Assert_failure` at `segmentation.ml:517` (exit 125).

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile the reproducer without warnings and exit cleanly with status 0.

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=multidim`, `projects/780/merge_requests?search=multidim`, and `projects/780/issues?search=array_partition`, 2026-12-06), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and [`./README.md`](./README.md); zero matching issues or merge requests found.

## Fix & Validation

Expose `Bound.lt` in `segmentation.mli` and `segmentation.ml` (`cmp ~oracle b1 b2 = Lower`), and in `Typed_memory.ProtoMemory.add_segmentation_bounds` search `bounds` for a strictly ordered pair `(l, u)` (`Bound.lt ~oracle l u`) before calling `A.single b l u m`; if no strictly ordered pair exists, leave `Raw b` unchanged.

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer transitions from exit 1 (before, `Assert_failure` with rc=125 on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after, `i ∈ {1}`, `__retres ∈ {0}`, 5/5 statements reached).
- Regression test `plugins/eva/tests/value/multidim_partition_empty_crash.c` fails on unpatched `master` and passes with the patch.
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and `multidim-relations.c`) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- Stacks cleanly with packages `135` and `136` via `git am --keep-non-patch`.
