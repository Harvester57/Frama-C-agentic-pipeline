# Eva Multidim: `Abstract_offset.add_index` Omits Inner-Array Bounds Check

- **Package:** `136`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (updates wrong abstract cell, collapses reachable code to bottom without alarms, and reports `main` as non-terminating on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/multidim/abstract_offset.ml` (`add_index`, lines 96–115), `abstract_offset.mli`, `cell_location.ml` (`add_index` and `append_offset`, lines 58–69 and 83–86)
- **Filing text:** [`./filing/136-eva-multidim-pointer-index-range-issue.md`](./filing/136-eva-multidim-pointer-index-range-issue.md)
- **MR text:** [`./filing/136-eva-multidim-pointer-index-range-mr.md`](./filing/136-eva-multidim-pointer-index-range-mr.md)
- **Reproducer:** [`./repro/136-eva-multidim-pointer-index-range.sh`](./repro/136-eva-multidim-pointer-index-range.sh) ([`./repro/136-eva-multidim-pointer-index-range.c`](./repro/136-eva-multidim-pointer-index-range.c))
- **Patch:** [`./patches/136-eva-multidim-pointer-index-range.patch`](./patches/136-eva-multidim-pointer-index-range.patch)

## Diagnosis

In `plugins/eva/src/domains/multidim/cell_location.ml` (lines 58–69 and 83–86), `of_lval` splits pointer indexing `p[i]` into base pointer `p` and index expression `i`, converts `p` to an abstract offset with `Offset.of_ival`, and shifts the innermost array index using `Offset.add_index`. In `plugins/eva/src/domains/multidim/abstract_offset.ml` (lines 106–110), `add_index` added `exp` to the innermost `Index` bounds without checking whether the resulting index stayed within the inner array's bounds (explicitly marked `(* TODO: is the new range inside bounds ? *)`).

On `unsigned char m[2][4] = {{0}}; unsigned char *p = (unsigned char *)&m; p[5] = 7;`, `p` points to `m[0][0]` and `add_index` produces `m[0][5]` instead of widening to top. The multidim domain writes 7 to index 5 of row 0 while leaving `m[1][1]` at 0. Reading `m[1][1]` then intersects multidim's `{0}` with cvalue's `{7}` to bottom without alarms, reporting `NON TERMINATING FUNCTION` (4/9 statements reached).

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile the reproducer without warnings and exit cleanly with status 0.

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=multidim` and `projects/780/merge_requests?search=multidim`, 2026-12-06), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and [`./README.md`](./README.md); zero matching issues or merge requests found.

## Fix & Validation

Pass `~base_typ` from `Cell_location.append_offset` into `Abstract_offset.add_index`, walk `base_typ` alongside the offset structure, and check `Int_val.add (Int_val.join (oracle l) (oracle u)) (oracle exp)` against the inner array's size using `assert_valid_index`, returning `` `Top `` when out of bounds.

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after, `m[1][1] ∈ {7}`, `__retres ∈ {0}`, 8/9 statements reached).
- Regression test `plugins/eva/tests/value/multidim_pointer_index_range.c` fails on unpatched `master` and passes with the patch.
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and `multidim-relations.c`) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- Stacks cleanly with packages `135` and `137` via `git am --keep-non-patch`.
