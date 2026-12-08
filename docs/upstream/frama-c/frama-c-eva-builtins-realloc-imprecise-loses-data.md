# Eva Builtins Malloc: `realloc_imprecise_weakest` Drops Contents of Reallocated Bases

- **Package:** `160`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (post-`realloc` reads lose copied bytes, collapse to `UNINITIALIZED` and dead code)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (`realloc_imprecise_weakest`, lines 806–810)
- **Filing text:** [`./filing/160-eva-builtins-realloc-imprecise-loses-data-issue.md`](./filing/160-eva-builtins-realloc-imprecise-loses-data-issue.md)
- **MR text:** [`./filing/160-eva-builtins-realloc-imprecise-loses-data-mr.md`](./filing/160-eva-builtins-realloc-imprecise-loses-data-mr.md)
- **Reproducer:** [`./repro/160-eva-builtins-realloc-imprecise-loses-data.sh`](./repro/160-eva-builtins-realloc-imprecise-loses-data.sh) ([`160-eva-builtins-realloc-imprecise-loses-data.c`](./repro/160-eva-builtins-realloc-imprecise-loses-data.c))
- **Patch:** [`./patches/160-eva-builtins-realloc-imprecise-loses-data.patch`](./patches/160-eva-builtins-realloc-imprecise-loses-data.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (lines 806–810), `realloc_imprecise_weakest` ignores `_bases`, `_null`, and `_size`:

```ocaml
let realloc_imprecise_weakest _bases _null _size state =
  let new_base, max_alloc, cacheable = alloc_weakest_base Base.Malloc in
  let state = add_uninitialized state new_base max_alloc in
  let ret = V.inject new_base Ival.zero in
  ret, state, cacheable
```

When `p` points to any base other than `__alloc_w_main` (for instance a strong `malloc` base followed by `//@ eva_allocate imprecise; int *q = realloc(p, 2 * sizeof(int));`), `realloc_imprecise_weakest` allocates `__alloc_w_main` containing only `UNINITIALIZED` and never copies the contents of `bases` into it. Immediately afterward, `realloc_builtin_aux` frees the old base in `bases`. Reading `*q` then observes only `UNINITIALIZED`, reducing the non-null post-`realloc` branch to bottom (dead code), leaving `res` at `{0}` and `reached` at `{0}`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, update `realloc_imprecise_weakest` to extract `size_max` via `extract_size size` and fold over `bases`, calling `realloc_copy_one size_max ~src_state:state ~dst_state addr_bits b` for each base `b` other than `new_base` (whose existing contents are already preserved by `add_uninitialized`).

Verified offline in `framac-master-audit:438c6df4` (and `framac-analysis:latest` for before):

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master 438c6df4`: `res ∈ {0}`, `reached ∈ {0}`, 14/17 statements reached) to exit 0 (after: `res ∈ {0; 42}`, `reached ∈ {0; 1}`, 17/17 statements reached, 100% coverage).
- Regression test `plugins/eva/tests/builtins/realloc_imprecise_copy.c` fails on unpatched `master` and passes with the patch.
- Existing `plugins/eva/tests/builtins/realloc_imprecise.c` and the full `plugins/eva/tests/builtins` suite (default and `equality` configs) pass with zero unintended oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes; stacks cleanly with packages `159` and `161`.
