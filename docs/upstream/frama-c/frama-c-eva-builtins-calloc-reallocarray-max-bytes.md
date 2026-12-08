# Eva Builtins Malloc: Off-by-One `zero_to_max_bytes` (`SIZE_MAX + 1`) and Unclamped `calloc` Size

- **Package:** `161`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Crash (`Cil.Not_representable`, exit 125 on 64-bit) and soundness bug (missed `size_t` multiplication overflow, unsoundly proving non-NULL and freeing old `reallocarray` block on 32-bit and 64-bit imprecise)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (`zero_to_max_bytes`, lines 502–503; `calloc_builtin`, lines 533–535; `reallocarray_builtin`, lines 856–867)
- **Filing text:** [`./filing/161-eva-builtins-calloc-reallocarray-max-bytes-issue.md`](./filing/161-eva-builtins-calloc-reallocarray-max-bytes-issue.md)
- **MR text:** [`./filing/161-eva-builtins-calloc-reallocarray-max-bytes-mr.md`](./filing/161-eva-builtins-calloc-reallocarray-max-bytes-mr.md)
- **Reproducer:** [`./repro/161-eva-builtins-calloc-reallocarray-max-bytes.sh`](./repro/161-eva-builtins-calloc-reallocarray-max-bytes.sh) ([`161-eva-builtins-calloc-reallocarray-max-bytes.c`](./repro/161-eva-builtins-calloc-reallocarray-max-bytes.c))
- **Patch:** [`./patches/161-eva-builtins-calloc-reallocarray-max-bytes.patch`](./patches/161-eva-builtins-calloc-reallocarray-max-bytes.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (lines 502–503), `zero_to_max_bytes` defines the valid byte-size range for `calloc` and `reallocarray` as:

```ocaml
let zero_to_max_bytes () = Ival.inject_range
    (Some Z.zero) (Some (Bit_utils.max_byte_size ()))
```

`Bit_utils.max_byte_size ()` (`src/kernel/services/analysis/bit_utils.ml`, lines 22–23) returns `2^(8 * sizeof(void *))`, which is `SIZE_MAX + 1`, whereas `Bit_utils.max_byte_address ()` (line 32) returns `2^(8 * sizeof(void *)) - 1`, which is `SIZE_MAX`.

Because of this off-by-one upper bound, when `nmemb * size == SIZE_MAX + 1` (for example `SIZE_MAX / 2 + 1` elements of size 2):

1. `alloc_size_ok` checks `Ival.is_included size ok_size` and returns `Alarmset.True`, emitting no out-of-bounds warning and never returning `NULL`.
2. On 64-bit (`x86_64`), `guess_intended_malloc_type` sets `nb_elems = Some 2^64` and `type_from_nb_elems` calls `Cil.kinteger64 ~loc nb` with the comment `(* [nb] fits in size_t *)`. Since `2^64` does not fit in `IULongLong`, `Cil.intKindForValue` raises `Cil.Not_representable` (exit 125) for both `calloc` and `reallocarray`.
3. On 32-bit (`x86_32`, where `2^32` fits in `int64`) or on 64-bit with `-eva-alloc-builtin imprecise`, no crash occurs; instead, `calloc` and `reallocarray` silently succeed with 0 warnings, prove `p != NULL` (`is_null ∈ {0}`), and `reallocarray` frees the old block `b` (`orig ∈ ESCAPINGADDR`).

In addition, in `calloc_builtin` (line 534), when `size_ok = Alarmset.Unknown`, the un-narrowed `size` (rather than `Cvalue.V.narrow (Cvalue.V.inject_ival (zero_to_max_bytes ())) size`, as done in `reallocarray_builtin` at lines 864–866) was passed to `alloc_base`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`:

1. Change `zero_to_max_bytes ()` to use `Bit_utils.max_byte_address ()` (`SIZE_MAX`).
2. In `calloc_builtin`, narrow `size` to `zero_to_max_bytes ()` before passing `valid_size` to `alloc_base`, matching `reallocarray_builtin`.

Verified offline in `framac-master-audit:438c6df4` (and `framac-analysis:latest` for before):

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master 438c6df4`: exit 125 `Cil.Not_representable` on `x86_64`, `is_null ∈ {0}` and `orig` escaping on `x86_32` and `imprecise`) to exit 0 (after: all three configs emit `calloc out of bounds` and `reallocarray out of bounds` warnings, `p ∈ {0}`, `is_null ∈ {-1; 1}` / `{1}`, and `orig` does not escape).
- Regression test `plugins/eva/tests/builtins/calloc_overflow.c` (covering 64-bit, 32-bit, and 64-bit imprecise) fails on unpatched `master` and passes with the patch.
- Full `plugins/eva/tests/builtins` suite (default and all 7 domain configs on `calloc_overflow.c`) and `plugins/eva/tests/value/automalloc.i` pass with zero unintended oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes; stacks cleanly with packages `159` and `160`.
