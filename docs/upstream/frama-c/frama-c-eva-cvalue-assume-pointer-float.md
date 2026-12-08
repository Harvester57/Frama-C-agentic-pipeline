# Eva Cvalue: `assume_pointer` Collapses Non-Zero Floats to `NULL`

- **Package:** `138`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness / alarm defect (OCaml API: `Cvalue_forward.assume_pointer` returns `` `Unknown({0}) `` instead of `` `False `` on non-zero floats such as `1.0` or `-0.0`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/values/cvalue_forward.ml` (`assume_pointer`, lines 258–274)
- **Filing text:** [`./filing/138-eva-cvalue-assume-pointer-float-issue.md`](./filing/138-eva-cvalue-assume-pointer-float-issue.md)
- **MR text:** [`./filing/138-eva-cvalue-assume-pointer-float-mr.md`](./filing/138-eva-cvalue-assume-pointer-float-mr.md)
- **Reproducer:** [`./repro/138-eva-cvalue-assume-pointer-float.sh`](./repro/138-eva-cvalue-assume-pointer-float.sh) ([`138-eva-cvalue-assume-pointer-float.ml`](./repro/138-eva-cvalue-assume-pointer-float.ml))
- **Patch:** [`./patches/138-eva-cvalue-assume-pointer-float.patch`](./patches/138-eva-cvalue-assume-pointer-float.patch)

## Diagnosis

In `plugins/eva/src/values/cvalue_forward.ml`, `assume_pointer` (lines 258–274) begins by converting its byte-indexed `Cvalue.V.t` argument into bit-indexed `Addresses.Bits.t` via `Addresses.Bits.of_bytes value`. Internally, `Addresses.Bits.of_bytes` (`src/kernel/services/abstract_interp/addresses.ml`, line 435) maps `Ival.scale (Bit_utils.sizeofchar ())` over every base binding. Because `Ival.scale` (`src/kernel/services/abstract_interp/ival.ml`, line 464) widens every `Float _` constructor to `Ival.top` (`[--..--]`), any floating-point value stored at `Base.null` is immediately erased to `Ival.top`.

`reduce_to_nearly_valid_bit_offset` then narrows `Ival.top` against `Base.null`'s `Invalid` bounds (`[0..0]`) and checks `Ival.contains_zero Ival.top`, returning `Ival.zero, false`. Consequently, `Cvalue_forward.assume_pointer` on `{1.0}` (`0x3f800000`) or `{-0.0}` (`0x80000000`) spuriously returns `` `Unknown({0}) `` instead of `` `False ``, and on `{1.0; &x}` returns `` `Unknown({{ NULL ; &x }}) `` instead of `` `Unknown({{ &x }}) ``.

Note on C reachability: during standard `-eva` analysis of C programs, `Cvalue_queries` calls `Cvalue_forward.reinterpret` before `assume_pointer` when reading pointer-typed lvalues, converting float bit patterns to integer intervals first. Thus this defect is exposed through direct OCaml API calls to `Cvalue_forward.assume_pointer` / `Main_values.CVal.assume_pointer`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `assume_pointer`; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/values/cvalue_forward.ml`, before calling `Addresses.Bits.of_bytes value` in `assume_pointer`, inspect `Cvalue.V.find Base.null value`. When it is a float interval (`not (Ival.is_int null_ival)`), project it with `Ival.project_float` and replace `Base.null`'s binding with `Ival.zero` if `Fval.contains_plus_zero f` holds (matching the all-zero bit pattern of NULL) or `Ival.bottom` otherwise, and record `has_float = true` so the result is reported as `` `Unknown `` rather than `` `True `` when non-bottom.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (3 of 5 checks fail on both `34.0~beta` and `master` `438c6df4`) to exit 0 (5 of 5 checks pass).
- Regression test `plugins/eva/tests/value/cvalue_assume_pointer_float.i` fails on unpatched `master` and passes with the patch.
- Existing tests `plugins/eva/tests/value/unit_tests.i` and `plugins/eva/tests/value/invalid_pointer.c` pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
