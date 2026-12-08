# Eva Bitwise Offsetmap: Missing `strengthen_v` on Shifts, `rewrap_integer`, and `forward_cast`

- **Package:** `143`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Precision defect (reduced product between `CVal` and `Offsm` fails to refine `CVal` after shifts and casts)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/values/offsm_value.ml` (`strengthen_v`, lines 477–485; reduced product functor, lines 486–542)
- **Filing text:** [`./filing/143-eva-offsm-shift-cast-strengthen-issue.md`](./filing/143-eva-offsm-shift-cast-strengthen-issue.md)
- **MR text:** [`./filing/143-eva-offsm-shift-cast-strengthen-mr.md`](./filing/143-eva-offsm-shift-cast-strengthen-mr.md)
- **Reproducer:** [`./repro/143-eva-offsm-shift-cast-strengthen.sh`](./repro/143-eva-offsm-shift-cast-strengthen.sh) ([`143-eva-offsm-shift-cast-strengthen.c`](./repro/143-eva-offsm-shift-cast-strengthen.c))
- **Patch:** [`./patches/143-eva-offsm-shift-cast-strengthen.patch`](./patches/143-eva-offsm-shift-cast-strengthen.patch)

## Diagnosis

In the reduced product registered in `plugins/eva/src/values/offsm_value.ml` (lines 486–542), `forward_unop BNot` and `forward_binop` for `BAnd | BOr | BXor` call `strengthen_v typ t` to narrow the `CVal` component against the bitwise `Offsm` component. However:

1. `forward_binop` for `Shiftlt | Shiftrt` (lines 525–536) updates `Offsm` (`set_offsm (O offsm) p`) and returns it without calling `strengthen_v typ p`.
2. `forward_cast` is not overridden at all, so `Offsm.forward_cast` updates `Offsm` (for example truncating `(unsigned char)s2` to bits `[0..7]`) without narrowing `CVal`.

Because `Evaluation.handle_integer_overflow` (`plugins/eva/src/engine/evaluation.ml:955-958`) relies on `CVal.forward_binop` returning an untruncated mathematical result for `Shiftlt` before checking signed/unsigned overflow bounds and calling `Value.rewrap_integer` (when overflow alarms are disabled), calling `Cvalue_forward.reinterpret typ` on an overflowing `Shiftlt` inside `forward_binop` would prematurely wrap `CVal` and hide `signed_overflow`/`unsigned_overflow` alarms (verified against `modulo.i`, `volatile2.i`, and `shift.i`). Similarly, `Evaluation.cast_int_to_int` calls `Value.rewrap_integer` on the source value before `Value.forward_cast` resizes `Offsm` (verified against `ulongvslonglong.i`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/values/offsm_value.ml`:

- Factor `strengthen_v_raw` so both `strengthen_v` (from `Cil_types.typ`) and `strengthen_v_int` (from `Eval_typ.integer_range`) share the narrowing logic.
- In `forward_binop` for `Shiftlt | Shiftrt`, call `strengthen_v typ p` for `Shiftrt` and whenever `Shiftlt` does not exceed `typ`'s integer bounds (`fits_in_typ typ (get_cvalue p)`), preserving overflow alarms when `Shiftlt` overflows.
- Override `rewrap_integer` to narrow `CVal` when the offsetmap size matches `range.i_bits` (so overflowing `Shiftlt` refines `CVal` after wrapping, while pre-cast `rewrap_integer` calls with `src_size <> dst_size` stay untouched).
- Override `forward_cast` to narrow `CVal` against `Offsm` for integer and pointer destination types (`TSInt | TSPtr`).

Verified offline in `framac-master-audit:438c6df4`:

- Standalone C99 reproducer transitions from exit 1 (0 valid, 3 unknown on both `34.0~beta` and `master` `438c6df4`; `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address` exits 0) to exit 0 (3 valid, 0 unknown).
- Regression test `plugins/eva/tests/value/bitwise_shift_cast.c` fails on unpatched `master` and passes with the patch.
- Full `plugins/eva/tests/value` suite under `-c bitwise` passes with zero unintended oracle diffs (including `modulo.i`, `volatile2.i`, `shift.i`, `ulongvslonglong.i`, `bitwise.i`, `bitwise_reduction.i`, `bitwise_pointer.i`, `bitwise_float.c`, `endian.i`, `merge_bits.i`).
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes, and all three `offsm_value.ml` patches (`141`, `142`, `143`) stack cleanly with `git am --3way --keep-non-patch`.
