# RTE / Alarms: Missing `float_to_int` Alarms on Typedef and Enum Targets, and Exact Real Arithmetic in `Float_to_int` Predicates

- **Package:** `185`
- **Tracker:** `pub/frama-c` (`[RTE]`)
- **Severity:** Three soundness bugs (missing `float_to_int` alarms on typedef/enum targets and unsound WP proof of overflowing compound float-to-int casts)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4`)
- **Affected files:** `plugins/rte/src/rte.ml` (`float_to_int_assertion`, lines 357–385), `plugins/rte/src/visit.ml` (`vexpr` `CastE` dispatch, lines 318–348), and `src/kernel/services/ast_data/alarms.ml` (`overflowed_expr_to_term`, lines 426–443; `create_predicate` `Float_to_int`, lines 591–606)
- **Filing text:** [`./filing/185-rte-float-to-int-typedef-enum-and-real-sum-issue.md`](./filing/185-rte-float-to-int-typedef-enum-and-real-sum-issue.md)
- **Reproducer:** [`./repro/185-rte-float-to-int-typedef-enum-and-real-sum.sh`](./repro/185-rte-float-to-int-typedef-enum-and-real-sum.sh) ([`typedef`](./repro/185-rte-float-to-int-typedef-enum-and-real-sum-typedef.c), [`enum`](./repro/185-rte-float-to-int-typedef-enum-and-real-sum-enum.c), [`realsum`](./repro/185-rte-float-to-int-typedef-enum-and-real-sum-realsum.c))
- **Patch:** [`./patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch`](./patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch) (MR text: [`./filing/185-rte-float-to-int-typedef-enum-and-real-sum-mr.md`](./filing/185-rte-float-to-int-typedef-enum-and-real-sum-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#192`, `#193`, `#194`

## Diagnosis

All three defects allow undefined C99 floating-point-to-integer conversions (ISO C99 6.3.1.4p1) to pass RTE without an effective alarm:

1. **Missing `float_to_int` alarm on typedef'd integer destination (`#192`, soundness):**
   - `plugins/rte/src/visit.ml:318–343` matches `Ast_types.C.unroll_node ty, Ast_types.C.unroll_node (Cil.typeOf e)` on `CastE (ty, e)`, so `| TInt _, TFloat _` invokes `self#generate_assertion Rte.float_to_int_assertion (ty, e)` with the raw `ty`.
   - `plugins/rte/src/rte.ml:357–385` unrolls `Cil.typeOf exp` on line 358 (`let e_typ = Ast_types.C.unroll (Cil.typeOf exp)`), but matches `ty.tnode` directly on line 359 (`match e_typ.tnode, ty.tnode with | TFloat _, TInt ikind -> ... | _ -> ()`).
   - Any `TNamed` destination (`int32_t`, `uint8_t`, `typedef int myint`), whether explicit cast or implicit initializer/assignment conversion, falls into `| _ -> ()` and emits zero `float_to_int` alarms.
   - Fix: match `Ast_types.C.unroll_node ty` on line 359 while keeping `ty` for `Cil.bitsSizeOfBitfield ty` (line 362) so bitfield widths are preserved.

2. **Missing `float_to_int` alarm on enumerated destination (`#193`, soundness):**
   - `plugins/rte/src/visit.ml:319, 341–343` and `plugins/rte/src/rte.ml:359–360` match only `TInt`, ignoring `TEnum ei`.
   - Under C99 6.2.5p17 enumerated types are integer types, and C99 6.3.1.4p1 makes out-of-range float-to-enum conversions undefined behavior (confirmed by GCC UBSan `-fsanitize=float-cast-overflow`).
   - Note: `visit.ml:333` (`| TInt kind, TInt _`) has the same gap for `-warn-signed-downcast` / `-warn-unsigned-downcast` involving enums.
   - Fix: accept `TEnum ei` alongside `TInt ikind` (using `ei.ekind`) in both `visit.ml:341` and `rte.ml:360`.

3. **Exact real arithmetic in `Alarms.Float_to_int` predicate lets WP prove overflowing casts (`#194`, soundness):**
   - `src/kernel/services/ast_data/alarms.ml:591–606` builds `Float_to_int (e, n, bound)` using `overflowed_expr_to_term ~loc e` (line 594).
   - `overflowed_expr_to_term` (`alarms.ml:426–443`) is meant for integer `Overflow` alarms (line 583), where a top-level `BinOp` or `UnOp` must be evaluated in mathematical integer arithmetic. When called on a floating-point `BinOp`, however, it constructs an unrounded `TBinOp` of type `Lreal` instead of the rounded IEEE-754 floating-point result.
   - By contrast, the sibling `create_special_float_predicate` (`alarms.ml:447–469`, used by `Is_nan_or_infinite`) calls `Logic_utils.expr_to_term e` and emits `\add_float(a, 64.0f)` / `\add_double(d, (double)512.0)`.
   - For `a == 2147483520.0f` (`2^31 - 128`), `a + 64.0f` equals `2147483584 < 2^31` in exact real arithmetic, whereas the IEEE-754 binary32 sum rounds (ties to even) to `2147483648.0f = 2^31`, so `(int)(a + 64.0f)` overflows (same for `(long long)(d + 512.0)` at `d == 2^63 - 1024`). WP's Qed immediately proves all four `float_to_int` assertions in `f` and `g`, while leaving the control (`float t = a + 64.0f; return (int)t;`) unproved.
   - Fix: at `alarms.ml:594`, call `Logic_utils.expr_to_term e` instead of `overflowed_expr_to_term ~loc e` before `Logic_const.tlogic_coerce ~loc te Lreal`.

## Formal Witness Reference

Each defect is formally refuted against its C99 specification in `Frama-C-Verification/rte-verified/rocq/NegativeWitnesses.v`:
- `refute_buggy_f2i_typedef_dst` / `fixed_f2i_typedef_dst_satisfies_spec`
- `refute_buggy_f2i_enum_dst` / `fixed_f2i_enum_dst_satisfies_spec`
- `refute_buggy_f2i_real_arith_pred` / `fixed_f2i_real_arith_pred_satisfies_spec`

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests via read-only `glab api` searches (`float_to_int`, `rte typedef`, `rte enum`, `overflowed_expr_to_term`, `float to int`, `[RTE]`, `rtegen`). No open or closed upstream issue or merge request matches any of these three defects (closed `#1029`/`#1030`/`#1031` are unrelated old WP prover questions).

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4`):

- All three C reproducers compile cleanly with `gcc -std=c99 -Wall -Wextra -c`.
- [`./repro/185-rte-float-to-int-typedef-enum-and-real-sum.sh`](./repro/185-rte-float-to-int-typedef-enum-and-real-sum.sh) exits `1` (`RESULT: bug present (typedef=0, enum=0, realsum=0)`) on unpatched `master` and exits `0` (`RESULT: fixed`: 8 typedef assertions, 4 enum assertions, rounded `\add_float` / `\add_double` predicates, 0 overflowing assertions proved by WP Qed) after applying and installing [`./patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch`](./patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch).
- New regression test `plugins/rte/tests/basic/float_to_int_typedef_enum.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/rte/tests`, WP (`wp_plugin`, `wp_bts`), Eva (`float`, `value/overflow_cast_float_int.i`, `idct` default and `multidim`), E-ACSL (`arith`), kernel (`spec`, `syntax`, `misc`, `pretty_printing`, `libc/float_gcc_builtins.c`), and `./dev/check-files.sh -p HEAD~1` all pass (including when stacked with package `186`).
- Note: switching `Alarms.Float_to_int` to ``Logic_utils.expr_to_term ~coerce:`Always`` also exposed a missing type-coercion bug on floating-point unary builtins in `src/kernel/services/ast_queries/logic_utils.ml` (line 631 passed ``~coerce:`Always`` to the operand of `\neg_float` / `\neg_double`), which is fixed in the same commit so printed annotations pass `-check` roundtrip parsing.
