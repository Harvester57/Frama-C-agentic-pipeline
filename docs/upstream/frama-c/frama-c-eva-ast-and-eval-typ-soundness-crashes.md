# Eva Ast and Eval_typ: Float Negation, Constant Folding, Builder, Cast Elision, and Bitfield Crashes

- **Package:** `196`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Three soundness bugs (two CLI C99, one OCaml API) and three crashes / invariant violations (one CLI `exit 125`, two OCaml API `Assert_failure`)
- **Affected version:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:** `plugins/eva/src/ast/eva_ast_builder.ml` (`invert_relation`, lines 117–124; `Build.field`, lines 210–217; `Build.lval`, lines 229–230; `normalize_condition`, lines 250–260), `plugins/eva/src/ast/eva_ast_utils.ml` (`const_fold_cast`, line 287; `const_fold_binop`, lines 343–346), `plugins/eva/src/utils/eval_typ.ml` (`refine_fun_ptr`, lines 92–98; `compatible_functions`, lines 102–113; `ik_attrs_range`, lines 132–138; `range_lower_bound`/`range_upper_bound`, lines 147–153; `need_cast`, lines 180–188), `plugins/eva/src/engine/evaluation.ml` (`internal_backward`, lines 1375–1379; `reduce`, line 1701), and `plugins/eva/src/engine/transfer_stmt.ml` (`find_lval`, lines 181–185; `assign_lv_or_ret`, lines 223–242)
- **Filing text:** [`./filing/196-eva-ast-and-eval-typ-soundness-crashes-issue.md`](./filing/196-eva-ast-and-eval-typ-soundness-crashes-issue.md)
- **Reproducer:** [`./repro/196-eva-ast-and-eval-typ-soundness-crashes.sh`](./repro/196-eva-ast-and-eval-typ-soundness-crashes.sh) ([`nan.c`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-nan.c), [`align.c`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-align.c), [`invptr.c`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-invptr.c), [`bf0.c`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-bf0.c), [`api.c`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-api.c), [`api.ml`](./repro/196-eva-ast-and-eval-typ-soundness-crashes-api.ml))
- **Patch:** [`./patches/196-eva-ast-and-eval-typ-soundness-crashes.patch`](./patches/196-eva-ast-and-eval-typ-soundness-crashes.patch) (MR text: [`./filing/196-eva-ast-and-eval-typ-soundness-crashes-mr.md`](./filing/196-eva-ast-and-eval-typ-soundness-crashes-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#140`, `#141`, `#142`, `#143`, `#144`

## Diagnosis

1. **`Eva_ast_builder.normalize_condition` inverts floating-point order relations (`#140`, CLI C99 soundness):**
   - `normalize_condition` (`eva_ast_builder.ml:250-256`) unconditionally rewrites negated comparisons via `invert_relation` (`Gt <-> Le`, `Lt <-> Ge`).
   - For floating-point operands under IEEE 754 / C99, `!(NaN < 1.0)` is `1` while `NaN >= 1.0` is `0` (verified with `gcc -std=c99 -O2` and `clang -std=c99 -O2`: `not_lt=1 ge=0`).
   - When `Evaluation.internal_backward` (`evaluation.ml:1375-1379`) backward-reduces `(!(x < 1.0)) == 1` on `x IN {0; NaN}` under `-warn-special-float none`, it reduces `x >= 1.0` to `1`, yielding bottom and silently eliminating the reachable `then` branch containing `/*@ assert \false; */` and `1 / 0` with zero alarms.

2. **`Eval_typ.need_cast` elides pointer-alignment and int-to-pointer casts (`#143`, CLI C99 soundness):**
   - `need_cast` (`eval_typ.ml:180-188`) collapses `(TSInt ir1 | TSPtr ir1), (TSInt ir2 | TSPtr ir2) -> ir1 <> ir2`, ignoring pointed-type alignment (`char *` to `int *`) and the integer-vs-pointer distinction (`unsigned long` to `int *` on LP64).
   - Under `-eva-warn-copy-indeterminate=-main`, `Transfer_stmt.find_lval` (`transfer_stmt.ml:181-185, 223-242`) strips `CastE` and copies the source lvalue directly, bypassing `Evaluation`'s `assume_aligned` and `assume_pointer` checks and suppressing both `unaligned pointer creation` and `invalid pointer creation` alarms.

3. **`Eval_typ.ik_attrs_range` / `range_lower_bound` crashes on `FRAMA_C_BITFIELD_SIZE(0)` (`#144a`, CLI C99 crash):**
   - `ik_attrs_range` (`eval_typ.ml:132-138`) converts `FRAMA_C_BITFIELD_SIZE` via `Z.to_int` without checking `size >= 1`.
   - On `int __attribute__((FRAMA_C_BITFIELD_SIZE(0))) x = 0;`, `Int_val.create_all_values` computes a negative shift count in `Z.shift_left` (`z.ml:180`), crashing Eva with `Invalid_argument("Z.shift_left: count argument must be positive")` (exit code 125). `range_lower_bound` and `range_upper_bound` (`eval_typ.ml:147-153`) hit the same crash on `{ i_bits = 0; i_signed = true }`.

4. **`Eva_ast_utils.const_fold` unnormalized `LAnd`/`LOr` and `int64 -> float` double rounding (`#141`, OCaml API soundness):**
   - `const_fold_binop` (`eva_ast_utils.ml:343-346`) rewrites `LAnd when is_non_zero i1 -> e2` (and symmetrically for `i2` and `LOr`) without normalizing `e2` to a C99 boolean (`0`/`1`) of type `int`. On `1 && (int *)42`, `const_fold` changes `.typ` from `int` to `int *` and `fold_to_integer` returns `Some 42` instead of `Some 1`.
   - `const_fold_cast` (`eva_ast_utils.ml:287`) uses `Build.float ~fkind (Z.to_float i)`, rounding a 64-bit integer first to binary64 and then to binary32. On `(1LL << 54) + (1LL << 30) + 1LL`, this yields `0x1p+54` (bits `1518338048`) instead of the exact single-rounded `0x1.000002p+54` (bits `1518338049`, confirmed with gcc 14.2.0 and clang 19.1.7).

5. **`Eva_ast_builder.Build.field`, `Build.lval`, and `Eval_typ.refine_fun_ptr` (`#142`, `#144b`, OCaml API crashes & typing bug):**
   - `Build.field` (`eva_ast_builder.ml:210-217`) matches `typ.tnode` without calling `Ast_types.C.unroll`, raising `Assert_failure` at line 216 on any typedef'd struct.
   - `Build.lval` (`eva_ast_builder.ml:229-230`) copies `lv.typ` without stripping qualifiers via `Ast_types.C.remove_qualifiers`, so `equal_exp (mk_exp (Lval lv)) (Build.lval lv)` is `true` while their `.typ` fields disagree (`int` vs `int const`).
   - `compatible_functions` (`eval_typ.ml:102-103`) passes non-function types directly to `refine_fun_ptr` (`eval_typ.ml:92-98`), raising `Assert_failure` at line 98.

## Formal Witness Reference

Refuted against specifications in `eva-infra-verified/rocq/NegativeWitnesses.v` (`refute_normalize_condition_nan`, `refute_const_fold_land_and_double_round`, `refute_build_field_typedef_crash`, `refute_eval_typ_need_cast_pointer_alarms`, `refute_eval_typ_bitfield_and_funptr_crash`).

## Duplicate Search

Checked [`./README.md`](./README.md) (including packages `165`–`184`) and searched `pub/frama-c` issues and merge requests (all states, read-only `glab api`, 2026-12-08) for `normalize_condition`, `const_fold`, `Build.field`, `need_cast`, `FRAMA_C_BITFIELD_SIZE`, `refine_fun_ptr`, `eva_ast_builder`, `eval_typ`, and `warn-unaligned-pointer`. Zero duplicates found (closest historical hit: closed `#1342` "Wrong AST (csmith)" mentioning `FRAMA_C_BITFIELD_SIZE`, unrelated to zero-width `Z.shift_left` crash).

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- [`./repro/196-eva-ast-and-eval-typ-soundness-crashes.sh`](./repro/196-eva-ast-and-eval-typ-soundness-crashes.sh) exits `1` before the patch (`RESULT: bug present (nan=0, align=0, invptr=0, bf0=0, api=0 [5/5 failed])`) and exits `0` after installing [`./patches/196-eva-ast-and-eval-typ-soundness-crashes.patch`](./patches/196-eva-ast-and-eval-typ-soundness-crashes.patch) (`RESULT: fixed`).
- Both `gcc -std=c99 -O2` and `clang -std=c99 -O2` confirm `not_lt=1 ge=0` and `f32_single=1518338049 (0x1.000002p+54) f32_double=1518338048 (0x1p+54)`.
- Regression tests (`nan_neg_cond.c`, `cast_elision_and_bf0.c`, `ast-and-eval-typ.t`) fail on unpatched `master` and pass with the patch; `plugins/eva/tests/{float,value,builtins,utils}` and `./dev/check-files.sh -p HEAD~1` pass (with `special_floats.0.res.oracle` updated for the three resolved NaN over-approximations). Stacks cleanly with packages `197` and `198`.
