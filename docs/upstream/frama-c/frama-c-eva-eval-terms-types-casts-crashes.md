# Eva Eval_terms: Term Typing, Cast, and Logic-Variable Narrowing Soundness Bugs and Crashes

- **Package:** `172`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Three soundness bugs and two analyzer crashes (`exit 125`) in `Eval_terms`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/legacy/eval_terms.ml` (`infer_binop_res_type`, lines 524–534; `is_noop_cast`, lines 548–563; `pass_logic_cast`, lines 567–591; `cast`, lines 777–799; `eval_term`, lines 1115–1127, 1178–1209, 1321–1326; `eval_term_as_exact_locs`, lines 1881–1883; `reduce_exact_location`, lines 1929–1936; `reduce_left_by_relation`, lines 2124–2129), `plugins/eva/src/values/cvalue_forward.ml` (`forward_unop`, lines 483–493; `cast_float_to_int`, lines 529–532), `plugins/eva/src/legacy/eval_op.ml` (`backward_comp_left_from_type`, lines 41–65), and `src/kernel/services/abstract_interp/ival.ml` (`add_int`, lines 421–425)
- **Filing text:** [`./filing/172-eva-eval-terms-types-casts-crashes-issue.md`](./filing/172-eva-eval-terms-types-casts-crashes-issue.md)
- **Reproducer:** [`./repro/172-eva-eval-terms-types-casts-crashes.sh`](./repro/172-eva-eval-terms-types-casts-crashes.sh) ([`bnot`](./repro/172-eva-eval-terms-types-casts-crashes-bnot.c), [`bool`](./repro/172-eva-eval-terms-types-casts-crashes-bool.c), [`blocklen`](./repro/172-eva-eval-terms-types-casts-crashes-blocklen.c), [`f2i`](./repro/172-eva-eval-terms-types-casts-crashes-f2i.c), [`realnarrow`](./repro/172-eva-eval-terms-types-casts-crashes-realnarrow.c))
- **Patch:** none (issue-only draft)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#82`, `#87`, `#88`, `#89`, `#90`

## Diagnosis

All five defects occur in `plugins/eva/src/legacy/eval_terms.ml` because `eval_result.etype` approximates ACSL logic types (`Linteger`, `Lreal`, `_Bool`, `size_t`) using C `typ` values without preserving the distinction between mathematical logic types and machine C types, or without validating cast/narrowing preconditions:

1. **Bitwise complement `~` on an integer term with stale unsigned `etype` (`#82`, soundness):**
   - `TCast (true, ltyp, t)` (`eval_terms.ml:1191–1199`) returns `r` unchanged when coercing an unsigned C integer (such as `unsigned int u`) to `Linteger`, leaving `r.etype` as `unsigned int`.
   - `infer_binop_res_type` (`eval_terms.ml:524–534`) returns `targ` for `PlusA | MinusA | Mult | Div`, so `u + 0` (whose ACSL `term_type` is `Linteger`) retains `etype = unsigned int`.
   - `TUnOp (BNot, t)` (`eval_terms.ml:1115–1127`) passes `r.etype` directly to `Cvalue_forward.forward_unop` (`cvalue_forward.ml:486–492`), which invokes `V.bitwise_not ~signed:false ~size:32` — computing the 32-bit unsigned complement instead of the mathematical integer complement `-x - 1`.
   - As a result, `/*@ assert neg: ~(u + 0) < 0; */` gets status `invalid (stopping propagation)` and turns the rest of `main` into `NON TERMINATING FUNCTION`, even though `/*@ check ctl: -(u + 0) - 1 < 0; */` on the preceding line is proved `Valid`.

2. **Logic cast to `_Bool` treated as a no-op on narrow unsigned types (`#87`, soundness):**
   - In `TCast (false, Ctype typ, t)` (`eval_terms.ml:1178–1189`), `is_noop_cast ~src_typ:t.term_type ~dst_typ:typ` (`eval_terms.ml:548–563`) is checked *before* `Ast_types.C.is_bool typ` (line 1183).
   - `Eval_typ.classify_as_scalar` classifies `_Bool` as `TSInt` with unsigned 8-bit range (`sizeof(_Bool) = 1`), so `Eval_typ.range_inclusion rsrc rdst` returns `true` for any unsigned source type of at most 8 bits (such as `unsigned char`).
   - Consequently `(_Bool)c` with `unsigned char c = 2` returns `{2}` instead of `{1}`, so `/*@ check c1: (_Bool)c == 1; */` gets status `invalid`.
   - `pass_logic_cast` (`eval_terms.ml:567–591`) performs an analogous size/signedness test without excluding `_Bool`.

3. **`\block_length` assigned `Cil_const.charPtrType` crashes `infer_binop_res_type` (`#88`, crash):**
   - `Tblock_length` (`eval_terms.ml:1321–1326`) sets `etype = Cil_const.charPtrType` (line 1322) instead of an integral type (`Cil_const.size_t` / `Cil_const.intType`).
   - Any integer-only operator (`%`, `<<`, `>>`, `&`, `^`, `|`) applied to `\block_length(p)` reaches `infer_binop_res_type` (`eval_terms.ml:530–532`) and aborts Eva on `assert (Ast_types.C.is_integral targ)` with exit code 125.
   - Unary `~` on `\block_length(p)` similarly reaches `assert false` in `Cvalue_forward.forward_unop` (`cvalue_forward.ml:492`).

4. **Float-to-int logic cast silently drops out-of-range values (`#89`, soundness):**
   - `cast ~src_typ ~dst_typ v` (`eval_terms.ml:786–791`) comments *"This operation is not fully defined in ACSL. We raise an alarm in case of overflow."* yet checks only `Cvalue_forward.assume_not_nan ~assume_finite:true fkind v` (finiteness) and never verifies that the truncated value fits in `[min_int(dst) .. max_int(dst)]`.
   - `Cvalue_forward.cast_float_to_int` (`cvalue_forward.ml:529–532` calling `Cvalue.V.cast_float_to_int`) silently intersects the truncated interval with the destination integer bounds without raising `c_alarm ()`.
   - For `double d = nondet ? 0.0 : 3e9;`, `d IN [0. .. 3000000000.]` is finite, `(int)d` is silently narrowed to `[0 .. 2147483647]` (dropping `3e9`, which overflows 32-bit `int`), and `/*@ check c: (int)d >= 0; */` is proved `Valid` with zero alarms.

5. **Integer logic variable narrowed by a real value crashes `Ival.add_int` (`#90`, crash):**
   - In `\forall integer i; i == 0.5 ==> i + 1 > 0;`, ACSL inserts `TCast (true, Lreal, i)` on the left of `== 0.5`.
   - `eval_term_as_exact_locs` (`eval_terms.ml:1881–1883`) strips `TCast (true, Lreal, t)` and returns `Logic_var i` without checking whether `i.lv_type` is `Linteger`.
   - `reduce_left_by_relation` (`eval_terms.ml:2124–2129`) -> `reduce_exact_location` (`eval_terms.ml:1931–1935`) calls `Eval_op.backward_comp_left_from_type Linteger true Req cvalue (V.inject_float 0.5)` (`eval_op.ml:41–47, 63`).
   - `Cvalue.V.backward_comp_int_left` narrows `Ival.top` with `Ival.Float 0.5` and stores a floating-point `Ival` in `env.logic_vars` for the `Linteger` variable `i`.
   - Evaluating `i + 1` in the consequent calls `Cvalue.V.add_untyped` -> `Ival.add_int` (`src/kernel/services/abstract_interp/ival.ml:424`), crashing on `| Float _, _ | _, Float _ -> assert false` with exit code 125.

## Formal Witness Reference

Each defect is formally refuted against its specification in `logic-eval-verified/rocq/NegativeWitnesses.v` (`refute_bnot_unsigned_etype`, `refute_bool_cast_noop`, `refute_block_length_etype_crash`, `refute_float_to_int_cast_range`, `refute_integer_var_real_narrow_crash`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); no existing issue or merge request matches any of these five `Eval_terms` defects.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- All five C reproducers compile cleanly with `gcc -std=c99 -Wall -Wextra -Werror`.
- [`./repro/172-eva-eval-terms-types-casts-crashes.sh`](./repro/172-eva-eval-terms-types-casts-crashes.sh) exits `1` on both `34.0~beta` and `master` `438c6df4` (`RESULT: bug present (bnot=0, bool=0, blocklen=0, f2i=0, realnarrow=0)`), with identical `exit=125` assertion failures and backtraces for `#88` and `#90`.
