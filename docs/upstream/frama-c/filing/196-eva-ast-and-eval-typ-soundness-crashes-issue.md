# [Eva] Soundness bugs and crashes in Eva_ast and Eval_typ (float negation, const_fold, Build.field, need_cast, bitfield 0)

<!-- Everything below this line is the issue description. -->

### Summary

Five defects in Eva's internal AST and scalar-type helpers (`plugins/eva/src/ast/eva_ast_builder.ml`, `plugins/eva/src/ast/eva_ast_utils.ml`, and `plugins/eva/src/utils/eval_typ.ml`) cause unsound branch elimination, missed pointer alarms, wrong constant folding, and analyzer crashes:

1. **CLI C99 soundness:** `Eva_ast_builder.normalize_condition` unconditionally inverts relational comparisons on floating-point operands (rewriting `!(x < 1.0)` to `x >= 1.0`), dropping NaN and eliminating reachable branches containing `assert \false` and division by zero under `-warn-special-float none`.
2. **CLI C99 soundness:** `Eval_typ.need_cast` treats integer and pointer types of equal bit-width and signedness as identical, eliding pointer-alignment casts (`char *` to `int *`) and integer-to-pointer casts (`unsigned long` to `int *` on LP64). Under `-eva-warn-copy-indeterminate=-main`, `Transfer_stmt.find_lval` bypasses cast evaluation and suppresses unaligned-pointer and invalid-pointer alarms.
3. **CLI C99 crash (exit 125):** `Eval_typ.ik_attrs_range` accepts zero-width `FRAMA_C_BITFIELD_SIZE(0)` attributes without guarding `i_bits >= 1`, crashing Eva in `Z.shift_left` via `Int_val.create_all_values` (and `range_lower_bound`/`range_upper_bound`).
4. **OCaml API soundness:** `Eva_ast_utils.const_fold` returns the unnormalized operand verbatim for logical `&&` and `||` when one side is a known integer constant (violating result type preservation and returning 42 instead of 1 for `1 && (int *)42`), and casts 64-bit integers to single-precision `float` via `Z.to_float`, introducing 1-ULP double rounding.
5. **OCaml API crashes & typing bug:** `Eva_ast_builder.Build.field` fails an internal assertion on typedef'd structs because it does not unroll `base.typ`; `Build.lval` retains qualifiers unlike `mk_exp (Lval lv)` so structurally equal expressions disagree on `.typ`; and `Eval_typ.compatible_functions` fails an internal assertion in `refine_fun_ptr` on non-function types.

### Steps to reproduce the issue

1. Floating-point condition negation dropping NaN (CLI C99) — `nan.c`:

```c
volatile int nondet;

int main(void) {
  double x = nondet ? 0.0 : (0.0 / 0.0);
  if ((!(x < 1.0)) == 1) {
    /*@ assert \false; */
    int y = 1 / 0;
    return y;
  }
  return 0;
}
```

```sh
frama-c -no-unicode -eva -warn-special-float none nan.c
```

2. Suppressed unaligned-pointer and invalid-pointer alarms in `Eval_typ.need_cast` (CLI C99) — `align.c` and `invptr.c`:

`align.c`:

```c
int main(void) {
  char buf[8] = {0};
  char *cp = &buf[1];
  int *ip;
  ip = (int *)cp;
  return 0;
}
```

`invptr.c`:

```c
int main(void) {
  unsigned long addr = 0x1001UL;
  int *ip;
  ip = (int *)addr;
  return 0;
}
```

```sh
frama-c -no-unicode -eva -warn-unaligned-pointer -eva-warn-copy-indeterminate=-main align.c
frama-c -no-unicode -eva -warn-invalid-pointer -warn-unaligned-pointer -eva-warn-copy-indeterminate=-main invptr.c
```

(Control without `-eva-warn-copy-indeterminate=-main` emits the expected alarms on both files.)

3. Zero-width bitfield attribute crash (CLI C99) — `bf0.c`:

```c
int main(void) {
  int __attribute__((FRAMA_C_BITFIELD_SIZE(0))) x = 0;
  return x + 1;
}
```

```sh
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 bf0.c
```

4. OCaml API defects in `Eva_ast` and `Eval_typ` (`const_fold`, `Build.field`, `Build.lval`, `compatible_functions`) — `api.c` and `api.ml`:

`api.c`:

```c
typedef struct { int x; } TS;
TS ts_glob;
const int cx_glob = 1;

int main(void) {
  return ts_glob.x + cx_glob;
}
```

`api.ml`:

```ocaml
open Frama_c_kernel
open Cil_types
module EA = Eva__Eva_ast
module ET = Eva__Eval_typ

let run () =
  Printexc.record_backtrace true;

  (* 1. const_fold on LAnd: unnormalized operand & wrong type *)
  let one = EA.Build.one in
  let int_ptr = Cil_const.mk_tptr Cil_const.intType in
  let e42 = EA.Build.cast int_ptr (EA.Build.int 42) in
  let land_e = EA.mk_exp (BinOp (LAnd, one, e42, Cil_const.intType)) in
  let folded = EA.const_fold land_e in
  let to_i = EA.fold_to_integer land_e in
  let land_ok =
    Cil_datatype.Typ.equal folded.typ Cil_const.intType
    && (match to_i with Some v -> Z.equal v Z.one | None -> false)
  in
  Format.printf "const_fold_land: orig_typ=%a folded_typ=%a fold_to_integer=%s (ok: %b)@."
    Printer.pp_typ land_e.typ
    Printer.pp_typ folded.typ
    (match to_i with Some v -> Z.to_string v | None -> "None")
    land_ok;

  (* 2. const_fold on int64 -> float cast: double rounding *)
  let big = Z.(add (add (shift_left one 54) (shift_left one 30)) one) in
  let e_big = EA.Build.integer ~ikind:ILongLong big in
  let e_cast = EA.Build.cast Cil_const.floatType e_big in
  let folded_f = EA.const_fold e_cast in
  let f32_bits =
    match folded_f.node with
    | Const (CReal (f, _, _)) -> Int32.bits_of_float f
    | _ -> 0l
  in
  let double_round_ok = (f32_bits = 1518338049l) in
  Format.printf "const_fold_int64_to_float: f32_bits=%ld expected=1518338049 (ok: %b)@."
    f32_bits double_round_ok;

  (* 3. Build.field on typedef'd struct *)
  let vi = Globals.Vars.find_from_astinfo "ts_glob" Global in
  let ci =
    match Ast_types.C.unroll_node vi.vtype with TComp ci -> ci | _ -> assert false
  in
  let fi = List.hd (Option.get ci.cfields) in
  let lv = EA.Build.var vi in
  let build_field_ok =
    try
      ignore (EA.Build.field lv fi);
      Format.printf "build_field_typedef: no crash (ok: true)@.";
      true
    with exn ->
      let bt = Printexc.get_backtrace () in
      Format.printf "build_field_typedef: raised %s (ok: false)@."
        (Printexc.to_string exn);
      Format.printf "BACKTRACE_BUILD_FIELD_START@.%sBACKTRACE_BUILD_FIELD_END@." bt;
      false
  in
  ignore build_field_ok;

  (* 4. Build.lval qualifier congruence with mk_exp *)
  let qvi = Globals.Vars.find_from_astinfo "cx_glob" Global in
  let qlv = EA.Build.var qvi in
  let e_mk = EA.mk_exp (Lval qlv) in
  let e_bl = EA.Build.lval qlv in
  let qual_ok =
    (not (EA.equal_exp e_mk e_bl)) || Cil_datatype.Typ.equal e_mk.typ e_bl.typ
  in
  Format.printf "build_lval_qualifiers: equal_exp=%b mk_typ=%a build_typ=%a (ok: %b)@."
    (EA.equal_exp e_mk e_bl)
    Printer.pp_typ e_mk.typ
    Printer.pp_typ e_bl.typ
    qual_ok;

  (* 5. Eval_typ.compatible_functions on non-function type *)
  let funptr_ok =
    try
      ignore (ET.compatible_functions Cil_const.voidType ~args:[] []);
      Format.printf "compatible_functions_nonfun: no crash (ok: true)@.";
      true
    with exn ->
      let bt = Printexc.get_backtrace () in
      Format.printf "compatible_functions_nonfun: raised %s (ok: false)@."
        (Printexc.to_string exn);
      Format.printf "BACKTRACE_FUNPTR_START@.%sBACKTRACE_FUNPTR_END@." bt;
      false
  in
  ignore funptr_ok

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel api.ml -o api.cmxs
OCAMLRUNPARAM=b frama-c -no-unicode -load-module ./api.cmxs api.c
```

### Expected behaviour

1. `nan.c`: in ISO C99 / IEEE 754 (verified with both gcc 14.2.0 and clang 19.1.7 at `-std=c99 -O2`), `(!(NaN < 1.0)) == 1` evaluates to 1 while `NaN >= 1.0` evaluates to 0. Because `x` may be NaN, the `then` branch is reachable; Eva must reach `assert \false` (status invalid) and must not silently eliminate the branch with zero alarms.
2. `align.c` and `invptr.c`: disabling `-eva-warn-copy-indeterminate` must not disable `-warn-unaligned-pointer` or `-warn-invalid-pointer`. Eva should still emit the unaligned pointer creation alarm on `align.c:5` and the invalid pointer creation alarm on `invptr.c:4`.
3. `bf0.c`: Eva must not crash with an unhandled `Invalid_argument` exception from `Z.shift_left` (it should either reject or ignore non-positive `FRAMA_C_BITFIELD_SIZE` attributes cleanly).
4. `api.ml`:
   - `const_fold` on `1 && (int *)42` must preserve type `int` and fold to 1 (not 42 of type `int *`).
   - `const_fold` casting `(1LL << 54) + (1LL << 30) + 1LL` to `float` must perform single IEEE 754 binary32 rounding (`0x1.000002p+54`, bit pattern 1518338049, matching gcc 14.2.0 and clang 19.1.7), not double-rounded `0x1p+54` (bit pattern 1518338048).
   - `Build.field` should accept a typedef'd struct lvalue after unrolling its type.
   - `Build.lval` should strip top-level qualifiers consistently with `mk_exp (Lval lv)` so `equal_exp` implies equal `.typ`.
   - `compatible_functions` should return `([], false)` or an incompatible result on non-function types instead of hitting `assert false` in `refine_fun_ptr`.

### Actual behaviour

1. `nan.c` (exit code 0; the reachable `then` branch is eliminated with zero alarms):

```text
[kernel] Parsing nan.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  x IN {0;NaN}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 9 statements reached (out of 14): 64% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

2. `align.c` and `invptr.c` (exit code 0; both report zero alarms when `-eva-warn-copy-indeterminate=-main` is active):

```text
[kernel] Parsing align.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  buf[0..7] IN {0}
  cp IN {{ &buf[1] }}
  ip IN {{ (int *)&buf[1] }}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 5 statements reached (out of 5): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

```text
[kernel] Parsing invptr.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  addr IN {4097}
  ip IN {4097}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 4 statements reached (out of 4): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

Without `-eva-warn-copy-indeterminate=-main`, `align.c` emits `unaligned pointer creation. assert \aligned(cp,alignof(int));` at `align.c:5`, and `invptr.c` emits `invalid pointer creation. assert \null == (int *)addr || \object_pointer((int *)addr);` (final status invalid) at `invptr.c:4`.

3. `bf0.c` (exit code 125; unhandled `Invalid_argument` in `Z.shift_left`):

```text
[kernel] Parsing bf0.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[kernel] Unexpected error (Invalid_argument("Z.shift_left: count argument must be positive")).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for bf0.c</summary>

```text
[kernel] Parsing bf0.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised by primitive operation at Z.shift_left in file "z.ml", line 180, characters 4-20
  Called from Frama_c_kernel_base__Int_val.create_all_values in file "src/kernel/services/abstract_interp/int_val.ml", line 581, characters 16-45
  Called from Frama_c_kernel_base__Int_val.cast_int_to_int in file "src/kernel/services/abstract_interp/int_val.ml", line 599, characters 10-57
  Called from Frama_c_kernel_base__Ival.cast_int_to_int in file "src/kernel/services/abstract_interp/ival.ml", line 511, characters 24-65
  Called from Frama_c_kernel_base__Cvalue.V.to_int in file "src/kernel/services/abstract_interp/cvalue.ml", line 421, characters 23-57
  Called from Eva__Evaluation.Make.cast_int_to_int in file "plugins/eva/src/engine/evaluation.ml", line 719, characters 18-58
  Called from Eva__Evaluation.Make.forward_cast in file "plugins/eva/src/engine/evaluation.ml", line 774, characters 10-73
  Called from Eva__Evaluation.Make.internal_forward_eval in file "plugins/eva/src/engine/evaluation.ml", line 964, characters 14-62
  Called from Eva__Eval.(>>=) in file "plugins/eva/src/eval.ml", line 37, characters 29-32
  Called from Eva__Evaluation.Make.coop_forward_eval in file "plugins/eva/src/engine/evaluation.ml", line 882, characters 33-64
  Called from Eva__Evaluation.Make.root_forward_eval in file "plugins/eva/src/engine/evaluation.ml", line 847, characters 27-54
  Called from Eva__Evaluation.Make.Forward_Evaluation.evaluate in file "plugins/eva/src/engine/evaluation.ml", line 1183, characters 22-49
  Called from Eva__Eval.(>>=) in file "plugins/eva/src/eval.ml", line 37, characters 29-32
  Called from Eva__Evaluation.Make.evaluate in file "plugins/eva/src/engine/evaluation.ml", line 1630, characters 23-77
  Called from Eva__Transfer_stmt.Make.evaluate_and_check in file "plugins/eva/src/engine/transfer_stmt.ml", line 138, characters 14-59
  Called from Eva__Transfer_stmt.Make.assign_by_eval in file "plugins/eva/src/engine/transfer_stmt.ml", line 158, characters 4-54
  Called from Eva__Transfer_stmt.Make.assign_lv_or_ret in file "plugins/eva/src/engine/transfer_stmt.ml", line 231, characters 10-55
  Called from Eva__Initialization.Make.apply_eva_single_initializer in file "plugins/eva/src/engine/initialization.ml", line 108, characters 10-58
  Called from Eva__Initialization.Make.initialize_local_variable in file "plugins/eva/src/engine/initialization.ml", line 368, characters 15-76
  Called from Eva__Iterator.Make_Dataflow.lift'.(fun) in file "plugins/eva/src/engine/iterator.ml", line 209, characters 33-36
  Called from Eva__Partition.MakeFlow.transfer.(fun) in file "plugins/eva/src/partitioning/partition.ml", line 795, characters 47-52
  Called from Stdlib__List.concat_map in file "list.ml", line 298, characters 32-37
  Called from Eva__Iterator.Make_Dataflow.process_edge in file "plugins/eva/src/engine/iterator.ml", line 369, characters 6-70
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Iterator.Make_Dataflow.process_vertex.process_source in file "plugins/eva/src/engine/iterator.ml", line 435, characters 18-35
  Called from Stdlib__List.map in file "list.ml", line 85, characters 15-19
  Called from Eva__Iterator.Make_Dataflow.process_vertex in file "plugins/eva/src/engine/iterator.ml", line 437, characters 18-60
  Called from Eva__Iterator.Make_Dataflow.iterate_element in file "plugins/eva/src/engine/iterator.ml", line 484, characters 13-31
  Called from Stdlib__List.iter in file "list.ml", line 114, characters 12-15
  Called from Eva__Iterator.Make_Dataflow.iterate_list in file "plugins/eva/src/engine/iterator.ml" (inlined), line 481, characters 4-31
  Called from Eva__Iterator.Make_Dataflow.compute in file "plugins/eva/src/engine/iterator.ml", line 538, characters 6-32
  Called from Eva__Iterator.Make.compute.compute in file "plugins/eva/src/engine/iterator.ml", line 633, characters 20-39
  Called from Eva__Signal.protect in file "plugins/eva/src/engine/signal.ml", line 66, characters 6-10
  Called from Eva__Compute_functions.Make.compute_using_spec_or_body in file "plugins/eva/src/engine/compute_functions.ml", line 119, characters 38-56
  Called from Eva__Compute_functions.Make.compute_and_cache_call in file "plugins/eva/src/engine/compute_functions.ml", line 49, characters 24-47
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Compute_functions.Make.compute_main_call.(fun) in file "plugins/eva/src/engine/compute_functions.ml", line 237, characters 25-58
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Analysis.compute_from.(fun) in file "plugins/eva/src/engine/analysis.ml", lines 263-264, characters 8-46
  Re-raised at Eva__Analysis.compute_from.(fun) in file "plugins/eva/src/engine/analysis.ml", line 273, characters 13-56
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1033, characters 9-13
  Re-raised at Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1041, characters 9-18
  Called from Stdlib__Queue.iter.iter in file "queue.ml", line 130, characters 6-15
  Called from Frama_c_kernel_base__Boot.play_analysis in file "src/kernel/internals/runtime/boot.ml", line 24, characters 4-17
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel_one_shot in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 946, characters 2-9
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 979, characters 18-64
  Called from Frama_c_kernel_base__Cmdline.catch_toplevel_run in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 189, characters 4-8
[kernel] Unexpected error (Invalid_argument("Z.shift_left: count argument must be positive")).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

</details>

4. `api.ml` (exit code 0; all five OCaml API checks fail):

```text
[kernel] Parsing api.c (with preprocessing)
const_fold_land: orig_typ=int folded_typ=int * fold_to_integer=42 (ok: false)
const_fold_int64_to_float: f32_bits=1518338048 expected=1518338049 (ok: false)
build_field_typedef: raised File "plugins/eva/src/ast/eva_ast_builder.ml", line 216, characters 4-10: Assertion failed (ok: false)
build_lval_qualifiers: equal_exp=true mk_typ=int build_typ=int const (ok: false)
compatible_functions_nonfun: raised File "plugins/eva/src/utils/eval_typ.ml", line 98, characters 9-15: Assertion failed (ok: false)
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for Build.field and compatible_functions</summary>

```text
Raised at Eva__Eva_ast_builder.Build.field in file "plugins/eva/src/ast/eva_ast_builder.ml", line 216, characters 4-48
Called from Api.run in file "api.ml", line 49, characters 13-35

Raised at Eva__Eval_typ.refine_fun_ptr in file "plugins/eva/src/utils/eval_typ.ml", line 98, characters 9-21
Called from Eva__Eval_typ.compatible_functions in file "plugins/eva/src/utils/eval_typ.ml", line 103, characters 20-51
Called from Api.run in file "api.ml", line 78, characters 13-69
```

</details>

### Contextual information

- Frama-C installation mode: from source (`master`) inside Docker image based on `framac/frama-c:dev`
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Eva
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** All five defects are in `plugins/eva/src/ast/` and `plugins/eva/src/utils/` on `438c6df4c2`:

1. **Floating-point condition inversion (`plugins/eva/src/ast/eva_ast_builder.ml`, lines 117 to 124 and 250 to 256):** `normalize_condition` rewrites negated comparisons with `invert_relation` regardless of operand type. For floating-point order operators (`Lt`, `Le`, `Gt`, `Ge`), negation is not equivalent to the inverted order operator when an operand can be NaN. When `Evaluation.internal_backward` (`plugins/eva/src/engine/evaluation.ml`, lines 1375 to 1379) reduces `(!(x < 1.0)) == 1`, it rewrites `!(x < 1.0)` to `x >= 1.0`, which reduces `x IN {0; NaN}` to bottom.
2. **Elided pointer casts in `need_cast` (`plugins/eva/src/utils/eval_typ.ml`, lines 180 to 188):** `need_cast` matches `(TSInt ir1 | TSPtr ir1), (TSInt ir2 | TSPtr ir2) -> ir1 <> ir2`. It ignores both pointed-type alignment (treating `char *` and `int *` as identical) and the integer-vs-pointer distinction (treating `unsigned long` and `int *` as identical on LP64). When `-eva-warn-copy-indeterminate=-main` enables copy mode, `Transfer_stmt.find_lval` (`plugins/eva/src/engine/transfer_stmt.ml`, lines 181 to 185 and 223 to 242) strips `CastE` and copies the source lvalue directly, bypassing `Evaluation`'s `assume_pointer` and `assume_aligned` checks.
3. **Zero-width bitfield attribute (`plugins/eva/src/utils/eval_typ.ml`, lines 132 to 153):** `ik_attrs_range` converts `FRAMA_C_BITFIELD_SIZE` via `Z.to_int` without checking `size >= 1`. A zero bit-width propagates into `Int_val.create_all_values` (and `range_lower_bound`/`range_upper_bound`), which computes `Z.shift_left ... (size - 1)` with a negative shift count.
4. **Constant folding `LAnd`/`LOr` and `int64 -> float` (`plugins/eva/src/ast/eva_ast_utils.ml`, lines 287 and 343 to 346):** `const_fold_binop` simplifies `LAnd when is_non_zero i1 -> e2` (and symmetrically for `i2` and `LOr`) without normalizing `e2` to a C99 boolean (`e2 != 0`) of type `int`, changing both value and `.typ`. In `const_fold_cast`, `Build.float ~fkind (Z.to_float i)` rounds `i` first to binary64 and then to binary32, producing double rounding on 64-bit integers.
5. **AST builder and function-pointer refinement (`plugins/eva/src/ast/eva_ast_builder.ml`, lines 210 to 217 and 229 to 230; `plugins/eva/src/utils/eval_typ.ml`, lines 92 to 113):** `Build.field` inspects `typ.tnode` without calling `Ast_types.C.unroll`; `Build.lval` copies `lv.typ` without calling `Ast_types.C.remove_qualifiers` (unlike `Eva_ast_typing.type_of_exp_node`); and `compatible_functions` calls `refine_fun_ptr` without checking that `typ_pointer` is a function type, hitting `assert false` at line 98.

**Fix.**

1. In `normalize_condition`, refuse to invert `Lt | Le | Gt | Ge` when `e1.typ` is a floating-point type (keeping the comparison against zero `BinOp (Eq, zero_typed intType, exp, intType)` when `positive` is false, or handling `UnOp (LNot, ...)` directly in `Evaluation.internal_backward` via `Value.backward_unop`).
2. In `Eval_typ.need_cast`, return true when casting between `TSInt` and `TSPtr` (at least whenever `-warn-invalid-pointer` or `-warn-unaligned-pointer` is active, or unconditionally), and when casting between two pointers whose target alignment increases (or in `Transfer_stmt.find_lval`, refuse to strip casts that may emit pointer validity/alignment alarms).
3. In `ik_attrs_range` (and `bitfield_size_attributes`), validate that `size > 0` (falling back to the base integer width or emitting a user error on non-positive bitfield sizes) and guard `range_lower_bound`/`range_upper_bound`.
4. In `const_fold_binop`, normalize non-boolean `LAnd`/`LOr` operands to `BinOp (Ne, zero, e, intType)` (or fold only when both sides are constants); in `const_fold_cast`, round integers directly to binary32 without intermediate binary64 rounding (for instance via `Floating_point` / `Float_sig` or `Fval`).
5. Unroll `typ` in `Build.field`, apply `Ast_types.C.remove_qualifiers` in `Build.lval`, and guard `Ast_types.C.is_fun typ_pointer` in `compatible_functions` before calling `refine_fun_ptr`.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
