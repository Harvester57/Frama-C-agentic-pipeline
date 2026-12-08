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
