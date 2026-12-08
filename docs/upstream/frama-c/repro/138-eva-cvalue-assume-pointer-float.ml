module CFwd = Eva__Cvalue_forward

let () =
  let loc = Current_loc.get () in
  let x_vi = Cil.makeGlobalVar "x" Cil_const.intType in
  let x_base = Base.of_varinfo x_vi in
  let v_x = Cvalue.V.inject x_base Ival.zero in

  let f_one =
    Cvalue.V.inject_float (Fval.inject_singleton (Fval.F.of_float 1.0))
  in
  let f_mzero =
    Cvalue.V.inject_float (Fval.inject_singleton (Fval.F.of_float (-0.0)))
  in
  let f_zeros = Cvalue.V.inject_float Fval.zeros in
  let f_pzero =
    Cvalue.V.inject_float (Fval.inject_singleton Fval.F.plus_zero)
  in
  let f_one_or_x = Cvalue.V.join f_one v_x in

  let pp_truth fmt = function
    | `True -> Format.fprintf fmt "True"
    | `False -> Format.fprintf fmt "False"
    | `Unknown v -> Format.fprintf fmt "Unknown(%a)" Cvalue.V.pretty v
  in
  let check name input ok_fn =
    let res = CFwd.assume_pointer input in
    let ok = ok_fn res in
    Format.printf "%s: %a (ok: %b)@." name pp_truth res ok
  in
  let _ = loc in
  check "1.0" f_one (function `False -> true | _ -> false);
  check "-0.0" f_mzero (function `False -> true | _ -> false);
  check "[-0.0..+0.0]" f_zeros (function
    | `Unknown v -> Cvalue.V.equal v Cvalue.V.singleton_zero
    | _ -> false);
  check "+0.0" f_pzero (function `True -> true | _ -> false);
  check "{1.0; &x}" f_one_or_x (function
    | `Unknown v -> Cvalue.V.equal v v_x
    | _ -> false)
