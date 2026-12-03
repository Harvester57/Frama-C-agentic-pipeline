let pp_res fmt = function
  | `Bottom -> Format.pp_print_string fmt "Bottom"
  | `Value (l, r) -> Format.fprintf fmt "(%a, %a)" Fval.pretty l Fval.pretty r

let run_case label f check =
  try
    let res = f () in
    let ok = check res in
    Format.printf "%s: %a (ok: %b)@." label pp_res res ok
  with Log.AbortFatal _ ->
    Format.printf "%s: CRASH (AbortFatal)@." label

let is_bottom = function `Bottom -> true | `Value _ -> false

let () =
  let f = Fval.F.of_float in
  let neg_inf = Fval.inject_singleton (f neg_infinity) in
  let pos_inf = Fval.inject_singleton (f infinity) in
  let neg_inf_nan = Fval.join neg_inf Fval.nan in
  let pos_inf_nan = Fval.join pos_inf Fval.nan in
  let neg_dbl_max = Fval.inject_singleton (f (-. max_float)) in
  let neg_flt_max = Fval.inject_singleton (f (Int32.float_of_bits 0xff7fffffl)) in
  let neg_dbl_max_nan = Fval.join neg_dbl_max Fval.nan in
  let all_reals = Fval.inject Double ~nan:false (f neg_infinity) (f infinity) in
  let top = Fval.top in

  run_case "add_double_neg_inf"
    (fun () -> Fval.backward_add Double ~left:top ~right:neg_inf ~result:neg_dbl_max)
    is_bottom;
  run_case "add_double_neg_inf_nan"
    (fun () -> Fval.backward_add Double ~left:top ~right:neg_inf_nan ~result:neg_dbl_max)
    is_bottom;
  run_case "add_single_neg_inf"
    (fun () -> Fval.backward_add Single ~left:top ~right:neg_inf ~result:neg_flt_max)
    is_bottom;
  run_case "add_single_neg_inf_nan"
    (fun () -> Fval.backward_add Single ~left:top ~right:neg_inf_nan ~result:neg_flt_max)
    is_bottom;
  run_case "sub_double_pos_inf"
    (fun () -> Fval.backward_sub Double ~left:top ~right:pos_inf ~result:neg_dbl_max)
    is_bottom;
  run_case "sub_double_pos_inf_nan"
    (fun () -> Fval.backward_sub Double ~left:top ~right:pos_inf_nan ~result:neg_dbl_max)
    is_bottom;
  run_case "sub_single_pos_inf"
    (fun () -> Fval.backward_sub Single ~left:top ~right:pos_inf ~result:neg_flt_max)
    is_bottom;
  run_case "sub_single_pos_inf_nan"
    (fun () -> Fval.backward_sub Single ~left:top ~right:pos_inf_nan ~result:neg_flt_max)
    is_bottom;
  run_case "sub_double_left_neg_inf"
    (fun () -> Fval.backward_sub Double ~left:neg_inf ~right:top ~result:neg_dbl_max)
    is_bottom;
  run_case "add_double_neg_inf_res_nan"
    (fun () ->
       Fval.backward_add Double ~left:all_reals ~right:neg_inf ~result:neg_dbl_max_nan)
    (function
      | `Value (l, _r) ->
        Fval.is_included pos_inf l && Fval.is_included Fval.nan l
      | `Bottom -> false)
