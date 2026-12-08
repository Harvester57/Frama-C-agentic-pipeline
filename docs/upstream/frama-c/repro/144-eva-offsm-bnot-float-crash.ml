let top_context () =
  match Eva__Offsm_value.Offsm.context with
  | Eva__Abstract_context.Leaf (module C) -> C.top
  | Eva__Abstract_context.Node _ -> assert false

let check label o expected_sub =
  let ctx = Eva__Abstract_value.{ from_domains = top_context () } in
  let res =
    try
      let v =
        Eva__Offsm_value.Offsm.forward_unop
          ctx Cil_const.uintType Eva__Eva_ast.BNot (O o)
      in
      Format.asprintf "%a"
        (Lattice_bounds.Bottom.pretty Eva__Offsm_value.Offsm.pretty) v
    with e -> "exception " ^ Printexc.to_string e
  in
  let ok =
    let len_e = String.length expected_sub in
    let len_r = String.length res in
    let rec has i =
      if i + len_e > len_r then false
      else if String.sub res i len_e = expected_sub then true
      else has (i + 1)
    in
    has 0
  in
  let one_line = String.map (function '\n' -> ' ' | c -> c) res in
  Format.printf "%s: %s (ok: %b)@." label one_line ok

let run () =
  ignore (Ast.get ());
  let mk_float f =
    Cvalue.V_Or_Uninitialized.initialized (Cvalue.V.inject_float f)
  in
  let f15 = Fval.inject_singleton (Fval.F.of_float 1.5) in
  let o_f32 =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (mk_float f15)
  in
  let o_f64 =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 64) ~size_v:(Z.of_int 64)
      (mk_float f15)
  in
  let o_f16 =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 16) ~size_v:(Z.of_int 16)
      (mk_float f15)
  in
  let v_int5 =
    Cvalue.V_Or_Uninitialized.initialized (Cvalue.V.inject_int (Z.of_int 5))
  in
  let o_int =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32) v_int5
  in
  check "float32_1_5" o_f32 "{-1069547521}";
  check "float64_1_5" o_f64 "{-4609434218613702657}";
  check "float16_non_ieee" o_f16 "[--..--]";
  check "int32_5" o_int "{-6}"

let () = Boot.Main.extend run
