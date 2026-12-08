let empty_valuation :
  (Eva__Offsm_value.offsm_or_top, Precise_locs.precise_location, _)
    Eva__Abstract_domain.valuation =
  {
    find = (fun _ -> `Top);
    fold = (fun _ acc -> acc);
    find_loc = (fun _ -> `Top);
    find_loc_def = (fun _ -> assert false);
    is_volatile = (fun _ -> false);
  }

let run () =
  let vi = Cil.makeGlobalVar ~source:false "x" Cil_const.uintType in
  let base = Base.register_memory_var vi (Base.Known (Z.zero, Z.of_int 31)) in
  let pbits =
    Precise_locs.combine_base_precise_offset base Precise_locs.offset_zero
  in
  let ploc_exact =
    Precise_locs.make_precise_loc pbits ~size:(`Value (Z.of_int 32))
  in
  let ploc_top = Precise_locs.make_precise_loc pbits ~size:`Top in
  let lv = Eva__Eva_ast.Build.var vi in
  let lval_exact = Eva__Eval.{ lval = lv; lloc = ploc_exact } in
  let lval_top = Eva__Eval.{ lval = lv; lloc = ploc_top } in
  let lval_ploc_top =
    Eva__Eval.{ lval = lv; lloc = Eva__Main_locations.PLoc.top }
  in
  let exp = Eva__Eva_ast.Build.zero in
  let v0 = Cvalue.V_Or_Uninitialized.initialized Cvalue.V.singleton_zero in
  let v1 = Cvalue.V_Or_Uninitialized.initialized Cvalue.V.singleton_one in
  let o_nonsingle =
    Cvalue.V_Offsetmap.create_isotropic ~size:(Z.of_int 32) v0
    |> Cvalue.V_Offsetmap.add ~exact:true (Z.zero, Z.of_int 7)
      (v1, Z.of_int 8, Abstract_interp.Rel.zero)
  in
  let pos = Eva__Position.global_init vi in
  let eval_ctx =
    Eva__Abstract_domain.{ root = true; subdivision = 0; subdivided = false }
  in
  let oracle _ = `Value Eva__Offsm_value.Offsm.top, Eva__Alarmset.all in
  let extract st =
    let res, _ =
      Eva__Offsm_domain.D.extract_lval ~oracle eval_ctx st lv ploc_exact
    in
    match res with
    | `Bottom -> "Bottom"
    | `Value (v, _) -> Format.asprintf "%a" Eva__Offsm_value.Offsm.pretty v
  in
  let check label lval v st expected =
    let res =
      try
        match Eva__Offsm_domain.D.assign ~pos lval exp
                (Eva__Eval.Assign v) empty_valuation st with
        | `Bottom -> "Bottom"
        | `Value s -> extract s
      with e -> "exception " ^ Printexc.to_string e
    in
    let one_line = String.map (function '\n' -> ' ' | c -> c) res in
    let ok = String.starts_with ~prefix:expected one_line in
    Format.printf "%s: %s (ok: %b)@." label one_line ok
  in
  let st0 = Eva__Offsm_domain.D.empty () in
  let st1 =
    match Eva__Offsm_domain.D.assign ~pos lval_exact exp
            (Eva__Eval.Assign (O o_nonsingle)) empty_valuation st0 with
    | `Bottom -> assert false
    | `Value s -> s
  in
  check "exact_assign" lval_exact (O o_nonsingle) st0 "O r[0..7] -> (0, 8, {1});";
  check "top_size_assign" lval_top (O o_nonsingle) st1 "TopO";
  check "ploc_top_assign" lval_ploc_top (O o_nonsingle) st1 "TopO";
  check "assign_top_value" lval_top Eva__Offsm_value.Top st1 "TopO"

let () = Boot.Main.extend run
