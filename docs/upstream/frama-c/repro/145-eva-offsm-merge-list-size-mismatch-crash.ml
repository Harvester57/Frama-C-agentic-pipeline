let top_context () =
  match Eva__Offsm_value.Offsm.context with
  | Eva__Abstract_context.Leaf (module C) -> C.top
  | Eva__Abstract_context.Node _ -> assert false

let check label op o1 o2 expected =
  let ctx = Eva__Abstract_value.{ from_domains = top_context () } in
  let res =
    try
      let v =
        Eva__Offsm_value.Offsm.forward_binop
          ctx Cil_const.uintType op (O o1) (O o2)
      in
      Format.asprintf "%a"
        (Lattice_bounds.Bottom.pretty Eva__Offsm_value.Offsm.pretty) v
    with e -> "exception " ^ Printexc.to_string e
  in
  let one_line = String.map (function '\n' -> ' ' | c -> c) res in
  let ok = String.starts_with ~prefix:expected one_line in
  Format.printf "%s: %s (ok: %b)@." label one_line ok

let run () =
  ignore (Ast.get ());
  let init i =
    Cvalue.V_Or_Uninitialized.initialized (Cvalue.V.inject_int (Z.of_int i))
  in
  let o32 = Cvalue.V_Offsetmap.create_isotropic ~size:(Z.of_int 32) (init 0) in
  let o8 = Cvalue.V_Offsetmap.create_isotropic ~size:(Z.of_int 8) (init 0) in
  let o16 = Cvalue.V_Offsetmap.create_isotropic ~size:(Z.of_int 16) (init 0) in
  let o32_0f =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32) (init 0x0f)
  in
  let o32_f0 =
    Cvalue.V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32) (init 0xf0)
  in
  check "bor_32_8" Eva__Eva_ast.BOr o32 o8 "TopO";
  check "band_8_32" Eva__Eva_ast.BAnd o8 o32 "TopO";
  check "bxor_32_16" Eva__Eva_ast.BXor o32 o16 "TopO";
  check "bor_32_32" Eva__Eva_ast.BOr o32_0f o32_f0 "O r[0..7] -> (0, 4, {15});"

let () = Boot.Main.extend run
