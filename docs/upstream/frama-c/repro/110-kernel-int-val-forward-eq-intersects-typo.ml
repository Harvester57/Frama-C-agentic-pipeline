let pp_truth fmt = function
  | Abstract_interp.True -> Format.pp_print_string fmt "True"
  | False -> Format.pp_print_string fmt "False"
  | Unknown -> Format.pp_print_string fmt "Unknown"

let check label op i1 i2 expected =
  let res = Ival.forward_comp_int op i1 i2 in
  let ok = res = expected in
  Format.printf "%s: got=%a expected=%a (ok: %b)@."
    label pp_truth res pp_truth expected ok

let () =
  let even_0_20 =
    Ival.inject_interval ~min:(Some Z.zero) ~max:(Some (Z.of_int 20))
      ~rem:Z.zero ~modu:(Z.of_int 2)
  in
  let odd_1_21 =
    Ival.inject_interval ~min:(Some Z.one) ~max:(Some (Z.of_int 21))
      ~rem:Z.one ~modu:(Z.of_int 2)
  in
  let r_0_5 = Ival.inject_range (Some Z.zero) (Some (Z.of_int 5)) in
  let r_10_15 = Ival.inject_range (Some (Z.of_int 10)) (Some (Z.of_int 15)) in
  check "disjoint_mod_eq" Cil_types.Req even_0_20 odd_1_21 Abstract_interp.False;
  check "disjoint_mod_ne" Cil_types.Rneq even_0_20 odd_1_21 Abstract_interp.True;
  check "disjoint_range_eq" Cil_types.Req r_0_5 r_10_15 Abstract_interp.False;
  check "disjoint_range_ne" Cil_types.Rneq r_0_5 r_10_15 Abstract_interp.True
