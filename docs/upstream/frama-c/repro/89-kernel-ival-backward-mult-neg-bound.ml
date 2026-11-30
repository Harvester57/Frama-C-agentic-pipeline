let range lo hi =
  Ival.inject_range (Some (Z.of_int lo)) (Some (Z.of_int hi))

let check label right result witness_x witness_r =
  match Ival.backward_mult_int_left ~right ~result with
  | `Bottom ->
    Format.printf "%s: Bottom (dropped %d; %d * %d = %d)@."
      label witness_x witness_x witness_r (witness_x * witness_r)
  | `Value None ->
    Format.printf "%s: None (ok)@." label
  | `Value (Some v) ->
    let ok = Ival.is_included (Ival.inject_singleton (Z.of_int witness_x)) v in
    Format.printf "%s: %a (contains %d: %b)@." label Ival.pretty v witness_x ok

let () =
  check "pos_result" (range (-10) 10) (range 1 10) (-5) (-2);
  check "neg_result" (range (-10) 10) (range (-10) (-1)) 5 (-2)
