let uint8 = Ival.inject_range (Some Z.zero) (Some (Z.of_int 255))

let range lo hi =
  Ival.inject_range (Option.map Z.of_int lo) (Option.map Z.of_int hi)

let check label v =
  match Ival.complement_int_under ~size:8 ~signed:false v with
  | `Bottom ->
    Format.printf "%s: Bottom@." label
  | `Value c ->
    let ok = Ival.is_included c uint8 && not (Ival.intersects c v) in
    Format.printf "%s: %a (in [0..255]: %b)@." label Ival.pretty c ok

let () =
  check "set_below" (Ival.inject_singleton (Z.of_int (-2)));
  check "set_above" (Ival.inject_singleton (Z.of_int 257));
  check "set_gap_below"
    (Ival.join
       (Ival.inject_singleton (Z.of_int (-2000)))
       (Ival.inject_singleton (Z.of_int (-500))));
  check "itv_below" (range (Some (-20)) (Some (-2)));
  check "itv_above" (range (Some 257) (Some 280));
  check "itv_half_below" (range None (Some (-2)));
  check "itv_half_above" (range (Some 257) None)
