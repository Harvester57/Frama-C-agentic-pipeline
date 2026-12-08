let check label a b =
  let n = Ival.narrow a b in
  let incl_a = Ival.is_included n a in
  let incl_b = Ival.is_included n b in
  let ok = incl_a && incl_b in
  Format.printf "%s: narrow=%a incl_a=%b incl_b=%b (ok: %b)@."
    label Ival.pretty n incl_a incl_b ok

let () =
  let neg_zero = Ival.inject_float Fval.minus_zero in
  let neg_to_neg_zero =
    Ival.inject_float
      (Fval.inject_singleton (Fval.F.of_float (-1.0))
       |> Fval.join Fval.minus_zero)
  in
  let zeros = Ival.inject_float Fval.zeros in
  check "zero_vs_neg_zero" Ival.zero neg_zero;
  check "neg_zero_vs_zero" neg_zero Ival.zero;
  check "zero_vs_neg_range_with_neg_zero" Ival.zero neg_to_neg_zero;
  check "zero_vs_both_zeros" Ival.zero zeros
