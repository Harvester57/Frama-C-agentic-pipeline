let z = Z.of_int

let g32 = Base.of_varinfo (Cil.makeGlobalVar "overlaps_g32" Cil_const.intType)

let loc o n =
  Locations.make
    (Addresses.Bits.inject g32 (Ival.inject_singleton (z o))) (`Value (z n))

let check label ~partial (o1, s1) (o2, s2) expected =
  let res = Locations.overlaps ~partial (loc o1 s1) (loc o2 s2) in
  Format.printf
    "%s: overlaps ~partial:%b (bits %d, size %d) (bits %d, size %d) = %b \
     expected=%b (ok: %b)@."
    label partial o1 s1 o2 s2 res expected (res = expected)

let run () =
  (* Same start, different sizes: the locations overlap and cannot be equal. *)
  check "prefix" ~partial:true (0, 8) (0, 16) true;
  check "prefix_sym" ~partial:true (0, 16) (0, 8) true;
  check "prefix_wide" ~partial:true (8, 8) (8, 24) true;
  (* Unchanged cases. *)
  check "prefix_not_partial" ~partial:false (0, 8) (0, 16) true;
  check "equal" ~partial:true (0, 8) (0, 8) false;
  check "equal_not_partial" ~partial:false (0, 8) (0, 8) true;
  check "inner" ~partial:true (0, 16) (8, 8) true;
  check "disjoint" ~partial:true (0, 8) (8, 8) false;
  check "zero_size" ~partial:true (0, 0) (0, 8) false

let () = Boot.Main.extend run
