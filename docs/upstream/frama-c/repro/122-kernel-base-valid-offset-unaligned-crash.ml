let z = Z.of_int

let memory_var name validity =
  let vi = Cil.makeGlobalVar ~source:false name Cil_const.charType in
  Base.register_memory_var vi validity

let check label compute expected =
  let res =
    try Format.asprintf "%a" Ival.pretty (compute ())
    with e -> "exception " ^ Printexc.to_string e
  in
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let interval min max () =
  Ival.inject_interval
    ~min:(Some (z min)) ~max:(Some (z max)) ~rem:Z.zero ~modu:(z 8)

let valid_offset base () =
  Base.valid_offset ~bitfield:false (Base.Read Z.one) base

let run () =
  let bottom = Format.asprintf "%a" Ival.pretty Ival.bottom in
  (* No multiple of 8 between the bounds: the set of integers is empty. *)
  check "inject_interval_1_6_mod_8" (interval 1 6) bottom;
  check "inject_interval_9_14_mod_8" (interval 9 14) bottom;
  (* Same computation through the validity of a base: no byte-aligned
     offset is valid. *)
  let known_1_6 = memory_var "valid_offset_k_1_6" (Base.Known (Z.one, z 6)) in
  let known_9_14 = memory_var "valid_offset_k_9_14" (Base.Known (z 9, z 14)) in
  check "valid_offset_known_1_6" (valid_offset known_1_6) bottom;
  check "valid_offset_known_9_14" (valid_offset known_9_14) bottom;
  let loc =
    Locations.make
      (Addresses.Bits.inject known_1_6
         (Ival.inject_range (Some Z.zero) (Some (z 8))))
      (`Value Z.one)
  in
  let res =
    try
      let valid = Locations.valid_part Locations.Read ~bitfield:false loc in
      if Locations.is_bottom valid then "bottom" else "not bottom"
    with e -> "exception " ^ Printexc.to_string e
  in
  Format.printf "valid_part_known_1_6: %s expected=bottom (ok: %b)@."
    res (res = "bottom");
  (* Unchanged cases. *)
  check "inject_interval_6_1_mod_8" (interval 6 1) bottom;
  check "inject_interval_1_22_mod_8" (interval 1 22) "{8; 16}";
  check "inject_interval_8_8_mod_8" (interval 8 8) "{8}";
  let known_1_22 = memory_var "valid_offset_k_1_22" (Base.Known (Z.one, z 22)) in
  check "valid_offset_known_1_22" (valid_offset known_1_22) "{8; 16}";
  let known_0_31 = memory_var "valid_offset_k_0_31" (Base.Known (Z.zero, z 31)) in
  check "valid_offset_known_0_31" (valid_offset known_0_31) "{0; 8; 16; 24}"

let () = Boot.Main.extend run
