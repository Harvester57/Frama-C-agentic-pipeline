(* Reproducer for package 107:
   Offsetmap.update_aux_tr_offsets_approximates returns false on
   Tr_offset.Overlap, causing Offsetmap.update_under to call
   update_aux_tr_offsets -> V.topify_with_origin and overwrite dst with
   topified values instead of leaving dst unchanged. *)

open Cvalue

let check label ~validity ~exact ~offsets ~size ~v ~dst_size =
  let v0 = V_Or_Uninitialized.initialized V.singleton_zero in
  let dst = V_Offsetmap.create_isotropic ~size:(Z.of_int dst_size) v0 in
  match V_Offsetmap.update_under ~validity ~exact ~offsets ~size:(Z.of_int size) v dst with
  | `Bottom ->
    Format.printf "%s: Bottom (ok: false)@." label
  | `Value res ->
    let unchanged = V_Offsetmap.equal res dst in
    let read_back =
      match V_Offsetmap.find ~validity ~offsets:Ival.zero ~size:(Z.of_int size) res with
      | `Bottom -> "Bottom"
      | `Value rv -> Format.asprintf "%a" V_Or_Uninitialized.pretty rv
    in
    Format.printf "%s: read0=%s unchanged=%b (ok: %b)@." label read_back unchanged unchanged

let () =
  let v1 = V_Or_Uninitialized.initialized (V.inject_int Z.one) in
  let v42 = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 42)) in
  let offs_0_64_mod4 =
    Ival.scale (Z.of_int 4) (Ival.inject_range (Some Z.zero) (Some (Z.of_int 16)))
  in
  let offs_0_128_mod8 =
    Ival.scale (Z.of_int 8) (Ival.inject_range (Some Z.zero) (Some (Z.of_int 16)))
  in
  check "overlap_weak_8"
    ~validity:(Base.Known (Z.zero, Z.of_int 71))
    ~exact:false ~offsets:offs_0_64_mod4 ~size:8 ~v:v1 ~dst_size:72;
  check "overlap_exact_8"
    ~validity:(Base.Known (Z.zero, Z.of_int 71))
    ~exact:true ~offsets:offs_0_64_mod4 ~size:8 ~v:v1 ~dst_size:72;
  check "overlap_weak_32"
    ~validity:(Base.Known (Z.zero, Z.of_int 159))
    ~exact:false ~offsets:offs_0_128_mod8 ~size:32 ~v:v42 ~dst_size:160
