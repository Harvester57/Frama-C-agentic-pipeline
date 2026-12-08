(* OCaml API reproducer for package 109:
   Offsetmap.update_itv_with_rem skips topification on weak updates of
   isotropic values when size > write_max - new_offset, losing mixed old/new
   bit values (240 = 0xF0 for an 8-bit slice at [4..11], 112 = 0x70 for a
   7-bit slice at [4..10]) and failing to topify pointers when period % size <> 0. *)

open Cvalue

let check_int label ~slice_lo ~slice_hi ~init_val ~expected_mixed =
  let size_v = Z.of_int (slice_hi - slice_lo + 1) in
  let total_bits = 4096 in
  let validity = Base.Known (Z.zero, Z.of_int (total_bits - 1)) in
  let v0 = V_Or_Uninitialized.initialized V.singleton_zero in
  let m0 = V_Offsetmap.create_isotropic ~size:(Z.of_int total_bits) v0 in
  let v_init = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int init_val)) in
  let m1 =
    V_Offsetmap.add ~exact:true
      (Z.of_int slice_lo, Z.of_int slice_hi)
      (v_init, size_v, Abstract_interp.Rel.zero) m0
  in
  (* 251 offsets (> default plevel 200) at 0, 16, 32, ..., 4000, size 8 *)
  let offsets =
    Ival.scale (Z.of_int 16) (Ival.inject_range (Some Z.zero) (Some (Z.of_int 250)))
  in
  let m2 =
    match
      V_Offsetmap.update ~validity ~exact:false ~offsets ~size:(Z.of_int 8) v0 m1
    with
    | `Bottom -> assert false
    | `Value m -> m
  in
  let read =
    match
      V_Offsetmap.find ~validity ~offsets:(Ival.inject_singleton (Z.of_int slice_lo))
        ~size:size_v m2
    with
    | `Bottom -> assert false
    | `Value v -> v
  in
  let mixed = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int expected_mixed)) in
  let ok = V_Or_Uninitialized.is_included mixed read in
  Format.printf "%s: read=%a contains_%d=%b (ok: %b)@."
    label V_Or_Uninitialized.pretty read expected_mixed ok ok

let () =
  check_int "slice_8bit_4_11" ~slice_lo:4 ~slice_hi:11 ~init_val:255 ~expected_mixed:240;
  check_int "slice_7bit_4_10" ~slice_lo:4 ~slice_hi:10 ~init_val:127 ~expected_mixed:112
