(* Booleans ordered by implication, default value [false] (bottom). The map
   records which bits may still hold their initial value [true]. *)
module Bool_default_bottom = struct
  include Datatype.Bool
  let name = "add_binding_loc_exact_bool"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = false
  let default_is_bottom = true
end

module M = Lmap_bitwise.Make_bitwise (Bool_default_bottom)
module Bits = Addresses.Bits

let z = Z.of_int

let g32 =
  Base.of_varinfo (Cil.makeGlobalVar "add_binding_loc_g32" Cil_const.intType)
let g64 =
  Base.of_varinfo
    (Cil.makeGlobalVar "add_binding_loc_g64" Cil_const.longLongType)

let bits b lo hi =
  Memory_zone.inject b (Int_Intervals.inject_bounds (z lo) (z hi))

(* Every bit of both variables is bound to [true]. *)
let initial =
  let m = M.add_binding ~exact:true M.empty (bits g64 0 63) true in
  M.add_binding ~exact:true m (bits g32 0 31) true

let bit m b i =
  match M.find m (bits b i i) with
  | `Bottom -> false
  | `Value v -> v

let check label ok = Format.printf "%s (ok: %b)@." label ok

let run () =
  (* Writing [false] through a location that denotes several possible
     memory zones: each bit listed below is left untouched by at least one
     of the possible writes, so it must still read [true]. *)
  let range =
    Locations.make
      (Bits.inject g64 (Ival.inject_range (Some Z.zero) (Some (z 32))))
      (`Value (z 32))
  in
  let m = M.add_binding_loc ~exact:true initial range false in
  check "range_g64_bit0" (bit m g64 0);
  let two_bases =
    Locations.make
      (Bits.join (Bits.inject g32 Ival.zero) (Bits.inject g64 Ival.zero))
      (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial two_bases false in
  check "two_bases_g32_bit0" (bit m g32 0);
  check "two_bases_g64_bit0" (bit m g64 0);
  let two_offsets =
    let offsets =
      Ival.inject_interval
        ~min:(Some Z.zero) ~max:(Some (z 32)) ~rem:Z.zero ~modu:(z 32)
    in
    Locations.make (Bits.inject g64 offsets) (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial two_offsets false in
  check "two_offsets_g64_bit0" (bit m g64 0);
  check "two_offsets_g64_bit32" (bit m g64 32);
  (* A precise location is still updated strongly. *)
  let precise =
    Locations.make (Bits.inject g64 Ival.zero) (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial precise false in
  check "precise_g64_bit0_cleared" (not (bit m g64 0));
  check "precise_g64_bit8_kept" (bit m g64 8)

let () = Boot.Main.extend run
