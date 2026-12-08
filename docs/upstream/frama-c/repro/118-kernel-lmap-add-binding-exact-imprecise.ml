module Bits = Addresses.Bits
module Model = Cvalue.Model
module V = Cvalue.V
module V_Or_Uninitialized = Cvalue.V_Or_Uninitialized

let z = Z.of_int

let a = Base.of_varinfo (Cil.makeGlobalVar "add_binding_a" Cil_const.intType)
let b = Base.of_varinfo (Cil.makeGlobalVar "add_binding_b" Cil_const.intType)

let byte base o =
  Locations.make
    (Bits.inject base (Ival.inject_singleton (z (8 * o)))) (`Value (z 8))

(* Both variables hold the bytes 1, 0, 0, 0. *)
let initial =
  let zero = V_Or_Uninitialized.initialized V.singleton_zero in
  let add_var state base =
    let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
    let state = Model.add_base base offsetmap state in
    Model.add_binding ~exact:true state (byte base 0) (V.inject_int Z.one)
  in
  List.fold_left add_var Model.empty_map [ a; b ]

let read state loc =
  V_Or_Uninitialized.get_v
    (Model.find_indeterminate ~conflate_bottom:true state loc)

(* [kept] is a value that a concrete execution of the write can leave at
   [loc]: it must still be in the abstract value read there. *)
let check label state loc kept =
  let v = read state loc in
  let ok = V.is_included (V.inject_int (z kept)) v in
  Format.printf "%s: read %a, must contain %d (ok: %b)@."
    label V.pretty v kept ok

let run () =
  let five = V.inject_int (z 5) in
  (* One byte written either in a or in b. *)
  let two_bases =
    Locations.make
      (Bits.join (Bits.inject a Ival.zero) (Bits.inject b Ival.zero))
      (`Value (z 8))
  in
  Format.printf "two_bases: cardinal_zero_or_one = %b@."
    (Locations.cardinal_zero_or_one two_bases);
  let state = Model.add_binding ~exact:true initial two_bases five in
  check "two_bases_a0" state (byte a 0) 1;
  check "two_bases_b0" state (byte b 0) 1;
  (* One byte written either at a[0] or at a[1]. *)
  let two_offsets =
    let offsets =
      Ival.inject_interval
        ~min:(Some Z.zero) ~max:(Some (z 8)) ~rem:Z.zero ~modu:(z 8)
    in
    Locations.make (Bits.inject a offsets) (`Value (z 8))
  in
  let state = Model.add_binding ~exact:true initial two_offsets five in
  check "two_offsets_a0" state (byte a 0) 1;
  check "two_offsets_a1" state (byte a 1) 0;
  (* A precise location is still updated strongly. *)
  let state = Model.add_binding ~exact:true initial (byte a 0) five in
  let v = read state (byte a 0) in
  Format.printf "precise_a0: read %a, must be {5} (ok: %b)@."
    V.pretty v (V.equal v five)

let () = Boot.Main.extend run
