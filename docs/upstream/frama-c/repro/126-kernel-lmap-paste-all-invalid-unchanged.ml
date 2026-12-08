module Bits = Addresses.Bits
module Model = Cvalue.Model
module V = Cvalue.V

let z = Z.of_int

let a = Base.of_varinfo (Cil.makeGlobalVar "paste_invalid_a" Cil_const.intType)

let state =
  let zero = Cvalue.V_Or_Uninitialized.initialized V.singleton_zero in
  let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
  Model.add_base a offsetmap Model.empty_map

let five = V.inject_int (z 5)

let from =
  Cvalue.V_Offsetmap.create ~size:(z 8) ~size_v:(z 8)
    (Cvalue.V_Or_Uninitialized.initialized five)

let check label m expected =
  let res = if Model.is_reachable m then "reachable" else "bottom" in
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let run () =
  let paste offset =
    Model.paste_offsetmap ~from
      ~dst_addr:(Bits.inject a (Ival.inject_singleton (z offset)))
      ~size:(z 8) ~exact:true state
  in
  let write offset =
    let loc =
      Locations.make
        (Bits.inject a (Ival.inject_singleton (z offset))) (`Value (z 8))
    in
    Model.add_binding ~exact:true state loc five
  in
  (* Bit 800 is outside the 32 bits of the variable: nothing can be
     written, as add_binding answers for the same location. *)
  check "paste_invalid_offset" (paste 800) "bottom";
  check "add_binding_invalid_offset" (write 800) "bottom";
  (* Unchanged cases. *)
  check "paste_valid_offset" (paste 8) "reachable";
  let both =
    Bits.inject a
      (Ival.join (Ival.inject_singleton (z 8)) (Ival.inject_singleton (z 800)))
  in
  check "paste_valid_or_invalid_offset"
    (Model.paste_offsetmap ~from ~dst_addr:both ~size:(z 8) ~exact:true state)
    "reachable"

let () = Boot.Main.extend run
