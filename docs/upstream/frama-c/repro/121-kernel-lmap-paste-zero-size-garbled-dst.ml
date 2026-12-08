module Bits = Addresses.Bits
module Model = Cvalue.Model
module V = Cvalue.V

let z = Z.of_int

let a = Base.of_varinfo (Cil.makeGlobalVar "paste_a" Cil_const.intType)
let b = Base.of_varinfo (Cil.makeGlobalVar "paste_b" Cil_const.longLongType)

let state =
  let zero = Cvalue.V_Or_Uninitialized.initialized V.singleton_zero in
  let add_var state (base, size) =
    let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z size) zero in
    Model.add_base base offsetmap state
  in
  List.fold_left add_var Model.empty_map [ (a, 32); (b, 64) ]

let check label m =
  let reachable = Model.is_reachable m in
  let unchanged = Model.equal m state in
  Format.printf "%s: reachable=%b unchanged=%b (ok: %b)@."
    label reachable unchanged (reachable && unchanged)

let run () =
  let paste dst_addr =
    Model.paste_offsetmap
      ~from:Cvalue.V_Offsetmap.empty ~dst_addr ~size:Z.zero ~exact:true state
  in
  (* Copying 0 bits writes nothing, whatever the destination. *)
  let garbled =
    Bits.inject_top_origin Origin.unknown
      (Base.Hptset.add a (Base.Hptset.singleton b))
  in
  check "zero_size_garbled_dst" (paste garbled);
  (* Unchanged cases. *)
  check "zero_size_precise_dst" (paste (Bits.inject a Ival.zero));
  check "zero_size_two_bases_dst"
    (paste (Bits.join (Bits.inject a Ival.zero) (Bits.inject b Ival.zero)))

let () = Boot.Main.extend run
