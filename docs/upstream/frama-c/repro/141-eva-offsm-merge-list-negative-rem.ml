open Eva__Offsm_value
open Cvalue
open Abstract_interp

let rec top_ctx : type c. c Eva__Abstract_context.dependencies -> c = function
  | Leaf (module Ctx) -> Ctx.top
  | Node (l, r) -> (top_ctx l, top_ctx r)

let all_rel_ok o =
  V_Offsetmap.fold (fun _ (_v, modu, rem) acc -> acc && Rel.check ~rem ~modu) o true

let check label o1 o2 canon =
  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  match Offsm.forward_binop ctx Cil_const.uintType Eva__Eva_ast.BOr (O o1) (O o2) with
  | `Value (O res) ->
    let rel_ok = all_rel_ok res in
    let eq = V_Offsetmap.equal res canon in
    let offsm_eq = Offsm.equal (O res) (O canon) in
    let equiv = V_Offsetmap.is_included res canon && V_Offsetmap.is_included canon res in
    let ok = rel_ok && eq && offsm_eq && equiv in
    Format.printf "%s: rel_ok=%b equal=%b offsm_eq=%b equiv=%b (ok: %b)@."
      label rel_ok eq offsm_eq equiv ok
  | _ -> Format.printf "%s: unexpected result (ok: false)@." label

let run () =
  Ast.compute ();
  let validity = Base.Known (Z.zero, Z.of_int 31) in
  let offsets = Ival.inject_singleton Z.zero in

  let o_ff = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFF))) in
  let o_range32 = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized
         (V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_string "0xFFFFFFFE"))))) in
  let canon32 =
    let v = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFF)) in
    match V_Offsetmap.update ~validity ~exact:true ~offsets ~size:(Z.of_int 8) v o_range32 with
    | `Value m -> m
    | `Bottom -> assert false
  in
  check "bor_ff_range32" o_ff o_range32 canon32;
  check "bor_range32_ff" o_range32 o_ff canon32;

  let o_ffff = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFFFF))) in
  let o_rep16 = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 16)
      (V_Or_Uninitialized.initialized
         (V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_int 0xFFFE))))) in
  let canon16 =
    let v = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFFFF)) in
    match V_Offsetmap.update ~validity ~exact:true ~offsets ~size:(Z.of_int 16) v o_rep16 with
    | `Value m -> m
    | `Bottom -> assert false
  in
  check "bor_ffff_rep16" o_ffff o_rep16 canon16;
  check "bor_rep16_ffff" o_rep16 o_ffff canon16;

  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  let check_rel label op =
    match Offsm.forward_binop ctx Cil_const.uintType op (O o_ff) (O o_range32) with
    | `Value (O res) ->
      let ok = all_rel_ok res in
      Format.printf "%s: rel_ok=%b (ok: %b)@." label ok ok
    | _ -> Format.printf "%s: unexpected result (ok: false)@." label
  in
  check_rel "band_ff_range32" Eva__Eva_ast.BAnd;
  check_rel "bxor_ff_range32" Eva__Eva_ast.BXor

let () = Boot.Main.extend run
