open Eva__Offsm_value
open Cvalue

let rec top_ctx : type c. c Eva__Abstract_context.dependencies -> c = function
  | Leaf (module Ctx) -> Ctx.top
  | Node (l, r) -> (top_ctx l, top_ctx r)

let read_bits ~start ~size o =
  let validity = Base.Known (Z.zero, Z.pred (Z.add start size)) in
  let offsets = Ival.inject_singleton start in
  match V_Offsetmap.find ~validity ~offsets ~size o with
  | `Bottom -> assert false
  | `Value v -> v

let check_bor label o1 o2 ~exp_init ~exp_noesc ~exp_bot =
  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  match Offsm.forward_binop ctx Cil_const.ucharType Eva__Eva_ast.BOr (O o1) (O o2) with
  | `Value (O res) ->
    let v = read_bits ~start:Z.zero ~size:(Z.of_int 8) res in
    let init = V_Or_Uninitialized.is_initialized v in
    let noesc = V_Or_Uninitialized.is_noesc v in
    let bot = V_Or_Uninitialized.is_bottom v in
    let ok = init = exp_init && noesc = exp_noesc && bot = exp_bot in
    Format.printf "%s: init=%b noesc=%b bot=%b v=%a (ok: %b)@."
      label init noesc bot V_Or_Uninitialized.pretty v ok
  | _ -> Format.printf "%s: unexpected result (ok: false)@." label

let check_cast label o ~exp_init ~exp_noesc ~exp_bot =
  let res = cast ~old_size:(Z.of_int 8) ~new_size:(Z.of_int 16) ~signed:true o in
  let hi = read_bits ~start:(Z.of_int 8) ~size:(Z.of_int 8) res in
  let init = V_Or_Uninitialized.is_initialized hi in
  let noesc = V_Or_Uninitialized.is_noesc hi in
  let bot = V_Or_Uninitialized.is_bottom hi in
  let ok = init = exp_init && noesc = exp_noesc && bot = exp_bot in
  Format.printf "%s: hi_init=%b hi_noesc=%b hi_bot=%b hi=%a (ok: %b)@."
    label init noesc bot V_Or_Uninitialized.pretty hi ok

let run () =
  Ast.compute ();
  let o_uninit =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8) V_Or_Uninitialized.uninitialized
  in
  let o_esc =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.make ~initialized:true ~escaping:true V.bottom)
  in
  let o_uninit_zero =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.make ~initialized:false ~escaping:false V.singleton_zero)
  in
  let o_bot =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8) V_Or_Uninitialized.bottom
  in
  let o_zero =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.initialized V.singleton_zero)
  in
  let o_neg1 =
    V_Offsetmap.create ~size:(Z.of_int 8) ~size_v:(Z.of_int 8)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int (-1))))
  in

  check_bor "bor_uninit_zero" o_uninit o_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_bor "bor_esc_zero" o_esc o_zero ~exp_init:true ~exp_noesc:false ~exp_bot:false;
  check_bor "bor_uninit0_zero" o_uninit_zero o_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_bor "bor_bot_zero" o_bot o_zero ~exp_init:true ~exp_noesc:true ~exp_bot:true;

  check_cast "cast_uninit" o_uninit ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_cast "cast_esc" o_esc ~exp_init:true ~exp_noesc:false ~exp_bot:false;
  check_cast "cast_uninit0" o_uninit_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_cast "cast_neg1" o_neg1 ~exp_init:true ~exp_noesc:true ~exp_bot:false;

  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  let src_type = Eva__Eval_typ.(TSInt { i_bits = 8; i_signed = true }) in
  let dst_type = Eva__Eval_typ.(TSInt { i_bits = 16; i_signed = true }) in
  match Offsm.forward_cast ctx ~src_type ~dst_type (O o_uninit) with
  | `Value (O res) ->
    let hi = read_bits ~start:(Z.of_int 8) ~size:(Z.of_int 8) res in
    let init = V_Or_Uninitialized.is_initialized hi in
    let noesc = V_Or_Uninitialized.is_noesc hi in
    let bot = V_Or_Uninitialized.is_bottom hi in
    let ok = (not init) && noesc && (not bot) in
    Format.printf "forward_cast_uninit: hi_init=%b hi_noesc=%b hi_bot=%b hi=%a (ok: %b)@."
      init noesc bot V_Or_Uninitialized.pretty hi ok
  | _ -> Format.printf "forward_cast_uninit: unexpected result (ok: false)@."

let () = Boot.Main.extend run
