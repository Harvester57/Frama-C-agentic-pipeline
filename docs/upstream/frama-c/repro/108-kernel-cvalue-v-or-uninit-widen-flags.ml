(* Reproducer for package 108:
   Cvalue.V_Or_Uninitialized.widen copies flags from t2 alone and drops
   uninitialized/escaping flags from t1, even when V.is_included (get_v t1)
   (get_v t2) holds. *)

open Cvalue

let iv_01 = V.inject_ival (Ival.inject_range (Some Z.zero) (Some Z.one))
let iv_02 = V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_int 2)))

let check label t1 t2 =
  let j = V_Or_Uninitialized.join t1 t2 in
  let w = V_Or_Uninitialized.widen t1 t2 in
  let ok = V_Or_Uninitialized.is_included j w in
  Format.printf "%s: widen=%a join_incl_widen=%b (ok: %b)@."
    label V_Or_Uninitialized.pretty w ok ok

let () =
  check "uninit_to_init"
    (V_Or_Uninitialized.make ~initialized:false ~escaping:false iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "esc_to_noesc"
    (V_Or_Uninitialized.make ~initialized:true ~escaping:true iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "uninit_esc_to_init_noesc"
    (V_Or_Uninitialized.make ~initialized:false ~escaping:true iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "uninit_bot_to_init"
    V_Or_Uninitialized.uninitialized
    (V_Or_Uninitialized.initialized (V.inject_int Z.one))
