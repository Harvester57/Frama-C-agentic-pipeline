module Model = Cvalue.Model
module V = Cvalue.V

let z = Z.of_int

let g = Base.of_varinfo (Cil.makeGlobalVar "merge_g" Cil_const.intType)

let state =
  let zero = Cvalue.V_Or_Uninitialized.initialized V.singleton_zero in
  let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
  Model.add_base g offsetmap Model.empty_map

let describe m =
  if Model.is_top m then "top"
  else if not (Model.is_reachable m) then "bottom"
  else if Model.is_empty_map m then "empty map"
  else "map"

let check label m expected =
  let res = describe m in
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let run () =
  (* Top stands for every memory state: adding bindings to it cannot give a
     state that says more than top. *)
  check "empty_into_top" (Model.merge ~into:Model.top Model.empty_map) "top";
  check "map_into_top" (Model.merge ~into:Model.top state) "top";
  (* Unchanged cases. *)
  check "top_into_map" (Model.merge ~into:state Model.top) "top";
  check "bottom_into_map" (Model.merge ~into:state Model.bottom) "bottom";
  check "bottom_into_top" (Model.merge ~into:Model.top Model.bottom) "bottom";
  check "map_into_map" (Model.merge ~into:state state) "map"

let () = Boot.Main.extend run
