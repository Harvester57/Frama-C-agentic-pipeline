(* Booleans ordered by implication. The default value is [true], the top of
   the lattice: an unbound base means "every bit is true". *)
module Bool_default_top = struct
  include Datatype.Bool
  let name = "is_included_fast_path_bool"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = true
  let default_is_bottom = false
end

module M = Lmap_bitwise.Make_bitwise (Bool_default_top)

let z = Z.of_int

let g = Base.of_varinfo (Cil.makeGlobalVar "is_included_g" Cil_const.intType)
let l = Base.of_varinfo (Cil.makeGlobalVar "is_included_l" Cil_const.intType)

let whole b = Memory_zone.inject b (Int_Intervals.inject_bounds Z.zero (z 31))

let find m b =
  match M.find m (whole b) with
  | `Bottom -> "bottom"
  | `Value v -> string_of_bool v

let check label m1 m2 expected =
  let res = M.is_included m1 m2 in
  Format.printf "%s: is_included = %b expected=%b (ok: %b)@."
    label res expected (res = expected)

let run () =
  let g_false = M.add_binding ~exact:true M.empty (whole g) false in
  let l_true = M.add_binding ~exact:true M.empty (whole l) true in
  let g_true = M.add_binding ~exact:true M.empty (whole g) true in
  Format.printf "find empty g = %s; find g_false g = %s@."
    (find M.empty g) (find g_false g);
  (* g reads true in the left map and false in the right one. *)
  check "empty_in_g_false" M.empty g_false false;
  check "l_true_in_g_false" l_true g_false false;
  (* Unchanged cases. *)
  check "g_false_in_empty" g_false M.empty true;
  check "empty_in_g_true" M.empty g_true true;
  check "empty_in_empty" M.empty M.empty true;
  check "g_false_in_g_false" g_false g_false true

let () = Boot.Main.extend run
