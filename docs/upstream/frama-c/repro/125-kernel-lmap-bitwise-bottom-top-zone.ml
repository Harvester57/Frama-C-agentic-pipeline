module Bool_default_bottom = struct
  include Datatype.Bool
  let name = "bottom_top_zone_bool"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = false
  let default_is_bottom = true
end

module M = Lmap_bitwise.Make_bitwise (Bool_default_bottom)

let g = Base.of_varinfo (Cil.makeGlobalVar "bottom_top_zone_g" Cil_const.intType)

let describe m =
  if M.is_bottom m then "bottom" else if M.equal m M.top then "top" else "map"

let check label res expected =
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let run () =
  let find m zone =
    match M.find m zone with
    | `Bottom -> "bottom"
    | `Value v -> string_of_bool v
  in
  let whole = Locations.enumerate_bits (Locations.of_base g) in
  let top_loc = Locations.make Addresses.Bits.top (`Value (Z.of_int 8)) in
  (* The bottom map stays bottom whatever the zone. *)
  check "find_bottom_top_zone" (find M.bottom Memory_zone.top) "bottom";
  check "add_binding_bottom_top_zone"
    (describe (M.add_binding ~exact:false M.bottom Memory_zone.top true))
    "bottom";
  check "add_binding_loc_bottom_top_loc"
    (describe (M.add_binding_loc ~exact:false M.bottom top_loc true))
    "bottom";
  (* Unchanged cases. *)
  check "find_bottom_zone" (find M.bottom whole) "bottom";
  check "add_binding_bottom_zone"
    (describe (M.add_binding ~exact:false M.bottom whole true)) "bottom";
  check "find_empty_top_zone" (find M.empty Memory_zone.top) "true";
  check "add_binding_empty_top_zone"
    (describe (M.add_binding ~exact:false M.empty Memory_zone.top true)) "top"

let () = Boot.Main.extend run
