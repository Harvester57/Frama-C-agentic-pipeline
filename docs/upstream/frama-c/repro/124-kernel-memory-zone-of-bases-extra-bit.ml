let g32 = Base.of_varinfo (Cil.makeGlobalVar "of_bases_g32" Cil_const.intType)
let g8 = Base.of_varinfo (Cil.makeGlobalVar "of_bases_g8" Cil_const.charType)

let pretty fmt zone =
  let pp_base base intervals () =
    Format.fprintf fmt " %a%a" Base.pretty base Int_Intervals.pretty intervals
  in
  Memory_zone.fold_i pp_base zone ()

let check label bases =
  let zone = Memory_zone.of_bases bases in
  (* The bits of the whole variables. *)
  let expected =
    Base.Hptset.fold
      (fun b acc ->
         Memory_zone.join acc (Locations.enumerate_bits (Locations.of_base b)))
      bases Memory_zone.bottom
  in
  let ok = Memory_zone.equal zone expected in
  Format.printf "%s: of_bases =%s@." label (Format.asprintf "%a" pretty zone);
  Format.printf "%s: expected =%s (ok: %b)@."
    label (Format.asprintf "%a" pretty expected) ok

let run () =
  check "int" (Base.Hptset.singleton g32);
  check "char" (Base.Hptset.singleton g8);
  check "both" (Base.Hptset.add g8 (Base.Hptset.singleton g32))

let () = Boot.Main.extend run
