(* Reproducer for package 106:
   V_Offsetmap.paste_slice crashes with unhandled Abstract_interp.Error_Bottom
   when offsets = Ival.bottom, and returns `Value dst instead of `Bottom on
   Base.Invalid with size = 0 (inconsistent with V_Offsetmap.update). *)

open Cvalue

let v0 = V_Or_Uninitialized.initialized V.singleton_zero
let dst32 = V_Offsetmap.create_isotropic ~size:(Z.of_int 32) v0
let src8_iso = V_Offsetmap.create_isotropic ~size:(Z.of_int 8) v0
let v1 = V_Or_Uninitialized.initialized (V.inject_int Z.one)
let src8_noniso = V_Offsetmap.create ~size:(Z.of_int 8) v1 ~size_v:(Z.of_int 8)
let known32 = Base.Known (Z.zero, Z.of_int 31)

let check label ~validity ~exact ~from ~size ~offsets =
  match
    V_Offsetmap.paste_slice ~validity ~exact ~from ~size ~offsets dst32
  with
  | `Bottom ->
    Format.printf "%s: Bottom (ok: true)@." label
  | `Value _ ->
    Format.printf "%s: Value (ok: false)@." label
  | exception Abstract_interp.Error_Bottom ->
    Format.printf "%s: CRASH (Abstract_interp.Error_Bottom)@." label

let () =
  check "bottom_offsets_iso"
    ~validity:known32 ~exact:true ~from:src8_iso ~size:(Z.of_int 8) ~offsets:Ival.bottom;
  check "bottom_offsets_noniso"
    ~validity:known32 ~exact:false ~from:src8_noniso ~size:(Z.of_int 8) ~offsets:Ival.bottom;
  check "invalid_validity_zero_size"
    ~validity:Base.Invalid ~exact:true ~from:V_Offsetmap.empty ~size:Z.zero ~offsets:Ival.zero;
  check "bottom_offsets_zero_size"
    ~validity:known32 ~exact:true ~from:V_Offsetmap.empty ~size:Z.zero ~offsets:Ival.bottom
