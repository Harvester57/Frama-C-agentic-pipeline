# [Kernel] Lmap_bitwise.add_binding_loc ~exact:true performs a strong update on a location that is not a single location

<!-- Everything below this line is the issue description. -->

### Summary

For a map built with `Lmap_bitwise.Make_bitwise`, `add_binding_loc ~exact:true m loc v` overwrites every candidate destination when `loc` is not a single location (a range of offsets, two offsets, or two bases). Only one destination is written by the concrete execution, so the others must keep their previous value. This is the same defect as the one of `Lmap.add_binding`, in the bitwise maps.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
(* Booleans ordered by implication, default value [false] (bottom). The map
   records which bits may still hold their initial value [true]. *)
module Bool_default_bottom = struct
  include Datatype.Bool
  let name = "add_binding_loc_exact_bool"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = false
  let default_is_bottom = true
end

module M = Lmap_bitwise.Make_bitwise (Bool_default_bottom)
module Bits = Addresses.Bits

let z = Z.of_int

let g32 =
  Base.of_varinfo (Cil.makeGlobalVar "add_binding_loc_g32" Cil_const.intType)
let g64 =
  Base.of_varinfo
    (Cil.makeGlobalVar "add_binding_loc_g64" Cil_const.longLongType)

let bits b lo hi =
  Memory_zone.inject b (Int_Intervals.inject_bounds (z lo) (z hi))

(* Every bit of both variables is bound to [true]. *)
let initial =
  let m = M.add_binding ~exact:true M.empty (bits g64 0 63) true in
  M.add_binding ~exact:true m (bits g32 0 31) true

let bit m b i =
  match M.find m (bits b i i) with
  | `Bottom -> false
  | `Value v -> v

let check label ok = Format.printf "%s (ok: %b)@." label ok

let run () =
  (* Writing [false] through a location that denotes several possible
     memory zones: each bit listed below is left untouched by at least one
     of the possible writes, so it must still read [true]. *)
  let range =
    Locations.make
      (Bits.inject g64 (Ival.inject_range (Some Z.zero) (Some (z 32))))
      (`Value (z 32))
  in
  let m = M.add_binding_loc ~exact:true initial range false in
  check "range_g64_bit0" (bit m g64 0);
  let two_bases =
    Locations.make
      (Bits.join (Bits.inject g32 Ival.zero) (Bits.inject g64 Ival.zero))
      (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial two_bases false in
  check "two_bases_g32_bit0" (bit m g32 0);
  check "two_bases_g64_bit0" (bit m g64 0);
  let two_offsets =
    let offsets =
      Ival.inject_interval
        ~min:(Some Z.zero) ~max:(Some (z 32)) ~rem:Z.zero ~modu:(z 32)
    in
    Locations.make (Bits.inject g64 offsets) (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial two_offsets false in
  check "two_offsets_g64_bit0" (bit m g64 0);
  check "two_offsets_g64_bit32" (bit m g64 32);
  (* A precise location is still updated strongly. *)
  let precise =
    Locations.make (Bits.inject g64 Ival.zero) (`Value (z 8))
  in
  let m = M.add_binding_loc ~exact:true initial precise false in
  check "precise_g64_bit0_cleared" (not (bit m g64 0));
  check "precise_g64_bit8_kept" (bit m g64 8)

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

With a boolean map where every bit holds `true`, writing `false` with `~exact:true` to an imprecise location leaves `true` readable at every candidate destination (the value read is the join of `true` and `false`).

```text
range_g64_bit0 (ok: true)
two_bases_g32_bit0 (ok: true)
two_bases_g64_bit0 (ok: true)
two_offsets_g64_bit0 (ok: true)
two_offsets_g64_bit32 (ok: true)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

### Actual behaviour

The five imprecise cases read `false` only: the previous value is lost. The two `precise` cases, where the location is a single one, are strong updates as expected.

```text
range_g64_bit0 (ok: false)
two_bases_g32_bit0 (ok: false)
two_bases_g64_bit0 (ok: false)
two_offsets_g64_bit0 (ok: false)
two_offsets_g64_bit32 (ok: false)
precise_g64_bit0_cleared (ok: true)
precise_g64_bit8_kept (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap_bitwise.Make_bitwise`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `add_binding_loc` (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 269 to 277 on `438c6df4`) passes `~exact` unchanged to `LOffset.add_binding_ival` for each base of the location, without checking that the location is a single one.

**Fix.** A strong update only when `Locations.cardinal_zero_or_one loc` holds. A merge request follows.

**Reach.** Every caller I checked in the tree computes `exact` from the cardinality of the location, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API, as seen by an external plug-in.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
