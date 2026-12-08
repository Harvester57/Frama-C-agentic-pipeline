# [Kernel] Lmap.add_binding ~exact:true performs a strong update on a location that is not a single location

<!-- Everything below this line is the issue description. -->

### Summary

`Cvalue.Model.add_binding ~exact:true state loc v` overwrites every candidate destination when `loc` is not a single location (two bases, or two offsets in one base). Only one of the destinations is written by the concrete execution, so the others must keep their previous value: the result must be a weak update, and reading any destination afterwards must give the join of the old and the new value. `paste_offsetmap`, in the same module, already downgrades `exact` in this case.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
module Bits = Addresses.Bits
module Model = Cvalue.Model
module V = Cvalue.V
module V_Or_Uninitialized = Cvalue.V_Or_Uninitialized

let z = Z.of_int

let a = Base.of_varinfo (Cil.makeGlobalVar "add_binding_a" Cil_const.intType)
let b = Base.of_varinfo (Cil.makeGlobalVar "add_binding_b" Cil_const.intType)

let byte base o =
  Locations.make
    (Bits.inject base (Ival.inject_singleton (z (8 * o)))) (`Value (z 8))

(* Both variables hold the bytes 1, 0, 0, 0. *)
let initial =
  let zero = V_Or_Uninitialized.initialized V.singleton_zero in
  let add_var state base =
    let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
    let state = Model.add_base base offsetmap state in
    Model.add_binding ~exact:true state (byte base 0) (V.inject_int Z.one)
  in
  List.fold_left add_var Model.empty_map [ a; b ]

let read state loc =
  V_Or_Uninitialized.get_v
    (Model.find_indeterminate ~conflate_bottom:true state loc)

(* [kept] is a value that a concrete execution of the write can leave at
   [loc]: it must still be in the abstract value read there. *)
let check label state loc kept =
  let v = read state loc in
  let ok = V.is_included (V.inject_int (z kept)) v in
  Format.printf "%s: read %a, must contain %d (ok: %b)@."
    label V.pretty v kept ok

let run () =
  let five = V.inject_int (z 5) in
  (* One byte written either in a or in b. *)
  let two_bases =
    Locations.make
      (Bits.join (Bits.inject a Ival.zero) (Bits.inject b Ival.zero))
      (`Value (z 8))
  in
  Format.printf "two_bases: cardinal_zero_or_one = %b@."
    (Locations.cardinal_zero_or_one two_bases);
  let state = Model.add_binding ~exact:true initial two_bases five in
  check "two_bases_a0" state (byte a 0) 1;
  check "two_bases_b0" state (byte b 0) 1;
  (* One byte written either at a[0] or at a[1]. *)
  let two_offsets =
    let offsets =
      Ival.inject_interval
        ~min:(Some Z.zero) ~max:(Some (z 8)) ~rem:Z.zero ~modu:(z 8)
    in
    Locations.make (Bits.inject a offsets) (`Value (z 8))
  in
  let state = Model.add_binding ~exact:true initial two_offsets five in
  check "two_offsets_a0" state (byte a 0) 1;
  check "two_offsets_a1" state (byte a 1) 0;
  (* A precise location is still updated strongly. *)
  let state = Model.add_binding ~exact:true initial (byte a 0) five in
  let v = read state (byte a 0) in
  Format.printf "precise_a0: read %a, must be {5} (ok: %b)@."
    V.pretty v (V.equal v five)

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

After writing 5 to "`a` or `b`" in a state where `a` is 1 and `b` is 1, reading `a` or `b` gives `{1; 5}`. After writing 5 to "byte 0 or byte 1 of `a`", byte 0 reads `{1; 5}` and byte 1 reads `{0; 5}`.

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {1; 5}, must contain 1 (ok: true)
two_bases_b0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a0: read {1; 5}, must contain 1 (ok: true)
two_offsets_a1: read {0; 5}, must contain 0 (ok: true)
precise_a0: read {5}, must be {5} (ok: true)
```

### Actual behaviour

Each destination reads `{5}`: the previous values are lost. `Locations.cardinal_zero_or_one` is `false` for these locations (first line of the output).

```text
two_bases: cardinal_zero_or_one = false
two_bases_a0: read {5}, must contain 1 (ok: false)
two_bases_b0: read {5}, must contain 1 (ok: false)
two_offsets_a0: read {5}, must contain 1 (ok: false)
two_offsets_a1: read {5}, must contain 0 (ok: false)
precise_a0: read {5}, must be {5} (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap.add_binding`, here through `Cvalue.Model`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `Lmap.add_binding` (`src/kernel/services/abstract_interp/lmap.ml`, lines 131 to 166 on `438c6df4`) passes `~exact` unchanged to `Offsetmap.update` for each base of the location. `Offsetmap.update` cannot know that other bases are also candidates, and for several offsets in one base it follows the flag it is given. `paste_offsetmap` (lines 468 to 506) starts with `let exact = exact && Locations.cardinal_zero_or_one loc_dst`; `add_binding` has no such guard.

**Fix.** Start `add_binding` with the same guard: a strong update only when `Locations.cardinal_zero_or_one loc` holds. A merge request follows.

**Reach.** Every caller I checked in Eva and From computes `exact` from the cardinality of the location before calling `add_binding`, so I found no C program on which an analysis of the tree gives a wrong result. The defect is on the kernel API: a plug-in that passes `~exact:true` with a location it has not checked gets an unsound state without any warning.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
