# [Kernel] Lmap_bitwise find, add_binding and add_binding_loc on the bottom map answer top for a top zone

<!-- Everything below this line is the issue description. -->

### Summary

For a map built with `Lmap_bitwise.Make_bitwise`, the bottom map stands for no state at all: reading it gives bottom and writing to it gives bottom. This is what `find`, `add_binding` and `add_binding_loc` answer for any zone except the top zone, for which `find bottom top` is `` `Value V.top `` and `add_binding bottom top v` is the top map.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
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
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

The three calls on the bottom map answer bottom for the top zone, as they do for the zone of a variable.

```text
find_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_bottom_top_zone: bottom expected=bottom (ok: true)
add_binding_loc_bottom_top_loc: bottom expected=bottom (ok: true)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

### Actual behaviour

`find` answers the top value, `add_binding` and `add_binding_loc` answer the top map.

```text
find_bottom_top_zone: true expected=bottom (ok: false)
add_binding_bottom_top_zone: top expected=bottom (ok: false)
add_binding_loc_bottom_top_loc: top expected=bottom (ok: false)
find_bottom_zone: bottom expected=bottom (ok: true)
add_binding_bottom_zone: bottom expected=bottom (ok: true)
find_empty_top_zone: true expected=true (ok: true)
add_binding_empty_top_zone: top expected=top (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap_bitwise.Make_bitwise`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In the three functions (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 261 to 300 on `438c6df4`) the pattern for a top zone, `Memory_zone.Top _, _ | _, Top`, comes before the pattern `_, Bottom`.

**Fix.** Match the bottom map first in the three functions. A merge request follows.

**Reach.** The answer is an over-approximation, so no analysis becomes unsound. I found no C program on which an analysis of the tree shows a difference; the whole test suite has no oracle change with the fix.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
