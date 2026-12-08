# [Kernel] Lmap.paste_offsetmap to an entirely invalid destination returns the state unchanged instead of bottom

<!-- Everything below this line is the issue description. -->

### Summary

`Cvalue.Model.paste_offsetmap` with a destination that is entirely invalid (8 bits at bit 800 of a 32-bit variable) returns the state unchanged and reachable. No execution can perform that write, and `Cvalue.Model.add_binding` on the same location returns the bottom state. The function has a flag for exactly this ("at least one destination could be written"), but the flag is set too early.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
module Bits = Addresses.Bits
module Model = Cvalue.Model
module V = Cvalue.V

let z = Z.of_int

let a = Base.of_varinfo (Cil.makeGlobalVar "paste_invalid_a" Cil_const.intType)

let state =
  let zero = Cvalue.V_Or_Uninitialized.initialized V.singleton_zero in
  let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
  Model.add_base a offsetmap Model.empty_map

let five = V.inject_int (z 5)

let from =
  Cvalue.V_Offsetmap.create ~size:(z 8) ~size_v:(z 8)
    (Cvalue.V_Or_Uninitialized.initialized five)

let check label m expected =
  let res = if Model.is_reachable m then "reachable" else "bottom" in
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let run () =
  let paste offset =
    Model.paste_offsetmap ~from
      ~dst_addr:(Bits.inject a (Ival.inject_singleton (z offset)))
      ~size:(z 8) ~exact:true state
  in
  let write offset =
    let loc =
      Locations.make
        (Bits.inject a (Ival.inject_singleton (z offset))) (`Value (z 8))
    in
    Model.add_binding ~exact:true state loc five
  in
  (* Bit 800 is outside the 32 bits of the variable: nothing can be
     written, as add_binding answers for the same location. *)
  check "paste_invalid_offset" (paste 800) "bottom";
  check "add_binding_invalid_offset" (write 800) "bottom";
  (* Unchanged cases. *)
  check "paste_valid_offset" (paste 8) "reachable";
  let both =
    Bits.inject a
      (Ival.join (Ival.inject_singleton (z 8)) (Ival.inject_singleton (z 800)))
  in
  check "paste_valid_or_invalid_offset"
    (Model.paste_offsetmap ~from ~dst_addr:both ~size:(z 8) ~exact:true state)
    "reachable"

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

The copy to the invalid offset gives the bottom state, as `add_binding` does for the same location.

```text
paste_invalid_offset: bottom expected=bottom (ok: true)
add_binding_invalid_offset: bottom expected=bottom (ok: true)
paste_valid_offset: reachable expected=reachable (ok: true)
paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
```

### Actual behaviour

The state is returned unchanged and reachable. A copy to a destination that is partly valid (offset 8 or offset 800) keeps the state reachable, as expected.

```text
paste_invalid_offset: reachable expected=bottom (ok: false)
add_binding_invalid_offset: bottom expected=bottom (ok: true)
paste_valid_offset: reachable expected=reachable (ok: true)
paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap.paste_offsetmap`, here through `Cvalue.Model`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `treat_dst` (`src/kernel/services/abstract_interp/lmap.ml`, lines 474 to 490 on `438c6df4`), `had_non_bottom := true` is executed right after the call to `Offsetmap.paste_slice` and before its result is examined. When `paste_slice` returns `` `Bottom `` (no valid destination in this base) the flag is already set, so the wrapper (lines 733 to 741) does not return bottom. `add_binding` (lines 131 to 166) sets its flag only in the `` `Value `` branch.

**Fix.** Set the flag only when `paste_slice` returns an offsetmap. A merge request follows.

**Reach.** The result is an over-approximation, so no analysis becomes unsound. I found no C program on which an analysis of the tree shows a difference; the whole test suite has no oracle change with the fix.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
