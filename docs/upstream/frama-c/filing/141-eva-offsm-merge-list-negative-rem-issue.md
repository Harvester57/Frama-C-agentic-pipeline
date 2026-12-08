# [Eva] Offsm_value.merge_list computes negative Rel remainders violating Offsetmap invariant

<!-- Everything below this line is the issue description. -->

### Summary

When splitting an offsetmap slice in `Offsm_value.merge_list`, the shifted remainder is computed as `Rel.add d r2` (or `Rel.add d r1`) where `d = Rel.sub_abs e1 (Z.succ b1)` is negative, without reducing modulo the slice period. This stores negative remainders in `V_Offsetmap.t` nodes (violating `Rel.check ~rem ~modu`), breaks `V_Offsetmap.equal` and `Offsm.equal` lattice antisymmetry against canonical offsetmaps, and breaks `Rel.is_zero` checks when `-s mod s = 0`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
open Eva__Offsm_value
open Cvalue
open Abstract_interp

let rec top_ctx : type c. c Eva__Abstract_context.dependencies -> c = function
  | Leaf (module Ctx) -> Ctx.top
  | Node (l, r) -> (top_ctx l, top_ctx r)

let all_rel_ok o =
  V_Offsetmap.fold (fun _ (_v, modu, rem) acc -> acc && Rel.check ~rem ~modu) o true

let check label o1 o2 canon =
  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  match Offsm.forward_binop ctx Cil_const.uintType Eva__Eva_ast.BOr (O o1) (O o2) with
  | `Value (O res) ->
    let rel_ok = all_rel_ok res in
    let eq = V_Offsetmap.equal res canon in
    let offsm_eq = Offsm.equal (O res) (O canon) in
    let equiv = V_Offsetmap.is_included res canon && V_Offsetmap.is_included canon res in
    let ok = rel_ok && eq && offsm_eq && equiv in
    Format.printf "%s: rel_ok=%b equal=%b offsm_eq=%b equiv=%b (ok: %b)@."
      label rel_ok eq offsm_eq equiv ok
  | _ -> Format.printf "%s: unexpected result (ok: false)@." label

let run () =
  Ast.compute ();
  let validity = Base.Known (Z.zero, Z.of_int 31) in
  let offsets = Ival.inject_singleton Z.zero in

  let o_ff = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFF))) in
  let o_range32 = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized
         (V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_string "0xFFFFFFFE"))))) in
  let canon32 =
    let v = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFF)) in
    match V_Offsetmap.update ~validity ~exact:true ~offsets ~size:(Z.of_int 8) v o_range32 with
    | `Value m -> m
    | `Bottom -> assert false
  in
  check "bor_ff_range32" o_ff o_range32 canon32;
  check "bor_range32_ff" o_range32 o_ff canon32;

  let o_ffff = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 32)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFFFF))) in
  let o_rep16 = V_Offsetmap.create ~size:(Z.of_int 32) ~size_v:(Z.of_int 16)
      (V_Or_Uninitialized.initialized
         (V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_int 0xFFFE))))) in
  let canon16 =
    let v = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 0xFFFF)) in
    match V_Offsetmap.update ~validity ~exact:true ~offsets ~size:(Z.of_int 16) v o_rep16 with
    | `Value m -> m
    | `Bottom -> assert false
  in
  check "bor_ffff_rep16" o_ffff o_rep16 canon16;
  check "bor_rep16_ffff" o_rep16 o_ffff canon16;

  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  let check_rel label op =
    match Offsm.forward_binop ctx Cil_const.uintType op (O o_ff) (O o_range32) with
    | `Value (O res) ->
      let ok = all_rel_ok res in
      Format.printf "%s: rel_ok=%b (ok: %b)@." label ok ok
    | _ -> Format.printf "%s: unexpected result (ok: false)@." label
  in
  check_rel "band_ff_range32" Eva__Eva_ast.BAnd;
  check_rel "bxor_ff_range32" Eva__Eva_ast.BXor

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Every resulting slice should have a canonical non-negative remainder satisfying `Rel.check ~rem ~modu`, and the bitwise result should equal the canonical updated offsetmap:

```text
bor_ff_range32: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
bor_range32_ff: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
bor_ffff_rep16: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
bor_rep16_ffff: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
band_ff_range32: rel_ok=true (ok: true)
bxor_ff_range32: rel_ok=true (ok: true)
```

### Actual behaviour

Five of the six checks fail because the split tail slices retain negative remainders (-8 for 32-bit slices and -16 for 16-bit periodic slices), violating `Rel.check` and breaking `V_Offsetmap.equal` and `Offsm.equal` even though mutual inclusion holds:

```text
bor_ff_range32: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
bor_range32_ff: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
bor_ffff_rep16: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
bor_rep16_ffff: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
band_ff_range32: rel_ok=true (ok: true)
bxor_ff_range32: rel_ok=false (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`Offsm_value.merge_list`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `plugins/eva/src/values/offsm_value.ml` (lines 170 to 177 on `438c6df4`), both splitting branches in `merge_list` compute `Rel.add d r2` (or `Rel.add d r1`) with a negative shift `d`, without reducing modulo the slice period `s2` (or `s1`). By contrast, `Offsetmap.realign` in `src/kernel/services/abstract_interp/offsetmap.ml` (lines 76 to 77) uses `Rel.erem (Rel.add (Rel.sub_abs offset new_offset) rem) modu`.

**Fix.** Reduce both shifted remainders modulo the slice period using `Rel.erem`. A merge request follows.

**Reach.** C bitwise operations under `-eva-domains bitwise` (for example `0xFFu | b` when `b <= 0xFFFFFFFEu`) execute this path in `Offsm_domain` and produce negative-remainder nodes inside `V_Offsetmap.t`. Because `Offsetmap.is_included` realigns remainders via `Rel.erem` during comparison, standard C assertions do not fail directly; the defect is directly observable through `Rel.check`, `V_Offsetmap.equal`, and `Offsm.equal` on the `Offsm_value` API.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
