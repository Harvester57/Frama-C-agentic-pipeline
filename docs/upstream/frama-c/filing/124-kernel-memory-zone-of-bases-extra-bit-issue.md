# [Kernel] Memory_zone.of_bases includes the bit past the end of each base

<!-- Everything below this line is the issue description. -->

### Summary

`Memory_zone.of_bases bases` is documented as the zone that covers the given bases. For a base of `size` bits it binds the interval `[0..size]`, one bit past the end of the base: `of_bases {int x}` is `x[0..32]`, while the bits of `x` are `x[0..31]` (what `Locations.enumerate_bits (Locations.of_base x)` returns).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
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
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

`of_bases` is equal to the join of the bits of each base: `[0..31]` for an `int`, `[0..7]` for a `char`.

```text
int: of_bases = of_bases_g32{[0..31]}
int: expected = of_bases_g32{[0..31]} (ok: true)
char: of_bases = of_bases_g8{[0..7]}
char: expected = of_bases_g8{[0..7]} (ok: true)
both: of_bases = of_bases_g32{[0..31]} of_bases_g8{[0..7]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: true)
```

### Actual behaviour

Each interval ends one bit later: `[0..32]` and `[0..8]`.

```text
int: of_bases = of_bases_g32{[0..32]}
int: expected = of_bases_g32{[0..31]} (ok: false)
char: of_bases = of_bases_g8{[0..8]}
char: expected = of_bases_g8{[0..7]} (ok: false)
both: of_bases = of_bases_g32{[0..32]} of_bases_g8{[0..8]}
both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Memory_zone.of_bases`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `of_bases` (`src/kernel/services/abstract_interp/memory_zone.ml`, lines 68 to 74 on `438c6df4`) uses `Int_Intervals.inject_bounds Z.zero size`. The bounds of `inject_bounds` are inclusive (`src/kernel/services/abstract_interp/offsetmap.ml`, line 2482), so the upper bound must be `size - 1`.

**Fix.** Use `Z.pred size` as upper bound. A base of size 0 then has an empty interval, which a zone must not bind, so the zone is built by joining the bases one by one instead of `M.from_shape`. A merge request follows.

**Reach.** `of_bases` has two callers in the tree, both in Eva: the `overwrite` functions of the equality domain (`plugins/eva/src/domains/equality/equality_domain.ml`, line 548) and of the experimental inout domain (`plugins/eva/src/domains/inout_domain.ml`, line 257). The zone is used there as an over-approximation of what is modified, so the extra bit can only cost precision. I did not look for a C program that shows a difference; the whole test suite has no oracle change with the fix.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
