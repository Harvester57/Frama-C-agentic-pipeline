# [Kernel] Int_val.forward_eq_int checks intersects i2 i2 instead of intersects i1 i2

<!-- Everything below this line is the issue description. -->

### Summary

`Int_val.forward_eq_int` (and therefore `Ival.forward_comp_int` for equality and inequality) checks `intersects i2 i2` instead of `intersects i1 i2`. Because `Int_val.t` values are non-empty, `intersects i2 i2` always evaluates to true, making the `False` branch unreachable and causing equality/inequality comparisons on disjoint integer intervals or congruences to return `Unknown` instead of `False` / `True`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
let pp_truth fmt = function
  | Abstract_interp.True -> Format.pp_print_string fmt "True"
  | False -> Format.pp_print_string fmt "False"
  | Unknown -> Format.pp_print_string fmt "Unknown"

let check label op i1 i2 expected =
  let res = Ival.forward_comp_int op i1 i2 in
  let ok = res = expected in
  Format.printf "%s: got=%a expected=%a (ok: %b)@."
    label pp_truth res pp_truth expected ok

let () =
  let even_0_20 =
    Ival.inject_interval ~min:(Some Z.zero) ~max:(Some (Z.of_int 20))
      ~rem:Z.zero ~modu:(Z.of_int 2)
  in
  let odd_1_21 =
    Ival.inject_interval ~min:(Some Z.one) ~max:(Some (Z.of_int 21))
      ~rem:Z.one ~modu:(Z.of_int 2)
  in
  let r_0_5 = Ival.inject_range (Some Z.zero) (Some (Z.of_int 5)) in
  let r_10_15 = Ival.inject_range (Some (Z.of_int 10)) (Some (Z.of_int 15)) in
  check "disjoint_mod_eq" Cil_types.Req even_0_20 odd_1_21 Abstract_interp.False;
  check "disjoint_mod_ne" Cil_types.Rneq even_0_20 odd_1_21 Abstract_interp.True;
  check "disjoint_range_eq" Cil_types.Req r_0_5 r_10_15 Abstract_interp.False;
  check "disjoint_range_ne" Cil_types.Rneq r_0_5 r_10_15 Abstract_interp.True
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Equality on disjoint integer sets/congruences should return `False`, and inequality should return `True`:

```text
disjoint_mod_eq: got=False expected=False (ok: true)
disjoint_mod_ne: got=True expected=True (ok: true)
disjoint_range_eq: got=False expected=False (ok: true)
disjoint_range_ne: got=True expected=True (ok: true)
```

### Actual behaviour

All four comparisons return `Unknown`:

```text
disjoint_mod_eq: got=Unknown expected=False (ok: false)
disjoint_mod_ne: got=Unknown expected=True (ok: false)
disjoint_range_eq: got=Unknown expected=False (ok: false)
disjoint_range_ne: got=Unknown expected=True (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Int_val.forward_eq_int` / `Ival.forward_comp_int`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/int_val.ml` (lines 547-550 on `438c6df4`):

```ocaml
let forward_eq_int i1 i2 =
  if cardinal_zero_or_one i1 && equal i1 i2 then True
  else if intersects i2 i2 then Unknown
  else False
```

Line 549 tests `intersects i2 i2` instead of `intersects i1 i2`.

**Fix.** Replace `intersects i2 i2` with `intersects i1 i2` on line 549 of `src/kernel/services/abstract_interp/int_val.ml`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
