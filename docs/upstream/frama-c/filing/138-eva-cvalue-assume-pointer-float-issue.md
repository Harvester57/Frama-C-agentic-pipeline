# [Eva] Cvalue_forward.assume_pointer collapses non-zero floats to NULL

<!-- Everything below this line is the issue description. -->

### Summary

In `plugins/eva/src/values/cvalue_forward.ml`, `Cvalue_forward.assume_pointer` widens any floating-point `Ival.t` bound to `Base.null` to `Ival.top` via `Addresses.Bits.of_bytes` and `Ival.scale`. As a result, calling `assume_pointer` on a non-zero float such as 1.0 or -0.0 returns Unknown({0}) instead of False, spuriously collapsing non-zero floats to NULL (and spuriously injecting NULL into mixed values such as `{1.0; &x}`).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
module CFwd = Eva__Cvalue_forward

let () =
  let x_vi = Cil.makeGlobalVar "x" Cil_const.intType in
  let x_base = Base.of_varinfo x_vi in
  let v_x = Cvalue.V.inject x_base Ival.zero in
  let f_one =
    Cvalue.V.inject_float (Fval.inject_singleton (Fval.F.of_float 1.0))
  in
  let f_mzero =
    Cvalue.V.inject_float (Fval.inject_singleton (Fval.F.of_float (-0.0)))
  in
  let f_zeros = Cvalue.V.inject_float Fval.zeros in
  let f_pzero =
    Cvalue.V.inject_float (Fval.inject_singleton Fval.F.plus_zero)
  in
  let f_one_or_x = Cvalue.V.join f_one v_x in
  let pp_truth fmt = function
    | `True -> Format.fprintf fmt "True"
    | `False -> Format.fprintf fmt "False"
    | `Unknown v -> Format.fprintf fmt "Unknown(%a)" Cvalue.V.pretty v
  in
  let check name input ok_fn =
    let res = CFwd.assume_pointer input in
    Format.printf "%s: %a (ok: %b)@." name pp_truth res (ok_fn res)
  in
  check "1.0" f_one (function `False -> true | _ -> false);
  check "-0.0" f_mzero (function `False -> true | _ -> false);
  check "[-0.0..+0.0]" f_zeros (function
    | `Unknown v -> Cvalue.V.equal v Cvalue.V.singleton_zero
    | _ -> false);
  check "+0.0" f_pzero (function `True -> true | _ -> false);
  check "{1.0; &x}" f_one_or_x (function
    | `Unknown v -> Cvalue.V.equal v v_x
    | _ -> false)
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Neither 1.0 nor -0.0 has an all-zero bit pattern (only +0.0 normalizes to `Ival.zero`), so `assume_pointer` should return False on 1.0 and -0.0, and drop the float part on `{1.0; &x}`:

```text
1.0: False (ok: true)
-0.0: False (ok: true)
[-0.0..+0.0]: Unknown({0}) (ok: true)
+0.0: True (ok: true)
{1.0; &x}: Unknown({{ &x }}) (ok: true)
```

### Actual behaviour

`assume_pointer` returns `Unknown({0})` on 1.0 and -0.0, and keeps `NULL` in `{1.0; &x}`:

```text
1.0: Unknown({0}) (ok: false)
-0.0: Unknown({0}) (ok: false)
[-0.0..+0.0]: Unknown({0}) (ok: true)
+0.0: True (ok: true)
{1.0; &x}: Unknown({{ NULL ; &x }}) (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`Cvalue_forward.assume_pointer`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `plugins/eva/src/values/cvalue_forward.ml` (lines 258 to 274), `assume_pointer` converts its argument with `Addresses.Bits.of_bytes`. That function maps `Ival.scale` over all bases (`src/kernel/services/abstract_interp/addresses.ml`, line 435), and `Ival.scale` (`src/kernel/services/abstract_interp/ival.ml`, line 464) widens any `Float _` interval to `Ival.top`. When `reduce_to_nearly_valid_bit_offset` subsequently runs on `Base.null`, `Ival.top` is narrowed to `{0}` with `contains_zero` returning true, collapsing non-zero floats to `NULL`. During standard `-eva` C analysis, `Cvalue_queries` calls `Cvalue_forward.reinterpret` on pointer-typed lvalues before `assume_pointer`, so this issue currently surfaces via the OCaml API (`Cvalue_forward.assume_pointer` and `Main_values.CVal.assume_pointer`).

**Fix.** Before calling `Addresses.Bits.of_bytes`, inspect `Cvalue.V.find Base.null value`. When it is a float interval (`not (Ival.is_int null_ival)`), project it with `Ival.project_float` and replace the binding at `Base.null` with `Ival.zero` if `Fval.contains_plus_zero` holds or `Ival.bottom` otherwise, returning `Unknown` rather than `True` when non-bottom. A merge request follows.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
