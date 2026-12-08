# [Kernel] Ival.narrow narrows zero against Fval.zeros instead of Fval.plus_zero, violating narrow a b <= a

<!-- Everything below this line is the issue description. -->

### Summary

`Ival.narrow` handles the mixed zero/float case by narrowing the float operand against `Fval.zeros` (which contains both -0.0 and +0.0) instead of `Fval.plus_zero`. Everywhere else in `ival.ml`, integer zero represents strictly +0.0 (`Ival.is_included {-0.} {0}` is false), so `Ival.narrow Ival.zero (Ival.inject_float Fval.minus_zero)` returns `{-0.}` even though the result is not included in `Ival.zero`, violating the lattice law `is_included (narrow a b) a`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
let check label a b =
  let n = Ival.narrow a b in
  let incl_a = Ival.is_included n a in
  let incl_b = Ival.is_included n b in
  let ok = incl_a && incl_b in
  Format.printf "%s: narrow=%a incl_a=%b incl_b=%b (ok: %b)@."
    label Ival.pretty n incl_a incl_b ok

let () =
  let neg_zero = Ival.inject_float Fval.minus_zero in
  let neg_to_neg_zero =
    Ival.inject_float
      (Fval.inject_singleton (Fval.F.of_float (-1.0))
       |> Fval.join Fval.minus_zero)
  in
  let zeros = Ival.inject_float Fval.zeros in
  check "zero_vs_neg_zero" Ival.zero neg_zero;
  check "neg_zero_vs_zero" neg_zero Ival.zero;
  check "zero_vs_neg_range_with_neg_zero" Ival.zero neg_to_neg_zero;
  check "zero_vs_both_zeros" Ival.zero zeros
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Because `Ival.zero` represents only +0.0 (bit pattern 0) and does not contain -0.0, narrowing `Ival.zero` against a float interval containing only -0.0 should return `BOTTOM`, and narrowing against `[-0. .. 0.]` should return `{0}` (so `is_included (narrow a b) a` and `is_included (narrow a b) b` both hold):

```text
zero_vs_neg_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
neg_zero_vs_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
zero_vs_neg_range_with_neg_zero: narrow=BOTTOM incl_a=true incl_b=true (ok: true)
zero_vs_both_zeros: narrow={0} incl_a=true incl_b=true (ok: true)
```

### Actual behaviour

All four calls return a float interval containing -0.0, which is not included in `Ival.zero`:

```text
zero_vs_neg_zero: narrow={-0.} incl_a=false incl_b=true (ok: false)
neg_zero_vs_zero: narrow={-0.} incl_a=true incl_b=false (ok: false)
zero_vs_neg_range_with_neg_zero: narrow={-0.} incl_a=false incl_b=true (ok: false)
zero_vs_both_zeros: narrow=[-0. .. 0.] incl_a=false incl_b=true (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Ival.narrow`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/ival.ml` (lines 353-357 on `438c6df4`):

```ocaml
    | Float f, (Int _ as s) | (Int _ as s), Float f when is_zero s -> begin
        match Fval.narrow f Fval.zeros with
        | `Value f -> inject_float f
        | `Bottom -> bottom
      end
```

By contrast, `project_float` (line 136), `join` (line 374), and `is_included` (line 414) all identify integer zero strictly with `Fval.plus_zero` (since +0.0 has all-zero IEEE-754 bits, whereas -0.0 has its sign bit set):

```ocaml
  | Int i, Float f -> Int_val.is_zero i && Fval.contains_plus_zero f
```

Because `narrow` uses `Fval.zeros` instead of `Fval.plus_zero`, narrowing `Ival.zero` with any float interval containing -0.0 preserves -0.0 in the result, breaking the lattice inclusion invariant against `is_included`.

**Fix.** Replace `Fval.zeros` with `Fval.plus_zero` on line 354 of `src/kernel/services/abstract_interp/ival.ml` (or check `Fval.contains_plus_zero f` and return `zero` / `bottom`).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
