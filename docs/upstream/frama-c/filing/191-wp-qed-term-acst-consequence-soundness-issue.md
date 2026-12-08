# [WP] Soundness defects in Qed.Term for constant arrays and consequence simplification

<!-- Everything below this line is the issue description. -->

### Summary

Three soundness defects in Qed's term library (`src/lib/qed/term.ml`) break extensional equality, logical equivalence, and variable substitution/binding for constant arrays and boolean formulas:

1. Equality and disequality rewriting in `eq_symb` and `neq_symb` simplifies a constant-array comparison `Aset(m, k, v) = Acst(_, v0)` into the conjunction of `v = v0` and `m = Acst(_, v0)`, dropping the fact that index k was overwritten. When `m` differs from `v0` only at index k, the rewritten predicate evaluates to false even though extensional equality holds.
2. In `consequence_aux`, the `Or` branch calls `consequence_and` instead of `consequence_or`, and the `Imply` branch catches `Absorbent` by returning false instead of true. Both violate the documented contract of `Qed.Logic.Term.consequence` (under hypothesis h, a must be equivalent to `consequence h a`).
3. Both `lc_alpha` (used by quantifier closing and opening) and `rebuild` (used by term substitution) omit applying their recursion callback to the value argument of `Acst(t, v)`, leaving free variables unsubstituted and unclosed inside constant arrays.

These three defects are reproduced below through the public `Qed.Term` / `Wp.Lang.F` OCaml API (ACSL has no surface syntax for non-ground constant arrays and WP does not currently invoke `Qed.Term.consequence` directly, though `Cvalues.init_value` builds `Acst` terms for array initialization).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
module Lang = Wp.Lang
module F = Wp.Lang.F
module Cint = Wp.Cint
module Cfloat = Wp.Cfloat
module Factory = Wp.Factory
module WpContext = Wp.WpContext
module LogicBuiltins = Wp.LogicBuiltins

let pp_term t = Format.asprintf "%a" F.pp_term t

let run () =
  (* 1. eq_symb / neq_symb: Aset(m, 5, 0) = Acst(int, 0) *)
  Lang.local (fun () ->
    let m_var = Lang.freshvar ~basename:"m" (Lang.t_array Lang.t_int) in
    let m = F.e_var m_var in
    let acst0 = F.e_const Lang.t_int (F.e_int 0) in
    let aset_m = F.e_set m (F.e_int 5) (F.e_int 0) in
    let eq_rw = F.e_eq aset_m acst0 in
    let neq_rw = F.e_neq aset_m acst0 in
    let m_val = F.e_set acst0 (F.e_int 5) (F.e_int 1) in
    let direct_eq = F.e_eq (F.e_set m_val (F.e_int 5) (F.e_int 0)) acst0 in
    let subst_eq = F.QED.e_subst_var m_var m_val eq_rw in
    let direct_neq = F.e_neq (F.e_set m_val (F.e_int 5) (F.e_int 0)) acst0 in
    let subst_neq = F.QED.e_subst_var m_var m_val neq_rw in
    let eq_ok = F.equal direct_eq subst_eq in
    let neq_ok = F.equal direct_neq subst_neq in
    Format.printf "acst_aset_eq: rewritten=%s direct=%s subst=%s (ok: %b)@."
      (pp_term eq_rw) (pp_term direct_eq) (pp_term subst_eq) eq_ok;
    Format.printf "acst_aset_neq: rewritten=%s direct=%s subst=%s (ok: %b)@."
      (pp_term neq_rw) (pp_term direct_neq) (pp_term subst_neq) neq_ok
  ) ();

  (* 2. consequence on Or and Imply *)
  Lang.local (fun () ->
    let a = F.e_var (Lang.freshvar ~basename:"a" Lang.t_bool) in
    let b = F.e_var (Lang.freshvar ~basename:"b" Lang.t_bool) in
    let c = F.e_var (Lang.freshvar ~basename:"c" Lang.t_bool) in
    let r_or1 = F.QED.consequence (F.e_and [a; b]) (F.e_or [a; b]) in
    let r_or2 = F.QED.consequence a (F.e_or [F.e_not a; b]) in
    let r_imp = F.QED.consequence a (F.e_imply [F.e_not a; b] c) in
    let or1_ok = F.equal r_or1 F.e_true in
    let or2_ok = F.equal r_or2 b in
    let imp_ok = F.equal r_imp F.e_true in
    Format.printf "consequence_or_true: %s (ok: %b)@." (pp_term r_or1) or1_ok;
    Format.printf "consequence_or_filter: %s (ok: %b)@." (pp_term r_or2) or2_ok;
    Format.printf "consequence_imply_absurd: %s (ok: %b)@." (pp_term r_imp) imp_ok
  ) ();

  (* 3. lc_alpha and rebuild on Acst(t, v) *)
  Lang.local (fun () ->
    let x = Lang.freshvar ~basename:"x" Lang.t_int in
    let y = Lang.freshvar ~basename:"y" Lang.t_int in
    let m = F.e_var (Lang.freshvar ~basename:"m" (Lang.t_array Lang.t_int)) in
    let acst_x = F.e_const Lang.t_int (F.e_var x) in
    let acst_42 = F.e_const Lang.t_int (F.e_int 42) in
    let sub_42 = F.QED.e_subst_var x (F.e_int 42) acst_x in
    let subst_ok = F.equal sub_42 acst_42 in
    let q = F.QED.e_forall [x] (F.e_eq m acst_x) in
    let closed_ok = not (F.Vars.mem x (F.vars q)) in
    let unbind_ok =
      match F.repr q with
      | Qed.Logic.Bind (_, _, lc) ->
          let opened = F.QED.e_unbind y lc in
          F.Vars.mem y (F.vars opened) && not (F.Vars.mem x (F.vars opened))
      | _ -> false
    in
    Format.printf "acst_subst: %s (ok: %b)@." (pp_term sub_42) subst_ok;
    Format.printf "acst_forall_closed: free_x=%b (ok: %b)@."
      (F.Vars.mem x (F.vars q)) closed_ok;
    Format.printf "acst_unbind_alpha: (ok: %b)@." unbind_ok
  ) ()

let main () =
  let drv = LogicBuiltins.new_driver ~id:"repro_191" () in
  let setup = { Factory.default with cint = Cint.Machine; cfloat = Cfloat.Float } in
  let model = Factory.instance setup drv in
  WpContext.on_context (model, WpContext.Global) run ()

let () = Frama_c_kernel.Boot.Main.extend main
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,qed,frama-c-wp.core -shared repro.ml -o repro.cmxs
frama-c -no-unicode -load-module ./repro.cmxs
```

### Expected behaviour

All eight checks should pass:

1. Substituting `m := Aset([0..], 5, 1)` into the equality or disequality `Aset(m, 5, 0) = [0..]` must agree with direct evaluation (true for equality, false for disequality).
2. Under `a && b`, `consequence` on `a || b` must simplify to true; under `a`, `consequence` on `!a || b` must simplify to `b`; under `a`, `consequence` on `(!a && b) => c` must simplify to true.
3. Substituting 42 for `x` in `[x..]` must yield `[42..]`, quantifying over `x` in `m = [x..]` must close `x` so it is no longer free, and opening the binder with `y` must replace the bound occurrence with `y`.

```text
acst_aset_eq: rewritten=... direct=true subst=true (ok: true)
acst_aset_neq: rewritten=... direct=false subst=false (ok: true)
consequence_or_true: true (ok: true)
consequence_or_filter: b_0 (ok: true)
consequence_imply_absurd: true (ok: true)
acst_subst: [42..] (ok: true)
acst_forall_closed: free_x=false (ok: true)
acst_unbind_alpha: (ok: true)
```

### Actual behaviour

All eight checks fail on `master` (`438c6df4`, exit code 0):

```text
acst_aset_eq: rewritten=[0..]=m_0 direct=true subst=false (ok: false)
acst_aset_neq: rewritten=[0..]!=m_0 direct=false subst=true (ok: false)
consequence_or_true: false (ok: false)
consequence_or_filter: true (ok: false)
consequence_imply_absurd: false (ok: false)
acst_subst: [x_0..] (ok: false)
acst_forall_closed: free_x=true (ok: false)
acst_unbind_alpha: (ok: false)
```

### Contextual information

- Frama-C installation mode: from source (`master`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`
- Plug-in used: WP (Qed term library, `src/lib/qed/term.ml`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** All three defects are in `src/lib/qed/term.ml` on `438c6df4`:

1. **Constant-array update equality/disequality** (`eq_symb` lines 1869 to 1870, `neq_symb` lines 1934 to 1935): both rules equate or separate the base array `m` with `Acst(_, v0)` directly, ignoring that `Aset(m, k, v)` overwrites index k. Thus `Aset(m, k, v) = Acst(_, v0)` only implies `v = v0` (and for every index `j <> k`, `m[j] = v0`), not `m = Acst(_, v0)` when `m[k]` may differ from `v0`.
2. **Consequence simplification on `Or` and `Imply`** (`consequence_aux`, lines 1750 to 1771): line 1751 calls `consequence_and hs xs` instead of `consequence_or hs xs` (defined on line 1699 and already used by `implication_or` on line 1719), inverting both filtering and absorption for disjunctions. In the `Imply` branch, line 1769 handles `Absorbent` raised by `consequence_and hs xs` (meaning the hypothesis contradicts a premise of the implication, so the implication holds vacuously) by returning `e_false` instead of `e_true`.
3. **Missing recursion into `Acst`** (`lc_alpha` line 2170, `rebuild` line 2256): `lc_alpha` returns `c_const t v` instead of `c_const t (f v)`, and `rebuild` returns `e_const t v` instead of `e_const t (f v)`.

**Fix.**

1. Remove the unsound `Acst(_, v0), Aset(m, _, v)` and symmetric clauses from `eq_symb` and `neq_symb` (or restrict them to the case where `e_eq v v0` is provably false, in which case `Aset(m, k, v) = Acst(_, v0)` simplifies to false and disequality to true).
2. In `consequence_aux`, replace `consequence_and hs xs` with `consequence_or hs xs` in the `Or` branch (verifying that `Consequence.aux` handles ordering when `filter` is `e_not h`), and return `e_true` in the `Absorbent` handler of the `Imply` branch.
3. Change `Acst(t, v) -> c_const t v` to `c_const t (f v)` in `lc_alpha` and `Acst(t, v) -> e_const t v` to `e_const t (f v)` in `rebuild`.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducer described above.
