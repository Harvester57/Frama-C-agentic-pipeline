# [Eva] Equality.Set.union corrupts partition invariant and Equality.Set.choose returns empty class

<!-- Everything below this line is the issue description. -->

### Summary

Two data-structure defects in `plugins/eva/src/domains/equality/equality.ml` violate the documented
invariants of `Equality.Set`:

1. `Set.union` (via `transitive_closure`) can leave stale smaller classes in `missing_equalities`,
   corrupting the partition invariant so two equal terms map to different equivalence classes and
   `Set.subset b (Set.union a b)` evaluates to false.
2. `Set.choose` returns the equality stored at `min_binding map`, which is `Equality.empty` when
   the smallest key is a dependency-only lvalue (such as `a` in `b = a + 1`), causing
   `Set.mem (Set.choose s) s` to raise `Not_found`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
open Eva__Hcexprs
module Eva_ast = Eva__Eva_ast
module Eq = Eva__Equality.Equality
module EqSet = Eva__Equality.Set

let () =
  let loc = Current_loc.get () in
  let vars =
    Array.init 6 (fun i ->
        let vi = Cil.makeGlobalVar (Printf.sprintf "v%d" i) Cil_const.intType in
        let lv = Eva_ast.Build.var vi in
        (HCE.of_lval lv, empty_lvalues), vi)
  in
  let mk_add i j =
    let _, vi = vars.(i) and _, vj = vars.(j) in
    let cil_e =
      Cil.new_exp ~loc
        (Cil_types.BinOp
           (Cil_types.PlusA, Cil.evar ~loc vi, Cil.evar ~loc vj, Cil_const.intType))
    in
    let e = Eva_ast.translate_exp cil_e in
    (HCE.of_exp e, syntactic_lvalues e)
  in
  let e01 = mk_add 0 1 in
  let _e12 = mk_add 1 2 in
  let e23 = mk_add 2 3 in
  let e34 = mk_add 3 4 in
  let a0 = fst vars.(0) and a2 = fst vars.(2)
  and a3 = fst vars.(3) and a4 = fst vars.(4) in

  (* 1. Equality.Set.union partition corruption *)
  let ua =
    EqSet.empty
    |> EqSet.unite a0 a4
    |> EqSet.unite a0 e23
    |> EqSet.unite a0 e34
    |> EqSet.unite a2 a3
  in
  let ub = EqSet.empty |> EqSet.unite a3 a4 |> EqSet.unite e01 e23 in
  let uab = EqSet.union ua ub in
  let sub_a = EqSet.subset ua uab in
  let sub_b = EqSet.subset ub uab in
  let same_class =
    match EqSet.find_option (fst e01) uab, EqSet.find_option (fst e23) uab with
    | Some c1, Some c2 -> Eq.equal c1 c2
    | _ -> false
  in
  Format.printf "union_subset_a: %b (ok: %b)@." sub_a sub_a;
  Format.printf "union_subset_b: %b (ok: %b)@." sub_b sub_b;
  Format.printf "union_partition_consistent: %b (ok: %b)@." same_class same_class;

  (* 2. Equality.Set.choose on a map with a dependency-only lvalue *)
  let _, v0 = vars.(0) in
  let a1 = fst vars.(1) in
  let e_v0_plus_1 =
    let cil_e =
      Cil.new_exp ~loc
        (Cil_types.BinOp
           (Cil_types.PlusA, Cil.evar ~loc v0, Cil.one ~loc, Cil_const.intType))
    in
    let e = Eva_ast.translate_exp cil_e in
    (HCE.of_exp e, syntactic_lvalues e)
  in
  let s_dep = EqSet.unite a1 e_v0_plus_1 EqSet.empty in
  let chosen = EqSet.choose s_dep in
  let choose_non_empty = not (HCESet.is_empty (Eq.to_set chosen)) in
  let choose_mem_ok =
    try EqSet.mem chosen s_dep with Not_found -> false
  in
  Format.printf "choose_non_empty: %b (ok: %b)@." choose_non_empty choose_non_empty;
  Format.printf "choose_mem_ok: %b (ok: %b)@." choose_mem_ok choose_mem_ok
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

`Set.union` should satisfy `subset ua uab`, `subset ub uab`, and map `e01` and `e23` to the same
equivalence class; `Set.choose` on a non-empty equality set should return a non-empty equality
accepted by `Set.mem`:

```text
union_subset_a: true (ok: true)
union_subset_b: true (ok: true)
union_partition_consistent: true (ok: true)
choose_non_empty: true (ok: true)
choose_mem_ok: true (ok: true)
```

### Actual behaviour

Four of the five checks fail:

```text
union_subset_a: true (ok: true)
union_subset_b: false (ok: false)
union_partition_consistent: false (ok: false)
choose_non_empty: false (ok: false)
choose_mem_ok: false (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`Equality.Set.union` and `Equality.Set.choose`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** Both defects are in `plugins/eva/src/domains/equality/equality.ml`:

1. In `Set.transitive_closure` (lines 307 to 333), `both` binds only a single key to the merged
   equality, and `join`'s `add` helper updates only the keys found in the incoming `equality`
   rather than every element of the merged class. Other elements of previously merged classes keep
   stale bindings in `missing_equalities`, which corrupts the partition when `union` folds over
   `missing_equalities` (lines 345 to 350).
2. In `Set.choose` (lines 359 to 360), `min_binding map` can return a dependency-only lvalue whose
   equality component is `Equality.empty`, violating the `Equality` invariant that every class has
   at least two elements and causing `Set.mem` to raise `Not_found`.

**Fix.** Bind every element of each merged equivalence class in `transitive_closure` (both `both`
and `join`), and iterate past empty equalities in `Set.choose` (raising `Not_found` if none
exist). A merge request follows.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
