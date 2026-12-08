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
