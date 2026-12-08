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
