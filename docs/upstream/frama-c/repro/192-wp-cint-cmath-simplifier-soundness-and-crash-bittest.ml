module Lang = Wp.Lang
module F = Wp.Lang.F
module Cint = Wp.Cint
module Cfloat = Wp.Cfloat
module Factory = Wp.Factory
module WpContext = Wp.WpContext
module LogicBuiltins = Wp.LogicBuiltins

let pp_term t = Format.asprintf "%a" F.pp_term t
let pp_pred p = Format.asprintf "%a" F.pp_pred p

let run () =
  Lang.local (fun () ->
    let x_var = Lang.freshvar ~basename:"x" Lang.t_int in
    let x = F.e_var x_var in
    let p_lsr = Cint.bit_test (Cint.l_lsr x (F.e_int 1)) (F.e_int (-1)) in
    let p_lsr_at5 = F.p_bool (F.QED.e_subst_var x_var (F.e_int 5) (F.e_prop p_lsr)) in
    let lsr_5_1 = Cint.l_lsr (F.e_int 5) (F.e_int 1) in
    let p_direct = Cint.bit_test lsr_5_1 (F.e_int (-1)) in
    let congruent =
      not (F.equal (F.e_prop p_lsr_at5) F.e_true
           && F.equal (F.e_prop p_direct) F.e_false)
    in
    Format.printf "lsr(5, 1) = %s@." (pp_term lsr_5_1);
    Format.printf "bit_test(lsr(x, 1), -1) = %s@." (pp_pred p_lsr);
    Format.printf "subst(x=5, bit_test(lsr(x, 1), -1)) = %s@." (pp_pred p_lsr_at5);
    Format.printf "bit_test(lsr(5, 1), -1) = %s@." (pp_pred p_direct);
    Format.printf "bittest_neg_k_congruent: %b (ok: %b)@." congruent congruent
  ) ()

let main () =
  let drv = LogicBuiltins.new_driver ~id:"repro_192_bittest" () in
  let setup = { Factory.default with cint = Cint.Machine; cfloat = Cfloat.Float } in
  let model = Factory.instance setup drv in
  WpContext.on_context (model, WpContext.Global) run ()

let () = Frama_c_kernel.Boot.Main.extend main
