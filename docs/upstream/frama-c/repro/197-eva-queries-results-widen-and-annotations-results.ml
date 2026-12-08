open Frama_c_kernel
open Cil_types
module Res = Eva__Results

let run () =
  Printexc.record_backtrace true;
  Eva__Analysis.compute ();
  let main_kf = Globals.Functions.find_by_name "main" in
  let ret_stmt = Kernel_function.find_return main_kf in
  if Array.mem "-eva-no-results" Sys.argv then begin
    let is_rch = Res.is_reachable ret_stmt in
    let is_emp = Res.(before ret_stmt |> is_empty) in
    let plain =
      match Res.(before ret_stmt |> get_cvalue_model_result) with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    let filtered =
      match Res.(before ret_stmt |> filter_callstack (fun _ -> true) |> get_cvalue_model_result) with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    Format.printf "no_results_is_empty: is_reachable=%b is_empty=%b (ok: %b)@."
      is_rch is_emp (is_rch && not is_emp);
    Format.printf "no_results_consolidated: plain=%s filtered=%s (ok: %b)@."
      plain filtered (plain = filtered)
  end else if (try ignore (Globals.Functions.find_by_name "g"); true with Not_found -> false) then begin
    let fundec = Kernel_function.get_definition main_kf in
    let found = ref [] in
    List.iter (fun s ->
      match s.skind with
      | Instr (Call _) ->
        found := !found @ List.map Kernel_function.get_name (Res.callee s)
      | _ -> ()
    ) fundec.sallstmts;
    let ok = not (List.mem "g" !found) in
    Format.printf "results_callee: found=[%s] (ok: %b)@."
      (String.concat "; " !found) ok
  end else begin
    let loc = Current_loc.get () in
    let div0 = Cil.new_exp ~loc (BinOp (Div, Cil.one ~loc, Cil.zero ~loc, Cil_const.intType)) in
    let ev = Res.(before ret_stmt |> eval_exp div0) in
    let div0_bot = Res.is_bottom ev in
    let div0_cval =
      match Res.as_cvalue_result ev with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    Format.printf "eval_exp_div0_is_bottom: is_bottom=%b as_cvalue_result=%s (ok: %b)@."
      div0_bot div0_cval div0_bot;

    let cv_emp = Res.(in_cvalue_state Cvalue.Model.empty_map |> is_empty) in
    Format.printf "in_cvalue_state_is_empty: is_empty=%b (ok: %b)@."
      cv_emp (not cv_emp);

    (try
       ignore (Res.(in_cvalue_state Cvalue.Model.empty_map |> by_callstack));
       Format.printf "by_callstack_cvalue: no crash (ok: true)@."
     with exn ->
       let bt = Printexc.get_backtrace () in
       Format.printf "by_callstack_cvalue: raised %s (ok: false)@."
         (Printexc.to_string exn);
       Format.printf "BACKTRACE_BY_CALLSTACK_START@.%sBACKTRACE_BY_CALLSTACK_END@." bt)
  end

let () = Boot.Main.extend run
