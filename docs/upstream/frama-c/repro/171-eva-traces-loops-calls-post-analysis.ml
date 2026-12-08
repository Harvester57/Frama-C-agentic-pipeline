let run () =
  let kf, _ = Globals.entry_point () in
  let fd = Kernel_function.get_definition kf in
  let v1 = List.hd fd.Cil_types.slocals in
  let stmt1, stmt2 =
    match
      List.filter
        (fun s -> match s.Cil_types.skind with Cil_types.Loop _ -> true | _ -> false)
        fd.Cil_types.sallstmts
    with
    | s1 :: s2 :: _ -> (s1, s2)
    | _ -> failwith "need 2 loops"
  in
  let module D = Eva__Traces_domain.D in

  (* Case 78: copy_edges raises Not_found on empty OpenLoop exit *)
  Eva__Parameters.TracesUnrollLoop.set false;
  let l0 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] (D.empty ()) in
  (try
     let entered = D.enter_loop stmt1 l0 in
     ignore (D.leave_loop stmt1 entered);
     Format.printf "[78] leave_loop(empty OpenLoop) succeeded (ok: true)@."
   with exn ->
     Format.printf "[78] CRASH (%s) (ok: false)@." (Printexc.to_string exn));

  (* Case 79: enter_loop/incr_loop_counter/leave_loop/widen on Top, Base, mismatched stmt *)
  Eva__Parameters.TracesUnrollLoop.set true;
  let ent_top = D.enter_loop stmt1 D.top in
  let ok79a = D.equal ent_top D.top in
  Format.printf "[79a] enter_loop(top) == top: %b, equal top: %b (ok: %b)@."
    (ent_top == D.top) ok79a ok79a;

  let check_no_crash tag f =
    try
      let res = f () in
      let eq_top = D.equal res D.top in
      Format.printf "[%s] succeeded (equal top: %b) (ok: true)@." tag eq_top
    with exn ->
      Format.printf "[%s] CRASH (%s) (ok: false)@." tag (Printexc.to_string exn)
  in
  check_no_crash "79b" (fun () -> D.incr_loop_counter stmt1 D.top);
  check_no_crash "79c" (fun () -> D.leave_loop stmt1 D.top);
  check_no_crash "79d" (fun () -> D.widen kf stmt1 D.top D.top);
  check_no_crash "79e" (fun () -> D.widen kf stmt1 l0 l0);
  let u_s1 = D.enter_loop stmt1 l0 in
  check_no_crash "79f" (fun () -> D.widen kf stmt2 u_s1 u_s1)

let () = Boot.Main.extend run
