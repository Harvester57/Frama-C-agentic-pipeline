let has_path_with_v3_without_v2 ~v2_id ~v3_id st =
  let module TD = Eva__Traces_domain in
  let start_n = TD.start st in
  let cur_n, g =
    let rec cur = function
      | TD.Base (c, g) -> (c, g)
      | TD.OpenLoop (_, _, _, c, g, _) -> (c, g)
      | TD.UnrollLoop (_, l) -> cur l
    in
    cur (TD.current st)
  in
  let has_var id = function
    | TD.EnterScope (_, vs) -> List.exists (fun v -> v.Cil_types.vid = id) vs
    | _ -> false
  in
  let visited = Hashtbl.create 32 in
  let rec dfs n seen_v3 =
    let key = (TD.Node.hash n, seen_v3) in
    if Hashtbl.mem visited key then false
    else begin
      Hashtbl.add visited key ();
      if TD.Node.equal n cur_n && seen_v3 then true
      else
        let succs = try TD.Graph.find n g with Not_found -> [] in
        List.exists (fun e ->
          if has_var v2_id e.TD.edge_trans then false
          else dfs e.TD.edge_dst (seen_v3 || has_var v3_id e.TD.edge_trans)
        ) succs
    end
  in
  dfs start_n false

let run () =
  let kf, _ = Globals.entry_point () in
  let fd = Kernel_function.get_definition kf in
  let v1, v2, v3 =
    match fd.Cil_types.slocals with
    | a :: b :: c :: _ -> (a, b, c)
    | _ -> failwith "need 3 locals"
  in
  let stmt1 =
    List.find
      (fun s -> match s.Cil_types.skind with Cil_types.Loop _ -> true | _ -> false)
      fd.Cil_types.sallstmts
  in
  let module D = Eva__Traces_domain.D in

  (* Case 73: Traces.is_included ignores Traces.top sentinel *)
  let emp = D.empty () in
  let s1 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] emp in
  let inc_emp_top = D.is_included emp D.top in
  let inc_s1_top = D.is_included s1 D.top in
  let inc_top_top = D.is_included D.top D.top in
  let ok73 = inc_emp_top && inc_s1_top && inc_top_top in
  Format.printf "[73] is_included(empty,top)=%b is_included(s1,top)=%b is_included(top,top)=%b (ok: %b)@."
    inc_emp_top inc_s1_top inc_top_top ok73;

  (* Case 74: UnrollLoop <= OpenLoop ignores (last,c,g) and join_loops forces OpenLoop tail *)
  Eva__Parameters.TracesUnrollLoop.set true;
  let u_ent = D.enter_loop stmt1 s1 in
  let o_ent = D.widen kf stmt1 u_ent u_ent in
  let o_body = D.enter_scope (Eva__Abstract_domain.Local kf) [v2] o_ent in
  let inc_u_obody = D.is_included u_ent o_body in
  let u_b2 = D.enter_scope (Eva__Abstract_domain.Local kf) [v3] u_ent in
  let j_uo = D.join u_b2 o_body in
  let after_leave = D.leave_loop stmt1 j_uo in
  let preserves_v3_only =
    has_path_with_v3_without_v2 ~v2_id:v2.Cil_types.vid ~v3_id:v3.Cil_types.vid after_leave
  in
  let ok74 = (not inc_u_obody) && preserves_v3_only in
  Format.printf "[74] is_included(u_ent,o_body)=%b preserves_v3_without_v2=%b (ok: %b)@."
    inc_u_obody preserves_v3_only ok74;

  (* Case 75 (OCaml API): Traces.join not_same_origin Assert_failure on distinct empties *)
  let ok75 =
    try
      let b1 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] (D.empty ()) in
      let b2 = D.enter_scope (Eva__Abstract_domain.Local kf) [v2] (D.empty ()) in
      ignore (D.join b1 b2);
      Format.printf "[75] join(b1,b2) succeeded (ok: true)@.";
      true
    with exn ->
      Format.printf "[75] CRASH (%s) (ok: false)@." (Printexc.to_string exn);
      false
  in
  ignore ok75

let () = Boot.Main.extend run
