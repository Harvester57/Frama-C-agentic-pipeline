(* Prototype 2 OCaml AST auditor and WP/Eva harness generator for Frama-C share/libc.
   Compiled with `ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel`
   and loaded via `frama-c -no-autoload-plugins -load-module libc_probe.cmxs <stub.c>`.

   Environment variables:
     - LIBC_HEADER:   relative share/libc header path (e.g. "stdio.h", "sys/socket.h")
     - LIBC_META_OUT: JSON file with function inventory, static findings, and harness maps
     - LIBC_WP_OUT:   generated C file containing WP vacuity check wrappers
     - LIBC_EVA_OUT:  generated C file containing batched Eva feasibility switch harness *)

open Frama_c_kernel
open Cil_types

(* ---------- Minimal JSON emitter ---------- *)

module J = struct
  let escape s =
    let buf = Buffer.create (String.length s + 8) in
    String.iter
      (fun c ->
        match c with
        | '"' -> Buffer.add_string buf "\\\""
        | '\\' -> Buffer.add_string buf "\\\\"
        | '\n' -> Buffer.add_string buf "\\n"
        | '\r' -> Buffer.add_string buf "\\r"
        | '\t' -> Buffer.add_string buf "\\t"
        | c when Char.code c < 0x20 ->
          Buffer.add_string buf (Printf.sprintf "\\u%04x" (Char.code c))
        | c -> Buffer.add_char buf c)
      s;
    Buffer.contents buf

  let str s = Printf.sprintf "\"%s\"" (escape s)
  let bool b = if b then "true" else "false"
  let int i = string_of_int i
  let list items = "[" ^ String.concat "," items ^ "]"

  let obj fields =
    let parts = List.map (fun (k, v) -> Printf.sprintf "%s:%s" (str k) v) fields in
    "{" ^ String.concat "," parts ^ "}"
end

let one_line pp x =
  let b = Buffer.create 128 in
  let f = Format.formatter_of_buffer b in
  Format.pp_set_margin f 1_000_000;
  Format.pp_set_max_indent f 999_999;
  pp f x;
  Format.pp_print_flush f ();
  String.concat " "
    (List.filter (fun s -> s <> "") (String.split_on_char '\n' (Buffer.contents b)))

let loc_s loc = one_line Fclib.Fileloc.pretty loc
let pred_s p = one_line Printer.pp_predicate p
let typ_s t = one_line Printer.pp_typ t
let vdecl_s v = one_line Printer.pp_vdecl v
let term_s t = one_line Printer.pp_term t

let ends_with ~suffix s =
  let ls = String.length s and lsub = String.length suffix in
  ls >= lsub && String.sub s (ls - lsub) lsub = suffix

let starts_with ~prefix s =
  let ls = String.length s and lp = String.length prefix in
  ls >= lp && String.sub s 0 lp = prefix

let sanitize_ident s =
  let b = Buffer.create (String.length s) in
  String.iter
    (fun c ->
      match c with
      | 'a' .. 'z' | 'A' .. 'Z' | '0' .. '9' | '_' -> Buffer.add_char b c
      | _ -> Buffer.add_char b '_')
    s;
  let out = Buffer.contents b in
  if out = "" then "anon" else out

let file_of_loc (loc : Fileloc.t) =
  let s = loc_s loc in
  match String.index_opt s ':' with
  | Some idx -> String.sub s 0 idx
  | None -> s

let line_of_loc (loc : Fileloc.t) =
  let s = loc_s loc in
  match String.index_opt s ':' with
  | None -> 0
  | Some idx ->
    let rest = String.sub s (idx + 1) (String.length s - idx - 1) in
    let digits = Buffer.create 8 in
    let rec take i =
      if i < String.length rest then
        match rest.[i] with
        | '0' .. '9' as c ->
          Buffer.add_char digits c;
          take (i + 1)
        | _ -> ()
    in
    take 0;
    (try int_of_string (Buffer.contents digits) with Failure _ -> 0)

let loc_matches_header header loc =
  let f = file_of_loc loc in
  let norm = String.map (fun c -> if c = '\\' then '/' else c) f in
  ends_with ~suffix:("/" ^ header) norm || norm = header

(* ---------- Static AST Red-Flag Visitors ---------- *)

type static_finding = {
  kind : string;
  symbol : string;
  loc : string;
  detail : string;
}

let find_unbounded_ranges_in_spec spec =
  let found = ref [] in
  let vis =
    object
      inherit Visitor.frama_c_inplace

      method! vterm t =
        (match t.term_node with
         | Trange (None, _) | Trange (_, None) -> found := term_s t :: !found
         | _ -> ());
        Cil.DoChildren
    end
  in
  ignore (Visitor.visitFramacFunspec vis spec);
  List.rev !found

let term_mentions_formal formal_names t =
  let hit = ref false in
  let vis =
    object
      inherit Visitor.frama_c_inplace

      method! vlogic_var_use lv =
        if List.mem lv.lv_name formal_names then hit := true;
        Cil.SkipChildren
    end
  in
  ignore (Visitor.visitFramacTerm vis t);
  !hit

let is_deref_of_formal formal_names t =
  match t.term_node with
  | TLval (TMem inner, _) -> term_mentions_formal formal_names inner
  | _ -> false

let find_fc_global_addr_deps deps =
  let hits = ref [] in
  let vis =
    object
      inherit Visitor.frama_c_inplace

      method! vterm t =
        (match t.term_node with
         | TAddrOf (TVar lv, _) when starts_with ~prefix:"__fc_" lv.lv_name ->
           hits := lv.lv_name :: !hits
         | TStartOf (TVar lv, _) when starts_with ~prefix:"__fc_" lv.lv_name ->
           hits := lv.lv_name :: !hits
         | _ -> ());
        Cil.DoChildren
    end
  in
  List.iter (fun it -> ignore (Visitor.visitFramacTerm vis it.it_content)) deps;
  List.rev !hits

let find_assigns_from_fc_global_addr formal_names spec =
  let hits = ref [] in
  List.iter
    (fun bhv ->
      match bhv.b_assigns with
      | WritesAny -> ()
      | Writes froms ->
        List.iter
          (fun (lhs, deps) ->
            if is_deref_of_formal formal_names lhs.it_content then
              match deps with
              | FromAny -> ()
              | From dep_terms ->
                let globals = find_fc_global_addr_deps dep_terms in
                List.iter
                  (fun g ->
                    hits := Printf.sprintf "assigns %s \\from ... &%s" (term_s lhs.it_content) g :: !hits)
                  globals)
          froms)
    spec.spec_behavior;
  List.rev !hits

let collect_missing_reads_preds header =
  let findings = ref [] in
  let rec walk_annot = function
    | Daxiomatic (_, annots, _, _) -> List.iter walk_annot annots
    | Dfun_or_pred (li, loc) ->
      if loc_matches_header header loc && li.l_labels <> [] && li.l_body = LBnone then
        findings :=
          {
            kind = "missing_reads_on_axiomatic_pred";
            symbol = li.l_var_info.lv_name;
            loc = loc_s loc;
            detail =
              Printf.sprintf
                "state-dependent abstract logic predicate/function '%s' has %d label(s) and LBnone (no definition and no reads clause)"
                li.l_var_info.lv_name (List.length li.l_labels);
          }
          :: !findings
    | _ -> ()
  in
  Cil.iterGlobals (Ast.get ()) (function GAnnot (a, _) -> walk_annot a | _ -> ());
  List.rev !findings

(* ---------- Spec classification helpers ---------- *)

let rec pred_is_false p =
  match p.pred_content with
  | Pfalse -> true
  | _ -> false

let rec pred_is_true p =
  match p.pred_content with
  | Ptrue -> true
  | _ -> false

let has_noreturn_attr (vi : varinfo) =
  let check attrs =
    List.exists
      (fun a ->
        let n = Ast_attributes.get_name a in
        n = "noreturn" || n = "__noreturn__" || n = "_Noreturn")
      attrs
  in
  check vi.vattr || check vi.vtype.tattr

let spec_is_non_empty spec =
  Option.is_some spec.spec_terminates
  || spec.spec_complete_behaviors <> []
  || spec.spec_disjoint_behaviors <> []
  || List.exists
       (fun b ->
         b.b_requires <> []
         || b.b_assumes <> []
         || b.b_post_cond <> []
         || b.b_assigns <> WritesAny
         || b.b_allocation <> FreeAllocAny)
       spec.spec_behavior

let spec_terminates_false spec =
  match spec.spec_terminates with
  | Some ip -> pred_is_false ip.ip_content.tp_statement
  | None -> false

let behavior_exits_only bhv =
  let has_exits = List.exists (fun (tk, _) -> tk = Exits) bhv.b_post_cond in
  let has_normal_false =
    List.exists (fun (tk, ip) -> tk = Normal && pred_is_false ip.ip_content.tp_statement) bhv.b_post_cond
  in
  let has_normal = List.exists (fun (tk, _) -> tk = Normal) bhv.b_post_cond in
  has_normal_false || (has_exits && not has_normal)

let default_behavior_opt spec =
  List.find_opt (fun b -> b.b_name = Cil.default_behavior_name) spec.spec_behavior

let rec has_unsupported_wp_type t =
  let t = Ast_types.C.unroll t in
  match t.tnode with
  | TVoid -> true
  | TBuiltin_va_list -> true
  | TFloat FLongDouble -> true
  | TPtr inner -> has_long_double_inner inner
  | TArray (inner, _) -> has_long_double_inner inner
  | TComp ci -> Option.is_none ci.cfields
  | _ -> false

and has_long_double_inner t =
  let t = Ast_types.C.unroll t in
  match t.tnode with
  | TFloat FLongDouble -> true
  | TPtr inner -> has_long_double_inner inner
  | TArray (inner, _) -> has_long_double_inner inner
  | _ -> false

let clean_param_decl (vi : varinfo) =
  (* Print valid parameter declaration `T name` without storage/restrict-only quirks. *)
  let s = vdecl_s vi in
  (* Strip any leading extern/static/register qualifiers if printer emitted them. *)
  let s =
    if starts_with ~prefix:"extern " s then String.sub s 7 (String.length s - 7) else s
  in
  let s =
    if starts_with ~prefix:"register " s then String.sub s 9 (String.length s - 9) else s
  in
  s

let pred_has_forbidden_caller_construct p =
  (* Avoid copying predicates referencing \result or labels into a caller's requires. *)
  let bad = ref false in
  let vis =
    object
      inherit Visitor.frama_c_inplace

      method! vterm_lhost = function
        | TResult _ ->
          bad := true;
          Cil.SkipChildren
        | _ -> Cil.DoChildren

      method! vlogic_label = function
        | BuiltinLabel (Old | Post | LoopCurrent | LoopEntry) | StmtLabel _ ->
          bad := true;
          Cil.SkipChildren
        | _ -> Cil.DoChildren
    end
  in
  ignore (Visitor.visitFramacPredicate vis p);
  !bad

let is_string_param_type t =
  let t = Ast_types.C.unroll t in
  match t.tnode with
  | TPtr inner ->
    let inner = Ast_types.C.unroll inner in
    (match inner.tnode with
     | TInt (IChar | ISChar | IUChar) -> true
     | _ -> false)
  | _ -> false

let is_void_ptr_type t =
  let t = Ast_types.C.unroll t in
  match t.tnode with
  | TPtr inner -> (Ast_types.C.unroll inner).tnode = TVoid
  | _ -> false

let is_file_ptr_type t =
  let t = Ast_types.C.unroll t in
  match t.tnode with
  | TPtr inner ->
    let s = typ_s inner in
    s = "FILE" || s = "FILE const" || s = "struct __fc_FILE" || s = "struct __fc_FILE const"
  | _ -> false

let is_size_like_int t =
  let s = typ_s t in
  s = "size_t" || s = "socklen_t" || s = "ssize_t" || s = "rsize_t"

let is_complete_struct_or_scalar t =
  let u = Ast_types.C.unroll t in
  match u.tnode with
  | TInt _ | TFloat _ | TEnum _ -> true
  | TComp ci -> Option.is_some ci.cfields
  | _ -> false

let is_void_int_fn_ptr t =
  let u = Ast_types.C.unroll t in
  match u.tnode with
  | TPtr fn ->
    (match (Ast_types.C.unroll fn).tnode with
     | TFun (ret, Some [ (_, arg_t, _) ], false) ->
       (Ast_types.C.unroll ret).tnode = TVoid
       &&
       (match (Ast_types.C.unroll arg_t).tnode with
        | TInt IInt -> true
        | _ -> false)
     | _ -> false)
  | _ -> false

let find_void_int_fnptr_field t =
  let u = Ast_types.C.unroll t in
  match u.tnode with
  | TComp ci when ci.cstruct && Option.is_some ci.cfields ->
    (match ci.cfields with
     | None -> None
     | Some fields ->
       List.find_map
         (fun fi -> if is_void_int_fn_ptr fi.ftype then Some fi.fname else None)
         fields)
  | _ -> None

let strip_const_qual t =
  { t with tattr = Ast_attributes.drop_list [ "const"; "restrict"; "volatile" ] t.tattr }

(* Build Eva synthetic call case statements for a function. Returns None if any param is unallocatable. *)
let build_eva_case ~case_id ~func_name ~formals ~set_fnptr_field =
  let stmts = ref [] in
  let call_args = ref [] in
  let prev_buf_size = ref None in
  let struct_bufs : (string * string) list ref = ref [] in (* (canonical_type_s, expr) *)
  let out_ptrs : (string * string) list ref = ref [] in (* (canonical_pointee_type_s, var_name) *)
  let has_fnptr_struct = ref false in
  let ok = ref true in
  List.iteri
    (fun idx (vi : varinfo) ->
      if !ok then
        let t = vi.vtype in
        let u = Ast_types.C.unroll t in
        let vname = Printf.sprintf "__a_%d" idx in
        match u.tnode with
        | TInt _ | TEnum _ ->
          if is_size_like_int t then
            match !prev_buf_size with
            | Some sz ->
              stmts := Printf.sprintf "    %s %s = (%s)%d;" (typ_s (strip_const_qual t)) vname (typ_s (strip_const_qual t)) sz :: !stmts;
              call_args := vname :: !call_args;
              prev_buf_size := None
            | None ->
              stmts := Printf.sprintf "    %s %s = (%s)Frama_C_interval(1, 8);" (typ_s (strip_const_qual t)) vname (typ_s (strip_const_qual t)) :: !stmts;
              call_args := vname :: !call_args
          else (
            let init_expr = if set_fnptr_field then "1" else "Frama_C_interval(1, 8)" in
            stmts := Printf.sprintf "    %s %s = (%s)%s;" (typ_s (strip_const_qual t)) vname (typ_s (strip_const_qual t)) init_expr :: !stmts;
            call_args := vname :: !call_args)
        | TFloat _ ->
          stmts := Printf.sprintf "    %s %s = (%s)1.0;" (typ_s (strip_const_qual t)) vname (typ_s (strip_const_qual t)) :: !stmts;
          call_args := vname :: !call_args
        | TPtr _ when is_file_ptr_type t ->
          call_args := "stdout" :: !call_args;
          prev_buf_size := None
        | TPtr _ when is_string_param_type t ->
          stmts := Printf.sprintf "    char %s[64] = \"abc\";" vname :: !stmts;
          call_args := vname :: !call_args;
          prev_buf_size := Some 64
        | TPtr _ when is_void_ptr_type t ->
          stmts := Printf.sprintf "    unsigned char %s[64] = {1};" vname :: !stmts;
          call_args := Printf.sprintf "(%s)%s" (typ_s t) vname :: !call_args;
          prev_buf_size := Some 64
        | TPtr inner ->
          let inner_nc = strip_const_qual inner in
          let inner_u = Ast_types.C.unroll inner_nc in
          (match inner_u.tnode with
           | TPtr inner2 when is_complete_struct_or_scalar inner2 ->
             (* T ** out-pointer (e.g. struct passwd **result, struct utmp **ubufp, char **endptr) *)
             let pt_nc = strip_const_qual inner2 in
             let pt_s = typ_s pt_nc in
             stmts := Printf.sprintf "    %s *%s = (%s *)0;" pt_s vname pt_s :: !stmts;
             call_args := ("&" ^ vname) :: !call_args;
             out_ptrs := (pt_s, vname) :: !out_ptrs;
             prev_buf_size := None
           | TFun _ when is_void_int_fn_ptr t ->
             call_args := "&__fc_audit_dummy_void_int" :: !call_args;
             prev_buf_size := None
           | TFun _ ->
             call_args := Printf.sprintf "(%s)0" (typ_s t) :: !call_args;
             prev_buf_size := None
           | _ when is_complete_struct_or_scalar inner_nc ->
             let elem_s = typ_s inner_nc in
             stmts := Printf.sprintf "    %s %s[4] = {0};" elem_s vname :: !stmts;
             (match find_void_int_fnptr_field inner_nc with
              | Some fname ->
                has_fnptr_struct := true;
                if set_fnptr_field then
                  stmts :=
                    Printf.sprintf "    %s[0].%s = &__fc_audit_dummy_void_int;" vname fname :: !stmts
              | None -> ());
             call_args := Printf.sprintf "&%s[0]" vname :: !call_args;
             struct_bufs := (elem_s, Printf.sprintf "&%s[0]" vname) :: !struct_bufs;
             prev_buf_size := Some 4
           | _ -> ok := false)
        | TComp ci when Option.is_some ci.cfields ->
          let ts = typ_s (strip_const_qual t) in
          stmts := Printf.sprintf "    %s %s = {0};" ts vname :: !stmts;
          call_args := vname :: !call_args;
          prev_buf_size := None
        | _ -> ok := false)
    formals;
  if not !ok then None
  else
    let args_s = String.concat ", " (List.rev !call_args) in
    let call_stmt = Printf.sprintf "    (void)%s(%s);" func_name args_s in
    let reach_stmt = Printf.sprintf "    Frama_C_show_each_reached_%d(1);" case_id in
    (* If this is a reentrant function with both T *buf and T **out, check if out == buf is reachable! *)
    let outptr_checks = ref [] in
    let has_outptr_match = ref false in
    List.iter
      (fun (pt_s, out_v) ->
        match List.assoc_opt pt_s !struct_bufs with
        | Some buf_expr ->
          has_outptr_match := true;
          outptr_checks :=
            Printf.sprintf
              "    if (%s == %s) { Frama_C_show_each_outptr_match_%d(1); }"
              out_v buf_expr case_id
            :: !outptr_checks
        | None -> ())
      !out_ptrs;
    let body =
      List.rev !stmts @ [ call_stmt; reach_stmt ] @ List.rev !outptr_checks @ [ "    break;" ]
    in
    let block =
      Printf.sprintf "  case %d: {\n%s\n  }\n" case_id (String.concat "\n" body)
    in
    Some (block, !has_fnptr_struct, !has_outptr_match)

(* ---------- Main AST Audit Pass ---------- *)

let run () =
  match Sys.getenv_opt "LIBC_META_OUT" with
  | None | Some "" -> ()
  | Some meta_out ->
    let header =
      match Sys.getenv_opt "LIBC_HEADER" with
      | Some h when String.trim h <> "" -> String.trim h
      | _ -> failwith "LIBC_HEADER must be set"
    in
    let wp_out_opt = Sys.getenv_opt "LIBC_WP_OUT" in
    let eva_out_opt = Sys.getenv_opt "LIBC_EVA_OUT" in
    Ast.compute ();

    let static_findings = ref (collect_missing_reads_preds header) in
    let wp_buf = Buffer.create 16384 in
    let eva_cases_buf = Buffer.create 16384 in

    Buffer.add_string wp_buf (Printf.sprintf "/* Auto-generated WP vacuity harness for <%s> */\n" header);
    Buffer.add_string wp_buf (Printf.sprintf "#include <%s>\n\n" header);

    let func_records = ref [] in
    let wp_wrappers = ref [] in
    let eva_cases = ref [] in
    let eva_case_id = ref 0 in

    (* Collect and sort functions deterministically by name *)
    let all_kfs = ref [] in
    Globals.Functions.iter (fun kf -> all_kfs := kf :: !all_kfs);
    let sorted_kfs =
      List.sort (fun a b -> String.compare (Kernel_function.get_name a) (Kernel_function.get_name b)) !all_kfs
    in

    List.iter
      (fun kf ->
        let vi = Kernel_function.get_vi kf in
        let name = vi.vname in
        let loc = Kernel_function.get_location kf in
        if
          (not (Kernel_function.is_definition kf))
          && (not (starts_with ~prefix:"__fc_" name))
          && (not (starts_with ~prefix:"__builtin_" name))
          && loc_matches_header header loc
        then begin
          let spec = Annotations.funspec kf in
          let has_spec = Annotations.has_funspec kf && spec_is_non_empty spec in
          let formals = Kernel_function.get_formals kf in
          let formal_names = List.map (fun (v : varinfo) -> v.vname) formals in
          let ret_t, _, is_variadic, _ = Cil.splitFunctionTypeVI vi in
          let is_noreturn = has_noreturn_attr vi in
          let term_false = spec_terminates_false spec in
          let def_bhv = default_behavior_opt spec in
          let def_exits_only =
            match def_bhv with
            | Some b -> behavior_exits_only b
            | None -> false
          in
          let missing_assigns =
            has_spec
            && (not is_noreturn)
            && (not term_false)
            && (not def_exits_only)
            &&
            (match def_bhv with
             | Some b -> b.b_assigns = WritesAny && List.for_all (fun bh -> bh.b_assigns = WritesAny) spec.spec_behavior
             | None -> true)
          in

          (* Static AST checks on this function's spec *)
          if has_spec then begin
            List.iter
              (fun rng ->
                static_findings :=
                  {
                    kind = "unbounded_range_in_spec";
                    symbol = name;
                    loc = loc_s loc;
                    detail = Printf.sprintf "unbounded range '%s' in contract of '%s'" rng name;
                  }
                  :: !static_findings)
              (find_unbounded_ranges_in_spec spec);
            List.iter
              (fun detail ->
                static_findings :=
                  { kind = "assigns_from_fc_global_addr"; symbol = name; loc = loc_s loc; detail }
                  :: !static_findings)
              (find_assigns_from_fc_global_addr formal_names spec);
            if missing_assigns then
              static_findings :=
                {
                  kind = "missing_assigns_on_spec";
                  symbol = name;
                  loc = loc_s loc;
                  detail = Printf.sprintf "specified function '%s' has WritesAny (missing assigns clause)" name;
                }
                :: !static_findings
          end;

          (* WP Vacuity harness generation *)
          let wp_eligible =
            has_spec
            && (not is_variadic)
            && (not is_noreturn)
            && (not term_false)
            && (not def_exits_only)
            && (not (has_long_double_inner ret_t))
            && List.for_all (fun (v : varinfo) -> not (has_unsupported_wp_type v.vtype)) formals
          in
          let wp_count = ref 0 in
          if wp_eligible then begin
            (* Temporarily rename formals to __p_0, __p_1, ... to avoid ACSL keyword
               collisions (e.g. `set` in signal.h) and function-name shadowing
               (e.g. `pthread_once` in pthread.h). *)
            let orig_names = List.map (fun (v : varinfo) -> (v, v.vname)) formals in
            let safe_names =
              List.mapi
                (fun idx (v : varinfo) ->
                  let safe = Printf.sprintf "__p_%d" idx in
                  v.vname <- safe;
                  (match v.vlogic_var_assoc with
                   | Some lv -> lv.lv_name <- safe
                   | None -> ());
                  safe)
                formals
            in
            let def_reqs =
              match def_bhv with
              | Some b ->
                List.filter_map
                  (fun ip ->
                    let p = ip.ip_content.tp_statement in
                    if pred_has_forbidden_caller_construct p then None else Some (pred_s p))
                  b.b_requires
              | None -> []
            in
            let params_s =
              match formals with
              | [] -> "void"
              | fs -> String.concat ", " (List.map clean_param_decl fs)
            in
            let args_s = String.concat ", " safe_names in
            let call_stmt =
              if (Ast_types.C.unroll ret_t).tnode = TVoid then Printf.sprintf "  %s(%s);" name args_s
              else Printf.sprintf "  (void)%s(%s);" name args_s
            in
            let emit_wrapper wname bhv_label reqs =
              incr wp_count;
              let contract =
                match reqs with
                | [] -> ""
                | rs ->
                  let lines = List.map (fun r -> "  requires " ^ r ^ ";") rs in
                  "/*@\n" ^ String.concat "\n" lines ^ "\n*/\n"
              in
              Buffer.add_string wp_buf
                (Printf.sprintf
                   "%svoid %s(%s) {\n  /*@ check pre_unsat: \\false; */\n%s\n  /*@ check post_unsat: \\false; */\n}\n\n"
                   contract wname params_s call_stmt);
              wp_wrappers :=
                J.obj
                  [
                    ("wrapper", J.str wname);
                    ("func", J.str name);
                    ("behavior", J.str bhv_label);
                    ("loc", J.str (loc_s loc));
                  ]
                :: !wp_wrappers
            in
            emit_wrapper ("__fc_audit_call_" ^ sanitize_ident name) "default" def_reqs;
            List.iter
              (fun bhv ->
                if bhv.b_name <> Cil.default_behavior_name && not (behavior_exits_only bhv) then begin
                  let extra_assumes =
                    List.filter_map
                      (fun ip ->
                        let p = ip.ip_content.tp_statement in
                        if pred_has_forbidden_caller_construct p || pred_is_true p then None
                        else Some (pred_s p))
                      bhv.b_assumes
                  in
                  let extra_reqs =
                    List.filter_map
                      (fun ip ->
                        let p = ip.ip_content.tp_statement in
                        if pred_has_forbidden_caller_construct p || pred_is_true p then None
                        else Some (pred_s p))
                      bhv.b_requires
                  in
                  let wname =
                    Printf.sprintf "__fc_audit_bhv_%s_%s" (sanitize_ident name)
                      (sanitize_ident bhv.b_name)
                  in
                  emit_wrapper wname bhv.b_name (def_reqs @ extra_assumes @ extra_reqs)
                end)
              spec.spec_behavior;
            List.iter
              (fun (v, old_name) ->
                v.vname <- old_name;
                match v.vlogic_var_assoc with
                | Some lv -> lv.lv_name <- old_name
                | None -> ())
              orig_names
          end;

          (* Eva Call-Feasibility harness generation *)
          let eva_ret_ok =
            match (Ast_types.C.unroll ret_t).tnode with
            | TComp ci -> Option.is_some ci.cfields
            | _ -> true
          in
          let eva_eligible =
            has_spec
            && (not is_variadic)
            && (not is_noreturn)
            && (not term_false)
            && (not def_exits_only)
            && eva_ret_ok
          in
          let eva_count = ref 0 in
          if eva_eligible then begin
            let cid = !eva_case_id in
            match build_eva_case ~case_id:cid ~func_name:name ~formals ~set_fnptr_field:false with
            | None -> ()
            | Some (block, has_fnptr_struct, has_outptr_match) ->
              incr eva_case_id;
              incr eva_count;
              Buffer.add_string eva_cases_buf block;
              eva_cases :=
                J.obj
                  [
                    ("case_id", J.int cid);
                    ("func", J.str name);
                    ("variant", J.str "zero_init");
                    ("has_outptr_match", J.bool has_outptr_match);
                    ("loc", J.str (loc_s loc));
                  ]
                :: !eva_cases;
              if has_fnptr_struct then begin
                let cid2 = !eva_case_id in
                match build_eva_case ~case_id:cid2 ~func_name:name ~formals ~set_fnptr_field:true with
                | None -> ()
                | Some (block2, _, has_outptr_match2) ->
                  incr eva_case_id;
                  incr eva_count;
                  Buffer.add_string eva_cases_buf block2;
                  eva_cases :=
                    J.obj
                      [
                        ("case_id", J.int cid2);
                        ("func", J.str name);
                        ("variant", J.str "nonnull_fnptr");
                        ("has_outptr_match", J.bool has_outptr_match2);
                        ("loc", J.str (loc_s loc));
                      ]
                    :: !eva_cases
              end
          end;

          func_records :=
            J.obj
              [
                ("name", J.str name);
                ("loc", J.str (loc_s loc));
                ("line", J.int (line_of_loc loc));
                ("has_spec", J.bool has_spec);
                ("is_variadic", J.bool is_variadic);
                ("is_noreturn", J.bool (is_noreturn || term_false || def_exits_only));
                ("wp_wrappers", J.int !wp_count);
                ("eva_cases", J.int !eva_count);
              ]
            :: !func_records
        end)
      sorted_kfs;

    (* Write WP harness *)
    (match wp_out_opt with
     | Some p when String.trim p <> "" ->
       let oc = open_out_bin (String.trim p) in
       Buffer.output_buffer oc wp_buf;
       close_out oc
     | _ -> ());

    (* Write Eva harness *)
    (match eva_out_opt with
     | Some p when String.trim p <> "" ->
       let eva_full = Buffer.create (Buffer.length eva_cases_buf + 512) in
       Buffer.add_string eva_full (Printf.sprintf "/* Auto-generated Eva feasibility harness for <%s> */\n" header);
       Buffer.add_string eva_full "#include <__fc_builtin.h>\n#include <stddef.h>\n#include <stdio.h>\n";
       if header <> "stdio.h" && header <> "stddef.h" then
         Buffer.add_string eva_full (Printf.sprintf "#include <%s>\n" header);
       Buffer.add_string eva_full "\nstatic void __fc_audit_dummy_void_int(int __s) { (void)__s; }\n\n";
       Buffer.add_string eva_full "void main(int __sel) {\n  switch (__sel) {\n";
       Buffer.add_buffer eva_full eva_cases_buf;
       Buffer.add_string eva_full "  default: break;\n  }\n}\n";
       let oc = open_out_bin (String.trim p) in
       Buffer.output_buffer oc eva_full;
       close_out oc
     | _ -> ());

    (* Write metadata JSON *)
    let finding_json f =
      J.obj
        [
          ("kind", J.str f.kind);
          ("symbol", J.str f.symbol);
          ("loc", J.str f.loc);
          ("detail", J.str f.detail);
        ]
    in
    let doc =
      J.obj
        [
          ("schema_version", J.int 1);
          ("header", J.str header);
          ("functions", J.list (List.rev !func_records));
          ("static_findings", J.list (List.map finding_json (List.rev !static_findings)));
          ("wp_wrappers", J.list (List.rev !wp_wrappers));
          ("eva_cases", J.list (List.rev !eva_cases));
        ]
    in
    let oc = open_out_bin meta_out in
    output_string oc doc;
    output_char oc '\n';
    close_out oc

let () = Boot.Main.extend run
