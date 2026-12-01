(* Adaptive WP Prover Scheduler — Native Frama-C 34.0~beta -load-module Plugin.
 *
 * Implements Contracts A, B, and C:
 *   - WP_SCHED_MODE=features : extract 21 Contract B numeric AST features per non-Qed goal
 *   - WP_SCHED_MODE=collect  : extract features + run ProverWhy3.prove sequentially (procs=1)
 *                              for each prover in WP_SCHED_PROVERS, capturing wall_s via
 *                              Unix.gettimeofday () (including Unknown latency)
 *   - WP_SCHED_MODE=run      : parse Contract C policy.json, select per-goal schedule via
 *                              decision tree, execute on Task.server ~procs:WP_SCHED_PROCS
 *                              with exact early-Unknown/Failed budget rollover
 *
 * Compiled with:
 *   ocamlfind ocamlopt -shared -alert -deprecated -w -a \
 *     -package frama-c.kernel,frama-c-wp.core,why3,unix \
 *     wp_sched_probe.ml -o wp_sched_probe.cmxs
 *)

open Frama_c_kernel
open Wp

(* -------------------------------------------------------------------------- *)
(* --- Minimal JSON Writer & Zero-Dep RFC 8259 JSON Parser                --- *)
(* -------------------------------------------------------------------------- *)

type json =
  | JNull
  | JBool of bool
  | JInt of int
  | JFloat of float
  | JStr of string
  | JArr of json list
  | JObj of (string * json) list

let json_escape s =
  let b = Buffer.create (String.length s + 8) in
  String.iter
    (fun c ->
       match c with
       | '"' -> Buffer.add_string b "\\\""
       | '\\' -> Buffer.add_string b "\\\\"
       | '\n' -> Buffer.add_string b "\\n"
       | '\r' -> Buffer.add_string b "\\r"
       | '\t' -> Buffer.add_string b "\\t"
       | c when Char.code c < 0x20 ->
         Buffer.add_string b (Printf.sprintf "\\u%04x" (Char.code c))
       | c -> Buffer.add_char b c)
    s;
  Buffer.contents b

let format_float_json f =
  if not (Float.is_finite f) then "0.0"
  else
    let s = Printf.sprintf "%.6g" f in
    if String.contains s '.' || String.contains s 'e' || String.contains s 'E'
    then s
    else s ^ ".0"

let rec write_json b = function
  | JNull -> Buffer.add_string b "null"
  | JBool v -> Buffer.add_string b (if v then "true" else "false")
  | JInt i -> Buffer.add_string b (string_of_int i)
  | JFloat f -> Buffer.add_string b (format_float_json f)
  | JStr s ->
    Buffer.add_char b '"';
    Buffer.add_string b (json_escape s);
    Buffer.add_char b '"'
  | JArr items ->
    Buffer.add_char b '[';
    List.iteri
      (fun i x ->
         if i > 0 then Buffer.add_char b ',';
         write_json b x)
      items;
    Buffer.add_char b ']'
  | JObj fields ->
    Buffer.add_char b '{';
    List.iteri
      (fun i (k, v) ->
         if i > 0 then Buffer.add_char b ',';
         write_json b (JStr k);
         Buffer.add_char b ':';
         write_json b v)
      fields;
    Buffer.add_char b '}'

let json_to_string j =
  let b = Buffer.create 512 in
  write_json b j;
  Buffer.contents b

(* Recursive-descent JSON parser for Contract C policy.json *)

exception Json_error of string

type parser_state = {
  src : string;
  len : int;
  mutable pos : int;
}

let skip_ws p =
  while
    p.pos < p.len
    &&
    match p.src.[p.pos] with
    | ' ' | '\t' | '\n' | '\r' -> true
    | _ -> false
  do
    p.pos <- p.pos + 1
  done

let peek p =
  skip_ws p;
  if p.pos < p.len then Some p.src.[p.pos] else None

let expect_char p expected =
  skip_ws p;
  if p.pos >= p.len || p.src.[p.pos] <> expected then
    raise
      (Json_error
         (Printf.sprintf "Expected '%c' at offset %d" expected p.pos));
  p.pos <- p.pos + 1

let parse_hex4 p =
  if p.pos + 4 > p.len then
    raise (Json_error "Truncated \\u escape in JSON string");
  let hex = String.sub p.src p.pos 4 in
  p.pos <- p.pos + 4;
  match int_of_string_opt ("0x" ^ hex) with
  | Some code -> code
  | None -> raise (Json_error ("Invalid \\u escape: " ^ hex))

let parse_string p =
  expect_char p '"';
  let b = Buffer.create 32 in
  let rec loop () =
    if p.pos >= p.len then raise (Json_error "Unterminated JSON string");
    let c = p.src.[p.pos] in
    p.pos <- p.pos + 1;
    match c with
    | '"' -> Buffer.contents b
    | '\\' ->
      if p.pos >= p.len then raise (Json_error "Unterminated escape");
      let esc = p.src.[p.pos] in
      p.pos <- p.pos + 1;
      (match esc with
       | '"' -> Buffer.add_char b '"'
       | '\\' -> Buffer.add_char b '\\'
       | '/' -> Buffer.add_char b '/'
       | 'b' -> Buffer.add_char b '\b'
       | 'f' -> Buffer.add_char b '\012'
       | 'n' -> Buffer.add_char b '\n'
       | 'r' -> Buffer.add_char b '\r'
       | 't' -> Buffer.add_char b '\t'
       | 'u' ->
         let code = parse_hex4 p in
         if code < 0x80 then Buffer.add_char b (Char.chr code)
         else if code < 0x800 then begin
           Buffer.add_char b (Char.chr (0xC0 lor (code lsr 6)));
           Buffer.add_char b (Char.chr (0x80 lor (code land 0x3F)))
         end else begin
           Buffer.add_char b (Char.chr (0xE0 lor (code lsr 12)));
           Buffer.add_char b (Char.chr (0x80 lor ((code lsr 6) land 0x3F)));
           Buffer.add_char b (Char.chr (0x80 lor (code land 0x3F)))
         end
       | _ ->
         raise (Json_error (Printf.sprintf "Invalid escape '\\%c'" esc)));
      loop ()
    | _ ->
      Buffer.add_char b c;
      loop ()
  in
  loop ()

let parse_literal p lit value =
  skip_ws p;
  let n = String.length lit in
  if p.pos + n <= p.len && String.sub p.src p.pos n = lit then begin
    p.pos <- p.pos + n;
    value
  end else
    raise (Json_error (Printf.sprintf "Expected '%s' at offset %d" lit p.pos))

let parse_number p =
  skip_ws p;
  let start = p.pos in
  let is_float = ref false in
  if p.pos < p.len && p.src.[p.pos] = '-' then p.pos <- p.pos + 1;
  while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
    p.pos <- p.pos + 1
  done;
  if p.pos < p.len && p.src.[p.pos] = '.' then begin
    is_float := true;
    p.pos <- p.pos + 1;
    while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
      p.pos <- p.pos + 1
    done
  end;
  if p.pos < p.len && (p.src.[p.pos] = 'e' || p.src.[p.pos] = 'E') then begin
    is_float := true;
    p.pos <- p.pos + 1;
    if p.pos < p.len && (p.src.[p.pos] = '+' || p.src.[p.pos] = '-') then
      p.pos <- p.pos + 1;
    while p.pos < p.len && p.src.[p.pos] >= '0' && p.src.[p.pos] <= '9' do
      p.pos <- p.pos + 1
    done
  end;
  if p.pos = start then
    raise (Json_error (Printf.sprintf "Expected number at offset %d" start));
  let tok = String.sub p.src start (p.pos - start) in
  if !is_float then
    match float_of_string_opt tok with
    | Some f -> JFloat f
    | None -> raise (Json_error ("Invalid float: " ^ tok))
  else
    match int_of_string_opt tok with
    | Some i -> JInt i
    | None ->
      match float_of_string_opt tok with
      | Some f -> JFloat f
      | None -> raise (Json_error ("Invalid number: " ^ tok))

let rec parse_value p =
  match peek p with
  | None -> raise (Json_error "Unexpected end of JSON input")
  | Some '"' -> JStr (parse_string p)
  | Some '{' -> parse_object p
  | Some '[' -> parse_array p
  | Some 't' -> parse_literal p "true" (JBool true)
  | Some 'f' -> parse_literal p "false" (JBool false)
  | Some 'n' -> parse_literal p "null" JNull
  | Some ('-' | '0' .. '9') -> parse_number p
  | Some c ->
    raise (Json_error (Printf.sprintf "Unexpected char '%c' at offset %d" c p.pos))

and parse_array p =
  expect_char p '[';
  match peek p with
  | Some ']' ->
    p.pos <- p.pos + 1;
    JArr []
  | _ ->
    let rec loop acc =
      let v = parse_value p in
      match peek p with
      | Some ',' ->
        p.pos <- p.pos + 1;
        loop (v :: acc)
      | Some ']' ->
        p.pos <- p.pos + 1;
        JArr (List.rev (v :: acc))
      | _ -> raise (Json_error (Printf.sprintf "Expected ',' or ']' at %d" p.pos))
    in
    loop []

and parse_object p =
  expect_char p '{';
  match peek p with
  | Some '}' ->
    p.pos <- p.pos + 1;
    JObj []
  | _ ->
    let rec loop acc =
      let k = parse_string p in
      expect_char p ':';
      let v = parse_value p in
      match peek p with
      | Some ',' ->
        p.pos <- p.pos + 1;
        loop ((k, v) :: acc)
      | Some '}' ->
        p.pos <- p.pos + 1;
        JObj (List.rev ((k, v) :: acc))
      | _ -> raise (Json_error (Printf.sprintf "Expected ',' or '}' at %d" p.pos))
    in
    loop []

let parse_json_string s =
  let p = { src = s; len = String.length s; pos = 0 } in
  let v = parse_value p in
  skip_ws p;
  if p.pos <> p.len then
    raise (Json_error (Printf.sprintf "Trailing data at offset %d" p.pos));
  v

let parse_json_file path =
  let ic = open_in_bin path in
  let len = in_channel_length ic in
  let buf = really_input_string ic len in
  close_in ic;
  parse_json_string buf

(* -------------------------------------------------------------------------- *)
(* --- String & Substring Helpers                                         --- *)
(* -------------------------------------------------------------------------- *)

let has_prefix prefix s =
  let lp = String.length prefix in
  String.length s >= lp && String.sub s 0 lp = prefix

let contains_sub hay needle =
  let lh = String.length hay in
  let ln = String.length needle in
  if ln = 0 then true
  else if ln > lh then false
  else
    let rec loop i =
      if i + ln > lh then false
      else if String.sub hay i ln = needle then true
      else loop (i + 1)
    in
    loop 0

(* -------------------------------------------------------------------------- *)
(* --- Contract B Goal Kind Classification (Pinned 12-Entry Table)        --- *)
(* -------------------------------------------------------------------------- *)

(* Pinned mapping:
 *   other:0, rte_overflow:1, rte_mem_access:2, rte_shift:3,
 *   loop_inv_est:4, loop_inv_pres:5, loop_variant:6, ensures:7,
 *   assigns:8, assert:9, call_requires:10, lemma:11
 *)
let goal_kind_id_of_name = function
  | "other" -> 0
  | "rte_overflow" -> 1
  | "rte_mem_access" -> 2
  | "rte_shift" -> 3
  | "loop_inv_est" -> 4
  | "loop_inv_pres" -> 5
  | "loop_variant" -> 6
  | "ensures" -> 7
  | "assigns" -> 8
  | "assert" -> 9
  | "call_requires" -> 10
  | "lemma" -> 11
  | _ -> 0

let classify_rte_names names =
  let low_names = List.map String.lowercase_ascii names in
  let any_contains sub = List.exists (fun s -> contains_sub s sub) low_names in
  if any_contains "shift" then Some "rte_shift"
  else if
    any_contains "mem_access"
    || any_contains "index_bound"
    || any_contains "pointer_call"
    || any_contains "initialization"
    || any_contains "dangling"
  then Some "rte_mem_access"
  else if
    any_contains "overflow"
    || any_contains "downcast"
    || any_contains "division_by_zero"
    || any_contains "float_to_int"
    || any_contains "is_nan"
  then Some "rte_overflow"
  else None

let classify_goal_kind (wpo : Wpo.t) : string * int =
  let pid = wpo.Wpo.po_pid in
  let lbl = WpPropId.label_of_prop_id pid in
  let prop = Wpo.get_property wpo in
  let kind =
    if WpPropId.is_assigns pid then "assigns"
    else if Option.is_some (WpPropId.is_loop_preservation pid) then "loop_inv_pres"
    else if has_prefix "Establishment" lbl then "loop_inv_est"
    else if has_prefix "Preservation" lbl then "loop_inv_pres"
    else if
      has_prefix "Decreasing" lbl
      || has_prefix "Positive" lbl
      || has_prefix "Relation" lbl
      || has_prefix "Decreases" lbl
    then "loop_variant"
    else if has_prefix "Precondition for" lbl then "call_requires"
    else if has_prefix "Function assigns" lbl || has_prefix "Exit assigns" lbl then
      "assigns"
    else
      match prop with
      | Property.IPLemma _ -> "lemma"
      | Property.IPAssigns _ | Property.IPFrom _ | Property.IPAllocation _ -> "assigns"
      | Property.IPDecrease _ -> "loop_variant"
      | Property.IPPropertyInstance { ii_ip; _ } ->
        if WpPropId.is_requires ii_ip then "call_requires" else "other"
      | Property.IPPredicate { ip_kind = Property.PKEnsures _; _ } -> "ensures"
      | Property.IPPredicate { ip_kind = Property.PKRequires _; _ } -> "call_requires"
      | Property.IPCodeAnnot { ica_ca; _ } ->
        (match ica_ca.Cil_types.annot_content with
         | Cil_types.AInvariant _ -> "loop_inv_pres"
         | Cil_types.AVariant _ -> "loop_variant"
         | Cil_types.AAssigns _ -> "assigns"
         | Cil_types.AAssert _ ->
           let names = Property.get_names prop in
           (match classify_rte_names names with
            | Some rte -> rte
            | None ->
              (* Also check gid/label for RTE markers when names are stripped *)
              (match classify_rte_names [ wpo.Wpo.po_gid; wpo.Wpo.po_sid ] with
               | Some rte -> rte
               | None -> "assert"))
         | _ -> "other")
      | _ -> "other"
  in
  (kind, goal_kind_id_of_name kind)

let unit_of_wpo (wpo : Wpo.t) : string =
  try
    let loc = Property.location (Wpo.get_property wpo) in
    let path = Filepath.to_string_abs (Fileloc.path loc) in
    let base = Filename.basename path in
    if base = "" || base = "." || base = "/" then "unknown" else base
  with _ -> "unknown"

(* -------------------------------------------------------------------------- *)
(* --- Direct WP AST Feature Extractor (21 Numeric Features, DAG Memo)    --- *)
(* -------------------------------------------------------------------------- *)

(* Cached classification of Lang.lfun symbols -> bitmask *)
let flag_bitvec = 1
let flag_float = 2
let flag_nonlin = 4
let flag_mem = 8
let flag_havoc = 16

module FunTbl = Hashtbl.Make (Lang.Fun)
module AdtTbl = Hashtbl.Make (Lang.ADT)

let fun_flag_cache : int FunTbl.t = FunTbl.create 256
let adt_float_cache : bool AdtTbl.t = AdtTbl.create 64

let compute_fun_flags (f : Lang.lfun) : int =
  let fname = Lang.Fun.fullname f in
  let sname = Lang.Fun.name f in
  let flags = ref 0 in
  (* Bitwise & modular bitvector conversions (explicitly excluding is_uint/is_sint range preds) *)
  if
    has_prefix "frama_c_wp.cbits." fname
    || has_prefix "frama_c_wp.cint.Cint.to_uint" fname
    || has_prefix "frama_c_wp.cint.Cint.to_sint" fname
    || has_prefix "bv." fname
    || (match sname with
        | "land" | "lor" | "lxor" | "lnot" | "lsl" | "lsr" | "bit_test" | "bit_testb" ->
          true
        | _ -> false)
  then flags := !flags lor flag_bitvec;
  (* Floating-point and real-number symbols *)
  if
    has_prefix "frama_c_wp.cfloat." fname
    || has_prefix "frama_c_wp.cmath." fname
    || has_prefix "ieee_float." fname
    || has_prefix "real." fname
    || contains_sub fname "Cfloat"
    || contains_sub fname "Cmath"
  then flags := !flags lor flag_float;
  (* Nonlinear arithmetic symbols *)
  if
    has_prefix "int.ComputerDivision." fname
    || has_prefix "int.EuclideanDivision." fname
    || has_prefix "int.Power." fname
    || (match sname with
        | "cdiv" | "cmod" | "ediv" | "emod" -> true
        | _ -> false)
  then flags := !flags lor flag_nonlin;
  (* WP memory model symbols *)
  if
    has_prefix "frama_c_wp.memaddr." fname
    || has_prefix "frama_c_wp.memory." fname
    || has_prefix "frama_c_wp.membytes." fname
    || has_prefix "frama_c_wp.memregion." fname
    || (match sname with
        | "shift" | "base" | "offset" | "region" | "separated" | "included"
        | "valid_rd" | "valid_rw" | "valid_obj" | "invalid" | "linked"
        | "havoc" | "eqmem" | "memcpy" | "framed" | "sconst" | "scinit"
        | "binit" | "addr_lt" | "addr_le" ->
          true
        | _ -> false)
  then flags := !flags lor flag_mem;
  (* Havoc / range-assigns memory effects (MemMemory.f_memcpy / havoc) *)
  if
    fname = "frama_c_wp.memory.Memory.memcpy"
    || fname = "frama_c_wp.membytes.MemBytes.memcpy"
    || sname = "havoc"
    || sname = "memcpy"
    || contains_sub (String.lowercase_ascii sname) "havoc"
  then flags := !flags lor flag_havoc;
  !flags

let get_fun_flags (f : Lang.lfun) : int =
  match FunTbl.find_opt fun_flag_cache f with
  | Some fl -> fl
  | None ->
    let fl = compute_fun_flags f in
    FunTbl.add fun_flag_cache f fl;
    fl

let adt_is_float (a : Lang.adt) : bool =
  match AdtTbl.find_opt adt_float_cache a with
  | Some v -> v
  | None ->
    let name = Lang.ADT.fullname a in
    let v =
      has_prefix "frama_c_wp.cfloat." name
      || has_prefix "ieee_float." name
      || contains_sub name "Cfloat"
    in
    AdtTbl.add adt_float_cache a v;
    v

let rec tau_is_float (tau : Lang.tau) : bool =
  match tau with
  | Qed.Logic.Real -> true
  | Qed.Logic.Data (adt, args) ->
    adt_is_float adt || List.exists tau_is_float args
  | Qed.Logic.Array (k, v) -> tau_is_float k || tau_is_float v
  | Qed.Logic.Prop | Qed.Logic.Bool | Qed.Logic.Int | Qed.Logic.Tvar _ -> false

let is_const_num (t : Lang.F.term) : bool =
  match Lang.F.repr t with
  | Qed.Logic.Kint _ | Qed.Logic.Kreal _ -> true
  | _ -> false

type feature_vec = {
  hyp_steps : int;
  ast_nodes : int;
  max_depth : int;
  branch_steps : int;
  let_eq_count : int;
  forall_count : int;
  exists_count : int;
  max_quant_depth : int;
  quant_in_goal : int;
  lin_arith_ops : int;
  nonlin_arith_ops : int;
  float_ops : int;
  bitvec_ops : int;
  mem_ops : int;
  array_ops : int;
  havoc_count : int;
  has_bitvec : int;
  has_float : int;
  has_nonlinear : int;
  goal_kind_id : int;
  qed_time_ms : float;
}

type walk_acc = {
  visited : (int, int * int) Hashtbl.t; (* QED.id -> (sub_depth, sub_quant_depth) *)
  max_nodes : int;
  mutable hyp_steps : int;
  mutable ast_nodes : int;
  mutable max_depth : int;
  mutable branch_steps : int;
  mutable let_eq_count : int;
  mutable forall_count : int;
  mutable exists_count : int;
  mutable max_quant_depth : int;
  mutable lin_arith_ops : int;
  mutable nonlin_arith_ops : int;
  mutable float_ops : int;
  mutable bitvec_ops : int;
  mutable mem_ops : int;
  mutable array_ops : int;
  mutable havoc_count : int;
}

let rec walk_term (st : walk_acc) (depth_guard : int) (t : Lang.F.term) : int * int =
  let tid = Lang.F.QED.id t in
  match Hashtbl.find_opt st.visited tid with
  | Some cached -> cached
  | None ->
    if st.ast_nodes >= st.max_nodes || depth_guard <= 0 then (1, 0)
    else begin
      st.ast_nodes <- st.ast_nodes + 1;
      (* Insert sentinel to avoid cycles on any unexpected sharing *)
      Hashtbl.replace st.visited tid (1, 0);
      let next_guard = depth_guard - 1 in
      let walk_list es =
        List.fold_left
          (fun (md, mq) e ->
             let d, q = walk_term st next_guard e in
             (max md d, max mq q))
          (0, 0) es
      in
      let walk2 a b =
        let d1, q1 = walk_term st next_guard a in
        let d2, q2 = walk_term st next_guard b in
        (max d1 d2, max q1 q2)
      in
      let walk3 a b c =
        let d1, q1 = walk_term st next_guard a in
        let d2, q2 = walk_term st next_guard b in
        let d3, q3 = walk_term st next_guard c in
        (max d1 (max d2 d3), max q1 (max q2 q3))
      in
      let res =
        match Lang.F.repr t with
        | Qed.Logic.True | Qed.Logic.False | Qed.Logic.Kint _ | Qed.Logic.Bvar _ ->
          (1, 0)
        | Qed.Logic.Kreal _ ->
          st.float_ops <- st.float_ops + 1;
          (1, 0)
        | Qed.Logic.Fvar v ->
          if tau_is_float (Lang.F.tau_of_var v) then
            st.float_ops <- st.float_ops + 1;
          (1, 0)
        | Qed.Logic.Times (_, e) ->
          if Lang.F.is_real t then st.float_ops <- st.float_ops + 1
          else st.lin_arith_ops <- st.lin_arith_ops + 1;
          let d, q = walk_term st next_guard e in
          (1 + d, q)
        | Qed.Logic.Add es ->
          if Lang.F.is_real t then st.float_ops <- st.float_ops + 1
          else st.lin_arith_ops <- st.lin_arith_ops + 1;
          let d, q = walk_list es in
          (1 + d, q)
        | Qed.Logic.Mul es ->
          let non_const =
            List.fold_left
              (fun acc e -> if is_const_num e then acc else acc + 1)
              0 es
          in
          let is_r = Lang.F.is_real t in
          if is_r then st.float_ops <- st.float_ops + 1;
          if non_const >= 2 then st.nonlin_arith_ops <- st.nonlin_arith_ops + 1
          else if not is_r then st.lin_arith_ops <- st.lin_arith_ops + 1;
          let d, q = walk_list es in
          (1 + d, q)
        | Qed.Logic.Div (a, b) | Qed.Logic.Mod (a, b) ->
          if Lang.F.is_real t then st.float_ops <- st.float_ops + 1;
          st.nonlin_arith_ops <- st.nonlin_arith_ops + 1;
          let d, q = walk2 a b in
          (1 + d, q)
        | Qed.Logic.Eq (a, b) ->
          st.let_eq_count <- st.let_eq_count + 1;
          let d, q = walk2 a b in
          (1 + d, q)
        | Qed.Logic.Neq (a, b) | Qed.Logic.Leq (a, b) | Qed.Logic.Lt (a, b) ->
          if Lang.F.is_real a || Lang.F.is_real b then
            st.float_ops <- st.float_ops + 1;
          let d, q = walk2 a b in
          (1 + d, q)
        | Qed.Logic.Aget (a, b) ->
          st.array_ops <- st.array_ops + 1;
          let d, q = walk2 a b in
          (1 + d, q)
        | Qed.Logic.Aset (a, b, c) ->
          st.array_ops <- st.array_ops + 1;
          let d, q = walk3 a b c in
          (1 + d, q)
        | Qed.Logic.Acst (_, v) ->
          st.array_ops <- st.array_ops + 1;
          let d, q = walk_term st next_guard v in
          (1 + d, q)
        | Qed.Logic.Rget (e, _) ->
          let d, q = walk_term st next_guard e in
          (1 + d, q)
        | Qed.Logic.Rdef fields ->
          let d, q =
            List.fold_left
              (fun (md, mq) (_, e) ->
                 let d, q = walk_term st next_guard e in
                 (max md d, max mq q))
              (0, 0) fields
          in
          (1 + d, q)
        | Qed.Logic.And es | Qed.Logic.Or es ->
          let d, q = walk_list es in
          (1 + d, q)
        | Qed.Logic.Not e ->
          let d, q = walk_term st next_guard e in
          (1 + d, q)
        | Qed.Logic.Imply (es, e) ->
          let d1, q1 = walk_list es in
          let d2, q2 = walk_term st next_guard e in
          (1 + max d1 d2, max q1 q2)
        | Qed.Logic.If (c, a, b) ->
          let d, q = walk3 c a b in
          (1 + d, q)
        | Qed.Logic.Fun (f, args) ->
          let fl = get_fun_flags f in
          if fl land flag_bitvec <> 0 then st.bitvec_ops <- st.bitvec_ops + 1;
          if fl land flag_float <> 0 then st.float_ops <- st.float_ops + 1;
          if fl land flag_nonlin <> 0 then
            st.nonlin_arith_ops <- st.nonlin_arith_ops + 1;
          if fl land flag_mem <> 0 then st.mem_ops <- st.mem_ops + 1;
          if fl land flag_havoc <> 0 then st.havoc_count <- st.havoc_count + 1;
          let d, q = walk_list args in
          (1 + d, q)
        | Qed.Logic.Apply (e, args) ->
          let d1, q1 = walk_term st next_guard e in
          let d2, q2 = walk_list args in
          (1 + max d1 d2, max q1 q2)
        | Qed.Logic.Bind (binder, _, lc_body) ->
          let body = Lang.F.QED.lc_repr lc_body in
          let d, q = walk_term st next_guard body in
          (match binder with
           | Qed.Logic.Forall ->
             st.forall_count <- st.forall_count + 1;
             (1 + d, 1 + q)
           | Qed.Logic.Exists ->
             st.exists_count <- st.exists_count + 1;
             (1 + d, 1 + q)
           | Qed.Logic.Lambda -> (1 + d, q))
      in
      Hashtbl.replace st.visited tid res;
      res
    end

let walk_pred st p = walk_term st 4096 (Lang.F.e_prop p)

let rec walk_sequence (st : walk_acc) (seq : Conditions.sequence) : unit =
  Conditions.iter
    (fun step ->
       st.hyp_steps <- st.hyp_steps + 1;
       match step.Conditions.condition with
       | Conditions.Type p
       | Conditions.Have p
       | Conditions.When p
       | Conditions.Core p
       | Conditions.Init p ->
         let d, q = walk_pred st p in
         if d > st.max_depth then st.max_depth <- d;
         if q > st.max_quant_depth then st.max_quant_depth <- q
       | Conditions.Branch (p, s1, s2) ->
         st.branch_steps <- st.branch_steps + 1;
         let d, q = walk_pred st p in
         if d > st.max_depth then st.max_depth <- d;
         if q > st.max_quant_depth then st.max_quant_depth <- q;
         walk_sequence st s1;
         walk_sequence st s2
       | Conditions.Either seqs ->
         st.branch_steps <- st.branch_steps + 1;
         List.iter (walk_sequence st) seqs
       | Conditions.State _ -> ()
       | Conditions.Probe (_, t) ->
         let d, q = walk_term st 4096 t in
         if d > st.max_depth then st.max_depth <- d;
         if q > st.max_quant_depth then st.max_quant_depth <- q)
    seq

let extract_features (wpo : Wpo.t) (seq : Conditions.sequent) :
    string * feature_vec * float =
  let t0 = Unix.gettimeofday () in
  let goal_kind, goal_kind_id = classify_goal_kind wpo in
  let qed_time_s = Wpo.qed_time wpo in
  let st =
    {
      visited = Hashtbl.create 128;
      max_nodes = 200_000;
      hyp_steps = 0;
      ast_nodes = 0;
      max_depth = 0;
      branch_steps = 0;
      let_eq_count = 0;
      forall_count = 0;
      exists_count = 0;
      max_quant_depth = 0;
      lin_arith_ops = 0;
      nonlin_arith_ops = 0;
      float_ops = 0;
      bitvec_ops = 0;
      mem_ops = 0;
      array_ops = 0;
      havoc_count = 0;
    }
  in
  walk_sequence st (fst seq);
  let gd, gqd = walk_pred st (snd seq) in
  if gd > st.max_depth then st.max_depth <- gd;
  if gqd > st.max_quant_depth then st.max_quant_depth <- gqd;
  let fv =
    {
      hyp_steps = st.hyp_steps;
      ast_nodes = st.ast_nodes;
      max_depth = st.max_depth;
      branch_steps = st.branch_steps;
      let_eq_count = st.let_eq_count;
      forall_count = st.forall_count;
      exists_count = st.exists_count;
      max_quant_depth = st.max_quant_depth;
      quant_in_goal = (if gqd > 0 then 1 else 0);
      lin_arith_ops = st.lin_arith_ops;
      nonlin_arith_ops = st.nonlin_arith_ops;
      float_ops = st.float_ops;
      bitvec_ops = st.bitvec_ops;
      mem_ops = st.mem_ops;
      array_ops = st.array_ops;
      havoc_count = st.havoc_count;
      has_bitvec = (if st.bitvec_ops > 0 then 1 else 0);
      has_float = (if st.float_ops > 0 then 1 else 0);
      has_nonlinear = (if st.nonlin_arith_ops > 0 then 1 else 0);
      goal_kind_id;
      qed_time_ms = qed_time_s *. 1000.0;
    }
  in
  let extract_ms = max 0.0 ((Unix.gettimeofday () -. t0) *. 1000.0) in
  (goal_kind, fv, extract_ms)

let features_to_json (fv : feature_vec) : json =
  JObj
    [
      ("hyp_steps", JInt fv.hyp_steps);
      ("ast_nodes", JInt fv.ast_nodes);
      ("max_depth", JInt fv.max_depth);
      ("branch_steps", JInt fv.branch_steps);
      ("let_eq_count", JInt fv.let_eq_count);
      ("forall_count", JInt fv.forall_count);
      ("exists_count", JInt fv.exists_count);
      ("max_quant_depth", JInt fv.max_quant_depth);
      ("quant_in_goal", JInt fv.quant_in_goal);
      ("lin_arith_ops", JInt fv.lin_arith_ops);
      ("nonlin_arith_ops", JInt fv.nonlin_arith_ops);
      ("float_ops", JInt fv.float_ops);
      ("bitvec_ops", JInt fv.bitvec_ops);
      ("mem_ops", JInt fv.mem_ops);
      ("array_ops", JInt fv.array_ops);
      ("havoc_count", JInt fv.havoc_count);
      ("has_bitvec", JInt fv.has_bitvec);
      ("has_float", JInt fv.has_float);
      ("has_nonlinear", JInt fv.has_nonlinear);
      ("goal_kind_id", JInt fv.goal_kind_id);
      ("qed_time_ms", JFloat fv.qed_time_ms);
    ]

let feature_value_opt (fv : feature_vec) (key : string) : float option =
  match key with
  | "hyp_steps" -> Some (float_of_int fv.hyp_steps)
  | "ast_nodes" -> Some (float_of_int fv.ast_nodes)
  | "max_depth" -> Some (float_of_int fv.max_depth)
  | "branch_steps" -> Some (float_of_int fv.branch_steps)
  | "let_eq_count" -> Some (float_of_int fv.let_eq_count)
  | "forall_count" -> Some (float_of_int fv.forall_count)
  | "exists_count" -> Some (float_of_int fv.exists_count)
  | "max_quant_depth" -> Some (float_of_int fv.max_quant_depth)
  | "quant_in_goal" -> Some (float_of_int fv.quant_in_goal)
  | "lin_arith_ops" -> Some (float_of_int fv.lin_arith_ops)
  | "nonlin_arith_ops" -> Some (float_of_int fv.nonlin_arith_ops)
  | "float_ops" -> Some (float_of_int fv.float_ops)
  | "bitvec_ops" -> Some (float_of_int fv.bitvec_ops)
  | "mem_ops" -> Some (float_of_int fv.mem_ops)
  | "array_ops" -> Some (float_of_int fv.array_ops)
  | "havoc_count" -> Some (float_of_int fv.havoc_count)
  | "has_bitvec" -> Some (float_of_int fv.has_bitvec)
  | "has_float" -> Some (float_of_int fv.has_float)
  | "has_nonlinear" -> Some (float_of_int fv.has_nonlinear)
  | "goal_kind_id" -> Some (float_of_int fv.goal_kind_id)
  | "qed_time_ms" -> Some fv.qed_time_ms
  | _ -> None

let valid_feature_keys =
  [
    "hyp_steps"; "ast_nodes"; "max_depth"; "branch_steps"; "let_eq_count";
    "forall_count"; "exists_count"; "max_quant_depth"; "quant_in_goal";
    "lin_arith_ops"; "nonlin_arith_ops"; "float_ops"; "bitvec_ops";
    "mem_ops"; "array_ops"; "havoc_count"; "has_bitvec"; "has_float";
    "has_nonlinear"; "goal_kind_id"; "qed_time_ms";
  ]

(* -------------------------------------------------------------------------- *)
(* --- Prover Resolution & Verdict Mapping                                --- *)
(* -------------------------------------------------------------------------- *)

let verdict_to_string = function
  | VCS.Valid -> "Valid"
  | VCS.Invalid -> "Invalid"
  | VCS.Unknown -> "Unknown"
  | VCS.Timeout -> "Timeout"
  | VCS.Stepout -> "Stepout"
  | VCS.Failed -> "Failed"
  | VCS.NoResult | VCS.Computing _ -> "NoResult"

let result_of_status (status : VCS.result Task.status) (timeout : float) :
    VCS.result =
  match status with
  | Task.Result r -> r
  | Task.Timeout t -> VCS.timeout (if t > 0.0 then t else timeout)
  | Task.Canceled -> VCS.no_result
  | Task.Failed exn -> VCS.failed (Task.error exn)

let resolve_prover (all_provers : Why3Env.prover list) (spec : string) :
    string * Why3Env.prover =
  let spec = String.trim spec in
  let exact =
    List.find_opt (fun p -> Why3Env.ident_wp p = spec) all_provers
  in
  let chosen =
    match exact with
    | Some p -> Some p
    | None ->
      let low = String.lowercase_ascii spec in
      (match
         List.find_opt
           (fun p -> String.lowercase_ascii (Why3Env.ident_wp p) = low)
           all_provers
       with
       | Some p -> Some p
       | None -> Why3Env.lookup ~fallback:false spec)
  in
  match chosen with
  | Some p -> (Why3Env.ident_wp p, p)
  | None ->
    let avail =
      String.concat ", " (List.map Why3Env.ident_wp all_provers)
    in
    Wp_parameters.abort
      "[wp-sched] Unknown Why3 prover %S (available: %s)" spec avail

let prover_result_to_json ~wall_s (res : VCS.result) : json =
  JObj
    [
      ("verdict", JStr (verdict_to_string res.VCS.verdict));
      ("wall_s", JFloat (max 0.0 wall_s));
      ("prover_time_s", JFloat (max 0.0 res.VCS.prover_time));
      ("steps", JInt (max 0 res.VCS.prover_steps));
    ]

(* -------------------------------------------------------------------------- *)
(* --- Contract C policy.json Loader & Tree Evaluator                     --- *)
(* -------------------------------------------------------------------------- *)

type policy_tree =
  | Leaf of string
  | Split of {
      feature : string;
      threshold : float;
      le : policy_tree;
      gt : policy_tree;
    }

type policy = {
  schema_version : int;
  policy_name : string;
  budget_s : float;
  rollover_early_unknown : bool;
  schedules : (string, (string * Why3Env.prover * float) list) Hashtbl.t;
  tree : policy_tree;
}

let json_field name fields =
  match List.assoc_opt name fields with
  | Some v -> v
  | None -> raise (Json_error ("Missing required field: " ^ name))

let as_obj ctx = function
  | JObj fields -> fields
  | _ -> raise (Json_error ("Expected JSON object for " ^ ctx))

let as_arr ctx = function
  | JArr items -> items
  | _ -> raise (Json_error ("Expected JSON array for " ^ ctx))

let as_str ctx = function
  | JStr s -> s
  | _ -> raise (Json_error ("Expected JSON string for " ^ ctx))

let as_int ctx = function
  | JInt i -> i
  | _ -> raise (Json_error ("Expected JSON int for " ^ ctx))

let as_float ctx = function
  | JFloat f -> f
  | JInt i -> float_of_int i
  | _ -> raise (Json_error ("Expected JSON number for " ^ ctx))

let as_bool ctx = function
  | JBool b -> b
  | _ -> raise (Json_error ("Expected JSON bool for " ^ ctx))

let rec parse_policy_tree schedules j =
  let fields = as_obj "tree" j in
  match List.assoc_opt "schedule" fields with
  | Some sched_v ->
    let sched_id = as_str "tree.schedule" sched_v in
    if not (Hashtbl.mem schedules sched_id) then
      raise (Json_error ("Unknown schedule in tree leaf: " ^ sched_id));
    Leaf sched_id
  | None ->
    let feature = as_str "tree.feature" (json_field "feature" fields) in
    if not (List.mem feature valid_feature_keys) then
      raise (Json_error ("Unknown feature in tree split: " ^ feature));
    let threshold = as_float "tree.threshold" (json_field "threshold" fields) in
    let le = parse_policy_tree schedules (json_field "le" fields) in
    let gt = parse_policy_tree schedules (json_field "gt" fields) in
    Split { feature; threshold; le; gt }

let load_policy (all_provers : Why3Env.prover list) (path : string) : policy =
  let root =
    try parse_json_file path
    with
    | Sys_error msg ->
      Wp_parameters.abort "[wp-sched] Cannot read policy %S: %s" path msg
    | Json_error msg ->
      Wp_parameters.abort "[wp-sched] Invalid policy JSON %S: %s" path msg
  in
  try
    let fields = as_obj "policy" root in
    let schema_version = as_int "schema_version" (json_field "schema_version" fields) in
    if schema_version <> 1 then
      raise
        (Json_error
           (Printf.sprintf "Unsupported policy schema_version: %d" schema_version));
    let policy_name = as_str "policy_name" (json_field "policy_name" fields) in
    let budget_s = as_float "budget_s" (json_field "budget_s" fields) in
    if budget_s <= 0.0 then
      raise (Json_error "policy budget_s must be > 0.0");
    let rollover_early_unknown =
      as_bool "rollover_early_unknown" (json_field "rollover_early_unknown" fields)
    in
    let sched_fields = as_obj "schedules" (json_field "schedules" fields) in
    let schedules = Hashtbl.create (max 4 (List.length sched_fields)) in
    List.iter
      (fun (sid, sval) ->
         let items = as_arr ("schedules." ^ sid) sval in
         let steps =
           List.map
             (fun item ->
                match as_arr ("schedules." ^ sid ^ "[]") item with
                | [ p_j; t_j ] ->
                  let p_spec = as_str "step.prover" p_j in
                  let t_s = as_float "step.timeout" t_j in
                  if t_s <= 0.0 then
                    raise (Json_error ("Step timeout must be > 0.0 in " ^ sid));
                  let canon_id, prover = resolve_prover all_provers p_spec in
                  (canon_id, prover, t_s)
                | _ ->
                  raise
                    (Json_error
                       ("Each schedule step must be [prover, timeout] in " ^ sid)))
             items
         in
         Hashtbl.replace schedules sid steps)
      sched_fields;
    let tree = parse_policy_tree schedules (json_field "tree" fields) in
    {
      schema_version;
      policy_name;
      budget_s;
      rollover_early_unknown;
      schedules;
      tree;
    }
  with Json_error msg ->
    Wp_parameters.abort "[wp-sched] Invalid policy %S: %s" path msg

let rec eval_policy_tree (fv : feature_vec) = function
  | Leaf sid -> sid
  | Split { feature; threshold; le; gt } ->
    let v =
      match feature_value_opt fv feature with
      | Some x -> x
      | None ->
        Wp_parameters.abort "[wp-sched] Internal error: unknown feature %S" feature
    in
    if v <= threshold then eval_policy_tree fv le else eval_policy_tree fv gt

(* -------------------------------------------------------------------------- *)
(* --- Environment & Goal Gathering                                       --- *)
(* -------------------------------------------------------------------------- *)

let env_opt name =
  match Sys.getenv_opt name with
  | Some s ->
    let t = String.trim s in
    if t = "" then None else Some t
  | None -> None

let env_float_opt name =
  match env_opt name with
  | None -> None
  | Some s ->
    (match float_of_string_opt s with
     | Some f when f > 0.0 -> Some f
     | _ -> Wp_parameters.abort "[wp-sched] Invalid positive float for %s=%S" name s)

let env_int ~default name =
  match env_opt name with
  | None -> default
  | Some s ->
    (match int_of_string_opt s with
     | Some i when i >= 1 -> i
     | _ -> Wp_parameters.abort "[wp-sched] Invalid positive int for %s=%S" name s)

type prepared_goal = {
  wpo : Wpo.t;
  unit_name : string;
  goal_id : string;
  goal_kind : string;
  qed_time_s : float;
  feature_extract_ms : float;
  features : feature_vec;
}

let gather_non_qed_goals () : prepared_goal list =
  let goals = ref [] in
  Wpo.iter_on_goals (fun wpo ->
    if not (Wpo.is_trivial wpo || Wpo.is_fully_valid wpo) then begin
      let _axioms, seq = Wpo.compute wpo in
      if Wpo.is_trivial wpo || Conditions.is_trivial seq then
        ignore (Wpo.resolve wpo)
      else begin
        let goal_kind, features, feature_extract_ms =
          extract_features wpo seq
        in
        let pg =
          {
            wpo;
            unit_name = unit_of_wpo wpo;
            goal_id = Wpo.get_gid wpo;
            goal_kind;
            qed_time_s = Wpo.qed_time wpo;
            feature_extract_ms;
            features;
          }
        in
        goals := pg :: !goals
      end
    end);
  List.rev !goals

let open_out_jsonl_opt path_opt =
  match path_opt with
  | None -> None
  | Some path ->
    let oc = open_out_gen [ Open_wronly; Open_creat; Open_trunc; Open_binary ] 0o644 path in
    Some oc

let emit_jsonl_line oc_opt j =
  match oc_opt with
  | None -> ()
  | Some oc ->
    output_string oc (json_to_string j);
    output_char oc '\n';
    flush oc

let base_contract_b_fields ~project (pg : prepared_goal) =
  [
    ("schema_version", JInt 1);
    ("project", JStr project);
    ("unit", JStr pg.unit_name);
    ("goal_id", JStr pg.goal_id);
    ("goal_kind", JStr pg.goal_kind);
    ("qed_time_s", JFloat pg.qed_time_s);
    ("feature_extract_ms", JFloat pg.feature_extract_ms);
    ("features", features_to_json pg.features);
  ]

(* -------------------------------------------------------------------------- *)
(* --- Mode Implementations: features / collect / run                     --- *)
(* -------------------------------------------------------------------------- *)

let run_mode_features ~project ~out_path goals =
  let oc_opt = open_out_jsonl_opt out_path in
  Fun.protect
    ~finally:(fun () -> Option.iter close_out oc_opt)
    (fun () ->
       List.iter
         (fun pg ->
            let record =
              JObj (base_contract_b_fields ~project pg @ [ ("results", JObj []) ])
            in
            emit_jsonl_line oc_opt record)
         goals);
  Wp_parameters.result "[wp-sched] mode=features goals=%d" (List.length goals)

let run_mode_collect ~project ~out_path ~timeout ~prover_specs goals =
  let all_provers = Why3Env.provers () in
  let provers = List.map (resolve_prover all_provers) prover_specs in
  let cfg = VCS.current () in
  let steplimit = VCS.get_stepout cfg in
  let memlimit = VCS.get_memlimit cfg in
  let server = ProverTask.server ~procs:1 () in
  let oc_opt = open_out_jsonl_opt out_path in
  Fun.protect
    ~finally:(fun () -> Option.iter close_out oc_opt)
    (fun () ->
       List.iter
         (fun pg ->
            let rec run_provers acc = function
              | [] -> Task.return (List.rev acc)
              | (prover_id, prover) :: rest ->
                Task.todo (fun () ->
                  let t0 = Unix.gettimeofday () in
                  let task =
                    ProverWhy3.prove
                      ~timeout ~steplimit ~memlimit ~prover pg.wpo
                  in
                  Task.bind task (fun status ->
                    let wall_s = max 0.0 (Unix.gettimeofday () -. t0) in
                    let res = result_of_status status timeout in
                    run_provers ((prover_id, wall_s, res) :: acc) rest))
            in
            let goal_task =
              Task.callback (run_provers [] provers) (fun status ->
                let entries =
                  match status with
                  | Task.Result xs -> xs
                  | _ -> []
                in
                let results_obj =
                  JObj
                    (List.map
                       (fun (pid, wall_s, res) ->
                          (pid, prover_result_to_json ~wall_s res))
                       entries)
                in
                let record =
                  JObj
                    (base_contract_b_fields ~project pg
                     @ [ ("results", results_obj) ])
                in
                emit_jsonl_line oc_opt record)
            in
            Task.spawn server (Task.thread goal_task))
         goals;
       Task.launch server);
  Wp_parameters.result
    "[wp-sched] mode=collect goals=%d provers=%d timeout=%.2fs"
    (List.length goals) (List.length provers) timeout

type step_trace = {
  prover_id : string;
  slice_timeout_s : float;
  wall_s : float;
  res : VCS.result;
}

let collapse_results (traces : step_trace list) : (string * float * VCS.result) list =
  (* Deduplicate by prover_id preserving order: prefer Valid if achieved, else last attempt. *)
  let tbl : (string, float * VCS.result) Hashtbl.t = Hashtbl.create 4 in
  let order = ref [] in
  List.iter
    (fun tr ->
       if not (Hashtbl.mem tbl tr.prover_id) then
         order := tr.prover_id :: !order;
       match Hashtbl.find_opt tbl tr.prover_id with
       | Some (_, prev_res) when prev_res.VCS.verdict = VCS.Valid -> ()
       | _ -> Hashtbl.replace tbl tr.prover_id (tr.wall_s, tr.res))
    traces;
  List.rev_map
    (fun pid ->
       let wall_s, res = Hashtbl.find tbl pid in
       (pid, wall_s, res))
    !order

let run_mode_policy ~project ~out_path ~procs ~timeout_cap ~policy_path goals =
  let all_provers = Why3Env.provers () in
  let pol = load_policy all_provers policy_path in
  let budget_s =
    match timeout_cap with
    | Some cap -> min pol.budget_s cap
    | None -> pol.budget_s
  in
  let cfg = VCS.current () in
  let steplimit = VCS.get_stepout cfg in
  let memlimit = VCS.get_memlimit cfg in
  let server = ProverTask.server ~procs () in
  let oc_opt = open_out_jsonl_opt out_path in
  let proved_count = ref 0 in
  let t_run_start = Unix.gettimeofday () in
  Fun.protect
    ~finally:(fun () -> Option.iter close_out oc_opt)
    (fun () ->
       List.iter
         (fun pg ->
            let sched_id = eval_policy_tree pg.features pol.tree in
            let steps = Hashtbl.find pol.schedules sched_id in
            (* Exact Contract C rollover rule:
             *   remaining = budget_s, carry = 0.0
             *   For each (prover, t_i):
             *     if remaining <= 0.0: stop
             *     eff_t = min(t_i + carry, remaining) if rollover else min(t_i, remaining)
             *     run prover with timeout eff_t; measure elapsed
             *     if verdict == Valid: stop
             *     remaining = max(0.0, remaining - elapsed)
             *     if rollover && verdict != Valid && verdict != Timeout && elapsed < eff_t:
             *       carry = eff_t - elapsed
             *     else:
             *       carry = 0.0
             *)
            let rec exec_steps ~remaining ~carry ~acc = function
              | [] -> Task.return (List.rev acc)
              | (prover_id, prover, t_i) :: rest ->
                if remaining <= 0.0 then Task.return (List.rev acc)
                else
                  let eff_t =
                    if pol.rollover_early_unknown then
                      min (t_i +. carry) remaining
                    else min t_i remaining
                  in
                  if eff_t <= 0.0 then Task.return (List.rev acc)
                  else
                    Task.todo (fun () ->
                      let t0 = Unix.gettimeofday () in
                      let task =
                        ProverWhy3.prove
                          ~timeout:eff_t ~steplimit ~memlimit ~prover pg.wpo
                      in
                      Task.bind task (fun status ->
                        let elapsed = max 0.0 (Unix.gettimeofday () -. t0) in
                        let res = result_of_status status eff_t in
                        Wpo.set_result pg.wpo (Prover.Why3 prover) res;
                        let tr =
                          {
                            prover_id;
                            slice_timeout_s = eff_t;
                            wall_s = elapsed;
                            res;
                          }
                        in
                        if res.VCS.verdict = VCS.Valid then
                          Task.return (List.rev (tr :: acc))
                        else
                          let remaining' = max 0.0 (remaining -. elapsed) in
                          let carry' =
                            if
                              pol.rollover_early_unknown
                              && res.VCS.verdict <> VCS.Valid
                              && res.VCS.verdict <> VCS.Timeout
                              && elapsed < eff_t
                            then eff_t -. elapsed
                            else 0.0
                          in
                          exec_steps
                            ~remaining:remaining' ~carry:carry'
                            ~acc:(tr :: acc) rest))
            in
            let goal_task =
              Task.callback
                (exec_steps ~remaining:budget_s ~carry:0.0 ~acc:[] steps)
                (fun status ->
                   let traces =
                     match status with
                     | Task.Result xs -> xs
                     | _ -> []
                   in
                   let proved =
                     List.exists
                       (fun tr -> tr.res.VCS.verdict = VCS.Valid)
                       traces
                   in
                   if proved then incr proved_count;
                   let goal_wall_s =
                     List.fold_left (fun acc tr -> acc +. tr.wall_s) 0.0 traces
                   in
                   let results_obj =
                     JObj
                       (List.map
                          (fun (pid, wall_s, res) ->
                             (pid, prover_result_to_json ~wall_s res))
                          (collapse_results traces))
                   in
                   let attempts_arr =
                     JArr
                       (List.map
                          (fun tr ->
                             JObj
                               [
                                 ("prover", JStr tr.prover_id);
                                 ("slice_timeout_s", JFloat tr.slice_timeout_s);
                                 ("verdict", JStr (verdict_to_string tr.res.VCS.verdict));
                                 ("wall_s", JFloat (max 0.0 tr.wall_s));
                                 ("prover_time_s", JFloat (max 0.0 tr.res.VCS.prover_time));
                                 ("steps", JInt (max 0 tr.res.VCS.prover_steps));
                               ])
                          traces)
                   in
                   let record =
                     JObj
                       (base_contract_b_fields ~project pg
                        @ [
                            ("results", results_obj);
                            ("policy_name", JStr pol.policy_name);
                            ("schedule_id", JStr sched_id);
                            ("proved", JBool proved);
                            ("goal_wall_s", JFloat goal_wall_s);
                            ("attempts", attempts_arr);
                          ])
                   in
                   emit_jsonl_line oc_opt record)
            in
            Task.spawn server (Task.thread goal_task))
         goals;
       Task.launch server);
  let total_wall_s = max 0.0 (Unix.gettimeofday () -. t_run_start) in
  Wp_parameters.result
    "[wp-sched] mode=run policy=%s procs=%d budget=%.2fs goals=%d proved=%d wall=%.3fs"
    pol.policy_name procs budget_s (List.length goals) !proved_count total_wall_s

(* -------------------------------------------------------------------------- *)
(* --- Frama-C Entry Point Registration                                   --- *)
(* -------------------------------------------------------------------------- *)

let split_provers s =
  s
  |> String.split_on_char ','
  |> List.map String.trim
  |> List.filter (fun x -> x <> "")

let main () =
  match env_opt "WP_SCHED_MODE" with
  | None -> ()
  | Some mode ->
    let project = Option.value ~default:"unknown" (env_opt "WP_SCHED_PROJECT") in
    let out_path = env_opt "WP_SCHED_OUT" in
    let goals = gather_non_qed_goals () in
    match String.lowercase_ascii mode with
    | "features" -> run_mode_features ~project ~out_path goals
    | "collect" ->
      let timeout = Option.value ~default:10.0 (env_float_opt "WP_SCHED_TIMEOUT") in
      let provers_raw =
        Option.value ~default:"Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2"
          (env_opt "WP_SCHED_PROVERS")
      in
      let prover_specs = split_provers provers_raw in
      if prover_specs = [] then
        Wp_parameters.abort "[wp-sched] WP_SCHED_PROVERS is empty";
      run_mode_collect ~project ~out_path ~timeout ~prover_specs goals
    | "run" ->
      let policy_path =
        match env_opt "WP_SCHED_POLICY" with
        | Some p -> p
        | None ->
          Wp_parameters.abort
            "[wp-sched] WP_SCHED_POLICY is required when WP_SCHED_MODE=run"
      in
      let procs = env_int ~default:1 "WP_SCHED_PROCS" in
      let timeout_cap = env_float_opt "WP_SCHED_TIMEOUT" in
      run_mode_policy ~project ~out_path ~procs ~timeout_cap ~policy_path goals
    | other ->
      Wp_parameters.abort
        "[wp-sched] Unknown WP_SCHED_MODE=%S (expected features|collect|run)"
        other

let () = Boot.Main.extend main
