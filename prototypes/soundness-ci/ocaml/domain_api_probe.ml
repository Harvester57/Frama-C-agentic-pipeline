(* Fast OCaml Kernel & Eva Domain Lattice/API Property Probe.
   Compiled with:
     ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared \
       -open Frama_c_kernel domain_api_probe.ml -o domain_api_probe.cmxs
   Loaded via:
     frama-c -load-module domain_api_probe.cmxs

   Environment variables:
     API_PROBE_GROUPS  : comma-separated subset of cvalue_lattice,offsetmap_model,eva_domains_api or 'all'
     API_PROBE_PROFILE : quick | full | fuzz (default: quick)
     API_PROBE_SEED    : integer seed (default: 42)
     API_PROBE_OUT     : path to output JSONL file (default: stdout)

   Emits one UTF-8 JSON object per line:
     {schema_version, id, group, op, check, status, detail, witness}
   where status is "ok" | "violation" | "crash". *)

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
  let int i = string_of_int i

  let obj fields =
    let parts = List.map (fun (k, v) -> Printf.sprintf "%s:%s" (str k) v) fields in
    "{" ^ String.concat "," parts ^ "}"
end

let env_or key default =
  match Sys.getenv_opt key with
  | Some v when String.trim v <> "" -> String.trim v
  | _ -> default

let profile = env_or "API_PROBE_PROFILE" "quick"
let seed = int_of_string (env_or "API_PROBE_SEED" "42")

let enabled_groups =
  let raw = env_or "API_PROBE_GROUPS" "all" in
  if raw = "all" then None
  else
    Some
      (String.split_on_char ',' raw
      |> List.map String.trim
      |> List.filter (fun s -> s <> ""))

let group_enabled g =
  match enabled_groups with
  | None -> true
  | Some gs -> List.mem g gs

let rng_state = ref (Random.State.make [| seed; 17 |])
let reseed_group tag = rng_state := Random.State.make [| seed; (tag * 2654435761) + 17 |]
let rng_int n = Random.State.int !rng_state n
let rng_bool () = Random.State.bool !rng_state

let out_ch_ref : (out_channel * bool) option ref = ref None

let get_out_ch () =
  match !out_ch_ref with
  | Some pair -> pair
  | None ->
    let pair =
      match Sys.getenv_opt "API_PROBE_OUT" with
      | Some p when String.trim p <> "" -> (open_out_bin (String.trim p), true)
      | _ -> (stdout, false)
    in
    out_ch_ref := Some pair;
    pair

let case_counter = ref 0

let one_line s =
  s |> String.split_on_char '\n' |> List.map String.trim
  |> List.filter (fun x -> x <> "")
  |> String.concat " "

let clean_exn_msg exn =
  let raw =
    match exn with
    | Log.AbortFatal ev -> "AbortFatal: " ^ Rich_text.plain ev.Log.evt_message
    | Log.AbortError ev -> "AbortError: " ^ Rich_text.plain ev.Log.evt_message
    | _ -> Printexc.to_string exn
  in
  one_line raw

let emit ~group ~op ~check ~status ~detail ~witness =
  incr case_counter;
  let id = Printf.sprintf "%s_%s_%06d" group op !case_counter in
  let line =
    J.obj
      [
        ("schema_version", J.int 1);
        ("id", J.str id);
        ("group", J.str group);
        ("op", J.str op);
        ("check", J.str check);
        ("status", J.str status);
        ("detail", J.str (one_line detail));
        ("witness", J.str (one_line witness));
      ]
  in
  let ch, _ = get_out_ch () in
  output_string ch line;
  output_char ch '\n'

(* Run a single property check returning (ok, detail, witness); traps any exception as "crash". *)
let run_check ~group ~op ~check ~witness_hint fn =
  try
    let ok, detail, witness = fn () in
    let status = if ok then "ok" else "violation" in
    emit ~group ~op ~check ~status ~detail ~witness
  with exn ->
    Floating_point.set_rounding_mode Floating_point.Nearest_even;
    let msg = clean_exn_msg exn in
    emit ~group ~op ~check ~status:"crash" ~detail:msg ~witness:witness_hint

let pp_ival iv = one_line (Format.asprintf "%a" Ival.pretty iv)
let pp_v v = one_line (Format.asprintf "%a" Cvalue.V.pretty v)
let pp_vu v = one_line (Format.asprintf "%a" Cvalue.V_Or_Uninitialized.pretty v)

let z = Z.of_int

let iv_single n = Ival.inject_singleton (z n)
let iv_range lo hi = Ival.inject_range (Option.map z lo) (Option.map z hi)

let iv_itv ~lo ~hi ~rem ~modu =
  Ival.inject_interval ~min:(Some (z lo)) ~max:(Some (z hi)) ~rem:(z rem) ~modu:(z modu)

let fval_single x = Fval.inject_singleton (Fval.F.of_float x)

let fval_range ?(nan = false) lo hi =
  let flo = Fval.F.of_float lo and fhi = Fval.F.of_float hi in
  let flo, fhi = if Fval.F.compare flo fhi <= 0 then (flo, fhi) else (fhi, flo) in
  Fval.inject ~nan Fval.Double flo fhi

let random_int_ival ~max_abs =
  let kind = rng_int 5 in
  if kind = 0 then iv_single (rng_int ((2 * max_abs) + 1) - max_abs)
  else if kind = 1 then
    let count = 2 + rng_int 4 in
    let rec loop k acc =
      if k = 0 then acc
      else loop (k - 1) (Ival.join acc (iv_single (rng_int ((2 * max_abs) + 1) - max_abs)))
    in
    loop count Ival.bottom
  else if kind = 2 then Ival.top
  else
    let a = rng_int ((2 * max_abs) + 1) - max_abs in
    let b = rng_int ((2 * max_abs) + 1) - max_abs in
    let lo, hi = if a <= b then (a, b) else (b, a) in
    let modu = if kind = 3 then 1 else [| 2; 3; 4; 8 |].(rng_int 4) in
    let rem = rng_int modu in
    let zlo = z lo and zhi = z hi and zrem = z rem and zmodu = z modu in
    let lo' = Z.add zlo (Z.erem (Z.sub zrem zlo) zmodu) in
    let hi' = Z.sub zhi (Z.erem (Z.sub zhi zrem) zmodu) in
    if Z.leq lo' hi' then
      Ival.inject_interval ~min:(Some lo') ~max:(Some hi') ~rem:zrem ~modu:zmodu
    else Ival.inject_range (Some zlo) (Some zhi)

let random_float_ival () =
  let vals =
    [| neg_infinity; -100.5; -2.0; -1.0; -0.5; -0.0; 0.0; 0.5; 1.0; 2.0; 100.5; infinity |]
  in
  let pick () = vals.(rng_int (Array.length vals)) in
  if rng_int 10 = 0 then Ival.inject_float Fval.nan
  else
    let a = pick () and b = pick () in
    Ival.inject_float (fval_range ~nan:(rng_bool ()) a b)

let random_mixed_ival () =
  if rng_bool () then random_int_ival ~max_abs:64 else random_float_ival ()

let count_for ~quick ~full ~fuzz =
  match profile with
  | "full" -> full
  | "fuzz" -> fuzz
  | _ -> quick

(* ======================================================================== *)
(* Group 1: cvalue_lattice                                                  *)
(* ======================================================================== *)

let run_cvalue_lattice () =
  let group = "cvalue_lattice" in
  let module CFwd = Eva__Cvalue_forward in
  let module CBwd = Eva__Cvalue_backward in
  let module EA = Eva__Eva_ast in

  let f_one_fv = fval_single 1.0 in
  let f_mzero_fv = Fval.minus_zero in
  let f_pzero_fv = Fval.inject_singleton Fval.F.plus_zero in
  let f_neg_to_mzero_fv = Fval.join (fval_single (-1.0)) Fval.minus_zero in
  let f_m1_1_fv = fval_range (-1.0) 1.0 in

  let iv_f_one = Ival.inject_float f_one_fv in
  let iv_f_mzero = Ival.inject_float f_mzero_fv in
  let iv_f_pzero = Ival.inject_float f_pzero_fv in
  let iv_f_zeros = Ival.inject_float Fval.zeros in
  let iv_f_neg_to_mzero = Ival.inject_float f_neg_to_mzero_fv in

  let v_f_one = Cvalue.V.inject_float f_one_fv in
  let v_f_mzero = Cvalue.V.inject_float f_mzero_fv in
  let v_f_pzero = Cvalue.V.inject_float f_pzero_fv in
  let v_f_zeros = Cvalue.V.inject_float Fval.zeros in
  let v_f_m1_1 = Cvalue.V.inject_float f_m1_1_fv in

  (* 1.1 Ival.narrow soundness: is_included (narrow a b) a && is_included (narrow a b) b
     Checked on all same-kind pairs (Int/Int, Float/Float), bottom/top, and zero vs Float
     (excluding Frama-C's intentional Top fallback for non-zero Int narrowed with Float). *)
  let is_narrow_law_applicable a b =
    Ival.is_bottom a || Ival.is_bottom b || Ival.equal a Ival.top || Ival.equal b Ival.top
    || (Ival.is_int a && Ival.is_int b)
    || (Ival.is_float a && Ival.is_float b)
    || Ival.is_zero a || Ival.is_zero b
  in
  let check_narrow label a b =
    let w_hint = Printf.sprintf "a=%s, b=%s" (pp_ival a) (pp_ival b) in
    run_check ~group ~op:"ival_narrow" ~check:label ~witness_hint:w_hint (fun () ->
        let n = Ival.narrow a b in
        let incl_a = Ival.is_included n a in
        let incl_b = Ival.is_included n b in
        let ok = if is_narrow_law_applicable a b then incl_a && incl_b else true in
        let detail =
          Printf.sprintf "narrow=%s incl_a=%b incl_b=%b" (pp_ival n) incl_a incl_b
        in
        (ok, detail, w_hint))
  in
  if profile <> "fuzz" then (
    check_narrow "zero_vs_neg_zero" Ival.zero iv_f_mzero;
    check_narrow "neg_zero_vs_zero" iv_f_mzero Ival.zero;
    check_narrow "zero_vs_neg_range_with_neg_zero" Ival.zero iv_f_neg_to_mzero;
    check_narrow "zero_vs_both_zeros" Ival.zero iv_f_zeros;
    check_narrow "zero_vs_pos_zero" Ival.zero iv_f_pzero;
    let curated_int =
      [
        Ival.bottom;
        Ival.zero;
        Ival.one;
        iv_range (Some (-1)) (Some 1);
        iv_itv ~lo:0 ~hi:20 ~rem:0 ~modu:2;
        iv_itv ~lo:1 ~hi:21 ~rem:1 ~modu:2;
        Ival.top;
      ]
    in
    let curated_float =
      [ iv_f_pzero; iv_f_mzero; iv_f_zeros; iv_f_one; Ival.inject_float f_m1_1_fv; Ival.inject_float Fval.nan ]
    in
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b ->
            if profile = "full" || (i + j) mod 2 = 0 then
              check_narrow (Printf.sprintf "int_grid_%d_%d" i j) a b)
          curated_int)
      curated_int;
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b ->
            if profile = "full" || (i + j) mod 2 = 0 then
              check_narrow (Printf.sprintf "float_grid_%d_%d" i j) a b)
          curated_float)
      curated_float);
  for k = 1 to count_for ~quick:30 ~full:150 ~fuzz:300 do
    let mode = rng_int 3 in
    let a, b =
      if mode = 0 then (random_int_ival ~max_abs:64, random_int_ival ~max_abs:64)
      else if mode = 1 then (random_float_ival (), random_float_ival ())
      else if rng_bool () then (Ival.zero, random_float_ival ())
      else (random_float_ival (), Ival.zero)
    in
    check_narrow (Printf.sprintf "rand_%d" k) a b
  done;

  (* 1.2 Ival.widen soundness (when a <= b) & crash freedom across mixed Int/Float Ivals *)
  let check_widen_ordered label a b =
    let b' = Ival.join a b in
    let w_hint = Printf.sprintf "a=%s, b=%s" (pp_ival a) (pp_ival b') in
    run_check ~group ~op:"ival_widen" ~check:label ~witness_hint:w_hint (fun () ->
        let w = Ival.widen a b' in
        let incl_a = Ival.is_included a w in
        let incl_b = Ival.is_included b' w in
        let ok = incl_a && incl_b in
        let detail =
          Printf.sprintf "widen=%s incl_a=%b incl_b=%b" (pp_ival w) incl_a incl_b
        in
        (ok, detail, w_hint))
  in
  let check_widen_crash label a b =
    let w_hint = Printf.sprintf "a=%s, b=%s" (pp_ival a) (pp_ival b) in
    run_check ~group ~op:"ival_widen" ~check:label ~witness_hint:w_hint (fun () ->
        let w = Ival.widen a b in
        (true, "widen=" ^ pp_ival w, w_hint))
  in
  if profile <> "fuzz" then (
    check_widen_crash "top_vs_float_one" Ival.top iv_f_one;
    check_widen_crash "int_range_vs_float_one" (iv_range (Some 0) (Some 10)) iv_f_one;
    check_widen_crash "zero_vs_float_one" Ival.zero iv_f_one;
    check_widen_crash "float_one_vs_zero" iv_f_one Ival.zero;
    check_widen_ordered "int_0_1_vs_0_10" (iv_range (Some 0) (Some 1)) (iv_range (Some 0) (Some 10));
    check_widen_ordered "float_0_vs_0_1" iv_f_pzero (Ival.inject_float (fval_range 0.0 1.0));
    check_widen_ordered "int_set_vs_range"
      (Ival.join Ival.zero (iv_single 2))
      (iv_range (Some 0) (Some 10)));
  for k = 1 to count_for ~quick:25 ~full:120 ~fuzz:250 do
    let mode = rng_int 3 in
    if mode = 0 then
      check_widen_ordered (Printf.sprintf "rand_int_%d" k) (random_int_ival ~max_abs:64)
        (random_int_ival ~max_abs:64)
    else if mode = 1 then
      check_widen_ordered (Printf.sprintf "rand_float_%d" k) (random_float_ival ())
        (random_float_ival ())
    else
      check_widen_crash (Printf.sprintf "rand_mixed_%d" k) (random_int_ival ~max_abs:64)
        (random_float_ival ())
  done;

  (* 1.3 Ival.cast_int_to_float_inverse crash freedom on Ival.Set *)
  let check_cast_i2f_inv label sp iv =
    let w_hint = Printf.sprintf "single_precision=%b iv=%s" sp (pp_ival iv) in
    run_check ~group ~op:"ival_cast_int_to_float_inverse" ~check:label ~witness_hint:w_hint
      (fun () ->
        let res = Ival.cast_int_to_float_inverse ~single_precision:sp iv in
        (true, "result=" ^ pp_ival res, w_hint))
  in
  if profile <> "fuzz" then (
    check_cast_i2f_inv "int_set_5_sp" true (iv_single 5);
    check_cast_i2f_inv "int_set_5_dp" false (iv_single 5);
    check_cast_i2f_inv "int_set_0_sp" true Ival.zero;
    check_cast_i2f_inv "int_set_multi_sp" true
      (Ival.join (iv_single (-1)) (Ival.join Ival.zero (iv_single 3)));
    check_cast_i2f_inv "float_1_0_sp" true iv_f_one;
    check_cast_i2f_inv "float_m1_1_dp" false (Ival.inject_float f_m1_1_fv));
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    check_cast_i2f_inv (Printf.sprintf "rand_%d" k) (rng_bool ()) (random_mixed_ival ())
  done;

  (* 1.4 Cvalue.V.merge_distinct_bits crash freedom on type-punned Float *)
  let check_merge_bits label v1 v2 =
    let w_hint = Printf.sprintf "v1=%s, v2=%s" (pp_v v1) (pp_v v2) in
    run_check ~group ~op:"cvalue_merge_distinct_bits" ~check:label ~witness_hint:w_hint (fun () ->
        let r =
          Cvalue.V.merge_distinct_bits ~topify:Origin.Misalign_read ~conflate_bottom:true v1 v2
        in
        (true, "result=" ^ pp_v r, w_hint))
  in
  if profile <> "fuzz" then (
    check_merge_bits "float_one_and_int_one" v_f_one (Cvalue.V.inject_int Z.one);
    check_merge_bits "int_one_and_float_one" (Cvalue.V.inject_int Z.one) v_f_one;
    check_merge_bits "float_mzero_and_int_5" v_f_mzero (Cvalue.V.inject_int (z 5));
    check_merge_bits "float_range_and_int_0" v_f_m1_1 Cvalue.V.singleton_zero;
    check_merge_bits "int_1_and_int_2" (Cvalue.V.inject_int Z.one) (Cvalue.V.inject_int (z 2)));
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let v1 = Cvalue.V.inject_ival (random_mixed_ival ()) in
    let v2 = Cvalue.V.inject_ival (random_mixed_ival ()) in
    check_merge_bits (Printf.sprintf "rand_%d" k) v1 v2
  done;

  (* 1.5 Cvalue.V.cast_int_to_int crash freedom on type-punned Float *)
  let check_cast_i2i label sz signed v =
    let w_hint = Printf.sprintf "size=%d signed=%b v=%s" sz signed (pp_v v) in
    run_check ~group ~op:"cvalue_cast_int_to_int" ~check:label ~witness_hint:w_hint (fun () ->
        let r = Cvalue.V.cast_int_to_int ~size:(z sz) ~signed v in
        (true, "result=" ^ pp_v r, w_hint))
  in
  if profile <> "fuzz" then (
    check_cast_i2i "float_one_u8" 8 false v_f_one;
    check_cast_i2i "float_one_i32" 32 true v_f_one;
    check_cast_i2i "float_mzero_u16" 16 false v_f_mzero;
    check_cast_i2i "float_range_i8" 8 true v_f_m1_1;
    check_cast_i2i "int_257_u8" 8 false (Cvalue.V.inject_int (z 257)));
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let sz = [| 8; 16; 32; 64 |].(rng_int 4) in
    let v = Cvalue.V.inject_ival (random_mixed_ival ()) in
    check_cast_i2i (Printf.sprintf "rand_%d" k) sz (rng_bool ()) v
  done;

  (* 1.6 Cvalue_forward.forward_binop_int crash freedom on type-punned Float *)
  let ty_i32 = Cil_const.intType in
  let v_i_0_10 = Cvalue.V.inject_ival (iv_range (Some 0) (Some 10)) in
  let int_binops =
    [ ("PlusA", EA.PlusA); ("MinusA", EA.MinusA); ("Mult", EA.Mult); ("Div", EA.Div); ("Mod", EA.Mod) ]
  in
  let check_fwd_binop label bname bop v1 v2 =
    let w_hint = Printf.sprintf "op=%s v1=%s v2=%s" bname (pp_v v1) (pp_v v2) in
    run_check ~group ~op:"cvalue_forward_binop_int" ~check:label ~witness_hint:w_hint (fun () ->
        let r = CFwd.forward_binop_int ~typ:ty_i32 v1 bop v2 in
        (true, "result=" ^ pp_v r, w_hint))
  in
  if profile <> "fuzz" then (
    List.iter
      (fun (bname, bop) ->
        check_fwd_binop ("float_one_" ^ bname) bname bop v_f_one v_i_0_10;
        check_fwd_binop ("int_" ^ bname ^ "_float_one") bname bop v_i_0_10 v_f_one)
      int_binops;
    check_fwd_binop "int_PlusA_int" "PlusA" EA.PlusA v_i_0_10 v_i_0_10);
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let bname, bop = List.nth int_binops (rng_int (List.length int_binops)) in
    let v1 = Cvalue.V.inject_ival (random_mixed_ival ()) in
    let v2 = Cvalue.V.inject_ival (random_mixed_ival ()) in
    check_fwd_binop (Printf.sprintf "rand_%d_%s" k bname) bname bop v1 v2
  done;

  (* 1.7 Cvalue_backward.backward_binop crash freedom on type-punned Float *)
  let bwd_binops =
    [ ("Eq", EA.Eq); ("Ne", EA.Ne); ("Lt", EA.Lt); ("Le", EA.Le); ("PlusA", EA.PlusA) ]
  in
  let check_bwd_binop label bname bop v1 v2 res_v =
    let w_hint =
      Printf.sprintf "op=%s v1=%s v2=%s res=%s" bname (pp_v v1) (pp_v v2) (pp_v res_v)
    in
    run_check ~group ~op:"cvalue_backward_binop" ~check:label ~witness_hint:w_hint (fun () ->
        let r =
          CBwd.backward_binop ~typ_res:ty_i32 ~res_value:res_v ~typ_e1:ty_i32 v1 bop v2
        in
        let detail =
          match r with
          | None -> "None"
          | Some (l', r') -> Printf.sprintf "Some(%s, %s)" (pp_v l') (pp_v r')
        in
        (true, detail, w_hint))
  in
  if profile <> "fuzz" then (
    List.iter
      (fun (bname, bop) ->
        check_bwd_binop ("float_res_" ^ bname) bname bop v_i_0_10 v_i_0_10 v_f_one)
      bwd_binops;
    check_bwd_binop "int_res_Eq" "Eq" EA.Eq v_i_0_10 v_i_0_10 (Cvalue.V.inject_int Z.one));
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let bname, bop = List.nth bwd_binops (rng_int (List.length bwd_binops)) in
    let res_v = Cvalue.V.inject_ival (random_mixed_ival ()) in
    check_bwd_binop (Printf.sprintf "rand_%d_%s" k bname) bname bop v_i_0_10 v_i_0_10 res_v
  done;

  (* 1.8 Cvalue_forward.assume_pointer on floats (must not collapse non-zero float to NULL) *)
  let x_vi = Cil.makeGlobalVar "api_probe_assume_ptr_x" Cil_const.intType in
  let x_base = Base.of_varinfo x_vi in
  let v_x = Cvalue.V.inject x_base Ival.zero in
  let v_f_one_or_x = Cvalue.V.join v_f_one v_x in
  let pp_ptr_truth = function
    | `True -> "True"
    | `False -> "False"
    | `Unknown v -> Printf.sprintf "Unknown(%s)" (pp_v v)
  in
  let check_assume_ptr label input ok_fn =
    let w_hint = Printf.sprintf "input=%s" (pp_v input) in
    run_check ~group ~op:"cvalue_assume_pointer" ~check:label ~witness_hint:w_hint (fun () ->
        let res = CFwd.assume_pointer input in
        let ok = ok_fn res in
        (ok, "result=" ^ pp_ptr_truth res, w_hint))
  in
  if profile <> "fuzz" then (
    check_assume_ptr "float_1_0" v_f_one (function `False -> true | _ -> false);
    check_assume_ptr "float_neg_zero" v_f_mzero (function `False -> true | _ -> false);
    check_assume_ptr "float_both_zeros" v_f_zeros (function
      | `Unknown v -> Cvalue.V.equal v Cvalue.V.singleton_zero
      | _ -> false);
    check_assume_ptr "float_pos_zero" v_f_pzero (function `True -> true | _ -> false);
    check_assume_ptr "float_1_0_or_addr_x" v_f_one_or_x (function
      | `Unknown v -> Cvalue.V.equal v v_x
      | _ -> false);
    check_assume_ptr "addr_x" v_x (function `True -> true | _ -> false);
    check_assume_ptr "null_int" Cvalue.V.singleton_zero (function `True -> true | _ -> false);
    check_assume_ptr "int_one" (Cvalue.V.inject_int Z.one) (function `False -> true | _ -> false));
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let fv =
      let x = [| -100.0; -2.5; -1.0; -0.5; -0.0; 0.5; 1.0; 2.5; 100.0 |].(rng_int 9) in
      fval_single x
    in
    let v = Cvalue.V.inject_float fv in
    check_assume_ptr (Printf.sprintf "rand_nonzero_float_%d" k) v (function
      | `False -> true
      | _ -> false)
  done

(* ======================================================================== *)
(* Group 2: offsetmap_model                                                 *)
(* ======================================================================== *)

module Bool_default_top = struct
  include Datatype.Bool

  let name = "api_probe_lmap_bitwise_bool_top"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = true
  let default_is_bottom = false
end

module Bool_default_bottom = struct
  include Datatype.Bool

  let name = "api_probe_lmap_bitwise_bool_bot"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = false
  let default_is_bottom = true
end

module LmapBitTop = Lmap_bitwise.Make_bitwise (Bool_default_top)
module LmapBitBot = Lmap_bitwise.Make_bitwise (Bool_default_bottom)

let run_offsetmap_model () =
  let group = "offsetmap_model" in
  let module V = Cvalue.V in
  let module VU = Cvalue.V_Or_Uninitialized in
  let module Offsm = Cvalue.V_Offsetmap in
  let module Model = Cvalue.Model in
  let module Bits = Addresses.Bits in
  let module AS = Eva__Alarmset in

  (* 2.1 V_Or_Uninitialized.widen lattice law *)
  let check_vu_widen label t1 t2 =
    let w_hint = Printf.sprintf "t1=%s, t2=%s" (pp_vu t1) (pp_vu t2) in
    run_check ~group ~op:"v_or_uninitialized_widen" ~check:label ~witness_hint:w_hint (fun () ->
        let j = VU.join t1 t2 in
        let w = VU.widen t1 t2 in
        let incl_t1 = VU.is_included t1 w in
        let incl_j = VU.is_included j w in
        let ok = incl_t1 && incl_j in
        let detail =
          Printf.sprintf "widen=%s incl_t1=%b incl_join=%b" (pp_vu w) incl_t1 incl_j
        in
        (ok, detail, w_hint))
  in
  let v_0 = V.singleton_zero in
  let v_1 = V.inject_int Z.one in
  let v_01 = V.inject_ival (iv_range (Some 0) (Some 1)) in
  let v_02 = V.inject_ival (iv_range (Some 0) (Some 2)) in
  if profile <> "fuzz" then (
    check_vu_widen "uninit_0_vs_init_1"
      (VU.make ~initialized:false ~escaping:false v_0)
      (VU.make ~initialized:true ~escaping:false v_1);
    check_vu_widen "uninit_to_init"
      (VU.make ~initialized:false ~escaping:false v_01)
      (VU.make ~initialized:true ~escaping:false v_02);
    check_vu_widen "esc_to_noesc"
      (VU.make ~initialized:true ~escaping:true v_01)
      (VU.make ~initialized:true ~escaping:false v_02);
    check_vu_widen "uninit_esc_to_init_noesc"
      (VU.make ~initialized:false ~escaping:true v_01)
      (VU.make ~initialized:true ~escaping:false v_02);
    check_vu_widen "uninit_bot_to_init" VU.uninitialized (VU.initialized v_1);
    check_vu_widen "init_01_to_init_02" (VU.initialized v_01) (VU.initialized v_02));
  for k = 1 to count_for ~quick:20 ~full:100 ~fuzz:200 do
    let a = random_int_ival ~max_abs:32 in
    let b = Ival.join a (random_int_ival ~max_abs:32) in
    let t1 = VU.make ~initialized:(rng_bool ()) ~escaping:(rng_bool ()) (V.inject_ival a) in
    let t2 = VU.make ~initialized:(rng_bool ()) ~escaping:(rng_bool ()) (V.inject_ival b) in
    check_vu_widen (Printf.sprintf "rand_%d" k) t1 t2
  done;

  (* 2.2 V_Offsetmap.paste_slice crash freedom on Ival.bottom & Invalid/size=0 *)
  let vu0 = VU.initialized v_0 in
  let vu1 = VU.initialized v_1 in
  let dst32 = Offsm.create_isotropic ~size:(z 32) vu0 in
  let src8_iso = Offsm.create_isotropic ~size:(z 8) vu0 in
  let src8_noniso = Offsm.create ~size:(z 8) vu1 ~size_v:(z 8) in
  let known32 = Base.Known (Z.zero, z 31) in
  let check_paste_slice label ~validity ~exact ~from ~size ~offsets ~expect_bottom =
    let w_hint =
      Printf.sprintf "exact=%b size=%s offsets=%s" exact (Z.to_string size) (pp_ival offsets)
    in
    run_check ~group ~op:"v_offsetmap_paste_slice" ~check:label ~witness_hint:w_hint (fun () ->
        match Offsm.paste_slice ~validity ~exact ~from ~size ~offsets dst32 with
        | `Bottom ->
          (expect_bottom, "Bottom", w_hint)
        | `Value _ ->
          (not expect_bottom, "Value", w_hint))
  in
  if profile <> "fuzz" then (
    check_paste_slice "bottom_offsets_iso" ~validity:known32 ~exact:true ~from:src8_iso
      ~size:(z 8) ~offsets:Ival.bottom ~expect_bottom:true;
    check_paste_slice "bottom_offsets_noniso" ~validity:known32 ~exact:false ~from:src8_noniso
      ~size:(z 8) ~offsets:Ival.bottom ~expect_bottom:true;
    check_paste_slice "invalid_validity_zero_size" ~validity:Base.Invalid ~exact:true
      ~from:Offsm.empty ~size:Z.zero ~offsets:Ival.zero ~expect_bottom:true;
    check_paste_slice "bottom_offsets_zero_size" ~validity:known32 ~exact:true ~from:Offsm.empty
      ~size:Z.zero ~offsets:Ival.bottom ~expect_bottom:true;
    check_paste_slice "valid_exact_slice" ~validity:known32 ~exact:true ~from:src8_noniso
      ~size:(z 8) ~offsets:Ival.zero ~expect_bottom:false);

  (* 2.3 V_Offsetmap.update_under overlap soundness *)
  let check_update_under label ~validity ~exact ~offsets ~size ~v ~dst_size ~expect_unchanged =
    let dst = Offsm.create_isotropic ~size:(z dst_size) vu0 in
    let w_hint =
      Printf.sprintf "exact=%b offsets=%s size=%d dst_size=%d" exact (pp_ival offsets) size
        dst_size
    in
    run_check ~group ~op:"v_offsetmap_update_under" ~check:label ~witness_hint:w_hint (fun () ->
        match Offsm.update_under ~validity ~exact ~offsets ~size:(z size) v dst with
        | `Bottom -> (false, "returned Bottom", w_hint)
        | `Value res ->
          let unchanged = Offsm.equal res dst in
          let ok = if expect_unchanged then unchanged else not unchanged in
          let read0 =
            match Offsm.find ~validity ~offsets:Ival.zero ~size:(z size) res with
            | `Bottom -> "Bottom"
            | `Value rv -> pp_vu rv
          in
          (ok, Printf.sprintf "read0=%s unchanged=%b" read0 unchanged, w_hint))
  in
  if profile <> "fuzz" then (
    let offs_0_64_mod4 = Ival.scale (z 4) (iv_range (Some 0) (Some 16)) in
    let offs_0_128_mod8 = Ival.scale (z 8) (iv_range (Some 0) (Some 16)) in
    check_update_under "overlap_weak_8" ~validity:(Base.Known (Z.zero, z 71)) ~exact:false
      ~offsets:offs_0_64_mod4 ~size:8 ~v:vu1 ~dst_size:72 ~expect_unchanged:true;
    check_update_under "overlap_exact_8" ~validity:(Base.Known (Z.zero, z 71)) ~exact:true
      ~offsets:offs_0_64_mod4 ~size:8 ~v:vu1 ~dst_size:72 ~expect_unchanged:true;
    check_update_under "overlap_weak_32" ~validity:(Base.Known (Z.zero, z 159)) ~exact:false
      ~offsets:offs_0_128_mod8 ~size:32 ~v:(VU.initialized (V.inject_int (z 42))) ~dst_size:160
      ~expect_unchanged:true;
    check_update_under "precise_exact_8" ~validity:known32 ~exact:true ~offsets:Ival.zero ~size:8
      ~v:vu1 ~dst_size:32 ~expect_unchanged:false);

  (* 2.4 Locations.overlaps ~partial:true prefix overlap check *)
  let g_ov = Base.of_varinfo (Cil.makeGlobalVar "api_probe_ov_g32" Cil_const.intType) in
  let mk_loc o n = Locations.make (Bits.inject g_ov (iv_single o)) (`Value (z n)) in
  let check_overlaps label ~partial (o1, s1) (o2, s2) expected =
    let w_hint =
      Printf.sprintf "partial=%b (%d+%d) vs (%d+%d)" partial o1 s1 o2 s2
    in
    run_check ~group ~op:"locations_overlaps_partial" ~check:label ~witness_hint:w_hint (fun () ->
        let res = Locations.overlaps ~partial (mk_loc o1 s1) (mk_loc o2 s2) in
        (res = expected, Printf.sprintf "res=%b expected=%b" res expected, w_hint))
  in
  if profile <> "fuzz" then (
    check_overlaps "prefix_0_8_vs_0_16" ~partial:true (0, 8) (0, 16) true;
    check_overlaps "prefix_0_16_vs_0_8" ~partial:true (0, 16) (0, 8) true;
    check_overlaps "prefix_8_8_vs_8_24" ~partial:true (8, 8) (8, 24) true;
    check_overlaps "prefix_not_partial" ~partial:false (0, 8) (0, 16) true;
    check_overlaps "equal_partial" ~partial:true (0, 8) (0, 8) false;
    check_overlaps "equal_not_partial" ~partial:false (0, 8) (0, 8) true;
    check_overlaps "inner_partial" ~partial:true (0, 16) (8, 8) true;
    check_overlaps "disjoint_partial" ~partial:true (0, 8) (8, 8) false;
    check_overlaps "zero_size_partial" ~partial:true (0, 0) (0, 8) false);
  for k = 1 to count_for ~quick:20 ~full:100 ~fuzz:200 do
    let o1 = rng_int 4 * 8 in
    let s1 = (1 + rng_int 4) * 8 in
    let o2 = rng_int 4 * 8 in
    let s2 = (1 + rng_int 4) * 8 in
    let overlaps_any = o1 < o2 + s2 && o2 < o1 + s1 in
    let exact_same = o1 = o2 && s1 = s2 in
    let expected = overlaps_any && not exact_same in
    check_overlaps (Printf.sprintf "rand_%d" k) ~partial:true (o1, s1) (o2, s2) expected
  done;

  (* 2.5 Lmap / Cvalue.Model.add_binding exact on imprecise locations *)
  let g_a = Base.of_varinfo (Cil.makeGlobalVar "api_probe_lmap_a" Cil_const.intType) in
  let g_b = Base.of_varinfo (Cil.makeGlobalVar "api_probe_lmap_b" Cil_const.intType) in
  let byte_loc base idx = Locations.make (Bits.inject base (iv_single (8 * idx))) (`Value (z 8)) in
  let init_model =
    let add_var st b =
      let om = Offsm.create_isotropic ~size:(z 32) vu0 in
      let st = Model.add_base b om st in
      Model.add_binding ~exact:true st (byte_loc b 0) v_1
    in
    List.fold_left add_var Model.empty_map [ g_a; g_b ]
  in
  let read_model st loc = VU.get_v (Model.find_indeterminate ~conflate_bottom:true st loc) in
  let v_5 = V.inject_int (z 5) in
  if profile <> "fuzz" then (
    let two_bases =
      Locations.make (Bits.join (Bits.inject g_a Ival.zero) (Bits.inject g_b Ival.zero)) (`Value (z 8))
    in
    let st_tb = Model.add_binding ~exact:true init_model two_bases v_5 in
    run_check ~group ~op:"lmap_add_binding" ~check:"two_bases_preserves_a0"
      ~witness_hint:"write {5} at {a+0, b+0}, read a[0] must contain 1" (fun () ->
        let v = read_model st_tb (byte_loc g_a 0) in
        (V.is_included v_1 v, "read=" ^ pp_v v, "a[0] must include 1"));
    run_check ~group ~op:"lmap_add_binding" ~check:"two_bases_preserves_b0"
      ~witness_hint:"write {5} at {a+0, b+0}, read b[0] must contain 1" (fun () ->
        let v = read_model st_tb (byte_loc g_b 0) in
        (V.is_included v_1 v, "read=" ^ pp_v v, "b[0] must include 1"));
    let two_offsets =
      Locations.make (Bits.inject g_a (iv_itv ~lo:0 ~hi:8 ~rem:0 ~modu:8)) (`Value (z 8))
    in
    let st_to = Model.add_binding ~exact:true init_model two_offsets v_5 in
    run_check ~group ~op:"lmap_add_binding" ~check:"two_offsets_preserves_a0"
      ~witness_hint:"write {5} at {a+0, a+8}, read a[0] must contain 1" (fun () ->
        let v = read_model st_to (byte_loc g_a 0) in
        (V.is_included v_1 v, "read=" ^ pp_v v, "a[0] must include 1"));
    run_check ~group ~op:"lmap_add_binding" ~check:"precise_strong_update"
      ~witness_hint:"write {5} at a+0, read a[0] == {5}" (fun () ->
        let st_p = Model.add_binding ~exact:true init_model (byte_loc g_a 0) v_5 in
        let v = read_model st_p (byte_loc g_a 0) in
        (V.equal v v_5, "read=" ^ pp_v v, "a[0] == {5}")));

  (* 2.6 Lmap / Cvalue.Model.merge ~into:Top *)
  let describe_model m =
    if Model.is_top m then "top"
    else if not (Model.is_reachable m) then "bottom"
    else if Model.is_empty_map m then "empty_map"
    else "map"
  in
  let check_merge label into_m src_m expected =
    run_check ~group ~op:"lmap_merge_into_top" ~check:label ~witness_hint:label (fun () ->
        let res = describe_model (Model.merge ~into:into_m src_m) in
        (res = expected, Printf.sprintf "res=%s expected=%s" res expected, label))
  in
  if profile <> "fuzz" then (
    check_merge "empty_into_top" Model.top Model.empty_map "top";
    check_merge "map_into_top" Model.top init_model "top";
    check_merge "top_into_map" init_model Model.top "top";
    check_merge "bottom_into_map" init_model Model.bottom "bottom";
    check_merge "bottom_into_top" Model.top Model.bottom "bottom";
    check_merge "map_into_map" init_model init_model "map");

  (* 2.7 Lmap / Cvalue.Model.paste_offsetmap size-0 garbled dst *)
  if profile <> "fuzz" then (
    let check_paste_zero label dst_addr =
      run_check ~group ~op:"lmap_paste_size0_garbled" ~check:label ~witness_hint:label (fun () ->
          let m =
            Model.paste_offsetmap ~from:Offsm.empty ~dst_addr ~size:Z.zero ~exact:true init_model
          in
          let reach = Model.is_reachable m in
          let unch = Model.equal m init_model in
          (reach && unch, Printf.sprintf "reachable=%b unchanged=%b" reach unch, label))
    in
    let garbled =
      Bits.inject_top_origin Origin.unknown (Base.Hptset.add g_a (Base.Hptset.singleton g_b))
    in
    check_paste_zero "zero_size_garbled_dst" garbled;
    check_paste_zero "zero_size_precise_dst" (Bits.inject g_a Ival.zero);
    check_paste_zero "zero_size_two_bases_dst"
      (Bits.join (Bits.inject g_a Ival.zero) (Bits.inject g_b Ival.zero)));

  (* 2.8 Lmap_bitwise.is_included fast path with default=true *)
  if profile <> "fuzz" then (
    let whole32 b = Memory_zone.inject b (Int_Intervals.inject_bounds Z.zero (z 31)) in
    let g_false = LmapBitTop.add_binding ~exact:true LmapBitTop.empty (whole32 g_a) false in
    let l_true = LmapBitTop.add_binding ~exact:true LmapBitTop.empty (whole32 g_b) true in
    let g_true = LmapBitTop.add_binding ~exact:true LmapBitTop.empty (whole32 g_a) true in
    let check_bw_incl label m1 m2 expected =
      run_check ~group ~op:"lmap_bitwise_is_included" ~check:label ~witness_hint:label (fun () ->
          let res = LmapBitTop.is_included m1 m2 in
          (res = expected, Printf.sprintf "res=%b expected=%b" res expected, label))
    in
    check_bw_incl "empty_in_g_false" LmapBitTop.empty g_false false;
    check_bw_incl "l_true_in_g_false" l_true g_false false;
    check_bw_incl "g_false_in_empty" g_false LmapBitTop.empty true;
    check_bw_incl "empty_in_g_true" LmapBitTop.empty g_true true;
    check_bw_incl "empty_in_empty" LmapBitTop.empty LmapBitTop.empty true);

  (* 2.9 Lmap_bitwise.add_binding_loc imprecise exact *)
  if profile <> "fuzz" then (
    let g64 = Base.of_varinfo (Cil.makeGlobalVar "api_probe_bw_g64" Cil_const.longLongType) in
    let bits_z b lo hi = Memory_zone.inject b (Int_Intervals.inject_bounds (z lo) (z hi)) in
    let init_bw =
      let m = LmapBitBot.add_binding ~exact:true LmapBitBot.empty (bits_z g64 0 63) true in
      LmapBitBot.add_binding ~exact:true m (bits_z g_a 0 31) true
    in
    let get_bit m b i =
      match LmapBitBot.find m (bits_z b i i) with
      | `Bottom -> false
      | `Value v -> v
    in
    let two_offsets =
      Locations.make (Bits.inject g64 (iv_itv ~lo:0 ~hi:32 ~rem:0 ~modu:32)) (`Value (z 8))
    in
    let m_to = LmapBitBot.add_binding_loc ~exact:true init_bw two_offsets false in
    run_check ~group ~op:"lmap_bitwise_add_binding_loc" ~check:"two_offsets_g64_bit0"
      ~witness_hint:"write false at g64+{0,32} (8 bits)" (fun () ->
        let b0 = get_bit m_to g64 0 in
        (b0, Printf.sprintf "bit0=%b expected=true" b0, "g64 bit0"));
    run_check ~group ~op:"lmap_bitwise_add_binding_loc" ~check:"two_offsets_g64_bit32"
      ~witness_hint:"write false at g64+{0,32} (8 bits)" (fun () ->
        let b32 = get_bit m_to g64 32 in
        (b32, Printf.sprintf "bit32=%b expected=true" b32, "g64 bit32"));
    let two_bases =
      Locations.make (Bits.join (Bits.inject g_a Ival.zero) (Bits.inject g64 Ival.zero)) (`Value (z 8))
    in
    let m_tb = LmapBitBot.add_binding_loc ~exact:true init_bw two_bases false in
    run_check ~group ~op:"lmap_bitwise_add_binding_loc" ~check:"two_bases_g64_bit0"
      ~witness_hint:"write false at {g32+0, g64+0} (8 bits)" (fun () ->
        let b0 = get_bit m_tb g64 0 in
        (b0, Printf.sprintf "bit0=%b expected=true" b0, "g64 bit0"));
    let precise = Locations.make (Bits.inject g64 Ival.zero) (`Value (z 8)) in
    let m_p = LmapBitBot.add_binding_loc ~exact:true init_bw precise false in
    run_check ~group ~op:"lmap_bitwise_add_binding_loc" ~check:"precise_g64_bit0_cleared"
      ~witness_hint:"write false at g64+0 (8 bits)" (fun () ->
        let b0 = get_bit m_p g64 0 and b8 = get_bit m_p g64 8 in
        ((not b0) && b8, Printf.sprintf "bit0=%b bit8=%b" b0 b8, "precise update")));

  (* 2.10 Base.offset_for_validity ~bitfield:false crash freedom *)
  if profile <> "fuzz" then (
    let mk_mem_var name validity =
      let vi = Cil.makeGlobalVar ~source:false name Cil_const.charType in
      Base.register_memory_var vi validity
    in
    let k_1_6 = mk_mem_var "api_probe_k_1_6" (Base.Known (Z.one, z 6)) in
    let k_9_14 = mk_mem_var "api_probe_k_9_14" (Base.Known (z 9, z 14)) in
    let k_0_31 = mk_mem_var "api_probe_k_0_31" (Base.Known (Z.zero, z 31)) in
    run_check ~group ~op:"base_offset_for_validity" ~check:"valid_offset_known_1_6"
      ~witness_hint:"Base.valid_offset ~bitfield:false (Read 1) Known(1,6)" (fun () ->
        let iv = Base.valid_offset ~bitfield:false (Base.Read Z.one) k_1_6 in
        (Ival.is_bottom iv, "res=" ^ pp_ival iv, "Known(1,6) -> bottom"));
    run_check ~group ~op:"base_offset_for_validity" ~check:"valid_offset_known_9_14"
      ~witness_hint:"Base.valid_offset ~bitfield:false (Read 1) Known(9,14)" (fun () ->
        let iv = Base.valid_offset ~bitfield:false (Base.Read Z.one) k_9_14 in
        (Ival.is_bottom iv, "res=" ^ pp_ival iv, "Known(9,14) -> bottom"));
    run_check ~group ~op:"base_offset_for_validity" ~check:"valid_part_known_1_6"
      ~witness_hint:"Locations.valid_part Read ~bitfield:false on Known(1,6)" (fun () ->
        let loc = Locations.make (Bits.inject k_1_6 (iv_range (Some 0) (Some 8))) (`Value Z.one) in
        let valid = Locations.valid_part Locations.Read ~bitfield:false loc in
        (Locations.is_bottom valid, Printf.sprintf "is_bottom=%b" (Locations.is_bottom valid), "Known(1,6)"));
    run_check ~group ~op:"base_offset_for_validity" ~check:"valid_offset_known_0_31"
      ~witness_hint:"Base.valid_offset ~bitfield:false (Read 1) Known(0,31)" (fun () ->
        let iv = Base.valid_offset ~bitfield:false (Base.Read Z.one) k_0_31 in
        (not (Ival.is_bottom iv), "res=" ^ pp_ival iv, "Known(0,31) -> {0; 8; 16; 24}")));

  (* 2.11 Memory_zone.of_bases bit bound check *)
  if profile <> "fuzz" then (
    let g8 = Base.of_varinfo (Cil.makeGlobalVar "api_probe_of_bases_g8" Cil_const.charType) in
    let check_of_bases label bases =
      run_check ~group ~op:"memory_zone_of_bases" ~check:label ~witness_hint:label (fun () ->
          let zone = Memory_zone.of_bases bases in
          let expected =
            Base.Hptset.fold
              (fun b acc -> Memory_zone.join acc (Locations.enumerate_bits (Locations.of_base b)))
              bases Memory_zone.bottom
          in
          let ok = Memory_zone.equal zone expected in
          let detail =
            Printf.sprintf "got=%s expected=%s"
              (one_line (Format.asprintf "%a" Memory_zone.pretty zone))
              (one_line (Format.asprintf "%a" Memory_zone.pretty expected))
          in
          (ok, detail, label))
    in
    check_of_bases "int32_base" (Base.Hptset.singleton g_a);
    check_of_bases "char8_base" (Base.Hptset.singleton g8);
    check_of_bases "int32_and_char8" (Base.Hptset.add g8 (Base.Hptset.singleton g_a)));

  (* 2.12 Alarmset.combine canonicality check *)
  if profile <> "fuzz" then (
    let loc = Fileloc.generated "domain_api_probe" in
    let e0 = Cil.zero ~loc in
    let a0 = Alarms.Division_by_zero e0 in
    run_check ~group ~op:"alarmset_combine" ~check:"combine_set_true_all_with_none_canonical"
      ~witness_hint:"combine (set a0 True all) none" (fun () ->
        let lhs = AS.set a0 AS.True AS.all in
        let res = AS.combine lhs AS.none in
        let empty = AS.is_empty res in
        let eq_none = AS.equal res AS.none in
        let ok = empty && eq_none in
        let detail =
          Printf.sprintf "res=%s is_empty=%b equal_none=%b"
            (one_line (Format.asprintf "%a" AS.pretty res))
            empty eq_none
        in
        (ok, detail, "combine (set Division_by_zero(0) True all) none"));
    run_check ~group ~op:"alarmset_combine" ~check:"combine_none_none"
      ~witness_hint:"combine none none" (fun () ->
        let res = AS.combine AS.none AS.none in
        let ok = AS.is_empty res && AS.equal res AS.none in
        (ok, Printf.sprintf "is_empty=%b" (AS.is_empty res), "combine none none")))

(* ======================================================================== *)
(* Group 3: eva_domains_api                                                 *)
(* ======================================================================== *)

let rec top_ctx : type c. c Eva__Abstract_context.dependencies -> c = function
  | Leaf (module Ctx) -> Ctx.top
  | Node (l, r) -> (top_ctx l, top_ctx r)

let run_eva_domains_api () =
  let group = "eva_domains_api" in
  let module Hcexprs = Eva__Hcexprs in
  let module Eva_ast = Eva__Eva_ast in
  let module Eq = Eva__Equality.Equality in
  let module EqSet = Eva__Equality.Set in
  let module OffsmV = Eva__Offsm_value in
  let module Offsm = Cvalue.V_Offsetmap in
  let module VU = Cvalue.V_Or_Uninitialized in
  let module V = Cvalue.V in

  let loc = Current_loc.get () in
  let vars =
    Array.init 6 (fun i ->
        let vi = Cil.makeGlobalVar (Printf.sprintf "api_probe_eq_v%d" i) Cil_const.intType in
        let lv = Eva_ast.Build.var vi in
        ((Hcexprs.HCE.of_lval lv, Hcexprs.empty_lvalues), vi))
  in
  let mk_add i j =
    let _, vi = vars.(i) and _, vj = vars.(j) in
    let cil_e =
      Cil.new_exp ~loc
        (Cil_types.BinOp (Cil_types.PlusA, Cil.evar ~loc vi, Cil.evar ~loc vj, Cil_const.intType))
    in
    let e = Eva_ast.translate_exp cil_e in
    (Hcexprs.HCE.of_exp e, Hcexprs.syntactic_lvalues e)
  in
  let atoms =
    [|
      fst vars.(0);
      fst vars.(1);
      fst vars.(2);
      fst vars.(3);
      fst vars.(4);
      fst vars.(5);
      mk_add 0 1;
      mk_add 1 2;
      mk_add 2 3;
      mk_add 3 4;
    |]
  in
  let partition_consistent s =
    let ok = ref true in
    Array.iter
      (fun (h, _) ->
        match EqSet.find_option h s with
        | None -> ()
        | Some c ->
          Hcexprs.HCESet.iter
            (fun h2 ->
              match EqSet.find_option h2 s with
              | Some c2 when Eq.equal c c2 -> ()
              | _ -> ok := false)
            (Eq.to_set c))
      atoms;
    !ok
  in

  (* 3.1 Eva__Equality.Set.union partition & subset invariant *)
  let check_eq_union label ua ub =
    run_check ~group ~op:"equality_set_union" ~check:label ~witness_hint:label (fun () ->
        let uab = EqSet.union ua ub in
        let sub_a = EqSet.subset ua uab in
        let sub_b = EqSet.subset ub uab in
        let part_ok = partition_consistent uab in
        let ok = sub_a && sub_b && part_ok in
        let detail =
          Printf.sprintf "subset_a=%b subset_b=%b partition_consistent=%b" sub_a sub_b part_ok
        in
        (ok, detail, label))
  in
  if profile <> "fuzz" then (
    let a0 = atoms.(0) and a2 = atoms.(2) and a3 = atoms.(3) and a4 = atoms.(4) in
    let e01 = atoms.(6) and e23 = atoms.(8) and e34 = atoms.(9) in
    let ua =
      EqSet.empty |> EqSet.unite a0 a4 |> EqSet.unite a0 e23 |> EqSet.unite a0 e34
      |> EqSet.unite a2 a3
    in
    let ub = EqSet.empty |> EqSet.unite a3 a4 |> EqSet.unite e01 e23 in
    check_eq_union "curated_transitive_overlap_ab" ua ub;
    check_eq_union "curated_transitive_overlap_ba" ub ua;
    for shift = 0 to 5 do
      let at idx = atoms.((idx + shift) mod Array.length atoms) in
      let u1 =
        EqSet.empty |> EqSet.unite (at 0) (at 4) |> EqSet.unite (at 0) (at 8)
        |> EqSet.unite (at 0) (at 9) |> EqSet.unite (at 2) (at 3)
      in
      let u2 = EqSet.empty |> EqSet.unite (at 3) (at 4) |> EqSet.unite (at 6) (at 8) in
      check_eq_union (Printf.sprintf "curated_shift_%d" shift) u1 u2
    done;
    let s1 = EqSet.empty |> EqSet.unite atoms.(0) atoms.(1) in
    let s2 = EqSet.empty |> EqSet.unite atoms.(2) atoms.(3) in
    check_eq_union "disjoint_pairs" s1 s2);
  let rand_eq_set n_unites =
    let rec loop k acc =
      if k = 0 then acc
      else
        let i = rng_int (Array.length atoms) in
        let j = rng_int (Array.length atoms) in
        if i = j then loop (k - 1) acc else loop (k - 1) (EqSet.unite atoms.(i) atoms.(j) acc)
    in
    loop n_unites EqSet.empty
  in
  for k = 1 to count_for ~quick:40 ~full:200 ~fuzz:400 do
    let ua = rand_eq_set (2 + rng_int 5) in
    let ub = rand_eq_set (2 + rng_int 5) in
    check_eq_union (Printf.sprintf "rand_%d" k) ua ub
  done;

  (* 3.2 Eva__Equality.Set.choose invariant *)
  let check_eq_choose label s =
    run_check ~group ~op:"equality_set_choose" ~check:label ~witness_hint:label (fun () ->
        let chosen = EqSet.choose s in
        let non_empty = not (Hcexprs.HCESet.is_empty (Eq.to_set chosen)) in
        let mem_ok = EqSet.mem chosen s in
        let ok = non_empty && mem_ok in
        let detail = Printf.sprintf "non_empty=%b mem=%b" non_empty mem_ok in
        (ok, detail, label))
  in
  if profile <> "fuzz" then (
    let _, v0 = vars.(0) in
    let e_v0_plus_1 =
      let cil_e =
        Cil.new_exp ~loc
          (Cil_types.BinOp (Cil_types.PlusA, Cil.evar ~loc v0, Cil.one ~loc, Cil_const.intType))
      in
      let e = Eva_ast.translate_exp cil_e in
      (Hcexprs.HCE.of_exp e, Hcexprs.syntactic_lvalues e)
    in
    let s_dep = EqSet.unite atoms.(1) e_v0_plus_1 EqSet.empty in
    check_eq_choose "dep_only_lvalue" s_dep;
    let s_simple = EqSet.unite atoms.(0) atoms.(1) EqSet.empty in
    check_eq_choose "simple_var_pair" s_simple);
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let s = rand_eq_set (1 + rng_int 4) in
    if not (EqSet.is_empty s) then check_eq_choose (Printf.sprintf "rand_%d" k) s
  done;

  (* 3.3 Offsm_value.merge_list negative Rel remainder *)
  let ctx = Eva__Abstract_value.{ from_domains = top_ctx OffsmV.Offsm.context } in
  let all_rel_ok o =
    Offsm.fold (fun _ (_v, modu, rem) acc -> acc && Abstract_interp.Rel.check ~rem ~modu) o true
  in
  let validity32 = Base.Known (Z.zero, z 31) in
  let check_offsm_rel label bop o1 o2 =
    run_check ~group ~op:"offsm_merge_list_rem" ~check:label ~witness_hint:label (fun () ->
        match OffsmV.Offsm.forward_binop ctx Cil_const.uintType bop (O o1) (O o2) with
        | `Value (O res) ->
          let rel_ok = all_rel_ok res in
          (rel_ok, Printf.sprintf "all_rel_ok=%b" rel_ok, label)
        | `Value OffsmV.Top -> (true, "Top", label)
        | `Bottom -> (false, "unexpected Bottom", label))
  in
  if profile <> "fuzz" then (
    let o_ff =
      Offsm.create ~size:(z 32) ~size_v:(z 32) (VU.initialized (V.inject_int (z 0xFF)))
    in
    let o_range32 =
      Offsm.create ~size:(z 32) ~size_v:(z 32)
        (VU.initialized
           (V.inject_ival
              (Ival.inject_range (Some Z.zero) (Some (Z.of_string "0xFFFFFFFE")))))
    in
    let o_ffff =
      Offsm.create ~size:(z 32) ~size_v:(z 32) (VU.initialized (V.inject_int (z 0xFFFF)))
    in
    let o_rep16 =
      Offsm.create ~size:(z 32) ~size_v:(z 16)
        (VU.initialized (V.inject_ival (iv_range (Some 0) (Some 0xFFFE))))
    in
    check_offsm_rel "bor_ff_range32" Eva_ast.BOr o_ff o_range32;
    check_offsm_rel "bor_range32_ff" Eva_ast.BOr o_range32 o_ff;
    check_offsm_rel "bor_ffff_rep16" Eva_ast.BOr o_ffff o_rep16;
    check_offsm_rel "bxor_ff_range32" Eva_ast.BXor o_ff o_range32;
    check_offsm_rel "band_ff_range32" Eva_ast.BAnd o_ff o_range32);
  for k = 1 to count_for ~quick:15 ~full:60 ~fuzz:120 do
    let sz_v1 = [| 8; 16; 32 |].(rng_int 3) in
    let sz_v2 = [| 8; 16; 32 |].(rng_int 3) in
    let v1 = VU.initialized (V.inject_ival (random_int_ival ~max_abs:65535)) in
    let v2 = VU.initialized (V.inject_ival (random_int_ival ~max_abs:65535)) in
    let o1 = Offsm.create ~size:(z 32) ~size_v:(z sz_v1) v1 in
    let o2 = Offsm.create ~size:(z 32) ~size_v:(z sz_v2) v2 in
    let bop = [| Eva_ast.BOr; Eva_ast.BAnd; Eva_ast.BXor |].(rng_int 3) in
    check_offsm_rel (Printf.sprintf "rand_%d" k) bop o1 o2
  done;

  (* 3.4 Offsm_value.merge_list mismatched widths crash freedom *)
  let check_offsm_width label bop o1 o2 =
    run_check ~group ~op:"offsm_merge_list_width" ~check:label ~witness_hint:label (fun () ->
        let v = OffsmV.Offsm.forward_binop ctx Cil_const.uintType bop (O o1) (O o2) in
        let detail =
          one_line
            (Format.asprintf "%a" (Lattice_bounds.Bottom.pretty OffsmV.Offsm.pretty) v)
        in
        (true, detail, label))
  in
  if profile <> "fuzz" then (
    let mk_iso sz n =
      Offsm.create_isotropic ~size:(z sz) (VU.initialized (V.inject_int (z n)))
    in
    let o32 = mk_iso 32 0 and o16 = mk_iso 16 0 and o8 = mk_iso 8 0 in
    check_offsm_width "bor_32_8" Eva_ast.BOr o32 o8;
    check_offsm_width "band_8_32" Eva_ast.BAnd o8 o32;
    check_offsm_width "bxor_32_16" Eva_ast.BXor o32 o16;
    check_offsm_width "bor_32_32_matched" Eva_ast.BOr o32 o32);

  (* 3.5 Offsm_value.read_bit / cast indeterminate bits soundness *)
  let read_bits ~start ~size o =
    let val_b = Base.Known (Z.zero, Z.pred (Z.add start size)) in
    match Offsm.find ~validity:val_b ~offsets:(Ival.inject_singleton start) ~size o with
    | `Bottom -> assert false
    | `Value v -> v
  in
  if profile <> "fuzz" then (
    let o_uninit = Offsm.create_isotropic ~size:(z 8) VU.uninitialized in
    let o_esc =
      Offsm.create_isotropic ~size:(z 8) (VU.make ~initialized:true ~escaping:true V.bottom)
    in
    let o_zero = Offsm.create_isotropic ~size:(z 8) (VU.initialized V.singleton_zero) in
    let check_bor_indet label o1 o2 ~exp_init ~exp_noesc ~exp_bot =
      run_check ~group ~op:"offsm_read_bit_uninit" ~check:label ~witness_hint:label (fun () ->
          match OffsmV.Offsm.forward_binop ctx Cil_const.ucharType Eva_ast.BOr (O o1) (O o2) with
          | `Value (O res) ->
            let v = read_bits ~start:Z.zero ~size:(z 8) res in
            let init = VU.is_initialized v in
            let noesc = VU.is_noesc v in
            let bot = VU.is_bottom v in
            let ok = init = exp_init && noesc = exp_noesc && bot = exp_bot in
            let detail =
              Printf.sprintf "init=%b noesc=%b bot=%b v=%s" init noesc bot (pp_vu v)
            in
            (ok, detail, label)
          | _ -> (false, "unexpected TopO/Bottom", label))
    in
    check_bor_indet "bor_uninit_zero" o_uninit o_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
    check_bor_indet "bor_esc_zero" o_esc o_zero ~exp_init:true ~exp_noesc:false ~exp_bot:false;
    check_bor_indet "bor_zero_zero" o_zero o_zero ~exp_init:true ~exp_noesc:true ~exp_bot:false;
    run_check ~group ~op:"offsm_read_bit_uninit" ~check:"cast_signed_uninit"
      ~witness_hint:"cast 8->16 signed on UNINITIALIZED" (fun () ->
        let res = OffsmV.cast ~old_size:(z 8) ~new_size:(z 16) ~signed:true o_uninit in
        let hi = read_bits ~start:(z 8) ~size:(z 8) res in
        let init = VU.is_initialized hi in
        let noesc = VU.is_noesc hi in
        let bot = VU.is_bottom hi in
        let ok = (not init) && noesc && not bot in
        (ok, Printf.sprintf "hi_init=%b hi_noesc=%b hi_bot=%b hi=%s" init noesc bot (pp_vu hi),
         "signed cast of UNINITIALIZED")));

  (* 3.6 Offsm_value.bnot crash freedom on float slices *)
  let check_offsm_bnot label o =
    run_check ~group ~op:"offsm_bnot_float" ~check:label ~witness_hint:label (fun () ->
        let v = OffsmV.Offsm.forward_unop ctx Cil_const.uintType Eva_ast.BNot (O o) in
        let detail =
          one_line
            (Format.asprintf "%a" (Lattice_bounds.Bottom.pretty OffsmV.Offsm.pretty) v)
        in
        (true, detail, label))
  in
  if profile <> "fuzz" then (
    let mk_float f = VU.initialized (V.inject_float f) in
    let f15 = fval_single 1.5 in
    let o_f32 = Offsm.create ~size:(z 32) ~size_v:(z 32) (mk_float f15) in
    let o_f64 = Offsm.create ~size:(z 64) ~size_v:(z 64) (mk_float f15) in
    let o_f16 = Offsm.create ~size:(z 16) ~size_v:(z 16) (mk_float f15) in
    let o_int =
      Offsm.create ~size:(z 32) ~size_v:(z 32) (VU.initialized (V.inject_int (z 5)))
    in
    let _ = validity32 in
    check_offsm_bnot "float32_1_5" o_f32;
    check_offsm_bnot "float64_1_5" o_f64;
    check_offsm_bnot "float16_non_ieee" o_f16;
    check_offsm_bnot "int32_5" o_int)

let run () =
  Ast.compute ();
  if group_enabled "cvalue_lattice" then (
    reseed_group 1;
    run_cvalue_lattice ());
  if group_enabled "offsetmap_model" then (
    reseed_group 2;
    run_offsetmap_model ());
  if group_enabled "eva_domains_api" then (
    reseed_group 3;
    run_eva_domains_api ());
  match !out_ch_ref with
  | Some (ch, should_close) ->
    flush ch;
    if should_close then close_out ch
  | None -> ()

let () = Boot.Main.extend run
