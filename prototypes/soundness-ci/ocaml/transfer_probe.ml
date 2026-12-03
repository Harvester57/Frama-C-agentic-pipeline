(* Automated transfer-function soundness probe for Frama-C kernel lattices
   (Ival and Fval). Compiled with `ocamlfind ocamlopt -package frama-c.kernel
   -shared -open Frama_c_kernel` and loaded via `frama-c -load-module` with
   zero modifications to Frama-C itself.

   Profiles (`SOUNDNESS_PROFILE`):
     - `quick`: curated deterministic boundary grid (~8.5k cases)
     - `full`:  larger deterministic grid + extra random samples
     - `fuzz`:  pure randomized wave sized by `SOUNDNESS_WAVE_SIZE` and seeded
                by `SOUNDNESS_SEED` + `SOUNDNESS_WAVE`, covering all 11 domains

   Emits one UTF-8 JSON object per line to SOUNDNESS_OUT (or stdout if unset). *)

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
  let null = "null"
  let opt f = function None -> null | Some x -> f x
  let list items = "[" ^ String.concat "," items ^ "]"

  let obj fields =
    let parts = List.map (fun (k, v) -> Printf.sprintf "%s:%s" (str k) v) fields in
    "{" ^ String.concat "," parts ^ "}"
end

let env_or key default =
  match Sys.getenv_opt key with
  | Some v when String.trim v <> "" -> String.trim v
  | _ -> default

let profile = env_or "SOUNDNESS_PROFILE" "quick"
let seed = int_of_string (env_or "SOUNDNESS_SEED" "42")
let wave = int_of_string (env_or "SOUNDNESS_WAVE" "0")
let wave_size = max 1 (int_of_string (env_or "SOUNDNESS_WAVE_SIZE" "25"))

(* Per-domain RNG derived solely from `seed` and a fixed domain tag so that
   replaying `--profile fuzz --seed <wave_seed> --domains <dom>` reproduces
   the exact same inputs as `--domains all` on any wave. *)
let rng_state = ref (Random.State.make [| seed; 17 |])
let reseed_domain tag = rng_state := Random.State.make [| seed; tag * 2654435761 + 17 |]
let rng_int n = Random.State.int !rng_state n
let rng_int64 n = Random.State.int64 !rng_state n
let rng_bool () = Random.State.bool !rng_state

let enabled_domains =
  let raw = env_or "SOUNDNESS_DOMAINS" "all" in
  if raw = "all" then None
  else
    let parts =
      String.split_on_char ',' raw
      |> List.map String.trim
      |> List.filter (fun s -> s <> "")
    in
    Some parts

let domain_enabled d =
  match enabled_domains with
  | None -> true
  | Some ds -> List.mem d ds

let extra_random =
  match Sys.getenv_opt "SOUNDNESS_EXTRA_RANDOM" with
  | Some v when String.trim v <> "" -> int_of_string (String.trim v)
  | _ -> if profile = "full" then 40 else 0

let out_ch, close_out_ch =
  match Sys.getenv_opt "SOUNDNESS_OUT" with
  | Some p when String.trim p <> "" ->
    let ch = open_out_bin (String.trim p) in
    (ch, true)
  | _ -> (stdout, false)

let case_counter = ref 0

let emit_record ~domain ~op ~params ~inputs ~output ~pretty =
  incr case_counter;
  let id =
    if wave > 0 then Printf.sprintf "w%03d_%s_%06d" wave op !case_counter
    else Printf.sprintf "%s_%06d" op !case_counter
  in
  let line =
    J.obj
      [
        ("schema_version", J.int 1);
        ("id", J.str id);
        ("wave", J.int wave);
        ("seed", J.int seed);
        ("domain", J.str domain);
        ("op", J.str op);
        ("params", J.obj params);
        ("inputs", J.obj inputs);
        ("output", output);
        ("pretty", J.str pretty);
      ]
  in
  output_string out_ch line;
  output_char out_ch '\n'

let clean_exn_msg exn =
  let raw =
    match exn with
    | Log.AbortFatal ev -> "AbortFatal: " ^ Rich_text.plain ev.Log.evt_message
    | Log.AbortError ev -> "AbortError: " ^ Rich_text.plain ev.Log.evt_message
    | _ -> Printexc.to_string exn
  in
  raw |> String.split_on_char '\n' |> List.map String.trim
  |> List.filter (fun s -> s <> "")
  |> String.concat " "

let json_of_crash msg =
  J.obj [ ("kind", J.str "crash"); ("message", J.str msg) ]

let eval_safe ~domain ~op ~params ~inputs ~input_pretty ~eval ~to_json ~to_pretty =
  try
    let r = eval () in
    emit_record ~domain ~op ~params ~inputs ~output:(to_json r)
      ~pretty:(Printf.sprintf "%s -> %s" input_pretty (to_pretty r))
  with exn ->
    Floating_point.set_rounding_mode Floating_point.Nearest_even;
    let msg = clean_exn_msg exn in
    emit_record ~domain ~op ~params ~inputs ~output:(json_of_crash msg)
      ~pretty:(Printf.sprintf "%s -> CRASH(%s)" input_pretty msg)

(* ---------- Exact serialization of Ival / Fval / truth ---------- *)

let prec_name = function
  | Fval.Single -> "single"
  | Fval.Double -> "double"
  | Fval.Long_Double -> "long_double"
  | Fval.Real -> "real"

let fval_bound_hex prec f =
  let x = Fval.F.to_float f in
  match prec with
  | Fval.Single ->
    let b32 = Int32.bits_of_float x in
    let rt = Int32.float_of_bits b32 in
    let exact = Fval.F.equal f (Fval.F.of_float rt) in
    (Printf.sprintf "0x%08lx" b32, exact)
  | _ ->
    let b64 = Int64.bits_of_float x in
    (Printf.sprintf "0x%016Lx" b64, true)

let json_of_fval prec fv =
  let bounds, nan = Fval.min_and_max fv in
  match bounds with
  | None ->
    J.obj
      [
        ("kind", J.str "fval");
        ("prec", J.str (prec_name prec));
        ("min_hex", J.null);
        ("max_hex", J.null);
        ("nan", J.bool nan);
        ("bounds_exact", J.bool true);
      ]
  | Some (lo, hi) ->
    let lo_hex, lo_ok = fval_bound_hex prec lo in
    let hi_hex, hi_ok = fval_bound_hex prec hi in
    let extra =
      if lo_ok && hi_ok then []
      else
        [
          ("min_hex64", J.str (Printf.sprintf "0x%016Lx" (Int64.bits_of_float (Fval.F.to_float lo))));
          ("max_hex64", J.str (Printf.sprintf "0x%016Lx" (Int64.bits_of_float (Fval.F.to_float hi))));
        ]
    in
    J.obj
      ([
         ("kind", J.str "fval");
         ("prec", J.str (prec_name prec));
         ("min_hex", J.str lo_hex);
         ("max_hex", J.str hi_hex);
         ("nan", J.bool nan);
         ("bounds_exact", J.bool (lo_ok && hi_ok));
       ]
      @ extra)

let json_of_fval_or_bottom prec = function
  | `Bottom -> J.obj [ ("kind", J.str "bottom") ]
  | `Value fv -> json_of_fval prec fv

let json_of_int_ival iv =
  if Ival.is_bottom iv then J.obj [ ("kind", J.str "bottom") ]
  else if not (Ival.is_int iv) then
    failwith ("Expected integer Ival, got: " ^ Format.asprintf "%a" Ival.pretty iv)
  else
    match Ival.project_small_set iv with
    | Some zs ->
      J.obj
        [
          ("kind", J.str "int_set");
          ("values", J.list (List.map (fun z -> J.str (Z.to_string z)) zs));
        ]
    | None ->
      let lo, hi, rem, modu = Ival.min_max_r_mod iv in
      J.obj
        [
          ("kind", J.str "int_interval");
          ("min", J.opt (fun z -> J.str (Z.to_string z)) lo);
          ("max", J.opt (fun z -> J.str (Z.to_string z)) hi);
          ("rem", J.str (Z.to_string rem));
          ("modu", J.str (Z.to_string modu));
        ]

let json_of_float_ival prec iv =
  if Ival.is_bottom iv then J.obj [ ("kind", J.str "bottom") ]
  else if Ival.is_float iv then json_of_fval prec (Ival.project_float iv)
  else json_of_int_ival iv

let json_of_ival_or_bottom = function
  | `Bottom -> J.obj [ ("kind", J.str "bottom") ]
  | `Value iv -> json_of_int_ival iv

let json_of_truth = function
  | Abstract_interp.True -> J.obj [ ("kind", J.str "truth"); ("value", J.str "true") ]
  | Abstract_interp.False -> J.obj [ ("kind", J.str "truth"); ("value", J.str "false") ]
  | Abstract_interp.Unknown -> J.obj [ ("kind", J.str "truth"); ("value", J.str "unknown") ]

let pp_ival iv = Format.asprintf "%a" Ival.pretty iv
let pp_fval fv = Format.asprintf "%a" Fval.pretty fv

let pp_ival_or_bottom = function
  | `Bottom -> "Bottom"
  | `Value iv -> pp_ival iv

let pp_fval_or_bottom = function
  | `Bottom -> "Bottom"
  | `Value fv -> pp_fval fv

let pp_truth = function
  | Abstract_interp.True -> "True"
  | Abstract_interp.False -> "False"
  | Abstract_interp.Unknown -> "Unknown"

let json_of_bwd_mult_out = function
  | `Bottom -> J.obj [ ("kind", J.str "bottom") ]
  | `Value None -> J.obj [ ("kind", J.str "no_reduction") ]
  | `Value (Some v) -> json_of_int_ival v

let pp_bwd_mult_out = function
  | `Bottom -> "Bottom"
  | `Value None -> "None"
  | `Value (Some v) -> "Some " ^ pp_ival v

let json_of_fval_pair_or_bottom prec = function
  | `Bottom -> J.obj [ ("kind", J.str "bottom") ]
  | `Value (l', r') ->
    J.obj [ ("kind", J.str "pair"); ("left", json_of_fval prec l'); ("right", json_of_fval prec r') ]

let pp_fval_pair_or_bottom = function
  | `Bottom -> "Bottom"
  | `Value (l', r') -> Printf.sprintf "(%s, %s)" (pp_fval l') (pp_fval r')

(* ---------- Constructors for test grids ---------- *)

let z_of = Z.of_string
let z_int = Z.of_int
let iv_single n = Ival.inject_singleton (z_int n)
let iv_single_s s = Ival.inject_singleton (z_of s)

let iv_range lo hi =
  Ival.inject_range (Option.map z_of lo) (Option.map z_of hi)

let iv_itv ?lo ?hi ~rem ~modu () =
  Ival.inject_interval
    ~min:(Option.map z_of lo)
    ~max:(Option.map z_of hi)
    ~rem:(z_of rem)
    ~modu:(z_of modu)

let iv_set lst =
  List.fold_left (fun acc s -> Ival.join acc (iv_single_s s)) Ival.bottom lst

let all_relations : (string * Cil_types.relation) list =
  [
    ("lt", Cil_types.Rlt);
    ("gt", Cil_types.Rgt);
    ("le", Cil_types.Rle);
    ("ge", Cil_types.Rge);
    ("eq", Cil_types.Req);
    ("ne", Cil_types.Rneq);
  ]

(* Curated integer abstract values: singletons, small sets, straddling-zero
   intervals, signed/unsigned type boundaries, congruences, half-unbounded,
   and Top. *)
let core_int_ivals =
  [
    Ival.zero;
    Ival.one;
    Ival.minus_one;
    iv_single 2;
    iv_single (-2);
    iv_single (-128);
    iv_single 127;
    iv_single 255;
    iv_single_s "-2147483648";
    iv_single_s "2147483647";
    iv_set [ "-5"; "-1"; "0"; "3" ];
    iv_set [ "-8"; "8" ];
    iv_range (Some "0") (Some "1");
    iv_range (Some "-1") (Some "0");
    iv_range (Some "-1") (Some "1");
    iv_range (Some "1") (Some "10");
    iv_range (Some "-10") (Some "-1");
    iv_range (Some "-10") (Some "0");
    iv_range (Some "-10") (Some "10");
    iv_range (Some "-128") (Some "127");
    iv_range (Some "0") (Some "255");
    iv_range (Some "-2147483648") (Some "2147483647");
    iv_itv ~lo:"-10" ~hi:"10" ~rem:"0" ~modu:"2" ();
    iv_itv ~lo:"-9" ~hi:"11" ~rem:"1" ~modu:"2" ();
    iv_itv ~lo:"-15" ~hi:"17" ~rem:"1" ~modu:"4" ();
    iv_itv ~lo:"2" ~hi:"30" ~rem:"2" ~modu:"4" ();
    iv_range (Some "0") None;
    iv_range None (Some "0");
    iv_range (Some "1") None;
    iv_range None (Some "-1");
    Ival.top;
  ]

let quick_int_ivals =
  [
    Ival.zero;
    Ival.one;
    Ival.minus_one;
    iv_single (-2);
    iv_set [ "-5"; "0"; "3" ];
    iv_range (Some "-1") (Some "1");
    iv_range (Some "1") (Some "10");
    iv_range (Some "-10") (Some "-1");
    iv_range (Some "-10") (Some "0");
    iv_range (Some "-10") (Some "10");
    iv_range (Some "-128") (Some "127");
    iv_range (Some "0") (Some "255");
    iv_itv ~lo:"-9" ~hi:"11" ~rem:"1" ~modu:"2" ();
    iv_itv ~lo:"-15" ~hi:"17" ~rem:"1" ~modu:"4" ();
    iv_range (Some "0") None;
    iv_range None (Some "-1");
    Ival.top;
  ]

let int_ivals_for_profile () =
  if profile = "full" then core_int_ivals else quick_int_ivals

(* Bounded integer intervals fitting comfortably in [-2^58, 2^58-1] so
   128-bit signed BV bit-ops match infinite-precision two's-complement Z. *)
let bitwise_int_ivals =
  [
    Ival.zero;
    Ival.one;
    Ival.minus_one;
    iv_single (-2);
    iv_single 7;
    iv_single 127;
    iv_single (-128);
    iv_single 255;
    iv_set [ "-7"; "-1"; "0"; "5"; "12" ];
    iv_range (Some "0") (Some "15");
    iv_range (Some "-16") (Some "-1");
    iv_range (Some "-16") (Some "15");
    iv_range (Some "-128") (Some "127");
    iv_range (Some "0") (Some "255");
    iv_range (Some "-32768") (Some "32767");
    iv_range (Some "-2147483648") (Some "2147483647");
    iv_itv ~lo:"0" ~hi:"254" ~rem:"0" ~modu:"2" ();
    iv_itv ~lo:"-15" ~hi:"17" ~rem:"1" ~modu:"4" ();
    iv_itv ~lo:"2" ~hi:"62" ~rem:"2" ~modu:"4" ();
    iv_itv ~lo:"-64" ~hi:"64" ~rem:"0" ~modu:"8" ();
  ]

let quick_bitwise_ivals =
  [
    Ival.zero;
    Ival.one;
    Ival.minus_one;
    iv_single (-128);
    iv_set [ "-7"; "-1"; "0"; "5" ];
    iv_range (Some "-16") (Some "-1");
    iv_range (Some "-16") (Some "15");
    iv_range (Some "0") (Some "255");
    iv_range (Some "-2147483648") (Some "2147483647");
    iv_itv ~lo:"-15" ~hi:"17" ~rem:"1" ~modu:"4" ();
    iv_itv ~lo:"-64" ~hi:"64" ~rem:"0" ~modu:"8" ();
  ]

let shift_amounts =
  [
    Ival.zero;
    Ival.one;
    iv_single (-1);
    iv_single 3;
    iv_single 31;
    iv_range (Some "-2") (Some "3");
    iv_range (Some "0") (Some "4");
    iv_range (Some "1") (Some "8");
    iv_range (Some "0") (Some "31");
    iv_itv ~lo:"0" ~hi:"16" ~rem:"0" ~modu:"2" ();
    iv_set [ "-3"; "0"; "2"; "5" ];
  ]

let random_bounded_ival ~max_abs =
  let kind = rng_int 4 in
  if kind = 0 then
    let n = rng_int (2 * max_abs + 1) - max_abs in
    iv_single n
  else if kind = 1 then
    let count = 2 + rng_int 4 in
    let rec build k acc =
      if k = 0 then acc
      else
        let n = rng_int (2 * max_abs + 1) - max_abs in
        build (k - 1) (Ival.join acc (iv_single n))
    in
    build count Ival.bottom
  else
    let a = rng_int (2 * max_abs + 1) - max_abs in
    let b = rng_int (2 * max_abs + 1) - max_abs in
    let lo, hi = if a <= b then (a, b) else (b, a) in
    let modu = if kind = 2 then 1 else [| 2; 3; 4; 5; 8 |].(rng_int 5) in
    let rem = rng_int modu in
    let zlo = z_int lo and zhi = z_int hi and zrem = z_int rem and zmodu = z_int modu in
    let lo' = Z.add zlo (Z.erem (Z.sub zrem zlo) zmodu) in
    let hi' = Z.sub zhi (Z.erem (Z.sub zhi zrem) zmodu) in
    if Z.leq lo' hi' then
      Ival.inject_interval ~min:(Some lo') ~max:(Some hi') ~rem:zrem ~modu:zmodu
    else Ival.inject_range (Some zlo) (Some zhi)

(* Floating-point constructors *)
let round_to_prec prec x =
  match prec with
  | Fval.Single -> Int32.float_of_bits (Int32.bits_of_float x)
  | _ -> x

let mk_fval prec ?(nan = false) lo hi =
  let lo = round_to_prec prec lo in
  let hi = round_to_prec prec hi in
  let flo = Fval.F.of_float lo in
  let fhi = Fval.F.of_float hi in
  let flo, fhi = if Fval.F.compare flo fhi <= 0 then (flo, fhi) else (fhi, flo) in
  Fval.inject ~nan prec flo fhi

let fvals_for_prec prec =
  let min_sub =
    match prec with
    | Fval.Single -> Int32.float_of_bits 0x00000001l
    | _ -> Int64.float_of_bits 0x0000000000000001L
  in
  let max_fin =
    match prec with
    | Fval.Single -> Int32.float_of_bits 0x7f7fffffl
    | _ -> Int64.float_of_bits 0x7fefffffffffffffL
  in
  let quick =
    [
      Fval.nan;
      mk_fval prec (-0.0) (-0.0);
      mk_fval prec 0.0 0.0;
      mk_fval prec (-0.0) 0.0;
      mk_fval prec ~nan:true (-0.0) 0.0;
      mk_fval prec 1.0 1.0;
      mk_fval prec (-1.0) (-1.0);
      mk_fval prec 0.5 2.5;
      mk_fval prec (-2.5) (-0.5);
      mk_fval prec (-1.5) 1.5;
      mk_fval prec ~nan:true (-1.5) 1.5;
      mk_fval prec (-.min_sub) min_sub;
      mk_fval prec 0.0 max_fin;
      mk_fval prec neg_infinity (-1.0);
      mk_fval prec 1.0 infinity;
      mk_fval prec neg_infinity infinity;
      mk_fval prec ~nan:true neg_infinity infinity;
    ]
  in
  if profile = "full" then
    quick
    @ [
        mk_fval prec neg_infinity neg_infinity;
        mk_fval prec infinity infinity;
        mk_fval prec 0.0 infinity;
        mk_fval prec neg_infinity (-0.0);
        mk_fval prec (-129.0) 128.0;
        mk_fval prec (-0.5) 0.5;
        mk_fval prec 16777215.0 16777216.0;
        mk_fval prec (-.max_fin) max_fin;
      ]
  else quick

let random_fval prec =
  let choices =
    let min_sub =
      match prec with
      | Fval.Single -> Int32.float_of_bits 0x00000001l
      | _ -> Int64.float_of_bits 0x0000000000000001L
    in
    let max_fin =
      match prec with
      | Fval.Single -> Int32.float_of_bits 0x7f7fffffl
      | _ -> Int64.float_of_bits 0x7fefffffffffffffL
    in
    [|
      neg_infinity;
      -.max_fin;
      -1000.5;
      -128.5;
      -2.0;
      -1.5;
      -1.0;
      -0.5;
      -.min_sub;
      -0.0;
      0.0;
      min_sub;
      0.25;
      0.5;
      1.0;
      1.5;
      2.0;
      127.5;
      1000.5;
      max_fin;
      infinity;
    |]
  in
  let pick () = choices.(rng_int (Array.length choices)) in
  if rng_int 12 = 0 then Fval.nan
  else
    let a = pick () in
    let b = pick () in
    let nan = rng_bool () in
    mk_fval prec ~nan a b

(* ---------- Domain Sweeps ---------- *)

let run_ival_arith () =
  let grid = int_ivals_for_profile () in
  let pairs =
    let acc = ref [] in
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b ->
            if profile = "full" || (i + j) mod 2 = 0 || i < 6 || j < 6 then
              acc := (a, b) :: !acc)
          grid)
      grid;
    for _ = 1 to extra_random do
      acc := (random_bounded_ival ~max_abs:200, random_bounded_ival ~max_abs:200) :: !acc
    done;
    List.rev !acc
  in
  List.iter
    (fun (a, b) ->
      let ja = json_of_int_ival a and jb = json_of_int_ival b in
      let check_bin op fn =
        eval_safe ~domain:"ival_arith" ~op ~params:[]
          ~inputs:[ ("a", ja); ("b", jb) ]
          ~input_pretty:(Printf.sprintf "%s(%s, %s)" op (pp_ival a) (pp_ival b))
          ~eval:(fun () -> fn a b)
          ~to_json:json_of_int_ival ~to_pretty:pp_ival
      in
      check_bin "ival_add" Ival.add_int;
      check_bin "ival_sub" Ival.sub_int;
      check_bin "ival_mul" Ival.mul;
      check_bin "ival_div" Ival.div;
      check_bin "ival_c_rem" Ival.c_rem)
    pairs;
  List.iter
    (fun a ->
      let ja = json_of_int_ival a in
      eval_safe ~domain:"ival_arith" ~op:"ival_neg" ~params:[] ~inputs:[ ("a", ja) ]
        ~input_pretty:(Printf.sprintf "neg(%s)" (pp_ival a))
        ~eval:(fun () -> Ival.neg_int a)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival;
      eval_safe ~domain:"ival_arith" ~op:"ival_abs" ~params:[] ~inputs:[ ("a", ja) ]
        ~input_pretty:(Printf.sprintf "abs(%s)" (pp_ival a))
        ~eval:(fun () -> Ival.abs_int a)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival;
      List.iter
        (fun f ->
          let zf = z_int f in
          List.iter
            (fun pos ->
              eval_safe ~domain:"ival_arith" ~op:"ival_scale_div"
                ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
                ~inputs:[ ("a", ja) ]
                ~input_pretty:(Printf.sprintf "scale_div(pos=%b, f=%d, %s)" pos f (pp_ival a))
                ~eval:(fun () -> Ival.scale_div ~pos zf a)
                ~to_json:json_of_int_ival ~to_pretty:pp_ival;
              eval_safe ~domain:"ival_arith" ~op:"ival_scale_rem"
                ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
                ~inputs:[ ("a", ja) ]
                ~input_pretty:(Printf.sprintf "scale_rem(pos=%b, f=%d, %s)" pos f (pp_ival a))
                ~eval:(fun () -> Ival.scale_rem ~pos zf a)
                ~to_json:json_of_int_ival ~to_pretty:pp_ival)
            [ false; true ])
        [ -5; -2; 1; 2; 3; 8 ])
    grid

let run_ival_bitwise () =
  let grid = if profile = "full" then bitwise_int_ivals else quick_bitwise_ivals in
  let pairs =
    let acc = ref [] in
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b ->
            if profile = "full" || (i + j) mod 2 = 0 || i < 4 then
              acc := (a, b) :: !acc)
          grid)
      grid;
    for _ = 1 to extra_random do
      acc := (random_bounded_ival ~max_abs:1024, random_bounded_ival ~max_abs:1024) :: !acc
    done;
    List.rev !acc
  in
  List.iter
    (fun (a, b) ->
      let ja = json_of_int_ival a and jb = json_of_int_ival b in
      let check_bin op fn =
        eval_safe ~domain:"ival_bitwise" ~op ~params:[]
          ~inputs:[ ("a", ja); ("b", jb) ]
          ~input_pretty:(Printf.sprintf "%s(%s, %s)" op (pp_ival a) (pp_ival b))
          ~eval:(fun () -> fn a b)
          ~to_json:json_of_int_ival ~to_pretty:pp_ival
      in
      check_bin "ival_bitwise_and" Ival.bitwise_and;
      check_bin "ival_bitwise_or" Ival.bitwise_or;
      check_bin "ival_bitwise_xor" Ival.bitwise_xor)
    pairs;
  List.iter
    (fun a ->
      let ja = json_of_int_ival a in
      eval_safe ~domain:"ival_bitwise" ~op:"ival_bitwise_signed_not" ~params:[] ~inputs:[ ("a", ja) ]
        ~input_pretty:(Printf.sprintf "signed_not(%s)" (pp_ival a))
        ~eval:(fun () -> Ival.bitwise_signed_not a)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival;
      List.iter
        (fun sz ->
          let mask = Ival.create_all_values ~signed:false ~size:sz in
          let a_u = Ival.narrow a mask in
          if not (Ival.is_bottom a_u) then
            eval_safe ~domain:"ival_bitwise" ~op:"ival_bitwise_unsigned_not"
              ~params:[ ("size", J.int sz) ]
              ~inputs:[ ("a", json_of_int_ival a_u) ]
              ~input_pretty:(Printf.sprintf "unsigned_not(size=%d, %s)" sz (pp_ival a_u))
              ~eval:(fun () -> Ival.bitwise_unsigned_not ~size:sz a_u)
              ~to_json:json_of_int_ival ~to_pretty:pp_ival)
        [ 8; 16; 32 ];
      List.iter
        (fun sh ->
          let jsh = json_of_int_ival sh in
          eval_safe ~domain:"ival_bitwise" ~op:"ival_shift_left" ~params:[]
            ~inputs:[ ("a", ja); ("b", jsh) ]
            ~input_pretty:(Printf.sprintf "shl(%s, %s)" (pp_ival a) (pp_ival sh))
            ~eval:(fun () -> Ival.shift_left a sh)
            ~to_json:json_of_int_ival ~to_pretty:pp_ival;
          eval_safe ~domain:"ival_bitwise" ~op:"ival_shift_right" ~params:[]
            ~inputs:[ ("a", ja); ("b", jsh) ]
            ~input_pretty:(Printf.sprintf "shr(%s, %s)" (pp_ival a) (pp_ival sh))
            ~eval:(fun () -> Ival.shift_right a sh)
            ~to_json:json_of_int_ival ~to_pretty:pp_ival)
        shift_amounts;
      List.iter
        (fun (start, stop, size) ->
          eval_safe ~domain:"ival_bitwise" ~op:"ival_extract_bits"
            ~params:[ ("start", J.int start); ("stop", J.int stop); ("size", J.int size) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:(Printf.sprintf "extract_bits(%d..%d/%d, %s)" start stop size (pp_ival a))
            ~eval:(fun () ->
              Ival.extract_bits ~start:(z_int start) ~stop:(z_int stop) ~size:(z_int size) a)
            ~to_json:json_of_int_ival ~to_pretty:pp_ival)
        [ (0, 7, 32); (4, 11, 32); (8, 15, 32); (0, 0, 16) ])
    grid

let run_ival_cast () =
  let grid = int_ivals_for_profile () in
  List.iter
    (fun a ->
      let ja = json_of_int_ival a in
      List.iter
        (fun (size, signed) ->
          eval_safe ~domain:"ival_cast" ~op:"ival_cast_int_to_int"
            ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:
              (Printf.sprintf "cast_int(%s%d, %s)" (if signed then "i" else "u") size (pp_ival a))
            ~eval:(fun () -> Ival.cast_int_to_int ~size:(z_int size) ~signed a)
            ~to_json:json_of_int_ival ~to_pretty:pp_ival;
          if size <= 32 then
            eval_safe ~domain:"ival_cast" ~op:"ival_complement_int_under"
              ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
              ~inputs:[ ("a", ja) ]
              ~input_pretty:
                (Printf.sprintf "complement_under(%s%d, %s)"
                   (if signed then "i" else "u")
                   size (pp_ival a))
              ~eval:(fun () -> Ival.complement_int_under ~size ~signed a)
              ~to_json:json_of_ival_or_bottom ~to_pretty:pp_ival_or_bottom)
        [ (8, false); (8, true); (16, false); (16, true); (32, false); (32, true); (64, true) ])
    grid

let run_ival_comp () =
  let grid = int_ivals_for_profile () in
  List.iteri
    (fun i a ->
      List.iteri
        (fun j b ->
          if profile = "full" || (i + j) mod 3 = 0 then (
            let ja = json_of_int_ival a and jb = json_of_int_ival b in
            List.iter
              (fun (rname, rel) ->
                eval_safe ~domain:"ival_comp" ~op:"ival_forward_comp_int"
                  ~params:[ ("rel", J.str rname) ]
                  ~inputs:[ ("a", ja); ("b", jb) ]
                  ~input_pretty:(Printf.sprintf "comp(%s, %s, %s)" rname (pp_ival a) (pp_ival b))
                  ~eval:(fun () -> Ival.forward_comp_int rel a b)
                  ~to_json:json_of_truth ~to_pretty:pp_truth)
              all_relations))
        grid)
    grid

let run_ival_bwd () =
  let grid = int_ivals_for_profile () in
  let mult_pairs =
    let acc = ref [] in
    List.iteri
      (fun i right ->
        List.iteri
          (fun j result ->
            if profile = "full" || (i + j) mod 2 = 0 || i < 8 then
              acc := (right, result) :: !acc)
          grid)
      grid;
    for _ = 1 to extra_random do
      acc := (random_bounded_ival ~max_abs:50, random_bounded_ival ~max_abs:100) :: !acc
    done;
    List.rev !acc
  in
  List.iter
    (fun (right, result) ->
      let jr = json_of_int_ival right and jres = json_of_int_ival result in
      eval_safe ~domain:"ival_bwd" ~op:"ival_backward_mult_int_left" ~params:[]
        ~inputs:[ ("right", jr); ("result", jres) ]
        ~input_pretty:
          (Printf.sprintf "backward_mult_int_left(right=%s, result=%s)" (pp_ival right)
             (pp_ival result))
        ~eval:(fun () -> Ival.backward_mult_int_left ~right ~result)
        ~to_json:json_of_bwd_mult_out ~to_pretty:pp_bwd_mult_out)
    mult_pairs;
  List.iteri
    (fun i left ->
      List.iteri
        (fun j right ->
          if profile = "full" || (i + j) mod 3 = 0 then (
            let jl = json_of_int_ival left and jr = json_of_int_ival right in
            List.iter
              (fun (rname, rel) ->
                eval_safe ~domain:"ival_bwd" ~op:"ival_backward_comp_int_left"
                  ~params:[ ("rel", J.str rname) ]
                  ~inputs:[ ("left", jl); ("right", jr) ]
                  ~input_pretty:
                    (Printf.sprintf "backward_comp_int_left(%s, %s, %s)" rname (pp_ival left)
                       (pp_ival right))
                  ~eval:(fun () -> Ival.backward_comp_int_left rel left right)
                  ~to_json:json_of_int_ival ~to_pretty:pp_ival)
              all_relations))
        grid)
    grid

let run_fval_arith () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let grid = fvals_for_prec prec in
      let pairs =
        let acc = ref [] in
        List.iteri
          (fun i a ->
            List.iteri
              (fun j b ->
                if profile = "full" || (i + j) mod 3 = 0 || (i < 5 && j < 5) then
                  acc := (a, b) :: !acc)
              grid)
          grid;
        for _ = 1 to extra_random do
          acc := (random_fval prec, random_fval prec) :: !acc
        done;
        List.rev !acc
      in
      List.iter
        (fun (a, b) ->
          let ja = json_of_fval prec a and jb = json_of_fval prec b in
          let check_bin op fn =
            eval_safe ~domain:"fval_arith" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("a", ja); ("b", jb) ]
              ~input_pretty:(Printf.sprintf "%s[%s](%s, %s)" op pname (pp_fval a) (pp_fval b))
              ~eval:(fun () -> fn prec a b)
              ~to_json:(json_of_fval prec) ~to_pretty:pp_fval
          in
          check_bin "fval_add" Fval.add;
          check_bin "fval_sub" Fval.sub;
          check_bin "fval_mul" Fval.mul;
          check_bin "fval_div" Fval.div)
        pairs)
    [ Fval.Single; Fval.Double ]

let run_fval_unary () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let grid = fvals_for_prec prec in
      List.iter
        (fun a ->
          let ja = json_of_fval prec a in
          let check_u op fn =
            eval_safe ~domain:"fval_unary" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("a", ja) ]
              ~input_pretty:(Printf.sprintf "%s[%s](%s)" op pname (pp_fval a))
              ~eval:(fun () -> fn a)
              ~to_json:(json_of_fval prec) ~to_pretty:pp_fval
          in
          check_u "fval_neg" Fval.neg;
          check_u "fval_abs" (Fval.abs prec);
          check_u "fval_sqrt" (Fval.sqrt prec);
          check_u "fval_floor" (Fval.floor prec);
          check_u "fval_ceil" (Fval.ceil prec);
          check_u "fval_trunc" (Fval.trunc prec);
          check_u "fval_round" (Fval.round prec))
        grid)
    [ Fval.Single; Fval.Double ]

let run_fval_comp () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let grid = fvals_for_prec prec in
      List.iteri
        (fun i a ->
          List.iteri
            (fun j b ->
              if profile = "full" || (i + j) mod 4 = 0 || (i < 4 && j < 4) then (
                let ja = json_of_fval prec a and jb = json_of_fval prec b in
                List.iter
                  (fun (rname, rel) ->
                    eval_safe ~domain:"fval_comp" ~op:"fval_forward_comp"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("a", ja); ("b", jb) ]
                      ~input_pretty:
                        (Printf.sprintf "fval_comp[%s](%s, %s, %s)" pname rname (pp_fval a)
                           (pp_fval b))
                      ~eval:(fun () -> Fval.forward_comp rel a b)
                      ~to_json:json_of_truth ~to_pretty:pp_truth)
                  all_relations))
            grid)
        grid)
    [ Fval.Single; Fval.Double ]

let run_fval_bwd () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let grid = fvals_for_prec prec in
      let max_fin =
        match prec with
        | Fval.Single -> Int32.float_of_bits 0x7f7fffffl
        | _ -> Int64.float_of_bits 0x7fefffffffffffffL
      in
      let triples =
        let acc = ref [] in
        let small =
          List.filteri (fun i _ -> i < (if profile = "full" then 10 else 6)) grid
        in
        List.iteri
          (fun i left ->
            List.iteri
              (fun j right ->
                List.iteri
                  (fun k result ->
                    if profile = "full" || (i + j + k) mod 3 = 0 then
                      acc := (left, right, result) :: !acc)
                  small)
              small)
          small;
        (* Regression triples for Float_interval.backward_add_one (-inf - (-inf) = -nan): *)
        acc :=
          ( mk_fval prec neg_infinity neg_infinity,
            mk_fval prec 1.0 2.0,
            mk_fval prec (-.max_fin) 1.0 )
          :: ( mk_fval prec 1.0 2.0,
               mk_fval prec infinity infinity,
               mk_fval prec (-.max_fin) 1.0 )
          :: !acc;
        for _ = 1 to max 12 extra_random do
          acc := (random_fval prec, random_fval prec, random_fval prec) :: !acc
        done;
        List.rev !acc
      in
      List.iter
        (fun (left, right, result) ->
          let jl = json_of_fval prec left
          and jr = json_of_fval prec right
          and jres = json_of_fval prec result in
          let emit_bwd op fn =
            eval_safe ~domain:"fval_bwd" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("left", jl); ("right", jr); ("result", jres) ]
              ~input_pretty:
                (Printf.sprintf "%s[%s](l=%s, r=%s, res=%s)" op pname (pp_fval left)
                   (pp_fval right) (pp_fval result))
              ~eval:(fun () -> fn prec ~left ~right ~result)
              ~to_json:(json_of_fval_pair_or_bottom prec) ~to_pretty:pp_fval_pair_or_bottom
          in
          emit_bwd "fval_backward_add" Fval.backward_add;
          emit_bwd "fval_backward_sub" Fval.backward_sub)
        triples;
      List.iteri
        (fun i left ->
          List.iteri
            (fun j right ->
              if profile = "full" || (i + j) mod 4 = 0 || (i < 4 && j < 4) then (
                let jl = json_of_fval prec left and jr = json_of_fval prec right in
                List.iter
                  (fun (rname, rel) ->
                    eval_safe ~domain:"fval_bwd" ~op:"fval_backward_comp_left_true"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("left", jl); ("right", jr) ]
                      ~input_pretty:
                        (Printf.sprintf "bwd_comp_true[%s](%s, %s, %s)" pname rname
                           (pp_fval left) (pp_fval right))
                      ~eval:(fun () -> Fval.backward_comp_left_true rel prec left right)
                      ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
                    eval_safe ~domain:"fval_bwd" ~op:"fval_backward_comp_left_false"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("left", jl); ("right", jr) ]
                      ~input_pretty:
                        (Printf.sprintf "bwd_comp_false[%s](%s, %s, %s)" pname rname
                           (pp_fval left) (pp_fval right))
                      ~eval:(fun () -> Fval.backward_comp_left_false rel prec left right)
                      ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom)
                  all_relations))
            grid)
        grid;
      List.iter
        (fun a ->
          let ja = json_of_fval prec a in
          List.iter
            (fun positive ->
              eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_finite"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~input_pretty:(Printf.sprintf "bwd_is_finite[%s](pos=%b, %s)" pname positive (pp_fval a))
                ~eval:(fun () -> Fval.backward_is_finite ~positive prec a)
                ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
              eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_infinite"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~input_pretty:
                  (Printf.sprintf "bwd_is_infinite[%s](pos=%b, %s)" pname positive (pp_fval a))
                ~eval:(fun () -> Fval.backward_is_infinite ~positive prec a)
                ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
              eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_nan"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~input_pretty:(Printf.sprintf "bwd_is_nan[%s](pos=%b, %s)" pname positive (pp_fval a))
                ~eval:(fun () -> Fval.backward_is_nan ~positive a)
                ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom)
            [ true; false ])
        grid)
    [ Fval.Single; Fval.Double ]

let run_fval_cast () =
  let pairs = [ (Fval.Single, Fval.Double); (Fval.Double, Fval.Single) ] in
  List.iter
    (fun (src, dst) ->
      let sname = prec_name src and dname = prec_name dst in
      List.iter
        (fun a ->
          let ja = json_of_fval src a in
          eval_safe ~domain:"fval_cast" ~op:"fval_forward_cast"
            ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:(Printf.sprintf "fwd_cast(%s->%s, %s)" sname dname (pp_fval a))
            ~eval:(fun () -> Fval.forward_cast ~dst a)
            ~to_json:(json_of_fval dst) ~to_pretty:pp_fval)
        (fvals_for_prec src);
      List.iter
        (fun b ->
          let jb = json_of_fval dst b in
          eval_safe ~domain:"fval_cast" ~op:"fval_backward_cast"
            ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
            ~inputs:[ ("a", jb) ]
            ~input_pretty:(Printf.sprintf "bwd_cast(%s->%s, %s)" sname dname (pp_fval b))
            ~eval:(fun () -> Fval.backward_cast ~src ~dst b)
            ~to_json:(json_of_fval_or_bottom src) ~to_pretty:pp_fval_or_bottom)
        (fvals_for_prec dst))
    pairs

let run_ival_float_cast () =
  let bounded_ints = if profile = "full" then bitwise_int_ivals else quick_bitwise_ivals in
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let single_precision = prec = Fval.Single in
      let fkind = if single_precision then Cil_types.FFloat else Cil_types.FDouble in
      let bit_size = if single_precision then 32 else 64 in
      List.iter
        (fun a ->
          let ja = json_of_int_ival a in
          eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:(Printf.sprintf "cast_i2f[%s](%s)" pname (pp_ival a))
            ~eval:(fun () -> Ival.cast_int_to_float prec a)
            ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival;
          eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int_inverse"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:(Printf.sprintf "cast_f2i_inv[%s](%s)" pname (pp_ival a))
            ~eval:(fun () -> Ival.cast_float_to_int_inverse ~single_precision a)
            ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival)
        bounded_ints;
      List.iter
        (fun fv ->
          let iv = Ival.inject_float fv in
          let jf = json_of_fval prec fv in
          eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float_inverse"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", jf) ]
            ~input_pretty:(Printf.sprintf "cast_i2f_inv[%s](%s)" pname (pp_fval fv))
            ~eval:(fun () -> Ival.cast_int_to_float_inverse ~single_precision iv)
            ~to_json:json_of_int_ival ~to_pretty:pp_ival;
          List.iter
            (fun (size, signed) ->
              eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int"
                ~params:
                  [ ("prec", J.str pname); ("size", J.int size); ("signed", J.bool signed) ]
                ~inputs:[ ("a", jf) ]
                ~input_pretty:
                  (Printf.sprintf "cast_f2i[%s->%s%d](%s)" pname
                     (if signed then "i" else "u")
                     size (pp_fval fv))
                ~eval:(fun () -> Ival.cast_float_to_int ~signed ~size iv)
                ~to_json:json_of_int_ival ~to_pretty:pp_ival)
            [ (8, false); (8, true); (16, true); (32, true) ];
          List.iter
            (fun signed ->
              eval_safe ~domain:"ival_float_cast" ~op:"ival_reinterpret_float_as_int"
                ~params:
                  [ ("prec", J.str pname); ("size", J.int bit_size); ("signed", J.bool signed) ]
                ~inputs:[ ("a", jf) ]
                ~input_pretty:
                  (Printf.sprintf "reinterp_f2i[%s->%s%d](%s)" pname
                     (if signed then "i" else "u")
                     bit_size (pp_fval fv))
                ~eval:(fun () -> Ival.reinterpret_as_int ~size:(z_int bit_size) ~signed iv)
                ~to_json:json_of_int_ival ~to_pretty:pp_ival)
            [ false; true ])
        (fvals_for_prec prec);
      (* reinterpret int bits -> float *)
      let bit_ivals =
        if single_precision then
          [
            Ival.zero;
            iv_single_s "2147483648";
            iv_range (Some "0") (Some "1065353216");
            iv_range (Some "2139095040") (Some "2139095041");
            iv_range (Some "-2147483648") (Some "-2147483647");
          ]
        else
          [
            Ival.zero;
            iv_range (Some "0") (Some "4607182418800017408");
            iv_range (Some "9218868437227405312") (Some "9218868437227405313");
          ]
      in
      List.iter
        (fun bi ->
          eval_safe ~domain:"ival_float_cast" ~op:"ival_reinterpret_int_as_float"
            ~params:[ ("prec", J.str pname); ("size", J.int bit_size) ]
            ~inputs:[ ("a", json_of_int_ival bi) ]
            ~input_pretty:(Printf.sprintf "reinterp_i2f[%s](%s)" pname (pp_ival bi))
            ~eval:(fun () -> Ival.reinterpret_as_float fkind bi)
            ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival)
        bit_ivals)
    [ Fval.Single; Fval.Double ]

(* ---------- Rich Fuzz Wave Generators (SOUNDNESS_PROFILE=fuzz) ---------- *)

let pick_arr arr = arr.(rng_int (Array.length arr))

let random_interesting_z ~bounded =
  let mode = rng_int 5 in
  if mode = 0 then
    (* Powers of two +/- 1 across small and C integer widths *)
    let exps =
      if bounded then [| 0; 1; 2; 3; 4; 7; 8; 15; 16; 23; 24; 31; 32; 40; 52; 53; 56 |]
      else [| 0; 1; 2; 3; 7; 8; 15; 16; 24; 31; 32; 52; 53; 62; 63; 64; 80 |]
    in
    let e = pick_arr exps in
    let base = Z.shift_left Z.one e in
    let base = if rng_bool () then Z.neg base else base in
    let delta = pick_arr [| -2; -1; 0; 1; 2 |] in
    Z.add base (z_int delta)
  else if mode = 1 then
    z_int (rng_int 41 - 20)
  else if mode = 2 then
    z_int (rng_int 1025 - 512)
  else if mode = 3 then
    let v = rng_int64 1_000_000_000L in
    let z = Z.of_int64 v in
    if rng_bool () then Z.neg z else z
  else
    let hi = if bounded then 1_000_000L else Int64.max_int in
    let v = rng_int64 hi in
    let z = Z.of_int64 v in
    if rng_bool () then Z.neg z else z

let mk_congruent_ival lo hi ~rem ~modu =
  let lo' = Z.add lo (Z.erem (Z.sub rem lo) modu) in
  let hi' = Z.sub hi (Z.erem (Z.sub hi rem) modu) in
  if Z.leq lo' hi' then
    Ival.inject_interval ~min:(Some lo') ~max:(Some hi') ~rem ~modu
  else Ival.inject_range (Some lo) (Some hi)

let random_rich_ival ~bounded =
  let kind = rng_int 6 in
  if kind = 0 then
    Ival.inject_singleton (random_interesting_z ~bounded)
  else if kind = 1 then
    let count = 2 + rng_int 5 in
    let rec build k acc =
      if k = 0 then acc
      else build (k - 1) (Ival.join acc (Ival.inject_singleton (random_interesting_z ~bounded)))
    in
    build count Ival.bottom
  else if kind = 2 && not bounded then
    (* Half-unbounded or Top *)
    let b = random_interesting_z ~bounded:false in
    match rng_int 3 with
    | 0 -> Ival.inject_range (Some b) None
    | 1 -> Ival.inject_range None (Some b)
    | _ -> Ival.top
  else
    let a = random_interesting_z ~bounded in
    let b = random_interesting_z ~bounded in
    let lo, hi = if Z.leq a b then (a, b) else (b, a) in
    let modu =
      if kind <= 3 then 1
      else pick_arr [| 2; 3; 4; 5; 6; 7; 8; 12; 16; 32; 64; 128 |]
    in
    let rem = rng_int modu in
    mk_congruent_ival lo hi ~rem:(z_int rem) ~modu:(z_int modu)

let random_shift_ival () =
  match rng_int 5 with
  | 0 -> iv_single (rng_int 64 - 4)
  | 1 ->
    let a = rng_int 64 - 4 in
    let b = rng_int 64 - 4 in
    let lo, hi = if a <= b then (a, b) else (b, a) in
    Ival.inject_range (Some (z_int lo)) (Some (z_int hi))
  | 2 ->
    let modu = pick_arr [| 2; 3; 4; 8 |] in
    let rem = rng_int modu in
    let lo = rng_int 12 - 2 in
    let hi = lo + rng_int 48 in
    mk_congruent_ival (z_int lo) (z_int hi) ~rem:(z_int rem) ~modu:(z_int modu)
  | 3 ->
    let count = 2 + rng_int 4 in
    let rec build k acc =
      if k = 0 then acc
      else build (k - 1) (Ival.join acc (iv_single (rng_int 62 - 3)))
    in
    build count Ival.bottom
  | _ -> Ival.inject_range (Some (z_int 0)) (Some (z_int (1 + rng_int 59)))

let random_float_point prec =
  let min_sub, max_sub, min_norm, max_fin =
    match prec with
    | Fval.Single ->
      ( Int32.float_of_bits 0x00000001l,
        Int32.float_of_bits 0x007fffffl,
        Int32.float_of_bits 0x00800000l,
        Int32.float_of_bits 0x7f7fffffl )
    | _ ->
      ( Int64.float_of_bits 0x0000000000000001L,
        Int64.float_of_bits 0x000fffffffffffffL,
        Int64.float_of_bits 0x0010000000000000L,
        Int64.float_of_bits 0x7fefffffffffffffL )
  in
  let mode = rng_int 4 in
  let x =
    if mode = 0 then
      (* Boundary anchors *)
      pick_arr
        [|
          neg_infinity;
          -.max_fin;
          -16777216.0;
          -65536.0;
          -129.0;
          -128.0;
          -2.5;
          -2.0;
          -1.5;
          -1.0;
          -0.5;
          -.min_norm;
          -.max_sub;
          -.min_sub;
          -0.0;
          0.0;
          min_sub;
          max_sub;
          min_norm;
          0.25;
          0.5;
          1.0;
          1.5;
          2.0;
          2.5;
          127.0;
          128.0;
          255.0;
          256.0;
          32767.0;
          65536.0;
          16777215.0;
          16777216.0;
          max_fin;
          infinity;
        |]
    else if mode = 1 then
      (* ULP neighbor of a boundary anchor *)
      let base =
        pick_arr
          [|
            -128.0; -1.0; -0.5; -0.0; 0.0; 0.5; 1.0; 2.0; 127.0; 255.0; 16777216.0;
            -.min_norm; min_norm; -.max_fin; max_fin;
          |]
      in
      let base = round_to_prec prec base in
      let steps = rng_int 5 - 2 in
      let rec step k v =
        if k = 0 then v
        else if k > 0 then step (k - 1) (Fval.F.next_float prec v)
        else step (k + 1) (Fval.F.prev_float prec v)
      in
      step steps base
    else if mode = 2 then
      (* Raw random IEEE-754 bit pattern (non-NaN) *)
      match prec with
      | Fval.Single ->
        let sign = if rng_bool () then 0x80000000l else 0l in
        let exp =
          match rng_int 5 with
          | 0 -> 0l (* zero / subnormal *)
          | 1 -> 1l (* min normal *)
          | 2 -> 254l (* max finite *)
          | 3 -> Int32.of_int (120 + rng_int 20) (* around 1.0 *)
          | _ -> Int32.of_int (rng_int 255)
        in
        let mant = Int32.of_int (rng_int 0x800000) in
        let bits = Int32.logor sign (Int32.logor (Int32.shift_left exp 23) mant) in
        Int32.float_of_bits bits
      | _ ->
        let sign = if rng_bool () then Int64.min_int else 0L in
        let exp =
          match rng_int 5 with
          | 0 -> 0L
          | 1 -> 1L
          | 2 -> 2046L
          | 3 -> Int64.of_int (1015 + rng_int 25)
          | _ -> Int64.of_int (rng_int 2047)
        in
        let mant = rng_int64 (Int64.shift_left 1L 52) in
        let bits = Int64.logor sign (Int64.logor (Int64.shift_left exp 52) mant) in
        Int64.float_of_bits bits
    else
      (* Small rational around [-100, 100] *)
      let num = float_of_int (rng_int 401 - 200) in
      let den = float_of_int (pick_arr [| 1; 2; 3; 4; 5; 7; 8; 10; 16 |]) in
      num /. den
  in
  let x = round_to_prec prec x in
  if classify_float x = FP_nan then 0.0 else x

let random_rich_fval prec =
  match rng_int 14 with
  | 0 -> Fval.nan
  | 1 | 2 ->
    (* Tight 0..2 ULP interval *)
    let a = random_float_point prec in
    let b =
      match rng_int 3 with
      | 0 -> a
      | 1 -> Fval.F.next_float prec a
      | _ -> Fval.F.next_float prec (Fval.F.next_float prec a)
    in
    let nan = rng_int 5 = 0 in
    mk_fval prec ~nan a b
  | _ ->
    let a = random_float_point prec in
    let b = random_float_point prec in
    let nan = rng_int 4 = 0 in
    mk_fval prec ~nan a b

let run_fuzz_ival_arith () =
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let b = random_rich_ival ~bounded:false in
    let ja = json_of_int_ival a and jb = json_of_int_ival b in
    let check_bin op fn =
      eval_safe ~domain:"ival_arith" ~op ~params:[]
        ~inputs:[ ("a", ja); ("b", jb) ]
        ~input_pretty:(Printf.sprintf "%s(%s, %s)" op (pp_ival a) (pp_ival b))
        ~eval:(fun () -> fn a b)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival
    in
    check_bin "ival_add" Ival.add_int;
    check_bin "ival_sub" Ival.sub_int;
    check_bin "ival_mul" Ival.mul;
    check_bin "ival_div" Ival.div;
    check_bin "ival_c_rem" Ival.c_rem;
    eval_safe ~domain:"ival_arith" ~op:"ival_neg" ~params:[] ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "neg(%s)" (pp_ival a))
      ~eval:(fun () -> Ival.neg_int a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    eval_safe ~domain:"ival_arith" ~op:"ival_abs" ~params:[] ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "abs(%s)" (pp_ival a))
      ~eval:(fun () -> Ival.abs_int a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    let f = pick_arr [| -17; -8; -5; -3; -2; -1; 1; 2; 3; 4; 5; 7; 8; 16; 31 |] in
    let pos = rng_bool () in
    eval_safe ~domain:"ival_arith" ~op:"ival_scale_div"
      ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
      ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "scale_div(pos=%b, f=%d, %s)" pos f (pp_ival a))
      ~eval:(fun () -> Ival.scale_div ~pos (z_int f) a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    eval_safe ~domain:"ival_arith" ~op:"ival_scale_rem"
      ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
      ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "scale_rem(pos=%b, f=%d, %s)" pos f (pp_ival a))
      ~eval:(fun () -> Ival.scale_rem ~pos (z_int f) a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival
  done

let run_fuzz_ival_bitwise () =
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:true in
    let b = random_rich_ival ~bounded:true in
    let sh = random_shift_ival () in
    let ja = json_of_int_ival a and jb = json_of_int_ival b and jsh = json_of_int_ival sh in
    let check_bin op fn =
      eval_safe ~domain:"ival_bitwise" ~op ~params:[]
        ~inputs:[ ("a", ja); ("b", jb) ]
        ~input_pretty:(Printf.sprintf "%s(%s, %s)" op (pp_ival a) (pp_ival b))
        ~eval:(fun () -> fn a b)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival
    in
    check_bin "ival_bitwise_and" Ival.bitwise_and;
    check_bin "ival_bitwise_or" Ival.bitwise_or;
    check_bin "ival_bitwise_xor" Ival.bitwise_xor;
    eval_safe ~domain:"ival_bitwise" ~op:"ival_bitwise_signed_not" ~params:[] ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "signed_not(%s)" (pp_ival a))
      ~eval:(fun () -> Ival.bitwise_signed_not a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    let sz = pick_arr [| 8; 16; 32 |] in
    let a_u = Ival.narrow a (Ival.create_all_values ~signed:false ~size:sz) in
    if not (Ival.is_bottom a_u) then
      eval_safe ~domain:"ival_bitwise" ~op:"ival_bitwise_unsigned_not"
        ~params:[ ("size", J.int sz) ]
        ~inputs:[ ("a", json_of_int_ival a_u) ]
        ~input_pretty:(Printf.sprintf "unsigned_not(size=%d, %s)" sz (pp_ival a_u))
        ~eval:(fun () -> Ival.bitwise_unsigned_not ~size:sz a_u)
        ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    eval_safe ~domain:"ival_bitwise" ~op:"ival_shift_left" ~params:[]
      ~inputs:[ ("a", ja); ("b", jsh) ]
      ~input_pretty:(Printf.sprintf "shl(%s, %s)" (pp_ival a) (pp_ival sh))
      ~eval:(fun () -> Ival.shift_left a sh)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    eval_safe ~domain:"ival_bitwise" ~op:"ival_shift_right" ~params:[]
      ~inputs:[ ("a", ja); ("b", jsh) ]
      ~input_pretty:(Printf.sprintf "shr(%s, %s)" (pp_ival a) (pp_ival sh))
      ~eval:(fun () -> Ival.shift_right a sh)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    let start = rng_int 24 in
    let stop = start + rng_int (32 - start) in
    eval_safe ~domain:"ival_bitwise" ~op:"ival_extract_bits"
      ~params:[ ("start", J.int start); ("stop", J.int stop); ("size", J.int 32) ]
      ~inputs:[ ("a", ja) ]
      ~input_pretty:(Printf.sprintf "extract_bits(%d..%d/32, %s)" start stop (pp_ival a))
      ~eval:(fun () ->
        Ival.extract_bits ~start:(z_int start) ~stop:(z_int stop) ~size:(z_int 32) a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival
  done

let run_fuzz_ival_cast () =
  let specs = [| (8, false); (8, true); (16, false); (16, true); (32, false); (32, true); (64, true) |] in
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let ja = json_of_int_ival a in
    let size, signed = pick_arr specs in
    eval_safe ~domain:"ival_cast" ~op:"ival_cast_int_to_int"
      ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
      ~inputs:[ ("a", ja) ]
      ~input_pretty:
        (Printf.sprintf "cast_int(%s%d, %s)" (if signed then "i" else "u") size (pp_ival a))
      ~eval:(fun () -> Ival.cast_int_to_int ~size:(z_int size) ~signed a)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival;
    if size <= 32 then
      eval_safe ~domain:"ival_cast" ~op:"ival_complement_int_under"
        ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
        ~inputs:[ ("a", ja) ]
        ~input_pretty:
          (Printf.sprintf "complement_under(%s%d, %s)" (if signed then "i" else "u") size (pp_ival a))
        ~eval:(fun () -> Ival.complement_int_under ~size ~signed a)
        ~to_json:json_of_ival_or_bottom ~to_pretty:pp_ival_or_bottom
  done

let run_fuzz_ival_comp () =
  let rels = Array.of_list all_relations in
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let b = random_rich_ival ~bounded:false in
    let rname, rel = pick_arr rels in
    eval_safe ~domain:"ival_comp" ~op:"ival_forward_comp_int"
      ~params:[ ("rel", J.str rname) ]
      ~inputs:[ ("a", json_of_int_ival a); ("b", json_of_int_ival b) ]
      ~input_pretty:(Printf.sprintf "comp(%s, %s, %s)" rname (pp_ival a) (pp_ival b))
      ~eval:(fun () -> Ival.forward_comp_int rel a b)
      ~to_json:json_of_truth ~to_pretty:pp_truth
  done

let run_fuzz_ival_bwd () =
  let rels = Array.of_list all_relations in
  for _ = 1 to wave_size do
    let right = random_rich_ival ~bounded:false in
    let result = random_rich_ival ~bounded:false in
    eval_safe ~domain:"ival_bwd" ~op:"ival_backward_mult_int_left" ~params:[]
      ~inputs:[ ("right", json_of_int_ival right); ("result", json_of_int_ival result) ]
      ~input_pretty:
        (Printf.sprintf "backward_mult_int_left(right=%s, result=%s)" (pp_ival right)
           (pp_ival result))
      ~eval:(fun () -> Ival.backward_mult_int_left ~right ~result)
      ~to_json:json_of_bwd_mult_out ~to_pretty:pp_bwd_mult_out;
    let left = random_rich_ival ~bounded:false in
    let rname, rel = pick_arr rels in
    eval_safe ~domain:"ival_bwd" ~op:"ival_backward_comp_int_left"
      ~params:[ ("rel", J.str rname) ]
      ~inputs:[ ("left", json_of_int_ival left); ("right", json_of_int_ival right) ]
      ~input_pretty:
        (Printf.sprintf "backward_comp_int_left(%s, %s, %s)" rname (pp_ival left) (pp_ival right))
      ~eval:(fun () -> Ival.backward_comp_int_left rel left right)
      ~to_json:json_of_int_ival ~to_pretty:pp_ival
  done

let run_fuzz_fval_arith () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      for _ = 1 to max 1 (wave_size / 2) do
        let a = random_rich_fval prec in
        let b = random_rich_fval prec in
        let ja = json_of_fval prec a and jb = json_of_fval prec b in
        let check_bin op fn =
          eval_safe ~domain:"fval_arith" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja); ("b", jb) ]
            ~input_pretty:(Printf.sprintf "%s[%s](%s, %s)" op pname (pp_fval a) (pp_fval b))
            ~eval:(fun () -> fn prec a b)
            ~to_json:(json_of_fval prec) ~to_pretty:pp_fval
        in
        check_bin "fval_add" Fval.add;
        check_bin "fval_sub" Fval.sub;
        check_bin "fval_mul" Fval.mul;
        check_bin "fval_div" Fval.div
      done)
    [ Fval.Single; Fval.Double ]

let run_fuzz_fval_unary () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      for _ = 1 to max 1 (wave_size / 2) do
        let a = random_rich_fval prec in
        let ja = json_of_fval prec a in
        let check_u op fn =
          eval_safe ~domain:"fval_unary" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~input_pretty:(Printf.sprintf "%s[%s](%s)" op pname (pp_fval a))
            ~eval:(fun () -> fn a)
            ~to_json:(json_of_fval prec) ~to_pretty:pp_fval
        in
        check_u "fval_neg" Fval.neg;
        check_u "fval_abs" (Fval.abs prec);
        check_u "fval_sqrt" (Fval.sqrt prec);
        check_u "fval_floor" (Fval.floor prec);
        check_u "fval_ceil" (Fval.ceil prec);
        check_u "fval_trunc" (Fval.trunc prec);
        check_u "fval_round" (Fval.round prec)
      done)
    [ Fval.Single; Fval.Double ]

let run_fuzz_fval_comp () =
  let rels = Array.of_list all_relations in
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      for _ = 1 to wave_size do
        let a = random_rich_fval prec in
        let b = random_rich_fval prec in
        let rname, rel = pick_arr rels in
        eval_safe ~domain:"fval_comp" ~op:"fval_forward_comp"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("a", json_of_fval prec a); ("b", json_of_fval prec b) ]
          ~input_pretty:
            (Printf.sprintf "fval_comp[%s](%s, %s, %s)" pname rname (pp_fval a) (pp_fval b))
          ~eval:(fun () -> Fval.forward_comp rel a b)
          ~to_json:json_of_truth ~to_pretty:pp_truth
      done)
    [ Fval.Single; Fval.Double ]

let run_fuzz_fval_bwd () =
  let rels = Array.of_list all_relations in
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      for _ = 1 to wave_size do
        let left = random_rich_fval prec in
        let right = random_rich_fval prec in
        let result = random_rich_fval prec in
        let jl = json_of_fval prec left
        and jr = json_of_fval prec right
        and jres = json_of_fval prec result in
        let emit_bwd op fn =
          eval_safe ~domain:"fval_bwd" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("left", jl); ("right", jr); ("result", jres) ]
            ~input_pretty:
              (Printf.sprintf "%s[%s](l=%s, r=%s, res=%s)" op pname (pp_fval left)
                 (pp_fval right) (pp_fval result))
            ~eval:(fun () -> fn prec ~left ~right ~result)
            ~to_json:(json_of_fval_pair_or_bottom prec) ~to_pretty:pp_fval_pair_or_bottom
        in
        emit_bwd "fval_backward_add" Fval.backward_add;
        emit_bwd "fval_backward_sub" Fval.backward_sub;
        let rname, rel = pick_arr rels in
        eval_safe ~domain:"fval_bwd" ~op:"fval_backward_comp_left_true"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("left", jl); ("right", jr) ]
          ~input_pretty:
            (Printf.sprintf "bwd_comp_true[%s](%s, %s, %s)" pname rname (pp_fval left)
               (pp_fval right))
          ~eval:(fun () -> Fval.backward_comp_left_true rel prec left right)
          ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
        eval_safe ~domain:"fval_bwd" ~op:"fval_backward_comp_left_false"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("left", jl); ("right", jr) ]
          ~input_pretty:
            (Printf.sprintf "bwd_comp_false[%s](%s, %s, %s)" pname rname (pp_fval left)
               (pp_fval right))
          ~eval:(fun () -> Fval.backward_comp_left_false rel prec left right)
          ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
        let positive = rng_bool () in
        eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_finite"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ]
          ~input_pretty:(Printf.sprintf "bwd_is_finite[%s](pos=%b, %s)" pname positive (pp_fval left))
          ~eval:(fun () -> Fval.backward_is_finite ~positive prec left)
          ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
        eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_infinite"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ]
          ~input_pretty:
            (Printf.sprintf "bwd_is_infinite[%s](pos=%b, %s)" pname positive (pp_fval left))
          ~eval:(fun () -> Fval.backward_is_infinite ~positive prec left)
          ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom;
        eval_safe ~domain:"fval_bwd" ~op:"fval_backward_is_nan"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ]
          ~input_pretty:(Printf.sprintf "bwd_is_nan[%s](pos=%b, %s)" pname positive (pp_fval left))
          ~eval:(fun () -> Fval.backward_is_nan ~positive left)
          ~to_json:(json_of_fval_or_bottom prec) ~to_pretty:pp_fval_or_bottom
      done)
    [ Fval.Single; Fval.Double ]

let run_fuzz_fval_cast () =
  List.iter
    (fun (src, dst) ->
      let sname = prec_name src and dname = prec_name dst in
      for _ = 1 to wave_size do
        let a = random_rich_fval src in
        eval_safe ~domain:"fval_cast" ~op:"fval_forward_cast"
          ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
          ~inputs:[ ("a", json_of_fval src a) ]
          ~input_pretty:(Printf.sprintf "fwd_cast(%s->%s, %s)" sname dname (pp_fval a))
          ~eval:(fun () -> Fval.forward_cast ~dst a)
          ~to_json:(json_of_fval dst) ~to_pretty:pp_fval;
        let b = random_rich_fval dst in
        eval_safe ~domain:"fval_cast" ~op:"fval_backward_cast"
          ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
          ~inputs:[ ("a", json_of_fval dst b) ]
          ~input_pretty:(Printf.sprintf "bwd_cast(%s->%s, %s)" sname dname (pp_fval b))
          ~eval:(fun () -> Fval.backward_cast ~src ~dst b)
          ~to_json:(json_of_fval_or_bottom src) ~to_pretty:pp_fval_or_bottom
      done)
    [ (Fval.Single, Fval.Double); (Fval.Double, Fval.Single) ]

let run_fuzz_ival_float_cast () =
  let cast_specs = [| (8, false); (8, true); (16, false); (16, true); (32, false); (32, true) |] in
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let single_precision = prec = Fval.Single in
      let fkind = if single_precision then Cil_types.FFloat else Cil_types.FDouble in
      let bit_size = if single_precision then 32 else 64 in
      for _ = 1 to max 1 (wave_size / 2) do
        let a = random_rich_ival ~bounded:true in
        let ja = json_of_int_ival a in
        eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", ja) ]
          ~input_pretty:(Printf.sprintf "cast_i2f[%s](%s)" pname (pp_ival a))
          ~eval:(fun () -> Ival.cast_int_to_float prec a)
          ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival;
        eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int_inverse"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", ja) ]
          ~input_pretty:(Printf.sprintf "cast_f2i_inv[%s](%s)" pname (pp_ival a))
          ~eval:(fun () -> Ival.cast_float_to_int_inverse ~single_precision a)
          ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival;
        let fv = random_rich_fval prec in
        let iv = Ival.inject_float fv in
        let jf = json_of_fval prec fv in
        eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float_inverse"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", jf) ]
          ~input_pretty:(Printf.sprintf "cast_i2f_inv[%s](%s)" pname (pp_fval fv))
          ~eval:(fun () -> Ival.cast_int_to_float_inverse ~single_precision iv)
          ~to_json:json_of_int_ival ~to_pretty:pp_ival;
        let size, signed = pick_arr cast_specs in
        eval_safe ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int"
          ~params:[ ("prec", J.str pname); ("size", J.int size); ("signed", J.bool signed) ]
          ~inputs:[ ("a", jf) ]
          ~input_pretty:
            (Printf.sprintf "cast_f2i[%s->%s%d](%s)" pname (if signed then "i" else "u") size
               (pp_fval fv))
          ~eval:(fun () -> Ival.cast_float_to_int ~signed ~size iv)
          ~to_json:json_of_int_ival ~to_pretty:pp_ival;
        let sgn = rng_bool () in
        eval_safe ~domain:"ival_float_cast" ~op:"ival_reinterpret_float_as_int"
          ~params:[ ("prec", J.str pname); ("size", J.int bit_size); ("signed", J.bool sgn) ]
          ~inputs:[ ("a", jf) ]
          ~input_pretty:
            (Printf.sprintf "reinterp_f2i[%s->%s%d](%s)" pname (if sgn then "i" else "u")
               bit_size (pp_fval fv))
          ~eval:(fun () -> Ival.reinterpret_as_int ~size:(z_int bit_size) ~signed:sgn iv)
          ~to_json:json_of_int_ival ~to_pretty:pp_ival;
        let bi_mask = Ival.create_all_values ~signed:(rng_bool ()) ~size:bit_size in
        let bi = Ival.narrow a bi_mask in
        if not (Ival.is_bottom bi) then
          eval_safe ~domain:"ival_float_cast" ~op:"ival_reinterpret_int_as_float"
            ~params:[ ("prec", J.str pname); ("size", J.int bit_size) ]
            ~inputs:[ ("a", json_of_int_ival bi) ]
            ~input_pretty:(Printf.sprintf "reinterp_i2f[%s](%s)" pname (pp_ival bi))
            ~eval:(fun () -> Ival.reinterpret_as_float fkind bi)
            ~to_json:(json_of_float_ival prec) ~to_pretty:pp_ival
      done)
    [ Fval.Single; Fval.Double ]

let run_domain tag name fn =
  if domain_enabled name then (
    reseed_domain tag;
    fn ())

let () =
  if profile = "fuzz" then (
    run_domain 1 "ival_arith" run_fuzz_ival_arith;
    run_domain 2 "ival_bitwise" run_fuzz_ival_bitwise;
    run_domain 3 "ival_cast" run_fuzz_ival_cast;
    run_domain 4 "ival_comp" run_fuzz_ival_comp;
    run_domain 5 "ival_bwd" run_fuzz_ival_bwd;
    run_domain 6 "fval_arith" run_fuzz_fval_arith;
    run_domain 7 "fval_unary" run_fuzz_fval_unary;
    run_domain 8 "fval_comp" run_fuzz_fval_comp;
    run_domain 9 "fval_bwd" run_fuzz_fval_bwd;
    run_domain 10 "fval_cast" run_fuzz_fval_cast;
    run_domain 11 "ival_float_cast" run_fuzz_ival_float_cast)
  else (
    run_domain 1 "ival_arith" run_ival_arith;
    run_domain 2 "ival_bitwise" run_ival_bitwise;
    run_domain 3 "ival_cast" run_ival_cast;
    run_domain 4 "ival_comp" run_ival_comp;
    run_domain 5 "ival_bwd" run_ival_bwd;
    run_domain 6 "fval_arith" run_fval_arith;
    run_domain 7 "fval_unary" run_fval_unary;
    run_domain 8 "fval_comp" run_fval_comp;
    run_domain 9 "fval_bwd" run_fval_bwd;
    run_domain 10 "fval_cast" run_fval_cast;
    run_domain 11 "ival_float_cast" run_ival_float_cast);
  flush out_ch;
  if close_out_ch then close_out out_ch
