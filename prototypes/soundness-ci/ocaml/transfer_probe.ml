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
let rng = Random.State.make [| seed; wave * 2654435761 + 17 |]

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
  let kind = Random.State.int rng 4 in
  if kind = 0 then
    let n = Random.State.int rng (2 * max_abs + 1) - max_abs in
    iv_single n
  else if kind = 1 then
    let count = 2 + Random.State.int rng 4 in
    let rec build k acc =
      if k = 0 then acc
      else
        let n = Random.State.int rng (2 * max_abs + 1) - max_abs in
        build (k - 1) (Ival.join acc (iv_single n))
    in
    build count Ival.bottom
  else
    let a = Random.State.int rng (2 * max_abs + 1) - max_abs in
    let b = Random.State.int rng (2 * max_abs + 1) - max_abs in
    let lo, hi = if a <= b then (a, b) else (b, a) in
    let modu = if kind = 2 then 1 else [| 2; 3; 4; 5; 8 |].(Random.State.int rng 5) in
    let rem = Random.State.int rng modu in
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
  let pick () = choices.(Random.State.int rng (Array.length choices)) in
  if Random.State.int rng 12 = 0 then Fval.nan
  else
    let a = pick () in
    let b = pick () in
    let nan = Random.State.bool rng in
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
        let r = fn a b in
        emit_record ~domain:"ival_arith" ~op ~params:[]
          ~inputs:[ ("a", ja); ("b", jb) ]
          ~output:(json_of_int_ival r)
          ~pretty:(Printf.sprintf "%s(%s, %s) -> %s" op (pp_ival a) (pp_ival b) (pp_ival r))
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
      let r_neg = Ival.neg_int a in
      emit_record ~domain:"ival_arith" ~op:"ival_neg" ~params:[]
        ~inputs:[ ("a", ja) ]
        ~output:(json_of_int_ival r_neg)
        ~pretty:(Printf.sprintf "neg(%s) -> %s" (pp_ival a) (pp_ival r_neg));
      let r_abs = Ival.abs_int a in
      emit_record ~domain:"ival_arith" ~op:"ival_abs" ~params:[]
        ~inputs:[ ("a", ja) ]
        ~output:(json_of_int_ival r_abs)
        ~pretty:(Printf.sprintf "abs(%s) -> %s" (pp_ival a) (pp_ival r_abs));
      List.iter
        (fun f ->
          let zf = z_int f in
          List.iter
            (fun pos ->
              let rd = Ival.scale_div ~pos zf a in
              emit_record ~domain:"ival_arith" ~op:"ival_scale_div"
                ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
                ~inputs:[ ("a", ja) ]
                ~output:(json_of_int_ival rd)
                ~pretty:
                  (Printf.sprintf "scale_div(pos=%b, f=%d, %s) -> %s" pos f (pp_ival a)
                     (pp_ival rd));
              let rr = Ival.scale_rem ~pos zf a in
              emit_record ~domain:"ival_arith" ~op:"ival_scale_rem"
                ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
                ~inputs:[ ("a", ja) ]
                ~output:(json_of_int_ival rr)
                ~pretty:
                  (Printf.sprintf "scale_rem(pos=%b, f=%d, %s) -> %s" pos f (pp_ival a)
                     (pp_ival rr)))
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
        let r = fn a b in
        emit_record ~domain:"ival_bitwise" ~op ~params:[]
          ~inputs:[ ("a", ja); ("b", jb) ]
          ~output:(json_of_int_ival r)
          ~pretty:(Printf.sprintf "%s(%s, %s) -> %s" op (pp_ival a) (pp_ival b) (pp_ival r))
      in
      check_bin "ival_bitwise_and" Ival.bitwise_and;
      check_bin "ival_bitwise_or" Ival.bitwise_or;
      check_bin "ival_bitwise_xor" Ival.bitwise_xor)
    pairs;
  List.iter
    (fun a ->
      let ja = json_of_int_ival a in
      let rn = Ival.bitwise_signed_not a in
      emit_record ~domain:"ival_bitwise" ~op:"ival_bitwise_signed_not" ~params:[]
        ~inputs:[ ("a", ja) ]
        ~output:(json_of_int_ival rn)
        ~pretty:(Printf.sprintf "signed_not(%s) -> %s" (pp_ival a) (pp_ival rn));
      List.iter
        (fun sz ->
          let mask = Ival.create_all_values ~signed:false ~size:sz in
          let a_u = Ival.narrow a mask in
          if not (Ival.is_bottom a_u) then (
            let ru = Ival.bitwise_unsigned_not ~size:sz a_u in
            emit_record ~domain:"ival_bitwise" ~op:"ival_bitwise_unsigned_not"
              ~params:[ ("size", J.int sz) ]
              ~inputs:[ ("a", json_of_int_ival a_u) ]
              ~output:(json_of_int_ival ru)
              ~pretty:
                (Printf.sprintf "unsigned_not(size=%d, %s) -> %s" sz (pp_ival a_u) (pp_ival ru))))
        [ 8; 16; 32 ];
      List.iter
        (fun sh ->
          let jsh = json_of_int_ival sh in
          let rl = Ival.shift_left a sh in
          emit_record ~domain:"ival_bitwise" ~op:"ival_shift_left" ~params:[]
            ~inputs:[ ("a", ja); ("b", jsh) ]
            ~output:(json_of_int_ival rl)
            ~pretty:(Printf.sprintf "shl(%s, %s) -> %s" (pp_ival a) (pp_ival sh) (pp_ival rl));
          let rr = Ival.shift_right a sh in
          emit_record ~domain:"ival_bitwise" ~op:"ival_shift_right" ~params:[]
            ~inputs:[ ("a", ja); ("b", jsh) ]
            ~output:(json_of_int_ival rr)
            ~pretty:(Printf.sprintf "shr(%s, %s) -> %s" (pp_ival a) (pp_ival sh) (pp_ival rr)))
        shift_amounts;
      List.iter
        (fun (start, stop, size) ->
          let re =
            Ival.extract_bits ~start:(z_int start) ~stop:(z_int stop) ~size:(z_int size) a
          in
          emit_record ~domain:"ival_bitwise" ~op:"ival_extract_bits"
            ~params:[ ("start", J.int start); ("stop", J.int stop); ("size", J.int size) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_int_ival re)
            ~pretty:
              (Printf.sprintf "extract_bits(%d..%d/%d, %s) -> %s" start stop size (pp_ival a)
                 (pp_ival re)))
        [ (0, 7, 32); (4, 11, 32); (8, 15, 32); (0, 0, 16) ])
    grid

let run_ival_cast () =
  let grid = int_ivals_for_profile () in
  List.iter
    (fun a ->
      let ja = json_of_int_ival a in
      List.iter
        (fun (size, signed) ->
          let rc = Ival.cast_int_to_int ~size:(z_int size) ~signed a in
          emit_record ~domain:"ival_cast" ~op:"ival_cast_int_to_int"
            ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_int_ival rc)
            ~pretty:
              (Printf.sprintf "cast_int(%s%d, %s) -> %s"
                 (if signed then "i" else "u")
                 size (pp_ival a) (pp_ival rc));
          if size <= 32 then (
            let rcomp = Ival.complement_int_under ~size ~signed a in
            emit_record ~domain:"ival_cast" ~op:"ival_complement_int_under"
              ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
              ~inputs:[ ("a", ja) ]
              ~output:(json_of_ival_or_bottom rcomp)
              ~pretty:
                (Printf.sprintf "complement_under(%s%d, %s) -> %s"
                   (if signed then "i" else "u")
                   size (pp_ival a) (pp_ival_or_bottom rcomp))))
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
                let tr = Ival.forward_comp_int rel a b in
                emit_record ~domain:"ival_comp" ~op:"ival_forward_comp_int"
                  ~params:[ ("rel", J.str rname) ]
                  ~inputs:[ ("a", ja); ("b", jb) ]
                  ~output:(json_of_truth tr)
                  ~pretty:
                    (Printf.sprintf "comp(%s, %s, %s) -> %s" rname (pp_ival a) (pp_ival b)
                       (pp_truth tr)))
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
      let out, pp_out =
        match Ival.backward_mult_int_left ~right ~result with
        | `Bottom -> (J.obj [ ("kind", J.str "bottom") ], "Bottom")
        | `Value None -> (J.obj [ ("kind", J.str "no_reduction") ], "None")
        | `Value (Some v) -> (json_of_int_ival v, "Some " ^ pp_ival v)
      in
      emit_record ~domain:"ival_bwd" ~op:"ival_backward_mult_int_left" ~params:[]
        ~inputs:[ ("right", jr); ("result", jres) ]
        ~output:out
        ~pretty:
          (Printf.sprintf "backward_mult_int_left(right=%s, result=%s) -> %s" (pp_ival right)
             (pp_ival result) pp_out))
    mult_pairs;
  List.iteri
    (fun i left ->
      List.iteri
        (fun j right ->
          if profile = "full" || (i + j) mod 3 = 0 then (
            let jl = json_of_int_ival left and jr = json_of_int_ival right in
            List.iter
              (fun (rname, rel) ->
                let l' = Ival.backward_comp_int_left rel left right in
                emit_record ~domain:"ival_bwd" ~op:"ival_backward_comp_int_left"
                  ~params:[ ("rel", J.str rname) ]
                  ~inputs:[ ("left", jl); ("right", jr) ]
                  ~output:(json_of_int_ival l')
                  ~pretty:
                    (Printf.sprintf "backward_comp_int_left(%s, %s, %s) -> %s" rname (pp_ival left)
                       (pp_ival right) (pp_ival l')))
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
            let r = fn prec a b in
            emit_record ~domain:"fval_arith" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("a", ja); ("b", jb) ]
              ~output:(json_of_fval prec r)
              ~pretty:
                (Printf.sprintf "%s[%s](%s, %s) -> %s" op pname (pp_fval a) (pp_fval b)
                   (pp_fval r))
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
            let r = fn a in
            emit_record ~domain:"fval_unary" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("a", ja) ]
              ~output:(json_of_fval prec r)
              ~pretty:(Printf.sprintf "%s[%s](%s) -> %s" op pname (pp_fval a) (pp_fval r))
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
                    let tr = Fval.forward_comp rel a b in
                    emit_record ~domain:"fval_comp" ~op:"fval_forward_comp"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("a", ja); ("b", jb) ]
                      ~output:(json_of_truth tr)
                      ~pretty:
                        (Printf.sprintf "fval_comp[%s](%s, %s, %s) -> %s" pname rname (pp_fval a)
                           (pp_fval b) (pp_truth tr)))
                  all_relations))
            grid)
        grid)
    [ Fval.Single; Fval.Double ]

let run_fval_bwd () =
  List.iter
    (fun prec ->
      let pname = prec_name prec in
      let grid = fvals_for_prec prec in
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
            let out, pp_out =
              match fn prec ~left ~right ~result with
              | `Bottom -> (J.obj [ ("kind", J.str "bottom") ], "Bottom")
              | `Value (l', r') ->
                ( J.obj
                    [
                      ("kind", J.str "pair");
                      ("left", json_of_fval prec l');
                      ("right", json_of_fval prec r');
                    ],
                  Printf.sprintf "(%s, %s)" (pp_fval l') (pp_fval r') )
            in
            emit_record ~domain:"fval_bwd" ~op ~params:[ ("prec", J.str pname) ]
              ~inputs:[ ("left", jl); ("right", jr); ("result", jres) ]
              ~output:out
              ~pretty:
                (Printf.sprintf "%s[%s](l=%s, r=%s, res=%s) -> %s" op pname (pp_fval left)
                   (pp_fval right) (pp_fval result) pp_out)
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
                    let rt = Fval.backward_comp_left_true rel prec left right in
                    emit_record ~domain:"fval_bwd" ~op:"fval_backward_comp_left_true"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("left", jl); ("right", jr) ]
                      ~output:(json_of_fval_or_bottom prec rt)
                      ~pretty:
                        (Printf.sprintf "bwd_comp_true[%s](%s, %s, %s) -> %s" pname rname
                           (pp_fval left) (pp_fval right) (pp_fval_or_bottom rt));
                    let rf = Fval.backward_comp_left_false rel prec left right in
                    emit_record ~domain:"fval_bwd" ~op:"fval_backward_comp_left_false"
                      ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
                      ~inputs:[ ("left", jl); ("right", jr) ]
                      ~output:(json_of_fval_or_bottom prec rf)
                      ~pretty:
                        (Printf.sprintf "bwd_comp_false[%s](%s, %s, %s) -> %s" pname rname
                           (pp_fval left) (pp_fval right) (pp_fval_or_bottom rf)))
                  all_relations))
            grid)
        grid;
      List.iter
        (fun a ->
          let ja = json_of_fval prec a in
          List.iter
            (fun positive ->
              let rf = Fval.backward_is_finite ~positive prec a in
              emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_finite"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~output:(json_of_fval_or_bottom prec rf)
                ~pretty:
                  (Printf.sprintf "bwd_is_finite[%s](pos=%b, %s) -> %s" pname positive (pp_fval a)
                     (pp_fval_or_bottom rf));
              let ri = Fval.backward_is_infinite ~positive prec a in
              emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_infinite"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~output:(json_of_fval_or_bottom prec ri)
                ~pretty:
                  (Printf.sprintf "bwd_is_infinite[%s](pos=%b, %s) -> %s" pname positive
                     (pp_fval a) (pp_fval_or_bottom ri));
              let rn = Fval.backward_is_nan ~positive a in
              emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_nan"
                ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
                ~inputs:[ ("a", ja) ]
                ~output:(json_of_fval_or_bottom prec rn)
                ~pretty:
                  (Printf.sprintf "bwd_is_nan[%s](pos=%b, %s) -> %s" pname positive (pp_fval a)
                     (pp_fval_or_bottom rn)))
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
          let rf = Fval.forward_cast ~dst a in
          emit_record ~domain:"fval_cast" ~op:"fval_forward_cast"
            ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_fval dst rf)
            ~pretty:(Printf.sprintf "fwd_cast(%s->%s, %s) -> %s" sname dname (pp_fval a) (pp_fval rf)))
        (fvals_for_prec src);
      List.iter
        (fun b ->
          let jb = json_of_fval dst b in
          let rb = Fval.backward_cast ~src ~dst b in
          emit_record ~domain:"fval_cast" ~op:"fval_backward_cast"
            ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
            ~inputs:[ ("a", jb) ]
            ~output:(json_of_fval_or_bottom src rb)
            ~pretty:
              (Printf.sprintf "bwd_cast(%s->%s, %s) -> %s" sname dname (pp_fval b)
                 (pp_fval_or_bottom rb)))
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
          let r = Ival.cast_int_to_float prec a in
          emit_record ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_float_ival prec r)
            ~pretty:(Printf.sprintf "cast_i2f[%s](%s) -> %s" pname (pp_ival a) (pp_ival r));
          let rinv = Ival.cast_float_to_int_inverse ~single_precision a in
          emit_record ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int_inverse"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_float_ival prec rinv)
            ~pretty:
              (Printf.sprintf "cast_f2i_inv[%s](%s) -> %s" pname (pp_ival a) (pp_ival rinv)))
        bounded_ints;
      List.iter
        (fun fv ->
          let iv = Ival.inject_float fv in
          let jf = json_of_fval prec fv in
          let rinv = Ival.cast_int_to_float_inverse ~single_precision iv in
          emit_record ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float_inverse"
            ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", jf) ]
            ~output:(json_of_int_ival rinv)
            ~pretty:
              (Printf.sprintf "cast_i2f_inv[%s](%s) -> %s" pname (pp_fval fv) (pp_ival rinv));
          List.iter
            (fun (size, signed) ->
              let ri = Ival.cast_float_to_int ~signed ~size iv in
              emit_record ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int"
                ~params:
                  [ ("prec", J.str pname); ("size", J.int size); ("signed", J.bool signed) ]
                ~inputs:[ ("a", jf) ]
                ~output:(json_of_int_ival ri)
                ~pretty:
                  (Printf.sprintf "cast_f2i[%s->%s%d](%s) -> %s" pname
                     (if signed then "i" else "u")
                     size (pp_fval fv) (pp_ival ri)))
            [ (8, false); (8, true); (16, true); (32, true) ];
          List.iter
            (fun signed ->
              let rbits = Ival.reinterpret_as_int ~size:(z_int bit_size) ~signed iv in
              emit_record ~domain:"ival_float_cast" ~op:"ival_reinterpret_float_as_int"
                ~params:
                  [ ("prec", J.str pname); ("size", J.int bit_size); ("signed", J.bool signed) ]
                ~inputs:[ ("a", jf) ]
                ~output:(json_of_int_ival rbits)
                ~pretty:
                  (Printf.sprintf "reinterp_f2i[%s->%s%d](%s) -> %s" pname
                     (if signed then "i" else "u")
                     bit_size (pp_fval fv) (pp_ival rbits)))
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
          let rf = Ival.reinterpret_as_float fkind bi in
          emit_record ~domain:"ival_float_cast" ~op:"ival_reinterpret_int_as_float"
            ~params:[ ("prec", J.str pname); ("size", J.int bit_size) ]
            ~inputs:[ ("a", json_of_int_ival bi) ]
            ~output:(json_of_float_ival prec rf)
            ~pretty:
              (Printf.sprintf "reinterp_i2f[%s](%s) -> %s" pname (pp_ival bi) (pp_ival rf)))
        bit_ivals)
    [ Fval.Single; Fval.Double ]

(* ---------- Rich Fuzz Wave Generators (SOUNDNESS_PROFILE=fuzz) ---------- *)

let pick_arr arr = arr.(Random.State.int rng (Array.length arr))

let random_interesting_z ~bounded =
  let mode = Random.State.int rng 5 in
  if mode = 0 then
    (* Powers of two +/- 1 across small and C integer widths *)
    let exps =
      if bounded then [| 0; 1; 2; 3; 4; 7; 8; 15; 16; 23; 24; 31; 32; 40; 52; 53; 56 |]
      else [| 0; 1; 2; 3; 7; 8; 15; 16; 24; 31; 32; 52; 53; 62; 63; 64; 80 |]
    in
    let e = pick_arr exps in
    let base = Z.shift_left Z.one e in
    let base = if Random.State.bool rng then Z.neg base else base in
    let delta = pick_arr [| -2; -1; 0; 1; 2 |] in
    Z.add base (z_int delta)
  else if mode = 1 then
    z_int (Random.State.int rng 41 - 20)
  else if mode = 2 then
    z_int (Random.State.int rng 1025 - 512)
  else if mode = 3 then
    let v = Random.State.int64 rng 1_000_000_000L in
    let z = Z.of_int64 v in
    if Random.State.bool rng then Z.neg z else z
  else
    let hi = if bounded then 1_000_000L else Int64.max_int in
    let v = Random.State.int64 rng hi in
    let z = Z.of_int64 v in
    if Random.State.bool rng then Z.neg z else z

let mk_congruent_ival lo hi ~rem ~modu =
  let lo' = Z.add lo (Z.erem (Z.sub rem lo) modu) in
  let hi' = Z.sub hi (Z.erem (Z.sub hi rem) modu) in
  if Z.leq lo' hi' then
    Ival.inject_interval ~min:(Some lo') ~max:(Some hi') ~rem ~modu
  else Ival.inject_range (Some lo) (Some hi)

let random_rich_ival ~bounded =
  let kind = Random.State.int rng 6 in
  if kind = 0 then
    Ival.inject_singleton (random_interesting_z ~bounded)
  else if kind = 1 then
    let count = 2 + Random.State.int rng 5 in
    let rec build k acc =
      if k = 0 then acc
      else build (k - 1) (Ival.join acc (Ival.inject_singleton (random_interesting_z ~bounded)))
    in
    build count Ival.bottom
  else if kind = 2 && not bounded then
    (* Half-unbounded or Top *)
    let b = random_interesting_z ~bounded:false in
    match Random.State.int rng 3 with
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
    let rem = Random.State.int rng modu in
    mk_congruent_ival lo hi ~rem:(z_int rem) ~modu:(z_int modu)

let random_shift_ival () =
  match Random.State.int rng 5 with
  | 0 -> iv_single (Random.State.int rng 64 - 4)
  | 1 ->
    let a = Random.State.int rng 64 - 4 in
    let b = Random.State.int rng 64 - 4 in
    let lo, hi = if a <= b then (a, b) else (b, a) in
    Ival.inject_range (Some (z_int lo)) (Some (z_int hi))
  | 2 ->
    let modu = pick_arr [| 2; 3; 4; 8 |] in
    let rem = Random.State.int rng modu in
    let lo = Random.State.int rng 12 - 2 in
    let hi = lo + Random.State.int rng 48 in
    mk_congruent_ival (z_int lo) (z_int hi) ~rem:(z_int rem) ~modu:(z_int modu)
  | 3 ->
    let count = 2 + Random.State.int rng 4 in
    let rec build k acc =
      if k = 0 then acc
      else build (k - 1) (Ival.join acc (iv_single (Random.State.int rng 62 - 3)))
    in
    build count Ival.bottom
  | _ -> Ival.inject_range (Some (z_int 0)) (Some (z_int (1 + Random.State.int rng 59)))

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
  let mode = Random.State.int rng 4 in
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
      let steps = Random.State.int rng 5 - 2 in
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
        let sign = if Random.State.bool rng then 0x80000000l else 0l in
        let exp =
          match Random.State.int rng 5 with
          | 0 -> 0l (* zero / subnormal *)
          | 1 -> 1l (* min normal *)
          | 2 -> 254l (* max finite *)
          | 3 -> Int32.of_int (120 + Random.State.int rng 20) (* around 1.0 *)
          | _ -> Int32.of_int (Random.State.int rng 255)
        in
        let mant = Int32.of_int (Random.State.int rng 0x800000) in
        let bits = Int32.logor sign (Int32.logor (Int32.shift_left exp 23) mant) in
        Int32.float_of_bits bits
      | _ ->
        let sign = if Random.State.bool rng then Int64.min_int else 0L in
        let exp =
          match Random.State.int rng 5 with
          | 0 -> 0L
          | 1 -> 1L
          | 2 -> 2046L
          | 3 -> Int64.of_int (1015 + Random.State.int rng 25)
          | _ -> Int64.of_int (Random.State.int rng 2047)
        in
        let mant = Random.State.int64 rng (Int64.shift_left 1L 52) in
        let bits = Int64.logor sign (Int64.logor (Int64.shift_left exp 52) mant) in
        Int64.float_of_bits bits
    else
      (* Small rational around [-100, 100] *)
      let num = float_of_int (Random.State.int rng 401 - 200) in
      let den = float_of_int (pick_arr [| 1; 2; 3; 4; 5; 7; 8; 10; 16 |]) in
      num /. den
  in
  let x = round_to_prec prec x in
  if classify_float x = FP_nan then 0.0 else x

let random_rich_fval prec =
  match Random.State.int rng 14 with
  | 0 -> Fval.nan
  | 1 | 2 ->
    (* Tight 0..2 ULP interval *)
    let a = random_float_point prec in
    let b =
      match Random.State.int rng 3 with
      | 0 -> a
      | 1 -> Fval.F.next_float prec a
      | _ -> Fval.F.next_float prec (Fval.F.next_float prec a)
    in
    let nan = Random.State.int rng 5 = 0 in
    mk_fval prec ~nan a b
  | _ ->
    let a = random_float_point prec in
    let b = random_float_point prec in
    let nan = Random.State.int rng 4 = 0 in
    mk_fval prec ~nan a b

let run_fuzz_ival_arith () =
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let b = random_rich_ival ~bounded:false in
    let ja = json_of_int_ival a and jb = json_of_int_ival b in
    let check_bin op fn =
      let r = fn a b in
      emit_record ~domain:"ival_arith" ~op ~params:[]
        ~inputs:[ ("a", ja); ("b", jb) ]
        ~output:(json_of_int_ival r)
        ~pretty:(Printf.sprintf "%s(%s, %s) -> %s" op (pp_ival a) (pp_ival b) (pp_ival r))
    in
    check_bin "ival_add" Ival.add_int;
    check_bin "ival_sub" Ival.sub_int;
    check_bin "ival_mul" Ival.mul;
    check_bin "ival_div" Ival.div;
    check_bin "ival_c_rem" Ival.c_rem;
    let rn = Ival.neg_int a in
    emit_record ~domain:"ival_arith" ~op:"ival_neg" ~params:[]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival rn)
      ~pretty:(Printf.sprintf "neg(%s) -> %s" (pp_ival a) (pp_ival rn));
    let ra = Ival.abs_int a in
    emit_record ~domain:"ival_arith" ~op:"ival_abs" ~params:[]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival ra)
      ~pretty:(Printf.sprintf "abs(%s) -> %s" (pp_ival a) (pp_ival ra));
    let f = pick_arr [| -17; -8; -5; -3; -2; -1; 1; 2; 3; 4; 5; 7; 8; 16; 31 |] in
    let pos = Random.State.bool rng in
    let rd = Ival.scale_div ~pos (z_int f) a in
    emit_record ~domain:"ival_arith" ~op:"ival_scale_div"
      ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival rd)
      ~pretty:(Printf.sprintf "scale_div(pos=%b, f=%d, %s) -> %s" pos f (pp_ival a) (pp_ival rd));
    let rr = Ival.scale_rem ~pos (z_int f) a in
    emit_record ~domain:"ival_arith" ~op:"ival_scale_rem"
      ~params:[ ("f", J.str (string_of_int f)); ("pos", J.bool pos) ]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival rr)
      ~pretty:(Printf.sprintf "scale_rem(pos=%b, f=%d, %s) -> %s" pos f (pp_ival a) (pp_ival rr))
  done

let run_fuzz_ival_bitwise () =
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:true in
    let b = random_rich_ival ~bounded:true in
    let sh = random_shift_ival () in
    let ja = json_of_int_ival a and jb = json_of_int_ival b and jsh = json_of_int_ival sh in
    let check_bin op fn =
      let r = fn a b in
      emit_record ~domain:"ival_bitwise" ~op ~params:[]
        ~inputs:[ ("a", ja); ("b", jb) ]
        ~output:(json_of_int_ival r)
        ~pretty:(Printf.sprintf "%s(%s, %s) -> %s" op (pp_ival a) (pp_ival b) (pp_ival r))
    in
    check_bin "ival_bitwise_and" Ival.bitwise_and;
    check_bin "ival_bitwise_or" Ival.bitwise_or;
    check_bin "ival_bitwise_xor" Ival.bitwise_xor;
    let rn = Ival.bitwise_signed_not a in
    emit_record ~domain:"ival_bitwise" ~op:"ival_bitwise_signed_not" ~params:[]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival rn)
      ~pretty:(Printf.sprintf "signed_not(%s) -> %s" (pp_ival a) (pp_ival rn));
    let sz = pick_arr [| 8; 16; 32 |] in
    let a_u = Ival.narrow a (Ival.create_all_values ~signed:false ~size:sz) in
    if not (Ival.is_bottom a_u) then (
      let ru = Ival.bitwise_unsigned_not ~size:sz a_u in
      emit_record ~domain:"ival_bitwise" ~op:"ival_bitwise_unsigned_not"
        ~params:[ ("size", J.int sz) ]
        ~inputs:[ ("a", json_of_int_ival a_u) ]
        ~output:(json_of_int_ival ru)
        ~pretty:(Printf.sprintf "unsigned_not(size=%d, %s) -> %s" sz (pp_ival a_u) (pp_ival ru)));
    let rl = Ival.shift_left a sh in
    emit_record ~domain:"ival_bitwise" ~op:"ival_shift_left" ~params:[]
      ~inputs:[ ("a", ja); ("b", jsh) ] ~output:(json_of_int_ival rl)
      ~pretty:(Printf.sprintf "shl(%s, %s) -> %s" (pp_ival a) (pp_ival sh) (pp_ival rl));
    let rr = Ival.shift_right a sh in
    emit_record ~domain:"ival_bitwise" ~op:"ival_shift_right" ~params:[]
      ~inputs:[ ("a", ja); ("b", jsh) ] ~output:(json_of_int_ival rr)
      ~pretty:(Printf.sprintf "shr(%s, %s) -> %s" (pp_ival a) (pp_ival sh) (pp_ival rr));
    let start = Random.State.int rng 24 in
    let stop = start + Random.State.int rng (32 - start) in
    let re = Ival.extract_bits ~start:(z_int start) ~stop:(z_int stop) ~size:(z_int 32) a in
    emit_record ~domain:"ival_bitwise" ~op:"ival_extract_bits"
      ~params:[ ("start", J.int start); ("stop", J.int stop); ("size", J.int 32) ]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival re)
      ~pretty:(Printf.sprintf "extract_bits(%d..%d/32, %s) -> %s" start stop (pp_ival a) (pp_ival re))
  done

let run_fuzz_ival_cast () =
  let specs = [| (8, false); (8, true); (16, false); (16, true); (32, false); (32, true); (64, true) |] in
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let ja = json_of_int_ival a in
    let size, signed = pick_arr specs in
    let rc = Ival.cast_int_to_int ~size:(z_int size) ~signed a in
    emit_record ~domain:"ival_cast" ~op:"ival_cast_int_to_int"
      ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
      ~inputs:[ ("a", ja) ] ~output:(json_of_int_ival rc)
      ~pretty:
        (Printf.sprintf "cast_int(%s%d, %s) -> %s" (if signed then "i" else "u") size (pp_ival a)
           (pp_ival rc));
    if size <= 32 then (
      let rcomp = Ival.complement_int_under ~size ~signed a in
      emit_record ~domain:"ival_cast" ~op:"ival_complement_int_under"
        ~params:[ ("size", J.int size); ("signed", J.bool signed) ]
        ~inputs:[ ("a", ja) ] ~output:(json_of_ival_or_bottom rcomp)
        ~pretty:
          (Printf.sprintf "complement_under(%s%d, %s) -> %s" (if signed then "i" else "u") size
             (pp_ival a) (pp_ival_or_bottom rcomp)))
  done

let run_fuzz_ival_comp () =
  let rels = Array.of_list all_relations in
  for _ = 1 to wave_size do
    let a = random_rich_ival ~bounded:false in
    let b = random_rich_ival ~bounded:false in
    let rname, rel = pick_arr rels in
    let tr = Ival.forward_comp_int rel a b in
    emit_record ~domain:"ival_comp" ~op:"ival_forward_comp_int"
      ~params:[ ("rel", J.str rname) ]
      ~inputs:[ ("a", json_of_int_ival a); ("b", json_of_int_ival b) ]
      ~output:(json_of_truth tr)
      ~pretty:(Printf.sprintf "comp(%s, %s, %s) -> %s" rname (pp_ival a) (pp_ival b) (pp_truth tr))
  done

let run_fuzz_ival_bwd () =
  let rels = Array.of_list all_relations in
  for _ = 1 to wave_size do
    let right = random_rich_ival ~bounded:false in
    let result = random_rich_ival ~bounded:false in
    let out, pp_out =
      match Ival.backward_mult_int_left ~right ~result with
      | `Bottom -> (J.obj [ ("kind", J.str "bottom") ], "Bottom")
      | `Value None -> (J.obj [ ("kind", J.str "no_reduction") ], "None")
      | `Value (Some v) -> (json_of_int_ival v, "Some " ^ pp_ival v)
    in
    emit_record ~domain:"ival_bwd" ~op:"ival_backward_mult_int_left" ~params:[]
      ~inputs:[ ("right", json_of_int_ival right); ("result", json_of_int_ival result) ]
      ~output:out
      ~pretty:
        (Printf.sprintf "backward_mult_int_left(right=%s, result=%s) -> %s" (pp_ival right)
           (pp_ival result) pp_out);
    let left = random_rich_ival ~bounded:false in
    let rname, rel = pick_arr rels in
    let l' = Ival.backward_comp_int_left rel left right in
    emit_record ~domain:"ival_bwd" ~op:"ival_backward_comp_int_left"
      ~params:[ ("rel", J.str rname) ]
      ~inputs:[ ("left", json_of_int_ival left); ("right", json_of_int_ival right) ]
      ~output:(json_of_int_ival l')
      ~pretty:
        (Printf.sprintf "backward_comp_int_left(%s, %s, %s) -> %s" rname (pp_ival left)
           (pp_ival right) (pp_ival l'))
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
          let r = fn prec a b in
          emit_record ~domain:"fval_arith" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja); ("b", jb) ]
            ~output:(json_of_fval prec r)
            ~pretty:
              (Printf.sprintf "%s[%s](%s, %s) -> %s" op pname (pp_fval a) (pp_fval b) (pp_fval r))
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
          let r = fn a in
          emit_record ~domain:"fval_unary" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("a", ja) ]
            ~output:(json_of_fval prec r)
            ~pretty:(Printf.sprintf "%s[%s](%s) -> %s" op pname (pp_fval a) (pp_fval r))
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
        let tr = Fval.forward_comp rel a b in
        emit_record ~domain:"fval_comp" ~op:"fval_forward_comp"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("a", json_of_fval prec a); ("b", json_of_fval prec b) ]
          ~output:(json_of_truth tr)
          ~pretty:
            (Printf.sprintf "fval_comp[%s](%s, %s, %s) -> %s" pname rname (pp_fval a) (pp_fval b)
               (pp_truth tr))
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
          let out, pp_out =
            match fn prec ~left ~right ~result with
            | `Bottom -> (J.obj [ ("kind", J.str "bottom") ], "Bottom")
            | `Value (l', r') ->
              ( J.obj
                  [
                    ("kind", J.str "pair");
                    ("left", json_of_fval prec l');
                    ("right", json_of_fval prec r');
                  ],
                Printf.sprintf "(%s, %s)" (pp_fval l') (pp_fval r') )
          in
          emit_record ~domain:"fval_bwd" ~op ~params:[ ("prec", J.str pname) ]
            ~inputs:[ ("left", jl); ("right", jr); ("result", jres) ]
            ~output:out
            ~pretty:
              (Printf.sprintf "%s[%s](l=%s, r=%s, res=%s) -> %s" op pname (pp_fval left)
                 (pp_fval right) (pp_fval result) pp_out)
        in
        emit_bwd "fval_backward_add" Fval.backward_add;
        emit_bwd "fval_backward_sub" Fval.backward_sub;
        let rname, rel = pick_arr rels in
        let rt = Fval.backward_comp_left_true rel prec left right in
        emit_record ~domain:"fval_bwd" ~op:"fval_backward_comp_left_true"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("left", jl); ("right", jr) ]
          ~output:(json_of_fval_or_bottom prec rt)
          ~pretty:
            (Printf.sprintf "bwd_comp_true[%s](%s, %s, %s) -> %s" pname rname (pp_fval left)
               (pp_fval right) (pp_fval_or_bottom rt));
        let rf = Fval.backward_comp_left_false rel prec left right in
        emit_record ~domain:"fval_bwd" ~op:"fval_backward_comp_left_false"
          ~params:[ ("prec", J.str pname); ("rel", J.str rname) ]
          ~inputs:[ ("left", jl); ("right", jr) ]
          ~output:(json_of_fval_or_bottom prec rf)
          ~pretty:
            (Printf.sprintf "bwd_comp_false[%s](%s, %s, %s) -> %s" pname rname (pp_fval left)
               (pp_fval right) (pp_fval_or_bottom rf));
        let positive = Random.State.bool rng in
        let rfin = Fval.backward_is_finite ~positive prec left in
        emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_finite"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ] ~output:(json_of_fval_or_bottom prec rfin)
          ~pretty:
            (Printf.sprintf "bwd_is_finite[%s](pos=%b, %s) -> %s" pname positive (pp_fval left)
               (pp_fval_or_bottom rfin));
        let rinf = Fval.backward_is_infinite ~positive prec left in
        emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_infinite"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ] ~output:(json_of_fval_or_bottom prec rinf)
          ~pretty:
            (Printf.sprintf "bwd_is_infinite[%s](pos=%b, %s) -> %s" pname positive (pp_fval left)
               (pp_fval_or_bottom rinf));
        let rnan = Fval.backward_is_nan ~positive left in
        emit_record ~domain:"fval_bwd" ~op:"fval_backward_is_nan"
          ~params:[ ("prec", J.str pname); ("positive", J.bool positive) ]
          ~inputs:[ ("a", jl) ] ~output:(json_of_fval_or_bottom prec rnan)
          ~pretty:
            (Printf.sprintf "bwd_is_nan[%s](pos=%b, %s) -> %s" pname positive (pp_fval left)
               (pp_fval_or_bottom rnan))
      done)
    [ Fval.Single; Fval.Double ]

let run_fuzz_fval_cast () =
  List.iter
    (fun (src, dst) ->
      let sname = prec_name src and dname = prec_name dst in
      for _ = 1 to wave_size do
        let a = random_rich_fval src in
        let rf = Fval.forward_cast ~dst a in
        emit_record ~domain:"fval_cast" ~op:"fval_forward_cast"
          ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
          ~inputs:[ ("a", json_of_fval src a) ]
          ~output:(json_of_fval dst rf)
          ~pretty:(Printf.sprintf "fwd_cast(%s->%s, %s) -> %s" sname dname (pp_fval a) (pp_fval rf));
        let b = random_rich_fval dst in
        let rb = Fval.backward_cast ~src ~dst b in
        emit_record ~domain:"fval_cast" ~op:"fval_backward_cast"
          ~params:[ ("src", J.str sname); ("dst", J.str dname) ]
          ~inputs:[ ("a", json_of_fval dst b) ]
          ~output:(json_of_fval_or_bottom src rb)
          ~pretty:
            (Printf.sprintf "bwd_cast(%s->%s, %s) -> %s" sname dname (pp_fval b)
               (pp_fval_or_bottom rb))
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
        let r = Ival.cast_int_to_float prec a in
        emit_record ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", ja) ] ~output:(json_of_float_ival prec r)
          ~pretty:(Printf.sprintf "cast_i2f[%s](%s) -> %s" pname (pp_ival a) (pp_ival r));
        let rinv = Ival.cast_float_to_int_inverse ~single_precision a in
        emit_record ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int_inverse"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", ja) ] ~output:(json_of_float_ival prec rinv)
          ~pretty:(Printf.sprintf "cast_f2i_inv[%s](%s) -> %s" pname (pp_ival a) (pp_ival rinv));
        let fv = random_rich_fval prec in
        let iv = Ival.inject_float fv in
        let jf = json_of_fval prec fv in
        let rinv2 = Ival.cast_int_to_float_inverse ~single_precision iv in
        emit_record ~domain:"ival_float_cast" ~op:"ival_cast_int_to_float_inverse"
          ~params:[ ("prec", J.str pname) ]
          ~inputs:[ ("a", jf) ] ~output:(json_of_int_ival rinv2)
          ~pretty:(Printf.sprintf "cast_i2f_inv[%s](%s) -> %s" pname (pp_fval fv) (pp_ival rinv2));
        let size, signed = pick_arr cast_specs in
        let ri = Ival.cast_float_to_int ~signed ~size iv in
        emit_record ~domain:"ival_float_cast" ~op:"ival_cast_float_to_int"
          ~params:[ ("prec", J.str pname); ("size", J.int size); ("signed", J.bool signed) ]
          ~inputs:[ ("a", jf) ] ~output:(json_of_int_ival ri)
          ~pretty:
            (Printf.sprintf "cast_f2i[%s->%s%d](%s) -> %s" pname (if signed then "i" else "u") size
               (pp_fval fv) (pp_ival ri));
        let sgn = Random.State.bool rng in
        let rbits = Ival.reinterpret_as_int ~size:(z_int bit_size) ~signed:sgn iv in
        emit_record ~domain:"ival_float_cast" ~op:"ival_reinterpret_float_as_int"
          ~params:[ ("prec", J.str pname); ("size", J.int bit_size); ("signed", J.bool sgn) ]
          ~inputs:[ ("a", jf) ] ~output:(json_of_int_ival rbits)
          ~pretty:
            (Printf.sprintf "reinterp_f2i[%s->%s%d](%s) -> %s" pname (if sgn then "i" else "u")
               bit_size (pp_fval fv) (pp_ival rbits));
        let bi_mask = Ival.create_all_values ~signed:(Random.State.bool rng) ~size:bit_size in
        let bi = Ival.narrow a bi_mask in
        if not (Ival.is_bottom bi) then (
          let rf = Ival.reinterpret_as_float fkind bi in
          emit_record ~domain:"ival_float_cast" ~op:"ival_reinterpret_int_as_float"
            ~params:[ ("prec", J.str pname); ("size", J.int bit_size) ]
            ~inputs:[ ("a", json_of_int_ival bi) ]
            ~output:(json_of_float_ival prec rf)
            ~pretty:(Printf.sprintf "reinterp_i2f[%s](%s) -> %s" pname (pp_ival bi) (pp_ival rf)))
      done)
    [ Fval.Single; Fval.Double ]

let () =
  if profile = "fuzz" then (
    if domain_enabled "ival_arith" then run_fuzz_ival_arith ();
    if domain_enabled "ival_bitwise" then run_fuzz_ival_bitwise ();
    if domain_enabled "ival_cast" then run_fuzz_ival_cast ();
    if domain_enabled "ival_comp" then run_fuzz_ival_comp ();
    if domain_enabled "ival_bwd" then run_fuzz_ival_bwd ();
    if domain_enabled "fval_arith" then run_fuzz_fval_arith ();
    if domain_enabled "fval_unary" then run_fuzz_fval_unary ();
    if domain_enabled "fval_comp" then run_fuzz_fval_comp ();
    if domain_enabled "fval_bwd" then run_fuzz_fval_bwd ();
    if domain_enabled "fval_cast" then run_fuzz_fval_cast ();
    if domain_enabled "ival_float_cast" then run_fuzz_ival_float_cast ())
  else (
    if domain_enabled "ival_arith" then run_ival_arith ();
    if domain_enabled "ival_bitwise" then run_ival_bitwise ();
    if domain_enabled "ival_cast" then run_ival_cast ();
    if domain_enabled "ival_comp" then run_ival_comp ();
    if domain_enabled "ival_bwd" then run_ival_bwd ();
    if domain_enabled "fval_arith" then run_fval_arith ();
    if domain_enabled "fval_unary" then run_fval_unary ();
    if domain_enabled "fval_comp" then run_fval_comp ();
    if domain_enabled "fval_bwd" then run_fval_bwd ();
    if domain_enabled "fval_cast" then run_fval_cast ();
    if domain_enabled "ival_float_cast" then run_ival_float_cast ());
  flush out_ch;
  if close_out_ch then close_out out_ch
