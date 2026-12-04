(* Differential verification harness comparing:
     - Track A: Cameleer + GOSPEL + Why3 verified OCaml (`Ival_core`)
     - Track B: Rocq 9.3 verified + extracted OCaml (`Track_b_entry`)
     - Reference: Live Frama-C 34.0~beta (`Frama_c_kernel.Int_interval` + `Ival`)

   Compiled inside `framac-analysis:latest` as a Frama-C `.cmxs` plugin and
   executed via `frama-c -no-autoload-plugins -load-module`.

   Checks on every test case (deterministic boundary grid + seeded random sweep
   + explicit 3 known Frama-C 34.0~beta bug reproductions):
     1. Well-formedness (`wf`) of every output interval.
     2. Concrete-point soundness against reference Zarith mathematical semantics.
     3. Precision comparison between Track A, Track B, and Frama-C 34.0~beta.
     4. Explicit reproduction of the 3 known Frama-C 34.0~beta bugs
        (`complement_under`, `c_rem`, `backward_mult_int_left`) where Frama-C
        fails and both Track A and Track B succeed.

   Emits structured JSON report to `DIFF_OUT` (default: stdout) and exits with
   code 0 iff Track A and Track B have zero failures and all 3 known bugs
   reproduce on Frama-C while succeeding on both verified tracks. *)

module type IVAL_CORE = sig
  type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
  type 'a or_bottom = Bottom | Value of 'a
  type relation = Lt | Le | Gt | Ge | Eq | Ne
  type truth = True | False | Unknown

  val top : itv
  val inject_singleton : Z.t -> itv
  val inject_range : Z.t option -> Z.t option -> itv
  val make : Z.t option -> Z.t option -> Z.t -> Z.t -> itv or_bottom
  val mem : Z.t -> itv -> bool
  val is_included : itv -> itv -> bool
  val join : itv -> itv -> itv
  val narrow : itv -> itv -> itv or_bottom
  val widen : Z.t list -> itv -> itv -> itv
  val neg : itv -> itv
  val abs : itv -> itv
  val add_singleton_int : Z.t -> itv -> itv
  val add : itv -> itv -> itv
  val sub : itv -> itv -> itv
  val scale : Z.t -> itv -> itv
  val mul : itv -> itv -> itv
  val div : itv -> itv -> itv or_bottom
  val ediv : itv -> itv -> itv or_bottom
  val c_rem : itv -> itv -> itv or_bottom
  val complement_under : Z.t -> Z.t -> itv -> itv or_bottom
  val cast : Z.t -> bool -> itv -> itv
  val forward_comp : relation -> itv -> itv -> truth
  val backward_comp_left : relation -> itv -> itv -> itv or_bottom
  val backward_mult_int_left : itv -> itv -> itv option or_bottom
  val bitwise_signed_not : itv -> itv
  val bitwise_unsigned_not : Z.t -> itv -> itv
  val bitwise_and : itv -> itv -> itv
  val bitwise_or : itv -> itv -> itv
  val bitwise_xor : itv -> itv -> itv
  val shift_left : itv -> itv -> itv or_bottom
  val shift_right : itv -> itv -> itv or_bottom
  val extract_bits : Z.t -> Z.t -> itv -> itv
end

(* Compile-time signature conformance checks for both verified tracks *)
module TrackA_raw : IVAL_CORE = Ival_core
module TrackB_raw : IVAL_CORE = Track_b_entry

(* Canonical shared types used throughout the harness *)
type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
type 'a or_bottom = Bottom | Value of 'a
type relation = Lt | Le | Gt | Ge | Eq | Ne
type truth = True | False | Unknown

(* Functor lifting any IVAL_CORE implementation onto the canonical types *)
module Lift (M : IVAL_CORE) = struct
  let to_m (t : itv) : M.itv =
    { M.min = t.min; max = t.max; rem = t.rem; modu = t.modu }

  let of_m (t : M.itv) : itv =
    { min = t.M.min; max = t.M.max; rem = t.M.rem; modu = t.M.modu }

  let of_m_ob f = function
    | M.Bottom -> Bottom
    | M.Value x -> Value (f x)

  let to_m_rel = function
    | Lt -> M.Lt
    | Le -> M.Le
    | Gt -> M.Gt
    | Ge -> M.Ge
    | Eq -> M.Eq
    | Ne -> M.Ne

  let of_m_truth = function
    | M.True -> True
    | M.False -> False
    | M.Unknown -> Unknown

  let top = of_m M.top
  let inject_singleton z = of_m (M.inject_singleton z)
  let inject_range lo hi = of_m (M.inject_range lo hi)
  let make lo hi rem modu = of_m_ob of_m (M.make lo hi rem modu)
  let mem x t = M.mem x (to_m t)
  let is_included t1 t2 = M.is_included (to_m t1) (to_m t2)
  let join t1 t2 = of_m (M.join (to_m t1) (to_m t2))
  let narrow t1 t2 = of_m_ob of_m (M.narrow (to_m t1) (to_m t2))
  let widen hints t1 t2 = of_m (M.widen hints (to_m t1) (to_m t2))
  let neg t = of_m (M.neg (to_m t))
  let abs t = of_m (M.abs (to_m t))
  let add_singleton_int k t = of_m (M.add_singleton_int k (to_m t))
  let add t1 t2 = of_m (M.add (to_m t1) (to_m t2))
  let sub t1 t2 = of_m (M.sub (to_m t1) (to_m t2))
  let scale k t = of_m (M.scale k (to_m t))
  let mul t1 t2 = of_m (M.mul (to_m t1) (to_m t2))
  let div t1 t2 = of_m_ob of_m (M.div (to_m t1) (to_m t2))
  let ediv t1 t2 = of_m_ob of_m (M.ediv (to_m t1) (to_m t2))
  let c_rem t1 t2 = of_m_ob of_m (M.c_rem (to_m t1) (to_m t2))
  let complement_under lo hi t = of_m_ob of_m (M.complement_under lo hi (to_m t))
  let cast sz signed t = of_m (M.cast sz signed (to_m t))
  let forward_comp rel t1 t2 = of_m_truth (M.forward_comp (to_m_rel rel) (to_m t1) (to_m t2))
  let backward_comp_left rel t1 t2 =
    of_m_ob of_m (M.backward_comp_left (to_m_rel rel) (to_m t1) (to_m t2))
  let backward_mult_int_left r res =
    of_m_ob (Option.map of_m) (M.backward_mult_int_left (to_m r) (to_m res))
  let bitwise_signed_not t = of_m (M.bitwise_signed_not (to_m t))
  let bitwise_unsigned_not sz t = of_m (M.bitwise_unsigned_not sz (to_m t))
  let bitwise_and t1 t2 = of_m (M.bitwise_and (to_m t1) (to_m t2))
  let bitwise_or t1 t2 = of_m (M.bitwise_or (to_m t1) (to_m t2))
  let bitwise_xor t1 t2 = of_m (M.bitwise_xor (to_m t1) (to_m t2))
  let shift_left t1 t2 = of_m_ob of_m (M.shift_left (to_m t1) (to_m t2))
  let shift_right t1 t2 = of_m_ob of_m (M.shift_right (to_m t1) (to_m t2))
  let extract_bits start stop t = of_m (M.extract_bits start stop (to_m t))
end

module A = Lift (TrackA_raw)
module B = Lift (TrackB_raw)

(* Live Frama-C 34.0~beta reference adapter *)
module FC = struct
  module Int_interval = Frama_c_kernel.Int_interval
  module Ival = Frama_c_kernel.Ival
  module Cil_types = Frama_c_kernel.Cil_types
  module Abstract_interp = Frama_c_kernel.Abstract_interp
  module FCZ = Frama_c_kernel.Z

  let to_fc_itv (t : itv) : Int_interval.t =
    Int_interval.make ~min:t.min ~max:t.max ~rem:t.rem ~modu:t.modu

  let of_fc_itv (x : Int_interval.t) : itv =
    let min, max, rem, modu = Int_interval.min_max_rem_modu x in
    { min; max; rem; modu }

  let of_fc_itv_ob = function
    | `Bottom -> Bottom
    | `Value x -> Value (of_fc_itv x)

  let to_fc_ival (t : itv) : Ival.t =
    Ival.inject_interval ~min:t.min ~max:t.max ~rem:t.rem ~modu:t.modu

  let of_fc_ival (iv : Ival.t) : itv or_bottom =
    if Ival.is_bottom iv then Bottom
    else
      let min, max, rem, modu = Ival.min_max_r_mod iv in
      (* Frama-C's Int_val.make_top_from_set returns (Some x, Some x, 0, x) for
         a singleton Int_set (so modu can be 0 or negative when x <= 0). Normalize
         singleton Ival outputs to the canonical Int_interval singleton form
         (rem = 0, modu = 1). *)
      match min, max with
      | Some a, Some b when Z.equal a b ->
        Value { min; max; rem = Z.zero; modu = Z.one }
      | _ -> Value { min; max; rem; modu }

  let to_fc_rel = function
    | Lt -> Cil_types.Rlt
    | Le -> Cil_types.Rle
    | Gt -> Cil_types.Rgt
    | Ge -> Cil_types.Rge
    | Eq -> Cil_types.Req
    | Ne -> Cil_types.Rneq

  let of_fc_truth = function
    | Abstract_interp.True -> True
    | Abstract_interp.False -> False
    | Abstract_interp.Unknown -> Unknown

  let top = of_fc_itv Int_interval.top
  let inject_singleton z = of_fc_itv (Int_interval.inject_range (Some z) (Some z))
  let inject_range lo hi = of_fc_itv (Int_interval.inject_range lo hi)

  let make lo hi rem modu =
    if Z.leq modu Z.zero || Z.lt rem Z.zero || Z.geq rem modu then Bottom
    else
      let lo' = Option.map (fun m -> FCZ.round_up_to_r ~min:m ~r:rem ~modu) lo in
      let hi' = Option.map (fun m -> FCZ.round_down_to_r ~max:m ~r:rem ~modu) hi in
      match lo', hi' with
      | Some a, Some b when Z.gt a b -> Bottom
      | _ -> Value (of_fc_itv (Int_interval.make ~min:lo' ~max:hi' ~rem ~modu))

  let mem x t = Int_interval.mem x (to_fc_itv t)
  let is_included t1 t2 = Int_interval.is_included (to_fc_itv t1) (to_fc_itv t2)
  let join t1 t2 = of_fc_itv (Int_interval.join (to_fc_itv t1) (to_fc_itv t2))
  let narrow t1 t2 = of_fc_itv_ob (Int_interval.narrow (to_fc_itv t1) (to_fc_itv t2))

  let widen hints t1 t2 =
    let hint = FCZ.Set.of_list hints in
    of_fc_itv (Int_interval.widen ~hint (to_fc_itv t1) (to_fc_itv t2))

  let neg t = of_fc_itv (Int_interval.neg (to_fc_itv t))
  let abs t = of_fc_itv (Int_interval.abs (to_fc_itv t))
  let add_singleton_int k t = of_fc_itv (Int_interval.add_singleton_int k (to_fc_itv t))
  let add t1 t2 = of_fc_itv (Int_interval.add (to_fc_itv t1) (to_fc_itv t2))
  let sub t1 t2 = of_fc_itv (Int_interval.add (to_fc_itv t1) (Int_interval.neg (to_fc_itv t2)))

  let scale k t =
    if Z.equal k Z.zero then inject_singleton Z.zero
    else of_fc_itv (Int_interval.scale k (to_fc_itv t))

  let mul t1 t2 = of_fc_itv (Int_interval.mul (to_fc_itv t1) (to_fc_itv t2))
  let div t1 t2 = of_fc_itv_ob (Int_interval.div (to_fc_itv t1) (to_fc_itv t2))
  let ediv t1 t2 = of_fc_itv_ob (Int_interval.ediv (to_fc_itv t1) (to_fc_itv t2))
  let c_rem t1 t2 = of_fc_itv_ob (Int_interval.c_rem (to_fc_itv t1) (to_fc_itv t2))
  let complement_under lo hi t = of_fc_itv_ob (Int_interval.complement_under ~min:lo ~max:hi (to_fc_itv t))
  let cast sz signed t = of_fc_itv (Int_interval.cast ~size:sz ~signed (to_fc_itv t))

  let forward_comp rel t1 t2 =
    of_fc_truth (Ival.forward_comp_int (to_fc_rel rel) (to_fc_ival t1) (to_fc_ival t2))

  let backward_comp_left rel t1 t2 =
    of_fc_ival (Ival.backward_comp_int_left (to_fc_rel rel) (to_fc_ival t1) (to_fc_ival t2))

  let backward_mult_int_left right result =
    match Ival.backward_mult_int_left ~right:(to_fc_ival right) ~result:(to_fc_ival result) with
    | `Bottom -> Bottom
    | `Value None -> Value None
    | `Value (Some iv) -> (
      match of_fc_ival iv with
      | Bottom -> Bottom
      | Value v -> Value (Some v))

  let unwrap_fc_ival iv =
    match of_fc_ival iv with
    | Value v -> v
    | Bottom -> failwith "Unexpected Bottom from total Frama-C Ival op"

  let bitwise_signed_not t = unwrap_fc_ival (Ival.bitwise_signed_not (to_fc_ival t))

  let bitwise_unsigned_not sz t =
    unwrap_fc_ival (Ival.bitwise_unsigned_not ~size:(Z.to_int sz) (to_fc_ival t))

  let bitwise_and t1 t2 = unwrap_fc_ival (Ival.bitwise_and (to_fc_ival t1) (to_fc_ival t2))
  let bitwise_or t1 t2 = unwrap_fc_ival (Ival.bitwise_or (to_fc_ival t1) (to_fc_ival t2))
  let bitwise_xor t1 t2 = unwrap_fc_ival (Ival.bitwise_xor (to_fc_ival t1) (to_fc_ival t2))
  let shift_left t1 t2 = of_fc_ival (Ival.shift_left (to_fc_ival t1) (to_fc_ival t2))
  let shift_right t1 t2 = of_fc_ival (Ival.shift_right (to_fc_ival t1) (to_fc_ival t2))

  let extract_bits start stop t =
    unwrap_fc_ival (Ival.extract_bits ~start ~stop ~size:(Z.of_int 64) (to_fc_ival t))
end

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
  let float f = Printf.sprintf "%.3f" f
  let null = "null"
  let list items = "[" ^ String.concat "," items ^ "]"

  let obj fields =
    let parts = List.map (fun (k, v) -> Printf.sprintf "%s:%s" (str k) v) fields in
    "{" ^ String.concat "," parts ^ "}"
end

(* ---------- Pretty printing & formatting ---------- *)

let pp_opt_z = function
  | None -> "--"
  | Some z -> Z.to_string z

let pp_itv (t : itv) =
  if Z.equal t.rem Z.zero && Z.equal t.modu Z.one then
    Printf.sprintf "[%s..%s]" (pp_opt_z t.min) (pp_opt_z t.max)
  else
    Printf.sprintf "[%s..%s],%s%%%s" (pp_opt_z t.min) (pp_opt_z t.max)
      (Z.to_string t.rem) (Z.to_string t.modu)

let pp_itv_ob = function
  | Bottom -> "Bottom"
  | Value t -> pp_itv t

let pp_bwd_mult = function
  | Bottom -> "Bottom"
  | Value None -> "Value None"
  | Value (Some t) -> "Value (Some " ^ pp_itv t ^ ")"

let pp_truth = function
  | True -> "True"
  | False -> "False"
  | Unknown -> "Unknown"

let pp_rel = function
  | Lt -> "Lt"
  | Le -> "Le"
  | Gt -> "Gt"
  | Ge -> "Ge"
  | Eq -> "Eq"
  | Ne -> "Ne"

let clean_exn exn =
  let raw =
    match exn with
    | Frama_c_kernel.Log.AbortFatal ev ->
      "AbortFatal: " ^ Frama_c_kernel.Rich_text.plain ev.Frama_c_kernel.Log.evt_message
    | Frama_c_kernel.Log.AbortError ev ->
      "AbortError: " ^ Frama_c_kernel.Rich_text.plain ev.Frama_c_kernel.Log.evt_message
    | _ -> Printexc.to_string exn
  in
  raw |> String.split_on_char '\n' |> List.map String.trim
  |> List.filter (fun s -> s <> "")
  |> String.concat " "

(* ---------- Reference mathematical semantics (Zarith oracle) ---------- *)

let check_wf (t : itv) : bool =
  Z.gt t.modu Z.zero
  && Z.geq t.rem Z.zero
  && Z.lt t.rem t.modu
  && (match t.min with None -> true | Some lo -> Z.equal (Z.erem lo t.modu) t.rem)
  && (match t.max with None -> true | Some hi -> Z.equal (Z.erem hi t.modu) t.rem)
  &&
  match t.min, t.max with
  | Some lo, Some hi -> Z.leq lo hi
  | _ -> true

let mem_ref (x : Z.t) (t : itv) : bool =
  check_wf t
  && Z.equal (Z.erem x t.modu) t.rem
  && (match t.min with None -> true | Some lo -> Z.leq lo x)
  &&
  match t.max with
  | None -> true
  | Some hi -> Z.leq x hi

let round_up_to_r ~min ~r ~modu =
  let diff = Z.erem (Z.sub r min) modu in
  Z.add min diff

let round_down_to_r ~max ~r ~modu =
  let diff = Z.erem (Z.sub max r) modu in
  Z.sub max diff

let eval_rel rel x y =
  match rel with
  | Lt -> Z.lt x y
  | Le -> Z.leq x y
  | Gt -> Z.gt x y
  | Ge -> Z.geq x y
  | Eq -> Z.equal x y
  | Ne -> not (Z.equal x y)

let cast_concrete (size : Z.t) (signed : bool) (x : Z.t) : Z.t =
  let bits = Z.to_int size in
  let factor = Z.shift_left Z.one bits in
  let u = Z.erem x factor in
  if not signed then u
  else
    let half = Z.shift_left Z.one (bits - 1) in
    if Z.geq u half then Z.sub u factor else u

let extract_bits_concrete (start : Z.t) (stop : Z.t) (x : Z.t) : Z.t =
  let s = Z.to_int start in
  let len = Z.to_int (Z.succ (Z.sub stop start)) in
  Z.extract x s len

let itv_equal (a : itv) (b : itv) : bool =
  Option.equal Z.equal a.min b.min
  && Option.equal Z.equal a.max b.max
  && Z.equal a.rem b.rem
  && Z.equal a.modu b.modu

let is_included_ref (a : itv) (b : itv) : bool =
  let min_ok =
    match b.min, a.min with
    | None, _ -> true
    | Some _, None -> false
    | Some bmin, Some amin -> Z.leq bmin amin
  in
  let max_ok =
    match b.max, a.max with
    | None, _ -> true
    | Some _, None -> false
    | Some bmax, Some amax -> Z.geq bmax amax
  in
  let cong_ok =
    Z.equal (Z.erem a.modu b.modu) Z.zero
    && Z.equal (Z.erem a.rem b.modu) b.rem
  in
  min_ok && max_ok && cong_ok

let dedup_z (xs : Z.t list) : Z.t list =
  let sorted = List.sort Z.compare xs in
  let rec go acc = function
    | [] -> List.rev acc
    | [ x ] -> List.rev (x :: acc)
    | x :: (y :: _ as tl) -> if Z.equal x y then go acc tl else go (x :: acc) tl
  in
  go [] sorted

let anchor_points =
  List.map Z.of_int
    [
      -1000; -256; -129; -128; -127; -16; -15; -10; -9; -8; -7; -5; -4; -3; -2; -1;
      0; 1; 2; 3; 4; 5; 7; 8; 9; 10; 15; 16; 127; 128; 129; 255; 256; 1000;
    ]

(* Deterministic concrete point sampler for any well-formed interval *)
let sample_points (t : itv) : Z.t list =
  if not (check_wf t) then []
  else
    let enum_if_small =
      match t.min, t.max with
      | Some lo, Some hi ->
        let count = Z.succ (Z.ediv (Z.sub hi lo) t.modu) in
        if Z.leq count (Z.of_int 25) then (
          let rec loop cur acc =
            if Z.gt cur hi then Some (List.rev acc)
            else loop (Z.add cur t.modu) (cur :: acc)
          in
          loop lo [])
        else None
      | _ -> None
    in
    match enum_if_small with
    | Some pts -> pts
    | None ->
      let acc = ref [] in
      let add_if_mem x = if mem_ref x t then acc := x :: !acc in
      let add_near x =
        add_if_mem (round_up_to_r ~min:x ~r:t.rem ~modu:t.modu);
        add_if_mem (round_down_to_r ~max:x ~r:t.rem ~modu:t.modu)
      in
      (match t.min with
      | Some lo ->
        add_if_mem lo;
        add_if_mem (Z.add lo t.modu);
        add_if_mem (Z.add lo (Z.mul (Z.of_int 2) t.modu))
      | None -> ());
      (match t.max with
      | Some hi ->
        add_if_mem hi;
        add_if_mem (Z.sub hi t.modu);
        add_if_mem (Z.sub hi (Z.mul (Z.of_int 2) t.modu))
      | None -> ());
      (match t.min, t.max with
      | Some lo, Some hi -> add_near (Z.ediv (Z.add lo hi) (Z.of_int 2))
      | _ -> ());
      List.iter add_near anchor_points;
      dedup_z !acc

(* ---------- Precision comparison ---------- *)

type prec_cmp = Equal | LeftTighter | RightTighter | Incomparable

let compare_itv_prec (a : itv) (b : itv) : prec_cmp =
  if itv_equal a b then Equal
  else
    let ab = is_included_ref a b in
    let ba = is_included_ref b a in
    match ab, ba with
    | true, true -> Equal
    | true, false -> LeftTighter
    | false, true -> RightTighter
    | false, false -> Incomparable

let compare_ob_prec (a : itv or_bottom) (b : itv or_bottom) : prec_cmp =
  match a, b with
  | Bottom, Bottom -> Equal
  | Bottom, Value _ -> LeftTighter
  | Value _, Bottom -> RightTighter
  | Value x, Value y -> compare_itv_prec x y

(* For under-approximation (`complement_under`), a LARGER interval is more precise *)
let compare_under_ob_prec (a : itv or_bottom) (b : itv or_bottom) : prec_cmp =
  match compare_ob_prec a b with
  | Equal -> Equal
  | LeftTighter -> RightTighter
  | RightTighter -> LeftTighter
  | Incomparable -> Incomparable

let compare_truth_prec (a : truth) (b : truth) : prec_cmp =
  if a = b then Equal
  else
    match a, b with
    | (True | False), Unknown -> LeftTighter
    | Unknown, (True | False) -> RightTighter
    | _ -> Incomparable

let compare_bwd_mult_prec (a : itv option or_bottom) (b : itv option or_bottom) : prec_cmp =
  match a, b with
  | Bottom, Bottom -> Equal
  | Bottom, Value _ -> LeftTighter
  | Value _, Bottom -> RightTighter
  | Value None, Value None -> Equal
  | Value (Some _), Value None -> LeftTighter
  | Value None, Value (Some _) -> RightTighter
  | Value (Some x), Value (Some y) -> compare_itv_prec x y

(* ---------- Statistics accumulation ---------- *)

type pair_prec = {
  mutable equal : int;
  mutable left_tighter : int;
  mutable right_tighter : int;
  mutable incomparable : int;
  mutable skipped_unsound : int;
}

let mk_pair_prec () =
  { equal = 0; left_tighter = 0; right_tighter = 0; incomparable = 0; skipped_unsound = 0 }

let bump_prec (p : pair_prec) = function
  | Equal -> p.equal <- p.equal + 1
  | LeftTighter -> p.left_tighter <- p.left_tighter + 1
  | RightTighter -> p.right_tighter <- p.right_tighter + 1
  | Incomparable -> p.incomparable <- p.incomparable + 1

type track_stats = {
  mutable total : int;
  mutable wf_failures : int;
  mutable soundness_failures : int;
  mutable crashes : int;
}

let mk_track_stats () = { total = 0; wf_failures = 0; soundness_failures = 0; crashes = 0 }

type op_stats = {
  op_name : string;
  mutable cases : int;
  a_stats : track_stats;
  b_stats : track_stats;
  fc_stats : track_stats;
  a_vs_b : pair_prec;
  a_vs_fc : pair_prec;
  b_vs_fc : pair_prec;
}

let op_table : (string, op_stats) Hashtbl.t = Hashtbl.create 32
let op_order : string list ref = ref []

let get_op_stats (name : string) : op_stats =
  match Hashtbl.find_opt op_table name with
  | Some s -> s
  | None ->
    let s =
      {
        op_name = name;
        cases = 0;
        a_stats = mk_track_stats ();
        b_stats = mk_track_stats ();
        fc_stats = mk_track_stats ();
        a_vs_b = mk_pair_prec ();
        a_vs_fc = mk_pair_prec ();
        b_vs_fc = mk_pair_prec ();
      }
    in
    Hashtbl.add op_table name s;
    op_order := name :: !op_order;
    s

type failure_sample = {
  track : string;
  op : string;
  kind : string;
  detail : string;
}

let max_samples_per_track = 40
let failure_samples : failure_sample list ref = ref []
let sample_counts : (string, int) Hashtbl.t = Hashtbl.create 8

let record_failure ~track ~op ~kind ~detail =
  let cur = Option.value ~default:0 (Hashtbl.find_opt sample_counts track) in
  if cur < max_samples_per_track then (
    Hashtbl.replace sample_counts track (cur + 1);
    failure_samples := { track; op; kind; detail } :: !failure_samples)

type 'a eval_outcome =
  | Ok_sound of 'a
  | Fail_wf of 'a * string
  | Fail_sound of 'a * string
  | Fail_crash of string

let run_one ~track ~op (st : track_stats) ~eval ~check_wf_out ~check_sound_out =
  st.total <- st.total + 1;
  try
    let res = eval () in
    match check_wf_out res with
    | Some msg ->
      st.wf_failures <- st.wf_failures + 1;
      record_failure ~track ~op ~kind:"wf" ~detail:msg;
      Fail_wf (res, msg)
    | None -> (
      match check_sound_out res with
      | Some msg ->
        st.soundness_failures <- st.soundness_failures + 1;
        record_failure ~track ~op ~kind:"soundness" ~detail:msg;
        Fail_sound (res, msg)
      | None -> Ok_sound res)
  with exn ->
    let msg = clean_exn exn in
    st.crashes <- st.crashes + 1;
    record_failure ~track ~op ~kind:"crash" ~detail:msg;
    Fail_crash msg

let check_case ~op ~eval_a ~eval_b ~eval_fc ~check_wf_out ~check_sound_out ~cmp_prec =
  let os = get_op_stats op in
  os.cases <- os.cases + 1;
  let ra = run_one ~track:"track_a" ~op os.a_stats ~eval:eval_a ~check_wf_out ~check_sound_out in
  let rb = run_one ~track:"track_b" ~op os.b_stats ~eval:eval_b ~check_wf_out ~check_sound_out in
  let rfc = run_one ~track:"framac" ~op os.fc_stats ~eval:eval_fc ~check_wf_out ~check_sound_out in
  (match ra, rb with
  | Ok_sound va, Ok_sound vb -> bump_prec os.a_vs_b (cmp_prec va vb)
  | _ -> os.a_vs_b.skipped_unsound <- os.a_vs_b.skipped_unsound + 1);
  (match ra, rfc with
  | Ok_sound va, Ok_sound vfc -> bump_prec os.a_vs_fc (cmp_prec va vfc)
  | _ -> os.a_vs_fc.skipped_unsound <- os.a_vs_fc.skipped_unsound + 1);
  match rb, rfc with
  | Ok_sound vb, Ok_sound vfc -> bump_prec os.b_vs_fc (cmp_prec vb vfc)
  | _ -> os.b_vs_fc.skipped_unsound <- os.b_vs_fc.skipped_unsound + 1

(* ---------- Reusable outcome validators ---------- *)

let wf_itv_opt (t : itv) =
  if check_wf t then None else Some ("ill-formed interval: " ^ pp_itv t)

let wf_ob_opt = function
  | Bottom -> None
  | Value t -> wf_itv_opt t

let wf_bwd_mult_opt = function
  | Bottom -> None
  | Value None -> None
  | Value (Some t) -> wf_itv_opt t

let wf_none _ = None

let check_unary_over ~label ~concrete_fn t (res : itv) =
  let pts = sample_points t in
  let rec go = function
    | [] -> None
    | x :: tl ->
      let y = concrete_fn x in
      if mem_ref y res then go tl
      else
        Some
          (Printf.sprintf "%s(%s) -> %s misses f(%s)=%s" label (pp_itv t) (pp_itv res)
             (Z.to_string x) (Z.to_string y))
  in
  go pts

let check_binary_over ~label ~concrete_fn t1 t2 (res : itv) =
  let pts1 = sample_points t1 in
  let pts2 = sample_points t2 in
  let rec go1 = function
    | [] -> None
    | x :: tl1 ->
      let rec go2 = function
        | [] -> go1 tl1
        | y :: tl2 ->
          let z = concrete_fn x y in
          if mem_ref z res then go2 tl2
          else
            Some
              (Printf.sprintf "%s(%s, %s) -> %s misses f(%s,%s)=%s" label (pp_itv t1) (pp_itv t2)
                 (pp_itv res) (Z.to_string x) (Z.to_string y) (Z.to_string z))
      in
      go2 pts2
  in
  go1 pts1

let check_binary_partial_over ~label ~guard ~concrete_fn t1 t2 (res : itv or_bottom) =
  let pts1 = sample_points t1 in
  let pts2 = sample_points t2 in
  let rec go1 = function
    | [] -> None
    | x :: tl1 ->
      let rec go2 = function
        | [] -> go1 tl1
        | y :: tl2 ->
          if not (guard x y) then go2 tl2
          else
            let z = concrete_fn x y in
            match res with
            | Bottom ->
              Some
                (Printf.sprintf "%s(%s, %s) -> Bottom misses f(%s,%s)=%s" label (pp_itv t1)
                   (pp_itv t2) (Z.to_string x) (Z.to_string y) (Z.to_string z))
            | Value rv ->
              if mem_ref z rv then go2 tl2
              else
                Some
                  (Printf.sprintf "%s(%s, %s) -> %s misses f(%s,%s)=%s" label (pp_itv t1)
                     (pp_itv t2) (pp_itv rv) (Z.to_string x) (Z.to_string y) (Z.to_string z))
      in
      go2 pts2
  in
  go1 pts1

let check_complement_under_sound lo hi t (res : itv or_bottom) =
  match res with
  | Bottom -> None
  | Value rv ->
    let pts = sample_points rv in
    let rec go = function
      | [] -> None
      | x :: tl ->
        if Z.lt x lo || Z.gt x hi then
          Some
            (Printf.sprintf "complement_under(%s, %s, %s) -> %s contains out-of-range %s"
               (Z.to_string lo) (Z.to_string hi) (pp_itv t) (pp_itv rv) (Z.to_string x))
        else if mem_ref x t then
          Some
            (Printf.sprintf "complement_under(%s, %s, %s) -> %s contains member %s of input"
               (Z.to_string lo) (Z.to_string hi) (pp_itv t) (pp_itv rv) (Z.to_string x))
        else go tl
    in
    go pts

let check_forward_comp_sound rel t1 t2 (res : truth) =
  match res with
  | Unknown -> None
  | True | False ->
    let expected = res = True in
    let pts1 = sample_points t1 in
    let pts2 = sample_points t2 in
    let rec go1 = function
      | [] -> None
      | x :: tl1 ->
        let rec go2 = function
          | [] -> go1 tl1
          | y :: tl2 ->
            if eval_rel rel x y = expected then go2 tl2
            else
              Some
                (Printf.sprintf "forward_comp(%s, %s, %s) -> %s contradicted by (%s, %s)"
                   (pp_rel rel) (pp_itv t1) (pp_itv t2) (pp_truth res) (Z.to_string x)
                   (Z.to_string y))
        in
        go2 pts2
    in
    go1 pts1

let check_backward_comp_left_sound rel t1 t2 (res : itv or_bottom) =
  let pts1 = sample_points t1 in
  let pts2 = sample_points t2 in
  let rec go1 = function
    | [] -> None
    | x :: tl1 ->
      let rec go2 = function
        | [] -> go1 tl1
        | y :: tl2 ->
          if not (eval_rel rel x y) then go2 tl2
          else
            match res with
            | Bottom ->
              Some
                (Printf.sprintf "backward_comp_left(%s, %s, %s) -> Bottom drops witness x=%s (y=%s)"
                   (pp_rel rel) (pp_itv t1) (pp_itv t2) (Z.to_string x) (Z.to_string y))
            | Value rv ->
              if mem_ref x rv then go2 tl2
              else
                Some
                  (Printf.sprintf "backward_comp_left(%s, %s, %s) -> %s drops witness x=%s (y=%s)"
                     (pp_rel rel) (pp_itv t1) (pp_itv t2) (pp_itv rv) (Z.to_string x)
                     (Z.to_string y))
      in
      go2 pts2
  in
  go1 pts1

let check_backward_mult_sound right result (res : itv option or_bottom) =
  let check_x x y z =
    match res with
    | Bottom ->
      Some
        (Printf.sprintf "backward_mult_int_left(right=%s, result=%s) -> Bottom drops x=%s (%s*%s=%s)"
           (pp_itv right) (pp_itv result) (Z.to_string x) (Z.to_string x) (Z.to_string y)
           (Z.to_string z))
    | Value None -> None
    | Value (Some rv) ->
      if mem_ref x rv then None
      else
        Some
          (Printf.sprintf
             "backward_mult_int_left(right=%s, result=%s) -> Some %s drops x=%s (%s*%s=%s)"
             (pp_itv right) (pp_itv result) (pp_itv rv) (Z.to_string x) (Z.to_string x)
             (Z.to_string y) (Z.to_string z))
  in
  (* If 0 in right and 0 in result, any x is a valid solution *)
  let zero_check =
    if mem_ref Z.zero right && mem_ref Z.zero result then
      let witnesses = List.map Z.of_int [ -100; -1; 0; 1; 100 ] in
      let rec go = function
        | [] -> None
        | x :: tl -> (
          match check_x x Z.zero Z.zero with
          | Some _ as err -> err
          | None -> go tl)
      in
      go witnesses
    else None
  in
  match zero_check with
  | Some _ as err -> err
  | None ->
    let ys = sample_points right in
    let zs = sample_points result in
    let rec go_y = function
      | [] -> None
      | y :: tly ->
        if Z.equal y Z.zero then go_y tly
        else
          let rec go_z = function
            | [] -> go_y tly
            | z :: tlz ->
              if not (Z.equal (Z.rem z y) Z.zero) then go_z tlz
              else
                let x = Z.div z y in
                match check_x x y z with
                | Some _ as err -> err
                | None -> go_z tlz
          in
          go_z zs
    in
    go_y ys

(* ---------- Configuration & deterministic grid + seeded RNG ---------- *)

let env_or key default =
  match Sys.getenv_opt key with
  | Some v when String.trim v <> "" -> String.trim v
  | _ -> default

let seed = int_of_string (env_or "DIFF_SEED" "42")
let random_cases = max 10 (int_of_string (env_or "DIFF_RANDOM_CASES" "200"))
let out_path = Sys.getenv_opt "DIFF_OUT"
let c99_oracle_path = Sys.getenv_opt "C99_ORACLE_FILE"

let rng = Random.State.make [| seed; 0x517cc1b7 |]
let rng_int n = Random.State.int rng n
let rng_bool () = Random.State.bool rng

let mk_itv ?lo ?hi ?(rem = 0) ?(modu = 1) () : itv =
  let zrem = Z.of_int rem and zmodu = Z.of_int modu in
  let zlo = Option.map (fun a -> round_up_to_r ~min:(Z.of_int a) ~r:zrem ~modu:zmodu) lo in
  let zhi = Option.map (fun b -> round_down_to_r ~max:(Z.of_int b) ~r:zrem ~modu:zmodu) hi in
  let t = { min = zlo; max = zhi; rem = zrem; modu = zmodu } in
  assert (check_wf t);
  t

let boundary_grid : itv list =
  [
    mk_itv ~lo:0 ~hi:0 ();
    mk_itv ~lo:1 ~hi:1 ();
    mk_itv ~lo:(-1) ~hi:(-1) ();
    mk_itv ~lo:2 ~hi:2 ();
    mk_itv ~lo:(-2) ~hi:(-2) ();
    mk_itv ~lo:(-128) ~hi:(-128) ();
    mk_itv ~lo:127 ~hi:127 ();
    mk_itv ~lo:255 ~hi:255 ();
    mk_itv ~lo:0 ~hi:1 ();
    mk_itv ~lo:(-1) ~hi:0 ();
    mk_itv ~lo:(-1) ~hi:1 ();
    mk_itv ~lo:1 ~hi:10 ();
    mk_itv ~lo:(-10) ~hi:(-1) ();
    mk_itv ~lo:(-10) ~hi:0 ();
    mk_itv ~lo:(-10) ~hi:10 ();
    mk_itv ~lo:(-128) ~hi:127 ();
    mk_itv ~lo:0 ~hi:255 ();
    mk_itv ~lo:(-10) ~hi:10 ~rem:0 ~modu:2 ();
    mk_itv ~lo:(-9) ~hi:11 ~rem:1 ~modu:2 ();
    mk_itv ~lo:(-15) ~hi:17 ~rem:1 ~modu:4 ();
    mk_itv ~lo:2 ~hi:30 ~rem:2 ~modu:4 ();
    mk_itv ~lo:(-12) ~hi:12 ~rem:0 ~modu:3 ();
    mk_itv ~lo:(-11) ~hi:13 ~rem:1 ~modu:3 ();
    mk_itv ~lo:0 ();
    mk_itv ~hi:0 ();
    mk_itv ~lo:1 ();
    mk_itv ~hi:(-1) ();
    mk_itv ~lo:1 ~rem:1 ~modu:2 ();
    mk_itv ~hi:(-2) ~rem:0 ~modu:2 ();
    mk_itv ();
  ]

let random_itv () : itv =
  let kind = rng_int 10 in
  let modu =
    if kind < 4 then 1
    else [| 2; 3; 4; 5; 6; 7; 8; 12 |].(rng_int 8)
  in
  let rem = rng_int modu in
  let zrem = Z.of_int rem and zmodu = Z.of_int modu in
  if kind = 0 then
    let v =
      if rng_int 10 = 0 then
        (* Exercise big Zarith integers beyond 62-bit OCaml int *)
        let base = Z.shift_left Z.one (62 + rng_int 10) in
        if rng_bool () then Z.neg base else base
      else Z.of_int (rng_int 401 - 200)
    in
    { min = Some v; max = Some v; rem = Z.zero; modu = Z.one }
  else if kind = 9 then
    (* Unbounded or half-unbounded *)
    let sub = rng_int 3 in
    if sub = 0 then { min = None; max = None; rem = zrem; modu = zmodu }
    else if sub = 1 then
      let a = Z.of_int (rng_int 201 - 100) in
      let lo = round_up_to_r ~min:a ~r:zrem ~modu:zmodu in
      { min = Some lo; max = None; rem = zrem; modu = zmodu }
    else
      let b = Z.of_int (rng_int 201 - 100) in
      let hi = round_down_to_r ~max:b ~r:zrem ~modu:zmodu in
      { min = None; max = Some hi; rem = zrem; modu = zmodu }
  else
    let a = rng_int 401 - 200 in
    let b = rng_int 401 - 200 in
    let lo0, hi0 = if a <= b then (a, b) else (b, a) in
    let lo = round_up_to_r ~min:(Z.of_int lo0) ~r:zrem ~modu:zmodu in
    let hi = round_down_to_r ~max:(Z.of_int hi0) ~r:zrem ~modu:zmodu in
    if Z.leq lo hi then { min = Some lo; max = Some hi; rem = zrem; modu = zmodu }
    else { min = Some lo; max = Some lo; rem = Z.zero; modu = Z.one }

let all_relations = [ Lt; Le; Gt; Ge; Eq; Ne ]

(* ---------- Explicit 3 Known Frama-C 34.0~beta Bug Reproductions ---------- *)

type bug_repro_result = {
  bug_id : string;
  op : string;
  description : string;
  framac_out : string;
  framac_sound : bool;
  framac_detail : string;
  track_a_out : string;
  track_a_sound : bool;
  track_b_out : string;
  track_b_sound : bool;
}

let run_known_bugs () : bug_repro_result list =
  let check_bug ~bug_id ~op ~description ~eval_a ~eval_b ~eval_fc ~pp ~wf ~sound =
    let run_track fn =
      try
        let v = fn () in
        match wf v with
        | Some msg -> (pp v, false, "wf: " ^ msg)
        | None -> (
          match sound v with
          | Some msg -> (pp v, false, msg)
          | None -> (pp v, true, "ok"))
      with exn -> ("CRASH(" ^ clean_exn exn ^ ")", false, clean_exn exn)
    in
    let a_out, a_ok, _ = run_track eval_a in
    let b_out, b_ok, _ = run_track eval_b in
    let fc_out, fc_ok, fc_det = run_track eval_fc in
    {
      bug_id;
      op;
      description;
      framac_out = fc_out;
      framac_sound = fc_ok;
      framac_detail = fc_det;
      track_a_out = a_out;
      track_a_sound = a_ok;
      track_b_out = b_out;
      track_b_sound = b_ok;
    }
  in
  let b1 =
    let lo = Z.zero and hi = Z.of_int 255 in
    let t = mk_itv ~lo:(-2) ~hi:(-2) () in
    check_bug ~bug_id:"bug_complement_under" ~op:"complement_under"
      ~description:"complement_under [0..255] {-2}: Frama-C returns [-1..255] (out of [0..255])"
      ~eval_a:(fun () -> A.complement_under lo hi t)
      ~eval_b:(fun () -> B.complement_under lo hi t)
      ~eval_fc:(fun () -> FC.complement_under lo hi t)
      ~pp:pp_itv_ob ~wf:wf_ob_opt
      ~sound:(check_complement_under_sound lo hi t)
  in
  let b2 =
    let t1 = mk_itv ~lo:1 ~hi:10 () in
    let t2 = mk_itv ~lo:(-10) ~hi:0 () in
    check_bug ~bug_id:"bug_c_rem" ~op:"c_rem"
      ~description:"c_rem [1..10] [-10..0]: Frama-C returns Bottom despite 1 rem (-3) = 1"
      ~eval_a:(fun () -> A.c_rem t1 t2)
      ~eval_b:(fun () -> B.c_rem t1 t2)
      ~eval_fc:(fun () -> FC.c_rem t1 t2)
      ~pp:pp_itv_ob ~wf:wf_ob_opt
      ~sound:
        (check_binary_partial_over ~label:"c_rem"
           ~guard:(fun _ y -> not (Z.equal y Z.zero))
           ~concrete_fn:Z.rem t1 t2)
  in
  let b3 =
    let right = mk_itv ~lo:(-10) ~hi:10 () in
    let result = mk_itv ~lo:1 ~hi:10 () in
    check_bug ~bug_id:"bug_backward_mult_int_left" ~op:"backward_mult_int_left"
      ~description:"backward_mult_int_left right=[-10..10] result=[1..10]: Frama-C drops negative x=-1"
      ~eval_a:(fun () -> A.backward_mult_int_left right result)
      ~eval_b:(fun () -> B.backward_mult_int_left right result)
      ~eval_fc:(fun () -> FC.backward_mult_int_left right result)
      ~pp:pp_bwd_mult ~wf:wf_bwd_mult_opt
      ~sound:(check_backward_mult_sound right result)
  in
  [ b1; b2; b3 ]

(* ---------- Full sweep across all 24 operations ---------- *)

let run_all_ops () =
  let grid = boundary_grid in

  (* 1. top *)
  check_case ~op:"top"
    ~eval_a:(fun () -> A.top)
    ~eval_b:(fun () -> B.top)
    ~eval_fc:(fun () -> FC.top)
    ~check_wf_out:wf_itv_opt
    ~check_sound_out:(fun r ->
      if List.for_all (fun x -> mem_ref x r) anchor_points then None
      else Some ("top misses anchor point: " ^ pp_itv r))
    ~cmp_prec:compare_itv_prec;

  (* 2. inject_singleton *)
  List.iter
    (fun z ->
      check_case ~op:"inject_singleton"
        ~eval_a:(fun () -> A.inject_singleton z)
        ~eval_b:(fun () -> B.inject_singleton z)
        ~eval_fc:(fun () -> FC.inject_singleton z)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(fun r ->
          if mem_ref z r && (not (mem_ref (Z.succ z) r)) && not (mem_ref (Z.pred z) r) then None
          else Some (Printf.sprintf "inject_singleton(%s) -> %s" (Z.to_string z) (pp_itv r)))
        ~cmp_prec:compare_itv_prec)
    (List.map Z.of_int [ -128; -1; 0; 1; 42; 255 ] @ [ Z.of_string "100000000000000000000" ]);

  (* 3. inject_range *)
  let range_inputs =
    [
      (None, None);
      (Some (Z.of_int 0), None);
      (None, Some (Z.of_int 0));
      (Some (Z.of_int (-10)), Some (Z.of_int 10));
      (Some (Z.of_int 5), Some (Z.of_int 5));
      (Some (Z.of_int (-128)), Some (Z.of_int 127));
    ]
  in
  List.iter
    (fun (lo, hi) ->
      check_case ~op:"inject_range"
        ~eval_a:(fun () -> A.inject_range lo hi)
        ~eval_b:(fun () -> B.inject_range lo hi)
        ~eval_fc:(fun () -> FC.inject_range lo hi)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(fun r ->
          let ok =
            List.for_all
              (fun x ->
                let in_range =
                  (match lo with None -> true | Some a -> Z.leq a x)
                  && match hi with None -> true | Some b -> Z.leq x b
                in
                mem_ref x r = in_range)
              anchor_points
          in
          if ok then None
          else
            Some (Printf.sprintf "inject_range(%s, %s) -> %s" (pp_opt_z lo) (pp_opt_z hi) (pp_itv r)))
        ~cmp_prec:compare_itv_prec)
    range_inputs;

  (* 4. make *)
  let make_inputs =
    [
      (Some (Z.of_int (-10)), Some (Z.of_int 10), Z.zero, Z.of_int 2);
      (Some (Z.of_int (-9)), Some (Z.of_int 11), Z.one, Z.of_int 2);
      (Some (Z.of_int 1), Some (Z.of_int 3), Z.zero, Z.of_int 4);
      (Some (Z.of_int 10), Some (Z.of_int 5), Z.zero, Z.one);
      (None, Some (Z.of_int 7), Z.of_int 2, Z.of_int 3);
      (Some (Z.of_int (-5)), None, Z.of_int 1, Z.of_int 4);
      (None, None, Z.of_int 3, Z.of_int 5);
    ]
  in
  List.iter
    (fun (lo, hi, rem, modu) ->
      check_case ~op:"make"
        ~eval_a:(fun () -> A.make lo hi rem modu)
        ~eval_b:(fun () -> B.make lo hi rem modu)
        ~eval_fc:(fun () -> FC.make lo hi rem modu)
        ~check_wf_out:wf_ob_opt
        ~check_sound_out:(fun r ->
          let lo' = Option.map (fun a -> round_up_to_r ~min:a ~r:rem ~modu) lo in
          let hi' = Option.map (fun b -> round_down_to_r ~max:b ~r:rem ~modu) hi in
          let should_be_empty =
            match lo', hi' with Some a, Some b -> Z.gt a b | _ -> false
          in
          match should_be_empty, r with
          | true, Bottom -> None
          | true, Value rv -> Some ("make expected Bottom, got " ^ pp_itv rv)
          | false, Bottom -> Some "make unexpectedly returned Bottom"
          | false, Value rv ->
            let ok =
              List.for_all
                (fun x ->
                  let expected =
                    Z.equal (Z.erem x modu) rem
                    && (match lo with None -> true | Some a -> Z.leq a x)
                    && match hi with None -> true | Some b -> Z.leq x b
                  in
                  mem_ref x rv = expected)
                anchor_points
            in
            if ok then None else Some ("make membership mismatch: " ^ pp_itv rv))
        ~cmp_prec:compare_ob_prec)
    make_inputs;

  (* 5. mem *)
  List.iter
    (fun t ->
      List.iter
        (fun x ->
          check_case ~op:"mem"
            ~eval_a:(fun () -> A.mem x t)
            ~eval_b:(fun () -> B.mem x t)
            ~eval_fc:(fun () -> FC.mem x t)
            ~check_wf_out:wf_none
            ~check_sound_out:(fun b ->
              if b = mem_ref x t then None
              else
                Some
                  (Printf.sprintf "mem(%s, %s) = %b, expected %b" (Z.to_string x) (pp_itv t) b
                     (mem_ref x t)))
            ~cmp_prec:(fun x y -> if x = y then Equal else Incomparable))
        [ Z.of_int (-15); Z.of_int (-2); Z.of_int (-1); Z.zero; Z.one; Z.of_int 2; Z.of_int 11; Z.of_int 255 ])
    grid;

  (* Unary ops on grid + random *)
  let unary_inputs = grid @ List.init random_cases (fun _ -> random_itv ()) in
  List.iter
    (fun t ->
      (* 6. neg *)
      check_case ~op:"neg"
        ~eval_a:(fun () -> A.neg t)
        ~eval_b:(fun () -> B.neg t)
        ~eval_fc:(fun () -> FC.neg t)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_unary_over ~label:"neg" ~concrete_fn:Z.neg t)
        ~cmp_prec:compare_itv_prec;

      (* 7. abs *)
      check_case ~op:"abs"
        ~eval_a:(fun () -> A.abs t)
        ~eval_b:(fun () -> B.abs t)
        ~eval_fc:(fun () -> FC.abs t)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_unary_over ~label:"abs" ~concrete_fn:Z.abs t)
        ~cmp_prec:compare_itv_prec;

      (* 8. add_singleton_int *)
      let k = Z.of_int ([| -7; -1; 0; 1; 4; 13 |].(rng_int 6)) in
      check_case ~op:"add_singleton_int"
        ~eval_a:(fun () -> A.add_singleton_int k t)
        ~eval_b:(fun () -> B.add_singleton_int k t)
        ~eval_fc:(fun () -> FC.add_singleton_int k t)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_unary_over ~label:"add_singleton_int" ~concrete_fn:(Z.add k) t)
        ~cmp_prec:compare_itv_prec;

      (* 9. scale *)
      let f = Z.of_int ([| -5; -2; -1; 0; 1; 2; 3; 4 |].(rng_int 8)) in
      check_case ~op:"scale"
        ~eval_a:(fun () -> A.scale f t)
        ~eval_b:(fun () -> B.scale f t)
        ~eval_fc:(fun () -> FC.scale f t)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_unary_over ~label:"scale" ~concrete_fn:(Z.mul f) t)
        ~cmp_prec:compare_itv_prec)
    unary_inputs;

  (* 10. cast *)
  let cast_specs =
    [ (1, false); (1, true); (4, false); (4, true); (8, false); (8, true); (16, false); (16, true); (32, true) ]
  in
  List.iter
    (fun t ->
      List.iter
        (fun (sz, signed) ->
          let zsz = Z.of_int sz in
          check_case ~op:"cast"
            ~eval_a:(fun () -> A.cast zsz signed t)
            ~eval_b:(fun () -> B.cast zsz signed t)
            ~eval_fc:(fun () -> FC.cast zsz signed t)
            ~check_wf_out:wf_itv_opt
            ~check_sound_out:
              (check_unary_over ~label:(Printf.sprintf "cast(%d,%b)" sz signed)
                 ~concrete_fn:(cast_concrete zsz signed) t)
            ~cmp_prec:compare_itv_prec)
        cast_specs)
    (grid @ List.init (random_cases / 2) (fun _ -> random_itv ()));

  (* 11. complement_under *)
  let comp_bounds =
    [
      (Z.zero, Z.of_int 255);
      (Z.of_int (-128), Z.of_int 127);
      (Z.of_int (-10), Z.of_int 10);
      (Z.zero, Z.zero);
    ]
  in
  List.iter
    (fun t ->
      List.iter
        (fun (lo, hi) ->
          check_case ~op:"complement_under"
            ~eval_a:(fun () -> A.complement_under lo hi t)
            ~eval_b:(fun () -> B.complement_under lo hi t)
            ~eval_fc:(fun () -> FC.complement_under lo hi t)
            ~check_wf_out:wf_ob_opt
            ~check_sound_out:(check_complement_under_sound lo hi t)
            ~cmp_prec:compare_under_ob_prec)
        comp_bounds)
    (grid @ List.init (random_cases / 2) (fun _ -> random_itv ()));

  (* Binary pairs: deterministic grid subset + seeded random pairs *)
  let binary_pairs =
    let acc = ref [] in
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b ->
            if (i + j) mod 3 = 0 || i < 5 || j < 5 then acc := (a, b) :: !acc)
          grid)
      grid;
    for _ = 1 to random_cases do
      acc := (random_itv (), random_itv ()) :: !acc
    done;
    List.rev !acc
  in

  List.iter
    (fun (t1, t2) ->
      (* 12. is_included *)
      check_case ~op:"is_included"
        ~eval_a:(fun () -> A.is_included t1 t2)
        ~eval_b:(fun () -> B.is_included t1 t2)
        ~eval_fc:(fun () -> FC.is_included t1 t2)
        ~check_wf_out:wf_none
        ~check_sound_out:(fun b ->
          if not b then None
          else if List.for_all (fun x -> mem_ref x t2) (sample_points t1) then None
          else
            Some
              (Printf.sprintf "is_included(%s, %s) = true contradicted by sample" (pp_itv t1)
                 (pp_itv t2)))
        ~cmp_prec:(fun x y -> if x = y then Equal else if x then LeftTighter else RightTighter);

      (* 13. join *)
      check_case ~op:"join"
        ~eval_a:(fun () -> A.join t1 t2)
        ~eval_b:(fun () -> B.join t1 t2)
        ~eval_fc:(fun () -> FC.join t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(fun r ->
          let ok =
            List.for_all (fun x -> mem_ref x r) (sample_points t1)
            && List.for_all (fun y -> mem_ref y r) (sample_points t2)
          in
          if ok then None
          else Some (Printf.sprintf "join(%s, %s) -> %s misses point" (pp_itv t1) (pp_itv t2) (pp_itv r)))
        ~cmp_prec:compare_itv_prec;

      (* 14. narrow *)
      check_case ~op:"narrow"
        ~eval_a:(fun () -> A.narrow t1 t2)
        ~eval_b:(fun () -> B.narrow t1 t2)
        ~eval_fc:(fun () -> FC.narrow t1 t2)
        ~check_wf_out:wf_ob_opt
        ~check_sound_out:(fun r ->
          let common =
            List.filter
              (fun x -> mem_ref x t1 && mem_ref x t2)
              (dedup_z (sample_points t1 @ sample_points t2))
          in
          match r with
          | Bottom -> (
            match common with
            | [] -> None
            | x :: _ ->
              Some
                (Printf.sprintf "narrow(%s, %s) -> Bottom drops common point %s" (pp_itv t1)
                   (pp_itv t2) (Z.to_string x)))
          | Value rv ->
            if List.for_all (fun x -> mem_ref x rv) common then None
            else
              Some
                (Printf.sprintf "narrow(%s, %s) -> %s drops common point" (pp_itv t1) (pp_itv t2)
                   (pp_itv rv)))
        ~cmp_prec:compare_ob_prec;

      (* 15. widen (ensure precondition t1 <= t2' via t2' = join t1 t2) *)
      let t2_joined = FC.join t1 t2 in
      let hints = List.map Z.of_int [ -128; -10; 0; 10; 127; 255 ] in
      check_case ~op:"widen"
        ~eval_a:(fun () -> A.widen hints t1 t2_joined)
        ~eval_b:(fun () -> B.widen hints t1 t2_joined)
        ~eval_fc:(fun () -> FC.widen hints t1 t2_joined)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(fun r ->
          let ok =
            List.for_all (fun x -> mem_ref x r) (sample_points t1)
            && List.for_all (fun y -> mem_ref y r) (sample_points t2_joined)
          in
          if ok then None
          else
            Some
              (Printf.sprintf "widen(%s, %s) -> %s misses point" (pp_itv t1) (pp_itv t2_joined)
                 (pp_itv r)))
        ~cmp_prec:compare_itv_prec;

      (* 16. add *)
      check_case ~op:"add"
        ~eval_a:(fun () -> A.add t1 t2)
        ~eval_b:(fun () -> B.add t1 t2)
        ~eval_fc:(fun () -> FC.add t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"add" ~concrete_fn:Z.add t1 t2)
        ~cmp_prec:compare_itv_prec;

      (* 17. sub *)
      check_case ~op:"sub"
        ~eval_a:(fun () -> A.sub t1 t2)
        ~eval_b:(fun () -> B.sub t1 t2)
        ~eval_fc:(fun () -> FC.sub t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"sub" ~concrete_fn:Z.sub t1 t2)
        ~cmp_prec:compare_itv_prec;

      (* 18. mul *)
      check_case ~op:"mul"
        ~eval_a:(fun () -> A.mul t1 t2)
        ~eval_b:(fun () -> B.mul t1 t2)
        ~eval_fc:(fun () -> FC.mul t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"mul" ~concrete_fn:Z.mul t1 t2)
        ~cmp_prec:compare_itv_prec;

      (* 19. div (C99 truncating toward zero) *)
      check_case ~op:"div"
        ~eval_a:(fun () -> A.div t1 t2)
        ~eval_b:(fun () -> B.div t1 t2)
        ~eval_fc:(fun () -> FC.div t1 t2)
        ~check_wf_out:wf_ob_opt
        ~check_sound_out:
          (check_binary_partial_over ~label:"div"
             ~guard:(fun _ y -> not (Z.equal y Z.zero))
             ~concrete_fn:Z.div t1 t2)
        ~cmp_prec:compare_ob_prec;

      (* 20. ediv (Euclidean division, non-negative remainder for all y <> 0) *)
      check_case ~op:"ediv"
        ~eval_a:(fun () -> A.ediv t1 t2)
        ~eval_b:(fun () -> B.ediv t1 t2)
        ~eval_fc:(fun () -> FC.ediv t1 t2)
        ~check_wf_out:wf_ob_opt
        ~check_sound_out:
          (check_binary_partial_over ~label:"ediv"
             ~guard:(fun _ y -> not (Z.equal y Z.zero))
             ~concrete_fn:Z.ediv t1 t2)
        ~cmp_prec:compare_ob_prec;

      (* 21. c_rem (C99 remainder) *)
      check_case ~op:"c_rem"
        ~eval_a:(fun () -> A.c_rem t1 t2)
        ~eval_b:(fun () -> B.c_rem t1 t2)
        ~eval_fc:(fun () -> FC.c_rem t1 t2)
        ~check_wf_out:wf_ob_opt
        ~check_sound_out:
          (check_binary_partial_over ~label:"c_rem"
             ~guard:(fun _ y -> not (Z.equal y Z.zero))
             ~concrete_fn:Z.rem t1 t2)
        ~cmp_prec:compare_ob_prec;

      (* 22. backward_mult_int_left *)
      check_case ~op:"backward_mult_int_left"
        ~eval_a:(fun () -> A.backward_mult_int_left t1 t2)
        ~eval_b:(fun () -> B.backward_mult_int_left t1 t2)
        ~eval_fc:(fun () -> FC.backward_mult_int_left t1 t2)
        ~check_wf_out:wf_bwd_mult_opt
        ~check_sound_out:(check_backward_mult_sound t1 t2)
        ~cmp_prec:compare_bwd_mult_prec)
    binary_pairs;

  (* 23 & 24. forward_comp & backward_comp_left across all 6 relations *)
  let comp_pairs =
    let acc = ref [] in
    List.iteri
      (fun i a ->
        List.iteri
          (fun j b -> if (i + j) mod 5 = 0 then acc := (a, b) :: !acc)
          grid)
      grid;
    for _ = 1 to random_cases / 2 do
      acc := (random_itv (), random_itv ()) :: !acc
    done;
    List.rev !acc
  in
  List.iter
    (fun (t1, t2) ->
      List.iter
        (fun rel ->
          check_case ~op:"forward_comp"
            ~eval_a:(fun () -> A.forward_comp rel t1 t2)
            ~eval_b:(fun () -> B.forward_comp rel t1 t2)
            ~eval_fc:(fun () -> FC.forward_comp rel t1 t2)
            ~check_wf_out:wf_none
            ~check_sound_out:(check_forward_comp_sound rel t1 t2)
            ~cmp_prec:compare_truth_prec;

          check_case ~op:"backward_comp_left"
            ~eval_a:(fun () -> A.backward_comp_left rel t1 t2)
            ~eval_b:(fun () -> B.backward_comp_left rel t1 t2)
            ~eval_fc:(fun () -> FC.backward_comp_left rel t1 t2)
            ~check_wf_out:wf_ob_opt
            ~check_sound_out:(check_backward_comp_left_sound rel t1 t2)
            ~cmp_prec:compare_ob_prec)
        all_relations)
    comp_pairs;

  (* ---------- Milestone 2: 8 Bitwise & Shift Transfer Functions ---------- *)

  (* 25. bitwise_signed_not *)
  List.iter
    (fun t ->
      check_case ~op:"bitwise_signed_not"
        ~eval_a:(fun () -> A.bitwise_signed_not t)
        ~eval_b:(fun () -> B.bitwise_signed_not t)
        ~eval_fc:(fun () -> FC.bitwise_signed_not t)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_unary_over ~label:"bitwise_signed_not" ~concrete_fn:Z.lognot t)
        ~cmp_prec:compare_itv_prec)
    unary_inputs;

  (* 26. bitwise_unsigned_not (narrow inputs to unsigned [0..2^size-1] matching Frama-C spec) *)
  let unot_sizes = [ 1; 4; 8; 16; 32 ] in
  List.iter
    (fun t ->
      List.iter
        (fun sz ->
          let zsz = Z.of_int sz in
          let dom =
            {
              min = Some Z.zero;
              max = Some (Z.pred (Z.shift_left Z.one sz));
              rem = Z.zero;
              modu = Z.one;
            }
          in
          match FC.narrow t dom with
          | Bottom -> ()
          | Value tu ->
            check_case ~op:"bitwise_unsigned_not"
              ~eval_a:(fun () -> A.bitwise_unsigned_not zsz tu)
              ~eval_b:(fun () -> B.bitwise_unsigned_not zsz tu)
              ~eval_fc:(fun () -> FC.bitwise_unsigned_not zsz tu)
              ~check_wf_out:wf_itv_opt
              ~check_sound_out:
                (check_unary_over ~label:(Printf.sprintf "bitwise_unsigned_not(%d)" sz)
                   ~concrete_fn:(fun x -> cast_concrete zsz false (Z.lognot x)) tu)
              ~cmp_prec:compare_itv_prec)
        unot_sizes)
    (grid @ List.init (random_cases / 2) (fun _ -> random_itv ()));

  (* 27, 28, 29. bitwise_and, bitwise_or, bitwise_xor *)
  List.iter
    (fun (t1, t2) ->
      check_case ~op:"bitwise_and"
        ~eval_a:(fun () -> A.bitwise_and t1 t2)
        ~eval_b:(fun () -> B.bitwise_and t1 t2)
        ~eval_fc:(fun () -> FC.bitwise_and t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"bitwise_and" ~concrete_fn:Z.logand t1 t2)
        ~cmp_prec:compare_itv_prec;

      check_case ~op:"bitwise_or"
        ~eval_a:(fun () -> A.bitwise_or t1 t2)
        ~eval_b:(fun () -> B.bitwise_or t1 t2)
        ~eval_fc:(fun () -> FC.bitwise_or t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"bitwise_or" ~concrete_fn:Z.logor t1 t2)
        ~cmp_prec:compare_itv_prec;

      check_case ~op:"bitwise_xor"
        ~eval_a:(fun () -> A.bitwise_xor t1 t2)
        ~eval_b:(fun () -> B.bitwise_xor t1 t2)
        ~eval_fc:(fun () -> FC.bitwise_xor t1 t2)
        ~check_wf_out:wf_itv_opt
        ~check_sound_out:(check_binary_over ~label:"bitwise_xor" ~concrete_fn:Z.logxor t1 t2)
        ~cmp_prec:compare_itv_prec)
    binary_pairs;

  (* 30 & 31. shift_left & shift_right (including negative, edge, and huge shift counts) *)
  let shift_rhs_grid : itv list =
    [
      mk_itv ~lo:(-5) ~hi:(-5) ();
      mk_itv ~lo:(-5) ~hi:(-1) ();
      mk_itv ~hi:(-1) ();
      mk_itv ~lo:(-5) ~hi:0 ();
      mk_itv ~lo:(-2) ~hi:3 ();
      mk_itv ~lo:0 ~hi:0 ();
      mk_itv ~lo:1 ~hi:1 ();
      mk_itv ~lo:0 ~hi:4 ();
      mk_itv ~lo:1 ~hi:8 ();
      mk_itv ~lo:0 ~hi:31 ();
      mk_itv ~lo:0 ~hi:63 ();
      mk_itv ~lo:31 ~hi:31 ();
      mk_itv ~lo:63 ~hi:63 ();
      mk_itv ~lo:1000 ~hi:1000 ();
      mk_itv ~lo:0 ~hi:1000 ();
      mk_itv ~lo:1000 ();
      mk_itv ~lo:0 ~hi:16 ~rem:0 ~modu:2 ();
      mk_itv ~lo:1 ~hi:15 ~rem:1 ~modu:2 ();
      mk_itv ();
    ]
  in
  let shift_lhs_grid = grid @ List.init (random_cases / 4) (fun _ -> random_itv ()) in
  List.iter
    (fun lhs ->
      List.iter
        (fun rhs ->
          check_case ~op:"shift_left"
            ~eval_a:(fun () -> A.shift_left lhs rhs)
            ~eval_b:(fun () -> B.shift_left lhs rhs)
            ~eval_fc:(fun () -> FC.shift_left lhs rhs)
            ~check_wf_out:wf_ob_opt
            ~check_sound_out:
              (check_binary_partial_over ~label:"shift_left"
                 ~guard:(fun _ y -> Z.geq y Z.zero && Z.leq y (Z.of_int 128))
                 ~concrete_fn:(fun x y -> Z.shift_left x (Z.to_int y)) lhs rhs)
            ~cmp_prec:compare_ob_prec;

          check_case ~op:"shift_right"
            ~eval_a:(fun () -> A.shift_right lhs rhs)
            ~eval_b:(fun () -> B.shift_right lhs rhs)
            ~eval_fc:(fun () -> FC.shift_right lhs rhs)
            ~check_wf_out:wf_ob_opt
            ~check_sound_out:
              (check_binary_partial_over ~label:"shift_right"
                 ~guard:(fun _ y -> Z.geq y Z.zero && Z.leq y (Z.of_int 1024))
                 ~concrete_fn:(fun x y -> Z.shift_right x (Z.to_int y)) lhs rhs)
            ~cmp_prec:compare_ob_prec)
        shift_rhs_grid)
    shift_lhs_grid;

  (* 32. extract_bits *)
  let extract_ranges =
    [ (0, 0); (0, 3); (0, 7); (4, 11); (8, 15); (0, 15); (16, 31); (0, 31); (32, 63) ]
  in
  List.iter
    (fun t ->
      List.iter
        (fun (s0, s1) ->
          let zs0 = Z.of_int s0 and zs1 = Z.of_int s1 in
          check_case ~op:"extract_bits"
            ~eval_a:(fun () -> A.extract_bits zs0 zs1 t)
            ~eval_b:(fun () -> B.extract_bits zs0 zs1 t)
            ~eval_fc:(fun () -> FC.extract_bits zs0 zs1 t)
            ~check_wf_out:wf_itv_opt
            ~check_sound_out:
              (check_unary_over ~label:(Printf.sprintf "extract_bits(%d..%d)" s0 s1)
                 ~concrete_fn:(extract_bits_concrete zs0 zs1) t)
            ~cmp_prec:compare_itv_prec)
        extract_ranges)
    (grid @ List.init (random_cases / 2) (fun _ -> random_itv ()))

(* ---------- JSON serialization & main entrypoint ---------- *)

let json_of_track_stats (s : track_stats) =
  J.obj
    [
      ("total", J.int s.total);
      ("wf_failures", J.int s.wf_failures);
      ("soundness_failures", J.int s.soundness_failures);
      ("crashes", J.int s.crashes);
    ]

let json_of_pair_prec ~left_key ~right_key (p : pair_prec) =
  J.obj
    [
      ("equal", J.int p.equal);
      (left_key ^ "_tighter", J.int p.left_tighter);
      (right_key ^ "_tighter", J.int p.right_tighter);
      ("incomparable", J.int p.incomparable);
      ("skipped_unsound", J.int p.skipped_unsound);
    ]

let json_of_op_stats (os : op_stats) =
  J.obj
    [
      ("op", J.str os.op_name);
      ("cases", J.int os.cases);
      ("track_a", json_of_track_stats os.a_stats);
      ("track_b", json_of_track_stats os.b_stats);
      ("framac", json_of_track_stats os.fc_stats);
      ("track_a_vs_track_b", json_of_pair_prec ~left_key:"track_a" ~right_key:"track_b" os.a_vs_b);
      ("track_a_vs_framac", json_of_pair_prec ~left_key:"track_a" ~right_key:"framac" os.a_vs_fc);
      ("track_b_vs_framac", json_of_pair_prec ~left_key:"track_b" ~right_key:"framac" os.b_vs_fc);
    ]

let json_of_bug (b : bug_repro_result) =
  J.obj
    [
      ("bug_id", J.str b.bug_id);
      ("op", J.str b.op);
      ("description", J.str b.description);
      ("framac_out", J.str b.framac_out);
      ("framac_sound", J.bool b.framac_sound);
      ("framac_detail", J.str b.framac_detail);
      ("track_a_out", J.str b.track_a_out);
      ("track_a_sound", J.bool b.track_a_sound);
      ("track_b_out", J.str b.track_b_out);
      ("track_b_sound", J.bool b.track_b_sound);
      ("reproduced_and_fixed", J.bool ((not b.framac_sound) && b.track_a_sound && b.track_b_sound));
    ]

let json_of_failure (f : failure_sample) =
  J.obj
    [
      ("track", J.str f.track);
      ("op", J.str f.op);
      ("kind", J.str f.kind);
      ("detail", J.str f.detail);
    ]

let sum_track f =
  let acc = mk_track_stats () in
  Hashtbl.iter
    (fun _ os ->
      let s = f os in
      acc.total <- acc.total + s.total;
      acc.wf_failures <- acc.wf_failures + s.wf_failures;
      acc.soundness_failures <- acc.soundness_failures + s.soundness_failures;
      acc.crashes <- acc.crashes + s.crashes)
    op_table;
  acc

let sum_prec f =
  let acc = mk_pair_prec () in
  Hashtbl.iter
    (fun _ os ->
      let p = f os in
      acc.equal <- acc.equal + p.equal;
      acc.left_tighter <- acc.left_tighter + p.left_tighter;
      acc.right_tighter <- acc.right_tighter + p.right_tighter;
      acc.incomparable <- acc.incomparable + p.incomparable;
      acc.skipped_unsound <- acc.skipped_unsound + p.skipped_unsound)
    op_table;
  acc

(* ---------- Real C99 gcc/clang ground-truth oracle checker ---------- *)

type c99_oracle_stats = {
  enabled : bool;
  mutable records : int;
  mutable checks : int;
  mutable track_a_failures : int;
  mutable track_b_failures : int;
  mutable elapsed_seconds : float;
  mutable failure_samples : failure_sample list;
}

let parse_c99_type = function
  | "i8" -> (Z.of_int 8, true)
  | "u8" -> (Z.of_int 8, false)
  | "i16" -> (Z.of_int 16, true)
  | "u16" -> (Z.of_int 16, false)
  | "i32" -> (Z.of_int 32, true)
  | "u32" -> (Z.of_int 32, false)
  | "i64" -> (Z.of_int 64, true)
  | "u64" -> (Z.of_int 64, false)
  | s -> failwith ("Unknown C99 type tag: " ^ s)

let parse_c99_rel = function
  | "lt" -> Lt
  | "le" -> Le
  | "gt" -> Gt
  | "ge" -> Ge
  | "eq" -> Eq
  | "ne" -> Ne
  | s -> failwith ("Unknown C99 rel tag: " ^ s)

(* Deterministic enclosing interval around x (alternates range, congruence, half-unbounded) *)
let enclose_z (idx : int) (x : Z.t) : itv =
  match idx mod 4 with
  | 0 ->
    let lo = Z.sub x (Z.of_int 3) and hi = Z.add x (Z.of_int 5) in
    { min = Some lo; max = Some hi; rem = Z.zero; modu = Z.one }
  | 1 ->
    let modu = Z.of_int 2 in
    let rem = Z.erem x modu in
    let lo = Z.sub x (Z.of_int 4) and hi = Z.add x (Z.of_int 6) in
    { min = Some lo; max = Some hi; rem; modu }
  | 2 ->
    let lo = Z.sub x (Z.of_int 2) in
    { min = Some lo; max = None; rem = Z.zero; modu = Z.one }
  | _ ->
    let hi = Z.add x (Z.of_int 2) in
    { min = None; max = Some hi; rem = Z.zero; modu = Z.one }

let run_c99_oracle () : c99_oracle_stats =
  let st =
    {
      enabled = false;
      records = 0;
      checks = 0;
      track_a_failures = 0;
      track_b_failures = 0;
      elapsed_seconds = 0.0;
      failure_samples = [];
    }
  in
  match c99_oracle_path with
  | None -> st
  | Some p when String.trim p = "" -> st
  | Some p ->
    let t0 = Unix.gettimeofday () in
    let st = { st with enabled = true } in
    let add_fail ~track ~op ~detail =
      if track = "track_a" then st.track_a_failures <- st.track_a_failures + 1
      else st.track_b_failures <- st.track_b_failures + 1;
      if List.length st.failure_samples < 30 then
        st.failure_samples <-
          { track; op = "c99_" ^ op; kind = "c99_oracle"; detail } :: st.failure_samples
    in
    let check_itv ~track ~op ~expected (out : itv) =
      if not (check_wf out) then
        add_fail ~track ~op ~detail:("ill-formed: " ^ pp_itv out)
      else if not (mem_ref expected out) then
        add_fail ~track ~op
          ~detail:(Printf.sprintf "expected %s not in %s" (Z.to_string expected) (pp_itv out))
    in
    let check_itv_ob ~track ~op ~expected = function
      | Bottom ->
        add_fail ~track ~op
          ~detail:(Printf.sprintf "Bottom drops expected %s" (Z.to_string expected))
      | Value rv -> check_itv ~track ~op ~expected rv
    in
    let check_bwd_mult ~track ~op ~expected = function
      | Bottom ->
        add_fail ~track ~op
          ~detail:(Printf.sprintf "Bottom drops expected x=%s" (Z.to_string expected))
      | Value None -> ()
      | Value (Some rv) -> check_itv ~track ~op ~expected rv
    in
    let check_cmp_singleton ~track ~op ~expected_bool (tr : truth) =
      let want = if expected_bool then True else False in
      if tr <> want then
        add_fail ~track ~op
          ~detail:(Printf.sprintf "expected %s got %s" (pp_truth want) (pp_truth tr))
    in
    let check_cmp_interval ~track ~op ~expected_bool (tr : truth) =
      let bad = if expected_bool then False else True in
      if tr = bad then
        add_fail ~track ~op
          ~detail:(Printf.sprintf "contradicted truth=%s (expected %b)" (pp_truth tr) expected_bool)
    in
    let ch = open_in (String.trim p) in
    let idx = ref 0 in
    (try
       while true do
         let line = input_line ch in
         if String.trim line <> "" then (
           st.records <- st.records + 1;
           let i = !idx in
           incr idx;
           let parts = String.split_on_char ' ' line in
           match parts with
           | [ "UN"; ty; "neg"; sx_s; sr_s ] ->
             let bits, signed = parse_c99_type ty in
             let x = Z.of_string sx_s and res = Z.of_string sr_s in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let ix = enclose_z i x in
             let eval_a t = if signed then A.neg t else A.cast bits false (A.neg t) in
             let eval_b t = if signed then B.neg t else B.cast bits false (B.neg t) in
             st.checks <- st.checks + 2;
             check_itv ~track:"track_a" ~op:"neg" ~expected:res (eval_a sx);
             check_itv ~track:"track_b" ~op:"neg" ~expected:res (eval_b sx);
             check_itv ~track:"track_a" ~op:"neg_enc" ~expected:res (eval_a ix);
             check_itv ~track:"track_b" ~op:"neg_enc" ~expected:res (eval_b ix)
           | [ "UN"; ty; "bnot"; sx_s; sr_s ] ->
             let bits, signed = parse_c99_type ty in
             let x = Z.of_string sx_s and res = Z.of_string sr_s in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let ix =
               let raw = enclose_z i x in
               if signed then raw
               else
                 let dom =
                   {
                     min = Some Z.zero;
                     max = Some (Z.pred (Z.shift_left Z.one (Z.to_int bits)));
                     rem = Z.zero;
                     modu = Z.one;
                   }
                 in
                 match FC.narrow raw dom with Value u -> u | Bottom -> sx
             in
             let eval_a t =
               if signed then A.bitwise_signed_not t else A.bitwise_unsigned_not bits t
             in
             let eval_b t =
               if signed then B.bitwise_signed_not t else B.bitwise_unsigned_not bits t
             in
             st.checks <- st.checks + 2;
             check_itv ~track:"track_a" ~op:"bnot" ~expected:res (eval_a sx);
             check_itv ~track:"track_b" ~op:"bnot" ~expected:res (eval_b sx);
             check_itv ~track:"track_a" ~op:"bnot_enc" ~expected:res (eval_a ix);
             check_itv ~track:"track_b" ~op:"bnot_enc" ~expected:res (eval_b ix)
           | [ "BIN"; ty; op; sx_s; sy_s; sr_s ] ->
             let bits, signed = parse_c99_type ty in
             let x = Z.of_string sx_s and y = Z.of_string sy_s and res = Z.of_string sr_s in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let sy = { min = Some y; max = Some y; rem = Z.zero; modu = Z.one } in
             let sz = { min = Some res; max = Some res; rem = Z.zero; modu = Z.one } in
             let ix = enclose_z i x and iy = enclose_z (i + 1) y and iz = enclose_z (i + 2) res in
             (match op with
             | "add" | "sub" | "mul" ->
               let fa, fb =
                 match op with
                 | "add" -> (A.add, B.add)
                 | "sub" -> (A.sub, B.sub)
                 | _ -> (A.mul, B.mul)
               in
               let eval_a a b = if signed then fa a b else A.cast bits false (fa a b) in
               let eval_b a b = if signed then fb a b else B.cast bits false (fb a b) in
               st.checks <- st.checks + 2;
               check_itv ~track:"track_a" ~op ~expected:res (eval_a sx sy);
               check_itv ~track:"track_b" ~op ~expected:res (eval_b sx sy);
               check_itv ~track:"track_a" ~op:(op ^ "_enc") ~expected:res (eval_a ix iy);
               check_itv ~track:"track_b" ~op:(op ^ "_enc") ~expected:res (eval_b ix iy);
               if op = "mul" && Z.equal (Z.mul x y) res then (
                 st.checks <- st.checks + 2;
                 check_bwd_mult ~track:"track_a" ~op:"bwd_mul" ~expected:x
                   (A.backward_mult_int_left sy sz);
                 check_bwd_mult ~track:"track_b" ~op:"bwd_mul" ~expected:x
                   (B.backward_mult_int_left sy sz);
                 check_bwd_mult ~track:"track_a" ~op:"bwd_mul_enc" ~expected:x
                   (A.backward_mult_int_left iy iz);
                 check_bwd_mult ~track:"track_b" ~op:"bwd_mul_enc" ~expected:x
                   (B.backward_mult_int_left iy iz))
             | "div" ->
               st.checks <- st.checks + 2;
               check_itv_ob ~track:"track_a" ~op:"div" ~expected:res (A.div sx sy);
               check_itv_ob ~track:"track_b" ~op:"div" ~expected:res (B.div sx sy);
               check_itv_ob ~track:"track_a" ~op:"div_enc" ~expected:res (A.div ix iy);
               check_itv_ob ~track:"track_b" ~op:"div_enc" ~expected:res (B.div ix iy)
             | "rem" ->
               st.checks <- st.checks + 2;
               check_itv_ob ~track:"track_a" ~op:"c_rem" ~expected:res (A.c_rem sx sy);
               check_itv_ob ~track:"track_b" ~op:"c_rem" ~expected:res (B.c_rem sx sy);
               check_itv_ob ~track:"track_a" ~op:"c_rem_enc" ~expected:res (A.c_rem ix iy);
               check_itv_ob ~track:"track_b" ~op:"c_rem_enc" ~expected:res (B.c_rem ix iy)
             | "band" | "bor" | "bxor" ->
               let fa, fb =
                 match op with
                 | "band" -> (A.bitwise_and, B.bitwise_and)
                 | "bor" -> (A.bitwise_or, B.bitwise_or)
                 | _ -> (A.bitwise_xor, B.bitwise_xor)
               in
               st.checks <- st.checks + 2;
               check_itv ~track:"track_a" ~op ~expected:res (fa sx sy);
               check_itv ~track:"track_b" ~op ~expected:res (fb sx sy);
               check_itv ~track:"track_a" ~op:(op ^ "_enc") ~expected:res (fa ix iy);
               check_itv ~track:"track_b" ~op:(op ^ "_enc") ~expected:res (fb ix iy)
             | "shl" ->
               let wrap_a = function
                 | Bottom -> Bottom
                 | Value rv -> Value (if signed then rv else A.cast bits false rv)
               in
               let wrap_b = function
                 | Bottom -> Bottom
                 | Value rv -> Value (if signed then rv else B.cast bits false rv)
               in
               st.checks <- st.checks + 2;
               check_itv_ob ~track:"track_a" ~op:"shl" ~expected:res (wrap_a (A.shift_left sx sy));
               check_itv_ob ~track:"track_b" ~op:"shl" ~expected:res (wrap_b (B.shift_left sx sy));
               check_itv_ob ~track:"track_a" ~op:"shl_enc" ~expected:res (wrap_a (A.shift_left ix iy));
               check_itv_ob ~track:"track_b" ~op:"shl_enc" ~expected:res (wrap_b (B.shift_left ix iy))
             | "shr" ->
               st.checks <- st.checks + 2;
               check_itv_ob ~track:"track_a" ~op:"shr" ~expected:res (A.shift_right sx sy);
               check_itv_ob ~track:"track_b" ~op:"shr" ~expected:res (B.shift_right sx sy);
               check_itv_ob ~track:"track_a" ~op:"shr_enc" ~expected:res (A.shift_right ix iy);
               check_itv_ob ~track:"track_b" ~op:"shr_enc" ~expected:res (B.shift_right ix iy)
             | other -> failwith ("Unknown C99 bin op: " ^ other))
           | [ "CAST"; bits_s; sgn_s; sx_s; sr_s ] ->
             let bits = Z.of_string bits_s in
             let signed = sgn_s = "1" in
             let x = Z.of_string sx_s and res = Z.of_string sr_s in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let ix = enclose_z i x in
             st.checks <- st.checks + 2;
             check_itv ~track:"track_a" ~op:"cast" ~expected:res (A.cast bits signed sx);
             check_itv ~track:"track_b" ~op:"cast" ~expected:res (B.cast bits signed sx);
             check_itv ~track:"track_a" ~op:"cast_enc" ~expected:res (A.cast bits signed ix);
             check_itv ~track:"track_b" ~op:"cast_enc" ~expected:res (B.cast bits signed ix)
           | [ "EXTR"; s0_s; s1_s; sx_s; sr_s ] ->
             let s0 = Z.of_string s0_s and s1 = Z.of_string s1_s in
             let x = Z.of_string sx_s and res = Z.of_string sr_s in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let ix = enclose_z i x in
             st.checks <- st.checks + 2;
             check_itv ~track:"track_a" ~op:"extract_bits" ~expected:res (A.extract_bits s0 s1 sx);
             check_itv ~track:"track_b" ~op:"extract_bits" ~expected:res (B.extract_bits s0 s1 sx);
             check_itv ~track:"track_a" ~op:"extract_bits_enc" ~expected:res (A.extract_bits s0 s1 ix);
             check_itv ~track:"track_b" ~op:"extract_bits_enc" ~expected:res (B.extract_bits s0 s1 ix)
           | [ "CMP"; _ty; rel_s; sx_s; sy_s; b_s ] ->
             let rel = parse_c99_rel rel_s in
             let x = Z.of_string sx_s and y = Z.of_string sy_s in
             let expected_bool = b_s = "1" in
             let sx = { min = Some x; max = Some x; rem = Z.zero; modu = Z.one } in
             let sy = { min = Some y; max = Some y; rem = Z.zero; modu = Z.one } in
             let ix = enclose_z i x and iy = enclose_z (i + 1) y in
             st.checks <- st.checks + 2;
             check_cmp_singleton ~track:"track_a" ~op:"cmp" ~expected_bool
               (A.forward_comp rel sx sy);
             check_cmp_singleton ~track:"track_b" ~op:"cmp" ~expected_bool
               (B.forward_comp rel sx sy);
             check_cmp_interval ~track:"track_a" ~op:"cmp_enc" ~expected_bool
               (A.forward_comp rel ix iy);
             check_cmp_interval ~track:"track_b" ~op:"cmp_enc" ~expected_bool
               (B.forward_comp rel ix iy);
             if expected_bool then (
               st.checks <- st.checks + 2;
               check_itv_ob ~track:"track_a" ~op:"bwd_cmp" ~expected:x
                 (A.backward_comp_left rel sx sy);
               check_itv_ob ~track:"track_b" ~op:"bwd_cmp" ~expected:x
                 (B.backward_comp_left rel sx sy);
               check_itv_ob ~track:"track_a" ~op:"bwd_cmp_enc" ~expected:x
                 (A.backward_comp_left rel ix iy);
               check_itv_ob ~track:"track_b" ~op:"bwd_cmp_enc" ~expected:x
                 (B.backward_comp_left rel ix iy))
           | _ -> failwith ("Malformed C99 oracle line: " ^ line))
       done
     with End_of_file -> ());
    close_in ch;
    st.elapsed_seconds <- Unix.gettimeofday () -. t0;
    st

let json_of_c99_oracle (st : c99_oracle_stats) =
  J.obj
    [
      ("enabled", J.bool st.enabled);
      ("records", J.int st.records);
      ("checks_per_track", J.int st.checks);
      ("track_a_failures", J.int st.track_a_failures);
      ("track_b_failures", J.int st.track_b_failures);
      ("elapsed_seconds", J.float st.elapsed_seconds);
      ("failure_samples", J.list (List.map json_of_failure (List.rev st.failure_samples)));
    ]

let () =
  let t0 = Unix.gettimeofday () in
  let bugs = run_known_bugs () in
  run_all_ops () ;
  let c99 = run_c99_oracle () in
  let elapsed = Unix.gettimeofday () -. t0 in
  let tot_a = sum_track (fun os -> os.a_stats) in
  let tot_b = sum_track (fun os -> os.b_stats) in
  let tot_fc = sum_track (fun os -> os.fc_stats) in
  let prec_ab = sum_prec (fun os -> os.a_vs_b) in
  let prec_afc = sum_prec (fun os -> os.a_vs_fc) in
  let prec_bfc = sum_prec (fun os -> os.b_vs_fc) in
  let all_bugs_repro =
    List.for_all (fun b -> (not b.framac_sound) && b.track_a_sound && b.track_b_sound) bugs
  in
  let track_a_ok =
    tot_a.wf_failures = 0 && tot_a.soundness_failures = 0 && tot_a.crashes = 0
    && c99.track_a_failures = 0
  in
  let track_b_ok =
    tot_b.wf_failures = 0 && tot_b.soundness_failures = 0 && tot_b.crashes = 0
    && c99.track_b_failures = 0
  in
  let passed = track_a_ok && track_b_ok && all_bugs_repro in
  let ordered_ops =
    List.rev !op_order |> List.map (fun name -> json_of_op_stats (Hashtbl.find op_table name))
  in
  let report =
    J.obj
      [
        ("schema_version", J.int 1);
        ("seed", J.int seed);
        ("random_cases", J.int random_cases);
        ("elapsed_seconds", J.float elapsed);
        ("passed", J.bool passed);
        ("ops_tested", J.int (List.length ordered_ops));
        ("total_cases", J.int tot_a.total);
        ("track_a", json_of_track_stats tot_a);
        ("track_b", json_of_track_stats tot_b);
        ("framac", json_of_track_stats tot_fc);
        ("track_a_vs_track_b", json_of_pair_prec ~left_key:"track_a" ~right_key:"track_b" prec_ab);
        ("track_a_vs_framac", json_of_pair_prec ~left_key:"track_a" ~right_key:"framac" prec_afc);
        ("track_b_vs_framac", json_of_pair_prec ~left_key:"track_b" ~right_key:"framac" prec_bfc);
        ("known_bugs", J.list (List.map json_of_bug bugs));
        ("c99_oracle", json_of_c99_oracle c99);
        ("per_op", J.list ordered_ops);
        ("failure_samples", J.list (List.map json_of_failure (List.rev !failure_samples)));
      ]
  in
  (match out_path with
  | Some p when String.trim p <> "" ->
    let ch = open_out_bin (String.trim p) in
    output_string ch report;
    output_char ch '\n';
    close_out ch
  | _ ->
    print_endline report);
  Printf.printf
    "DIFF SUMMARY: ops=%d cases=%d c99_records=%d c99_checks=%d elapsed=%.3fs | TrackA(wf=%d,sound=%d,crash=%d,c99=%d) | TrackB(wf=%d,sound=%d,crash=%d,c99=%d) | FramaC(wf=%d,sound=%d,crash=%d) | KnownBugs3/3=%b | PASSED=%b\n%!"
    (List.length ordered_ops) tot_a.total c99.records c99.checks elapsed
    tot_a.wf_failures tot_a.soundness_failures tot_a.crashes c99.track_a_failures
    tot_b.wf_failures tot_b.soundness_failures tot_b.crashes c99.track_b_failures
    tot_fc.wf_failures tot_fc.soundness_failures tot_fc.crashes
    all_bugs_repro passed;
  if not passed then exit 1
