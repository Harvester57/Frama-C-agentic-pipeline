(* Negative witness 2: Frama-C 34.0~beta bug in Int_interval.c_rem.
   Frama-C checks only [Z.is_zero max2] instead of [Z.is_zero min2 && Z.is_zero max2],
   unsoundly returning Bottom whenever t2 = [min2..0] with min2 < 0 (e.g. [-5..0]),
   dropping all nonzero negative divisors such as b = -1.
   This MUST FAIL verification under the exact soundness spec. *)

(*@ open Z_spec *)

type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
type 'a or_bottom = Bottom | Value of 'a

(*@ predicate wf (t: itv) =
      t.modu >= 1 /\
      0 <= t.rem < t.modu /\
      (match t.min with None -> true | Some mn -> Z.erem_z mn t.modu = t.rem) /\
      (match t.max with None -> true | Some mx -> Z.erem_z mx t.modu = t.rem) /\
      (match t.min, t.max with
       | Some mn, Some mx -> mn <= mx
       | _ -> true) *)

(*@ predicate gamma (t: itv) (x: Z.t) =
      Z.erem_z x t.modu = t.rem /\
      (match t.min with None -> true | Some mn -> mn <= x) /\
      (match t.max with None -> true | Some mx -> x <= mx) *)

(*@ predicate wf_or_bottom (r: itv or_bottom) =
      match r with
      | Bottom -> true
      | Value t -> wf t *)

(*@ predicate gamma_or_bottom (r: itv or_bottom) (x: Z.t) =
      match r with
      | Bottom -> false
      | Value t -> gamma t x *)

let top : itv = { min = None; max = None; rem = Z.zero; modu = Z.one }

let inject_range min max =
  { min; max; rem = Z.zero; modu = Z.one }
(*@ r = inject_range min max
      requires match min, max with Some mn, Some mx -> mn <= mx | _ -> true
      ensures  wf r
      ensures  forall x: int. gamma r x <->
                 ((match min with None -> true | Some mn -> mn <= x) /\
                  (match max with None -> true | Some mx -> x <= mx)) *)

let min_le_elt mn elt =
  match mn with
  | None -> true
  | Some m -> Z.leq m elt
(*@ r = min_le_elt mn elt
      ensures r <-> (match mn with None -> true | Some m -> m <= elt) *)

let max_ge_elt mx elt =
  match mx with
  | None -> true
  | Some m -> Z.geq m elt
(*@ r = max_ge_elt mx elt
      ensures r <-> (match mx with None -> true | Some m -> elt <= m) *)

(* Exact buggy Frama-C 34.0~beta Int_interval.c_rem (checks only max2 = 0). *)
let c_rem_buggy t1 t2 =
  match t2.min, t2.max with
  | None, _ | _, None -> Value top
  | Some min2, Some max2 ->
    if Z.equal max2 Z.zero then Bottom
    else
      let neg_possible = min_le_elt t1.min Z.minus_one in
      let pos_possible = max_ge_elt t1.max Z.one in
      let max_x =
        match t1.min, t1.max with
        | Some mn, Some mx -> Some (Z.max (Z.abs mn) (Z.abs mx))
        | _ -> None
      in
      let pos_rem = Z.max (Z.abs min2) (Z.abs max2) in
      let bound0 = Z.pred pos_rem in
      let bound =
        match max_x with
        | None -> bound0
        | Some mx -> Z.min bound0 mx
      in
      let mn = if neg_possible then Some (Z.neg bound) else Some Z.zero in
      let mx = if pos_possible then Some bound else Some Z.zero in
      Value (inject_range mn mx)
(*@ r = c_rem_buggy t1 t2
      requires wf t1 /\ wf t2
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma t1 a -> gamma t2 b -> b <> 0 ->
                 gamma_or_bottom r (Z.crem_z a b) *)
