(* Negative witness 1: Frama-C 34.0~beta bug in Int_interval.complement_under.
   Frama-C omits clamping to [min, max] when calling inject_range min (Z.pred b)
   or inject_range (Z.succ e) max, allowing concrete values outside [min, max]
   (e.g. min=0, max=10, t=[20..+inf) yields [0..19], containing 15 > 10).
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

let inject_range min max =
  { min; max; rem = Z.zero; modu = Z.one }
(*@ r = inject_range min max
      requires match min, max with Some mn, Some mx -> mn <= mx | _ -> true
      ensures  wf r
      ensures  forall x: int. gamma r x <->
                 ((match min with None -> true | Some mn -> mn <= x) /\
                  (match max with None -> true | Some mx -> x <= mx)) *)

(* Exact buggy Frama-C 34.0~beta Int_interval.complement_under (no clamping). *)
let complement_under_buggy lo_bound hi_bound t =
  let mk_range lo hi =
    if Z.leq lo hi then Value (inject_range (Some lo) (Some hi))
    else Bottom
  in
  match t.min, t.max with
  | None, None -> Bottom
  | Some b, None -> mk_range lo_bound (Z.pred b)
  | None, Some e -> mk_range (Z.succ e) hi_bound
  | Some b, Some e ->
    let delta_min = Z.sub b lo_bound in
    let delta_max = Z.sub hi_bound e in
    if Z.leq delta_min delta_max then
      mk_range (Z.succ e) hi_bound
    else
      mk_range lo_bound (Z.pred b)
(*@ r = complement_under_buggy lo_bound hi_bound t
      requires wf t
      ensures  wf_or_bottom r
      ensures  forall x: int. gamma_or_bottom r x ->
                 lo_bound <= x <= hi_bound /\ not (gamma t x) *)
