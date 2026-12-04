(* Negative witness 3: Frama-C 34.0~beta bug in Ival.backward_mult_int_left.
   In the straddling-zero branch, Frama-C calls [backward_mult_neg_left min Z.one result]
   instead of [backward_mult_neg_left min Z.minus_one result], passing +1 as the upper
   bound of the negative slice. This negates to min_right = -1 inside backward_mult_pos_left,
   breaking both well-formedness (inverted min > max) and gamma-soundness
   (e.g. right=[-2..2], result=[6..6] drops x=-3, y=-2).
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

(*@ predicate wf_opt_or_bottom (r: itv option or_bottom) =
      match r with
      | Bottom -> true
      | Value None -> true
      | Value (Some t) -> wf t *)

(*@ predicate gamma_opt_or_bottom (r: itv option or_bottom) (x: Z.t) =
      match r with
      | Bottom -> false
      | Value None -> true
      | Value (Some t) -> gamma t x *)

let inject_range_unchecked min max =
  { min; max; rem = Z.zero; modu = Z.one }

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

let mem x t =
  Z.equal (Z.erem x t.modu) t.rem && min_le_elt t.min x && max_ge_elt t.max x
(*@ r = mem x t
      requires wf t
      ensures  r <-> gamma t x *)

let neg t =
  let mn_new =
    match t.max with
    | None -> None
    | Some mx -> Some (Z.neg mx)
  in
  let mx_new =
    match t.min with
    | None -> None
    | Some mn -> Some (Z.neg mn)
  in
  let r_new = Z.erem (Z.neg t.rem) t.modu in
  { min = mn_new; max = mx_new; rem = r_new; modu = t.modu }

let min_min x y =
  match x, y with
  | None, _ | _, None -> None
  | Some a, Some b -> Some (Z.min a b)

let max_max x y =
  match x, y with
  | None, _ | _, None -> None
  | Some a, Some b -> Some (Z.max a b)

let join t1 t2 =
  let m_new = Z.gcd (Z.gcd t1.modu t2.modu) (Z.abs (Z.sub t1.rem t2.rem)) in
  let r_new = Z.erem t1.rem m_new in
  let mn_new = min_min t1.min t2.min in
  let mx_new = max_max t1.max t2.max in
  { min = mn_new; max = mx_new; rem = r_new; modu = m_new }

let infty_lt0 o =
  match o with
  | None -> true
  | Some a -> Z.lt a Z.zero

let infty_div_unchecked a b =
  match a with
  | None -> None
  | Some av ->
    match b with
    | None -> Some Z.zero
    | Some bv -> Some (Z.ediv av bv)

let backward_mult_pos_left_unchecked min_right max_right res =
  let min_res = res.min in
  let max_res = res.max in
  let min_div = if infty_lt0 min_res then Some min_right else max_right in
  let max_div = if infty_lt0 max_res then max_right else Some min_right in
  let min_left = infty_div_unchecked min_res min_div in
  let max_left = infty_div_unchecked max_res max_div in
  inject_range_unchecked min_left max_left

let backward_mult_neg_left_unchecked min_right max_right res =
  let neg_min =
    match min_right with
    | None -> None
    | Some a -> Some (Z.neg a)
  in
  backward_mult_pos_left_unchecked (Z.neg max_right) neg_min (neg res)

(* Exact buggy Frama-C 34.0~beta Ival.backward_mult_int_left (passes Z.one instead of Z.minus_one). *)
let backward_mult_int_left_buggy right res =
  let handle_straddling mn mx =
    if mem Z.zero res then Value None
    else
      Value
        (Some
           (join
              (backward_mult_pos_left_unchecked Z.one mx res)
              (backward_mult_neg_left_unchecked mn Z.one res)))
  in
  match right.min, right.max with
  | None, None -> Value None
  | Some a, Some b ->
    if Z.equal a Z.zero && Z.equal b Z.zero then
      if mem Z.zero res then Value None else Bottom
    else if Z.gt a Z.zero then
      Value (Some (backward_mult_pos_left_unchecked a (Some b) res))
    else if Z.geq a Z.zero then
      if mem Z.zero res then Value None
      else Value (Some (backward_mult_pos_left_unchecked Z.one (Some b) res))
    else if Z.lt b Z.zero then
      Value (Some (backward_mult_neg_left_unchecked (Some a) b res))
    else if Z.equal b Z.zero then
      if mem Z.zero res then Value None
      else Value (Some (backward_mult_neg_left_unchecked (Some a) Z.minus_one res))
    else handle_straddling (Some a) (Some b)
  | Some a, None ->
    if Z.gt a Z.zero then
      Value (Some (backward_mult_pos_left_unchecked a None res))
    else if Z.geq a Z.zero then
      if mem Z.zero res then Value None
      else Value (Some (backward_mult_pos_left_unchecked Z.one None res))
    else handle_straddling (Some a) None
  | None, Some b ->
    if Z.lt b Z.zero then
      Value (Some (backward_mult_neg_left_unchecked None b res))
    else if Z.equal b Z.zero then
      if mem Z.zero res then Value None
      else Value (Some (backward_mult_neg_left_unchecked None Z.minus_one res))
    else handle_straddling None (Some b)
(*@ r = backward_mult_int_left_buggy right res
      requires wf right /\ wf res
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int. gamma right y -> gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)
