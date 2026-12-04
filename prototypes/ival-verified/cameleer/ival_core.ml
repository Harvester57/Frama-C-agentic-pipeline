(*@ open Z_spec *)

type itv = { min : Z.t option; max : Z.t option; rem : Z.t; modu : Z.t }
type 'a or_bottom = Bottom | Value of 'a
type relation = Lt | Le | Gt | Ge | Eq | Ne
type truth = True | False | Unknown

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

(*@ predicate eval_rel (op: relation) (x y: Z.t) =
      match op with
      | Lt -> x < y
      | Le -> x <= y
      | Gt -> x > y
      | Ge -> x >= y
      | Eq -> x = y
      | Ne -> x <> y *)

(* ---- Arithmetic helper lemmas ---- *)

(*@ lemma ediv_erem_spec:
      forall a b: int. b <> 0 ->
        a = b * Z.ediv_z a b + Z.erem_z a b /\
        0 <= Z.erem_z a b < abs b *)

(*@ lemma erem_mod_1:
      forall x: int. Z.erem_z x 1 = 0 *)

(*@ lemma erem_idempotent:
      forall a m: int. m >= 1 -> 0 <= a < m -> Z.erem_z a m = a *)

(*@ lemma cdiv_crem_spec:
      forall a b: int. b <> 0 ->
        a = b * Z.cdiv_z a b + Z.crem_z a b /\
        abs (Z.crem_z a b) < abs b /\
        (a >= 0 -> Z.crem_z a b >= 0) /\
        (a <= 0 -> Z.crem_z a b <= 0) *)

(*@ lemma mul_le_compat_pos:
      forall x y c: int. c >= 0 -> x <= y -> c * x <= c * y /\ x * c <= y * c *)

let[@ghost] check_true (c : bool) = ignore c
(*@ check_true c
      requires c
      ensures  c *)

let[@lemma] mul_ge_one (b : Z.t) (k : Z.t) =
  check_true (Z.leq Z.one k);
  check_true (Z.leq (Z.mul b Z.one) (Z.mul b k));
  check_true (Z.leq (Z.mul Z.one b) (Z.mul k b))
(*@ mul_ge_one b k
      requires b > 0 /\ k >= 1
      ensures  b * k >= b /\ k * b >= b *)

let[@lemma] mul_le_compat_neg (x : Z.t) (y : Z.t) (c : Z.t) =
  let nc = Z.neg c in
  check_true (Z.leq (Z.mul nc x) (Z.mul nc y));
  check_true (Z.leq (Z.mul x nc) (Z.mul y nc))
(*@ mul_le_compat_neg x y c
      requires c <= 0 /\ x <= y
      ensures  c * y <= c * x /\ y * c <= x * c *)

let[@ghost] mul_cancel_pos (g : Z.t) (a : Z.t) (b : Z.t) =
  if Z.gt a b then check_true (Z.geq (Z.mul g (Z.sub a b)) g)
  else if Z.lt a b then check_true (Z.geq (Z.mul g (Z.sub b a)) g)
  else ()
(*@ mul_cancel_pos g a b
      requires g > 0 /\ g * a = g * b
      ensures  a = b *)

let[@ghost] ediv_erem_unique (a : Z.t) (b : Z.t) (q : Z.t) (r : Z.t) =
  let q0 = Z.ediv a b in
  let r0 = Z.erem a b in
  if Z.gt b Z.zero then (
    if Z.gt q q0 then check_true (Z.geq (Z.mul b (Z.sub q q0)) b)
    else if Z.lt q q0 then check_true (Z.geq (Z.mul b (Z.sub q0 q)) b)
    else check_true (Z.equal r r0)
  ) else (
    let nb = Z.neg b in
    if Z.gt q q0 then check_true (Z.geq (Z.mul nb (Z.sub q q0)) nb)
    else if Z.lt q q0 then check_true (Z.geq (Z.mul nb (Z.sub q0 q)) nb)
    else check_true (Z.equal r r0)
  )
(*@ ediv_erem_unique a b q r
      requires b <> 0
      requires a = b * q + r
      requires 0 <= r < abs b
      ensures  q = Z.ediv_z a b /\ r = Z.erem_z a b *)

let[@ghost] erem_add_mul (a : Z.t) (k : Z.t) (m : Z.t) =
  let q = Z.ediv a m in
  let r = Z.erem a m in
  ediv_erem_unique (Z.add a (Z.mul k m)) m (Z.add q k) r
(*@ erem_add_mul a k m
      requires m >= 1
      ensures  Z.erem_z (a + k * m) m = Z.erem_z a m *)

let[@ghost] erem_divides (a : Z.t) (b : Z.t) (d : Z.t) (m : Z.t) =
  let qa = Z.ediv a m in
  let qb = Z.ediv b m in
  let r = Z.erem a m in
  let km = Z.ediv m d in
  let qr = Z.ediv r d in
  let rr = Z.erem r d in
  ediv_erem_unique a d (Z.add (Z.mul km qa) qr) rr;
  ediv_erem_unique b d (Z.add (Z.mul km qb) qr) rr
(*@ erem_divides a b d m
      requires m >= 1 /\ d >= 1 /\ Z.erem_z m d = 0
      requires Z.erem_z a m = Z.erem_z b m
      ensures  Z.erem_z a d = Z.erem_z b d *)

let[@ghost] erem_congr_add (x : Z.t) (y : Z.t) (rx : Z.t) (ry : Z.t) (m : Z.t) =
  let qx = Z.ediv x m in
  let qy = Z.ediv y m in
  erem_add_mul (Z.add rx ry) (Z.add qx qy) m
(*@ erem_congr_add x y rx ry m
      requires m >= 1 /\ Z.erem_z x m = rx /\ Z.erem_z y m = ry
      ensures  Z.erem_z (x + y) m = Z.erem_z (rx + ry) m *)

let[@ghost] erem_congr_neg (x : Z.t) (r : Z.t) (m : Z.t) =
  let qx = Z.ediv x m in
  erem_add_mul (Z.neg r) (Z.neg qx) m
(*@ erem_congr_neg x r m
      requires m >= 1 /\ Z.erem_z x m = r
      ensures  Z.erem_z (-x) m = Z.erem_z (-r) m *)

let[@ghost] erem_congr_mul (x : Z.t) (y : Z.t) (rx : Z.t) (ry : Z.t) (m : Z.t) =
  let qx = Z.ediv x m in
  let qy = Z.ediv y m in
  let k = Z.add (Z.mul (Z.mul qx qy) m) (Z.add (Z.mul qx ry) (Z.mul qy rx)) in
  erem_add_mul (Z.mul rx ry) k m
(*@ erem_congr_mul x y rx ry m
      requires m >= 1 /\ Z.erem_z x m = rx /\ Z.erem_z y m = ry
      ensures  Z.erem_z (x * y) m = Z.erem_z (rx * ry) m *)

(*@ lemma mul_sub_distrib:
      forall a b c: int. a * (b - c) = a * b - a * c *)

(*@ lemma neg_mul_r:
      forall x y: int. x * (-y) = -(x * y) *)

(*@ lemma mul_zero_r:
      forall x: int. x * 0 = 0 *)

let[@ghost] erem_mul_zero (k : Z.t) (m : Z.t) =
  erem_add_mul Z.zero k m
(*@ erem_mul_zero k m
      requires m >= 1
      ensures  Z.erem_z (k * m) m = 0 /\ Z.erem_z (m * k) m = 0 *)

let[@ghost] erem_sub_zero (a : Z.t) (b : Z.t) (m : Z.t) =
  let qa = Z.ediv a m in
  let qb = Z.ediv b m in
  let ra = Z.erem a m in
  let rb = Z.erem b m in
  check_true (Z.equal (Z.sub a b) (Z.add (Z.sub ra rb) (Z.mul (Z.sub qa qb) m)));
  erem_add_mul (Z.sub ra rb) (Z.sub qa qb) m
(*@ erem_sub_zero a b m
      requires m >= 1 /\ Z.erem_z a m = Z.erem_z b m
      ensures  Z.erem_z (a - b) m = 0 *)

let[@ghost] erem_diff_eq (a : Z.t) (b : Z.t) (m : Z.t) =
  let k = Z.ediv (Z.sub a b) m in
  check_true (Z.equal a (Z.add b (Z.mul k m)));
  erem_add_mul b k m
(*@ erem_diff_eq a b m
      requires m >= 1 /\ Z.erem_z (a - b) m = 0
      ensures  Z.erem_z a m = Z.erem_z b m *)

let[@ghost] erem_scale_pos (f : Z.t) (x : Z.t) (r : Z.t) (m : Z.t) =
  let q = Z.ediv x m in
  let fm = Z.mul f m in
  check_true (Z.geq fm Z.one);
  check_true (Z.equal (Z.mul f x) (Z.add (Z.mul f r) (Z.mul q fm)));
  erem_add_mul (Z.mul f r) q fm
(*@ erem_scale_pos f x r m
      requires m >= 1 /\ f >= 1 /\ Z.erem_z x m = r
      ensures  Z.erem_z (f * x) (f * m) = Z.erem_z (f * r) (f * m) *)

let[@ghost] erem_scale_neg (f : Z.t) (x : Z.t) (r : Z.t) (m : Z.t) =
  let q = Z.ediv x m in
  let fm = Z.neg (Z.mul f m) in
  check_true (Z.geq fm Z.one);
  check_true (Z.equal (Z.mul f x) (Z.add (Z.mul f r) (Z.mul (Z.neg q) fm)));
  erem_add_mul (Z.mul f r) (Z.neg q) fm
(*@ erem_scale_neg f x r m
      requires m >= 1 /\ f <= -1 /\ Z.erem_z x m = r
      ensures  Z.erem_z (f * x) (-(f * m)) = Z.erem_z (f * r) (-(f * m)) *)

let[@ghost] erem_join_congr (m1 : Z.t) (m2 : Z.t) (r1 : Z.t) (r2 : Z.t) =
  let g12 = Z.gcd m1 m2 in
  let diff = Z.abs (Z.sub r1 r2) in
  let g = Z.gcd g12 diff in
  check_true (Z.geq g12 Z.one);
  check_true (Z.geq g Z.one);
  erem_divides m1 Z.zero g g12;
  erem_divides m2 Z.zero g g12;
  if Z.geq (Z.sub r1 r2) Z.zero then
    erem_diff_eq r1 r2 g
  else (
    erem_diff_eq r2 r1 g
  )
(*@ erem_join_congr m1 m2 r1 r2
      requires m1 >= 1 /\ m2 >= 1
      ensures  let g = Z.gcd_z (Z.gcd_z m1 m2) (abs (r1 - r2)) in
               g >= 1 /\ Z.erem_z m1 g = 0 /\ Z.erem_z m2 g = 0 /\
               Z.erem_z r1 g = Z.erem_z r2 g *)

let[@ghost] erem_abs_congr (m : Z.t) (r : Z.t) =
  let g = Z.gcd m (Z.add r r) in
  check_true (Z.geq g Z.one);
  check_true (Z.equal (Z.sub r (Z.neg r)) (Z.add r r));
  erem_diff_eq r (Z.neg r) g
(*@ erem_abs_congr m r
      requires m >= 1 /\ 0 <= r < m
      ensures  let g = Z.gcd_z m (r + r) in
               g >= 1 /\ Z.erem_z m g = 0 /\ Z.erem_z (-r) g = Z.erem_z r g *)

let[@ghost] erem_mul_modu (m1 : Z.t) (m2 : Z.t) (r1 : Z.t) (r2 : Z.t) (x : Z.t) (y : Z.t) =
  let a = Z.mul m1 m2 in
  let b = Z.mul r1 m2 in
  let c = Z.mul r2 m1 in
  let gab = Z.gcd a b in
  let g = Z.gcd gab c in
  check_true (Z.geq a Z.one);
  check_true (Z.geq gab Z.one);
  check_true (Z.geq g Z.one);
  erem_divides a Z.zero g gab;
  erem_divides b Z.zero g gab;
  let qa = Z.ediv a g in
  let qb = Z.ediv b g in
  let qc = Z.ediv c g in
  let qx = Z.ediv x m1 in
  let qy = Z.ediv y m2 in
  let k = Z.add (Z.mul (Z.mul qx qy) qa) (Z.add (Z.mul qy qb) (Z.mul qx qc)) in
  check_true (Z.equal (Z.mul x y) (Z.add (Z.mul r1 r2) (Z.mul k g)));
  erem_add_mul (Z.mul r1 r2) k g
(*@ erem_mul_modu m1 m2 r1 r2 x y
      requires m1 >= 1 /\ m2 >= 1 /\ Z.erem_z x m1 = r1 /\ Z.erem_z y m2 = r2
      ensures  let g = Z.gcd_z (Z.gcd_z (m1 * m2) (r1 * m2)) (r2 * m1) in
               g >= 1 /\ Z.erem_z (x * y) g = Z.erem_z (r1 * r2) g *)

let[@lemma] ediv_neg_divisor (a : Z.t) (b : Z.t) =
  let q = Z.ediv a b in
  let r = Z.erem a b in
  ediv_erem_unique a (Z.neg b) (Z.neg q) r
(*@ ediv_neg_divisor a b
      requires b <> 0
      ensures  Z.ediv_z a (-b) = -(Z.ediv_z a b) *)

let[@lemma] ediv_mono_a_pos (a1 : Z.t) (a2 : Z.t) (b : Z.t) =
  let q1 = Z.ediv a1 b in
  let q2 = Z.ediv a2 b in
  if Z.gt q1 q2 then (
    check_true (Z.geq (Z.sub q1 q2) Z.one);
    check_true (Z.geq (Z.mul b (Z.sub q1 q2)) b)
  ) else ()
(*@ ediv_mono_a_pos a1 a2 b
      requires b > 0 /\ a1 <= a2
      ensures  Z.ediv_z a1 b <= Z.ediv_z a2 b *)

(*@ lemma ediv_mono_a_neg:
      forall a1 a2 b: int. b < 0 -> a1 <= a2 -> Z.ediv_z a2 b <= Z.ediv_z a1 b *)

let[@lemma] ediv_mono_b_pos_nonneg (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  let q1 = Z.ediv a b1 in
  let q2 = Z.ediv a b2 in
  if Z.gt q2 q1 then (
    check_true (Z.geq q1 Z.zero);
    check_true (Z.geq q2 (Z.succ q1));
    check_true (Z.geq (Z.mul b2 q2) (Z.mul b2 (Z.succ q1)));
    check_true (Z.geq (Z.mul b2 (Z.succ q1)) (Z.mul b1 (Z.succ q1)))
  ) else ()
(*@ ediv_mono_b_pos_nonneg a b1 b2
      requires a >= 0 /\ 0 < b1 <= b2
      ensures  Z.ediv_z a b2 <= Z.ediv_z a b1 *)

let[@lemma] ediv_mono_b_pos_neg (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  let q1 = Z.ediv a b1 in
  let q2 = Z.ediv a b2 in
  if Z.gt q1 q2 then (
    check_true (Z.leq q2 (Z.pred q1));
    check_true (Z.leq q1 Z.minus_one);
    check_true (Z.leq (Z.mul b2 q2) (Z.mul b2 (Z.pred q1)));
    check_true (Z.leq (Z.add (Z.mul b2 q2) b2) (Z.mul b2 q1));
    check_true (Z.leq (Z.mul b2 q1) (Z.mul b1 q1))
  ) else ()
(*@ ediv_mono_b_pos_neg a b1 b2
      requires a < 0 /\ 0 < b1 <= b2
      ensures  Z.ediv_z a b1 <= Z.ediv_z a b2 *)

(*@ lemma ediv_mono_b_neg_nonneg:
      forall a b1 b2: int. a >= 0 -> b1 <= b2 < 0 -> Z.ediv_z a b2 <= Z.ediv_z a b1 *)

(*@ lemma ediv_mono_b_neg_neg:
      forall a b1 b2: int. a < 0 -> b1 <= b2 < 0 -> Z.ediv_z a b1 <= Z.ediv_z a b2 *)

let[@lemma] cdiv_sign_pos (a : Z.t) (b : Z.t) =
  let q = Z.div a b in
  if Z.geq a Z.zero then (
    if Z.gt b Z.zero then (
      if Z.lt q Z.zero then check_true (Z.leq (Z.mul b q) (Z.neg b)) else ()
    ) else (
      if Z.gt q Z.zero then check_true (Z.leq (Z.mul b q) b) else ()
    )
  ) else (
    if Z.gt b Z.zero then (
      if Z.gt q Z.zero then check_true (Z.geq (Z.mul b q) b) else ()
    ) else (
      if Z.lt q Z.zero then check_true (Z.geq (Z.mul b q) (Z.neg b)) else ()
    )
  )
(*@ cdiv_sign_pos a b
      requires b <> 0
      ensures  (a >= 0 /\ b > 0 -> Z.cdiv_z a b >= 0) /\
               (a >= 0 /\ b < 0 -> Z.cdiv_z a b <= 0) /\
               (a <= 0 /\ b > 0 -> Z.cdiv_z a b <= 0) /\
               (a <= 0 /\ b < 0 -> Z.cdiv_z a b >= 0) *)

let[@lemma] crem_abs_le_dividend (a : Z.t) (b : Z.t) =
  cdiv_sign_pos a b;
  let q = Z.div a b in
  if Z.geq a Z.zero then
    check_true (Z.geq (Z.mul b q) Z.zero)
  else
    check_true (Z.leq (Z.mul b q) Z.zero)
(*@ crem_abs_le_dividend a b
      requires b <> 0
      ensures  abs (Z.crem_z a b) <= abs a *)

let[@lemma] cdiv_mono_a_pos (a1 : Z.t) (a2 : Z.t) (b : Z.t) =
  cdiv_sign_pos a1 b;
  cdiv_sign_pos a2 b;
  let q1 = Z.div a1 b in
  let q2 = Z.div a2 b in
  if Z.gt q1 q2 then (
    check_true (Z.geq (Z.sub q1 q2) Z.one);
    check_true (Z.geq (Z.mul b (Z.sub q1 q2)) b)
  ) else ()
(*@ cdiv_mono_a_pos a1 a2 b
      requires b > 0 /\ a1 <= a2
      ensures  Z.cdiv_z a1 b <= Z.cdiv_z a2 b *)

let[@lemma] cdiv_mono_a_neg (a1 : Z.t) (a2 : Z.t) (b : Z.t) =
  cdiv_sign_pos a1 b;
  cdiv_sign_pos a2 b;
  let q1 = Z.div a1 b in
  let q2 = Z.div a2 b in
  if Z.gt q2 q1 then (
    let nb = Z.neg b in
    check_true (Z.geq (Z.sub q2 q1) Z.one);
    check_true (Z.geq (Z.mul nb (Z.sub q2 q1)) nb)
  ) else ()
(*@ cdiv_mono_a_neg a1 a2 b
      requires b < 0 /\ a1 <= a2
      ensures  Z.cdiv_z a2 b <= Z.cdiv_z a1 b *)

let[@lemma] cdiv_mono_b_pos_nonneg (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  cdiv_sign_pos a b1;
  cdiv_sign_pos a b2;
  let q1 = Z.div a b1 in
  let q2 = Z.div a b2 in
  if Z.gt q2 q1 then (
    check_true (Z.geq q2 (Z.succ q1));
    check_true (Z.geq (Z.mul b2 q2) (Z.mul b2 (Z.succ q1)));
    check_true (Z.geq (Z.mul b2 (Z.succ q1)) (Z.mul b1 (Z.succ q1)))
  ) else ()
(*@ cdiv_mono_b_pos_nonneg a b1 b2
      requires a >= 0 /\ 0 < b1 <= b2
      ensures  Z.cdiv_z a b2 <= Z.cdiv_z a b1 *)

let[@lemma] cdiv_mono_b_pos_nonpos (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  cdiv_sign_pos a b1;
  cdiv_sign_pos a b2;
  let q1 = Z.div a b1 in
  let q2 = Z.div a b2 in
  if Z.gt q1 q2 then (
    check_true (Z.leq q2 (Z.pred q1));
    check_true (Z.leq q1 Z.zero);
    check_true (Z.leq (Z.mul b2 q2) (Z.mul b2 (Z.pred q1)));
    check_true (Z.leq (Z.mul b2 (Z.pred q1)) (Z.mul b1 (Z.pred q1)))
  ) else ()
(*@ cdiv_mono_b_pos_nonpos a b1 b2
      requires a <= 0 /\ 0 < b1 <= b2
      ensures  Z.cdiv_z a b1 <= Z.cdiv_z a b2 *)

let[@lemma] cdiv_mono_b_neg_nonneg (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  cdiv_sign_pos a b1;
  cdiv_sign_pos a b2;
  let q1 = Z.div a b1 in
  let q2 = Z.div a b2 in
  if Z.gt q2 q1 then (
    check_true (Z.leq q1 (Z.pred q2));
    check_true (Z.geq (Z.mul b1 q1) (Z.mul b1 (Z.pred q2)));
    check_true (Z.geq (Z.mul b1 (Z.pred q2)) (Z.mul b2 (Z.pred q2)))
  ) else ()
(*@ cdiv_mono_b_neg_nonneg a b1 b2
      requires a >= 0 /\ b1 <= b2 < 0
      ensures  Z.cdiv_z a b2 <= Z.cdiv_z a b1 *)

let[@lemma] cdiv_mono_b_neg_nonpos (a : Z.t) (b1 : Z.t) (b2 : Z.t) =
  cdiv_sign_pos a b1;
  cdiv_sign_pos a b2;
  let q1 = Z.div a b1 in
  let q2 = Z.div a b2 in
  if Z.gt q1 q2 then (
    check_true (Z.geq q1 (Z.succ q2));
    check_true (Z.geq q2 Z.zero);
    check_true (Z.leq (Z.mul b1 q1) (Z.mul b1 (Z.succ q2)));
    check_true (Z.leq (Z.mul b1 (Z.succ q2)) (Z.mul b2 (Z.succ q2)))
  ) else ()
(*@ cdiv_mono_b_neg_nonpos a b1 b2
      requires a <= 0 /\ b1 <= b2 < 0
      ensures  Z.cdiv_z a b1 <= Z.cdiv_z a b2 *)

let[@ghost] lcm_div_lemma (m1 : Z.t) (m2 : Z.t) =
  let g = Z.gcd m1 m2 in
  let q1 = Z.ediv m1 g in
  let q2 = Z.ediv m2 g in
  let l = Z.lcm m1 m2 in
  check_true (Z.equal (Z.mul g q1) m1);
  check_true (Z.equal (Z.mul g q2) m2);
  ediv_erem_unique (Z.mul m1 m2) g (Z.mul q1 m2) Z.zero;
  check_true (Z.equal l (Z.mul q1 m2));
  check_true (Z.equal (Z.mul g l) (Z.mul m1 m2));
  check_true (Z.equal (Z.mul g l) (Z.mul g (Z.mul q2 m1)));
  mul_cancel_pos g l (Z.mul q2 m1);
  check_true (Z.geq q1 Z.one);
  check_true (Z.geq l Z.one);
  ediv_erem_unique l m1 q2 Z.zero;
  ediv_erem_unique l m2 q1 Z.zero
(*@ lcm_div_lemma m1 m2
      requires m1 >= 1 /\ m2 >= 1
      ensures  let l = Z.lcm_z m1 m2 in
               let g = Z.gcd_z m1 m2 in
               g >= 1 /\ l >= 1 /\ g * l = m1 * m2 /\
               Z.erem_z l m1 = 0 /\ Z.erem_z l m2 = 0 *)

let[@ghost] crt_step_lemma (m1 : Z.t) (m2 : Z.t) (g : Z.t) (l : Z.t)
    (x1 : Z.t) (x2 : Z.t) (d : Z.t) (u1 : Z.t) (u2 : Z.t) =
  let k = Z.add (Z.mul x1 u2) (Z.mul x2 u1) in
  check_true (Z.equal (Z.mul g d) (Z.add (Z.mul (Z.mul m1 x1) d) (Z.mul (Z.mul m2 x2) d)));
  check_true (Z.equal (Z.mul (Z.mul m1 x1) d) (Z.mul (Z.mul m1 m2) (Z.mul x1 u2)));
  check_true (Z.equal (Z.mul (Z.mul m2 x2) d) (Z.mul (Z.mul m1 m2) (Z.mul x2 u1)));
  check_true (Z.equal (Z.mul g d) (Z.mul (Z.mul m1 m2) k));
  check_true (Z.equal (Z.mul g d) (Z.mul g (Z.mul l k)));
  mul_cancel_pos g d (Z.mul l k)
(*@ crt_step_lemma m1 m2 g l x1 x2 d u1 u2
      requires g >= 1 /\ g = m1 * x1 + m2 * x2 /\ g * l = m1 * m2
      requires d = m1 * u1 /\ d = m2 * u2
      ensures  d = l * (x1 * u2 + x2 * u1) *)

let[@lemma] crt_no_sol (m1 : Z.t) (m2 : Z.t) (g : Z.t) (r1 : Z.t) (r2 : Z.t) (x : Z.t) =
  erem_divides x r1 g m1;
  erem_divides x r2 g m2;
  erem_sub_zero r2 r1 g
(*@ crt_no_sol m1 m2 g r1 r2 x
      requires m1 >= 1 /\ m2 >= 1 /\ 0 <= r1 < m1 /\ 0 <= r2 < m2
      requires g = Z.gcd_z m1 m2 /\ g >= 1
      requires Z.erem_z x m1 = r1 /\ Z.erem_z x m2 = r2
      ensures  Z.erem_z (r2 - r1) g = 0 *)

let[@ghost] crt_forward (m1 : Z.t) (m2 : Z.t) (g : Z.t) (l : Z.t)
    (x1 : Z.t) (x2 : Z.t) (r1 : Z.t) (r2 : Z.t) (x0 : Z.t) (x : Z.t) =
  let qx1 = Z.ediv x m1 in
  let q01 = Z.ediv x0 m1 in
  let qx2 = Z.ediv x m2 in
  let q02 = Z.ediv x0 m2 in
  let u1 = Z.sub qx1 q01 in
  let u2 = Z.sub qx2 q02 in
  let d = Z.sub x x0 in
  check_true (Z.equal (Z.mul m1 qx1) (Z.sub x r1));
  check_true (Z.equal (Z.mul m1 q01) (Z.sub x0 r1));
  check_true (Z.equal (Z.mul m1 u1) (Z.sub (Z.mul m1 qx1) (Z.mul m1 q01)));
  check_true (Z.equal d (Z.mul m1 u1));
  check_true (Z.equal (Z.mul m2 qx2) (Z.sub x r2));
  check_true (Z.equal (Z.mul m2 q02) (Z.sub x0 r2));
  check_true (Z.equal (Z.mul m2 u2) (Z.sub (Z.mul m2 qx2) (Z.mul m2 q02)));
  check_true (Z.equal d (Z.mul m2 u2));
  crt_step_lemma m1 m2 g l x1 x2 d u1 u2;
  let k = Z.add (Z.mul x1 u2) (Z.mul x2 u1) in
  check_true (Z.equal x (Z.add x0 (Z.mul k l)));
  erem_add_mul x0 k l
(*@ crt_forward m1 m2 g l x1 x2 r1 r2 x0 x
      requires m1 >= 1 /\ m2 >= 1 /\ g >= 1 /\ l >= 1
      requires g = m1 * x1 + m2 * x2 /\ g * l = m1 * m2
      requires Z.erem_z x0 m1 = r1 /\ Z.erem_z x0 m2 = r2
      requires Z.erem_z x m1 = r1 /\ Z.erem_z x m2 = r2
      ensures  Z.erem_z x l = Z.erem_z x0 l *)

let[@lemma] crt_solution (m1 : Z.t) (m2 : Z.t) (x1 : Z.t) (r1 : Z.t) (r2 : Z.t) (x : Z.t) =
  lcm_div_lemma m1 m2;
  let g = Z.gcd m1 m2 in
  let l = Z.lcm m1 m2 in
  let x2 = Z.ediv (Z.sub g (Z.mul m1 x1)) m2 in
  check_true (Z.equal g (Z.add (Z.mul m1 x1) (Z.mul m2 x2)));
  let r_div = Z.ediv (Z.sub r2 r1) g in
  check_true (Z.equal (Z.sub r2 r1) (Z.mul g r_div));
  let k1 = Z.mul x1 r_div in
  let x0 = Z.add r1 (Z.mul k1 m1) in
  erem_add_mul r1 k1 m1;
  check_true (Z.equal (Z.erem r1 m1) r1);
  check_true (Z.equal (Z.erem x0 m1) r1);
  let k2 = Z.neg (Z.mul x2 r_div) in
  check_true (Z.equal (Z.mul g r_div) (Z.add (Z.mul (Z.mul m1 x1) r_div) (Z.mul (Z.mul m2 x2) r_div)));
  check_true (Z.equal (Z.mul (Z.mul m1 x1) r_div) (Z.mul k1 m1));
  check_true (Z.equal (Z.mul (Z.mul m2 x2) r_div) (Z.mul (Z.mul x2 r_div) m2));
  check_true (Z.equal (Z.add (Z.mul k1 m1) (Z.mul (Z.mul x2 r_div) m2)) (Z.sub r2 r1));
  check_true (Z.equal x0 (Z.add r2 (Z.mul k2 m2)));
  erem_add_mul r2 k2 m2;
  check_true (Z.equal (Z.erem r2 m2) r2);
  check_true (Z.equal (Z.erem x0 m2) r2);
  if Z.equal (Z.erem x m1) r1 && Z.equal (Z.erem x m2) r2 then
    crt_forward m1 m2 g l x1 x2 r1 r2 x0 x
  else if Z.equal (Z.erem x l) (Z.erem x0 l) then (
    erem_divides x x0 m1 l;
    erem_divides x x0 m2 l
  ) else ()
(*@ crt_solution m1 m2 x1 r1 r2 x
      requires m1 >= 1 /\ m2 >= 1 /\ 0 <= r1 < m1 /\ 0 <= r2 < m2
      requires Z.erem_z (Z.gcd_z m1 m2 - m1 * x1) m2 = 0
      requires Z.erem_z (r2 - r1) (Z.gcd_z m1 m2) = 0
      ensures  let g = Z.gcd_z m1 m2 in
               let r_div = Z.ediv_z (r2 - r1) g in
               let l = Z.lcm_z m1 m2 in
               let x0 = r1 + (x1 * r_div) * m1 in
               l >= 1 /\
               (Z.erem_z x l = Z.erem_z x0 l <->
                  (Z.erem_z x m1 = r1 /\ Z.erem_z x m2 = r2)) *)

(* ---- Internal rounding helpers ---- *)

let[@ghost] round_congr_step (res : Z.t) (x : Z.t) (r : Z.t) (modu : Z.t) =
  ignore r;
  let qx = Z.ediv x modu in
  let qr = Z.ediv res modu in
  check_true (Z.equal (Z.sub x res) (Z.mul (Z.sub qx qr) modu));
  if Z.gt res x then (
    check_true (Z.geq (Z.sub qr qx) Z.one);
    check_true (Z.geq (Z.mul (Z.sub qr qx) modu) modu)
  ) else ()
(*@ round_congr_step res x r modu
      requires modu >= 1 /\ 0 <= r < modu
      requires Z.erem_z res modu = r /\ Z.erem_z x modu = r
      requires res - modu < x
      ensures  res <= x *)

let round_down_to_zero v modu =
  let q = Z.ediv v modu in
  erem_mul_zero q modu;
  Z.mul q modu
(*@ r = round_down_to_zero v modu
      requires modu >= 1
      ensures  r = Z.ediv_z v modu * modu /\ r <= v /\ v < r + modu /\ Z.erem_z r modu = 0 *)

let[@lemma] round_up_to_r_lemma (m : Z.t) (r : Z.t) (modu : Z.t) (x : Z.t) =
  let q = Z.ediv (Z.pred (Z.sub m r)) modu in
  let rd = Z.mul q modu in
  let res = Z.add (Z.add rd r) modu in
  check_true (Z.equal res (Z.add r (Z.mul (Z.succ q) modu)));
  erem_add_mul r (Z.succ q) modu;
  if Z.geq x m && Z.equal (Z.erem x modu) r then
    round_congr_step res x r modu
  else ()
(*@ round_up_to_r_lemma m r modu x
      requires modu >= 1 /\ 0 <= r < modu
      ensures  let res = Z.ediv_z (m - r - 1) modu * modu + r + modu in
               res >= m /\ Z.erem_z res modu = r /\
               (x >= m -> Z.erem_z x modu = r -> res <= x) *)

let round_up_to_r m r modu =
  Z.add (Z.add (round_down_to_zero (Z.pred (Z.sub m r)) modu) r) modu
(*@ res = round_up_to_r m r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  res >= m
      ensures  Z.erem_z res modu = r
      ensures  forall x: int. x >= m -> Z.erem_z x modu = r -> res <= x *)

let[@lemma] round_down_to_r_lemma (m : Z.t) (r : Z.t) (modu : Z.t) (x : Z.t) =
  let q = Z.ediv (Z.sub m r) modu in
  let rd = Z.mul q modu in
  let res = Z.add rd r in
  check_true (Z.equal res (Z.add r (Z.mul q modu)));
  erem_add_mul r q modu;
  if Z.leq x m && Z.equal (Z.erem x modu) r then
    round_congr_step x res r modu
  else ()
(*@ round_down_to_r_lemma m r modu x
      requires modu >= 1 /\ 0 <= r < modu
      ensures  let res = Z.ediv_z (m - r) modu * modu + r in
               res <= m /\ Z.erem_z res modu = r /\
               (x <= m -> Z.erem_z x modu = r -> x <= res) *)

let round_down_to_r m r modu =
  Z.add (round_down_to_zero (Z.sub m r) modu) r
(*@ res = round_down_to_r m r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  res <= m
      ensures  Z.erem_z res modu = r
      ensures  forall x: int. x <= m -> Z.erem_z x modu = r -> x <= res *)

(* ---- Constructors ---- *)

let top : itv = { min = None; max = None; rem = Z.zero; modu = Z.one }
(*@ lemma top_wf: wf top /\ forall x: int. gamma top x *)

let inject_singleton e =
  { min = Some e; max = Some e; rem = Z.zero; modu = Z.one }
(*@ r = inject_singleton e
      ensures wf r
      ensures forall x: int. gamma r x <-> x = e *)

let inject_range min max =
  { min; max; rem = Z.zero; modu = Z.one }
(*@ r = inject_range min max
      requires match min, max with Some mn, Some mx -> mn <= mx | _ -> true
      ensures  wf r
      ensures  forall x: int. gamma r x <->
                 ((match min with None -> true | Some mn -> mn <= x) /\
                  (match max with None -> true | Some mx -> x <= mx)) *)

let make min max rem modu =
  if Z.lt modu Z.one then Bottom
  else
    let r = Z.erem rem modu in
    let mn =
      match min with
      | None -> None
      | Some b -> Some (round_up_to_r b r modu)
    in
    let mx =
      match max with
      | None -> None
      | Some b -> Some (round_down_to_r b r modu)
    in
    match mn, mx with
    | Some a, Some b ->
      if Z.gt a b then Bottom
      else Value { min = mn; max = mx; rem = r; modu }
    | _ -> Value { min = mn; max = mx; rem = r; modu }
(*@ res = make min max rem modu
      ensures wf_or_bottom res
      ensures modu >= 1 ->
                forall x: int. gamma_or_bottom res x <->
                  (Z.erem_z x modu = Z.erem_z rem modu /\
                   (match min with None -> true | Some mn -> mn <= x) /\
                   (match max with None -> true | Some mx -> x <= mx)) *)

(* ---- Membership and inclusion ---- *)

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

let min_is_lower min1 min2 =
  match min1, min2 with
  | None, _ -> true
  | _, None -> false
  | Some m1, Some m2 -> Z.leq m1 m2
(*@ r = min_is_lower min1 min2
      ensures r <-> (match min1, min2 with
                     | None, _ -> true
                     | _, None -> false
                     | Some m1, Some m2 -> m1 <= m2) *)

let max_is_greater max1 max2 =
  match max1, max2 with
  | None, _ -> true
  | _, None -> false
  | Some m1, Some m2 -> Z.geq m1 m2
(*@ r = max_is_greater max1 max2
      ensures r <-> (match max1, max2 with
                     | None, _ -> true
                     | _, None -> false
                     | Some m1, Some m2 -> m1 >= m2) *)

let[@lemma] rem_is_included_pt (r1 : Z.t) (m1 : Z.t) (r2 : Z.t) (m2 : Z.t) (x : Z.t) =
  ignore r2;
  erem_divides x r1 m2 m1
(*@ rem_is_included_pt r1 m1 r2 m2 x
      requires m1 >= 1 /\ m2 >= 1 /\ 0 <= r1 < m1 /\ 0 <= r2 < m2
      requires Z.erem_z m1 m2 = 0 /\ Z.erem_z r1 m2 = r2 /\ Z.erem_z x m1 = r1
      ensures  Z.erem_z x m2 = r2 *)

let rem_is_included r1 m1 r2 m2 =
  Z.equal (Z.erem m1 m2) Z.zero && Z.equal (Z.erem r1 m2) r2
(*@ r = rem_is_included r1 m1 r2 m2
      requires m1 >= 1 /\ m2 >= 1 /\ 0 <= r1 < m1 /\ 0 <= r2 < m2
      ensures  r -> forall x: int. Z.erem_z x m1 = r1 -> Z.erem_z x m2 = r2 *)

let is_included t1 t2 =
  min_is_lower t2.min t1.min
  && max_is_greater t2.max t1.max
  && rem_is_included t1.rem t1.modu t2.rem t2.modu
(*@ r = is_included t1 t2
      requires wf t1 /\ wf t2
      ensures  r -> forall x: int. gamma t1 x -> gamma t2 x *)

(* ---- Lattice operations ---- *)

let min_min x y =
  match x, y with
  | None, _ | _, None -> None
  | Some a, Some b -> Some (Z.min a b)
(*@ r = min_min x y
      ensures match r with
              | None -> x = None \/ y = None
              | Some m -> match x, y with
                          | Some a, Some b -> m = (if a <= b then a else b)
                          | _ -> false *)

let max_max x y =
  match x, y with
  | None, _ | _, None -> None
  | Some a, Some b -> Some (Z.max a b)
(*@ r = max_max x y
      ensures match r with
              | None -> x = None \/ y = None
              | Some m -> match x, y with
                          | Some a, Some b -> m = (if a >= b then a else b)
                          | _ -> false *)

let[@ghost] join_wf (t1 : itv) (t2 : itv) (r : itv) =
  erem_join_congr t1.modu t2.modu t1.rem t2.rem;
  (match t1.min, t2.min, r.min with
   | Some a, Some b, Some mn ->
     if Z.leq a b then erem_divides mn t1.rem r.modu t1.modu
     else erem_divides mn t2.rem r.modu t2.modu
   | _ -> ());
  (match t1.max, t2.max, r.max with
   | Some a, Some b, Some mx ->
     if Z.geq a b then erem_divides mx t1.rem r.modu t1.modu
     else erem_divides mx t2.rem r.modu t2.modu
   | _ -> ())
(*@ join_wf t1 t2 r
      requires wf t1 /\ wf t2
      requires r.modu = Z.gcd_z (Z.gcd_z t1.modu t2.modu) (abs (t1.rem - t2.rem))
      requires r.rem = Z.erem_z t1.rem r.modu
      requires match t1.min, t2.min, r.min with
               | Some a, Some b, Some mn -> mn = (if a <= b then a else b)
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      requires match t1.max, t2.max, r.max with
               | Some a, Some b, Some mx -> mx = (if a >= b then a else b)
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  wf r *)

let[@lemma] join_gamma_pt (t1 : itv) (t2 : itv) (r : itv) (x : Z.t) =
  erem_join_congr t1.modu t2.modu t1.rem t2.rem;
  if Z.equal (Z.erem x t1.modu) t1.rem then
    erem_divides x t1.rem r.modu t1.modu
  else ();
  if Z.equal (Z.erem x t2.modu) t2.rem then
    erem_divides x t2.rem r.modu t2.modu
  else ()
(*@ join_gamma_pt t1 t2 r x
      requires wf t1 /\ wf t2 /\ (gamma t1 x \/ gamma t2 x)
      requires r.modu = Z.gcd_z (Z.gcd_z t1.modu t2.modu) (abs (t1.rem - t2.rem))
      requires r.rem = Z.erem_z t1.rem r.modu
      requires match r.min with
               | None -> true
               | Some mn -> (match t1.min with None -> false | Some a -> mn <= a) /\
                            (match t2.min with None -> false | Some b -> mn <= b)
      requires match r.max with
               | None -> true
               | Some mx -> (match t1.max with None -> false | Some a -> a <= mx) /\
                            (match t2.max with None -> false | Some b -> b <= mx)
      ensures  gamma r x *)

let[@ghost] join_gamma (t1 : itv) (t2 : itv) (r : itv) =
  ignore t1; ignore t2; ignore r
(*@ join_gamma t1 t2 r
      requires wf t1 /\ wf t2
      requires r.modu = Z.gcd_z (Z.gcd_z t1.modu t2.modu) (abs (t1.rem - t2.rem))
      requires r.rem = Z.erem_z t1.rem r.modu
      requires match r.min with
               | None -> true
               | Some mn -> (match t1.min with None -> false | Some a -> mn <= a) /\
                            (match t2.min with None -> false | Some b -> mn <= b)
      requires match r.max with
               | None -> true
               | Some mx -> (match t1.max with None -> false | Some a -> a <= mx) /\
                            (match t2.max with None -> false | Some b -> b <= mx)
      ensures  forall x: int. (gamma t1 x \/ gamma t2 x) -> gamma r x *)

let join t1 t2 =
  let m_new = Z.gcd (Z.gcd t1.modu t2.modu) (Z.abs (Z.sub t1.rem t2.rem)) in
  let r_new = Z.erem t1.rem m_new in
  let mn_new = min_min t1.min t2.min in
  let mx_new = max_max t1.max t2.max in
  let res = { min = mn_new; max = mx_new; rem = r_new; modu = m_new } in
  join_wf t1 t2 res;
  join_gamma t1 t2 res;
  res
(*@ r = join t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x: int. (gamma t1 x \/ gamma t2 x) -> gamma r x *)

let compute_first_common mn1 mn2 r modu =
  match mn1, mn2 with
  | None, None -> None
  | Some m, None | None, Some m -> Some (round_up_to_r m r modu)
  | Some m1, Some m2 -> Some (round_up_to_r (Z.max m1 m2) r modu)
(*@ res = compute_first_common mn1 mn2 r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  match res with None -> true | Some m -> Z.erem_z m modu = r
      ensures  forall x: int. Z.erem_z x modu = r ->
                 ((match res with None -> true | Some m -> m <= x) <->
                  ((match mn1 with None -> true | Some m1 -> m1 <= x) /\
                   (match mn2 with None -> true | Some m2 -> m2 <= x))) *)

let compute_last_common mx1 mx2 r modu =
  match mx1, mx2 with
  | None, None -> None
  | Some m, None | None, Some m -> Some (round_down_to_r m r modu)
  | Some m1, Some m2 -> Some (round_down_to_r (Z.min m1 m2) r modu)
(*@ res = compute_last_common mx1 mx2 r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  match res with None -> true | Some m -> Z.erem_z m modu = r
      ensures  forall x: int. Z.erem_z x modu = r ->
                 ((match res with None -> true | Some m -> x <= m) <->
                  ((match mx1 with None -> true | Some m1 -> x <= m1) /\
                   (match mx2 with None -> true | Some m2 -> x <= m2))) *)

let[@ghost] narrow_no_sol (t1 : itv) (t2 : itv) (g : Z.t) =
  ignore t1; ignore t2; ignore g
(*@ narrow_no_sol t1 t2 g
      requires wf t1 /\ wf t2 /\ g = Z.gcd_z t1.modu t2.modu /\ g >= 1
      requires Z.erem_z (t2.rem - t1.rem) g <> 0
      ensures  forall x: int. not (gamma t1 x /\ gamma t2 x) *)

let[@ghost] narrow_congr_eq (t1 : itv) (t2 : itv) (g : Z.t) (x1 : Z.t) (x2 : Z.t) (r_div : Z.t) =
  lcm_div_lemma t1.modu t2.modu;
  check_true (Z.equal (Z.sub g (Z.mul t1.modu x1)) (Z.mul t2.modu x2));
  erem_mul_zero x2 t2.modu;
  check_true (Z.equal (Z.erem (Z.sub g (Z.mul t1.modu x1)) t2.modu) Z.zero);
  erem_mul_zero r_div g;
  check_true (Z.equal (Z.erem (Z.sub t2.rem t1.rem) g) Z.zero);
  ediv_erem_unique (Z.sub t2.rem t1.rem) g r_div Z.zero
(*@ narrow_congr_eq t1 t2 g x1 x2 r_div
      requires wf t1 /\ wf t2
      requires g = Z.gcd_z t1.modu t2.modu /\ g = t1.modu * x1 + t2.modu * x2 /\ g >= 1
      requires t2.rem - t1.rem = g * r_div
      ensures  let l = Z.lcm_z t1.modu t2.modu in
               let x0 = t1.rem + (x1 * r_div) * t1.modu in
               l >= 1 /\
               forall x: int.
                 Z.erem_z x l = Z.erem_z x0 l <->
                 (Z.erem_z x t1.modu = t1.rem /\ Z.erem_z x t2.modu = t2.rem) *)

let narrow t1 t2 =
  let g, x1, x2 = Z.gcdext t1.modu t2.modu in
  let diff_r = Z.sub t2.rem t1.rem in
  let r_div, r_rem = Z.ediv_rem diff_r g in
  if not (Z.equal r_rem Z.zero) then (
    narrow_no_sol t1 t2 g;
    Bottom
  ) else (
    lcm_div_lemma t1.modu t2.modu;
    narrow_congr_eq t1 t2 g x1 x2 r_div;
    let k1 = Z.mul x1 r_div in
    let x0 = Z.add t1.rem (Z.mul k1 t1.modu) in
    let lcm = Z.lcm t1.modu t2.modu in
    let r_new = Z.erem x0 lcm in
    let mn_new = compute_first_common t1.min t2.min r_new lcm in
    let mx_new = compute_last_common t1.max t2.max r_new lcm in
    match mn_new, mx_new with
    | Some mn, Some mx ->
      if Z.gt mn mx then Bottom
      else Value { min = mn_new; max = mx_new; rem = r_new; modu = lcm }
    | _ -> Value { min = mn_new; max = mx_new; rem = r_new; modu = lcm }
  )
(*@ r = narrow t1 t2
      requires wf t1 /\ wf t2
      ensures  wf_or_bottom r
      ensures  forall x: int. gamma_or_bottom r x <-> (gamma t1 x /\ gamma t2 x) *)

let bound_equal b1 b2 =
  match b1, b2 with
  | None, None -> true
  | Some x, Some y -> Z.equal x y
  | _ -> false
(*@ r = bound_equal b1 b2
      ensures r <-> b1 = b2 *)

let equal_itv t1 t2 =
  bound_equal t1.min t2.min
  && bound_equal t1.max t2.max
  && Z.equal t1.rem t2.rem
  && Z.equal t1.modu t2.modu
(*@ r = equal_itv t1 t2
      ensures r <-> t1 = t2 *)

let rec nearest_le_acc x acc hs =
  match hs with
  | [] -> acc
  | h :: tl ->
    if Z.leq h x then
      let acc' =
        match acc with
        | None -> Some h
        | Some best -> if Z.gt h best then Some h else Some best
      in
      nearest_le_acc x acc' tl
    else nearest_le_acc x acc tl
(*@ r = nearest_le_acc x acc hs
      requires match acc with None -> true | Some b -> b <= x
      variant  hs
      ensures  match r with None -> true | Some v -> v <= x *)

let nearest_le x hs = nearest_le_acc x None hs
(*@ r = nearest_le x hs
      ensures match r with None -> true | Some v -> v <= x *)

let rec nearest_ge_acc x acc hs =
  match hs with
  | [] -> acc
  | h :: tl ->
    if Z.geq h x then
      let acc' =
        match acc with
        | None -> Some h
        | Some best -> if Z.lt h best then Some h else Some best
      in
      nearest_ge_acc x acc' tl
    else nearest_ge_acc x acc tl
(*@ r = nearest_ge_acc x acc hs
      requires match acc with None -> true | Some b -> x <= b
      variant  hs
      ensures  match r with None -> true | Some v -> x <= v *)

let nearest_ge x hs = nearest_ge_acc x None hs
(*@ r = nearest_ge x hs
      ensures match r with None -> true | Some v -> x <= v *)

let widen hints t1 t2 =
  if equal_itv t1 t2 then t2
  else
    let m_new = Z.gcd (Z.gcd t1.modu t2.modu) (Z.abs (Z.sub t1.rem t2.rem)) in
    let r_new = Z.erem t1.rem m_new in
    let min_eff = min_min t1.min t2.min in
    let max_eff = max_max t1.max t2.max in
    let eff = { min = min_eff; max = max_eff; rem = r_new; modu = m_new } in
    join_wf t1 t2 eff;
    let mn_new =
      if bound_equal t1.min min_eff then min_eff
      else
        match min_eff with
        | None -> None
        | Some mn ->
          match nearest_le mn hints with
          | None -> None
          | Some v -> Some (round_up_to_r v r_new m_new)
    in
    let mx_new =
      if bound_equal t1.max max_eff then max_eff
      else
        match max_eff with
        | None -> None
        | Some mx ->
          match nearest_ge mx hints with
          | None -> None
          | Some v -> Some (round_down_to_r v r_new m_new)
    in
    let res = { min = mn_new; max = mx_new; rem = r_new; modu = m_new } in
    join_gamma t1 t2 res;
    res
(*@ r = widen hints t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x: int. (gamma t1 x \/ gamma t2 x) -> gamma r x *)

(* ---- Arithmetic operations ---- *)

let[@ghost] neg_wf (t : itv) (r : itv) =
  (match t.max, r.min with
   | Some mx, Some _ -> erem_congr_neg mx t.rem t.modu
   | _ -> ());
  (match t.min, r.max with
   | Some mn, Some _ -> erem_congr_neg mn t.rem t.modu
   | _ -> ())
(*@ neg_wf t r
      requires wf t
      requires r.modu = t.modu /\ r.rem = Z.erem_z (-t.rem) t.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = -mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = -mn | _ -> false
      ensures  wf r *)

let[@lemma] neg_gamma_pt (t : itv) (r : itv) (x : Z.t) =
  ignore r;
  check_true (Z.equal (Z.erem t.rem t.modu) t.rem);
  if Z.equal (Z.erem x t.modu) t.rem then
    erem_congr_neg x t.rem t.modu
  else ();
  if Z.equal (Z.erem (Z.neg x) t.modu) (Z.erem (Z.neg t.rem) t.modu) then (
    erem_congr_neg (Z.neg x) (Z.erem (Z.neg t.rem) t.modu) t.modu;
    erem_congr_neg (Z.neg t.rem) (Z.erem (Z.neg t.rem) t.modu) t.modu;
    check_true (Z.equal (Z.neg (Z.neg x)) x);
    check_true (Z.equal (Z.neg (Z.neg t.rem)) t.rem)
  ) else ()
(*@ neg_gamma_pt t r x
      requires wf t
      requires r.modu = t.modu /\ r.rem = Z.erem_z (-t.rem) t.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = -mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = -mn | _ -> false
      ensures  gamma t x <-> gamma r (-x) *)

let[@ghost] neg_gamma (t : itv) (r : itv) =
  ignore t; ignore r
(*@ neg_gamma t r
      requires wf t
      requires r.modu = t.modu /\ r.rem = Z.erem_z (-t.rem) t.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = -mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = -mn | _ -> false
      ensures  forall x: int. gamma t x <-> gamma r (-x) *)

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
  let res = { min = mn_new; max = mx_new; rem = r_new; modu = t.modu } in
  neg_wf t res;
  neg_gamma t res;
  res
(*@ r = neg t
      requires wf t
      ensures  wf r
      ensures  r.modu = t.modu /\ r.rem = Z.erem_z (-t.rem) t.modu
      ensures  match t.max with None -> r.min = None | Some mx -> r.min = Some (-mx)
      ensures  match t.min with None -> r.max = None | Some mn -> r.max = Some (-mn)
      ensures  forall x: int. gamma t x <-> gamma r (-x) *)

let[@ghost] abs_wf (t : itv) (r : itv) =
  erem_abs_congr t.modu t.rem;
  let g = Z.gcd t.modu (Z.add t.rem t.rem) in
  check_true (Z.geq g Z.one);
  (match t.min, t.max, r.max with
   | Some mn, Some mx, Some b ->
     erem_divides mn t.rem g t.modu;
     erem_congr_neg mn t.rem t.modu;
     erem_divides (Z.neg mn) (Z.neg t.rem) g t.modu;
     erem_divides mx t.rem g t.modu;
     check_true (Z.equal (Z.erem b g) r.rem)
   | _ -> ())
(*@ abs_wf t r
      requires wf t
      requires (match t.min with Some mn -> mn < 0 | None -> true)
      requires (match t.max with Some mx -> mx > 0 | None -> true)
      requires r.modu = Z.gcd_z t.modu (t.rem + t.rem)
      requires r.rem = Z.erem_z t.rem r.modu
      requires match r.min with
               | None -> false
               | Some mn -> mn >= 0 /\ Z.erem_z mn r.modu = r.rem /\
                            (forall x: int. x >= 0 -> Z.erem_z x r.modu = r.rem -> mn <= x)
      requires match t.min, t.max, r.max with
               | Some mn, Some mx, Some b -> b = (if -mn >= mx then -mn else mx)
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  wf r *)

let[@lemma] abs_gamma_pt (t : itv) (r : itv) (x : Z.t) =
  erem_abs_congr t.modu t.rem;
  let g = Z.gcd t.modu (Z.add t.rem t.rem) in
  erem_divides x t.rem g t.modu;
  erem_congr_neg x t.rem t.modu;
  erem_divides (Z.neg x) (Z.neg t.rem) g t.modu;
  ignore r
(*@ abs_gamma_pt t r x
      requires wf t /\ gamma t x
      requires r.modu = Z.gcd_z t.modu (t.rem + t.rem)
      requires r.rem = Z.erem_z t.rem r.modu
      requires match r.min with
               | None -> false
               | Some mn -> mn >= 0 /\ Z.erem_z mn r.modu = r.rem /\
                            (forall z: int. z >= 0 -> Z.erem_z z r.modu = r.rem -> mn <= z)
      requires match t.min, t.max, r.max with
               | Some mn, Some mx, Some b -> b = (if -mn >= mx then -mn else mx)
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  gamma r (if x >= 0 then x else -x) *)

let[@ghost] abs_gamma (t : itv) (r : itv) =
  ignore t; ignore r
(*@ abs_gamma t r
      requires wf t
      requires r.modu = Z.gcd_z t.modu (t.rem + t.rem)
      requires r.rem = Z.erem_z t.rem r.modu
      requires match r.min with
               | None -> false
               | Some mn -> mn >= 0 /\ Z.erem_z mn r.modu = r.rem /\
                            (forall z: int. z >= 0 -> Z.erem_z z r.modu = r.rem -> mn <= z)
      requires match t.min, t.max, r.max with
               | Some mn, Some mx, Some b -> b = (if -mn >= mx then -mn else mx)
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  forall x: int. gamma t x -> gamma r (if x >= 0 then x else -x) *)

let abs t =
  let nonneg =
    match t.min with
    | Some mn -> Z.geq mn Z.zero
    | None -> false
  in
  if nonneg then t
  else
    let nonpos =
      match t.max with
      | Some mx -> Z.leq mx Z.zero
      | None -> false
    in
    if nonpos then neg t
    else
      let max_b =
        match t.min, t.max with
        | Some mn, Some mx -> Some (Z.max (Z.neg mn) mx)
        | _ -> None
      in
      let m_new = Z.gcd t.modu (Z.add t.rem t.rem) in
      let r_new = Z.erem t.rem m_new in
      let min_b = Some (round_up_to_r Z.zero r_new m_new) in
      let res = { min = min_b; max = max_b; rem = r_new; modu = m_new } in
      abs_wf t res;
      abs_gamma t res;
      res
(*@ r = abs t
      requires wf t
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (if x >= 0 then x else -x) *)

let[@ghost] add_shift_rem (i : Z.t) (x : Z.t) (r : Z.t) (m : Z.t) =
  let q = Z.ediv x m in
  check_true (Z.equal (Z.add i x) (Z.add (Z.add i r) (Z.mul q m)));
  erem_add_mul (Z.add i r) q m
(*@ add_shift_rem i x r m
      requires m >= 1 /\ Z.erem_z x m = r
      ensures  Z.erem_z (i + x) m = Z.erem_z (i + r) m *)

let[@ghost] add_singleton_wf (i : Z.t) (t : itv) (r : itv) =
  (match t.min, r.min with
   | Some mn, Some _ -> add_shift_rem i mn t.rem t.modu
   | _ -> ());
  (match t.max, r.max with
   | Some mx, Some _ -> add_shift_rem i mx t.rem t.modu
   | _ -> ())
(*@ add_singleton_wf i t r
      requires wf t
      requires r.modu = t.modu /\ r.rem = Z.erem_z (i + t.rem) t.modu
      requires match t.min, r.min with None, None -> true | Some mn, Some a -> a = i + mn | _ -> false
      requires match t.max, r.max with None, None -> true | Some mx, Some b -> b = i + mx | _ -> false
      ensures  wf r *)

let[@lemma] add_singleton_gamma_pt (i : Z.t) (t : itv) (r : itv) (x : Z.t) =
  ignore r;
  add_shift_rem i x t.rem t.modu
(*@ add_singleton_gamma_pt i t r x
      requires wf t /\ gamma t x
      requires r.modu = t.modu /\ r.rem = Z.erem_z (i + t.rem) t.modu
      requires match t.min with None -> r.min = None | Some mn -> r.min = Some (i + mn)
      requires match t.max with None -> r.max = None | Some mx -> r.max = Some (i + mx)
      ensures  gamma r (i + x) *)

let[@ghost] add_singleton_gamma (i : Z.t) (t : itv) (r : itv) =
  ignore i; ignore t; ignore r
(*@ add_singleton_gamma i t r
      requires wf t
      requires r.modu = t.modu /\ r.rem = Z.erem_z (i + t.rem) t.modu
      requires match t.min with None -> r.min = None | Some mn -> r.min = Some (i + mn)
      requires match t.max with None -> r.max = None | Some mx -> r.max = Some (i + mx)
      ensures  forall x: int. gamma t x -> gamma r (i + x) *)

let add_singleton_int i t =
  let mn_new =
    match t.min with
    | None -> None
    | Some mn -> Some (Z.add i mn)
  in
  let mx_new =
    match t.max with
    | None -> None
    | Some mx -> Some (Z.add i mx)
  in
  let r_new = Z.erem (Z.add i t.rem) t.modu in
  let res = { min = mn_new; max = mx_new; rem = r_new; modu = t.modu } in
  add_singleton_wf i t res;
  add_singleton_gamma i t res;
  res
(*@ r = add_singleton_int i t
      requires wf t
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (i + x) *)

let[@ghost] add_congr_pair (t1 : itv) (t2 : itv) (x : Z.t) (y : Z.t) =
  let g = Z.gcd t1.modu t2.modu in
  check_true (Z.geq g Z.one);
  erem_divides x t1.rem g t1.modu;
  erem_divides y t2.rem g t2.modu;
  erem_congr_add x y (Z.erem t1.rem g) (Z.erem t2.rem g) g;
  erem_congr_add t1.rem t2.rem (Z.erem t1.rem g) (Z.erem t2.rem g) g
(*@ add_congr_pair t1 t2 x y
      requires wf t1 /\ wf t2 /\ Z.erem_z x t1.modu = t1.rem /\ Z.erem_z y t2.modu = t2.rem
      ensures  let g = Z.gcd_z t1.modu t2.modu in
               g >= 1 /\ Z.erem_z (x + y) g = Z.erem_z (t1.rem + t2.rem) g *)

let[@ghost] add_wf (t1 : itv) (t2 : itv) (r : itv) =
  let g = Z.gcd t1.modu t2.modu in
  check_true (Z.geq g Z.one);
  (match t1.min, t2.min, r.min with
   | Some m1, Some m2, Some _ -> add_congr_pair t1 t2 m1 m2
   | _ -> ());
  (match t1.max, t2.max, r.max with
   | Some m1, Some m2, Some _ -> add_congr_pair t1 t2 m1 m2
   | _ -> ())
(*@ add_wf t1 t2 r
      requires wf t1 /\ wf t2
      requires r.modu = Z.gcd_z t1.modu t2.modu
      requires r.rem = Z.erem_z (t1.rem + t2.rem) r.modu
      requires match t1.min, t2.min, r.min with
               | Some m1, Some m2, Some mn -> mn = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      requires match t1.max, t2.max, r.max with
               | Some m1, Some m2, Some mx -> mx = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  wf r *)

let[@lemma] add_gamma_pt (t1 : itv) (t2 : itv) (r : itv) (x : Z.t) (y : Z.t) =
  ignore r;
  add_congr_pair t1 t2 x y
(*@ add_gamma_pt t1 t2 r x y
      requires wf t1 /\ wf t2 /\ gamma t1 x /\ gamma t2 y
      requires r.modu = Z.gcd_z t1.modu t2.modu
      requires r.rem = Z.erem_z (t1.rem + t2.rem) r.modu
      requires match t1.min, t2.min, r.min with
               | Some m1, Some m2, Some mn -> mn = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      requires match t1.max, t2.max, r.max with
               | Some m1, Some m2, Some mx -> mx = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  gamma r (x + y) *)

let[@ghost] add_gamma (t1 : itv) (t2 : itv) (r : itv) =
  ignore t1; ignore t2; ignore r
(*@ add_gamma t1 t2 r
      requires wf t1 /\ wf t2
      requires r.modu = Z.gcd_z t1.modu t2.modu
      requires r.rem = Z.erem_z (t1.rem + t2.rem) r.modu
      requires match t1.min, t2.min, r.min with
               | Some m1, Some m2, Some mn -> mn = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      requires match t1.max, t2.max, r.max with
               | Some m1, Some m2, Some mx -> mx = m1 + m2
               | None, _, None -> true
               | _, None, None -> true
               | _ -> false
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (x + y) *)

let add t1 t2 =
  let m_new = Z.gcd t1.modu t2.modu in
  let r_new = Z.erem (Z.add t1.rem t2.rem) m_new in
  let mn_new =
    match t1.min, t2.min with
    | Some m1, Some m2 -> Some (Z.add m1 m2)
    | _ -> None
  in
  let mx_new =
    match t1.max, t2.max with
    | Some m1, Some m2 -> Some (Z.add m1 m2)
    | _ -> None
  in
  let res = { min = mn_new; max = mx_new; rem = r_new; modu = m_new } in
  add_wf t1 t2 res;
  add_gamma t1 t2 res;
  res
(*@ r = add t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (x + y) *)

let sub t1 t2 = add t1 (neg t2)
(*@ r = sub t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (x - y) *)

let[@ghost] scale_pos_wf (f : Z.t) (t : itv) (r : itv) =
  check_true (Z.geq r.modu Z.one);
  check_true (Z.leq Z.zero r.rem && Z.lt r.rem r.modu);
  (match t.min, r.min with
   | Some mn, Some a ->
     erem_scale_pos f mn t.rem t.modu;
     check_true (Z.equal (Z.erem a r.modu) r.rem)
   | _ -> ());
  (match t.max, r.max with
   | Some mx, Some b ->
     erem_scale_pos f mx t.rem t.modu;
     check_true (Z.equal (Z.erem b r.modu) r.rem)
   | _ -> ());
  (match t.min, t.max, r.min, r.max with
   | Some mn, Some mx, Some a, Some b ->
     check_true (Z.leq mn mx);
     check_true (Z.leq a b)
   | _ -> ())
(*@ scale_pos_wf f t r
      requires wf t /\ f >= 1
      requires r.modu = f * t.modu /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.min, r.min with None, None -> true | Some mn, Some a -> a = f * mn | _ -> false
      requires match t.max, r.max with None, None -> true | Some mx, Some b -> b = f * mx | _ -> false
      ensures  wf r *)

let[@lemma] scale_pos_gamma_pt (f : Z.t) (t : itv) (r : itv) (x : Z.t) =
  ignore r;
  erem_scale_pos f x t.rem t.modu;
  (match t.min with
   | Some mn -> check_true (Z.leq (Z.mul f mn) (Z.mul f x))
   | None -> ());
  (match t.max with
   | Some mx -> check_true (Z.leq (Z.mul f x) (Z.mul f mx))
   | None -> ())
(*@ scale_pos_gamma_pt f t r x
      requires wf t /\ f >= 1 /\ gamma t x
      requires r.modu = f * t.modu /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.min, r.min with None, None -> true | Some mn, Some a -> a = f * mn | _ -> false
      requires match t.max, r.max with None, None -> true | Some mx, Some b -> b = f * mx | _ -> false
      ensures  gamma r (f * x) *)

let[@ghost] scale_pos_gamma (f : Z.t) (t : itv) (r : itv) =
  ignore f; ignore t; ignore r
(*@ scale_pos_gamma f t r
      requires wf t /\ f >= 1
      requires r.modu = f * t.modu /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.min, r.min with None, None -> true | Some mn, Some a -> a = f * mn | _ -> false
      requires match t.max, r.max with None, None -> true | Some mx, Some b -> b = f * mx | _ -> false
      ensures  forall x: int. gamma t x -> gamma r (f * x) *)

let[@ghost] scale_neg_wf (f : Z.t) (t : itv) (r : itv) =
  check_true (Z.geq r.modu Z.one);
  check_true (Z.leq Z.zero r.rem && Z.lt r.rem r.modu);
  (match t.max, r.min with
   | Some mx, Some a ->
     erem_scale_neg f mx t.rem t.modu;
     check_true (Z.equal (Z.erem a r.modu) r.rem)
   | _ -> ());
  (match t.min, r.max with
   | Some mn, Some b ->
     erem_scale_neg f mn t.rem t.modu;
     check_true (Z.equal (Z.erem b r.modu) r.rem)
   | _ -> ());
  (match t.min, t.max, r.min, r.max with
   | Some mn, Some mx, Some a, Some b ->
     mul_le_compat_neg mn mx f;
     check_true (Z.leq a b)
   | _ -> ())
(*@ scale_neg_wf f t r
      requires wf t /\ f <= -1
      requires r.modu = -(f * t.modu) /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = f * mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = f * mn | _ -> false
      ensures  wf r *)

let[@lemma] scale_neg_gamma_pt (f : Z.t) (t : itv) (r : itv) (x : Z.t) =
  ignore r;
  erem_scale_neg f x t.rem t.modu;
  (match t.max with
   | Some mx -> mul_le_compat_neg x mx f
   | None -> ());
  (match t.min with
   | Some mn -> mul_le_compat_neg mn x f
   | None -> ())
(*@ scale_neg_gamma_pt f t r x
      requires wf t /\ f <= -1 /\ gamma t x
      requires r.modu = -(f * t.modu) /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = f * mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = f * mn | _ -> false
      ensures  gamma r (f * x) *)

let[@ghost] scale_neg_gamma (f : Z.t) (t : itv) (r : itv) =
  ignore f; ignore t; ignore r
(*@ scale_neg_gamma f t r
      requires wf t /\ f <= -1
      requires r.modu = -(f * t.modu) /\ r.rem = Z.erem_z (f * t.rem) r.modu
      requires match t.max, r.min with None, None -> true | Some mx, Some a -> a = f * mx | _ -> false
      requires match t.min, r.max with None, None -> true | Some mn, Some b -> b = f * mn | _ -> false
      ensures  forall x: int. gamma t x -> gamma r (f * x) *)

let scale f t =
  if Z.equal f Z.zero then inject_singleton Z.zero
  else if Z.gt f Z.zero then
    let m_new = Z.mul f t.modu in
    let r_new = Z.erem (Z.mul f t.rem) m_new in
    let mn_new =
      match t.min with
      | None -> None
      | Some mn -> Some (Z.mul f mn)
    in
    let mx_new =
      match t.max with
      | None -> None
      | Some mx -> Some (Z.mul f mx)
    in
    let res = { min = mn_new; max = mx_new; rem = r_new; modu = m_new } in
    scale_pos_wf f t res;
    scale_pos_gamma f t res;
    res
  else
    let m_new = Z.neg (Z.mul f t.modu) in
    let r_new = Z.erem (Z.mul f t.rem) m_new in
    let mn_new =
      match t.max with
      | None -> None
      | Some mx -> Some (Z.mul f mx)
    in
    let mx_new =
      match t.min with
      | None -> None
      | Some mn -> Some (Z.mul f mn)
    in
    let res = { min = mn_new; max = mx_new; rem = r_new; modu = m_new } in
    scale_neg_wf f t res;
    scale_neg_gamma f t res;
    res
(*@ r = scale f t
      requires wf t
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (f * x) *)

type ext_value = Ninf | Pinf | Val of Z.t

(*@ predicate ext_le (e: ext_value) (x: int) =
      match e with
      | Ninf -> true
      | Pinf -> false
      | Val v -> v <= x *)

(*@ predicate ext_ge (e: ext_value) (x: int) =
      match e with
      | Ninf -> false
      | Pinf -> true
      | Val v -> x <= v *)

(*@ predicate ext_le_ext (e1 e2: ext_value) =
      match e1, e2 with
      | Ninf, _ -> true
      | _, Pinf -> true
      | Val a, Val b -> a <= b
      | _ -> false *)

(*@ predicate ext_congr (e: ext_value) (r m: int) =
      match e with
      | Ninf | Pinf -> true
      | Val v -> Z.erem_z v m = r *)

(*@ function ext_mul_spec (x y: ext_value) : ext_value =
      match x, y with
      | Ninf, Ninf | Pinf, Pinf -> Pinf
      | Ninf, Pinf | Pinf, Ninf -> Ninf
      | Val v1, Val v2 -> Val (v1 * v2)
      | Ninf, Val v -> if v > 0 then Ninf else if v < 0 then Pinf else Val 0
      | Pinf, Val v -> if v > 0 then Pinf else if v < 0 then Ninf else Val 0
      | Val v, Ninf -> if v > 0 then Ninf else if v < 0 then Pinf else Val 0
      | Val v, Pinf -> if v > 0 then Pinf else if v < 0 then Ninf else Val 0 *)

(*@ function ext_min_spec (x y: ext_value) : ext_value =
      match x, y with
      | Ninf, _ | _, Ninf -> Ninf
      | Pinf, v | v, Pinf -> v
      | Val a, Val b -> Val (if a <= b then a else b) *)

(*@ function ext_max_spec (x y: ext_value) : ext_value =
      match x, y with
      | Pinf, _ | _, Pinf -> Pinf
      | Ninf, v | v, Ninf -> v
      | Val a, Val b -> Val (if a >= b then a else b) *)

(*@ function ext_of_min (o: int option) : ext_value =
      match o with None -> Ninf | Some v -> Val v *)

(*@ function ext_of_max (o: int option) : ext_value =
      match o with None -> Pinf | Some v -> Val v *)

(*@ function ext_to_opt (e: ext_value) : int option =
      match e with Val v -> Some v | Ninf | Pinf -> None *)

let inject_min o =
  match o with
  | None -> Ninf
  | Some m -> Val m
(*@ r = inject_min o
      ensures r = ext_of_min o
      ensures match o, r with
              | None, Ninf -> true
              | Some m, Val v -> m = v
              | _ -> false *)

let inject_max o =
  match o with
  | None -> Pinf
  | Some m -> Val m
(*@ r = inject_max o
      ensures r = ext_of_max o
      ensures match o, r with
              | None, Pinf -> true
              | Some m, Val v -> m = v
              | _ -> false *)

let ext_mul x y =
  match x, y with
  | Ninf, Ninf | Pinf, Pinf -> Pinf
  | Ninf, Pinf | Pinf, Ninf -> Ninf
  | Val v1, Val v2 -> Val (Z.mul v1 v2)
  | Ninf, Val v ->
    if Z.gt v Z.zero then Ninf
    else if Z.lt v Z.zero then Pinf
    else Val Z.zero
  | Pinf, Val v ->
    if Z.gt v Z.zero then Pinf
    else if Z.lt v Z.zero then Ninf
    else Val Z.zero
  | Val v, Ninf ->
    if Z.gt v Z.zero then Ninf
    else if Z.lt v Z.zero then Pinf
    else Val Z.zero
  | Val v, Pinf ->
    if Z.gt v Z.zero then Pinf
    else if Z.lt v Z.zero then Ninf
    else Val Z.zero
(*@ r = ext_mul x y
      ensures r = ext_mul_spec x y *)

let ext_min x y =
  match x, y with
  | Ninf, _ | _, Ninf -> Ninf
  | Pinf, v | v, Pinf -> v
  | Val a, Val b -> Val (Z.min a b)
(*@ r = ext_min x y
      ensures r = ext_min_spec x y *)

let ext_max x y =
  match x, y with
  | Pinf, _ | _, Pinf -> Pinf
  | Ninf, v | v, Ninf -> v
  | Val a, Val b -> Val (Z.max a b)
(*@ r = ext_max x y
      ensures r = ext_max_spec x y *)

let ext_proj e =
  match e with
  | Val x -> Some x
  | Ninf | Pinf -> None
(*@ r = ext_proj e
      ensures r = ext_to_opt e
      ensures match e, r with
              | Val x, Some y -> x = y
              | Ninf, None -> true
              | Pinf, None -> true
              | _ -> false *)

let[@ghost] ext_mul_bound_z (lo : ext_value) (hi : ext_value) (x : Z.t) (y : Z.t) =
  if Z.gt y Z.zero then (
    (match lo with Val a -> check_true (Z.leq (Z.mul a y) (Z.mul x y)) | _ -> ());
    (match hi with Val b -> check_true (Z.leq (Z.mul x y) (Z.mul b y)) | _ -> ())
  ) else if Z.lt y Z.zero then (
    (match lo with Val a -> mul_le_compat_neg a x y | _ -> ());
    (match hi with Val b -> mul_le_compat_neg x b y | _ -> ())
  ) else
    check_true (Z.equal (Z.mul x y) Z.zero)
(*@ ext_mul_bound_z lo hi x y
      requires ext_le lo x /\ ext_ge hi x
      ensures  ext_le (ext_min_spec (ext_mul_spec lo (Val y)) (ext_mul_spec hi (Val y))) (x * y) /\
               ext_ge (ext_max_spec (ext_mul_spec lo (Val y)) (ext_mul_spec hi (Val y))) (x * y) *)

let[@ghost] ext_mul_step_r (e1 : ext_value) (lo2 : ext_value) (hi2 : ext_value) (y : Z.t) =
  match e1 with
  | Val v ->
    if Z.gt v Z.zero then (
      (match lo2 with Val c -> check_true (Z.leq (Z.mul v c) (Z.mul v y)) | _ -> ());
      (match hi2 with Val d -> check_true (Z.leq (Z.mul v y) (Z.mul v d)) | _ -> ())
    ) else if Z.lt v Z.zero then (
      (match lo2 with Val c -> mul_le_compat_neg c y v | _ -> ());
      (match hi2 with Val d -> mul_le_compat_neg y d v | _ -> ())
    ) else
      check_true (Z.equal (Z.mul v y) Z.zero)
  | Ninf ->
    if Z.gt y Z.zero then ()
    else if Z.lt y Z.zero then ()
    else ()
  | Pinf ->
    if Z.gt y Z.zero then ()
    else if Z.lt y Z.zero then ()
    else ()
(*@ ext_mul_step_r e1 lo2 hi2 y
      requires ext_le lo2 y /\ ext_ge hi2 y
      ensures  ext_le_ext (ext_min_spec (ext_mul_spec e1 lo2) (ext_mul_spec e1 hi2)) (ext_mul_spec e1 (Val y)) /\
               ext_le_ext (ext_mul_spec e1 (Val y)) (ext_max_spec (ext_mul_spec e1 lo2) (ext_mul_spec e1 hi2)) *)

let[@ghost] mul_interval_corners (min1 : ext_value) (max1 : ext_value)
    (min2 : ext_value) (max2 : ext_value) (x : Z.t) (y : Z.t) =
  ext_mul_bound_z min1 max1 x y;
  ext_mul_step_r min1 min2 max2 y;
  ext_mul_step_r max1 min2 max2 y
(*@ mul_interval_corners min1 max1 min2 max2 x y
      requires ext_le min1 x /\ ext_ge max1 x /\ ext_le min2 y /\ ext_ge max2 y
      ensures  let a = ext_mul_spec min1 min2 in
               let b = ext_mul_spec min1 max2 in
               let c = ext_mul_spec max1 min2 in
               let d = ext_mul_spec max1 max2 in
               let mn_e = ext_min_spec (ext_min_spec a b) (ext_min_spec c d) in
               let mx_e = ext_max_spec (ext_max_spec a b) (ext_max_spec c d) in
               ext_le mn_e (x * y) /\ ext_ge mx_e (x * y) *)

let[@ghost] itv_witness_val (t : itv) : Z.t =
  check_true (Z.equal (Z.erem t.rem t.modu) t.rem);
  match t.min with
  | Some mn -> mn
  | None ->
    match t.max with
    | Some mx -> mx
    | None -> t.rem
(*@ w = itv_witness_val t
      requires wf t
      ensures  gamma t w *)

let[@ghost] ext_mul_congr_lemma (t1 : itv) (t2 : itv) (e1 : ext_value) (e2 : ext_value) =
  let m_new =
    Z.gcd
      (Z.gcd (Z.mul t1.modu t2.modu) (Z.mul t1.rem t2.modu))
      (Z.mul t2.rem t1.modu)
  in
  check_true (Z.geq (Z.mul t1.modu t2.modu) Z.one);
  check_true (Z.geq m_new Z.one);
  erem_mul_zero Z.zero t1.modu;
  erem_mul_zero Z.zero t2.modu;
  erem_mul_zero Z.zero m_new;
  check_true (Z.equal (Z.erem Z.zero t1.modu) Z.zero);
  check_true (Z.equal (Z.erem Z.zero t2.modu) Z.zero);
  check_true (Z.equal (Z.erem Z.zero m_new) Z.zero);
  match e1, e2 with
  | Val v1, Val v2 ->
    erem_mul_modu t1.modu t2.modu t1.rem t2.rem v1 v2
  | Ninf, Val v2 | Pinf, Val v2 ->
    if Z.equal v2 Z.zero then (
      check_true (Z.equal t2.rem Z.zero);
      check_true (Z.equal (Z.mul t1.rem t2.rem) Z.zero)
    ) else ()
  | Val v1, Ninf | Val v1, Pinf ->
    if Z.equal v1 Z.zero then (
      check_true (Z.equal t1.rem Z.zero);
      check_true (Z.equal (Z.mul t1.rem t2.rem) Z.zero)
    ) else ()
  | _ -> ()
(*@ ext_mul_congr_lemma t1 t2 e1 e2
      requires wf t1 /\ wf t2
      requires match e1 with Val v1 -> Z.erem_z v1 t1.modu = t1.rem | _ -> true
      requires match e2 with Val v2 -> Z.erem_z v2 t2.modu = t2.rem | _ -> true
      ensures  let m_new = Z.gcd_z (Z.gcd_z (t1.modu * t2.modu) (t1.rem * t2.modu)) (t2.rem * t1.modu) in
               let r_new = Z.erem_z (t1.rem * t2.rem) m_new in
               m_new >= 1 /\ ext_congr (ext_mul_spec e1 e2) r_new m_new *)

let[@ghost] ext_min_max_congr (e1 : ext_value) (e2 : ext_value) (r : Z.t) (m : Z.t) =
  ignore e1; ignore e2; ignore r; ignore m
(*@ ext_min_max_congr e1 e2 r m
      requires ext_congr e1 r m /\ ext_congr e2 r m
      ensures  ext_congr (ext_min_spec e1 e2) r m /\ ext_congr (ext_max_spec e1 e2) r m *)

let[@ghost] mul_wf (t1 : itv) (t2 : itv) (r : itv) =
  let min1 = inject_min t1.min in
  let max1 = inject_max t1.max in
  let min2 = inject_min t2.min in
  let max2 = inject_max t2.max in
  let a = ext_mul min1 min2 in
  let b = ext_mul min1 max2 in
  let c = ext_mul max1 min2 in
  let d = ext_mul max1 max2 in
  ext_mul_congr_lemma t1 t2 min1 min2;
  ext_mul_congr_lemma t1 t2 min1 max2;
  ext_mul_congr_lemma t1 t2 max1 min2;
  ext_mul_congr_lemma t1 t2 max1 max2;
  ext_min_max_congr a b r.rem r.modu;
  ext_min_max_congr c d r.rem r.modu;
  ext_min_max_congr (ext_min a b) (ext_min c d) r.rem r.modu;
  ext_min_max_congr (ext_max a b) (ext_max c d) r.rem r.modu;
  let w1 = itv_witness_val t1 in
  let w2 = itv_witness_val t2 in
  mul_interval_corners min1 max1 min2 max2 w1 w2
(*@ mul_wf t1 t2 r
      requires wf t1 /\ wf t2
      requires let min1 = ext_of_min t1.min in
               let max1 = ext_of_max t1.max in
               let min2 = ext_of_min t2.min in
               let max2 = ext_of_max t2.max in
               let a = ext_mul_spec min1 min2 in
               let b = ext_mul_spec min1 max2 in
               let c = ext_mul_spec max1 min2 in
               let d = ext_mul_spec max1 max2 in
               r.min = ext_to_opt (ext_min_spec (ext_min_spec a b) (ext_min_spec c d)) /\
               r.max = ext_to_opt (ext_max_spec (ext_max_spec a b) (ext_max_spec c d)) /\
               r.modu = Z.gcd_z (Z.gcd_z (t1.modu * t2.modu) (t1.rem * t2.modu)) (t2.rem * t1.modu) /\
               r.rem = Z.erem_z (t1.rem * t2.rem) r.modu
      ensures  wf r *)

let[@ghost] gamma_to_ext (t : itv) (x : Z.t) (mn : ext_value) (mx : ext_value) =
  (match t.min, mn with Some a, Val v -> check_true (Z.equal a v) | _ -> ());
  (match t.max, mx with Some b, Val v -> check_true (Z.equal b v) | _ -> ());
  ignore x
(*@ gamma_to_ext t x mn mx
      requires gamma t x /\ mn = ext_of_min t.min /\ mx = ext_of_max t.max
      ensures  ext_le mn x /\ ext_ge mx x *)

let[@ghost] ext_bounds_to_opt (mn_e : ext_value) (mx_e : ext_value) (v : Z.t) =
  (match mn_e with Val a -> check_true (Z.leq a v) | _ -> ());
  (match mx_e with Val b -> check_true (Z.leq v b) | _ -> ())
(*@ ext_bounds_to_opt mn_e mx_e v
      requires ext_le mn_e v /\ ext_ge mx_e v
      ensures  (match ext_to_opt mn_e with None -> true | Some a -> a <= v) /\
               (match ext_to_opt mx_e with None -> true | Some b -> v <= b) *)

let[@lemma] mul_gamma_pt (t1 : itv) (t2 : itv) (r : itv) (x : Z.t) (y : Z.t) =
  let min1 = inject_min t1.min in
  let max1 = inject_max t1.max in
  let min2 = inject_min t2.min in
  let max2 = inject_max t2.max in
  gamma_to_ext t1 x min1 max1;
  gamma_to_ext t2 y min2 max2;
  mul_interval_corners min1 max1 min2 max2 x y;
  let a = ext_mul min1 min2 in
  let b = ext_mul min1 max2 in
  let c = ext_mul max1 min2 in
  let d = ext_mul max1 max2 in
  let mn_e = ext_min (ext_min a b) (ext_min c d) in
  let mx_e = ext_max (ext_max a b) (ext_max c d) in
  ext_bounds_to_opt mn_e mx_e (Z.mul x y);
  erem_mul_modu t1.modu t2.modu t1.rem t2.rem x y;
  ignore r
(*@ mul_gamma_pt t1 t2 r x y
      requires wf t1 /\ wf t2 /\ gamma t1 x /\ gamma t2 y
      requires let min1 = ext_of_min t1.min in
               let max1 = ext_of_max t1.max in
               let min2 = ext_of_min t2.min in
               let max2 = ext_of_max t2.max in
               let a = ext_mul_spec min1 min2 in
               let b = ext_mul_spec min1 max2 in
               let c = ext_mul_spec max1 min2 in
               let d = ext_mul_spec max1 max2 in
               r.min = ext_to_opt (ext_min_spec (ext_min_spec a b) (ext_min_spec c d)) /\
               r.max = ext_to_opt (ext_max_spec (ext_max_spec a b) (ext_max_spec c d)) /\
               r.modu = Z.gcd_z (Z.gcd_z (t1.modu * t2.modu) (t1.rem * t2.modu)) (t2.rem * t1.modu) /\
               r.rem = Z.erem_z (t1.rem * t2.rem) r.modu
      ensures  gamma r (x * y) *)

let[@ghost] mul_gamma (t1 : itv) (t2 : itv) (r : itv) =
  ignore t1; ignore t2; ignore r
(*@ mul_gamma t1 t2 r
      requires wf t1 /\ wf t2
      requires let min1 = ext_of_min t1.min in
               let max1 = ext_of_max t1.max in
               let min2 = ext_of_min t2.min in
               let max2 = ext_of_max t2.max in
               let a = ext_mul_spec min1 min2 in
               let b = ext_mul_spec min1 max2 in
               let c = ext_mul_spec max1 min2 in
               let d = ext_mul_spec max1 max2 in
               r.min = ext_to_opt (ext_min_spec (ext_min_spec a b) (ext_min_spec c d)) /\
               r.max = ext_to_opt (ext_max_spec (ext_max_spec a b) (ext_max_spec c d)) /\
               r.modu = Z.gcd_z (Z.gcd_z (t1.modu * t2.modu) (t1.rem * t2.modu)) (t2.rem * t1.modu) /\
               r.rem = Z.erem_z (t1.rem * t2.rem) r.modu
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (x * y) *)

let mul t1 t2 =
  let min1 = inject_min t1.min in
  let max1 = inject_max t1.max in
  let min2 = inject_min t2.min in
  let max2 = inject_max t2.max in
  let a = ext_mul min1 min2 in
  let b = ext_mul min1 max2 in
  let c = ext_mul max1 min2 in
  let d = ext_mul max1 max2 in
  let mn_e = ext_min (ext_min a b) (ext_min c d) in
  let mx_e = ext_max (ext_max a b) (ext_max c d) in
  let m_new =
    Z.gcd
      (Z.gcd (Z.mul t1.modu t2.modu) (Z.mul t1.rem t2.modu))
      (Z.mul t2.rem t1.modu)
  in
  let r_new = Z.erem (Z.mul t1.rem t2.rem) m_new in
  let res = { min = ext_proj mn_e; max = ext_proj mx_e; rem = r_new; modu = m_new } in
  mul_wf t1 t2 res;
  mul_gamma t1 t2 res;
  res
(*@ r = mul t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (x * y) *)

(* ---- Division and remainder ---- *)

let bottom_join r1 r2 =
  match r1, r2 with
  | Bottom, r | r, Bottom -> r
  | Value a, Value b -> Value (join a b)
(*@ r = bottom_join r1 r2
      requires wf_or_bottom r1 /\ wf_or_bottom r2
      ensures  wf_or_bottom r
      ensures  forall x: int. (gamma_or_bottom r1 x \/ gamma_or_bottom r2 x) ->
                 gamma_or_bottom r x *)

let[@lemma] cdiv_corners_sound (xmin : Z.t) (xmax : Z.t) (ymin : Z.t) (ymax : Z.t) (a : Z.t) (b : Z.t) =
  if Z.gt ymin Z.zero then (
    cdiv_mono_a_pos xmin a b;
    cdiv_mono_a_pos a xmax b;
    if Z.geq xmin Z.zero then (
      cdiv_mono_b_pos_nonneg xmin ymin b;
      cdiv_mono_b_pos_nonneg xmin b ymax
    ) else (
      cdiv_mono_b_pos_nonpos xmin ymin b;
      cdiv_mono_b_pos_nonpos xmin b ymax
    );
    if Z.geq xmax Z.zero then (
      cdiv_mono_b_pos_nonneg xmax ymin b;
      cdiv_mono_b_pos_nonneg xmax b ymax
    ) else (
      cdiv_mono_b_pos_nonpos xmax ymin b;
      cdiv_mono_b_pos_nonpos xmax b ymax
    )
  ) else (
    cdiv_mono_a_neg xmin a b;
    cdiv_mono_a_neg a xmax b;
    if Z.geq xmin Z.zero then (
      cdiv_mono_b_neg_nonneg xmin ymin b;
      cdiv_mono_b_neg_nonneg xmin b ymax
    ) else (
      cdiv_mono_b_neg_nonpos xmin ymin b;
      cdiv_mono_b_neg_nonpos xmin b ymax
    );
    if Z.geq xmax Z.zero then (
      cdiv_mono_b_neg_nonneg xmax ymin b;
      cdiv_mono_b_neg_nonneg xmax b ymax
    ) else (
      cdiv_mono_b_neg_nonpos xmax ymin b;
      cdiv_mono_b_neg_nonpos xmax b ymax
    )
  )
(*@ cdiv_corners_sound xmin xmax ymin ymax a b
      requires xmin <= a <= xmax
      requires (0 < ymin <= b <= ymax) \/ (ymin <= b <= ymax < 0)
      ensures  let c1 = Z.cdiv_z xmin ymin in
               let c2 = Z.cdiv_z xmax ymin in
               let c3 = Z.cdiv_z xmin ymax in
               let c4 = Z.cdiv_z xmax ymax in
               (c1 <= Z.cdiv_z a b \/ c2 <= Z.cdiv_z a b \/
                c3 <= Z.cdiv_z a b \/ c4 <= Z.cdiv_z a b) /\
               (Z.cdiv_z a b <= c1 \/ Z.cdiv_z a b <= c2 \/
                Z.cdiv_z a b <= c3 \/ Z.cdiv_z a b <= c4) *)

let div_range_cdiv x ymin ymax =
  match x.min, x.max with
  | Some xmin, Some xmax ->
    let c1 = Z.div xmin ymin in
    let c2 = Z.div xmax ymin in
    let c3 = Z.div xmin ymax in
    let c4 = Z.div xmax ymax in
    let mn = Z.min (Z.min c1 c2) (Z.min c3 c4) in
    let mx = Z.max (Z.max c1 c2) (Z.max c3 c4) in
    inject_range (Some mn) (Some mx)
  | _ -> top
(*@ r = div_range_cdiv x ymin ymax
      requires wf x
      requires (0 < ymin <= ymax) \/ (ymin <= ymax < 0)
      ensures  wf r
      ensures  forall a b: int. gamma x a -> ymin <= b <= ymax ->
                 gamma r (Z.cdiv_z a b) *)

let div_pos x y ymin ymax =
  if Z.gt ymax Z.zero then
    let lpos =
      if Z.gt ymin Z.zero then ymin
      else round_up_to_r Z.one y.rem y.modu
    in
    Value (div_range_cdiv x lpos ymax)
  else Bottom
(*@ r = div_pos x y ymin ymax
      requires wf x /\ wf y /\ y.min = Some ymin /\ y.max = Some ymax
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b > 0 ->
                 gamma_or_bottom r (Z.cdiv_z a b) *)

let div_neg x y ymin ymax =
  if Z.lt ymin Z.zero then
    let gneg =
      if Z.lt ymax Z.zero then ymax
      else round_down_to_r Z.minus_one y.rem y.modu
    in
    Value (div_range_cdiv x ymin gneg)
  else Bottom
(*@ r = div_neg x y ymin ymax
      requires wf x /\ wf y /\ y.min = Some ymin /\ y.max = Some ymax
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b < 0 ->
                 gamma_or_bottom r (Z.cdiv_z a b) *)

let div x y =
  match y.min, y.max with
  | None, _ | _, None -> Value top
  | Some ymin, Some ymax ->
    let result_pos = div_pos x y ymin ymax in
    let result_neg = div_neg x y ymin ymax in
    bottom_join result_neg result_pos
(*@ r = div x y
      requires wf x /\ wf y
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b <> 0 ->
                 gamma_or_bottom r (Z.cdiv_z a b) *)

let[@lemma] ediv_corners_sound (xmin : Z.t) (xmax : Z.t) (ymin : Z.t) (ymax : Z.t) (a : Z.t) (b : Z.t) =
  if Z.gt ymin Z.zero then (
    ediv_mono_a_pos xmin a b;
    ediv_mono_a_pos a xmax b;
    if Z.geq xmin Z.zero then (
      ediv_mono_b_pos_nonneg xmin ymin b;
      ediv_mono_b_pos_nonneg xmin b ymax
    ) else (
      ediv_mono_b_pos_neg xmin ymin b;
      ediv_mono_b_pos_neg xmin b ymax
    );
    if Z.geq xmax Z.zero then (
      ediv_mono_b_pos_nonneg xmax ymin b;
      ediv_mono_b_pos_nonneg xmax b ymax
    ) else (
      ediv_mono_b_pos_neg xmax ymin b;
      ediv_mono_b_pos_neg xmax b ymax
    )
  ) else (
    ignore b;
    if Z.geq xmin Z.zero then () else ()
  )
(*@ ediv_corners_sound xmin xmax ymin ymax a b
      requires xmin <= a <= xmax
      requires (0 < ymin <= b <= ymax) \/ (ymin <= b <= ymax < 0)
      ensures  let c1 = Z.ediv_z xmin ymin in
               let c2 = Z.ediv_z xmax ymin in
               let c3 = Z.ediv_z xmin ymax in
               let c4 = Z.ediv_z xmax ymax in
               (c1 <= Z.ediv_z a b \/ c2 <= Z.ediv_z a b \/
                c3 <= Z.ediv_z a b \/ c4 <= Z.ediv_z a b) /\
               (Z.ediv_z a b <= c1 \/ Z.ediv_z a b <= c2 \/
                Z.ediv_z a b <= c3 \/ Z.ediv_z a b <= c4) *)

let div_range_ediv x ymin ymax =
  match x.min, x.max with
  | Some xmin, Some xmax ->
    let c1 = Z.ediv xmin ymin in
    let c2 = Z.ediv xmax ymin in
    let c3 = Z.ediv xmin ymax in
    let c4 = Z.ediv xmax ymax in
    let mn = Z.min (Z.min c1 c2) (Z.min c3 c4) in
    let mx = Z.max (Z.max c1 c2) (Z.max c3 c4) in
    inject_range (Some mn) (Some mx)
  | _ -> top
(*@ r = div_range_ediv x ymin ymax
      requires wf x
      requires (0 < ymin <= ymax) \/ (ymin <= ymax < 0)
      ensures  wf r
      ensures  forall a b: int. gamma x a -> ymin <= b <= ymax ->
                 gamma r (Z.ediv_z a b) *)

let ediv_pos x y ymin ymax =
  if Z.gt ymax Z.zero then
    let lpos =
      if Z.gt ymin Z.zero then ymin
      else round_up_to_r Z.one y.rem y.modu
    in
    Value (div_range_ediv x lpos ymax)
  else Bottom
(*@ r = ediv_pos x y ymin ymax
      requires wf x /\ wf y /\ y.min = Some ymin /\ y.max = Some ymax
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b > 0 ->
                 gamma_or_bottom r (Z.ediv_z a b) *)

let ediv_neg x y ymin ymax =
  if Z.lt ymin Z.zero then
    let gneg =
      if Z.lt ymax Z.zero then ymax
      else round_down_to_r Z.minus_one y.rem y.modu
    in
    Value (div_range_ediv x ymin gneg)
  else Bottom
(*@ r = ediv_neg x y ymin ymax
      requires wf x /\ wf y /\ y.min = Some ymin /\ y.max = Some ymax
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b < 0 ->
                 gamma_or_bottom r (Z.ediv_z a b) *)

let ediv x y =
  match y.min, y.max with
  | None, _ | _, None -> Value top
  | Some ymin, Some ymax ->
    let result_pos = ediv_pos x y ymin ymax in
    let result_neg = ediv_neg x y ymin ymax in
    bottom_join result_neg result_pos
(*@ r = ediv x y
      requires wf x /\ wf y
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma x a -> gamma y b -> b <> 0 ->
                 gamma_or_bottom r (Z.ediv_z a b) *)

(* Fixed version of Frama-C 34.0~beta's c_rem: checks both min2 = 0 && max2 = 0. *)
let c_rem t1 t2 =
  match t2.min, t2.max with
  | None, _ | _, None -> Value top
  | Some min2, Some max2 ->
    if Z.equal min2 Z.zero && Z.equal max2 Z.zero then Bottom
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
(*@ r = c_rem t1 t2
      requires wf t1 /\ wf t2
      ensures  wf_or_bottom r
      ensures  forall a b: int. gamma t1 a -> gamma t2 b -> b <> 0 ->
                 gamma_or_bottom r (Z.crem_z a b) *)

(* ---- Under-approximating complement (fixed clamping) ---- *)

let inject_range_opt lo hi =
  if Z.leq lo hi then Value (inject_range (Some lo) (Some hi))
  else Bottom
(*@ r = inject_range_opt lo hi
      ensures wf_or_bottom r
      ensures forall x: int. gamma_or_bottom r x <-> lo <= x <= hi *)

let complement_under lo_bound hi_bound t =
  match t.min, t.max with
  | None, None -> Bottom
  | Some b, None -> inject_range_opt lo_bound (Z.min hi_bound (Z.pred b))
  | None, Some e -> inject_range_opt (Z.max lo_bound (Z.succ e)) hi_bound
  | Some b, Some e ->
    let delta_min = Z.sub b lo_bound in
    let delta_max = Z.sub hi_bound e in
    if Z.leq delta_min delta_max then
      inject_range_opt (Z.max lo_bound (Z.succ e)) hi_bound
    else
      inject_range_opt lo_bound (Z.min hi_bound (Z.pred b))
(*@ r = complement_under lo_bound hi_bound t
      requires wf t
      ensures  wf_or_bottom r
      ensures  forall x: int. gamma_or_bottom r x ->
                 lo_bound <= x <= hi_bound /\ not (gamma t x) *)

(* ---- Integer cast (two's complement truncation) ---- *)

let[@ghost] [@logic] rec pow2_spec n =
  if n <= 0 then 1 else 2 * pow2_spec (n - 1)
(*@ r = pow2_spec n
      variant n *)

let[@lemma] rec pow2_pos n =
  if n <= 0 then () else pow2_pos (n - 1)
(*@ pow2_pos n
      requires n >= 0
      variant  n
      ensures  pow2_spec n >= 1 *)

(*@ lemma pow2_succ:
      forall n: int. n >= 0 -> pow2_spec (n + 1) = 2 * pow2_spec n *)

let[@lemma] rec pow2_add (m : int) (n : int) =
  if m <= 0 then () else pow2_add (m - 1) n
(*@ pow2_add m n
      requires m >= 0 /\ n >= 0
      variant  m
      ensures  pow2_spec (m + n) = pow2_spec m * pow2_spec n *)

(*@ function cast_val (size: int) (signed: bool) (v: int) : int =
      let factor = pow2_spec size in
      if signed then
        let mask = pow2_spec (size - 1) in
        Z.erem_z (v + mask) factor - mask
      else
        Z.erem_z v factor *)

let rec pow2_z n =
  if Z.leq n Z.zero then Z.one
  else
    let two = Z.succ Z.one in
    let q, rem = Z.ediv_rem n two in
    let half = pow2_z q in
    let sq = Z.mul half half in
    if Z.equal rem Z.zero then sq else Z.mul two sq
(*@ r = pow2_z n
      requires n >= 0
      variant  n
      ensures  r = pow2_spec n /\ r >= 1 *)

let cast_scalar factor mask signed v =
  if signed then Z.sub (Z.erem (Z.add v mask) factor) mask
  else Z.erem v factor
(*@ r = cast_scalar factor mask signed v
      requires factor = 2 * mask /\ mask >= 1
      ensures  if signed then r = Z.erem_z (v + mask) factor - mask
               else r = Z.erem_z v factor *)

let[@ghost] cast_best_effort_witness (size : Z.t) (signed : bool) (t : itv) : Z.t =
  let mask = pow2_z (Z.pred size) in
  let factor = Z.add mask mask in
  let m_new = Z.gcd factor t.modu in
  let r_new = Z.erem t.rem m_new in
  let lo = if signed then Z.neg mask else Z.zero in
  let hi = if signed then Z.pred mask else Z.pred factor in
  check_true (Z.geq factor Z.one);
  check_true (Z.geq m_new Z.one);
  check_true (Z.leq m_new factor);
  let d = Z.sub r_new lo in
  let rd = Z.erem d m_new in
  let w = Z.add lo rd in
  erem_congr_add lo rd (Z.erem lo m_new) rd m_new;
  erem_congr_add lo d (Z.erem lo m_new) rd m_new;
  check_true (Z.equal (Z.add lo d) r_new);
  check_true (Z.leq lo w);
  check_true (Z.leq w hi);
  check_true (Z.equal (Z.erem w m_new) r_new);
  w
(*@ w = cast_best_effort_witness size signed t
      requires wf t /\ size >= 1
      ensures  let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let m_new = Z.gcd_z factor t.modu in
               let r_new = Z.erem_z t.rem m_new in
               let lo = if signed then -mask else 0 in
               let hi = if signed then mask - 1 else factor - 1 in
               m_new >= 1 /\ 0 <= r_new < m_new /\
               lo <= w <= hi /\ Z.erem_z w m_new = r_new *)

let[@ghost] cast_best_effort_sound (size : Z.t) (signed : bool) (t : itv) (x : Z.t) =
  let mask = pow2_z (Z.pred size) in
  let factor = Z.add mask mask in
  let m_new = Z.gcd factor t.modu in
  let r_new = Z.erem t.rem m_new in
  let lo = if signed then Z.neg mask else Z.zero in
  let hi = if signed then Z.pred mask else Z.pred factor in
  check_true (Z.geq factor Z.one);
  check_true (Z.geq m_new Z.one);
  let cv = cast_scalar factor mask signed x in
  check_true (Z.leq lo cv);
  check_true (Z.leq cv hi);
  let q = if signed then Z.ediv (Z.add x mask) factor else Z.ediv x factor in
  check_true (Z.equal cv (Z.sub x (Z.mul q factor)));
  let kf = Z.ediv factor m_new in
  check_true (Z.equal (Z.mul kf m_new) factor);
  check_true (Z.equal cv (Z.add x (Z.mul (Z.neg (Z.mul q kf)) m_new)));
  erem_add_mul x (Z.neg (Z.mul q kf)) m_new;
  erem_divides x t.rem m_new t.modu;
  check_true (Z.equal (Z.erem cv m_new) r_new)
(*@ cast_best_effort_sound size signed t x
      requires wf t /\ size >= 1 /\ gamma t x
      ensures  let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let m_new = Z.gcd_z factor t.modu in
               let r_new = Z.erem_z t.rem m_new in
               let lo = if signed then -mask else 0 in
               let hi = if signed then mask - 1 else factor - 1 in
               let cv = cast_val size signed x in
               lo <= cv <= hi /\ Z.erem_z cv m_new = r_new *)

let cast_round_up m r modu =
  Z.add (Z.add (round_down_to_zero (Z.pred (Z.sub m r)) modu) r) modu
(*@ res = cast_round_up m r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  res = Z.ediv_z (m - r - 1) modu * modu + r + modu
      ensures  res >= m
      ensures  Z.erem_z res modu = r
      ensures  forall x: int. x >= m -> Z.erem_z x modu = r -> res <= x *)

let cast_round_down m r modu =
  Z.add (round_down_to_zero (Z.sub m r) modu) r
(*@ res = cast_round_down m r modu
      requires modu >= 1 /\ 0 <= r < modu
      ensures  res = Z.ediv_z (m - r) modu * modu + r
      ensures  res <= m
      ensures  Z.erem_z res modu = r
      ensures  forall x: int. x <= m -> Z.erem_z x modu = r -> x <= res *)

let[@lemma] cast_be_gamma_pt (size : Z.t) (signed : bool) (t : itv) (r : itv) (x : Z.t) =
  cast_best_effort_sound size signed t x;
  let mask = pow2_z (Z.pred size) in
  let factor = pow2_z size in
  check_true (Z.equal factor (Z.add mask mask));
  let m_new = Z.gcd factor t.modu in
  let r_new = Z.erem t.rem m_new in
  let lo = if signed then Z.neg mask else Z.zero in
  let hi = if signed then Z.pred mask else Z.pred factor in
  let cv = cast_scalar factor mask signed x in
  check_true (Z.leq lo cv);
  check_true (Z.leq cv hi);
  check_true (Z.equal (Z.erem cv m_new) r_new);
  let mn = cast_round_up lo r_new m_new in
  let mx = cast_round_down hi r_new m_new in
  check_true (Z.leq mn cv);
  check_true (Z.leq cv mx);
  (match r.min with Some a -> check_true (Z.equal a mn) | None -> ());
  (match r.max with Some b -> check_true (Z.equal b mx) | None -> ())
(*@ cast_be_gamma_pt size signed t r x
      requires wf t /\ size >= 1 /\ gamma t x
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let m_new = Z.gcd_z factor t.modu in
               let r_new = Z.erem_z t.rem m_new in
               let lo = if signed then -mask else 0 in
               let hi = if signed then mask - 1 else factor - 1 in
               r.modu = m_new /\ r.rem = r_new /\
               r.min = Some (Z.ediv_z (lo - r_new - 1) m_new * m_new + r_new + m_new) /\
               r.max = Some (Z.ediv_z (hi - r_new) m_new * m_new + r_new)
      ensures  gamma r (cast_val size signed x) *)

let[@ghost] cast_be_gamma (size : Z.t) (signed : bool) (t : itv) (r : itv) =
  ignore size; ignore signed; ignore t; ignore r
(*@ cast_be_gamma size signed t r
      requires wf t /\ size >= 1
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let m_new = Z.gcd_z factor t.modu in
               let r_new = Z.erem_z t.rem m_new in
               let lo = if signed then -mask else 0 in
               let hi = if signed then mask - 1 else factor - 1 in
               r.modu = m_new /\ r.rem = r_new /\
               r.min = Some (Z.ediv_z (lo - r_new - 1) m_new * m_new + r_new + m_new) /\
               r.max = Some (Z.ediv_z (hi - r_new) m_new * m_new + r_new)
      ensures  forall x: int. gamma t x -> gamma r (cast_val size signed x) *)

let[@ghost] cast_same_hi_sound (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) (x : Z.t) =
  let mask = pow2_z (Z.pred size) in
  let factor = Z.add mask mask in
  let offset = if signed then mask else Z.zero in
  ediv_mono_a_pos (Z.add mn offset) (Z.add x offset) factor;
  ediv_mono_a_pos (Z.add x offset) (Z.add mx offset) factor;
  let q = Z.ediv (Z.add mn offset) factor in
  let cv_mn = cast_scalar factor mask signed mn in
  let cv_mx = cast_scalar factor mask signed mx in
  let cv_x = cast_scalar factor mask signed x in
  check_true (Z.equal cv_mn (Z.sub mn (Z.mul q factor)));
  check_true (Z.equal cv_mx (Z.sub mx (Z.mul q factor)));
  check_true (Z.equal cv_x (Z.sub x (Z.mul q factor)));
  check_true (Z.leq cv_mn cv_x);
  check_true (Z.leq cv_x cv_mx);
  let shift = Z.neg (Z.mul q factor) in
  let r_shift = Z.erem shift t.modu in
  check_true (Z.equal (Z.erem mn t.modu) t.rem);
  check_true (Z.equal (Z.erem mx t.modu) t.rem);
  erem_congr_add x shift t.rem r_shift t.modu;
  erem_congr_add mn shift t.rem r_shift t.modu;
  erem_congr_add mx shift t.rem r_shift t.modu;
  check_true (Z.equal (Z.erem cv_x t.modu) (Z.erem cv_mn t.modu));
  check_true (Z.equal (Z.erem cv_mx t.modu) (Z.erem cv_mn t.modu))
(*@ cast_same_hi_sound size signed t mn mx x
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx /\ gamma t x
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = Z.ediv_z (mx + off) factor
      ensures  let cv_mn = cast_val size signed mn in
               let cv_mx = cast_val size signed mx in
               let cv_x = cast_val size signed x in
               cv_mn <= cv_x <= cv_mx /\
               Z.erem_z cv_x t.modu = Z.erem_z cv_mn t.modu /\
               Z.erem_z cv_mx t.modu = Z.erem_z cv_mn t.modu /\
               (let mask = pow2_spec (size - 1) in
                let factor = pow2_spec size in
                let off = if signed then mask else 0 in
                Z.ediv_z (mn + off) factor = 0 -> cv_x = x) *)

let cast_best_effort (size : Z.t) signed factor mask t =
  let w = cast_best_effort_witness size signed t in
  let m_new = Z.gcd factor t.modu in
  let r_new = Z.erem t.rem m_new in
  let lo = if signed then Z.neg mask else Z.zero in
  let hi = if signed then Z.pred mask else Z.pred factor in
  let mn = cast_round_up lo r_new m_new in
  let mx = cast_round_down hi r_new m_new in
  check_true (Z.leq mn w);
  check_true (Z.leq w mx);
  let res = { min = Some mn; max = Some mx; rem = r_new; modu = m_new } in
  cast_be_gamma size signed t res;
  res
(*@ r = cast_best_effort size signed factor mask t
      requires wf t /\ size >= 1 /\ mask = pow2_spec (size - 1) /\ factor = pow2_spec size
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (cast_val size signed x) *)

let[@lemma] cast_same_hi_zero_pt (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) (x : Z.t) =
  cast_same_hi_sound size signed t mn mx x
(*@ cast_same_hi_zero_pt size signed t mn mx x
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx /\ gamma t x
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = 0 /\ Z.ediv_z (mx + off) factor = 0
      ensures  gamma t (cast_val size signed x) *)

let[@ghost] cast_same_hi_zero_gamma (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) =
  ignore size; ignore signed; ignore t; ignore mn; ignore mx
(*@ cast_same_hi_zero_gamma size signed t mn mx
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = 0 /\ Z.ediv_z (mx + off) factor = 0
      ensures  forall x: int. gamma t x -> gamma t (cast_val size signed x) *)

let[@ghost] cast_same_hi_wf (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) (r : itv) =
  cast_same_hi_sound size signed t mn mx mn;
  ignore r
(*@ cast_same_hi_wf size signed t mn mx r
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = Z.ediv_z (mx + off) factor
      requires r.modu = t.modu
      requires r.min = Some (cast_val size signed mn)
      requires r.max = Some (cast_val size signed mx)
      requires r.rem = Z.erem_z (cast_val size signed mn) t.modu
      ensures  wf r *)

let[@lemma] cast_same_hi_gamma_pt (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) (r : itv) (x : Z.t) =
  cast_same_hi_sound size signed t mn mx x;
  ignore r
(*@ cast_same_hi_gamma_pt size signed t mn mx r x
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx /\ gamma t x
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = Z.ediv_z (mx + off) factor
      requires r.modu = t.modu
      requires r.min = Some (cast_val size signed mn)
      requires r.max = Some (cast_val size signed mx)
      requires r.rem = Z.erem_z (cast_val size signed mn) t.modu
      ensures  gamma r (cast_val size signed x) *)

let[@ghost] cast_same_hi_gamma (size : Z.t) (signed : bool) (t : itv) (mn : Z.t) (mx : Z.t) (r : itv) =
  ignore size; ignore signed; ignore t; ignore mn; ignore mx; ignore r
(*@ cast_same_hi_gamma size signed t mn mx r
      requires wf t /\ size >= 1 /\ t.min = Some mn /\ t.max = Some mx
      requires let mask = pow2_spec (size - 1) in
               let factor = pow2_spec size in
               let off = if signed then mask else 0 in
               Z.ediv_z (mn + off) factor = Z.ediv_z (mx + off) factor
      requires r.modu = t.modu
      requires r.min = Some (cast_val size signed mn)
      requires r.max = Some (cast_val size signed mx)
      requires r.rem = Z.erem_z (cast_val size signed mn) t.modu
      ensures  forall x: int. gamma t x -> gamma r (cast_val size signed x) *)

let cast size signed t =
  let mask = pow2_z (Z.pred size) in
  let factor = Z.add mask mask in
  match t.min, t.max with
  | Some mn, Some mx ->
    let hi_mn, hi_mx =
      if signed then
        Z.ediv (Z.add mn mask) factor, Z.ediv (Z.add mx mask) factor
      else
        Z.ediv mn factor, Z.ediv mx factor
    in
    if Z.equal hi_mn hi_mx then
      if Z.equal hi_mn Z.zero then (
        cast_same_hi_zero_gamma size signed t mn mx;
        t
      ) else (
        let mn' = cast_scalar factor mask signed mn in
        let mx' = cast_scalar factor mask signed mx in
        let rem' = Z.erem mn' t.modu in
        let res = { min = Some mn'; max = Some mx'; rem = rem'; modu = t.modu } in
        cast_same_hi_wf size signed t mn mx res;
        cast_same_hi_gamma size signed t mn mx res;
        res
      )
    else cast_best_effort size signed factor mask t
  | _ -> cast_best_effort size signed factor mask t
(*@ r = cast size signed t
      requires wf t /\ size >= 1
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (cast_val size signed x) *)

(* ---- Comparisons ---- *)

let compare_min_max mn mx =
  match mn, mx with
  | None, _ -> -1
  | _, None -> -1
  | Some a, Some b -> Z.compare a b
(*@ r = compare_min_max mn mx
      ensures (r > 0 -> match mn, mx with Some a, Some b -> a > b | _ -> false)
      ensures (r >= 0 -> match mn, mx with Some a, Some b -> a >= b | _ -> false) *)

let compare_max_min mx mn =
  match mx, mn with
  | None, _ -> 1
  | _, None -> 1
  | Some a, Some b -> Z.compare a b
(*@ r = compare_max_min mx mn
      ensures (r <= 0 -> match mx, mn with Some a, Some b -> a <= b | _ -> false)
      ensures (r < 0 -> match mx, mn with Some a, Some b -> a < b | _ -> false) *)

let forward_le i1 i2 =
  if compare_max_min i1.max i2.min <= 0 then True
  else if compare_min_max i1.min i2.max > 0 then False
  else Unknown
(*@ r = forward_le i1 i2
      requires wf i1 /\ wf i2
      ensures  match r with
               | True -> forall x y: int. gamma i1 x -> gamma i2 y -> x <= y
               | False -> forall x y: int. gamma i1 x -> gamma i2 y -> not (x <= y)
               | Unknown -> true *)

let forward_lt i1 i2 =
  if compare_max_min i1.max i2.min < 0 then True
  else if compare_min_max i1.min i2.max >= 0 then False
  else Unknown
(*@ r = forward_lt i1 i2
      requires wf i1 /\ wf i2
      ensures  match r with
               | True -> forall x y: int. gamma i1 x -> gamma i2 y -> x < y
               | False -> forall x y: int. gamma i1 x -> gamma i2 y -> not (x < y)
               | Unknown -> true *)

let cardinal_zero_or_one t =
  match t.min, t.max with
  | Some mn, Some mx -> Z.equal mn mx
  | _ -> false
(*@ r = cardinal_zero_or_one t
      requires wf t
      ensures  r -> forall x y: int. gamma t x -> gamma t y -> x = y *)

let inv_truth tr =
  match tr with
  | True -> False
  | False -> True
  | Unknown -> Unknown
(*@ r = inv_truth tr
      ensures match tr, r with
              | True, False -> true
              | False, True -> true
              | Unknown, Unknown -> true
              | _ -> false *)

let forward_eq i1 i2 =
  if cardinal_zero_or_one i1 && equal_itv i1 i2 then True
  else
    match narrow i1 i2 with
    | Bottom -> False
    | Value _ -> Unknown
(*@ r = forward_eq i1 i2
      requires wf i1 /\ wf i2
      ensures  match r with
               | True -> forall x y: int. gamma i1 x -> gamma i2 y -> x = y
               | False -> forall x y: int. gamma i1 x -> gamma i2 y -> x <> y
               | Unknown -> true *)

let forward_comp op i1 i2 =
  match op with
  | Le -> forward_le i1 i2
  | Ge -> forward_le i2 i1
  | Lt -> forward_lt i1 i2
  | Gt -> forward_lt i2 i1
  | Eq -> forward_eq i1 i2
  | Ne -> inv_truth (forward_eq i1 i2)
(*@ r = forward_comp op i1 i2
      requires wf i1 /\ wf i2
      ensures  match r with
               | True -> forall x y: int. gamma i1 x -> gamma i2 y -> eval_rel op x y
               | False -> forall x y: int. gamma i1 x -> gamma i2 y -> not (eval_rel op x y)
               | Unknown -> true *)

let backward_comp_left op l r =
  match op with
  | Le -> narrow l (inject_range None r.max)
  | Ge -> narrow l (inject_range r.min None)
  | Lt ->
    let mx =
      match r.max with
      | None -> None
      | Some b -> Some (Z.pred b)
    in
    narrow l (inject_range None mx)
  | Gt ->
    let mn =
      match r.min with
      | None -> None
      | Some a -> Some (Z.succ a)
    in
    narrow l (inject_range mn None)
  | Eq -> narrow l r
  | Ne ->
    match r.min, r.max with
    | Some c1, Some c2 ->
      if Z.equal c1 c2 then
        let check_min =
          match l.min with
          | Some lm ->
            if Z.equal lm c1 then
              narrow l (inject_range (Some (Z.succ c1)) None)
            else Value l
          | None -> Value l
        in
        match check_min with
        | Bottom -> Bottom
        | Value l' ->
          match l'.max with
          | Some lx ->
            if Z.equal lx c1 then
              narrow l' (inject_range None (Some (Z.pred c1)))
            else Value l'
          | None -> Value l'
      else Value l
    | _ -> Value l
(*@ res = backward_comp_left op l r
      requires wf l /\ wf r
      ensures  wf_or_bottom res
      ensures  forall x y: int. gamma l x -> gamma r y -> eval_rel op x y ->
                 gamma_or_bottom res x *)

(* ---- Backward multiplication (fixed straddling-zero branch) ---- *)

let infty_lt0 o =
  match o with
  | None -> true
  | Some a -> Z.lt a Z.zero
(*@ r = infty_lt0 o
      ensures r <-> (match o with None -> true | Some a -> a < 0) *)

(*@ function infty_div_spec (a: int option) (b: int option) : int option =
      match a with
      | None -> None
      | Some av ->
        match b with
        | None -> Some 0
        | Some bv -> Some (Z.ediv_z av bv) *)

let infty_div a b =
  match a with
  | None -> None
  | Some av ->
    match b with
    | None -> Some Z.zero
    | Some bv -> Some (Z.ediv av bv)
(*@ r = infty_div a b
      requires match b with None -> true | Some bv -> bv > 0
      ensures  r = infty_div_spec a b *)

let[@ghost] bwd_mult_pos_bounds (x : Z.t) (d : Z.t) (bound : Z.t) =
  let q = Z.ediv bound d in
  if Z.geq (Z.mul x d) bound then (
    if Z.lt x q then (
      check_true (Z.leq x (Z.pred q));
      check_true (Z.leq (Z.mul x d) (Z.mul (Z.pred q) d))
    ) else ()
  ) else ();
  if Z.leq (Z.mul x d) bound then (
    if Z.gt x q then (
      check_true (Z.geq x (Z.succ q));
      check_true (Z.geq (Z.mul x d) (Z.mul (Z.succ q) d))
    ) else ()
  ) else ()
(*@ bwd_mult_pos_bounds x d bound
      requires d >= 1
      ensures  (x * d >= bound -> Z.ediv_z bound d <= x) /\
               (x * d <= bound -> x <= Z.ediv_z bound d) *)

let[@ghost] bwd_mult_pos_sign (x : Z.t) (y : Z.t) (lo : Z.t) (hi : Z.t) =
  if Z.geq x Z.zero then (
    check_true (Z.leq (Z.mul x lo) (Z.mul x y));
    check_true (Z.leq (Z.mul x y) (Z.mul x hi))
  ) else (
    mul_le_compat_neg lo y x;
    mul_le_compat_neg y hi x
  )
(*@ bwd_mult_pos_sign x y lo hi
      requires 1 <= lo <= y <= hi
      ensures  (x >= 0 -> x * lo <= x * y <= x * hi) /\
               (x < 0 -> x * hi <= x * y <= x * lo) *)

let[@ghost] bwd_mult_pos_order (min_res : Z.t) (max_res : Z.t) (lo : Z.t) (hi : Z.t) =
  if Z.lt min_res Z.zero then (
    if Z.lt max_res Z.zero then (
      ediv_mono_a_pos min_res max_res lo;
      ediv_mono_b_pos_neg max_res lo hi;
      check_true (Z.lt (Z.ediv min_res lo) Z.zero)
    ) else (
      check_true (Z.lt (Z.ediv min_res lo) Z.zero);
      check_true (Z.geq (Z.ediv max_res lo) Z.zero)
    )
  ) else (
    ediv_mono_b_pos_nonneg min_res lo hi;
    ediv_mono_a_pos min_res max_res lo;
    check_true (Z.geq (Z.ediv max_res lo) Z.zero)
  )
(*@ bwd_mult_pos_order min_res max_res lo hi
      requires min_res <= max_res /\ 1 <= lo <= hi
      ensures  (min_res < 0 /\ max_res < 0 -> Z.ediv_z min_res lo <= Z.ediv_z max_res hi /\ Z.ediv_z min_res lo <= 0) /\
               (min_res < 0 /\ max_res >= 0 -> Z.ediv_z min_res lo <= Z.ediv_z max_res lo) /\
               (min_res >= 0 -> Z.ediv_z min_res hi <= Z.ediv_z max_res lo /\ 0 <= Z.ediv_z max_res lo) *)

(*@ function bwd_pos_min (min_right: int) (max_right: int option) (res_min: int option) : int option =
      match res_min with
      | None -> None
      | Some a ->
        if a < 0 then Some (Z.ediv_z a min_right)
        else match max_right with
             | None -> Some 0
             | Some hi -> Some (Z.ediv_z a hi) *)

(*@ function bwd_pos_max (min_right: int) (max_right: int option) (res_max: int option) : int option =
      match res_max with
      | None -> None
      | Some b ->
        if b < 0 then
          match max_right with
          | None -> Some 0
          | Some hi -> Some (Z.ediv_z b hi)
        else Some (Z.ediv_z b min_right) *)

let[@ghost] bwd_mult_pos_wf (min_right : Z.t) (max_right : Z.t option)
    (res : itv) (min_left : Z.t option) (max_left : Z.t option) =
  ignore min_left; ignore max_left;
  match res.min, res.max with
  | Some a, Some b ->
    (match max_right with
     | Some hi -> bwd_mult_pos_order a b min_right hi
     | None -> bwd_mult_pos_order a b min_right min_right)
  | _ -> ()
(*@ bwd_mult_pos_wf min_right max_right res min_left max_left
      requires wf res /\ min_right >= 1
      requires match max_right with None -> true | Some hi -> min_right <= hi
      requires min_left = bwd_pos_min min_right max_right res.min
      requires max_left = bwd_pos_max min_right max_right res.max
      ensures  match min_left, max_left with Some mn, Some mx -> mn <= mx | _ -> true *)

let[@lemma] bwd_mult_pos_gamma_pt (min_right : Z.t) (max_right : Z.t option)
    (res : itv) (x : Z.t) (y : Z.t) =
  (match res.min with
   | None -> ()
   | Some a ->
     if Z.lt a Z.zero then (
       if Z.geq x Z.zero then check_true (Z.lt (Z.ediv a min_right) Z.zero)
       else (
         bwd_mult_pos_sign x y min_right y;
         bwd_mult_pos_bounds x min_right a
       )
     ) else (
       if Z.lt x Z.zero then check_true (Z.lt (Z.mul x y) Z.zero) else ();
       match max_right with
       | None -> ()
       | Some hi ->
         bwd_mult_pos_sign x y min_right hi;
         bwd_mult_pos_bounds x hi a
     ));
  (match res.max with
   | None -> ()
   | Some b ->
     if Z.lt b Z.zero then (
       if Z.geq x Z.zero then check_true (Z.geq (Z.mul x y) Z.zero) else ();
       match max_right with
       | None -> ()
       | Some hi ->
         bwd_mult_pos_sign x y min_right hi;
         bwd_mult_pos_bounds x hi b
     ) else (
       if Z.lt x Z.zero then check_true (Z.geq (Z.ediv b min_right) Z.zero)
       else (
         bwd_mult_pos_sign x y min_right y;
         bwd_mult_pos_bounds x min_right b
       )
     ))
(*@ bwd_mult_pos_gamma_pt min_right max_right res x y
      requires wf res /\ min_right >= 1 /\ min_right <= y
      requires match max_right with None -> true | Some hi -> y <= hi
      requires gamma res (x * y)
      ensures  (match bwd_pos_min min_right max_right res.min with None -> true | Some mn -> mn <= x) /\
               (match bwd_pos_max min_right max_right res.max with None -> true | Some mx -> x <= mx) *)

let[@ghost] bwd_mult_pos_gamma (min_right : Z.t) (max_right : Z.t option) (res : itv) =
  ignore min_right; ignore max_right; ignore res
(*@ bwd_mult_pos_gamma min_right max_right res
      requires wf res /\ min_right >= 1
      requires match max_right with None -> true | Some hi -> min_right <= hi
      ensures  forall x y: int.
                 min_right <= y ->
                 (match max_right with None -> true | Some hi -> y <= hi) ->
                 gamma res (x * y) ->
                 (match bwd_pos_min min_right max_right res.min with None -> true | Some mn -> mn <= x) /\
                 (match bwd_pos_max min_right max_right res.max with None -> true | Some mx -> x <= mx) *)

let inject_range_exact min max =
  { min; max; rem = Z.zero; modu = Z.one }
(*@ r = inject_range_exact min max
      requires match min, max with Some mn, Some mx -> mn <= mx | _ -> true
      ensures  wf r
      ensures  r.min = min /\ r.max = max /\ r.rem = 0 /\ r.modu = 1
      ensures  forall x: int. gamma r x <->
                 ((match min with None -> true | Some mn -> mn <= x) /\
                  (match max with None -> true | Some mx -> x <= mx)) *)

let backward_mult_pos_left_exact min_right max_right res =
  let min_res = res.min in
  let max_res = res.max in
  let min_div = if infty_lt0 min_res then Some min_right else max_right in
  let max_div = if infty_lt0 max_res then max_right else Some min_right in
  let min_left = infty_div min_res min_div in
  let max_left = infty_div max_res max_div in
  bwd_mult_pos_wf min_right max_right res min_left max_left;
  bwd_mult_pos_gamma min_right max_right res;
  inject_range_exact min_left max_left
(*@ r = backward_mult_pos_left_exact min_right max_right res
      requires wf res
      requires min_right >= 1
      requires match max_right with None -> true | Some b -> min_right <= b
      ensures  wf r
      ensures  r.modu = 1 /\ r.rem = 0
      ensures  r.min = bwd_pos_min min_right max_right res.min
      ensures  r.max = bwd_pos_max min_right max_right res.max
      ensures  forall x y: int.
                 min_right <= y ->
                 (match max_right with None -> true | Some b -> y <= b) ->
                 gamma res (x * y) ->
                 gamma r x *)

let backward_mult_pos_left min_right max_right res =
  backward_mult_pos_left_exact min_right max_right res
(*@ r = backward_mult_pos_left min_right max_right res
      requires wf res
      requires min_right >= 1
      requires match max_right with None -> true | Some b -> min_right <= b
      ensures  wf r
      ensures  forall x y: int.
                 min_right <= y ->
                 (match max_right with None -> true | Some b -> y <= b) ->
                 gamma res (x * y) ->
                 gamma r x *)

(*@ function neg_opt (o: int option) : int option =
      match o with None -> None | Some a -> Some (-a) *)

let[@lemma] bwd_mult_neg_gamma_pt (min_right : Z.t option) (max_right : Z.t)
    (res : itv) (nres : itv) (r : itv) (x : Z.t) (y : Z.t) =
  let neg_min =
    match min_right with
    | None -> None
    | Some a -> Some (Z.neg a)
  in
  neg_gamma_pt res nres (Z.mul x y);
  check_true (Z.equal (Z.mul x (Z.neg y)) (Z.neg (Z.mul x y)));
  bwd_mult_pos_gamma_pt (Z.neg max_right) neg_min nres x (Z.neg y);
  ignore r
(*@ bwd_mult_neg_gamma_pt min_right max_right res nres r x y
      requires wf res /\ wf nres /\ max_right <= -1
      requires nres.modu = res.modu /\ nres.rem = Z.erem_z (-res.rem) res.modu
      requires nres.min = neg_opt res.max /\ nres.max = neg_opt res.min
      requires (match min_right with None -> true | Some a -> a <= y) /\ y <= max_right
      requires gamma res (x * y)
      requires r.modu = 1 /\ r.rem = 0
      requires r.min = bwd_pos_min (-max_right) (neg_opt min_right) nres.min
      requires r.max = bwd_pos_max (-max_right) (neg_opt min_right) nres.max
      ensures  gamma r x *)

let[@ghost] bwd_mult_neg_gamma (min_right : Z.t option) (max_right : Z.t)
    (res : itv) (nres : itv) (r : itv) =
  ignore min_right; ignore max_right; ignore res; ignore nres; ignore r
(*@ bwd_mult_neg_gamma min_right max_right res nres r
      requires wf res /\ wf nres /\ max_right <= -1
      requires nres.modu = res.modu /\ nres.rem = Z.erem_z (-res.rem) res.modu
      requires nres.min = neg_opt res.max /\ nres.max = neg_opt res.min
      requires r.modu = 1 /\ r.rem = 0
      requires r.min = bwd_pos_min (-max_right) (neg_opt min_right) nres.min
      requires r.max = bwd_pos_max (-max_right) (neg_opt min_right) nres.max
      ensures  forall x y: int.
                 (match min_right with None -> true | Some a -> a <= y) ->
                 y <= max_right ->
                 gamma res (x * y) ->
                 gamma r x *)

let backward_mult_neg_left min_right max_right res =
  let neg_min =
    match min_right with
    | None -> None
    | Some a -> Some (Z.neg a)
  in
  let nres = neg res in
  let r = backward_mult_pos_left_exact (Z.neg max_right) neg_min nres in
  bwd_mult_neg_gamma min_right max_right res nres r;
  r
(*@ r = backward_mult_neg_left min_right max_right res
      requires wf res
      requires max_right <= -1
      requires match min_right with None -> true | Some a -> a <= max_right
      ensures  wf r
      ensures  forall x y: int.
                 (match min_right with None -> true | Some a -> a <= y) ->
                 y <= max_right ->
                 gamma res (x * y) ->
                 gamma r x *)

let[@lemma] bwd_mult_nonzero_y (res : itv) (x : Z.t) (y : Z.t) =
  ignore res;
  if Z.equal y Z.zero then check_true (Z.equal (Z.mul x y) Z.zero) else ()
(*@ bwd_mult_nonzero_y res x y
      requires wf res /\ not (gamma res 0) /\ gamma res (x * y)
      ensures  y <> 0 *)

let backward_mult_straddling_left mn mx res =
  if mem Z.zero res then Value None
  else
    Value
      (Some
         (join
            (backward_mult_pos_left Z.one mx res)
            (backward_mult_neg_left mn Z.minus_one res)))
(*@ r = backward_mult_straddling_left mn mx res
      requires wf res
      requires match mn with None -> true | Some a -> a <= -1
      requires match mx with None -> true | Some b -> 1 <= b
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int.
                 (match mn with None -> true | Some a -> a <= y) ->
                 (match mx with None -> true | Some b -> y <= b) ->
                 gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)

let bwd_mult_bounded a b res =
  if Z.equal a Z.zero && Z.equal b Z.zero then
    if mem Z.zero res then Value None else Bottom
  else if Z.gt a Z.zero then
    Value (Some (backward_mult_pos_left a (Some b) res))
  else if Z.geq a Z.zero then
    if mem Z.zero res then Value None
    else Value (Some (backward_mult_pos_left Z.one (Some b) res))
  else if Z.lt b Z.zero then
    Value (Some (backward_mult_neg_left (Some a) b res))
  else if Z.equal b Z.zero then
    if mem Z.zero res then Value None
    else Value (Some (backward_mult_neg_left (Some a) Z.minus_one res))
  else backward_mult_straddling_left (Some a) (Some b) res
(*@ r = bwd_mult_bounded a b res
      requires wf res /\ a <= b
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int. a <= y <= b -> gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)

let bwd_mult_lower_only a res =
  if Z.gt a Z.zero then
    Value (Some (backward_mult_pos_left a None res))
  else if Z.geq a Z.zero then
    if mem Z.zero res then Value None
    else Value (Some (backward_mult_pos_left Z.one None res))
  else backward_mult_straddling_left (Some a) None res
(*@ r = bwd_mult_lower_only a res
      requires wf res
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int. a <= y -> gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)

let bwd_mult_upper_only b res =
  if Z.lt b Z.zero then
    Value (Some (backward_mult_neg_left None b res))
  else if Z.equal b Z.zero then
    if mem Z.zero res then Value None
    else Value (Some (backward_mult_neg_left None Z.minus_one res))
  else backward_mult_straddling_left None (Some b) res
(*@ r = bwd_mult_upper_only b res
      requires wf res
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int. y <= b -> gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)

let backward_mult_int_left right res =
  match right.min, right.max with
  | None, None -> Value None
  | Some a, Some b -> bwd_mult_bounded a b res
  | Some a, None -> bwd_mult_lower_only a res
  | None, Some b -> bwd_mult_upper_only b res
(*@ r = backward_mult_int_left right res
      requires wf right /\ wf res
      ensures  wf_opt_or_bottom r
      ensures  forall x y: int. gamma right y -> gamma res (x * y) ->
                 gamma_opt_or_bottom r x *)

(* ---- Milestone 2: Bitwise and shift transfer functions ---- *)

let[@lemma] rec pow2_spec_eq_z (k : Z.t) =
  if Z.leq k Z.zero then ()
  else pow2_spec_eq_z (Z.pred k)
(*@ pow2_spec_eq_z k
      requires k >= 0
      variant  k
      ensures  pow2_spec k = Z.pow2_z k /\ pow2_spec k >= 1 /\ Z.pow2_z k >= 1 *)

(*@ lemma ediv_by_1:
      forall x: int. Z.ediv_z x 1 = x *)

let[@lemma] rec pow2_mono (a : Z.t) (b : Z.t) =
  if Z.leq b a then ()
  else (
    pow2_mono a (Z.pred b);
    pow2_spec_eq_z (Z.pred b)
  )
(*@ pow2_mono a b
      requires 0 <= a <= b
      variant  b - a
      ensures  pow2_spec a <= pow2_spec b *)

let[@lemma] rec pow2_add_z (a : Z.t) (b : Z.t) =
  if Z.leq a Z.zero then ()
  else pow2_add_z (Z.pred a) b
(*@ pow2_add_z a b
      requires a >= 0 /\ b >= 0
      variant  a
      ensures  pow2_spec (a + b) = pow2_spec a * pow2_spec b *)

let[@lemma] pow2_divides (a : Z.t) (b : Z.t) =
  pow2_spec_eq_z a;
  pow2_spec_eq_z (Z.sub b a);
  pow2_add_z a (Z.sub b a);
  erem_mul_zero (pow2_z (Z.sub b a)) (pow2_z a)
(*@ pow2_divides a b
      requires 0 <= a <= b
      ensures  Z.erem_z (pow2_spec b) (pow2_spec a) = 0 *)

let rec pow2_above_aux (n : Z.t) (k : Z.t) (p : Z.t) =
  if Z.lt n p then (k, p)
  else pow2_above_aux n (Z.succ k) (Z.add p p)
(*@ rk, rp = pow2_above_aux n k p
      requires n >= 0 /\ k >= 0 /\ p = Z.pow2_z k /\ p >= 1
      variant  n - p + 1
      ensures  rk >= 0 /\ rp = Z.pow2_z rk /\ rp >= 1 /\ n < rp *)

let pow2_above n = pow2_above_aux n Z.zero Z.one
(*@ rk, rp = pow2_above n
      requires n >= 0
      ensures  rk >= 0 /\ rp = Z.pow2_z rk /\ rp >= 1 /\ n < rp *)

let shift_cap : Z.t =
  let two = Z.succ Z.one in
  let four = Z.add two two in
  let eight = Z.add four four in
  pow2_z eight
(*@ lemma shift_cap_pos: shift_cap >= 1 *)

(* 1. Bitwise signed NOT: ~x = -x - 1 *)
let bitwise_signed_not t =
  let nt = neg t in
  let mn_new =
    match nt.min with
    | None -> None
    | Some mn -> Some (Z.add Z.minus_one mn)
  in
  let mx_new =
    match nt.max with
    | None -> None
    | Some mx -> Some (Z.add Z.minus_one mx)
  in
  let r_new = Z.erem (Z.add Z.minus_one nt.rem) nt.modu in
  let res = { min = mn_new; max = mx_new; rem = r_new; modu = nt.modu } in
  add_singleton_wf Z.minus_one nt res;
  add_singleton_gamma Z.minus_one nt res;
  res
(*@ r = bitwise_signed_not t
      requires wf t
      ensures  wf r
      ensures  match t.max with None -> r.min = None | Some mx -> r.min = Some (-mx - 1)
      ensures  match t.min with None -> r.max = None | Some mn -> r.max = Some (-mn - 1)
      ensures  forall x: int. gamma t x -> gamma r (Z.lnot_z x) *)

(* 2. Bitwise unsigned NOT (size >= 1): (~x) mod 2^size *)
let bitwise_unsigned_not size t =
  cast size false (bitwise_signed_not t)
(*@ r = bitwise_unsigned_not size t
      requires wf t /\ size >= 1
      ensures  wf r
      ensures  forall x: int. gamma t x -> gamma r (cast_val size false (Z.lnot_z x)) *)

(* Sign-partition helpers with explicit bound postconditions *)
let clamp_nonneg a =
  match a.min with
  | Some mn ->
    if Z.geq mn Z.zero then Value a
    else
      (match a.max with
       | None -> Value (inject_range_exact (Some Z.zero) None)
       | Some mx ->
         if Z.geq mx Z.zero then Value (inject_range_exact (Some Z.zero) (Some mx))
         else Bottom)
  | None ->
    (match a.max with
     | None -> Value (inject_range_exact (Some Z.zero) None)
     | Some mx ->
       if Z.geq mx Z.zero then Value (inject_range_exact (Some Z.zero) (Some mx))
       else Bottom)
(*@ r = clamp_nonneg a
      requires wf a
      ensures  wf_or_bottom r
      ensures  match r with Bottom -> true | Value b -> match b.min with Some mn -> mn >= 0 | None -> false
      ensures  forall x: int. gamma a x -> x >= 0 -> gamma_or_bottom r x *)

let narrow_nonneg t =
  match narrow t (inject_range (Some Z.zero) None) with
  | Bottom -> Bottom
  | Value a -> clamp_nonneg a
(*@ r = narrow_nonneg t
      requires wf t
      ensures  wf_or_bottom r
      ensures  match r with Bottom -> true | Value a -> match a.min with Some mn -> mn >= 0 | None -> false
      ensures  match r with
               | Bottom -> forall x: int. gamma t x -> x < 0
               | Value a -> forall x: int. gamma t x -> x >= 0 -> gamma a x
      ensures  forall x: int. gamma t x -> x >= 0 -> gamma_or_bottom r x *)

let clamp_neg a =
  match a.max with
  | Some mx ->
    if Z.leq mx Z.minus_one then Value a
    else
      (match a.min with
       | None -> Value (inject_range_exact None (Some Z.minus_one))
       | Some mn ->
         if Z.leq mn Z.minus_one then Value (inject_range_exact (Some mn) (Some Z.minus_one))
         else Bottom)
  | None ->
    (match a.min with
     | None -> Value (inject_range_exact None (Some Z.minus_one))
     | Some mn ->
       if Z.leq mn Z.minus_one then Value (inject_range_exact (Some mn) (Some Z.minus_one))
       else Bottom)
(*@ r = clamp_neg a
      requires wf a
      ensures  wf_or_bottom r
      ensures  match r with Bottom -> true | Value b -> match b.max with Some mx -> mx <= -1 | None -> false
      ensures  forall x: int. gamma a x -> x <= -1 -> gamma_or_bottom r x *)

let narrow_neg t =
  match narrow t (inject_range None (Some Z.minus_one)) with
  | Bottom -> Bottom
  | Value a -> clamp_neg a
(*@ r = narrow_neg t
      requires wf t
      ensures  wf_or_bottom r
      ensures  match r with Bottom -> true | Value a -> match a.max with Some mx -> mx <= -1 | None -> false
      ensures  forall x: int. gamma t x -> x <= -1 -> gamma_or_bottom r x *)

(* 3. Bitwise AND over all Z (exact singletons + 4 sign quadrants) *)

let opt_min_bound b1 b2 =
  match b1, b2 with
  | Some a, Some b -> Some (Z.min a b)
  | Some a, None -> Some a
  | None, Some b -> Some b
  | None, None -> None
(*@ r = opt_min_bound b1 b2
      ensures match r with
              | None -> b1 = None /\ b2 = None
              | Some m ->
                (match b1 with None -> true | Some a -> m <= a) /\
                (match b2 with None -> true | Some b -> m <= b) /\
                ((match b1 with None -> false | Some a -> m = a) \/
                 (match b2 with None -> false | Some b -> m = b)) *)

let bitwise_and_pos_pos t1 t2 =
  inject_range (Some Z.zero) (opt_min_bound t1.max t2.max)
(*@ r = bitwise_and_pos_pos t1 t2
      requires wf t1 /\ wf t2
      requires match t1.min with Some mn -> mn >= 0 | None -> false
      requires match t2.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logand_z x y) *)

let bitwise_and_pos_any (t1 : itv) (t2 : itv) =
  ignore t2;
  inject_range (Some Z.zero) t1.max
(*@ r = bitwise_and_pos_any t1 t2
      requires wf t1 /\ wf t2
      requires match t1.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logand_z x y) *)

let bitwise_and_any_pos (t1 : itv) (t2 : itv) =
  ignore t1;
  inject_range (Some Z.zero) t2.max
(*@ r = bitwise_and_any_pos t1 t2
      requires wf t1 /\ wf t2
      requires match t2.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logand_z x y) *)

let[@lemma] logand_neg_quad_pt (a1 : Z.t) (b1 : Z.t) (a2 : Z.t) (b2 : Z.t)
    (k : Z.t) (p : Z.t) (x : Z.t) (y : Z.t) =
  ignore a1; ignore b1; ignore a2; ignore b2; ignore k; ignore p; ignore x; ignore y
(*@ logand_neg_quad_pt a1 b1 a2 b2 k p x y
      requires a1 <= x <= b1 /\ b1 <= -1
      requires a2 <= y <= b2 /\ b2 <= -1
      requires k >= 0 /\ p = Z.pow2_z k /\ (-a1 - 1) < p /\ (-a2 - 1) < p
      ensures  -p <= Z.logand_z x y /\ Z.logand_z x y <= b1 /\ Z.logand_z x y <= b2 *)

let bitwise_and_neg_neg t1 t2 =
  let mx = opt_min_bound t1.max t2.max in
  match t1.min, t2.min with
  | Some a1, Some a2 ->
    let u1 = Z.neg (Z.succ a1) in
    let u2 = Z.neg (Z.succ a2) in
    let k, p = pow2_above (Z.max u1 u2) in
    ignore k;
    inject_range (Some (Z.neg p)) mx
  | _ -> inject_range None mx
(*@ r = bitwise_and_neg_neg t1 t2
      requires wf t1 /\ wf t2
      requires match t1.max with Some b1 -> b1 <= -1 | None -> false
      requires match t2.max with Some b2 -> b2 <= -1 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logand_z x y) *)

let quad_and_pp o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_and_pos_pos a b)
  | _ -> Bottom
(*@ r = quad_and_pp o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logand_z x y) *)

let quad_and_pn o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_and_pos_any a b)
  | _ -> Bottom
(*@ r = quad_and_pn o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logand_z x y) *)

let quad_and_np o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_and_any_pos a b)
  | _ -> Bottom
(*@ r = quad_and_np o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o2 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logand_z x y) *)

let quad_and_nn o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_and_neg_neg a b)
  | _ -> Bottom
(*@ r = quad_and_nn o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logand_z x y) *)

let singleton_val t =
  match t.min, t.max with
  | Some mn, Some mx -> if Z.equal mn mx then Some mn else None
  | _ -> None
(*@ r = singleton_val t
      requires wf t
      ensures  match r with
               | None -> true
               | Some v -> forall x: int. gamma t x -> x = v *)

let bitwise_and t1 t2 =
  match singleton_val t1, singleton_val t2 with
  | Some a, Some b -> inject_singleton (Z.logand a b)
  | _ ->
    let t1_neg = narrow_neg t1 in
    let t1_pos = narrow_nonneg t1 in
    let t2_neg = narrow_neg t2 in
    let t2_pos = narrow_nonneg t2 in
    let q_p = bottom_join (quad_and_pp t1_pos t2_pos) (quad_and_pn t1_pos t2_neg) in
    let q_n = bottom_join (quad_and_np t1_neg t2_pos) (quad_and_nn t1_neg t2_neg) in
    match bottom_join q_p q_n with
    | Bottom -> top
    | Value r -> r
(*@ r = bitwise_and t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logand_z x y) *)

(* 4. Bitwise OR over all Z (De Morgan via bitwise_signed_not + bitwise_and) *)
let bitwise_or t1 t2 =
  bitwise_signed_not (bitwise_and (bitwise_signed_not t1) (bitwise_signed_not t2))
(*@ r = bitwise_or t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logor_z x y) *)

(* 5. Bitwise XOR over all Z (exact singletons + 4 sign quadrants) *)

let[@lemma] logxor_pos_quad_pt (b1 : Z.t) (b2 : Z.t) (k : Z.t) (p : Z.t) (x : Z.t) (y : Z.t) =
  ignore b1; ignore b2; ignore k; ignore p; ignore x; ignore y
(*@ logxor_pos_quad_pt b1 b2 k p x y
      requires 0 <= x <= b1 /\ 0 <= y <= b2
      requires k >= 0 /\ p = Z.pow2_z k /\ b1 < p /\ b2 < p
      ensures  0 <= Z.logxor_z x y <= p - 1 *)

let[@lemma] logxor_lnot_ids (x : Z.t) (y : Z.t) =
  ignore x; ignore y
(*@ logxor_lnot_ids x y
      ensures Z.logxor_z (Z.lnot_z x) (Z.lnot_z y) = Z.logxor_z x y /\
              Z.lnot_z (Z.logxor_z (Z.lnot_z x) y) = Z.logxor_z x y /\
              Z.lnot_z (Z.logxor_z x (Z.lnot_z y)) = Z.logxor_z x y *)

let bitwise_xor_nonneg t1 t2 =
  match t1.max, t2.max with
  | Some b1, Some b2 ->
    let k, p = pow2_above (Z.max b1 b2) in
    ignore k;
    inject_range (Some Z.zero) (Some (Z.pred p))
  | _ -> inject_range (Some Z.zero) None
(*@ r = bitwise_xor_nonneg t1 t2
      requires wf t1 /\ wf t2
      requires match t1.min with Some mn -> mn >= 0 | None -> false
      requires match t2.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logxor_z x y) *)

let bitwise_xor_neg_neg t1 t2 =
  bitwise_xor_nonneg (bitwise_signed_not t1) (bitwise_signed_not t2)
(*@ r = bitwise_xor_neg_neg t1 t2
      requires wf t1 /\ wf t2
      requires match t1.max with Some b1 -> b1 <= -1 | None -> false
      requires match t2.max with Some b2 -> b2 <= -1 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logxor_z x y) *)

let bitwise_xor_neg_pos t1 t2 =
  bitwise_signed_not (bitwise_xor_nonneg (bitwise_signed_not t1) t2)
(*@ r = bitwise_xor_neg_pos t1 t2
      requires wf t1 /\ wf t2
      requires match t1.max with Some b1 -> b1 <= -1 | None -> false
      requires match t2.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logxor_z x y) *)

let bitwise_xor_pos_neg t1 t2 =
  bitwise_signed_not (bitwise_xor_nonneg t1 (bitwise_signed_not t2))
(*@ r = bitwise_xor_pos_neg t1 t2
      requires wf t1 /\ wf t2
      requires match t1.min with Some mn -> mn >= 0 | None -> false
      requires match t2.max with Some b2 -> b2 <= -1 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logxor_z x y) *)

let quad_xor_pp o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_xor_nonneg a b)
  | _ -> Bottom
(*@ r = quad_xor_pp o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logxor_z x y) *)

let quad_xor_pn o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_xor_pos_neg a b)
  | _ -> Bottom
(*@ r = quad_xor_pn o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logxor_z x y) *)

let quad_xor_np o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_xor_neg_pos a b)
  | _ -> Bottom
(*@ r = quad_xor_np o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.min with Some b -> b >= 0 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logxor_z x y) *)

let quad_xor_nn o1 o2 =
  match o1, o2 with
  | Value a, Value b -> Value (bitwise_xor_neg_neg a b)
  | _ -> Bottom
(*@ r = quad_xor_nn o1 o2
      requires wf_or_bottom o1 /\ wf_or_bottom o2
      requires match o1 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      requires match o2 with Bottom -> true | Value a -> match a.max with Some b -> b <= -1 | None -> false
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma_or_bottom o1 x -> gamma_or_bottom o2 y ->
                 gamma_or_bottom r (Z.logxor_z x y) *)

let bitwise_xor t1 t2 =
  match singleton_val t1, singleton_val t2 with
  | Some a, Some b -> inject_singleton (Z.logxor a b)
  | _ ->
    let t1_neg = narrow_neg t1 in
    let t1_pos = narrow_nonneg t1 in
    let t2_neg = narrow_neg t2 in
    let t2_pos = narrow_nonneg t2 in
    let q_p = bottom_join (quad_xor_pp t1_pos t2_pos) (quad_xor_pn t1_pos t2_neg) in
    let q_n = bottom_join (quad_xor_np t1_neg t2_pos) (quad_xor_nn t1_neg t2_neg) in
    match bottom_join q_p q_n with
    | Bottom -> top
    | Value r -> r
(*@ r = bitwise_xor t1 t2
      requires wf t1 /\ wf t2
      ensures  wf r
      ensures  forall x y: int. gamma t1 x -> gamma t2 y -> gamma r (Z.logxor_z x y) *)

(* 6. Shift left (filters negative shifts, OOM-safe cap at shift_cap = 256) *)

let make_pow2_factor_bounded (ymin : Z.t) (ymax : Z.t) =
  let fmin = pow2_z ymin in
  let fmax = pow2_z ymax in
  { min = Some fmin; max = Some fmax; rem = Z.zero; modu = fmin }
(*@ r = make_pow2_factor_bounded ymin ymax
      requires 0 <= ymin <= ymax
      ensures  wf r
      ensures  forall y: int. ymin <= y <= ymax -> gamma r (pow2_spec y) *)

let make_pow2_factor_unbounded (ymin : Z.t) =
  let fmin = pow2_z ymin in
  { min = Some fmin; max = None; rem = Z.zero; modu = fmin }
(*@ r = make_pow2_factor_unbounded ymin
      requires 0 <= ymin
      ensures  wf r
      ensures  forall y: int. ymin <= y -> gamma r (pow2_spec y) *)

(*@ function shl_z (x y: int) : int = x * pow2_spec y *)

let shift_left_nonneg lhs y_pos =
  match y_pos.min with
  | None -> mul lhs (inject_range (Some Z.one) None)
  | Some ymin ->
    if Z.leq ymin shift_cap then
      match y_pos.max with
      | Some ymax ->
        if Z.equal ymin ymax then
          scale (pow2_z ymin) lhs
        else if Z.leq ymax shift_cap then
          mul lhs (make_pow2_factor_bounded ymin ymax)
        else
          mul lhs (make_pow2_factor_unbounded ymin)
      | None ->
        mul lhs (make_pow2_factor_unbounded ymin)
    else
      mul lhs (inject_range (Some Z.one) None)
(*@ r = shift_left_nonneg lhs y_pos
      requires wf lhs /\ wf y_pos
      requires match y_pos.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma lhs x -> gamma y_pos y ->
                 gamma r (shl_z x y) *)

let shift_left lhs rhs =
  match narrow_nonneg rhs with
  | Bottom -> Bottom
  | Value y_pos -> Value (shift_left_nonneg lhs y_pos)
(*@ r = shift_left lhs rhs
      requires wf lhs /\ wf rhs
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma lhs x -> gamma rhs y -> y >= 0 ->
                 gamma_or_bottom r (shl_z x y) *)

(* 7. Arithmetic shift right (floor(x / 2^y) = ediv_z x (pow2_spec y) for y >= 0) *)

let[@lemma] shift_right_lo_nonneg (x : Z.t) (d : Z.t) (dmax : Z.t) (xmin : Z.t) =
  ediv_mono_a_pos xmin x d;
  ediv_mono_b_pos_nonneg xmin d dmax
(*@ shift_right_lo_nonneg x d dmax xmin
      requires 0 <= xmin <= x /\ 1 <= d <= dmax
      ensures  Z.ediv_z xmin dmax <= Z.ediv_z x d *)

let[@lemma] shift_right_lo_neg (x : Z.t) (d : Z.t) (dmin : Z.t) (xmin : Z.t) =
  ediv_mono_a_pos xmin x d;
  ediv_mono_b_pos_neg xmin dmin d
(*@ shift_right_lo_neg x d dmin xmin
      requires xmin <= x /\ xmin < 0 /\ 1 <= dmin <= d
      ensures  Z.ediv_z xmin dmin <= Z.ediv_z x d *)

let[@lemma] shift_right_hi_nonneg (x : Z.t) (d : Z.t) (dmin : Z.t) (xmax : Z.t) =
  ediv_mono_a_pos x xmax d;
  ediv_mono_b_pos_nonneg xmax dmin d
(*@ shift_right_hi_nonneg x d dmin xmax
      requires x <= xmax /\ xmax >= 0 /\ 1 <= dmin <= d
      ensures  Z.ediv_z x d <= Z.ediv_z xmax dmin *)

let[@lemma] shift_right_hi_neg (x : Z.t) (d : Z.t) (dmax : Z.t) (xmax : Z.t) =
  ediv_mono_a_pos x xmax d;
  ediv_mono_b_pos_neg xmax d dmax
(*@ shift_right_hi_neg x d dmax xmax
      requires x <= xmax < 0 /\ 1 <= d <= dmax
      ensures  Z.ediv_z x d <= Z.ediv_z xmax dmax *)

let[@lemma] shift_right_order_pt (xmin : Z.t) (xmax : Z.t) (dmin : Z.t) (dmax : Z.t) =
  if Z.geq xmin Z.zero then (
    ediv_mono_b_pos_nonneg xmin dmin dmax;
    ediv_mono_a_pos xmin xmax dmin;
    check_true (Z.geq (Z.ediv xmax dmin) Z.zero)
  ) else if Z.geq xmax Z.zero then (
    check_true (Z.lt (Z.ediv xmin dmin) Z.zero);
    check_true (Z.geq (Z.ediv xmax dmin) Z.zero)
  ) else (
    ediv_mono_a_pos xmin xmax dmin;
    ediv_mono_b_pos_neg xmax dmin dmax;
    check_true (Z.lt (Z.ediv xmin dmin) Z.zero)
  )
(*@ shift_right_order_pt xmin xmax dmin dmax
      requires xmin <= xmax /\ 1 <= dmin <= dmax
      ensures  (xmin >= 0 -> Z.ediv_z xmin dmax <= Z.ediv_z xmax dmin /\ 0 <= Z.ediv_z xmax dmin) /\
               (xmin < 0 /\ xmax >= 0 -> Z.ediv_z xmin dmin <= Z.ediv_z xmax dmin) /\
               (xmax < 0 -> Z.ediv_z xmin dmin <= Z.ediv_z xmax dmax /\ Z.ediv_z xmin dmin <= -1) *)

let[@lemma] shift_right_unb_pt (x : Z.t) (d : Z.t) (dmin : Z.t) =
  if Z.geq x Z.zero then check_true (Z.geq (Z.ediv x d) Z.zero)
  else check_true (Z.leq (Z.ediv x d) Z.minus_one);
  if Z.geq x Z.zero then ediv_mono_b_pos_nonneg x dmin d
  else ediv_mono_b_pos_neg x dmin d
(*@ shift_right_unb_pt x d dmin
      requires 1 <= dmin <= d
      ensures  (x >= 0 -> 0 <= Z.ediv_z x d <= Z.ediv_z x dmin) /\
               (x < 0 -> Z.ediv_z x dmin <= Z.ediv_z x d <= -1) *)

let sr_lo lhs dmin dmax =
  match lhs.min with
  | None -> None
  | Some xmin ->
    if Z.geq xmin Z.zero then Some (Z.ediv xmin dmax)
    else Some (Z.ediv xmin dmin)
(*@ r = sr_lo lhs dmin dmax
      requires wf lhs /\ 1 <= dmin <= dmax
      ensures  match lhs.min, r with
               | None, None -> true
               | Some xmin, Some a -> a = (if xmin >= 0 then Z.ediv_z xmin dmax else Z.ediv_z xmin dmin)
               | _ -> false
      ensures  forall x d: int. gamma lhs x -> dmin <= d <= dmax ->
                 match r with None -> true | Some a -> a <= Z.ediv_z x d *)

let sr_hi lhs dmin dmax =
  match lhs.max with
  | None -> None
  | Some xmax ->
    if Z.geq xmax Z.zero then Some (Z.ediv xmax dmin)
    else Some (Z.ediv xmax dmax)
(*@ r = sr_hi lhs dmin dmax
      requires wf lhs /\ 1 <= dmin <= dmax
      ensures  match lhs.max, r with
               | None, None -> true
               | Some xmax, Some b -> b = (if xmax >= 0 then Z.ediv_z xmax dmin else Z.ediv_z xmax dmax)
               | _ -> false
      ensures  forall x d: int. gamma lhs x -> dmin <= d <= dmax ->
                 match r with None -> true | Some b -> Z.ediv_z x d <= b *)

let shift_right_bounded lhs dmin dmax =
  let mn = sr_lo lhs dmin dmax in
  let mx = sr_hi lhs dmin dmax in
  inject_range mn mx
(*@ r = shift_right_bounded lhs dmin dmax
      requires wf lhs /\ 1 <= dmin <= dmax
      ensures  wf r
      ensures  forall x d: int. gamma lhs x -> dmin <= d <= dmax ->
                 gamma r (Z.ediv_z x d) *)

let shift_right_unbounded lhs dmin =
  let mn =
    match lhs.min with
    | None -> None
    | Some xmin ->
      if Z.geq xmin Z.zero then Some Z.zero
      else Some (Z.ediv xmin dmin)
  in
  let mx =
    match lhs.max with
    | None -> None
    | Some xmax ->
      if Z.geq xmax Z.zero then Some (Z.ediv xmax dmin)
      else Some Z.minus_one
  in
  inject_range mn mx
(*@ r = shift_right_unbounded lhs dmin
      requires wf lhs /\ 1 <= dmin
      ensures  wf r
      ensures  forall x d: int. gamma lhs x -> dmin <= d ->
                 gamma r (Z.ediv_z x d) *)

let shift_right_nonneg lhs y_pos =
  match y_pos.min with
  | None -> shift_right_unbounded lhs Z.one
  | Some ymin ->
    if Z.leq ymin shift_cap then
      match y_pos.max with
      | Some ymax ->
        if Z.equal ymin Z.zero && Z.equal ymax Z.zero then lhs
        else if Z.leq ymax shift_cap then
          shift_right_bounded lhs (pow2_z ymin) (pow2_z ymax)
        else
          shift_right_unbounded lhs (pow2_z ymin)
      | None ->
        shift_right_unbounded lhs (pow2_z ymin)
    else
      shift_right_unbounded lhs Z.one
(*@ r = shift_right_nonneg lhs y_pos
      requires wf lhs /\ wf y_pos
      requires match y_pos.min with Some mn -> mn >= 0 | None -> false
      ensures  wf r
      ensures  forall x y: int. gamma lhs x -> gamma y_pos y ->
                 gamma r (Z.ediv_z x (pow2_spec y)) *)

let shift_right lhs rhs =
  match narrow_nonneg rhs with
  | Bottom -> Bottom
  | Value y_pos -> Value (shift_right_nonneg lhs y_pos)
(*@ r = shift_right lhs rhs
      requires wf lhs /\ wf rhs
      ensures  wf_or_bottom r
      ensures  forall x y: int. gamma lhs x -> gamma rhs y -> y >= 0 ->
                 gamma_or_bottom r (Z.ediv_z x (pow2_spec y)) *)

(* 8. Extract bits [start..stop] (0 <= start <= stop): (x >> start) mod 2^(stop - start + 1) *)

let extract_bits start stop t =
  let width = Z.succ (Z.sub stop start) in
  let shifted =
    if Z.equal start Z.zero then t
    else if Z.leq start shift_cap then
      let d = pow2_z start in
      shift_right_bounded t d d
    else
      shift_right_unbounded t Z.one
  in
  if Z.leq width shift_cap then
    cast width false shifted
  else
    inject_range (Some Z.zero) None
(*@ r = extract_bits start stop t
      requires wf t /\ 0 <= start <= stop
      ensures  wf r
      ensures  forall x: int. gamma t x ->
                 gamma r (Z.erem_z (Z.ediv_z x (pow2_spec start)) (pow2_spec (stop - start + 1))) *)
