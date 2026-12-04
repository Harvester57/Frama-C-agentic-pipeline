From Stdlib Require Import ZArith Lia Bool List.
From IvalVerified Require Import IvalSpec IvalLattice.
Open Scope Z_scope.

(** Negation. *)

Definition neg (t : itv) : itv :=
  mk_itv
    (option_map Z.opp t.(max))
    (option_map Z.opp t.(min))
    (Z.modulo (- t.(rem)) t.(modu))
    t.(modu).

Lemma mod_opp_compat : forall x r m,
  0 < m ->
  Z.modulo x m = r ->
  Z.modulo (- x) m = Z.modulo (- r) m.
Proof.
  intros x r m Hm Hxm.
  apply mod_eq_iff_divide; [exact Hm |].
  pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
  rewrite Hxm in Hdm.
  exists (- Z.div x m). lia.
Qed.

Theorem neg_wf : forall t, wf t -> wf (neg t).
Proof.
  intros [mn mx r m] [Hm [Hr [Hmn [Hmx Hord]]]].
  unfold neg, wf in *; simpl in *.
  pose proof (Z.mod_pos_bound (- r) m Hm).
  repeat split; try lia.
  - destruct mx as [b|]; simpl; [apply mod_opp_compat; assumption | exact I].
  - destruct mn as [a|]; simpl; [apply mod_opp_compat; assumption | exact I].
  - destruct mx as [b|], mn as [a|]; simpl in *; try exact I; lia.
Qed.

Theorem neg_sound : forall t,
  wf t -> forall x, gamma t x -> gamma (neg t) (- x).
Proof.
  intros [mn mx r m] [Hm _] x [Hlo [Hhi Hmod]].
  unfold neg, gamma, bound_le, bound_ge in *; simpl in *.
  repeat split.
  - destruct mx as [b|]; simpl in *; [lia | exact I].
  - destruct mn as [a|]; simpl in *; [lia | exact I].
  - apply mod_opp_compat; assumption.
Qed.

(** Absolute value. *)

Definition abs (t : itv) : itv :=
  match t.(min), t.(max) with
  | Some mn, _ =>
    if Z.geb mn 0 then t
    else
      match t.(max) with
      | Some mx =>
        if Z.leb mx 0 then neg t
        else
          let m := Z.gcd t.(modu) (t.(rem) + t.(rem)) in
          let r := Z.modulo t.(rem) m in
          mk_itv
            (Some (round_up_to_r 0 r m))
            (Some (round_down_to_r (Z.max (- mn) mx) r m))
            r m
      | None =>
        let m := Z.gcd t.(modu) (t.(rem) + t.(rem)) in
        let r := Z.modulo t.(rem) m in
        mk_itv (Some (round_up_to_r 0 r m)) None r m
      end
  | None, Some mx =>
    if Z.leb mx 0 then neg t
    else
      let m := Z.gcd t.(modu) (t.(rem) + t.(rem)) in
      let r := Z.modulo t.(rem) m in
      mk_itv (Some (round_up_to_r 0 r m)) None r m
  | None, None =>
    let m := Z.gcd t.(modu) (t.(rem) + t.(rem)) in
    let r := Z.modulo t.(rem) m in
    mk_itv (Some (round_up_to_r 0 r m)) None r m
  end.

Lemma abs_mod_neg : forall x r m,
  0 < m ->
  Z.modulo x m = r ->
  let g := Z.gcd m (r + r) in
  Z.modulo (- x) g = Z.modulo r g.
Proof.
  intros x r m Hm Hxm g.
  assert (Hg : 0 < g) by (apply gcd_pos_l; exact Hm).
  assert (Hd1 : Z.divide g m) by apply Z.gcd_divide_l.
  assert (Hd2 : Z.divide g (r + r)) by apply Z.gcd_divide_r.
  apply mod_eq_iff_divide; [exact Hg |].
  pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
  rewrite Hxm in Hdm.
  destruct Hd1 as [k1 Hk1], Hd2 as [k2 Hk2].
  exists (- Z.div x m * k1 - k2). nia.
Qed.

Lemma abs_mod_pos : forall x r m,
  0 < m ->
  Z.modulo x m = r ->
  let g := Z.gcd m (r + r) in
  Z.modulo x g = Z.modulo r g.
Proof.
  intros x r m Hm Hxm g.
  assert (Hg : 0 < g) by (apply gcd_pos_l; exact Hm).
  assert (Hd1 : Z.divide g m) by apply Z.gcd_divide_l.
  rewrite <- (mod_of_mod_divide x m g Hm Hg Hd1).
  rewrite Hxm. reflexivity.
Qed.

Theorem abs_wf : forall t, wf t -> wf (abs t).
Proof.
  intros [mn mx r m] Hwf.
  destruct Hwf as [Hm [Hr [Hmn [Hmx Hord]]]].
  unfold abs; simpl in *.
  set (g := Z.gcd m (r + r)).
  assert (Hg : 0 < g) by (apply gcd_pos_l; exact Hm).
  pose proof (Z.mod_pos_bound r g Hg) as Hrg.
  assert (Horig : wf (mk_itv mn mx r m)).
  { unfold wf; simpl. repeat split; try lia; assumption. }
  destruct mn as [a|].
  - destruct (Z.geb_spec a 0) as [Ha0 | Haneg].
    + exact Horig.
    + destruct mx as [b|].
      * destruct (Z.leb_spec b 0) as [Hb0 | Hbpos].
        -- apply neg_wf. exact Horig.
        -- unfold wf; simpl. repeat split; try lia;
             try (apply round_up_to_r_mod; assumption);
             try (apply round_down_to_r_mod; assumption).
           assert (Hmaxmod : Z.modulo (Z.max (- a) b) g = Z.modulo r g).
           { destruct (Z.max_spec (- a) b) as [[_ Heq] | [_ Heq]]; rewrite Heq.
             - apply abs_mod_pos; assumption.
             - apply abs_mod_neg; assumption. }
           assert (Hmaxpos : 0 <= Z.max (- a) b) by lia.
           pose proof (round_up_to_r_least 0 (Z.modulo r g) g (Z.max (- a) b) Hg Hrg Hmaxpos Hmaxmod).
           pose proof (round_down_to_r_id (Z.max (- a) b) (Z.modulo r g) g Hg Hrg Hmaxmod).
           lia.
      * unfold wf; simpl. repeat split; try lia.
        apply round_up_to_r_mod; assumption.
  - destruct mx as [b|].
    + destruct (Z.leb_spec b 0) as [Hb0 | Hbpos].
      * apply neg_wf. exact Horig.
      * unfold wf; simpl. repeat split; try lia.
        apply round_up_to_r_mod; assumption.
    + unfold wf; simpl. repeat split; try lia.
      apply round_up_to_r_mod; assumption.
Qed.

Theorem abs_sound : forall t,
  wf t -> forall x, gamma t x -> gamma (abs t) (Z.abs x).
Proof.
  intros [mn mx r m] Hwf x Hx.
  destruct Hwf as [Hm [Hr [Hmn [Hmx Hord]]]].
  destruct Hx as [Hlo [Hhi Hmod]]; simpl in *.
  assert (Horig : wf (mk_itv mn mx r m)).
  { unfold wf; simpl. repeat split; try lia; assumption. }
  unfold abs; simpl in *.
  set (g := Z.gcd m (r + r)).
  assert (Hg : 0 < g) by (apply gcd_pos_l; exact Hm).
  pose proof (Z.mod_pos_bound r g Hg) as Hrg.
  assert (Habs_mod : Z.modulo (Z.abs x) g = Z.modulo r g).
  { destruct (Z.abs_spec x) as [[_ Heq] | [_ Heq]]; rewrite Heq.
    - apply abs_mod_pos; assumption.
    - apply abs_mod_neg; assumption. }
  assert (Habs_ge0 : 0 <= Z.abs x) by lia.
  pose proof (round_up_to_r_least 0 (Z.modulo r g) g (Z.abs x) Hg Hrg Habs_ge0 Habs_mod) as Hrup.
  destruct mn as [a|].
  - destruct (Z.geb_spec a 0) as [Ha0 | Haneg].
    + rewrite Z.abs_eq by (unfold bound_le in Hlo; lia).
      unfold gamma; simpl. repeat split; assumption.
    + destruct mx as [b|].
      * destruct (Z.leb_spec b 0) as [Hb0 | Hbpos].
        -- rewrite Z.abs_neq by (unfold bound_ge in Hhi; lia).
           apply neg_sound; [exact Horig |].
           unfold gamma; simpl. repeat split; assumption.
        -- unfold gamma; simpl. repeat split; try assumption.
           apply round_down_to_r_greatest; try assumption.
           unfold bound_le, bound_ge in *; lia.
      * unfold gamma; simpl. repeat split; assumption.
  - destruct mx as [b|].
    + destruct (Z.leb_spec b 0) as [Hb0 | Hbpos].
      * rewrite Z.abs_neq by (unfold bound_ge in Hhi; lia).
        apply neg_sound; [exact Horig |].
        unfold gamma; simpl. repeat split; assumption.
      * unfold gamma; simpl. repeat split; assumption.
    + unfold gamma; simpl. repeat split; assumption.
Qed.

(** Add singleton integer. *)

Definition add_singleton_int (i : Z) (t : itv) : itv :=
  mk_itv
    (option_map (Z.add i) t.(min))
    (option_map (Z.add i) t.(max))
    (Z.modulo (i + t.(rem)) t.(modu))
    t.(modu).

Lemma mod_add_compat : forall i x r m,
  0 < m ->
  Z.modulo x m = r ->
  Z.modulo (i + x) m = Z.modulo (i + r) m.
Proof.
  intros i x r m Hm Hxm.
  apply mod_eq_iff_divide; [exact Hm |].
  pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
  rewrite Hxm in Hdm.
  exists (Z.div x m). lia.
Qed.

Theorem add_singleton_int_wf : forall i t,
  wf t -> wf (add_singleton_int i t).
Proof.
  intros i [mn mx r m] [Hm [Hr [Hmn [Hmx Hord]]]].
  unfold add_singleton_int, wf in *; simpl in *.
  pose proof (Z.mod_pos_bound (i + r) m Hm).
  repeat split; try lia.
  - destruct mn as [a|]; simpl; [apply mod_add_compat; assumption | exact I].
  - destruct mx as [b|]; simpl; [apply mod_add_compat; assumption | exact I].
  - destruct mn as [a|], mx as [b|]; simpl in *; try exact I; lia.
Qed.

Theorem add_singleton_int_sound : forall i t,
  wf t -> forall x, gamma t x -> gamma (add_singleton_int i t) (i + x).
Proof.
  intros i [mn mx r m] [Hm _] x [Hlo [Hhi Hmod]].
  unfold add_singleton_int, gamma, bound_le, bound_ge in *; simpl in *.
  repeat split.
  - destruct mn as [a|]; simpl in *; [lia | exact I].
  - destruct mx as [b|]; simpl in *; [lia | exact I].
  - apply mod_add_compat; assumption.
Qed.

(** Addition and subtraction. *)

Definition add (t1 t2 : itv) : itv :=
  let m := Z.gcd t1.(modu) t2.(modu) in
  let r := Z.modulo (t1.(rem) + t2.(rem)) m in
  let mn := opt_map2 Z.add t1.(min) t2.(min) in
  let mx := opt_map2 Z.add t1.(max) t2.(max) in
  mk_itv mn mx r m.

Lemma mod_add_gcd : forall x y r1 m1 r2 m2,
  0 < m1 -> 0 < m2 ->
  Z.modulo x m1 = r1 -> Z.modulo y m2 = r2 ->
  let m := Z.gcd m1 m2 in
  Z.modulo (x + y) m = Z.modulo (r1 + r2) m.
Proof.
  intros x y r1 m1 r2 m2 Hm1 Hm2 Hx Hy m.
  assert (Hm : 0 < m) by (apply gcd_pos_l; exact Hm1).
  assert (Hd1 : Z.divide m m1) by apply Z.gcd_divide_l.
  assert (Hd2 : Z.divide m m2) by apply Z.gcd_divide_r.
  apply mod_eq_iff_divide; [exact Hm |].
  pose proof (Z.div_mod x m1 ltac:(lia)) as Hdx.
  pose proof (Z.div_mod y m2 ltac:(lia)) as Hdy.
  rewrite Hx in Hdx. rewrite Hy in Hdy.
  destruct Hd1 as [k1 Hk1], Hd2 as [k2 Hk2].
  exists (Z.div x m1 * k1 + Z.div y m2 * k2). nia.
Qed.

Theorem add_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (add t1 t2).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [Hm1 [Hr1 [Hmn1 [Hmx1 Hord1]]]]
         [Hm2 [Hr2 [Hmn2 [Hmx2 Hord2]]]].
  unfold add, wf in *; simpl in *.
  set (m := Z.gcd m1 m2).
  assert (Hm : 0 < m) by (apply gcd_pos_l; exact Hm1).
  pose proof (Z.mod_pos_bound (r1 + r2) m Hm).
  repeat split; try lia.
  - destruct mn1 as [a1|], mn2 as [a2|]; simpl; try exact I.
    apply mod_add_gcd with (m1 := m1) (m2 := m2); assumption.
  - destruct mx1 as [b1|], mx2 as [b2|]; simpl; try exact I.
    apply mod_add_gcd with (m1 := m1) (m2 := m2); assumption.
  - destruct mn1 as [a1|], mn2 as [a2|], mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
Qed.

Theorem add_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (add t1 t2) (x + y).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [Hm1 _] [Hm2 _] x y [Hlo1 [Hhi1 Hmod1]] [Hlo2 [Hhi2 Hmod2]].
  unfold add, gamma, bound_le, bound_ge in *; simpl in *.
  repeat split.
  - destruct mn1 as [a1|], mn2 as [a2|]; simpl in *; try exact I; lia.
  - destruct mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
  - apply mod_add_gcd with (m1 := m1) (m2 := m2); assumption.
Qed.

Definition sub (t1 t2 : itv) : itv :=
  add t1 (neg t2).

Theorem sub_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (sub t1 t2).
Proof.
  intros t1 t2 H1 H2. unfold sub. apply add_wf; [exact H1 | apply neg_wf; exact H2].
Qed.

Theorem sub_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (sub t1 t2) (x - y).
Proof.
  intros t1 t2 H1 H2 x y Hx Hy. unfold sub.
  replace (x - y) with (x + (- y)) by lia.
  apply add_sound; [exact H1 | apply neg_wf; exact H2 | exact Hx | apply neg_sound; assumption].
Qed.

(** Scaling by a constant factor (safely handling f = 0). *)

Definition scale (f : Z) (t : itv) : itv :=
  if Z.eqb f 0 then inject_singleton 0
  else if Z.gtb f 0 then
    let m := f * t.(modu) in
    mk_itv
      (option_map (Z.mul f) t.(min))
      (option_map (Z.mul f) t.(max))
      (Z.modulo (f * t.(rem)) m)
      m
  else
    let m := - (f * t.(modu)) in
    mk_itv
      (option_map (Z.mul f) t.(max))
      (option_map (Z.mul f) t.(min))
      (Z.modulo (f * t.(rem)) m)
      m.

Lemma mod_scale_pos : forall f x r m,
  0 < f -> 0 < m ->
  Z.modulo x m = r ->
  Z.modulo (f * x) (f * m) = Z.modulo (f * r) (f * m).
Proof.
  intros f x r m Hf Hm Hxm.
  apply mod_eq_iff_divide; [nia |].
  pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
  rewrite Hxm in Hdm.
  exists (Z.div x m). nia.
Qed.

Lemma mod_scale_neg : forall f x r m,
  f < 0 -> 0 < m ->
  Z.modulo x m = r ->
  Z.modulo (f * x) (- (f * m)) = Z.modulo (f * r) (- (f * m)).
Proof.
  intros f x r m Hf Hm Hxm.
  apply mod_eq_iff_divide; [nia |].
  pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
  rewrite Hxm in Hdm.
  exists (- Z.div x m). nia.
Qed.

Theorem scale_wf : forall f t, wf t -> wf (scale f t).
Proof.
  intros f [mn mx r m] [Hm [Hr [Hmn [Hmx Hord]]]].
  unfold scale; simpl in *.
  destruct (Z.eqb_spec f 0) as [Hf0 | Hfnz].
  - apply inject_singleton_wf.
  - destruct (Z.gtb_spec f 0) as [Hfpos | Hfnpos].
    + assert (Hfm : 0 < f * m) by nia.
      pose proof (Z.mod_pos_bound (f * r) (f * m) Hfm).
      unfold wf; simpl. repeat split; try lia.
      * destruct mn as [a|]; simpl; [apply mod_scale_pos; assumption | exact I].
      * destruct mx as [b|]; simpl; [apply mod_scale_pos; assumption | exact I].
      * destruct mn as [a|], mx as [b|]; simpl in *; try exact I; nia.
    + assert (Hfneg : f < 0) by lia.
      assert (Hfm : 0 < - (f * m)) by nia.
      pose proof (Z.mod_pos_bound (f * r) (- (f * m)) Hfm).
      unfold wf; simpl. repeat split; try lia.
      * destruct mx as [b|]; simpl; [apply mod_scale_neg; assumption | exact I].
      * destruct mn as [a|]; simpl; [apply mod_scale_neg; assumption | exact I].
      * destruct mx as [b|], mn as [a|]; simpl in *; try exact I; nia.
Qed.

Theorem scale_sound : forall f t,
  wf t -> forall x, gamma t x -> gamma (scale f t) (f * x).
Proof.
  intros f [mn mx r m] [Hm _] x [Hlo [Hhi Hmod]].
  unfold scale; simpl in *.
  destruct (Z.eqb_spec f 0) as [Hf0 | Hfnz].
  - subst f. rewrite Z.mul_0_l. apply inject_singleton_sound. reflexivity.
  - destruct (Z.gtb_spec f 0) as [Hfpos | Hfnpos].
    + unfold gamma, bound_le, bound_ge in *; simpl in *.
      repeat split.
      * destruct mn as [a|]; simpl in *; [nia | exact I].
      * destruct mx as [b|]; simpl in *; [nia | exact I].
      * apply mod_scale_pos; assumption.
    + assert (Hfneg : f < 0) by lia.
      unfold gamma, bound_le, bound_ge in *; simpl in *.
      repeat split.
      * destruct mx as [b|]; simpl in *; [nia | exact I].
      * destruct mn as [a|]; simpl in *; [nia | exact I].
      * apply mod_scale_neg; assumption.
Qed.

(** Multiplication on extended integer bounds. *)

Inductive ext_value : Type :=
| Ninf : ext_value
| Pinf : ext_value
| Val : Z -> ext_value.

Definition inject_min (o : option Z) : ext_value :=
  match o with None => Ninf | Some v => Val v end.

Definition inject_max (o : option Z) : ext_value :=
  match o with None => Pinf | Some v => Val v end.

Definition ext_neg (e : ext_value) : ext_value :=
  match e with
  | Ninf => Pinf
  | Pinf => Ninf
  | Val v => Val (- v)
  end.

Definition ext_mul (x y : ext_value) : ext_value :=
  match x, y with
  | Ninf, Ninf | Pinf, Pinf => Pinf
  | Ninf, Pinf | Pinf, Ninf => Ninf
  | Val v1, Val v2 => Val (v1 * v2)
  | Ninf, Val v | Val v, Ninf =>
    if Z.gtb v 0 then Ninf
    else if Z.ltb v 0 then Pinf
    else Val 0
  | Pinf, Val v | Val v, Pinf =>
    if Z.gtb v 0 then Pinf
    else if Z.ltb v 0 then Ninf
    else Val 0
  end.

Definition ext_min (x y : ext_value) : ext_value :=
  match x, y with
  | Ninf, _ | _, Ninf => Ninf
  | Pinf, v | v, Pinf => v
  | Val a, Val b => Val (Z.min a b)
  end.

Definition ext_max (x y : ext_value) : ext_value :=
  match x, y with
  | Pinf, _ | _, Pinf => Pinf
  | Ninf, v | v, Ninf => v
  | Val a, Val b => Val (Z.max a b)
  end.

Definition ext_proj (e : ext_value) : option Z :=
  match e with
  | Val v => Some v
  | Ninf | Pinf => None
  end.

Definition ext_le (x y : ext_value) : Prop :=
  match x, y with
  | Ninf, _ => Logic.True
  | _, Pinf => Logic.True
  | Val a, Val b => a <= b
  | _, _ => Logic.False
  end.

Lemma ext_le_refl : forall x, ext_le x x.
Proof. intros [| | a]; simpl; [exact I | exact I | lia]. Qed.

Lemma ext_le_trans : forall x y z, ext_le x y -> ext_le y z -> ext_le x z.
Proof. intros [| | a] [| | b] [| | c]; simpl; try tauto; lia. Qed.

Lemma ext_min_le_l : forall x y, ext_le (ext_min x y) x.
Proof. intros [| | a] [| | b]; simpl; try exact I; lia. Qed.

Lemma ext_min_le_r : forall x y, ext_le (ext_min x y) y.
Proof. intros [| | a] [| | b]; simpl; try exact I; lia. Qed.

Lemma ext_le_max_l : forall x y, ext_le x (ext_max x y).
Proof. intros [| | a] [| | b]; simpl; try exact I; lia. Qed.

Lemma ext_le_max_r : forall x y, ext_le y (ext_max x y).
Proof. intros [| | a] [| | b]; simpl; try exact I; lia. Qed.

Lemma ext_min_spec_le : forall x y z,
  (ext_le x z \/ ext_le y z) -> ext_le (ext_min x y) z.
Proof.
  intros x y z [H | H]; eapply ext_le_trans;
    [apply ext_min_le_l | exact H | apply ext_min_le_r | exact H].
Qed.

Lemma ext_max_spec_le : forall x y z,
  (ext_le z x \/ ext_le z y) -> ext_le z (ext_max x y).
Proof.
  intros x y z [H | H]; eapply ext_le_trans;
    [exact H | apply ext_le_max_l | exact H | apply ext_le_max_r].
Qed.

Lemma ext_mul_mono_r : forall u1 v1 x y,
  ext_le u1 (Val x) -> ext_le (Val x) v1 ->
  (ext_le (ext_mul u1 (Val y)) (Val (x * y)) \/ ext_le (ext_mul v1 (Val y)) (Val (x * y))) /\
  (ext_le (Val (x * y)) (ext_mul u1 (Val y)) \/ ext_le (Val (x * y)) (ext_mul v1 (Val y))).
Proof.
  intros [| | a1] [| | b1] x y Hu Hv; cbn [ext_le ext_mul] in *;
  try contradiction;
  destruct (Z.gtb_spec y 0);
  try destruct (Z.ltb_spec y 0);
  cbn [ext_le]; split;
  try (assert (y = 0) by lia; subst y);
  first [ left; exact I | right; exact I | left; nia | right; nia ].
Qed.

Lemma ext_mul_mono_l : forall u1 u2 v2 y,
  ext_le u2 (Val y) -> ext_le (Val y) v2 ->
  (ext_le (ext_mul u1 u2) (ext_mul u1 (Val y)) \/ ext_le (ext_mul u1 v2) (ext_mul u1 (Val y))) /\
  (ext_le (ext_mul u1 (Val y)) (ext_mul u1 u2) \/ ext_le (ext_mul u1 (Val y)) (ext_mul u1 v2)).
Proof.
  intros [| | a1] [| | a2] [| | b2] y Hu Hv; cbn [ext_le ext_mul] in *;
  try contradiction;
  repeat match goal with
  | |- context [Z.gtb ?z 0] => destruct (Z.gtb_spec z 0)
  | |- context [Z.ltb ?z 0] => destruct (Z.ltb_spec z 0)
  end;
  cbn [ext_le]; split;
  try (assert (y = 0) by lia; subst y);
  try (assert (a1 = 0) by lia; subst a1);
  first [ left; exact I | right; exact I
        | left; nia | right; nia
        | destruct (Z.le_gt_cases 0 a1);
          first [ left; exact I | right; exact I | left; nia | right; nia ] ].
Qed.

Lemma ext_mul_mono_val : forall mn1 mx1 mn2 mx2 x y,
  ext_le mn1 (Val x) -> ext_le (Val x) mx1 ->
  ext_le mn2 (Val y) -> ext_le (Val y) mx2 ->
  let a := ext_mul mn1 mn2 in
  let b := ext_mul mn1 mx2 in
  let c := ext_mul mx1 mn2 in
  let d := ext_mul mx1 mx2 in
  ext_le (ext_min (ext_min a b) (ext_min c d)) (Val (x * y)) /\
  ext_le (Val (x * y)) (ext_max (ext_max a b) (ext_max c d)).
Proof.
  intros mn1 mx1 mn2 mx2 x y Hlo1 Hhi1 Hlo2 Hhi2.
  pose proof (ext_mul_mono_r mn1 mx1 x y Hlo1 Hhi1) as [Hmin1 Hmax1].
  pose proof (ext_mul_mono_l mn1 mn2 mx2 y Hlo2 Hhi2) as [Hmin_mn Hmax_mn].
  pose proof (ext_mul_mono_l mx1 mn2 mx2 y Hlo2 Hhi2) as [Hmin_mx Hmax_mx].
  split.
  - apply ext_min_spec_le.
    destruct Hmin1 as [H | H].
    + left. apply ext_min_spec_le.
      destruct Hmin_mn as [H2 | H2]; [left | right]; eapply ext_le_trans; eassumption.
    + right. apply ext_min_spec_le.
      destruct Hmin_mx as [H2 | H2]; [left | right]; eapply ext_le_trans; eassumption.
  - apply ext_max_spec_le.
    destruct Hmax1 as [H | H].
    + left. apply ext_max_spec_le.
      destruct Hmax_mn as [H2 | H2]; [left | right]; eapply ext_le_trans; eassumption.
    + right. apply ext_max_spec_le.
      destruct Hmax_mx as [H2 | H2]; [left | right]; eapply ext_le_trans; eassumption.
Qed.

Definition mul (t1 t2 : itv) : itv :=
  let min1 := inject_min t1.(min) in
  let max1 := inject_max t1.(max) in
  let min2 := inject_min t2.(min) in
  let max2 := inject_max t2.(max) in
  let a := ext_mul min1 min2 in
  let b := ext_mul min1 max2 in
  let c := ext_mul max1 min2 in
  let d := ext_mul max1 max2 in
  let mn := ext_min (ext_min a b) (ext_min c d) in
  let mx := ext_max (ext_max a b) (ext_max c d) in
  let m := Z.gcd (Z.gcd (t1.(modu) * t2.(modu)) (t1.(rem) * t2.(modu))) (t2.(rem) * t1.(modu)) in
  let r := Z.modulo (t1.(rem) * t2.(rem)) m in
  mk_itv (ext_proj mn) (ext_proj mx) r m.

Lemma mul_modu_pos : forall m1 r1 m2 r2,
  0 < m1 -> 0 < m2 ->
  0 < Z.gcd (Z.gcd (m1 * m2) (r1 * m2)) (r2 * m1).
Proof.
  intros m1 r1 m2 r2 Hm1 Hm2.
  apply gcd_pos_l. apply gcd_pos_l. nia.
Qed.

Lemma mul_mod_compat : forall x y r1 m1 r2 m2,
  0 < m1 -> 0 < m2 ->
  Z.modulo x m1 = r1 -> Z.modulo y m2 = r2 ->
  let m := Z.gcd (Z.gcd (m1 * m2) (r1 * m2)) (r2 * m1) in
  Z.modulo (x * y) m = Z.modulo (r1 * r2) m.
Proof.
  intros x y r1 m1 r2 m2 Hm1 Hm2 Hx Hy m.
  assert (Hm : 0 < m) by (apply mul_modu_pos; assumption).
  assert (Hd1 : Z.divide m (m1 * m2)).
  { eapply Z.divide_trans; [apply Z.gcd_divide_l | apply Z.gcd_divide_l]. }
  assert (Hd2 : Z.divide m (r1 * m2)).
  { eapply Z.divide_trans; [apply Z.gcd_divide_l | apply Z.gcd_divide_r]. }
  assert (Hd3 : Z.divide m (r2 * m1)) by apply Z.gcd_divide_r.
  apply mod_eq_iff_divide; [exact Hm |].
  pose proof (Z.div_mod x m1 ltac:(lia)) as Hdx.
  pose proof (Z.div_mod y m2 ltac:(lia)) as Hdy.
  rewrite Hx in Hdx. rewrite Hy in Hdy.
  destruct Hd1 as [k1 Hk1], Hd2 as [k2 Hk2], Hd3 as [k3 Hk3].
  exists (Z.div x m1 * Z.div y m2 * k1 + Z.div y m2 * k2 + Z.div x m1 * k3).
  rewrite Hdx at 1. rewrite Hdy at 1.
  replace ((m1 * (x / m1) + r1) * (m2 * (y / m2) + r2) - r1 * r2)
    with ((x / m1) * (y / m2) * (m1 * m2) + (y / m2) * (r1 * m2) + (x / m1) * (r2 * m1)) by ring.
  rewrite Hk1, Hk2, Hk3. ring.
Qed.

Lemma ext_mul_val_mod : forall e1 e2 r1 m1 r2 m2 v,
  0 < m1 -> 0 < m2 ->
  0 <= r1 < m1 -> 0 <= r2 < m2 ->
  (match e1 with Val a => Z.modulo a m1 = r1 | _ => Logic.True end) ->
  (match e2 with Val b => Z.modulo b m2 = r2 | _ => Logic.True end) ->
  ext_mul e1 e2 = Val v ->
  let m := Z.gcd (Z.gcd (m1 * m2) (r1 * m2)) (r2 * m1) in
  Z.modulo v m = Z.modulo (r1 * r2) m.
Proof.
  intros e1 e2 r1 m1 r2 m2 v Hm1 Hm2 Hr1 Hr2 He1 He2 Hmul m.
  assert (Hm : 0 < m) by (apply mul_modu_pos; assumption).
  destruct e1 as [| | a], e2 as [| | b]; cbn [ext_mul] in Hmul; try discriminate.
  - destruct (Z.gtb_spec b 0); [discriminate |].
    destruct (Z.ltb_spec b 0); [discriminate |].
    inversion Hmul; subst v.
    assert (Hb0 : b = 0) by lia. subst b.
    rewrite Z.mod_0_l in He2 by lia. subst r2.
    rewrite Z.mul_0_r. reflexivity.
  - destruct (Z.gtb_spec b 0); [discriminate |].
    destruct (Z.ltb_spec b 0); [discriminate |].
    inversion Hmul; subst v.
    assert (Hb0 : b = 0) by lia. subst b.
    rewrite Z.mod_0_l in He2 by lia. subst r2.
    rewrite Z.mul_0_r. reflexivity.
  - destruct (Z.gtb_spec a 0); [discriminate |].
    destruct (Z.ltb_spec a 0); [discriminate |].
    inversion Hmul; subst v.
    assert (Ha0 : a = 0) by lia. subst a.
    rewrite Z.mod_0_l in He1 by lia. subst r1.
    rewrite Z.mul_0_l. reflexivity.
  - destruct (Z.gtb_spec a 0); [discriminate |].
    destruct (Z.ltb_spec a 0); [discriminate |].
    inversion Hmul; subst v.
    assert (Ha0 : a = 0) by lia. subst a.
    rewrite Z.mod_0_l in He1 by lia. subst r1.
    rewrite Z.mul_0_l. reflexivity.
  - inversion Hmul; subst v.
    apply mul_mod_compat; assumption.
Qed.

Lemma ext_min_val_cases : forall x y v,
  ext_min x y = Val v -> x = Val v \/ y = Val v.
Proof.
  intros [| | a] [| | b] v H; simpl in H; try discriminate.
  - right. exact H.
  - left. exact H.
  - inversion H. destruct (Z.min_spec a b) as [[_ Heq] | [_ Heq]]; rewrite Heq; auto.
Qed.

Lemma ext_max_val_cases : forall x y v,
  ext_max x y = Val v -> x = Val v \/ y = Val v.
Proof.
  intros [| | a] [| | b] v H; simpl in H; try discriminate.
  - right. exact H.
  - left. exact H.
  - inversion H. destruct (Z.max_spec a b) as [[_ Heq] | [_ Heq]]; rewrite Heq; auto.
Qed.

Theorem mul_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (mul t1 t2).
Proof.
  intros t1 t2 Hwf1 Hwf2.
  destruct t1 as [mn1 mx1 r1 m1], t2 as [mn2 mx2 r2 m2].
  destruct Hwf1 as [Hm1 [Hr1 [Hmn1 [Hmx1 Hord1]]]].
  destruct Hwf2 as [Hm2 [Hr2 [Hmn2 [Hmx2 Hord2]]]].
  unfold mul, wf; simpl in *.
  set (e_mn1 := inject_min mn1).
  set (e_mx1 := inject_max mx1).
  set (e_mn2 := inject_min mn2).
  set (e_mx2 := inject_max mx2).
  set (a := ext_mul e_mn1 e_mn2).
  set (b := ext_mul e_mn1 e_mx2).
  set (c := ext_mul e_mx1 e_mn2).
  set (d := ext_mul e_mx1 e_mx2).
  set (mn := ext_min (ext_min a b) (ext_min c d)).
  set (mx := ext_max (ext_max a b) (ext_max c d)).
  set (m := Z.gcd (Z.gcd (m1 * m2) (r1 * m2)) (r2 * m1)).
  assert (Hm : 0 < m) by (apply mul_modu_pos; assumption).
  pose proof (Z.mod_pos_bound (r1 * r2) m Hm) as Hrb.
  assert (He_mn1 : match e_mn1 with Val v => Z.modulo v m1 = r1 | _ => Logic.True end).
  { subst e_mn1. destruct mn1; simpl; assumption. }
  assert (He_mx1 : match e_mx1 with Val v => Z.modulo v m1 = r1 | _ => Logic.True end).
  { subst e_mx1. destruct mx1; simpl; assumption. }
  assert (He_mn2 : match e_mn2 with Val v => Z.modulo v m2 = r2 | _ => Logic.True end).
  { subst e_mn2. destruct mn2; simpl; assumption. }
  assert (He_mx2 : match e_mx2 with Val v => Z.modulo v m2 = r2 | _ => Logic.True end).
  { subst e_mx2. destruct mx2; simpl; assumption. }
  assert (Hcorner : forall v, (a = Val v \/ b = Val v \/ c = Val v \/ d = Val v) ->
                    Z.modulo v m = Z.modulo (r1 * r2) m).
  { intros v [Hc | [Hc | [Hc | Hc]]];
      [ apply (ext_mul_val_mod e_mn1 e_mn2 r1 m1 r2 m2 v)
      | apply (ext_mul_val_mod e_mn1 e_mx2 r1 m1 r2 m2 v)
      | apply (ext_mul_val_mod e_mx1 e_mn2 r1 m1 r2 m2 v)
      | apply (ext_mul_val_mod e_mx1 e_mx2 r1 m1 r2 m2 v) ]; assumption. }
  repeat split; try lia.
  - destruct (ext_proj mn) as [v|] eqn:Hproj; [| exact I].
    destruct mn as [| | v0] eqn:Hmn_def; simpl in Hproj; try discriminate.
    inversion Hproj; subst v0.
    apply Hcorner.
    apply ext_min_val_cases in Hmn_def.
    destruct Hmn_def as [H1 | H2];
      [apply ext_min_val_cases in H1 | apply ext_min_val_cases in H2]; tauto.
  - destruct (ext_proj mx) as [v|] eqn:Hproj; [| exact I].
    destruct mx as [| | v0] eqn:Hmx_def; simpl in Hproj; try discriminate.
    inversion Hproj; subst v0.
    apply Hcorner.
    apply ext_max_val_cases in Hmx_def.
    destruct Hmx_def as [H1 | H2];
      [apply ext_max_val_cases in H1 | apply ext_max_val_cases in H2]; tauto.
  - destruct (ext_proj mn) as [v1|] eqn:H1, (ext_proj mx) as [v2|] eqn:H2; try exact I.
    destruct mn as [| | u1] eqn:Heqmn; simpl in H1; try discriminate.
    destruct mx as [| | u2] eqn:Heqmx; simpl in H2; try discriminate.
    inversion H1; inversion H2; subst.
    assert (Hle : ext_le (ext_min (ext_min a b) (ext_min c d))
                         (ext_max (ext_max a b) (ext_max c d))).
    { eapply ext_le_trans; [apply ext_min_le_l |].
      eapply ext_le_trans; [apply ext_min_le_l |].
      eapply ext_le_trans; [apply ext_le_max_l | apply ext_le_max_l]. }
    fold mn mx in Hle. rewrite Heqmn, Heqmx in Hle. exact Hle.
Qed.

Theorem mul_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (mul t1 t2) (x * y).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [Hm1 _] [Hm2 _] x y [Hlo1 [Hhi1 Hmod1]] [Hlo2 [Hhi2 Hmod2]].
  unfold mul, gamma; simpl in *.
  assert (He1 : ext_le (inject_min mn1) (Val x)).
  { destruct mn1; simpl in *; assumption. }
  assert (He2 : ext_le (Val x) (inject_max mx1)).
  { destruct mx1; simpl in *; assumption. }
  assert (He3 : ext_le (inject_min mn2) (Val y)).
  { destruct mn2; simpl in *; assumption. }
  assert (He4 : ext_le (Val y) (inject_max mx2)).
  { destruct mx2; simpl in *; assumption. }
  pose proof (ext_mul_mono_val _ _ _ _ x y He1 He2 He3 He4) as [Hmn Hmx].
  repeat split.
  - destruct (ext_min (ext_min (ext_mul (inject_min mn1) (inject_min mn2))
                               (ext_mul (inject_min mn1) (inject_max mx2)))
                      (ext_min (ext_mul (inject_max mx1) (inject_min mn2))
                               (ext_mul (inject_max mx1) (inject_max mx2))));
      simpl in *; try exact I; try contradiction; exact Hmn.
  - destruct (ext_max (ext_max (ext_mul (inject_min mn1) (inject_min mn2))
                               (ext_mul (inject_min mn1) (inject_max mx2)))
                      (ext_max (ext_mul (inject_max mx1) (inject_min mn2))
                               (ext_mul (inject_max mx1) (inject_max mx2))));
      simpl in *; try exact I; try contradiction; exact Hmx.
  - apply mul_mod_compat; assumption.
Qed.

(** Division: C99 truncating [div] and Euclidean [ediv]. *)

Definition div_range (op : Z -> Z -> Z) (x : itv) (ymin ymax : Z) : itv :=
  match x.(min), x.(max) with
  | Some xmin, Some xmax =>
    let c1 := op xmin ymin in
    let c2 := op xmax ymin in
    let c3 := op xmin ymax in
    let c4 := op xmax ymax in
    let mn := Z.min (Z.min c1 c2) (Z.min c3 c4) in
    let mx := Z.max (Z.max c1 c2) (Z.max c3 c4) in
    inject_range (Some mn) (Some mx)
  | _, _ => top
  end.

Definition bottom_join (a b : or_bottom itv) : or_bottom itv :=
  match a, b with
  | Bottom, x | x, Bottom => x
  | Value u, Value v => Value (join u v)
  end.

Definition div_generic (op : Z -> Z -> Z) (x y : itv) : or_bottom itv :=
  match y.(min), y.(max) with
  | None, _ | _, None => Value top
  | Some ymin, Some ymax =>
    let result_pos :=
      if Z.gtb ymax 0 then
        let lpos :=
          if Z.gtb ymin 0 then ymin
          else round_up_to_r 1 y.(rem) y.(modu)
        in Value (div_range op x lpos ymax)
      else Bottom
    in
    let result_neg :=
      if Z.ltb ymin 0 then
        let gneg :=
          if Z.ltb ymax 0 then ymax
          else round_down_to_r (-1) y.(rem) y.(modu)
        in Value (div_range op x ymin gneg)
      else Bottom
    in
    bottom_join result_neg result_pos
  end.

Definition div (x y : itv) : or_bottom itv := div_generic Z.quot x y.
Definition ediv (x y : itv) : or_bottom itv := div_generic ediv_eucl x y.

Definition op_four_corners (op : Z -> Z -> Z) : Prop :=
  forall a b x c d y,
    a <= x <= b ->
    ((0 < c /\ c <= y <= d) \/ (c <= y <= d /\ d < 0)) ->
    Z.min (Z.min (op a c) (op b c)) (Z.min (op a d) (op b d)) <= op x y <=
    Z.max (Z.max (op a c) (op b c)) (Z.max (op a d) (op b d)).

Lemma div_range_wf : forall op x ymin ymax,
  wf (div_range op x ymin ymax).
Proof.
  intros op [mn mx r m] ymin ymax.
  unfold div_range; simpl.
  destruct mn as [a|], mx as [b|]; try apply top_wf.
  apply inject_range_wf. lia.
Qed.

Lemma div_range_sound : forall op x ymin ymax,
  op_four_corners op ->
  forall xv yv,
    gamma x xv ->
    ((0 < ymin /\ ymin <= yv <= ymax) \/ (ymin <= yv <= ymax /\ ymax < 0)) ->
    gamma (div_range op x ymin ymax) (op xv yv).
Proof.
  intros op [mn mx r m] ymin ymax Hfc xv yv [Hlo [Hhi _]] Hy.
  unfold div_range; simpl in *.
  destruct mn as [a|], mx as [b|]; try apply top_sound.
  apply inject_range_sound. simpl.
  unfold bound_le, bound_ge in *; simpl in *.
  apply Hfc; [lia | exact Hy].
Qed.

Lemma div_generic_wf : forall op x y r,
  div_generic op x y = Value r -> wf r.
Proof.
  intros op x [ymn ymx yr ym] r Heq.
  unfold div_generic in Heq; simpl in Heq.
  destruct ymn as [ymin|], ymx as [ymax|];
    try (inversion Heq; apply top_wf).
  unfold bottom_join in Heq.
  destruct (Z.ltb ymin 0), (Z.gtb ymax 0); inversion Heq;
    try apply div_range_wf;
    apply join_wf; apply div_range_wf.
Qed.

Lemma div_generic_sound : forall op,
  op_four_corners op ->
  forall x y, wf x -> wf y ->
  forall xv yv, gamma x xv -> gamma y yv -> yv <> 0 ->
  exists r, div_generic op x y = Value r /\ gamma r (op xv yv).
Proof.
  intros op Hfc x [ymn ymx yr ym] Hwfx [Hym [Hyr [Hymn [Hymx Hyord]]]]
         xv yv Hx [Hylo [Hyhi Hymod]] Hynz.
  unfold div_generic; simpl in *.
  destruct ymn as [ymin|], ymx as [ymax|];
    try (exists top; split; [reflexivity | apply top_sound]).
  unfold bound_le, bound_ge in *; simpl in *.
  assert (Hycase : 0 < yv \/ yv < 0) by lia.
  destruct Hycase as [Hypos | Hyneg].
  - (* yv > 0 *)
    assert (Hymax_pos : 0 < ymax) by lia.
    assert (Hpos_gtb : Z.gtb ymax 0 = true) by (apply Z.gtb_lt; lia).
    rewrite Hpos_gtb.
    set (lpos := if Z.gtb ymin 0 then ymin else round_up_to_r 1 yr ym).
    assert (Hlpos_range : 0 < lpos /\ lpos <= yv <= ymax).
    { subst lpos. destruct (Z.gtb_spec ymin 0) as [Hgt | Hle].
      - lia.
      - pose proof (round_up_to_r_bounds 1 yr ym Hym).
        pose proof (round_up_to_r_least 1 yr ym yv Hym Hyr ltac:(lia) Hymod).
        lia. }
    pose proof (div_range_sound op x lpos ymax Hfc xv yv Hx (or_introl Hlpos_range)) as Hres.
    unfold bottom_join.
    destruct (Z.ltb ymin 0).
    + eexists; split; [reflexivity |].
      apply join_sound_r; [apply div_range_wf | apply div_range_wf | exact Hres].
    + eexists; split; [reflexivity | exact Hres].
  - (* yv < 0 *)
    assert (Hymin_neg : ymin < 0) by lia.
    assert (Hneg_ltb : Z.ltb ymin 0 = true) by (apply Z.ltb_lt; lia).
    rewrite Hneg_ltb.
    set (gneg := if Z.ltb ymax 0 then ymax else round_down_to_r (-1) yr ym).
    assert (Hgneg_range : ymin <= yv <= gneg /\ gneg < 0).
    { subst gneg. destruct (Z.ltb_spec ymax 0) as [Hlt | Hge].
      - lia.
      - pose proof (round_down_to_r_bounds (-1) yr ym Hym).
        pose proof (round_down_to_r_greatest (-1) yr ym yv Hym Hyr ltac:(lia) Hymod).
        lia. }
    pose proof (div_range_sound op x ymin gneg Hfc xv yv Hx (or_intror Hgneg_range)) as Hres.
    unfold bottom_join.
    destruct (Z.gtb ymax 0).
    + eexists; split; [reflexivity |].
      apply join_sound_l; [apply div_range_wf | apply div_range_wf | exact Hres].
    + eexists; split; [reflexivity | exact Hres].
Qed.

(** Four-corner monotonicity for C99 [Z.quot]. *)

Lemma quot_mono_x_pos : forall x1 x2 y,
  x1 <= x2 -> 0 < y -> Z.quot x1 y <= Z.quot x2 y.
Proof.
  intros x1 x2 y Hle Hy.
  apply Z.quot_le_mono; assumption.
Qed.

Lemma quot_mono_y_pos_nonneg : forall x y1 y2,
  0 <= x -> 0 < y1 -> y1 <= y2 -> Z.quot x y2 <= Z.quot x y1.
Proof.
  intros x y1 y2 Hx Hy1 Hy12.
  apply Z.quot_le_compat_l; lia.
Qed.

Lemma quot_four_corners : op_four_corners Z.quot.
Proof.
  unfold op_four_corners.
  intros a b x c d y [Hax Hxb] [[Hc [Hcy Hyd]] | [[Hcy Hyd] Hd]].
  - (* 0 < c <= y <= d *)
    assert (Hstep1 : Z.quot a y <= Z.quot x y <= Z.quot b y).
    { split; apply quot_mono_x_pos; lia. }
    assert (Hstep2 : forall z,
      Z.min (Z.quot z c) (Z.quot z d) <= Z.quot z y <= Z.max (Z.quot z c) (Z.quot z d)).
    { intros z. destruct (Z.le_gt_cases 0 z) as [Hz0 | Hzneg].
      - pose proof (quot_mono_y_pos_nonneg z c y Hz0 Hc Hcy).
        pose proof (quot_mono_y_pos_nonneg z y d Hz0 ltac:(lia) Hyd).
        lia.
      - pose proof (quot_mono_y_pos_nonneg (- z) c y ltac:(lia) Hc Hcy).
        pose proof (quot_mono_y_pos_nonneg (- z) y d ltac:(lia) ltac:(lia) Hyd).
        rewrite !Z.quot_opp_l in * by lia.
        lia. }
    pose proof (Hstep2 a). pose proof (Hstep2 b). lia.
  - (* c <= y <= d < 0 *)
    assert (Hy : y < 0) by lia.
    assert (Hrew : forall z w, w < 0 -> Z.quot z w = - Z.quot z (- w)).
    { intros z w Hw.
      replace w with (- (- w)) at 1 by lia.
      rewrite Z.quot_opp_r by lia. lia. }
    assert (Hstep1 : Z.quot b y <= Z.quot x y <= Z.quot a y).
    { rewrite (Hrew b y Hy), (Hrew x y Hy), (Hrew a y Hy).
      pose proof (quot_mono_x_pos a x (- y) Hax ltac:(lia)).
      pose proof (quot_mono_x_pos x b (- y) Hxb ltac:(lia)).
      lia. }
    assert (Hstep2 : forall z,
      Z.min (Z.quot z c) (Z.quot z d) <= Z.quot z y <= Z.max (Z.quot z c) (Z.quot z d)).
    { intros z.
      rewrite (Hrew z c ltac:(lia)), (Hrew z y ltac:(lia)), (Hrew z d ltac:(lia)).
      destruct (Z.le_gt_cases 0 z) as [Hz0 | Hzneg].
      - pose proof (quot_mono_y_pos_nonneg z (- d) (- y) Hz0 ltac:(lia) ltac:(lia)).
        pose proof (quot_mono_y_pos_nonneg z (- y) (- c) Hz0 ltac:(lia) ltac:(lia)).
        lia.
      - pose proof (quot_mono_y_pos_nonneg (- z) (- d) (- y) ltac:(lia) ltac:(lia) ltac:(lia)).
        pose proof (quot_mono_y_pos_nonneg (- z) (- y) (- c) ltac:(lia) ltac:(lia) ltac:(lia)).
        rewrite !Z.quot_opp_l in * by lia.
        lia. }
    pose proof (Hstep2 a). pose proof (Hstep2 b). lia.
Qed.

Theorem div_wf : forall x y r,
  div x y = Value r -> wf r.
Proof. intros x y r. apply div_generic_wf. Qed.

Theorem div_sound : forall x y,
  wf x -> wf y ->
  forall xv yv, gamma x xv -> gamma y yv -> yv <> 0 ->
  exists r, div x y = Value r /\ gamma r (Z.quot xv yv).
Proof.
  intros x y. apply div_generic_sound. exact quot_four_corners.
Qed.

(** Four-corner monotonicity for Euclidean [ediv_eucl]. *)

Lemma div_mono_y_pos_neg : forall x y1 y2,
  x <= 0 -> 0 < y1 -> y1 <= y2 -> Z.div x y1 <= Z.div x y2.
Proof.
  intros x y1 y2 Hx Hy1 Hy12.
  pose proof (Z.div_mod x y1 ltac:(lia)) as H1.
  pose proof (Z.mod_pos_bound x y1 Hy1) as Hm1.
  pose proof (Z.div_mod x y2 ltac:(lia)) as H2.
  pose proof (Z.mod_pos_bound x y2 ltac:(lia)) as Hm2.
  assert (Hq1 : Z.div x y1 <= 0) by nia.
  assert (Hineq : y2 * Z.div x y1 <= x) by nia.
  assert (Hle : Z.div x y1 <= Z.div x y2).
  { apply Z.div_le_lower_bound; [lia | nia]. }
  exact Hle.
Qed.

Lemma ediv_eucl_four_corners : op_four_corners ediv_eucl.
Proof.
  unfold op_four_corners.
  intros a b x c d y [Hax Hxb] [[Hc [Hcy Hyd]] | [[Hcy Hyd] Hd]].
  - (* 0 < c <= y <= d *)
    rewrite !ediv_eucl_pos by lia.
    assert (Hstep1 : Z.div a y <= Z.div x y <= Z.div b y).
    { split; apply Z.div_le_mono; lia. }
    assert (Hstep2 : forall z,
      Z.min (Z.div z c) (Z.div z d) <= Z.div z y <= Z.max (Z.div z c) (Z.div z d)).
    { intros z. destruct (Z.le_gt_cases 0 z) as [Hz0 | Hzneg].
      - pose proof (Z.div_le_compat_l z c y Hz0 ltac:(lia)).
        pose proof (Z.div_le_compat_l z y d Hz0 ltac:(lia)).
        lia.
      - pose proof (div_mono_y_pos_neg z c y ltac:(lia) Hc Hcy).
        pose proof (div_mono_y_pos_neg z y d ltac:(lia) ltac:(lia) Hyd).
        lia. }
    pose proof (Hstep2 a). pose proof (Hstep2 b). lia.
  - (* c <= y <= d < 0 *)
    rewrite !ediv_eucl_neg by lia.
    assert (Hstep1 : - Z.div b (- y) <= - Z.div x (- y) <= - Z.div a (- y)).
    { pose proof (Z.div_le_mono a x (- y) ltac:(lia) Hax).
      pose proof (Z.div_le_mono x b (- y) ltac:(lia) Hxb).
      lia. }
    assert (Hstep2 : forall z,
      Z.min (- Z.div z (- c)) (- Z.div z (- d)) <= - Z.div z (- y) <=
      Z.max (- Z.div z (- c)) (- Z.div z (- d))).
    { intros z. destruct (Z.le_gt_cases 0 z) as [Hz0 | Hzneg].
      - pose proof (Z.div_le_compat_l z (- d) (- y) Hz0 ltac:(lia)).
        pose proof (Z.div_le_compat_l z (- y) (- c) Hz0 ltac:(lia)).
        lia.
      - pose proof (div_mono_y_pos_neg z (- d) (- y) ltac:(lia) ltac:(lia) ltac:(lia)).
        pose proof (div_mono_y_pos_neg z (- y) (- c) ltac:(lia) ltac:(lia) ltac:(lia)).
        lia. }
    pose proof (Hstep2 a). pose proof (Hstep2 b). lia.
Qed.

Theorem ediv_wf : forall x y r,
  ediv x y = Value r -> wf r.
Proof. intros x y r. apply div_generic_wf. Qed.

Theorem ediv_sound : forall x y,
  wf x -> wf y ->
  forall xv yv, gamma x xv -> gamma y yv -> yv <> 0 ->
  exists r, ediv x y = Value r /\ gamma r (ediv_eucl xv yv).
Proof.
  intros x y. apply div_generic_sound. exact ediv_eucl_four_corners.
Qed.

(** C99 remainder (fixed version checking min2 = 0 /\ max2 = 0). *)

Definition c_rem (t1 t2 : itv) : or_bottom itv :=
  match t2.(min), t2.(max) with
  | None, _ | _, None => Value top
  | Some min2, Some max2 =>
    if Z.eqb min2 0 && Z.eqb max2 0 then Bottom
    else
      let is_neg := min_le_elt t1.(min) (-1) in
      let is_pos := max_ge_elt t1.(max) 1 in
      let max_x :=
        match t1.(min), t1.(max) with
        | Some mn, Some mx => Some (Z.max (Z.abs mn) (Z.abs mx))
        | _, _ => None
        end in
      let pos_rem := Z.max (Z.abs min2) (Z.abs max2) in
      let b0 := Z.pred pos_rem in
      let bound :=
        match max_x with
        | Some mx => Z.min b0 mx
        | None => b0
        end in
      let mn := if is_neg then Some (- bound) else Some 0 in
      let mx := if is_pos then Some bound else Some 0 in
      Value (inject_range mn mx)
  end.

Theorem c_rem_wf : forall t1 t2 r,
  c_rem t1 t2 = Value r -> wf r.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] r Heq.
  unfold c_rem in Heq; simpl in Heq.
  destruct mn2 as [min2|], mx2 as [max2|];
    try (inversion Heq; apply top_wf).
  destruct (Z.eqb_spec min2 0), (Z.eqb_spec max2 0); simpl in Heq; try discriminate;
  inversion Heq; subst r;
  apply inject_range_wf;
  assert (Hpos_rem : 1 <= Z.max (Z.abs min2) (Z.abs max2)) by lia;
  destruct (min_le_elt mn1 (-1)), (max_ge_elt mx1 1);
  destruct mn1 as [a1|], mx1 as [b1|]; simpl; lia.
Qed.

Lemma rem_bounds_abs : forall x y,
  y <> 0 ->
  Z.abs (Z.rem x y) <= Z.abs x /\
  Z.abs (Z.rem x y) <= Z.abs y - 1 /\
  (0 <= x -> 0 <= Z.rem x y) /\
  (x <= 0 -> Z.rem x y <= 0).
Proof.
  intros x y Hy.
  pose proof (Z.rem_bound_abs x y Hy) as Hlt.
  assert (Hsign_pos : 0 <= x -> 0 <= Z.rem x y).
  { intros Hx. apply Z.rem_nonneg; lia. }
  assert (Hsign_neg : x <= 0 -> Z.rem x y <= 0).
  { intros Hx. apply Z.rem_nonpos; lia. }
  assert (Hle_x : Z.abs (Z.rem x y) <= Z.abs x).
  { pose proof (Z.quot_rem' x y) as Hqr.
    destruct (Z.le_gt_cases 0 x) as [Hx0 | Hxn].
    - assert (Hrem0 : 0 <= Z.rem x y) by (apply Hsign_pos; lia).
      assert (Hqy : 0 <= y * Z.quot x y).
      { assert (Hycase : 0 < y \/ y < 0) by lia.
        destruct Hycase as [Hyp | Hyn].
        - pose proof (Z.quot_pos x y Hx0 Hyp). nia.
        - assert (Hqn : Z.quot x y <= 0).
          { replace y with (- (- y)) by lia. rewrite Z.quot_opp_r by lia.
            pose proof (Z.quot_pos x (- y) Hx0 ltac:(lia)). lia. }
          nia. }
      lia.
    - assert (Hrem0 : Z.rem x y <= 0) by (apply Hsign_neg; lia).
      assert (Hqy : y * Z.quot x y <= 0).
      { assert (Hycase : 0 < y \/ y < 0) by lia.
        destruct Hycase as [Hyp | Hyn].
        - assert (Hqn : Z.quot x y <= 0).
          { replace x with (- (- x)) by lia. rewrite Z.quot_opp_l by lia.
            pose proof (Z.quot_pos (- x) y ltac:(lia) Hyp). lia. }
          nia.
        - assert (Hqp : 0 <= Z.quot x y).
          { replace x with (- (- x)) by lia.
            replace y with (- (- y)) by lia.
            rewrite Z.quot_opp_l, Z.quot_opp_r by lia.
            pose proof (Z.quot_pos (- x) (- y) ltac:(lia) ltac:(lia)). lia. }
          nia. }
      lia. }
  repeat split; lia.
Qed.

Theorem c_rem_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> y <> 0 ->
  exists r, c_rem t1 t2 = Value r /\ gamma r (Z.rem x y).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] Hwf1 Hwf2
         x y [Hlo1 [Hhi1 _]] [Hlo2 [Hhi2 _]] Hynz.
  unfold c_rem; simpl in *.
  destruct mn2 as [min2|], mx2 as [max2|];
    try (exists top; split; [reflexivity | apply top_sound]).
  unfold bound_le, bound_ge in *; simpl in *.
  assert (Hnz_pair : (Z.eqb min2 0 && Z.eqb max2 0) = false).
  { destruct (Z.eqb_spec min2 0), (Z.eqb_spec max2 0); simpl; lia || reflexivity. }
  rewrite Hnz_pair.
  eexists; split; [reflexivity |].
  apply inject_range_sound.
  pose proof (rem_bounds_abs x y Hynz) as [Hrx [Hry [Hrpos Hrneg]]].
  assert (Hpos_rem : Z.abs y <= Z.max (Z.abs min2) (Z.abs max2)) by lia.
  set (bound := match match mn1, mx1 with
                      | Some mn, Some mx => Some (Z.max (Z.abs mn) (Z.abs mx))
                      | _, _ => None
                      end with
                | Some mx => Z.min (Z.pred (Z.max (Z.abs min2) (Z.abs max2))) mx
                | None => Z.pred (Z.max (Z.abs min2) (Z.abs max2))
                end).
  assert (Hbound_rem : Z.abs (Z.rem x y) <= bound).
  { subst bound. destruct mn1 as [a1|], mx1 as [b1|]; simpl in *; lia. }
  split; simpl; unfold min_le_elt, max_ge_elt, bound_le, bound_ge in *.
  - destruct mn1 as [a1|]; simpl in *.
    + destruct (Z.leb_spec a1 (-1)); simpl; [lia |].
      pose proof (Hrpos ltac:(lia)). lia.
    + simpl. lia.
  - destruct mx1 as [b1|]; simpl in *.
    + destruct (Z.geb_spec b1 1); simpl; [lia |].
      pose proof (Hrneg ltac:(lia)). lia.
    + simpl. lia.
Qed.

(** Under-approximating complement (fixed version clamping to [lo, hi]). *)

Definition complement_under (lo hi : Z) (t : itv) : or_bottom itv :=
  let mk_rng a b :=
    if Z.leb a b then Value (inject_range (Some a) (Some b)) else Bottom
  in
  match t.(min), t.(max) with
  | None, None => Bottom
  | Some b, None => mk_rng lo (Z.min hi (b - 1))
  | None, Some e => mk_rng (Z.max lo (e + 1)) hi
  | Some b, Some e =>
    let delta_min := b - lo in
    let delta_max := hi - e in
    if Z.leb delta_min delta_max
    then mk_rng (Z.max lo (e + 1)) hi
    else mk_rng lo (Z.min hi (b - 1))
  end.

Theorem complement_under_wf : forall lo hi t r,
  complement_under lo hi t = Value r -> wf r.
Proof.
  intros lo hi [mn mx rem0 m0] r Heq.
  unfold complement_under in Heq; simpl in Heq.
  destruct mn as [b|], mx as [e|]; try discriminate.
  - destruct (Z.leb (b - lo) (hi - e)).
    + destruct (Z.leb_spec (Z.max lo (e + 1)) hi) as [Hle | Hgt]; try discriminate;
      inversion Heq; apply inject_range_wf; exact Hle.
    + destruct (Z.leb_spec lo (Z.min hi (b - 1))) as [Hle | Hgt]; try discriminate;
      inversion Heq; apply inject_range_wf; exact Hle.
  - destruct (Z.leb_spec lo (Z.min hi (b - 1))) as [Hle | Hgt]; try discriminate;
    inversion Heq; apply inject_range_wf; exact Hle.
  - destruct (Z.leb_spec (Z.max lo (e + 1)) hi) as [Hle | Hgt]; try discriminate;
    inversion Heq; apply inject_range_wf; exact Hle.
Qed.

Theorem complement_under_sound : forall lo hi t r,
  wf t ->
  complement_under lo hi t = Value r ->
  forall x, gamma r x -> lo <= x <= hi /\ ~ gamma t x.
Proof.
  intros lo hi [mn mx rem0 m0] r _ Heq x Hx.
  unfold complement_under in Heq; simpl in Heq.
  destruct mn as [b|], mx as [e|]; try discriminate.
  - destruct (Z.leb (b - lo) (hi - e)).
    + destruct (Z.leb_spec (Z.max lo (e + 1)) hi); [| discriminate].
      inversion Heq; subst r.
      apply inject_range_sound in Hx.
      unfold gamma, bound_le, bound_ge in *; simpl in *. lia.
    + destruct (Z.leb_spec lo (Z.min hi (b - 1))); [| discriminate].
      inversion Heq; subst r.
      apply inject_range_sound in Hx.
      unfold gamma, bound_le, bound_ge in *; simpl in *. lia.
  - destruct (Z.leb_spec lo (Z.min hi (b - 1))); [| discriminate].
    inversion Heq; subst r.
    apply inject_range_sound in Hx.
    unfold gamma, bound_le, bound_ge in *; simpl in *. lia.
  - destruct (Z.leb_spec (Z.max lo (e + 1)) hi); [| discriminate].
    inversion Heq; subst r.
    apply inject_range_sound in Hx.
    unfold gamma, bound_le, bound_ge in *; simpl in *. lia.
Qed.

(** Integer cast (size >= 1, signed or unsigned). *)

Definition cast (size : Z) (signed : bool) (t : itv) : itv :=
  if Z.leb size 0 then top
  else
    let factor := Z.pow 2 size in
    let mask := Z.pow 2 (size - 1) in
    let best_effort :=
      let m := Z.gcd factor t.(modu) in
      let r := Z.modulo t.(rem) m in
      let lo := if signed then - mask else 0 in
      let hi := if signed then mask - 1 else factor - 1 in
      mk_itv (Some (round_up_to_r lo r m)) (Some (round_down_to_r hi r m)) r m
    in
    match t.(min), t.(max) with
    | Some mn, Some mx =>
      let hb_mn := if signed then Z.div (mn + mask) factor else Z.div mn factor in
      let hb_mx := if signed then Z.div (mx + mask) factor else Z.div mx factor in
      if Z.eqb hb_mn hb_mx then
        if Z.eqb hb_mn 0 then t
        else
          let mn' := z_cast size signed mn in
          let mx' := z_cast size signed mx in
          let r' := Z.modulo mn' t.(modu) in
          mk_itv (Some mn') (Some mx') r' t.(modu)
      else best_effort
    | _, _ => best_effort
    end.

Lemma pow2_size_rel : forall size,
  1 <= size ->
  0 < Z.pow 2 (size - 1) /\
  Z.pow 2 size = 2 * Z.pow 2 (size - 1).
Proof.
  intros size Hs.
  assert (Hpos : 0 < Z.pow 2 (size - 1)).
  { apply Z.pow_pos_nonneg; lia. }
  split; [exact Hpos |].
  replace size with (Z.succ (size - 1)) at 1 by lia.
  rewrite Z.pow_succ_r by lia. reflexivity.
Qed.

Lemma z_cast_shift : forall size (signed : bool) v,
  1 <= size ->
  let factor := Z.pow 2 size in
  let mask := Z.pow 2 (size - 1) in
  let q := if signed then Z.div (v + mask) factor else Z.div v factor in
  z_cast size signed v = v - q * factor /\
  (if signed then - mask <= z_cast size signed v <= mask - 1
   else 0 <= z_cast size signed v <= factor - 1).
Proof.
  intros size signed v Hs factor mask q.
  pose proof (pow2_size_rel size Hs) as [Hmask Hfac].
  fold mask factor in Hmask, Hfac.
  assert (Hfpos : 0 < factor) by lia.
  unfold z_cast. fold factor mask.
  destruct signed; subst q.
  - pose proof (Z.div_mod (v + mask) factor ltac:(lia)) as Hdm.
    pose proof (Z.mod_pos_bound (v + mask) factor Hfpos) as Hmb.
    lia.
  - pose proof (Z.div_mod v factor ltac:(lia)) as Hdm.
    pose proof (Z.mod_pos_bound v factor Hfpos) as Hmb.
    lia.
Qed.

Theorem cast_wf : forall size signed t,
  1 <= size -> wf t -> wf (cast size signed t).
Proof.
  intros size signed [mn mx r m] Hs [Hm [Hr [Hmn [Hmx Hord]]]].
  unfold cast; simpl in *.
  destruct (Z.leb_spec size 0); [lia |].
  pose proof (pow2_size_rel size Hs) as [Hmask Hfac].
  set (factor := Z.pow 2 size) in *.
  set (mask := Z.pow 2 (size - 1)) in *.
  assert (Hfpos : 0 < factor) by lia.
  assert (Hbest : wf (let gm := Z.gcd factor m in
                      let gr := Z.modulo r gm in
                      let lo := if signed then - mask else 0 in
                      let hi := if signed then mask - 1 else factor - 1 in
                      mk_itv (Some (round_up_to_r lo gr gm))
                             (Some (round_down_to_r hi gr gm)) gr gm)).
  { set (gm := Z.gcd factor m).
    set (gr := Z.modulo r gm).
    set (lo := if signed then - mask else 0).
    set (hi := if signed then mask - 1 else factor - 1).
    assert (Hgm : 0 < gm) by (apply gcd_pos_r; exact Hm).
    pose proof (Z.mod_pos_bound r gm Hgm) as Hgr.
    assert (Hdiv : Z.divide gm factor) by apply Z.gcd_divide_l.
    assert (Hgm_le_fac : gm <= factor) by (apply Z.divide_pos_le; assumption).
    assert (Hspan : hi - lo + 1 = factor) by (subst lo hi; destruct signed; lia).
    unfold wf; simpl. repeat split; try lia;
      try (apply round_up_to_r_mod; assumption);
      try (apply round_down_to_r_mod; assumption).
    pose proof (round_up_to_r_bounds lo gr gm Hgm) as Hrb.
    pose proof (round_up_to_r_mod lo gr gm Hgm Hgr) as Hrm.
    apply (round_down_to_r_greatest hi gr gm (round_up_to_r lo gr gm) Hgm Hgr ltac:(lia) Hrm). }
  destruct mn as [a|], mx as [b|]; try exact Hbest.
  destruct (Z.eqb_spec (if signed then (a + mask) / factor else a / factor)
                       (if signed then (b + mask) / factor else b / factor))
    as [Hhb | _]; [| exact Hbest].
  destruct (Z.eqb_spec (if signed then (a + mask) / factor else a / factor) 0)
    as [Hhb0 | _].
  - unfold wf; simpl. repeat split; try lia; assumption.
  - pose proof (z_cast_shift size signed a Hs) as [Hca _].
    pose proof (z_cast_shift size signed b Hs) as [Hcb _].
    fold factor mask in Hca, Hcb.
    set (q := if signed then (a + mask) / factor else a / factor) in *.
    rewrite <- Hhb in Hcb.
    unfold wf; simpl.
    pose proof (Z.mod_pos_bound (z_cast size signed a) m Hm) as Hza.
    repeat split; try lia; try reflexivity.
    apply mod_eq_iff_divide; [exact Hm |].
    replace (z_cast size signed b - z_cast size signed a) with (b - a) by lia.
    apply mod_eq_iff_divide; [exact Hm |]. rewrite Hmn, Hmx. reflexivity.
Qed.

Theorem cast_sound : forall size signed t,
  1 <= size -> wf t ->
  forall x, gamma t x -> gamma (cast size signed t) (z_cast size signed x).
Proof.
  intros size signed [mn mx r m] Hs [Hm [Hr [Hmn [Hmx Hord]]]] x [Hlo [Hhi Hmod]].
  unfold cast; simpl in *.
  destruct (Z.leb_spec size 0); [lia |].
  pose proof (pow2_size_rel size Hs) as [Hmask Hfac].
  set (factor := Z.pow 2 size) in *.
  set (mask := Z.pow 2 (size - 1)) in *.
  assert (Hfpos : 0 < factor) by lia.
  pose proof (z_cast_shift size signed x Hs) as [Hcx Hcrange].
  fold factor mask in Hcx, Hcrange.
  assert (Hbest : gamma (let gm := Z.gcd factor m in
                         let gr := Z.modulo r gm in
                         let lo := if signed then - mask else 0 in
                         let hi := if signed then mask - 1 else factor - 1 in
                         mk_itv (Some (round_up_to_r lo gr gm))
                                (Some (round_down_to_r hi gr gm)) gr gm)
                        (z_cast size signed x)).
  { set (gm := Z.gcd factor m).
    set (gr := Z.modulo r gm).
    set (lo := if signed then - mask else 0).
    set (hi := if signed then mask - 1 else factor - 1).
    assert (Hgm : 0 < gm) by (apply gcd_pos_r; exact Hm).
    pose proof (Z.mod_pos_bound r gm Hgm) as Hgr.
    assert (Hcxmod : Z.modulo (z_cast size signed x) gm = gr).
    { subst gr.
      apply mod_eq_iff_divide; [exact Hgm |].
      destruct (Z.gcd_divide_l factor m) as [kf Hkf].
      destruct (Z.gcd_divide_r factor m) as [km Hkm].
      fold gm in Hkf, Hkm.
      pose proof (Z.div_mod x m ltac:(lia)) as Hdm.
      rewrite Hmod in Hdm.
      set (qx := if signed then (x + mask) / factor else x / factor) in *.
      set (xm := x / m) in *.
      exists (- qx * kf + xm * km).
      rewrite Hcx.
      replace (x - qx * factor - r) with ((x - r) - qx * factor) by ring.
      replace (x - r) with (m * xm) by lia.
      rewrite Hkf, Hkm. ring. }
    unfold gamma, bound_le, bound_ge; simpl.
    repeat split; try exact Hcxmod.
    - apply round_up_to_r_least; try assumption.
      subst lo; destruct signed; lia.
    - apply round_down_to_r_greatest; try assumption.
      subst hi; destruct signed; lia. }
  destruct mn as [a|], mx as [b|]; try exact Hbest.
  unfold bound_le, bound_ge in *; simpl in *.
  destruct (Z.eqb_spec (if signed then (a + mask) / factor else a / factor)
                       (if signed then (b + mask) / factor else b / factor))
    as [Hhb | _]; [| exact Hbest].
  assert (Hqeq : (if signed then (x + mask) / factor else x / factor) =
                 (if signed then (a + mask) / factor else a / factor)).
  { destruct signed.
    - pose proof (Z.div_le_mono (a + mask) (x + mask) factor Hfpos ltac:(lia)).
      pose proof (Z.div_le_mono (x + mask) (b + mask) factor Hfpos ltac:(lia)).
      lia.
    - pose proof (Z.div_le_mono a x factor Hfpos ltac:(lia)).
      pose proof (Z.div_le_mono x b factor Hfpos ltac:(lia)).
      lia. }
  destruct (Z.eqb_spec (if signed then (a + mask) / factor else a / factor) 0)
    as [Hhb0 | _].
  - rewrite Hqeq, Hhb0 in Hcx.
    replace (z_cast size signed x) with x by lia.
    unfold gamma; simpl. repeat split; assumption.
  - pose proof (z_cast_shift size signed a Hs) as [Hca _].
    pose proof (z_cast_shift size signed b Hs) as [Hcb _].
    fold factor mask in Hca, Hcb.
    rewrite <- Hhb in Hcb.
    rewrite Hqeq in Hcx.
    unfold gamma, bound_le, bound_ge; simpl.
    repeat split; try lia.
    apply mod_eq_iff_divide; [exact Hm |].
    replace (z_cast size signed x - z_cast size signed a) with (x - a) by lia.
    apply mod_eq_iff_divide; [exact Hm |].
    rewrite Hmod, Hmn. reflexivity.
Qed.
