From Stdlib Require Import ZArith Lia Bool List Zwf.
From IvalVerified Require Import IvalSpec.
Open Scope Z_scope.

(** Extended Euclidean algorithm using well-founded recursion on [Zwf 0].
    The [Acc] proof argument lives in [Prop] and is erased during extraction. *)

Lemma zwf_mod_lt : forall a b,
  Z.leb b 0 = false -> Zwf 0 (Z.modulo a b) b.
Proof.
  intros a b Hleb.
  apply Z.leb_gt in Hleb.
  unfold Zwf.
  pose proof (Z.mod_pos_bound a b Hleb). lia.
Qed.

Fixpoint euclid_ext_aux (b : Z) (acc : Acc (Zwf 0) b) {struct acc} : Z -> (Z * (Z * Z)) :=
  fun a =>
    (match Z.leb b 0 as c return (Z.leb b 0 = c -> Z * (Z * Z)) with
     | true => fun _ => (a, (1, 0))
     | false => fun Hfalse =>
       match acc with
       | Acc_intro _ f =>
         let q := Z.div a b in
         let r := Z.modulo a b in
         let '(g, (u, v)) := euclid_ext_aux r (f r (zwf_mod_lt a b Hfalse)) b in
         (g, (v, u - q * v))
       end
     end) eq_refl.

Definition euclid_ext (a b : Z) : Z * (Z * Z) :=
  euclid_ext_aux b (Zwf_well_founded 0 b) a.

Lemma gcd_mod_step : forall a b,
  0 < b -> Z.gcd a b = Z.gcd b (Z.modulo a b).
Proof.
  intros a b Hb.
  pose proof (Z.div_mod a b ltac:(lia)) as Hdm.
  rewrite Hdm at 1.
  rewrite Z.gcd_comm.
  replace (b * (a / b) + a mod b) with (a mod b + (a / b) * b) by lia.
  rewrite Z.gcd_add_mult_diag_r.
  reflexivity.
Qed.

Lemma euclid_ext_aux_spec : forall b acc a,
  0 < a -> 0 <= b ->
  let '(g, (u, v)) := euclid_ext_aux b acc a in
  g = Z.gcd a b /\ u * a + v * b = g /\ 0 < g.
Proof.
  fix IH 2.
  intros b [Hacc] a Ha Hb.
  simpl.
  generalize (eq_refl (Z.leb b 0)).
  generalize (Z.leb b 0) at 2 3 as c.
  intros c Hc.
  destruct c.
  - assert (Hb0 : b = 0).
    { apply Z.leb_le in Hc. lia. }
    subst b.
    rewrite Z.gcd_0_r, Z.abs_eq by lia.
    repeat split; lia.
  - assert (Hbpos : 0 < b).
    { apply Z.leb_gt in Hc. exact Hc. }
    pose proof (Z.mod_pos_bound a b Hbpos) as Hrm.
    specialize (IH (Z.modulo a b) (Hacc (Z.modulo a b) (zwf_mod_lt a b Hc)) b Hbpos ltac:(lia)).
    destruct (euclid_ext_aux (Z.modulo a b) (Hacc (Z.modulo a b) (zwf_mod_lt a b Hc)) b)
      as [g [u v]].
    destruct IH as [Hg [Hbez Hpos]].
    repeat split.
    + rewrite Hg. symmetry. apply gcd_mod_step. exact Hbpos.
    + pose proof (Z.div_mod a b ltac:(lia)) as Hdm.
      nia.
    + exact Hpos.
Qed.

Lemma euclid_ext_spec : forall a b,
  0 < a -> 0 <= b ->
  let '(g, (u, v)) := euclid_ext a b in
  g = Z.gcd a b /\ u * a + v * b = g /\ 0 < g.
Proof.
  intros a b Ha Hb.
  unfold euclid_ext.
  apply euclid_ext_aux_spec; assumption.
Qed.

(** Join (least upper bound). *)

Definition join (t1 t2 : itv) : itv :=
  let m := Z.gcd (Z.gcd t1.(modu) t2.(modu)) (Z.abs (t1.(rem) - t2.(rem))) in
  let r := Z.modulo t1.(rem) m in
  let mn := min_min t1.(min) t2.(min) in
  let mx := max_max t1.(max) t2.(max) in
  mk_itv mn mx r m.

Lemma join_modu_props : forall t1 t2,
  wf t1 -> wf t2 ->
  let m := Z.gcd (Z.gcd t1.(modu) t2.(modu)) (Z.abs (t1.(rem) - t2.(rem))) in
  let r := Z.modulo t1.(rem) m in
  0 < m /\
  0 <= r < m /\
  Z.divide m t1.(modu) /\
  Z.divide m t2.(modu) /\
  Z.modulo t2.(rem) m = r.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] [Hm1 [Hr1 _]] [Hm2 [Hr2 _]].
  simpl in *.
  set (g12 := Z.gcd m1 m2).
  set (m := Z.gcd g12 (Z.abs (r1 - r2))).
  assert (Hg12 : 0 < g12) by (apply gcd_pos_l; exact Hm1).
  assert (Hm : 0 < m) by (apply gcd_pos_l; exact Hg12).
  assert (Hd1 : Z.divide m m1).
  { eapply Z.divide_trans; [apply Z.gcd_divide_l | apply Z.gcd_divide_l]. }
  assert (Hd2 : Z.divide m m2).
  { eapply Z.divide_trans; [apply Z.gcd_divide_l | apply Z.gcd_divide_r]. }
  assert (Hdd : Z.divide m (r2 - r1)).
  { assert (Habs : Z.divide m (Z.abs (r1 - r2))) by apply Z.gcd_divide_r.
    rewrite Z.divide_abs_r in Habs.
    replace (r2 - r1) with (- (r1 - r2)) by lia.
    apply Z.divide_opp_r. exact Habs. }
  pose proof (Z.mod_pos_bound r1 m Hm) as Hr.
  repeat split; try assumption; try lia.
  apply mod_eq_iff_divide; [exact Hm | exact Hdd].
Qed.

Theorem join_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (join t1 t2).
Proof.
  intros t1 t2 Hwf1 Hwf2.
  pose proof (join_modu_props t1 t2 Hwf1 Hwf2) as [Hm [Hr [Hd1 [Hd2 Hr2]]]].
  destruct t1 as [mn1 mx1 r1 m1], t2 as [mn2 mx2 r2 m2].
  destruct Hwf1 as [Hm1 [Hr1 [Hmn1 [Hmx1 Hord1]]]].
  destruct Hwf2 as [Hm2 [Hr2' [Hmn2 [Hmx2 Hord2]]]].
  unfold join, wf in *; simpl in *.
  set (m := Z.gcd (Z.gcd m1 m2) (Z.abs (r1 - r2))) in *.
  repeat split; try lia.
  - destruct mn1 as [a1|], mn2 as [a2|]; simpl; try exact I.
    destruct (Z.min_spec a1 a2) as [[_ Heq] | [_ Heq]]; rewrite Heq.
    + rewrite <- (mod_of_mod_divide a1 m1 m Hm1 Hm Hd1). rewrite Hmn1. reflexivity.
    + rewrite <- (mod_of_mod_divide a2 m2 m Hm2 Hm Hd2). rewrite Hmn2. exact Hr2.
  - destruct mx1 as [b1|], mx2 as [b2|]; simpl; try exact I.
    destruct (Z.max_spec b1 b2) as [[_ Heq] | [_ Heq]]; rewrite Heq.
    + rewrite <- (mod_of_mod_divide b2 m2 m Hm2 Hm Hd2). rewrite Hmx2. exact Hr2.
    + rewrite <- (mod_of_mod_divide b1 m1 m Hm1 Hm Hd1). rewrite Hmx1. reflexivity.
  - destruct mn1 as [a1|], mn2 as [a2|], mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
Qed.

Theorem join_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x, (gamma t1 x \/ gamma t2 x) -> gamma (join t1 t2) x.
Proof.
  intros t1 t2 Hwf1 Hwf2 x [H1 | H2].
  - pose proof (join_modu_props t1 t2 Hwf1 Hwf2) as [Hm [_ [Hd1 _]]].
    destruct t1 as [mn1 mx1 r1 m1], t2 as [mn2 mx2 r2 m2].
    destruct Hwf1 as [Hm1 _].
    destruct H1 as [Hlo [Hhi Hmod]].
    unfold join, gamma, bound_le, bound_ge in *; simpl in *.
    repeat split.
    + destruct mn1 as [a1|], mn2 as [a2|]; simpl in *; try exact I; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
    + rewrite <- (mod_of_mod_divide x m1 _ Hm1 Hm Hd1). rewrite Hmod. reflexivity.
  - pose proof (join_modu_props t1 t2 Hwf1 Hwf2) as [Hm [_ [_ [Hd2 Hr2]]]].
    destruct t1 as [mn1 mx1 r1 m1], t2 as [mn2 mx2 r2 m2].
    destruct Hwf2 as [Hm2 _].
    destruct H2 as [Hlo [Hhi Hmod]].
    unfold join, gamma, bound_le, bound_ge in *; simpl in *.
    repeat split.
    + destruct mn1 as [a1|], mn2 as [a2|]; simpl in *; try exact I; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
    + rewrite <- (mod_of_mod_divide x m2 _ Hm2 Hm Hd2). rewrite Hmod. exact Hr2.
Qed.

Lemma join_sound_l : forall t1 t2 x,
  wf t1 -> wf t2 -> gamma t1 x -> gamma (join t1 t2) x.
Proof.
  intros t1 t2 x H1 H2 Hx. apply join_sound; [exact H1 | exact H2 | left; exact Hx].
Qed.

Lemma join_sound_r : forall t1 t2 x,
  wf t1 -> wf t2 -> gamma t2 x -> gamma (join t1 t2) x.
Proof.
  intros t1 t2 x H1 H2 Hx. apply join_sound; [exact H1 | exact H2 | right; exact Hx].
Qed.

(** Narrow / Meet via the Chinese Remainder Theorem. *)

Definition compute_first_common (mn1 mn2 : option Z) (r m : Z) : option Z :=
  match mn1, mn2 with
  | None, None => None
  | Some a, None | None, Some a => Some (round_up_to_r a r m)
  | Some a1, Some a2 => Some (round_up_to_r (Z.max a1 a2) r m)
  end.

Definition compute_last_common (mx1 mx2 : option Z) (r m : Z) : option Z :=
  match mx1, mx2 with
  | None, None => None
  | Some b, None | None, Some b => Some (round_down_to_r b r m)
  | Some b1, Some b2 => Some (round_down_to_r (Z.min b1 b2) r m)
  end.

Definition narrow (t1 t2 : itv) : or_bottom itv :=
  let '(g, (u, _)) := euclid_ext t1.(modu) t2.(modu) in
  let diff := t2.(rem) - t1.(rem) in
  if Z.eqb (Z.modulo diff g) 0 then
    let k1 := u * Z.div diff g in
    let x0 := t1.(rem) + k1 * t1.(modu) in
    let m := Z.lcm t1.(modu) t2.(modu) in
    let r := Z.modulo x0 m in
    let mn := compute_first_common t1.(min) t2.(min) r m in
    let mx := compute_last_common t1.(max) t2.(max) r m in
    make_or_bottom mn mx r m
  else
    Bottom.

Lemma lcm_pos : forall a b, 0 < a -> 0 < b -> 0 < Z.lcm a b.
Proof.
  intros a b Ha Hb.
  pose proof (Z.lcm_nonneg a b) as Hnn.
  destruct (Z.eq_dec (Z.lcm a b) 0) as [Hz | Hnz]; [| lia].
  apply Z.lcm_eq_0 in Hz. lia.
Qed.

Theorem narrow_wf : forall t1 t2 t,
  wf t1 -> wf t2 -> narrow t1 t2 = Value t -> wf t.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] t [Hm1 _] [Hm2 _] Heq.
  unfold narrow in Heq; simpl in *.
  pose proof (euclid_ext_spec m1 m2 Hm1 ltac:(lia)) as Hext.
  destruct (euclid_ext m1 m2) as [g [u v]].
  destruct Hext as [Hg [Hbez Hgpos]].
  destruct (Z.eqb_spec (Z.modulo (r2 - r1) g) 0) as [Hrem0 | Hremnz]; [| discriminate].
  set (m := Z.lcm m1 m2) in *.
  assert (Hm : 0 < m) by (apply lcm_pos; assumption).
  set (x0 := r1 + u * Z.div (r2 - r1) g * m1) in *.
  set (r := Z.modulo x0 m) in *.
  pose proof (Z.mod_pos_bound x0 m Hm) as Hr.
  unfold make_or_bottom in Heq.
  set (mn := compute_first_common mn1 mn2 r m) in *.
  set (mx := compute_last_common mx1 mx2 r m) in *.
  assert (Hmn_mod : match mn with None => Logic.True | Some a => Z.modulo a m = r end).
  { subst mn. unfold compute_first_common.
    destruct mn1, mn2; simpl; try exact I; apply round_up_to_r_mod; assumption. }
  assert (Hmx_mod : match mx with None => Logic.True | Some b => Z.modulo b m = r end).
  { subst mx. unfold compute_last_common.
    destruct mx1, mx2; simpl; try exact I; apply round_down_to_r_mod; assumption. }
  destruct mn as [a|], mx as [b|]; simpl in Heq.
  - destruct (Z.gtb_spec a b); [discriminate |].
    inversion Heq; subst; clear Heq.
    unfold wf; simpl. repeat split; lia.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl. repeat split; lia.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl. repeat split; lia.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl. repeat split; lia.
Qed.

Lemma crt_solution_mod : forall r1 m1 r2 m2 g u v,
  0 < m1 -> 0 < m2 ->
  0 <= r1 < m1 -> 0 <= r2 < m2 ->
  g = Z.gcd m1 m2 ->
  u * m1 + v * m2 = g ->
  0 < g ->
  Z.modulo (r2 - r1) g = 0 ->
  let x0 := r1 + u * Z.div (r2 - r1) g * m1 in
  Z.modulo x0 m1 = r1 /\ Z.modulo x0 m2 = r2.
Proof.
  intros r1 m1 r2 m2 g u v Hm1 Hm2 Hr1 Hr2 Hg Hbez Hgpos Hdiv x0.
  pose proof (Z.div_mod (r2 - r1) g ltac:(lia)) as Hdm.
  rewrite Hdiv in Hdm.
  split.
  - subst x0.
    rewrite Z.mod_add by lia.
    apply Z.mod_small. exact Hr1.
  - subst x0.
    assert (Hx0 : r1 + u * Z.div (r2 - r1) g * m1 = r2 + (- (v * Z.div (r2 - r1) g)) * m2).
    { nia. }
    rewrite Hx0.
    rewrite Z.mod_add by lia.
    apply Z.mod_small. exact Hr2.
Qed.

Theorem narrow_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x, gamma t1 x -> gamma t2 x ->
  exists t, narrow t1 t2 = Value t /\ gamma t x.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [Hm1 [Hr1 _]] [Hm2 [Hr2 _]] x [Hlo1 [Hhi1 Hmod1]] [Hlo2 [Hhi2 Hmod2]].
  unfold narrow; simpl in *.
  pose proof (euclid_ext_spec m1 m2 Hm1 ltac:(lia)) as Hext.
  destruct (euclid_ext m1 m2) as [g [u v]].
  destruct Hext as [Hg [Hbez Hgpos]].
  assert (Hdiv : Z.modulo (r2 - r1) g = 0).
  { apply Z.mod_divide; [lia |].
    assert (Hd1 : Z.divide g (x - r1)).
    { eapply Z.divide_trans; [rewrite Hg; apply Z.gcd_divide_l |].
      apply mod_eq_iff_divide; [exact Hm1 |].
      rewrite Hmod1, Z.mod_small; [reflexivity | exact Hr1]. }
    assert (Hd2 : Z.divide g (x - r2)).
    { eapply Z.divide_trans; [rewrite Hg; apply Z.gcd_divide_r |].
      apply mod_eq_iff_divide; [exact Hm2 |].
      rewrite Hmod2, Z.mod_small; [reflexivity | exact Hr2]. }
    replace (r2 - r1) with ((x - r1) - (x - r2)) by lia.
    apply Z.divide_sub_r; assumption. }
  rewrite Hdiv, Z.eqb_refl.
  set (x0 := r1 + u * Z.div (r2 - r1) g * m1).
  set (m := Z.lcm m1 m2).
  set (r := Z.modulo x0 m).
  assert (Hm : 0 < m) by (apply lcm_pos; assumption).
  pose proof (Z.mod_pos_bound x0 m Hm) as Hr.
  pose proof (crt_solution_mod r1 m1 r2 m2 g u v Hm1 Hm2 Hr1 Hr2 Hg Hbez Hgpos Hdiv) as [Hx01 Hx02].
  fold x0 in Hx01, Hx02.
  assert (Hxmod : Z.modulo x m = r).
  { subst r. apply mod_eq_iff_divide; [exact Hm |].
    apply Z.lcm_least.
    - apply mod_eq_iff_divide; [exact Hm1 |]. rewrite Hmod1, Hx01. reflexivity.
    - apply mod_eq_iff_divide; [exact Hm2 |]. rewrite Hmod2, Hx02. reflexivity. }
  set (mn := compute_first_common mn1 mn2 r m).
  set (mx := compute_last_common mx1 mx2 r m).
  assert (Hmn_le : bound_le mn x).
  { subst mn. unfold compute_first_common, bound_le in *.
    destruct mn1 as [a1|], mn2 as [a2|]; simpl in *; try exact I;
    apply round_up_to_r_least; try assumption; lia. }
  assert (Hmx_ge : bound_ge mx x).
  { subst mx. unfold compute_last_common, bound_ge in *.
    destruct mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I;
    apply round_down_to_r_greatest; try assumption; lia. }
  unfold make_or_bottom.
  destruct mn as [a|], mx as [b|]; simpl in *.
  - destruct (Z.gtb_spec a b) as [Hgt | Hle]; [lia |].
    eexists; split; [reflexivity |].
    unfold gamma; simpl. repeat split; assumption.
  - eexists; split; [reflexivity |].
    unfold gamma; simpl. repeat split; assumption.
  - eexists; split; [reflexivity |].
    unfold gamma; simpl. repeat split; assumption.
  - eexists; split; [reflexivity |].
    unfold gamma; simpl. repeat split; assumption.
Qed.

Theorem narrow_complete : forall t1 t2 t,
  wf t1 -> wf t2 ->
  narrow t1 t2 = Value t ->
  forall x, gamma t x -> gamma t1 x /\ gamma t2 x.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] t
         [Hm1 [Hr1 _]] [Hm2 [Hr2 _]] Heq x Hx.
  unfold narrow in Heq; simpl in *.
  pose proof (euclid_ext_spec m1 m2 Hm1 ltac:(lia)) as Hext.
  destruct (euclid_ext m1 m2) as [g [u v]].
  destruct Hext as [Hg [Hbez Hgpos]].
  destruct (Z.eqb_spec (Z.modulo (r2 - r1) g) 0) as [Hdiv | _]; [| discriminate].
  set (x0 := r1 + u * Z.div (r2 - r1) g * m1) in *.
  set (m := Z.lcm m1 m2) in *.
  set (r := Z.modulo x0 m) in *.
  assert (Hm : 0 < m) by (apply lcm_pos; assumption).
  pose proof (crt_solution_mod r1 m1 r2 m2 g u v Hm1 Hm2 Hr1 Hr2 Hg Hbez Hgpos Hdiv) as [Hx01 Hx02].
  fold x0 in Hx01, Hx02.
  set (mn := compute_first_common mn1 mn2 r m) in *.
  set (mx := compute_last_common mx1 mx2 r m) in *.
  assert (Ht : t = mk_itv mn mx r m).
  { unfold make_or_bottom in Heq.
    destruct mn as [a|], mx as [b|]; try (inversion Heq; reflexivity).
    destruct (Z.gtb a b); [discriminate | inversion Heq; reflexivity]. }
  subst t.
  destruct Hx as [Hlo [Hhi Hmod]]; simpl in *.
  assert (Hxmod1 : Z.modulo x m1 = r1).
  { rewrite <- (mod_of_mod_divide x m m1 Hm Hm1 (Z.divide_lcm_l m1 m2)).
    rewrite Hmod. unfold r.
    rewrite (mod_of_mod_divide x0 m m1 Hm Hm1 (Z.divide_lcm_l m1 m2)).
    exact Hx01. }
  assert (Hxmod2 : Z.modulo x m2 = r2).
  { rewrite <- (mod_of_mod_divide x m m2 Hm Hm2 (Z.divide_lcm_r m1 m2)).
    rewrite Hmod. unfold r.
    rewrite (mod_of_mod_divide x0 m m2 Hm Hm2 (Z.divide_lcm_r m1 m2)).
    exact Hx02. }
  assert (Hlo_both : bound_le mn1 x /\ bound_le mn2 x).
  { subst mn. unfold compute_first_common, bound_le in *.
    destruct mn1 as [a1|], mn2 as [a2|]; simpl in *;
    try (pose proof (round_up_to_r_bounds (Z.max a1 a2) r m Hm); lia);
    try (pose proof (round_up_to_r_bounds a1 r m Hm); lia);
    try (pose proof (round_up_to_r_bounds a2 r m Hm); lia);
    tauto. }
  assert (Hhi_both : bound_ge mx1 x /\ bound_ge mx2 x).
  { subst mx. unfold compute_last_common, bound_ge in *.
    destruct mx1 as [b1|], mx2 as [b2|]; simpl in *;
    try (pose proof (round_down_to_r_bounds (Z.min b1 b2) r m Hm); lia);
    try (pose proof (round_down_to_r_bounds b1 r m Hm); lia);
    try (pose proof (round_down_to_r_bounds b2 r m Hm); lia);
    tauto. }
  unfold gamma; simpl. intuition.
Qed.

(** Widen with threshold hints. *)

Fixpoint nearest_le_acc (target : Z) (best : option Z) (hs : list Z) : option Z :=
  match hs with
  | nil => best
  | cons h tl =>
    if Z.leb h target then
      let best' :=
        match best with
        | None => Some h
        | Some b => Some (Z.max b h)
        end
      in nearest_le_acc target best' tl
    else nearest_le_acc target best tl
  end.

Definition nearest_le (target : Z) (hs : list Z) : option Z :=
  nearest_le_acc target None hs.

Fixpoint nearest_ge_acc (target : Z) (best : option Z) (hs : list Z) : option Z :=
  match hs with
  | nil => best
  | cons h tl =>
    if Z.leb target h then
      let best' :=
        match best with
        | None => Some h
        | Some b => Some (Z.min b h)
        end
      in nearest_ge_acc target best' tl
    else nearest_ge_acc target best tl
  end.

Definition nearest_ge (target : Z) (hs : list Z) : option Z :=
  nearest_ge_acc target None hs.

Lemma nearest_le_acc_le : forall hs target best v,
  (match best with None => Logic.True | Some b => b <= target end) ->
  nearest_le_acc target best hs = Some v ->
  v <= target.
Proof.
  induction hs as [| h tl IH]; intros target best v Hbest Heq; simpl in Heq.
  - subst. exact Hbest.
  - destruct (Z.leb_spec h target) as [Hle | Hgt].
    + eapply IH; [| exact Heq].
      destruct best as [b|]; simpl in *; lia.
    + eapply IH; [exact Hbest | exact Heq].
Qed.

Lemma nearest_le_spec : forall target hs v,
  nearest_le target hs = Some v -> v <= target.
Proof.
  intros target hs v Heq.
  eapply nearest_le_acc_le with (best := None); [exact I | exact Heq].
Qed.

Lemma nearest_ge_acc_ge : forall hs target best v,
  (match best with None => Logic.True | Some b => target <= b end) ->
  nearest_ge_acc target best hs = Some v ->
  target <= v.
Proof.
  induction hs as [| h tl IH]; intros target best v Hbest Heq; simpl in Heq.
  - subst. exact Hbest.
  - destruct (Z.leb_spec target h) as [Hle | Hgt].
    + eapply IH; [| exact Heq].
      destruct best as [b|]; simpl in *; lia.
    + eapply IH; [exact Hbest | exact Heq].
Qed.

Lemma nearest_ge_spec : forall target hs v,
  nearest_ge target hs = Some v -> target <= v.
Proof.
  intros target hs v Heq.
  eapply nearest_ge_acc_ge with (best := None); [exact I | exact Heq].
Qed.

Definition widen (hints : list Z) (t1 t2 : itv) : itv :=
  if itv_eqb t1 t2 then t2
  else
    let m := Z.gcd (Z.gcd t1.(modu) t2.(modu)) (Z.abs (t1.(rem) - t2.(rem))) in
    let r := Z.modulo t1.(rem) m in
    let mn_base := min_min t1.(min) t2.(min) in
    let mx_base := max_max t1.(max) t2.(max) in
    let mn :=
      if bound_eqb t1.(min) mn_base then mn_base
      else
        match mn_base with
        | None => None
        | Some b =>
          match nearest_le b hints with
          | None => None
          | Some v => Some (round_up_to_r v r m)
          end
        end
    in
    let mx :=
      if bound_eqb t1.(max) mx_base then mx_base
      else
        match mx_base with
        | None => None
        | Some b =>
          match nearest_ge b hints with
          | None => None
          | Some v => Some (round_down_to_r v r m)
          end
        end
    in
    mk_itv mn mx r m.

Lemma itv_eqb_eq : forall t1 t2, itv_eqb t1 t2 = true -> t1 = t2.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] Heq.
  unfold itv_eqb, bound_eqb in Heq; simpl in Heq.
  rewrite !andb_true_iff in Heq.
  destruct Heq as [[[Hmn Hmx] Hr] Hm].
  rewrite Z.eqb_eq in Hr, Hm.
  assert (Hmn' : mn1 = mn2).
  { destruct mn1, mn2; try discriminate; try reflexivity.
    rewrite Z.eqb_eq in Hmn. congruence. }
  assert (Hmx' : mx1 = mx2).
  { destruct mx1, mx2; try discriminate; try reflexivity.
    rewrite Z.eqb_eq in Hmx. congruence. }
  congruence.
Qed.

Theorem widen_wf : forall hints t1 t2,
  wf t1 -> wf t2 -> wf (widen hints t1 t2).
Proof.
  intros hints t1 t2 Hwf1 Hwf2.
  unfold widen.
  destruct (itv_eqb t1 t2) eqn:Heq; [exact Hwf2 |].
  pose proof (join_wf t1 t2 Hwf1 Hwf2) as Hjwf.
  pose proof (join_modu_props t1 t2 Hwf1 Hwf2) as [Hm [Hr [Hd1 [Hd2 Hr2]]]].
  unfold join, wf in Hjwf; simpl in Hjwf.
  destruct Hjwf as [_ [_ [Hmn_base_mod [Hmx_base_mod Hbase_ord]]]].
  set (m := Z.gcd (Z.gcd t1.(modu) t2.(modu)) (Z.abs (t1.(rem) - t2.(rem)))) in *.
  set (r := Z.modulo t1.(rem) m) in *.
  set (mn_base := min_min t1.(min) t2.(min)) in *.
  set (mx_base := max_max t1.(max) t2.(max)) in *.
  set (mn := if bound_eqb t1.(min) mn_base then mn_base
             else match mn_base with
                  | None => None
                  | Some b => match nearest_le b hints with
                              | None => None
                              | Some v => Some (round_up_to_r v r m)
                              end
                  end).
  set (mx := if bound_eqb t1.(max) mx_base then mx_base
             else match mx_base with
                  | None => None
                  | Some b => match nearest_ge b hints with
                              | None => None
                              | Some v => Some (round_down_to_r v r m)
                              end
                  end).
  assert (Hmn_le : match mn, mn_base with
                   | Some a, Some b => a <= b
                   | Some _, None => Logic.False
                   | None, _ => Logic.True
                   end).
  { subst mn. destruct (bound_eqb t1.(min) mn_base).
    - destruct mn_base; [lia | exact I].
    - destruct mn_base as [b|]; [| exact I].
      destruct (nearest_le b hints) as [v|] eqn:Hnl; [| exact I].
      apply nearest_le_spec in Hnl.
      apply round_up_to_r_least; assumption. }
  assert (Hmx_ge : match mx_base, mx with
                   | Some a, Some b => a <= b
                   | None, Some _ => Logic.False
                   | _, None => Logic.True
                   end).
  { subst mx. destruct (bound_eqb t1.(max) mx_base).
    - destruct mx_base; [lia | exact I].
    - destruct mx_base as [b|]; [| exact I].
      destruct (nearest_ge b hints) as [v|] eqn:Hng; [| exact I].
      apply nearest_ge_spec in Hng.
      apply round_down_to_r_greatest; assumption. }
  unfold wf; simpl. repeat split; try lia.
  - subst mn. destruct (bound_eqb t1.(min) mn_base); [exact Hmn_base_mod |].
    destruct mn_base as [b|]; [| exact I].
    destruct (nearest_le b hints) as [v|]; [| exact I].
    apply round_up_to_r_mod; assumption.
  - subst mx. destruct (bound_eqb t1.(max) mx_base); [exact Hmx_base_mod |].
    destruct mx_base as [b|]; [| exact I].
    destruct (nearest_ge b hints) as [v|]; [| exact I].
    apply round_down_to_r_mod; assumption.
  - destruct mn as [a|], mx as [b|]; try exact I.
    destruct mn_base as [ab|], mx_base as [bb|]; try contradiction; lia.
Qed.

Theorem widen_sound : forall hints t1 t2,
  wf t1 -> wf t2 ->
  forall x, (gamma t1 x \/ gamma t2 x) -> gamma (widen hints t1 t2) x.
Proof.
  intros hints t1 t2 Hwf1 Hwf2 x Hx.
  unfold widen.
  destruct (itv_eqb t1 t2) eqn:Heq.
  { apply itv_eqb_eq in Heq. subst t2. destruct Hx; assumption. }
  pose proof (join_sound t1 t2 Hwf1 Hwf2 x Hx) as Hj.
  pose proof (join_wf t1 t2 Hwf1 Hwf2) as Hjwf.
  pose proof (join_modu_props t1 t2 Hwf1 Hwf2) as [Hm [Hr _]].
  unfold join, gamma, wf in *; simpl in *.
  destruct Hj as [Hjlo [Hjhi Hjmod]].
  destruct Hjwf as [_ [_ [Hmn_base_mod [Hmx_base_mod _]]]].
  set (m := Z.gcd (Z.gcd t1.(modu) t2.(modu)) (Z.abs (t1.(rem) - t2.(rem)))) in *.
  set (r := Z.modulo t1.(rem) m) in *.
  set (mn_base := min_min t1.(min) t2.(min)) in *.
  set (mx_base := max_max t1.(max) t2.(max)) in *.
  repeat split; try exact Hjmod.
  - destruct (bound_eqb t1.(min) mn_base); [exact Hjlo |].
    destruct mn_base as [b|]; [| exact I].
    destruct (nearest_le b hints) as [v|] eqn:Hnl; [| exact I].
    apply nearest_le_spec in Hnl.
    unfold bound_le in *.
    pose proof (round_up_to_r_least v r m b Hm Hr Hnl Hmn_base_mod).
    lia.
  - destruct (bound_eqb t1.(max) mx_base); [exact Hjhi |].
    destruct mx_base as [b|]; [| exact I].
    destruct (nearest_ge b hints) as [v|] eqn:Hng; [| exact I].
    apply nearest_ge_spec in Hng.
    unfold bound_ge in *.
    pose proof (round_down_to_r_greatest v r m b Hm Hr Hng Hmx_base_mod).
    lia.
Qed.
