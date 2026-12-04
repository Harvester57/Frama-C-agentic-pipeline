From Stdlib Require Import ZArith Lia Bool List Zwf.
From IvalVerified Require Import IvalSpec IvalLattice IvalArith.
Open Scope Z_scope.

(** Milestone 2: Bitwise and shift transfer functions, proved well-formed and
    sound with zero axioms directly against Rocq [Stdlib.ZArith] bit-level
    two's-complement semantics ([Z.lnot], [Z.land], [Z.lor], [Z.lxor],
    [Z.shiftl], [Z.shiftr]). *)

(** Concrete bit-extraction semantics matching Frama-C [Z.extract_bits]. *)

Definition z_extract_bits (start stop v : Z) : Z :=
  Z.modulo (Z.shiftr v start) (Z.pow 2 (stop - start + 1)).

(** Shift cap preventing unbounded power-of-2 blowup on huge shift counts. *)

Definition shift_cap : Z := 1024.

(** Smallest power-of-2 bitmask [2^k - 1 >= n] for [n >= 0]. *)

Definition bit_mask (n : Z) : Z :=
  if Z.leb n 0 then 0 else Z.pow 2 (Z.log2 n + 1) - 1.

Lemma bit_mask_spec : forall n,
  0 <= n ->
  exists k, 0 <= k /\ bit_mask n = Z.pow 2 k - 1 /\ n <= bit_mask n.
Proof.
  intros n Hn.
  unfold bit_mask.
  destruct (Z.leb_spec n 0) as [Hle | Hgt].
  - exists 0. simpl. lia.
  - exists (Z.log2 n + 1).
    pose proof (Z.log2_nonneg n) as Hln.
    pose proof (Z.log2_spec n Hgt) as [_ Hlt].
    repeat split; lia.
Qed.

Lemma bit_mask_nonneg : forall n, 0 <= bit_mask n.
Proof.
  intros n. unfold bit_mask.
  destruct (Z.leb_spec n 0) as [Hle | Hgt]; [lia |].
  pose proof (Z.log2_nonneg n).
  pose proof (Z.pow_pos_nonneg 2 (Z.log2 n + 1) ltac:(lia) ltac:(lia)).
  lia.
Qed.

(** Largest power-of-2 divisor of [m > 0], via well-founded recursion on [Zwf 0]. *)

Lemma zwf_half_lt : forall m,
  Z.leb m 0 = false ->
  Z.eqb (Z.modulo m 2) 0 = true ->
  Zwf 0 (Z.div m 2) m.
Proof.
  intros m Hgt Hev.
  apply Z.leb_gt in Hgt.
  apply Z.eqb_eq in Hev.
  unfold Zwf.
  pose proof (Z.div_mod m 2 ltac:(lia)).
  lia.
Qed.

Fixpoint pow2_factor_aux (m : Z) (acc : Acc (Zwf 0) m) {struct acc} : Z :=
  (match Z.leb m 0 as c return (Z.leb m 0 = c -> Z) with
   | true => fun _ => 1
   | false => fun Hgt =>
     (match Z.eqb (Z.modulo m 2) 0 as e return (Z.eqb (Z.modulo m 2) 0 = e -> Z) with
      | true => fun Hev =>
        match acc with
        | Acc_intro _ f =>
          2 * pow2_factor_aux (Z.div m 2) (f (Z.div m 2) (zwf_half_lt m Hgt Hev))
        end
      | false => fun _ => 1
      end) eq_refl
   end) eq_refl.

Definition pow2_factor (m : Z) : Z :=
  pow2_factor_aux m (Zwf_well_founded 0 m).

Lemma pow2_factor_aux_spec : forall m acc,
  0 < m ->
  exists k, 0 <= k /\ pow2_factor_aux m acc = Z.pow 2 k /\ Z.divide (Z.pow 2 k) m.
Proof.
  fix IH 2.
  intros m [Hacc] Hm.
  simpl.
  generalize (eq_refl (Z.leb m 0)).
  generalize (Z.leb m 0) at 2 3 as c.
  intros c Hc. destruct c.
  - apply Z.leb_le in Hc. lia.
  - generalize (eq_refl (Z.eqb (Z.modulo m 2) 0)).
    generalize (Z.eqb (Z.modulo m 2) 0) at 2 3 as e.
    intros e He. destruct e.
    + apply Z.eqb_eq in He as Hev.
      pose proof (Z.div_mod m 2 ltac:(lia)) as Hdm.
      assert (Hhalf : 0 < Z.div m 2) by lia.
      destruct (IH (Z.div m 2) (Hacc (Z.div m 2) (zwf_half_lt m Hc He)) Hhalf)
        as [k [Hk [Hpow [q Hq]]]].
      exists (k + 1).
      rewrite Hpow.
      replace (k + 1) with (Z.succ k) by lia.
      rewrite Z.pow_succ_r by lia.
      repeat split; try lia.
      exists q. lia.
    + exists 0. simpl. repeat split; [lia | exists m; lia].
Qed.

Lemma pow2_factor_spec : forall m,
  0 < m ->
  exists k, 0 <= k /\ pow2_factor m = Z.pow 2 k /\ Z.divide (Z.pow 2 k) m.
Proof.
  intros m Hm. unfold pow2_factor. apply pow2_factor_aux_spec. exact Hm.
Qed.

(** Bit-level arithmetic lemmas (all axiom-free via [Z.testbit] and [Z.bits_inj']). *)

Lemma testbit_high_zero_nonneg : forall x k,
  0 <= k -> 0 <= x < Z.pow 2 k ->
  forall i, k <= i -> Z.testbit x i = false.
Proof.
  intros x k Hk [Hx0 Hxlt] i Hi.
  destruct (Z.eq_dec x 0) as [Hxz | Hxnz].
  - subst x. apply Z.bits_0.
  - apply Z.bits_above_log2; [exact Hx0 |].
    assert (Hlt : Z.log2 x < k) by (apply Z.log2_lt_pow2; lia).
    lia.
Qed.

Lemma nonneg_lt_pow2_of_bits : forall x k,
  0 <= k -> 0 <= x ->
  (forall i, k <= i -> Z.testbit x i = false) ->
  x < Z.pow 2 k.
Proof.
  intros x k Hk Hx0 Hbits.
  assert (Heq : Z.modulo x (Z.pow 2 k) = x).
  { apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i k) as [Hlt | Hge].
    - apply Z.mod_pow2_bits_low; assumption.
    - rewrite Z.mod_pow2_bits_high by lia.
      symmetry. apply Hbits. exact Hge. }
  pose proof (Z.mod_pos_bound x (Z.pow 2 k) (Z.pow_pos_nonneg 2 k ltac:(lia) Hk)).
  lia.
Qed.

Lemma land_nonneg_le_l : forall x y,
  0 <= x -> 0 <= Z.land x y <= x.
Proof.
  intros x y Hx.
  split.
  - apply Z.land_nonneg. left. exact Hx.
  - assert (Hstep : forall n a b,
      0 <= a -> a < Z.pow 2 (Z.of_nat n) -> Z.land a b <= a).
    { induction n as [| n IH]; intros a b Ha0 Halt.
      - simpl in Halt. assert (Ha : a = 0) by lia. subst a.
        rewrite Z.land_0_l. lia.
      - pose proof (Z.div_mod a 2 ltac:(lia)) as Hda.
        pose proof (Z.mod_pos_bound a 2 ltac:(lia)) as Hma.
        pose proof (Z.div_mod (Z.land a b) 2 ltac:(lia)) as Hdland.
        pose proof (Z.mod_pos_bound (Z.land a b) 2 ltac:(lia)) as Hmland.
        assert (Hdiv_land : Z.div (Z.land a b) 2 = Z.land (Z.div a 2) (Z.div b 2)).
        { change 2 with (Z.pow 2 1).
          rewrite <- !Z.shiftr_div_pow2 by lia.
          apply Z.bits_inj'. intros i Hi.
          rewrite Z.shiftr_spec, !Z.land_spec, !Z.shiftr_spec by lia.
          reflexivity. }
        assert (Hmod_le : Z.modulo (Z.land a b) 2 <= Z.modulo a 2).
        { rewrite <- !Z.bit0_mod.
          rewrite Z.land_spec.
          destruct (Z.testbit a 0), (Z.testbit b 0); simpl; lia. }
        assert (Hpow_succ : Z.pow 2 (Z.of_nat (S n)) = 2 * Z.pow 2 (Z.of_nat n)).
        { rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia. reflexivity. }
        assert (Hih : Z.land (Z.div a 2) (Z.div b 2) <= Z.div a 2).
        { apply IH; [lia | lia]. }
        lia. }
    destruct (Z.eq_dec x 0) as [Hx0 | Hxnz].
    + subst x. rewrite Z.land_0_l. lia.
    + apply Hstep with (n := Z.to_nat (Z.log2 x + 1)); [exact Hx |].
      pose proof (Z.log2_nonneg x).
      pose proof (Z.log2_spec x ltac:(lia)) as [_ Hlt].
      rewrite Z2Nat.id by lia. exact Hlt.
Qed.

Lemma land_nonneg_le_r : forall x y,
  0 <= y -> 0 <= Z.land x y <= y.
Proof.
  intros x y Hy. rewrite Z.land_comm. apply land_nonneg_le_l. exact Hy.
Qed.

Lemma lor_nonneg_bounds : forall x y k,
  0 <= k ->
  0 <= x < Z.pow 2 k ->
  0 <= y < Z.pow 2 k ->
  Z.max x y <= Z.lor x y /\ Z.lor x y < Z.pow 2 k.
Proof.
  intros x y k Hk Hx Hy.
  assert (Hge_l : x <= Z.lor x y).
  { assert (Hnot : Z.land (Z.lnot x) (Z.lnot y) = Z.lnot (Z.lor x y)).
    { apply Z.bits_inj'. intros i Hi.
      rewrite Z.land_spec, !Z.lnot_spec, Z.lor_spec by exact Hi.
      destruct (Z.testbit x i), (Z.testbit y i); reflexivity. }
    assert (Hstep : forall n a b,
      0 <= a -> 0 <= b -> a < Z.pow 2 (Z.of_nat n) -> b < Z.pow 2 (Z.of_nat n) ->
      a <= Z.lor a b).
    { induction n as [| n IH]; intros a b Ha0 Hb0 Halt Hblt.
      - simpl in Halt. assert (Ha : a = 0) by lia. subst a.
        rewrite Z.lor_0_l. lia.
      - pose proof (Z.div_mod a 2 ltac:(lia)) as Hda.
        pose proof (Z.mod_pos_bound a 2 ltac:(lia)) as Hma.
        pose proof (Z.div_mod b 2 ltac:(lia)) as Hdb.
        pose proof (Z.mod_pos_bound b 2 ltac:(lia)) as Hmb.
        pose proof (Z.div_mod (Z.lor a b) 2 ltac:(lia)) as Hdlor.
        pose proof (Z.mod_pos_bound (Z.lor a b) 2 ltac:(lia)) as Hmlor.
        assert (Hdiv_lor : Z.div (Z.lor a b) 2 = Z.lor (Z.div a 2) (Z.div b 2)).
        { change 2 with (Z.pow 2 1).
          rewrite <- !Z.shiftr_div_pow2 by lia.
          apply Z.bits_inj'. intros i Hi.
          rewrite Z.shiftr_spec, !Z.lor_spec, !Z.shiftr_spec by lia.
          reflexivity. }
        assert (Hmod_ge : Z.modulo a 2 <= Z.modulo (Z.lor a b) 2).
        { rewrite <- !Z.bit0_mod.
          rewrite Z.lor_spec.
          destruct (Z.testbit a 0), (Z.testbit b 0); simpl; lia. }
        assert (Hpow_succ : Z.pow 2 (Z.of_nat (S n)) = 2 * Z.pow 2 (Z.of_nat n)).
        { rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia. reflexivity. }
        assert (Hih : Z.div a 2 <= Z.lor (Z.div a 2) (Z.div b 2)).
        { apply IH; lia. }
        lia. }
    apply Hstep with (n := Z.to_nat k); try lia;
      rewrite Z2Nat.id by lia; lia. }
  assert (Hge_r : y <= Z.lor x y).
  { rewrite Z.lor_comm.
    (* reuse symmetric bound *)
    assert (Hstep : forall n a b,
      0 <= a -> 0 <= b -> a < Z.pow 2 (Z.of_nat n) -> b < Z.pow 2 (Z.of_nat n) ->
      a <= Z.lor a b).
    { induction n as [| n IH]; intros a b Ha0 Hb0 Halt Hblt.
      - simpl in Halt. assert (Ha : a = 0) by lia. subst a.
        rewrite Z.lor_0_l. lia.
      - pose proof (Z.div_mod a 2 ltac:(lia)) as Hda.
        pose proof (Z.mod_pos_bound a 2 ltac:(lia)) as Hma.
        pose proof (Z.div_mod b 2 ltac:(lia)) as Hdb.
        pose proof (Z.mod_pos_bound b 2 ltac:(lia)) as Hmb.
        pose proof (Z.div_mod (Z.lor a b) 2 ltac:(lia)) as Hdlor.
        pose proof (Z.mod_pos_bound (Z.lor a b) 2 ltac:(lia)) as Hmlor.
        assert (Hdiv_lor : Z.div (Z.lor a b) 2 = Z.lor (Z.div a 2) (Z.div b 2)).
        { change 2 with (Z.pow 2 1).
          rewrite <- !Z.shiftr_div_pow2 by lia.
          apply Z.bits_inj'. intros i Hi.
          rewrite Z.shiftr_spec, !Z.lor_spec, !Z.shiftr_spec by lia.
          reflexivity. }
        assert (Hmod_ge : Z.modulo a 2 <= Z.modulo (Z.lor a b) 2).
        { rewrite <- !Z.bit0_mod.
          rewrite Z.lor_spec.
          destruct (Z.testbit a 0), (Z.testbit b 0); simpl; lia. }
        assert (Hpow_succ : Z.pow 2 (Z.of_nat (S n)) = 2 * Z.pow 2 (Z.of_nat n)).
        { rewrite Nat2Z.inj_succ, Z.pow_succ_r by lia. reflexivity. }
        assert (Hih : Z.div a 2 <= Z.lor (Z.div a 2) (Z.div b 2)).
        { apply IH; lia. }
        lia. }
    apply Hstep with (n := Z.to_nat k); try lia;
      rewrite Z2Nat.id by lia; lia. }
  split; [lia |].
  apply nonneg_lt_pow2_of_bits; [exact Hk | |].
  - apply Z.lor_nonneg. lia.
  - intros i Hi. rewrite Z.lor_spec.
    rewrite (testbit_high_zero_nonneg x k Hk Hx i Hi).
    rewrite (testbit_high_zero_nonneg y k Hk Hy i Hi).
    reflexivity.
Qed.

Lemma lnot_eq_opp_pred : forall x, Z.lnot x = - x - 1.
Proof.
  intros x. unfold Z.lnot, Z.pred. lia.
Qed.

Lemma land_neg_bounds : forall x y a1 a2,
  a1 <= x -> x < 0 ->
  a2 <= y -> y < 0 ->
  - bit_mask (Z.max (- a1 - 1) (- a2 - 1)) - 1 <= Z.land x y <= Z.min x y.
Proof.
  intros x y a1 a2 Hax Hx Hay Hy.
  set (x' := Z.lnot x).
  set (y' := Z.lnot y).
  assert (Hx' : 0 <= x' /\ x' <= - a1 - 1) by (subst x'; rewrite lnot_eq_opp_pred; lia).
  assert (Hy' : 0 <= y' /\ y' <= - a2 - 1) by (subst y'; rewrite lnot_eq_opp_pred; lia).
  assert (Hdm : Z.land x y = Z.lnot (Z.lor x' y')).
  { apply Z.bits_inj'. intros i Hi.
    subst x' y'.
    rewrite Z.land_spec, Z.lnot_spec, Z.lor_spec, !Z.lnot_spec by exact Hi.
    destruct (Z.testbit x i), (Z.testbit y i); reflexivity. }
  destruct (bit_mask_spec (Z.max (- a1 - 1) (- a2 - 1)) ltac:(lia))
    as [k [Hk [Hmk Hle]]].
  pose proof (lor_nonneg_bounds x' y' k Hk ltac:(lia) ltac:(lia)) as [Hlor_ge Hlor_lt].
  rewrite Hdm, lnot_eq_opp_pred.
  subst x' y'. rewrite !lnot_eq_opp_pred in *.
  lia.
Qed.

Lemma land_neg_le_min : forall x y,
  x < 0 -> y < 0 -> Z.land x y <= Z.min x y.
Proof.
  intros x y Hx Hy.
  pose proof (land_neg_bounds x y x y ltac:(lia) Hx ltac:(lia) Hy).
  lia.
Qed.

Lemma lxor_nonneg_bounds : forall x y k,
  0 <= k ->
  0 <= x < Z.pow 2 k ->
  0 <= y < Z.pow 2 k ->
  0 <= Z.lxor x y < Z.pow 2 k.
Proof.
  intros x y k Hk Hx Hy.
  assert (Hnn : 0 <= Z.lxor x y).
  { apply Z.lxor_nonneg. lia. }
  split; [exact Hnn |].
  apply nonneg_lt_pow2_of_bits; [exact Hk | exact Hnn |].
  intros i Hi. rewrite Z.lxor_spec.
  rewrite (testbit_high_zero_nonneg x k Hk Hx i Hi).
  rewrite (testbit_high_zero_nonneg y k Hk Hy i Hi).
  reflexivity.
Qed.

Lemma land_mod_pow2 : forall x y k,
  0 <= k ->
  Z.modulo (Z.land x y) (Z.pow 2 k) =
  Z.land (Z.modulo x (Z.pow 2 k)) (Z.modulo y (Z.pow 2 k)).
Proof.
  intros x y k Hk.
  apply Z.bits_inj'. intros i Hi.
  rewrite Z.land_spec.
  destruct (Z.lt_ge_cases i k) as [Hlt | Hge].
  - rewrite !Z.mod_pow2_bits_low by assumption.
    apply Z.land_spec.
  - rewrite !Z.mod_pow2_bits_high by lia.
    reflexivity.
Qed.

Lemma lxor_mod_pow2 : forall x y k,
  0 <= k ->
  Z.modulo (Z.lxor x y) (Z.pow 2 k) =
  Z.lxor (Z.modulo x (Z.pow 2 k)) (Z.modulo y (Z.pow 2 k)).
Proof.
  intros x y k Hk.
  apply Z.bits_inj'. intros i Hi.
  rewrite Z.lxor_spec.
  destruct (Z.lt_ge_cases i k) as [Hlt | Hge].
  - rewrite !Z.mod_pow2_bits_low by assumption.
    apply Z.lxor_spec.
  - rewrite !Z.mod_pow2_bits_high by lia.
    reflexivity.
Qed.

Lemma lxor_lnot_l : forall x y, Z.lxor (Z.lnot x) y = Z.lnot (Z.lxor x y).
Proof.
  intros x y. apply Z.bits_inj'. intros i Hi.
  rewrite Z.lxor_spec, !Z.lnot_spec, Z.lxor_spec by exact Hi.
  destruct (Z.testbit x i), (Z.testbit y i); reflexivity.
Qed.

Lemma lxor_lnot_r : forall x y, Z.lxor x (Z.lnot y) = Z.lnot (Z.lxor x y).
Proof.
  intros x y. rewrite Z.lxor_comm, lxor_lnot_l, Z.lxor_comm. reflexivity.
Qed.

Lemma lxor_lnot_lr : forall x y, Z.lxor (Z.lnot x) (Z.lnot y) = Z.lxor x y.
Proof.
  intros x y. rewrite lxor_lnot_l, lxor_lnot_r, Z.lnot_involutive. reflexivity.
Qed.

(** 1. Bitwise signed NOT: [Z.lnot x = - x - 1]. *)

Definition bitwise_signed_not (t : itv) : itv :=
  add_singleton_int (-1) (neg t).

Theorem bitwise_signed_not_wf : forall t,
  wf t -> wf (bitwise_signed_not t).
Proof.
  intros t Hwf. unfold bitwise_signed_not.
  apply add_singleton_int_wf, neg_wf. exact Hwf.
Qed.

Theorem bitwise_signed_not_sound : forall t,
  wf t -> forall x, gamma t x -> gamma (bitwise_signed_not t) (Z.lnot x).
Proof.
  intros t Hwf x Hx. unfold bitwise_signed_not.
  rewrite lnot_eq_opp_pred.
  replace (- x - 1) with (-1 + - x) by lia.
  apply add_singleton_int_sound; [apply neg_wf; exact Hwf |].
  apply neg_sound; assumption.
Qed.

(** 2. Bitwise unsigned NOT at bit-width [size >= 1]. *)

Definition bitwise_unsigned_not (size : Z) (t : itv) : itv :=
  cast size false (bitwise_signed_not t).

Theorem bitwise_unsigned_not_wf : forall size t,
  1 <= size -> wf t -> wf (bitwise_unsigned_not size t).
Proof.
  intros size t Hs Hwf. unfold bitwise_unsigned_not.
  apply cast_wf; [exact Hs | apply bitwise_signed_not_wf; exact Hwf].
Qed.

Theorem bitwise_unsigned_not_sound : forall size t,
  1 <= size -> wf t ->
  forall x, gamma t x ->
  gamma (bitwise_unsigned_not size t) (z_cast size false (Z.lnot x)).
Proof.
  intros size t Hs Hwf x Hx. unfold bitwise_unsigned_not.
  apply cast_sound; [exact Hs | apply bitwise_signed_not_wf; exact Hwf |].
  apply bitwise_signed_not_sound; assumption.
Qed.

(** Helpers for sign-splitting and congruence refinement in binary bitwise ops. *)

Definition is_singleton_val (t : itv) : option Z :=
  match t.(min), t.(max) with
  | Some a, Some b => if Z.eqb a b then Some a else None
  | _, _ => None
  end.

Lemma is_singleton_val_spec : forall t v,
  is_singleton_val t = Some v ->
  forall x, gamma t x -> x = v.
Proof.
  intros [mn mx r m] v Heq x [Hlo [Hhi _]].
  unfold is_singleton_val in Heq; simpl in *.
  destruct mn as [a|], mx as [b|]; try discriminate.
  destruct (Z.eqb_spec a b); [| discriminate].
  inversion Heq; subst. unfold bound_le, bound_ge in *. lia.
Qed.

Definition refine_with_mod (base : itv) (r m : Z) : itv :=
  match make None None r m with
  | Bottom => base
  | Value cong =>
    match narrow base cong with
    | Bottom => base
    | Value res => res
    end
  end.

Lemma refine_with_mod_wf : forall base r m,
  wf base -> wf (refine_with_mod base r m).
Proof.
  intros base r m Hwf. unfold refine_with_mod.
  destruct (make None None r m) as [| cong] eqn:Hmk; [exact Hwf |].
  pose proof (make_wf None None r m cong Hmk) as Hcwf.
  destruct (narrow base cong) as [| res] eqn:Hnar; [exact Hwf |].
  eapply narrow_wf; [exact Hwf | exact Hcwf | exact Hnar].
Qed.

Lemma refine_with_mod_sound : forall base r m x,
  wf base -> 0 < m ->
  gamma base x -> Z.modulo x m = Z.modulo r m ->
  gamma (refine_with_mod base r m) x.
Proof.
  intros base r m x Hwf Hm Hx Hmod. unfold refine_with_mod.
  pose proof (make_sound None None r m x Hm) as Hms.
  destruct (make None None r m) as [| cong] eqn:Hmk.
  - exfalso. apply Hms. repeat split; exact Hmod.
  - pose proof (make_wf None None r m cong Hmk) as Hcwf.
    assert (Hcx : gamma cong x).
    { apply Hms. repeat split; exact Hmod. }
    destruct (narrow_sound base cong Hwf Hcwf x Hx Hcx) as [res [Hnar Hrx]].
    rewrite Hnar. exact Hrx.
Qed.

Definition opt_min_upper (u1 u2 : option Z) : option Z :=
  match u1, u2 with
  | Some a, Some b => Some (Z.min a b)
  | Some a, None | None, Some a => Some a
  | None, None => None
  end.

(** 3. Bitwise AND over all [Z] via sign-quadrant splitting + power-of-2 congruence. *)

Definition bitwise_and_quad (t1 t2 : itv) : itv :=
  match t1.(min), t1.(max), t2.(min), t2.(max) with
  | Some a1, _, Some a2, _ =>
    if Z.geb a1 0 && Z.geb a2 0 then
      inject_range (Some 0) (opt_min_upper t1.(max) t2.(max))
    else
      match t1.(max), t2.(max) with
      | Some b1, Some b2 =>
        if Z.ltb b1 0 && Z.ltb b2 0 then
          let lo := - bit_mask (Z.max (- a1 - 1) (- a2 - 1)) - 1 in
          inject_range (Some lo) (Some (Z.min b1 b2))
        else if Z.geb a1 0 then
          inject_range (Some 0) (Some b1)
        else if Z.geb a2 0 then
          inject_range (Some 0) (Some b2)
        else top
      | Some b1, None =>
        if Z.geb a1 0 then inject_range (Some 0) (Some b1) else top
      | None, Some b2 =>
        if Z.geb a2 0 then inject_range (Some 0) (Some b2) else top
      | None, None =>
        if Z.geb a1 0 || Z.geb a2 0 then inject_range (Some 0) None else top
      end
  | Some a1, _, None, _ =>
    if Z.geb a1 0 then inject_range (Some 0) t1.(max)
    else
      match t1.(max), t2.(max) with
      | Some b1, Some b2 =>
        if Z.ltb b1 0 && Z.ltb b2 0 then inject_range None (Some (Z.min b1 b2))
        else top
      | _, _ => top
      end
  | None, _, Some a2, _ =>
    if Z.geb a2 0 then inject_range (Some 0) t2.(max)
    else
      match t1.(max), t2.(max) with
      | Some b1, Some b2 =>
        if Z.ltb b1 0 && Z.ltb b2 0 then inject_range None (Some (Z.min b1 b2))
        else top
      | _, _ => top
      end
  | None, _, None, _ =>
    match t1.(max), t2.(max) with
    | Some b1, Some b2 =>
      if Z.ltb b1 0 && Z.ltb b2 0 then inject_range None (Some (Z.min b1 b2))
      else top
    | _, _ => top
    end
  end.

Lemma bitwise_and_quad_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (bitwise_and_quad t1 t2).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [_ [_ [_ [_ Hord1]]]] [_ [_ [_ [_ Hord2]]]].
  unfold bitwise_and_quad; simpl in *.
  destruct mn1 as [a1|], mn2 as [a2|].
  - destruct (Z.geb_spec a1 0), (Z.geb_spec a2 0); simpl.
    + apply inject_range_wf.
      destruct mx1 as [b1|], mx2 as [b2|]; simpl in *; try exact I; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try lia;
        destruct (Z.geb_spec a1 0); try lia; apply inject_range_wf; lia.
      * destruct (Z.geb_spec a1 0); [apply inject_range_wf; lia | lia].
      * destruct (Z.geb_spec a2 0); [lia | apply top_wf].
      * destruct (Z.geb_spec a1 0); [simpl; apply inject_range_wf; exact I | lia].
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try lia;
        destruct (Z.geb_spec a1 0); try lia;
        destruct (Z.geb_spec a2 0); try lia;
        apply inject_range_wf; lia.
      * destruct (Z.geb_spec a1 0); [lia | apply top_wf].
      * destruct (Z.geb_spec a2 0); [apply inject_range_wf; lia | lia].
      * destruct (Z.geb_spec a1 0); [lia |].
        destruct (Z.geb_spec a2 0); [simpl; apply inject_range_wf; exact I | lia].
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl.
        -- apply inject_range_wf.
           destruct (bit_mask_spec (Z.max (- a1 - 1) (- a2 - 1)) ltac:(lia))
             as [k [Hk [Hmk Hle]]].
           lia.
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_wf].
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_wf].
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_wf].
      * destruct (Z.geb_spec a1 0); [lia | apply top_wf].
      * destruct (Z.geb_spec a2 0); [lia | apply top_wf].
      * destruct (Z.geb_spec a1 0); [lia |].
        destruct (Z.geb_spec a2 0); [lia | apply top_wf].
  - destruct (Z.geb_spec a1 0).
    + apply inject_range_wf. destruct mx1 as [b1|]; simpl in *; [lia | exact I].
    + destruct mx1 as [b1|], mx2 as [b2|]; try apply top_wf.
      destruct (Z.ltb b1 0 && Z.ltb b2 0); [apply inject_range_wf; exact I | apply top_wf].
  - destruct (Z.geb_spec a2 0).
    + apply inject_range_wf. destruct mx2 as [b2|]; simpl in *; [lia | exact I].
    + destruct mx1 as [b1|], mx2 as [b2|]; try apply top_wf.
      destruct (Z.ltb b1 0 && Z.ltb b2 0); [apply inject_range_wf; exact I | apply top_wf].
  - destruct mx1 as [b1|], mx2 as [b2|]; try apply top_wf.
    destruct (Z.ltb b1 0 && Z.ltb b2 0); [apply inject_range_wf; exact I | apply top_wf].
Qed.

Lemma bitwise_and_quad_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y ->
  gamma (bitwise_and_quad t1 t2) (Z.land x y).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] Hwf1 Hwf2
         x y [Hxlo [Hxhi _]] [Hylo [Hyhi _]].
  unfold bitwise_and_quad, bound_le, bound_ge in *; simpl in *.
  destruct mn1 as [a1|], mn2 as [a2|].
  - destruct (Z.geb_spec a1 0), (Z.geb_spec a2 0); simpl.
    + apply inject_range_sound.
      pose proof (land_nonneg_le_l x y ltac:(lia)).
      pose proof (land_nonneg_le_r x y ltac:(lia)).
      destruct mx1 as [b1|], mx2 as [b2|]; unfold bound_le, bound_ge; simpl; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try lia;
        destruct (Z.geb_spec a1 0); try lia;
        apply inject_range_sound; unfold bound_le, bound_ge; simpl;
        pose proof (land_nonneg_le_l x y ltac:(lia)); lia.
      * destruct (Z.geb_spec a1 0); [| lia].
        apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        pose proof (land_nonneg_le_l x y ltac:(lia)); lia.
      * destruct (Z.geb_spec a2 0); [lia | apply top_sound].
      * destruct (Z.geb_spec a1 0); [| lia].
        simpl. apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        pose proof (land_nonneg_le_l x y ltac:(lia)); lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try lia;
        destruct (Z.geb_spec a1 0); try lia;
        destruct (Z.geb_spec a2 0); try lia;
        apply inject_range_sound; unfold bound_le, bound_ge; simpl;
        pose proof (land_nonneg_le_r x y ltac:(lia)); lia.
      * destruct (Z.geb_spec a1 0); [lia | apply top_sound].
      * destruct (Z.geb_spec a2 0); [| lia].
        apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        pose proof (land_nonneg_le_r x y ltac:(lia)); lia.
      * destruct (Z.geb_spec a1 0); [lia |].
        destruct (Z.geb_spec a2 0); [| lia].
        simpl. apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        pose proof (land_nonneg_le_r x y ltac:(lia)); lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; simpl in *.
      * destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl.
        -- apply inject_range_sound; unfold bound_le, bound_ge; simpl.
           pose proof (land_neg_bounds x y a1 a2 Hxlo ltac:(lia) Hylo ltac:(lia)).
           lia.
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_sound].
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_sound].
        -- destruct (Z.geb_spec a1 0); [lia |].
           destruct (Z.geb_spec a2 0); [lia | apply top_sound].
      * destruct (Z.geb_spec a1 0); [lia | apply top_sound].
      * destruct (Z.geb_spec a2 0); [lia | apply top_sound].
      * destruct (Z.geb_spec a1 0); [lia |].
        destruct (Z.geb_spec a2 0); [lia | apply top_sound].
  - destruct (Z.geb_spec a1 0).
    + apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      pose proof (land_nonneg_le_l x y ltac:(lia)).
      destruct mx1 as [b1|]; simpl in *; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; try apply top_sound.
      destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try apply top_sound.
      apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      pose proof (land_neg_le_min x y ltac:(lia) ltac:(lia)). lia.
  - destruct (Z.geb_spec a2 0).
    + apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      pose proof (land_nonneg_le_r x y ltac:(lia)).
      destruct mx2 as [b2|]; simpl in *; lia.
    + destruct mx1 as [b1|], mx2 as [b2|]; try apply top_sound.
      destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try apply top_sound.
      apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      pose proof (land_neg_le_min x y ltac:(lia) ltac:(lia)). lia.
  - destruct mx1 as [b1|], mx2 as [b2|]; try apply top_sound.
    destruct (Z.ltb_spec b1 0), (Z.ltb_spec b2 0); simpl; try apply top_sound.
    apply inject_range_sound; unfold bound_le, bound_ge; simpl.
    pose proof (land_neg_le_min x y ltac:(lia) ltac:(lia)). lia.
Qed.

Definition split_sign (t : itv) : or_bottom itv * or_bottom itv :=
  (narrow t (inject_range None (Some (-1))),
   narrow t (inject_range (Some 0) None)).

Definition quad_app (f : itv -> itv -> itv) (a b : or_bottom itv) : or_bottom itv :=
  match a, b with
  | Value u, Value v => Value (f u v)
  | _, _ => Bottom
  end.

Definition eval_quads (f : itv -> itv -> itv) (t1 t2 : itv) : itv :=
  let n1 := narrow t1 (inject_range None (Some (-1))) in
  let p1 := narrow t1 (inject_range (Some 0) None) in
  let n2 := narrow t2 (inject_range None (Some (-1))) in
  let p2 := narrow t2 (inject_range (Some 0) None) in
  match
    bottom_join
      (bottom_join (quad_app f n1 n2) (quad_app f n1 p2))
      (bottom_join (quad_app f p1 n2) (quad_app f p1 p2))
  with
  | Value res => res
  | Bottom => top
  end.

Lemma bottom_join_wf : forall a b r,
  (match a with Value t => wf t | Bottom => Logic.True end) ->
  (match b with Value t => wf t | Bottom => Logic.True end) ->
  bottom_join a b = Value r -> wf r.
Proof.
  intros [| u] [| v] r Hu Hv Heq; simpl in *; try discriminate;
    try (inversion Heq; subst; assumption).
  inversion Heq; subst. apply join_wf; assumption.
Qed.

Lemma bottom_join_sound_l : forall a b u x,
  (match a with Value t => wf t | Bottom => Logic.True end) ->
  (match b with Value t => wf t | Bottom => Logic.True end) ->
  a = Value u -> gamma u x ->
  exists r, bottom_join a b = Value r /\ gamma r x.
Proof.
  intros [| u0] [| v] u x Hu Hv Ha Hx; simpl in *; try discriminate;
    inversion Ha; subst u0.
  - exists u; split; [reflexivity | exact Hx].
  - exists (join u v); split; [reflexivity | apply join_sound_l; assumption].
Qed.

Lemma bottom_join_sound_r : forall a b v x,
  (match a with Value t => wf t | Bottom => Logic.True end) ->
  (match b with Value t => wf t | Bottom => Logic.True end) ->
  b = Value v -> gamma v x ->
  exists r, bottom_join a b = Value r /\ gamma r x.
Proof.
  intros [| u] [| v0] v x Hu Hv Hb Hx; simpl in *; try discriminate;
    inversion Hb; subst v0.
  - exists v; split; [reflexivity | exact Hx].
  - exists (join u v); split; [reflexivity | apply join_sound_r; assumption].
Qed.

Lemma eval_quads_wf : forall f t1 t2,
  (forall u v, wf u -> wf v -> wf (f u v)) ->
  wf t1 -> wf t2 -> wf (eval_quads f t1 t2).
Proof.
  intros f t1 t2 Hf H1 H2.
  unfold eval_quads.
  assert (Hneg_wf : wf (inject_range None (Some (-1)))) by (apply inject_range_wf; exact I).
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  assert (Hn1 : match narrow t1 (inject_range None (Some (-1))) with Value t => wf t | Bottom => Logic.True end).
  { destruct (narrow t1 (inject_range None (Some (-1)))) eqn:E; [exact I | eapply narrow_wf; [exact H1 | exact Hneg_wf | exact E]]. }
  assert (Hp1 : match narrow t1 (inject_range (Some 0) None) with Value t => wf t | Bottom => Logic.True end).
  { destruct (narrow t1 (inject_range (Some 0) None)) eqn:E; [exact I | eapply narrow_wf; [exact H1 | exact Hpos_wf | exact E]]. }
  assert (Hn2 : match narrow t2 (inject_range None (Some (-1))) with Value t => wf t | Bottom => Logic.True end).
  { destruct (narrow t2 (inject_range None (Some (-1)))) eqn:E; [exact I | eapply narrow_wf; [exact H2 | exact Hneg_wf | exact E]]. }
  assert (Hp2 : match narrow t2 (inject_range (Some 0) None) with Value t => wf t | Bottom => Logic.True end).
  { destruct (narrow t2 (inject_range (Some 0) None)) eqn:E; [exact I | eapply narrow_wf; [exact H2 | exact Hpos_wf | exact E]]. }
  assert (Happ_wf : forall a b,
    (match a with Value t => wf t | Bottom => Logic.True end) ->
    (match b with Value t => wf t | Bottom => Logic.True end) ->
    match quad_app f a b with Value t => wf t | Bottom => Logic.True end).
  { intros [| u] [| v] Ha Hb; simpl; try exact I. apply Hf; assumption. }
  assert (Hbj_wf : forall a b,
    (match a with Value t => wf t | Bottom => Logic.True end) ->
    (match b with Value t => wf t | Bottom => Logic.True end) ->
    match bottom_join a b with Value t => wf t | Bottom => Logic.True end).
  { intros a b Ha Hb. destruct (bottom_join a b) eqn:E; [exact I | eapply bottom_join_wf; [exact Ha | exact Hb | exact E]]. }
  pose proof (Hbj_wf _ _ (Hbj_wf _ _ (Happ_wf _ _ Hn1 Hn2) (Happ_wf _ _ Hn1 Hp2))
                         (Hbj_wf _ _ (Happ_wf _ _ Hp1 Hn2) (Happ_wf _ _ Hp1 Hp2))) as Hall.
  destruct (bottom_join _ _); [apply top_wf | exact Hall].
Qed.

Lemma eval_quads_sound : forall f op t1 t2,
  (forall u v, wf u -> wf v -> wf (f u v)) ->
  (forall u v, wf u -> wf v -> forall x y, gamma u x -> gamma v y -> gamma (f u v) (op x y)) ->
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (eval_quads f t1 t2) (op x y).
Proof.
  intros f op t1 t2 Hfwf Hfsound H1 H2 x y Hx Hy.
  unfold eval_quads.
  assert (Hneg_wf : wf (inject_range None (Some (-1)))) by (apply inject_range_wf; exact I).
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  set (n1 := narrow t1 (inject_range None (Some (-1)))).
  set (p1 := narrow t1 (inject_range (Some 0) None)).
  set (n2 := narrow t2 (inject_range None (Some (-1)))).
  set (p2 := narrow t2 (inject_range (Some 0) None)).
  assert (Hn1 : match n1 with Value t => wf t | Bottom => Logic.True end).
  { subst n1. destruct (narrow t1 (inject_range None (Some (-1)))) eqn:E; [exact I | eapply narrow_wf; [exact H1 | exact Hneg_wf | exact E]]. }
  assert (Hp1 : match p1 with Value t => wf t | Bottom => Logic.True end).
  { subst p1. destruct (narrow t1 (inject_range (Some 0) None)) eqn:E; [exact I | eapply narrow_wf; [exact H1 | exact Hpos_wf | exact E]]. }
  assert (Hn2 : match n2 with Value t => wf t | Bottom => Logic.True end).
  { subst n2. destruct (narrow t2 (inject_range None (Some (-1)))) eqn:E; [exact I | eapply narrow_wf; [exact H2 | exact Hneg_wf | exact E]]. }
  assert (Hp2 : match p2 with Value t => wf t | Bottom => Logic.True end).
  { subst p2. destruct (narrow t2 (inject_range (Some 0) None)) eqn:E; [exact I | eapply narrow_wf; [exact H2 | exact Hpos_wf | exact E]]. }
  cbv zeta. fold n1 p1 n2 p2.
  assert (Happ_wf : forall a b,
    (match a with Value t => wf t | Bottom => Logic.True end) ->
    (match b with Value t => wf t | Bottom => Logic.True end) ->
    match quad_app f a b with Value t => wf t | Bottom => Logic.True end).
  { intros [| u] [| v] Ha Hb; simpl; try exact I. apply Hfwf; assumption. }
  assert (Hbj_wf : forall a b,
    (match a with Value t => wf t | Bottom => Logic.True end) ->
    (match b with Value t => wf t | Bottom => Logic.True end) ->
    match bottom_join a b with Value t => wf t | Bottom => Logic.True end).
  { intros a b Ha Hb. destruct (bottom_join a b) eqn:E; [exact I | eapply bottom_join_wf; [exact Ha | exact Hb | exact E]]. }
  pose proof (Happ_wf _ _ Hn1 Hn2) as Hq1.
  pose proof (Happ_wf _ _ Hn1 Hp2) as Hq2.
  pose proof (Happ_wf _ _ Hp1 Hn2) as Hq3.
  pose proof (Happ_wf _ _ Hp1 Hp2) as Hq4.
  pose proof (Hbj_wf _ _ Hq1 Hq2) as Hleft_wf.
  pose proof (Hbj_wf _ _ Hq3 Hq4) as Hright_wf.
  destruct (Z.le_gt_cases 0 x) as [Hx0 | Hxneg], (Z.le_gt_cases 0 y) as [Hy0 | Hyneg].
  - (* x >= 0, y >= 0 -> p1, p2 *)
    assert (Hx_in : gamma (inject_range (Some 0) None) x) by (apply inject_range_sound; simpl; lia).
    assert (Hy_in : gamma (inject_range (Some 0) None) y) by (apply inject_range_sound; simpl; lia).
    destruct (narrow_sound t1 _ H1 Hpos_wf x Hx Hx_in) as [u [Hu Hux]].
    destruct (narrow_sound t2 _ H2 Hpos_wf y Hy Hy_in) as [v [Hv Hvy]].
    fold p1 in Hu. fold p2 in Hv.
    assert (Hwfu : wf u) by (rewrite Hu in Hp1; exact Hp1).
    assert (Hwfv : wf v) by (rewrite Hv in Hp2; exact Hp2).
    assert (Happ : quad_app f p1 p2 = Value (f u v)) by (unfold quad_app; rewrite Hu, Hv; reflexivity).
    destruct (bottom_join_sound_r _ _ (f u v) (op x y) Hq3 Hq4 Happ (Hfsound u v Hwfu Hwfv x y Hux Hvy))
      as [r1 [Hr1 Hrx1]].
    destruct (bottom_join_sound_r _ _ r1 (op x y) Hleft_wf Hright_wf Hr1 Hrx1)
      as [r2 [Hr2 Hrx2]].
    rewrite Hr2. exact Hrx2.
  - (* x >= 0, y < 0 -> p1, n2 *)
    assert (Hx_in : gamma (inject_range (Some 0) None) x) by (apply inject_range_sound; simpl; lia).
    assert (Hy_in : gamma (inject_range None (Some (-1))) y) by (apply inject_range_sound; simpl; lia).
    destruct (narrow_sound t1 _ H1 Hpos_wf x Hx Hx_in) as [u [Hu Hux]].
    destruct (narrow_sound t2 _ H2 Hneg_wf y Hy Hy_in) as [v [Hv Hvy]].
    fold p1 in Hu. fold n2 in Hv.
    assert (Hwfu : wf u) by (rewrite Hu in Hp1; exact Hp1).
    assert (Hwfv : wf v) by (rewrite Hv in Hn2; exact Hn2).
    assert (Happ : quad_app f p1 n2 = Value (f u v)) by (unfold quad_app; rewrite Hu, Hv; reflexivity).
    destruct (bottom_join_sound_l _ _ (f u v) (op x y) Hq3 Hq4 Happ (Hfsound u v Hwfu Hwfv x y Hux Hvy))
      as [r1 [Hr1 Hrx1]].
    destruct (bottom_join_sound_r _ _ r1 (op x y) Hleft_wf Hright_wf Hr1 Hrx1)
      as [r2 [Hr2 Hrx2]].
    rewrite Hr2. exact Hrx2.
  - (* x < 0, y >= 0 -> n1, p2 *)
    assert (Hx_in : gamma (inject_range None (Some (-1))) x) by (apply inject_range_sound; simpl; lia).
    assert (Hy_in : gamma (inject_range (Some 0) None) y) by (apply inject_range_sound; simpl; lia).
    destruct (narrow_sound t1 _ H1 Hneg_wf x Hx Hx_in) as [u [Hu Hux]].
    destruct (narrow_sound t2 _ H2 Hpos_wf y Hy Hy_in) as [v [Hv Hvy]].
    fold n1 in Hu. fold p2 in Hv.
    assert (Hwfu : wf u) by (rewrite Hu in Hn1; exact Hn1).
    assert (Hwfv : wf v) by (rewrite Hv in Hp2; exact Hp2).
    assert (Happ : quad_app f n1 p2 = Value (f u v)) by (unfold quad_app; rewrite Hu, Hv; reflexivity).
    destruct (bottom_join_sound_r _ _ (f u v) (op x y) Hq1 Hq2 Happ (Hfsound u v Hwfu Hwfv x y Hux Hvy))
      as [r1 [Hr1 Hrx1]].
    destruct (bottom_join_sound_l _ _ r1 (op x y) Hleft_wf Hright_wf Hr1 Hrx1)
      as [r2 [Hr2 Hrx2]].
    rewrite Hr2. exact Hrx2.
  - (* x < 0, y < 0 -> n1, n2 *)
    assert (Hx_in : gamma (inject_range None (Some (-1))) x) by (apply inject_range_sound; simpl; lia).
    assert (Hy_in : gamma (inject_range None (Some (-1))) y) by (apply inject_range_sound; simpl; lia).
    destruct (narrow_sound t1 _ H1 Hneg_wf x Hx Hx_in) as [u [Hu Hux]].
    destruct (narrow_sound t2 _ H2 Hneg_wf y Hy Hy_in) as [v [Hv Hvy]].
    fold n1 in Hu. fold n2 in Hv.
    assert (Hwfu : wf u) by (rewrite Hu in Hn1; exact Hn1).
    assert (Hwfv : wf v) by (rewrite Hv in Hn2; exact Hn2).
    assert (Happ : quad_app f n1 n2 = Value (f u v)) by (unfold quad_app; rewrite Hu, Hv; reflexivity).
    destruct (bottom_join_sound_l _ _ (f u v) (op x y) Hq1 Hq2 Happ (Hfsound u v Hwfu Hwfv x y Hux Hvy))
      as [r1 [Hr1 Hrx1]].
    destruct (bottom_join_sound_l _ _ r1 (op x y) Hleft_wf Hright_wf Hr1 Hrx1)
      as [r2 [Hr2 Hrx2]].
    rewrite Hr2. exact Hrx2.
Qed.

Definition bitwise_and (t1 t2 : itv) : itv :=
  match is_singleton_val t1, is_singleton_val t2 with
  | Some a, Some b => inject_singleton (Z.land a b)
  | Some a, None =>
    if Z.eqb a 0 then inject_singleton 0
    else if Z.eqb a (-1) then t2
    else
      let base := eval_quads bitwise_and_quad t1 t2 in
      let p := pow2_factor t2.(modu) in
      let r := Z.land (Z.modulo a p) (Z.modulo t2.(rem) p) in
      refine_with_mod base r p
  | None, Some b =>
    if Z.eqb b 0 then inject_singleton 0
    else if Z.eqb b (-1) then t1
    else
      let base := eval_quads bitwise_and_quad t1 t2 in
      let p := pow2_factor t1.(modu) in
      let r := Z.land (Z.modulo t1.(rem) p) (Z.modulo b p) in
      refine_with_mod base r p
  | None, None =>
    let base := eval_quads bitwise_and_quad t1 t2 in
    let p := Z.min (pow2_factor t1.(modu)) (pow2_factor t2.(modu)) in
    let r := Z.land (Z.modulo t1.(rem) p) (Z.modulo t2.(rem) p) in
    refine_with_mod base r p
  end.

Lemma min_pow2_eq : forall k1 k2,
  0 <= k1 -> 0 <= k2 ->
  Z.min (Z.pow 2 k1) (Z.pow 2 k2) = Z.pow 2 (Z.min k1 k2).
Proof.
  intros k1 k2 H1 H2.
  destruct (Z.le_ge_cases k1 k2).
  - rewrite (Z.min_l k1 k2) by lia.
    apply Z.min_l. apply Z.pow_le_mono_r; lia.
  - rewrite (Z.min_r k1 k2) by lia.
    apply Z.min_r. apply Z.pow_le_mono_r; lia.
Qed.

Theorem bitwise_and_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (bitwise_and t1 t2).
Proof.
  intros t1 t2 H1 H2. unfold bitwise_and.
  destruct (is_singleton_val t1) as [a|], (is_singleton_val t2) as [b|].
  - apply inject_singleton_wf.
  - destruct (Z.eqb a 0); [apply inject_singleton_wf |].
    destruct (Z.eqb a (-1)); [exact H2 |].
    apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_and_quad_wf | exact H1 | exact H2].
  - destruct (Z.eqb b 0); [apply inject_singleton_wf |].
    destruct (Z.eqb b (-1)); [exact H1 |].
    apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_and_quad_wf | exact H1 | exact H2].
  - apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_and_quad_wf | exact H1 | exact H2].
Qed.

Theorem bitwise_and_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (bitwise_and t1 t2) (Z.land x y).
Proof.
  intros t1 t2 H1 H2 x y Hx Hy.
  assert (Hbase : gamma (eval_quads bitwise_and_quad t1 t2) (Z.land x y)).
  { apply eval_quads_sound;
      [exact bitwise_and_quad_wf | exact bitwise_and_quad_sound | exact H1 | exact H2 | exact Hx | exact Hy]. }
  assert (Hbwf : wf (eval_quads bitwise_and_quad t1 t2)).
  { apply eval_quads_wf; [exact bitwise_and_quad_wf | exact H1 | exact H2]. }
  assert (Hm1 : 0 < t1.(modu)) by (destruct H1; assumption).
  assert (Hm2 : 0 < t2.(modu)) by (destruct H2; assumption).
  assert (Hxmod : Z.modulo x t1.(modu) = t1.(rem)) by (destruct Hx as [_ [_ ?]]; assumption).
  assert (Hymod : Z.modulo y t2.(modu) = t2.(rem)) by (destruct Hy as [_ [_ ?]]; assumption).
  unfold bitwise_and.
  destruct (is_singleton_val t1) as [a|] eqn:Hs1, (is_singleton_val t2) as [b|] eqn:Hs2.
  - pose proof (is_singleton_val_spec t1 a Hs1 x Hx).
    pose proof (is_singleton_val_spec t2 b Hs2 y Hy).
    subst x y. apply inject_singleton_sound. reflexivity.
  - pose proof (is_singleton_val_spec t1 a Hs1 x Hx). subst x.
    destruct (Z.eqb_spec a 0).
    + subst a. rewrite Z.land_0_l. apply inject_singleton_sound. reflexivity.
    + destruct (Z.eqb_spec a (-1)).
      * subst a. rewrite Z.land_m1_l. exact Hy.
      * destruct (pow2_factor_spec t2.(modu) Hm2) as [k2 [Hk2 [Hp2 Hd2]]].
        assert (Hppos : 0 < Z.pow 2 k2) by (apply Z.pow_pos_nonneg; lia).
        apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
        rewrite Hp2.
        rewrite land_mod_pow2 by exact Hk2.
        rewrite <- (mod_of_mod_divide y t2.(modu) (Z.pow 2 k2) Hm2 Hppos Hd2).
        rewrite Hymod.
        rewrite <- land_mod_pow2 by exact Hk2.
        rewrite Z.mod_mod by lia.
        rewrite land_mod_pow2 by exact Hk2.
        reflexivity.
  - pose proof (is_singleton_val_spec t2 b Hs2 y Hy). subst y.
    destruct (Z.eqb_spec b 0).
    + subst b. rewrite Z.land_0_r. apply inject_singleton_sound. reflexivity.
    + destruct (Z.eqb_spec b (-1)).
      * subst b. rewrite Z.land_m1_r. exact Hx.
      * destruct (pow2_factor_spec t1.(modu) Hm1) as [k1 [Hk1 [Hp1 Hd1]]].
        assert (Hppos : 0 < Z.pow 2 k1) by (apply Z.pow_pos_nonneg; lia).
        apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
        rewrite Hp1.
        rewrite land_mod_pow2 by exact Hk1.
        rewrite <- (mod_of_mod_divide x t1.(modu) (Z.pow 2 k1) Hm1 Hppos Hd1).
        rewrite Hxmod.
        rewrite <- land_mod_pow2 by exact Hk1.
        rewrite Z.mod_mod by lia.
        rewrite land_mod_pow2 by exact Hk1.
        reflexivity.
  - destruct (pow2_factor_spec t1.(modu) Hm1) as [k1 [Hk1 [Hp1 Hd1]]].
    destruct (pow2_factor_spec t2.(modu) Hm2) as [k2 [Hk2 [Hp2 Hd2]]].
    set (k := Z.min k1 k2).
    assert (Hk : 0 <= k) by lia.
    assert (Hp : Z.min (pow2_factor t1.(modu)) (pow2_factor t2.(modu)) = Z.pow 2 k).
    { rewrite Hp1, Hp2. apply min_pow2_eq; assumption. }
    assert (Hppos : 0 < Z.pow 2 k) by (apply Z.pow_pos_nonneg; lia).
    assert (Hdk1 : Z.divide (Z.pow 2 k) (Z.pow 2 k1)).
    { exists (Z.pow 2 (k1 - k)). rewrite <- Z.pow_add_r by lia. f_equal. lia. }
    assert (Hdk2 : Z.divide (Z.pow 2 k) (Z.pow 2 k2)).
    { exists (Z.pow 2 (k2 - k)). rewrite <- Z.pow_add_r by lia. f_equal. lia. }
    assert (Hdm1 : Z.divide (Z.pow 2 k) t1.(modu)) by (eapply Z.divide_trans; [exact Hdk1 | exact Hd1]).
    assert (Hdm2 : Z.divide (Z.pow 2 k) t2.(modu)) by (eapply Z.divide_trans; [exact Hdk2 | exact Hd2]).
    apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
    rewrite Hp.
    rewrite land_mod_pow2 by exact Hk.
    rewrite <- (mod_of_mod_divide x t1.(modu) (Z.pow 2 k) Hm1 Hppos Hdm1).
    rewrite <- (mod_of_mod_divide y t2.(modu) (Z.pow 2 k) Hm2 Hppos Hdm2).
    rewrite Hxmod, Hymod.
    rewrite <- land_mod_pow2 by exact Hk.
    rewrite Z.mod_mod by lia.
    rewrite land_mod_pow2 by exact Hk.
    reflexivity.
Qed.

(** 4. Bitwise OR over all [Z] via exact De Morgan duality. *)

Definition bitwise_or (t1 t2 : itv) : itv :=
  bitwise_signed_not (bitwise_and (bitwise_signed_not t1) (bitwise_signed_not t2)).

Lemma lor_de_morgan : forall x y,
  Z.lor x y = Z.lnot (Z.land (Z.lnot x) (Z.lnot y)).
Proof.
  intros x y. apply Z.bits_inj'. intros i Hi.
  rewrite Z.lor_spec, Z.lnot_spec, Z.land_spec, !Z.lnot_spec by exact Hi.
  destruct (Z.testbit x i), (Z.testbit y i); reflexivity.
Qed.

Theorem bitwise_or_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (bitwise_or t1 t2).
Proof.
  intros t1 t2 H1 H2. unfold bitwise_or.
  apply bitwise_signed_not_wf, bitwise_and_wf; apply bitwise_signed_not_wf; assumption.
Qed.

Theorem bitwise_or_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (bitwise_or t1 t2) (Z.lor x y).
Proof.
  intros t1 t2 H1 H2 x y Hx Hy. unfold bitwise_or.
  rewrite lor_de_morgan.
  apply bitwise_signed_not_sound;
    [apply bitwise_and_wf; apply bitwise_signed_not_wf; assumption |].
  apply bitwise_and_sound;
    try (apply bitwise_signed_not_wf; assumption);
    apply bitwise_signed_not_sound; assumption.
Qed.

(** 5. Bitwise XOR over all [Z] via sign-quadrant splitting + power-of-2 congruence. *)

Definition bitwise_xor_quad (t1 t2 : itv) : itv :=
  match t1.(min), t1.(max), t2.(min), t2.(max) with
  | Some a1, Some b1, Some a2, Some b2 =>
    if Z.geb a1 0 && Z.geb a2 0 then
      inject_range (Some 0) (Some (bit_mask (Z.max b1 b2)))
    else if Z.ltb b1 0 && Z.ltb b2 0 then
      inject_range (Some 0) (Some (bit_mask (Z.max (- a1 - 1) (- a2 - 1))))
    else if Z.geb a1 0 && Z.ltb b2 0 then
      let m := bit_mask (Z.max b1 (- a2 - 1)) in
      inject_range (Some (- m - 1)) (Some (-1))
    else if Z.ltb b1 0 && Z.geb a2 0 then
      let m := bit_mask (Z.max (- a1 - 1) b2) in
      inject_range (Some (- m - 1)) (Some (-1))
    else top
  | _, _, _, _ =>
    let p1 := match t1.(min) with Some a => Z.geb a 0 | None => false end in
    let n1 := match t1.(max) with Some b => Z.ltb b 0 | None => false end in
    let p2 := match t2.(min) with Some a => Z.geb a 0 | None => false end in
    let n2 := match t2.(max) with Some b => Z.ltb b 0 | None => false end in
    if (p1 && p2) || (n1 && n2) then inject_range (Some 0) None
    else if (p1 && n2) || (n1 && p2) then inject_range None (Some (-1))
    else top
  end.

Lemma bitwise_xor_quad_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (bitwise_xor_quad t1 t2).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] _ _.
  unfold bitwise_xor_quad; simpl.
  assert (Hsign_wf :
    wf (let p1 := match mn1 with Some a => Z.geb a 0 | None => false end in
        let n1 := match mx1 with Some b => Z.ltb b 0 | None => false end in
        let p2 := match mn2 with Some a => Z.geb a 0 | None => false end in
        let n2 := match mx2 with Some b => Z.ltb b 0 | None => false end in
        if (p1 && p2) || (n1 && n2) then inject_range (Some 0) None
        else if (p1 && n2) || (n1 && p2) then inject_range None (Some (-1))
        else top)).
  { cbv zeta.
    destruct ((match mn1 with Some a => Z.geb a 0 | None => false end &&
                match mn2 with Some a => Z.geb a 0 | None => false end) ||
               (match mx1 with Some b => Z.ltb b 0 | None => false end &&
                match mx2 with Some b => Z.ltb b 0 | None => false end)).
    - apply inject_range_wf; exact I.
    - destruct ((match mn1 with Some a => Z.geb a 0 | None => false end &&
                 match mx2 with Some b => Z.ltb b 0 | None => false end) ||
                (match mx1 with Some b => Z.ltb b 0 | None => false end &&
                 match mn2 with Some a => Z.geb a 0 | None => false end)).
      + apply inject_range_wf; exact I.
      + apply top_wf. }
  destruct mn1 as [a1|], mx1 as [b1|], mn2 as [a2|], mx2 as [b2|]; try exact Hsign_wf.
  destruct (Z.geb a1 0 && Z.geb a2 0).
  { apply inject_range_wf. apply bit_mask_nonneg. }
  destruct (Z.ltb b1 0 && Z.ltb b2 0).
  { apply inject_range_wf. apply bit_mask_nonneg. }
  destruct (Z.geb a1 0 && Z.ltb b2 0).
  { apply inject_range_wf. pose proof (bit_mask_nonneg (Z.max b1 (- a2 - 1))). lia. }
  destruct (Z.ltb b1 0 && Z.geb a2 0).
  { apply inject_range_wf. pose proof (bit_mask_nonneg (Z.max (- a1 - 1) b2)). lia. }
  apply top_wf.
Qed.

Lemma bitwise_xor_quad_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y ->
  gamma (bitwise_xor_quad t1 t2) (Z.lxor x y).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] _ _ x y [Hxlo [Hxhi _]] [Hylo [Hyhi _]].
  unfold bitwise_xor_quad, bound_le, bound_ge in *; simpl in *.
  assert (Hsign_branch :
    gamma
      (let p1 := match mn1 with Some a => Z.geb a 0 | None => false end in
       let n1 := match mx1 with Some b => Z.ltb b 0 | None => false end in
       let p2 := match mn2 with Some a => Z.geb a 0 | None => false end in
       let n2 := match mx2 with Some b => Z.ltb b 0 | None => false end in
       if (p1 && p2) || (n1 && n2) then inject_range (Some 0) None
       else if (p1 && n2) || (n1 && p2) then inject_range None (Some (-1))
       else top)
      (Z.lxor x y)).
  { assert (Hp1 : (match mn1 with Some a => Z.geb a 0 | None => false end) = true -> 0 <= x).
    { destruct mn1 as [a|]; [rewrite Z.geb_le; lia | discriminate]. }
    assert (Hn1 : (match mx1 with Some b => Z.ltb b 0 | None => false end) = true -> x < 0).
    { destruct mx1 as [b|]; [rewrite Z.ltb_lt; lia | discriminate]. }
    assert (Hp2 : (match mn2 with Some a => Z.geb a 0 | None => false end) = true -> 0 <= y).
    { destruct mn2 as [a|]; [rewrite Z.geb_le; lia | discriminate]. }
    assert (Hn2 : (match mx2 with Some b => Z.ltb b 0 | None => false end) = true -> y < 0).
    { destruct mx2 as [b|]; [rewrite Z.ltb_lt; lia | discriminate]. }
    cbv zeta.
    destruct ((match mn1 with Some a => Z.geb a 0 | None => false end &&
               match mn2 with Some a => Z.geb a 0 | None => false end) ||
              (match mx1 with Some b => Z.ltb b 0 | None => false end &&
               match mx2 with Some b => Z.ltb b 0 | None => false end)) eqn:Hsame.
    - apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      split; [| exact I].
      apply orb_true_iff in Hsame.
      destruct Hsame as [Hpp | Hnn]; rewrite andb_true_iff in *.
      + destruct Hpp as [A B]. pose proof (Hp1 A). pose proof (Hp2 B).
        apply Z.lxor_nonneg; split; intros; lia.
      + destruct Hnn as [A B]. pose proof (Hn1 A). pose proof (Hn2 B).
        apply Z.lxor_nonneg; split; intros; lia.
    - destruct ((match mn1 with Some a => Z.geb a 0 | None => false end &&
                 match mx2 with Some b => Z.ltb b 0 | None => false end) ||
                (match mx1 with Some b => Z.ltb b 0 | None => false end &&
                 match mn2 with Some a => Z.geb a 0 | None => false end)) eqn:Hopp.
      + apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        split; [exact I |].
        apply orb_true_iff in Hopp.
        assert (Hneg : Z.lxor x y < 0).
        { destruct (Z.le_gt_cases 0 (Z.lxor x y)) as [Hge0 | Hlt0]; [| exact Hlt0].
          apply Z.lxor_nonneg in Hge0. destruct Hge0 as [Hxy Hyx].
          destruct Hopp as [Hpn | Hnp]; rewrite andb_true_iff in *;
            [destruct Hpn as [A B]; pose proof (Hp1 A) as Hx0; pose proof (Hn2 B); pose proof (Hxy Hx0); lia
            | destruct Hnp as [A B]; pose proof (Hn1 A); pose proof (Hp2 B) as Hy0; pose proof (Hyx Hy0); lia]. }
        lia.
      + apply top_sound. }
  destruct mn1 as [a1|], mx1 as [b1|], mn2 as [a2|], mx2 as [b2|]; try exact Hsign_branch.
  destruct (Z.geb a1 0 && Z.geb a2 0) eqn:Hpp.
  - rewrite andb_true_iff, !Z.geb_le in Hpp.
    apply inject_range_sound; unfold bound_le, bound_ge; simpl.
    destruct (bit_mask_spec (Z.max b1 b2) ltac:(lia)) as [k [Hk [Hmk Hle]]].
    pose proof (lxor_nonneg_bounds x y k Hk ltac:(lia) ltac:(lia)). lia.
  - destruct (Z.ltb b1 0 && Z.ltb b2 0) eqn:Hnn.
    + rewrite andb_true_iff, !Z.ltb_lt in Hnn.
      apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      rewrite <- lxor_lnot_lr.
      set (x' := Z.lnot x). set (y' := Z.lnot y).
      assert (Hx' : 0 <= x' /\ x' <= - a1 - 1) by (subst x'; rewrite lnot_eq_opp_pred; lia).
      assert (Hy' : 0 <= y' /\ y' <= - a2 - 1) by (subst y'; rewrite lnot_eq_opp_pred; lia).
      destruct (bit_mask_spec (Z.max (- a1 - 1) (- a2 - 1)) ltac:(lia)) as [k [Hk [Hmk Hle]]].
      pose proof (lxor_nonneg_bounds x' y' k Hk ltac:(lia) ltac:(lia)). lia.
    + destruct (Z.geb a1 0 && Z.ltb b2 0) eqn:Hpn.
      * rewrite andb_true_iff, Z.geb_le, Z.ltb_lt in Hpn.
        apply inject_range_sound; unfold bound_le, bound_ge; simpl.
        replace (Z.lxor x y) with (Z.lnot (Z.lxor x (Z.lnot y)))
          by (rewrite lxor_lnot_r, Z.lnot_involutive; reflexivity).
        rewrite lnot_eq_opp_pred.
        set (y' := Z.lnot y).
        assert (Hy' : 0 <= y' /\ y' <= - a2 - 1) by (subst y'; rewrite lnot_eq_opp_pred; lia).
        destruct (bit_mask_spec (Z.max b1 (- a2 - 1)) ltac:(lia)) as [k [Hk [Hmk Hle]]].
        pose proof (lxor_nonneg_bounds x y' k Hk ltac:(lia) ltac:(lia)). lia.
      * destruct (Z.ltb b1 0 && Z.geb a2 0) eqn:Hnp.
        -- rewrite andb_true_iff, Z.ltb_lt, Z.geb_le in Hnp.
           apply inject_range_sound; unfold bound_le, bound_ge; simpl.
           replace (Z.lxor x y) with (Z.lnot (Z.lxor (Z.lnot x) y))
             by (rewrite lxor_lnot_l, Z.lnot_involutive; reflexivity).
           rewrite lnot_eq_opp_pred.
           set (x' := Z.lnot x).
           assert (Hx' : 0 <= x' /\ x' <= - a1 - 1) by (subst x'; rewrite lnot_eq_opp_pred; lia).
           destruct (bit_mask_spec (Z.max (- a1 - 1) b2) ltac:(lia)) as [k [Hk [Hmk Hle]]].
           pose proof (lxor_nonneg_bounds x' y k Hk ltac:(lia) ltac:(lia)). lia.
        -- apply top_sound.
Qed.

Definition bitwise_xor (t1 t2 : itv) : itv :=
  match is_singleton_val t1, is_singleton_val t2 with
  | Some a, Some b => inject_singleton (Z.lxor a b)
  | Some a, None =>
    if Z.eqb a 0 then t2
    else if Z.eqb a (-1) then bitwise_signed_not t2
    else
      let base := eval_quads bitwise_xor_quad t1 t2 in
      let p := pow2_factor t2.(modu) in
      let r := Z.lxor (Z.modulo a p) (Z.modulo t2.(rem) p) in
      refine_with_mod base r p
  | None, Some b =>
    if Z.eqb b 0 then t1
    else if Z.eqb b (-1) then bitwise_signed_not t1
    else
      let base := eval_quads bitwise_xor_quad t1 t2 in
      let p := pow2_factor t1.(modu) in
      let r := Z.lxor (Z.modulo t1.(rem) p) (Z.modulo b p) in
      refine_with_mod base r p
  | None, None =>
    let base := eval_quads bitwise_xor_quad t1 t2 in
    let p := Z.min (pow2_factor t1.(modu)) (pow2_factor t2.(modu)) in
    let r := Z.lxor (Z.modulo t1.(rem) p) (Z.modulo t2.(rem) p) in
    refine_with_mod base r p
  end.

Theorem bitwise_xor_wf : forall t1 t2,
  wf t1 -> wf t2 -> wf (bitwise_xor t1 t2).
Proof.
  intros t1 t2 H1 H2. unfold bitwise_xor.
  destruct (is_singleton_val t1) as [a|], (is_singleton_val t2) as [b|].
  - apply inject_singleton_wf.
  - destruct (Z.eqb a 0); [exact H2 |].
    destruct (Z.eqb a (-1)); [apply bitwise_signed_not_wf; exact H2 |].
    apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_xor_quad_wf | exact H1 | exact H2].
  - destruct (Z.eqb b 0); [exact H1 |].
    destruct (Z.eqb b (-1)); [apply bitwise_signed_not_wf; exact H1 |].
    apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_xor_quad_wf | exact H1 | exact H2].
  - apply refine_with_mod_wf, eval_quads_wf; [exact bitwise_xor_quad_wf | exact H1 | exact H2].
Qed.

Theorem bitwise_xor_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y -> gamma (bitwise_xor t1 t2) (Z.lxor x y).
Proof.
  intros t1 t2 H1 H2 x y Hx Hy.
  assert (Hbase : gamma (eval_quads bitwise_xor_quad t1 t2) (Z.lxor x y)).
  { apply eval_quads_sound;
      [exact bitwise_xor_quad_wf | exact bitwise_xor_quad_sound | exact H1 | exact H2 | exact Hx | exact Hy]. }
  assert (Hbwf : wf (eval_quads bitwise_xor_quad t1 t2)).
  { apply eval_quads_wf; [exact bitwise_xor_quad_wf | exact H1 | exact H2]. }
  assert (Hm1 : 0 < t1.(modu)) by (destruct H1; assumption).
  assert (Hm2 : 0 < t2.(modu)) by (destruct H2; assumption).
  assert (Hxmod : Z.modulo x t1.(modu) = t1.(rem)) by (destruct Hx as [_ [_ ?]]; assumption).
  assert (Hymod : Z.modulo y t2.(modu) = t2.(rem)) by (destruct Hy as [_ [_ ?]]; assumption).
  unfold bitwise_xor.
  destruct (is_singleton_val t1) as [a|] eqn:Hs1, (is_singleton_val t2) as [b|] eqn:Hs2.
  - pose proof (is_singleton_val_spec t1 a Hs1 x Hx).
    pose proof (is_singleton_val_spec t2 b Hs2 y Hy).
    subst x y. apply inject_singleton_sound. reflexivity.
  - pose proof (is_singleton_val_spec t1 a Hs1 x Hx). subst x.
    destruct (Z.eqb_spec a 0).
    + subst a. rewrite Z.lxor_0_l. exact Hy.
    + destruct (Z.eqb_spec a (-1)).
      * subst a.
        replace (Z.lxor (-1) y) with (Z.lnot y).
        { apply bitwise_signed_not_sound; assumption. }
        apply Z.bits_inj'. intros i Hi.
        rewrite Z.lxor_spec, Z.lnot_spec, Z.bits_m1 by exact Hi.
        destruct (Z.testbit y i); reflexivity.
      * destruct (pow2_factor_spec t2.(modu) Hm2) as [k2 [Hk2 [Hp2 Hd2]]].
        assert (Hppos : 0 < Z.pow 2 k2) by (apply Z.pow_pos_nonneg; lia).
        apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
        rewrite Hp2.
        rewrite lxor_mod_pow2 by exact Hk2.
        rewrite <- (mod_of_mod_divide y t2.(modu) (Z.pow 2 k2) Hm2 Hppos Hd2).
        rewrite Hymod.
        rewrite <- lxor_mod_pow2 by exact Hk2.
        rewrite Z.mod_mod by lia.
        rewrite lxor_mod_pow2 by exact Hk2.
        reflexivity.
  - pose proof (is_singleton_val_spec t2 b Hs2 y Hy). subst y.
    destruct (Z.eqb_spec b 0).
    + subst b. rewrite Z.lxor_0_r. exact Hx.
    + destruct (Z.eqb_spec b (-1)).
      * subst b.
        replace (Z.lxor x (-1)) with (Z.lnot x).
        { apply bitwise_signed_not_sound; assumption. }
        apply Z.bits_inj'. intros i Hi.
        rewrite Z.lxor_spec, Z.lnot_spec, Z.bits_m1 by exact Hi.
        destruct (Z.testbit x i); reflexivity.
      * destruct (pow2_factor_spec t1.(modu) Hm1) as [k1 [Hk1 [Hp1 Hd1]]].
        assert (Hppos : 0 < Z.pow 2 k1) by (apply Z.pow_pos_nonneg; lia).
        apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
        rewrite Hp1.
        rewrite lxor_mod_pow2 by exact Hk1.
        rewrite <- (mod_of_mod_divide x t1.(modu) (Z.pow 2 k1) Hm1 Hppos Hd1).
        rewrite Hxmod.
        rewrite <- lxor_mod_pow2 by exact Hk1.
        rewrite Z.mod_mod by lia.
        rewrite lxor_mod_pow2 by exact Hk1.
        reflexivity.
  - destruct (pow2_factor_spec t1.(modu) Hm1) as [k1 [Hk1 [Hp1 Hd1]]].
    destruct (pow2_factor_spec t2.(modu) Hm2) as [k2 [Hk2 [Hp2 Hd2]]].
    set (k := Z.min k1 k2).
    assert (Hk : 0 <= k) by lia.
    assert (Hp : Z.min (pow2_factor t1.(modu)) (pow2_factor t2.(modu)) = Z.pow 2 k).
    { rewrite Hp1, Hp2. apply min_pow2_eq; assumption. }
    assert (Hppos : 0 < Z.pow 2 k) by (apply Z.pow_pos_nonneg; lia).
    assert (Hdk1 : Z.divide (Z.pow 2 k) (Z.pow 2 k1)).
    { exists (Z.pow 2 (k1 - k)). rewrite <- Z.pow_add_r by lia. f_equal. lia. }
    assert (Hdk2 : Z.divide (Z.pow 2 k) (Z.pow 2 k2)).
    { exists (Z.pow 2 (k2 - k)). rewrite <- Z.pow_add_r by lia. f_equal. lia. }
    assert (Hdm1 : Z.divide (Z.pow 2 k) t1.(modu)) by (eapply Z.divide_trans; [exact Hdk1 | exact Hd1]).
    assert (Hdm2 : Z.divide (Z.pow 2 k) t2.(modu)) by (eapply Z.divide_trans; [exact Hdk2 | exact Hd2]).
    apply refine_with_mod_sound; [exact Hbwf | lia | exact Hbase |].
    rewrite Hp.
    rewrite lxor_mod_pow2 by exact Hk.
    rewrite <- (mod_of_mod_divide x t1.(modu) (Z.pow 2 k) Hm1 Hppos Hdm1).
    rewrite <- (mod_of_mod_divide y t2.(modu) (Z.pow 2 k) Hm2 Hppos Hdm2).
    rewrite Hxmod, Hymod.
    rewrite <- lxor_mod_pow2 by exact Hk.
    rewrite Z.mod_mod by lia.
    rewrite lxor_mod_pow2 by exact Hk.
    reflexivity.
Qed.

(** 6. Left shift: [Z.shiftl x y = x * 2^y] for [y >= 0], filtering C UB [y < 0]. *)

Definition is_zero_singleton (t : itv) : bool :=
  match is_singleton_val t with
  | Some v => Z.eqb v 0
  | None => false
  end.

Definition shift_left (lhs rhs : itv) : or_bottom itv :=
  match narrow rhs (inject_range (Some 0) None) with
  | Bottom => Bottom
  | Value y' =>
    if is_zero_singleton lhs then Value (inject_singleton 0)
    else
      match y'.(min) with
      | None => Value top
      | Some ymin =>
        if Z.gtb ymin shift_cap then
          match lhs.(min), lhs.(max) with
          | Some a, _ =>
            if Z.geb a 0 then Value (inject_range (Some 0) None)
            else
              match lhs.(max) with
              | Some b => if Z.leb b 0 then Value (inject_range None (Some 0)) else Value top
              | None => Value top
              end
          | None, Some b =>
            if Z.leb b 0 then Value (inject_range None (Some 0)) else Value top
          | None, None => Value top
          end
        else
          let fmin := Z.pow 2 ymin in
          match y'.(max) with
          | Some ymax =>
            if Z.eqb ymin ymax then
              Value (scale fmin lhs)
            else if Z.leb ymax shift_cap then
              let fmax := Z.pow 2 ymax in
              Value (mul lhs (mk_itv (Some fmin) (Some fmax) 0 fmin))
            else
              Value (mul lhs (mk_itv (Some fmin) None 0 fmin))
          | None =>
            Value (mul lhs (mk_itv (Some fmin) None 0 fmin))
          end
      end
  end.

Lemma pow2_factor_wf_bounded : forall ymin ymax,
  0 <= ymin -> ymin <= ymax ->
  wf (mk_itv (Some (Z.pow 2 ymin)) (Some (Z.pow 2 ymax)) 0 (Z.pow 2 ymin)).
Proof.
  intros ymin ymax H0 Hle.
  assert (Hpmin : 0 < Z.pow 2 ymin) by (apply Z.pow_pos_nonneg; lia).
  unfold wf; simpl. repeat split; try lia.
  - apply Z.mod_same; lia.
  - apply Z.mod_divide; [lia |].
    exists (Z.pow 2 (ymax - ymin)).
    rewrite <- Z.pow_add_r by lia. f_equal. lia.
  - apply Z.pow_le_mono_r; lia.
Qed.

Lemma pow2_factor_wf_unbounded : forall ymin,
  0 <= ymin ->
  wf (mk_itv (Some (Z.pow 2 ymin)) None 0 (Z.pow 2 ymin)).
Proof.
  intros ymin H0.
  assert (Hpmin : 0 < Z.pow 2 ymin) by (apply Z.pow_pos_nonneg; lia).
  unfold wf; simpl. repeat split; try lia; try exact I.
  apply Z.mod_same; lia.
Qed.

Lemma is_zero_singleton_spec : forall t,
  is_zero_singleton t = true -> forall x, gamma t x -> x = 0.
Proof.
  intros t Hz x Hx. unfold is_zero_singleton in Hz.
  destruct (is_singleton_val t) as [v|] eqn:Hs; [| discriminate].
  rewrite Z.eqb_eq in Hz. subst v.
  exact (is_singleton_val_spec t 0 Hs x Hx).
Qed.

Theorem shift_left_wf : forall lhs rhs r,
  wf lhs -> wf rhs -> shift_left lhs rhs = Value r -> wf r.
Proof.
  intros lhs rhs r H1 H2 Heq.
  unfold shift_left in Heq.
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  destruct (narrow rhs (inject_range (Some 0) None)) as [| y'] eqn:Hnar; [discriminate |].
  pose proof (narrow_wf rhs _ y' H2 Hpos_wf Hnar) as Hy'wf.
  destruct (is_zero_singleton lhs);
    [inversion Heq; apply inject_singleton_wf |].
  destruct (min y') as [ymin|] eqn:Hymin;
    [| inversion Heq; apply top_wf].
  assert (Hymin0 : 0 <= ymin).
  { assert (Hymin_in : gamma y' ymin).
    { destruct Hy'wf as [Hm [Hr [Hmn [Hmx Hord]]]].
      unfold gamma, bound_le, bound_ge; rewrite Hymin in *; simpl in *.
      repeat split; [lia | destruct (max y'); [exact Hord | exact I] | exact Hmn]. }
    destruct (narrow_complete rhs _ y' H2 Hpos_wf Hnar ymin Hymin_in) as [_ Hnn'].
    apply inject_range_sound in Hnn'. exact (proj1 Hnn'). }
  destruct (Z.gtb_spec ymin shift_cap).
  - destruct (min lhs) as [a|], (max lhs) as [b|];
      try (destruct (Z.geb a 0); [inversion Heq; apply inject_range_wf; exact I |]);
      try (destruct (Z.leb b 0); [inversion Heq; apply inject_range_wf; exact I |]);
      inversion Heq; apply top_wf.
  - destruct (max y') as [ymax|] eqn:Hymax;
      [| inversion Heq; apply mul_wf; [exact H1 | apply pow2_factor_wf_unbounded; exact Hymin0]].
    assert (Hord : ymin <= ymax) by (destruct Hy'wf as [_ [_ [_ [_ Hord]]]]; rewrite Hymin, Hymax in Hord; exact Hord).
    destruct (Z.eqb ymin ymax);
      [inversion Heq; apply scale_wf; exact H1 |].
    destruct (Z.leb ymax shift_cap);
      [inversion Heq; apply mul_wf; [exact H1 | apply pow2_factor_wf_bounded; assumption]
      | inversion Heq; apply mul_wf; [exact H1 | apply pow2_factor_wf_unbounded; exact Hymin0]].
Qed.

Theorem shift_left_sound : forall lhs rhs,
  wf lhs -> wf rhs ->
  forall x y, gamma lhs x -> gamma rhs y -> 0 <= y ->
  exists r, shift_left lhs rhs = Value r /\ gamma r (Z.shiftl x y).
Proof.
  intros lhs rhs H1 H2 x y Hx Hy Hy0.
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  assert (Hynn : gamma (inject_range (Some 0) None) y).
  { apply inject_range_sound. split; [exact Hy0 | exact I]. }
  destruct (narrow_sound rhs _ H2 Hpos_wf y Hy Hynn) as [y' [Hnar Hy']].
  pose proof (narrow_wf rhs _ y' H2 Hpos_wf Hnar) as Hy'wf.
  unfold shift_left. rewrite Hnar.
  rewrite Z.shiftl_mul_pow2 by exact Hy0.
  destruct (is_zero_singleton lhs) eqn:Hz.
  - pose proof (is_zero_singleton_spec lhs Hz x Hx). subst x.
    exists (inject_singleton 0); split; [reflexivity |].
    rewrite Z.mul_0_l. apply inject_singleton_sound. reflexivity.
  - destruct (min y') as [ymin|] eqn:Hymin;
      [| exists top; split; [reflexivity | apply top_sound]].
    assert (Hymin0 : 0 <= ymin).
    { assert (Hymin_in : gamma y' ymin).
      { destruct Hy'wf as [Hm [Hr [Hmn [Hmx Hord]]]].
        unfold gamma, bound_le, bound_ge; rewrite Hymin in *; simpl in *.
        repeat split; [lia | destruct (max y'); [exact Hord | exact I] | exact Hmn]. }
      destruct (narrow_complete rhs _ y' H2 Hpos_wf Hnar ymin Hymin_in) as [_ Hnn'].
      apply inject_range_sound in Hnn'. exact (proj1 Hnn'). }
    destruct Hy' as [Hylo [Hyhi _]]. unfold bound_le, bound_ge in *.
    rewrite Hymin in Hylo.
    destruct (Z.gtb_spec ymin shift_cap).
    + assert (Hpowp : 0 < Z.pow 2 y) by (apply Z.pow_pos_nonneg; lia).
      destruct Hx as [Hxlo [Hxhi _]]. unfold bound_le, bound_ge in *.
      destruct (min lhs) as [a|], (max lhs) as [b|].
      * destruct (Z.geb_spec a 0).
        -- eexists; split; [reflexivity | apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [nia | exact I]].
        -- destruct (Z.leb_spec b 0).
           ++ eexists; split; [reflexivity | apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [exact I | nia]].
           ++ eexists; split; [reflexivity | apply top_sound].
      * destruct (Z.geb_spec a 0).
        -- eexists; split; [reflexivity | apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [nia | exact I]].
        -- eexists; split; [reflexivity | apply top_sound].
      * destruct (Z.leb_spec b 0).
        -- eexists; split; [reflexivity | apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [exact I | nia]].
        -- eexists; split; [reflexivity | apply top_sound].
      * eexists; split; [reflexivity | apply top_sound].
    + destruct (max y') as [ymax|] eqn:Hymax.
      * destruct (Z.eqb_spec ymin ymax).
        -- assert (Hy_eq : y = ymin) by lia. subst y.
           eexists; split; [reflexivity |].
           rewrite Z.mul_comm. apply scale_sound; assumption.
        -- destruct (Z.leb_spec ymax shift_cap).
           ++ eexists; split; [reflexivity |].
              apply mul_sound; [exact H1 | apply pow2_factor_wf_bounded; lia | exact Hx |].
              unfold gamma, bound_le, bound_ge; simpl.
              repeat split; try (apply Z.pow_le_mono_r; lia).
              apply Z.mod_divide; [pose proof (Z.pow_pos_nonneg 2 ymin ltac:(lia) Hymin0); lia |].
              exists (Z.pow 2 (y - ymin)). rewrite <- Z.pow_add_r by lia. f_equal. lia.
           ++ eexists; split; [reflexivity |].
              apply mul_sound; [exact H1 | apply pow2_factor_wf_unbounded; lia | exact Hx |].
              unfold gamma, bound_le, bound_ge; simpl.
              repeat split; [apply Z.pow_le_mono_r; lia |].
              apply Z.mod_divide; [pose proof (Z.pow_pos_nonneg 2 ymin ltac:(lia) Hymin0); lia |].
              exists (Z.pow 2 (y - ymin)). rewrite <- Z.pow_add_r by lia. f_equal. lia.
      * eexists; split; [reflexivity |].
        apply mul_sound; [exact H1 | apply pow2_factor_wf_unbounded; lia | exact Hx |].
        unfold gamma, bound_le, bound_ge; simpl.
        repeat split; [apply Z.pow_le_mono_r; lia |].
        apply Z.mod_divide; [pose proof (Z.pow_pos_nonneg 2 ymin ltac:(lia) Hymin0); lia |].
        exists (Z.pow 2 (y - ymin)). rewrite <- Z.pow_add_r by lia. f_equal. lia.
Qed.

(** 7. Arithmetic right shift: [Z.shiftr x y = floor(x / 2^y)] for [y >= 0]. *)

Definition shift_right_exact (lhs : itv) (s : Z) : itv :=
  let mn := option_map (fun a => Z.shiftr a s) lhs.(min) in
  let mx := option_map (fun b => Z.shiftr b s) lhs.(max) in
  let f := Z.pow 2 s in
  if Z.eqb (Z.modulo lhs.(modu) f) 0 then
    let m' := Z.div lhs.(modu) f in
    let r' := Z.modulo (Z.shiftr lhs.(rem) s) m' in
    mk_itv mn mx r' m'
  else
    inject_range mn mx.

Definition shift_right (lhs rhs : itv) : or_bottom itv :=
  match narrow rhs (inject_range (Some 0) None) with
  | Bottom => Bottom
  | Value y' =>
    match y'.(min) with
    | None => Value top
    | Some ymin =>
      if Z.gtb ymin shift_cap then
        let mn := option_map (fun a => if Z.ltb a 0 then Z.shiftr a shift_cap else 0) lhs.(min) in
        let mx := option_map (fun b => if Z.ltb b 0 then -1 else Z.shiftr b shift_cap) lhs.(max) in
        Value (inject_range mn mx)
      else
        match y'.(max) with
        | Some ymax =>
          if Z.eqb ymin ymax then
            Value (shift_right_exact lhs ymin)
          else if Z.leb ymax shift_cap then
            let mn := option_map (fun a => if Z.ltb a 0 then Z.shiftr a ymin else Z.shiftr a ymax) lhs.(min) in
            let mx := option_map (fun b => if Z.ltb b 0 then Z.shiftr b ymax else Z.shiftr b ymin) lhs.(max) in
            Value (inject_range mn mx)
          else
            let mn := option_map (fun a => if Z.ltb a 0 then Z.shiftr a ymin else 0) lhs.(min) in
            let mx := option_map (fun b => if Z.ltb b 0 then -1 else Z.shiftr b ymin) lhs.(max) in
            Value (inject_range mn mx)
        | None =>
          let mn := option_map (fun a => if Z.ltb a 0 then Z.shiftr a ymin else 0) lhs.(min) in
          let mx := option_map (fun b => if Z.ltb b 0 then -1 else Z.shiftr b ymin) lhs.(max) in
          Value (inject_range mn mx)
        end
    end
  end.

Lemma shiftr_mono_x : forall x1 x2 s,
  x1 <= x2 -> 0 <= s -> Z.shiftr x1 s <= Z.shiftr x2 s.
Proof.
  intros x1 x2 s Hle Hs.
  rewrite !Z.shiftr_div_pow2 by exact Hs.
  apply Z.div_le_mono; [apply Z.pow_pos_nonneg; lia | exact Hle].
Qed.

Lemma shiftr_mono_s_nonneg : forall x s1 s2,
  0 <= x -> 0 <= s1 -> s1 <= s2 ->
  0 <= Z.shiftr x s2 /\ Z.shiftr x s2 <= Z.shiftr x s1.
Proof.
  intros x s1 s2 Hx Hs1 Hs12.
  rewrite !Z.shiftr_div_pow2 by lia.
  assert (Hp1 : 0 < Z.pow 2 s1) by (apply Z.pow_pos_nonneg; lia).
  assert (Hp2 : 0 < Z.pow 2 s2) by (apply Z.pow_pos_nonneg; lia).
  assert (Hple : Z.pow 2 s1 <= Z.pow 2 s2) by (apply Z.pow_le_mono_r; lia).
  split.
  - apply Z.div_pos; assumption.
  - apply Z.div_le_compat_l; lia.
Qed.

Lemma shiftr_mono_s_neg : forall x s1 s2,
  x < 0 -> 0 <= s1 -> s1 <= s2 ->
  Z.shiftr x s1 <= Z.shiftr x s2 /\ Z.shiftr x s2 <= -1.
Proof.
  intros x s1 s2 Hx Hs1 Hs12.
  rewrite !Z.shiftr_div_pow2 by lia.
  assert (Hp1 : 0 < Z.pow 2 s1) by (apply Z.pow_pos_nonneg; lia).
  assert (Hp2 : 0 < Z.pow 2 s2) by (apply Z.pow_pos_nonneg; lia).
  assert (Hple : Z.pow 2 s1 <= Z.pow 2 s2) by (apply Z.pow_le_mono_r; lia).
  split.
  - pose proof (Z.div_mod x (Z.pow 2 s1) ltac:(lia)) as Hdm1.
    pose proof (Z.mod_pos_bound x (Z.pow 2 s1) Hp1) as Hmb1.
    pose proof (Z.div_mod x (Z.pow 2 s2) ltac:(lia)) as Hdm2.
    pose proof (Z.mod_pos_bound x (Z.pow 2 s2) Hp2) as Hmb2.
    assert (Hq2_neg : Z.div x (Z.pow 2 s2) <= -1) by nia.
    nia.
  - pose proof (Z.div_mod x (Z.pow 2 s2) ltac:(lia)).
    pose proof (Z.mod_pos_bound x (Z.pow 2 s2) Hp2).
    nia.
Qed.

Lemma shiftr_congruence : forall x r m s,
  0 < m -> 0 <= s ->
  Z.modulo x m = r ->
  Z.modulo m (Z.pow 2 s) = 0 ->
  let f := Z.pow 2 s in
  let m' := Z.div m f in
  0 < m' /\
  Z.modulo (Z.shiftr x s) m' = Z.modulo (Z.shiftr r s) m'.
Proof.
  intros x r m s Hm Hs Hxm Hdiv f m'.
  assert (Hf : 0 < f) by (subst f; apply Z.pow_pos_nonneg; lia).
  pose proof (Z.div_mod m f ltac:(lia)) as Hdm.
  fold f in Hdiv. rewrite Hdiv in Hdm.
  assert (Hm' : 0 < m') by (subst m'; nia).
  split; [exact Hm' |].
  rewrite !Z.shiftr_div_pow2 by exact Hs. fold f.
  pose proof (Z.div_mod x m ltac:(lia)) as Hdx.
  rewrite Hxm in Hdx.
  assert (Hx_eq : x = r + (Z.div x m * m') * f) by (subst m'; nia).
  rewrite Hx_eq at 1.
  rewrite Z.div_add by lia.
  rewrite Z.mod_add by lia.
  reflexivity.
Qed.

Lemma shift_right_exact_wf : forall lhs s,
  wf lhs -> 0 <= s -> wf (shift_right_exact lhs s).
Proof.
  intros [mn mx r m] s [Hm [Hr [Hmn [Hmx Hord]]]] Hs.
  unfold shift_right_exact; simpl in *.
  destruct (Z.eqb_spec (Z.modulo m (Z.pow 2 s)) 0) as [Hdiv | _].
  - assert (Hf : 0 < Z.pow 2 s) by (apply Z.pow_pos_nonneg; lia).
    pose proof (Z.div_mod m (Z.pow 2 s) ltac:(lia)) as Hdm.
    rewrite Hdiv in Hdm.
    assert (Hm' : 0 < Z.div m (Z.pow 2 s)) by nia.
    pose proof (Z.mod_pos_bound (Z.shiftr r s) (Z.div m (Z.pow 2 s)) Hm').
    unfold wf; simpl. repeat split; try lia.
    + destruct mn as [a|]; simpl; [| exact I].
      apply (proj2 (shiftr_congruence a r m s Hm Hs Hmn Hdiv)).
    + destruct mx as [b|]; simpl; [| exact I].
      apply (proj2 (shiftr_congruence b r m s Hm Hs Hmx Hdiv)).
    + destruct mn as [a|], mx as [b|]; simpl in *; try exact I.
      apply shiftr_mono_x; assumption.
  - apply inject_range_wf.
    destruct mn as [a|], mx as [b|]; simpl in *; try exact I.
    apply shiftr_mono_x; assumption.
Qed.

Lemma shift_right_exact_sound : forall lhs s,
  wf lhs -> 0 <= s ->
  forall x, gamma lhs x -> gamma (shift_right_exact lhs s) (Z.shiftr x s).
Proof.
  intros [mn mx r m] s [Hm [Hr _]] Hs x [Hlo [Hhi Hmod]].
  unfold shift_right_exact; simpl in *.
  destruct (Z.eqb_spec (Z.modulo m (Z.pow 2 s)) 0) as [Hdiv | _].
  - unfold gamma, bound_le, bound_ge in *; simpl in *. repeat split.
    + destruct mn as [a|]; simpl in *; [apply shiftr_mono_x; assumption | exact I].
    + destruct mx as [b|]; simpl in *; [apply shiftr_mono_x; assumption | exact I].
    + apply (proj2 (shiftr_congruence x r m s Hm Hs Hmod Hdiv)).
  - apply inject_range_sound; unfold bound_le, bound_ge in *; simpl in *.
    split.
    + destruct mn as [a|]; simpl in *; [apply shiftr_mono_x; assumption | exact I].
    + destruct mx as [b|]; simpl in *; [apply shiftr_mono_x; assumption | exact I].
Qed.

Theorem shift_right_wf : forall lhs rhs r,
  wf lhs -> wf rhs -> shift_right lhs rhs = Value r -> wf r.
Proof.
  intros lhs rhs r H1 H2 Heq.
  unfold shift_right in Heq.
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  destruct (narrow rhs (inject_range (Some 0) None)) as [| y'] eqn:Hnar; [discriminate |].
  pose proof (narrow_wf rhs _ y' H2 Hpos_wf Hnar) as Hy'wf.
  destruct (min y') as [ymin|] eqn:Hymin; [| inversion Heq; apply top_wf].
  assert (Hymin0 : 0 <= ymin).
  { assert (Hymin_in : gamma y' ymin).
    { destruct Hy'wf as [Hm [Hr [Hmn [Hmx Hord]]]].
      unfold gamma, bound_le, bound_ge; rewrite Hymin in *; simpl in *.
      repeat split; [lia | destruct (max y'); [exact Hord | exact I] | exact Hmn]. }
    destruct (narrow_complete rhs _ y' H2 Hpos_wf Hnar ymin Hymin_in) as [_ Hnn'].
    apply inject_range_sound in Hnn'. exact (proj1 Hnn'). }
  assert (Hord1 : match lhs.(min), lhs.(max) with Some a, Some b => a <= b | _, _ => Logic.True end)
    by (destruct H1 as [_ [_ [_ [_ ?]]]]; assumption).
  destruct (Z.gtb_spec ymin shift_cap).
  - inversion Heq; subst r. apply inject_range_wf.
    destruct (min lhs) as [a|], (max lhs) as [b|]; simpl in *; try exact I.
    destruct (Z.ltb_spec a 0), (Z.ltb_spec b 0); try lia.
    + pose proof (shiftr_mono_s_neg a shift_cap shift_cap ltac:(lia) ltac:(unfold shift_cap; lia) ltac:(lia)). lia.
    + pose proof (shiftr_mono_s_neg a shift_cap shift_cap ltac:(lia) ltac:(unfold shift_cap; lia) ltac:(lia)).
      pose proof (shiftr_mono_s_nonneg b shift_cap shift_cap ltac:(lia) ltac:(unfold shift_cap; lia) ltac:(lia)). lia.
    + pose proof (shiftr_mono_s_nonneg b shift_cap shift_cap ltac:(lia) ltac:(unfold shift_cap; lia) ltac:(lia)). lia.
  - destruct (max y') as [ymax|] eqn:Hymax.
    + assert (Hyord : ymin <= ymax) by (destruct Hy'wf as [_ [_ [_ [_ Hord]]]]; rewrite Hymin, Hymax in Hord; exact Hord).
      destruct (Z.eqb_spec ymin ymax).
      * inversion Heq; subst r. apply shift_right_exact_wf; assumption.
      * destruct (Z.leb_spec ymax shift_cap).
        -- inversion Heq; subst r. apply inject_range_wf.
           destruct (min lhs) as [a|], (max lhs) as [b|]; simpl in *; try exact I.
           destruct (Z.ltb_spec a 0), (Z.ltb_spec b 0); try lia.
           ++ pose proof (shiftr_mono_x a b ymin Hord1 Hymin0).
              pose proof (shiftr_mono_s_neg b ymin ymax ltac:(lia) Hymin0 Hyord). lia.
           ++ pose proof (shiftr_mono_s_neg a ymin ymin ltac:(lia) Hymin0 ltac:(lia)).
              pose proof (shiftr_mono_s_nonneg b ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
           ++ pose proof (shiftr_mono_s_nonneg a ymin ymax ltac:(lia) Hymin0 Hyord).
              pose proof (shiftr_mono_x a b ymin Hord1 Hymin0). lia.
        -- inversion Heq; subst r. apply inject_range_wf.
           destruct (min lhs) as [a|], (max lhs) as [b|]; simpl in *; try exact I.
           destruct (Z.ltb_spec a 0), (Z.ltb_spec b 0); try lia.
           ++ pose proof (shiftr_mono_s_neg a ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
           ++ pose proof (shiftr_mono_s_neg a ymin ymin ltac:(lia) Hymin0 ltac:(lia)).
              pose proof (shiftr_mono_s_nonneg b ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
           ++ pose proof (shiftr_mono_s_nonneg b ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
    + inversion Heq; subst r. apply inject_range_wf.
      destruct (min lhs) as [a|], (max lhs) as [b|]; simpl in *; try exact I.
      destruct (Z.ltb_spec a 0), (Z.ltb_spec b 0); try lia.
      * pose proof (shiftr_mono_s_neg a ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
      * pose proof (shiftr_mono_s_neg a ymin ymin ltac:(lia) Hymin0 ltac:(lia)).
        pose proof (shiftr_mono_s_nonneg b ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
      * pose proof (shiftr_mono_s_nonneg b ymin ymin ltac:(lia) Hymin0 ltac:(lia)). lia.
Qed.

Theorem shift_right_sound : forall lhs rhs,
  wf lhs -> wf rhs ->
  forall x y, gamma lhs x -> gamma rhs y -> 0 <= y ->
  exists r, shift_right lhs rhs = Value r /\ gamma r (Z.shiftr x y).
Proof.
  intros lhs rhs H1 H2 x y Hx Hy Hy0.
  assert (Hpos_wf : wf (inject_range (Some 0) None)) by (apply inject_range_wf; exact I).
  assert (Hynn : gamma (inject_range (Some 0) None) y).
  { apply inject_range_sound. split; [exact Hy0 | exact I]. }
  destruct (narrow_sound rhs _ H2 Hpos_wf y Hy Hynn) as [y' [Hnar Hy']].
  pose proof (narrow_wf rhs _ y' H2 Hpos_wf Hnar) as Hy'wf.
  unfold shift_right. rewrite Hnar.
  destruct (min y') as [ymin|] eqn:Hymin;
    [| exists top; split; [reflexivity | apply top_sound]].
  assert (Hymin0 : 0 <= ymin).
  { assert (Hymin_in : gamma y' ymin).
    { destruct Hy'wf as [Hm [Hr [Hmn [Hmx Hord]]]].
      unfold gamma, bound_le, bound_ge; rewrite Hymin in *; simpl in *.
      repeat split; [lia | destruct (max y'); [exact Hord | exact I] | exact Hmn]. }
    destruct (narrow_complete rhs _ y' H2 Hpos_wf Hnar ymin Hymin_in) as [_ Hnn'].
    apply inject_range_sound in Hnn'. exact (proj1 Hnn'). }
  destruct Hy' as [Hylo [Hyhi _]].
  assert (Hxlo : bound_le lhs.(min) x) by (destruct Hx; assumption).
  assert (Hxhi : bound_ge lhs.(max) x) by (destruct Hx as [_ [? _]]; assumption).
  unfold bound_le, bound_ge in *. rewrite Hymin in Hylo.
  assert (Hcap_sound : forall cap,
    0 <= cap -> cap <= y ->
    gamma (inject_range
             (option_map (fun a => if Z.ltb a 0 then Z.shiftr a cap else 0) lhs.(min))
             (option_map (fun b => if Z.ltb b 0 then -1 else Z.shiftr b cap) lhs.(max)))
          (Z.shiftr x y)).
  { intros cap Hcap0 Hcapy.
    apply inject_range_sound; unfold bound_le, bound_ge; simpl. split.
    - destruct (min lhs) as [a|]; simpl in *; [| exact I].
      destruct (Z.ltb_spec a 0).
      + pose proof (shiftr_mono_s_neg a cap y ltac:(lia) Hcap0 Hcapy).
        pose proof (shiftr_mono_x a x y Hxlo Hy0). lia.
      + pose proof (shiftr_mono_s_nonneg x cap y ltac:(lia) Hcap0 Hcapy). lia.
    - destruct (max lhs) as [b|]; simpl in *; [| exact I].
      destruct (Z.ltb_spec b 0).
      + pose proof (shiftr_mono_s_neg x cap y ltac:(lia) Hcap0 Hcapy). lia.
      + pose proof (shiftr_mono_x x b y Hxhi Hy0).
        pose proof (shiftr_mono_s_nonneg b cap y ltac:(lia) Hcap0 Hcapy). lia. }
  destruct (Z.gtb_spec ymin shift_cap).
  - eexists; split; [reflexivity |].
    apply Hcap_sound; [unfold shift_cap; lia | lia].
  - destruct (max y') as [ymax|] eqn:Hymax.
    + destruct (Z.eqb_spec ymin ymax).
      * assert (Hy_eq : y = ymin) by lia. subst y.
        eexists; split; [reflexivity |].
        apply shift_right_exact_sound; [exact H1 | exact Hymin0 | exact Hx].
      * destruct (Z.leb_spec ymax shift_cap).
        -- eexists; split; [reflexivity |].
           apply inject_range_sound; unfold bound_le, bound_ge; simpl. split.
           ++ destruct (min lhs) as [a|]; simpl in *; [| exact I].
              destruct (Z.ltb_spec a 0).
              ** pose proof (shiftr_mono_s_neg a ymin y ltac:(lia) Hymin0 Hylo).
                 pose proof (shiftr_mono_x a x y Hxlo Hy0). lia.
              ** pose proof (shiftr_mono_s_nonneg a y ymax ltac:(lia) Hy0 Hyhi).
                 pose proof (shiftr_mono_x a x y Hxlo Hy0). lia.
           ++ destruct (max lhs) as [b|]; simpl in *; [| exact I].
              destruct (Z.ltb_spec b 0).
              ** pose proof (shiftr_mono_s_neg b y ymax ltac:(lia) Hy0 Hyhi).
                 pose proof (shiftr_mono_x x b y Hxhi Hy0). lia.
              ** pose proof (shiftr_mono_s_nonneg b ymin y ltac:(lia) Hymin0 Hylo).
                 pose proof (shiftr_mono_x x b y Hxhi Hy0). lia.
        -- eexists; split; [reflexivity |].
           apply Hcap_sound; [exact Hymin0 | exact Hylo].
    + eexists; split; [reflexivity |].
      apply Hcap_sound; [exact Hymin0 | exact Hylo].
Qed.

(** 8. Bitfield extraction: [(x >> start) mod 2^(stop - start + 1)] for [0 <= start <= stop]. *)

Definition extract_bits (start stop : Z) (t : itv) : itv :=
  if Z.ltb start 0 || Z.ltb stop start then top
  else
    let width := stop - start + 1 in
    let shifted :=
      match shift_right t (inject_singleton start) with
      | Value s => s
      | Bottom => top
      end
    in
    if Z.leb width shift_cap then
      cast width false shifted
    else
      match shifted.(min), shifted.(max) with
      | Some a, Some b =>
        if Z.geb a 0 then inject_range (Some 0) (Some b)
        else inject_range (Some 0) None
      | _, _ => inject_range (Some 0) None
      end.

Theorem extract_bits_wf : forall start stop t,
  wf t -> wf (extract_bits start stop t).
Proof.
  intros start stop t Hwf. unfold extract_bits.
  destruct (Z.ltb start 0 || Z.ltb stop start) eqn:Hbad; [apply top_wf |].
  rewrite orb_false_iff, Z.ltb_ge, Z.ltb_ge in Hbad.
  set (shifted := match shift_right t (inject_singleton start) with
                  | Value s => s | Bottom => top end).
  assert (Hswf : wf shifted).
  { subst shifted. destruct (shift_right t (inject_singleton start)) eqn:E;
      [apply top_wf | eapply shift_right_wf; [exact Hwf | apply inject_singleton_wf | exact E]]. }
  destruct (Z.leb_spec (stop - start + 1) shift_cap).
  - apply cast_wf; [lia | exact Hswf].
  - destruct (min shifted) as [a|] eqn:Hmn, (max shifted) as [b|] eqn:Hmx;
      try (apply inject_range_wf; exact I).
    destruct (Z.geb_spec a 0); [| apply inject_range_wf; exact I].
    destruct Hswf as [_ [_ [_ [_ Hord]]]]. rewrite Hmn, Hmx in Hord.
    apply inject_range_wf. lia.
Qed.

Theorem extract_bits_sound : forall start stop t,
  0 <= start -> start <= stop -> wf t ->
  forall x, gamma t x ->
  gamma (extract_bits start stop t) (z_extract_bits start stop x).
Proof.
  intros start stop t Hst0 Hstle Hwf x Hx.
  unfold extract_bits, z_extract_bits.
  assert (Hok : (Z.ltb start 0 || Z.ltb stop start) = false).
  { rewrite orb_false_iff, Z.ltb_ge, Z.ltb_ge. lia. }
  rewrite Hok.
  destruct (shift_right_sound t (inject_singleton start) Hwf (inject_singleton_wf start)
                              x start Hx (proj2 (inject_singleton_sound start start) eq_refl) Hst0)
    as [s [Hsr Hs]].
  pose proof (shift_right_wf t (inject_singleton start) s Hwf (inject_singleton_wf start) Hsr)
    as Hswf.
  rewrite Hsr.
  set (w := stop - start + 1).
  assert (Hw : 1 <= w) by lia.
  destruct (Z.leb_spec w shift_cap).
  - change (Z.modulo (Z.shiftr x start) (Z.pow 2 w)) with (z_cast w false (Z.shiftr x start)).
    apply cast_sound; assumption.
  - assert (Hpow : 0 < Z.pow 2 w) by (apply Z.pow_pos_nonneg; lia).
    pose proof (Z.mod_pos_bound (Z.shiftr x start) (Z.pow 2 w) Hpow) as Hmb.
    destruct Hs as [Hslo [Hshi _]]. unfold bound_le, bound_ge in *.
    destruct (min s) as [a|], (max s) as [b|];
      try (apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [lia | exact I]).
    destruct (Z.geb_spec a 0).
    + apply inject_range_sound; unfold bound_le, bound_ge; simpl.
      assert (Hle : Z.modulo (Z.shiftr x start) (Z.pow 2 w) <= Z.shiftr x start).
      { pose proof (Z.div_mod (Z.shiftr x start) (Z.pow 2 w) ltac:(lia)).
        pose proof (Z.div_pos (Z.shiftr x start) (Z.pow 2 w) ltac:(lia) Hpow).
        nia. }
      lia.
    + apply inject_range_sound; unfold bound_le, bound_ge; simpl; split; [lia | exact I].
Qed.
