From Stdlib Require Import ZArith Lia Bool List.
Open Scope Z_scope.

(** Core abstract domain types matching the shared OCaml IVAL_CORE signature. *)

Record itv : Type := mk_itv {
  min  : option Z;
  max  : option Z;
  rem  : Z;
  modu : Z
}.

Inductive or_bottom (A : Type) : Type :=
| Bottom : or_bottom A
| Value : A -> or_bottom A.

Arguments Bottom {A}.
Arguments Value {A} _.

Inductive relation : Type :=
| Lt | Le | Gt | Ge | Eq | Ne.

Inductive truth : Type :=
| True | False | Unknown.

(** Concrete semantics and domain invariants. *)

Definition bound_le (mn : option Z) (x : Z) : Prop :=
  match mn with
  | None => Logic.True
  | Some a => a <= x
  end.

Definition bound_ge (mx : option Z) (x : Z) : Prop :=
  match mx with
  | None => Logic.True
  | Some b => x <= b
  end.

Definition gamma (t : itv) (x : Z) : Prop :=
  bound_le t.(min) x /\
  bound_ge t.(max) x /\
  Z.modulo x t.(modu) = t.(rem).

Definition wf (t : itv) : Prop :=
  0 < t.(modu) /\
  0 <= t.(rem) < t.(modu) /\
  (match t.(min) with None => Logic.True | Some a => Z.modulo a t.(modu) = t.(rem) end) /\
  (match t.(max) with None => Logic.True | Some b => Z.modulo b t.(modu) = t.(rem) end) /\
  (match t.(min), t.(max) with Some a, Some b => a <= b | _, _ => Logic.True end).

Definition eval_rel (op : relation) (x y : Z) : Prop :=
  match op with
  | Lt => x < y
  | Le => x <= y
  | Gt => x > y
  | Ge => x >= y
  | Eq => x = y
  | Ne => x <> y
  end.

(** Euclidean division and remainder matching Zarith's Z.ediv / Z.erem for all b <> 0. *)

Definition ediv_eucl (a b : Z) : Z :=
  if Z.gtb b 0 then Z.div a b
  else if Z.ltb b 0 then - (Z.div a (- b))
  else 0.

Definition erem_eucl (a b : Z) : Z :=
  if Z.gtb b 0 then Z.modulo a b
  else if Z.ltb b 0 then Z.modulo a (- b)
  else a.

Lemma ediv_eucl_spec : forall a b,
  b <> 0 ->
  a = b * ediv_eucl a b + erem_eucl a b /\
  0 <= erem_eucl a b < Z.abs b.
Proof.
  intros a b Hb.
  unfold ediv_eucl, erem_eucl.
  destruct (Z.gtb_spec b 0) as [Hpos | Hnpos].
  - split.
    + pose proof (Z.div_mod a b ltac:(lia)). lia.
    + pose proof (Z.mod_pos_bound a b Hpos). lia.
  - destruct (Z.ltb_spec b 0) as [Hneg | Hnneg].
    + assert (Hpos : 0 < - b) by lia.
      split.
      * pose proof (Z.div_mod a (- b) ltac:(lia)). lia.
      * pose proof (Z.mod_pos_bound a (- b) Hpos). lia.
    + lia.
Qed.

Lemma ediv_eucl_pos : forall a b, 0 < b -> ediv_eucl a b = Z.div a b.
Proof.
  intros a b Hb. unfold ediv_eucl.
  destruct (Z.gtb_spec b 0); [reflexivity | lia].
Qed.

Lemma ediv_eucl_neg : forall a b, b < 0 -> ediv_eucl a b = - Z.div a (- b).
Proof.
  intros a b Hb. unfold ediv_eucl.
  destruct (Z.gtb_spec b 0); [lia |].
  destruct (Z.ltb_spec b 0); [reflexivity | lia].
Qed.

(** Concrete two's-complement / unsigned integer cast semantics for size >= 1. *)

Definition z_cast (size : Z) (signed : bool) (v : Z) : Z :=
  let factor := Z.pow 2 size in
  if signed then
    let mask := Z.pow 2 (size - 1) in
    Z.modulo (v + mask) factor - mask
  else
    Z.modulo v factor.

(** Boolean bound helpers. *)

Definition option_map {A B : Type} (f : A -> B) (o : option A) : option B :=
  match o with
  | None => None
  | Some x => Some (f x)
  end.

Definition opt_map2 {A B C : Type} (f : A -> B -> C) (o1 : option A) (o2 : option B) : option C :=
  match o1, o2 with
  | Some a, Some b => Some (f a b)
  | _, _ => None
  end.

Definition min_le_elt (mn : option Z) (elt : Z) : bool :=
  match mn with
  | None => true
  | Some m => Z.leb m elt
  end.

Definition max_ge_elt (mx : option Z) (elt : Z) : bool :=
  match mx with
  | None => true
  | Some m => Z.geb m elt
  end.

Definition min_is_lower (mn1 mn2 : option Z) : bool :=
  match mn1, mn2 with
  | None, _ => true
  | _, None => false
  | Some m1, Some m2 => Z.leb m1 m2
  end.

Definition max_is_greater (mx1 mx2 : option Z) : bool :=
  match mx1, mx2 with
  | None, _ => true
  | _, None => false
  | Some m1, Some m2 => Z.geb m1 m2
  end.

Definition min_min (x y : option Z) : option Z :=
  match x, y with
  | Some a, Some b => Some (Z.min a b)
  | _, _ => None
  end.

Definition max_max (x y : option Z) : option Z :=
  match x, y with
  | Some a, Some b => Some (Z.max a b)
  | _, _ => None
  end.

Definition bound_eqb (x y : option Z) : bool :=
  match x, y with
  | None, None => true
  | Some a, Some b => Z.eqb a b
  | _, _ => false
  end.

Definition itv_eqb (t1 t2 : itv) : bool :=
  bound_eqb t1.(min) t2.(min) &&
  bound_eqb t1.(max) t2.(max) &&
  Z.eqb t1.(rem) t2.(rem) &&
  Z.eqb t1.(modu) t2.(modu).

(** Modular arithmetic and rounding helpers. *)

Definition round_up_to_r (z r m : Z) : Z :=
  Z.div (z - r - 1) m * m + r + m.

Definition round_down_to_r (z r m : Z) : Z :=
  Z.div (z - r) m * m + r.

Lemma wf_nonempty : forall t, wf t -> exists x, gamma t x.
Proof.
  intros [mn mx r m] [Hm [Hr [Hmn [Hmx Hord]]]].
  simpl in *.
  destruct mn as [a|].
  - exists a. unfold gamma. simpl.
    destruct mx as [b|]; simpl in *; repeat split; lia.
  - destruct mx as [b|].
    + exists b. unfold gamma. simpl. repeat split; lia.
    + exists r. unfold gamma. simpl.
      repeat split; try exact I.
      rewrite Z.mod_small; lia.
Qed.

Lemma round_up_to_r_bounds : forall z r m,
  0 < m ->
  z <= round_up_to_r z r m < z + m.
Proof.
  intros z r m Hm.
  unfold round_up_to_r.
  pose proof (Z.div_mod (z - r - 1) m ltac:(lia)) as Hdm.
  pose proof (Z.mod_pos_bound (z - r - 1) m Hm) as Hmb.
  lia.
Qed.

Lemma round_up_to_r_mod : forall z r m,
  0 < m -> 0 <= r < m ->
  Z.modulo (round_up_to_r z r m) m = r.
Proof.
  intros z r m Hm Hr.
  unfold round_up_to_r.
  replace (Z.div (z - r - 1) m * m + r + m)
    with (r + (Z.div (z - r - 1) m + 1) * m) by lia.
  rewrite Z.mod_add by lia.
  apply Z.mod_small. exact Hr.
Qed.

Lemma round_up_to_r_least : forall z r m x,
  0 < m -> 0 <= r < m ->
  z <= x -> Z.modulo x m = r ->
  round_up_to_r z r m <= x.
Proof.
  intros z r m x Hm Hr Hzx Hxm.
  pose proof (round_up_to_r_bounds z r m Hm) as Hrb.
  pose proof (round_up_to_r_mod z r m Hm Hr) as Hrm.
  pose proof (Z.div_mod x m ltac:(lia)) as Hx.
  pose proof (Z.div_mod (round_up_to_r z r m) m ltac:(lia)) as Hy.
  rewrite Hxm in Hx. rewrite Hrm in Hy.
  assert (Hdiff : x - round_up_to_r z r m = m * (Z.div x m - Z.div (round_up_to_r z r m) m)) by lia.
  assert (Hgt : - m < m * (Z.div x m - Z.div (round_up_to_r z r m) m)) by lia.
  assert (Hq : 0 <= Z.div x m - Z.div (round_up_to_r z r m) m) by nia.
  nia.
Qed.

Lemma round_up_to_r_id : forall z r m,
  0 < m -> 0 <= r < m ->
  Z.modulo z m = r ->
  round_up_to_r z r m = z.
Proof.
  intros z r m Hm Hr Hzm.
  pose proof (round_up_to_r_bounds z r m Hm).
  pose proof (round_up_to_r_least z r m z Hm Hr ltac:(lia) Hzm).
  lia.
Qed.

Lemma round_down_to_r_bounds : forall z r m,
  0 < m ->
  z - m < round_down_to_r z r m <= z.
Proof.
  intros z r m Hm.
  unfold round_down_to_r.
  pose proof (Z.div_mod (z - r) m ltac:(lia)) as Hdm.
  pose proof (Z.mod_pos_bound (z - r) m Hm) as Hmb.
  lia.
Qed.

Lemma round_down_to_r_mod : forall z r m,
  0 < m -> 0 <= r < m ->
  Z.modulo (round_down_to_r z r m) m = r.
Proof.
  intros z r m Hm Hr.
  unfold round_down_to_r.
  replace (Z.div (z - r) m * m + r)
    with (r + Z.div (z - r) m * m) by lia.
  rewrite Z.mod_add by lia.
  apply Z.mod_small. exact Hr.
Qed.

Lemma round_down_to_r_greatest : forall z r m x,
  0 < m -> 0 <= r < m ->
  x <= z -> Z.modulo x m = r ->
  x <= round_down_to_r z r m.
Proof.
  intros z r m x Hm Hr Hxz Hxm.
  pose proof (round_down_to_r_bounds z r m Hm) as Hrb.
  pose proof (round_down_to_r_mod z r m Hm Hr) as Hrm.
  pose proof (Z.div_mod x m ltac:(lia)) as Hx.
  pose proof (Z.div_mod (round_down_to_r z r m) m ltac:(lia)) as Hy.
  rewrite Hxm in Hx. rewrite Hrm in Hy.
  assert (Hdiff : round_down_to_r z r m - x = m * (Z.div (round_down_to_r z r m) m - Z.div x m)) by lia.
  assert (Hgt : - m < m * (Z.div (round_down_to_r z r m) m - Z.div x m)) by lia.
  assert (Hq : 0 <= Z.div (round_down_to_r z r m) m - Z.div x m) by nia.
  nia.
Qed.

Lemma round_down_to_r_id : forall z r m,
  0 < m -> 0 <= r < m ->
  Z.modulo z m = r ->
  round_down_to_r z r m = z.
Proof.
  intros z r m Hm Hr Hzm.
  pose proof (round_down_to_r_bounds z r m Hm).
  pose proof (round_down_to_r_greatest z r m z Hm Hr ltac:(lia) Hzm).
  lia.
Qed.

(** General divisibility and modular congruence lemmas. *)

Lemma mod_eq_iff_divide : forall a b m,
  0 < m ->
  (Z.modulo a m = Z.modulo b m <-> Z.divide m (a - b)).
Proof.
  intros a b m Hm. split.
  - intros Heq.
    pose proof (Z.div_mod a m ltac:(lia)).
    pose proof (Z.div_mod b m ltac:(lia)).
    exists (Z.div a m - Z.div b m). lia.
  - intros [k Hk].
    replace a with (b + k * m) by lia.
    rewrite Z.mod_add by lia. reflexivity.
Qed.

Lemma mod_divide_trans : forall a b m1 m2,
  0 < m1 -> 0 < m2 ->
  Z.divide m2 m1 ->
  Z.modulo a m1 = Z.modulo b m1 ->
  Z.modulo a m2 = Z.modulo b m2.
Proof.
  intros a b m1 m2 Hm1 Hm2 Hdiv Heq.
  apply mod_eq_iff_divide; [exact Hm2 |].
  apply mod_eq_iff_divide in Heq; [| exact Hm1].
  eapply Z.divide_trans; eassumption.
Qed.

Lemma mod_of_mod_divide : forall x m1 m2,
  0 < m1 -> 0 < m2 ->
  Z.divide m2 m1 ->
  Z.modulo (Z.modulo x m1) m2 = Z.modulo x m2.
Proof.
  intros x m1 m2 Hm1 Hm2 [k Hk].
  pose proof (Z.div_mod x m1 ltac:(lia)) as Hdm.
  assert (Hx : x = Z.modulo x m1 + (Z.div x m1 * k) * m2) by lia.
  rewrite Hx at 2.
  rewrite Z.mod_add by lia. reflexivity.
Qed.

Lemma gcd_pos_l : forall a b, 0 < a -> 0 < Z.gcd a b.
Proof.
  intros a b Ha.
  pose proof (Z.gcd_nonneg a b) as Hnn.
  destruct (Z.eq_dec (Z.gcd a b) 0) as [Hz | Hnz]; [| lia].
  apply Z.gcd_eq_0_l in Hz. lia.
Qed.

Lemma gcd_pos_r : forall a b, 0 < b -> 0 < Z.gcd a b.
Proof.
  intros a b Hb. rewrite Z.gcd_comm. apply gcd_pos_l. exact Hb.
Qed.

(** Core constructors and predicates. *)

Definition top : itv := mk_itv None None 0 1.

Definition inject_singleton (e : Z) : itv := mk_itv (Some e) (Some e) 0 1.

Definition inject_range (mn mx : option Z) : itv := mk_itv mn mx 0 1.

Definition make_or_bottom (mn mx : option Z) (r m : Z) : or_bottom itv :=
  match mn, mx with
  | Some a, Some b =>
    if Z.gtb a b then Bottom else Value (mk_itv mn mx r m)
  | _, _ => Value (mk_itv mn mx r m)
  end.

Definition make (mn mx : option Z) (r m : Z) : or_bottom itv :=
  if Z.leb m 0 then Bottom
  else
    let r' := Z.modulo r m in
    let mn' := option_map (fun a => round_up_to_r a r' m) mn in
    let mx' := option_map (fun b => round_down_to_r b r' m) mx in
    make_or_bottom mn' mx' r' m.

Definition mem (x : Z) (t : itv) : bool :=
  Z.eqb (Z.modulo x t.(modu)) t.(rem) &&
  min_le_elt t.(min) x &&
  max_ge_elt t.(max) x.

Definition rem_is_included (r1 m1 r2 m2 : Z) : bool :=
  Z.eqb (Z.modulo m1 m2) 0 && Z.eqb (Z.modulo r1 m2) r2.

Definition is_included (t1 t2 : itv) : bool :=
  min_is_lower t2.(min) t1.(min) &&
  max_is_greater t2.(max) t1.(max) &&
  rem_is_included t1.(rem) t1.(modu) t2.(rem) t2.(modu).

(** Soundness and well-formedness theorems for core operations. *)

Theorem top_wf : wf top.
Proof.
  unfold wf, top; simpl. repeat split; lia.
Qed.

Theorem top_sound : forall x, gamma top x.
Proof.
  intros x. unfold gamma, top; simpl.
  repeat split; try exact I. apply Z.mod_1_r.
Qed.

Theorem inject_singleton_wf : forall e, wf (inject_singleton e).
Proof.
  intros e. unfold wf, inject_singleton; simpl.
  rewrite Z.mod_1_r. repeat split; lia.
Qed.

Theorem inject_singleton_sound : forall e x,
  gamma (inject_singleton e) x <-> x = e.
Proof.
  intros e x. unfold gamma, inject_singleton; simpl.
  rewrite Z.mod_1_r. lia.
Qed.

Theorem inject_range_wf : forall mn mx,
  (match mn, mx with Some a, Some b => a <= b | _, _ => Logic.True end) ->
  wf (inject_range mn mx).
Proof.
  intros mn mx Hord. unfold wf, inject_range; simpl.
  repeat split; try lia;
  destruct mn; destruct mx; try exact I; try apply Z.mod_1_r; exact Hord.
Qed.

Theorem inject_range_sound : forall mn mx x,
  gamma (inject_range mn mx) x <-> (bound_le mn x /\ bound_ge mx x).
Proof.
  intros mn mx x. unfold gamma, inject_range; simpl.
  rewrite Z.mod_1_r. tauto.
Qed.

Theorem make_wf : forall mn mx r m t,
  make mn mx r m = Value t -> wf t.
Proof.
  intros mn mx r m t Heq.
  unfold make in Heq.
  destruct (Z.leb_spec m 0) as [Hle | Hgt]; [discriminate |].
  assert (Hm : 0 < m) by lia.
  pose proof (Z.mod_pos_bound r m Hm) as Hr.
  unfold make_or_bottom in Heq.
  destruct mn as [a|], mx as [b|]; simpl in Heq.
  - destruct (Z.gtb_spec (round_up_to_r a (Z.modulo r m) m)
                         (round_down_to_r b (Z.modulo r m) m)) as [Hgtb | Hleb];
    [discriminate |].
    inversion Heq; subst; clear Heq.
    unfold wf; simpl.
    repeat split; try lia.
    + apply round_up_to_r_mod; assumption.
    + apply round_down_to_r_mod; assumption.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl.
    repeat split; try lia; try exact I.
    apply round_up_to_r_mod; assumption.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl.
    repeat split; try lia; try exact I.
    apply round_down_to_r_mod; assumption.
  - inversion Heq; subst; clear Heq.
    unfold wf; simpl.
    repeat split; try lia; exact I.
Qed.

Theorem make_sound : forall mn mx r m x,
  0 < m ->
  ((bound_le mn x /\ bound_ge mx x /\ Z.modulo x m = Z.modulo r m) <->
   match make mn mx r m with
   | Bottom => Logic.False
   | Value t => gamma t x
   end).
Proof.
  intros mn mx r m x Hm.
  unfold make.
  destruct (Z.leb_spec m 0) as [Hle | _]; [lia |].
  pose proof (Z.mod_pos_bound r m Hm) as Hr.
  unfold make_or_bottom, gamma; simpl.
  destruct mn as [a|], mx as [b|]; simpl.
  - destruct (Z.gtb_spec (round_up_to_r a (Z.modulo r m) m)
                         (round_down_to_r b (Z.modulo r m) m)) as [Hgt | Hle].
    + split; [intros [Hax [Hxb Hxm]] | intros []].
      pose proof (round_up_to_r_least a (Z.modulo r m) m x Hm Hr Hax Hxm).
      pose proof (round_down_to_r_greatest b (Z.modulo r m) m x Hm Hr Hxb Hxm).
      lia.
    + simpl. split; intros [Hax [Hxb Hxm]].
      * repeat split; [| | exact Hxm].
        -- apply round_up_to_r_least; assumption.
        -- apply round_down_to_r_greatest; assumption.
      * pose proof (round_up_to_r_bounds a (Z.modulo r m) m Hm).
        pose proof (round_down_to_r_bounds b (Z.modulo r m) m Hm).
        repeat split; lia.
  - simpl. split; intros [Hax [_ Hxm]].
    + repeat split; [apply round_up_to_r_least; assumption | exact Hxm].
    + pose proof (round_up_to_r_bounds a (Z.modulo r m) m Hm).
      repeat split; lia.
  - simpl. split; intros [_ [Hxb Hxm]].
    + repeat split; [apply round_down_to_r_greatest; assumption | exact Hxm].
    + pose proof (round_down_to_r_bounds b (Z.modulo r m) m Hm).
      repeat split; lia.
  - simpl. tauto.
Qed.

Theorem mem_iff : forall x t,
  mem x t = true <-> gamma t x.
Proof.
  intros x [mn mx r m].
  unfold mem, gamma, min_le_elt, max_ge_elt, bound_le, bound_ge; simpl.
  rewrite !andb_true_iff, Z.eqb_eq.
  destruct mn as [a|], mx as [b|]; simpl;
    rewrite ?Z.leb_le, ?Z.geb_le; intuition lia.
Qed.

Theorem is_included_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  is_included t1 t2 = true ->
  forall x, gamma t1 x -> gamma t2 x.
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2]
         [Hm1 [Hr1 _]] [Hm2 [Hr2 _]] Hinc x [Hlo [Hhi Hmod]].
  unfold is_included, rem_is_included, min_is_lower, max_is_greater in Hinc.
  simpl in *.
  rewrite !andb_true_iff in Hinc.
  destruct Hinc as [[Hmin Hmax] [Hdiv Hrem]].
  rewrite Z.eqb_eq in Hdiv, Hrem.
  unfold gamma, bound_le, bound_ge in *; simpl in *.
  repeat split.
  - destruct mn2 as [a2|], mn1 as [a1|]; simpl in *; try exact I; try discriminate.
    rewrite Z.leb_le in Hmin. lia.
  - destruct mx2 as [b2|], mx1 as [b1|]; simpl in *; try exact I; try discriminate.
    rewrite Z.geb_le in Hmax. lia.
  - assert (Hd : Z.divide m2 m1).
    { apply Z.mod_divide; lia. }
    rewrite <- (mod_of_mod_divide x m1 m2 Hm1 Hm2 Hd).
    rewrite Hmod. exact Hrem.
Qed.
