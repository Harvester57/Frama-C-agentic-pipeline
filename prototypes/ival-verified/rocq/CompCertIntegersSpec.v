(** Faithful mirror of CompCert 3.17 [lib/Integers.v] machine-integer semantics
    (upstream reference: https://github.com/AbsInt/CompCert/blob/v3.17/lib/Integers.v,
    module [Integers.Make], instantiated at 8, 16, 32, and 64 bits).

    CompCert's opam package [coq-compcert] is not available in the pinned Rocq 9.3.0
    / OCaml 5.5 switch (CompCert 3.17 targets up to Rocq 9.1). This standalone
    specification mirrors [Integers.Make] with zero axioms so all bridge theorems
    remain [Closed under the global context] under Rocq 9.3.0. *)

From Stdlib Require Import ZArith Lia Bool.
Open Scope Z_scope.

(** CompCert [Integers.comparison]. *)

Inductive cc_comparison : Type :=
| Ceq : cc_comparison
| Cne : cc_comparison
| Clt : cc_comparison
| Cle : cc_comparison
| Cgt : cc_comparison
| Cge : cc_comparison.

(** Parameterized definitions corresponding to CompCert [Integers.Make(W)]. *)

Definition cc_zwordsize (w : Z) : Z := w.
Definition cc_modulus (w : Z) : Z := Z.pow 2 w.
Definition cc_half_modulus (w : Z) : Z := Z.div (cc_modulus w) 2.
Definition cc_max_unsigned (w : Z) : Z := cc_modulus w - 1.
Definition cc_max_signed (w : Z) : Z := cc_half_modulus w - 1.
Definition cc_min_signed (w : Z) : Z := - cc_half_modulus w.

(** CompCert [Z_mod_modulus]: mathematically equal to [x mod modulus]
    (CompCert lemma [Z_mod_modulus_eq]). *)
Definition cc_Z_mod_modulus (w : Z) (x : Z) : Z := Z.modulo x (cc_modulus w).

Lemma cc_modulus_pos : forall w, 1 <= w -> 0 < cc_modulus w.
Proof.
  intros w Hw. unfold cc_modulus. apply Z.pow_pos_nonneg; lia.
Qed.

Lemma cc_half_modulus_eq : forall w,
  1 <= w -> cc_half_modulus w = Z.pow 2 (w - 1).
Proof.
  intros w Hw. unfold cc_half_modulus, cc_modulus.
  replace w with (Z.succ (w - 1)) at 1 by lia.
  rewrite Z.pow_succ_r by lia.
  rewrite Z.mul_comm, Z.div_mul by lia.
  reflexivity.
Qed.

Lemma cc_half_modulus_pos : forall w, 1 <= w -> 0 < cc_half_modulus w.
Proof.
  intros w Hw. rewrite cc_half_modulus_eq by lia.
  apply Z.pow_pos_nonneg; lia.
Qed.

Lemma cc_modulus_twice_half : forall w,
  1 <= w -> cc_modulus w = 2 * cc_half_modulus w.
Proof.
  intros w Hw. rewrite cc_half_modulus_eq by lia.
  unfold cc_modulus.
  replace w with (Z.succ (w - 1)) at 1 by lia.
  rewrite Z.pow_succ_r by lia. reflexivity.
Qed.

Lemma cc_Z_mod_modulus_range : forall w x,
  1 <= w -> -1 < cc_Z_mod_modulus w x < cc_modulus w.
Proof.
  intros w x Hw. unfold cc_Z_mod_modulus.
  pose proof (Z.mod_pos_bound x (cc_modulus w) (cc_modulus_pos w Hw)).
  lia.
Qed.

(** CompCert machine integer record [int]. *)

Record cc_int (w : Z) : Type := mk_cc_int {
  cc_intval : Z;
  cc_intrange : -1 < cc_intval < cc_modulus w
}.

Arguments mk_cc_int {w} _ _.
Arguments cc_intval {w} _.
Arguments cc_intrange {w} _.

Definition cc_unsigned {w : Z} (x : cc_int w) : Z := cc_intval x.

Definition cc_signed {w : Z} (x : cc_int w) : Z :=
  if Z.ltb (cc_unsigned x) (cc_half_modulus w)
  then cc_unsigned x
  else cc_unsigned x - cc_modulus w.

Definition cc_repr (w : Z) (Hw : 1 <= w) (x : Z) : cc_int w :=
  mk_cc_int (cc_Z_mod_modulus w x) (cc_Z_mod_modulus_range w x Hw).

Definition cc_zero (w : Z) (Hw : 1 <= w) : cc_int w := cc_repr w Hw 0.
Definition cc_one (w : Z) (Hw : 1 <= w) : cc_int w := cc_repr w Hw 1.
Definition cc_mone (w : Z) (Hw : 1 <= w) : cc_int w := cc_repr w Hw (-1).

(** CompCert [Zzero_ext] and [Zsign_ext] (matching CompCert lemmas
    [Zzero_ext_mod] and [Zsign_ext_spec] for [1 <= n]). *)

Definition cc_Zzero_ext (n : Z) (x : Z) : Z :=
  Z.modulo x (Z.pow 2 n).

Definition cc_Zsign_ext (n : Z) (x : Z) : Z :=
  let m := Z.pow 2 n in
  let hm := Z.pow 2 (n - 1) in
  let r := Z.modulo x m in
  if Z.ltb r hm then r else r - m.

(** CompCert [Integers.Make] arithmetic, comparison, and extension operations. *)

Definition cc_add {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (cc_unsigned x + cc_unsigned y).

Definition cc_sub {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (cc_unsigned x - cc_unsigned y).

Definition cc_mul {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (cc_unsigned x * cc_unsigned y).

Definition cc_neg {w : Z} (Hw : 1 <= w) (x : cc_int w) : cc_int w :=
  cc_repr w Hw (- cc_unsigned x).

Definition cc_divs {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.quot (cc_signed x) (cc_signed y)).

Definition cc_divu {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.div (cc_unsigned x) (cc_unsigned y)).

Definition cc_mods {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.rem (cc_signed x) (cc_signed y)).

Definition cc_modu {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.modulo (cc_unsigned x) (cc_unsigned y)).

Definition cc_cmp {w : Z} (c : cc_comparison) (x y : cc_int w) : bool :=
  match c with
  | Ceq => Z.eqb (cc_signed x) (cc_signed y)
  | Cne => negb (Z.eqb (cc_signed x) (cc_signed y))
  | Clt => Z.ltb (cc_signed x) (cc_signed y)
  | Cle => Z.leb (cc_signed x) (cc_signed y)
  | Cgt => Z.gtb (cc_signed x) (cc_signed y)
  | Cge => Z.geb (cc_signed x) (cc_signed y)
  end.

Definition cc_cmpu {w : Z} (c : cc_comparison) (x y : cc_int w) : bool :=
  match c with
  | Ceq => Z.eqb (cc_unsigned x) (cc_unsigned y)
  | Cne => negb (Z.eqb (cc_unsigned x) (cc_unsigned y))
  | Clt => Z.ltb (cc_unsigned x) (cc_unsigned y)
  | Cle => Z.leb (cc_unsigned x) (cc_unsigned y)
  | Cgt => Z.gtb (cc_unsigned x) (cc_unsigned y)
  | Cge => Z.geb (cc_unsigned x) (cc_unsigned y)
  end.

Definition cc_zero_ext {w : Z} (Hw : 1 <= w) (n : Z) (x : cc_int w) : cc_int w :=
  cc_repr w Hw (cc_Zzero_ext n (cc_unsigned x)).

Definition cc_sign_ext {w : Z} (Hw : 1 <= w) (n : Z) (x : cc_int w) : cc_int w :=
  cc_repr w Hw (cc_Zsign_ext n (cc_unsigned x)).

(** CompCert [Integers.Make] bitwise and shift operations. *)

Definition cc_and {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.land (cc_unsigned x) (cc_unsigned y)).

Definition cc_or {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.lor (cc_unsigned x) (cc_unsigned y)).

Definition cc_xor {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.lxor (cc_unsigned x) (cc_unsigned y)).

Definition cc_not {w : Z} (Hw : 1 <= w) (x : cc_int w) : cc_int w :=
  cc_xor Hw x (cc_mone w Hw).

Definition cc_shl {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.shiftl (cc_unsigned x) (cc_unsigned y)).

Definition cc_shru {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.shiftr (cc_unsigned x) (cc_unsigned y)).

Definition cc_shr {w : Z} (Hw : 1 <= w) (x y : cc_int w) : cc_int w :=
  cc_repr w Hw (Z.shiftr (cc_signed x) (cc_unsigned y)).

(** Fundamental CompCert [Integers.Make] properties. *)

Lemma cc_unsigned_range : forall w (x : cc_int w),
  0 <= cc_unsigned x < cc_modulus w.
Proof.
  intros w [v Hv]. unfold cc_unsigned; simpl. lia.
Qed.

Lemma cc_unsigned_range_2 : forall w (x : cc_int w),
  0 <= cc_unsigned x <= cc_max_unsigned w.
Proof.
  intros w x. pose proof (cc_unsigned_range w x).
  unfold cc_max_unsigned. lia.
Qed.

Lemma cc_signed_range : forall w (Hw : 1 <= w) (x : cc_int w),
  cc_min_signed w <= cc_signed x <= cc_max_signed w.
Proof.
  intros w Hw x.
  pose proof (cc_unsigned_range w x) as Hrng.
  pose proof (cc_modulus_twice_half w Hw) as H2h.
  unfold cc_signed, cc_min_signed, cc_max_signed.
  destruct (Z.ltb_spec (cc_unsigned x) (cc_half_modulus w)); lia.
Qed.

Lemma cc_unsigned_repr_eq : forall w (Hw : 1 <= w) x,
  cc_unsigned (cc_repr w Hw x) = Z.modulo x (cc_modulus w).
Proof.
  intros w Hw x. reflexivity.
Qed.

Lemma cc_unsigned_repr : forall w (Hw : 1 <= w) x,
  0 <= x <= cc_max_unsigned w ->
  cc_unsigned (cc_repr w Hw x) = x.
Proof.
  intros w Hw x Hrng.
  rewrite cc_unsigned_repr_eq.
  unfold cc_max_unsigned in Hrng.
  apply Z.mod_small. lia.
Qed.

Lemma cc_signed_repr_eq : forall w (Hw : 1 <= w) x,
  cc_signed (cc_repr w Hw x) =
  let r := Z.modulo x (cc_modulus w) in
  if Z.ltb r (cc_half_modulus w) then r else r - cc_modulus w.
Proof.
  intros w Hw x. reflexivity.
Qed.

Lemma cc_signed_repr : forall w (Hw : 1 <= w) x,
  cc_min_signed w <= x <= cc_max_signed w ->
  cc_signed (cc_repr w Hw x) = x.
Proof.
  intros w Hw x Hrng.
  pose proof (cc_modulus_pos w Hw) as Hm.
  pose proof (cc_half_modulus_pos w Hw) as Hhm.
  pose proof (cc_modulus_twice_half w Hw) as H2h.
  unfold cc_min_signed, cc_max_signed in Hrng.
  rewrite cc_signed_repr_eq. cbv zeta.
  destruct (Z.le_gt_cases 0 x) as [Hx0 | Hxneg].
  - rewrite Z.mod_small by lia.
    destruct (Z.ltb_spec x (cc_half_modulus w)); lia.
  - assert (Hmod : Z.modulo x (cc_modulus w) = x + cc_modulus w).
    { replace x with ((x + cc_modulus w) + (-1) * cc_modulus w) at 1 by lia.
      rewrite Z.mod_add by lia.
      apply Z.mod_small. lia. }
    rewrite Hmod.
    destruct (Z.ltb_spec (x + cc_modulus w) (cc_half_modulus w)); lia.
Qed.

Lemma cc_signed_unsigned_mod : forall w (Hw : 1 <= w) (x : cc_int w),
  Z.modulo (cc_signed x) (cc_modulus w) = cc_unsigned x.
Proof.
  intros w Hw x.
  pose proof (cc_unsigned_range w x) as Hrng.
  pose proof (cc_modulus_pos w Hw) as Hm.
  unfold cc_signed.
  destruct (Z.ltb_spec (cc_unsigned x) (cc_half_modulus w)).
  - apply Z.mod_small. exact Hrng.
  - replace (cc_unsigned x - cc_modulus w) with (cc_unsigned x + (-1) * cc_modulus w) by lia.
    rewrite Z.mod_add by lia.
    apply Z.mod_small. exact Hrng.
Qed.

Lemma cc_add_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_add Hw x y) = cc_signed (cc_repr w Hw (cc_signed x + cc_signed y)).
Proof.
  intros w Hw x y.
  pose proof (cc_modulus_pos w Hw) as Hm.
  unfold cc_add. rewrite !cc_signed_repr_eq.
  assert (Heq : Z.modulo (cc_unsigned x + cc_unsigned y) (cc_modulus w) =
                Z.modulo (cc_signed x + cc_signed y) (cc_modulus w)).
  { rewrite <- (cc_signed_unsigned_mod w Hw x) at 1.
    rewrite <- (cc_signed_unsigned_mod w Hw y) at 1.
    rewrite Z.add_mod_idemp_l, Z.add_mod_idemp_r by lia.
    reflexivity. }
  rewrite Heq. reflexivity.
Qed.

Lemma cc_sub_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_sub Hw x y) = cc_signed (cc_repr w Hw (cc_signed x - cc_signed y)).
Proof.
  intros w Hw x y.
  pose proof (cc_modulus_pos w Hw) as Hm.
  unfold cc_sub. rewrite !cc_signed_repr_eq.
  assert (Heq : Z.modulo (cc_unsigned x - cc_unsigned y) (cc_modulus w) =
                Z.modulo (cc_signed x - cc_signed y) (cc_modulus w)).
  { rewrite <- (cc_signed_unsigned_mod w Hw x) at 1.
    rewrite <- (cc_signed_unsigned_mod w Hw y) at 1.
    rewrite Zminus_mod_idemp_l, Zminus_mod_idemp_r. reflexivity. }
  rewrite Heq. reflexivity.
Qed.

Lemma cc_mul_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_mul Hw x y) = cc_signed (cc_repr w Hw (cc_signed x * cc_signed y)).
Proof.
  intros w Hw x y.
  pose proof (cc_modulus_pos w Hw) as Hm.
  unfold cc_mul. rewrite !cc_signed_repr_eq.
  assert (Heq : Z.modulo (cc_unsigned x * cc_unsigned y) (cc_modulus w) =
                Z.modulo (cc_signed x * cc_signed y) (cc_modulus w)).
  { rewrite <- (cc_signed_unsigned_mod w Hw x) at 1.
    rewrite <- (cc_signed_unsigned_mod w Hw y) at 1.
    rewrite Z.mul_mod_idemp_l, Z.mul_mod_idemp_r by lia.
    reflexivity. }
  rewrite Heq. reflexivity.
Qed.

Lemma cc_neg_signed_val : forall w (Hw : 1 <= w) (x : cc_int w),
  cc_signed (cc_neg Hw x) = cc_signed (cc_repr w Hw (- cc_signed x)).
Proof.
  intros w Hw x.
  pose proof (cc_modulus_pos w Hw) as Hm.
  unfold cc_neg. rewrite !cc_signed_repr_eq.
  assert (Heq : Z.modulo (- cc_unsigned x) (cc_modulus w) =
                Z.modulo (- cc_signed x) (cc_modulus w)).
  { replace (- cc_unsigned x) with (0 - cc_unsigned x) by lia.
    replace (- cc_signed x) with (0 - cc_signed x) by lia.
    rewrite <- (cc_signed_unsigned_mod w Hw x) at 1.
    rewrite Zminus_mod_idemp_r. reflexivity. }
  rewrite Heq. reflexivity.
Qed.

(** Bitwise and shift CompCert [Integers.Make] properties. *)

Lemma cc_testbit_above_nonneg : forall x k,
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

Lemma cc_nonneg_lt_pow2_of_bits : forall x k,
  0 <= k -> 0 <= x ->
  (forall i, k <= i -> Z.testbit x i = false) ->
  x < Z.pow 2 k.
Proof.
  intros x k Hk Hx0 Hbits.
  assert (Heq : Z.modulo x (Z.pow 2 k) = x).
  { apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i k) as [Hlt | Hge].
    - apply Z.mod_pow2_bits_low; assumption.
    - rewrite Z.mod_pow2_bits_high by lia. symmetry. apply Hbits. exact Hge. }
  pose proof (Z.mod_pos_bound x (Z.pow 2 k) (Z.pow_pos_nonneg 2 k ltac:(lia) Hk)).
  lia.
Qed.

Lemma cc_signed_high_bits : forall w (Hw : 1 <= w) x,
  cc_min_signed w <= x <= cc_max_signed w ->
  exists b : bool, forall i, w - 1 <= i -> Z.testbit x i = b.
Proof.
  intros w Hw x Hrng.
  unfold cc_min_signed, cc_max_signed in Hrng.
  rewrite cc_half_modulus_eq in Hrng by exact Hw.
  destruct (Z.le_gt_cases 0 x) as [Hx0 | Hxneg].
  - exists false. intros i Hi.
    apply cc_testbit_above_nonneg with (k := w - 1); lia.
  - exists true. intros i Hi.
    assert (Hnot : Z.testbit (Z.lnot x) i = false).
    { apply cc_testbit_above_nonneg with (k := w - 1); unfold Z.lnot, Z.pred; lia. }
    rewrite Z.lnot_spec in Hnot by lia.
    destruct (Z.testbit x i); simpl in *; congruence.
Qed.

Lemma cc_signed_of_high_bits : forall w (Hw : 1 <= w) x b,
  (forall i, w - 1 <= i -> Z.testbit x i = b) ->
  cc_min_signed w <= x <= cc_max_signed w.
Proof.
  intros w Hw x b Hbits.
  unfold cc_min_signed, cc_max_signed.
  rewrite cc_half_modulus_eq by exact Hw.
  destruct b.
  - assert (Hxneg : x < 0).
    { destruct (Z.le_gt_cases 0 x) as [Hx0 |]; [| assumption].
      set (k := Z.max (w - 1) (Z.log2 x + 1)).
      assert (Hfk : Z.testbit x k = false).
      { destruct (Z.eq_dec x 0) as [-> | Hnz]; [apply Z.bits_0 |].
        apply Z.bits_above_log2; [exact Hx0 | lia]. }
      rewrite (Hbits k ltac:(lia)) in Hfk. discriminate. }
    assert (Hnot : 0 <= Z.lnot x < Z.pow 2 (w - 1)).
    { split; [unfold Z.lnot, Z.pred; lia |].
      apply cc_nonneg_lt_pow2_of_bits; [lia | unfold Z.lnot, Z.pred; lia |].
      intros i Hi. rewrite Z.lnot_spec by lia. rewrite Hbits by exact Hi. reflexivity. }
    unfold Z.lnot, Z.pred in Hnot. lia.
  - assert (Hx0 : 0 <= x).
    { destruct (Z.le_gt_cases 0 x) as [| Hxneg]; [assumption |].
      set (y := Z.lnot x).
      assert (Hy0 : 0 <= y) by (subst y; unfold Z.lnot, Z.pred; lia).
      set (k := Z.max (w - 1) (Z.log2 y + 1)).
      assert (Hfy : Z.testbit y k = false).
      { destruct (Z.eq_dec y 0) as [Hyz | Hnz]; [rewrite Hyz; apply Z.bits_0 |].
        apply Z.bits_above_log2; [exact Hy0 | lia]. }
      subst y. rewrite Z.lnot_spec in Hfy by lia.
      rewrite (Hbits k ltac:(lia)) in Hfy. discriminate. }
    pose proof (cc_nonneg_lt_pow2_of_bits x (w - 1) ltac:(lia) Hx0 Hbits).
    lia.
Qed.

Lemma cc_unsigned_mone : forall w (Hw : 1 <= w),
  cc_unsigned (cc_mone w Hw) = cc_modulus w - 1.
Proof.
  intros w Hw.
  unfold cc_mone. rewrite cc_unsigned_repr_eq.
  pose proof (cc_modulus_pos w Hw) as Hm.
  replace (-1) with ((cc_modulus w - 1) + (-1) * cc_modulus w) at 1 by lia.
  rewrite Z.mod_add by lia.
  apply Z.mod_small. lia.
Qed.

Lemma cc_and_unsigned_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_unsigned (cc_and Hw x y) = Z.land (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w Hw x y.
  unfold cc_and. apply cc_unsigned_repr.
  pose proof (cc_unsigned_range w x) as Hx.
  pose proof (cc_unsigned_range w y) as Hy.
  unfold cc_max_unsigned, cc_modulus in *.
  assert (Hnn : 0 <= Z.land (cc_unsigned x) (cc_unsigned y)).
  { apply Z.land_nonneg. left. lia. }
  assert (Hlt : Z.land (cc_unsigned x) (cc_unsigned y) < Z.pow 2 w).
  { apply cc_nonneg_lt_pow2_of_bits; [lia | exact Hnn |].
    intros i Hi. rewrite Z.land_spec.
    rewrite (cc_testbit_above_nonneg (cc_unsigned x) w ltac:(lia) Hx i Hi).
    reflexivity. }
  lia.
Qed.

Lemma cc_or_unsigned_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_unsigned (cc_or Hw x y) = Z.lor (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w Hw x y.
  unfold cc_or. apply cc_unsigned_repr.
  pose proof (cc_unsigned_range w x) as Hx.
  pose proof (cc_unsigned_range w y) as Hy.
  unfold cc_max_unsigned, cc_modulus in *.
  assert (Hnn : 0 <= Z.lor (cc_unsigned x) (cc_unsigned y)).
  { apply Z.lor_nonneg. lia. }
  assert (Hlt : Z.lor (cc_unsigned x) (cc_unsigned y) < Z.pow 2 w).
  { apply cc_nonneg_lt_pow2_of_bits; [lia | exact Hnn |].
    intros i Hi. rewrite Z.lor_spec.
    rewrite (cc_testbit_above_nonneg (cc_unsigned x) w ltac:(lia) Hx i Hi).
    rewrite (cc_testbit_above_nonneg (cc_unsigned y) w ltac:(lia) Hy i Hi).
    reflexivity. }
  lia.
Qed.

Lemma cc_xor_unsigned_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_unsigned (cc_xor Hw x y) = Z.lxor (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w Hw x y.
  unfold cc_xor. apply cc_unsigned_repr.
  pose proof (cc_unsigned_range w x) as Hx.
  pose proof (cc_unsigned_range w y) as Hy.
  unfold cc_max_unsigned, cc_modulus in *.
  assert (Hnn : 0 <= Z.lxor (cc_unsigned x) (cc_unsigned y)).
  { apply Z.lxor_nonneg. lia. }
  assert (Hlt : Z.lxor (cc_unsigned x) (cc_unsigned y) < Z.pow 2 w).
  { apply cc_nonneg_lt_pow2_of_bits; [lia | exact Hnn |].
    intros i Hi. rewrite Z.lxor_spec.
    rewrite (cc_testbit_above_nonneg (cc_unsigned x) w ltac:(lia) Hx i Hi).
    rewrite (cc_testbit_above_nonneg (cc_unsigned y) w ltac:(lia) Hy i Hi).
    reflexivity. }
  lia.
Qed.

Lemma cc_not_unsigned_val : forall w (Hw : 1 <= w) (x : cc_int w),
  cc_unsigned (cc_not Hw x) = Z.modulo (Z.lnot (cc_unsigned x)) (cc_modulus w).
Proof.
  intros w Hw x.
  unfold cc_not. rewrite cc_xor_unsigned_val, cc_unsigned_mone.
  pose proof (cc_unsigned_range w x) as Hx.
  unfold cc_modulus in *.
  apply Z.bits_inj'. intros i Hi.
  rewrite Z.lxor_spec.
  destruct (Z.lt_ge_cases i w) as [Hlt | Hge].
  - rewrite Z.mod_pow2_bits_low by exact Hlt.
    rewrite Z.lnot_spec by exact Hi.
    assert (Hones : Z.testbit (Z.pow 2 w - 1) i = true).
    { replace (Z.pow 2 w - 1) with (Z.ones w) by (rewrite Z.ones_equiv; unfold Z.pred; lia).
      apply Z.ones_spec_low. lia. }
    rewrite Hones.
    destruct (Z.testbit (cc_unsigned x) i); reflexivity.
  - rewrite Z.mod_pow2_bits_high by lia.
    rewrite (cc_testbit_above_nonneg (cc_unsigned x) w ltac:(lia) Hx i Hge).
    rewrite (cc_testbit_above_nonneg (Z.pow 2 w - 1) w ltac:(lia)
               ltac:(pose proof (Z.pow_pos_nonneg 2 w ltac:(lia) ltac:(lia)); lia) i Hge).
    reflexivity.
Qed.

Lemma cc_not_signed_val : forall w (Hw : 1 <= w) (x : cc_int w),
  cc_signed (cc_not Hw x) = Z.lnot (cc_signed x).
Proof.
  intros w Hw x.
  assert (Hmod : Z.modulo (Z.lnot (cc_unsigned x)) (cc_modulus w) =
                 Z.modulo (Z.lnot (cc_signed x)) (cc_modulus w)).
  { unfold cc_modulus. apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i w) as [Hlt | Hge].
    - rewrite !Z.mod_pow2_bits_low by exact Hlt.
      rewrite !Z.lnot_spec by exact Hi.
      f_equal.
      rewrite <- (cc_signed_unsigned_mod w Hw x).
      unfold cc_modulus. apply Z.mod_pow2_bits_low. exact Hlt.
    - rewrite !Z.mod_pow2_bits_high by lia. reflexivity. }
  assert (Hrepr : cc_signed (cc_not Hw x) = cc_signed (cc_repr w Hw (Z.lnot (cc_signed x)))).
  { unfold cc_signed. rewrite cc_not_unsigned_val, Hmod, cc_unsigned_repr_eq. reflexivity. }
  rewrite Hrepr. apply cc_signed_repr.
  pose proof (cc_signed_range w Hw x).
  unfold cc_min_signed, cc_max_signed, Z.lnot, Z.pred in *. lia.
Qed.

Lemma cc_and_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_and Hw x y) = Z.land (cc_signed x) (cc_signed y).
Proof.
  intros w Hw x y.
  assert (Hmod : Z.modulo (Z.land (cc_unsigned x) (cc_unsigned y)) (cc_modulus w) =
                 Z.modulo (Z.land (cc_signed x) (cc_signed y)) (cc_modulus w)).
  { unfold cc_modulus. apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i w) as [Hlt | Hge].
    - rewrite !Z.mod_pow2_bits_low by exact Hlt.
      rewrite !Z.land_spec.
      rewrite <- (cc_signed_unsigned_mod w Hw x), <- (cc_signed_unsigned_mod w Hw y).
      unfold cc_modulus. rewrite !Z.mod_pow2_bits_low by exact Hlt. reflexivity.
    - rewrite !Z.mod_pow2_bits_high by lia. reflexivity. }
  assert (Hrepr : cc_signed (cc_and Hw x y) = cc_signed (cc_repr w Hw (Z.land (cc_signed x) (cc_signed y)))).
  { unfold cc_and. rewrite !cc_signed_repr_eq, Hmod. reflexivity. }
  rewrite Hrepr. apply cc_signed_repr.
  destruct (cc_signed_high_bits w Hw (cc_signed x) (cc_signed_range w Hw x)) as [bx Hbx].
  destruct (cc_signed_high_bits w Hw (cc_signed y) (cc_signed_range w Hw y)) as [by_ Hby].
  apply cc_signed_of_high_bits with (b := andb bx by_); [exact Hw |].
  intros i Hi. rewrite Z.land_spec, Hbx, Hby by exact Hi. reflexivity.
Qed.

Lemma cc_or_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_or Hw x y) = Z.lor (cc_signed x) (cc_signed y).
Proof.
  intros w Hw x y.
  assert (Hmod : Z.modulo (Z.lor (cc_unsigned x) (cc_unsigned y)) (cc_modulus w) =
                 Z.modulo (Z.lor (cc_signed x) (cc_signed y)) (cc_modulus w)).
  { unfold cc_modulus. apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i w) as [Hlt | Hge].
    - rewrite !Z.mod_pow2_bits_low by exact Hlt.
      rewrite !Z.lor_spec.
      rewrite <- (cc_signed_unsigned_mod w Hw x), <- (cc_signed_unsigned_mod w Hw y).
      unfold cc_modulus. rewrite !Z.mod_pow2_bits_low by exact Hlt. reflexivity.
    - rewrite !Z.mod_pow2_bits_high by lia. reflexivity. }
  assert (Hrepr : cc_signed (cc_or Hw x y) = cc_signed (cc_repr w Hw (Z.lor (cc_signed x) (cc_signed y)))).
  { unfold cc_or. rewrite !cc_signed_repr_eq, Hmod. reflexivity. }
  rewrite Hrepr. apply cc_signed_repr.
  destruct (cc_signed_high_bits w Hw (cc_signed x) (cc_signed_range w Hw x)) as [bx Hbx].
  destruct (cc_signed_high_bits w Hw (cc_signed y) (cc_signed_range w Hw y)) as [by_ Hby].
  apply cc_signed_of_high_bits with (b := orb bx by_); [exact Hw |].
  intros i Hi. rewrite Z.lor_spec, Hbx, Hby by exact Hi. reflexivity.
Qed.

Lemma cc_xor_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_xor Hw x y) = Z.lxor (cc_signed x) (cc_signed y).
Proof.
  intros w Hw x y.
  assert (Hmod : Z.modulo (Z.lxor (cc_unsigned x) (cc_unsigned y)) (cc_modulus w) =
                 Z.modulo (Z.lxor (cc_signed x) (cc_signed y)) (cc_modulus w)).
  { unfold cc_modulus. apply Z.bits_inj'. intros i Hi.
    destruct (Z.lt_ge_cases i w) as [Hlt | Hge].
    - rewrite !Z.mod_pow2_bits_low by exact Hlt.
      rewrite !Z.lxor_spec.
      rewrite <- (cc_signed_unsigned_mod w Hw x), <- (cc_signed_unsigned_mod w Hw y).
      unfold cc_modulus. rewrite !Z.mod_pow2_bits_low by exact Hlt. reflexivity.
    - rewrite !Z.mod_pow2_bits_high by lia. reflexivity. }
  assert (Hrepr : cc_signed (cc_xor Hw x y) = cc_signed (cc_repr w Hw (Z.lxor (cc_signed x) (cc_signed y)))).
  { unfold cc_xor. rewrite !cc_signed_repr_eq, Hmod. reflexivity. }
  rewrite Hrepr. apply cc_signed_repr.
  destruct (cc_signed_high_bits w Hw (cc_signed x) (cc_signed_range w Hw x)) as [bx Hbx].
  destruct (cc_signed_high_bits w Hw (cc_signed y) (cc_signed_range w Hw y)) as [by_ Hby].
  apply cc_signed_of_high_bits with (b := xorb bx by_); [exact Hw |].
  intros i Hi. rewrite Z.lxor_spec, Hbx, Hby by exact Hi. reflexivity.
Qed.

Lemma cc_shru_unsigned_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_unsigned (cc_shru Hw x y) = Z.shiftr (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w Hw x y.
  unfold cc_shru. apply cc_unsigned_repr.
  pose proof (cc_unsigned_range_2 w x) as Hx.
  pose proof (cc_unsigned_range_2 w y) as Hy.
  rewrite Z.shiftr_div_pow2 by lia.
  assert (Hp : 0 < Z.pow 2 (cc_unsigned y)) by (apply Z.pow_pos_nonneg; lia).
  pose proof (Z.div_pos (cc_unsigned x) (Z.pow 2 (cc_unsigned y)) ltac:(lia) Hp).
  assert (Hle : Z.div (cc_unsigned x) (Z.pow 2 (cc_unsigned y)) <= cc_unsigned x).
  { apply Z.div_le_upper_bound; [exact Hp | nia]. }
  lia.
Qed.

Lemma cc_shr_signed_val : forall w (Hw : 1 <= w) (x y : cc_int w),
  cc_signed (cc_shr Hw x y) = Z.shiftr (cc_signed x) (cc_unsigned y).
Proof.
  intros w Hw x y.
  unfold cc_shr. apply cc_signed_repr.
  pose proof (cc_signed_range w Hw x) as Hx.
  pose proof (cc_unsigned_range_2 w y) as Hy.
  pose proof (cc_half_modulus_pos w Hw) as Hhm.
  unfold cc_min_signed, cc_max_signed in *.
  rewrite Z.shiftr_div_pow2 by lia.
  assert (Hp : 0 < Z.pow 2 (cc_unsigned y)) by (apply Z.pow_pos_nonneg; lia).
  pose proof (Z.div_mod (cc_signed x) (Z.pow 2 (cc_unsigned y)) ltac:(lia)).
  pose proof (Z.mod_pos_bound (cc_signed x) (Z.pow 2 (cc_unsigned y)) Hp).
  nia.
Qed.

(** Concrete CompCert C99 standard-width modules: Byte (8), Short (16), Int (32), Int64 (64). *)

Module Byte.
  Definition wordsize : nat := 8%nat.
  Definition zwordsize : Z := 8.
  Lemma zwordsize_pos : 1 <= zwordsize. Proof. unfold zwordsize; lia. Qed.
  Definition modulus : Z := cc_modulus zwordsize.
  Definition half_modulus : Z := cc_half_modulus zwordsize.
  Definition max_unsigned : Z := cc_max_unsigned zwordsize.
  Definition max_signed : Z := cc_max_signed zwordsize.
  Definition min_signed : Z := cc_min_signed zwordsize.
  Definition int : Type := cc_int zwordsize.
  Definition Z_mod_modulus : Z -> Z := cc_Z_mod_modulus zwordsize.
  Definition unsigned : int -> Z := @cc_unsigned zwordsize.
  Definition signed : int -> Z := @cc_signed zwordsize.
  Definition repr : Z -> int := cc_repr zwordsize zwordsize_pos.
  Definition zero : int := cc_zero zwordsize zwordsize_pos.
  Definition one : int := cc_one zwordsize zwordsize_pos.
  Definition mone : int := cc_mone zwordsize zwordsize_pos.
  Definition add : int -> int -> int := cc_add zwordsize_pos.
  Definition sub : int -> int -> int := cc_sub zwordsize_pos.
  Definition mul : int -> int -> int := cc_mul zwordsize_pos.
  Definition neg : int -> int := cc_neg zwordsize_pos.
  Definition divs : int -> int -> int := cc_divs zwordsize_pos.
  Definition divu : int -> int -> int := cc_divu zwordsize_pos.
  Definition mods : int -> int -> int := cc_mods zwordsize_pos.
  Definition modu : int -> int -> int := cc_modu zwordsize_pos.
  Definition cmp : cc_comparison -> int -> int -> bool := @cc_cmp zwordsize.
  Definition cmpu : cc_comparison -> int -> int -> bool := @cc_cmpu zwordsize.
  Definition sign_ext : Z -> int -> int := cc_sign_ext zwordsize_pos.
  Definition zero_ext : Z -> int -> int := cc_zero_ext zwordsize_pos.
  Definition and : int -> int -> int := cc_and zwordsize_pos.
  Definition or : int -> int -> int := cc_or zwordsize_pos.
  Definition xor : int -> int -> int := cc_xor zwordsize_pos.
  Definition not : int -> int := cc_not zwordsize_pos.
  Definition shl : int -> int -> int := cc_shl zwordsize_pos.
  Definition shru : int -> int -> int := cc_shru zwordsize_pos.
  Definition shr : int -> int -> int := cc_shr zwordsize_pos.
End Byte.

Module Short.
  Definition wordsize : nat := 16%nat.
  Definition zwordsize : Z := 16.
  Lemma zwordsize_pos : 1 <= zwordsize. Proof. unfold zwordsize; lia. Qed.
  Definition modulus : Z := cc_modulus zwordsize.
  Definition half_modulus : Z := cc_half_modulus zwordsize.
  Definition max_unsigned : Z := cc_max_unsigned zwordsize.
  Definition max_signed : Z := cc_max_signed zwordsize.
  Definition min_signed : Z := cc_min_signed zwordsize.
  Definition int : Type := cc_int zwordsize.
  Definition Z_mod_modulus : Z -> Z := cc_Z_mod_modulus zwordsize.
  Definition unsigned : int -> Z := @cc_unsigned zwordsize.
  Definition signed : int -> Z := @cc_signed zwordsize.
  Definition repr : Z -> int := cc_repr zwordsize zwordsize_pos.
  Definition zero : int := cc_zero zwordsize zwordsize_pos.
  Definition one : int := cc_one zwordsize zwordsize_pos.
  Definition mone : int := cc_mone zwordsize zwordsize_pos.
  Definition add : int -> int -> int := cc_add zwordsize_pos.
  Definition sub : int -> int -> int := cc_sub zwordsize_pos.
  Definition mul : int -> int -> int := cc_mul zwordsize_pos.
  Definition neg : int -> int := cc_neg zwordsize_pos.
  Definition divs : int -> int -> int := cc_divs zwordsize_pos.
  Definition divu : int -> int -> int := cc_divu zwordsize_pos.
  Definition mods : int -> int -> int := cc_mods zwordsize_pos.
  Definition modu : int -> int -> int := cc_modu zwordsize_pos.
  Definition cmp : cc_comparison -> int -> int -> bool := @cc_cmp zwordsize.
  Definition cmpu : cc_comparison -> int -> int -> bool := @cc_cmpu zwordsize.
  Definition sign_ext : Z -> int -> int := cc_sign_ext zwordsize_pos.
  Definition zero_ext : Z -> int -> int := cc_zero_ext zwordsize_pos.
  Definition and : int -> int -> int := cc_and zwordsize_pos.
  Definition or : int -> int -> int := cc_or zwordsize_pos.
  Definition xor : int -> int -> int := cc_xor zwordsize_pos.
  Definition not : int -> int := cc_not zwordsize_pos.
  Definition shl : int -> int -> int := cc_shl zwordsize_pos.
  Definition shru : int -> int -> int := cc_shru zwordsize_pos.
  Definition shr : int -> int -> int := cc_shr zwordsize_pos.
End Short.

Module Int.
  Definition wordsize : nat := 32%nat.
  Definition zwordsize : Z := 32.
  Lemma zwordsize_pos : 1 <= zwordsize. Proof. unfold zwordsize; lia. Qed.
  Definition modulus : Z := cc_modulus zwordsize.
  Definition half_modulus : Z := cc_half_modulus zwordsize.
  Definition max_unsigned : Z := cc_max_unsigned zwordsize.
  Definition max_signed : Z := cc_max_signed zwordsize.
  Definition min_signed : Z := cc_min_signed zwordsize.
  Definition int : Type := cc_int zwordsize.
  Definition Z_mod_modulus : Z -> Z := cc_Z_mod_modulus zwordsize.
  Definition unsigned : int -> Z := @cc_unsigned zwordsize.
  Definition signed : int -> Z := @cc_signed zwordsize.
  Definition repr : Z -> int := cc_repr zwordsize zwordsize_pos.
  Definition zero : int := cc_zero zwordsize zwordsize_pos.
  Definition one : int := cc_one zwordsize zwordsize_pos.
  Definition mone : int := cc_mone zwordsize zwordsize_pos.
  Definition add : int -> int -> int := cc_add zwordsize_pos.
  Definition sub : int -> int -> int := cc_sub zwordsize_pos.
  Definition mul : int -> int -> int := cc_mul zwordsize_pos.
  Definition neg : int -> int := cc_neg zwordsize_pos.
  Definition divs : int -> int -> int := cc_divs zwordsize_pos.
  Definition divu : int -> int -> int := cc_divu zwordsize_pos.
  Definition mods : int -> int -> int := cc_mods zwordsize_pos.
  Definition modu : int -> int -> int := cc_modu zwordsize_pos.
  Definition cmp : cc_comparison -> int -> int -> bool := @cc_cmp zwordsize.
  Definition cmpu : cc_comparison -> int -> int -> bool := @cc_cmpu zwordsize.
  Definition sign_ext : Z -> int -> int := cc_sign_ext zwordsize_pos.
  Definition zero_ext : Z -> int -> int := cc_zero_ext zwordsize_pos.
  Definition and : int -> int -> int := cc_and zwordsize_pos.
  Definition or : int -> int -> int := cc_or zwordsize_pos.
  Definition xor : int -> int -> int := cc_xor zwordsize_pos.
  Definition not : int -> int := cc_not zwordsize_pos.
  Definition shl : int -> int -> int := cc_shl zwordsize_pos.
  Definition shru : int -> int -> int := cc_shru zwordsize_pos.
  Definition shr : int -> int -> int := cc_shr zwordsize_pos.
End Int.

Module Int64.
  Definition wordsize : nat := 64%nat.
  Definition zwordsize : Z := 64.
  Lemma zwordsize_pos : 1 <= zwordsize. Proof. unfold zwordsize; lia. Qed.
  Definition modulus : Z := cc_modulus zwordsize.
  Definition half_modulus : Z := cc_half_modulus zwordsize.
  Definition max_unsigned : Z := cc_max_unsigned zwordsize.
  Definition max_signed : Z := cc_max_signed zwordsize.
  Definition min_signed : Z := cc_min_signed zwordsize.
  Definition int : Type := cc_int zwordsize.
  Definition Z_mod_modulus : Z -> Z := cc_Z_mod_modulus zwordsize.
  Definition unsigned : int -> Z := @cc_unsigned zwordsize.
  Definition signed : int -> Z := @cc_signed zwordsize.
  Definition repr : Z -> int := cc_repr zwordsize zwordsize_pos.
  Definition zero : int := cc_zero zwordsize zwordsize_pos.
  Definition one : int := cc_one zwordsize zwordsize_pos.
  Definition mone : int := cc_mone zwordsize zwordsize_pos.
  Definition add : int -> int -> int := cc_add zwordsize_pos.
  Definition sub : int -> int -> int := cc_sub zwordsize_pos.
  Definition mul : int -> int -> int := cc_mul zwordsize_pos.
  Definition neg : int -> int := cc_neg zwordsize_pos.
  Definition divs : int -> int -> int := cc_divs zwordsize_pos.
  Definition divu : int -> int -> int := cc_divu zwordsize_pos.
  Definition mods : int -> int -> int := cc_mods zwordsize_pos.
  Definition modu : int -> int -> int := cc_modu zwordsize_pos.
  Definition cmp : cc_comparison -> int -> int -> bool := @cc_cmp zwordsize.
  Definition cmpu : cc_comparison -> int -> int -> bool := @cc_cmpu zwordsize.
  Definition sign_ext : Z -> int -> int := cc_sign_ext zwordsize_pos.
  Definition zero_ext : Z -> int -> int := cc_zero_ext zwordsize_pos.
  Definition and : int -> int -> int := cc_and zwordsize_pos.
  Definition or : int -> int -> int := cc_or zwordsize_pos.
  Definition xor : int -> int -> int := cc_xor zwordsize_pos.
  Definition not : int -> int := cc_not zwordsize_pos.
  Definition shl : int -> int -> int := cc_shl zwordsize_pos.
  Definition shru : int -> int -> int := cc_shru zwordsize_pos.
  Definition shr : int -> int -> int := cc_shr zwordsize_pos.
End Int64.
