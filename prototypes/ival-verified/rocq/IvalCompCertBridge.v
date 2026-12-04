(** Formal bridge anchoring [Ival_core] abstract transfer functions directly to
    CompCert 3.17 [lib/Integers.v] C99 machine-integer semantics across all word
    widths [w >= 1] and concretely instantiated for 8/16/32/64-bit signed and
    unsigned C99 types ([Byte], [Short], [Int], [Int64]).

    Every C99 undefined-behavior guard (division by zero, [INT_MIN / -1],
    [INT_MIN % -1], signed arithmetic overflow) is stated explicitly as a
    theorem precondition matching ISO C99 §6.5.5 and CompCert [Csem]. *)

From Stdlib Require Import ZArith Lia Bool.
From IvalVerified Require Import
  IvalSpec IvalLattice IvalArith IvalBackward IvalBitwise CompCertIntegersSpec.
Open Scope Z_scope.

(** Concrete interpretation of an [itv] at a CompCert machine integer. *)

Definition gamma_signed {w : Z} (t : itv) (x : cc_int w) : Prop :=
  gamma t (cc_signed x).

Definition gamma_unsigned {w : Z} (t : itv) (x : cc_int w) : Prop :=
  gamma t (cc_unsigned x).

Definition cc_to_rel (c : cc_comparison) : relation :=
  match c with
  | Ceq => Eq
  | Cne => Ne
  | Clt => Lt
  | Cle => Le
  | Cgt => Gt
  | Cge => Ge
  end.

(** Core equivalence: [IvalSpec.z_cast] equals CompCert [repr]/[signed]/[unsigned]. *)

Theorem cc_unsigned_repr_eq_z_cast : forall w (Hw : 1 <= w) x,
  cc_unsigned (cc_repr w Hw x) = z_cast w false x.
Proof.
  intros w Hw x. reflexivity.
Qed.

Theorem cc_signed_repr_eq_z_cast : forall w (Hw : 1 <= w) x,
  cc_signed (cc_repr w Hw x) = z_cast w true x.
Proof.
  intros w Hw x.
  rewrite cc_signed_repr_eq.
  unfold z_cast, cc_modulus.
  rewrite cc_half_modulus_eq by exact Hw.
  set (m := Z.pow 2 w).
  set (hm := Z.pow 2 (w - 1)).
  assert (Hhm : 0 < hm) by (subst hm; apply Z.pow_pos_nonneg; lia).
  assert (Hm2 : m = 2 * hm).
  { subst m hm. replace w with (Z.succ (w - 1)) at 1 by lia.
    rewrite Z.pow_succ_r by lia. reflexivity. }
  assert (Hmpos : 0 < m) by lia.
  pose proof (Z.mod_pos_bound x m Hmpos) as Hrm.
  set (r := Z.modulo x m) in *.
  assert (Hshift : Z.modulo (x + hm) m = Z.modulo (r + hm) m).
  { subst r. rewrite Z.add_mod_idemp_l by lia. reflexivity. }
  rewrite Hshift.
  destruct (Z.ltb_spec r hm) as [Hlt | Hge].
  - rewrite Z.mod_small by lia. lia.
  - assert (Hwrap : Z.modulo (r + hm) m = r - hm).
    { replace (r + hm) with ((r - hm) + 1 * m) by lia.
      rewrite Z.mod_add by lia.
      apply Z.mod_small. lia. }
    rewrite Hwrap. lia.
Qed.

(** Equivalence for CompCert [zero_ext] and [sign_ext] at sub-word widths [1 <= n <= w]. *)

Lemma pow2_divide_le : forall n w,
  0 <= n -> n <= w -> Z.divide (Z.pow 2 n) (Z.pow 2 w).
Proof.
  intros n w Hn Hnw.
  exists (Z.pow 2 (w - n)).
  rewrite <- Z.pow_add_r by lia.
  f_equal. lia.
Qed.

Lemma pow2_le_mono : forall n w,
  0 <= n -> n <= w -> Z.pow 2 n <= Z.pow 2 w.
Proof.
  intros n w Hn Hnw.
  apply Z.pow_le_mono_r; lia.
Qed.

Theorem cc_zero_ext_eq_z_cast : forall w (Hw : 1 <= w) n (x : cc_int w),
  1 <= n <= w ->
  cc_unsigned (cc_zero_ext Hw n x) = z_cast n false (cc_unsigned x) /\
  cc_unsigned (cc_zero_ext Hw n x) = z_cast n false (cc_signed x).
Proof.
  intros w Hw n x [Hn Hnw].
  unfold cc_zero_ext, cc_Zzero_ext, z_cast.
  assert (Hpn : 0 < Z.pow 2 n) by (apply Z.pow_pos_nonneg; lia).
  assert (Hpw : 0 < cc_modulus w) by (apply cc_modulus_pos; exact Hw).
  pose proof (Z.mod_pos_bound (cc_unsigned x) (Z.pow 2 n) Hpn) as Hrb.
  pose proof (pow2_le_mono n w ltac:(lia) Hnw) as Hle.
  unfold cc_modulus in *.
  rewrite cc_unsigned_repr.
  - split; [reflexivity |].
    rewrite <- (cc_signed_unsigned_mod w Hw x).
    unfold cc_modulus.
    apply mod_of_mod_divide; [exact Hpw | exact Hpn | apply pow2_divide_le; lia].
  - unfold cc_max_unsigned, cc_modulus. lia.
Qed.

Theorem cc_sign_ext_eq_z_cast : forall w (Hw : 1 <= w) n (x : cc_int w),
  1 <= n <= w ->
  cc_signed (cc_sign_ext Hw n x) = z_cast n true (cc_unsigned x) /\
  cc_signed (cc_sign_ext Hw n x) = z_cast n true (cc_signed x).
Proof.
  intros w Hw n x [Hn Hnw].
  unfold cc_sign_ext, cc_Zsign_ext.
  assert (Hpn : 0 < Z.pow 2 n) by (apply Z.pow_pos_nonneg; lia).
  assert (Hphn : 0 < Z.pow 2 (n - 1)) by (apply Z.pow_pos_nonneg; lia).
  assert (Hpw : 0 < cc_modulus w) by (apply cc_modulus_pos; exact Hw).
  assert (H2n : Z.pow 2 n = 2 * Z.pow 2 (n - 1)).
  { replace n with (Z.succ (n - 1)) at 1 by lia.
    rewrite Z.pow_succ_r by lia. reflexivity. }
  pose proof (Z.mod_pos_bound (cc_unsigned x) (Z.pow 2 n) Hpn) as Hrb.
  pose proof (pow2_le_mono (n - 1) (w - 1) ltac:(lia) ltac:(lia)) as Hhle.
  assert (Hse_eq :
    (if Z.ltb (Z.modulo (cc_unsigned x) (Z.pow 2 n)) (Z.pow 2 (n - 1))
     then Z.modulo (cc_unsigned x) (Z.pow 2 n)
     else Z.modulo (cc_unsigned x) (Z.pow 2 n) - Z.pow 2 n)
    = z_cast n true (cc_unsigned x)).
  { rewrite <- (cc_signed_repr_eq_z_cast n Hn (cc_unsigned x)).
    rewrite cc_signed_repr_eq.
    unfold cc_modulus. rewrite cc_half_modulus_eq by exact Hn.
    reflexivity. }
  rewrite Hse_eq.
  assert (Hse_range : cc_min_signed w <= z_cast n true (cc_unsigned x) <= cc_max_signed w).
  { pose proof (z_cast_shift n true (cc_unsigned x) Hn) as [_ Hcr].
    unfold cc_min_signed, cc_max_signed.
    rewrite cc_half_modulus_eq by exact Hw.
    lia. }
  rewrite cc_signed_repr by exact Hse_range.
  split; [reflexivity |].
  unfold z_cast.
  assert (Hmod_eq : Z.modulo (cc_unsigned x) (Z.pow 2 n) = Z.modulo (cc_signed x) (Z.pow 2 n)).
  { rewrite <- (cc_signed_unsigned_mod w Hw x).
    unfold cc_modulus.
    apply mod_of_mod_divide; [exact Hpw | exact Hpn | apply pow2_divide_le; lia]. }
  f_equal.
  rewrite <- Z.add_mod_idemp_l by lia.
  rewrite Hmod_eq.
  rewrite Z.add_mod_idemp_l by lia.
  reflexivity.
Qed.

(** Cast bridge theorems (wrapping [repr], narrowing [sign_ext]/[zero_ext]). *)

Theorem compcert_cast_unsigned_sound : forall w (Hw : 1 <= w) t v,
  wf t -> gamma t v ->
  gamma_unsigned (cast w false t) (cc_repr w Hw v).
Proof.
  intros w Hw t v Hwft Hv.
  unfold gamma_unsigned.
  rewrite cc_unsigned_repr_eq_z_cast.
  apply cast_sound; assumption.
Qed.

Theorem compcert_cast_signed_sound : forall w (Hw : 1 <= w) t v,
  wf t -> gamma t v ->
  gamma_signed (cast w true t) (cc_repr w Hw v).
Proof.
  intros w Hw t v Hwft Hv.
  unfold gamma_signed.
  rewrite cc_signed_repr_eq_z_cast.
  apply cast_sound; assumption.
Qed.

Theorem compcert_zero_ext_unsigned_sound : forall w (Hw : 1 <= w) n t (x : cc_int w),
  1 <= n <= w -> wf t -> gamma_unsigned t x ->
  gamma_unsigned (cast n false t) (cc_zero_ext Hw n x).
Proof.
  intros w Hw n t x Hnw Hwft Hx.
  unfold gamma_unsigned in *.
  destruct (cc_zero_ext_eq_z_cast w Hw n x Hnw) as [Hu _].
  rewrite Hu. apply cast_sound; [lia | exact Hwft | exact Hx].
Qed.

Theorem compcert_zero_ext_signed_sound : forall w (Hw : 1 <= w) n t (x : cc_int w),
  1 <= n <= w -> wf t -> gamma_signed t x ->
  gamma_unsigned (cast n false t) (cc_zero_ext Hw n x).
Proof.
  intros w Hw n t x Hnw Hwft Hx.
  unfold gamma_unsigned, gamma_signed in *.
  destruct (cc_zero_ext_eq_z_cast w Hw n x Hnw) as [_ Hs].
  rewrite Hs. apply cast_sound; [lia | exact Hwft | exact Hx].
Qed.

Theorem compcert_sign_ext_signed_sound : forall w (Hw : 1 <= w) n t (x : cc_int w),
  1 <= n <= w -> wf t -> gamma_signed t x ->
  gamma_signed (cast n true t) (cc_sign_ext Hw n x).
Proof.
  intros w Hw n t x Hnw Hwft Hx.
  unfold gamma_signed in *.
  destruct (cc_sign_ext_eq_z_cast w Hw n x Hnw) as [_ Hs].
  rewrite Hs. apply cast_sound; [lia | exact Hwft | exact Hx].
Qed.

Theorem compcert_sign_ext_unsigned_sound : forall w (Hw : 1 <= w) n t (x : cc_int w),
  1 <= n <= w -> wf t -> gamma_unsigned t x ->
  gamma_signed (cast n true t) (cc_sign_ext Hw n x).
Proof.
  intros w Hw n t x Hnw Hwft Hx.
  unfold gamma_signed, gamma_unsigned in *.
  destruct (cc_sign_ext_eq_z_cast w Hw n x Hnw) as [Hu _].
  rewrite Hu. apply cast_sound; [lia | exact Hwft | exact Hx].
Qed.

(** Unsigned C99 modular arithmetic bridge (always defined in ISO C99 §6.2.5/9). *)

Theorem compcert_add_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (cast w false (add t1 t2)) (cc_add Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold cc_add.
  apply compcert_cast_unsigned_sound; [apply add_wf; assumption |].
  apply add_sound; assumption.
Qed.

Theorem compcert_sub_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (cast w false (sub t1 t2)) (cc_sub Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold cc_sub.
  apply compcert_cast_unsigned_sound; [apply sub_wf; assumption |].
  apply sub_sound; assumption.
Qed.

Theorem compcert_mul_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (cast w false (mul t1 t2)) (cc_mul Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold cc_mul.
  apply compcert_cast_unsigned_sound; [apply mul_wf; assumption |].
  apply mul_sound; assumption.
Qed.

Theorem compcert_neg_unsigned_sound : forall w (Hw : 1 <= w) t (x : cc_int w),
  wf t -> gamma_unsigned t x ->
  gamma_unsigned (cast w false (neg t)) (cc_neg Hw x).
Proof.
  intros w Hw t x H1 Hx.
  unfold cc_neg.
  apply compcert_cast_unsigned_sound; [apply neg_wf; assumption |].
  apply neg_sound; assumption.
Qed.

(** Unsigned C99 division and remainder (ISO C99 §6.5.5 guard: [unsigned y <> 0]). *)

Lemma unsigned_div_range : forall w (x y : cc_int w),
  cc_unsigned y <> 0 ->
  0 <= Z.div (cc_unsigned x) (cc_unsigned y) <= cc_max_unsigned w /\
  Z.div (cc_unsigned x) (cc_unsigned y) = Z.quot (cc_unsigned x) (cc_unsigned y) /\
  Z.div (cc_unsigned x) (cc_unsigned y) = ediv_eucl (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w x y Hynz.
  pose proof (cc_unsigned_range_2 w x) as Hx.
  pose proof (cc_unsigned_range_2 w y) as Hy.
  assert (Hypos : 0 < cc_unsigned y) by lia.
  pose proof (Z.div_pos (cc_unsigned x) (cc_unsigned y) ltac:(lia) Hypos) as Hge0.
  assert (Hle : Z.div (cc_unsigned x) (cc_unsigned y) <= cc_unsigned x).
  { apply Z.div_le_upper_bound; [exact Hypos | nia]. }
  repeat split; try lia.
  - symmetry. apply Z.quot_div_nonneg; lia.
  - rewrite ediv_eucl_pos by exact Hypos. reflexivity.
Qed.

Theorem compcert_divu_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  cc_unsigned y <> 0 ->
  exists r, div t1 t2 = Value r /\ gamma_unsigned r (cc_divu Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hynz.
  destruct (unsigned_div_range w x y Hynz) as [Hrng [Hquot _]].
  destruct (div_sound t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy Hynz)
    as [r [Hdiv Hmem]].
  exists r; split; [exact Hdiv |].
  unfold gamma_unsigned, cc_divu.
  rewrite cc_unsigned_repr by exact Hrng.
  rewrite Hquot. exact Hmem.
Qed.

Theorem compcert_edivu_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  cc_unsigned y <> 0 ->
  exists r, ediv t1 t2 = Value r /\ gamma_unsigned r (cc_divu Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hynz.
  destruct (unsigned_div_range w x y Hynz) as [Hrng [_ Hediv]].
  destruct (ediv_sound t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy Hynz)
    as [r [Hdiv Hmem]].
  exists r; split; [exact Hdiv |].
  unfold gamma_unsigned, cc_divu.
  rewrite cc_unsigned_repr by exact Hrng.
  rewrite Hediv. exact Hmem.
Qed.

Theorem compcert_modu_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  cc_unsigned y <> 0 ->
  exists r, c_rem t1 t2 = Value r /\ gamma_unsigned r (cc_modu Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hynz.
  pose proof (cc_unsigned_range_2 w x) as Hxr.
  pose proof (cc_unsigned_range_2 w y) as Hyr.
  assert (Hypos : 0 < cc_unsigned y) by lia.
  pose proof (Z.mod_pos_bound (cc_unsigned x) (cc_unsigned y) Hypos) as Hmodb.
  assert (Hrem_eq : Z.modulo (cc_unsigned x) (cc_unsigned y) =
                    Z.rem (cc_unsigned x) (cc_unsigned y)).
  { symmetry. apply Z.rem_mod_nonneg; lia. }
  destruct (c_rem_sound t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy Hynz)
    as [r [Hrem Hmem]].
  exists r; split; [exact Hrem |].
  unfold gamma_unsigned, cc_modu.
  rewrite cc_unsigned_repr by lia.
  rewrite Hrem_eq. exact Hmem.
Qed.

(** Signed C99 arithmetic bridge (both wrapping CompCert [repr] and ISO C99 no-UB). *)

Theorem compcert_add_signed_wrap_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (cast w true (add t1 t2)) (cc_add Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_add_signed_val.
  apply compcert_cast_signed_sound; [apply add_wf; assumption |].
  apply add_sound; assumption.
Qed.

Theorem compcert_add_signed_no_overflow_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  cc_min_signed w <= cc_signed x + cc_signed y <= cc_max_signed w ->
  gamma_signed (add t1 t2) (cc_add Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hno_ovf.
  unfold gamma_signed.
  rewrite cc_add_signed_val, cc_signed_repr by exact Hno_ovf.
  apply add_sound; assumption.
Qed.

Theorem compcert_sub_signed_wrap_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (cast w true (sub t1 t2)) (cc_sub Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_sub_signed_val.
  apply compcert_cast_signed_sound; [apply sub_wf; assumption |].
  apply sub_sound; assumption.
Qed.

Theorem compcert_sub_signed_no_overflow_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  cc_min_signed w <= cc_signed x - cc_signed y <= cc_max_signed w ->
  gamma_signed (sub t1 t2) (cc_sub Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hno_ovf.
  unfold gamma_signed.
  rewrite cc_sub_signed_val, cc_signed_repr by exact Hno_ovf.
  apply sub_sound; assumption.
Qed.

Theorem compcert_mul_signed_wrap_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (cast w true (mul t1 t2)) (cc_mul Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_mul_signed_val.
  apply compcert_cast_signed_sound; [apply mul_wf; assumption |].
  apply mul_sound; assumption.
Qed.

Theorem compcert_mul_signed_no_overflow_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  cc_min_signed w <= cc_signed x * cc_signed y <= cc_max_signed w ->
  gamma_signed (mul t1 t2) (cc_mul Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hno_ovf.
  unfold gamma_signed.
  rewrite cc_mul_signed_val, cc_signed_repr by exact Hno_ovf.
  apply mul_sound; assumption.
Qed.

Theorem compcert_neg_signed_wrap_sound : forall w (Hw : 1 <= w) t (x : cc_int w),
  wf t -> gamma_signed t x ->
  gamma_signed (cast w true (neg t)) (cc_neg Hw x).
Proof.
  intros w Hw t x H1 Hx.
  unfold gamma_signed.
  rewrite cc_neg_signed_val.
  apply compcert_cast_signed_sound; [apply neg_wf; assumption |].
  apply neg_sound; assumption.
Qed.

Theorem compcert_neg_signed_no_overflow_sound : forall w (Hw : 1 <= w) t (x : cc_int w),
  wf t -> gamma_signed t x ->
  cc_signed x <> cc_min_signed w ->
  gamma_signed (neg t) (cc_neg Hw x).
Proof.
  intros w Hw t x H1 Hx Hnotmin.
  pose proof (cc_signed_range w Hw x) as Hrng.
  unfold cc_min_signed, cc_max_signed in *.
  unfold gamma_signed.
  rewrite cc_neg_signed_val, cc_signed_repr by (unfold cc_min_signed, cc_max_signed; lia).
  apply neg_sound; assumption.
Qed.

(** Signed C99 division and remainder with exact ISO C99 §6.5.5 / CompCert guards:
    [signed y <> 0] and [~(signed x = min_signed /\ signed y = -1)]. *)

Lemma signed_quot_no_overflow : forall w (Hw : 1 <= w) a b,
  cc_min_signed w <= a <= cc_max_signed w ->
  cc_min_signed w <= b <= cc_max_signed w ->
  b <> 0 ->
  ~ (a = cc_min_signed w /\ b = -1) ->
  cc_min_signed w <= Z.quot a b <= cc_max_signed w.
Proof.
  intros w Hw a b Ha Hb Hbnz Hno_min1.
  pose proof (cc_half_modulus_pos w Hw) as Hhm.
  unfold cc_min_signed, cc_max_signed in *.
  destruct (Z.eq_dec b 1) as [Hb1 | Hbn1].
  - subst b. rewrite Z.quot_1_r. lia.
  - destruct (Z.eq_dec b (-1)) as [Hbm1 | Hbnm1].
    + subst b.
      change (-1) with (Z.opp 1).
      rewrite Z.quot_opp_r, Z.quot_1_r by lia.
      lia.
    + assert (Habs_b : 2 <= Z.abs b) by lia.
      assert (Habs_q : Z.abs (Z.quot a b) <= Z.quot (Z.abs a) (Z.abs b)).
      { rewrite <- Z.quot_abs by exact Hbnz. lia. }
      assert (Hq_le : Z.quot (Z.abs a) (Z.abs b) <= Z.quot (cc_half_modulus w) 2).
      { pose proof (Z.quot_le_mono (Z.abs a) (cc_half_modulus w) (Z.abs b) ltac:(lia) ltac:(lia)).
        pose proof (Z.quot_le_compat_l (cc_half_modulus w) 2 (Z.abs b) ltac:(lia) ltac:(lia)).
        lia. }
      assert (Hhalf : Z.quot (cc_half_modulus w) 2 <= cc_half_modulus w - 1).
      { rewrite Z.quot_div_nonneg by lia.
        pose proof (Z.div_mod (cc_half_modulus w) 2 ltac:(lia)).
        pose proof (Z.mod_pos_bound (cc_half_modulus w) 2 ltac:(lia)).
        lia. }
      lia.
Qed.

Theorem compcert_divs_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  cc_signed y <> 0 ->
  ~ (cc_signed x = cc_min_signed w /\ cc_signed y = -1) ->
  exists r, div t1 t2 = Value r /\ gamma_signed r (cc_divs Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hynz Hno_min1.
  pose proof (cc_signed_range w Hw x) as Hxr.
  pose proof (cc_signed_range w Hw y) as Hyr.
  pose proof (signed_quot_no_overflow w Hw (cc_signed x) (cc_signed y) Hxr Hyr Hynz Hno_min1)
    as Hqrange.
  destruct (div_sound t1 t2 H1 H2 (cc_signed x) (cc_signed y) Hx Hy Hynz)
    as [r [Hdiv Hmem]].
  exists r; split; [exact Hdiv |].
  unfold gamma_signed, cc_divs.
  rewrite cc_signed_repr by exact Hqrange.
  exact Hmem.
Qed.

Theorem compcert_mods_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  cc_signed y <> 0 ->
  ~ (cc_signed x = cc_min_signed w /\ cc_signed y = -1) ->
  exists r, c_rem t1 t2 = Value r /\ gamma_signed r (cc_mods Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hynz Hno_min1.
  pose proof (cc_signed_range w Hw x) as Hxr.
  pose proof (cc_signed_range w Hw y) as Hyr.
  pose proof (rem_bounds_abs (cc_signed x) (cc_signed y) Hynz) as [Hrx [Hry [Hrpos Hrneg]]].
  assert (Hrrange : cc_min_signed w <= Z.rem (cc_signed x) (cc_signed y) <= cc_max_signed w).
  { unfold cc_min_signed, cc_max_signed in *.
    destruct (Z.le_gt_cases 0 (cc_signed x)) as [Hx0 | Hxneg].
    - pose proof (Hrpos Hx0). lia.
    - pose proof (Hrneg ltac:(lia)). lia. }
  destruct (c_rem_sound t1 t2 H1 H2 (cc_signed x) (cc_signed y) Hx Hy Hynz)
    as [r [Hrem Hmem]].
  exists r; split; [exact Hrem |].
  unfold gamma_signed, cc_mods.
  rewrite cc_signed_repr by exact Hrrange.
  exact Hmem.
Qed.

(** CompCert forward & backward comparison bridge ([cmp] and [cmpu]). *)

Lemma cc_cmp_iff_eval_rel : forall w c (x y : cc_int w),
  cc_cmp c x y = true <-> eval_rel (cc_to_rel c) (cc_signed x) (cc_signed y).
Proof.
  intros w c x y. destruct c; unfold cc_cmp, cc_to_rel, eval_rel;
    rewrite ?negb_true_iff, ?Z.eqb_eq, ?Z.eqb_neq,
            ?Z.ltb_lt, ?Z.leb_le, ?Z.gtb_lt, ?Z.geb_le;
    lia.
Qed.

Lemma cc_cmpu_iff_eval_rel : forall w c (x y : cc_int w),
  cc_cmpu c x y = true <-> eval_rel (cc_to_rel c) (cc_unsigned x) (cc_unsigned y).
Proof.
  intros w c x y. destruct c; unfold cc_cmpu, cc_to_rel, eval_rel;
    rewrite ?negb_true_iff, ?Z.eqb_eq, ?Z.eqb_neq,
            ?Z.ltb_lt, ?Z.leb_le, ?Z.gtb_lt, ?Z.geb_le;
    lia.
Qed.

Theorem compcert_forward_cmp_sound : forall w c t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  (forward_comp (cc_to_rel c) t1 t2 = True -> cc_cmp c x y = true) /\
  (forward_comp (cc_to_rel c) t1 t2 = False -> cc_cmp c x y = false).
Proof.
  intros w c t1 t2 x y H1 H2 Hx Hy.
  pose proof (forward_comp_sound (cc_to_rel c) t1 t2 H1 H2 (cc_signed x) (cc_signed y) Hx Hy)
    as [Ht Hf].
  split; intros H.
  - apply cc_cmp_iff_eval_rel. apply Ht. exact H.
  - destruct (cc_cmp c x y) eqn:Hcmp; [| reflexivity].
    exfalso. apply (Hf H). apply cc_cmp_iff_eval_rel. exact Hcmp.
Qed.

Theorem compcert_forward_cmpu_sound : forall w c t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  (forward_comp (cc_to_rel c) t1 t2 = True -> cc_cmpu c x y = true) /\
  (forward_comp (cc_to_rel c) t1 t2 = False -> cc_cmpu c x y = false).
Proof.
  intros w c t1 t2 x y H1 H2 Hx Hy.
  pose proof (forward_comp_sound (cc_to_rel c) t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy)
    as [Ht Hf].
  split; intros H.
  - apply cc_cmpu_iff_eval_rel. apply Ht. exact H.
  - destruct (cc_cmpu c x y) eqn:Hcmp; [| reflexivity].
    exfalso. apply (Hf H). apply cc_cmpu_iff_eval_rel. exact Hcmp.
Qed.

Theorem compcert_backward_cmp_left_sound : forall w c l r (x y : cc_int w),
  wf l -> wf r -> gamma_signed l x -> gamma_signed r y ->
  cc_cmp c x y = true ->
  exists l', backward_comp_left (cc_to_rel c) l r = Value l' /\ gamma_signed l' x.
Proof.
  intros w c l r x y H1 H2 Hx Hy Hcmp.
  apply cc_cmp_iff_eval_rel in Hcmp.
  apply backward_comp_left_sound with (y := cc_signed y); assumption.
Qed.

Theorem compcert_backward_cmpu_left_sound : forall w c l r (x y : cc_int w),
  wf l -> wf r -> gamma_unsigned l x -> gamma_unsigned r y ->
  cc_cmpu c x y = true ->
  exists l', backward_comp_left (cc_to_rel c) l r = Value l' /\ gamma_unsigned l' x.
Proof.
  intros w c l r x y H1 H2 Hx Hy Hcmp.
  apply cc_cmpu_iff_eval_rel in Hcmp.
  apply backward_comp_left_sound with (y := cc_unsigned y); assumption.
Qed.

(** CompCert backward multiplication bridge (under C99 no-overflow / no-wrap). *)

Theorem compcert_backward_mult_signed_sound : forall w (Hw : 1 <= w) right result (l r : cc_int w),
  wf right -> wf result ->
  gamma_signed right r ->
  cc_min_signed w <= cc_signed l * cc_signed r <= cc_max_signed w ->
  gamma_signed result (cc_mul Hw l r) ->
  match backward_mult_int_left right result with
  | Bottom => Logic.False
  | Value None => Logic.True
  | Value (Some t) => gamma_signed t l
  end.
Proof.
  intros w Hw right result l r H1 H2 Hr Hno_ovf Hres.
  unfold gamma_signed in Hres.
  rewrite cc_mul_signed_val, cc_signed_repr in Hres by exact Hno_ovf.
  apply backward_mult_int_left_sound with (r := cc_signed r); assumption.
Qed.

Theorem compcert_backward_mult_unsigned_sound : forall w (Hw : 1 <= w) right result (l r : cc_int w),
  wf right -> wf result ->
  gamma_unsigned right r ->
  cc_unsigned l * cc_unsigned r <= cc_max_unsigned w ->
  gamma_unsigned result (cc_mul Hw l r) ->
  match backward_mult_int_left right result with
  | Bottom => Logic.False
  | Value None => Logic.True
  | Value (Some t) => gamma_unsigned t l
  end.
Proof.
  intros w Hw right result l r H1 H2 Hr Hnowrap Hres.
  pose proof (cc_unsigned_range w l) as Hl.
  pose proof (cc_unsigned_range w r) as Hr0.
  unfold gamma_unsigned, cc_mul in Hres.
  rewrite cc_unsigned_repr in Hres by nia.
  apply backward_mult_int_left_sound with (r := cc_unsigned r); assumption.
Qed.

(** Concrete C99 standard-width instantiations: 8, 16, 32, and 64 bits. *)

Theorem c99_int8_cast_sound : forall t v,
  wf t -> gamma t v ->
  gamma (cast 8 true t) (Byte.signed (Byte.repr v)) /\
  gamma (cast 8 false t) (Byte.unsigned (Byte.repr v)).
Proof.
  intros t v Hwf Hv. split;
    [apply (compcert_cast_signed_sound 8 Byte.zwordsize_pos)
    | apply (compcert_cast_unsigned_sound 8 Byte.zwordsize_pos)]; assumption.
Qed.

Theorem c99_int16_cast_sound : forall t v,
  wf t -> gamma t v ->
  gamma (cast 16 true t) (Short.signed (Short.repr v)) /\
  gamma (cast 16 false t) (Short.unsigned (Short.repr v)).
Proof.
  intros t v Hwf Hv. split;
    [apply (compcert_cast_signed_sound 16 Short.zwordsize_pos)
    | apply (compcert_cast_unsigned_sound 16 Short.zwordsize_pos)]; assumption.
Qed.

Theorem c99_int32_cast_sound : forall t v,
  wf t -> gamma t v ->
  gamma (cast 32 true t) (Int.signed (Int.repr v)) /\
  gamma (cast 32 false t) (Int.unsigned (Int.repr v)).
Proof.
  intros t v Hwf Hv. split;
    [apply (compcert_cast_signed_sound 32 Int.zwordsize_pos)
    | apply (compcert_cast_unsigned_sound 32 Int.zwordsize_pos)]; assumption.
Qed.

Theorem c99_int64_cast_sound : forall t v,
  wf t -> gamma t v ->
  gamma (cast 64 true t) (Int64.signed (Int64.repr v)) /\
  gamma (cast 64 false t) (Int64.unsigned (Int64.repr v)).
Proof.
  intros t v Hwf Hv. split;
    [apply (compcert_cast_signed_sound 64 Int64.zwordsize_pos)
    | apply (compcert_cast_unsigned_sound 64 Int64.zwordsize_pos)]; assumption.
Qed.

Theorem c99_int32_divs_mods_sound : forall t1 t2 (x y : Int.int),
  wf t1 -> wf t2 ->
  gamma t1 (Int.signed x) -> gamma t2 (Int.signed y) ->
  Int.signed y <> 0 ->
  ~ (Int.signed x = Int.min_signed /\ Int.signed y = -1) ->
  (exists r, div t1 t2 = Value r /\ gamma r (Int.signed (Int.divs x y))) /\
  (exists r, c_rem t1 t2 = Value r /\ gamma r (Int.signed (Int.mods x y))).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy Hynz Hno_min1. split.
  - apply (compcert_divs_sound 32 Int.zwordsize_pos); assumption.
  - apply (compcert_mods_sound 32 Int.zwordsize_pos); assumption.
Qed.

Theorem c99_int64_divs_mods_sound : forall t1 t2 (x y : Int64.int),
  wf t1 -> wf t2 ->
  gamma t1 (Int64.signed x) -> gamma t2 (Int64.signed y) ->
  Int64.signed y <> 0 ->
  ~ (Int64.signed x = Int64.min_signed /\ Int64.signed y = -1) ->
  (exists r, div t1 t2 = Value r /\ gamma r (Int64.signed (Int64.divs x y))) /\
  (exists r, c_rem t1 t2 = Value r /\ gamma r (Int64.signed (Int64.mods x y))).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy Hynz Hno_min1. split.
  - apply (compcert_divs_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_mods_sound 64 Int64.zwordsize_pos); assumption.
Qed.

Theorem c99_int32_ext_8_16_sound : forall t (x : Int.int),
  wf t -> gamma t (Int.signed x) ->
  gamma (cast 8 true t) (Int.signed (Int.sign_ext 8 x)) /\
  gamma (cast 8 false t) (Int.unsigned (Int.zero_ext 8 x)) /\
  gamma (cast 16 true t) (Int.signed (Int.sign_ext 16 x)) /\
  gamma (cast 16 false t) (Int.unsigned (Int.zero_ext 16 x)).
Proof.
  intros t x Hwf Hx. split; [| split; [| split]].
  - apply (compcert_sign_ext_signed_sound 32 Int.zwordsize_pos 8); [lia | exact Hwf | exact Hx].
  - apply (compcert_zero_ext_signed_sound 32 Int.zwordsize_pos 8); [lia | exact Hwf | exact Hx].
  - apply (compcert_sign_ext_signed_sound 32 Int.zwordsize_pos 16); [lia | exact Hwf | exact Hx].
  - apply (compcert_zero_ext_signed_sound 32 Int.zwordsize_pos 16); [lia | exact Hwf | exact Hx].
Qed.

(** Milestone 2: CompCert 3.17 bitwise and shift bridge theorems
    ([not], [and], [or], [xor], [shl], [shru], [shr]) across all widths [w >= 1]
    and concretely instantiated for 8/16/32/64-bit C99 integers. *)

Theorem compcert_not_unsigned_sound : forall w (Hw : 1 <= w) t (x : cc_int w),
  wf t -> gamma_unsigned t x ->
  gamma_unsigned (bitwise_unsigned_not w t) (cc_not Hw x).
Proof.
  intros w Hw t x Hwf Hx.
  unfold gamma_unsigned.
  rewrite cc_not_unsigned_val.
  change (Z.modulo (Z.lnot (cc_unsigned x)) (cc_modulus w))
    with (z_cast w false (Z.lnot (cc_unsigned x))).
  apply bitwise_unsigned_not_sound; assumption.
Qed.

Theorem compcert_not_signed_sound : forall w (Hw : 1 <= w) t (x : cc_int w),
  wf t -> gamma_signed t x ->
  gamma_signed (bitwise_signed_not t) (cc_not Hw x).
Proof.
  intros w Hw t x Hwf Hx.
  unfold gamma_signed.
  rewrite cc_not_signed_val.
  apply bitwise_signed_not_sound; assumption.
Qed.

Theorem compcert_and_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (bitwise_and t1 t2) (cc_and Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_unsigned.
  rewrite cc_and_unsigned_val.
  apply bitwise_and_sound; assumption.
Qed.

Theorem compcert_and_signed_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (bitwise_and t1 t2) (cc_and Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_and_signed_val.
  apply bitwise_and_sound; assumption.
Qed.

Theorem compcert_or_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (bitwise_or t1 t2) (cc_or Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_unsigned.
  rewrite cc_or_unsigned_val.
  apply bitwise_or_sound; assumption.
Qed.

Theorem compcert_or_signed_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (bitwise_or t1 t2) (cc_or Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_or_signed_val.
  apply bitwise_or_sound; assumption.
Qed.

Theorem compcert_xor_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  gamma_unsigned (bitwise_xor t1 t2) (cc_xor Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_unsigned.
  rewrite cc_xor_unsigned_val.
  apply bitwise_xor_sound; assumption.
Qed.

Theorem compcert_xor_signed_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_signed t2 y ->
  gamma_signed (bitwise_xor t1 t2) (cc_xor Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy.
  unfold gamma_signed.
  rewrite cc_xor_signed_val.
  apply bitwise_xor_sound; assumption.
Qed.

(** CompCert shift bridge with ISO C99 §6.5.7 preconditions. *)

Theorem compcert_shl_unsigned_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  0 <= cc_unsigned y < w ->
  exists r, shift_left t1 t2 = Value r /\
            gamma_unsigned (cast w false r) (cc_shl Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy [Hy0 _].
  destruct (shift_left_sound t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy Hy0)
    as [r [Hsl Hr]].
  pose proof (shift_left_wf t1 t2 r H1 H2 Hsl) as Hrwf.
  exists r; split; [exact Hsl |].
  unfold cc_shl.
  apply compcert_cast_unsigned_sound; assumption.
Qed.

Theorem compcert_shl_signed_no_overflow_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_unsigned t2 y ->
  0 <= cc_signed x ->
  0 <= cc_unsigned y < w ->
  cc_signed x * Z.pow 2 (cc_unsigned y) <= cc_max_signed w ->
  exists r, shift_left t1 t2 = Value r /\
            gamma_signed r (cc_shl Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy Hx0 [Hy0 _] Hno_ovf.
  assert (Heq_ux : cc_unsigned x = cc_signed x).
  { rewrite <- (cc_signed_unsigned_mod w Hw x).
    pose proof (cc_signed_range w Hw x) as Hsr.
    pose proof (cc_modulus_twice_half w Hw) as H2h.
    pose proof (cc_half_modulus_pos w Hw) as Hhm.
    unfold cc_min_signed, cc_max_signed in Hsr.
    rewrite Z.mod_small by lia. reflexivity. }
  destruct (shift_left_sound t1 t2 H1 H2 (cc_signed x) (cc_unsigned y) Hx Hy Hy0)
    as [r [Hsl Hr]].
  exists r; split; [exact Hsl |].
  unfold gamma_signed, cc_shl.
  rewrite Heq_ux.
  rewrite cc_signed_repr.
  - exact Hr.
  - rewrite Z.shiftl_mul_pow2 by exact Hy0.
    pose proof (Z.pow_pos_nonneg 2 (cc_unsigned y) ltac:(lia) Hy0).
    pose proof (cc_half_modulus_pos w Hw).
    unfold cc_min_signed, cc_max_signed in *.
    nia.
Qed.

Theorem compcert_shru_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_unsigned t1 x -> gamma_unsigned t2 y ->
  0 <= cc_unsigned y < w ->
  exists r, shift_right t1 t2 = Value r /\
            gamma_unsigned r (cc_shru Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy [Hy0 _].
  destruct (shift_right_sound t1 t2 H1 H2 (cc_unsigned x) (cc_unsigned y) Hx Hy Hy0)
    as [r [Hsr Hr]].
  exists r; split; [exact Hsr |].
  unfold gamma_unsigned.
  rewrite cc_shru_unsigned_val. exact Hr.
Qed.

Theorem compcert_shr_sound : forall w (Hw : 1 <= w) t1 t2 (x y : cc_int w),
  wf t1 -> wf t2 -> gamma_signed t1 x -> gamma_unsigned t2 y ->
  0 <= cc_unsigned y < w ->
  exists r, shift_right t1 t2 = Value r /\
            gamma_signed r (cc_shr Hw x y).
Proof.
  intros w Hw t1 t2 x y H1 H2 Hx Hy [Hy0 _].
  destruct (shift_right_sound t1 t2 H1 H2 (cc_signed x) (cc_unsigned y) Hx Hy Hy0)
    as [r [Hsr Hr]].
  exists r; split; [exact Hsr |].
  unfold gamma_signed.
  rewrite cc_shr_signed_val. exact Hr.
Qed.

(** Concrete 8/16/32/64-bit C99 bitwise and shift instantiations. *)

Theorem c99_int8_bitwise_sound : forall t1 t2 (x y : Byte.int),
  wf t1 -> wf t2 ->
  gamma t1 (Byte.unsigned x) -> gamma t2 (Byte.unsigned y) ->
  gamma (bitwise_unsigned_not 8 t1) (Byte.unsigned (Byte.not x)) /\
  gamma (bitwise_and t1 t2) (Byte.unsigned (Byte.and x y)) /\
  gamma (bitwise_or t1 t2) (Byte.unsigned (Byte.or x y)) /\
  gamma (bitwise_xor t1 t2) (Byte.unsigned (Byte.xor x y)).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy. split; [| split; [| split]].
  - apply (compcert_not_unsigned_sound 8 Byte.zwordsize_pos); assumption.
  - apply (compcert_and_unsigned_sound 8 Byte.zwordsize_pos); assumption.
  - apply (compcert_or_unsigned_sound 8 Byte.zwordsize_pos); assumption.
  - apply (compcert_xor_unsigned_sound 8 Byte.zwordsize_pos); assumption.
Qed.

Theorem c99_int16_bitwise_sound : forall t1 t2 (x y : Short.int),
  wf t1 -> wf t2 ->
  gamma t1 (Short.unsigned x) -> gamma t2 (Short.unsigned y) ->
  gamma (bitwise_unsigned_not 16 t1) (Short.unsigned (Short.not x)) /\
  gamma (bitwise_and t1 t2) (Short.unsigned (Short.and x y)) /\
  gamma (bitwise_or t1 t2) (Short.unsigned (Short.or x y)) /\
  gamma (bitwise_xor t1 t2) (Short.unsigned (Short.xor x y)).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy. split; [| split; [| split]].
  - apply (compcert_not_unsigned_sound 16 Short.zwordsize_pos); assumption.
  - apply (compcert_and_unsigned_sound 16 Short.zwordsize_pos); assumption.
  - apply (compcert_or_unsigned_sound 16 Short.zwordsize_pos); assumption.
  - apply (compcert_xor_unsigned_sound 16 Short.zwordsize_pos); assumption.
Qed.

Theorem c99_int32_bitwise_shift_sound : forall t1 t2 (x y : Int.int),
  wf t1 -> wf t2 ->
  gamma t1 (Int.signed x) -> gamma t2 (Int.unsigned y) ->
  0 <= Int.unsigned y < 32 ->
  gamma (bitwise_signed_not t1) (Int.signed (Int.not x)) /\
  (exists r, shift_right t1 t2 = Value r /\ gamma r (Int.signed (Int.shr x y))).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy Hyb. split.
  - apply (compcert_not_signed_sound 32 Int.zwordsize_pos); assumption.
  - apply (compcert_shr_sound 32 Int.zwordsize_pos); assumption.
Qed.

Theorem c99_int64_bitwise_shift_sound : forall t1 t2 (x y : Int64.int),
  wf t1 -> wf t2 ->
  gamma t1 (Int64.unsigned x) -> gamma t2 (Int64.unsigned y) ->
  0 <= Int64.unsigned y < 64 ->
  gamma (bitwise_unsigned_not 64 t1) (Int64.unsigned (Int64.not x)) /\
  gamma (bitwise_and t1 t2) (Int64.unsigned (Int64.and x y)) /\
  gamma (bitwise_or t1 t2) (Int64.unsigned (Int64.or x y)) /\
  gamma (bitwise_xor t1 t2) (Int64.unsigned (Int64.xor x y)) /\
  (exists r, shift_left t1 t2 = Value r /\
             gamma (cast 64 false r) (Int64.unsigned (Int64.shl x y))) /\
  (exists r, shift_right t1 t2 = Value r /\
             gamma r (Int64.unsigned (Int64.shru x y))).
Proof.
  intros t1 t2 x y H1 H2 Hx Hy Hyb. split; [| split; [| split; [| split; [| split]]]].
  - apply (compcert_not_unsigned_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_and_unsigned_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_or_unsigned_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_xor_unsigned_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_shl_unsigned_sound 64 Int64.zwordsize_pos); assumption.
  - apply (compcert_shru_sound 64 Int64.zwordsize_pos); assumption.
Qed.
