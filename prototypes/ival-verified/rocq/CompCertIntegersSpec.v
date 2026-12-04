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
End Int64.
