From Stdlib Require Import ZArith Lia Bool List.
From IvalVerified Require Import IvalSpec IvalLattice IvalArith.
Open Scope Z_scope.

(** Forward comparison. *)

Definition inv_truth (tr : truth) : truth :=
  match tr with
  | True => False
  | False => True
  | Unknown => Unknown
  end.

Definition forward_le (t1 t2 : itv) : truth :=
  match t1.(max), t2.(min) with
  | Some mx1, Some mn2 =>
    if Z.leb mx1 mn2 then True
    else
      match t1.(min), t2.(max) with
      | Some mn1, Some mx2 => if Z.gtb mn1 mx2 then False else Unknown
      | _, _ => Unknown
      end
  | _, _ =>
    match t1.(min), t2.(max) with
    | Some mn1, Some mx2 => if Z.gtb mn1 mx2 then False else Unknown
    | _, _ => Unknown
    end
  end.

Definition forward_lt (t1 t2 : itv) : truth :=
  match t1.(max), t2.(min) with
  | Some mx1, Some mn2 =>
    if Z.ltb mx1 mn2 then True
    else
      match t1.(min), t2.(max) with
      | Some mn1, Some mx2 => if Z.geb mn1 mx2 then False else Unknown
      | _, _ => Unknown
      end
  | _, _ =>
    match t1.(min), t2.(max) with
    | Some mn1, Some mx2 => if Z.geb mn1 mx2 then False else Unknown
    | _, _ => Unknown
    end
  end.

Definition forward_eq (t1 t2 : itv) : truth :=
  match t1.(min), t1.(max), t2.(min), t2.(max) with
  | Some a1, Some b1, Some a2, Some b2 =>
    if Z.eqb a1 b1 && Z.eqb a2 b2 && Z.eqb a1 a2 then True
    else
      match narrow t1 t2 with
      | Bottom => False
      | Value _ => Unknown
      end
  | _, _, _, _ =>
    match narrow t1 t2 with
    | Bottom => False
    | Value _ => Unknown
    end
  end.

Definition forward_comp (op : relation) (t1 t2 : itv) : truth :=
  match op with
  | Le => forward_le t1 t2
  | Ge => forward_le t2 t1
  | Lt => forward_lt t1 t2
  | Gt => forward_lt t2 t1
  | Eq => forward_eq t1 t2
  | Ne => inv_truth (forward_eq t1 t2)
  end.

Lemma forward_le_sound : forall t1 t2 x y,
  gamma t1 x -> gamma t2 y ->
  (forward_le t1 t2 = True -> x <= y) /\
  (forward_le t1 t2 = False -> ~ (x <= y)).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] x y [Hlo1 [Hhi1 _]] [Hlo2 [Hhi2 _]].
  unfold forward_le, bound_le, bound_ge in *; simpl in *.
  destruct mx1 as [b1|], mn2 as [a2|];
  try (destruct (Z.leb_spec b1 a2); [split; [intros _; lia | discriminate] |]);
  destruct mn1 as [a1|], mx2 as [b2|];
  try (destruct (Z.gtb_spec a1 b2); [split; [discriminate | intros _; lia] |]);
  split; discriminate.
Qed.

Lemma forward_lt_sound : forall t1 t2 x y,
  gamma t1 x -> gamma t2 y ->
  (forward_lt t1 t2 = True -> x < y) /\
  (forward_lt t1 t2 = False -> ~ (x < y)).
Proof.
  intros [mn1 mx1 r1 m1] [mn2 mx2 r2 m2] x y [Hlo1 [Hhi1 _]] [Hlo2 [Hhi2 _]].
  unfold forward_lt, bound_le, bound_ge in *; simpl in *.
  destruct mx1 as [b1|], mn2 as [a2|];
  try (destruct (Z.ltb_spec b1 a2); [split; [intros _; lia | discriminate] |]);
  destruct mn1 as [a1|], mx2 as [b2|];
  try (destruct (Z.geb_spec a1 b2); [split; [discriminate | intros _; lia] |]);
  split; discriminate.
Qed.

Lemma forward_eq_sound : forall t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y ->
  (forward_eq t1 t2 = True -> x = y) /\
  (forward_eq t1 t2 = False -> x <> y).
Proof.
  intros t1 t2 Hwf1 Hwf2 x y Hx Hy.
  assert (Hnar_bot : narrow t1 t2 = Bottom -> x <> y).
  { intros Hbot Heq. subst y.
    destruct (narrow_sound t1 t2 Hwf1 Hwf2 x Hx Hy) as [t [Ht _]].
    congruence. }
  unfold forward_eq.
  destruct (min t1) as [a1|] eqn:Hmn1, (max t1) as [b1|] eqn:Hmx1,
           (min t2) as [a2|] eqn:Hmn2, (max t2) as [b2|] eqn:Hmx2;
  try (destruct (narrow t1 t2) eqn:Hnar; split; try discriminate; intros _; apply Hnar_bot; reflexivity).
  destruct (Z.eqb a1 b1 && Z.eqb a2 b2 && Z.eqb a1 a2) eqn:Hsing.
  - split; [intros _ | discriminate].
    rewrite !andb_true_iff, !Z.eqb_eq in Hsing.
    destruct Hx as [Hxlo [Hxhi _]], Hy as [Hylo [Hyhi _]].
    unfold bound_le, bound_ge in *.
    rewrite Hmn1 in Hxlo. rewrite Hmx1 in Hxhi.
    rewrite Hmn2 in Hylo. rewrite Hmx2 in Hyhi.
    lia.
  - destruct (narrow t1 t2) eqn:Hnar; split; try discriminate.
    intros _. apply Hnar_bot. reflexivity.
Qed.

Theorem forward_comp_sound : forall op t1 t2,
  wf t1 -> wf t2 ->
  forall x y, gamma t1 x -> gamma t2 y ->
  (forward_comp op t1 t2 = True -> eval_rel op x y) /\
  (forward_comp op t1 t2 = False -> ~ eval_rel op x y).
Proof.
  intros op t1 t2 Hwf1 Hwf2 x y Hx Hy.
  destruct op; simpl.
  - apply forward_lt_sound; assumption.
  - apply forward_le_sound; assumption.
  - pose proof (forward_lt_sound t2 t1 y x Hy Hx) as [Ht Hf].
    split; intros H; [specialize (Ht H); lia | specialize (Hf H); lia].
  - pose proof (forward_le_sound t2 t1 y x Hy Hx) as [Ht Hf].
    split; intros H; [specialize (Ht H); lia | specialize (Hf H); lia].
  - apply forward_eq_sound; assumption.
  - pose proof (forward_eq_sound t1 t2 Hwf1 Hwf2 x y Hx Hy) as [Ht Hf].
    destruct (forward_eq t1 t2) eqn:Heq; simpl; split; try discriminate.
    + intros _ Hne. apply Hne. apply Ht. reflexivity.
    + intros _. apply Hf. reflexivity.
Qed.

(** Backward comparison on the left operand. *)

Definition diff_if_one (l r : itv) : or_bottom itv :=
  match r.(min), r.(max) with
  | Some a, Some b =>
    if Z.eqb a b then
      match l.(min) with
      | Some mn =>
        if Z.eqb mn a then
          make_or_bottom (Some (mn + l.(modu))) l.(max) l.(rem) l.(modu)
        else
          match l.(max) with
          | Some mx =>
            if Z.eqb mx a then
              make_or_bottom l.(min) (Some (mx - l.(modu))) l.(rem) l.(modu)
            else Value l
          | None => Value l
          end
      | None =>
        match l.(max) with
        | Some mx =>
          if Z.eqb mx a then
            make_or_bottom l.(min) (Some (mx - l.(modu))) l.(rem) l.(modu)
          else Value l
        | None => Value l
        end
      end
    else Value l
  | _, _ => Value l
  end.

Definition backward_comp_left (op : relation) (l r : itv) : or_bottom itv :=
  match op with
  | Le => narrow l (inject_range None r.(max))
  | Ge => narrow l (inject_range r.(min) None)
  | Lt => narrow l (inject_range None (option_map Z.pred r.(max)))
  | Gt => narrow l (inject_range (option_map Z.succ r.(min)) None)
  | Eq => narrow l r
  | Ne => diff_if_one l r
  end.

Lemma diff_if_one_wf : forall l r t,
  wf l -> diff_if_one l r = Value t -> wf t.
Proof.
  intros [lmn lmx lr lm] [rmn rmx rr rm] t Hwfl Heq.
  destruct Hwfl as [Hlm [Hlr [Hlmn [Hlmx Hlord]]]]; simpl in *.
  assert (Horig : wf (mk_itv lmn lmx lr lm)).
  { unfold wf; simpl. repeat split; try lia; assumption. }
  unfold diff_if_one in Heq; simpl in Heq.
  destruct rmn as [a|], rmx as [b|];
    try (inversion Heq; subst t; exact Horig).
  destruct (Z.eqb_spec a b);
    [| inversion Heq; subst t; exact Horig].
  destruct lmn as [mn|].
  - destruct (Z.eqb_spec mn a).
    + unfold make_or_bottom in Heq.
      destruct lmx as [mx|].
      * destruct (Z.gtb_spec (mn + lm) mx); [discriminate |].
        inversion Heq; subst t; unfold wf; simpl.
        repeat split; try lia; try assumption.
        replace (mn + lm) with (mn + 1 * lm) by lia.
        rewrite Z.mod_add by lia. exact Hlmn.
      * inversion Heq; subst t; unfold wf; simpl.
        repeat split; try lia; try assumption.
        replace (mn + lm) with (mn + 1 * lm) by lia.
        rewrite Z.mod_add by lia. exact Hlmn.
    + destruct lmx as [mx|];
        [| inversion Heq; subst t; exact Horig].
      destruct (Z.eqb_spec mx a);
        [| inversion Heq; subst t; exact Horig].
      unfold make_or_bottom in Heq.
      destruct (Z.gtb_spec mn (mx - lm)); [discriminate |].
      inversion Heq; subst t; unfold wf; simpl.
      repeat split; try lia; try assumption.
      replace (mx - lm) with (mx + (-1) * lm) by lia.
      rewrite Z.mod_add by lia. exact Hlmx.
  - destruct lmx as [mx|];
      [| inversion Heq; subst t; exact Horig].
    destruct (Z.eqb_spec mx a);
      [| inversion Heq; subst t; exact Horig].
    unfold make_or_bottom in Heq.
    inversion Heq; subst t; unfold wf; simpl.
    repeat split; try lia; try assumption.
    replace (mx - lm) with (mx + (-1) * lm) by lia.
    rewrite Z.mod_add by lia. exact Hlmx.
Qed.

Lemma step_gt_mod : forall x y r m,
  0 < m ->
  Z.modulo x m = r -> Z.modulo y m = r ->
  y < x -> y + m <= x.
Proof.
  intros x y r m Hm Hx Hy Hlt.
  pose proof (Z.div_mod x m ltac:(lia)) as Hdx.
  pose proof (Z.div_mod y m ltac:(lia)) as Hdy.
  rewrite Hx in Hdx. rewrite Hy in Hdy.
  assert (Hq : Z.div y m < Z.div x m) by nia.
  nia.
Qed.

Lemma diff_if_one_sound : forall l r,
  wf l -> wf r ->
  forall x y, gamma l x -> gamma r y -> x <> y ->
  exists t, diff_if_one l r = Value t /\ gamma t x.
Proof.
  intros [lmn lmx lr lm] [rmn rmx rr rm] [Hlm [Hlr [Hlmn [Hlmx Hlord]]]] _
         x y [Hxlo [Hxhi Hxmod]] [Hylo [Hyhi _]] Hne.
  unfold diff_if_one, bound_le, bound_ge in *; simpl in *.
  destruct rmn as [a|], rmx as [b|];
    try (eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]).
  destruct (Z.eqb_spec a b);
    [| eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]].
  assert (Hya : y = a) by lia. subst y.
  destruct lmn as [mn|].
  - destruct (Z.eqb_spec mn a).
    + assert (Hxge : mn + lm <= x).
      { apply step_gt_mod with (r := lr); try assumption; lia. }
      unfold make_or_bottom. destruct lmx as [mx|].
      * destruct (Z.gtb_spec (mn + lm) mx); [lia |].
        eexists; split; [reflexivity | unfold gamma; simpl; repeat split; lia].
      * eexists; split; [reflexivity | unfold gamma; simpl; repeat split; lia].
    + destruct lmx as [mx|];
        [| eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]].
      destruct (Z.eqb_spec mx a);
        [| eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]].
      assert (Hxle : x <= mx - lm).
      { pose proof (step_gt_mod mx x lr lm Hlm Hlmx Hxmod ltac:(lia)). lia. }
      unfold make_or_bottom.
      destruct (Z.gtb_spec mn (mx - lm)); [lia |].
      eexists; split; [reflexivity | unfold gamma; simpl; repeat split; lia].
  - destruct lmx as [mx|];
      [| eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]].
    destruct (Z.eqb_spec mx a);
      [| eexists; split; [reflexivity | unfold gamma; simpl; repeat split; assumption]].
    assert (Hxle : x <= mx - lm).
    { pose proof (step_gt_mod mx x lr lm Hlm Hlmx Hxmod ltac:(lia)). lia. }
    unfold make_or_bottom.
    eexists; split; [reflexivity | unfold gamma; simpl; repeat split; lia].
Qed.

Theorem backward_comp_left_wf : forall op l r t,
  wf l -> wf r -> backward_comp_left op l r = Value t -> wf t.
Proof.
  intros op l r t Hwfl Hwfr Heq.
  destruct op; simpl in Heq.
  - eapply narrow_wf; [exact Hwfl | | exact Heq]. apply inject_range_wf; exact I.
  - eapply narrow_wf; [exact Hwfl | | exact Heq]. apply inject_range_wf; exact I.
  - eapply narrow_wf; [exact Hwfl | | exact Heq]. apply inject_range_wf; destruct (option_map Z.succ (min r)); exact I.
  - eapply narrow_wf; [exact Hwfl | | exact Heq]. apply inject_range_wf; destruct (min r); exact I.
  - eapply narrow_wf; [exact Hwfl | exact Hwfr | exact Heq].
  - eapply diff_if_one_wf; [exact Hwfl | exact Heq].
Qed.

Theorem backward_comp_left_sound : forall op l r,
  wf l -> wf r ->
  forall x y, gamma l x -> gamma r y -> eval_rel op x y ->
  exists t, backward_comp_left op l r = Value t /\ gamma t x.
Proof.
  intros op l r Hwfl Hwfr x y Hx Hy Hrel.
  destruct Hy as [Hylo [Hyhi Hymod]].
  destruct op; simpl in *.
  - apply narrow_sound; [exact Hwfl | apply inject_range_wf; exact I | exact Hx |].
    apply inject_range_sound. split; [exact I |].
    destruct (max r) as [b|]; simpl in *; [lia | exact I].
  - apply narrow_sound; [exact Hwfl | apply inject_range_wf; exact I | exact Hx |].
    apply inject_range_sound. split; [exact I |].
    destruct (max r) as [b|]; simpl in *; [lia | exact I].
  - apply narrow_sound; [exact Hwfl | apply inject_range_wf; destruct (option_map Z.succ (min r)); exact I | exact Hx |].
    apply inject_range_sound. split; [| exact I].
    destruct (min r) as [a|]; simpl in *; [lia | exact I].
  - apply narrow_sound; [exact Hwfl | apply inject_range_wf; destruct (min r); exact I | exact Hx |].
    apply inject_range_sound. split; [| exact I].
    destruct (min r) as [a|]; simpl in *; [lia | exact I].
  - subst y. apply narrow_sound; [exact Hwfl | exact Hwfr | exact Hx |].
    unfold gamma; repeat split; assumption.
  - apply diff_if_one_sound with (y := y); try assumption.
    unfold gamma; repeat split; assumption.
Qed.

(** Backward multiplication on the left operand (fixed version using -1 when straddling 0). *)

Definition infty_lt0 (o : option Z) : bool :=
  match o with
  | None => true
  | Some a => Z.ltb a 0
  end.

Definition infty_div (a b : option Z) : option Z :=
  match a with
  | None => None
  | Some va =>
    match b with
    | None => Some 0
    | Some vb => Some (ediv_eucl va vb)
    end
  end.

Definition infty_neg (o : option Z) : option Z :=
  option_map Z.opp o.

Definition backward_mult_pos_left (min_right : Z) (max_right : option Z) (result : itv) : itv :=
  let min_res := result.(min) in
  let max_res := result.(max) in
  let min_left :=
    infty_div min_res (if infty_lt0 min_res then Some min_right else max_right)
  in
  let max_left :=
    infty_div max_res (if infty_lt0 max_res then max_right else Some min_right)
  in
  inject_range min_left max_left.

Definition backward_mult_neg_left (min_right : option Z) (max_right : Z) (result : itv) : itv :=
  backward_mult_pos_left (- max_right) (infty_neg min_right) (neg result).

Definition backward_mult_int_left (right result : itv) : or_bottom (option itv) :=
  match right.(min), right.(max) with
  | None, None => Value None
  | Some a, Some b =>
    if Z.gtb a b then Bottom
    else if Z.eqb a 0 && Z.eqb b 0 then
      if mem 0 result then Value None else Bottom
    else if Z.gtb a 0 then
      Value (Some (backward_mult_pos_left a (Some b) result))
    else if Z.geb a 0 then
      if mem 0 result then Value None
      else Value (Some (backward_mult_pos_left 1 (Some b) result))
    else if Z.ltb b 0 then
      Value (Some (backward_mult_neg_left (Some a) b result))
    else if Z.eqb b 0 then
      if mem 0 result then Value None
      else Value (Some (backward_mult_neg_left (Some a) (-1) result))
    else
      if mem 0 result then Value None
      else Value (Some (join
                          (backward_mult_pos_left 1 (Some b) result)
                          (backward_mult_neg_left (Some a) (-1) result)))
  | Some a, None =>
    if Z.gtb a 0 then
      Value (Some (backward_mult_pos_left a None result))
    else if Z.geb a 0 then
      if mem 0 result then Value None
      else Value (Some (backward_mult_pos_left 1 None result))
    else
      if mem 0 result then Value None
      else Value (Some (join
                          (backward_mult_pos_left 1 None result)
                          (backward_mult_neg_left (Some a) (-1) result)))
  | None, Some b =>
    if Z.ltb b 0 then
      Value (Some (backward_mult_neg_left None b result))
    else if Z.eqb b 0 then
      if mem 0 result then Value None
      else Value (Some (backward_mult_neg_left None (-1) result))
    else
      if mem 0 result then Value None
      else Value (Some (join
                          (backward_mult_pos_left 1 (Some b) result)
                          (backward_mult_neg_left None (-1) result)))
  end.

Lemma backward_mult_pos_left_wf : forall min_right max_right result,
  0 < min_right ->
  (match max_right with None => Logic.True | Some b => min_right <= b end) ->
  wf result ->
  wf (backward_mult_pos_left min_right max_right result).
Proof.
  intros a mb [mn mx r m] Ha Hmb [_ [_ [_ [_ Hord]]]].
  unfold backward_mult_pos_left, infty_div, infty_lt0; simpl in *.
  apply inject_range_wf.
  destruct mn as [lo|], mx as [hi|]; try exact I.
  2:{ destruct (if lo <? 0 then Some a else mb); exact I. }
  destruct (Z.ltb_spec lo 0) as [Hlo_neg | Hlo_nn],
           (Z.ltb_spec hi 0) as [Hhi_neg | Hhi_nn].
  - (* lo < 0, hi < 0 *)
    destruct mb as [b|].
    + rewrite !ediv_eucl_pos by lia.
      pose proof (Z.div_le_mono lo hi a Ha ltac:(lia)).
      pose proof (div_mono_y_pos_neg hi a b ltac:(lia) Ha Hmb).
      lia.
    + rewrite ediv_eucl_pos by lia.
      pose proof (Z.div_le_upper_bound lo a 0 Ha ltac:(lia)). lia.
  - (* lo < 0, hi >= 0 *)
    rewrite !ediv_eucl_pos by lia.
    pose proof (Z.div_le_upper_bound lo a 0 Ha ltac:(lia)).
    pose proof (Z.div_pos hi a Hhi_nn Ha).
    lia.
  - (* lo >= 0, hi < 0: impossible since lo <= hi *)
    lia.
  - (* lo >= 0, hi >= 0 *)
    destruct mb as [b|].
    + rewrite !ediv_eucl_pos by lia.
      pose proof (Z.div_le_compat_l lo a b Hlo_nn ltac:(lia)).
      pose proof (Z.div_le_mono lo hi a Ha Hord).
      lia.
    + rewrite ediv_eucl_pos by lia.
      pose proof (Z.div_pos hi a Hhi_nn Ha). lia.
Qed.

Lemma backward_mult_pos_left_sound : forall min_right max_right result,
  0 < min_right ->
  (match max_right with None => Logic.True | Some b => min_right <= b end) ->
  forall l r,
    min_right <= r ->
    (match max_right with None => Logic.True | Some b => r <= b end) ->
    gamma result (l * r) ->
    gamma (backward_mult_pos_left min_right max_right result) l.
Proof.
  intros a mb [mn mx rr rm] Ha Hmb l r Hra Hrb [Hlo [Hhi _]].
  unfold backward_mult_pos_left, infty_div, infty_lt0, bound_le, bound_ge in *; simpl in *.
  apply inject_range_sound. unfold bound_le, bound_ge. split; simpl.
  - (* lower bound *)
    destruct mn as [lo|]; [| exact I].
    destruct (Z.ltb_spec lo 0) as [Hlo_neg | Hlo_nn].
    + rewrite ediv_eucl_pos by lia.
      destruct (Z.le_gt_cases 0 l).
      * pose proof (Z.div_le_upper_bound lo a 0 Ha ltac:(nia)). lia.
      * apply Z.div_le_upper_bound; [exact Ha | nia].
    + destruct mb as [b|].
      * rewrite ediv_eucl_pos by lia.
        assert (Hl0 : 0 <= l) by nia.
        apply Z.div_le_upper_bound; [lia | nia].
      * nia.
  - (* upper bound *)
    destruct mx as [hi|]; [| exact I].
    destruct (Z.ltb_spec hi 0) as [Hhi_neg | Hhi_nn].
    + destruct mb as [b|].
      * rewrite ediv_eucl_pos by lia.
        assert (Hlneg : l < 0) by nia.
        apply Z.div_le_lower_bound; [lia | nia].
      * nia.
    + rewrite ediv_eucl_pos by lia.
      destruct (Z.le_gt_cases 0 l).
      * apply Z.div_le_lower_bound; [exact Ha | nia].
      * pose proof (Z.div_pos hi a Hhi_nn Ha). lia.
Qed.

Lemma backward_mult_neg_left_wf : forall min_right max_right result,
  max_right < 0 ->
  (match min_right with None => Logic.True | Some a => a <= max_right end) ->
  wf result ->
  wf (backward_mult_neg_left min_right max_right result).
Proof.
  intros ma b result Hb Hma Hwfr.
  unfold backward_mult_neg_left, infty_neg.
  apply backward_mult_pos_left_wf; [lia | | apply neg_wf; exact Hwfr].
  destruct ma as [a|]; simpl; [lia | exact I].
Qed.

Lemma backward_mult_neg_left_sound : forall min_right max_right result,
  max_right < 0 ->
  (match min_right with None => Logic.True | Some a => a <= max_right end) ->
  wf result ->
  forall l r,
    (match min_right with None => Logic.True | Some a => a <= r end) ->
    r <= max_right ->
    gamma result (l * r) ->
    gamma (backward_mult_neg_left min_right max_right result) l.
Proof.
  intros ma b result Hb Hma Hwfr l r Hra Hrb Hres.
  unfold backward_mult_neg_left, infty_neg.
  apply backward_mult_pos_left_sound with (r := - r).
  - lia.
  - destruct ma as [a|]; simpl; [lia | exact I].
  - lia.
  - destruct ma as [a|]; simpl; [lia | exact I].
  - replace (l * - r) with (- (l * r)) by lia.
    apply neg_sound; assumption.
Qed.

Theorem backward_mult_int_left_wf : forall right result t,
  wf right -> wf result ->
  backward_mult_int_left right result = Value (Some t) ->
  wf t.
Proof.
  intros [rmn rmx rr rm] result t [_ [_ [_ [_ Hrord]]]] Hwfr Heq.
  unfold backward_mult_int_left in Heq; simpl in *.
  destruct rmn as [a|], rmx as [b|]; try discriminate.
  - destruct (Z.gtb_spec a b); [discriminate |].
    destruct (Z.eqb_spec a 0) as [Ha0 | Hanz];
    destruct (Z.eqb_spec b 0) as [Hb0 | Hbnz]; simpl in Heq;
    try (destruct (mem 0 result); discriminate).
    + destruct (Z.gtb_spec a 0); [lia |].
      destruct (Z.geb_spec a 0); [| lia].
      destruct (mem 0 result); [discriminate |].
      inversion Heq; subst t.
      apply backward_mult_pos_left_wf; simpl; lia || assumption.
    + destruct (Z.gtb_spec a 0); [lia |].
      destruct (Z.geb_spec a 0); [lia |].
      destruct (Z.ltb_spec b 0); [lia |].
      destruct (Z.eqb_spec b 0); [| lia].
      destruct (mem 0 result); [discriminate |].
      inversion Heq; subst t.
      apply backward_mult_neg_left_wf; simpl; lia || assumption.
    + destruct (Z.gtb_spec a 0) as [Hapos | Hanpos].
      * inversion Heq; subst t.
        apply backward_mult_pos_left_wf; simpl; lia || assumption.
      * destruct (Z.geb_spec a 0); [lia |].
        destruct (Z.ltb_spec b 0) as [Hbneg | Hbnneg].
        -- inversion Heq; subst t.
           apply backward_mult_neg_left_wf; simpl; lia || assumption.
        -- destruct (Z.eqb_spec b 0); [lia |].
           destruct (mem 0 result); [discriminate |].
           inversion Heq; subst t.
           apply join_wf.
           ++ apply backward_mult_pos_left_wf; simpl; lia || assumption.
           ++ apply backward_mult_neg_left_wf; simpl; lia || assumption.
  - destruct (Z.gtb_spec a 0) as [Hapos | Hanpos].
    + inversion Heq; subst t.
      apply backward_mult_pos_left_wf; simpl; try exact I; assumption.
    + destruct (Z.geb_spec a 0) as [Ha0 | Haneg].
      * destruct (mem 0 result); [discriminate |].
        inversion Heq; subst t.
        apply backward_mult_pos_left_wf; simpl; try exact I; lia || assumption.
      * destruct (mem 0 result); [discriminate |].
        inversion Heq; subst t.
        apply join_wf.
        -- apply backward_mult_pos_left_wf; simpl; try exact I; lia || assumption.
        -- apply backward_mult_neg_left_wf; simpl; lia || assumption.
  - destruct (Z.ltb_spec b 0) as [Hbneg | Hbnneg].
    + inversion Heq; subst t.
      apply backward_mult_neg_left_wf; simpl; try exact I; assumption.
    + destruct (Z.eqb_spec b 0) as [Hb0 | Hbnz].
      * destruct (mem 0 result); [discriminate |].
        inversion Heq; subst t.
        apply backward_mult_neg_left_wf; simpl; try exact I; lia || assumption.
      * destruct (mem 0 result); [discriminate |].
        inversion Heq; subst t.
        apply join_wf.
        -- apply backward_mult_pos_left_wf; simpl; lia || assumption.
        -- apply backward_mult_neg_left_wf; simpl; try exact I; lia || assumption.
Qed.

Theorem backward_mult_int_left_sound : forall right result,
  wf right -> wf result ->
  forall l r, gamma right r -> gamma result (l * r) ->
  match backward_mult_int_left right result with
  | Bottom => Logic.False
  | Value None => Logic.True
  | Value (Some t) => gamma t l
  end.
Proof.
  intros [rmn rmx rr rm] result [_ [_ [_ [_ Hrord]]]] Hwfr l r [Hlo [Hhi _]] Hres.
  assert (Hmem0_false : mem 0 result = false -> r <> 0).
  { intros Hmf Hr0. subst r. rewrite Z.mul_0_r in Hres.
    apply mem_iff in Hres. congruence. }
  unfold backward_mult_int_left, bound_le, bound_ge in *; simpl in *.
  destruct rmn as [a|], rmx as [b|]; try exact I.
  - destruct (Z.gtb_spec a b); [lia |].
    destruct (Z.eqb_spec a 0) as [Ha0 | Hanz];
    destruct (Z.eqb_spec b 0) as [Hb0 | Hbnz]; simpl.
    + destruct (mem 0 result) eqn:Hm0; [exact I |].
      pose proof (Hmem0_false eq_refl). lia.
    + destruct (Z.gtb_spec a 0); [lia |].
      destruct (Z.geb_spec a 0); [| lia].
      destruct (mem 0 result) eqn:Hm0; [exact I |].
      pose proof (Hmem0_false eq_refl).
      apply backward_mult_pos_left_sound with (r := r); simpl; lia || assumption.
    + destruct (Z.gtb_spec a 0); [lia |].
      destruct (Z.geb_spec a 0); [lia |].
      destruct (Z.ltb_spec b 0); [lia |].
      destruct (Z.eqb_spec b 0); [| lia].
      destruct (mem 0 result) eqn:Hm0; [exact I |].
      pose proof (Hmem0_false eq_refl).
      apply backward_mult_neg_left_sound with (r := r); simpl; lia || assumption.
    + destruct (Z.gtb_spec a 0) as [Hapos | Hanpos].
      * apply backward_mult_pos_left_sound with (r := r); simpl; lia || assumption.
      * destruct (Z.geb_spec a 0); [lia |].
        destruct (Z.ltb_spec b 0) as [Hbneg | Hbnneg].
        -- apply backward_mult_neg_left_sound with (r := r); simpl; lia || assumption.
        -- destruct (Z.eqb_spec b 0); [lia |].
           destruct (mem 0 result) eqn:Hm0; [exact I |].
           pose proof (Hmem0_false eq_refl) as Hrnz.
           assert (Hrcase : 0 < r \/ r < 0) by lia.
           destruct Hrcase as [Hrpos | Hrneg].
           ++ apply join_sound_l;
                [apply backward_mult_pos_left_wf; simpl; lia || assumption
                | apply backward_mult_neg_left_wf; simpl; lia || assumption
                | apply backward_mult_pos_left_sound with (r := r); simpl; lia || assumption].
           ++ apply join_sound_r;
                [apply backward_mult_pos_left_wf; simpl; lia || assumption
                | apply backward_mult_neg_left_wf; simpl; lia || assumption
                | apply backward_mult_neg_left_sound with (r := r); simpl; lia || assumption].
  - destruct (Z.gtb_spec a 0) as [Hapos | Hanpos].
    + apply backward_mult_pos_left_sound with (r := r); simpl; try exact I; lia || assumption.
    + destruct (Z.geb_spec a 0) as [Ha0 | Haneg].
      * destruct (mem 0 result) eqn:Hm0; [exact I |].
        pose proof (Hmem0_false eq_refl).
        apply backward_mult_pos_left_sound with (r := r); simpl; try exact I; lia || assumption.
      * destruct (mem 0 result) eqn:Hm0; [exact I |].
        pose proof (Hmem0_false eq_refl) as Hrnz.
        assert (Hrcase : 0 < r \/ r < 0) by lia.
        destruct Hrcase as [Hrpos | Hrneg].
        -- apply join_sound_l;
             [apply backward_mult_pos_left_wf; simpl; try exact I; lia || assumption
             | apply backward_mult_neg_left_wf; simpl; lia || assumption
             | apply backward_mult_pos_left_sound with (r := r); simpl; try exact I; lia || assumption].
        -- apply join_sound_r;
             [apply backward_mult_pos_left_wf; simpl; try exact I; lia || assumption
             | apply backward_mult_neg_left_wf; simpl; lia || assumption
             | apply backward_mult_neg_left_sound with (r := r); simpl; lia || assumption].
  - destruct (Z.ltb_spec b 0) as [Hbneg | Hbnneg].
    + apply backward_mult_neg_left_sound with (r := r); simpl; try exact I; lia || assumption.
    + destruct (Z.eqb_spec b 0) as [Hb0 | Hbnz].
      * destruct (mem 0 result) eqn:Hm0; [exact I |].
        pose proof (Hmem0_false eq_refl).
        apply backward_mult_neg_left_sound with (r := r); simpl; try exact I; lia || assumption.
      * destruct (mem 0 result) eqn:Hm0; [exact I |].
        pose proof (Hmem0_false eq_refl) as Hrnz.
        assert (Hrcase : 0 < r \/ r < 0) by lia.
        destruct Hrcase as [Hrpos | Hrneg].
        -- apply join_sound_l;
             [apply backward_mult_pos_left_wf; simpl; lia || assumption
             | apply backward_mult_neg_left_wf; simpl; try exact I; lia || assumption
             | apply backward_mult_pos_left_sound with (r := r); simpl; lia || assumption].
        -- apply join_sound_r;
             [apply backward_mult_pos_left_wf; simpl; lia || assumption
             | apply backward_mult_neg_left_wf; simpl; try exact I; lia || assumption
             | apply backward_mult_neg_left_sound with (r := r); simpl; try exact I; lia || assumption].
Qed.
