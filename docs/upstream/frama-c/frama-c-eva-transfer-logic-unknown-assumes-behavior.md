# Eva Transfer_logic: Postcondition of Behavior with Unknown `assumes` Emitted with Raw `Invalid` Status

- **Package:** `174`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (false `Invalid` / `False_if_reachable` status recorded on a behavior postcondition whose `assumes` clause is `Unknown` and concretely false)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/engine/transfer_logic.ml` (`emit_status`, lines 72–81; `emit_contract_status`, lines 120–140; `refine_active`, lines 398–402; `eval_and_reduce`, lines 417–445; `check_fct_postconditions_of_behaviors`, lines 450–474; `check_fct_postconditions`, lines 495–499; `check_fct_preconditions_of_behaviors`, lines 502–525)
- **Filing text:** [`./filing/174-eva-transfer-logic-unknown-assumes-behavior-issue.md`](./filing/174-eva-transfer-logic-unknown-assumes-behavior-issue.md)
- **Reproducer:** [`./repro/174-eva-transfer-logic-unknown-assumes-behavior.sh`](./repro/174-eva-transfer-logic-unknown-assumes-behavior.sh) ([`174-eva-transfer-logic-unknown-assumes-behavior.c`](./repro/174-eva-transfer-logic-unknown-assumes-behavior.c))
- **Patch:** none (issue-only draft)
- **Tracking issue (`Harvester57/Frama-C-verification`):** `#93`

## Diagnosis

In ACSL, a postcondition `ensures Q` inside a named behavior with `assumes A` has semantics `\old(A) ==> Q`. When `A` evaluates to `Unknown` in the pre-state (for example, `assumes a != b;` when Eva cannot track the relational equality `b == a` between two `nondet` integers), the behavior may be inactive on every concrete execution, so `Q` being false in the post-state does *not* falsify `\old(A) ==> Q`.

In `plugins/eva/src/engine/transfer_logic.ml`:

1. `check_fct_postconditions` (lines 495–499) calls `check_fct_postconditions_of_behaviors ~per_behavior:false`.
2. `refine_active ~per_behavior:false b Alarmset.Unknown` (lines 398–402) returns `Some false` (`active = false`, meaning the behavior is only *maybe* active).
3. `eval_and_reduce` (lines 417–445) correctly skips state reduction (`let reduce = active && ...`, line 422), evaluates the postcondition to `status = Alarmset.False`, and calls `emit ~empty:false ip pr status` (line 436) with `~active:false`.
4. `emit_contract_status` (lines 120–140) appends the note `(Behavior may be inactive, no reduction performed.)` to the printed message (line 131), yet unconditionally passes the raw `status` (`Alarmset.False`) to `emit_status property status` at line 132 (and likewise at line 137 for `PostUseSpec`).
5. `emit_status` (lines 72–81) records `Property_status.False_if_reachable` (and registers a red property via `Red_statuses.add_red_property`), causing `-report` to emit `[  Alarm  ] Post-condition for 'never'` and `[  Alarm  ] Behavior 'never'` even though the behavior's `assumes` clause `a != b` is false on every concrete execution (`b == a`) and the contract holds.

The same `emit_contract_status` path at lines 124–132 is shared by `Precondition` (`check_fct_preconditions_of_behaviors`, lines 502–525) when `active = false`.

## Formal Witness Reference

Formally refuted against `behavior_clause_spec` in `logic-eval-verified/rocq/NegativeWitnesses.v` (`refute_inactive_behavior_invalid`, `fixed_inactive_behavior_invalid_satisfies_spec`, `companion_inactive_behavior_invalid_fixed_unknown`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); no existing issue or merge request matches this `Transfer_logic` defect.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- [`./repro/174-eva-transfer-logic-unknown-assumes-behavior.c`](./repro/174-eva-transfer-logic-unknown-assumes-behavior.c) compiles cleanly with `gcc -std=c99 -Wall -Wextra -Werror`.
- [`./repro/174-eva-transfer-logic-unknown-assumes-behavior.sh`](./repro/174-eva-transfer-logic-unknown-assumes-behavior.sh) exits `1` on both `34.0~beta` and `master` `438c6df4` (`RESULT: bug present (bad_warn=1, bad_rep=1)`).
