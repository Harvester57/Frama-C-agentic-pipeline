# Eva Logic Evaluation, Behavior Statuses, `\freeable`, `\max`/`\min` Crash, and Offsetmap Under-Approximation

- **Package:** `199`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Six soundness bugs (false Valid, false Invalid, reachable-code pruning) and one analyzer crash (`exit 125`)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:**
  - `plugins/eva/src/legacy/logic_inout.ml` (`eval_assigns_from`, lines 148–160; `check_from`, lines 165–196; `check_fct_assigns`, lines 246–276)
  - `plugins/eva/src/engine/transfer_logic.ml` (`emit_postcond_status`, lines 54–56; `emit_status`, lines 72–81; `emit_contract_status`, lines 120–137; `emit_code_annot_status`, lines 161–174; `refine_active`, lines 398–402; `check_fct_postconditions_for_behaviors`, lines 478–490; `check_fct_preconditions_for_behaviors`, lines 529–532; `interp_annot`, lines 553–590)
  - `plugins/eva/src/engine/transfer_specification.ml` (`compute_behavior`, lines 418–426; `evaluate_requires`, lines 506–513)
  - `plugins/eva/src/legacy/eval_terms.ml` (`eval_quantifier_extremum`, lines 1628–1670; `Pfreeable`, lines 2719–2721; `TLval` `eunder` via `find_under_approximation`, line 1101)
  - `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (`Dynamic_Alloc_Bases`, lines 52–61; `freeable`, lines 584–599)
  - `plugins/eva/src/legacy/eval_op.ml` (`find_offsm_under`, lines 213–232)
  - `src/kernel/services/abstract_interp/ival.ml` (`project_float`, lines 134–140; `backward_comp_float_left_true`, lines 684–690)
- **Filing text:** [`./filing/199-eva-logic-eval-behaviors-freeable-and-minmax-issue.md`](./filing/199-eva-logic-eval-behaviors-freeable-and-minmax-issue.md)
- **Reproducer:** [`./repro/199-eva-logic-eval-behaviors-freeable-and-minmax.sh`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax.sh) ([`from`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-from.c), [`usespec`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-usespec.c), [`perbhv`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-perbhv.c), [`forannot`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-forannot.c), [`freeable`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-freeable.c), [`minmax`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-minmax.c), [`subset`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax-subset.c))
- **Patch:** [`./patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch`](./patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch) ([MR draft](./filing/199-eva-logic-eval-behaviors-freeable-and-minmax-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#123`, `#124`, `#125`, `#126`, `#127`, `#128`, `#129` (`LogicEvalExt_core`)

## Diagnosis

1. **`check_from` looks up From dependencies at the under-approximated assigns zone (`#123`, soundness):**
   - `eval_assigns_from` (`logic_inout.ml:148–160`) returns only the under-approximation from `Eval_terms.eval_tlval_as_zone_under_over`.
   - `check_fct_assigns` (`logic_inout.ml:246–276`) reuses that under-approximated zone as `assigns_zone` in `check_from` (`logic_inout.ml:170`: `Assigns.Memory.find_precise found_assigns.memory assigns_zone`).
   - For an imprecise lvalue (`*p` with `p` in `{&a; &b}`), the under-approximation is empty, `found_deps` is bottom, and `\from \nothing` is reported `Valid` even though From computes `a FROM g; p (and SELF)` and `b FROM g; p (and SELF)`.

2. **`-eva-use-spec` emits `ensures` statuses with empty hypotheses (`#124`, soundness):**
   - `emit_postcond_status` (`transfer_logic.ml:54–56`) maps `PostUseSpec` to `true` alongside `PostBody`.
   - `emit_contract_status` (`transfer_logic.ml:126–137`) calls `emit_status` (`transfer_logic.ml:72–81`), which emits `Property_status.True` with `~hyps:[]`.
   - Because the post-state under `-eva-use-spec f` is built solely from the unverified `assigns` clause without analyzing `f`'s body, a false postcondition (`ensures g == \old(g)` when `f` does `g++`) is consolidated as `Completely validated`.

3. **`refine_active` treats an `Unknown` `assumes` as active on the per-behavior route (`#125`, soundness — distinct from package `174`):**
   - In `transfer_logic.ml:398–402`, `refine_active ~per_behavior` returns `Some (per_behavior || Cil.is_default_behavior behavior)` on `Alarmset.Unknown`.
   - Through `check_fct_preconditions_for_behaviors` (`transfer_logic.ml:529–532`) and `check_fct_postconditions_for_behaviors` (`transfer_logic.ml:478–490`), called from `transfer_specification.ml:418–426, 506–513`, `per_behavior` is `true`, so `active` becomes `true`.
   - **Relation to [`./frama-c-eva-transfer-logic-unknown-assumes-behavior.md`](./frama-c-eva-transfer-logic-unknown-assumes-behavior.md) (package `174`):** Package `174` targets the merged route (`~per_behavior:false`), where `active` is `false` and `emit_contract_status` prints `(Behavior may be inactive, no reduction performed.)` yet passes the unweakened `Alarmset.False` to `emit_status`. Here (`#125`), `active` is `true`, so a fix for `174` that weakens `Alarmset.False` only when `not active` does NOT cover `#125`; Eva emits a raw `invalid` precondition/postcondition without any inactive-behavior warning.

4. **`interp_annot` emits raw status for `for`-behavior annotations on `Unknown` `assumes` (`#126`, soundness — distinct from package `174`):**
   - In `transfer_logic.ml:553–590`, `interp_annot` sets `reduce = reduce && in_behavior = `True` (line 571) so it avoids reducing when `in_behavior = `Unknown`, yet unconditionally passes the raw `res` to `emit_code_annot_status` (line 587).
   - **Relation to package `174`:** `174` covers `emit_contract_status` for contract `requires`/`ensures`; `#126` is a separate emission site (`interp_annot` -> `emit_code_annot_status`) for `for b: assert` and `for b: loop invariant`.

5. **`\freeable` ignores `free` via monotonic `Dynamic_Alloc_Bases` (`#127`, soundness):**
   - `eval_terms.ml:2719–2721` evaluates `Pfreeable (BuiltinLabel Here, t)` via `Builtins_malloc.freeable r.eover` without passing the memory state.
   - `builtins_malloc.ml:584–599` checks only membership in `Dynamic_Alloc_Bases` (`builtins_malloc.ml:52–61`, registered via `Ast.add_monotonic_state`), from which `free` never removes bases.
   - After `free(p)`, `ensures not_freeable: !\freeable(\old(p));` gets status `invalid`, postcondition reduction eliminates the continuation, and `main`'s `return 1` becomes unreachable (`__retres IN {0}`, 9/10 statements reached; native `gcc` exits 1).

6. **`\max`/`\min` over an exact integer range with a real arithmetic body crashes `Ival.project_float` (`#128`, crash):**
   - `eval_quantifier_extremum` (`eval_terms.ml:1665–1668`) unconditionally evaluates `below = eval_ival (Ival.inject_range min (Some (Z.pred b)))` and `above = eval_ival (Ival.inject_range (Some (Z.succ e)) max)` and applies `backward_left` to them.
   - For exact bounds (`min = b` or `max = e`), the sub-range is `Ival.bottom`; evaluating a real arithmetic body `(real)i / 2.0` on bottom yields a non-float `Ival`, crashing `Ival.backward_comp_float_left_true` (`ival.ml:685`) -> `Ival.project_float` (`ival.ml:140`, `Assertion failed`, exit code 125).

7. **`Eval_op.find_offsm_under` (`Interval` branch) adds truncated or misaligned bindings to under-approximation (`#129`, soundness):**
   - In `eval_op.ml:225–232` (`Tr_offset.Interval (min, max, modu)`), `process (start, _stop) (v, v_size, v_offset) acc` ignores `_stop` and checks only `Rel.is_zero v_offset`, `Z.equal v_size size`, and `Z.is_zero (Z.erem (Z.sub start min) modu)`.
   - Because `fold_between ~entire:true` visits bindings starting before `min`, a binding truncated by a partial write (or read at a stride not divisible by `v_size`) enters `eunder` and makes `\subset(ia[0], ia[1 .. 9])` return a false `Valid` (`-eva-ilevel 16` correctly reports `Alarm`).

## Formal Witness Reference

All seven defects are formally refuted against their specifications in `Frama-C-Verification/logic-eval-ext-verified/rocq/NegativeWitnesses.v`:
- `refute_buggy_from_verify_under_assigns_zone` (`#123`)
- `refute_buggy_use_spec_post_valid_without_hyps` (`#124`)
- `refute_buggy_per_behavior_unknown_assumes_active` (`#125`)
- `refute_buggy_for_behavior_annot_raw_status` (`#126`)
- `refute_buggy_freeable_ignores_free` (`#127`)
- `refute_buggy_extremum_real_empty_range_crash` (`#128`)
- `refute_buggy_offsm_under_interval_misaligned` (`#129`)

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and live `pub/frama-c` issues and merge requests via read-only `glab api` searches (`freeable`, `from-verify-assigns`, `use-spec`, `assumes`, `for behavior`, `extremum`, `project_float`, `find_offsm_under`, `subset`):
- No upstream GitLab issue or MR duplicates any of these seven Eva defects (existing `#2826` / `!54` is E-ACSL's bittree runtime `\freeable`, not Eva's `Builtins_malloc.freeable`).
- Locally, package `174` ([`./frama-c-eva-transfer-logic-unknown-assumes-behavior.md`](./frama-c-eva-transfer-logic-unknown-assumes-behavior.md)) covers the `~per_behavior:false` merged contract route; `#125` (`~per_behavior:true` where `active = true`) and `#126` (`interp_annot` for `for`-behavior assertions/invariants) are distinct code paths not covered by `174`'s proposed fix.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian GNU/Linux 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- All six self-contained C reproducers with bodies (`from`, `usespec`, `forannot`, `freeable`, `minmax`, `subset`) compile cleanly with `gcc -std=c99 -Wall -Wextra -Werror`; `freeable` exits `1` natively (while Eva prunes `return 1` and reports `__retres IN {0}`).
- [`./repro/199-eva-logic-eval-behaviors-freeable-and-minmax.sh`](./repro/199-eva-logic-eval-behaviors-freeable-and-minmax.sh) exits `1` on unpatched `master` (`RESULT: bug present (from=0, usespec=0, perbhv=0, forannot=0, freeable=0, minmax=0, subset=0)`, with `exit=125` and the full `Ival.project_float` backtrace for `minmax`), and exits `0` (`RESULT: fixed`) after applying and installing [`./patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch`](./patches/199-eva-logic-eval-behaviors-freeable-and-minmax.patch).
- Regression test `plugins/eva/tests/value/logic_eval_soundness.c` fails on unpatched `master` (`438c6df4c2`) and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value plugins/eva/tests/builtins plugins/eva/tests/float tests/spec` and `plugins/eva/tests/idct`, `traces`, `secure_flow` pass cleanly (updating four existing oracles whose previous outputs reflected the fixed unsoundness: `assigns_from.0.res.oracle`, `behaviors1.0.res.oracle`, `postcond_leaf.0.res.oracle`, and `tests/spec/oracle/behavior_assert.0.res.oracle`); `./dev/check-files.sh -p HEAD~1` passes on all 12 touched files.
