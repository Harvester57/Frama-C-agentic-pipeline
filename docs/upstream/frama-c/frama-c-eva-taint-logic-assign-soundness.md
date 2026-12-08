# Eva Taint: `Domain.logic_assign_per_taint` Control Scope, LHS Dependencies, and Indirect Taint Classification

- **Package:** `149`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (drops tainted control scope, drops tainted LHS address/index dependencies, and misclassifies indirect `\from` taint as direct taint in `assigns ... \from ...` specifications)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/taint_domain.ml` (`Domain.logic_assign_per_taint`, lines 708–731; `interpret_taint_logic`, lines 1126–1177)
- **Filing text:** [`./filing/149-eva-taint-logic-assign-soundness-issue.md`](./filing/149-eva-taint-logic-assign-soundness-issue.md)
- **MR text:** [`./filing/149-eva-taint-logic-assign-soundness-mr.md`](./filing/149-eva-taint-logic-assign-soundness-mr.md)
- **Reproducer:** [`./repro/149-eva-taint-logic-assign-soundness.sh`](./repro/149-eva-taint-logic-assign-soundness.sh) ([`149-eva-taint-logic-assign-soundness.c`](./repro/149-eva-taint-logic-assign-soundness.c))
- **Patch:** [`./patches/149-eva-taint-logic-assign-soundness.patch`](./patches/149-eva-taint-logic-assign-soundness.patch)

## Diagnosis

Consolidates two soundness defects in `plugins/eva/src/domains/taint_domain.ml` (`Domain.logic_assign_per_taint`, lines 708–731):

1. **Dropped control scope and LHS target dependencies (GH `#45`, `bug_taint_logic_assign_drops_control_and_lhs_taint`):**
   - `logic_assign_per_taint` checks only whether `\from` dependencies intersect `pre_state`, ignoring `TransferSingleTaint.is_in_tainted_scope state` (`tainted_call` or non-empty `assume_stmts`). Calling `/*@ assigns out_ctrl \from clean; */` inside `if (secret)` leaves `out_ctrl` untainted and proves `!\tainted(out_ctrl)` valid.
   - `logic_assign_per_taint` ignores indirect dependencies of the LHS `assigns` target itself (e.g., `/*@ assigns a[k] \from \nothing; */` when `k` is tainted), leaving `a[1]` untainted and proving `!\tainted(a[1])` valid.
2. **Indirect taint misclassified as direct taint (GH `#46`, `bug_taint_logic_assign_misclassifies_indirect_as_direct`):**
   - `exists_tainted_from` tests `LatticeSingleTaint.intersects pre_state loc_zone` (which is true for both `locs_data` and `locs_control`) and ignores `dep.Eval.direct`, then unconditionally writes `loc_zone` into `locs_data` only. When `mid` is only control-tainted (or declared `indirect:` in `\from`), `/*@ assigns out_ind \from mid; */` puts `out_ind` into `locs_data` and leaves `locs_control` empty, proving `!\tainted_indirectly(out_ind)` valid while falsely claiming `out_ind` may be directly tainted.

Verified by formal proof in `taint-verified` (`NegativeWitnesses.v`, defects `#45` and `#46`).

## Duplicate Search

Checked [`./README.md`](./README.md) and open/closed upstream issues; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/taint_domain.ml`:

- In `Domain.logic_assign_per_taint`:
  - `data_tainted` holds iff a `\from` dependency with `dep.Eval.direct = true` intersects `pre_state.locs_data`.
  - `ctrl_tainted` holds iff `TransferSingleTaint.is_in_tainted_scope state` holds, or a `\from` dependency intersects `pre_state.locs_control`, or a `\from` dependency with `dep.Eval.direct = false` intersects `pre_state.locs_data`.
  - Join `loc_zone` into `locs_data` when `data_tainted` and into `locs_control` when `ctrl_tainted`.
- In `interpret_taint_logic.logic_assign`:
  - For non-`\result` `Eval.Assigns (lhs_term, _)` clauses, evaluate the LHS lvalue's address/index dependencies via `Eval_terms.tlval_deps (Eval_terms.env_assigns ~pre:cvalue_pre)` and join `Abstract.Loc.enumerate_valid_bits Write location` into `locs_control` for every taint namespace where `pre_s` intersects `lhs_deps`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/taint_logic_assign.c` fails on unpatched `master` and passes with the patch.
- Existing `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow` suites pass (updating `plugins/eva/tests/value/oracle/secureflow.0.res.oracle`, where `assigns_from(ptr)` on control-tainted `ptr = (secret ? &zero : &one)` now accurately emits `indirect non-interference violation on {v}` instead of `direct`).
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
