#!/usr/bin/env python3
"""
Phase-3 scheduler: a deterministic ready queue for the WP agent swarm.

The parent orchestrator spawns only what this script hands out and reports each completion.
Dependencies, gates, merge micro-batches, contract negotiation and retries are bookkeeping done
here, never by an LLM.

Subcommands (run with the run directory as working directory; each prints one JSON object):
  init           [--reconcile]                  build the task graph, write workspace/reports/wp_queue.json
  next           [--slots auto|N] [--prepare] [--max-agents N]
                                                hand out the highest-priority ready tasks
  step           [--complete ID...] [--slots auto|N] [--prepare] [--max-agents N] [--force-merge] [--module M]
                                                atomically complete, eager merge, and dispatch next
  complete       --agent-id ID                  validate one agent result and dispatch it by role
  merge-pending  [--module M] [--force]         merge finished provers in micro-batches, run re-checks
  refresh        [--module M]                   re-sync after a harness repair or a module re-run
  requeue        --agent-id ID | --stale-minutes N | --memory-refused | --locate-failed | --frame-refused
                 [--force]
  requeue        --guardrail-hung               recover the tasks a hanging corpus input left without a dynamic verdict
  status

Tasks: verify:<fingerprint>, repair:<module> (parent work), arch:<module> (one per harness header:
arch:<harness> for a unit's further headers), prove:<file>#<function>, breaker:<file>#<function>,
negotiate:<file>#<callee>, plus virtual gate:<module> nodes.

State lives in state/wp_schedule.json and is only read and written under the run-wide `ledger`
lock. Merges run outside that lock: they take the `merge` lock themselves, and the lock order is
always ledger -> merge.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

# External collaborators used by CLI or accessed on wp_scheduler by tests/callers
import ledger  # noqa: E402
import phase0_gates  # noqa: E402
import spec_kb  # noqa: E402, F401
from framac_common import (  # noqa: E402, F401
    ArtifactError,
    RunLockTimeout,
    load_json_strict,
    run_lock,
)
from promote_artifact import promote_file  # noqa: E402, F401
from wp_scheduler_complete import (  # noqa: E402, F401
    _IDENT_LEAD_RE,
    _RTE_GOAL_KINDS,
    LOOP_SEEDS_MAX_BYTES,
    _analysis_error_will_retry,
    _clause_in_contract,
    _close_negotiation_unrun,
    _complete_agent,
    _complete_architect,
    _complete_breaker,
    _complete_prover,
    _complete_verifier,
    _emit_negotiations,
    _ensure_breaker,
    _ensure_repair,
    _eva_backs_unproven_rte,
    _eva_has_invalid,
    _find_agent_wp_report,
    _is_architect_analysis_error,
    _load_result,
    _maybe_trip_verifier_breaker,
    _merge_architect,
    _merge_partial_prover,
    _merged_contract_text_for_task,
    _missing_needed_clause,
    _negotiation_cap_reason,
    _negotiation_capped,
    _negotiation_request_note,
    _norm_acsl_pred,
    _on_analysis_error,
    _on_invalid_result,
    _open_followup_negotiation,
    _parent_replay,
    _parent_replay_verifier_inputs,
    _parse_needed_clauses,
    _partial_contract_merge_job,
    _pred_atoms,
    _promote_agent_wp,
    _promote_loop_seeds,
    _requeue_caller,
    _resolve_negotiation,
    _resolve_noop_negotiation,
    _resolve_request,
    _restore_best_candidate,
    _separated_covered,
    _unproven_rte_goals,
    _verifier_scratch_reproducers,
    cmd_complete,
)
from wp_scheduler_dispatch import (  # noqa: E402, F401
    _adopt_merged_architects,
    _agents_of,
    _already_claimed_by_agent,
    _callee_history,
    _caller_evidence,
    _caller_report,
    _describe,
    _describe_repair,
    _forget_request_agent,
    _is_done,
    _negotiate_evidence,
    _newest_template_mtime,
    _prepare_failed,
    _prepare_kwargs,
    _reconcile_units,
    _replay_reports,
    _requests,
    _stale_briefs,
    _summary,
    _task_prepare_kwargs,
    _write_last_prepared_briefs,
    _write_wp_queue,
    cmd_init,
    cmd_next,
)
from wp_scheduler_graph import (  # noqa: E402, F401
    _FILE_CONTRACT_CACHE,
    CONTRACT_REQUEST_REASON,
    DEFAULT_CONTRACT_CLAUSE,
    QUICK_OFF_CHAIN_REASON,
    _arch_task_id,
    _architects_by_module,
    _blocker_index,
    _call_cone,
    _callee_frame_clause,
    _callee_header,
    _chain_heights,
    _compute_deps,
    _compute_graph,
    _contract_less_callees,
    _file_has_contract,
    _gate_blockers,
    _hold_verify_siblings,
    _module_verify_verdicts,
    _negotiate_deps,
    _negotiate_skip_verdict,
    _park_quick_off_chain,
    _park_shell_unverifiable_units,
    _priority_key,
    _probe_allowed_verify_ids,
    _ready,
    _refresh_negotiate_deps,
    _skip_verdict,
    _sync,
    _sync_architects,
    _verify_sibling_fingerprints,
    _verify_sibling_key,
    _verify_task_belongs_to_module,
    _View,
    callee_has_contract,
    is_static_fn,
    touches_module_header,
)
from wp_scheduler_merge import (  # noqa: E402, F401
    CONTRACT_REMOVAL_KEYS,
    _add_recheck,
    _apply_merge_result,
    _apply_recheck,
    _contract_change_reason,
    _keep_merge_notes,
    _merge_entry,
    _merge_notes,
    _merged_provers,
    _on_merge_failed,
    _on_merged,
    _queue_rechecks_for,
    _queue_rechecks_for_module,
    _run_rechecks,
    _waiting_caller_modules,
    cmd_merge_pending,
)
from wp_scheduler_ops import (  # noqa: E402, F401
    _frame_refused_verdict,
    _harness_run_flags,
    _hold_callers,
    _hung_guardrail_input,
    _hung_parent_guard_input,
    _hung_report_input,
    _matches_exclude,
    _partial_merge_job_for_refused,
    _reclaim_parked_units,
    _refused_result,
    _release_parked_units,
    _reopen_hung,
    _requeue_refused_merge,
    _rerun_negotiation,
    _restore_hung_merge,
    _stale_repair_evidence,
    _supersede_after_repair,
    _supersede_ledger_candidates,
    cmd_baseline,
    cmd_refresh,
    cmd_requeue,
    cmd_requeue_frame_refused,
    cmd_requeue_guardrail_hung,
    cmd_requeue_locate_failed,
    cmd_requeue_memory_refused,
    cmd_status,
)
from wp_scheduler_state import (  # noqa: E402, F401
    _EXCLUDED_CANDIDATE_KINDS,
    _EXCLUDED_CANDIDATE_STATUSES,
    _INCOMPLETE_SUFFIX_RE,
    _PLACEHOLDER_RE,
    _PREPARE_SCRATCH_ENTRIES,
    _SCRATCH_PREFIX_RE,
    _SEAM_BUCKETS,
    _STARTS_WITH_ACSL_CLAUSE_RE,
    _TOLERATED,
    _VERIFIER_DECISIONS,
    _WORK_PREFIX_RE,
    AGENT_KINDS,
    BRIEF_RENDER_KEYS,
    DAG_PATH,
    DEFAULT_WALL_BUDGET_S,
    DEPS,
    DISPATCH_LOST_GRACE_S,
    EVA_DIR,
    FRAME_REFUSED_ENDINGS,
    HARNESS_DIR,
    HISTORY_LIMIT,
    HUNG_ENDINGS,
    LAST_PREPARED_BRIEFS,
    LIVE,
    LOCATE_FAILURE,
    MAX_ANALYSIS_ERRORS,
    MAX_EVIDENCE_GOALS_PER_CALLER,
    MAX_INGEST_ERRORS,
    MAX_INVALID_RESULTS,
    MAX_MERGE_ATTEMPTS,
    MAX_NEGOTIATION_ROUNDS_PER_CALLEE,
    MAX_NEGOTIATIONS_PER_PAIR,
    MAX_PREPARE_ERRORS,
    MEMORY_REFUSAL,
    MERGE_BATCH_TRIGGER,
    MERGE_MAX_WAIT_S,
    NEGOTIATION_CLOSED_AFTER_DISPATCH,
    NO_TOUCH,
    NOT_DISPATCHED,
    PARENT_GUARD_ERROR,
    PROVER_KINDS,
    RECHECK_NO_GUARDRAIL,
    REOPENABLE_SKIPS,
    REPLAY_DIR,
    REQUESTS,
    RESULT_ROLE,
    ROLE_BY_KIND,
    SCHEDULE,
    SCHEMA_VERSION,
    SCRIPTS,
    TERMINAL,
    WP_BASELINE,
    WP_MIN_MEMORY_MB,
    WP_QUEUE,
    Ctx,
    Deps,
    SchedulerError,
    _agent_has_activity,
    _agent_has_brief,
    _agent_wall_budget_s,
    _assign_agent,
    _assign_parent,
    _batch_or_individual_transitions,
    _block_covered_units,
    _can_batch_transitions,
    _candidate_excluded_reason,
    _claim_units,
    _default_recheck,
    _deps,
    _empty_state,
    _event,
    _finish,
    _fp_slug,
    _is_dispatch_lost,
    _job_sidecar,
    _key,
    _load_report,
    _make_slug,
    _memory_deferral,
    _memory_too_small,
    _new_task,
    _note_refused_check,
    _open_units,
    _over_budget_tasks,
    _park_units,
    _prove_dispatch_check,
    _release_units,
    _reopen,
    _repair_verify_deps,
    _restore_unit,
    _result_waiting_tasks,
    _save_shard,
    _short_hash,
    _slugify,
    _splice_refusal,
    _tarjan,
    _task_wall_budget_s,
    _try,
    _unit_ids,
    _validate_result_for_task,
    _verify_harness_module,
    _waiting_result_entry,
    load_schedule,
    norm_path,
    placeholder_re,
    save_schedule,
    scheduler_mode,
)


def cmd_step(
    complete_ids: list[str] | None = None,
    slots: str | int = "auto",
    prepare: bool = False,
    max_agents: int | None = None,
    force_merge: bool = False,
    module: str | None = None,
) -> dict:
    """
    Atomically complete finished agents, eagerly merge pending provers, and dispatch next tasks.
    Enables a continuous reactive sliding-window loop without waiting for batch barriers.
    """
    completed: list[dict] = []
    errors: list[Any] = []
    for aid in complete_ids or []:
        try:
            res = cmd_complete(aid)
            completed.append(res)
            if res.get("errors"):
                errors.extend(res["errors"])
        except Exception as exc:
            errors.append(f"complete {aid} failed: {type(exc).__name__}: {exc}")
            completed.append({"ok": False, "agent_id": aid, "error": str(exc)})

    merge_out = cmd_merge_pending(module=module, force=force_merge)
    if merge_out.get("errors"):
        errors.extend(merge_out["errors"])

    next_out = cmd_next(slots=str(slots), prepare=prepare, max_agents=max_agents)
    if next_out.get("errors"):
        errors.extend(next_out["errors"])

    ok = not errors and merge_out.get("ok", True) and next_out.get("ok", True)
    out: dict[str, Any] = {
        "ok": ok,
        "completed": completed,
        "merge_pending": merge_out,
        "next": next_out,
        "errors": errors,
    }
    if next_out.get("briefs_file"):
        out["briefs_file"] = next_out["briefs_file"]
    deferred = [d for d in [merge_out, *completed] if d.get("merge_deferred")]
    if deferred:
        out.update(ok=False, merge_deferred=deferred[0]["merge_deferred"])
    return out


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Phase-3 ready-queue scheduler (run from the run directory).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_init = sub.add_parser("init", help="Build the task graph and write workspace/reports/wp_queue.json")
    p_init.add_argument(
        "--reconcile",
        action="store_true",
        help="Adopt an existing run: orphaned in_progress units back to planned; report stale briefs",
    )
    p_base = sub.add_parser("baseline", help="Mechanical Phase-3 WP baseline wave using a rolling worker pool")
    p_base.add_argument("--run-dir", type=Path, default=Path("."), help="Run directory (default: .)")
    p_base.add_argument("--jobs", type=int, default=None, help="Number of concurrent workers (default: recommend)")
    p_base.add_argument("--recheck-all", action="store_true", help="Recheck tasks already proven")
    p_next = sub.add_parser("next", help="Hand out the highest-priority ready tasks")
    p_next.add_argument("--slots", default="auto", help="'auto' (recommend().max_agents minus running) or a number")
    p_next.add_argument("--prepare", action="store_true", help="Prepare overlays and briefs, claim prover units (CAS)")
    p_next.add_argument("--max-agents", type=int, default=None, help="Cap for --slots auto (else FRAMAC_MAX_AGENTS)")
    p_step = sub.add_parser(
        "step", help="Atomically complete agents, eagerly merge pending provers, and dispatch next tasks"
    )
    p_step.add_argument("--complete", nargs="*", default=None, help="Agent IDs to complete")
    p_step.add_argument("--slots", default="auto", help="'auto' (recommend().max_agents minus running) or a number")
    p_step.add_argument("--prepare", action="store_true", help="Prepare overlays and briefs, claim prover units (CAS)")
    p_step.add_argument("--max-agents", type=int, default=None, help="Cap for --slots auto (else FRAMAC_MAX_AGENTS)")
    p_step.add_argument("--force-merge", action="store_true", help="Force immediate merge of queued provers")
    p_step.add_argument("--module", default=None, help="Restrict merge-pending to this module")
    p_comp = sub.add_parser("complete", help="Validate one agent result and dispatch it by role")
    p_comp.add_argument("--agent-id", required=True)
    p_merge = sub.add_parser("merge-pending", help="Merge queued prover results in micro-batches; run re-checks")
    p_merge.add_argument("--module", default=None)
    p_merge.add_argument("--force", action="store_true")
    p_ref = sub.add_parser("refresh", help="Re-sync after a harness repair or module re-run")
    p_ref.add_argument("--module", default=None)
    p_req = sub.add_parser("requeue", help="Put tasks whose agents never returned back in the queue")
    group = p_req.add_mutually_exclusive_group(required=True)
    group.add_argument("--agent-id", default=None)
    group.add_argument("--stale-minutes", type=float, default=None)
    group.add_argument(
        "--memory-refused",
        action="store_true",
        help="Restore merges and negotiations ended by a parent WP re-check that was refused for memory",
    )
    group.add_argument(
        "--locate-failed",
        action="store_true",
        help="Restore merges and negotiations ended by 'could not locate definition of function'",
    )
    group.add_argument(
        "--guardrail-hung",
        action="store_true",
        help="Restore merges and reopen tasks that ended on a guardrail that hung on a corpus input",
    )
    group.add_argument(
        "--frame-refused",
        action="store_true",
        help="Restore merges the frame-preservation check refused, when the result passes that check on the tree now",
    )
    p_req.add_argument(
        "--force",
        action="store_true",
        help="Requeue even when a valid result.json is waiting on disk or a running agent is younger than its wall_budget_s",
    )
    sub.add_parser("status", help="Counts, ready/running tasks, gates and the remaining critical path")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "init":
            # Phase 3 never starts on a failed or stale Phase 0 gate, whoever calls init (wp-queue
            # checks it too, with the plan's module lists).
            gate_reasons = phase0_gates.check(Path("."))
            if gate_reasons:
                print(json.dumps({"ok": False, "error": "Phase 0 gate", "reasons": gate_reasons}, indent=2))
                return 1
            # D2, D18: the planned units of a dynamically gated module leave the queue before init queues tasks.
            reach_gate = ledger.cmd_gate_reach(Path("."))
            out = cmd_init(args.reconcile)
            out["reach_gate"] = reach_gate
        elif args.cmd == "baseline":
            out = cmd_baseline(run_dir=args.run_dir, jobs=args.jobs, recheck_all=args.recheck_all)
        elif args.cmd == "next":
            slots = str(args.slots).strip().lower()
            if slots != "auto" and not slots.isdigit():
                raise SchedulerError(f"--slots must be 'auto' or a non-negative integer, got {args.slots!r}")
            out = cmd_next(slots, args.prepare, args.max_agents)
        elif args.cmd == "step":
            slots = str(args.slots).strip().lower()
            if slots != "auto" and not slots.isdigit():
                raise SchedulerError(f"--slots must be 'auto' or a non-negative integer, got {args.slots!r}")
            out = cmd_step(
                complete_ids=args.complete,
                slots=slots,
                prepare=args.prepare,
                max_agents=args.max_agents,
                force_merge=args.force_merge,
                module=args.module,
            )
        elif args.cmd == "complete":
            out = cmd_complete(args.agent_id)
        elif args.cmd == "merge-pending":
            out = cmd_merge_pending(args.module, args.force)
        elif args.cmd == "refresh":
            out = cmd_refresh(args.module)
        elif args.cmd == "requeue" and args.guardrail_hung:
            out = cmd_requeue_guardrail_hung()
        elif args.cmd == "requeue" and args.frame_refused:
            out = cmd_requeue_frame_refused()
        elif args.cmd == "requeue":
            if args.locate_failed:
                out = cmd_requeue_locate_failed()
            elif args.memory_refused:
                out = cmd_requeue_memory_refused()
            else:
                out = cmd_requeue(args.agent_id, args.stale_minutes, force=args.force)
        else:
            out = cmd_status()
    except (SchedulerError, ledger.LedgerError, ArtifactError, RunLockTimeout) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    print(json.dumps(out, indent=2))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
