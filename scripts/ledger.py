#!/usr/bin/env python3
"""
Coverage ledger, candidate, and verifier verdict management (parent-only writer).

Subcommands (run with the run directory as working directory):
  seed                     --dag workspace/reports/callgraph_dag.json [--scope PATH ...]
                           [--security-props workspace/reports/security_props.json] [--refresh]
                           (refuses while the reach gate fails, or while the model has a threat
                           model and security_props.json is missing; --refresh re-derives the
                           units without evidence from the current DAG; records the stub overlay's
                           active contracts as record-stub-contracts does)
  ingest-fuzz              <workspace/reports/fuzz/*.json ...>
  ingest-eva               <workspace/reports/eva/*.json ...>
  ingest-wp                <workspace/reports/wp/*.json ...> [--sweep]
  ingest-agent-hypothesis  <agent_result.json> [--module MOD]
                           (fault_hypothesis, proof_gap, breaker crash_found, prover guardrail code_fault)
  record-boundary-assumptions <agent_result.json>   (prover / architect boundary_assumptions)
  record-stub-contracts    [--report workspace/reports/stubs.json] [--check-report workspace/reports/stub_check.json]
                           (the run's stub overlay, scripts/stub_gen.py; its stub-check, scripts/stub_check.py)
  ingest-verifier          <verifier_result.json> [--replay-report <fuzz.json> ...] [--harness-meta <harness_mod.json>]
                           (settles decision_point.basis from workspace/reports/decision_point/, and
                           supersedes the rejection of a candidate that later tool evidence reopened)
  transition               --id COVERAGE_ID --status STATUS [--agent-id ID] [--reason TEXT] [--expect STATUS ...]
  transition-many          --spec-json JSON|PATH
  close-remaining          --reason TEXT
  gate-reach               hold the planned units of dynamically gated modules out of WP, release them when the gap closes
  scaffold-verifier       --fingerprint FP --decision DECISION [...]
  mark-carried             --report <wp report> --entry <restored proofs entry> --key KEY
                           (scripts/proof_carry.py: evidence of a re-proven carried contract)
  audit-hypotheses         [--dag workspace/reports/callgraph_dag.json]
  summary | status

Units are function x obligation class (docs/guides/v2-design.md, Section 5). The security classes come
from scripts/security_props.py (step I9) when its report exists: l3_frame for every function writing
through a pointer, and one class per MetAcsl property kind (l3_isolation, l4_auth_state,
l4_auth_required, l4_invariant, l4_call_rule, l5_sanitized, l6_wiped, l6_no_leak) on the functions
holding its generated annotations; each such unit
names the properties it must discharge under `bookkeeping.security_properties`. An obligation
security_props.py decided from the model (plan step M2) is recorded under
`bookkeeping.decided_properties` at seed time: a violation blocks the unit, and a unit whose every
property was decided satisfied is covered by evidence of phase `static`. `ingest-wp` also credits a
MetAcsl-class unit whose properties MetAcsl loaded and decided statically (no goal left), unless an
Eva module left a check of them open (`bookkeeping.eva_verdicts`). Every write
is validated against schemas/ before it is committed atomically; an invalid
result is never written. Every read-modify-write holds the run-wide `ledger` lock
(framac_common.run_lock), so concurrent containers of one run never lose updates.

A rejected candidate is reopened when a tool later reproduces a failure at its sink (a breaker
crash_found, a guardrail code_fault with a crash input, a new fuzz reproducer), unless the verifier
cited a refuting tool output (`refutation_basis: checked`); see tool_evidence_on_verified_candidate.
"""

from __future__ import annotations

# ruff: noqa: E402, F401
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fingerprint import make_fingerprint
from framac_common import ArtifactError, RunLockTimeout, load_json_optional, load_json_strict
from ledger_core import (
    _EVA_ASSUMPTION_PREFIXES,
    _F,
    _KERNEL_RENAME_RE,
    ALLOWED_MANUAL_STATUSES,
    CALLGRAPH_FALLBACK,
    CANDIDATES,
    CLASS_NOT_DERIVED,
    COVERAGE_REPORT_DIR,
    DAG_REPORT,
    DECIDED_VERDICTS,
    DEFAULT_MAX_REOPENINGS,
    DEFAULT_SECURITY_PROPS,
    DEFAULT_STUB_CHECK,
    DEFAULT_STUB_REPORT,
    EVA_BLOCKING,
    EVA_REPORT_DIR,
    FINDINGS,
    FN_RE,
    GUARDRAIL_PASSED_STATUS,
    HARNESS_DIR,
    HEADER_UNREACHED,
    INDUCTIVE_LEMMA_GAP,
    INGEST_RAISED_BASIS_SOURCES,
    LAYER_TO_CLASS,
    LEDGER,
    LEFT_DAG,
    METACSL_CLASSES,
    MODEL_JSON,
    NO_EVIDENCE_STATES,
    NO_TOUCH,
    PROPERTY_RELOCATED,
    REFRESH_LIST_MAX,
    REFRESHABLE,
    SECURITY_CLASSES,
    SEED_BOOKKEEPING,
    STATIC_PHASE,
    STUB_ACTIVE_STATES,
    STUB_ASSUMPTION_PREFIX,
    UNCHECKED_CLAUSES_NAMED,
    UNIT_PATH_RE,
    UNSTATED_BASIS,
    VALID_PROFILES,
    LedgerError,
    _apply_decided,
    _apply_stub_contracts,
    _attempt_basis_source,
    _candidate_harness_module,
    _candidate_site,
    _dag_line_index,
    _decided_only,
    _decided_violation,
    _derive_units,
    _detection_engine,
    _harness_state,
    _has_evidence,
    _infer_module_for_function,
    _kernel_renames,
    _load_security_obligations,
    _located_function,
    _meta_decided_statically,
    _meta_facts,
    _meta_initializers_unknown,
    _meta_no_goal_bar,
    _meta_no_goal_credit_barred,
    _meta_not_evaluated,
    _meta_unchecked,
    _model_kernel_names,
    _module_units,
    _observe,
    _one_line,
    _rederived,
    _refresh_relocated,
    _refresh_units,
    _rejected_resolution,
    _report_scope,
    _resolve_seed_profile,
    _unit_fid,
    add_assumption,
    add_evidence,
    add_wp_limit_assumptions,
    cmd_seed,
    commit,
    guardrail_limit_note,
    landing_candidate,
    ledger_locked,
    load_all_state,
    load_state,
    mark_candidate,
    new_unit,
    rel,
    relocated_properties,
    seed_input_problems,
    stub_check_status,
    stub_contract_descriptions,
    tool_evidence_on_verified_candidate,
    unchecked_clause_notes,
    unchecked_clause_text,
    unit_id,
    units_for_function,
    upsert_candidate,
    wp_frame_problem,
    wp_report_models,
)
from ledger_fuzz import (
    _PHASE1_STATUS_RESULTS,
    JUDGE_REPORT_DIR,
    SMOKE_REPORT_DIR,
    _auto_reject_pure_harness_fault,
    _candidate_observed_by_module,
    _dispatch_reaching_cases,
    _eacsl_resource_abort,
    _fuzz_coverage_executions,
    _fuzz_meta_route,
    _fuzz_security_props_lost,
    _ingest_fuzz_artifacts,
    _ingest_judge_report_into_state,
    _is_pure_harness_self_fault,
    _is_smoke_quarantined_artifact,
    _is_startup_error_artifact,
    _link_stub_abort,
    _maybe_chdir,
    _record_related_link,
    _smoke_quarantined_cases,
    _supersede_phase1_status_evidence,
    _tool_output_module,
    cmd_ingest_fuzz,
    cmd_ingest_judge,
    cmd_supersede_candidates,
    fuzz_engine_note,
    fuzz_keep_going_errors,
)
from ledger_hypotheses import (
    _MAX_GUARDRAIL_REPORT_BYTES,
    _TEST_UNIT_WRITTEN_RE,
    _breaker_campaign_failures,
    _BreakerCrashContext,
    _find_matching_sink_candidate,
    _guardrail_crash_input,
    _ingest_breaker_crash,
    _ingest_prover_code_fault,
    _prover_code_fault_reports,
    _read_scratch_json,
    cmd_ingest_agent_hypothesis,
    cmd_record_boundary_assumptions,
    cmd_record_stub_contracts,
)
from ledger_static import (
    _META_ROW_LISTS,
    _META_ROW_RE,
    _META_VERDICT_ORDER,
    _NO_GOAL_CREDIT_TEXT,
    TAINT_BLOCKING,
    TAINT_CLASS,
    TAINT_UNRESOLVED,
    _add_related,
    _alarm_in_file,
    _code_checks,
    _code_key,
    _code_lines,
    _eva_alarm_path,
    _eva_meta_cover_barred,
    _eva_meta_instance_verdict,
    _eva_meta_section,
    _eva_row_function,
    _extract_eva_report_sources,
    _file_open_code_checks_of_no_goal_covers,
    _ingest_code_checks,
    _ingest_eva_meta,
    _ingest_taint,
    _ingest_unscheduled_eva_invalid,
    _is_eva_meta_row,
    _is_no_goal_credit,
    _is_taint_or_code_row,
    _is_taint_row,
    _open_code_checks,
    _split_taint_rows,
    _taint_checks,
    _taint_open,
    _taint_reopen,
    _unit_eva_verdicts,
    _withdraw_no_goal_credit,
    _without_eva_meta_rows,
    _wp_cover_is_no_goal,
    _wp_discharged,
    cmd_ingest_eva,
    cmd_ingest_wp,
    cmd_link_related,
    cmd_mark_carried,
)
from ledger_verdicts import (
    DYNAMIC_GAP_REASON,
    IDENTITY_NOT_COMPARED,
    MEMORY_REFUSAL_REASON,
    REACH_GATE_TOOL_OUTPUT,
    REACH_GATED_RESULT,
    SIBLING_VERDICT_SOURCE,
    SINK_KIND_WILDCARDS,
    UNLOCATED_FUNCTION,
    SinkKey,
    _accepted_failures,
    _apply_transition,
    _candidate_input_shas,
    _collect_reproducible_artifacts,
    _dead_code_on_disk,
    _failure_match,
    _failure_text,
    _FailurePlacer,
    _find_matching_sink_finding,
    _is_memory_refused_evidence,
    _is_reach_gated,
    _judge_reproducer,
    _merge_finding_record,
    _open_reopening,
    _other_failure_refusal,
    _parse_transitions_spec,
    _prior_verdict,
    _reconcile_sink_conflicts,
    _refresh_conflicts_with,
    _replayed_failure,
    _row_line,
    _same_sink,
    _settle_decision_point_basis,
    _sibling_evidence,
    _sink_key,
    _verdict_family,
    clear_memory_refused_evidence,
    cmd_audit_hypotheses,
    cmd_close_remaining,
    cmd_gate_reach,
    cmd_ingest_verifier,
    cmd_scaffold_verifier,
    cmd_summary,
    cmd_transition,
    cmd_transition_many,
    sink_conflicts,
)
from module_map import ModuleMap
from promote_artifact import PromotionError
from validate_artifacts import validate_ledger


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coverage ledger and candidate management (parent-only).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("seed")
    p.add_argument("--dag", type=Path, default=Path("workspace/reports/callgraph_dag.json"))
    p.add_argument("--scope", action="append", default=[])
    p.add_argument("--callgraph-source", choices=["frama_c", "gcc_callgraph"], default="frama_c")
    p.add_argument("--profile", choices=["quick", "standard", "deep"], default=None)
    p.add_argument(
        "--security-props",
        type=Path,
        default=None,
        help=f"scripts/security_props.py's report (default {DEFAULT_SECURITY_PROPS}, used when present)",
    )
    p.add_argument(
        "--refresh",
        action="store_true",
        help="Also re-derive the units without evidence from the current DAG (a Phase 0 re-run on a changed target)",
    )
    for name in ("ingest-fuzz", "ingest-judge", "ingest-eva", "ingest-wp"):
        p = sub.add_parser(name)
        p.add_argument("reports", nargs="+", type=Path)
        if name == "ingest-fuzz":
            p.add_argument(
                "--judge-report",
                dest="judge_reports",
                action="append",
                type=Path,
                default=[],
                help="Additional workspace/reports/judge/<mod>.json report(s) to ingest alongside fuzz reports (P2c)",
            )
        if name == "ingest-wp":
            p.add_argument(
                "--sweep",
                action="store_true",
                help="Reports are the trusted wp-sweep re-proof: WP-covered units they do not credit become blocked",
            )
    p_sup = sub.add_parser(
        "supersede-candidates",
        help="Mark unverified candidates from a repaired module's old harness digest as superseded_by_repair (P5)",
    )
    p_sup.add_argument("--module", required=True, help="Module whose stale unverified candidates are superseded")
    p_sup.add_argument("--old-harness-digest", default=None, help="Old harness SHA-256 digest before repair")
    p_sup.add_argument("--reason", default="superseded_by_repair", help="Reason recorded on superseded candidates")
    p_hyp = sub.add_parser("ingest-agent-hypothesis")
    p_hyp.add_argument("result", type=Path)
    p_hyp.add_argument("--module", default=None)
    p_ba = sub.add_parser("record-boundary-assumptions")
    p_ba.add_argument("result", type=Path)
    p_sc = sub.add_parser(
        "record-stub-contracts", help="Record the stub overlay's active contracts as stub_contract assumptions"
    )
    p_sc.add_argument("--report", type=Path, default=DEFAULT_STUB_REPORT)
    p_sc.add_argument("--check-report", type=Path, default=DEFAULT_STUB_CHECK)
    p_ver = sub.add_parser("ingest-verifier")
    p_ver.add_argument("result", type=Path)
    p_ver.add_argument("--replay-report", action="append", type=Path, default=[])
    p_ver.add_argument("--harness-meta", type=Path, default=None)
    p = sub.add_parser("transition")
    p.add_argument("--id", required=True)
    p.add_argument(
        "--status",
        required=True,
        choices=["planned", "in_progress", "blocked", "deferred", "out_of_scope", "not_applicable"],
    )
    p.add_argument("--agent-id", default=None)
    p.add_argument("--reason", default=None)
    p.add_argument(
        "--expect",
        action="append",
        default=[],
        help="Compare-and-set: refuse unless the unit's current status is one of these (repeatable)",
    )
    p_many = sub.add_parser("transition-many")
    p_many.add_argument(
        "--spec-json",
        required=True,
        help="JSON list (or path to JSON file) of {id, status, agent_id?, reason?, expected?} transitions",
    )
    p_cmr = sub.add_parser(
        "clear-memory-refused-evidence",
        help="Prune non-discharging wp_analysis_error (insufficient_memory) evidence entries from units",
    )
    p_cmr.add_argument(
        "--id",
        dest="ids",
        action="append",
        default=[],
        help="Coverage ID to clean (repeatable; default: all units)",
    )
    sub.add_parser(
        "gate-reach",
        help="Hold the planned units of dynamically gated modules out of WP, release the rest (D2, D18)",
    )
    p_close = sub.add_parser("close-remaining")
    p_close.add_argument("--reason", required=True, help="Reason for closing remaining planned/in_progress units")
    p_scaf = sub.add_parser("scaffold-verifier")
    p_scaf.add_argument("--fingerprint", required=True, help="Candidate fingerprint in candidates.json")
    p_scaf.add_argument("--decision", required=True, choices=["confirmed", "needs_validation", "rejected"])
    p_scaf.add_argument("--agent-id", default="verifier-1")
    p_scaf.add_argument("--file", default=None, help="Override source file path (triggers refingerprint)")
    p_scaf.add_argument("--function", default=None, help="Override function name (triggers refingerprint)")
    p_scaf.add_argument("--line", type=int, default=None, help="Override 1-based source line")
    p_scaf.add_argument("--severity", choices=["critical", "high", "medium", "low"], default="high")
    p_scaf.add_argument("--out", type=Path, default=None, help="Write scaffolded crash_verifier JSON to this path")
    p_mc = sub.add_parser(
        "mark-carried", help="Label the units a WP report credited as carried forward (scripts/proof_carry.py)"
    )
    p_mc.add_argument("--report", required=True, type=Path)
    p_mc.add_argument("--entry", required=True, help="Restored proofs cache entry, run-relative")
    p_mc.add_argument("--key", required=True)
    p_audit = sub.add_parser("audit-hypotheses", help="Resolve valid_under_hyp assumptions against callgraph_dag.json")
    p_audit.add_argument("--dag", type=Path, default=Path("workspace/reports/callgraph_dag.json"))
    p_related = sub.add_parser("link-related", help="Link candidates that other engines report on one reproducer (D1b)")
    p_related.add_argument(
        "--index", type=Path, required=True, help="The replay index (replay-candidates --cross-engine)"
    )
    sub.add_parser("summary")
    sub.add_parser("status", help="Alias for summary")
    args = parser.parse_args(argv)

    out: object
    try:
        if args.cmd == "seed":
            problems = seed_input_problems(args.security_props)
            if problems:
                print(json.dumps({"ok": False, "error": "seed inputs not ready", "reasons": problems}, indent=2))
                return 1
            out = cmd_seed(
                args.dag, args.scope, args.callgraph_source, args.profile, args.security_props, refresh=args.refresh
            )
        elif args.cmd == "ingest-fuzz":
            out = cmd_ingest_fuzz(args.reports, judge_reports=args.judge_reports or None)
        elif args.cmd == "ingest-judge":
            out = cmd_ingest_judge(args.reports)
        elif args.cmd == "supersede-candidates":
            out = cmd_supersede_candidates(
                module=args.module,
                old_harness_digest=args.old_harness_digest,
                reason=args.reason,
            )
        elif args.cmd == "ingest-eva":
            out = cmd_ingest_eva(args.reports)
        elif args.cmd == "ingest-wp":
            out = cmd_ingest_wp(args.reports, sweep=args.sweep)
        elif args.cmd == "mark-carried":
            out = cmd_mark_carried(args.report, args.entry, args.key)
        elif args.cmd == "ingest-agent-hypothesis":
            out = cmd_ingest_agent_hypothesis(args.result, args.module)
        elif args.cmd == "record-boundary-assumptions":
            out = cmd_record_boundary_assumptions(args.result)
        elif args.cmd == "record-stub-contracts":
            out = cmd_record_stub_contracts(args.report, args.check_report)
        elif args.cmd == "ingest-verifier":
            out = cmd_ingest_verifier(args.result, args.replay_report, args.harness_meta)
        elif args.cmd == "link-related":
            out = cmd_link_related(args.index)
        elif args.cmd == "transition":
            out = cmd_transition(args.id, args.status, args.agent_id, args.reason, args.expect or None)
        elif args.cmd == "transition-many":
            out = cmd_transition_many(_parse_transitions_spec(args.spec_json))
        elif args.cmd == "clear-memory-refused-evidence":
            out = clear_memory_refused_evidence(args.ids or None)
        elif args.cmd == "close-remaining":
            out = cmd_close_remaining(args.reason)
        elif args.cmd == "gate-reach":
            out = cmd_gate_reach()
        elif args.cmd == "scaffold-verifier":
            out = cmd_scaffold_verifier(
                args.fingerprint,
                args.decision,
                args.agent_id,
                file_override=args.file,
                fn_override=args.function,
                line_override=args.line,
                severity=args.severity,
                out_path=args.out,
            )
        elif args.cmd == "audit-hypotheses":
            out = cmd_audit_hypotheses(args.dag)
        else:
            out = cmd_summary()
    except (LedgerError, PromotionError, ArtifactError, RunLockTimeout) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
