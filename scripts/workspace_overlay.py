#!/usr/bin/env python3
"""
Manages the run's workspace/ shadow overlay (inside ~/framac-pipeline/<repo>/run-<N>/)
and per-agent isolated scratch overlays (agents/<agent-id>/scratch/work/).

Guarantees:
1. Target repository files are never modified during a run (inside the container
   the target is mounted read-only at /target).
2. Subagents work in isolated scratch copies (agents/<id>/scratch/work/).
3. Only ACSL-only changes within the subagent's assigned function/header scope
   are spliced into workspace/work/, and the parent re-verifies the merged tree
   (rolling back automatically on failure) before committing.
4. Writes to workspace/work/ hold the run-wide `merge` lock and are journaled in
   state/merge-journal.json, so a merge killed between splice and rollback is undone
   by the next merge or prepare call instead of leaving unverified ACSL behind.
5. A merge batch re-checks its overlays in parallel within the job budget (one guardrail
   per module, one WP run per prover) and converges to the largest passing subset.
6. `apply-in-place` is a host-side step run after the final report.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess  # noqa: F401
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import function_slice  # noqa: E402, F401
import target_env  # noqa: E402
from acsl_ast import (  # noqa: E402, F401
    DEFAULT_BEHAVIOR,
    AcslError,
    ConflictingProfileError,
    ScopeViolationError,
    TrustBoundaryError,
    compare_function_contracts,
    locate_all_prototype_spans,
)
from framac_common import (  # noqa: E402, F401
    ArtifactError,
    atomic_write_json,
    load_json_optional,
    load_json_strict,
    normalize_flag_args,
    utc_now,
)
from resources import (  # noqa: E402, F401
    Budget,
    job_budget,
)
from workspace_overlay_brief import (  # noqa: E402, F401
    CALLEES_WITHOUT_CONTRACT_MAX,
    CALLER_USAGE_LINES_AFTER,
    CALLER_USAGE_MAX_CALLERS,
    CALLER_USAGE_MAX_LINE_CHARS,
    PROVEN_EXAMPLE_MAX_LINES,
    PROVEN_EXAMPLES_MAX,
    REJECTED_RESULT_MAX_ERROR_CHARS,
    REJECTED_RESULT_MAX_ERRORS,
    RUN_COMMANDS_FRAGMENT,
    RUN_COMMANDS_SENTINEL,
    VERIFIED_SIBLING_TEXT_MAX,
    VERIFIED_SIBLINGS_MAX,
    _brief_path,
    _call_sites,
    _callee_names,
    _callees_without_contract_section,
    _caller_usage_section,
    _earlier_refutations,
    _example_candidates,
    _negotiation_evidence_section,
    _pipeline_host_dir,
    _proven_examples_section,
    _prover_context,
    _rejected_result_section,
    _resolve_brief_template,
    _sibling_row,
    _verified_siblings_section,
    open_callback_sites,
    prepare_agent,
)
from workspace_overlay_core import (  # noqa: E402, F401
    ACSL_CHECK_EXTS,
    BUILD_FILES,
    PROVER_WALL_BUDGET_CEILING_S,
    SOURCE_EXTS,
    OverlayMergeError,
    StaleBaselineError,
    _clear_merge_journal,
    _collect_all_header_declarations_with_metadata,
    _collect_changed_files,
    _collect_in_scope_header_declarations,
    _copy_tree,
    _declares_function,
    _find_transitive_includes,
    _function_files,
    _header_functions_of,
    _include_dirs_in_order,
    _journal_path,
    _latest_earlier_agent_wp_report,
    _module_header_flags,
    _normalize_work_relpath,
    _parent_wp_report_rel,
    _prover_header,
    _resolve_baseline_and_work,
    _resolve_include_header,
    _resolve_overlay_source,
    _rewrite_compile_commands,
    _safe_nonneg_int,
    _stamp,
    _wp_report_size_signals,
    _write_merge_journal,
    baseline_wp_report_rel,
    check_acsl_only,
    dag_function_record,
    harness_module_for_function,
    harness_modules_of,
    header_function_names,
    init_agent_overlay,
    init_overlay,
    load_function_wp_report,
    map_work_to_baseline_line,
    merge_flags,
    merged_sidecar,
    module_map_for,
    module_param,
    recover_merge_journal,
    resolve_acsl_vocabulary_path,
    scale_prover_wall_budget_s,
    scope_keys,
    should_copy,
    wp_report_is_for,
    wp_work_slug,
)
from workspace_overlay_merge import (  # noqa: E402, F401
    _batch_touched_files,
    _drop_patch,
    _enrich_batch_entry,
    _is_prover_check_item,
    _merge_agent_batch_locked,
    _merge_agent_overlay_locked,
    _note_frame_state,
    _rejected_result,
    _splice_batch,
    _verify_batch_round,
    merge_agent_batch,
    merge_agent_overlay,
    single_merge_build_inputs,
)
from workspace_overlay_reverify import (  # noqa: E402, F401
    DEFAULT_PARENT_WP_WALL_TIMEOUT_S,
    FRAME_REFUSAL,
    GUARDRAIL_NOT_RUN,
    GUARDRAIL_PASSED,
    NO_FRAME_STATES,
    PARENT_WP_SUBPROCESS_GRACE_S,
    PARENT_WP_WALL_TIMEOUT_ENV,
    TRUST_BOUNDARY_REASON,
    _apply_guard_limits,
    _architect_contract_changes,
    _changed_prover_header,
    _contract_refusal,
    _frame_contract_files,
    _frame_refusal,
    _function_frame_skeleton,
    _guardrail_gap,
    _guardrail_outcome,
    _had_contract,
    _has_whole_frame,
    _load_function_facts,
    _merged_contract,
    _merged_contract_acsl,
    _no_frame_refusal,
    _parent_guard_json,
    _prover_wp_config,
    _publish_canonical_wp,
    _record_batch_reach,
    _run_parent_reverify,
    _sidecar_untrusted_entries,
    _supports_kwarg,
    _untrusted_entry_metas,
    _wp_report_detail,
    assigns_verified_for_partial_merge,
    contract_change,
    contract_change_errors,
    entry_trust_boundary_errors,
    function_name_is_shared,
    guardrail_not_run,
    infer_prover_wp_flags,
    merged_frame_refusal,
    parent_wp_wall_timeout,
    prover_wp_model_problem,
    record_contract_refinement,
)


def export_diff(overlay_dir: Path, out_patch: Path) -> dict:
    overlay_dir = overlay_dir.resolve()
    baseline_dir = overlay_dir / "baseline"
    work_dir = overlay_dir / "work"
    contracts_dir = overlay_dir / "contracts"
    contracts_dir.mkdir(parents=True, exist_ok=True)

    diff_chunks: list[str] = []
    modified_files: list[str] = []

    for root, _, files in os.walk(work_dir):
        for fname in sorted(files):
            work_file = Path(root) / fname
            if work_file.suffix.lower() not in SOURCE_EXTS:
                continue
            rel_path = work_file.relative_to(work_dir)
            base_file = baseline_dir / rel_path

            work_lines = work_file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            base_lines = (
                base_file.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
                if base_file.exists()
                else []
            )

            rel_str = str(rel_path).replace("\\", "/")
            udiff = list(
                difflib.unified_diff(
                    base_lines,
                    work_lines,
                    fromfile=f"a/{rel_str}",
                    tofile=f"b/{rel_str}",
                )
            )
            if udiff:
                diff_chunks.append("".join(udiff))
                modified_files.append(rel_str)
                if work_file.suffix.lower() in {".h", ".acsl"}:
                    dest_contract = contracts_dir / rel_path
                    dest_contract.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(work_file, dest_contract)

    out_patch.parent.mkdir(parents=True, exist_ok=True)
    out_patch.write_text("\n".join(diff_chunks), encoding="utf-8")
    manifest = _contracts_manifest(overlay_dir, work_dir, [m for m in modified_files if m.endswith((".h", ".acsl"))])
    atomic_write_json(contracts_dir / "MANIFEST.json", manifest)
    return {
        "patch_file": str(out_patch),
        "modified_files": modified_files,
        "modified_count": len(modified_files),
        "contracts_manifest": (contracts_dir / "MANIFEST.json").as_posix(),
        "contracts_by_status": manifest["by_status"],
    }


def _contracts_manifest(overlay_dir: Path, work_dir: Path, headers: list[str]) -> dict:
    """
    What each exported header contract is worth: the patch carries every merged contract (callers were
    proven against them), but only a contract whose function is `covered` in the ledger is proven. Each
    contracted prototype gets its function's status: `proven` (every unit covered, no open assumption),
    `proven_under_assumptions`, or `unproven` (a contract other proofs rely on, not established itself).
    """
    ledger_units = load_json_optional(overlay_dir.parent / "coverage-ledger.json", [])
    by_fn: dict[str, list[dict]] = {}
    for u in ledger_units if isinstance(ledger_units, list) else []:
        if isinstance(u, dict) and u.get("status") not in ("deferred", "out_of_scope", "not_applicable"):
            by_fn.setdefault(str(u.get("function")), []).append(u)

    def status_of(fn: str) -> str:
        units = by_fn.get(fn) or []
        if not units or any(u.get("status") != "covered" for u in units):
            return "unproven"
        return "proven_under_assumptions" if any(u.get("assumptions") for u in units) else "proven"

    entries: dict[str, list[dict]] = {}
    counts: dict[str, int] = {}
    for rel_str in headers:
        try:
            source = (work_dir / rel_str).read_text(encoding="utf-8", errors="replace")
            spans = locate_all_prototype_spans(source, path=rel_str)
        except (OSError, AcslError):
            spans = []
        rows = []
        for span in spans:
            if "/*@" not in span.text and "//@" not in span.text:
                continue
            st = status_of(span.function)
            counts[st] = counts.get(st, 0) + 1
            rows.append({"function": span.function, "status": st})
        entries[rel_str] = rows
    return {"generated_at": utc_now(), "headers": entries, "by_status": counts}


def apply_in_place(overlay_dir: Path, target_dir: Path) -> dict:
    overlay_dir = overlay_dir.resolve()
    target_dir = target_dir.resolve()
    acsl_check = check_acsl_only(overlay_dir)
    if not acsl_check["ok"]:
        raise AcslError(
            "Refusing to apply work tree with non-ACSL modifications to target:\n  "
            + "\n  ".join(acsl_check["errors"][:20])
        )
    baseline_dir = overlay_dir / "baseline"
    work_dir = overlay_dir / "work"
    # The C sources the build generated (target_env.install_generated_sources) are no file of the target:
    # their ACSL stays in the overlay.
    meta = load_json_optional(overlay_dir / target_env.OVERLAY_META, {})
    generated = set(meta.get(target_env.GENERATED_SOURCES_KEY) or {}) if isinstance(meta, dict) else set()
    generated |= set(target_env.generated_source_paths(overlay_dir / Path(target_env.SNAPSHOT_REL).name))

    synced: list[str] = []
    skipped_generated: list[str] = []
    for root, _, files in os.walk(work_dir):
        for fname in sorted(files):
            work_file = Path(root) / fname
            if work_file.suffix.lower() not in SOURCE_EXTS:
                continue
            rel_path = work_file.relative_to(work_dir)
            if rel_path.as_posix() in generated:
                skipped_generated.append(rel_path.as_posix())
                continue
            base_file = baseline_dir / rel_path
            target_file = target_dir / rel_path

            work_bytes = work_file.read_bytes()
            base_bytes = base_file.read_bytes() if base_file.exists() else b""
            if work_bytes != base_bytes:
                target_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(work_file, target_file)
                synced.append(str(rel_path).replace("\\", "/"))

    out: dict[str, Any] = {"applied_in_place": synced, "count": len(synced)}
    if skipped_generated:
        out["skipped_generated"] = sorted(skipped_generated)
    return out


def _load_rejected_result_arg(raw: str) -> dict:
    """Load `--rejected-result` from an inline JSON object string, a JSON file path, or `@<path>`."""
    stripped = raw.strip()
    if not stripped:
        raise ArtifactError("--rejected-result: empty value; expected a JSON object or JSON file path")
    if stripped.startswith("@"):
        source = stripped[1:]
        if not source:
            raise ArtifactError("--rejected-result: missing file path after '@'")
        data = load_json_strict(Path(source))
        label = source
    elif (
        stripped[0] in '{["'
        or stripped in ("null", "true", "false")
        or re.fullmatch(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", stripped)
    ):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ArtifactError(f"--rejected-result: invalid JSON: {exc}") from exc
        label = "--rejected-result"
    else:
        data = load_json_strict(Path(raw))
        label = raw
    if not isinstance(data, dict):
        raise ArtifactError(f"{label}: expected a JSON object")
    if "errors" in data and data["errors"] is not None and not isinstance(data["errors"], list):
        raise ArtifactError(f"{label}: 'errors' must be a JSON list")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage the run's workspace/ shadow overlay and agent overlays.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", type=Path, required=True)
    p_init.add_argument("--overlay", type=Path, default=Path("workspace"))
    p_init.add_argument("--force", action="store_true")

    p_gen = sub.add_parser(
        "install-generated",
        help="Install the C sources the build generated (snapshot manifest generated_sources) in baseline/ and work/",
    )
    p_gen.add_argument("--overlay", type=Path, default=Path("workspace"))

    p_agent = sub.add_parser("init-agent")
    p_agent.add_argument("--run-dir", type=Path, default=Path("."))
    p_agent.add_argument("--agent-id", required=True)
    p_agent.add_argument("--overlay", type=Path, default=None)

    p_prep = sub.add_parser("prepare-agent")
    p_prep.add_argument("--run-dir", type=Path, default=Path("."))
    p_prep.add_argument("--agent-id", required=True)
    p_prep.add_argument("--role", choices=["architect", "prover", "breaker", "verifier"], required=True)
    p_prep.add_argument("--overlay", type=Path, default=None)
    p_prep.add_argument("--module", default=None)
    p_prep.add_argument("--function", default=None)
    p_prep.add_argument("--file", default=None)
    p_prep.add_argument("--header", default=None)
    p_prep.add_argument("--max-retries", type=int, default=4)
    p_prep.add_argument("--candidate-fp", default=None)
    p_prep.add_argument("--cppflags", default=None)
    p_prep.add_argument("--ldflags", default=None)
    p_prep.add_argument(
        "--wp-report", default=None, help="WP report whose unproven goals the brief lists (run-relative)"
    )
    p_prep.add_argument(
        "--request-id",
        action="append",
        default=[],
        help="Strengthening request the callee prover must answer (repeatable)",
    )
    p_prep.add_argument(
        "--caller-evidence-json",
        type=Path,
        default=None,
        help="JSON list of the callers' call-site goals, rendered under the negotiation requests",
    )
    p_prep.add_argument(
        "--callee-history-json",
        type=Path,
        default=None,
        help="JSON object summarizing the callee's previous prover run, rendered under the requests",
    )
    p_prep.add_argument(
        "--rejected-result",
        "--rejected-result-json",
        dest="rejected_result",
        default=None,
        help=(
            "JSON object (inline, file path, or @path) describing a rejected previous result "
            '({"agent_id": "...", "errors": [...]}), rendered under Previous Attempt: Result Rejected'
        ),
    )

    p_check = sub.add_parser("check-acsl-only")
    p_check.add_argument("--overlay", type=Path, default=Path("workspace"))
    p_check.add_argument("--work-dir", type=Path, default=None)
    p_check.add_argument("--file", action="append", default=[])

    p_merge = sub.add_parser("merge-agent")
    p_merge.add_argument("--run-dir", type=Path, default=Path("."))
    p_merge.add_argument("--agent-id", required=True)
    p_merge.add_argument("--role", choices=["prover", "architect"], required=True)
    p_merge.add_argument("--overlay", type=Path, default=None)
    p_merge.add_argument("--file", default=None)
    p_merge.add_argument("--function", default=None)
    p_merge.add_argument("--header", default=None)
    p_merge.add_argument("--module", default=None)
    p_merge.add_argument("--sources", nargs="*", default=None, help="Default: the --module's harness sources")
    p_merge.add_argument("--cppflags", default=None, help="Default: the --module's cppflags, else -I.")
    p_merge.add_argument(
        "--ldflags", default=None, help="Extra linker flags for parent guardrail (default: the --module's)"
    )
    p_merge.add_argument("--skip-reverify", action="store_true")
    p_merge.add_argument(
        "--allow-partial-wp",
        action="store_true",
        help="Allow merging a stalled prover whose assigns and soundness are verified so callers can use its contract",
    )
    p_merge.add_argument(
        "--contract-only",
        action="store_true",
        help="Splice only the function contract pre-body span (preserve original C body without loop annotations)",
    )

    p_batch = sub.add_parser("merge-batch")
    p_batch.add_argument("--run-dir", type=Path, default=Path("."))
    p_batch.add_argument("--overlay", type=Path, default=None)
    p_batch.add_argument("--spec-json", type=Path, default=None, help="JSON file with list of agent merge specs")
    p_batch.add_argument("--agents", nargs="*", default=None, help="Agent IDs to merge in batch")
    p_batch.add_argument("--role", choices=["prover", "architect"], default=None)
    p_batch.add_argument("--module", default=None)
    p_batch.add_argument("--sources", nargs="*", default=None)
    p_batch.add_argument("--cppflags", default=None)
    p_batch.add_argument("--ldflags", default="")
    p_batch.add_argument("--skip-reverify", action="store_true")

    p_diff = sub.add_parser("export-diff")
    p_diff.add_argument("--overlay", type=Path, default=Path("workspace"))
    p_diff.add_argument("--out", type=Path, default=Path("workspace/reports/verified_acsl.patch"))

    p_sync = sub.add_parser("apply-in-place", help="Host-side only: the container mounts the target read-only")
    p_sync.add_argument("--overlay", type=Path, default=Path("workspace"))
    p_sync.add_argument("--target", type=Path, required=True)

    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    args = parser.parse_args(normalize_flag_args(raw_argv, ("--cppflags", "--ldflags")))
    try:
        if args.cmd == "init":
            res = init_overlay(args.target, args.overlay, args.force)
        elif args.cmd == "install-generated":
            res = target_env.install_generated_sources(args.overlay)
        elif args.cmd == "init-agent":
            res = init_agent_overlay(args.run_dir, args.agent_id, args.overlay)
        elif args.cmd == "prepare-agent":
            requests = None
            if args.request_id:
                req_file = (args.overlay or args.run_dir / "workspace") / "reports" / "strengthen_requests.json"
                req_data = load_json_optional(req_file, {})
                known = (
                    {r.get("id"): r for r in (req_data.get("requests") or []) if isinstance(r, dict)}
                    if isinstance(req_data, dict)
                    else {}
                )
                missing = [rid for rid in args.request_id if rid not in known]
                if missing:
                    raise ArtifactError(f"unknown strengthening request(s) in {req_file}: {', '.join(missing)}")
                requests = [known[rid] for rid in args.request_id]
            caller_evidence = load_json_strict(args.caller_evidence_json) if args.caller_evidence_json else None
            if caller_evidence is not None and not isinstance(caller_evidence, list):
                raise ArtifactError(f"{args.caller_evidence_json}: expected a JSON list")
            callee_history = load_json_strict(args.callee_history_json) if args.callee_history_json else None
            if callee_history is not None and not isinstance(callee_history, dict):
                raise ArtifactError(f"{args.callee_history_json}: expected a JSON object")
            rejected_result = (
                _load_rejected_result_arg(args.rejected_result) if args.rejected_result is not None else None
            )
            res = prepare_agent(
                run_dir=args.run_dir,
                agent_id=args.agent_id,
                role=args.role,
                overlay_dir=args.overlay,
                module=args.module,
                function=args.function,
                c_file=args.file,
                header_file=args.header,
                max_retries=args.max_retries,
                candidate_fp=args.candidate_fp,
                cppflags=args.cppflags,
                ldflags=args.ldflags,
                wp_report=args.wp_report,
                requests=requests,
                caller_evidence=caller_evidence,
                callee_history=callee_history,
                rejected_result=rejected_result,
            )
        elif args.cmd == "check-acsl-only":
            res = check_acsl_only(args.overlay, args.work_dir, args.file or None)
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        elif args.cmd == "merge-agent":
            m_sources, m_cppflags, m_ldflags = single_merge_build_inputs(
                (args.overlay or args.run_dir / "workspace"),
                args.module,
                args.sources,
                args.cppflags,
                args.ldflags,
                reverify=not args.skip_reverify,
            )
            res = merge_agent_overlay(
                run_dir=args.run_dir,
                agent_id=args.agent_id,
                role=args.role,
                overlay_dir=args.overlay,
                c_file=args.file,
                function=args.function,
                header_file=args.header,
                module=args.module,
                sources=m_sources,
                cppflags=m_cppflags,
                ldflags=m_ldflags,
                skip_reverify=args.skip_reverify,
                allow_partial_wp=args.allow_partial_wp,
                contract_only=args.contract_only,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        elif args.cmd == "merge-batch":
            batch_entries: list[dict] = []
            if args.spec_json is not None:
                raw_spec = json.loads(args.spec_json.read_text(encoding="utf-8"))
                batch_entries.extend(raw_spec["agents"] if isinstance(raw_spec, dict) else raw_spec)
            for aid in args.agents or []:
                batch_entries.append({"agent_id": aid})
            if not batch_entries:
                raise ArtifactError("merge-batch requires --spec-json or --agents")
            res = merge_agent_batch(
                run_dir=args.run_dir,
                entries=batch_entries,
                overlay_dir=args.overlay,
                cppflags=args.cppflags,
                ldflags=args.ldflags,
                skip_reverify=args.skip_reverify,
                default_role=args.role,
                default_module=args.module,
                default_sources=args.sources,
            )
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        elif args.cmd == "export-diff":
            res = export_diff(args.overlay, args.out)
        elif args.cmd == "apply-in-place":
            res = apply_in_place(args.overlay, args.target)
        else:
            return 1
    except (StaleBaselineError, OverlayMergeError, AcslError, ScopeViolationError, ArtifactError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        return 1

    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
