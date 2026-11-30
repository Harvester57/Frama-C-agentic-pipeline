#!/usr/bin/env python3
"""
Drives Frama-C WP + RTE deductive verification on a single C function (-wp-fct).
1. Runs WP with the verified flag set (-wp-model Typed -wp-check-memory-model
   -wp-rte -warn-invalid-pointer -warn-unsigned-overflow -warn-unsigned-downcast
   -wp-split) and parallel SMT solvers (Alt-Ergo, Z3, CVC5). The ACSL syntax/type
   check is folded into this run (-kernel-warn-key annot-error=abort): a kernel
   parse or annotation error still yields status `acsl_syntax_error`. A failed
   preprocessor run (`gcc -E`: missing header, wrong include flags) is a build
   configuration error, reported as `analysis_error` with reason
   `preprocessing_failed: <first cpp error>` and the messages in `preprocess_errors`.
2. Sizes itself from the job budget (scripts/resources.py): `--wp-par auto` scales the
   number of concurrent provers with CPUs and memory, while `-wp-memlimit` stays fixed
   at 1000 MB so a proof never depends on the machine.
3. Reuses prover results through Frama-C's WP cache (`--cache-dir auto`:
   `-wp-cache update -wp-cache-dir <run>/state/cache/wp` inside a run directory).
4. Scans the WP log for Tier-A aborts (Non-natural loop, User Error) and Tier-B
   silent unsoundness (Statement specifications skipped, union field access under
   Typed model, missing default assigns, reads nothing, failed smoke tests,
   indirect calls without `calls` while `\\valid_function` is skipped).
5. Supports single-clause raw VC drill-down (--prop <name> --dump-goal) and
   static vacuity smoke tests (--smoke-tests). SARIF (and the `-save` it needs) is
   produced only with --sarif; goal files only with --keep-goals or --dump-goal.
6. Classifies unproven goals into Step A/B/C buckets and maps every goal to a
   coverage-ledger obligation class (rte, l2_termination, l3_frame, and the MetAcsl
   classes l3_isolation, l4_auth_state, l4_auth_required, l4_invariant, l4_call_rule,
   l5_sanitized, l6_wiped, l6_no_leak). A hand-named L3_*/L4_*/L5_*/L6_* clause supports
   those properties and takes the class of its kind, like any other contract clause.
7. Loads the MetAcsl security properties with an instance in the function (step I9,
   scripts/security_props.py): `--security-props` (default: $FRAMAC_SECURITY_PROPS, else
   workspace/reports/security_props.json when it exists; `none` turns it off) writes them to a
   meta file parsed with the sources, plus the files defining the globals they name, and runs
   `-meta -then-last -wp ...`. The report's `security_props` names them.
8. Open-world callbacks (apply_open_callback_boundary): when the call-graph DAG marks an indirect
   call of the function as one no function of the program can be the target of
   (`open_indirect_calls`), the report gets `open_callback_boundary` (the goals that depend on the
   call), the focus `open_callback_boundary_stop_now` once nothing else is open, and a `calls`
   annotation naming a non-target there is Tier-B unsound.
"""

import argparse
import json
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import prover_candidates  # noqa: E402
from framac_common import (  # noqa: E402
    STATUS_ASSUMED,
    STATUS_DEAD,
    STATUS_INCONSISTENT,
    STATUS_INVALID,
    STATUS_INVALID_UNDER_HYP,
    STATUS_NEVER_TRIED,
    STATUS_UNKNOWN,
    STATUS_VALID,
    STATUS_VALID_UNDER_HYP,
    WP_UNSOUND_MODEL_ISSUE,  # noqa: F401
    augment_framac_cppflags,
    failure_reason,
    normalize_flag_args,
    read_report_csv,
    resolve_fc_stubs_dir,  # noqa: F401
    scan_undeclared_functions,
    wp_model_problem,
)
from resources import (  # noqa: E402
    CLASSES,  # noqa: F401
    FRAMAC_KERNEL_RESERVE_MB,
    WP_MEMLIMIT_MB,
    enforced_memory_mb,
    wp_parallelism,  # noqa: F401
)
from wp_function_diagnostics import (  # noqa: E402
    _ACSL_CALLS_RE,  # noqa: F401
    _ACSL_COMMENT_RE,  # noqa: F401
    _ACSL_THEN_DECL_RE,  # noqa: F401
    _ANNOTATION_WORD_RE,  # noqa: F401
    _CALLED_TARGET_RE,  # noqa: F401
    _CONTRACT_GOAL_KINDS,  # noqa: F401
    _META_675_RE,  # noqa: F401
    _MISSING_CALLS_LINE_RE,  # noqa: F401
    _PRECOND_TARGET_RE,  # noqa: F401
    _SIGNED_DOWNCAST_KIND_RE,  # noqa: F401
    DEFAULT_SECURITY_PROPS,
    METACSL_SET_ASSIGNS,
    OPEN_CALLBACK_FOCUS,  # noqa: F401
    SECURITY_PROPS_ENV,
    WAIVABLE_WRAP_PROPERTIES,  # noqa: F401
    _downstream_of_open_call,  # noqa: F401
    _facts_record_for,  # noqa: F401
    _find_macro_loop_lines,
    _function_text,  # noqa: F401
    _goal_failure_strategy,  # noqa: F401
    _innermost_loop_at,  # noqa: F401
    _line_list,
    _loop_dependency_slice_hint,  # noqa: F401
    _loop_goal_strategies,  # noqa: F401
    _open_call_lines,  # noqa: F401
    _open_callback_hint,  # noqa: F401
    _read_contract,  # noqa: F401
    _read_goal_source,  # noqa: F401
    _report_field_hints,  # noqa: F401
    _set_assigns_functions,  # noqa: F401
    _wrap_property,  # noqa: F401
    apply_open_callback_boundary,
    apply_verdict_limits,
    call_targets,  # noqa: F401
    calls_targets,  # noqa: F401
    check_declared_wraps,
    code_check_names,  # noqa: F401
    code_check_rows,
    contract_shape_limit,  # noqa: F401
    derive_wp_diagnostic_hints,
    frame_only_ensures_limit,  # noqa: F401
    layer_clause_limits,  # noqa: F401
    metacsl_set_assigns_failure,
    name_code_check,
    name_code_goal,
    name_meta_goal,
    resolve_security_meta,
)
from wp_function_parse import (  # noqa: E402
    _BITWISE_GOAL_RE,  # noqa: F401
    _BITWISE_LOG_RE,  # noqa: F401
    _BOOL_PRED_ERR_RE,  # noqa: F401
    _BYTES_RETRY_SUFFIX,
    _C_TYPE_OR_CALL_ERR_RE,  # noqa: F401
    _CLAUSE_ORDER_ERR_RE,  # noqa: F401
    _COST_LINE_RE,  # noqa: F401
    _COST_TAGS_RE,  # noqa: F401
    _EATEN_BACKSLASH_RE,  # noqa: F401
    _EMPTY_BEHAVIOR_ERR_RE,  # noqa: F401
    _FAILED_GOAL_RE,  # noqa: F401
    _FPV_DEGEN_RE,  # noqa: F401
    _INCOMPATIBLE_CAST_RE,  # noqa: F401
    _INDIRECT_CALL_UNSOUND_RE,  # noqa: F401
    _LAYER_NAME_RE,  # noqa: F401
    _LIBC_ALLOC_FNS,  # noqa: F401
    _LOOP_ESTABLISHED_FAIL_RE,  # noqa: F401
    _LOOP_PRESERVED_FAIL_RE,  # noqa: F401
    _MEM_BUILTIN_PRECOND_RE,  # noqa: F401
    _META_CLASS,  # noqa: F401
    _META_NAME_RE,  # noqa: F401
    _MISSING_ASSIGNS_LINE_RE,
    _MISSING_SPEC_RE,  # noqa: F401
    _MM_HYP_BLOCK_RE,  # noqa: F401
    _MM_HYP_RE,  # noqa: F401
    _MM_REQ_CLAUSE_RE,  # noqa: F401
    _MODEL_GOAL_RE,  # noqa: F401
    _NO_ASSIGNS_SPEC_RE,  # noqa: F401
    _PAREN_TAG_RE,  # noqa: F401
    _PARTIAL_VERDICT_CATEGORY,  # noqa: F401
    _PARTIAL_VERDICT_PRIORITY,  # noqa: F401
    _PARTIAL_VERDICTS_MAX_GOALS,  # noqa: F401
    _PARTIAL_WP_BRACKET_RE,  # noqa: F401
    _PARTIAL_WP_GOAL_COLON_RE,  # noqa: F401
    _PLUGIN_USER_ERROR_RE,  # noqa: F401
    _POINTER_CAST_RE,  # noqa: F401
    _PREDICATE_CLAUSE_KINDS,  # noqa: F401
    _PREPROCESS_FAILED_RE,  # noqa: F401
    _PROJECT_HEADER_SUFFIXES,  # noqa: F401
    _PROVER_TAG_RE,  # noqa: F401
    _PTR_DIFF_EQ_RE,  # noqa: F401
    _QUOTED_INCLUDE_RE,  # noqa: F401
    _REPORT_ASSIGNS_RE,  # noqa: F401
    _REPORT_SECTION_RE,  # noqa: F401
    _SKIPPED_RTE_RE,  # noqa: F401
    _SMOKE_FAIL_RE,  # noqa: F401
    _TERMINATION_CLAUSE_RE,  # noqa: F401
    _TERMINATION_KIND_RE,  # noqa: F401
    _TIER_A_RE,  # noqa: F401
    _TIER_B_PATTERNS,  # noqa: F401
    _TIER_B_RE,  # noqa: F401
    _UNION_UNSOUND_RE,  # noqa: F401
    _UNTERMINATED_COMMENT_RE,  # noqa: F401
    _VARIADIC_CALLEE_RE,  # noqa: F401
    _VC_DUMP_RE,  # noqa: F401
    _VERDICT_KINDS,  # noqa: F401
    _VERDICT_STATUS_LABEL,  # noqa: F401
    _VERDICT_STATUS_ORDER,  # noqa: F401
    _VOID_OBJECT_ROWS_KEPT,
    _VOID_OBJECT_WARNING,  # noqa: F401
    _WHY3_ANOMALY_RE,
    _WHY3_MEMADDR_ERR_RE,
    _WP_ALLOC_UNSUPPORTED_RE,
    _WP_GOALS_SCHEDULED_RE,  # noqa: F401
    _WP_PROVED_GOALS_RE,
    _WP_STATUS_FN_RE,  # noqa: F401
    _WP_STATUS_HEADER_FN_RE,  # noqa: F401
    _WP_STATUS_LINE_RE,  # noqa: F401
    _WP_STATUS_PART_RE,  # noqa: F401
    _WP_STATUS_PROVER_RE,  # noqa: F401
    _WP_STATUS_SECTION_RE,  # noqa: F401
    _WP_STATUS_SEP_RE,  # noqa: F401
    _WP_STATUS_TIME_TAG_RE,  # noqa: F401
    _WP_STATUS_VERDICT_MAP,  # noqa: F401
    _WP_TIMEOUT_COUNT_RE,
    _WP_WARN_FN_RE,  # noqa: F401
    ASSIGNS_ABSENT,
    ASSIGNS_BEHAVIORS_ONLY,
    ASSIGNS_PRESENT,  # noqa: F401
    ASSIGNS_UNKNOWN,  # noqa: F401
    BYTES_RETRY_MODEL,  # noqa: F401
    CALLS_ANNOTATION_HINT,  # noqa: F401
    LAYER_CLASSES,
    OUT_DIR_LOCKED_REASON,
    PREPROCESSING_FAILED,  # noqa: F401
    SIGNED_DOWNCAST_WAIVED,  # noqa: F401
    SLOWEST_PROVED_MAX,  # noqa: F401
    TIMEOUT_REACHED_FRACTION,  # noqa: F401
    UNKNOWN_FAST_FRACTION,  # noqa: F401
    WP_PROP_EXCLUDE,
    _bytes_retry_trigger,  # noqa: F401
    _classify_skipped_spec_messages,  # noqa: F401
    _cpp_error_lines,  # noqa: F401
    _dag_function_record,  # noqa: F401
    _extract_target_include_dirs,  # noqa: F401
    _find_and_load_dag,  # noqa: F401
    _folded_syntax_errors,
    _goal_list,  # noqa: F401
    _has_bitwise_unproven_goals,  # noqa: F401
    _infer_kind_from_wp_goal,  # noqa: F401
    _is_alloc_limitation_goal,
    _is_alloc_warning_for_function,  # noqa: F401
    _is_excluded_target_scan_path,
    _is_libc_header,
    _is_pointer_cast_goal,  # noqa: F401
    _merge_wp_status_per_prover,  # noqa: F401
    _normalized_per_prover_verdicts,  # noqa: F401
    _parse_wp_status_blocks,  # noqa: F401
    _parse_wp_status_tail,  # noqa: F401
    _positive_ms,  # noqa: F401
    _preprocess_failure,
    _prover_name,  # noqa: F401
    _reconcile_unreported_wp_goals,
    _report_row_path,
    _sanitize_label,  # noqa: F401
    _status_block_matches_cost,  # noqa: F401
    _status_header_matches_goal,  # noqa: F401
    _variant_goal_info,  # noqa: F401
    _warn_file_matches_target,  # noqa: F401
    _wp_status_prover_name,  # noqa: F401
    classify_unproven_goal,
    collect_goal_costs,
    collect_target_sources_in_scope,  # noqa: F401
    decide_bytes_retry,  # noqa: F401
    extract_vc_goal_dumps,
    frame_clause_state,
    goal_cost_hints,  # noqa: F401
    goal_costs_from_log,  # noqa: F401
    goal_costs_from_report,  # noqa: F401
    goal_obligation_class,
    parse_failed_wp_goals,  # noqa: F401
    parse_model_goals,
    parse_partial_wp_log_verdicts,
    parse_wp_report_json,  # noqa: F401
    parse_wp_status_per_prover,  # noqa: F401
    scan_target_sources_soundness,
    scan_wp_log_soundness,
    void_object_sites,
)
from wp_function_retries import (  # noqa: E402
    _ANY_DOOMED_RE,  # noqa: F401
    _CREDITED_LEASES_KEPT,  # noqa: F401
    _DOOMED_DEAD_RE,  # noqa: F401
    _DOOMED_REQUIRES_RE,  # noqa: F401
    _HELD_OUT_DIR_GUARD,  # noqa: F401
    _HELD_OUT_DIR_LOCKS,  # noqa: F401
    _MODEL_PASS_SUFFIX,
    _SMOKE_COUNT_RE,  # noqa: F401
    OUT_DIR_LOCK_NAME,  # noqa: F401
    OUT_DIR_LOCK_STALE_DEFAULT_S,  # noqa: F401
    OUT_DIR_LOCK_STALE_ENV,  # noqa: F401
    VACUITY_GOAL_TIMEOUT_S,  # noqa: F401
    VACUITY_SMOKE_TIMEOUT_S,  # noqa: F401
    VACUITY_WALL_TIMEOUT_S,  # noqa: F401
    OutDirLockedError,
    _analysis_error_result,
    _break_stale_out_dir_lock,  # noqa: F401
    _check_internal_variadic,
    _decode_output,
    _find_unframed_variadic_callees,
    _is_out_dir_lock_stale,  # noqa: F401
    _is_synthetic_probe_file,
    _lease_wait_from_env,  # noqa: F401
    _locate_agent_scratch_dir,
    _maybe_retry_bitwise,
    _maybe_retry_bytes,
    _maybe_retry_tail,
    _maybe_run_cast_probe,
    _out_dir_lock,
    _out_dir_lock_age,  # noqa: F401
    _out_dir_lock_stale_seconds,  # noqa: F401
    _pid_is_alive,  # noqa: F401
    _prove_then_collect_models,
    _prover_budget_lease_wait,
    _read_lock_owner,  # noqa: F401
    _sources_hold_eva_taint,
    classify_vacuity_log,  # noqa: F401
    collect_counter_example_models,
    default_wall_timeout,
    needs_model_pass,
    resolve_wp_cache_dir,
    resolve_wp_par,
    run_vacuity_check,
)

# Below this, one prover cannot have its fixed -wp-memlimit next to the Frama-C kernel: goals would
# fail from starvation and read as "unproven", a result that depends on the machine.
WP_MIN_MEMORY_MB = FRAMAC_KERNEL_RESERVE_MB + WP_MEMLIMIT_MB


def _empty_buckets() -> dict[str, list[dict]]:
    return {
        "step_a_assigns": [],
        "step_b_loop_invariant": [],
        "step_c_rte_obligation": [],
        "step_c_caller_precondition": [],
        "step_c_contract_postcondition": [],
    }


def _preflight_wp_checks(
    call_args: dict[str, Any],
    sizing: dict[str, Any],
) -> tuple[dict | None, int | None]:
    """Run synthetic-probe, internal-variadic, prover-budget, and memory pre-flight gates.

    Returns `(early_result, adjusted_wall_timeout)`. When `early_result` is not None,
    the caller should return it immediately without invoking Frama-C.
    """
    c_file: Path = call_args["c_file"]
    fn_name: str = call_args["fn_name"]
    out_dir: Path = call_args["out_dir"]
    wall_timeout: int | None = call_args["wall_timeout"]
    artifact_suffix: str = call_args["artifact_suffix"]
    wp_blockers: list[str] | None = call_args["wp_blockers"]
    ignore_prover_budget: bool = call_args["ignore_prover_budget"]

    scratch_dir = _locate_agent_scratch_dir(c_file, out_dir)
    if not artifact_suffix.endswith(("_retry", "_tail", "_castprobe", _BYTES_RETRY_SUFFIX, _MODEL_PASS_SUFFIX)):
        if _is_synthetic_probe_file(c_file, scratch_dir):
            probe_msg = (
                f"Refused to run Frama-C WP on synthetic probe file '{c_file}'. "
                "Prover subagents may only run run_wp_function.py on the assigned target source file under "
                "agents/<id>/scratch/work/. Do not write probe_*.c files to investigate Frama-C WP limitations "
                "(such as \\freeable or \\fresh); write result.json with status 'stalled_after_k_retries' instead."
            )
            soundness = scan_wp_log_soundness("")
            soundness["ok"] = False
            soundness["tier_a_aborts"] = [probe_msg]
            return (
                {
                    "status": "wp_aborted",
                    "function": fn_name,
                    "file": str(c_file),
                    "total_goals": 0,
                    "proven_count": 0,
                    "proven_under_hyp_count": 0,
                    "unproven_count": 0,
                    "dead_count": 0,
                    "soundness": soundness,
                    "undeclared_functions": [],
                    "by_obligation_class": {},
                    "next_synthesis_focus": "forbidden_synthetic_probe_file_stop_now",
                    "unproven_by_bucket": _empty_buckets(),
                    "unproven_goals": [],
                    "proven_under_hyp_goals": [],
                    "goal_dumps": [],
                    "sarif_file": None,
                    "wp_log_tail": probe_msg,
                    "sizing": sizing,
                    "diagnostic_hints": [probe_msg],
                },
                wall_timeout,
            )

        is_var, var_reason = _check_internal_variadic(c_file, fn_name, out_dir, wp_blockers=wp_blockers)
        if is_var:
            variadic_msg = (
                f"Refused to run Frama-C WP on internal variadic function '{fn_name}' ({var_reason}). "
                "Frama-C WP does not support variadic function specifications or proof. "
                "The function is marked with wp_blocker 'internal_variadic' and verifiability "
                "'shell_unverifiable_wp'. Isolate variadic functions behind non-variadic framing "
                "stubs or verify them via E-ACSL / Eva instead."
            )
            soundness = scan_wp_log_soundness("")
            soundness["ok"] = False
            soundness["tier_a_aborts"] = [variadic_msg]
            return (
                {
                    "status": "wp_aborted",
                    "function": fn_name,
                    "file": str(c_file),
                    "total_goals": 0,
                    "proven_count": 0,
                    "proven_under_hyp_count": 0,
                    "unproven_count": 0,
                    "dead_count": 0,
                    "soundness": soundness,
                    "undeclared_functions": [],
                    "by_obligation_class": {},
                    "next_synthesis_focus": "internal_variadic_unsupported_by_wp",
                    "unproven_by_bucket": _empty_buckets(),
                    "unproven_goals": [],
                    "proven_under_hyp_goals": [],
                    "goal_dumps": [],
                    "sarif_file": None,
                    "wp_log_tail": variadic_msg,
                    "sizing": sizing,
                    "diagnostic_hints": [variadic_msg],
                    "wp_blockers": ["internal_variadic"],
                },
                wall_timeout,
            )

        if scratch_dir is not None and not ignore_prover_budget:
            budget_res, wall_timeout = _check_prover_budget(scratch_dir, c_file, fn_name, wall_timeout, sizing)
            if budget_res is not None:
                return budget_res, wall_timeout

    mem_limit = enforced_memory_mb()
    if mem_limit is not None and mem_limit < WP_MIN_MEMORY_MB:
        note = (
            f"this job may use {mem_limit} MiB, but WP needs at least {WP_MIN_MEMORY_MB} MiB "
            f"({FRAMAC_KERNEL_RESERVE_MB} MiB for Frama-C plus the fixed {WP_MEMLIMIT_MB} MiB -wp-memlimit of one prover)"
        )
        error_res = _analysis_error_result(
            fn_name, c_file, "insufficient_memory", None, scan_wp_log_soundness(""), note
        )
        error_res["error_summary"] = [note]
        error_res["sizing"] = {**sizing, "memory_limit_mb": mem_limit}
        return error_res, wall_timeout

    return None, wall_timeout


def _check_prover_budget(
    scratch_dir: Path,
    c_file: Path,
    fn_name: str,
    wall_timeout: int | None,
    sizing: dict[str, Any],
) -> tuple[dict | None, int | None]:
    """Update and enforce `.prover_budget.json` in `scratch_dir`."""
    budget_path = scratch_dir / ".prover_budget.json"
    if not budget_path.is_file():
        return None, wall_timeout
    try:
        budget_data = json.loads(budget_path.read_text(encoding="utf-8"))
    except Exception:
        budget_data = None
    if not isinstance(budget_data, dict):
        return None, wall_timeout

    now_ts = time.time()
    stored_first = budget_data.get("first_wp_at")
    first_call = True
    first_wp_at = now_ts
    if isinstance(stored_first, (int, float)) and stored_first > 0:
        first_call, first_wp_at = False, float(stored_first)
    if first_call:
        budget_data["first_wp_at"] = first_wp_at
    invocations = int(budget_data.get("wp_invocations") or 0) + 1
    budget_data["wp_invocations"] = invocations
    since_first_s = max(0.0, now_ts - float(first_wp_at))
    queued_s = _prover_budget_lease_wait(budget_data, since_first_s, first_call)
    try:
        budget_path.write_text(json.dumps(budget_data, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    max_inv = int(budget_data.get("max_wp_invocations") or 0)
    max_wall_s = int(budget_data.get("max_wall_clock_s") or 0)
    # Effort budget: time queued for WP leases in the host broker is not the prover's time.
    elapsed_s = max(0.0, since_first_s - queued_s)
    inv_exceeded = max_inv > 0 and invocations > max_inv
    wall_exceeded = invocations > 1 and max_wall_s > 0 and elapsed_s > max_wall_s
    if inv_exceeded or wall_exceeded:
        prior_report_path = scratch_dir / f"wp_{fn_name}.json"
        prior_report: dict = {}
        if prior_report_path.is_file():
            try:
                loaded = json.loads(prior_report_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    prior_report = loaded
            except Exception:
                prior_report = {}
        exhausted_msg = (
            f"Prover budget exhausted for '{fn_name}' "
            f"(wp_invocations={invocations}/{max_inv or 'unlimited'}, "
            f"elapsed={int(elapsed_s)}s/{max_wall_s or 'unlimited'}s, "
            f"excluding {int(queued_s)}s queued for WP leases). "
            "Stop immediately and write agents/<id>/scratch/result.json with "
            "status 'stalled_after_k_retries'."
        )
        cap_res: dict[str, Any] = {
            "status": "unproven_goals_remain",
            "function": fn_name,
            "file": str(c_file),
            "total_goals": int(prior_report.get("total_goals") or 0),
            "proven_count": int(prior_report.get("proven_count") or 0),
            "proven_under_hyp_count": int(prior_report.get("proven_under_hyp_count") or 0),
            "unproven_count": int(prior_report.get("unproven_count") or 0),
            "dead_count": int(prior_report.get("dead_count") or 0),
            "soundness": prior_report.get("soundness") or scan_wp_log_soundness(""),
            "undeclared_functions": prior_report.get("undeclared_functions") or [],
            "by_obligation_class": prior_report.get("by_obligation_class") or {},
            "next_synthesis_focus": "budget_exhausted_write_result_json_now",
            "unproven_by_bucket": prior_report.get("unproven_by_bucket") or _empty_buckets(),
            "unproven_goals": prior_report.get("unproven_goals") or [],
            "proven_under_hyp_goals": prior_report.get("proven_under_hyp_goals") or [],
            "goal_dumps": [],
            "sarif_file": None,
            "wp_log_tail": prior_report.get("wp_log_tail") or exhausted_msg,
            "sizing": sizing,
            "budget_exhausted": True,
        }
        if prior_report.get("wp_allocation_limitation"):
            cap_res["wp_allocation_limitation"] = True
        # What the last run said about the frame stays said: readers take a missing
        # `assigns_vcs_proven` as "not false".
        for frame_key in ("assigns_vcs_proven", "frame_summary"):
            if frame_key in prior_report:
                cap_res[frame_key] = prior_report[frame_key]
        cap_res["diagnostic_hints"] = derive_wp_diagnostic_hints(cap_res, str(cap_res.get("wp_log_tail") or ""))
        return cap_res, wall_timeout
    if max_wall_s > 0:
        rem_s = max(15, int(max_wall_s - elapsed_s))
        wall_timeout = min(wall_timeout, rem_s) if wall_timeout else rem_s
        sizing["wall_timeout_s"] = wall_timeout
    return None, wall_timeout


def _build_wp_command(
    call_args: dict[str, Any],
    *,
    par: int,
    wp_cache: Path | None,
    use_wp_cache: bool,
    wp_out_dir: Path,
    goals_json_path: Path,
    csv_path: Path,
    sav_path: Path,
) -> tuple[list[str], list[str], list[str]]:
    """Build the Frama-C WP CLI command, returning `(cmd, sources, meta_stage)`."""
    effective_cppflags = augment_framac_cppflags(call_args["cppflags"])
    sources = [str(call_args["c_file"])] + (call_args["extra_sources"] or [])
    security_meta = call_args["security_meta"]
    meta_stage: list[str] = []
    if security_meta and security_meta.get("meta_file"):
        sources += [s for s in security_meta.get("extra_sources") or [] if s not in sources]
        sources.append(str(security_meta["meta_file"]))
        # MetAcsl translates the meta-properties into a new project; every analysis runs on it
        # (`-then-last`). A name the parse lacks (a gate defined elsewhere) leaves no instance here.
        meta_stage = ["-meta", "-meta-warn-key", "unknown-func=inactive", "-then-last"]

    cmd = [
        "frama-c",
        "-pp-annot",
        "-no-unicode",
        "-machdep",
        call_args["machdep"],
        # The ACSL syntax/type check, folded into this run: an annotation error aborts parsing.
        "-kernel-warn-key",
        "annot-error=abort",
        "-warn-signed-overflow",
        "-warn-left-shift-negative",
        "-warn-right-shift-negative",
        "-warn-pointer-downcast",
    ]
    if call_args["warn_signed_downcast"]:
        # Off only with --waive-signed-downcast, whose check pass (check_declared_wraps) limits it to the
        # declared wrap lines.
        cmd.insert(cmd.index("-warn-signed-overflow") + 1, "-warn-signed-downcast")
    if call_args["warn_invalid_pointer"]:
        cmd.append("-warn-invalid-pointer")
    if not call_args["unsigned_reduced"]:
        cmd.append("-warn-unsigned-overflow")
        if call_args["warn_unsigned_downcast"]:
            cmd.append("-warn-unsigned-downcast")

    cmd.extend(
        [
            f"-cpp-extra-args={effective_cppflags}",
            *sources,
            *meta_stage,
            "-wp",
            "-wp-rte",
            "-wp-split",
            "-wp-fct",
            call_args["fn_name"],
            "-wp-model",
            call_args["wp_model"],
        ]
    )
    if call_args["check_memory_model"]:
        cmd.append("-wp-check-memory-model")
    for p in [p.strip() for p in call_args["provers"].split(",") if p.strip()]:
        cmd.extend(["-wp-prover", p])
    cmd.extend(
        [
            "-wp-par",
            str(par),
            "-wp-timeout",
            str(call_args["timeout"]),
            # Fixed per prover, whatever the machine: hardware changes how many provers run, never
            # what one may use (scripts/resources.py).
            "-wp-memlimit",
            str(WP_MEMLIMIT_MB),
            "-wp-out",
            str(wp_out_dir),
            # Per-goal verdict, provers and times (unproven_goal_costs, slowest_proved_goals): an output
            # option only, it changes no proof.
            "-wp-report-json",
            str(goals_json_path),
        ]
    )
    if call_args["wp_steps"] > 0:
        cmd.extend(["-wp-steps", str(call_args["wp_steps"])])
    session_dir = call_args["session_dir"]
    if session_dir is not None:
        session_dir.mkdir(parents=True, exist_ok=True)
        cmd.extend(["-wp-session", str(session_dir)])
    if use_wp_cache:
        # Frama-C's own goal digests: unchanged goals are not re-proved across iterations.
        cmd.extend(["-wp-cache", "update", "-wp-cache-dir", str(wp_cache)])
    else:
        # Without an explicit mode WP still reads and writes its default cache (`--cache-dir off`,
        # FRAMAC_CACHE=off, a VC dump, the counter-example pass).
        cmd.extend(["-wp-cache", "none"])
    if call_args["smoke_tests"]:
        cmd.extend(["-wp-smoke-tests", "-wp-smoke-timeout", str(min(call_args["timeout"], 5))])
    if call_args["counter_examples"]:
        # Witness models for failed goals (upstream wp_ce tests): the report's
        # counter_example_goals list names them, and crash verifiers use them as witnesses.
        cmd.append("-wp-counter-examples")
    # Eva's taint checks (security_props.py --eva-taint) carry the second name `eva_taint`: WP cannot
    # prove `\tainted`, so a run whose sources hold one leaves them out. Only then: any -wp-prop, even
    # a purely negative one, also drops the kernel-generated Exit- and Termination-conditions (checked
    # in the analysis image), so it is never passed when there is nothing to exclude.
    exclude_taint = _sources_hold_eva_taint(sources)
    prop = call_args["prop"]
    if prop:
        cmd.append(f"-wp-prop={prop},{WP_PROP_EXCLUDE}" if exclude_taint else f"-wp-prop={prop}")
    elif exclude_taint:
        cmd.append(f"-wp-prop={WP_PROP_EXCLUDE}")
    if call_args["dump_goal"]:
        cmd.extend(["-wp-print", "-wp-no-qed"])
    else:
        # Per-prover verdicts for every pending goal (`Prover <Name> <Ver> returns <Verdict>`):
        # WP's `-wp-report-json` keeps only one merged prover per unproved goal. Omitted with
        # `--dump-goal` because `-wp-status` hides Valid goals under `-wp-print`, and `-wp-print`
        # already emits the same per-prover lines.
        cmd.append("-wp-status")

    cmd.extend(["-then-last" if meta_stage else "-then", "-report", "-report-csv", str(csv_path)])
    if call_args["sarif"]:
        cmd.extend(["-save", str(sav_path)])
    return cmd, sources, meta_stage


def _tally_wp_report_csv(
    csv_path: Path,
    *,
    c_file: Path,
    fn_name: str,
    combined_log: str,
    soundness: dict[str, Any],
    security_meta: dict | None,
) -> dict[str, Any]:
    """Parse and classify all rows of the Frama-C `-report-csv` output for `fn_name`."""
    proven_goals: list[dict] = []
    under_hyp_goals: list[dict] = []
    unproven_goals: list[dict] = []
    unproven_lemmas: list[dict] = []
    dead_goals: list[dict] = []
    partially_proven_count = 0
    buckets = _empty_buckets()
    by_class: dict[str, dict[str, int]] = {}
    layer_goals: list[dict] = []
    # One Degenerated goal in the log excuses one unproved `\valid_function` row, never a data-pointer
    # `\object_pointer` alarm: the report CSV carries no goal name, so the rows are matched by predicate and count.
    fpv_assumed_left = len(soundness["assumed_function_pointer_goals"])
    # What the property report has at each line WP warned `void object` on, whichever function it belongs to.
    void_sites = [
        (file, line, (posixpath.normpath(file) if file else "", line)) for file, line in void_object_sites(combined_log)
    ]
    void_rows: dict[tuple[str, int], list[dict]] = {key: [] for _, _, key in void_sites}

    code_checks_unnamed: list[dict[str, int]] = []
    code_rows_named: list[dict] = []
    if csv_path.exists():
        rows = read_report_csv(csv_path)
        check_names, code_checks_unnamed = code_check_rows(
            rows, list((security_meta or {}).get("row_named_checks") or []), fn_name
        )
        code_rows_named = [{"line": rows[i]["line"], "property": name} for i, name in check_names.items()]
        for pos, row in enumerate(rows):
            row_fn = row["function"]
            at_void_site = void_rows.get((_report_row_path(row), row["line"])) if void_rows else None
            if at_void_site is not None and len(at_void_site) < _VOID_OBJECT_ROWS_KEPT:
                at_void_site.append(
                    {
                        "function": row_fn,
                        "kind": row["kind"],
                        "status": row["status_raw"],
                        "annotation": row["property"],
                    }
                )
            if row_fn and row_fn != fn_name:
                continue
            st = row["status"]
            item: dict[str, Any] = {
                "file": row["file"],
                "function": row_fn or fn_name,
                "line": row["line"],
                "kind": row["kind"],
                "status": row["status_raw"],
                "annotation": row["property"],
            }
            name_meta_goal(item, security_meta)
            name_code_goal(item, security_meta, c_file)
            name_code_check(item, check_names.get(pos))
            cls = goal_obligation_class(item)
            item["obligation_class"] = cls
            counts = by_class.setdefault(cls, {"proven": 0, "proven_under_hyp": 0, "unproven": 0})
            if st == STATUS_VALID:
                proven_goals.append(item)
                counts["proven"] += 1
                if str(row["status_raw"]).strip().lower() == "partially proven":
                    partially_proven_count += 1
                if cls in LAYER_CLASSES:
                    layer_goals.append(item)
            elif st == STATUS_VALID_UNDER_HYP:
                # Expected under -wp-fct: callee contracts are hypotheses proven in their own
                # sessions. Kept separate so the proof audit can resolve every hypothesis.
                under_hyp_goals.append(item)
                counts["proven_under_hyp"] += 1
                if cls in LAYER_CLASSES:
                    layer_goals.append(item)
            elif st in (STATUS_UNKNOWN, STATUS_INVALID, STATUS_INVALID_UNDER_HYP, STATUS_NEVER_TRIED):
                # Under -warn-invalid-pointer, loading a function pointer from memory yields a
                # Degenerated \valid_function goal that WP cannot prove; count it as an explicit assumption.
                annot_low = (item.get("annotation") or "").lower()
                kind_low = (item.get("kind") or "").lower()
                if fpv_assumed_left > 0 and "\\valid_function" in annot_low and "\\object_pointer" not in annot_low:
                    fpv_assumed_left -= 1
                    under_hyp_goals.append(item)
                    counts["proven_under_hyp"] += 1
                    continue
                if "unsigned_downcast" in kind_low or "unsigned_downcast" in annot_low:
                    item["c11_modulo_candidate"] = True
                if _is_alloc_limitation_goal(item):
                    item["wp_allocation_limitation"] = True
                if not row_fn or "lemma" in kind_low:
                    unproven_lemmas.append(item)
                bkey = classify_unproven_goal(item)
                item["diagnostic_bucket"] = bkey
                unproven_goals.append(item)
                buckets[bkey].append(item)
                counts["unproven"] += 1
            elif st == STATUS_DEAD:
                dead_goals.append(item)
            elif st == STATUS_INCONSISTENT:
                soundness["tier_b_unsound"].append(
                    f"Inconsistent property status in report CSV for '{item['function']}' "
                    f"({item['kind']} at line {item['line']}: {item['annotation'][:160]})"
                )
                soundness["ok"] = False
                bkey = classify_unproven_goal(item)
                item["diagnostic_bucket"] = bkey
                unproven_goals.append(item)
                buckets[bkey].append(item)
                counts["unproven"] += 1
            elif st == STATUS_ASSUMED:
                # Rows with `row_fn != fn_name` (extern libc/stub contracts) were already skipped above.
                # Ignore any global libc/stub row if Frama-C emits empty-fn axioms in future releases;
                # an assumed (`Considered valid`) property on `fn_name` itself is unsound.
                row_path = _report_row_path(row)
                if (
                    not row_fn
                    and row_path
                    and (_is_libc_header(row_path) or _is_excluded_target_scan_path(Path(row_path)))
                ):
                    continue
                soundness["tier_b_unsound"].append(
                    f"Assumed ('Considered valid') property in report CSV for '{item['function']}' "
                    f"({item['kind']} at line {item['line']}: {item['annotation'][:160]})"
                )
                soundness["ok"] = False
                bkey = classify_unproven_goal(item)
                item["diagnostic_bucket"] = bkey
                unproven_goals.append(item)
                buckets[bkey].append(item)
                counts["unproven"] += 1
            else:
                # Fail closed on STATUS_OTHER or any unrecognised future Frama-C status.
                bkey = classify_unproven_goal(item)
                item["diagnostic_bucket"] = bkey
                unproven_goals.append(item)
                buckets[bkey].append(item)
                counts["unproven"] += 1

    if unproven_lemmas:
        soundness["tier_b_unsound"].append(
            f"{len(unproven_lemmas)} unproven lemma(s) in scope (WP offers unproven lemmas as hypotheses to sibling goals)"
        )
        soundness["ok"] = False

    return {
        "proven_goals": proven_goals,
        "under_hyp_goals": under_hyp_goals,
        "unproven_goals": unproven_goals,
        "dead_goals": dead_goals,
        "partially_proven_count": partially_proven_count,
        "buckets": buckets,
        "by_class": by_class,
        "layer_goals": layer_goals,
        "void_sites": void_sites,
        "void_rows": void_rows,
        "code_checks_unnamed": code_checks_unnamed,
        "code_rows_named": code_rows_named,
    }


def _determine_wp_verdict(
    *,
    fn_name: str,
    combined_log: str,
    csv_exists: bool,
    returncode: int | None,
    proved_m: re.Match[str] | None,
    vc_proved: int,
    vc_total: int,
    vc_timeouts: int,
    tally: dict[str, Any],
    soundness: dict[str, Any],
) -> tuple[str, str, bool, dict[str, Any], bool, bool]:
    """Compute `(status, next_focus, assigns_vcs_proven, frame_clause, no_frame, all_unproven_are_alloc)`."""
    proven_goals = tally["proven_goals"]
    under_hyp_goals = tally["under_hyp_goals"]
    unproven_goals = tally["unproven_goals"]
    buckets = tally["buckets"]

    total_goals = len(proven_goals) + len(under_hyp_goals) + len(unproven_goals)
    vc_proved_valid = (
        (proved_m is not None and vc_total > 0 and vc_proved == vc_total)
        if csv_exists
        else (vc_total == 0 or vc_proved == vc_total)
    )
    all_valid = (
        (total_goals > 0)
        and (len(unproven_goals) == 0)
        and vc_proved_valid
        and (vc_timeouts == 0)
        and (returncode == 0)
        and soundness["ok"]
    )
    # A contract without an `assigns` clause has no assigns goal that could fail: zero unproven assigns goals is
    # then not a proven frame (libmodbus run-1, modbus_write_register). `unknown` keeps the goal count's answer.
    frame_clause = frame_clause_state(combined_log, fn_name)
    no_frame = frame_clause["assigns_clause"] in (ASSIGNS_ABSENT, ASSIGNS_BEHAVIORS_ONLY)
    assigns_vcs_proven = len(buckets["step_a_assigns"]) == 0 and not no_frame

    if soundness["tier_a_aborts"]:
        status = "wp_aborted"
    elif not soundness["ok"] and len(unproven_goals) == 0:
        status = "unsound_proof"
    elif all_valid:
        status = "all_proven"
    else:
        status = "unproven_goals_remain"

    all_unproven_are_alloc = bool(unproven_goals) and all(
        bool(g.get("wp_allocation_limitation")) for g in unproven_goals
    )
    if all_unproven_are_alloc:
        soundness["tier_b_unsound"] = [
            msg
            for msg in soundness["tier_b_unsound"]
            if not ("not yet supported (skipped)" in msg and _WP_ALLOC_UNSUPPORTED_RE.search(msg))
        ]
        soundness["ok"] = len(soundness["tier_a_aborts"]) == 0 and len(soundness["tier_b_unsound"]) == 0

    if soundness["tier_a_aborts"]:
        next_focus = "tier_a_abort_restructure_required"
    elif soundness["tier_b_unsound"]:
        next_focus = "tier_b_soundness_fix_required"
    elif all_unproven_are_alloc:
        next_focus = "wp_dynamic_allocation_limitation_stop_now"
    elif buckets["step_a_assigns"]:
        next_focus = "step_a_assigns"
    elif buckets["step_b_loop_invariant"]:
        next_focus = "step_b_loop_invariant"
    elif buckets["step_c_rte_obligation"]:
        next_focus = "step_c_rte_obligation"
    elif buckets["step_c_caller_precondition"]:
        next_focus = "step_c_caller_precondition"
    elif buckets["step_c_contract_postcondition"]:
        next_focus = "step_c_contract_postcondition"
    else:
        next_focus = "complete"

    return status, next_focus, assigns_vcs_proven, frame_clause, no_frame, all_unproven_are_alloc


def run_wp_on_function(
    c_file: Path,
    fn_name: str,
    out_dir: Path,
    machdep: str = "gcc_x86_64",
    cppflags: str = "-I.",
    provers: str = "alt-ergo,z3,cvc5",
    wp_par: int | str = "auto",
    timeout: int = 15,
    wp_steps: int = 0,
    wp_model: str = "Typed",
    check_memory_model: bool = True,
    warn_invalid_pointer: bool = True,
    unsigned_reduced: bool = False,
    warn_unsigned_downcast: bool = True,
    retry_bitwise: bool = True,
    retry_tail: bool = True,
    smoke_tests: bool = False,
    counter_examples: bool = False,
    prop: str | None = None,
    dump_goal: bool = False,
    session_dir: Path | None = None,
    extra_sources: list[str] | None = None,
    wall_timeout: int | None = None,
    artifact_suffix: str = "",
    cache_dir: str | Path | None = "auto",
    sarif: bool = False,
    keep_goals: bool = False,
    wp_blockers: list[str] | None = None,
    ignore_prover_budget: bool = False,
    retry_cast_probe: bool = True,
    security_meta: dict | None = None,
    retry_bytes: bool = False,
    warn_signed_downcast: bool = True,
) -> dict:
    call_args: dict[str, Any] = dict(locals())  # first statement: exactly this call's arguments
    try:
        with _out_dir_lock(out_dir, fn_name):
            return _run_wp_on_function_locked(call_args)
    except OutDirLockedError as exc:
        err_res = _analysis_error_result(
            fn_name,
            c_file,
            OUT_DIR_LOCKED_REASON,
            None,
            scan_wp_log_soundness(""),
            str(exc),
        )
        err_res["error_summary"] = [str(exc)]
        err_res["lock_owner"] = exc.owner
        err_res["sizing"] = {
            "wp_par": resolve_wp_par(wp_par),
            "wp_memlimit_mb": WP_MEMLIMIT_MB,
            "wall_timeout_s": wall_timeout,
            "wp_cache_dir": None,
        }
        return err_res


def _run_wp_on_function_locked(call_args: dict[str, Any]) -> dict:
    c_file: Path = call_args["c_file"]
    fn_name: str = call_args["fn_name"]
    out_dir: Path = call_args["out_dir"]
    cppflags: str = call_args["cppflags"]
    machdep: str = call_args["machdep"]
    provers: str = call_args["provers"]
    timeout: int = call_args["timeout"]
    wp_model: str = call_args["wp_model"]
    check_memory_model: bool = call_args["check_memory_model"]
    warn_invalid_pointer: bool = call_args["warn_invalid_pointer"]
    unsigned_reduced: bool = call_args["unsigned_reduced"]
    warn_unsigned_downcast: bool = call_args["warn_unsigned_downcast"]
    counter_examples: bool = call_args["counter_examples"]
    prop: str | None = call_args["prop"]
    dump_goal: bool = call_args["dump_goal"]
    extra_sources: list[str] | None = call_args["extra_sources"]
    artifact_suffix: str = call_args["artifact_suffix"]
    sarif: bool = call_args["sarif"]
    keep_goals: bool = call_args["keep_goals"]
    security_meta: dict | None = call_args["security_meta"]
    warn_signed_downcast: bool = call_args["warn_signed_downcast"]

    if counter_examples and not artifact_suffix.endswith(_MODEL_PASS_SUFFIX):
        return _prove_then_collect_models(call_args, run_wp_fn=run_wp_on_function)

    out_dir.mkdir(parents=True, exist_ok=True)
    par = resolve_wp_par(call_args["wp_par"])
    wp_cache = resolve_wp_cache_dir(call_args["cache_dir"])
    # The counter-example pass proves weaker goals: none of its results may reach the shared prover cache.
    model_pass = counter_examples and artifact_suffix.endswith(_MODEL_PASS_SUFFIX)
    use_wp_cache = wp_cache is not None and not dump_goal and not model_pass
    sizing: dict[str, Any] = {
        "wp_par": par,
        "wp_memlimit_mb": WP_MEMLIMIT_MB,
        "wall_timeout_s": call_args["wall_timeout"],
        "wp_cache_dir": str(wp_cache) if use_wp_cache else None,
    }

    early_res, wall_timeout = _preflight_wp_checks(call_args, sizing)
    if early_res is not None:
        return early_res
    call_args["wall_timeout"] = wall_timeout

    unframed_var_callees = _find_unframed_variadic_callees(c_file, fn_name, out_dir)

    stem = f"wp_{fn_name}{artifact_suffix}"
    csv_path = out_dir / f"{stem}.csv"
    log_path = out_dir / f"{stem}.log"
    sarif_path = out_dir / f"{stem}.sarif"
    sav_path = out_dir / f"{stem}.sav"
    # Not `.json`: spec_kb (`wp_*.json`) and mutation_check (`*.json`) read every such file next to the
    # result as a WP result object, and this one is a JSON list.
    goals_json_path = out_dir / f"{stem}.wp-report-json"
    # A report left over from an earlier run must never be read as this run's result.
    for stale in (csv_path, sarif_path, sav_path, goals_json_path):
        if stale.exists():
            stale.unlink()

    tmp_goals: Path | None = None
    if keep_goals or dump_goal:
        wp_out_dir = out_dir / f"wp_goals_{fn_name}{artifact_suffix}"
    else:
        tmp_goals = Path(tempfile.mkdtemp(prefix=f"wp_goals_{fn_name}_"))
        wp_out_dir = tmp_goals

    cmd, sources, meta_stage = _build_wp_command(
        call_args,
        par=par,
        wp_cache=wp_cache,
        use_wp_cache=use_wp_cache,
        wp_out_dir=wp_out_dir,
        goals_json_path=goals_json_path,
        csv_path=csv_path,
        sav_path=sav_path,
    )

    timed_out = False
    returncode: int | None
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=wall_timeout,
        )
        returncode, stdout, stderr = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out, returncode = True, None
        stdout, stderr = _decode_output(exc.stdout), _decode_output(exc.stderr)
    finally:
        if tmp_goals is not None:
            shutil.rmtree(tmp_goals, ignore_errors=True)
    combined_log = (stdout or "") + "\n" + (stderr or "")
    log_path.write_text(combined_log, encoding="utf-8")

    soundness_kwargs = {
        "check_memory_model": check_memory_model,
        "unsigned_reduced": unsigned_reduced,
        "warn_invalid_pointer": warn_invalid_pointer,
        "warn_unsigned_downcast": warn_unsigned_downcast,
        "warn_signed_downcast": warn_signed_downcast,
    }

    preprocess = _preprocess_failure(combined_log, returncode, timed_out, csv_path.exists())
    if preprocess is not None:
        pp_reason, pp_errors = preprocess
        pp_res = _analysis_error_result(
            fn_name,
            c_file,
            pp_reason,
            returncode,
            scan_wp_log_soundness(combined_log, **soundness_kwargs),
            combined_log,
        )
        pp_res["preprocess_errors"] = pp_errors
        if unframed_var_callees:
            pp_res["unframed_variadic_callees"] = unframed_var_callees
        pp_res["sizing"] = sizing
        return pp_res

    meta_failure = metacsl_set_assigns_failure(combined_log, sources) if meta_stage else None
    if meta_failure is not None:
        # Deterministic, not a crash a re-run fixes: the contract of the named callee must change.
        meta_res = _analysis_error_result(
            fn_name,
            c_file,
            METACSL_SET_ASSIGNS,
            returncode,
            scan_wp_log_soundness(combined_log, **soundness_kwargs),
            combined_log,
            metacsl_failure=meta_failure,
        )
        meta_res["sizing"] = sizing
        return meta_res

    syntax_errors = _folded_syntax_errors(combined_log, returncode, timed_out, csv_path.exists())
    if syntax_errors is not None:
        syn_res: dict[str, Any] = {
            "status": "acsl_syntax_error",
            "function": fn_name,
            "file": str(c_file),
            "syntax_check": {
                "syntax_ok": False,
                "returncode": returncode,
                "errors": syntax_errors,
                "raw_log": combined_log[-3000:],
            },
        }
        if unframed_var_callees:
            syn_res["unframed_variadic_callees"] = unframed_var_callees
        syn_res["diagnostic_hints"] = derive_wp_diagnostic_hints(syn_res, combined_log)
        return syn_res

    soundness = scan_wp_log_soundness(combined_log, **soundness_kwargs)
    macro_loop_lines = _find_macro_loop_lines(c_file, fn_name)
    if macro_loop_lines and soundness.get("tier_b_unsound"):
        kept_tier_b: list[str] = []
        macro_loop_warns: list[str] = []
        for msg in soundness["tier_b_unsound"]:
            m_line = _MISSING_ASSIGNS_LINE_RE.search(msg)
            if m_line and int(m_line.group(2)) in macro_loop_lines:
                macro_loop_warns.append(msg)
            else:
                kept_tier_b.append(msg)
        if macro_loop_warns:
            soundness["tier_b_unsound"] = kept_tier_b
            soundness["macro_loop_warnings"] = macro_loop_warns
            soundness["ok"] = len(soundness["tier_a_aborts"]) == 0 and len(soundness["tier_b_unsound"]) == 0

    if not csv_path.exists() and not soundness["tier_a_aborts"]:
        # Killed (OOM, wall-clock limit) or crashed before the report step: nothing was decided
        # into a verified CSV report, which must never read as "unproven goals remain" or "all_proven",
        # while any incremental VC verdicts already logged are preserved under `partial_verdicts`.
        error_res = _analysis_error_result(
            fn_name,
            c_file,
            failure_reason(returncode, timed_out),
            returncode,
            soundness,
            combined_log,
            partial_verdicts=parse_partial_wp_log_verdicts(combined_log),
        )
        if unframed_var_callees:
            error_res["unframed_variadic_callees"] = unframed_var_callees
            error_res["diagnostic_hints"] = derive_wp_diagnostic_hints(error_res, combined_log)
        error_res["sizing"] = sizing
        return error_res

    goal_dumps = extract_vc_goal_dumps(combined_log) if dump_goal else []

    # Frama-C 34 `-wp-fct` never schedules global lemmas and `-report-csv` omits global lemmas and axioms
    # completely, while WP still feeds them (and non-well-founded recursive logic/predicates) to provers.
    target_source_issues, target_lemmas = scan_target_sources_soundness(
        c_file, extra_sources=extra_sources, cppflags=cppflags
    )
    if target_lemmas:
        soundness["unproven_global_lemmas"] = target_lemmas
    if target_source_issues:
        for issue in target_source_issues:
            if issue not in soundness["tier_b_unsound"]:
                soundness["tier_b_unsound"].append(issue)
        soundness["ok"] = False

    if sarif and sav_path.exists():
        subprocess.run(
            [
                "frama-c",
                "-load",
                str(sav_path),
                "-mdr-gen",
                "sarif",
                "-mdr-no-print-libc",
                "-mdr-out",
                str(sarif_path),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    tally = _tally_wp_report_csv(
        csv_path,
        c_file=c_file,
        fn_name=fn_name,
        combined_log=combined_log,
        soundness=soundness,
        security_meta=security_meta,
    )
    proven_goals = tally["proven_goals"]
    under_hyp_goals = tally["under_hyp_goals"]
    unproven_goals = tally["unproven_goals"]
    dead_goals = tally["dead_goals"]
    buckets = tally["buckets"]
    by_class = tally["by_class"]

    proved_m = _WP_PROVED_GOALS_RE.search(combined_log)
    timeout_m = _WP_TIMEOUT_COUNT_RE.search(combined_log)
    vc_proved = int(proved_m.group(1)) if proved_m else 0
    vc_total = int(proved_m.group(2)) if proved_m else 0
    vc_timeouts = int(timeout_m.group(1)) if timeout_m else 0
    goal_costs, slowest_proved, goal_costs_source = collect_goal_costs(goals_json_path, combined_log, fn_name)
    all_vcs_cleanly_proved = proved_m is not None and vc_total > 0 and vc_proved == vc_total and vc_timeouts == 0
    has_vc_deficit = vc_timeouts > 0 or (vc_total > 0 and vc_proved < vc_total)
    _reconcile_unreported_wp_goals(
        fn_name=fn_name,
        c_file=c_file,
        goal_costs=goal_costs,
        combined_log=combined_log,
        assumed_fpv=set(soundness["assumed_function_pointer_goals"]),
        all_vcs_cleanly_proved=all_vcs_cleanly_proved,
        has_vc_deficit=has_vc_deficit,
        unproven_goals=unproven_goals,
        buckets=buckets,
        by_class=by_class,
    )

    model_parts = {m.strip().lower() for m in re.split(r"[+,]", wp_model) if m.strip()}
    model_problem = wp_model_problem(wp_model)
    if model_problem:
        # Whoever chose the model, a proof under one outside the allowlist (`cast`, `Hoare`, `Region`,
        # `nat`, ...) never counts: all_proven becomes unsound_proof, with the reason.
        soundness["tier_b_unsound"].append(model_problem)
        soundness["ok"] = False

    bitwise_res = _maybe_retry_bitwise(
        call_args,
        par=par,
        wp_cache=wp_cache,
        unproven_goals=unproven_goals,
        soundness=soundness,
        model_parts=model_parts,
        combined_log=combined_log,
        run_wp_fn=run_wp_on_function,
    )
    if bitwise_res is not None:
        return bitwise_res

    tail_res = _maybe_retry_tail(
        call_args,
        par=par,
        wp_cache=wp_cache,
        proven_goals=proven_goals,
        under_hyp_goals=under_hyp_goals,
        unproven_goals=unproven_goals,
        soundness=soundness,
        vc_proved=vc_proved,
        vc_total=vc_total,
        vc_timeouts=vc_timeouts,
        combined_log=combined_log,
        run_wp_fn=run_wp_on_function,
    )
    if tail_res is not None:
        return tail_res

    status, next_focus, assigns_vcs_proven, frame_clause, no_frame, all_unproven_are_alloc = _determine_wp_verdict(
        fn_name=fn_name,
        combined_log=combined_log,
        csv_exists=csv_path.exists(),
        returncode=returncode,
        proved_m=proved_m,
        vc_proved=vc_proved,
        vc_total=vc_total,
        vc_timeouts=vc_timeouts,
        tally=tally,
        soundness=soundness,
    )

    total_goals = len(proven_goals) + len(under_hyp_goals) + len(unproven_goals)
    model_goals = parse_model_goals(combined_log) if counter_examples else []

    res: dict[str, Any] = {
        "status": status,
        "function": fn_name,
        "file": str(c_file),
        "machdep": machdep,
        "wp_model": wp_model,
        "counter_examples": counter_examples,
        "counter_example_goals": model_goals,
        "total_goals": total_goals,
        "proven_count": len(proven_goals),
        "partially_proven_count": tally["partially_proven_count"],
        "proven_under_hyp_count": len(under_hyp_goals),
        "unproven_count": len(unproven_goals),
        "dead_count": len(dead_goals),
        "assigns_vcs_proven": assigns_vcs_proven,
        # Frame-error-free breakdown (AutoFraming criterion): a missing/incomplete assigns
        # warning, unproven assigns/loop-assigns goals, or unproven \separated goals all
        # count against the l3_frame unit even when the overall proof succeeds. So does a contract
        # without an `assigns` clause (frame_clause_state): its proof says nothing about the frame.
        "frame_summary": {
            "missing_assigns_warning": bool(_MISSING_ASSIGNS_LINE_RE.search(combined_log)) or no_frame,
            "assigns_vcs_proven": assigns_vcs_proven,
            **frame_clause,
            "l3_frame_goals": by_class.get("l3_frame", {}),
        },
        "soundness": soundness,
        # The lines WP warned `void object` on (void_object_sites), each with what the property report has
        # there. Reported only: WP prints it on correct code too (the `pointer_value` alarm on a loaded
        # `void *`, the libc declaration of a callee with a `void *` formal), so it changes no status.
        "void_object_warnings": [
            {"file": file, "line": line, "properties": tally["void_rows"][key]}
            for file, line, key in tally["void_sites"]
        ],
        # Non-empty means Frama-C invented `int f()` prototypes: fix the stubs before trusting results.
        "undeclared_functions": scan_undeclared_functions(combined_log),
        "by_obligation_class": by_class,
        "next_synthesis_focus": next_focus,
        "unproven_by_bucket": buckets,
        "unproven_goals": unproven_goals,
        # Keyed by WP goal name (the CSV rows above carry none): verdict kind, provers, time, cached.
        "unproven_goal_costs": goal_costs,
        "slowest_proved_goals": slowest_proved,
        "goal_costs_source": goal_costs_source,
        "wp_timeout_s": timeout,
        "wp_provers": [p.strip() for p in provers.split(",") if p.strip()],
        "proven_under_hyp_goals": under_hyp_goals,
        "layer_goals": tally["layer_goals"],
        "goal_dumps": goal_dumps,
        "sarif_file": str(sarif_path) if sarif and sarif_path.exists() else None,
        "wp_log_tail": combined_log[-3000:],
        "sizing": sizing,
    }
    if security_meta:
        hidden = ("meta_file", "line_names", "code_line_names", "code_check_lines", "row_named_checks")
        meta_out: dict[str, Any] = {k: v for k, v in security_meta.items() if k not in hidden}
        # In the report `code_checks` is what this run named, not what security_props.json placed.
        meta_out.pop("code_checks", None)
        named_checks = [*(security_meta.get("code_check_lines") or []), *tally["code_rows_named"]]
        if named_checks:
            meta_out["code_checks"] = sorted(named_checks, key=lambda c: (int(c["line"]), str(c["property"])))
        if tally["code_checks_unnamed"]:
            # Their goals stay under `rte`: ledger.py does not credit the property from them.
            meta_out["code_checks_unnamed"] = [
                *(meta_out.get("code_checks_unnamed") or []),
                *tally["code_checks_unnamed"],
            ]
        res["security_props"] = meta_out
    if prop:
        # Counted as proven above, but pending on some other property (check_declared_wraps needs them).
        res["partially_proven_goals"] = [
            g for g in proven_goals if str(g.get("status") or "").strip().lower() == "partially proven"
        ]
    if vc_total > 0:
        res["wp_vc_stats"] = {"proved": vc_proved, "total": vc_total, "timeouts": vc_timeouts}
    if unframed_var_callees:
        res["unframed_variadic_callees"] = unframed_var_callees
    if all_unproven_are_alloc:
        res["wp_allocation_limitation"] = True

    _maybe_run_cast_probe(
        res,
        call_args,
        par=par,
        status=status,
        soundness=soundness,
        model_parts=model_parts,
        unproven_goals=unproven_goals,
        run_wp_fn=run_wp_on_function,
    )

    bytes_res = _maybe_retry_bytes(
        res,
        call_args,
        par=par,
        wp_cache=wp_cache,
        status=status,
        soundness=soundness,
        model_parts=model_parts,
        unproven_goals=unproven_goals,
        combined_log=combined_log,
        run_wp_fn=run_wp_on_function,
    )
    if bytes_res is not None:
        return bytes_res

    if _WHY3_MEMADDR_ERR_RE.search(combined_log):
        res["wp_why3_memaddr_limitation"] = True
    if _WHY3_ANOMALY_RE.search(combined_log):
        res["wp_why3_anomaly"] = True
    if soundness.get("macro_loop_warnings"):
        res["wp_macro_loop_limitation"] = True
    res["diagnostic_hints"] = derive_wp_diagnostic_hints(res, combined_log)
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Frama-C WP + RTE on a single C function.")
    parser.add_argument("--file", type=Path, required=True, help="Target C file containing the function")
    parser.add_argument("--function", required=True, help="Function name (-wp-fct)")
    parser.add_argument("--extra-sources", nargs="*", default=[], help="Optional extra C files if needed")
    parser.add_argument("--out-dir", type=Path, default=Path("workspace/wp"))
    parser.add_argument("--session-dir", type=Path, default=None, help="Optional WP session cache directory")
    parser.add_argument("--machdep", default="gcc_x86_64")
    parser.add_argument("--cppflags", default="-I.")
    parser.add_argument("--provers", default="alt-ergo,z3,cvc5")
    parser.add_argument(
        "--wp-par",
        default="auto",
        help="Concurrent provers: 'auto' (from this job's CPUs and memory at -wp-memlimit 1000) or a positive integer",
    )
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--wp-steps", type=int, default=0, help="Optional deterministic solver step budget")
    parser.add_argument(
        "--wp-model",
        default=None,
        help="WP memory model (default: Typed, retried once under Bytes when only union or byte-wise cast "
        "obstacles remain; an explicit model is never retried)",
    )
    parser.add_argument(
        "--no-retry-bytes",
        action="store_true",
        help="Disable the automatic retry under -wp-model Bytes (report field bytes_retry)",
    )
    parser.add_argument("--no-check-memory-model", action="store_true", help="Disable -wp-check-memory-model")
    parser.add_argument("--no-warn-invalid-pointer", action="store_true", help="Disable -warn-invalid-pointer")
    parser.add_argument(
        "--no-warn-unsigned",
        action="store_true",
        help="Prove with -warn-unsigned-overflow / -warn-unsigned-downcast off, then re-run with overflow checks on: "
        "a goal not fully proved on a line outside --wrap-lines leaves the function unproven",
    )
    parser.add_argument(
        "--wrap-lines",
        type=_line_list,
        default=None,
        help="With --no-warn-unsigned: comma-separated file lines holding deliberate unsigned wraps",
    )
    parser.add_argument(
        "--wrap-code-lines",
        type=_line_list,
        default=None,
        help="As --wrap-lines, as positions among the function's code lines, which ACSL merges do not move "
        "(what parent re-checks pass, from the prover's report)",
    )
    parser.add_argument(
        "--waive-signed-downcast",
        action="store_true",
        help="With --no-warn-unsigned and declared wrap lines: prove with -warn-signed-downcast off too; the "
        "check run (checks on) then fails the function on any signed_downcast goal not fully proved outside "
        "the declared lines (an implementation-defined narrowing of a deliberate wrap)",
    )
    parser.add_argument(
        "--no-warn-unsigned-downcast",
        action="store_true",
        help="Disable -warn-unsigned-downcast only (C11 modulo narrowing; keeps -warn-unsigned-overflow enabled)",
    )
    parser.add_argument(
        "--no-retry-bitwise",
        action="store_true",
        help="Disable automatic retry with -wp-model Typed+ref+int when bitwise/shift goals remain unproven",
    )
    parser.add_argument(
        "--no-retry-tail",
        action="store_true",
        help="Disable automatic focused tail retry when >=90%% of VCs are proven and only a timeout tail remains",
    )
    parser.add_argument("--smoke-tests", action="store_true", help="Run -wp-smoke-tests vacuity check in this pass")
    parser.add_argument(
        "--counter-examples",
        action="store_true",
        help="Add -wp-counter-examples: witness models for failed goals, listed in the report's counter_example_goals (crash-verifier input)",
    )
    parser.add_argument("--prop", default=None, help="Isolate a single named clause (-wp-prop=<name>)")
    parser.add_argument("--dump-goal", action="store_true", help="Dump unsimplified raw VC (-wp-print -wp-no-qed)")
    parser.add_argument(
        "--wall-timeout",
        type=int,
        default=None,
        help="Wall-clock limit for the whole Frama-C run in seconds (0: none; default: FRAMAC_WP_WALL_TIMEOUT, "
        "else the wp job class limit); exceeding it yields analysis_error",
    )
    parser.add_argument(
        "--cache-dir",
        default="auto",
        help="WP prover cache: 'auto' (-wp-cache update -wp-cache-dir <run>/state/cache/wp inside a run directory), "
        "'off', or a directory",
    )
    parser.add_argument("--sarif", action="store_true", help="Also save the project (-save) and export SARIF")
    parser.add_argument("--keep-goals", action="store_true", help="Keep WP's goal files (-wp-out) under --out-dir")
    parser.add_argument(
        "--ignore-prover-budget",
        action="store_true",
        help=(
            "Do not read/enforce agents/<id>/scratch/.prover_budget.json. Parent re-checks on the "
            "merged tree use this so an exhausted agent budget cannot mask an all-proven result."
        ),
    )
    parser.add_argument(
        "--wp-blockers",
        nargs="*",
        default=None,
        help="Optional list of known WP blockers for the target function (e.g. internal_variadic)",
    )
    parser.add_argument(
        "--security-props",
        default=None,
        help=(
            "MetAcsl security properties (scripts/security_props.py) to load for this function: a path, or "
            f"`none`. Default: ${SECURITY_PROPS_ENV}, else {DEFAULT_SECURITY_PROPS} when it exists."
        ),
    )
    parser.add_argument("--out-json", type=Path, required=True)
    raw_argv = normalize_flag_args(list(argv) if argv is not None else sys.argv[1:], ("--cppflags",))
    args = parser.parse_args(raw_argv)
    if str(args.wp_par).strip().lower() != "auto":
        try:
            if int(args.wp_par) < 1:
                raise ValueError
        except ValueError:
            parser.error(f"--wp-par must be 'auto' or a positive integer (got {args.wp_par!r})")
    if (args.wrap_lines or args.wrap_code_lines) and not args.no_warn_unsigned:
        parser.error("--wrap-lines and --wrap-code-lines only apply with --no-warn-unsigned")
    if args.waive_signed_downcast and not (args.no_warn_unsigned and (args.wrap_lines or args.wrap_code_lines)):
        parser.error(
            "--waive-signed-downcast only applies with --no-warn-unsigned and --wrap-lines / --wrap-code-lines"
        )

    # --prop and --dump-goal are partial runs: they say nothing about the candidate as a whole.
    whole_run = not (args.prop or args.dump_goal)
    try:
        with _out_dir_lock(args.out_dir, args.function):
            digest_before = prover_candidates.digest_before_run(args.out_json) if whole_run else None
            security_meta = resolve_security_meta(args.security_props, args.file, args.function, args.out_dir)
            wp_kwargs: dict[str, Any] = {
                "c_file": args.file,
                "fn_name": args.function,
                "out_dir": args.out_dir,
                "machdep": args.machdep,
                "cppflags": args.cppflags,
                "provers": args.provers,
                "wp_par": args.wp_par,
                "timeout": args.timeout,
                "wp_steps": args.wp_steps,
                "wp_model": args.wp_model or "Typed",
                # Only when the caller left the model to us: a chosen model (a parent re-check replaying the
                # prover's) is the configuration under test.
                "retry_bytes": args.wp_model is None and not args.no_retry_bytes,
                "check_memory_model": not args.no_check_memory_model,
                "warn_invalid_pointer": not args.no_warn_invalid_pointer,
                "unsigned_reduced": args.no_warn_unsigned,
                "warn_unsigned_downcast": not args.no_warn_unsigned_downcast,
                "warn_signed_downcast": not args.waive_signed_downcast,
                "retry_bitwise": not args.no_retry_bitwise,
                "retry_tail": not args.no_retry_tail,
                "smoke_tests": args.smoke_tests,
                "prop": args.prop,
                "dump_goal": args.dump_goal,
                "session_dir": args.session_dir,
                "extra_sources": args.extra_sources,
                "wall_timeout": default_wall_timeout(args.wall_timeout),
                "cache_dir": args.cache_dir,
                "sarif": args.sarif,
                "keep_goals": args.keep_goals,
                "wp_blockers": args.wp_blockers,
                "ignore_prover_budget": args.ignore_prover_budget,
                "security_meta": security_meta,
            }
            # --counter-examples: the verdict pass first; its report is written before the model pass starts
            # (below), so a kill during that second full WP run never loses the verdict.
            res = run_wp_on_function(**wp_kwargs, counter_examples=False)
            if args.no_warn_unsigned and whole_run:
                res = check_declared_wraps(
                    res,
                    args.file,
                    args.function,
                    args.out_dir,
                    wrap_lines=args.wrap_lines,
                    wrap_code_lines=args.wrap_code_lines,
                    waive_signed_downcast=args.waive_signed_downcast,
                    machdep=args.machdep,
                    cppflags=args.cppflags,
                    provers=args.provers,
                    wp_par=args.wp_par,
                    timeout=args.timeout,
                    wp_steps=args.wp_steps,
                    wp_model=res.get("wp_model") or wp_kwargs["wp_model"],
                    check_memory_model=not args.no_check_memory_model,
                    warn_invalid_pointer=not args.no_warn_invalid_pointer,
                    session_dir=args.session_dir,
                    extra_sources=args.extra_sources,
                    wall_timeout=default_wall_timeout(args.wall_timeout),
                    cache_dir=args.cache_dir,
                )
            # Before the verdict limits: a `calls` naming a non-target at an open site makes the proof unsound.
            res = apply_open_callback_boundary(res, args.file, args.function, args.out_dir)
            vacuity = None
            # A filtered or goal-dump run is not a whole proof: nothing is credited from it.
            if res.get("status") == "all_proven" and not args.prop and not args.dump_goal:
                vacuity = run_vacuity_check(
                    args.file,
                    args.function,
                    args.out_dir,
                    machdep=args.machdep,
                    cppflags=args.cppflags,
                    provers=args.provers,
                    wp_model=res.get("wp_model") or wp_kwargs["wp_model"],
                    wp_par=args.wp_par,
                    extra_sources=args.extra_sources,
                )
            apply_verdict_limits(
                res,
                args.file,
                vacuity,
                cppflags=args.cppflags,
                machdep=args.machdep,
                extra_sources=args.extra_sources,
            )
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            if args.counter_examples:
                res["counter_examples"] = True
                res["counter_example_goals"] = []
                if needs_model_pass(res) and not res.get("budget_exhausted"):
                    res["counter_example_pass"] = {"status": "pending"}
                    args.out_json.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
                res = collect_counter_example_models(res, wp_kwargs, run_wp_fn=run_wp_on_function)
            args.out_json.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
            summary = {
                "status": res["status"],
                "function": res["function"],
                "proven_count": res.get("proven_count", 0),
                "proven_under_hyp_count": res.get("proven_under_hyp_count", 0),
                "unproven_count": res.get("unproven_count", 0),
                "soundness_ok": res.get("soundness", {}).get("ok", False),
                "next_synthesis_focus": res.get("next_synthesis_focus", "syntax_error"),
            }
            if res.get("diagnostic_hints"):
                summary["diagnostic_hints"] = res["diagnostic_hints"]
            if res.get("partial_verdicts"):
                summary["partial_verdicts"] = res["partial_verdicts"]
            if res.get("unsigned_wraps"):
                summary["unsigned_wraps"] = res["unsigned_wraps"]
            if whole_run and not res.get("budget_exhausted"):
                prover_candidates.add_candidate_block(summary, args.out_json, "wp", res, digest_before)
            print(json.dumps(summary, indent=2))
            return 0
    except OutDirLockedError as exc:
        err_res = _analysis_error_result(
            args.function,
            args.file,
            OUT_DIR_LOCKED_REASON,
            None,
            scan_wp_log_soundness(""),
            str(exc),
        )
        summary = {
            "status": err_res["status"],
            "reason": OUT_DIR_LOCKED_REASON,
            "function": args.function,
            "out_dir": str(args.out_dir),
            "error": str(exc),
            "lock_owner": exc.owner,
            "proven_count": 0,
            "proven_under_hyp_count": 0,
            "unproven_count": 0,
            "soundness_ok": False,
            "next_synthesis_focus": err_res["next_synthesis_focus"],
            "diagnostic_hints": err_res["diagnostic_hints"],
        }
        print(json.dumps(summary, indent=2))
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    _main_mod = sys.modules.get(__name__)
    if _main_mod is not None:
        sys.modules.setdefault("run_wp_function", _main_mod)
    sys.exit(main())
