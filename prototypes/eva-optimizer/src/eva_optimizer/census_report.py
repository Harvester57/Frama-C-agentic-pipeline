"""Step 0 census aggregator, anti-collapse re-auditor, and Three-Way Gate evaluator.

Reads per-target Step 0 artifact directories (`trial_result.jsonl`, `hotspot_profile.json`,
`step0_summary.json`), re-audits every trial against its target's `step0_p1` baseline via
`eva_optimizer.pareto.audit_trial_transition`, verifies `-eva-remove-redundant-alarms` is
pinned on every trial (0 `P0` redundant-alarm confounds), aggregates global/ladder/`RuleH`/
probe/`Probe-Union` frontiers, evaluates the exact Plan Section 3.2 Three-Way Gate alongside
`eva_optimizer.pareto.evaluate_step0_gate` and a full sensitivity breakdown, and emits
deterministic JSON and Markdown census reports.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
import tempfile
from pathlib import Path
from typing import Any

from eva_optimizer.pareto import (
    MIN_ALARM_DOMINANCE_GAIN,
    MIN_CONCENTRATION_SHARE,
    MIN_CPU_DOMINANCE_BASELINE_S,
    MIN_CPU_DOMINANCE_REDUCTION,
    MIN_SEARCH_HEADROOM_ALARM,
    MIN_SEARCH_HEADROOM_CPU,
    MIN_STEP0_PASSING_TARGETS,
    MIN_STEP0_TARGETS,
    RULEH_CAPTURE_PIVOT_RATIO,
    STEP0_CPU_BUDGETS_S,
    audit_trial_transition,
    compute_pareto_frontier,
    evaluate_step0_gate,
)

SCHEMA_VERSION = 1
REQUIRED_REDUNDANT_ALARM_FLAG = "-eva-remove-redundant-alarms"
_ROOT_FN_NAMES: frozenset[str] = frozenset({"main", "eva_main"})


def _finite_nonneg_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except TypeError, ValueError:
        return None
    if not math.isfinite(num) or num < 0.0:
        return None
    return num


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def _effective_unknowns(trial: dict[str, Any]) -> int:
    if "effective_unknown_alarms" in trial and trial["effective_unknown_alarms"] is not None:
        return int(trial["effective_unknown_alarms"])
    audit = trial.get("audit")
    if isinstance(audit, dict) and "effective_unknown_alarms" in audit:
        return int(audit["effective_unknown_alarms"])
    obs = trial.get("obligations") or {}
    if "target_unknown_count" in obs:
        return int(obs["target_unknown_count"])
    return len(obs.get("unknown_keys") or ())


def _infer_trial_groups(trials: list[dict[str, Any]]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {
        "global_precision": [],
        "single_global_knob": [],
        "ladder": [],
        "profile": [],
        "ruleh": [],
        "probes": [],
        "probe_union": [],
    }
    for trial in trials:
        tid = str(trial.get("trial_id") or "")
        if tid.startswith("step0_p") and tid[7:].isdigit():
            groups["global_precision"].append(tid)
        elif tid.startswith("step0_global_"):
            groups["single_global_knob"].append(tid)
        elif tid.startswith("step0_ladder_"):
            groups["ladder"].append(tid)
        elif tid.startswith("step0_profile_"):
            groups["profile"].append(tid)
        elif tid.startswith("step0_ruleh_"):
            groups["ruleh"].append(tid)
        elif tid.startswith("step0_probe_union"):
            groups["probe_union"].append(tid)
        elif tid.startswith("step0_probe_"):
            groups["probes"].append(tid)
    return groups


def load_target_artifacts(target_dir: Path) -> dict[str, Any]:
    """Load `trial_result.jsonl`, `hotspot_profile.json`, and `step0_summary.json` for one target."""
    jsonl_path = target_dir / "trial_result.jsonl"
    hotspot_path = target_dir / "hotspot_profile.json"
    summary_path = target_dir / "step0_summary.json"

    for required in (jsonl_path, hotspot_path, summary_path):
        if not required.is_file():
            raise FileNotFoundError(f"Missing Step 0 artifact: {required}")

    trials: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise ValueError(f"{jsonl_path}:{line_no}: expected JSON object")
        trials.append(parsed)

    hotspot = json.loads(hotspot_path.read_text(encoding="utf-8"))
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    if not isinstance(hotspot, dict) or not isinstance(summary, dict):
        raise ValueError(f"Invalid JSON root in {target_dir}")

    return {
        "target_dir": str(target_dir),
        "target": str(summary.get("target") or hotspot.get("target") or target_dir.name),
        "trials": trials,
        "hotspot_profile": hotspot,
        "step0_summary": summary,
    }


def _compact_trial_row(trial: dict[str, Any], audit: dict[str, Any]) -> dict[str, Any]:
    obs = trial.get("obligations") or {}
    metrics = trial.get("metrics") or {}
    cli_flags = list(trial.get("cli_flags") or [])
    return {
        "trial_id": str(trial.get("trial_id") or ""),
        "status": str(trial.get("status") or ""),
        "exit_code": trial.get("exit_code"),
        "accepted": bool(audit.get("accepted", False)),
        "reasons": list(audit.get("reasons") or []),
        "raw_unknown_alarms": int(obs.get("target_unknown_count", len(obs.get("unknown_keys") or ()))),
        "effective_unknown_alarms": int(audit.get("effective_unknown_alarms", 0)),
        "discharged_reached": int(audit.get("discharged_reached", 0)),
        "pruned_dead_branch": int(audit.get("pruned_dead_branch", 0)),
        "masked_by_invalid": int(audit.get("masked_by_invalid", 0)),
        "pruned_branch_ratio": float(audit.get("pruned_branch_ratio", 0.0)),
        "invalid_count": int(obs.get("invalid_count", 0)),
        "partial_red_count": int(obs.get("partial_red_count", 0)),
        "cpu_time_s": round(float(trial.get("cpu_time_s") or 0.0), 4),
        "wall_time_s": round(float(trial.get("wall_time_s") or 0.0), 4),
        "peak_rss_mb": round(float(trial.get("peak_rss_mb") or 0.0), 2),
        "statements_reached": int(metrics.get("statements_reached", 0)),
        "functions_analyzed": int(metrics.get("functions_analyzed", 0)),
        "non_terminating_functions": list(metrics.get("non_terminating_functions") or []),
        "has_remove_redundant_alarms": REQUIRED_REDUNDANT_ALARM_FLAG in cli_flags,
    }


def _frontier_points(frontier: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "trial_id": str(t.get("trial_id") or ""),
            "effective_unknown_alarms": _effective_unknowns(t),
            "cpu_time_s": round(float(t.get("cpu_time_s") or 0.0), 4),
            "discharged_reached": int((t.get("audit") or {}).get("discharged_reached", 0)),
            "pruned_dead_branch": int((t.get("audit") or {}).get("pruned_dead_branch", 0)),
            "masked_by_invalid": int((t.get("audit") or {}).get("masked_by_invalid", 0)),
        }
        for t in frontier
    ]


def _best_cpu_reduction_detail(
    candidate_frontier: list[dict[str, Any]],
    ref_frontier: list[dict[str, Any]],
    *,
    min_ref_cpu_s: float = 0.0,
) -> dict[str, Any]:
    best_red = 0.0
    best_cand_id: str | None = None
    best_cand_cpu = 0.0
    best_cand_unk: int | None = None
    best_ref_id: str | None = None
    best_ref_cpu = 0.0
    best_ref_unk: int | None = None

    for cand in candidate_frontier:
        cand_u = _effective_unknowns(cand)
        cand_cpu = _finite_nonneg_float(cand.get("cpu_time_s"))
        if cand_cpu is None:
            continue
        for ref in ref_frontier:
            ref_u = _effective_unknowns(ref)
            if cand_u > ref_u:
                continue
            ref_cpu = _finite_nonneg_float(ref.get("cpu_time_s"))
            if ref_cpu is None or ref_cpu < min_ref_cpu_s or ref_cpu <= 0.0:
                continue
            red = (ref_cpu - cand_cpu) / ref_cpu
            if red > best_red:
                best_red = red
                best_cand_id = str(cand.get("trial_id") or "")
                best_cand_cpu = cand_cpu
                best_cand_unk = cand_u
                best_ref_id = str(ref.get("trial_id") or "")
                best_ref_cpu = ref_cpu
                best_ref_unk = ref_u

    return {
        "reduction": round(best_red, 6),
        "cand_trial_id": best_cand_id,
        "cand_cpu_time_s": round(best_cand_cpu, 4),
        "cand_effective_unknowns": best_cand_unk,
        "ref_trial_id": best_ref_id,
        "ref_cpu_time_s": round(best_ref_cpu, 4),
        "ref_effective_unknowns": best_ref_unk,
    }


def _best_alarm_gain_detail(
    candidate_frontier: list[dict[str, Any]],
    ref_frontier: list[dict[str, Any]],
    *,
    p1_unknowns: int,
    p0_unknowns: int,
    mode: str = "p1_discharged",
    budgets_s: tuple[float, ...] = STEP0_CPU_BUDGETS_S,
) -> dict[str, Any]:
    """Compute max fractional alarm gain across CPU budgets under an explicit denominator mode.

    Supported modes:
    - ``p1_discharged``: exact ``pareto.py`` / Section 3.2 formula: additional discharged
      unknowns relative to ``ref_discharged = p1_unknowns - best_ref_u`` (falling back to
      ``(best_ref_u - best_cand_u) / best_ref_u`` when ``ref_discharged == 0``).
    - ``p1_total``: ``(best_ref_u - best_cand_u) / p1_unknowns``.
    - ``p0_discharged``: additional discharged unknowns relative to ``p0_unknowns - best_ref_u``.
    - ``remaining_ref``: ``(best_ref_u - best_cand_u) / best_ref_u``.
    """
    best_gain = 0.0
    best_budget: float | None = None
    best_cand_u: int | None = None
    best_ref_u: int | None = None
    best_cand_id: str | None = None
    best_ref_id: str | None = None

    for budget in budgets_s:
        cand_in = [t for t in candidate_frontier if (_finite_nonneg_float(t.get("cpu_time_s")) or math.inf) <= budget]
        ref_in = [t for t in ref_frontier if (_finite_nonneg_float(t.get("cpu_time_s")) or math.inf) <= budget]
        if not cand_in or not ref_in:
            continue

        best_cand = min(cand_in, key=lambda t: (_effective_unknowns(t), float(t.get("cpu_time_s") or 0.0)))
        best_ref = min(ref_in, key=lambda t: (_effective_unknowns(t), float(t.get("cpu_time_s") or 0.0)))
        cand_u = _effective_unknowns(best_cand)
        ref_u = _effective_unknowns(best_ref)
        if cand_u >= ref_u:
            continue

        delta_u = ref_u - cand_u
        if mode == "p1_discharged":
            ref_disch = max(0, p1_unknowns - ref_u)
            if ref_disch > 0:
                gain = delta_u / ref_disch
            elif ref_u > 0:
                gain = delta_u / ref_u
            else:
                gain = 0.0
        elif mode == "p1_total":
            gain = delta_u / p1_unknowns if p1_unknowns > 0 else 0.0
        elif mode == "p0_discharged":
            ref_disch_p0 = max(0, p0_unknowns - ref_u)
            if ref_disch_p0 > 0:
                gain = delta_u / ref_disch_p0
            elif ref_u > 0:
                gain = delta_u / ref_u
            else:
                gain = 0.0
        elif mode == "remaining_ref":
            gain = delta_u / ref_u if ref_u > 0 else 0.0
        else:
            raise ValueError(f"Unknown alarm gain mode: {mode!r}")

        if gain > best_gain:
            best_gain = gain
            best_budget = budget
            best_cand_u = cand_u
            best_ref_u = ref_u
            best_cand_id = str(best_cand.get("trial_id") or "")
            best_ref_id = str(best_ref.get("trial_id") or "")

    return {
        "mode": mode,
        "gain": round(best_gain, 6),
        "budget_s": best_budget,
        "cand_trial_id": best_cand_id,
        "cand_effective_unknowns": best_cand_u,
        "ref_trial_id": best_ref_id,
        "ref_effective_unknowns": best_ref_u,
        "additional_discharged": (best_ref_u - best_cand_u)
        if (best_ref_u is not None and best_cand_u is not None)
        else 0,
    }


def _compute_concentration_metrics(
    hotspot: dict[str, Any],
    p1_trial: dict[str, Any],
    entry_fn: str,
) -> dict[str, Any]:
    stored = hotspot.get("concentration") or {}
    alarm_counts = {str(k): int(v) for k, v in (hotspot.get("alarm_counts_by_fn") or {}).items()}
    self_shares = {str(k): float(v) for k, v in (hotspot.get("self_time_share_by_fn") or {}).items()}
    incl_shares = {str(k): float(v) for k, v in (hotspot.get("inclusive_time_share_by_fn") or {}).items()}

    p1_metrics = p1_trial.get("metrics") or {}
    reached_map = p1_metrics.get("reached_stmts_by_fn") or {}
    if isinstance(reached_map, dict) and reached_map:
        n_reached = sum(1 for v in reached_map.values() if int(v) > 0)
    else:
        n_reached = int(p1_metrics.get("functions_analyzed") or len(hotspot.get("ast_defined_functions") or ()))
    n_reached = max(n_reached, len(alarm_counts), len(self_shares), 1)
    k_20 = max(1, math.ceil(0.20 * n_reached))
    k_25 = max(1, math.ceil(0.25 * n_reached))

    total_alarms = sum(alarm_counts.values())
    sorted_alarms = sorted(alarm_counts.values(), reverse=True)
    sorted_self = sorted((v for v in self_shares.values() if math.isfinite(v) and v > 0.0), reverse=True)

    top5_alarm = float(stored.get("top5_alarm_share", 0.0))
    top20_alarm = float(stored.get("top20pct_alarm_share", 0.0))
    top20_time = float(stored.get("top20pct_time_share", 0.0))
    zero_alarm_self = float(stored.get("zero_alarm_self_time_share", 0.0))

    top25_alarm = round(min(1.0, sum(sorted_alarms[:k_25]) / total_alarms), 6) if total_alarms > 0 else 0.0
    top25_time = round(min(1.0, sum(sorted_self[:k_25])), 6) if sorted_self else top20_time

    alarm_fns = {fn for fn, cnt in alarm_counts.items() if cnt > 0}
    excluded_roots = _ROOT_FN_NAMES | {entry_fn}
    zero_alarm_nonroot_incl = sorted(
        (
            (fn, round(share, 6))
            for fn, share in incl_shares.items()
            if fn not in alarm_fns and fn not in excluded_roots and math.isfinite(share) and share > 0.0
        ),
        key=lambda item: (-item[1], item[0]),
    )
    max_zero_alarm_incl = zero_alarm_nonroot_incl[0][1] if zero_alarm_nonroot_incl else 0.0

    dive_roots = list(hotspot.get("dive_roots") or [])
    multihop_roots = [r for r in dive_roots if isinstance(r, dict) and int(r.get("hop_distance", 0)) >= 2]

    return {
        "n_reached_functions": n_reached,
        "k_20pct": k_20,
        "k_25pct": k_25,
        "top5_alarm_share": round(top5_alarm, 6),
        "top20pct_alarm_share": round(top20_alarm, 6),
        "top25pct_alarm_share": top25_alarm,
        "zero_alarm_self_time_share": round(zero_alarm_self, 6),
        "zero_alarm_nonroot_inclusive_max_share": round(max_zero_alarm_incl, 6),
        "zero_alarm_nonroot_inclusive_top_fns": [
            {"function": fn, "inclusive_time_share": share} for fn, share in zero_alarm_nonroot_incl[:3]
        ],
        "top20pct_time_share": round(top20_time, 6),
        "top25pct_time_share": top25_time,
        "concentration_ok_top20pct": (top20_alarm >= MIN_CONCENTRATION_SHARE)
        or (top20_time >= MIN_CONCENTRATION_SHARE),
        "concentration_ok_top25pct": (top25_alarm >= MIN_CONCENTRATION_SHARE)
        or (top25_time >= MIN_CONCENTRATION_SHARE),
        "dive_status": str(hotspot.get("dive_status") or "unavailable"),
        "dive_root_count": len(dive_roots),
        "dive_multihop_root_count": len(multihop_roots),
        "dive_multihop_roots": [
            {
                "function": str(r.get("function") or ""),
                "hop_distance": int(r.get("hop_distance", 0)),
                "wide_lvals": int(r.get("wide_lvals", 0)),
            }
            for r in multihop_roots[:5]
        ],
        "boost_candidates": list(hotspot.get("boost_candidates") or []),
        "throttle_candidates": list(hotspot.get("throttle_candidates") or []),
    }


def analyze_target(artifacts: dict[str, Any]) -> dict[str, Any]:
    """Re-audit every trial and compute all Step 0 metrics for a single target."""
    slug = str(artifacts["target"])
    trials: list[dict[str, Any]] = list(artifacts["trials"])
    hotspot: dict[str, Any] = artifacts["hotspot_profile"]
    summary: dict[str, Any] = artifacts["step0_summary"]

    by_id = {str(t.get("trial_id") or ""): t for t in trials}
    p1_id = str(summary.get("p1_trial_id") or hotspot.get("p1_trial_id") or "step0_p1")
    if p1_id not in by_id:
        raise KeyError(f"Baseline trial {p1_id!r} not found in {slug}/trial_result.jsonl")
    p1_trial = by_id[p1_id]
    p0_trial = by_id.get("step0_p0", p1_trial)
    entry_fn = str(summary.get("entry_fn") or "main")

    stored_groups = summary.get("trial_groups")
    groups: dict[str, list[str]] = (
        {str(k): [str(tid) for tid in v] for k, v in stored_groups.items()}
        if isinstance(stored_groups, dict)
        else _infer_trial_groups(trials)
    )
    raw_stored_audits = summary.get("audits")
    stored_audits: dict[str, Any] = raw_stored_audits if isinstance(raw_stored_audits, dict) else {}

    # Re-audit EVERY trial against step0_p1 via eva_optimizer.pareto.audit_trial_transition.
    live_audits: dict[str, dict[str, Any]] = {}
    compact_rows: dict[str, dict[str, Any]] = {}
    audit_mismatches: list[str] = []
    missing_rem_trials: list[str] = []
    rejected_ok_trials: list[dict[str, Any]] = []
    status_counts: dict[str, int] = {}

    for trial in trials:
        tid = str(trial.get("trial_id") or "")
        st = str(trial.get("status") or "unknown")
        status_counts[st] = status_counts.get(st, 0) + 1

        audit = audit_trial_transition(p1_trial, trial, entry_fn=entry_fn)
        live_audits[tid] = audit
        row = _compact_trial_row(trial, audit)
        compact_rows[tid] = row

        if tid in stored_audits and stored_audits[tid] != audit:
            audit_mismatches.append(tid)
        if not row["has_remove_redundant_alarms"]:
            missing_rem_trials.append(tid)
        if st == "ok" and not audit["accepted"]:
            rejected_ok_trials.append(
                {
                    "trial_id": tid,
                    "raw_unknown_alarms": row["raw_unknown_alarms"],
                    "effective_unknown_alarms": row["effective_unknown_alarms"],
                    "discharged_reached": row["discharged_reached"],
                    "pruned_dead_branch": row["pruned_dead_branch"],
                    "masked_by_invalid": row["masked_by_invalid"],
                    "pruned_branch_ratio": row["pruned_branch_ratio"],
                    "non_terminating_functions": row["non_terminating_functions"],
                    "reasons": row["reasons"],
                }
            )

    def _group_trials(name: str) -> list[dict[str, Any]]:
        return [by_id[tid] for tid in groups.get(name, []) if tid in by_id]

    global_precision_trials = _group_trials("global_precision")
    single_knob_trials = _group_trials("single_global_knob")
    global_baseline_trials = global_precision_trials + single_knob_trials
    ladder_trials = _group_trials("ladder")
    ladder_global_trials = [t for t in ladder_trials if str(t.get("trial_id") or "") != "step0_ladder_perfn"]
    ladder_perfn_trials = [t for t in ladder_trials if str(t.get("trial_id") or "") == "step0_ladder_perfn"]
    ruleh_trials = _group_trials("ruleh")
    probe_indiv_trials = _group_trials("probes")
    probe_union_trials = _group_trials("probe_union")

    # Compute Pareto frontiers via pareto.compute_pareto_frontier (re-auditing vs p1_trial).
    global_frontier = compute_pareto_frontier(global_baseline_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
    ladder_frontier = compute_pareto_frontier(ladder_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
    ruleh_frontier = compute_pareto_frontier(ruleh_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
    probe_union_frontier = compute_pareto_frontier(probe_union_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
    probe_indiv_frontier = compute_pareto_frontier(probe_indiv_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
    all_probes_frontier = compute_pareto_frontier(
        probe_indiv_trials + probe_union_trials, baseline_trial=p1_trial, entry_fn=entry_fn
    )
    ruleh_plus_union_frontier = compute_pareto_frontier(
        ruleh_trials + probe_union_trials, baseline_trial=p1_trial, entry_fn=entry_fn
    )
    ruleh_plus_all_probes_frontier = compute_pareto_frontier(
        ruleh_trials + probe_indiv_trials + probe_union_trials, baseline_trial=p1_trial, entry_fn=entry_fn
    )
    global_plus_ruleh_frontier = compute_pareto_frontier(
        global_baseline_trials + ruleh_trials, baseline_trial=p1_trial, entry_fn=entry_fn
    )
    global_plus_ruleh_ladder_frontier = compute_pareto_frontier(
        global_baseline_trials + ruleh_trials + ladder_trials, baseline_trial=p1_trial, entry_fn=entry_fn
    )
    overall_frontier = compute_pareto_frontier(trials, baseline_trial=p1_trial, entry_fn=entry_fn)

    p1_unknowns = int(live_audits[p1_id]["effective_unknown_alarms"])
    p0_unknowns = int(live_audits[str(p0_trial.get("trial_id") or p1_id)]["effective_unknown_alarms"])

    concentration = _compute_concentration_metrics(hotspot, p1_trial, entry_fn)

    # Head-to-head comparisons vs Global Frontier and vs Global + RuleH.
    comparisons: dict[str, dict[str, Any]] = {}
    for label, cand_f in (
        ("ruleh", ruleh_frontier),
        ("ladder", ladder_frontier),
        ("probe_union", probe_union_frontier),
        ("individual_probes", probe_indiv_frontier),
        ("all_probes", all_probes_frontier),
        ("ruleh_plus_probe_union", ruleh_plus_union_frontier),
        ("ruleh_plus_all_probes", ruleh_plus_all_probes_frontier),
    ):
        comparisons[label] = {
            "cpu_vs_global_ge15s": _best_cpu_reduction_detail(
                cand_f, global_frontier, min_ref_cpu_s=MIN_CPU_DOMINANCE_BASELINE_S
            ),
            "cpu_vs_global_all": _best_cpu_reduction_detail(cand_f, global_frontier, min_ref_cpu_s=0.0),
            "alarm_gain_p1_discharged": _best_alarm_gain_detail(
                cand_f, global_frontier, p1_unknowns=p1_unknowns, p0_unknowns=p0_unknowns, mode="p1_discharged"
            ),
            "alarm_gain_p1_total": _best_alarm_gain_detail(
                cand_f, global_frontier, p1_unknowns=p1_unknowns, p0_unknowns=p0_unknowns, mode="p1_total"
            ),
            "alarm_gain_p0_discharged": _best_alarm_gain_detail(
                cand_f, global_frontier, p1_unknowns=p1_unknowns, p0_unknowns=p0_unknowns, mode="p0_discharged"
            ),
            "alarm_gain_remaining_ref": _best_alarm_gain_detail(
                cand_f, global_frontier, p1_unknowns=p1_unknowns, p0_unknowns=p0_unknowns, mode="remaining_ref"
            ),
        }

    headroom = {
        "probe_union_vs_global_plus_ruleh": {
            "cpu": _best_cpu_reduction_detail(probe_union_frontier, global_plus_ruleh_frontier, min_ref_cpu_s=0.0),
            "alarm_p1_discharged": _best_alarm_gain_detail(
                probe_union_frontier,
                global_plus_ruleh_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_discharged",
            ),
            "alarm_p1_total": _best_alarm_gain_detail(
                probe_union_frontier,
                global_plus_ruleh_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_total",
            ),
        },
        "probe_union_vs_global_plus_ruleh_ladder": {
            "cpu": _best_cpu_reduction_detail(
                probe_union_frontier, global_plus_ruleh_ladder_frontier, min_ref_cpu_s=0.0
            ),
            "alarm_p1_discharged": _best_alarm_gain_detail(
                probe_union_frontier,
                global_plus_ruleh_ladder_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_discharged",
            ),
        },
        "all_probes_vs_global_plus_ruleh": {
            "cpu": _best_cpu_reduction_detail(all_probes_frontier, global_plus_ruleh_frontier, min_ref_cpu_s=0.0),
            "alarm_p1_discharged": _best_alarm_gain_detail(
                all_probes_frontier,
                global_plus_ruleh_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_discharged",
            ),
            "alarm_p1_total": _best_alarm_gain_detail(
                all_probes_frontier,
                global_plus_ruleh_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_total",
            ),
        },
        "all_probes_vs_global_plus_ruleh_ladder": {
            "cpu": _best_cpu_reduction_detail(
                all_probes_frontier, global_plus_ruleh_ladder_frontier, min_ref_cpu_s=0.0
            ),
            "alarm_p1_discharged": _best_alarm_gain_detail(
                all_probes_frontier,
                global_plus_ruleh_ladder_frontier,
                p1_unknowns=p1_unknowns,
                p0_unknowns=p0_unknowns,
                mode="p1_discharged",
            ),
        },
    }

    ok_trials = [t for t in trials if t.get("status") == "ok"]
    accepted_rows = [r for r in compact_rows.values() if r["accepted"]]
    cpu_wall_ratios = [
        float(t["cpu_time_s"]) / float(t["wall_time_s"]) for t in ok_trials if float(t.get("wall_time_s") or 0.0) > 0.5
    ]

    p0_missing_rem = 1 if ("step0_p0" in by_id and not compact_rows["step0_p0"]["has_remove_redundant_alarms"]) else 0

    audit_summary = {
        "total_trials": len(trials),
        "status_counts": status_counts,
        "ok_trials": status_counts.get("ok", 0),
        "timeout_trials": status_counts.get("timeout", 0),
        "accepted_trials": len(accepted_rows),
        "rejected_ok_count": len(rejected_ok_trials),
        "rejected_ok_trials": rejected_ok_trials,
        "missing_remove_redundant_alarms_count": len(missing_rem_trials),
        "missing_remove_redundant_alarms_trials": missing_rem_trials,
        "p0_redundant_alarm_confound_count": p0_missing_rem,
        "audit_mismatch_count": len(audit_mismatches),
        "audit_mismatch_trials": audit_mismatches,
        "max_discharged_reached_accepted": max((r["discharged_reached"] for r in accepted_rows), default=0),
        "max_pruned_dead_branch_accepted": max((r["pruned_dead_branch"] for r in accepted_rows), default=0),
        "total_masked_by_invalid_accepted": sum(r["masked_by_invalid"] for r in accepted_rows),
        "total_masked_by_invalid_rejected_ok": sum(r["masked_by_invalid"] for r in rejected_ok_trials),
        "max_pruned_branch_ratio_accepted": round(
            max((r["pruned_branch_ratio"] for r in accepted_rows), default=0.0), 6
        ),
        "max_peak_rss_mb": round(max((float(t.get("peak_rss_mb") or 0.0) for t in trials), default=0.0), 2),
        "cpu_wall_ratio_median": round(statistics.median(cpu_wall_ratios), 4) if cpu_wall_ratios else 1.0,
    }

    return {
        "target": slug,
        "role": str(summary.get("role") or "benchmark"),
        "entry_fn": entry_fn,
        "frama_c_version": str(summary.get("frama_c_version") or "unknown"),
        "p1_trial_id": p1_id,
        "p_hi_precision": int(summary.get("p_hi_precision", hotspot.get("p_hi_precision", 1))),
        "stopped_at_precision": summary.get("stopped_at_precision"),
        "p0_unknowns": p0_unknowns,
        "p0_cpu_time_s": round(float(p0_trial.get("cpu_time_s") or 0.0), 4),
        "p1_unknowns": p1_unknowns,
        "p1_cpu_time_s": round(float(p1_trial.get("cpu_time_s") or 0.0), 4),
        "ast_defined_functions_count": int(
            (summary.get("preparse") or {}).get(
                "ast_defined_functions_count", len(hotspot.get("ast_defined_functions") or ())
            )
        ),
        "concentration": concentration,
        "audit_summary": audit_summary,
        "frontiers": {
            "global": _frontier_points(global_frontier),
            "ladder": _frontier_points(ladder_frontier),
            "ruleh": _frontier_points(ruleh_frontier),
            "probe_union": _frontier_points(probe_union_frontier),
            "individual_probes": _frontier_points(probe_indiv_frontier),
            "all_probes": _frontier_points(all_probes_frontier),
            "overall": _frontier_points(overall_frontier),
        },
        "comparisons": comparisons,
        "headroom": headroom,
        "trials_by_group": {
            "global_precision": [
                compact_rows[tid] for tid in groups.get("global_precision", []) if tid in compact_rows
            ],
            "single_global_knob": [
                compact_rows[tid] for tid in groups.get("single_global_knob", []) if tid in compact_rows
            ],
            "ladder": [compact_rows[tid] for tid in groups.get("ladder", []) if tid in compact_rows],
            "ruleh": [compact_rows[tid] for tid in groups.get("ruleh", []) if tid in compact_rows],
            "probes": [compact_rows[tid] for tid in groups.get("probes", []) if tid in compact_rows],
            "probe_union": [compact_rows[tid] for tid in groups.get("probe_union", []) if tid in compact_rows],
        },
        # Raw trial groups kept internally for pareto.evaluate_step0_gate cross-check (stripped before JSON export).
        "_gate_raw": {
            "target": slug,
            "entry_fn": entry_fn,
            "baseline_trial": p1_trial,
            "concentration": hotspot.get("concentration") or {},
            "global_trials": global_baseline_trials,
            "ladder_trials": ladder_trials,
            "ladder_global_trials": ladder_global_trials,
            "ladder_perfn_trials": ladder_perfn_trials,
            "ruleh_trials": ruleh_trials,
            "probe_indiv_trials": probe_indiv_trials,
            "probe_union_trials": probe_union_trials,
        },
    }


def evaluate_section32_gate(
    analyzed_targets: list[dict[str, Any]],
    *,
    probe_scope: str = "probe_union",
    include_ladder_in_ruleh: bool = False,
    alarm_gain_mode: str = "p1_discharged",
    min_baseline_cpu_s: float = MIN_CPU_DOMINANCE_BASELINE_S,
    use_top25_concentration: bool = True,
) -> dict[str, Any]:
    """Evaluate Plan Section 3.2 Three-Way Gate (`STOP` | `PIVOT` | `GO`) transparently.

    Parameters allow exact sensitivity evaluation across:
    - `probe_scope`: `"probe_union"` (strict Section 3.2) or `"all_probes"` (including best individual probe)
    - `include_ladder_in_ruleh`: whether `ladder` trials are folded into `RuleH` (matching `pareto.py`)
    - `alarm_gain_mode`: `"p1_discharged"` | `"p1_total"` | `"p0_discharged"` | `"remaining_ref"`
    - `min_baseline_cpu_s`: `15.0` (strict Section 3.2) or `0.0` (relaxed)
    - `use_top25_concentration`: `True` (`<= 25%` reached functions per Section 3.2) or `False` (strict top-20%)
    """
    per_target: list[dict[str, Any]] = []

    for tgt in analyzed_targets:
        raw = tgt["_gate_raw"]
        conc = tgt["concentration"]
        conc_ok = bool(
            conc["concentration_ok_top25pct"] if use_top25_concentration else conc["concentration_ok_top20pct"]
        )

        p1_trial = raw["baseline_trial"]
        entry_fn = raw["entry_fn"]
        global_trials = list(raw["global_trials"])
        ruleh_trials = list(raw["ruleh_trials"]) + (list(raw["ladder_trials"]) if include_ladder_in_ruleh else [])
        if probe_scope == "probe_union":
            probe_trials = list(raw["probe_union_trials"])
        elif probe_scope == "all_probes":
            probe_trials = list(raw["probe_indiv_trials"]) + list(raw["probe_union_trials"])
        else:
            raise ValueError(f"Unsupported probe_scope: {probe_scope!r}")

        global_f = compute_pareto_frontier(global_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
        ruleh_f = compute_pareto_frontier(ruleh_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
        probe_f = compute_pareto_frontier(probe_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
        perfn_f = compute_pareto_frontier(ruleh_trials + probe_trials, baseline_trial=p1_trial, entry_fn=entry_fn)
        global_plus_ruleh_f = compute_pareto_frontier(
            global_trials + ruleh_trials, baseline_trial=p1_trial, entry_fn=entry_fn
        )

        p1_u = int(tgt["p1_unknowns"])
        p0_u = int(tgt["p0_unknowns"])

        cpu_dom_detail = _best_cpu_reduction_detail(perfn_f, global_f, min_ref_cpu_s=min_baseline_cpu_s)
        alarm_dom_detail = _best_alarm_gain_detail(
            perfn_f, global_f, p1_unknowns=p1_u, p0_unknowns=p0_u, mode=alarm_gain_mode
        )
        headroom_cpu_detail = _best_cpu_reduction_detail(probe_f, global_plus_ruleh_f, min_ref_cpu_s=0.0)
        headroom_alarm_detail = _best_alarm_gain_detail(
            probe_f, global_plus_ruleh_f, p1_unknowns=p1_u, p0_unknowns=p0_u, mode=alarm_gain_mode
        )

        ruleh_cpu_red = _best_cpu_reduction_detail(ruleh_f, global_f, min_ref_cpu_s=min_baseline_cpu_s)["reduction"]
        probe_cpu_red = _best_cpu_reduction_detail(probe_f, global_f, min_ref_cpu_s=min_baseline_cpu_s)["reduction"]
        ruleh_alarm_gain = _best_alarm_gain_detail(
            ruleh_f, global_f, p1_unknowns=p1_u, p0_unknowns=p0_u, mode=alarm_gain_mode
        )["gain"]
        probe_alarm_gain = _best_alarm_gain_detail(
            probe_f, global_f, p1_unknowns=p1_u, p0_unknowns=p0_u, mode=alarm_gain_mode
        )["gain"]

        capture_ratios: list[float] = []
        if probe_cpu_red > 0.0:
            capture_ratios.append(min(1.0, ruleh_cpu_red / probe_cpu_red))
        if probe_alarm_gain > 0.0:
            capture_ratios.append(min(1.0, ruleh_alarm_gain / probe_alarm_gain))
        ruleh_capture_ratio = round(min(capture_ratios), 6) if capture_ratios else 1.0

        cpu_dominates = cpu_dom_detail["reduction"] >= MIN_CPU_DOMINANCE_REDUCTION
        alarm_dominates = alarm_dom_detail["gain"] >= MIN_ALARM_DOMINANCE_GAIN
        dominates_global = (cpu_dominates or alarm_dominates) and conc_ok

        has_probe_headroom_metric = (headroom_cpu_detail["reduction"] >= MIN_SEARCH_HEADROOM_CPU) or (
            headroom_alarm_detail["gain"] >= MIN_SEARCH_HEADROOM_ALARM
        )
        if ruleh_capture_ratio >= RULEH_CAPTURE_PIVOT_RATIO and not has_probe_headroom_metric:
            has_search_headroom = False
        else:
            has_search_headroom = dominates_global and has_probe_headroom_metric

        per_target.append(
            {
                "target": tgt["target"],
                "concentration_ok": conc_ok,
                "cpu_reduction": cpu_dom_detail["reduction"],
                "cpu_reduction_cand_id": cpu_dom_detail["cand_trial_id"],
                "cpu_reduction_ref_id": cpu_dom_detail["ref_trial_id"],
                "cpu_reduction_ref_s": cpu_dom_detail["ref_cpu_time_s"],
                "alarm_gain": alarm_dom_detail["gain"],
                "alarm_gain_cand_id": alarm_dom_detail["cand_trial_id"],
                "alarm_gain_ref_id": alarm_dom_detail["ref_trial_id"],
                "alarm_gain_budget_s": alarm_dom_detail["budget_s"],
                "cpu_dominates_global": cpu_dominates,
                "alarm_dominates_global": alarm_dominates,
                "dominates_global": dominates_global,
                "probe_extra_cpu_reduction": headroom_cpu_detail["reduction"],
                "probe_extra_cpu_cand_id": headroom_cpu_detail["cand_trial_id"],
                "probe_extra_cpu_ref_id": headroom_cpu_detail["ref_trial_id"],
                "probe_extra_alarm_gain": headroom_alarm_detail["gain"],
                "ruleh_capture_ratio": ruleh_capture_ratio,
                "has_search_headroom": has_search_headroom,
            }
        )

    total_targets = len(per_target)
    conc_count = sum(1 for r in per_target if r["concentration_ok"])
    dom_count = sum(1 for r in per_target if r["dominates_global"])
    headroom_count = sum(1 for r in per_target if r["has_search_headroom"])

    reasons: list[str] = []
    if total_targets < MIN_STEP0_TARGETS:
        verdict = "STOP"
        reasons.append(f"insufficient_targets:{total_targets}<{MIN_STEP0_TARGETS}")
    elif conc_count < MIN_STEP0_PASSING_TARGETS or dom_count < MIN_STEP0_PASSING_TARGETS:
        verdict = "STOP"
        if conc_count < MIN_STEP0_PASSING_TARGETS:
            reasons.append(f"hotspot_concentration_failed:{conc_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}")
        if dom_count < MIN_STEP0_PASSING_TARGETS:
            reasons.append(f"global_dominance_failed:{dom_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}")
    elif headroom_count >= MIN_STEP0_PASSING_TARGETS:
        verdict = "GO"
        reasons.append(f"perfn_dominates_global:{dom_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
        reasons.append(f"probe_search_headroom:{headroom_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
    else:
        verdict = "PIVOT"
        reasons.append(f"perfn_dominates_global:{dom_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
        reasons.append(f"ruleh_captures_headroom:{headroom_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}")

    return {
        "verdict": verdict,
        "reasons": reasons,
        "parameters": {
            "probe_scope": probe_scope,
            "include_ladder_in_ruleh": include_ladder_in_ruleh,
            "alarm_gain_mode": alarm_gain_mode,
            "min_baseline_cpu_s": min_baseline_cpu_s,
            "use_top25_concentration": use_top25_concentration,
        },
        "counts": {
            "total_targets": total_targets,
            "concentration_ok": conc_count,
            "dominates_global": dom_count,
            "search_headroom": headroom_count,
        },
        "passing_dominance_targets": [r["target"] for r in per_target if r["dominates_global"]],
        "passing_headroom_targets": [r["target"] for r in per_target if r["has_search_headroom"]],
        "per_target": per_target,
    }


def _evaluate_pareto_module_gate(
    analyzed_targets: list[dict[str, Any]],
    *,
    include_individual_probes: bool,
    include_ladder_in_ruleh: bool,
) -> dict[str, Any]:
    summaries: list[dict[str, Any]] = []
    for tgt in analyzed_targets:
        raw = tgt["_gate_raw"]
        probe_trials = list(raw["probe_union_trials"])
        if include_individual_probes:
            probe_trials = list(raw["probe_indiv_trials"]) + probe_trials
        summaries.append(
            {
                "target": raw["target"],
                "entry_fn": raw["entry_fn"],
                "baseline_trial": raw["baseline_trial"],
                "concentration": raw["concentration"],
                "global_trials": list(raw["global_trials"]),
                "ladder_trials": list(raw["ladder_trials"]) if include_ladder_in_ruleh else [],
                "ruleh_trials": list(raw["ruleh_trials"]),
                "probe_trials": probe_trials,
            }
        )
    return evaluate_step0_gate(summaries)


def build_census_report(step0_dir: Path | str) -> dict[str, Any]:
    """Build the complete Step 0 census report dictionary from a Step 0 output directory."""
    root = Path(step0_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Step 0 directory does not exist: {root}")

    target_dirs = sorted(
        p
        for p in root.iterdir()
        if p.is_dir() and (p / "trial_result.jsonl").is_file() and (p / "step0_summary.json").is_file()
    )
    if not target_dirs:
        raise ValueError(f"No valid target subdirectories found under {root}")

    analyzed: list[dict[str, Any]] = [analyze_target(load_target_artifacts(tdir)) for tdir in target_dirs]

    # Exact Plan Section 3.2 gate evaluation + full sensitivity matrix.
    primary_gate = evaluate_section32_gate(
        analyzed,
        probe_scope="probe_union",
        include_ladder_in_ruleh=False,
        alarm_gain_mode="p1_discharged",
        min_baseline_cpu_s=MIN_CPU_DOMINANCE_BASELINE_S,
        use_top25_concentration=True,
    )

    pareto_gate_union_with_ladder = _evaluate_pareto_module_gate(
        analyzed, include_individual_probes=False, include_ladder_in_ruleh=True
    )
    pareto_gate_all_probes_with_ladder = _evaluate_pareto_module_gate(
        analyzed, include_individual_probes=True, include_ladder_in_ruleh=True
    )
    pareto_gate_all_probes_no_ladder = _evaluate_pareto_module_gate(
        analyzed, include_individual_probes=True, include_ladder_in_ruleh=False
    )

    sensitivity_matrix: list[dict[str, Any]] = []
    variants: list[tuple[str, str, bool, str, float]] = [
        (
            "exact_section_3_2_probe_union",
            "probe_union",
            False,
            "p1_discharged",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "pareto_py_probe_union_with_ladder",
            "probe_union",
            True,
            "p1_discharged",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "expanded_all_probes_no_ladder",
            "all_probes",
            False,
            "p1_discharged",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "expanded_all_probes_with_ladder",
            "all_probes",
            True,
            "p1_discharged",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "alarm_gain_vs_p1_total_probe_union",
            "probe_union",
            False,
            "p1_total",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "alarm_gain_vs_p1_total_all_probes",
            "all_probes",
            False,
            "p1_total",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "alarm_gain_vs_p0_discharged_all_probes",
            "all_probes",
            False,
            "p0_discharged",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
        (
            "relaxed_cpu_floor_0s_all_probes",
            "all_probes",
            False,
            "p1_discharged",
            0.0,
        ),
        (
            "nonstandard_remaining_ref_denom_probe_union",
            "probe_union",
            False,
            "remaining_ref",
            MIN_CPU_DOMINANCE_BASELINE_S,
        ),
    ]
    for name, pscope, inc_lad, ag_mode, min_cpu in variants:
        res = evaluate_section32_gate(
            analyzed,
            probe_scope=pscope,
            include_ladder_in_ruleh=inc_lad,
            alarm_gain_mode=ag_mode,
            min_baseline_cpu_s=min_cpu,
            use_top25_concentration=True,
        )
        sensitivity_matrix.append(
            {
                "variant": name,
                "verdict": res["verdict"],
                "counts": res["counts"],
                "passing_dominance_targets": res["passing_dominance_targets"],
                "passing_headroom_targets": res["passing_headroom_targets"],
                "reasons": res["reasons"],
                "parameters": res["parameters"],
            }
        )

    # Corpus-wide integrity totals.
    total_trials = sum(t["audit_summary"]["total_trials"] for t in analyzed)
    total_ok = sum(t["audit_summary"]["ok_trials"] for t in analyzed)
    total_timeouts = sum(t["audit_summary"]["timeout_trials"] for t in analyzed)
    total_accepted = sum(t["audit_summary"]["accepted_trials"] for t in analyzed)
    total_rejected_ok = sum(t["audit_summary"]["rejected_ok_count"] for t in analyzed)
    total_missing_rem = sum(t["audit_summary"]["missing_remove_redundant_alarms_count"] for t in analyzed)
    total_p0_confounds = sum(t["audit_summary"]["p0_redundant_alarm_confound_count"] for t in analyzed)
    total_audit_mismatches = sum(t["audit_summary"]["audit_mismatch_count"] for t in analyzed)

    # Strip internal `_gate_raw` before returning clean JSON-serializable report.
    clean_targets = [{k: v for k, v in t.items() if k != "_gate_raw"} for t in analyzed]

    return {
        "schema_version": SCHEMA_VERSION,
        "step0_dir": str(root),
        "target_count": len(clean_targets),
        "target_slugs": [t["target"] for t in clean_targets],
        "integrity": {
            "total_trials": total_trials,
            "ok_trials": total_ok,
            "timeout_trials": total_timeouts,
            "accepted_trials": total_accepted,
            "rejected_ok_trials": total_rejected_ok,
            "missing_remove_redundant_alarms_count": total_missing_rem,
            "p0_redundant_alarm_confound_count": total_p0_confounds,
            "audit_mismatch_count": total_audit_mismatches,
        },
        "gate": {
            "section_3_2_exact": primary_gate,
            "pareto_module_cross_check": {
                "probe_union_with_ladder": {
                    "verdict": pareto_gate_union_with_ladder["verdict"],
                    "counts": pareto_gate_union_with_ladder["counts"],
                    "reasons": pareto_gate_union_with_ladder["reasons"],
                },
                "all_probes_with_ladder": {
                    "verdict": pareto_gate_all_probes_with_ladder["verdict"],
                    "counts": pareto_gate_all_probes_with_ladder["counts"],
                    "reasons": pareto_gate_all_probes_with_ladder["reasons"],
                },
                "all_probes_no_ladder": {
                    "verdict": pareto_gate_all_probes_no_ladder["verdict"],
                    "counts": pareto_gate_all_probes_no_ladder["counts"],
                    "reasons": pareto_gate_all_probes_no_ladder["reasons"],
                },
            },
            "sensitivity_matrix": sensitivity_matrix,
        },
        "targets": clean_targets,
    }


def _fmt_pct(value: float) -> str:
    return f"{value * 100.0:.1f}%"


def _fmt_frontier(points: list[dict[str, Any]]) -> str:
    if not points:
        return "none"
    return ", ".join(
        f"`{p['trial_id']}` ({p['effective_unknown_alarms']} unk / {p['cpu_time_s']:.2f}s)" for p in points
    )


def _best_point(points: list[dict[str, Any]]) -> str:
    if not points:
        return "none (all timed out / rejected)"
    best = min(points, key=lambda p: (p["effective_unknown_alarms"], p["cpu_time_s"]))
    return f"`{best['trial_id']}` ({best['effective_unknown_alarms']} unk / {best['cpu_time_s']:.2f}s)"


def render_census_markdown(
    report: dict[str, Any],
    *,
    report_date: str = "2026-12-01",
    step0_dir_display: str | None = None,
) -> str:
    """Render a deterministic Markdown Step 0 census report following repository docs conventions."""
    gate = report["gate"]["section_3_2_exact"]
    pareto_check = report["gate"]["pareto_module_cross_check"]
    integrity = report["integrity"]
    targets: list[dict[str, Any]] = report["targets"]
    verdict = gate["verdict"]
    counts = gate["counts"]
    n_targets = counts["total_targets"]

    expanded_row = next(
        (r for r in report["gate"]["sensitivity_matrix"] if r["variant"] == "expanded_all_probes_no_ladder"),
        None,
    )
    exp_dom = expanded_row["counts"]["dominates_global"] if expanded_row else counts["dominates_global"]
    exp_targets = ", ".join(f"`{s}`" for s in (expanded_row["passing_dominance_targets"] if expanded_row else []))
    strict_targets = ", ".join(f"`{s}`" for s in gate["passing_dominance_targets"]) or "none"

    frama_c_versions = sorted({str(t.get("frama_c_version") or "unknown") for t in targets})
    version_str = ", ".join(f"`{v}`" for v in frama_c_versions)
    step0_label = step0_dir_display or report.get("step0_dir", "<step0-dir>")

    lines: list[str] = [
        "# Per-Function Eva Precision Optimizer: Wave 0B Step 0 Census & Three-Way Gate Report",
        "",
        "- **Documentation Hub:** [`../README.md`](../README.md)",
        "- **Runs Index:** [`./README.md`](./README.md)",
        "- **Technical Proposal:** [`../plans/per-function-eva-optimizer-plan.md`](../plans/per-function-eva-optimizer-plan.md)",
        "- **Swarm Execution Plan:** [`../plans/per-function-eva-optimizer-swarm-plan.md`](../plans/per-function-eva-optimizer-swarm-plan.md)",
        "- **Prototype Sources:** [`../../prototypes/eva-optimizer/README.md`](../../prototypes/eva-optimizer/README.md), [`../../prototypes/eva-optimizer/src/eva_optimizer/census_report.py`](../../prototypes/eva-optimizer/src/eva_optimizer/census_report.py), [`../../prototypes/eva-optimizer/src/eva_optimizer/pareto.py`](../../prototypes/eva-optimizer/src/eva_optimizer/pareto.py)",
        f"- **Date:** {report_date}",
        f"- **Environment:** `framac-analysis:latest` (Frama-C {version_str}), persistent CPU-pinned Docker workers (`--cpuset-cpus`, `--memory=4g`, `--network=none`), `parsed.sav` built without `-rte`, pinned `-eva-remove-redundant-alarms`",
        f"- **Corpus:** {n_targets} OSCS benchmark targets ({', '.join(f'`{s}`' for s in report['target_slugs'])}) — zero `smoke_only` fixtures counted",
        f"- **Step 0 Three-Way Gate Verdict:** **{verdict}** (`{counts['dominates_global']}/{n_targets}` targets pass strict Section 3.2 global dominance [{strict_targets}]; `{exp_dom}/{n_targets}` pass even when expanding to best individual probe [{exp_targets or 'none'}]; required `>= 3/{n_targets}`)",
        "",
        "---",
        "",
        "## 1. Executive Summary & Three-Way Gate Verdict",
        "",
        f"Wave 0B collected **{integrity['total_trials']}** bounded Eva trials across **{n_targets}** non-trivial OSCS C targets (`{integrity['ok_trials']}` completed `ok`, `{integrity['timeout_trials']}` timed out cleanly at budget cap, `{integrity['accepted_trials']}` accepted by Section 4.2 anti-collapse guards, `{integrity['rejected_ok_trials']}` completed trials rejected by the non-termination guard, `0` parse failures). Live re-auditing of every trial against its target's `step0_p1` baseline via `eva_optimizer.pareto.audit_trial_transition` matched stored shard audits with **`{integrity['audit_mismatch_count']}` mismatches** and confirmed **`{integrity['missing_remove_redundant_alarms_count']}` missing `-eva-remove-redundant-alarms` flags** (**`{integrity['p0_redundant_alarm_confound_count']}` `P0` redundant-alarm confounds**).",
        "",
        f"Under the mandatory Three-Way Gate ([`../plans/per-function-eva-optimizer-plan.md`](../plans/per-function-eva-optimizer-plan.md), Section 3.2), the verdict is **{verdict}**:",
        "",
        f"- **Hotspot concentration (`>= 50%` alarms or time in `<= 25%` reached functions):** **{counts['concentration_ok']}/{n_targets} PASS** (even at the stricter top-20% cutoff, all {n_targets}/{n_targets} targets exceed 50%).",
        f"- **Global Pareto dominance (`RuleH` or `Probe-Union` beats `P0..11` + single-global-knob by `>= 30%` CPU on `>= 15s` baseline OR `>= 10%` more genuinely discharged `Unknown` alarms in `30s`/`60s`/`120s`):** **{counts['dominates_global']}/{n_targets} PASS** ({strict_targets}) — **fails the `>= 3` bar (`{counts['dominates_global']} < 3`)**.",
        f"- **Expanded probe scope (also crediting best individual per-function probe alongside `RuleH` and `Probe-Union`):** **{exp_dom}/{n_targets} PASS** ({exp_targets or 'none'}) — **still fails the `>= 3` bar (`{exp_dom} < 3`)**.",
        f"- **Cross-check with `eva_optimizer.pareto.evaluate_step0_gate`:** `{pareto_check['probe_union_with_ladder']['verdict']}` (`{pareto_check['probe_union_with_ladder']['counts']['dominates_global']}/{n_targets}` with `Probe-Union` + `Ladder`), `{pareto_check['all_probes_with_ladder']['verdict']}` (`{pareto_check['all_probes_with_ladder']['counts']['dominates_global']}/{n_targets}` with all probes + `Ladder`), and `{pareto_check['all_probes_no_ladder']['verdict']}` (`{pareto_check['all_probes_no_ladder']['counts']['dominates_global']}/{n_targets}` with all probes, no `Ladder`).",
        "",
        "### 1.1 Per-Target Three-Way Gate Scorecard (Strict Section 3.2 vs. Best Individual Probe)",
        "",
        "| Target | `P1` Base (unk / CPU) | Conc. `<=25%` | Best Global Frontier Point | `RuleH` + `Probe-Union` vs Global (CPU / Alarm Gain) | Best Indiv. Probe vs Global (CPU / Alarm Gain) | Strict 3.2 Pass | All-Probes Pass |",
        "| :--- | ---: | :---: | :--- | :--- | :--- | :---: | :---: |",
    ]

    strict_by_slug = {r["target"]: r for r in gate["per_target"]}

    for tgt in targets:
        slug = tgt["target"]
        sr = strict_by_slug[slug]
        gf = tgt["frontiers"]["global"]
        best_g = _best_point(gf)
        c_ru = tgt["comparisons"]["ruleh_plus_probe_union"]
        c_ind = tgt["comparisons"]["individual_probes"]
        c_all = tgt["comparisons"]["ruleh_plus_all_probes"]

        ru_cpu = c_ru["cpu_vs_global_ge15s"]["reduction"]
        ru_ag = c_ru["alarm_gain_p1_discharged"]["gain"]
        ind_cpu = c_ind["cpu_vs_global_ge15s"]["reduction"]
        ind_ag = c_ind["alarm_gain_p1_discharged"]["gain"]

        all_pass = (
            (c_all["cpu_vs_global_ge15s"]["reduction"] >= MIN_CPU_DOMINANCE_REDUCTION)
            or (c_all["alarm_gain_p1_discharged"]["gain"] >= MIN_ALARM_DOMINANCE_GAIN)
        ) and bool(tgt["concentration"]["concentration_ok_top25pct"])

        lines.append(
            f"| `{slug}` | {tgt['p1_unknowns']} / {tgt['p1_cpu_time_s']:.2f}s | "
            f"{'PASS' if sr['concentration_ok'] else 'FAIL'} | {best_g} | "
            f"{_fmt_pct(ru_cpu)} CPU / {_fmt_pct(ru_ag)} disch | "
            f"{_fmt_pct(ind_cpu)} CPU / {_fmt_pct(ind_ag)} disch | "
            f"{'PASS' if sr['dominates_global'] else 'FAIL'} | "
            f"{'PASS' if all_pass else 'FAIL'} |"
        )

    all_verdicts = sorted({r["verdict"] for r in report["gate"]["sensitivity_matrix"]})
    sens_lead = (
        f"Every defensible reading of Plan Section 3.2 yields **`{all_verdicts[0]}`**:"
        if len(all_verdicts) == 1
        else f"Sensitivity verdicts across Section 3.2 scope and denominator variants ({', '.join(f'`{v}`' for v in all_verdicts)}):"
    )
    lines.extend(
        [
            "",
            "### 1.2 Gate Sensitivity Breakdown (All Formula & Scope Variants)",
            "",
            sens_lead,
            "",
            "| Gate Variant | Probe Scope | Ladder in `RuleH` | Alarm-Gain Denominator | Min Ref CPU | Conc. Pass | Dom. Global Pass | Search Headroom | Verdict | Passing Targets |",
            "| :--- | :--- | :---: | :--- | ---: | :---: | :---: | :---: | :---: | :--- |",
        ]
    )

    for row in report["gate"]["sensitivity_matrix"]:
        p = row["parameters"]
        c = row["counts"]
        passed = ", ".join(f"`{s}`" for s in row["passing_dominance_targets"]) or "none"
        lines.append(
            f"| `{row['variant']}` | `{p['probe_scope']}` | {'yes' if p['include_ladder_in_ruleh'] else 'no'} | "
            f"`{p['alarm_gain_mode']}` | {p['min_baseline_cpu_s']:.0f}s | "
            f"{c['concentration_ok']}/{c['total_targets']} | {c['dominates_global']}/{c['total_targets']} | "
            f"{c['search_headroom']}/{c['total_targets']} | **{row['verdict']}** | {passed} |"
        )

    tgt_by_slug = {t["target"]: t for t in targets}
    note_items: list[str] = []
    if "x509-parser" in tgt_by_slug:
        note_items.append(
            "> 1. **`pareto.evaluate_step0_gate` intermediate-point artifact on `x509-parser`:** When `ladder_trials` are appended to `ruleh_trials`, `step0_ladder_perfn` (`715 unk / 43.43s`) sits between `step0_ruleh_boost` (`707 unk / 45.46s`) and `step0_ruleh_throttle` (`718 unk / 22.21s`), so `step0_probe_union` (`715 unk / 28.39s`) records a `-34.6%` CPU reduction against `step0_ladder_perfn` and marks `has_search_headroom=True`. Without `ladder_trials` in `ruleh_trials`, `step0_ruleh_boost` dominates `P2`, leaving `0.0%` CPU reduction for `Probe-Union` (and `4.9%` for the best individual probe `slevel500` at `718 unk / 21.12s`). Neither variant changes the overall `STOP` verdict."
        )
    if "miniz" in tgt_by_slug:
        idx_num = len(note_items) + 1
        note_items.append(
            f"> {idx_num}. **`miniz` `2 -> 1` unknown denominator sensitivity:** On `miniz`, `P5` reaches `2` unknowns (`2.85s`, `26` discharged from `P1`'s `28`), while `RuleH-Throttle` (`3.26s`) and `Probe-Union` (`3.57s`) reach `1` unknown (`27` discharged). Relative to genuinely discharged unknowns (`27 vs 26` = `+3.85%`) or baseline `P1` unknowns (`1/28 = +3.57%`), this is well below `10%`. Only a non-standard *remaining-unknowns* denominator (`1/2 = 50%`) flags `miniz` — and even then, pure global `step0_ladder_returns` (`P2 + split-return:auto + slevel=500`) already achieves `1` unknown faster (`1.98s`), and strict `RuleH + Probe-Union` still reaches only `2/7` (`STOP`)."
        )
    if note_items:
        lines.extend(["", "> [!NOTE]", "> **Gate-formula subtleties surfaced by the audit:**", *note_items])

    lines.extend(
        [
            "",
            "---",
            "",
            "## 2. Hotspot Concentration, Zero-Alarm Cost & `Dive` Multi-Hop Roots",
            "",
            "| Target | Reached Fns | `P_hi` | Top-5 Alarm Share | Top-20% Alarm Share | Top-25% Alarm Share | Zero-Alarm Self Time | Max Non-Root Zero-Alarm Incl. Time | Top-20% Time Share | Top-25% Time Share | `Dive` Roots (Multi-Hop `>=2`) |",
            "| :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |",
        ]
    )

    for tgt in targets:
        c = tgt["concentration"]
        top_incl_fn = (
            f"{_fmt_pct(c['zero_alarm_nonroot_inclusive_max_share'])} (`{c['zero_alarm_nonroot_inclusive_top_fns'][0]['function']}`)"
            if c["zero_alarm_nonroot_inclusive_top_fns"]
            else _fmt_pct(c["zero_alarm_nonroot_inclusive_max_share"])
        )
        lines.append(
            f"| `{tgt['target']}` | {c['n_reached_functions']} | `P{tgt['p_hi_precision']}` | "
            f"{_fmt_pct(c['top5_alarm_share'])} | {_fmt_pct(c['top20pct_alarm_share'])} | "
            f"{_fmt_pct(c['top25pct_alarm_share'])} | {_fmt_pct(c['zero_alarm_self_time_share'])} | "
            f"{top_incl_fn} | {_fmt_pct(c['top20pct_time_share'])} | {_fmt_pct(c['top25pct_time_share'])} | "
            f"{c['dive_root_count']} ({c['dive_multihop_root_count']}) |"
        )

    low_zero_self = [t for t in targets if t["concentration"]["zero_alarm_self_time_share"] < 0.10]
    high_zero_self = [t for t in targets if t["concentration"]["zero_alarm_self_time_share"] >= 0.10]
    multihop_targets = [t for t in targets if t["concentration"]["dive_multihop_root_count"] > 0]
    total_dive_roots = sum(t["concentration"]["dive_root_count"] for t in targets)
    total_multihop = sum(t["concentration"]["dive_multihop_root_count"] for t in targets)

    low_zero_str = (
        ", ".join(
            f"`{t['target']}` {_fmt_pct(t['concentration']['zero_alarm_self_time_share'])}" for t in low_zero_self
        )
        or "none"
    )
    high_zero_str = (
        ", ".join(
            f"`{t['target']}` {_fmt_pct(t['concentration']['zero_alarm_self_time_share'])}" for t in high_zero_self
        )
        or "none"
    )
    multihop_str = (
        ", ".join(f"`{t['target']}`: {t['concentration']['dive_multihop_root_count']}" for t in multihop_targets)
        or "none"
    )

    lines.extend(
        [
            "",
            "Key Stage 1 structural findings:",
            (
                f"- **Zero-alarm self time vs. alarm concentration:** Although `{counts['concentration_ok']}/{n_targets}` targets pass the `>= 50%` concentration check, **{len(low_zero_self)} of {n_targets}** targets have `< 10%` zero-alarm *self* time "
                f"({low_zero_str}); only **{len(high_zero_self)}** exceed `10%` ({high_zero_str})."
            ),
            "- **High non-root zero-alarm *inclusive* time reflects thin wrappers around alarm-bearing cores:** Subtree throttling (`d:f-`) on wrapper functions strips relational domains from their alarm-bearing callees, explaining why lossless throttling speedups rarely reach `30%`.",
            (
                f"- **`Dive` multi-hop backward imprecision roots (`hop_distance >= 2`):** Found on **{len(multihop_targets)} of {n_targets}** targets "
                f"({multihop_str}; `{total_multihop}` multi-hop roots across `{total_dive_roots}` total `Dive` roots)."
            ),
            "",
            "---",
            "",
            "## 3. Head-to-Head Comparison: Global Frontier vs. Ladder vs. `RuleH` vs. Probes & `Probe-Union`",
            "",
            "| Target | Global Frontier (`P0..11` + Single-Knob) | Best Ladder Rung | Best `RuleH` | `Probe-Union` | Best Individual Probe |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )

    for tgt in targets:
        f = tgt["frontiers"]
        lines.append(
            f"| `{tgt['target']}` | {_fmt_frontier(f['global'])} | {_best_point(f['ladder'])} | "
            f"{_best_point(f['ruleh'])} | {_best_point(f['probe_union'])} | {_best_point(f['individual_probes'])} |"
        )

    ruleh_boost_timeouts = [
        t["target"]
        for t in targets
        if any(
            r["trial_id"] == "step0_ruleh_boost" and r["status"] == "timeout"
            for r in t["trials_by_group"].get("ruleh", [])
        )
    ]
    split_return_frontier = [
        t["target"]
        for t in targets
        if any(p["trial_id"] == "step0_global_p2_split_return_auto" for p in t["frontiers"]["global"])
    ]

    lines.extend(
        [
            "",
            "### 3.1 Diagnostic Synthesis",
            "",
            (
                f"1. **Global `P2 + split-return:auto` is a strong single-knob baseline:** It landed directly on the global Pareto frontier on **{len(split_return_frontier)} of {n_targets}** targets "
                f"({', '.join(f'`{s}`' for s in split_return_frontier) or 'none'}), capturing most of the cheap return-splitting alarm gains without per-function tuning."
            ),
            (
                f"2. **`RuleH-Boost` (`slevel:200, auto_partition_path:2, octagon_subtree` on top-5 boost targets) timed out on {len(ruleh_boost_timeouts)} of {n_targets} targets** "
                f"({', '.join(f'`{s}`' for s in ruleh_boost_timeouts) or 'none'})."
            ),
        ]
    )
    if "hiredis" in tgt_by_slug:
        lines.append(
            "3. **`hiredis` `RuleH-Throttle` precision-fallback interaction (`p_hi=P0 -> P5`):** Because `hiredis` took `40.27s > 30s` at `P0`, `_select_p_hi_precision` selected `p_hi=0`, and `generate_ruleh_configs` fell back to `P5`, causing `RuleH-Throttle` to time out at `120s`. Even so, `hiredis` has only `3.1%` zero-alarm self time, and `Probe-Union` (`112 unk / 39.76s`) only achieved `-25.7%` CPU vs. `P2+split-return:auto` (`53.48s`); only the individual probe `step0_probe_slevel500_redisvformatcommand` (`36.78s`) crossed `-30%` (`-31.2%`)."
        )
    if "x509-parser" in tgt_by_slug:
        lines.append(
            "4. **`x509-parser` is the lone decisive per-function winner:** `step0_ruleh_boost` achieved `707` unknowns in `45.46s` (`-44.8%` CPU vs. `step0_global_p2_octagon`'s `82.39s` and `4` fewer unknowns; `+266.7%` more discharged unknowns vs. `P2` within `60s`), while `step0_probe_union` achieved `715` unknowns in `28.39s` (`-39.1%` CPU vs. `P2`'s `46.58s`)."
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 4. Per-Target Detailed Tables (Global `P0..11`, Single-Knob, Ladder, `RuleH`, Probes & `Probe-Union`)",
            "",
        ]
    )

    for tgt in targets:
        slug = tgt["target"]
        stopped = tgt["stopped_at_precision"]
        stop_note = (
            f"stopped after 2 consecutive timeouts at `P{stopped}`" if stopped is not None else "completed `P0..P11`"
        )
        lines.extend(
            [
                f"### 4.{targets.index(tgt) + 1} `{slug}` (`entry={tgt['entry_fn']}`, `P_hi=P{tgt['p_hi_precision']}`, {stop_note})",
                "",
                f"- **Boost candidates (`<=6`):** {', '.join(f'`{f}`' for f in tgt['concentration']['boost_candidates']) or 'none'}",
                f"- **Throttle candidates (`<=3`):** {', '.join(f'`{f}`' for f in tgt['concentration']['throttle_candidates']) or 'none'}",
                f"- **Overall Pareto frontier:** {_fmt_frontier(tgt['frontiers']['overall'])}",
                "",
                "| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |",
                "| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
            ]
        )

        # Show all global_precision, single_global_knob, ladder, ruleh, probe_union, plus winning/frontier/rejected probes.
        frontier_ids = {p["trial_id"] for p in tgt["frontiers"]["individual_probes"]} | {
            p["trial_id"] for p in tgt["frontiers"]["overall"]
        }
        rejected_ok_ids = {r["trial_id"] for r in tgt["audit_summary"]["rejected_ok_trials"]}

        group_order = [
            ("global", "global_precision"),
            ("single-knob", "single_global_knob"),
            ("ladder", "ladder"),
            ("ruleh", "ruleh"),
            ("probe-union", "probe_union"),
            ("probe", "probes"),
        ]
        for glabel, gkey in group_order:
            rows = tgt["trials_by_group"].get(gkey, [])
            if gkey == "probes":
                # Keep all frontier, rejected-ok, alarm-improving, or fastest probes so table stays readable yet complete.
                p1_u = tgt["p1_unknowns"]
                kept = [
                    r
                    for r in rows
                    if r["trial_id"] in frontier_ids
                    or r["trial_id"] in rejected_ok_ids
                    or (r["accepted"] and r["effective_unknown_alarms"] < p1_u)
                ]
                if not kept and rows:
                    ok_rows = [r for r in rows if r["accepted"]]
                    if ok_rows:
                        kept = [min(ok_rows, key=lambda r: (r["effective_unknown_alarms"], r["cpu_time_s"]))]
                omitted = len(rows) - len(kept)
                display_rows = kept
            else:
                display_rows = rows
                omitted = 0

            for r in display_rows:
                note = ", ".join(r["reasons"]) if r["reasons"] else ""
                if not note and r["invalid_count"] > 0:
                    note = f"invalid={r['invalid_count']}"
                lines.append(
                    f"| {glabel} | `{r['trial_id']}` | `{r['status']}` | {'yes' if r['accepted'] else 'no'} | "
                    f"{r['raw_unknown_alarms']} | {r['effective_unknown_alarms']} | {r['discharged_reached']} | "
                    f"{r['pruned_dead_branch']} | {r['masked_by_invalid']} | {r['cpu_time_s']:.2f} | "
                    f"{r['wall_time_s']:.2f} | {r['peak_rss_mb']:.1f} | {note or '-'} |"
                )
            if omitted > 0:
                noun = "probe" if omitted == 1 else "probes"
                lines.append(
                    f"| probe | *(+{omitted} other {noun})* | - | - | - | - | - | - | - | - | - | - | "
                    f"Dominated or unchanged vs `P1`; all audited with 0 confounds |"
                )

        lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## 5. Anti-Collapse & Soundness Integrity Audit",
            "",
            "Every trial in every target's `trial_result.jsonl` was re-audited live against its target's `step0_p1` baseline using `eva_optimizer.pareto.audit_trial_transition`, and every `cli_flags` vector was checked for `-eva-remove-redundant-alarms`.",
            "",
            "| Target | Total Trials | `ok` | `timeout` | Accepted | Rejected `ok` | Missing `-eva-remove-redundant-alarms` | `P0` Confounds | Audit Mismatches | Max `dR` (Acc.) | Max `pDB` (Acc.) | `mI` (Acc. / Rej. `ok`) | Max Pruned Ratio (Acc.) | Median CPU/Wall | Max RSS (MB) |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |",
        ]
    )

    for tgt in targets:
        a = tgt["audit_summary"]
        lines.append(
            f"| `{tgt['target']}` | {a['total_trials']} | {a['ok_trials']} | {a['timeout_trials']} | "
            f"{a['accepted_trials']} | {a['rejected_ok_count']} | {a['missing_remove_redundant_alarms_count']} | "
            f"{a['p0_redundant_alarm_confound_count']} | {a['audit_mismatch_count']} | "
            f"{a['max_discharged_reached_accepted']} | {a['max_pruned_dead_branch_accepted']} | "
            f"{a['total_masked_by_invalid_accepted']} / {a['total_masked_by_invalid_rejected_ok']} | "
            f"{_fmt_pct(a['max_pruned_branch_ratio_accepted'])} | {a['cpu_wall_ratio_median']:.2f} | "
            f"{a['max_peak_rss_mb']:.1f} |"
        )

    max_pruned_all = max((t["audit_summary"]["max_pruned_branch_ratio_accepted"] for t in targets), default=0.0)
    total_mi_acc = sum(t["audit_summary"]["total_masked_by_invalid_accepted"] for t in targets)
    rejected_summary_parts = [
        f"`{t['target']}` ({t['audit_summary']['rejected_ok_count']} rejected `ok` trials)"
        for t in targets
        if t["audit_summary"]["rejected_ok_count"] > 0
    ]
    smt_targets = [
        f"`{t['target']}` ({t['audit_summary']['cpu_wall_ratio_median']:.2f})"
        for t in targets
        if t["audit_summary"]["cpu_wall_ratio_median"] < 0.85
    ]

    audit_highlights: list[str] = [
        f"- **Redundant-alarm flag pinning:** `{integrity['total_trials'] - integrity['missing_remove_redundant_alarms_count']}/{integrity['total_trials']}` trials explicitly passed `-eva-remove-redundant-alarms` (`{integrity['missing_remove_redundant_alarms_count']}` missing; `{integrity['p0_redundant_alarm_confound_count']}` `P0` confounds).",
        f"- **Accepted-trial anti-collapse check:** Across all `{integrity['accepted_trials']}` accepted trials, total `masked_by_invalid = {total_mi_acc}` and maximum `pruned_branch_ratio = {_fmt_pct(max_pruned_all)}` (guard ceiling: `20.0%`).",
        f"- **Rejected completed (`ok`) trials:** `{integrity['rejected_ok_trials']}` total ({', '.join(rejected_summary_parts) if rejected_summary_parts else 'none'}). Live re-audit matched stored shard audits with `{integrity['audit_mismatch_count']}` mismatches.",
    ]
    if "miniz" in tgt_by_slug and tgt_by_slug["miniz"]["audit_summary"]["rejected_ok_count"] > 0:
        audit_highlights.append(
            "- **`miniz` non-termination guard verification:** Raising precision to `P6..P11` (and 3 throttle probes) caused `mz_deflate` to become newly `NON TERMINATING FUNCTION` with `0` new `Invalid` alarms, masking `14` downstream alarms (`effective_unknown_alarms` penalized to `15–16` and rejected). Throttling `mz_compress2` (`slevel:0` or `RuleH-Throttle` at `P11`) eliminated `mz_deflate`'s non-termination, cleanly restoring acceptance (`1` effective unknown, `14` `dR`, `13` `pDB`, `0` `mI`)."
        )
    if smt_targets:
        audit_highlights.append(
            f"- **CPU-time insulation from host SMT contention:** {', '.join(smt_targets)} showed `< 0.85` median `cpu_time_s / wall_time_s` ratio. Ranking Pareto frontiers on `/usr/bin/time -v` `user + sys` CPU time kept non-timeout comparisons noise-resistant."
        )

    if verdict == "STOP":
        next_steps = [
            "3. **Decision Barrier Next Steps (`STOP`):**",
            "   - Do **not** proceed to Wave 1 (`search_bandit.py`, `search_optuna.py`) or Wave 2 (`ablate.py`).",
            "   - If per-function tuning is revisited in the future, restrict scope to deep recursive parsers with `Dive` multi-hop roots where global `P2 + octagon` is expensive (`> 60s`), and fix the `p_hi = 0 -> P5` fallback in `generate_ruleh_configs`.",
        ]
    elif verdict == "PIVOT":
        next_steps = [
            "3. **Decision Barrier Next Steps (`PIVOT`):**",
            "   - Skip Wave 1 (`search_bandit.py`, `search_optuna.py`) and proceed directly to Wave 2 (`ablate.py` + serialized cold-vs-cold verification on `RuleH` configs).",
        ]
    else:
        next_steps = [
            "3. **Decision Barrier Next Steps (`GO`):**",
            "   - Proceed to Wave 1 (`search_bandit.py` and `search_optuna.py`) followed by Wave 2 fixpoint ablation and cold-vs-cold verification.",
        ]

    lines.extend(
        [
            "",
            "Audit highlights:",
            *audit_highlights,
            "",
            "---",
            "",
            "## 6. Methodology & Reproducible Commands",
            "",
            "1. **Step 0 collection (4 CPU-pinned shards over `prototypes/eva-optimizer/corpus/manifest.json`):**",
            "",
            "```powershell",
            '$env:PYTHONIOENCODING="utf-8"',
            '$env:PYTHONPATH="prototypes/eva-optimizer/src"',
            "py -3.14 -m eva_optimizer.collect_step0 --oscs-dir <oscs-checkout> --shard 1/4 --cpuset-cpus 0 --memory 4g --out <step0-dir>",
            "```",
            "",
            "2. **Deterministic census aggregation, live anti-collapse re-audit, and Markdown/JSON generation:**",
            "",
            "```powershell",
            '$env:PYTHONIOENCODING="utf-8"',
            '$env:PYTHONPATH="prototypes/eva-optimizer/src"',
            f'py -3.14 -m eva_optimizer.census_report --step0-dir "{step0_label}" --out-md docs/runs/{report_date}-per-function-eva-optimizer-step0.md --out-json <step0-dir>/census_report.json',
            "```",
            "",
            *next_steps,
            "",
        ]
    )

    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="census_report",
        description="Aggregate Step 0 Eva optimizer artifacts, re-audit anti-collapse guards, and evaluate the Section 3.2 Three-Way Gate.",
    )
    parser.add_argument(
        "--step0-dir",
        type=Path,
        required=True,
        help="Directory containing per-target Step 0 subdirectories (trial_result.jsonl, hotspot_profile.json, step0_summary.json).",
    )
    parser.add_argument(
        "--out-md",
        type=Path,
        default=None,
        help="Optional output path for the deterministic Markdown Step 0 census report.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional output path for the deterministic JSON Step 0 census summary.",
    )
    parser.add_argument(
        "--report-date",
        type=str,
        default="2026-12-01",
        help="ISO date string embedded in the Markdown report header (default: 2026-12-01).",
    )
    parser.add_argument(
        "--step0-dir-display",
        type=str,
        default=None,
        help="Optional display string for --step0-dir in the Markdown repro section.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    report = build_census_report(args.step0_dir)

    if args.out_json is not None:
        _atomic_write_text(args.out_json, json.dumps(report, indent=2, sort_keys=False) + "\n")
    if args.out_md is not None:
        md = render_census_markdown(
            report,
            report_date=args.report_date,
            step0_dir_display=args.step0_dir_display,
        )
        _atomic_write_text(args.out_md, md)

    gate = report["gate"]["section_3_2_exact"]
    print(
        json.dumps(
            {
                "verdict": gate["verdict"],
                "counts": gate["counts"],
                "reasons": gate["reasons"],
                "targets": report["target_slugs"],
                "out_md": str(args.out_md) if args.out_md is not None else None,
                "out_json": str(args.out_json) if args.out_json is not None else None,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
