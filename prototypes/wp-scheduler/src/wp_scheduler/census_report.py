#!/usr/bin/env python3
"""Step 0 complementarity census, LOPO baseline evaluation, and Three-Way Gate CLI.

Reads validated Contract B Step 0 telemetry JSONL files, computes:
- Per-project VC counts (total non-Qed, contested/hard, provable, unprovable),
  theory feature prevalence (has_bitvec, has_float, has_nonlinear), and AST
  feature extraction latency (median / p99 ms).
- Prover complementarity matrix (solves, unique solves, fastest wins, pairwise
  dominance/speedups, and Unknown verdict counts plus median/mean wall_s).
- Strict Leave-One-Project-Out (LOPO) metrics across budgets T in {2.0, 5.0, 10.0}
  for all 6 baselines (SBS, Stock Parallel Race, LOPO-OSS, LOPO-Rule3,
  VBS-realistic, and Unconstrained VBS), including per-project regressions.
- Step 0 Three-Way Gate verdict (STOP / PIVOT / GO) per Section 3.3 at primary
  budget T = 10.0s plus sensitivity at T = 2.0s and T = 5.0s.

Exports validated full-corpus Contract C policies (`oss_policy.json`,
`rule3_policy.json`) and `census_summary.json` into `--out-dir`.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import statistics
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SRC_ROOT = Path(__file__).resolve().parents[1]
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from wp_scheduler.dataset import (  # noqa: E402
    DEFAULT_HARD_WALL_THRESHOLD_S,
    ComplementarityReport,
    Dataset,
    GoalRecord,
    ProjectBreakdown,
    Verdict,
    select_sbs_prover,
)
from wp_scheduler.schedules import (  # noqa: E402
    DEFAULT_BUDGETS,
    POLICY_NAMES,
    BudgetEvaluation,
    GateEvaluation,
    LopoReport,
    ObjectiveKind,
    Policy,
    evaluate_step0_gate,
    fit_oss,
    fit_rule3,
    format_pareto_markdown,
    load_policy,
    run_lopo_evaluation,
    save_policy,
)

DEFAULT_PRIMARY_BUDGET_S = 10.0
SMOKE_PROJECT_NAMES: frozenset[str] = frozenset({"upstream-smoke"})


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * q
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class TheoryPrevalence:
    """Counts and shares of boolean AST theory flags and Rule3 routing buckets."""

    total_goals: int
    has_bitvec_count: int
    has_bitvec_share: float
    has_float_count: int
    has_float_share: float
    has_nonlinear_count: int
    has_nonlinear_share: float
    any_theory_count: int
    any_theory_share: float
    rule3_bucket_counts: dict[str, int]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_goals": self.total_goals,
            "has_bitvec_count": self.has_bitvec_count,
            "has_bitvec_share": self.has_bitvec_share,
            "has_float_count": self.has_float_count,
            "has_float_share": self.has_float_share,
            "has_nonlinear_count": self.has_nonlinear_count,
            "has_nonlinear_share": self.has_nonlinear_share,
            "any_theory_count": self.any_theory_count,
            "any_theory_share": self.any_theory_share,
            "rule3_bucket_counts": dict(self.rule3_bucket_counts),
        }


@dataclass(frozen=True)
class ProverDiagnosticStats:
    """Verdict breakdown and wall-clock latency diagnostics for one prover."""

    prover: str
    budget_s: float
    total_goals: int
    verdict_counts: dict[str, int]
    unknown_count: int
    unknown_wall_median_s: float | None
    unknown_wall_mean_s: float | None
    unknown_wall_p90_s: float | None
    unknown_wall_max_s: float | None
    unknown_nonzero_wall_count: int
    valid_count: int
    valid_wall_median_s: float | None
    valid_wall_mean_s: float | None
    valid_wall_p90_s: float | None
    total_effective_wall_s: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "prover": self.prover,
            "budget_s": self.budget_s,
            "total_goals": self.total_goals,
            "verdict_counts": dict(self.verdict_counts),
            "unknown_count": self.unknown_count,
            "unknown_wall_median_s": self.unknown_wall_median_s,
            "unknown_wall_mean_s": self.unknown_wall_mean_s,
            "unknown_wall_p90_s": self.unknown_wall_p90_s,
            "unknown_wall_max_s": self.unknown_wall_max_s,
            "unknown_nonzero_wall_count": self.unknown_nonzero_wall_count,
            "valid_count": self.valid_count,
            "valid_wall_median_s": self.valid_wall_median_s,
            "valid_wall_mean_s": self.valid_wall_mean_s,
            "valid_wall_p90_s": self.valid_wall_p90_s,
            "total_effective_wall_s": self.total_effective_wall_s,
        }


def compute_theory_prevalence(goals: Sequence[GoalRecord]) -> TheoryPrevalence:
    """Compute boolean AST theory flag counts/shares and mutually-exclusive Rule3 bucket counts."""
    n = len(goals)
    bitvec = 0
    flt = 0
    nonlin = 0
    any_theory = 0
    buckets: dict[str, int] = {
        "s_bitvec": 0,
        "s_float": 0,
        "s_nonlinear": 0,
        "s_default": 0,
    }
    for goal in goals:
        hb = goal.features["has_bitvec"] > 0.5
        hf = goal.features["has_float"] > 0.5
        hn = goal.features["has_nonlinear"] > 0.5
        if hb:
            bitvec += 1
        if hf:
            flt += 1
        if hn:
            nonlin += 1
        if hb or hf or hn:
            any_theory += 1
        if hb:
            buckets["s_bitvec"] += 1
        elif hf:
            buckets["s_float"] += 1
        elif hn:
            buckets["s_nonlinear"] += 1
        else:
            buckets["s_default"] += 1

    denom = float(n) if n > 0 else 1.0
    return TheoryPrevalence(
        total_goals=n,
        has_bitvec_count=bitvec,
        has_bitvec_share=(bitvec / denom) if n > 0 else 0.0,
        has_float_count=flt,
        has_float_share=(flt / denom) if n > 0 else 0.0,
        has_nonlinear_count=nonlin,
        has_nonlinear_share=(nonlin / denom) if n > 0 else 0.0,
        any_theory_count=any_theory,
        any_theory_share=(any_theory / denom) if n > 0 else 0.0,
        rule3_bucket_counts=buckets,
    )


def compute_prover_diagnostics(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float,
) -> dict[str, ProverDiagnosticStats]:
    """Compute verdict counts and Unknown/Valid wall-clock latency distributions per prover."""
    diagnostics: dict[str, ProverDiagnosticStats] = {}
    for prover in provers:
        verdict_counts: dict[str, int] = {v.value: 0 for v in Verdict}
        unknown_walls: list[float] = []
        valid_walls: list[float] = []
        total_eff_wall = 0.0
        for goal in goals:
            res = goal.results[prover]
            eff_v = res.effective_verdict(budget_s)
            eff_w = res.effective_wall_s(budget_s)
            verdict_counts[eff_v.value] += 1
            total_eff_wall += eff_w
            if eff_v == Verdict.UNKNOWN:
                unknown_walls.append(eff_w)
            elif eff_v == Verdict.VALID:
                valid_walls.append(eff_w)

        diagnostics[prover] = ProverDiagnosticStats(
            prover=prover,
            budget_s=budget_s,
            total_goals=len(goals),
            verdict_counts=verdict_counts,
            unknown_count=len(unknown_walls),
            unknown_wall_median_s=statistics.median(unknown_walls) if unknown_walls else None,
            unknown_wall_mean_s=statistics.fmean(unknown_walls) if unknown_walls else None,
            unknown_wall_p90_s=_percentile(unknown_walls, 0.90) if unknown_walls else None,
            unknown_wall_max_s=max(unknown_walls) if unknown_walls else None,
            unknown_nonzero_wall_count=sum(1 for w in unknown_walls if w > 0.0),
            valid_count=len(valid_walls),
            valid_wall_median_s=statistics.median(valid_walls) if valid_walls else None,
            valid_wall_mean_s=statistics.fmean(valid_walls) if valid_walls else None,
            valid_wall_p90_s=_percentile(valid_walls, 0.90) if valid_walls else None,
            total_effective_wall_s=total_eff_wall,
        )
    return diagnostics


def discover_step0_jsonl_files(input_dir: Path) -> list[Path]:
    """Discover non-smoke top-level Step 0 JSONL telemetry files in input_dir."""
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    jsonl_files = [
        path for path in sorted(input_dir.glob("*.jsonl")) if path.is_file() and path.stem not in SMOKE_PROJECT_NAMES
    ]
    if not jsonl_files:
        raise FileNotFoundError(f"No Step 0 *.jsonl telemetry files found in {input_dir}")
    return jsonl_files


def load_step0_metadata(input_dir: Path) -> dict[str, Any] | None:
    """Load merged collection metadata.json from input_dir when present."""
    meta_path = input_dir / "metadata.json"
    if not meta_path.is_file():
        return None
    raw = json.loads(meta_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in {meta_path}")
    return raw


def _build_project_census_rows(
    dataset: Dataset,
    breakdowns: Sequence[ProjectBreakdown],
    metadata: Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    meta_projects: Mapping[str, Any] = {}
    if metadata is not None and isinstance(metadata.get("projects"), Mapping):
        meta_projects = metadata["projects"]
    by_project = dataset.by_project()
    rows: list[dict[str, Any]] = []
    for br in breakdowns:
        proj_goals = by_project[br.project]
        theory = compute_theory_prevalence(proj_goals)
        extract_times = [g.feature_extract_ms for g in proj_goals]
        proj_meta = meta_projects.get(br.project, {})
        category = str(proj_meta.get("category", "unknown")) if isinstance(proj_meta, Mapping) else "unknown"
        row = br.to_dict()
        row["category"] = category
        row["contested_share"] = (br.contested_goals / br.total_goals) if br.total_goals > 0 else 0.0
        row["max_feature_extract_ms"] = max(extract_times) if extract_times else 0.0
        row["theory_prevalence"] = theory.to_dict()
        rows.append(row)
    return rows


def build_census_report(
    input_dir: Path,
    *,
    budgets: Sequence[float] = DEFAULT_BUDGETS,
    primary_budget_s: float = DEFAULT_PRIMARY_BUDGET_S,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    objective: ObjectiveKind = "par2",
) -> tuple[dict[str, Any], Policy, Policy, LopoReport]:
    """Load Step 0 JSONLs, compute all census & LOPO metrics, and fit full-corpus policies."""
    jsonl_files = discover_step0_jsonl_files(input_dir)
    dataset = Dataset.from_jsonl(
        jsonl_files,
        require_results=True,
        require_uniform_provers=True,
    )
    smoke_present = sorted(set(dataset.projects) & SMOKE_PROJECT_NAMES)
    if smoke_present:
        raise ValueError(f"Smoke-only project(s) must not be included in Step 0 census: {', '.join(smoke_present)}")

    metadata = load_step0_metadata(input_dir)
    budget_tuple = tuple(float(b) for b in budgets)
    if primary_budget_s not in budget_tuple:
        raise ValueError(f"primary_budget_s={primary_budget_s} must be included in budgets={budget_tuple}")

    lopo_report = run_lopo_evaluation(
        dataset,
        budgets=budget_tuple,
        gate_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        rollover_early_unknown=True,
        objective=objective,
    )

    # Sensitivity gates across all budgets and alternative objective / VBS unprovable floor.
    gates_by_budget: dict[str, dict[str, Any]] = {}
    for b in budget_tuple:
        g_eval: GateEvaluation = evaluate_step0_gate(
            lopo_report.by_budget[b],
            n_projects=len(dataset.projects),
        )
        gates_by_budget[f"{b:g}"] = g_eval.to_dict()

    lopo_proved_then_cpu = run_lopo_evaluation(
        dataset,
        budgets=(primary_budget_s,),
        gate_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        rollover_early_unknown=True,
        objective="proved_then_cpu",
    )
    lopo_uncapped_vbs_floor = run_lopo_evaluation(
        dataset,
        budgets=(primary_budget_s,),
        gate_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        rollover_early_unknown=True,
        objective=objective,
        cap_vbs_unprovable_by_early_unknown=False,
    )

    global_sbs_primary = select_sbs_prover(dataset.goals, dataset.provers, budget_s=primary_budget_s)
    project_breakdowns = dataset.project_breakdowns(
        sbs_prover=global_sbs_primary,
        hard_wall_threshold_s=hard_wall_threshold_s,
        budget_s=primary_budget_s,
    )
    project_rows = _build_project_census_rows(dataset, project_breakdowns, metadata)

    corpus_extract_ms = [g.feature_extract_ms for g in dataset.goals]
    corpus_theory = compute_theory_prevalence(dataset.goals)
    comp_by_budget: dict[str, ComplementarityReport] = {
        f"{b:g}": dataset.complementarity(budget_s=b) for b in budget_tuple
    }
    prover_diag_by_budget: dict[str, dict[str, dict[str, Any]]] = {
        f"{b:g}": {
            prover: stats.to_dict()
            for prover, stats in compute_prover_diagnostics(dataset.goals, dataset.provers, budget_s=b).items()
        }
        for b in budget_tuple
    }

    # Fit full-corpus Contract C policies at primary_budget_s for Wave 2 / export.
    oss_policy = fit_oss(
        dataset.goals,
        dataset.provers,
        budget_s=primary_budget_s,
        rollover_early_unknown=True,
        objective=objective,
        policy_name=f"oss_step0_full_T{primary_budget_s:g}s",
    )
    rule3_policy = fit_rule3(
        dataset.goals,
        dataset.provers,
        budget_s=primary_budget_s,
        rollover_early_unknown=True,
        objective=objective,
        policy_name=f"rule3_step0_full_T{primary_budget_s:g}s",
    )

    summary: dict[str, Any] = {
        "schema_version": 1,
        "generated_utc": datetime.now(UTC).isoformat(),
        "input_dir": str(input_dir),
        "input_files": [p.name for p in jsonl_files],
        "budgets_s": list(budget_tuple),
        "primary_budget_s": primary_budget_s,
        "hard_wall_threshold_s": hard_wall_threshold_s,
        "objective": objective,
        "corpus": {
            "n_projects": len(dataset.projects),
            "projects": list(dataset.projects),
            "provers": list(dataset.provers),
            "total_goals": len(dataset.goals),
            "global_sbs_prover_primary": global_sbs_primary,
            "contested_goals_primary_global_sbs": sum(r["contested_goals"] for r in project_rows),
            "contested_goals_primary_lopo_sbs": lopo_report.by_budget[primary_budget_s].contested_goals,
            "solvable_goals_primary": comp_by_budget[f"{primary_budget_s:g}"].solvable_goals,
            "unprovable_goals_primary": comp_by_budget[f"{primary_budget_s:g}"].unprovable_goals,
            "unprovable_share_primary": comp_by_budget[f"{primary_budget_s:g}"].unprovable_share,
            "feature_extract_ms": {
                "median": statistics.median(corpus_extract_ms) if corpus_extract_ms else 0.0,
                "mean": statistics.fmean(corpus_extract_ms) if corpus_extract_ms else 0.0,
                "p90": _percentile(corpus_extract_ms, 0.90),
                "p99": _percentile(corpus_extract_ms, 0.99),
                "max": max(corpus_extract_ms) if corpus_extract_ms else 0.0,
            },
            "theory_prevalence": corpus_theory.to_dict(),
        },
        "projects": project_rows,
        "complementarity_by_budget": {k: rep.to_dict() for k, rep in comp_by_budget.items()},
        "prover_diagnostics_by_budget": prover_diag_by_budget,
        "lopo": lopo_report.to_dict(),
        "gate_primary": lopo_report.gate.to_dict(),
        "gates_by_budget": gates_by_budget,
        "gate_sensitivity": {
            "proved_then_cpu_primary": {
                "gate": lopo_proved_then_cpu.gate.to_dict(),
                "contested_metrics": {
                    p: m.to_dict()
                    for p, m in lopo_proved_then_cpu.by_budget[primary_budget_s].contested_metrics.items()
                },
                "all_metrics": {
                    p: m.to_dict() for p, m in lopo_proved_then_cpu.by_budget[primary_budget_s].all_metrics.items()
                },
            },
            "uncapped_vbs_unprovable_floor_primary": {
                "gate": lopo_uncapped_vbs_floor.gate.to_dict(),
                "contested_metrics": {
                    p: m.to_dict()
                    for p, m in lopo_uncapped_vbs_floor.by_budget[primary_budget_s].contested_metrics.items()
                },
            },
        },
        "full_corpus_policies": {
            "oss": oss_policy.to_dict(),
            "rule3": rule3_policy.to_dict(),
        },
        "collection_metadata": metadata,
    }
    return summary, oss_policy, rule3_policy, lopo_report


def export_census_artifacts(
    summary: Mapping[str, Any],
    oss_policy: Policy,
    rule3_policy: Policy,
    out_dir: Path,
) -> dict[str, Path]:
    """Write and round-trip validate oss_policy.json, rule3_policy.json, and census_summary.json."""
    out_dir.mkdir(parents=True, exist_ok=True)
    oss_path = out_dir / "oss_policy.json"
    rule3_path = out_dir / "rule3_policy.json"
    summary_path = out_dir / "census_summary.json"

    save_policy(oss_policy, oss_path)
    save_policy(rule3_policy, rule3_path)

    # Round-trip Contract C validation on written files.
    reloaded_oss = load_policy(oss_path)
    reloaded_rule3 = load_policy(rule3_path)
    if reloaded_oss.to_dict() != oss_policy.to_dict():
        raise RuntimeError(f"Round-trip Contract C mismatch on {oss_path}")
    if reloaded_rule3.to_dict() != rule3_policy.to_dict():
        raise RuntimeError(f"Round-trip Contract C mismatch on {rule3_path}")

    _atomic_write_json(summary_path, summary)
    return {
        "oss_policy": oss_path,
        "rule3_policy": rule3_path,
        "census_summary": summary_path,
    }


def _fmt_pct(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value * 100.0:.1f}%"


def format_console_summary(summary: Mapping[str, Any], lopo_report: LopoReport) -> str:
    """Format a concise human-readable Markdown summary for stdout."""
    corpus = summary["corpus"]
    gate = lopo_report.gate
    primary_b = float(summary["primary_budget_s"])
    lines: list[str] = [
        f"Step 0 Census Complete: {corpus['n_projects']} projects, "
        f"{corpus['total_goals']} non-Qed VCs, "
        f"{corpus['contested_goals_primary_lopo_sbs']} contested VCs (T={primary_b:g}s)",
        f"Primary Gate Verdict (T={primary_b:g}s): {gate.decision.value}",
        f"Reason: {gate.reason}",
        f"Corpus minimums met (>=6 projects, >=500 contested): {gate.meets_corpus_minimums}",
        f"Max single-prover share of solvable VCs: {gate.max_prover_solvable_share * 100.0:.2f}%",
        f"VBS-realistic vs SBS (contested): CPU {gate.vbs_vs_sbs_cpu_gain * 100.0:.2f}%, "
        f"Proved +{gate.vbs_vs_sbs_proved_gain * 100.0:.2f}%",
        f"VBS-realistic vs OSS (contested): CPU {gate.vbs_vs_oss_cpu_gain * 100.0:.2f}%, "
        f"Proved +{gate.vbs_vs_oss_proved_gain * 100.0:.2f}%, "
        f"OSS SBS->VBS gap closed: {_fmt_pct(gate.oss_sbs_gap_closed)}",
        f"VBS-realistic vs Rule3 (contested): CPU {gate.vbs_vs_rule3_cpu_gain * 100.0:.2f}%, "
        f"Proved +{gate.vbs_vs_rule3_proved_gain * 100.0:.2f}%, "
        f"Rule3 SBS->VBS gap closed: {_fmt_pct(gate.rule3_sbs_gap_closed)}",
        "",
    ]

    for b in lopo_report.budgets:
        ev: BudgetEvaluation = lopo_report.by_budget[b]
        lines.append(format_pareto_markdown(ev, contested_only=True).rstrip())
        lines.append("")
        lines.append(format_pareto_markdown(ev, contested_only=False).rstrip())
        lines.append("")

    # Compact per-project regression summary at primary budget.
    primary_ev = lopo_report.by_budget[primary_b]
    lines.append(f"### Held-Out Project Breakdown (T = {primary_b:g}s)")
    lines.append("")
    lines.append(
        "| Project | Total | Contested | SBS Prover | SBS Proved | Par Proved | OSS Proved | Rule3 Proved | VBS Proved | OSS CPU (s) | Par CPU (s) |"
    )
    lines.append("| :--- | ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for fold in primary_ev.folds:
        am = fold.all_metrics
        lines.append(
            f"| `{fold.project}` | {fold.test_goal_count} | {fold.contested_goal_count} | "
            f"`{fold.sbs_prover}` | {am['sbs'].proved_count} | {am['parallel_race'].proved_count} | "
            f"{am['oss'].proved_count} | {am['rule3'].proved_count} | {am['vbs_realistic'].proved_count} | "
            f"{am['oss'].total_cpu_s:.2f} | {am['parallel_race'].total_cpu_s:.2f} |"
        )
    lines.append("")
    lines.append(f"Evaluated policies: {', '.join(POLICY_NAMES)}")
    return "\n".join(lines) + "\n"


def _parse_budgets(raw: str) -> tuple[float, ...]:
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("budgets must contain at least one positive number")
    values: list[float] = []
    for part in parts:
        try:
            val = float(part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid budget float: {part!r}") from exc
        if not math.isfinite(val) or val <= 0.0:
            raise argparse.ArgumentTypeError(f"budget must be > 0, got {val}")
        values.append(val)
    return tuple(values)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Step 0 complementarity census, strict LOPO baseline evaluation, and Three-Way Gate.",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="Directory containing validated Step 0 per-project *.jsonl files (and optional metadata.json).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory (outside git) for oss_policy.json, rule3_policy.json, and census_summary.json.",
    )
    parser.add_argument(
        "--budgets",
        type=_parse_budgets,
        default=DEFAULT_BUDGETS,
        help="Comma-separated sequential budgets in seconds (default: 2.0,5.0,10.0).",
    )
    parser.add_argument(
        "--primary-budget",
        type=float,
        default=DEFAULT_PRIMARY_BUDGET_S,
        help="Primary gate budget in seconds (must be in --budgets; default: 10.0).",
    )
    parser.add_argument(
        "--hard-wall-threshold",
        type=float,
        default=DEFAULT_HARD_WALL_THRESHOLD_S,
        help="SBS wall_s threshold for contested/hard VCs in seconds (default: 0.2).",
    )
    parser.add_argument(
        "--objective",
        choices=("par2", "proved_then_cpu"),
        default="par2",
        help="Training objective for OSS and Rule3 schedule selection (default: par2).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    summary, oss_policy, rule3_policy, lopo_report = build_census_report(
        args.input_dir,
        budgets=args.budgets,
        primary_budget_s=args.primary_budget,
        hard_wall_threshold_s=args.hard_wall_threshold,
        objective=args.objective,
    )
    exported = export_census_artifacts(summary, oss_policy, rule3_policy, args.out_dir)
    sys.stdout.write(format_console_summary(summary, lopo_report))
    sys.stdout.write("Exported artifacts:\n")
    for label, path in exported.items():
        sys.stdout.write(f"  - {label}: {path}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
