"""Contract B dataset ingestion, validation, SQLite caching, and complementarity census.

Implements the frozen Contract B schema for Frama-C WP prover telemetry
(`goal_telemetry.jsonl`), strict anti-leakage validation on the 21 numeric AST
features, contested/hard VC classification, prover complementarity matrices,
and per-project breakdowns.
"""

from __future__ import annotations

import json
import math
import os
import sqlite3
import statistics
import tempfile
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, TypeGuard

CONTRACT_B_SCHEMA_VERSION = 1

# Exact 21 pinned numeric Contract B feature keys (shared with wp_sched_probe.ml).
FEATURE_KEYS: tuple[str, ...] = (
    "hyp_steps",
    "ast_nodes",
    "max_depth",
    "branch_steps",
    "let_eq_count",
    "forall_count",
    "exists_count",
    "max_quant_depth",
    "quant_in_goal",
    "lin_arith_ops",
    "nonlin_arith_ops",
    "float_ops",
    "bitvec_ops",
    "mem_ops",
    "array_ops",
    "havoc_count",
    "has_bitvec",
    "has_float",
    "has_nonlinear",
    "goal_kind_id",
    "qed_time_ms",
)
FEATURE_KEY_SET: frozenset[str] = frozenset(FEATURE_KEYS)

BOOLEAN_FLAG_FEATURES: frozenset[str] = frozenset({"has_bitvec", "has_float", "has_nonlinear"})

# Explicitly named leakage tokens for clearer diagnostics if they appear in `features`.
FORBIDDEN_LEAKAGE_KEYS: frozenset[str] = frozenset(
    {
        "project",
        "unit",
        "file",
        "filename",
        "filepath",
        "path",
        "dir",
        "directory",
        "function",
        "func",
        "fct",
        "symbol",
        "var",
        "var_name",
        "identifier",
        "goal_id",
        "goal_name",
        "prop_id",
        "line",
        "line_no",
        "lineno",
        "hash",
        "sha256",
        "md5",
        "source",
    }
)

# Pinned goal_kind -> goal_kind_id mapping (shared with wp_sched_probe.ml).
GOAL_KIND_TO_ID: dict[str, int] = {
    "other": 0,
    "rte_overflow": 1,
    "rte_mem_access": 2,
    "rte_shift": 3,
    "loop_inv_est": 4,
    "loop_inv_pres": 5,
    "loop_variant": 6,
    "ensures": 7,
    "assigns": 8,
    "assert": 9,
    "call_requires": 10,
    "lemma": 11,
}
ID_TO_GOAL_KIND: dict[int, str] = {v: k for k, v in GOAL_KIND_TO_ID.items()}

DEFAULT_HARD_WALL_THRESHOLD_S = 0.2


class Verdict(StrEnum):
    """Pinned Contract B prover verdict enum."""

    VALID = "Valid"
    INVALID = "Invalid"
    UNKNOWN = "Unknown"
    TIMEOUT = "Timeout"
    STEPOUT = "Stepout"
    FAILED = "Failed"
    NO_RESULT = "NoResult"


VALID_VERDICTS: frozenset[str] = frozenset(v.value for v in Verdict)


class SchemaValidationError(ValueError):
    """Raised when a Contract B JSONL record or SQLite row violates the contract."""


def _is_real_number(value: Any) -> TypeGuard[int | float]:
    """Return True iff value is a finite int or float (excluding bool)."""
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _is_nonneg_int(value: Any) -> TypeGuard[int]:
    """Return True iff value is an int >= 0 (excluding bool)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _require_nonempty_str(raw: Mapping[str, Any], key: str, context: str) -> str:
    value = raw.get(key)
    if not isinstance(value, str) or not value.strip():
        raise SchemaValidationError(f"{context}: field '{key}' must be a non-empty string")
    return value


def _looks_like_leakage_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in FORBIDDEN_LEAKAGE_KEYS:
        return True
    return any(
        token in lowered
        for token in ("path", "file", "func", "symbol", "hash", "project", "unit", "goal_id", "line", "name")
    )


def validate_features(
    features: Any,
    *,
    expected_goal_kind: str | None = None,
    context: str = "record",
) -> dict[str, float]:
    """Strictly validate the 21 Contract B numeric features with zero leakage keys."""
    if not isinstance(features, Mapping):
        raise SchemaValidationError(f"{context}: 'features' must be a JSON object")

    raw_keys = set(features.keys())
    extra_keys = sorted(raw_keys - FEATURE_KEY_SET)
    if extra_keys:
        leakage = [k for k in extra_keys if _looks_like_leakage_key(k)]
        if leakage:
            raise SchemaValidationError(f"{context}: forbidden leakage key(s) in features: {', '.join(leakage)}")
        raise SchemaValidationError(f"{context}: unexpected feature key(s): {', '.join(extra_keys)}")

    missing_keys = sorted(FEATURE_KEY_SET - raw_keys)
    if missing_keys:
        raise SchemaValidationError(f"{context}: missing required feature key(s): {', '.join(missing_keys)}")

    validated: dict[str, float] = {}
    for key in FEATURE_KEYS:
        val = features[key]
        if not _is_real_number(val):
            raise SchemaValidationError(
                f"{context}: feature '{key}' must be a finite int or float (not bool/str), got {type(val).__name__}"
            )
        fval = float(val)
        if fval < 0.0:
            raise SchemaValidationError(f"{context}: feature '{key}' must be >= 0, got {fval}")
        if key in BOOLEAN_FLAG_FEATURES and fval not in (0.0, 1.0):
            raise SchemaValidationError(f"{context}: boolean flag feature '{key}' must be 0 or 1, got {val!r}")
        validated[key] = fval

    kind_id_val = validated["goal_kind_id"]
    if not kind_id_val.is_integer() or int(kind_id_val) not in ID_TO_GOAL_KIND:
        raise SchemaValidationError(
            f"{context}: feature 'goal_kind_id' must be an integer in 0..{max(ID_TO_GOAL_KIND)}, got {kind_id_val}"
        )
    if expected_goal_kind is not None:
        expected_id = GOAL_KIND_TO_ID[expected_goal_kind]
        if int(kind_id_val) != expected_id:
            raise SchemaValidationError(
                f"{context}: feature 'goal_kind_id' ({int(kind_id_val)}) does not match "
                f"goal_kind '{expected_goal_kind}' (expected {expected_id})"
            )

    return validated


@dataclass(frozen=True)
class ProverResult:
    """Ground-truth single-prover outcome recorded for one VC."""

    prover: str
    verdict: Verdict
    wall_s: float
    prover_time_s: float
    steps: int

    @property
    def is_valid(self) -> bool:
        return self.verdict == Verdict.VALID

    @property
    def is_timeout(self) -> bool:
        return self.verdict == Verdict.TIMEOUT

    def effective_verdict(self, budget_s: float | None = None) -> Verdict:
        """Return effective verdict when capped at sequential timeout budget_s."""
        if budget_s is None:
            return self.verdict
        if self.verdict == Verdict.VALID:
            return Verdict.VALID if self.wall_s <= budget_s else Verdict.TIMEOUT
        if self.verdict == Verdict.TIMEOUT or self.wall_s >= budget_s:
            return Verdict.TIMEOUT
        return self.verdict

    def effective_wall_s(self, budget_s: float | None = None) -> float:
        """Return observed wall_s when capped at sequential timeout budget_s."""
        if budget_s is None:
            return self.wall_s
        if self.verdict == Verdict.VALID and self.wall_s <= budget_s:
            return self.wall_s
        if self.verdict not in (Verdict.VALID, Verdict.TIMEOUT) and self.wall_s < budget_s:
            return self.wall_s
        return budget_s

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "wall_s": self.wall_s,
            "prover_time_s": self.prover_time_s,
            "steps": self.steps,
        }


@dataclass(frozen=True)
class GoalRecord:
    """Validated Contract B telemetry record for one non-Qed WP verification condition."""

    schema_version: int
    project: str
    unit: str
    goal_id: str
    goal_kind: str
    qed_time_s: float
    feature_extract_ms: float
    features: dict[str, float]
    results: dict[str, ProverResult]

    def solved_by(
        self,
        provers: Sequence[str] | None = None,
        *,
        budget_s: float | None = None,
    ) -> list[str]:
        """Return provers that proved this goal (within budget_s if provided)."""
        check_provers = list(provers) if provers is not None else sorted(self.results.keys())
        winners: list[str] = []
        for prover in check_provers:
            res = self.results.get(prover)
            if res is not None and res.effective_verdict(budget_s) == Verdict.VALID:
                winners.append(prover)
        return winners

    def is_solvable(
        self,
        provers: Sequence[str] | None = None,
        *,
        budget_s: float | None = None,
    ) -> bool:
        """Return True iff at least one prover proves this goal within budget_s."""
        return bool(self.solved_by(provers, budget_s=budget_s))

    def to_dict(self) -> dict[str, Any]:
        serialized_features: dict[str, int | float] = {}
        for key in FEATURE_KEYS:
            val = self.features[key]
            if key == "qed_time_ms":
                serialized_features[key] = val
            elif val.is_integer():
                serialized_features[key] = int(val)
            else:
                serialized_features[key] = val
        return {
            "schema_version": self.schema_version,
            "project": self.project,
            "unit": self.unit,
            "goal_id": self.goal_id,
            "goal_kind": self.goal_kind,
            "qed_time_s": self.qed_time_s,
            "feature_extract_ms": self.feature_extract_ms,
            "features": serialized_features,
            "results": {prover: res.to_dict() for prover, res in self.results.items()},
        }


def parse_goal_record(
    raw: Mapping[str, Any],
    *,
    require_results: bool = False,
    context: str = "record",
) -> GoalRecord:
    """Validate and parse a raw Contract B dict into a typed GoalRecord."""
    if not isinstance(raw, Mapping):
        raise SchemaValidationError(f"{context}: record must be a JSON object")

    schema_version = raw.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != CONTRACT_B_SCHEMA_VERSION:
        raise SchemaValidationError(
            f"{context}: schema_version must be {CONTRACT_B_SCHEMA_VERSION}, got {schema_version!r}"
        )

    project = _require_nonempty_str(raw, "project", context)
    unit = _require_nonempty_str(raw, "unit", context)
    goal_id = _require_nonempty_str(raw, "goal_id", context)
    goal_kind = _require_nonempty_str(raw, "goal_kind", context)
    if goal_kind not in GOAL_KIND_TO_ID:
        raise SchemaValidationError(
            f"{context}: unknown goal_kind '{goal_kind}'; expected one of {sorted(GOAL_KIND_TO_ID)}"
        )

    qed_time_s = raw.get("qed_time_s")
    if not _is_real_number(qed_time_s) or float(qed_time_s) < 0.0:
        raise SchemaValidationError(f"{context}: qed_time_s must be a finite number >= 0")

    feature_extract_ms = raw.get("feature_extract_ms")
    if not _is_real_number(feature_extract_ms) or float(feature_extract_ms) < 0.0:
        raise SchemaValidationError(f"{context}: feature_extract_ms must be a finite number >= 0")

    features = validate_features(raw.get("features"), expected_goal_kind=goal_kind, context=context)

    raw_results = raw.get("results")
    if not isinstance(raw_results, Mapping):
        raise SchemaValidationError(f"{context}: 'results' must be a JSON object")
    if require_results and not raw_results:
        raise SchemaValidationError(f"{context}: 'results' must not be empty")

    results: dict[str, ProverResult] = {}
    for prover_name, entry in raw_results.items():
        if not isinstance(prover_name, str) or not prover_name.strip():
            raise SchemaValidationError(f"{context}: prover name in 'results' must be a non-empty string")
        if not isinstance(entry, Mapping):
            raise SchemaValidationError(f"{context}: result for prover '{prover_name}' must be an object")
        verdict_raw = entry.get("verdict")
        if not isinstance(verdict_raw, str) or verdict_raw not in VALID_VERDICTS:
            raise SchemaValidationError(
                f"{context}: invalid verdict {verdict_raw!r} for prover '{prover_name}'; "
                f"expected one of {sorted(VALID_VERDICTS)}"
            )
        wall_s = entry.get("wall_s")
        if not _is_real_number(wall_s) or float(wall_s) < 0.0:
            raise SchemaValidationError(f"{context}: wall_s for prover '{prover_name}' must be a finite number >= 0")
        prover_time_s = entry.get("prover_time_s")
        if not _is_real_number(prover_time_s) or float(prover_time_s) < 0.0:
            raise SchemaValidationError(
                f"{context}: prover_time_s for prover '{prover_name}' must be a finite number >= 0"
            )
        steps = entry.get("steps")
        if not _is_nonneg_int(steps):
            raise SchemaValidationError(f"{context}: steps for prover '{prover_name}' must be an integer >= 0")
        results[prover_name] = ProverResult(
            prover=prover_name,
            verdict=Verdict(verdict_raw),
            wall_s=float(wall_s),
            prover_time_s=float(prover_time_s),
            steps=steps,
        )

    return GoalRecord(
        schema_version=schema_version,
        project=project,
        unit=unit,
        goal_id=goal_id,
        goal_kind=goal_kind,
        qed_time_s=float(qed_time_s),
        feature_extract_ms=float(feature_extract_ms),
        features=features,
        results=results,
    )


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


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


@dataclass(frozen=True)
class SpeedupStats:
    """Pairwise wall-clock speedup distribution of prover A over prover B on jointly solved goals."""

    count: int
    median: float | None
    geometric_mean: float | None
    p90: float | None
    max_speedup: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "count": self.count,
            "median": self.median,
            "geometric_mean": self.geometric_mean,
            "p90": self.p90,
            "max_speedup": self.max_speedup,
        }


@dataclass(frozen=True)
class ComplementarityReport:
    """Portfolio complementarity statistics across a set of goals and provers."""

    provers: tuple[str, ...]
    budget_s: float | None
    total_goals: int
    solvable_goals: int
    unprovable_goals: int
    unprovable_share: float
    solved_counts: dict[str, int]
    solved_share_of_solvable: dict[str, float]
    unique_solves: dict[str, int]
    fastest_wins: dict[str, int]
    pairwise_both_solved: dict[str, dict[str, int]]
    pairwise_p1_only: dict[str, dict[str, int]]
    pairwise_p1_faster_count: dict[str, dict[str, int]]
    pairwise_speedups: dict[str, dict[str, SpeedupStats]]

    @property
    def max_prover_solvable_share(self) -> float:
        if self.solvable_goals == 0 or not self.solved_share_of_solvable:
            return 1.0
        return max(self.solved_share_of_solvable.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "provers": list(self.provers),
            "budget_s": self.budget_s,
            "total_goals": self.total_goals,
            "solvable_goals": self.solvable_goals,
            "unprovable_goals": self.unprovable_goals,
            "unprovable_share": self.unprovable_share,
            "max_prover_solvable_share": self.max_prover_solvable_share,
            "solved_counts": dict(self.solved_counts),
            "solved_share_of_solvable": dict(self.solved_share_of_solvable),
            "unique_solves": dict(self.unique_solves),
            "fastest_wins": dict(self.fastest_wins),
            "pairwise_both_solved": {k: dict(v) for k, v in self.pairwise_both_solved.items()},
            "pairwise_p1_only": {k: dict(v) for k, v in self.pairwise_p1_only.items()},
            "pairwise_p1_faster_count": {k: dict(v) for k, v in self.pairwise_p1_faster_count.items()},
            "pairwise_speedups": {
                p1: {p2: stats.to_dict() for p2, stats in inner.items()} for p1, inner in self.pairwise_speedups.items()
            },
        }


@dataclass(frozen=True)
class ProjectBreakdown:
    """Per-project VC census breakdown."""

    project: str
    total_goals: int
    contested_goals: int
    solvable_goals: int
    unprovable_goals: int
    unprovable_share: float
    solved_by_prover: dict[str, int]
    unique_solves_by_prover: dict[str, int]
    median_feature_extract_ms: float
    p99_feature_extract_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "total_goals": self.total_goals,
            "contested_goals": self.contested_goals,
            "solvable_goals": self.solvable_goals,
            "unprovable_goals": self.unprovable_goals,
            "unprovable_share": self.unprovable_share,
            "solved_by_prover": dict(self.solved_by_prover),
            "unique_solves_by_prover": dict(self.unique_solves_by_prover),
            "median_feature_extract_ms": self.median_feature_extract_ms,
            "p99_feature_extract_ms": self.p99_feature_extract_ms,
        }


def select_sbs_prover(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float | None = None,
) -> str:
    """Select Single Best Solver maximizing proved count, then minimizing total wall_s."""
    if not provers:
        raise ValueError("Cannot select SBS prover from empty prover list")

    best_prover = provers[0]
    best_key: tuple[int, float, str] | None = None
    for prover in provers:
        proved = 0
        total_wall = 0.0
        for goal in goals:
            res = goal.results.get(prover)
            if res is None:
                raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
            if res.effective_verdict(budget_s) == Verdict.VALID:
                proved += 1
            total_wall += res.effective_wall_s(budget_s)
        key = (-proved, total_wall, prover)
        if best_key is None or key < best_key:
            best_key = key
            best_prover = prover
    return best_prover


def is_contested_goal(
    goal: GoalRecord,
    *,
    provers: Sequence[str],
    sbs_prover: str,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    budget_s: float | None = None,
) -> bool:
    """Return True iff provers disagree in verdict OR SBS wall_s > hard_wall_threshold_s."""
    if not provers:
        return False
    verdicts: set[Verdict] = set()
    for prover in provers:
        res = goal.results.get(prover)
        if res is None:
            raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
        verdicts.add(res.effective_verdict(budget_s))
    if len(verdicts) > 1:
        return True
    sbs_res = goal.results.get(sbs_prover)
    if sbs_res is None:
        raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing SBS prover '{sbs_prover}'")
    return sbs_res.effective_wall_s(budget_s) > hard_wall_threshold_s


def classify_contested_goals(
    goals: Sequence[GoalRecord],
    *,
    provers: Sequence[str],
    sbs_prover: str | None = None,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    budget_s: float | None = None,
) -> list[bool]:
    """Return a boolean mask marking contested/hard VCs."""
    if not goals:
        return []
    resolved_sbs = sbs_prover if sbs_prover is not None else select_sbs_prover(goals, provers, budget_s=budget_s)
    return [
        is_contested_goal(
            goal,
            provers=provers,
            sbs_prover=resolved_sbs,
            hard_wall_threshold_s=hard_wall_threshold_s,
            budget_s=budget_s,
        )
        for goal in goals
    ]


def compute_complementarity(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float | None = None,
    speedup_floor_s: float = 1e-6,
) -> ComplementarityReport:
    """Compute prover complementarity matrix, unique solves, and pairwise speedup stats."""
    prover_tuple = tuple(provers)
    total_goals = len(goals)
    solvable_goals = 0
    solved_counts: dict[str, int] = {p: 0 for p in prover_tuple}
    unique_solves: dict[str, int] = {p: 0 for p in prover_tuple}
    fastest_wins: dict[str, int] = {p: 0 for p in prover_tuple}
    pairwise_both: dict[str, dict[str, int]] = {p1: {p2: 0 for p2 in prover_tuple} for p1 in prover_tuple}
    pairwise_only: dict[str, dict[str, int]] = {p1: {p2: 0 for p2 in prover_tuple} for p1 in prover_tuple}
    pairwise_faster: dict[str, dict[str, int]] = {p1: {p2: 0 for p2 in prover_tuple} for p1 in prover_tuple}
    pairwise_ratios: dict[str, dict[str, list[float]]] = {p1: {p2: [] for p2 in prover_tuple} for p1 in prover_tuple}

    for goal in goals:
        winners: list[tuple[float, str]] = []
        solved_map: dict[str, float] = {}
        for prover in prover_tuple:
            res = goal.results.get(prover)
            if res is None:
                raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
            if res.effective_verdict(budget_s) == Verdict.VALID:
                solved_counts[prover] += 1
                solved_map[prover] = res.wall_s
                winners.append((res.wall_s, prover))

        if winners:
            solvable_goals += 1
            winners.sort(key=lambda item: (item[0], item[1]))
            fastest_wins[winners[0][1]] += 1
            if len(winners) == 1:
                unique_solves[winners[0][1]] += 1

        for p1 in prover_tuple:
            p1_solved = p1 in solved_map
            for p2 in prover_tuple:
                p2_solved = p2 in solved_map
                if p1_solved and p2_solved:
                    pairwise_both[p1][p2] += 1
                    t1 = solved_map[p1]
                    t2 = solved_map[p2]
                    if t1 < t2:
                        pairwise_faster[p1][p2] += 1
                    ratio = max(t2, speedup_floor_s) / max(t1, speedup_floor_s)
                    pairwise_ratios[p1][p2].append(ratio)
                elif p1_solved and not p2_solved:
                    pairwise_only[p1][p2] += 1

    unprovable_goals = total_goals - solvable_goals
    unprovable_share = (unprovable_goals / total_goals) if total_goals > 0 else 0.0
    solved_share = {p: (solved_counts[p] / solvable_goals) if solvable_goals > 0 else 0.0 for p in prover_tuple}

    pairwise_speedups: dict[str, dict[str, SpeedupStats]] = {}
    for p1 in prover_tuple:
        pairwise_speedups[p1] = {}
        for p2 in prover_tuple:
            ratios = pairwise_ratios[p1][p2]
            if not ratios:
                pairwise_speedups[p1][p2] = SpeedupStats(
                    count=0,
                    median=None,
                    geometric_mean=None,
                    p90=None,
                    max_speedup=None,
                )
            else:
                gmean = math.exp(sum(math.log(r) for r in ratios) / len(ratios))
                pairwise_speedups[p1][p2] = SpeedupStats(
                    count=len(ratios),
                    median=statistics.median(ratios),
                    geometric_mean=gmean,
                    p90=_percentile(ratios, 0.90),
                    max_speedup=max(ratios),
                )

    return ComplementarityReport(
        provers=prover_tuple,
        budget_s=budget_s,
        total_goals=total_goals,
        solvable_goals=solvable_goals,
        unprovable_goals=unprovable_goals,
        unprovable_share=unprovable_share,
        solved_counts=solved_counts,
        solved_share_of_solvable=solved_share,
        unique_solves=unique_solves,
        fastest_wins=fastest_wins,
        pairwise_both_solved=pairwise_both,
        pairwise_p1_only=pairwise_only,
        pairwise_p1_faster_count=pairwise_faster,
        pairwise_speedups=pairwise_speedups,
    )


def compute_project_breakdowns(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    sbs_prover: str | None = None,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    budget_s: float | None = None,
) -> list[ProjectBreakdown]:
    """Compute per-project VC counts, contested counts, unprovable shares, and latency stats."""
    if not goals:
        return []
    resolved_sbs = sbs_prover if sbs_prover is not None else select_sbs_prover(goals, provers, budget_s=budget_s)
    grouped: dict[str, list[GoalRecord]] = {}
    for goal in goals:
        grouped.setdefault(goal.project, []).append(goal)

    breakdowns: list[ProjectBreakdown] = []
    for project in sorted(grouped):
        proj_goals = grouped[project]
        comp = compute_complementarity(proj_goals, provers, budget_s=budget_s)
        contested_mask = classify_contested_goals(
            proj_goals,
            provers=provers,
            sbs_prover=resolved_sbs,
            hard_wall_threshold_s=hard_wall_threshold_s,
            budget_s=budget_s,
        )
        extract_times = [g.feature_extract_ms for g in proj_goals]
        breakdowns.append(
            ProjectBreakdown(
                project=project,
                total_goals=comp.total_goals,
                contested_goals=sum(contested_mask),
                solvable_goals=comp.solvable_goals,
                unprovable_goals=comp.unprovable_goals,
                unprovable_share=comp.unprovable_share,
                solved_by_prover=dict(comp.solved_counts),
                unique_solves_by_prover=dict(comp.unique_solves),
                median_feature_extract_ms=statistics.median(extract_times) if extract_times else 0.0,
                p99_feature_extract_ms=_percentile(extract_times, 0.99),
            )
        )
    return breakdowns


@dataclass(frozen=True)
class Dataset:
    """In-memory collection of validated Contract B goal records."""

    goals: tuple[GoalRecord, ...]
    provers: tuple[str, ...]
    projects: tuple[str, ...]

    @classmethod
    def from_records(
        cls,
        records: Iterable[GoalRecord],
        *,
        provers: Sequence[str] | None = None,
        require_uniform_provers: bool = False,
    ) -> Dataset:
        goal_tuple = tuple(records)
        if provers is not None:
            prover_tuple = tuple(provers)
        else:
            seen_provers: set[str] = set()
            for goal in goal_tuple:
                seen_provers.update(goal.results.keys())
            prover_tuple = tuple(sorted(seen_provers))

        if require_uniform_provers and prover_tuple:
            expected_set = set(prover_tuple)
            for goal in goal_tuple:
                missing = sorted(expected_set - set(goal.results.keys()))
                if missing:
                    raise SchemaValidationError(
                        f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover result(s): "
                        f"{', '.join(missing)}"
                    )

        project_tuple = tuple(sorted({g.project for g in goal_tuple}))
        return cls(goals=goal_tuple, provers=prover_tuple, projects=project_tuple)

    @classmethod
    def from_jsonl(
        cls,
        paths: Path | str | Sequence[Path | str],
        *,
        require_results: bool = False,
        require_uniform_provers: bool = False,
    ) -> Dataset:
        path_list = [Path(paths)] if isinstance(paths, (Path, str)) else [Path(p) for p in paths]
        records: list[GoalRecord] = []
        for path in path_list:
            with path.open("r", encoding="utf-8") as handle:
                for line_no, raw_line in enumerate(handle, start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        parsed = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        raise SchemaValidationError(f"{path}:{line_no}: invalid JSON ({exc.msg})") from exc
                    records.append(
                        parse_goal_record(
                            parsed,
                            require_results=require_results,
                            context=f"{path}:{line_no}",
                        )
                    )
        return cls.from_records(records, require_uniform_provers=require_uniform_provers)

    def save_jsonl(self, path: Path | str) -> None:
        out_path = Path(path)
        lines = [json.dumps(goal.to_dict(), sort_keys=False) for goal in self.goals]
        text = ("\n".join(lines) + "\n") if lines else ""
        _atomic_write_text(out_path, text)

    def save_sqlite(self, db_path: Path | str) -> None:
        """Export this Dataset into a self-contained SQLite cache file."""
        target = Path(db_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            conn = sqlite3.connect(str(tmp_path))
            try:
                feature_cols = ", ".join(f"{k} REAL NOT NULL" for k in FEATURE_KEYS)
                conn.execute(
                    f"""
                    CREATE TABLE goals (
                        goal_pk INTEGER PRIMARY KEY AUTOINCREMENT,
                        schema_version INTEGER NOT NULL,
                        project TEXT NOT NULL,
                        unit TEXT NOT NULL,
                        goal_id TEXT NOT NULL,
                        goal_kind TEXT NOT NULL,
                        qed_time_s REAL NOT NULL,
                        feature_extract_ms REAL NOT NULL,
                        {feature_cols}
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE prover_results (
                        goal_pk INTEGER NOT NULL,
                        prover TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        wall_s REAL NOT NULL,
                        prover_time_s REAL NOT NULL,
                        steps INTEGER NOT NULL,
                        PRIMARY KEY (goal_pk, prover),
                        FOREIGN KEY (goal_pk) REFERENCES goals(goal_pk)
                    )
                    """
                )
                conn.execute("CREATE INDEX idx_goals_project ON goals(project)")
                conn.execute("CREATE INDEX idx_results_prover_verdict ON prover_results(prover, verdict)")

                placeholders = ", ".join(["?"] * (7 + len(FEATURE_KEYS)))
                insert_goal_sql = (
                    f"INSERT INTO goals (schema_version, project, unit, goal_id, goal_kind, "
                    f"qed_time_s, feature_extract_ms, {', '.join(FEATURE_KEYS)}) VALUES ({placeholders})"
                )
                insert_res_sql = (
                    "INSERT INTO prover_results (goal_pk, prover, verdict, wall_s, prover_time_s, steps) "
                    "VALUES (?, ?, ?, ?, ?, ?)"
                )

                with conn:
                    for goal in self.goals:
                        cur = conn.execute(
                            insert_goal_sql,
                            (
                                goal.schema_version,
                                goal.project,
                                goal.unit,
                                goal.goal_id,
                                goal.goal_kind,
                                goal.qed_time_s,
                                goal.feature_extract_ms,
                                *(goal.features[k] for k in FEATURE_KEYS),
                            ),
                        )
                        goal_pk = cur.lastrowid
                        for prover, res in goal.results.items():
                            conn.execute(
                                insert_res_sql,
                                (
                                    goal_pk,
                                    prover,
                                    res.verdict.value,
                                    res.wall_s,
                                    res.prover_time_s,
                                    res.steps,
                                ),
                            )
            finally:
                conn.close()
            os.replace(tmp_path, target)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise

    @classmethod
    def from_sqlite(
        cls,
        db_path: Path | str,
        *,
        require_results: bool = False,
        require_uniform_provers: bool = False,
    ) -> Dataset:
        """Load and validate a Dataset from a SQLite cache created by save_sqlite."""
        source = Path(db_path)
        conn = sqlite3.connect(str(source))
        try:
            goal_rows = conn.execute(
                f"SELECT goal_pk, schema_version, project, unit, goal_id, goal_kind, "
                f"qed_time_s, feature_extract_ms, {', '.join(FEATURE_KEYS)} "
                f"FROM goals ORDER BY goal_pk ASC"
            ).fetchall()
            res_rows = conn.execute(
                "SELECT goal_pk, prover, verdict, wall_s, prover_time_s, steps "
                "FROM prover_results ORDER BY goal_pk ASC, prover ASC"
            ).fetchall()
        finally:
            conn.close()

        results_by_pk: dict[int, dict[str, dict[str, Any]]] = {}
        for goal_pk, prover, verdict, wall_s, prover_time_s, steps in res_rows:
            results_by_pk.setdefault(int(goal_pk), {})[str(prover)] = {
                "verdict": str(verdict),
                "wall_s": float(wall_s),
                "prover_time_s": float(prover_time_s),
                "steps": int(steps),
            }

        records: list[GoalRecord] = []
        for row in goal_rows:
            goal_pk = int(row[0])
            features = {key: float(row[8 + idx]) for idx, key in enumerate(FEATURE_KEYS)}
            raw = {
                "schema_version": int(row[1]),
                "project": row[2],
                "unit": row[3],
                "goal_id": row[4],
                "goal_kind": row[5],
                "qed_time_s": float(row[6]),
                "feature_extract_ms": float(row[7]),
                "features": features,
                "results": results_by_pk.get(goal_pk, {}),
            }
            records.append(
                parse_goal_record(
                    raw,
                    require_results=require_results,
                    context=f"{source}:goal_pk={goal_pk}",
                )
            )
        return cls.from_records(records, require_uniform_provers=require_uniform_provers)

    def filter_projects(self, projects: Collection[str]) -> Dataset:
        allowed = set(projects)
        return Dataset.from_records(
            [g for g in self.goals if g.project in allowed],
            provers=self.provers,
        )

    def exclude_project(self, project: str) -> Dataset:
        return Dataset.from_records(
            [g for g in self.goals if g.project != project],
            provers=self.provers,
        )

    def by_project(self) -> dict[str, list[GoalRecord]]:
        grouped: dict[str, list[GoalRecord]] = {}
        for goal in self.goals:
            grouped.setdefault(goal.project, []).append(goal)
        return grouped

    def complementarity(self, *, budget_s: float | None = None) -> ComplementarityReport:
        return compute_complementarity(self.goals, self.provers, budget_s=budget_s)

    def project_breakdowns(
        self,
        *,
        sbs_prover: str | None = None,
        hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
        budget_s: float | None = None,
    ) -> list[ProjectBreakdown]:
        return compute_project_breakdowns(
            self.goals,
            self.provers,
            sbs_prover=sbs_prover,
            hard_wall_threshold_s=hard_wall_threshold_s,
            budget_s=budget_s,
        )
