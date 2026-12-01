"""Contract C policy engine, exact rollover simulator, LOPO baselines, and Step 0 gate.

Implements:
- Contract C ``policy.json`` validation, serialization, and decision-tree evaluation.
- Exact discrete-event sequential schedule simulator with early-Unknown rollover
  matching ``wp_sched_probe.ml`` verbatim.
- Strict Leave-One-Project-Out (LOPO) evaluation of all 6 baselines across budgets
  ``T in (2.0, 5.0, 10.0)``: SBS, Stock Parallel Race, LOPO-fit OSS, LOPO-fit Rule3,
  VBS-realistic, and Unconstrained VBS.
- Step 0 Three-Way Gate (STOP / PIVOT / GO) and Pareto / per-project regression reports.
"""

from __future__ import annotations

import itertools
import json
import math
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Literal, TypeGuard

from wp_scheduler.dataset import (
    DEFAULT_HARD_WALL_THRESHOLD_S,
    FEATURE_KEY_SET,
    ComplementarityReport,
    Dataset,
    GoalRecord,
    Verdict,
    compute_complementarity,
    is_contested_goal,
    select_sbs_prover,
)

CONTRACT_C_SCHEMA_VERSION = 1
DEFAULT_BUDGETS: tuple[float, ...] = (2.0, 5.0, 10.0)
POLICY_NAMES: tuple[str, ...] = (
    "sbs",
    "parallel_race",
    "oss",
    "rule3",
    "vbs_realistic",
    "vbs_unconstrained",
)
RULE3_FEATURES: tuple[str, str, str] = ("has_bitvec", "has_float", "has_nonlinear")

# Fraction templates summing to 1.0 for candidate schedule generation.
_TWO_PROVER_SPLITS: tuple[tuple[float, ...], ...] = (
    (0.05, 0.95),
    (0.10, 0.90),
    (0.20, 0.80),
    (0.35, 0.65),
    (0.50, 0.50),
    (0.70, 0.30),
    (0.85, 0.15),
)
_TWO_PROVER_PRESOLVE_SPLITS: tuple[tuple[float, float, float], ...] = (
    (0.05, 0.45, 0.50),
    (0.10, 0.45, 0.45),
    (0.05, 0.60, 0.35),
)
_THREE_PROVER_SPLITS: tuple[tuple[float, float, float], ...] = (
    (0.03, 0.25, 0.72),
    (0.05, 0.30, 0.65),
    (0.10, 0.30, 0.60),
    (0.10, 0.45, 0.45),
    (0.15, 0.35, 0.50),
    (0.20, 0.30, 0.50),
    (0.20, 0.40, 0.40),
    (0.34, 0.33, 0.33),
    (0.40, 0.30, 0.30),
    (0.50, 0.25, 0.25),
    (0.60, 0.20, 0.20),
    (0.70, 0.15, 0.15),
    (0.80, 0.10, 0.10),
    (0.90, 0.05, 0.05),
)
_THREE_PROVER_PRESOLVE_SPLITS: tuple[tuple[float, float, float, float], ...] = (
    (0.03, 0.25, 0.35, 0.37),
    (0.05, 0.25, 0.35, 0.35),
    (0.10, 0.25, 0.30, 0.35),
    (0.05, 0.20, 0.25, 0.50),
    (0.10, 0.30, 0.30, 0.30),
)


class PolicyValidationError(ValueError):
    """Raised when a Contract C policy dict or file is invalid."""


class GateDecision(StrEnum):
    """Step 0 Three-Way Gate outcome."""

    STOP = "STOP"
    PIVOT = "PIVOT"
    GO = "GO"


ObjectiveKind = Literal["par2", "proved_then_cpu"]


def _is_real_number(value: Any) -> TypeGuard[int | float]:
    if isinstance(value, bool):
        return False
    if not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


@dataclass(frozen=True)
class ScheduleStep:
    """Single prover slice inside a Contract C schedule."""

    prover: str
    timeout_s: float

    def to_list(self) -> list[Any]:
        return [self.prover, self.timeout_s]


@dataclass(frozen=True)
class LeafNode:
    """Decision-tree leaf selecting a named schedule."""

    schedule: str

    def to_dict(self) -> dict[str, Any]:
        return {"schedule": self.schedule}


@dataclass(frozen=True)
class SplitNode:
    """Decision-tree internal split: features[feature] <= threshold -> le, else gt."""

    feature: str
    threshold: float
    le: TreeNode
    gt: TreeNode

    def to_dict(self) -> dict[str, Any]:
        return {
            "feature": self.feature,
            "threshold": self.threshold,
            "le": self.le.to_dict(),
            "gt": self.gt.to_dict(),
        }


TreeNode = LeafNode | SplitNode


@dataclass(frozen=True)
class Policy:
    """Validated Contract C scheduling policy (OSS, Rule3, or distilled Model B)."""

    schema_version: int
    policy_name: str
    budget_s: float
    rollover_early_unknown: bool
    schedules: dict[str, tuple[ScheduleStep, ...]]
    tree: TreeNode

    def select_schedule_id(self, features: Mapping[str, float]) -> str:
        return evaluate_tree(self.tree, features)

    def select_schedule(self, features: Mapping[str, float]) -> tuple[str, tuple[ScheduleStep, ...]]:
        schedule_id = self.select_schedule_id(features)
        return schedule_id, self.schedules[schedule_id]

    def to_dict(self) -> dict[str, Any]:
        return policy_to_dict(self)


def evaluate_tree(node: TreeNode, features: Mapping[str, float]) -> str:
    """Evaluate a Contract C decision tree on a feature dict (<= -> le, else gt)."""
    current: TreeNode = node
    while isinstance(current, SplitNode):
        if current.feature not in features:
            raise KeyError(f"Feature '{current.feature}' missing from feature mapping")
        value = float(features[current.feature])
        current = current.le if value <= current.threshold else current.gt
    return current.schedule


def _parse_tree_node(raw: Any, schedule_ids: set[str], *, path: str = "tree") -> TreeNode:
    if not isinstance(raw, Mapping):
        raise PolicyValidationError(f"{path}: node must be a JSON object")
    keys = set(raw.keys())
    if keys == {"schedule"}:
        sched = raw["schedule"]
        if not isinstance(sched, str) or not sched.strip():
            raise PolicyValidationError(f"{path}.schedule: must be a non-empty string")
        if sched not in schedule_ids:
            raise PolicyValidationError(f"{path}.schedule: unknown schedule '{sched}'")
        return LeafNode(schedule=sched)
    if keys == {"feature", "threshold", "le", "gt"}:
        feature = raw["feature"]
        if not isinstance(feature, str) or feature not in FEATURE_KEY_SET:
            raise PolicyValidationError(f"{path}.feature: '{feature}' is not one of the 21 Contract B feature keys")
        threshold = raw["threshold"]
        if not _is_real_number(threshold):
            raise PolicyValidationError(f"{path}.threshold: must be a finite number")
        le_node = _parse_tree_node(raw["le"], schedule_ids, path=f"{path}.le")
        gt_node = _parse_tree_node(raw["gt"], schedule_ids, path=f"{path}.gt")
        return SplitNode(feature=feature, threshold=float(threshold), le=le_node, gt=gt_node)
    raise PolicyValidationError(
        f"{path}: node keys must be either {{'schedule'}} or {{'feature', 'threshold', 'le', 'gt'}}, got {sorted(keys)}"
    )


def validate_policy_dict(raw: Mapping[str, Any]) -> Policy:
    """Strictly validate a Contract C policy dict and return a typed Policy."""
    if not isinstance(raw, Mapping):
        raise PolicyValidationError("policy must be a JSON object")

    schema_version = raw.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != CONTRACT_C_SCHEMA_VERSION:
        raise PolicyValidationError(f"schema_version must be {CONTRACT_C_SCHEMA_VERSION}, got {schema_version!r}")

    policy_name = raw.get("policy_name")
    if not isinstance(policy_name, str) or not policy_name.strip():
        raise PolicyValidationError("policy_name must be a non-empty string")

    budget_s_raw = raw.get("budget_s")
    if not _is_real_number(budget_s_raw) or float(budget_s_raw) <= 0.0:
        raise PolicyValidationError(f"budget_s must be a finite float > 0, got {budget_s_raw!r}")
    budget_s = float(budget_s_raw)

    rollover = raw.get("rollover_early_unknown")
    if not isinstance(rollover, bool):
        raise PolicyValidationError("rollover_early_unknown must be a boolean")

    raw_schedules = raw.get("schedules")
    if not isinstance(raw_schedules, Mapping) or not raw_schedules:
        raise PolicyValidationError("schedules must be a non-empty JSON object")

    schedules: dict[str, tuple[ScheduleStep, ...]] = {}
    for sched_id, raw_steps in raw_schedules.items():
        if not isinstance(sched_id, str) or not sched_id.strip():
            raise PolicyValidationError("schedule identifier must be a non-empty string")
        if not isinstance(raw_steps, list) or not raw_steps:
            raise PolicyValidationError(f"schedules['{sched_id}'] must be a non-empty list of [prover, timeout_s]")
        parsed_steps: list[ScheduleStep] = []
        total_slice = 0.0
        for idx, item in enumerate(raw_steps):
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                raise PolicyValidationError(
                    f"schedules['{sched_id}'][{idx}] must be a 2-element [prover, timeout_s] pair"
                )
            prover_name, slice_raw = item[0], item[1]
            if not isinstance(prover_name, str) or not prover_name.strip():
                raise PolicyValidationError(f"schedules['{sched_id}'][{idx}][0] prover name must be a non-empty string")
            if not _is_real_number(slice_raw) or float(slice_raw) <= 0.0:
                raise PolicyValidationError(
                    f"schedules['{sched_id}'][{idx}][1] slice timeout must be a finite float > 0"
                )
            slice_s = float(slice_raw)
            total_slice += slice_s
            parsed_steps.append(ScheduleStep(prover=prover_name, timeout_s=slice_s))
        if total_slice > budget_s + 1e-6:
            raise PolicyValidationError(
                f"schedules['{sched_id}'] total slice sum {total_slice:.6f}s exceeds budget_s {budget_s:.6f}s"
            )
        schedules[sched_id] = tuple(parsed_steps)

    tree = _parse_tree_node(raw.get("tree"), set(schedules.keys()))
    return Policy(
        schema_version=schema_version,
        policy_name=policy_name,
        budget_s=budget_s,
        rollover_early_unknown=rollover,
        schedules=schedules,
        tree=tree,
    )


def policy_to_dict(policy: Policy) -> dict[str, Any]:
    """Serialize a typed Policy into a Contract C JSON-compatible dict."""
    return {
        "schema_version": policy.schema_version,
        "policy_name": policy.policy_name,
        "budget_s": policy.budget_s,
        "rollover_early_unknown": policy.rollover_early_unknown,
        "schedules": {sched_id: [step.to_list() for step in steps] for sched_id, steps in policy.schedules.items()},
        "tree": policy.tree.to_dict(),
    }


def load_policy(path: Path | str) -> Policy:
    """Read and validate a Contract C policy.json file."""
    src = Path(path)
    raw = json.loads(src.read_text(encoding="utf-8"))
    return validate_policy_dict(raw)


def save_policy(policy: Policy, path: Path | str) -> None:
    """Atomically write a validated Contract C policy.json with LF line endings."""
    payload = policy_to_dict(policy)
    validate_policy_dict(payload)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=f".{target.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


@dataclass(frozen=True)
class StepExecution:
    """Trace record for one executed step in a sequential schedule simulation."""

    prover: str
    requested_s: float
    effective_s: float
    elapsed_wall_s: float
    observed_verdict: Verdict
    prover_time_s: float


@dataclass(frozen=True)
class GoalSimulationResult:
    """Outcome of executing a schedule or baseline policy on one GoalRecord."""

    proved: bool
    final_verdict: Verdict
    winning_prover: str | None
    wall_s: float
    cpu_s: float
    prover_time_s: float
    schedule_id: str | None = None
    steps: tuple[StepExecution, ...] = ()


def simulate_schedule(
    goal: GoalRecord,
    steps: Sequence[ScheduleStep | tuple[str, float]],
    *,
    budget_s: float,
    rollover_early_unknown: bool = True,
    schedule_id: str | None = None,
) -> GoalSimulationResult:
    """Simulate a sequential schedule on one goal using the exact Contract C rollover rule.

    Pinned Contract C rollover rule (verbatim match with ``wp_sched_probe.ml``):
    - Initialize ``remaining = budget_s``, ``carry = 0.0``.
    - For each step ``(prover, t_i)``:
      - If ``remaining <= 0.0``, stop.
      - ``eff_t = min(t_i + carry, remaining)`` if ``rollover_early_unknown`` else ``min(t_i, remaining)``.
      - If ground-truth verdict is ``Valid`` and ``p_wall <= eff_t``:
        step succeeds (``Valid``) in ``elapsed = p_wall``; stop (proved).
      - Else if ground-truth verdict is NOT ``Valid`` and NOT ``Timeout`` and ``p_wall < eff_t``:
        step finishes early in ``elapsed = p_wall``; ``remaining = max(0.0, remaining - elapsed)``;
        ``carry = eff_t - elapsed`` if ``rollover_early_unknown`` else ``0.0``.
      - Else:
        step times out at ``elapsed = eff_t``; ``remaining = max(0.0, remaining - elapsed)``;
        ``carry = 0.0``.
    """
    remaining = float(budget_s)
    carry = 0.0
    total_wall_s = 0.0
    total_prover_time_s = 0.0
    trace: list[StepExecution] = []
    proved = False
    winning_prover: str | None = None
    final_verdict = Verdict.NO_RESULT

    for raw_step in steps:
        if remaining <= 0.0:
            break
        step = raw_step if isinstance(raw_step, ScheduleStep) else ScheduleStep(raw_step[0], float(raw_step[1]))
        eff_t = min(step.timeout_s + carry, remaining) if rollover_early_unknown else min(step.timeout_s, remaining)
        if eff_t <= 0.0:
            break

        res = goal.results.get(step.prover)
        if res is None:
            raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{step.prover}'")

        p_wall = res.wall_s
        if res.verdict == Verdict.VALID and p_wall <= eff_t:
            elapsed = p_wall
            step_prover_time = res.prover_time_s
            total_wall_s += elapsed
            total_prover_time_s += step_prover_time
            trace.append(
                StepExecution(
                    prover=step.prover,
                    requested_s=step.timeout_s,
                    effective_s=eff_t,
                    elapsed_wall_s=elapsed,
                    observed_verdict=Verdict.VALID,
                    prover_time_s=step_prover_time,
                )
            )
            proved = True
            winning_prover = step.prover
            final_verdict = Verdict.VALID
            break

        if res.verdict not in (Verdict.VALID, Verdict.TIMEOUT) and p_wall < eff_t:
            elapsed = p_wall
            step_prover_time = res.prover_time_s
            remaining = max(0.0, remaining - elapsed)
            carry = (eff_t - elapsed) if rollover_early_unknown else 0.0
            total_wall_s += elapsed
            total_prover_time_s += step_prover_time
            trace.append(
                StepExecution(
                    prover=step.prover,
                    requested_s=step.timeout_s,
                    effective_s=eff_t,
                    elapsed_wall_s=elapsed,
                    observed_verdict=res.verdict,
                    prover_time_s=step_prover_time,
                )
            )
            final_verdict = res.verdict
        else:
            elapsed = eff_t
            step_prover_time = min(res.prover_time_s, eff_t) if res.prover_time_s > 0.0 else 0.0
            remaining = max(0.0, remaining - elapsed)
            carry = 0.0
            total_wall_s += elapsed
            total_prover_time_s += step_prover_time
            trace.append(
                StepExecution(
                    prover=step.prover,
                    requested_s=step.timeout_s,
                    effective_s=eff_t,
                    elapsed_wall_s=elapsed,
                    observed_verdict=Verdict.TIMEOUT,
                    prover_time_s=step_prover_time,
                )
            )
            final_verdict = Verdict.TIMEOUT

    return GoalSimulationResult(
        proved=proved,
        final_verdict=final_verdict,
        winning_prover=winning_prover,
        wall_s=total_wall_s,
        cpu_s=total_wall_s,
        prover_time_s=total_prover_time_s,
        schedule_id=schedule_id,
        steps=tuple(trace),
    )


def simulate_policy(
    goal: GoalRecord,
    policy: Policy,
    *,
    budget_override_s: float | None = None,
) -> GoalSimulationResult:
    """Evaluate a Contract C Policy on one GoalRecord."""
    sched_id, steps = policy.select_schedule(goal.features)
    budget = policy.budget_s if budget_override_s is None else budget_override_s
    return simulate_schedule(
        goal,
        steps,
        budget_s=budget,
        rollover_early_unknown=policy.rollover_early_unknown,
        schedule_id=sched_id,
    )


def simulate_parallel_race_goal(
    goal: GoalRecord,
    provers: Sequence[str],
    *,
    budget_s: float,
) -> GoalSimulationResult:
    """Simulate Stock Parallel Race (all provers racing concurrently up to budget_s).

    When any prover proves within budget_s, all still-running siblings are cancelled at
    the winning prover's wall_s. On unprovable goals where all provers time out,
    wall_s reaches budget_s and cpu_s reaches len(provers) * budget_s (3*T for 3 provers).
    """
    if not provers:
        raise ValueError("Cannot simulate parallel race with empty prover list")

    finish_times: dict[str, float] = {}
    prover_times: dict[str, float] = {}
    valid_winners: list[tuple[float, str]] = []
    any_timeout = False
    last_verdict = Verdict.NO_RESULT

    for prover in provers:
        res = goal.results.get(prover)
        if res is None:
            raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
        if res.verdict == Verdict.VALID and res.wall_s <= budget_s:
            finish_times[prover] = res.wall_s
            prover_times[prover] = res.prover_time_s
            valid_winners.append((res.wall_s, prover))
        elif res.verdict not in (Verdict.VALID, Verdict.TIMEOUT) and res.wall_s < budget_s:
            finish_times[prover] = res.wall_s
            prover_times[prover] = res.prover_time_s
            last_verdict = res.verdict
        else:
            finish_times[prover] = budget_s
            prover_times[prover] = min(res.prover_time_s, budget_s) if res.prover_time_s > 0.0 else 0.0
            any_timeout = True

    if valid_winners:
        valid_winners.sort(key=lambda item: (item[0], item[1]))
        win_wall, win_prover = valid_winners[0]
        total_cpu = sum(min(finish_times[p], win_wall) for p in provers)
        total_ptime = sum(min(prover_times[p], win_wall) for p in provers)
        return GoalSimulationResult(
            proved=True,
            final_verdict=Verdict.VALID,
            winning_prover=win_prover,
            wall_s=win_wall,
            cpu_s=total_cpu,
            prover_time_s=total_ptime,
            schedule_id="parallel_race",
        )

    wall_s = max(finish_times.values())
    total_cpu = sum(finish_times.values())
    total_ptime = sum(prover_times.values())
    return GoalSimulationResult(
        proved=False,
        final_verdict=Verdict.TIMEOUT if any_timeout else last_verdict,
        winning_prover=None,
        wall_s=wall_s,
        cpu_s=total_cpu,
        prover_time_s=total_ptime,
        schedule_id="parallel_race",
    )


def simulate_vbs_realistic_goal(
    goal: GoalRecord,
    provers: Sequence[str],
    *,
    budget_s: float,
    cap_unprovable_by_early_unknown: bool = True,
) -> GoalSimulationResult:
    """Simulate VBS-realistic: oracle on provable goals, sound completeness floor on unprovable goals.

    On provable goals (at least one prover Valid with wall_s <= budget_s), picks the
    fastest Valid prover. On unprovable goals, spends full budget_s whenever any prover
    times out or cumulative non-timeout solver wall_s reaches budget_s; when
    ``cap_unprovable_by_early_unknown`` is True and all provers return early non-Timeout
    verdicts summing to less than budget_s, uses that exact completeness-tail sum so
    ``VBS-realistic <= OSS`` remains a valid lower bound for every sound sequential schedule.
    """
    if not provers:
        raise ValueError("Cannot simulate VBS-realistic with empty prover list")

    valid_winners: list[tuple[float, str, float]] = []
    unprovable_sum = 0.0
    any_timeout = False
    last_verdict = Verdict.NO_RESULT
    total_ptime = 0.0

    for prover in provers:
        res = goal.results.get(prover)
        if res is None:
            raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
        if res.verdict == Verdict.VALID and res.wall_s <= budget_s:
            valid_winners.append((res.wall_s, prover, res.prover_time_s))
        elif res.verdict not in (Verdict.VALID, Verdict.TIMEOUT) and res.wall_s < budget_s:
            unprovable_sum += res.wall_s
            total_ptime += res.prover_time_s
            last_verdict = res.verdict
        else:
            unprovable_sum += budget_s
            total_ptime += min(res.prover_time_s, budget_s) if res.prover_time_s > 0.0 else 0.0
            any_timeout = True

    if valid_winners:
        valid_winners.sort(key=lambda item: (item[0], item[1]))
        win_wall, win_prover, win_ptime = valid_winners[0]
        return GoalSimulationResult(
            proved=True,
            final_verdict=Verdict.VALID,
            winning_prover=win_prover,
            wall_s=win_wall,
            cpu_s=win_wall,
            prover_time_s=win_ptime,
            schedule_id="vbs_realistic",
        )

    cost = min(budget_s, unprovable_sum) if cap_unprovable_by_early_unknown else budget_s
    return GoalSimulationResult(
        proved=False,
        final_verdict=Verdict.TIMEOUT if (any_timeout or not cap_unprovable_by_early_unknown) else last_verdict,
        winning_prover=None,
        wall_s=cost,
        cpu_s=cost,
        prover_time_s=min(total_ptime, cost),
        schedule_id="vbs_realistic",
    )


def simulate_vbs_unconstrained_goal(
    goal: GoalRecord,
    provers: Sequence[str],
    *,
    budget_s: float,
) -> GoalSimulationResult:
    """Simulate Unconstrained VBS: oracle on provable goals, 0.0s on unprovable goals."""
    if not provers:
        raise ValueError("Cannot simulate Unconstrained VBS with empty prover list")

    valid_winners: list[tuple[float, str, float]] = []
    for prover in provers:
        res = goal.results.get(prover)
        if res is None:
            raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
        if res.verdict == Verdict.VALID and res.wall_s <= budget_s:
            valid_winners.append((res.wall_s, prover, res.prover_time_s))

    if valid_winners:
        valid_winners.sort(key=lambda item: (item[0], item[1]))
        win_wall, win_prover, win_ptime = valid_winners[0]
        return GoalSimulationResult(
            proved=True,
            final_verdict=Verdict.VALID,
            winning_prover=win_prover,
            wall_s=win_wall,
            cpu_s=win_wall,
            prover_time_s=win_ptime,
            schedule_id="vbs_unconstrained",
        )

    return GoalSimulationResult(
        proved=False,
        final_verdict=Verdict.TIMEOUT,
        winning_prover=None,
        wall_s=0.0,
        cpu_s=0.0,
        prover_time_s=0.0,
        schedule_id="vbs_unconstrained",
    )


def _scale_fractions(fractions: Sequence[float], budget_s: float) -> tuple[float, ...]:
    """Scale positive fractions summing to ~1.0 into clean rounded slices <= budget_s."""
    scaled = [round(budget_s * f, 6) for f in fractions]
    total = sum(scaled)
    if total > budget_s:
        diff = total - budget_s
        scaled[-1] = max(1e-6, round(scaled[-1] - diff, 6))
    return tuple(scaled)


def generate_candidate_schedules(
    provers: Sequence[str],
    budget_s: float,
) -> list[tuple[ScheduleStep, ...]]:
    """Generate deterministic completeness-preserving candidate schedules within budget_s."""
    prover_list = list(provers)
    n = len(prover_list)
    if n == 0:
        raise ValueError("Cannot generate candidate schedules for empty prover list")
    if budget_s <= 0.0:
        raise ValueError(f"budget_s must be > 0, got {budget_s}")

    candidates: list[tuple[ScheduleStep, ...]] = []
    seen: set[tuple[tuple[str, float], ...]] = set()

    def _add(raw_steps: list[tuple[str, float]]) -> None:
        key = tuple(raw_steps)
        if key not in seen:
            seen.add(key)
            candidates.append(tuple(ScheduleStep(p, t) for p, t in raw_steps))

    if n == 1:
        _add([(prover_list[0], round(budget_s, 6))])
        return candidates

    if n == 2:
        for p1, p2 in itertools.permutations(prover_list, 2):
            for split2 in _TWO_PROVER_SPLITS:
                t1, t2 = _scale_fractions(split2, budget_s)
                _add([(p1, t1), (p2, t2)])
            for pre2 in _TWO_PROVER_PRESOLVE_SPLITS:
                t1, t2, t3 = _scale_fractions(pre2, budget_s)
                _add([(p1, t1), (p2, t2), (p1, t3)])
        return candidates

    if n == 3:
        for p1, p2, p3 in itertools.permutations(prover_list, 3):
            for split3 in _THREE_PROVER_SPLITS:
                t1, t2, t3 = _scale_fractions(split3, budget_s)
                _add([(p1, t1), (p2, t2), (p3, t3)])
            for pre3 in _THREE_PROVER_PRESOLVE_SPLITS:
                t1, t2, t3, t4 = _scale_fractions(pre3, budget_s)
                _add([(p1, t1), (p2, t2), (p3, t3), (p1, t4)])
        return candidates

    # General fallback for >= 4 provers: round-robin / primary-heavy permutations.
    eq = round(budget_s / n, 6)
    for primary in prover_list:
        rest = [p for p in prover_list if p != primary]
        _add([(primary, eq), *((p, eq) for p in rest)])
        primary_hi = round(budget_s * 0.5, 6)
        other_lo = round((budget_s - primary_hi) / len(rest), 6)
        _add([(primary, primary_hi), *((p, other_lo) for p in rest)])
        primary_pre = round(budget_s * 0.05, 6)
        other_mid = round((budget_s - primary_pre) / len(rest), 6)
        _add([(primary, primary_pre), *((p, other_mid) for p in rest)])
    return candidates


def _score_schedule_fast(
    encoded_goals: Sequence[dict[str, tuple[int, float]]],
    steps: tuple[ScheduleStep, ...],
    *,
    budget_s: float,
    rollover_early_unknown: bool,
    objective: ObjectiveKind,
) -> tuple[float, int, float]:
    """Fast exact scoring of one candidate schedule across pre-encoded goals.

    Encoded verdict codes: 1 = Valid, 2 = Timeout, 0 = early non-Valid/non-Timeout.
    Returns ``(loss, -proved_count, total_cpu_s)`` where lower is better.
    """
    proved = 0
    total_cpu = 0.0
    total_loss = 0.0
    unproved_penalty = 2.0 * budget_s

    for goal_map in encoded_goals:
        remaining = budget_s
        carry = 0.0
        goal_cpu = 0.0
        goal_proved = False

        for step in steps:
            if remaining <= 0.0:
                break
            eff_t = step.timeout_s + carry if rollover_early_unknown else step.timeout_s
            if eff_t > remaining:
                eff_t = remaining
            if eff_t <= 0.0:
                break
            code, p_wall = goal_map[step.prover]
            if code == 1 and p_wall <= eff_t:
                goal_cpu += p_wall
                goal_proved = True
                break
            if code == 0 and p_wall < eff_t:
                goal_cpu += p_wall
                remaining = remaining - p_wall
                if remaining < 0.0:
                    remaining = 0.0
                carry = (eff_t - p_wall) if rollover_early_unknown else 0.0
            else:
                goal_cpu += eff_t
                remaining = remaining - eff_t
                if remaining < 0.0:
                    remaining = 0.0
                carry = 0.0

        total_cpu += goal_cpu
        if goal_proved:
            proved += 1
            total_loss += goal_cpu
        else:
            total_loss += goal_cpu + unproved_penalty

    if objective == "proved_then_cpu":
        return (float(-proved), -proved, total_cpu)
    return (total_loss, -proved, total_cpu)


def _encode_goals_for_search(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
) -> list[dict[str, tuple[int, float]]]:
    encoded: list[dict[str, tuple[int, float]]] = []
    for goal in goals:
        row: dict[str, tuple[int, float]] = {}
        for prover in provers:
            res = goal.results.get(prover)
            if res is None:
                raise KeyError(f"Goal '{goal.project}/{goal.unit}/{goal.goal_id}' missing prover '{prover}'")
            if res.verdict == Verdict.VALID:
                code = 1
            elif res.verdict == Verdict.TIMEOUT:
                code = 2
            else:
                code = 0
            row[prover] = (code, res.wall_s)
        encoded.append(row)
    return encoded


def select_best_schedule(
    goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float,
    candidates: Sequence[tuple[ScheduleStep, ...]] | None = None,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
    fallback_schedule: tuple[ScheduleStep, ...] | None = None,
) -> tuple[ScheduleStep, ...]:
    """Select the lowest-loss candidate schedule strictly on ``goals``."""
    pool = list(candidates) if candidates is not None else generate_candidate_schedules(provers, budget_s)
    if not pool:
        raise ValueError("Candidate schedule pool must not be empty")
    if not goals:
        return fallback_schedule if fallback_schedule is not None else pool[0]

    encoded = _encode_goals_for_search(goals, provers)
    best_schedule = fallback_schedule if fallback_schedule is not None else pool[0]
    best_score = _score_schedule_fast(
        encoded,
        best_schedule,
        budget_s=budget_s,
        rollover_early_unknown=rollover_early_unknown,
        objective=objective,
    )

    for cand in pool:
        score = _score_schedule_fast(
            encoded,
            cand,
            budget_s=budget_s,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
        )
        # Prefer fallback_schedule on ties to avoid unnecessary divergence.
        if score[0] < best_score[0] - 1e-12 or (
            abs(score[0] - best_score[0]) <= 1e-12 and (score[1], score[2]) < (best_score[1], best_score[2] - 1e-12)
        ):
            best_score = score
            best_schedule = cand

    return best_schedule


def fit_oss(
    train_goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
    policy_name: str = "oss",
    candidates: Sequence[tuple[ScheduleStep, ...]] | None = None,
) -> Policy:
    """Fit a 0-feature Optimal Static Schedule (OSS) strictly on train_goals."""
    best_steps = select_best_schedule(
        train_goals,
        provers,
        budget_s=budget_s,
        candidates=candidates,
        rollover_early_unknown=rollover_early_unknown,
        objective=objective,
    )
    return Policy(
        schema_version=CONTRACT_C_SCHEMA_VERSION,
        policy_name=policy_name,
        budget_s=float(budget_s),
        rollover_early_unknown=rollover_early_unknown,
        schedules={"s_oss": best_steps},
        tree=LeafNode(schedule="s_oss"),
    )


def fit_rule3(
    train_goals: Sequence[GoalRecord],
    provers: Sequence[str],
    *,
    budget_s: float,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
    min_bucket_goals: int = 3,
    policy_name: str = "rule3",
    candidates: Sequence[tuple[ScheduleStep, ...]] | None = None,
) -> Policy:
    """Fit a depth-3 Contract C policy over {has_bitvec, has_float, has_nonlinear} strictly on train_goals.

    Tree topology (threshold 0.5 on boolean AST flags):
    - ``has_bitvec > 0.5`` -> ``s_bitvec``
    - else ``has_float > 0.5`` -> ``s_float``
    - else ``has_nonlinear > 0.5`` -> ``s_nonlinear``
    - else -> ``s_default``

    Any bucket with fewer than ``min_bucket_goals`` training goals falls back to the
    training-fit OSS schedule so sparse theory flags never overfit.
    """
    pool = list(candidates) if candidates is not None else generate_candidate_schedules(provers, budget_s)
    oss_steps = select_best_schedule(
        train_goals,
        provers,
        budget_s=budget_s,
        candidates=pool,
        rollover_early_unknown=rollover_early_unknown,
        objective=objective,
    )

    bitvec_goals: list[GoalRecord] = []
    float_goals: list[GoalRecord] = []
    nonlin_goals: list[GoalRecord] = []
    default_goals: list[GoalRecord] = []

    for goal in train_goals:
        if goal.features["has_bitvec"] > 0.5:
            bitvec_goals.append(goal)
        elif goal.features["has_float"] > 0.5:
            float_goals.append(goal)
        elif goal.features["has_nonlinear"] > 0.5:
            nonlin_goals.append(goal)
        else:
            default_goals.append(goal)

    def _fit_bucket(bucket: list[GoalRecord]) -> tuple[ScheduleStep, ...]:
        if len(bucket) < min_bucket_goals:
            return oss_steps
        return select_best_schedule(
            bucket,
            provers,
            budget_s=budget_s,
            candidates=pool,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
            fallback_schedule=oss_steps,
        )

    schedules = {
        "s_bitvec": _fit_bucket(bitvec_goals),
        "s_float": _fit_bucket(float_goals),
        "s_nonlinear": _fit_bucket(nonlin_goals),
        "s_default": _fit_bucket(default_goals),
    }
    tree: TreeNode = SplitNode(
        feature="has_bitvec",
        threshold=0.5,
        gt=LeafNode(schedule="s_bitvec"),
        le=SplitNode(
            feature="has_float",
            threshold=0.5,
            gt=LeafNode(schedule="s_float"),
            le=SplitNode(
                feature="has_nonlinear",
                threshold=0.5,
                gt=LeafNode(schedule="s_nonlinear"),
                le=LeafNode(schedule="s_default"),
            ),
        ),
    )
    return Policy(
        schema_version=CONTRACT_C_SCHEMA_VERSION,
        policy_name=policy_name,
        budget_s=float(budget_s),
        rollover_early_unknown=rollover_early_unknown,
        schedules=schedules,
        tree=tree,
    )


@dataclass(frozen=True)
class PolicyMetrics:
    """Aggregated Pareto metrics for one policy over a set of goals."""

    policy: str
    total_goals: int
    proved_count: int
    proved_rate: float
    total_cpu_s: float
    provable_cpu_s: float
    unprovable_cpu_s: float
    total_wall_s: float
    total_prover_time_s: float
    sbs_to_vbs_realistic_cpu_gap_closed: float | None = None
    sbs_to_vbs_realistic_proved_gap_closed: float | None = None
    oss_to_vbs_realistic_cpu_gap_closed: float | None = None
    oss_to_vbs_realistic_proved_gap_closed: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy": self.policy,
            "total_goals": self.total_goals,
            "proved_count": self.proved_count,
            "proved_rate": self.proved_rate,
            "total_cpu_s": self.total_cpu_s,
            "provable_cpu_s": self.provable_cpu_s,
            "unprovable_cpu_s": self.unprovable_cpu_s,
            "total_wall_s": self.total_wall_s,
            "total_prover_time_s": self.total_prover_time_s,
            "sbs_to_vbs_realistic_cpu_gap_closed": self.sbs_to_vbs_realistic_cpu_gap_closed,
            "sbs_to_vbs_realistic_proved_gap_closed": self.sbs_to_vbs_realistic_proved_gap_closed,
            "oss_to_vbs_realistic_cpu_gap_closed": self.oss_to_vbs_realistic_cpu_gap_closed,
            "oss_to_vbs_realistic_proved_gap_closed": self.oss_to_vbs_realistic_proved_gap_closed,
        }


@dataclass(frozen=True)
class PerProjectRegression:
    """Per-project regression bounds for a candidate policy on a held-out LOPO project."""

    project: str
    policy: str
    total_goals: int
    contested_goals: int
    net_proved_vs_sbs: int
    sbs_unique_regressions: int
    sbs_unique_regression_rate: float
    wall_delta_pct_vs_oss: float
    cpu_delta_pct_vs_oss: float
    wall_delta_pct_vs_parallel: float
    cpu_delta_pct_vs_parallel: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "policy": self.policy,
            "total_goals": self.total_goals,
            "contested_goals": self.contested_goals,
            "net_proved_vs_sbs": self.net_proved_vs_sbs,
            "sbs_unique_regressions": self.sbs_unique_regressions,
            "sbs_unique_regression_rate": self.sbs_unique_regression_rate,
            "wall_delta_pct_vs_oss": self.wall_delta_pct_vs_oss,
            "cpu_delta_pct_vs_oss": self.cpu_delta_pct_vs_oss,
            "wall_delta_pct_vs_parallel": self.wall_delta_pct_vs_parallel,
            "cpu_delta_pct_vs_parallel": self.cpu_delta_pct_vs_parallel,
        }


@dataclass(frozen=True)
class FoldEvaluation:
    """Results for one held-out project fold in LOPO cross-validation."""

    project: str
    budget_s: float
    train_goal_count: int
    test_goal_count: int
    contested_goal_count: int
    sbs_prover: str
    oss_policy: Policy
    rule3_policy: Policy
    all_metrics: dict[str, PolicyMetrics]
    contested_metrics: dict[str, PolicyMetrics]
    regressions: dict[str, PerProjectRegression]

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "budget_s": self.budget_s,
            "train_goal_count": self.train_goal_count,
            "test_goal_count": self.test_goal_count,
            "contested_goal_count": self.contested_goal_count,
            "sbs_prover": self.sbs_prover,
            "oss_policy": self.oss_policy.to_dict(),
            "rule3_policy": self.rule3_policy.to_dict(),
            "all_metrics": {k: v.to_dict() for k, v in self.all_metrics.items()},
            "contested_metrics": {k: v.to_dict() for k, v in self.contested_metrics.items()},
            "regressions": {k: v.to_dict() for k, v in self.regressions.items()},
        }


@dataclass(frozen=True)
class BudgetEvaluation:
    """Aggregated LOPO results across all held-out projects for one budget T."""

    budget_s: float
    total_goals: int
    contested_goals: int
    folds: tuple[FoldEvaluation, ...]
    all_metrics: dict[str, PolicyMetrics]
    contested_metrics: dict[str, PolicyMetrics]
    per_project_regressions: dict[str, tuple[PerProjectRegression, ...]]
    complementarity: ComplementarityReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "budget_s": self.budget_s,
            "total_goals": self.total_goals,
            "contested_goals": self.contested_goals,
            "all_metrics": {k: v.to_dict() for k, v in self.all_metrics.items()},
            "contested_metrics": {k: v.to_dict() for k, v in self.contested_metrics.items()},
            "per_project_regressions": {
                pol: [r.to_dict() for r in regs] for pol, regs in self.per_project_regressions.items()
            },
            "complementarity": self.complementarity.to_dict(),
            "folds": [f.to_dict() for f in self.folds],
        }


@dataclass(frozen=True)
class GateThresholds:
    """Thresholds for the Step 0 Three-Way Gate (Section 3.3)."""

    stop_dominant_prover_share: float = 0.95
    stop_max_cpu_gain: float = 0.10
    stop_max_proved_gain: float = 0.02
    pivot_min_sbs_gap_closed: float = 0.70
    pivot_max_proved_headroom: float = 0.02
    go_min_cpu_gain: float = 0.15
    go_min_proved_gain: float = 0.03
    min_projects: int = 6
    min_contested_vcs: int = 500


@dataclass(frozen=True)
class GateEvaluation:
    """Step 0 Three-Way Gate verdict and supporting diagnostic metrics."""

    decision: GateDecision
    budget_s: float
    reason: str
    n_projects: int
    n_total_goals: int
    n_contested_goals: int
    meets_corpus_minimums: bool
    corpus_warnings: tuple[str, ...]
    max_prover_solvable_share: float
    vbs_vs_sbs_cpu_gain: float
    vbs_vs_sbs_proved_gain: float
    vbs_vs_oss_cpu_gain: float
    vbs_vs_oss_proved_gain: float
    vbs_vs_rule3_cpu_gain: float
    vbs_vs_rule3_proved_gain: float
    oss_sbs_gap_closed: float | None
    rule3_sbs_gap_closed: float | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "budget_s": self.budget_s,
            "reason": self.reason,
            "n_projects": self.n_projects,
            "n_total_goals": self.n_total_goals,
            "n_contested_goals": self.n_contested_goals,
            "meets_corpus_minimums": self.meets_corpus_minimums,
            "corpus_warnings": list(self.corpus_warnings),
            "max_prover_solvable_share": self.max_prover_solvable_share,
            "vbs_vs_sbs_cpu_gain": self.vbs_vs_sbs_cpu_gain,
            "vbs_vs_sbs_proved_gain": self.vbs_vs_sbs_proved_gain,
            "vbs_vs_oss_cpu_gain": self.vbs_vs_oss_cpu_gain,
            "vbs_vs_oss_proved_gain": self.vbs_vs_oss_proved_gain,
            "vbs_vs_rule3_cpu_gain": self.vbs_vs_rule3_cpu_gain,
            "vbs_vs_rule3_proved_gain": self.vbs_vs_rule3_proved_gain,
            "oss_sbs_gap_closed": self.oss_sbs_gap_closed,
            "rule3_sbs_gap_closed": self.rule3_sbs_gap_closed,
        }


@dataclass(frozen=True)
class LopoReport:
    """Full Step 0 LOPO baseline evaluation across budgets plus Three-Way Gate."""

    projects: tuple[str, ...]
    provers: tuple[str, ...]
    budgets: tuple[float, ...]
    by_budget: dict[float, BudgetEvaluation]
    gate: GateEvaluation

    def to_dict(self) -> dict[str, Any]:
        return {
            "projects": list(self.projects),
            "provers": list(self.provers),
            "budgets": list(self.budgets),
            "gate": self.gate.to_dict(),
            "by_budget": {str(b): ev.to_dict() for b, ev in self.by_budget.items()},
        }


def _cpu_gap_closed(policy_cpu: float, baseline_cpu: float, oracle_cpu: float) -> float | None:
    gap = baseline_cpu - oracle_cpu
    if gap <= 1e-9:
        return None
    return (baseline_cpu - policy_cpu) / gap


def _proved_gap_closed(policy_proved: int, baseline_proved: int, oracle_proved: int) -> float | None:
    gap = oracle_proved - baseline_proved
    if gap <= 0:
        return None
    return (policy_proved - baseline_proved) / gap


def _rel_cpu_reduction(baseline_cpu: float, target_cpu: float) -> float:
    if baseline_cpu <= 1e-12:
        return 0.0
    return (baseline_cpu - target_cpu) / baseline_cpu


def _rel_delta(candidate: float, reference: float) -> float:
    if reference <= 1e-12:
        return 0.0
    return (candidate - reference) / reference


def _aggregate_policy_metrics(
    policy_name: str,
    results: Sequence[GoalSimulationResult],
    solvable_flags: Sequence[bool],
) -> PolicyMetrics:
    total_goals = len(results)
    proved_count = sum(1 for r in results if r.proved)
    total_cpu = sum(r.cpu_s for r in results)
    provable_cpu = sum(r.cpu_s for r, solv in zip(results, solvable_flags, strict=True) if solv)
    unprovable_cpu = total_cpu - provable_cpu
    total_wall = sum(r.wall_s for r in results)
    total_ptime = sum(r.prover_time_s for r in results)
    proved_rate = (proved_count / total_goals) if total_goals > 0 else 0.0
    return PolicyMetrics(
        policy=policy_name,
        total_goals=total_goals,
        proved_count=proved_count,
        proved_rate=proved_rate,
        total_cpu_s=total_cpu,
        provable_cpu_s=provable_cpu,
        unprovable_cpu_s=unprovable_cpu,
        total_wall_s=total_wall,
        total_prover_time_s=total_ptime,
    )


def _attach_gap_metrics(metrics_by_policy: dict[str, PolicyMetrics]) -> dict[str, PolicyMetrics]:
    sbs = metrics_by_policy["sbs"]
    oss = metrics_by_policy["oss"]
    vbs_real = metrics_by_policy["vbs_realistic"]
    enriched: dict[str, PolicyMetrics] = {}
    for name, m in metrics_by_policy.items():
        enriched[name] = PolicyMetrics(
            policy=m.policy,
            total_goals=m.total_goals,
            proved_count=m.proved_count,
            proved_rate=m.proved_rate,
            total_cpu_s=m.total_cpu_s,
            provable_cpu_s=m.provable_cpu_s,
            unprovable_cpu_s=m.unprovable_cpu_s,
            total_wall_s=m.total_wall_s,
            total_prover_time_s=m.total_prover_time_s,
            sbs_to_vbs_realistic_cpu_gap_closed=_cpu_gap_closed(m.total_cpu_s, sbs.total_cpu_s, vbs_real.total_cpu_s),
            sbs_to_vbs_realistic_proved_gap_closed=_proved_gap_closed(
                m.proved_count, sbs.proved_count, vbs_real.proved_count
            ),
            oss_to_vbs_realistic_cpu_gap_closed=_cpu_gap_closed(m.total_cpu_s, oss.total_cpu_s, vbs_real.total_cpu_s),
            oss_to_vbs_realistic_proved_gap_closed=_proved_gap_closed(
                m.proved_count, oss.proved_count, vbs_real.proved_count
            ),
        )
    return enriched


def _combined_sbs_gap_closed(
    policy: PolicyMetrics,
    sbs: PolicyMetrics,
    vbs_real: PolicyMetrics,
    n_contested: int,
) -> float | None:
    """Compute conservative combined SBS-to-VBS-realistic gap closed across material active gaps."""
    if n_contested <= 0:
        return None
    active: list[float] = []
    cpu_reduction = _rel_cpu_reduction(sbs.total_cpu_s, vbs_real.total_cpu_s)
    if cpu_reduction >= 0.01:
        cpu_closed = _cpu_gap_closed(policy.total_cpu_s, sbs.total_cpu_s, vbs_real.total_cpu_s)
        if cpu_closed is not None:
            active.append(cpu_closed)
    proved_gain = (vbs_real.proved_count - sbs.proved_count) / n_contested
    if proved_gain >= 0.01:
        proved_closed = _proved_gap_closed(policy.proved_count, sbs.proved_count, vbs_real.proved_count)
        if proved_closed is not None:
            active.append(proved_closed)
    if not active:
        return None
    return min(active)


def evaluate_step0_gate(
    budget_eval: BudgetEvaluation,
    *,
    n_projects: int,
    thresholds: GateThresholds | None = None,
) -> GateEvaluation:
    """Evaluate the Step 0 Three-Way Gate (STOP / PIVOT / GO) per Section 3.3."""
    cfg = thresholds if thresholds is not None else GateThresholds()
    contested = budget_eval.contested_metrics
    sbs = contested["sbs"]
    oss = contested["oss"]
    rule3 = contested["rule3"]
    vbs_real = contested["vbs_realistic"]
    n_contested = sbs.total_goals

    warnings: list[str] = []
    if n_projects < cfg.min_projects:
        warnings.append(f"Project count {n_projects} is below required minimum {cfg.min_projects}.")
    if n_contested < cfg.min_contested_vcs:
        warnings.append(f"Contested VC count {n_contested} is below required minimum {cfg.min_contested_vcs}.")
    meets_minimums = not warnings

    max_share = budget_eval.complementarity.max_prover_solvable_share
    vbs_vs_sbs_cpu = _rel_cpu_reduction(sbs.total_cpu_s, vbs_real.total_cpu_s)
    vbs_vs_sbs_proved = ((vbs_real.proved_count - sbs.proved_count) / n_contested) if n_contested > 0 else 0.0
    vbs_vs_oss_cpu = _rel_cpu_reduction(oss.total_cpu_s, vbs_real.total_cpu_s)
    vbs_vs_oss_proved = ((vbs_real.proved_count - oss.proved_count) / n_contested) if n_contested > 0 else 0.0
    vbs_vs_rule3_cpu = _rel_cpu_reduction(rule3.total_cpu_s, vbs_real.total_cpu_s)
    vbs_vs_rule3_proved = ((vbs_real.proved_count - rule3.proved_count) / n_contested) if n_contested > 0 else 0.0

    oss_gap = _combined_sbs_gap_closed(oss, sbs, vbs_real, n_contested)
    rule3_gap = _combined_sbs_gap_closed(rule3, sbs, vbs_real, n_contested)

    if budget_eval.complementarity.solvable_goals == 0 or n_contested == 0:
        decision = GateDecision.STOP
        reason = "No solvable or contested non-Qed VCs available for multi-prover scheduling."
    elif (
        max_share > cfg.stop_dominant_prover_share
        and vbs_vs_sbs_cpu < cfg.stop_max_cpu_gain
        and vbs_vs_sbs_proved < cfg.stop_max_proved_gain
    ):
        decision = GateDecision.STOP
        reason = (
            f"Single prover dominates {max_share:.1%} (> {cfg.stop_dominant_prover_share:.0%}) of solvable "
            f"VCs and VBS-realistic beats SBS by only {vbs_vs_sbs_cpu:.1%} CPU (< {cfg.stop_max_cpu_gain:.0%}) "
            f"and {vbs_vs_sbs_proved:.1%} proved (< {cfg.stop_max_proved_gain:.0%}) on contested VCs."
        )
    else:
        oss_closes_enough = oss_gap is not None and oss_gap >= cfg.pivot_min_sbs_gap_closed
        rule3_closes_enough = rule3_gap is not None and rule3_gap >= cfg.pivot_min_sbs_gap_closed
        beats_oss = (vbs_vs_oss_cpu >= cfg.go_min_cpu_gain) or (vbs_vs_oss_proved >= cfg.go_min_proved_gain)
        beats_rule3 = (vbs_vs_rule3_cpu >= cfg.go_min_cpu_gain) or (vbs_vs_rule3_proved >= cfg.go_min_proved_gain)

        if oss_closes_enough or rule3_closes_enough:
            decision = GateDecision.PIVOT
            winner = "OSS" if oss_closes_enough else "Rule3"
            closed_val = oss_gap if oss_closes_enough else rule3_gap
            reason = (
                f"{winner} already closes {closed_val:.1%} (>= {cfg.pivot_min_sbs_gap_closed:.0%}) "
                f"of the SBS-to-VBS-realistic gap on contested VCs; skip ML and validate zero-ML scheduling."
            )
        elif beats_oss and beats_rule3:
            decision = GateDecision.GO
            reason = (
                f"VBS-realistic beats both OSS ({vbs_vs_oss_cpu:.1%} CPU, +{vbs_vs_oss_proved:.1%} proved) "
                f"and Rule3 ({vbs_vs_rule3_cpu:.1%} CPU, +{vbs_vs_rule3_proved:.1%} proved) "
                f"meeting >= {cfg.go_min_cpu_gain:.0%} CPU or >= {cfg.go_min_proved_gain:.0%} proved headroom."
            )
        else:
            decision = GateDecision.PIVOT
            reason = (
                f"VBS-realistic beats SBS materially, but remaining headroom over OSS "
                f"({vbs_vs_oss_cpu:.1%} CPU, +{vbs_vs_oss_proved:.1%} proved) or Rule3 "
                f"({vbs_vs_rule3_cpu:.1%} CPU, +{vbs_vs_rule3_proved:.1%} proved) is below the GO threshold."
            )

    return GateEvaluation(
        decision=decision,
        budget_s=budget_eval.budget_s,
        reason=reason,
        n_projects=n_projects,
        n_total_goals=budget_eval.total_goals,
        n_contested_goals=n_contested,
        meets_corpus_minimums=meets_minimums,
        corpus_warnings=tuple(warnings),
        max_prover_solvable_share=max_share,
        vbs_vs_sbs_cpu_gain=vbs_vs_sbs_cpu,
        vbs_vs_sbs_proved_gain=vbs_vs_sbs_proved,
        vbs_vs_oss_cpu_gain=vbs_vs_oss_cpu,
        vbs_vs_oss_proved_gain=vbs_vs_oss_proved,
        vbs_vs_rule3_cpu_gain=vbs_vs_rule3_cpu,
        vbs_vs_rule3_proved_gain=vbs_vs_rule3_proved,
        oss_sbs_gap_closed=oss_gap,
        rule3_sbs_gap_closed=rule3_gap,
    )


def evaluate_lopo_budget(
    dataset: Dataset,
    *,
    budget_s: float,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
    rule3_min_bucket_goals: int = 3,
    cap_vbs_unprovable_by_early_unknown: bool = True,
) -> BudgetEvaluation:
    """Run strict Leave-One-Project-Out evaluation of all 6 baselines at budget_s."""
    if len(dataset.projects) < 2:
        raise ValueError(f"LOPO cross-validation requires >= 2 projects, got {len(dataset.projects)}")
    if not dataset.provers:
        raise ValueError("Dataset contains no prover results")

    provers = dataset.provers
    candidate_pool = generate_candidate_schedules(provers, budget_s)
    goals_by_project = dataset.by_project()

    folds: list[FoldEvaluation] = []
    agg_all_results: dict[str, list[GoalSimulationResult]] = {p: [] for p in POLICY_NAMES}
    agg_all_solvable: list[bool] = []
    agg_contested_results: dict[str, list[GoalSimulationResult]] = {p: [] for p in POLICY_NAMES}
    agg_contested_solvable: list[bool] = []
    per_proj_reg: dict[str, list[PerProjectRegression]] = {p: [] for p in POLICY_NAMES}

    for held_out in dataset.projects:
        test_goals = goals_by_project[held_out]
        train_goals = [g for p in dataset.projects if p != held_out for g in goals_by_project[p]]

        # Fit strictly on training projects (zero leakage from held_out).
        sbs_prover = select_sbs_prover(train_goals, provers, budget_s=budget_s)
        oss_policy = fit_oss(
            train_goals,
            provers,
            budget_s=budget_s,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
            policy_name=f"oss_lopo_{held_out}",
            candidates=candidate_pool,
        )
        rule3_policy = fit_rule3(
            train_goals,
            provers,
            budget_s=budget_s,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
            min_bucket_goals=rule3_min_bucket_goals,
            policy_name=f"rule3_lopo_{held_out}",
            candidates=candidate_pool,
        )

        fold_results: dict[str, list[GoalSimulationResult]] = {p: [] for p in POLICY_NAMES}
        fold_solvable: list[bool] = []
        fold_contested_mask: list[bool] = []

        for goal in test_goals:
            solvable = goal.is_solvable(provers, budget_s=budget_s)
            contested = is_contested_goal(
                goal,
                provers=provers,
                sbs_prover=sbs_prover,
                hard_wall_threshold_s=hard_wall_threshold_s,
                budget_s=budget_s,
            )
            fold_solvable.append(solvable)
            fold_contested_mask.append(contested)

            sbs_res = simulate_schedule(
                goal,
                (ScheduleStep(sbs_prover, budget_s),),
                budget_s=budget_s,
                rollover_early_unknown=False,
                schedule_id="sbs",
            )
            par_res = simulate_parallel_race_goal(goal, provers, budget_s=budget_s)
            oss_res = simulate_policy(goal, oss_policy)
            r3_res = simulate_policy(goal, rule3_policy)
            vbs_real_res = simulate_vbs_realistic_goal(
                goal,
                provers,
                budget_s=budget_s,
                cap_unprovable_by_early_unknown=cap_vbs_unprovable_by_early_unknown,
            )
            vbs_unc_res = simulate_vbs_unconstrained_goal(goal, provers, budget_s=budget_s)

            step_map = {
                "sbs": sbs_res,
                "parallel_race": par_res,
                "oss": oss_res,
                "rule3": r3_res,
                "vbs_realistic": vbs_real_res,
                "vbs_unconstrained": vbs_unc_res,
            }
            for pol_name, sim_res in step_map.items():
                fold_results[pol_name].append(sim_res)
                agg_all_results[pol_name].append(sim_res)
                if contested:
                    agg_contested_results[pol_name].append(sim_res)
            agg_all_solvable.append(solvable)
            if contested:
                agg_contested_solvable.append(solvable)

        fold_all_metrics = _attach_gap_metrics(
            {p: _aggregate_policy_metrics(p, fold_results[p], fold_solvable) for p in POLICY_NAMES}
        )
        fold_contested_solvable = [s for s, c in zip(fold_solvable, fold_contested_mask, strict=True) if c]
        fold_contested_metrics = _attach_gap_metrics(
            {
                p: _aggregate_policy_metrics(
                    p,
                    [r for r, c in zip(fold_results[p], fold_contested_mask, strict=True) if c],
                    fold_contested_solvable,
                )
                for p in POLICY_NAMES
            }
        )

        sbs_fold_res = fold_results["sbs"]
        sbs_proved_total = sum(1 for r in sbs_fold_res if r.proved)
        oss_fold_m = fold_all_metrics["oss"]
        par_fold_m = fold_all_metrics["parallel_race"]

        fold_regressions: dict[str, PerProjectRegression] = {}
        for pol_name in POLICY_NAMES:
            pol_res_list = fold_results[pol_name]
            pol_m = fold_all_metrics[pol_name]
            sbs_unique_reg = sum(
                1 for r_sbs, r_pol in zip(sbs_fold_res, pol_res_list, strict=True) if r_sbs.proved and not r_pol.proved
            )
            reg = PerProjectRegression(
                project=held_out,
                policy=pol_name,
                total_goals=len(test_goals),
                contested_goals=sum(fold_contested_mask),
                net_proved_vs_sbs=pol_m.proved_count - sbs_proved_total,
                sbs_unique_regressions=sbs_unique_reg,
                sbs_unique_regression_rate=(sbs_unique_reg / sbs_proved_total) if sbs_proved_total > 0 else 0.0,
                wall_delta_pct_vs_oss=_rel_delta(pol_m.total_wall_s, oss_fold_m.total_wall_s),
                cpu_delta_pct_vs_oss=_rel_delta(pol_m.total_cpu_s, oss_fold_m.total_cpu_s),
                wall_delta_pct_vs_parallel=_rel_delta(pol_m.total_wall_s, par_fold_m.total_wall_s),
                cpu_delta_pct_vs_parallel=_rel_delta(pol_m.total_cpu_s, par_fold_m.total_cpu_s),
            )
            fold_regressions[pol_name] = reg
            per_proj_reg[pol_name].append(reg)

        folds.append(
            FoldEvaluation(
                project=held_out,
                budget_s=budget_s,
                train_goal_count=len(train_goals),
                test_goal_count=len(test_goals),
                contested_goal_count=sum(fold_contested_mask),
                sbs_prover=sbs_prover,
                oss_policy=oss_policy,
                rule3_policy=rule3_policy,
                all_metrics=fold_all_metrics,
                contested_metrics=fold_contested_metrics,
                regressions=fold_regressions,
            )
        )

    agg_all_metrics = _attach_gap_metrics(
        {p: _aggregate_policy_metrics(p, agg_all_results[p], agg_all_solvable) for p in POLICY_NAMES}
    )
    agg_contested_metrics = _attach_gap_metrics(
        {p: _aggregate_policy_metrics(p, agg_contested_results[p], agg_contested_solvable) for p in POLICY_NAMES}
    )
    comp = compute_complementarity(dataset.goals, provers, budget_s=budget_s)

    return BudgetEvaluation(
        budget_s=budget_s,
        total_goals=len(dataset.goals),
        contested_goals=len(agg_contested_solvable),
        folds=tuple(folds),
        all_metrics=agg_all_metrics,
        contested_metrics=agg_contested_metrics,
        per_project_regressions={p: tuple(regs) for p, regs in per_proj_reg.items()},
        complementarity=comp,
    )


def run_lopo_evaluation(
    dataset: Dataset,
    *,
    budgets: Sequence[float] = DEFAULT_BUDGETS,
    gate_budget_s: float | None = None,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
    rule3_min_bucket_goals: int = 3,
    thresholds: GateThresholds | None = None,
    cap_vbs_unprovable_by_early_unknown: bool = True,
) -> LopoReport:
    """Run strict LOPO evaluation across all requested budgets and compute the Step 0 Gate."""
    budget_tuple = tuple(float(b) for b in budgets)
    if not budget_tuple:
        raise ValueError("budgets must contain at least one positive budget")
    for b in budget_tuple:
        if not math.isfinite(b) or b <= 0.0:
            raise ValueError(f"Every budget must be finite and > 0, got {b}")

    resolved_gate_budget = (
        gate_budget_s if gate_budget_s is not None else (10.0 if 10.0 in budget_tuple else max(budget_tuple))
    )
    if resolved_gate_budget not in budget_tuple:
        raise ValueError(f"gate_budget_s={resolved_gate_budget} must be present in budgets={budget_tuple}")

    by_budget: dict[float, BudgetEvaluation] = {}
    for b in budget_tuple:
        by_budget[b] = evaluate_lopo_budget(
            dataset,
            budget_s=b,
            hard_wall_threshold_s=hard_wall_threshold_s,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
            rule3_min_bucket_goals=rule3_min_bucket_goals,
            cap_vbs_unprovable_by_early_unknown=cap_vbs_unprovable_by_early_unknown,
        )

    gate = evaluate_step0_gate(
        by_budget[resolved_gate_budget],
        n_projects=len(dataset.projects),
        thresholds=thresholds,
    )
    return LopoReport(
        projects=dataset.projects,
        provers=dataset.provers,
        budgets=budget_tuple,
        by_budget=by_budget,
        gate=gate,
    )


def format_pareto_markdown(
    budget_eval: BudgetEvaluation,
    *,
    contested_only: bool = True,
) -> str:
    """Format a GitHub-flavored Markdown Pareto table for one budget evaluation."""
    metrics_map = budget_eval.contested_metrics if contested_only else budget_eval.all_metrics
    scope = "Contested VCs" if contested_only else "All Non-Qed VCs"

    def _fmt_pct(val: float | None) -> str:
        return "-" if val is None else f"{val * 100.0:.1f}%"

    lines = [
        f"### Pareto Summary (T = {budget_eval.budget_s:g}s, {scope}, n = {metrics_map['sbs'].total_goals})",
        "",
        "| Policy | Proved | Proved % | Total CPU (s) | Wall (s) | SBS->VBS CPU Gap | SBS->VBS Proved Gap | OSS->VBS CPU Gap | OSS->VBS Proved Gap |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name in POLICY_NAMES:
        m = metrics_map[name]
        lines.append(
            f"| `{name}` | {m.proved_count} | {m.proved_rate * 100.0:.1f}% | "
            f"{m.total_cpu_s:.2f} | {m.total_wall_s:.2f} | "
            f"{_fmt_pct(m.sbs_to_vbs_realistic_cpu_gap_closed)} | "
            f"{_fmt_pct(m.sbs_to_vbs_realistic_proved_gap_closed)} | "
            f"{_fmt_pct(m.oss_to_vbs_realistic_cpu_gap_closed)} | "
            f"{_fmt_pct(m.oss_to_vbs_realistic_proved_gap_closed)} |"
        )
    return "\n".join(lines) + "\n"
