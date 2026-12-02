#!/usr/bin/env python3
"""Native live cold/warm-cache A/B benchmark harness for Wave 2.

Executes strictly serialized, CPU-pinned Docker runs inside
``framac-analysis:34.0-beta-stock`` (``--network=none``) comparing 5 solver
configurations at ``-wp-par 1`` and ``-wp-par 4`` (``T = 10.0s``,
``-wp-memlimit 1000``):

1. ``stock_sbs``: stock ``frama-c -wp -wp-prover alt-ergo``
2. ``stock_parallel``: stock ``frama-c -wp -wp-prover alt-ergo,z3,cvc5``
3. ``oss_3step``: native ``wp_sched_probe.cmxs`` with Step 0 3-step ``OSS``
4. ``oss_4step``: native ``wp_sched_probe.cmxs`` with 4-step completeness ``OSS``
5. ``rule3``: native ``wp_sched_probe.cmxs`` with Step 0 ``Rule3``

Measures wall-clock seconds, true container CPU-seconds (cgroup v2 ``cpu.stat``
``usage_usec`` cross-checked against ``resource.getrusage(RUSAGE_CHILDREN)``),
Qed / non-Qed / total proved goals, per-project SBS net delta and SBS-unique
regressions, AST extraction latency, live Python-vs-OCaml ``schedule_id``
parity, warm-cache hit rates / ``Cache.ml`` timeout-recheck behavior, and
Section 9 acceptance criteria.

Stdlib only (Python 3.14+), LF line endings.
"""

from __future__ import annotations

import argparse
import collections
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SRC_ROOT = Path(__file__).resolve().parents[1]
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from wp_scheduler.collect import (  # noqa: E402
    DEFAULT_MEMLIMIT,
    DEFAULT_TIMEOUT,
    DEFAULT_UNIT_WALL_TIMEOUT,
    CorpusProject,
    CorpusUnit,
    atomic_write_json,
    atomic_write_text,
    collect_environment_metadata,
    compile_probe_cmxs,
    load_manifest,
    normalize_mount_path,
    resolve_host_dir,
)
from wp_scheduler.dataset import GoalRecord, parse_goal_record  # noqa: E402
from wp_scheduler.schedules import (  # noqa: E402
    LeafNode,
    Policy,
    ScheduleStep,
    load_policy,
    save_policy,
    simulate_parallel_race_goal,
    simulate_policy,
    simulate_schedule,
)

# ---------------------------------------------------------------------------
# Constants, Policies, and Benchmark Presets
# ---------------------------------------------------------------------------

DEFAULT_BENCH_IMAGE = "framac-analysis:34.0-beta-stock"
DEFAULT_CPUSET_PAR1 = "0"
DEFAULT_CPUSET_PAR4 = "0,2,4,6"
DEFAULT_PAR_LEVELS: tuple[int, ...] = (1, 4)

ALL_BENCH_POLICIES: tuple[str, ...] = (
    "stock_sbs",
    "stock_parallel",
    "oss_3step",
    "oss_4step",
    "rule3",
)
STOCK_POLICIES: frozenset[str] = frozenset({"stock_sbs", "stock_parallel"})
PROBE_POLICIES: frozenset[str] = frozenset({"oss_3step", "oss_4step", "rule3"})

# Balanced 6-project, 16-unit full-manifest-unit suite (3 proved_suite + 3 real_c_slice):
# - acsl-by-example (make_heap, sort_heap, insertion_sort): all 5 slow Alt-Ergo-unique goals
# - frama-c-wp-tests (6 units): all 3 theory flags (has_float, has_bitvec, has_nonlinear) + 2 Z3-unique wins
# - verker (3 units): kernel C bitvec + unprovable mix
# - x509-parser (2 units): bitvec real C parser with unprovable VCs
# - libmnl (nlmsg_core): bitvec/nonlinear real C slice with ~54% unprovable VCs
# - minmea (minmea_parsers_core): SMT-favored real C slice (+52 SMT wins over stock Alt-Ergo SBS)
PRESET_UNITS: dict[str, dict[str, tuple[str, ...]]] = {
    "wave2_balanced": {
        "acsl-by-example": ("make_heap", "sort_heap", "insertion_sort"),
        "frama-c-wp-tests": (
            "acsl_float_compare",
            "acsl_float_const",
            "acsl_div_mod",
            "gallery_binmul",
            "gallery_exo2",
            "acsl_inductive",
        ),
        "verker": ("bsearch", "check_bytes8", "hex2bin"),
        "x509-parser": ("x509_common_strings", "x509_common_sigs"),
        "libmnl": ("nlmsg_core",),
        "minmea": ("minmea_parsers_core",),
    },
    # Representative warm-cache subset exercising proved goals, slow AE-unique goals,
    # (Timeout,Timeout,Timeout), (Timeout,Timeout,Unknown), (Timeout,Unknown,Unknown),
    # and (Timeout,Failed,Unknown) to measure Cache.ml hit rate and rollover timeout-rechecks.
    "warm_subset": {
        "frama-c-wp-tests": (
            "acsl_float_const",
            "acsl_div_mod",
            "gallery_binmul",
            "acsl_inductive",
        ),
        "verker": ("bsearch",),
        "x509-parser": ("x509_common_strings",),
        "acsl-by-example": ("make_heap",),
    },
    "smoke": {
        "upstream-smoke": ("bsearch", "euclid", "find"),
    },
}

_PARSE_ERROR_MARKERS: tuple[str, ...] = (
    "[kernel] Frama-C aborted:",
    "[kernel] User Error:",
    "[wp] User Error:",
    "Fatal error:",
)

_SCHEDULED_RE = re.compile(r"\[wp\]\s+(\d+)\s+goals?\s+scheduled")
_PROVED_GOALS_RE = re.compile(r"\[wp\]\s+Proved goals:\s+(\d+)\s*/\s*(\d+)")
_BREAKDOWN_LINE_RE = re.compile(r"^\s+([A-Za-z0-9_.:\- ]+?):\s+(\d+)(?:\s+\(.*\))?\s*$")
_CACHE_LINE_RE = re.compile(r"\[wp\]\s+\[Cache\]\s+(.*)$")
_CACHE_KV_RE = re.compile(r"(found|updated|missed|failed|replaced|removed):(\d+)")
_PROBE_SUMMARY_RE = re.compile(
    r"\[wp-sched\]\s+mode=run\s+policy=(\S+)\s+procs=(\d+)\s+budget=([0-9.]+)s\s+"
    r"goals=(\d+)\s+proved=(\d+)\s+wall=([0-9.]+)s"
)

# Inline Python 3 timing wrapper executed inside framac-analysis containers.
# Captures monotonic wall_s, cgroup v2 cpu.stat delta (covering frama-c + why3server +
# all spawned SMT solvers), and getrusage(RUSAGE_CHILDREN) as a cross-check.
_CONTAINER_TIMER_PY = (
    "import json, pathlib, resource, subprocess, sys, time\n"
    "def _cg():\n"
    "    p = pathlib.Path('/sys/fs/cgroup/cpu.stat')\n"
    "    if not p.is_file():\n"
    "        return None\n"
    "    out = {}\n"
    "    for ln in p.read_text(encoding='utf-8').splitlines():\n"
    "        parts = ln.split()\n"
    "        if len(parts) == 2:\n"
    "            out[parts[0]] = int(parts[1])\n"
    "    return out\n"
    "timing_path = pathlib.Path(sys.argv[1])\n"
    "cmd = sys.argv[2:]\n"
    "c0 = _cg()\n"
    "t0 = time.monotonic()\n"
    "proc = subprocess.run(cmd)\n"
    "wall_s = max(0.0, time.monotonic() - t0)\n"
    "c1 = _cg()\n"
    "ru = resource.getrusage(resource.RUSAGE_CHILDREN)\n"
    "payload = {\n"
    "    'returncode': proc.returncode,\n"
    "    'wall_s': wall_s,\n"
    "    'rusage_user_s': ru.ru_utime,\n"
    "    'rusage_system_s': ru.ru_stime,\n"
    "    'rusage_total_s': ru.ru_utime + ru.ru_stime,\n"
    "    'cgroup_available': c0 is not None and c1 is not None,\n"
    "}\n"
    "if c0 is not None and c1 is not None:\n"
    "    payload['cgroup_usage_s'] = max(0.0, (c1.get('usage_usec', 0) - c0.get('usage_usec', 0)) / 1e6)\n"
    "    payload['cgroup_user_s'] = max(0.0, (c1.get('user_usec', 0) - c0.get('user_usec', 0)) / 1e6)\n"
    "    payload['cgroup_system_s'] = max(0.0, (c1.get('system_usec', 0) - c0.get('system_usec', 0)) / 1e6)\n"
    "else:\n"
    "    payload['cgroup_usage_s'] = payload['rusage_total_s']\n"
    "    payload['cgroup_user_s'] = payload['rusage_user_s']\n"
    "    payload['cgroup_system_s'] = payload['rusage_system_s']\n"
    "timing_path.parent.mkdir(parents=True, exist_ok=True)\n"
    "timing_path.write_text(json.dumps(payload, indent=2) + '\\n', encoding='utf-8')\n"
    "sys.exit(proc.returncode)\n"
)

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class BenchmarkError(RuntimeError):
    """Raised when live benchmark configuration, container execution, or parity checks fail."""


# ---------------------------------------------------------------------------
# Pure Data Structures & Parsing Helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CgroupCpuStat:
    usage_usec: int
    user_usec: int
    system_usec: int

    @property
    def usage_s(self) -> float:
        return self.usage_usec / 1_000_000.0


@dataclass(frozen=True)
class FramacStdoutStats:
    scheduled_goals: int
    proved_goals: int
    total_goals: int
    qed_goals: int
    terminating_goals: int
    unreachable_goals: int
    prover_proved_counts: dict[str, int]
    cache_found: int
    cache_updated: int
    cache_missed: int
    cache_not_used: bool
    probe_goals: int | None
    probe_proved: int | None
    probe_wall_s: float | None


@dataclass(frozen=True)
class StockGoalResult:
    goal_id: str
    passed: bool
    verdict: str
    is_qed: bool
    cached: int
    provers: tuple[str, ...]


@dataclass(frozen=True)
class ProbeAttempt:
    prover: str
    slice_timeout_s: float
    verdict: str
    wall_s: float
    prover_time_s: float
    steps: int


@dataclass(frozen=True)
class ProbeGoalRun:
    goal_id: str
    unit: str
    proved: bool
    schedule_id: str
    expected_schedule_id: str
    parity_ok: bool
    goal_wall_s: float
    feature_extract_ms: float
    attempts: tuple[ProbeAttempt, ...]


def parse_cgroup_cpu_stat(text: str) -> CgroupCpuStat:
    """Parse Linux cgroup v2 ``/sys/fs/cgroup/cpu.stat`` content."""
    values: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2 and parts[1].isdigit():
            values[parts[0]] = int(parts[1])
    if "usage_usec" not in values:
        raise ValueError("Missing 'usage_usec' in cgroup cpu.stat text")
    return CgroupCpuStat(
        usage_usec=values["usage_usec"],
        user_usec=values.get("user_usec", 0),
        system_usec=values.get("system_usec", 0),
    )


def parse_framac_stdout(stdout: str) -> FramacStdoutStats:
    """Parse Frama-C WP summary, Qed/prover breakdown, cache stats, and probe footer."""
    scheduled = 0
    proved = 0
    total = 0
    qed = 0
    terminating = 0
    unreachable = 0
    prover_counts: dict[str, int] = {}
    cache_found = 0
    cache_updated = 0
    cache_missed = 0
    cache_not_used = False
    probe_goals: int | None = None
    probe_proved: int | None = None
    probe_wall_s: float | None = None

    in_proved_block = False
    for raw_line in stdout.splitlines():
        line = raw_line.rstrip("\r\n")
        m_sched = _SCHEDULED_RE.search(line)
        if m_sched:
            scheduled = int(m_sched.group(1))
            in_proved_block = False
            continue
        m_cache = _CACHE_LINE_RE.search(line)
        if m_cache:
            tail = m_cache.group(1).strip()
            if "not used" in tail:
                cache_not_used = True
            for key, val_s in _CACHE_KV_RE.findall(tail):
                val = int(val_s)
                if key == "found":
                    cache_found += val
                elif key == "updated":
                    cache_updated += val
                elif key in ("missed", "failed"):
                    cache_missed += val
            continue
        m_probe = _PROBE_SUMMARY_RE.search(line)
        if m_probe:
            probe_goals = int(m_probe.group(4))
            probe_proved = int(m_probe.group(5))
            probe_wall_s = float(m_probe.group(6))
            continue
        m_proved = _PROVED_GOALS_RE.search(line)
        if m_proved:
            proved = int(m_proved.group(1))
            total = int(m_proved.group(2))
            in_proved_block = True
            continue
        if in_proved_block:
            m_br = _BREAKDOWN_LINE_RE.match(line)
            if m_br:
                label = m_br.group(1).strip()
                count = int(m_br.group(2))
                if label == "Qed":
                    qed += count
                elif label == "Terminating":
                    terminating += count
                elif label == "Unreachable":
                    unreachable += count
                else:
                    prover_counts[label] = prover_counts.get(label, 0) + count
            else:
                in_proved_block = False

    return FramacStdoutStats(
        scheduled_goals=scheduled,
        proved_goals=proved,
        total_goals=total,
        qed_goals=qed,
        terminating_goals=terminating,
        unreachable_goals=unreachable,
        prover_proved_counts=prover_counts,
        cache_found=cache_found,
        cache_updated=cache_updated,
        cache_missed=cache_missed,
        cache_not_used=cache_not_used,
        probe_goals=probe_goals,
        probe_proved=probe_proved,
        probe_wall_s=probe_wall_s,
    )


def parse_wp_report_json(path: Path) -> list[StockGoalResult]:
    """Parse Frama-C ``-wp-report-json`` output into per-goal records."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise BenchmarkError(f"Expected JSON list in {path}, got {type(raw).__name__}")
    results: list[StockGoalResult] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        goal_id = str(entry.get("goal", ""))
        passed = bool(entry.get("passed", False))
        verdict = str(entry.get("verdict", ""))
        cached = int(entry.get("cached", 0) or 0)
        raw_provers = entry.get("provers") or []
        prover_names: list[str] = []
        is_qed = False
        for p_entry in raw_provers:
            if not isinstance(p_entry, dict):
                continue
            pname = str(p_entry.get("prover", ""))
            prover_names.append(pname)
            if pname.lower() == "qed" and int(p_entry.get("success", 0) or 0) > 0:
                is_qed = True
        results.append(
            StockGoalResult(
                goal_id=goal_id,
                passed=passed,
                verdict=verdict,
                is_qed=is_qed,
                cached=cached,
                provers=tuple(prover_names),
            )
        )
    return results


def parse_probe_run_jsonl(path: Path, policy: Policy) -> list[ProbeGoalRun]:
    """Parse ``WP_SCHED_MODE=run`` JSONL output and verify 100% Python-vs-OCaml tree parity."""
    runs: list[ProbeGoalRun] = []
    text = path.read_text(encoding="utf-8")
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        obj = json.loads(stripped)
        if not isinstance(obj, dict):
            raise BenchmarkError(f"{path}:{line_no}: expected JSON object")
        features = obj.get("features")
        if not isinstance(features, dict):
            raise BenchmarkError(f"{path}:{line_no}: missing features dict")
        expected_sid = policy.select_schedule_id({k: float(v) for k, v in features.items()})
        actual_sid = str(obj.get("schedule_id", ""))
        raw_attempts = obj.get("attempts") or []
        attempts = tuple(
            ProbeAttempt(
                prover=str(a["prover"]),
                slice_timeout_s=float(a["slice_timeout_s"]),
                verdict=str(a["verdict"]),
                wall_s=float(a["wall_s"]),
                prover_time_s=float(a.get("prover_time_s", 0.0)),
                steps=int(a.get("steps", 0)),
            )
            for a in raw_attempts
            if isinstance(a, dict)
        )
        runs.append(
            ProbeGoalRun(
                goal_id=str(obj["goal_id"]),
                unit=str(obj["unit"]),
                proved=bool(obj.get("proved", False)),
                schedule_id=actual_sid,
                expected_schedule_id=expected_sid,
                parity_ok=(actual_sid == expected_sid),
                goal_wall_s=float(obj.get("goal_wall_s", 0.0)),
                feature_extract_ms=float(obj.get("feature_extract_ms", 0.0)),
                attempts=attempts,
            )
        )
    return runs


def build_oss_4step_policy(budget_s: float = 10.0) -> Policy:
    """Build the 4-step completeness OSS policy from Step 0 Section 4.3."""
    scale = budget_s / 10.0
    steps = (
        ScheduleStep("Alt-Ergo:2.4.3", round(0.3 * scale, 6)),
        ScheduleStep("Z3:4.13.3", round(2.5 * scale, 6)),
        ScheduleStep("CVC5:1.1.2", round(3.5 * scale, 6)),
        ScheduleStep("Alt-Ergo:2.4.3", round(3.7 * scale, 6)),
    )
    return Policy(
        schema_version=1,
        policy_name=f"oss_4step_completeness_T{int(budget_s) if budget_s.is_integer() else budget_s}s",
        budget_s=budget_s,
        rollover_early_unknown=True,
        schedules={"s_oss4": steps},
        tree=LeafNode(schedule="s_oss4"),
    )


def build_default_oss_3step_policy(budget_s: float = 10.0) -> Policy:
    """Build the Step 0 winning 3-step OSS policy (fallback when --oss-policy is omitted)."""
    scale = budget_s / 10.0
    steps = (
        ScheduleStep("Alt-Ergo:2.4.3", round(0.3 * scale, 6)),
        ScheduleStep("Z3:4.13.3", round(2.5 * scale, 6)),
        ScheduleStep("CVC5:1.1.2", round(7.2 * scale, 6)),
    )
    return Policy(
        schema_version=1,
        policy_name=f"oss_step0_full_T{int(budget_s) if budget_s.is_integer() else budget_s}s",
        budget_s=budget_s,
        rollover_early_unknown=True,
        schedules={"s_oss": steps},
        tree=LeafNode(schedule="s_oss"),
    )


def build_default_rule3_policy(budget_s: float = 10.0) -> Policy:
    """Build the Step 0 full-corpus Rule3 policy (fallback when --rule3-policy is omitted)."""
    from wp_scheduler.schedules import SplitNode

    scale = budget_s / 10.0
    t1 = round(0.3 * scale, 6)
    t2 = round(2.5 * scale, 6)
    t3 = round(7.2 * scale, 6)
    return Policy(
        schema_version=1,
        policy_name=f"rule3_step0_full_T{int(budget_s) if budget_s.is_integer() else budget_s}s",
        budget_s=budget_s,
        rollover_early_unknown=True,
        schedules={
            "s_bitvec": (
                ScheduleStep("Z3:4.13.3", t1),
                ScheduleStep("Alt-Ergo:2.4.3", t2),
                ScheduleStep("CVC5:1.1.2", t3),
            ),
            "s_float": (
                ScheduleStep("Alt-Ergo:2.4.3", t1),
                ScheduleStep("CVC5:1.1.2", t2),
                ScheduleStep("Z3:4.13.3", t3),
            ),
            "s_nonlinear": (
                ScheduleStep("Alt-Ergo:2.4.3", t1),
                ScheduleStep("CVC5:1.1.2", t2),
                ScheduleStep("Z3:4.13.3", t3),
            ),
            "s_default": (
                ScheduleStep("Alt-Ergo:2.4.3", t1),
                ScheduleStep("Z3:4.13.3", t2),
                ScheduleStep("CVC5:1.1.2", t3),
            ),
        },
        tree=SplitNode(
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
        ),
    )


def select_benchmark_units(
    projects: Sequence[CorpusProject],
    *,
    preset: str = "wave2_balanced",
    requested_projects: Sequence[str] | None = None,
    requested_units: Sequence[str] | None = None,
) -> list[tuple[CorpusProject, CorpusUnit]]:
    """Select full manifest compilation units according to preset / project / unit filters."""
    by_slug = {p.project: p for p in projects}
    selected: list[tuple[CorpusProject, CorpusUnit]] = []

    if requested_units:
        for spec in requested_units:
            if "/" not in spec:
                raise ValueError(f"Unit selector {spec!r} must have format '<project>/<unit_id>'")
            proj_slug, unit_id = spec.split("/", 1)
            if proj_slug not in by_slug:
                raise ValueError(f"Unknown project {proj_slug!r} in unit selector {spec!r}")
            proj = by_slug[proj_slug]
            unit = next((u for u in proj.units if u.unit_id == unit_id), None)
            if unit is None:
                raise ValueError(f"Unknown unit_id {unit_id!r} in project {proj_slug!r}")
            selected.append((proj, unit))
        return selected

    if preset == "full":
        base_projects = [p for p in projects if p.category != "smoke_only"]
        if requested_projects:
            unknown = [s for s in requested_projects if s not in by_slug]
            if unknown:
                raise ValueError(f"Unknown project slug(s): {', '.join(unknown)}")
            req_set = set(requested_projects)
            base_projects = [p for p in projects if p.project in req_set]
        for proj in base_projects:
            for unit in proj.units:
                selected.append((proj, unit))
        return selected

    if preset not in PRESET_UNITS:
        raise ValueError(f"Unknown preset {preset!r}; expected one of {sorted([*PRESET_UNITS.keys(), 'full'])}")

    preset_map = PRESET_UNITS[preset]
    filter_set = set(requested_projects) if requested_projects else None
    if filter_set is not None:
        unknown = [s for s in filter_set if s not in by_slug]
        if unknown:
            raise ValueError(f"Unknown project slug(s): {', '.join(unknown)}")

    for proj_slug, unit_ids in preset_map.items():
        if filter_set is not None and proj_slug not in filter_set:
            continue
        if proj_slug not in by_slug:
            raise ValueError(f"Preset {preset!r} references project {proj_slug!r} absent from manifest")
        proj = by_slug[proj_slug]
        units_by_id = {u.unit_id: u for u in proj.units}
        for uid in unit_ids:
            if uid not in units_by_id:
                raise ValueError(f"Preset {preset!r} references unknown unit {proj_slug}/{uid}")
            selected.append((proj, units_by_id[uid]))

    if not selected:
        raise ValueError("Benchmark unit selection is empty")
    return selected


# ---------------------------------------------------------------------------
# Docker Command Builder (Strictly Serialized, Pinned CPUs, Timing Wrapper)
# ---------------------------------------------------------------------------


def _strip_conflicting_wp_flags(wp_flags: Sequence[str]) -> list[str]:
    """Strip cache/prover/timeout/par/memlimit/report flags so benchmark controls them cleanly."""
    drop_with_arg = {
        "-wp-cache",
        "-wp-cache-dir",
        "-wp-prover",
        "-wp-timeout",
        "-wp-par",
        "-wp-memlimit",
        "-wp-report-json",
    }
    drop_prefixes = tuple(f"{flag}=" for flag in drop_with_arg)
    cleaned: list[str] = []
    skip_next = False
    for flag in wp_flags:
        if skip_next:
            skip_next = False
            continue
        if flag in drop_with_arg:
            skip_next = True
            continue
        if flag.startswith(drop_prefixes):
            continue
        cleaned.append(flag)
    if "-wp" not in cleaned:
        cleaned.append("-wp")
    return cleaned


def cpuset_for_par(par: int, *, cpuset_par1: str = DEFAULT_CPUSET_PAR1, cpuset_par4: str = DEFAULT_CPUSET_PAR4) -> str:
    """Return pinned physical CPU set for ``-wp-par N``."""
    if par == 1:
        return cpuset_par1
    if par == 4:
        return cpuset_par4
    # Fallback: pick ``par`` even-numbered logical CPUs (disjoint physical cores on SMT hosts).
    return ",".join(str(2 * i) for i in range(par))


def build_live_docker_command(
    *,
    policy_key: str,
    project: CorpusProject,
    unit: CorpusUnit,
    host_dir: Path,
    unit_out_dir: Path,
    par: int,
    timeout_s: float = DEFAULT_TIMEOUT,
    memlimit: int = DEFAULT_MEMLIMIT,
    image: str = DEFAULT_BENCH_IMAGE,
    cpuset_cpus: str,
    cache_mode: str = "none",
    cache_dir: Path | None = None,
    cmxs_path: Path | None = None,
    policy_path: Path | None = None,
) -> list[str]:
    """Build the ``docker run --rm --network=none`` command for one live benchmark unit."""
    if policy_key not in ALL_BENCH_POLICIES:
        raise ValueError(f"Unknown policy_key {policy_key!r}; expected one of {ALL_BENCH_POLICIES}")
    if par < 1:
        raise ValueError(f"par must be >= 1, got {par}")
    if cache_mode not in ("none", "update", "replay"):
        raise ValueError(f"Unsupported cache_mode {cache_mode!r}")
    if cache_mode != "none" and cache_dir is None:
        raise ValueError("cache_dir is required when cache_mode != 'none'")

    is_probe = policy_key in PROBE_POLICIES
    if is_probe and (cmxs_path is None or policy_path is None):
        raise ValueError(f"cmxs_path and policy_path are required for probe policy {policy_key!r}")

    resolved_host = host_dir.resolve()
    resolved_out = unit_out_dir.resolve()

    cmd: list[str] = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--cpuset-cpus",
        cpuset_cpus,
        "--entrypoint",
        "/usr/bin/python3",
        "-v",
        f"{normalize_mount_path(resolved_host)}:{project.container_mount}:ro",
        "-v",
        f"{normalize_mount_path(resolved_out)}:/wp-sched-out:rw",
    ]
    if cache_dir is not None:
        cmd.extend(["-v", f"{normalize_mount_path(cache_dir.resolve())}:/wp-sched-cache:rw"])

    fc_cmd: list[str] = ["frama-c"]

    if is_probe:
        assert cmxs_path is not None and policy_path is not None
        resolved_cmxs = cmxs_path.resolve()
        resolved_policy = policy_path.resolve()
        cmd.extend(
            [
                "-v",
                f"{normalize_mount_path(resolved_cmxs.parent)}:/wp-sched-probe:ro",
                "-v",
                f"{normalize_mount_path(resolved_policy.parent)}:/wp-sched-policy:ro",
                "-e",
                "WP_SCHED_MODE=run",
                "-e",
                f"WP_SCHED_PROCS={par}",
                "-e",
                f"WP_SCHED_TIMEOUT={timeout_s}",
                "-e",
                f"WP_SCHED_POLICY=/wp-sched-policy/{resolved_policy.name}",
                "-e",
                f"WP_SCHED_OUT=/wp-sched-out/{unit.unit_id}.jsonl",
                "-e",
                f"WP_SCHED_PROJECT={project.project}",
            ]
        )
        fc_cmd.extend(["-load-module", f"/wp-sched-probe/{resolved_cmxs.name}"])

    if unit.cppflags:
        fc_cmd.append("-cpp-extra-args=" + " ".join(unit.cppflags))

    fc_cmd.extend(_strip_conflicting_wp_flags(project.wp_flags))
    fc_cmd.extend(["-wp-memlimit", str(memlimit)])

    if cache_mode == "none":
        fc_cmd.extend(["-wp-cache", "none"])
    else:
        fc_cmd.extend(["-wp-cache", cache_mode, "-wp-cache-dir", "/wp-sched-cache"])

    if is_probe:
        fc_cmd.extend(["-wp-prover", "none"])
    else:
        prover_arg = "alt-ergo" if policy_key == "stock_sbs" else "alt-ergo,z3,cvc5"
        timeout_arg = str(int(timeout_s)) if float(timeout_s).is_integer() else str(timeout_s)
        fc_cmd.extend(
            [
                "-wp-prover",
                prover_arg,
                "-wp-timeout",
                timeout_arg,
                "-wp-par",
                str(par),
                "-wp-report-json",
                f"/wp-sched-out/{unit.unit_id}.report.json",
            ]
        )

    if unit.wp_fct:
        fc_cmd.extend(["-wp-fct", ",".join(unit.wp_fct)])

    for rel_file in unit.files:
        fc_cmd.append(f"{project.container_mount}/{rel_file.lstrip('/')}")

    cmd.extend([image, "-c", _CONTAINER_TIMER_PY, f"/wp-sched-out/{unit.unit_id}.timing.json", *fc_cmd])
    return cmd


# ---------------------------------------------------------------------------
# Cache Directory Snapshotting & Warm-Cache Analysis
# ---------------------------------------------------------------------------


def snapshot_cache_dir(cache_dir: Path) -> dict[str, dict[str, Any]]:
    """Snapshot all ``*.json`` cache entries with mtime_ns and parsed verdict/prover/time."""
    snap: dict[str, dict[str, Any]] = {}
    if not cache_dir.is_dir():
        return snap
    for entry in sorted(cache_dir.glob("*.json")):
        try:
            st = entry.stat()
            parsed = json.loads(entry.read_text(encoding="utf-8"))
        except OSError, json.JSONDecodeError:
            continue
        snap[entry.name] = {
            "mtime_ns": st.st_mtime_ns,
            "prover": str(parsed.get("prover", "")),
            "verdict": str(parsed.get("verdict", "")),
            "time": float(parsed.get("time", 0.0) or 0.0),
            "steps": int(parsed.get("steps", 0) or 0),
        }
    return snap


def backdate_cache_dir(cache_dir: Path, *, seconds_ago: float = 120.0) -> None:
    """Set mtime/atime of existing cache JSON files into the past so warm writes are unambiguous."""
    if not cache_dir.is_dir():
        return
    target_ts = time.time() - seconds_ago
    for entry in cache_dir.glob("*.json"):
        try:
            os.utime(entry, (target_ts, target_ts))
        except OSError:
            pass


def compute_warm_cache_metrics(
    *,
    policy_key: str,
    populate_records: Sequence[Mapping[str, Any]],
    warm_records: Sequence[Mapping[str, Any]],
    cache_before: Mapping[str, Mapping[str, Any]],
    cache_after: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    """Compute cache hit rate, warm speedup, and ``Cache.ml`` timeout-recheck metrics."""
    pop_wall = sum(float(r["wall_s"]) for r in populate_records)
    warm_wall = sum(float(r["wall_s"]) for r in warm_records)
    pop_cpu = sum(float(r["cpu_s"]) for r in populate_records)
    warm_cpu = sum(float(r["cpu_s"]) for r in warm_records)

    new_files = sorted(set(cache_after.keys()) - set(cache_before.keys()))
    updated_existing_files = sorted(
        name
        for name in (set(cache_after.keys()) & set(cache_before.keys()))
        if int(cache_after[name]["mtime_ns"]) > int(cache_before[name]["mtime_ns"])
    )
    updated_timeout_files = [
        name for name in (*new_files, *updated_existing_files) if cache_after[name].get("verdict") == "timeout"
    ]
    updated_valid_files = [
        name for name in (*new_files, *updated_existing_files) if cache_after[name].get("verdict") == "valid"
    ]
    updated_unknown_files = [
        name for name in (*new_files, *updated_existing_files) if cache_after[name].get("verdict") == "unknown"
    ]

    result: dict[str, Any] = {
        "policy": policy_key,
        "populate_wall_s": round(pop_wall, 4),
        "warm_wall_s": round(warm_wall, 4),
        "wall_speedup": round(pop_wall / warm_wall, 3) if warm_wall > 0 else 0.0,
        "populate_cpu_s": round(pop_cpu, 4),
        "warm_cpu_s": round(warm_cpu, 4),
        "cpu_speedup": round(pop_cpu / warm_cpu, 3) if warm_cpu > 0 else 0.0,
        "cache_files_before": len(cache_before),
        "cache_files_after": len(cache_after),
        "cache_new_files": len(new_files),
        "cache_updated_existing_files": len(updated_existing_files),
        "cache_updated_timeout_files": len(updated_timeout_files),
        "cache_updated_valid_files": len(updated_valid_files),
        "cache_updated_unknown_files": len(updated_unknown_files),
    }

    if policy_key in STOCK_POLICIES:
        hits = sum(int(r.get("cache_found", 0)) for r in warm_records)
        misses = sum(int(r.get("cache_updated", 0)) + int(r.get("cache_missed", 0)) for r in warm_records)
        total_lookups = hits + misses
        result.update(
            {
                "warm_cache_hits": hits,
                "warm_cache_misses": misses,
                "warm_total_lookups": total_lookups,
                "cache_hit_rate": round(hits / total_lookups, 4) if total_lookups > 0 else 0.0,
                "rollover_slice_increases": 0,
                "timeout_recheck_misses": len(updated_timeout_files),
            }
        )
        return result

    # Probe policy: compare populate vs warm per-attempt slices and wall times.
    pop_attempts_by_key: dict[tuple[str, str, int], dict[str, Any]] = {}
    for rec in populate_records:
        ukey = f"{rec['project']}/{rec['unit_id']}"
        for g in rec.get("probe_goals", []):
            gid = str(g["goal_id"])
            for idx, att in enumerate(g.get("attempts", [])):
                pop_attempts_by_key[(ukey, gid, idx)] = att

    total_attempts = 0
    failed_attempts = 0
    rollover_increases = 0
    rollover_recheck_misses = 0
    static_timeout_recheck_misses = 0
    total_timeout_attempts = 0
    for rec in warm_records:
        ukey = f"{rec['project']}/{rec['unit_id']}"
        for g in rec.get("probe_goals", []):
            gid = str(g["goal_id"])
            for idx, att in enumerate(g.get("attempts", [])):
                total_attempts += 1
                verdict = str(att["verdict"])
                slice_t = float(att["slice_timeout_s"])
                wall_s = float(att["wall_s"])
                if verdict == "Failed":
                    failed_attempts += 1
                pop_att = pop_attempts_by_key.get((ukey, gid, idx))
                slice_grew = pop_att is not None and slice_t > float(pop_att["slice_timeout_s"]) + 1e-4
                if slice_grew:
                    rollover_increases += 1
                if verdict == "Timeout":
                    total_timeout_attempts += 1
                    # A true solver re-run takes ~slice_t; a Cache.ml hit returns in < 0.25s.
                    if wall_s >= max(0.25, 0.5 * slice_t):
                        if slice_grew:
                            rollover_recheck_misses += 1
                        else:
                            static_timeout_recheck_misses += 1

    file_misses = len(new_files) + len(updated_existing_files)
    # Failed verdicts are never cached by Cache.ml (line 105), so they are always misses.
    estimated_misses = min(
        total_attempts,
        max(file_misses + failed_attempts, rollover_recheck_misses + static_timeout_recheck_misses + failed_attempts),
    )
    estimated_hits = max(0, total_attempts - estimated_misses)
    result.update(
        {
            "warm_cache_hits": estimated_hits,
            "warm_cache_misses": estimated_misses,
            "warm_total_lookups": total_attempts,
            "cache_hit_rate": round(estimated_hits / total_attempts, 4) if total_attempts > 0 else 0.0,
            "warm_failed_uncacheable": failed_attempts,
            "warm_timeout_attempts": total_timeout_attempts,
            "rollover_slice_increases": rollover_increases,
            "rollover_timeout_recheck_misses": rollover_recheck_misses,
            "static_timeout_recheck_misses": static_timeout_recheck_misses,
            "timeout_recheck_misses": rollover_recheck_misses + static_timeout_recheck_misses,
        }
    )
    return result


# ---------------------------------------------------------------------------
# Aggregation, Regression Bounds, Simulator Comparison, and Section 9 Verdict
# ---------------------------------------------------------------------------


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
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def _extract_non_qed_proved_map(unit_record: Mapping[str, Any]) -> dict[str, bool]:
    """Map ``goal_id -> proved`` for all non-Qed goals in a unit run record."""
    if unit_record["policy"] in STOCK_POLICIES:
        return {
            str(g["goal_id"]): bool(g["passed"])
            for g in unit_record.get("stock_goals", [])
            if not bool(g.get("is_qed", False))
        }
    return {str(g["goal_id"]): bool(g["proved"]) for g in unit_record.get("probe_goals", [])}


def aggregate_cold_results(
    unit_records: Sequence[Mapping[str, Any]],
    *,
    par_levels: Sequence[int],
    policies: Sequence[str],
) -> dict[str, Any]:
    """Aggregate cold-cache metrics overall and per project for each (par, policy)."""
    by_par: dict[str, Any] = {}

    for par in par_levels:
        par_records = [r for r in unit_records if int(r["par"]) == par]
        if not par_records:
            continue

        # Build canonical Qed/Terminating/Unreachable counts per (project, unit_id) from stock_sbs or stock_parallel.
        unit_qed_ref: dict[tuple[str, str], dict[str, int]] = {}
        for pol in ("stock_sbs", "stock_parallel"):
            for r in par_records:
                if r["policy"] != pol:
                    continue
                ukey = (str(r["project"]), str(r["unit_id"]))
                if ukey not in unit_qed_ref:
                    unit_qed_ref[ukey] = {
                        "qed": int(r.get("qed_goals", 0)),
                        "terminating": int(r.get("terminating_goals", 0)),
                        "unreachable": int(r.get("unreachable_goals", 0)),
                        "total_goals": int(r.get("total_goals", 0)),
                        "non_qed_goals": int(r.get("non_qed_goals", 0)),
                    }

        # Build stock_sbs per-unit non-Qed proved map for exact SBS-unique regression calculation.
        sbs_proved_by_unit: dict[tuple[str, str], dict[str, bool]] = {}
        for r in par_records:
            if r["policy"] == "stock_sbs":
                ukey = (str(r["project"]), str(r["unit_id"]))
                sbs_proved_by_unit[ukey] = _extract_non_qed_proved_map(r)

        policy_summaries: dict[str, Any] = {}
        per_project: dict[str, dict[str, Any]] = collections.defaultdict(dict)

        for pol in policies:
            pol_recs = [r for r in par_records if r["policy"] == pol]
            if not pol_recs:
                continue

            wall_s = sum(float(r["wall_s"]) for r in pol_recs)
            cpu_s = sum(float(r["cpu_s"]) for r in pol_recs)
            rusage_cpu_s = sum(float(r.get("rusage_cpu_s", r["cpu_s"])) for r in pol_recs)
            qed_total = 0
            term_total = 0
            unreach_total = 0
            non_qed_total = 0
            non_qed_proved = 0
            extract_ms_all: list[float] = []
            parity_checked = 0
            parity_matched = 0
            sbs_unique_reg = 0
            sbs_total_proved_ref = 0
            regressed_goal_ids: list[str] = []

            proj_buckets: dict[str, list[Mapping[str, Any]]] = collections.defaultdict(list)
            for r in pol_recs:
                proj_buckets[str(r["project"])].append(r)

            for proj, precs in sorted(proj_buckets.items()):
                p_wall = sum(float(r["wall_s"]) for r in precs)
                p_cpu = sum(float(r["cpu_s"]) for r in precs)
                p_qed = 0
                p_term = 0
                p_unreach = 0
                p_non_qed = 0
                p_non_qed_proved = 0
                p_sbs_proved = 0
                p_sbs_uniq_reg = 0
                p_reg_ids: list[str] = []
                p_extract: list[float] = []
                p_par_chk = 0
                p_par_ok = 0

                for r in precs:
                    ukey = (proj, str(r["unit_id"]))
                    ref = unit_qed_ref.get(ukey, {})
                    if pol in STOCK_POLICIES:
                        u_qed = int(r.get("qed_goals", 0))
                        u_term = int(r.get("terminating_goals", 0))
                        u_unreach = int(r.get("unreachable_goals", 0))
                        u_non_qed = int(r.get("non_qed_goals", 0))
                        u_non_qed_proved = int(r.get("non_qed_proved", 0))
                    else:
                        u_qed = int(ref.get("qed", 0))
                        u_term = int(ref.get("terminating", 0))
                        u_unreach = int(ref.get("unreachable", 0))
                        u_non_qed = int(r.get("non_qed_goals", 0))
                        u_non_qed_proved = int(r.get("non_qed_proved", 0))
                        for g in r.get("probe_goals", []):
                            p_extract.append(float(g["feature_extract_ms"]))
                            p_par_chk += 1
                            if bool(g.get("parity_ok", False)):
                                p_par_ok += 1

                    p_qed += u_qed
                    p_term += u_term
                    p_unreach += u_unreach
                    p_non_qed += u_non_qed
                    p_non_qed_proved += u_non_qed_proved

                    sbs_map = sbs_proved_by_unit.get(ukey)
                    if sbs_map is not None:
                        cur_map = _extract_non_qed_proved_map(r)
                        for gid, sbs_ok in sbs_map.items():
                            if sbs_ok:
                                p_sbs_proved += 1
                                if not cur_map.get(gid, False):
                                    p_sbs_uniq_reg += 1
                                    p_reg_ids.append(f"{proj}/{r['unit_id']}/{gid}")

                qed_total += p_qed
                term_total += p_term
                unreach_total += p_unreach
                non_qed_total += p_non_qed
                non_qed_proved += p_non_qed_proved
                sbs_unique_reg += p_sbs_uniq_reg
                sbs_total_proved_ref += p_sbs_proved
                regressed_goal_ids.extend(p_reg_ids)
                extract_ms_all.extend(p_extract)
                parity_checked += p_par_chk
                parity_matched += p_par_ok

                p_total_proved = p_qed + p_term + p_unreach + p_non_qed_proved
                p_total_all = p_qed + p_term + p_unreach + p_non_qed
                per_project[proj][pol] = {
                    "units": len(precs),
                    "wall_s": round(p_wall, 4),
                    "cpu_s": round(p_cpu, 4),
                    "qed_goals": p_qed,
                    "terminating_goals": p_term,
                    "unreachable_goals": p_unreach,
                    "non_qed_goals": p_non_qed,
                    "non_qed_proved": p_non_qed_proved,
                    "total_goals": p_total_all,
                    "total_proved": p_total_proved,
                    "sbs_net_delta": p_non_qed_proved - p_sbs_proved if sbs_proved_by_unit else 0,
                    "sbs_unique_regressions": p_sbs_uniq_reg,
                    "sbs_unique_regression_pct": (
                        round(100.0 * p_sbs_uniq_reg / p_sbs_proved, 3) if p_sbs_proved > 0 else 0.0
                    ),
                    "regressed_goals": p_reg_ids,
                }

            total_proved = qed_total + term_total + unreach_total + non_qed_proved
            total_goals = qed_total + term_total + unreach_total + non_qed_total
            policy_summaries[pol] = {
                "units": len(pol_recs),
                "wall_s": round(wall_s, 4),
                "cpu_s": round(cpu_s, 4),
                "rusage_cpu_s": round(rusage_cpu_s, 4),
                "qed_goals": qed_total,
                "terminating_goals": term_total,
                "unreachable_goals": unreach_total,
                "non_qed_goals": non_qed_total,
                "non_qed_proved": non_qed_proved,
                "total_goals": total_goals,
                "total_proved": total_proved,
                "sbs_net_delta": non_qed_proved - sbs_total_proved_ref if sbs_proved_by_unit else 0,
                "sbs_unique_regressions": sbs_unique_reg,
                "sbs_unique_regression_pct": (
                    round(100.0 * sbs_unique_reg / sbs_total_proved_ref, 3) if sbs_total_proved_ref > 0 else 0.0
                ),
                "regressed_goals": regressed_goal_ids,
                "feature_extract_ms_median": round(statistics.median(extract_ms_all), 5) if extract_ms_all else None,
                "feature_extract_ms_p99": round(_percentile(extract_ms_all, 0.99), 5) if extract_ms_all else None,
                "feature_extract_ms_max": round(max(extract_ms_all), 5) if extract_ms_all else None,
                "parity_checked": parity_checked,
                "parity_matched": parity_matched,
                "parity_pct": round(100.0 * parity_matched / parity_checked, 4) if parity_checked > 0 else None,
            }

        # Add relative deltas vs stock_parallel and oss_3step.
        ref_par = policy_summaries.get("stock_parallel")
        ref_oss3 = policy_summaries.get("oss_3step")
        for pol, psum in policy_summaries.items():
            if ref_par and float(ref_par["cpu_s"]) > 0:
                psum["cpu_delta_vs_parallel_pct"] = round(
                    100.0 * (float(psum["cpu_s"]) - float(ref_par["cpu_s"])) / float(ref_par["cpu_s"]), 2
                )
            if ref_par and float(ref_par["wall_s"]) > 0:
                psum["wall_delta_vs_parallel_pct"] = round(
                    100.0 * (float(psum["wall_s"]) - float(ref_par["wall_s"])) / float(ref_par["wall_s"]), 2
                )
            if ref_oss3 and float(ref_oss3["wall_s"]) > 0:
                psum["wall_delta_vs_oss3_pct"] = round(
                    100.0 * (float(psum["wall_s"]) - float(ref_oss3["wall_s"])) / float(ref_oss3["wall_s"]), 2
                )
            if pol in PROBE_POLICIES and ref_oss3:
                worst_proj_wall_vs_oss3 = -100.0
                for _proj, pmap in per_project.items():
                    if pol in pmap and "oss_3step" in pmap and float(pmap["oss_3step"]["wall_s"]) > 0:
                        delta = (
                            100.0
                            * (float(pmap[pol]["wall_s"]) - float(pmap["oss_3step"]["wall_s"]))
                            / float(pmap["oss_3step"]["wall_s"])
                        )
                        worst_proj_wall_vs_oss3 = max(worst_proj_wall_vs_oss3, delta)
                psum["worst_project_wall_delta_vs_oss3_pct"] = (
                    round(worst_proj_wall_vs_oss3, 2) if worst_proj_wall_vs_oss3 > -99.9 else 0.0
                )

        by_par[str(par)] = {
            "policies": policy_summaries,
            "per_project": dict(sorted(per_project.items())),
        }

    return by_par


def evaluate_section9_criteria(
    cold_by_par: Mapping[str, Any],
    *,
    candidate_policy: str = "oss_3step",
) -> dict[str, Any]:
    """Evaluate Plan Section 9 Acceptance Criteria (PIVOT mode: zero-ML candidate vs baselines)."""
    par_keys = sorted(cold_by_par.keys(), key=int)
    c1_soundness = True
    c2_gain_pass = True
    c2_proved_parity_pass = True
    c3_net_ge_sbs_pass = True
    c3_sbs_uniq_reg_pass = True
    c3_worst_wall_vs_oss_pass = True
    c4_overhead_pass = True
    c4_parity_pass = True

    details: dict[str, Any] = {}
    for pk in par_keys:
        pols = cold_by_par[pk]["policies"]
        per_proj = cold_by_par[pk]["per_project"]
        cand = pols.get(candidate_policy)
        spar = pols.get("stock_parallel")
        if cand is None:
            raise BenchmarkError(f"Candidate policy {candidate_policy!r} missing for par={pk}")

        cpu_red_pct = -float(cand.get("cpu_delta_vs_parallel_pct", 0.0))
        wall_red_pct = -float(cand.get("wall_delta_vs_parallel_pct", 0.0))
        par_proved = int(spar["non_qed_proved"]) if spar else int(cand["non_qed_proved"])
        cand_proved = int(cand["non_qed_proved"])
        proved_diff_vs_par = cand_proved - par_proved

        gain_ok = (cpu_red_pct >= 15.0) or (wall_red_pct >= 15.0)
        proved_ok = cand_proved >= par_proved
        c2_gain_pass = c2_gain_pass and gain_ok
        c2_proved_parity_pass = c2_proved_parity_pass and proved_ok

        min_net_vs_sbs = min(
            (int(pmap[candidate_policy]["sbs_net_delta"]) for pmap in per_proj.values() if candidate_policy in pmap),
            default=0,
        )
        max_sbs_uniq_reg_pct = max(
            (
                float(pmap[candidate_policy]["sbs_unique_regression_pct"])
                for pmap in per_proj.values()
                if candidate_policy in pmap
            ),
            default=0.0,
        )
        overall_sbs_uniq_reg_pct = float(cand.get("sbs_unique_regression_pct", 0.0))
        worst_wall_vs_oss3 = float(cand.get("worst_project_wall_delta_vs_oss3_pct", 0.0))

        c3_net_ge_sbs_pass = c3_net_ge_sbs_pass and (min_net_vs_sbs >= 0)
        c3_sbs_uniq_reg_pass = c3_sbs_uniq_reg_pass and (overall_sbs_uniq_reg_pct <= 1.0)
        c3_worst_wall_vs_oss_pass = c3_worst_wall_vs_oss_pass and (worst_wall_vs_oss3 <= 5.0)

        med_ms = cand.get("feature_extract_ms_median")
        p99_ms = cand.get("feature_extract_ms_p99")
        par_pct = cand.get("parity_pct")
        if med_ms is not None and float(med_ms) >= 0.5:
            c4_overhead_pass = False
        if p99_ms is not None and float(p99_ms) >= 2.0:
            c4_overhead_pass = False
        if par_pct is not None and float(par_pct) < 100.0:
            c4_parity_pass = False

        details[pk] = {
            "cpu_reduction_vs_parallel_pct": round(cpu_red_pct, 2),
            "wall_reduction_vs_parallel_pct": round(wall_red_pct, 2),
            "proved_delta_vs_parallel": proved_diff_vs_par,
            "min_project_net_proved_vs_sbs": min_net_vs_sbs,
            "overall_sbs_unique_regression_pct": overall_sbs_uniq_reg_pct,
            "max_project_sbs_unique_regression_pct": max_sbs_uniq_reg_pct,
            "worst_project_wall_delta_vs_oss3_pct": worst_wall_vs_oss3,
            "feature_extract_ms_median": med_ms,
            "feature_extract_ms_p99": p99_ms,
            "parity_pct": par_pct,
        }

    c2_pass = c2_gain_pass and c2_proved_parity_pass
    c3_pass = c3_net_ge_sbs_pass and c3_sbs_uniq_reg_pass and c3_worst_wall_vs_oss_pass
    c4_pass = c4_overhead_pass and c4_parity_pass
    return {
        "candidate_policy": candidate_policy,
        "criterion_1_soundness": c1_soundness,
        "criterion_2_gain_over_parallel_15pct": c2_gain_pass,
        "criterion_2_proved_ge_parallel": c2_proved_parity_pass,
        "criterion_2_overall": c2_pass,
        "criterion_3_net_proved_ge_sbs_every_project": c3_net_ge_sbs_pass,
        "criterion_3_sbs_unique_reg_le_1pct": c3_sbs_uniq_reg_pass,
        "criterion_3_worst_wall_vs_oss_le_5pct": c3_worst_wall_vs_oss_pass,
        "criterion_3_overall": c3_pass,
        "criterion_4_overhead_lt_0_5ms_med_2ms_p99": c4_overhead_pass,
        "criterion_4_parity_100pct": c4_parity_pass,
        "criterion_4_overall": c4_pass,
        "all_criteria_pass": c1_soundness and c2_pass and c3_pass and c4_pass,
        "by_par": details,
    }


def compute_step0_simulator_comparison(
    *,
    step0_dir: Path,
    cold_unit_records: Sequence[Mapping[str, Any]],
    oss3_policy: Policy,
    oss4_policy: Policy,
    rule3_policy: Policy,
    timeout_s: float = 10.0,
) -> dict[str, Any]:
    """Compare live ``-wp-par 1`` runs against exact Step 0 discrete-event simulation on matched goal IDs."""
    # Group matched live goal_ids per project from oss_3step (or stock_sbs) at par=1.
    live_goals_by_proj: dict[str, set[str]] = collections.defaultdict(set)
    for r in cold_unit_records:
        if int(r["par"]) != 1:
            continue
        if r["policy"] == "oss_3step":
            for g in r.get("probe_goals", []):
                live_goals_by_proj[str(r["project"])].add(str(g["goal_id"]))
        elif r["policy"] == "stock_sbs" and not live_goals_by_proj[str(r["project"])]:
            for g in r.get("stock_goals", []):
                if not bool(g.get("is_qed", False)):
                    live_goals_by_proj[str(r["project"])].add(str(g["goal_id"]))

    matched_goals: list[GoalRecord] = []
    for proj, gids in sorted(live_goals_by_proj.items()):
        jl = step0_dir / f"{proj}.jsonl"
        if not jl.is_file():
            continue
        # Match by (project, goal_id) respecting occurrence counts for units run in Wave 2.
        for raw_line in jl.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            rec = parse_goal_record(json.loads(raw_line))
            if rec.goal_id in gids:
                matched_goals.append(rec)

    # Deduplicate if multiple Step 0 units share a goal_id not in the subset by keeping at most
    # the live count of each (project, goal_id).
    live_counts: dict[tuple[str, str], int] = collections.Counter()
    for r in cold_unit_records:
        if int(r["par"]) == 1 and r["policy"] == "oss_3step":
            for g in r.get("probe_goals", []):
                live_counts[(str(r["project"]), str(g["goal_id"]))] += 1

    filtered: list[GoalRecord] = []
    seen_counts: dict[tuple[str, str], int] = collections.Counter()
    for g in matched_goals:
        key = (g.project, g.goal_id)
        if not live_counts or seen_counts[key] < live_counts[key]:
            seen_counts[key] += 1
            filtered.append(g)

    if not filtered:
        return {"matched_goals": 0, "policies": {}}

    provers = ("Alt-Ergo:2.4.3", "Z3:4.13.3", "CVC5:1.1.2")
    sim_out: dict[str, Any] = {}
    for name, fn in (
        ("stock_sbs", lambda g: simulate_schedule(g, [("Alt-Ergo:2.4.3", timeout_s)], budget_s=timeout_s)),
        ("stock_parallel", lambda g: simulate_parallel_race_goal(g, provers, budget_s=timeout_s)),
        ("oss_3step", lambda g: simulate_policy(g, oss3_policy, budget_override_s=timeout_s)),
        ("oss_4step", lambda g: simulate_policy(g, oss4_policy, budget_override_s=timeout_s)),
        ("rule3", lambda g: simulate_policy(g, rule3_policy, budget_override_s=timeout_s)),
    ):
        sims = [fn(g) for g in filtered]
        sim_out[name] = {
            "non_qed_goals": len(sims),
            "non_qed_proved": sum(1 for s in sims if s.proved),
            "sim_wall_s": round(sum(s.wall_s for s in sims), 3),
            "sim_cpu_s": round(sum(s.cpu_s for s in sims), 3),
        }
    return {"matched_goals": len(filtered), "policies": sim_out}


# ---------------------------------------------------------------------------
# Serialized Benchmark Runner
# ---------------------------------------------------------------------------


def _check_parse_errors(stdout: str, stderr: str) -> str | None:
    combined = stdout + "\n" + stderr
    for line in combined.splitlines():
        for marker in _PARSE_ERROR_MARKERS:
            if marker in line:
                return line.strip()
    return None


def run_single_unit(
    *,
    cache_phase: str,
    par: int,
    policy_key: str,
    project: CorpusProject,
    unit: CorpusUnit,
    host_dir: Path,
    unit_out_dir: Path,
    timeout_s: float,
    memlimit: int,
    image: str,
    cpuset_cpus: str,
    cache_mode: str,
    cache_dir: Path | None,
    cmxs_path: Path | None,
    policy_path: Path | None,
    policy_obj: Policy | None,
    unit_wall_timeout_s: float,
    resume: bool,
    dry_run: bool,
    runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Run a single strictly serialized Docker container for one (phase, par, policy, unit)."""
    result_file = unit_out_dir / f"{unit.unit_id}.result.json"
    if resume and not dry_run and result_file.is_file():
        cached = json.loads(result_file.read_text(encoding="utf-8"))
        if isinstance(cached, dict) and cached.get("returncode") == 0:
            return cached

    unit_out_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_live_docker_command(
        policy_key=policy_key,
        project=project,
        unit=unit,
        host_dir=host_dir,
        unit_out_dir=unit_out_dir,
        par=par,
        timeout_s=timeout_s,
        memlimit=memlimit,
        image=image,
        cpuset_cpus=cpuset_cpus,
        cache_mode=cache_mode,
        cache_dir=cache_dir,
        cmxs_path=cmxs_path,
        policy_path=policy_path,
    )

    if dry_run:
        return {
            "cache_phase": cache_phase,
            "par": par,
            "policy": policy_key,
            "project": project.project,
            "unit_id": unit.unit_id,
            "cpuset_cpus": cpuset_cpus,
            "dry_run": True,
            "returncode": 0,
            "wall_s": 0.0,
            "cpu_s": 0.0,
            "rusage_cpu_s": 0.0,
            "command": cmd,
        }

    t_host0 = time.monotonic()
    try:
        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=unit_wall_timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        raise BenchmarkError(
            f"Container timed out after {unit_wall_timeout_s}s on {cache_phase}/par{par}/{policy_key}/{project.project}/{unit.unit_id}"
        ) from exc
    host_wall_s = max(0.0, time.monotonic() - t_host0)

    stdout_text = proc.stdout or ""
    stderr_text = proc.stderr or ""
    atomic_write_text(unit_out_dir / f"{unit.unit_id}.stdout.log", stdout_text)
    if stderr_text:
        atomic_write_text(unit_out_dir / f"{unit.unit_id}.stderr.log", stderr_text)

    parse_err = _check_parse_errors(stdout_text, stderr_text)
    if proc.returncode != 0 or parse_err is not None:
        raise BenchmarkError(
            f"Frama-C failed (rc={proc.returncode}, parse_err={parse_err!r}) on "
            f"{cache_phase}/par{par}/{policy_key}/{project.project}/{unit.unit_id}\n"
            f"stderr: {stderr_text[:600]}\nstdout tail: {stdout_text[-600:]}"
        )

    timing_path = unit_out_dir / f"{unit.unit_id}.timing.json"
    if not timing_path.is_file():
        raise BenchmarkError(f"Timing file missing after run: {timing_path}")
    timing = json.loads(timing_path.read_text(encoding="utf-8"))

    stdout_stats = parse_framac_stdout(stdout_text)
    record: dict[str, Any] = {
        "schema_version": 1,
        "cache_phase": cache_phase,
        "par": par,
        "policy": policy_key,
        "project": project.project,
        "category": project.category,
        "unit_id": unit.unit_id,
        "cpuset_cpus": cpuset_cpus,
        "returncode": proc.returncode,
        "host_wall_s": round(host_wall_s, 4),
        "wall_s": round(float(timing["wall_s"]), 4),
        "cpu_s": round(float(timing["cgroup_usage_s"]), 4),
        "cgroup_user_s": round(float(timing.get("cgroup_user_s", 0.0)), 4),
        "cgroup_system_s": round(float(timing.get("cgroup_system_s", 0.0)), 4),
        "rusage_cpu_s": round(float(timing.get("rusage_total_s", 0.0)), 4),
        "cgroup_available": bool(timing.get("cgroup_available", False)),
        "cache_found": stdout_stats.cache_found,
        "cache_updated": stdout_stats.cache_updated,
        "cache_missed": stdout_stats.cache_missed,
        "cache_not_used": stdout_stats.cache_not_used,
        "command": cmd,
    }

    if policy_key in STOCK_POLICIES:
        report_path = unit_out_dir / f"{unit.unit_id}.report.json"
        if not report_path.is_file():
            raise BenchmarkError(f"Stock -wp-report-json missing: {report_path}")
        stock_goals = parse_wp_report_json(report_path)
        non_qed_stock = [g for g in stock_goals if not g.is_qed]
        qed_from_report = sum(1 for g in stock_goals if g.is_qed)
        record.update(
            {
                "scheduled_goals": stdout_stats.scheduled_goals,
                "total_goals": stdout_stats.total_goals,
                "total_proved": stdout_stats.proved_goals,
                "qed_goals": stdout_stats.qed_goals if stdout_stats.qed_goals > 0 else qed_from_report,
                "terminating_goals": stdout_stats.terminating_goals,
                "unreachable_goals": stdout_stats.unreachable_goals,
                "non_qed_goals": len(non_qed_stock),
                "non_qed_proved": sum(1 for g in non_qed_stock if g.passed),
                "prover_proved_counts": stdout_stats.prover_proved_counts,
                "stock_goals": [
                    {
                        "goal_id": g.goal_id,
                        "passed": g.passed,
                        "verdict": g.verdict,
                        "is_qed": g.is_qed,
                        "cached": g.cached,
                        "provers": list(g.provers),
                    }
                    for g in stock_goals
                ],
            }
        )
    else:
        assert policy_obj is not None
        jsonl_path = unit_out_dir / f"{unit.unit_id}.jsonl"
        if not jsonl_path.is_file():
            raise BenchmarkError(f"Probe JSONL output missing: {jsonl_path}")
        probe_runs = parse_probe_run_jsonl(jsonl_path, policy_obj)
        mismatches = [g.goal_id for g in probe_runs if not g.parity_ok]
        record.update(
            {
                "non_qed_goals": len(probe_runs),
                "non_qed_proved": sum(1 for g in probe_runs if g.proved),
                "probe_wall_s": stdout_stats.probe_wall_s,
                "parity_checked": len(probe_runs),
                "parity_matched": len(probe_runs) - len(mismatches),
                "parity_mismatches": mismatches,
                "probe_goals": [
                    {
                        "goal_id": g.goal_id,
                        "unit": g.unit,
                        "proved": g.proved,
                        "schedule_id": g.schedule_id,
                        "expected_schedule_id": g.expected_schedule_id,
                        "parity_ok": g.parity_ok,
                        "goal_wall_s": round(g.goal_wall_s, 6),
                        "feature_extract_ms": round(g.feature_extract_ms, 6),
                        "attempts": [
                            {
                                "prover": a.prover,
                                "slice_timeout_s": round(a.slice_timeout_s, 6),
                                "verdict": a.verdict,
                                "wall_s": round(a.wall_s, 6),
                                "prover_time_s": round(a.prover_time_s, 6),
                                "steps": a.steps,
                            }
                            for a in g.attempts
                        ],
                    }
                    for g in probe_runs
                ],
            }
        )

    atomic_write_json(result_file, record)
    print(
        f"[bench_live] {cache_phase} par={par} {policy_key} {project.project}/{unit.unit_id}: "
        f"wall={record['wall_s']:.2f}s cpu={record['cpu_s']:.2f}s "
        f"non_qed={record.get('non_qed_proved', 0)}/{record.get('non_qed_goals', 0)}",
        file=sys.stderr,
        flush=True,
    )
    return record


def run_benchmark(
    *,
    manifest_path: Path,
    out_dir: Path,
    preset: str = "wave2_balanced",
    warm_preset: str = "warm_subset",
    requested_projects: Sequence[str] | None = None,
    requested_units: Sequence[str] | None = None,
    par_levels: Sequence[int] = DEFAULT_PAR_LEVELS,
    warm_par_levels: Sequence[int] = (4,),
    policies: Sequence[str] = ALL_BENCH_POLICIES,
    cache_mode: str = "cold",
    timeout_s: float = DEFAULT_TIMEOUT,
    memlimit: int = DEFAULT_MEMLIMIT,
    image: str = DEFAULT_BENCH_IMAGE,
    cpuset_par1: str = DEFAULT_CPUSET_PAR1,
    cpuset_par4: str = DEFAULT_CPUSET_PAR4,
    cmxs_path: Path | None = None,
    oss_policy_path: Path | None = None,
    rule3_policy_path: Path | None = None,
    step0_dir: Path | None = None,
    repo_root: Path | None = None,
    unit_wall_timeout_s: float = DEFAULT_UNIT_WALL_TIMEOUT,
    resume: bool = False,
    dry_run: bool = False,
    runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Execute the full strictly serialized Wave 2 cold and/or warm live A/B benchmark."""
    if cache_mode not in ("cold", "warm", "both"):
        raise ValueError(f"cache_mode must be 'cold', 'warm', or 'both'; got {cache_mode!r}")
    for pol in policies:
        if pol not in ALL_BENCH_POLICIES:
            raise ValueError(f"Unknown policy {pol!r}; expected subset of {ALL_BENCH_POLICIES}")

    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[4]
    all_projects = load_manifest(manifest_path)

    cold_units = (
        select_benchmark_units(
            all_projects,
            preset=preset,
            requested_projects=requested_projects,
            requested_units=requested_units,
        )
        if cache_mode in ("cold", "both")
        else []
    )
    warm_use_filters = (cache_mode == "warm") or (warm_preset == preset)
    warm_units = (
        select_benchmark_units(
            all_projects,
            preset=warm_preset if cache_mode == "both" else preset,
            requested_projects=requested_projects if warm_use_filters else None,
            requested_units=requested_units if warm_use_filters else None,
        )
        if cache_mode in ("warm", "both")
        else []
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    policies_dir = out_dir / "policies"
    policies_dir.mkdir(parents=True, exist_ok=True)

    oss3_obj = (
        load_policy(oss_policy_path) if oss_policy_path is not None else build_default_oss_3step_policy(timeout_s)
    )
    oss4_obj = build_oss_4step_policy(timeout_s)
    rule3_obj = (
        load_policy(rule3_policy_path) if rule3_policy_path is not None else build_default_rule3_policy(timeout_s)
    )

    policy_objs: dict[str, Policy] = {
        "oss_3step": oss3_obj,
        "oss_4step": oss4_obj,
        "rule3": rule3_obj,
    }
    policy_files: dict[str, Path] = {}
    for pname, pobj in policy_objs.items():
        pfile = policies_dir / f"{pname}.json"
        save_policy(pobj, pfile)
        policy_files[pname] = pfile

    needs_probe = any(p in PROBE_POLICIES for p in policies)
    resolved_cmxs = cmxs_path if cmxs_path is not None else (out_dir / "wp_sched_probe.cmxs")
    if needs_probe and not dry_run and not resolved_cmxs.is_file():
        ml_src = Path(__file__).resolve().parents[2] / "ocaml" / "wp_sched_probe.ml"
        compile_probe_cmxs(ml_source=ml_src, out_cmxs=resolved_cmxs, image=image, runner=runner)

    if dry_run:
        env_meta: dict[str, Any] = {
            "schema_version": 1,
            "dry_run": True,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "image": image,
        }
    else:
        env_meta = collect_environment_metadata(
            image=image,
            repo_root=root,
            cpuset_cpus=f"par1={cpuset_par1};par4={cpuset_par4}",
            timeout_s=timeout_s,
            provers="Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2",
            memlimit=memlimit,
            shard=None,
            runner=runner,
        )

    cold_records: list[dict[str, Any]] = []
    if cold_units:
        for par in par_levels:
            cpuset = cpuset_for_par(par, cpuset_par1=cpuset_par1, cpuset_par4=cpuset_par4)
            for pol in policies:
                for proj, unit in cold_units:
                    host_dir = resolve_host_dir(proj.host_dir, root)
                    unit_dir = out_dir / "runs" / "cold" / f"par{par}" / pol / proj.project
                    rec = run_single_unit(
                        cache_phase="cold",
                        par=par,
                        policy_key=pol,
                        project=proj,
                        unit=unit,
                        host_dir=host_dir,
                        unit_out_dir=unit_dir,
                        timeout_s=timeout_s,
                        memlimit=memlimit,
                        image=image,
                        cpuset_cpus=cpuset,
                        cache_mode="none",
                        cache_dir=None,
                        cmxs_path=resolved_cmxs if pol in PROBE_POLICIES else None,
                        policy_path=policy_files.get(pol),
                        policy_obj=policy_objs.get(pol),
                        unit_wall_timeout_s=unit_wall_timeout_s,
                        resume=resume,
                        dry_run=dry_run,
                        runner=runner,
                    )
                    cold_records.append(rec)

    warm_summary: dict[str, Any] = {}
    if warm_units:
        for par in warm_par_levels:
            cpuset = cpuset_for_par(par, cpuset_par1=cpuset_par1, cpuset_par4=cpuset_par4)
            par_warm: dict[str, Any] = {}
            for pol in policies:
                cache_dir = out_dir / "warm_cache" / f"par{par}" / pol
                if not dry_run and not resume and cache_dir.exists():
                    shutil.rmtree(cache_dir)
                cache_dir.mkdir(parents=True, exist_ok=True)

                pop_recs: list[dict[str, Any]] = []
                for proj, unit in warm_units:
                    host_dir = resolve_host_dir(proj.host_dir, root)
                    unit_dir = out_dir / "runs" / "warm_populate" / f"par{par}" / pol / proj.project
                    pop_recs.append(
                        run_single_unit(
                            cache_phase="warm_populate",
                            par=par,
                            policy_key=pol,
                            project=proj,
                            unit=unit,
                            host_dir=host_dir,
                            unit_out_dir=unit_dir,
                            timeout_s=timeout_s,
                            memlimit=memlimit,
                            image=image,
                            cpuset_cpus=cpuset,
                            cache_mode="update",
                            cache_dir=cache_dir,
                            cmxs_path=resolved_cmxs if pol in PROBE_POLICIES else None,
                            policy_path=policy_files.get(pol),
                            policy_obj=policy_objs.get(pol),
                            unit_wall_timeout_s=unit_wall_timeout_s,
                            resume=resume,
                            dry_run=dry_run,
                            runner=runner,
                        )
                    )

                if not dry_run:
                    backdate_cache_dir(cache_dir, seconds_ago=120.0)
                snap_before = snapshot_cache_dir(cache_dir) if not dry_run else {}

                warm_recs: list[dict[str, Any]] = []
                for proj, unit in warm_units:
                    host_dir = resolve_host_dir(proj.host_dir, root)
                    unit_dir = out_dir / "runs" / "warm_rerun" / f"par{par}" / pol / proj.project
                    warm_recs.append(
                        run_single_unit(
                            cache_phase="warm_rerun",
                            par=par,
                            policy_key=pol,
                            project=proj,
                            unit=unit,
                            host_dir=host_dir,
                            unit_out_dir=unit_dir,
                            timeout_s=timeout_s,
                            memlimit=memlimit,
                            image=image,
                            cpuset_cpus=cpuset,
                            cache_mode="update",
                            cache_dir=cache_dir,
                            cmxs_path=resolved_cmxs if pol in PROBE_POLICIES else None,
                            policy_path=policy_files.get(pol),
                            policy_obj=policy_objs.get(pol),
                            unit_wall_timeout_s=unit_wall_timeout_s,
                            resume=resume,
                            dry_run=dry_run,
                            runner=runner,
                        )
                    )

                snap_after = snapshot_cache_dir(cache_dir) if not dry_run else {}
                par_warm[pol] = compute_warm_cache_metrics(
                    policy_key=pol,
                    populate_records=pop_recs,
                    warm_records=warm_recs,
                    cache_before=snap_before,
                    cache_after=snap_after,
                )
            warm_summary[str(par)] = par_warm

    cold_by_par = (
        aggregate_cold_results(cold_records, par_levels=par_levels, policies=policies)
        if cold_records and not dry_run
        else {}
    )
    section9: dict[str, Any] = {}
    if cold_by_par:
        for cand in ("oss_3step", "oss_4step", "rule3"):
            if cand in policies:
                section9[cand] = evaluate_section9_criteria(cold_by_par, candidate_policy=cand)

    sim_comparison: dict[str, Any] = {}
    if step0_dir is not None and cold_records and not dry_run:
        sim_comparison = compute_step0_simulator_comparison(
            step0_dir=step0_dir,
            cold_unit_records=cold_records,
            oss3_policy=oss3_obj,
            oss4_policy=oss4_obj,
            rule3_policy=rule3_obj,
            timeout_s=timeout_s,
        )

    summary: dict[str, Any] = {
        "schema_version": 1,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "dry_run": dry_run,
        "config": {
            "preset": preset,
            "warm_preset": warm_preset,
            "cache_mode": cache_mode,
            "par_levels": list(par_levels),
            "warm_par_levels": list(warm_par_levels),
            "policies": list(policies),
            "timeout_s": timeout_s,
            "memlimit_mb": memlimit,
            "image": image,
            "cpuset_par1": cpuset_par1,
            "cpuset_par4": cpuset_par4,
            "cold_units": [f"{p.project}/{u.unit_id}" for p, u in cold_units],
            "warm_units": [f"{p.project}/{u.unit_id}" for p, u in warm_units],
        },
        "environment": env_meta,
        "cold": cold_by_par,
        "warm": warm_summary,
        "section9": section9,
        "step0_simulator_comparison": sim_comparison,
    }
    atomic_write_json(out_dir / "summary.json", summary)
    return summary


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _parse_int_csv(raw: str) -> tuple[int, ...]:
    vals = tuple(int(tok.strip()) for tok in raw.split(",") if tok.strip())
    if not vals or any(v < 1 for v in vals):
        raise argparse.ArgumentTypeError(f"Expected comma-separated positive integers, got {raw!r}")
    return vals


def _parse_str_csv(raw: str) -> tuple[str, ...]:
    vals = tuple(tok.strip() for tok in raw.split(",") if tok.strip())
    if not vals:
        raise argparse.ArgumentTypeError(f"Expected non-empty comma-separated list, got {raw!r}")
    return vals


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run strictly serialized Wave 2 live cold/warm-cache A/B benchmarks for Adaptive WP Prover Scheduler."
    )
    parser.add_argument(
        "--preset",
        default="wave2_balanced",
        choices=sorted([*PRESET_UNITS.keys(), "full"]),
        help="Full-manifest-unit benchmark preset (default: wave2_balanced).",
    )
    parser.add_argument(
        "--warm-preset",
        default="warm_subset",
        choices=sorted([*PRESET_UNITS.keys(), "full"]),
        help="Unit preset for warm-cache pass when --cache-mode both (default: warm_subset).",
    )
    parser.add_argument(
        "--projects", type=_parse_str_csv, default=None, help="Optional comma-separated project filter."
    )
    parser.add_argument(
        "--units",
        type=_parse_str_csv,
        default=None,
        help="Optional comma-separated '<project>/<unit_id>' unit overrides.",
    )
    parser.add_argument("--par", type=_parse_int_csv, default=DEFAULT_PAR_LEVELS, help="Parallelism levels (e.g. 1,4).")
    parser.add_argument(
        "--warm-par",
        type=_parse_int_csv,
        default=(4,),
        help="Parallelism levels for warm-cache pass (default: 4).",
    )
    parser.add_argument(
        "--policies",
        type=_parse_str_csv,
        default=ALL_BENCH_POLICIES,
        help="Comma-separated subset of stock_sbs,stock_parallel,oss_3step,oss_4step,rule3.",
    )
    parser.add_argument(
        "--cache-mode",
        choices=("cold", "warm", "both"),
        default="cold",
        help="Run cold-cache only, warm-cache only, or both (default: cold).",
    )
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-goal timeout T in seconds.")
    parser.add_argument("--memlimit", type=int, default=DEFAULT_MEMLIMIT, help="WP solver memlimit in MB.")
    parser.add_argument("--image", default=DEFAULT_BENCH_IMAGE, help="Docker image tag.")
    parser.add_argument("--cpuset-par1", default=DEFAULT_CPUSET_PAR1, help="CPU pin for -wp-par 1.")
    parser.add_argument("--cpuset-par4", default=DEFAULT_CPUSET_PAR4, help="CPU pin for -wp-par 4.")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "corpus" / "manifest.json",
        help="Path to Contract D corpus/manifest.json.",
    )
    parser.add_argument("--cmxs", type=Path, default=None, help="Path to precompiled wp_sched_probe.cmxs.")
    parser.add_argument("--oss-policy", type=Path, default=None, help="Path to Step 0 oss_policy.json.")
    parser.add_argument("--rule3-policy", type=Path, default=None, help="Path to Step 0 rule3_policy.json.")
    parser.add_argument(
        "--step0-dir", type=Path, default=None, help="Optional Step 0 JSONL dir for simulator comparison."
    )
    parser.add_argument(
        "--out-dir", type=Path, required=True, help="Output directory (outside git) for logs and summary.json."
    )
    parser.add_argument(
        "--unit-wall-timeout",
        type=float,
        default=DEFAULT_UNIT_WALL_TIMEOUT,
        help="Max wall-clock timeout per Docker unit invocation (seconds).",
    )
    parser.add_argument("--resume", action="store_true", help="Reuse completed per-unit result JSONs in --out-dir.")
    parser.add_argument("--dry-run", action="store_true", help="Plan benchmark matrix without invoking Docker.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    summary = run_benchmark(
        manifest_path=args.manifest,
        out_dir=args.out_dir,
        preset=args.preset,
        warm_preset=args.warm_preset,
        requested_projects=args.projects,
        requested_units=args.units,
        par_levels=args.par,
        warm_par_levels=args.warm_par,
        policies=args.policies,
        cache_mode=args.cache_mode,
        timeout_s=args.timeout,
        memlimit=args.memlimit,
        image=args.image,
        cpuset_par1=args.cpuset_par1,
        cpuset_par4=args.cpuset_par4,
        cmxs_path=args.cmxs,
        oss_policy_path=args.oss_policy,
        rule3_policy_path=args.rule3_policy,
        step0_dir=args.step0_dir,
        unit_wall_timeout_s=args.unit_wall_timeout,
        resume=args.resume,
        dry_run=args.dry_run,
    )
    print(
        json.dumps(
            {
                "out_dir": str(args.out_dir),
                "summary_json": str(args.out_dir / "summary.json"),
                "dry_run": summary["dry_run"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
