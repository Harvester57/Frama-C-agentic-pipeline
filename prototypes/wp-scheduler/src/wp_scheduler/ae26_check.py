#!/usr/bin/env python3
"""Wave 2 Alt-Ergo 2.6.4 toolchain-skew / drift check for the Adaptive WP Prover Scheduler.

Replays a representative contested-VC subset from ``corpus/manifest.json`` (by
default the exact 6-project / 16-unit, 591-VC benchmark subset from Wave 2 live
A/B) inside ``framac-analysis:latest`` (``Frama-C 34.0~beta`` + ``Alt-Ergo 2.6.4``
+ ``Z3 4.13.3`` + ``CVC5 1.1.2``) using parallel ``WP_SCHED_PROCS=1`` containers
pinned to disjoint physical CPU cores (``--cpuset-cpus``).

Compares the freshly collected ``Alt-Ergo 2.6.4`` telemetry against the exact
same 16 manifest units aligned from Step 0 ``Alt-Ergo 2.4.3`` JSONLs:
  1. Per-prover and per-project solve counts, unique solves, max single-prover
     share (``<= 95%`` check), and complementarity matrices (highlighting
     ``minmea`` and ``acsl-by-example``).
  2. Verdict distribution shift (``Valid``, ``Unknown``, ``Timeout``, ``Failed``),
     goal-level ``Alt-Ergo 2.4.3 -> 2.6.4`` transition matrix, and ``Unknown`` /
     ``Valid`` ``wall_s`` latency shifts.
  3. Strict LOPO ``schedules.py`` evaluation across ``T in {2.0, 5.0, 10.0}s``
     for ``SBS``, ``Parallel Race``, ``OSS`` (standard LOPO, 3-step, and 4-step
     completeness variants), ``Rule3``, ``VBS-realistic``, and the Three-Way
     Gate (``STOP`` / ``PIVOT`` / ``GO``).

Stdlib only (Python 3.14+), LF line endings.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import queue
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_SRC_ROOT = Path(__file__).resolve().parents[1]
if str(_SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(_SRC_ROOT))

from wp_scheduler.census_report import compute_prover_diagnostics  # noqa: E402
from wp_scheduler.collect import (  # noqa: E402
    DEFAULT_MEMLIMIT,
    DEFAULT_TIMEOUT,
    DEFAULT_UNIT_WALL_TIMEOUT,
    CollectionError,
    CommandRunner,
    CorpusProject,
    CorpusUnit,
    atomic_write_json,
    atomic_write_text,
    build_unit_docker_command,
    collect_environment_metadata,
    compile_probe_cmxs,
    load_manifest,
    resolve_host_dir,
    validate_contract_b_record,
)
from wp_scheduler.dataset import (  # noqa: E402
    DEFAULT_HARD_WALL_THRESHOLD_S,
    Dataset,
    GoalRecord,
    Verdict,
    parse_goal_record,
    select_sbs_prover,
)
from wp_scheduler.schedules import (  # noqa: E402
    DEFAULT_BUDGETS,
    POLICY_NAMES,
    BudgetEvaluation,
    GateEvaluation,
    GoalSimulationResult,
    LeafNode,
    LopoReport,
    ObjectiveKind,
    Policy,
    PolicyMetrics,
    evaluate_step0_gate,
    fit_oss,
    fit_rule3,
    generate_candidate_schedules,
    load_policy,
    run_lopo_evaluation,
    save_policy,
    select_best_schedule,
    simulate_policy,
)

DEFAULT_AE26_IMAGE = "framac-analysis:latest"
DEFAULT_AE26_PROVERS = "Alt-Ergo:2.6.4,Z3:4.13.3,CVC5:1.1.2"
DEFAULT_AE24_PROVER = "Alt-Ergo:2.4.3"
DEFAULT_AE26_PROVER = "Alt-Ergo:2.6.4"
DEFAULT_Z3_PROVER = "Z3:4.13.3"
DEFAULT_CVC5_PROVER = "CVC5:1.1.2"
DEFAULT_PRIMARY_BUDGET_S = 10.0
DEFAULT_CPUSET_POOL: tuple[str, ...] = ("0", "2", "4", "6")

# Exact 6-project / 16-unit (591 non-Qed VC) representative subset from Wave 2 live-bench.
DEFAULT_SUBSET_UNITS: tuple[str, ...] = (
    "acsl-by-example/make_heap",
    "acsl-by-example/sort_heap",
    "acsl-by-example/insertion_sort",
    "frama-c-wp-tests/acsl_float_compare",
    "frama-c-wp-tests/acsl_float_const",
    "frama-c-wp-tests/acsl_div_mod",
    "frama-c-wp-tests/gallery_binmul",
    "frama-c-wp-tests/gallery_exo2",
    "frama-c-wp-tests/acsl_inductive",
    "verker/bsearch",
    "verker/check_bytes8",
    "verker/hex2bin",
    "x509-parser/x509_common_strings",
    "x509-parser/x509_common_sigs",
    "libmnl/nlmsg_core",
    "minmea/minmea_parsers_core",
)

# The 5 slow Alt-Ergo-unique goals in acsl-by-example from Step 0 / live-bench.
ACSL_SLOW_AE_UNIQUE_GOAL_IDS: frozenset[str] = frozenset(
    {
        "typed_lemma_HeapCompatible_Update",
        "typed_lemma_HeapForestCompatible_Update",
        "typed_lemma_RotateOne_MultisetReorder",
        "typed_insertion_sort_assert_reorder_4",
    }
)

_PARSE_ERROR_MARKERS: tuple[str, ...] = (
    "[kernel] Frama-C aborted:",
    "[kernel] User Error:",
    "[wp] User Error:",
    "Fatal error:",
)


def _default_repo_root() -> Path:
    return Path(__file__).resolve().parents[4]


def _default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[2] / "corpus" / "manifest.json"


def _default_probe_source() -> Path:
    return Path(__file__).resolve().parents[2] / "ocaml" / "wp_sched_probe.ml"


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


# ---------------------------------------------------------------------------
# Manifest Subset Selection
# ---------------------------------------------------------------------------


def parse_unit_spec(spec: str) -> tuple[str, str]:
    """Parse a ``project/unit_id`` selector string."""
    cleaned = spec.strip()
    if "/" not in cleaned:
        raise ValueError(f"Invalid unit spec {spec!r}; expected 'project/unit_id'.")
    project, unit_id = cleaned.split("/", 1)
    if not project.strip() or not unit_id.strip():
        raise ValueError(f"Invalid unit spec {spec!r}; both project and unit_id must be non-empty.")
    return project.strip(), unit_id.strip()


def load_units_from_summary(summary_path: Path) -> tuple[str, ...]:
    """Load ``config.cold_units`` from a Wave 2 ``live-bench`` ``summary.json``."""
    raw = json.loads(summary_path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError(f"Expected JSON object in {summary_path}")
    config = raw.get("config")
    if not isinstance(config, Mapping):
        raise ValueError(f"Missing 'config' object in {summary_path}")
    cold_units = config.get("cold_units")
    if not isinstance(cold_units, list) or not cold_units or not all(isinstance(u, str) for u in cold_units):
        raise ValueError(f"Missing or invalid 'config.cold_units' list in {summary_path}")
    for spec in cold_units:
        parse_unit_spec(spec)
    return tuple(cold_units)


def filter_manifest_to_units(
    projects: Sequence[CorpusProject],
    unit_specs: Sequence[str],
) -> list[CorpusProject]:
    """Filter manifest projects to exact ``project/unit_id`` entries in manifest order.

    Raises ``ValueError`` if any requested ``project/unit_id`` is absent or duplicated.
    """
    if not unit_specs:
        raise ValueError("unit_specs must be non-empty.")

    parsed: list[tuple[str, str]] = [parse_unit_spec(s) for s in unit_specs]
    seen_specs: set[tuple[str, str]] = set()
    requested_by_proj: dict[str, set[str]] = {}
    for proj_slug, unit_id in parsed:
        key = (proj_slug, unit_id)
        if key in seen_specs:
            raise ValueError(f"Duplicate unit spec: {proj_slug}/{unit_id}")
        seen_specs.add(key)
        requested_by_proj.setdefault(proj_slug, set()).add(unit_id)

    proj_by_slug = {p.project: p for p in projects}
    missing_projects = sorted(set(requested_by_proj) - set(proj_by_slug))
    if missing_projects:
        raise ValueError(f"Unknown project(s) in unit_specs: {', '.join(missing_projects)}")

    missing_units: list[str] = []
    for proj_slug, wanted_units in sorted(requested_by_proj.items()):
        available = {u.unit_id for u in proj_by_slug[proj_slug].units}
        for unit_id in sorted(wanted_units - available):
            missing_units.append(f"{proj_slug}/{unit_id}")
    if missing_units:
        raise ValueError(f"Unknown unit(s) in unit_specs: {', '.join(missing_units)}")

    filtered: list[CorpusProject] = []
    for proj in projects:
        wanted = requested_by_proj.get(proj.project)
        if not wanted:
            continue
        selected_units = tuple(u for u in proj.units if u.unit_id in wanted)
        filtered.append(
            CorpusProject(
                project=proj.project,
                category=proj.category,
                host_dir=proj.host_dir,
                container_mount=proj.container_mount,
                wp_flags=proj.wp_flags,
                units=selected_units,
                expected_non_qed_vcs=None,
                source_url=proj.source_url,
                source_revision=proj.source_revision,
            )
        )
    return filtered


# ---------------------------------------------------------------------------
# Parallel CPU-Pinned Docker Collection (Alt-Ergo 2.6.4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UnitCollectionOutcome:
    """Execution receipt for one collected manifest unit."""

    project: str
    unit_id: str
    cpuset_cpu: str
    goals_written: int
    elapsed_s: float
    reused_cache: bool
    unit_jsonl_path: Path

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "unit_id": self.unit_id,
            "cpuset_cpu": self.cpuset_cpu,
            "goals_written": self.goals_written,
            "elapsed_s": self.elapsed_s,
            "reused_cache": self.reused_cache,
            "unit_jsonl_path": str(self.unit_jsonl_path),
        }


def _check_parse_errors(stdout: str, stderr: str) -> str | None:
    combined = stdout + "\n" + stderr
    for line in combined.splitlines():
        for marker in _PARSE_ERROR_MARKERS:
            if marker in line:
                return line.strip()
    return None


def inspect_alt_ergo_version(
    image: str,
    *,
    runner: CommandRunner = subprocess.run,
) -> str:
    """Return ``alt-ergo --version`` output from ``image`` (``--network=none``)."""
    proc = runner(
        [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--entrypoint",
            "alt-ergo",
            image,
            "--version",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise CollectionError(f"Failed to query alt-ergo --version in {image!r}: {detail}")
    return proc.stdout.strip()


def _unit_jsonl_filename(project: str, unit_id: str) -> str:
    return f"{project}__{unit_id}.jsonl"


def _load_and_validate_unit_jsonl(
    path: Path,
    *,
    expected_project: str,
    expected_provers: Sequence[str],
) -> list[str]:
    lines: list[str] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            decoded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise CollectionError(f"Invalid JSON in {path}:{lineno}: {exc}") from exc
        validated = validate_contract_b_record(
            decoded,
            expected_project=expected_project,
            expected_provers=expected_provers,
        )
        lines.append(json.dumps(validated, separators=(",", ":"), sort_keys=False))
    return lines


def collect_ae26_subset(
    *,
    manifest_path: Path,
    out_dir: Path,
    unit_specs: Sequence[str] = DEFAULT_SUBSET_UNITS,
    image: str = DEFAULT_AE26_IMAGE,
    provers: str = DEFAULT_AE26_PROVERS,
    timeout_s: float = DEFAULT_TIMEOUT,
    memlimit: int = DEFAULT_MEMLIMIT,
    cpuset_pool: Sequence[str] = DEFAULT_CPUSET_POOL,
    cmxs_path: Path | None = None,
    probe_source: Path | None = None,
    repo_root: Path | None = None,
    unit_wall_timeout_s: float = DEFAULT_UNIT_WALL_TIMEOUT,
    force_recollect: bool = False,
    force_recompile: bool = False,
    dry_run: bool = False,
    runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Collect ``Alt-Ergo 2.6.4`` Contract B telemetry for the selected manifest units.

    Compiles ``wp_sched_probe.cmxs`` against ``image`` into ``out_dir/bin/`` so OCaml
    ABI matches the container, then runs up to ``len(cpuset_pool)`` ``procs=1``
    containers in parallel, each pinned to an exclusive physical CPU core.
    """
    if timeout_s <= 0.0:
        raise ValueError(f"timeout_s must be positive, got {timeout_s}")
    if memlimit <= 0:
        raise ValueError(f"memlimit must be positive, got {memlimit}")
    prover_list = [p.strip() for p in provers.split(",") if p.strip()]
    if not prover_list:
        raise ValueError("provers must specify at least one prover.")
    cpus = [c.strip() for c in cpuset_pool if c.strip()]
    if not cpus:
        raise ValueError("cpuset_pool must contain at least one CPU core ID.")
    if len(set(cpus)) != len(cpus):
        raise ValueError(f"cpuset_pool must contain disjoint CPU core IDs, got {cpus!r}")

    root = repo_root if repo_root is not None else _default_repo_root()
    all_projects = load_manifest(manifest_path)
    selected_projects = filter_manifest_to_units(all_projects, unit_specs)

    out_dir.mkdir(parents=True, exist_ok=True)
    units_dir = out_dir / "units"
    units_dir.mkdir(parents=True, exist_ok=True)
    resolved_cmxs = cmxs_path if cmxs_path is not None else (out_dir / "bin" / "wp_sched_probe.cmxs")
    ml_src = probe_source if probe_source is not None else _default_probe_source()

    if not dry_run:
        if force_recompile or not resolved_cmxs.is_file():
            compile_probe_cmxs(
                ml_source=ml_src,
                out_cmxs=resolved_cmxs,
                image=image,
                runner=runner,
            )
        env_meta = collect_environment_metadata(
            image=image,
            repo_root=root,
            cpuset_cpus=",".join(cpus),
            timeout_s=timeout_s,
            provers=provers,
            memlimit=memlimit,
            shard=None,
            runner=runner,
        )
        alt_ergo_ver = inspect_alt_ergo_version(image, runner=runner)
        env_meta["alt_ergo_version"] = alt_ergo_ver
        provers_joined = "\n".join(env_meta.get("frama_c_provers", []))
        for req_prover in prover_list:
            if req_prover not in provers_joined:
                raise CollectionError(
                    f"Required prover {req_prover!r} not reported by `frama-c -wp-list-provers` in {image!r}:\n"
                    f"{provers_joined}"
                )
    else:
        env_meta = {
            "schema_version": 1,
            "dry_run": True,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "image": image,
            "alt_ergo_version": "dry-run",
            "collection_config": {
                "cpuset_cpus": ",".join(cpus),
                "timeout_s": timeout_s,
                "provers": prover_list,
                "memlimit_mb": memlimit,
                "procs": 1,
                "wp_cache": "none",
            },
        }

    # Prepare flat task list in manifest order.
    work_items: list[tuple[CorpusProject, CorpusUnit, Path]] = []
    for proj in selected_projects:
        host_dir = resolve_host_dir(proj.host_dir, root)
        if not dry_run and not host_dir.is_dir():
            raise FileNotFoundError(f"Project {proj.project!r} host_dir does not exist: {host_dir}")
        for unit in proj.units:
            work_items.append((proj, unit, host_dir))

    cpu_queue: queue.Queue[str] = queue.Queue()
    for cpu_id in cpus:
        cpu_queue.put(cpu_id)

    def _run_one_unit(item: tuple[CorpusProject, CorpusUnit, Path]) -> tuple[UnitCollectionOutcome, list[str]]:
        proj, unit, host_dir = item
        unit_out_path = units_dir / _unit_jsonl_filename(proj.project, unit.unit_id)
        cpu_id = cpu_queue.get()
        try:
            if not dry_run and not force_recollect and unit_out_path.is_file():
                cached_lines = _load_and_validate_unit_jsonl(
                    unit_out_path,
                    expected_project=proj.project,
                    expected_provers=prover_list,
                )
                if cached_lines:
                    return (
                        UnitCollectionOutcome(
                            project=proj.project,
                            unit_id=unit.unit_id,
                            cpuset_cpu=cpu_id,
                            goals_written=len(cached_lines),
                            elapsed_s=0.0,
                            reused_cache=True,
                            unit_jsonl_path=unit_out_path,
                        ),
                        cached_lines,
                    )

            with tempfile.TemporaryDirectory(prefix=f"wp-ae26-{proj.project}-{unit.unit_id}-") as tmp_out_str:
                tmp_out = Path(tmp_out_str)
                cmd = build_unit_docker_command(
                    project=proj,
                    unit=unit,
                    host_dir=host_dir,
                    cmxs_path=resolved_cmxs,
                    unit_out_dir=tmp_out,
                    image=image,
                    timeout_s=timeout_s,
                    provers=provers,
                    memlimit=memlimit,
                    cpuset_cpus=cpu_id,
                )
                if dry_run:
                    return (
                        UnitCollectionOutcome(
                            project=proj.project,
                            unit_id=unit.unit_id,
                            cpuset_cpu=cpu_id,
                            goals_written=0,
                            elapsed_s=0.0,
                            reused_cache=False,
                            unit_jsonl_path=unit_out_path,
                        ),
                        [],
                    )

                t0 = time.monotonic()
                proc = runner(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=unit_wall_timeout_s,
                )
                elapsed_s = round(time.monotonic() - t0, 4)

                parse_err = _check_parse_errors(proc.stdout, proc.stderr)
                if proc.returncode != 0 or parse_err is not None:
                    detail = parse_err or proc.stderr.strip() or proc.stdout.strip()
                    raise CollectionError(
                        f"Frama-C WP failed on {proj.project}/{unit.unit_id} (rc={proc.returncode}): {detail}"
                    )

                raw_jsonl = tmp_out / f"{unit.unit_id}.jsonl"
                if not raw_jsonl.is_file():
                    raise CollectionError(f"Probe did not emit {raw_jsonl.name} for {proj.project}/{unit.unit_id}.")

                validated_lines = _load_and_validate_unit_jsonl(
                    raw_jsonl,
                    expected_project=proj.project,
                    expected_provers=prover_list,
                )
                if not validated_lines:
                    raise CollectionError(f"Unit {proj.project}/{unit.unit_id} emitted 0 non-Qed goals.")

                atomic_write_text(unit_out_path, "\n".join(validated_lines) + "\n")
                return (
                    UnitCollectionOutcome(
                        project=proj.project,
                        unit_id=unit.unit_id,
                        cpuset_cpu=cpu_id,
                        goals_written=len(validated_lines),
                        elapsed_s=elapsed_s,
                        reused_cache=False,
                        unit_jsonl_path=unit_out_path,
                    ),
                    validated_lines,
                )
        finally:
            cpu_queue.put(cpu_id)

    max_workers = min(len(cpus), len(work_items))
    outcomes_by_key: dict[tuple[str, str], UnitCollectionOutcome] = {}
    lines_by_key: dict[tuple[str, str], list[str]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {executor.submit(_run_one_unit, item): (item[0].project, item[1].unit_id) for item in work_items}
        for fut in concurrent.futures.as_completed(future_map):
            key = future_map[fut]
            outcome, lines = fut.result()
            outcomes_by_key[key] = outcome
            lines_by_key[key] = lines
            if not dry_run:
                sys.stderr.write(
                    f"[ae26-collect] {len(outcomes_by_key)}/{len(work_items)} "
                    f"{outcome.project}/{outcome.unit_id} (cpu={outcome.cpuset_cpu}): "
                    f"{outcome.goals_written} goals in {outcome.elapsed_s:.1f}s"
                    f"{' [cached]' if outcome.reused_cache else ''}\n"
                )
                sys.stderr.flush()

    # Merge per-project JSONL files in deterministic manifest unit order.
    projects_meta: dict[str, Any] = {}
    total_goals = 0
    ordered_outcomes: list[dict[str, Any]] = []
    for proj in selected_projects:
        proj_lines: list[str] = []
        proj_unit_counts: dict[str, int] = {}
        for unit in proj.units:
            key = (proj.project, unit.unit_id)
            outcome = outcomes_by_key[key]
            ordered_outcomes.append(outcome.to_dict())
            proj_unit_counts[unit.unit_id] = outcome.goals_written
            proj_lines.extend(lines_by_key[key])
            total_goals += outcome.goals_written
        out_jsonl = out_dir / f"{proj.project}.jsonl"
        if not dry_run:
            atomic_write_text(out_jsonl, "\n".join(proj_lines) + ("\n" if proj_lines else ""))
        projects_meta[proj.project] = {
            "category": proj.category,
            "units": proj_unit_counts,
            "total_goals": sum(proj_unit_counts.values()),
            "output_file": out_jsonl.name,
        }

    metadata = dict(env_meta)
    metadata["subset_units"] = [f"{p.project}/{u.unit_id}" for p in selected_projects for u in p.units]
    metadata["projects"] = projects_meta
    metadata["unit_outcomes"] = ordered_outcomes
    metadata["total_goals"] = total_goals
    metadata["cmxs_path"] = str(resolved_cmxs)
    metadata_path = out_dir / "metadata.json"
    atomic_write_json(metadata_path, metadata)
    return metadata


# ---------------------------------------------------------------------------
# Exact Step 0 (AE 2.4.3) <-> AE 2.6.4 Alignment
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AlignedGoalPair:
    """Matched goal pair across Step 0 (Alt-Ergo 2.4.3) and Wave 2 (Alt-Ergo 2.6.4)."""

    project: str
    manifest_unit_id: str
    source_unit: str
    goal_id: str
    ae24_record: GoalRecord
    ae26_record: GoalRecord


def _load_jsonl_records(path: Path) -> list[GoalRecord]:
    records: list[GoalRecord] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        parsed = json.loads(stripped)
        records.append(parse_goal_record(parsed, require_results=True, context=f"{path.name}:{lineno}"))
    return records


def _find_contiguous_subsequence(
    haystack: Sequence[tuple[str, str]],
    needle: Sequence[tuple[str, str]],
    start_idx: int,
) -> int | None:
    """Return the first index >= start_idx where haystack[i : i + len(needle)] == needle."""
    n = len(needle)
    if n == 0:
        return start_idx
    limit = len(haystack) - n
    for i in range(start_idx, limit + 1):
        if haystack[i : i + n] == needle:
            return i
    return None


def _align_unit_records(
    *,
    project: str,
    unit_id: str,
    step0_slice: Sequence[GoalRecord],
    ae26_unit_records: Sequence[GoalRecord],
) -> list[AlignedGoalPair]:
    """Align records within one manifest unit by exact (unit, goal_id, occurrence_index)."""
    buckets: dict[tuple[str, str], list[GoalRecord]] = {}
    for rec in step0_slice:
        buckets.setdefault((rec.unit, rec.goal_id), []).append(rec)

    used_count: Counter[tuple[str, str]] = Counter()
    pairs: list[AlignedGoalPair] = []
    for ae26_rec in ae26_unit_records:
        key = (ae26_rec.unit, ae26_rec.goal_id)
        occ = used_count[key]
        candidates = buckets.get(key, [])
        if occ >= len(candidates):
            raise ValueError(
                f"Step 0 alignment mismatch for {project}/{unit_id}: "
                f"goal ({ae26_rec.unit!r}, {ae26_rec.goal_id!r}) occurrence #{occ} not found in Step 0 unit slice."
            )
        used_count[key] += 1
        pairs.append(
            AlignedGoalPair(
                project=project,
                manifest_unit_id=unit_id,
                source_unit=ae26_rec.unit,
                goal_id=ae26_rec.goal_id,
                ae24_record=candidates[occ],
                ae26_record=ae26_rec,
            )
        )
    return pairs


def align_step0_and_ae26(
    *,
    manifest_projects: Sequence[CorpusProject],
    unit_specs: Sequence[str],
    step0_dir: Path,
    ae26_dir: Path,
) -> tuple[list[AlignedGoalPair], dict[str, Any]]:
    """Align Step 0 (Alt-Ergo 2.4.3) JSONLs and AE 2.6.4 JSONLs on the exact selected units.

    Uses two deterministic alignment tiers per project:
    - Tier 1 (manifest-order metadata slice): when ``step0/metadata.json`` records
      per-``unit_id`` goal counts covering the full manifest and summing to the
      Step 0 project JSONL length, slices the Step 0 project JSONL into exact
      per-``unit_id`` segments before matching ``(unit, goal_id, occ)``.
    - Tier 2 (contiguous-block sequence alignment): when Step 0 metadata lacks
      per-``unit_id`` counts (e.g. ``acsl-by-example``), locates each selected
      unit's exact ordered ``(unit, goal_id)`` block inside the Step 0 project
      JSONL in manifest order (falling back to non-overlapping ordered key
      matching if WP goal ordering ever shifts).
    """
    selected_projects = filter_manifest_to_units(manifest_projects, unit_specs)
    full_manifest_by_slug = {p.project: p for p in manifest_projects}

    step0_meta: dict[str, Any] = {}
    step0_meta_path = step0_dir / "metadata.json"
    if step0_meta_path.is_file():
        loaded_meta = json.loads(step0_meta_path.read_text(encoding="utf-8"))
        if isinstance(loaded_meta, dict):
            step0_meta = loaded_meta

    ae26_meta: dict[str, Any] = {}
    ae26_meta_path = ae26_dir / "metadata.json"
    if ae26_meta_path.is_file():
        loaded_ae26_meta = json.loads(ae26_meta_path.read_text(encoding="utf-8"))
        if isinstance(loaded_ae26_meta, dict):
            ae26_meta = loaded_ae26_meta

    units_dir = ae26_dir / "units"
    all_pairs: list[AlignedGoalPair] = []
    alignment_log: dict[str, Any] = {"projects": {}, "total_aligned_goals": 0}

    for sel_proj in selected_projects:
        slug = sel_proj.project
        step0_jsonl = step0_dir / f"{slug}.jsonl"
        if not step0_jsonl.is_file():
            raise FileNotFoundError(f"Step 0 project JSONL not found: {step0_jsonl}")
        step0_records = _load_jsonl_records(step0_jsonl)

        # Load per-unit AE 2.6.4 records (preferring per-unit files in units/, else slicing merged project JSONL).
        ae26_by_unit: dict[str, list[GoalRecord]] = {}
        per_unit_files_ok = all((units_dir / _unit_jsonl_filename(slug, u.unit_id)).is_file() for u in sel_proj.units)
        if per_unit_files_ok:
            for u in sel_proj.units:
                ae26_by_unit[u.unit_id] = _load_jsonl_records(units_dir / _unit_jsonl_filename(slug, u.unit_id))
        else:
            ae26_proj_jsonl = ae26_dir / f"{slug}.jsonl"
            if not ae26_proj_jsonl.is_file():
                raise FileNotFoundError(f"AE 2.6.4 project JSONL not found: {ae26_proj_jsonl}")
            ae26_proj_records = _load_jsonl_records(ae26_proj_jsonl)
            ae26_unit_counts = ae26_meta.get("projects", {}).get(slug, {}).get("units")
            if isinstance(ae26_unit_counts, Mapping) and all(u.unit_id in ae26_unit_counts for u in sel_proj.units):
                offset = 0
                for u in sel_proj.units:
                    cnt = int(ae26_unit_counts[u.unit_id])
                    ae26_by_unit[u.unit_id] = ae26_proj_records[offset : offset + cnt]
                    offset += cnt
            elif len(sel_proj.units) == 1:
                ae26_by_unit[sel_proj.units[0].unit_id] = ae26_proj_records
            else:
                raise ValueError(
                    f"Cannot partition AE 2.6.4 records for {slug!r}: neither per-unit JSONLs in {units_dir} "
                    f"nor unit counts in {ae26_meta_path} are available."
                )

        # Determine Tier 1 vs Tier 2 for Step 0 project slicing.
        full_proj = full_manifest_by_slug[slug]
        step0_proj_meta = step0_meta.get("projects", {}).get(slug, {})
        step0_unit_counts = step0_proj_meta.get("units") if isinstance(step0_proj_meta, Mapping) else None
        tier1_valid = (
            isinstance(step0_unit_counts, Mapping)
            and all(u.unit_id in step0_unit_counts for u in full_proj.units)
            and sum(int(step0_unit_counts[u.unit_id]) for u in full_proj.units) == len(step0_records)
        )

        proj_pairs: list[AlignedGoalPair] = []
        unit_alignment_counts: dict[str, int] = {}

        if tier1_valid and isinstance(step0_unit_counts, Mapping):
            tier = "tier1_metadata_manifest_slice"
            step0_by_unit: dict[str, list[GoalRecord]] = {}
            offset = 0
            for u in full_proj.units:
                cnt = int(step0_unit_counts[u.unit_id])
                step0_by_unit[u.unit_id] = step0_records[offset : offset + cnt]
                offset += cnt

            for u in sel_proj.units:
                unit_pairs = _align_unit_records(
                    project=slug,
                    unit_id=u.unit_id,
                    step0_slice=step0_by_unit[u.unit_id],
                    ae26_unit_records=ae26_by_unit[u.unit_id],
                )
                proj_pairs.extend(unit_pairs)
                unit_alignment_counts[u.unit_id] = len(unit_pairs)
        else:
            tier = "tier2_contiguous_sequence_match"
            haystack = [(r.unit, r.goal_id) for r in step0_records]
            cursor = 0
            used_indices: set[int] = set()
            for u in sel_proj.units:
                ae26_recs = ae26_by_unit[u.unit_id]
                needle = [(r.unit, r.goal_id) for r in ae26_recs]
                pos = _find_contiguous_subsequence(haystack, needle, cursor)
                if pos is None:
                    pos = _find_contiguous_subsequence(haystack, needle, 0)
                if pos is not None and not any(idx in used_indices for idx in range(pos, pos + len(needle))):
                    for offset_i, ae26_rec in enumerate(ae26_recs):
                        idx = pos + offset_i
                        used_indices.add(idx)
                        proj_pairs.append(
                            AlignedGoalPair(
                                project=slug,
                                manifest_unit_id=u.unit_id,
                                source_unit=ae26_rec.unit,
                                goal_id=ae26_rec.goal_id,
                                ae24_record=step0_records[idx],
                                ae26_record=ae26_rec,
                            )
                        )
                    cursor = pos + len(needle)
                    unit_alignment_counts[u.unit_id] = len(ae26_recs)
                else:
                    tier = "tier2_ordered_key_fallback"
                    for ae26_rec in ae26_recs:
                        target_key = (ae26_rec.unit, ae26_rec.goal_id)
                        found_idx: int | None = None
                        for idx, cand_key in enumerate(haystack):
                            if idx not in used_indices and cand_key == target_key:
                                found_idx = idx
                                break
                        if found_idx is None:
                            raise ValueError(
                                f"Step 0 alignment mismatch for {slug}/{u.unit_id}: "
                                f"no unused Step 0 record for {target_key!r}."
                            )
                        used_indices.add(found_idx)
                        proj_pairs.append(
                            AlignedGoalPair(
                                project=slug,
                                manifest_unit_id=u.unit_id,
                                source_unit=ae26_rec.unit,
                                goal_id=ae26_rec.goal_id,
                                ae24_record=step0_records[found_idx],
                                ae26_record=ae26_rec,
                            )
                        )
                    unit_alignment_counts[u.unit_id] = len(ae26_recs)

        all_pairs.extend(proj_pairs)
        alignment_log["projects"][slug] = {
            "alignment_tier": tier,
            "step0_project_total_goals": len(step0_records),
            "aligned_subset_goals": len(proj_pairs),
            "units": unit_alignment_counts,
        }

    alignment_log["total_aligned_goals"] = len(all_pairs)
    return all_pairs, alignment_log


# ---------------------------------------------------------------------------
# Drift Analysis: Complementarity, Verdict/Latency Shift, LOPO & 4-Step OSS
# ---------------------------------------------------------------------------


def _evaluate_lopo_oss_variant(
    dataset: Dataset,
    *,
    budget_s: float,
    step_count: int,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    rollover_early_unknown: bool = True,
    objective: ObjectiveKind = "par2",
) -> dict[str, Any]:
    """Run strict LOPO evaluation for an OSS variant restricted to ``step_count`` steps (3 or 4)."""
    provers = dataset.provers
    all_candidates = generate_candidate_schedules(provers, budget_s)
    variant_candidates = [c for c in all_candidates if len(c) == step_count]
    if not variant_candidates:
        raise ValueError(f"No candidate schedules with step_count={step_count} for provers={provers}")

    goals_by_project = dataset.by_project()
    all_results: list[GoalSimulationResult] = []
    all_solvable: list[bool] = []
    contested_results: list[GoalSimulationResult] = []
    contested_solvable: list[bool] = []
    fold_schedules: dict[str, list[list[Any]]] = {}
    fold_sbs_regressions: dict[str, int] = {}

    for held_out in dataset.projects:
        test_goals = goals_by_project[held_out]
        train_goals = [g for p in dataset.projects if p != held_out for g in goals_by_project[p]]

        sbs_prover = select_sbs_prover(train_goals, provers, budget_s=budget_s)
        best_steps = select_best_schedule(
            train_goals,
            provers,
            budget_s=budget_s,
            candidates=variant_candidates,
            rollover_early_unknown=rollover_early_unknown,
            objective=objective,
        )
        policy = Policy(
            schema_version=1,
            policy_name=f"oss_{step_count}step_lopo_{held_out}",
            budget_s=budget_s,
            rollover_early_unknown=rollover_early_unknown,
            schedules={"s_oss": best_steps},
            tree=LeafNode(schedule="s_oss"),
        )
        fold_schedules[held_out] = [s.to_list() for s in best_steps]

        reg_count = 0
        for goal in test_goals:
            solvable = goal.is_solvable(provers, budget_s=budget_s)
            sbs_res = goal.results[sbs_prover]
            sbs_proved = sbs_res.effective_verdict(budget_s) == Verdict.VALID
            contested = (
                len({goal.results[p].effective_verdict(budget_s) for p in provers}) > 1
                or sbs_res.effective_wall_s(budget_s) > hard_wall_threshold_s
            )
            sim = simulate_policy(goal, policy)
            if sbs_proved and not sim.proved:
                reg_count += 1
            all_results.append(sim)
            all_solvable.append(solvable)
            if contested:
                contested_results.append(sim)
                contested_solvable.append(solvable)
        fold_sbs_regressions[held_out] = reg_count

    def _agg(results: Sequence[GoalSimulationResult], solv_flags: Sequence[bool]) -> dict[str, Any]:
        total = len(results)
        proved = sum(1 for r in results if r.proved)
        total_cpu = sum(r.cpu_s for r in results)
        provable_cpu = sum(r.cpu_s for r, s in zip(results, solv_flags, strict=True) if s)
        return {
            "total_goals": total,
            "proved_count": proved,
            "proved_rate": (proved / total) if total > 0 else 0.0,
            "total_cpu_s": total_cpu,
            "provable_cpu_s": provable_cpu,
            "unprovable_cpu_s": total_cpu - provable_cpu,
            "total_wall_s": sum(r.wall_s for r in results),
        }

    # Also fit full-subset variant policy for inspection/export.
    full_steps = select_best_schedule(
        dataset.goals,
        provers,
        budget_s=budget_s,
        candidates=variant_candidates,
        rollover_early_unknown=rollover_early_unknown,
        objective=objective,
    )
    return {
        "step_count": step_count,
        "budget_s": budget_s,
        "all_metrics": _agg(all_results, all_solvable),
        "contested_metrics": _agg(contested_results, contested_solvable),
        "fold_schedules": fold_schedules,
        "fold_sbs_unique_regressions": fold_sbs_regressions,
        "total_sbs_unique_regressions": sum(fold_sbs_regressions.values()),
        "full_subset_schedule": [s.to_list() for s in full_steps],
    }


def _compute_ae_transitions(
    pairs: Sequence[AlignedGoalPair],
    *,
    ae24_prover: str,
    ae26_prover: str,
    budget_s: float,
) -> dict[str, Any]:
    """Compute goal-level Alt-Ergo 2.4.3 -> 2.6.4 verdict transitions and paired speedups."""
    matrix: dict[str, dict[str, int]] = {}
    gained_goals: list[dict[str, Any]] = []
    lost_goals: list[dict[str, Any]] = []
    both_valid_speedups: list[float] = []
    ae24_valid_walls: list[float] = []
    ae26_valid_walls: list[float] = []
    slow_acsl_details: list[dict[str, Any]] = []

    for pair in pairs:
        r24 = pair.ae24_record.results[ae24_prover]
        r26 = pair.ae26_record.results[ae26_prover]
        v24 = r24.effective_verdict(budget_s).value
        v26 = r26.effective_verdict(budget_s).value
        w24 = r24.effective_wall_s(budget_s)
        w26 = r26.effective_wall_s(budget_s)

        matrix.setdefault(v24, {})
        matrix[v24][v26] = matrix[v24].get(v26, 0) + 1

        if v24 != "Valid" and v26 == "Valid":
            gained_goals.append(
                {
                    "project": pair.project,
                    "manifest_unit_id": pair.manifest_unit_id,
                    "source_unit": pair.source_unit,
                    "goal_id": pair.goal_id,
                    "ae24_verdict": v24,
                    "ae24_wall_s": round(w24, 4),
                    "ae26_wall_s": round(w26, 4),
                }
            )
        elif v24 == "Valid" and v26 != "Valid":
            lost_goals.append(
                {
                    "project": pair.project,
                    "manifest_unit_id": pair.manifest_unit_id,
                    "source_unit": pair.source_unit,
                    "goal_id": pair.goal_id,
                    "ae24_wall_s": round(w24, 4),
                    "ae26_verdict": v26,
                    "ae26_wall_s": round(w26, 4),
                }
            )
        elif v24 == "Valid" and v26 == "Valid":
            ae24_valid_walls.append(w24)
            ae26_valid_walls.append(w26)
            both_valid_speedups.append(max(w24, 1e-6) / max(w26, 1e-6))

        if pair.project == "acsl-by-example" and pair.goal_id in ACSL_SLOW_AE_UNIQUE_GOAL_IDS:
            slow_acsl_details.append(
                {
                    "manifest_unit_id": pair.manifest_unit_id,
                    "source_unit": pair.source_unit,
                    "goal_id": pair.goal_id,
                    "ae24_verdict": v24,
                    "ae24_wall_s": round(w24, 4),
                    "ae26_verdict": v26,
                    "ae26_wall_s": round(w26, 4),
                    "z3_ae26_verdict": pair.ae26_record.results[DEFAULT_Z3_PROVER].effective_verdict(budget_s).value
                    if DEFAULT_Z3_PROVER in pair.ae26_record.results
                    else "N/A",
                    "cvc5_ae26_verdict": pair.ae26_record.results[DEFAULT_CVC5_PROVER].effective_verdict(budget_s).value
                    if DEFAULT_CVC5_PROVER in pair.ae26_record.results
                    else "N/A",
                }
            )

    gmean_speedup: float | None = None
    if both_valid_speedups:
        gmean_speedup = math.exp(sum(math.log(r) for r in both_valid_speedups) / len(both_valid_speedups))

    return {
        "budget_s": budget_s,
        "transition_matrix": {k: dict(sorted(v.items())) for k, v in sorted(matrix.items())},
        "gained_valid_count": len(gained_goals),
        "lost_valid_count": len(lost_goals),
        "net_valid_delta": len(gained_goals) - len(lost_goals),
        "gained_valid_by_project": dict(sorted(Counter(g["project"] for g in gained_goals).items())),
        "lost_valid_by_project": dict(sorted(Counter(g["project"] for g in lost_goals).items())),
        "gained_goals_sample": gained_goals[:20],
        "lost_goals": lost_goals,
        "both_valid_count": len(both_valid_speedups),
        "both_valid_speedup_ae24_over_ae26": {
            "median": statistics.median(both_valid_speedups) if both_valid_speedups else None,
            "geometric_mean": gmean_speedup,
            "p90": _percentile(both_valid_speedups, 0.90) if both_valid_speedups else None,
            "max": max(both_valid_speedups) if both_valid_speedups else None,
            "ae24_median_wall_s": statistics.median(ae24_valid_walls) if ae24_valid_walls else None,
            "ae26_median_wall_s": statistics.median(ae26_valid_walls) if ae26_valid_walls else None,
            "ae24_total_wall_s": sum(ae24_valid_walls),
            "ae26_total_wall_s": sum(ae26_valid_walls),
        },
        "acsl_slow_ae_unique_goals": slow_acsl_details,
    }


def _compute_unprovable_tuples(
    dataset: Dataset,
    *,
    ae_prover: str,
    cvc5_prover: str,
    z3_prover: str,
    budget_s: float,
) -> dict[str, int]:
    """Count (Alt-Ergo, CVC5, Z3) verdict tuples across unprovable goals."""
    counts: Counter[str] = Counter()
    for goal in dataset.goals:
        if goal.is_solvable(dataset.provers, budget_s=budget_s):
            continue
        v_ae = goal.results[ae_prover].effective_verdict(budget_s).value
        v_cvc = goal.results[cvc5_prover].effective_verdict(budget_s).value if cvc5_prover in goal.results else "N/A"
        v_z3 = goal.results[z3_prover].effective_verdict(budget_s).value if z3_prover in goal.results else "N/A"
        counts[f"({v_ae}, {v_cvc}, {v_z3})"] += 1
    return dict(counts.most_common())


def _summarize_lopo_run(
    dataset: Dataset,
    *,
    budgets: Sequence[float],
    primary_budget_s: float,
    hard_wall_threshold_s: float,
    objective: ObjectiveKind,
) -> tuple[dict[str, Any], LopoReport, Policy, Policy, Policy]:
    """Run strict LOPO evaluation plus 3-step and 4-step OSS variants and full-subset policies."""
    lopo_report = run_lopo_evaluation(
        dataset,
        budgets=budgets,
        gate_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        rollover_early_unknown=True,
        objective=objective,
    )
    gates_by_budget: dict[str, dict[str, Any]] = {}
    oss_variants_by_budget: dict[str, dict[str, Any]] = {}
    fold_oss_schedules_by_budget: dict[str, dict[str, list[list[Any]]]] = {}
    fold_sbs_by_budget: dict[str, dict[str, str]] = {}

    for b in budgets:
        ev: BudgetEvaluation = lopo_report.by_budget[b]
        gate_eval: GateEvaluation = evaluate_step0_gate(ev, n_projects=len(dataset.projects))
        gates_by_budget[f"{b:g}"] = gate_eval.to_dict()
        fold_oss_schedules_by_budget[f"{b:g}"] = {
            fold.project: [step.to_list() for step in fold.oss_policy.schedules["s_oss"]] for fold in ev.folds
        }
        fold_sbs_by_budget[f"{b:g}"] = {fold.project: fold.sbs_prover for fold in ev.folds}
        oss_variants_by_budget[f"{b:g}"] = {
            "oss_3step": _evaluate_lopo_oss_variant(
                dataset,
                budget_s=b,
                step_count=3,
                hard_wall_threshold_s=hard_wall_threshold_s,
                rollover_early_unknown=True,
                objective=objective,
            ),
            "oss_4step": _evaluate_lopo_oss_variant(
                dataset,
                budget_s=b,
                step_count=4,
                hard_wall_threshold_s=hard_wall_threshold_s,
                rollover_early_unknown=True,
                objective=objective,
            ),
        }

    oss_full = fit_oss(
        dataset.goals,
        dataset.provers,
        budget_s=primary_budget_s,
        rollover_early_unknown=True,
        objective=objective,
        policy_name=f"oss_full_T{primary_budget_s:g}s",
    )
    all_cands_primary = generate_candidate_schedules(dataset.provers, primary_budget_s)
    cands_4step = [c for c in all_cands_primary if len(c) == 4]
    oss_4step_full = fit_oss(
        dataset.goals,
        dataset.provers,
        budget_s=primary_budget_s,
        rollover_early_unknown=True,
        objective=objective,
        policy_name=f"oss_4step_full_T{primary_budget_s:g}s",
        candidates=cands_4step,
    )
    rule3_full = fit_rule3(
        dataset.goals,
        dataset.provers,
        budget_s=primary_budget_s,
        rollover_early_unknown=True,
        objective=objective,
        policy_name=f"rule3_full_T{primary_budget_s:g}s",
    )

    # Ranking checks at primary budget.
    primary_ev = lopo_report.by_budget[primary_budget_s]
    all_m: dict[str, PolicyMetrics] = primary_ev.all_metrics
    cont_m: dict[str, PolicyMetrics] = primary_ev.contested_metrics
    oss_v4 = oss_variants_by_budget[f"{primary_budget_s:g}"]["oss_4step"]
    oss_v3 = oss_variants_by_budget[f"{primary_budget_s:g}"]["oss_3step"]

    par_cpu = all_m["parallel_race"].total_cpu_s
    oss_cpu = all_m["oss"].total_cpu_s
    sbs_cpu = all_m["sbs"].total_cpu_s
    r3_cpu = all_m["rule3"].total_cpu_s
    oss4_cpu = float(oss_v4["all_metrics"]["total_cpu_s"])

    ranking_checks = {
        "oss_cpu_delta_vs_parallel_pct": round(((oss_cpu - par_cpu) / par_cpu) * 100.0, 2) if par_cpu > 0 else 0.0,
        "oss4_cpu_delta_vs_parallel_pct": round(((oss4_cpu - par_cpu) / par_cpu) * 100.0, 2) if par_cpu > 0 else 0.0,
        "oss_cpu_delta_vs_sbs_pct": round(((oss_cpu - sbs_cpu) / sbs_cpu) * 100.0, 2) if sbs_cpu > 0 else 0.0,
        "oss_proved_delta_vs_sbs": all_m["oss"].proved_count - all_m["sbs"].proved_count,
        "oss_proved_delta_vs_parallel": all_m["oss"].proved_count - all_m["parallel_race"].proved_count,
        "oss_proved_delta_vs_rule3": all_m["oss"].proved_count - all_m["rule3"].proved_count,
        "oss_cpu_delta_vs_rule3_pct": round(((oss_cpu - r3_cpu) / r3_cpu) * 100.0, 2) if r3_cpu > 0 else 0.0,
        "oss_beats_parallel_cpu": oss_cpu < par_cpu,
        "oss_beats_sbs": (all_m["oss"].proved_count >= all_m["sbs"].proved_count) and (oss_cpu < sbs_cpu),
        "oss_beats_rule3": (all_m["oss"].proved_count >= all_m["rule3"].proved_count) and (oss_cpu <= r3_cpu),
        "oss_contested_proved": cont_m["oss"].proved_count,
        "oss_3step_all_proved": int(oss_v3["all_metrics"]["proved_count"]),
        "oss_4step_all_proved": int(oss_v4["all_metrics"]["proved_count"]),
        "oss_4step_sbs_unique_regressions": int(oss_v4["total_sbs_unique_regressions"]),
    }

    payload = {
        "provers": list(dataset.provers),
        "projects": list(dataset.projects),
        "total_goals": len(dataset.goals),
        "global_sbs_primary": select_sbs_prover(dataset.goals, dataset.provers, budget_s=primary_budget_s),
        "complementarity_by_budget": {f"{b:g}": dataset.complementarity(budget_s=b).to_dict() for b in budgets},
        "project_breakdowns_primary": [
            br.to_dict()
            for br in dataset.project_breakdowns(
                hard_wall_threshold_s=hard_wall_threshold_s,
                budget_s=primary_budget_s,
            )
        ],
        "prover_diagnostics_by_budget": {
            f"{b:g}": {
                p: stats.to_dict()
                for p, stats in compute_prover_diagnostics(dataset.goals, dataset.provers, budget_s=b).items()
            }
            for b in budgets
        },
        "lopo": lopo_report.to_dict(),
        "gates_by_budget": gates_by_budget,
        "fold_oss_schedules_by_budget": fold_oss_schedules_by_budget,
        "fold_sbs_by_budget": fold_sbs_by_budget,
        "oss_variants_by_budget": oss_variants_by_budget,
        "full_subset_policies": {
            "oss": oss_full.to_dict(),
            "oss_4step": oss_4step_full.to_dict(),
            "rule3": rule3_full.to_dict(),
        },
        "ranking_checks_primary": ranking_checks,
    }
    return payload, lopo_report, oss_full, oss_4step_full, rule3_full


def _normalize_prover_role(prover: str) -> str:
    if prover.startswith("Alt-Ergo:"):
        return "Alt-Ergo"
    if prover.startswith("Z3:"):
        return "Z3"
    if prover.startswith("CVC5:"):
        return "CVC5"
    return prover


def _schedule_role_signature(steps: Sequence[Sequence[Any]]) -> list[tuple[str, float]]:
    return [(_normalize_prover_role(str(step[0])), round(float(step[1]), 6)) for step in steps]


def compute_drift_report(
    pairs: Sequence[AlignedGoalPair],
    *,
    alignment_log: Mapping[str, Any] | None = None,
    ae24_prover: str = DEFAULT_AE24_PROVER,
    ae26_prover: str = DEFAULT_AE26_PROVER,
    z3_prover: str = DEFAULT_Z3_PROVER,
    cvc5_prover: str = DEFAULT_CVC5_PROVER,
    budgets: Sequence[float] = DEFAULT_BUDGETS,
    primary_budget_s: float = DEFAULT_PRIMARY_BUDGET_S,
    hard_wall_threshold_s: float = DEFAULT_HARD_WALL_THRESHOLD_S,
    objective: ObjectiveKind = "par2",
    ae26_metadata: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], Policy, Policy, Policy]:
    """Compute the full Alt-Ergo 2.4.3 vs 2.6.4 drift comparison from aligned goal pairs."""
    if not pairs:
        raise ValueError("Cannot compute drift report on empty aligned pairs.")
    budget_tuple = tuple(float(b) for b in budgets)
    if primary_budget_s not in budget_tuple:
        raise ValueError(f"primary_budget_s={primary_budget_s} must be present in budgets={budget_tuple}")

    ae24_provers = (ae24_prover, cvc5_prover, z3_prover)
    ae26_provers = (ae26_prover, cvc5_prover, z3_prover)
    ae24_ds = Dataset.from_records(
        [p.ae24_record for p in pairs],
        provers=ae24_provers,
        require_uniform_provers=True,
    )
    ae26_ds = Dataset.from_records(
        [p.ae26_record for p in pairs],
        provers=ae26_provers,
        require_uniform_provers=True,
    )

    ae24_summary, _, _, _, _ = _summarize_lopo_run(
        ae24_ds,
        budgets=budget_tuple,
        primary_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        objective=objective,
    )
    ae26_summary, _, oss_ae26, oss4_ae26, rule3_ae26 = _summarize_lopo_run(
        ae26_ds,
        budgets=budget_tuple,
        primary_budget_s=primary_budget_s,
        hard_wall_threshold_s=hard_wall_threshold_s,
        objective=objective,
    )

    pkey = f"{primary_budget_s:g}"

    # Per-project side-by-side comparison at primary budget.
    proj24_map = {row["project"]: row for row in ae24_summary["project_breakdowns_primary"]}
    proj26_map = {row["project"]: row for row in ae26_summary["project_breakdowns_primary"]}
    per_project_drift: list[dict[str, Any]] = []
    for proj in sorted(proj26_map):
        r24 = proj24_map[proj]
        r26 = proj26_map[proj]
        ae24_solved = int(r24["solved_by_prover"][ae24_prover])
        ae26_solved = int(r26["solved_by_prover"][ae26_prover])
        per_project_drift.append(
            {
                "project": proj,
                "total_goals": int(r26["total_goals"]),
                "ae24_solvable": int(r24["solvable_goals"]),
                "ae26_solvable": int(r26["solvable_goals"]),
                "ae24_ae_solved": ae24_solved,
                "ae26_ae_solved": ae26_solved,
                "ae_solved_delta": ae26_solved - ae24_solved,
                "ae24_ae_unique": int(r24["unique_solves_by_prover"][ae24_prover]),
                "ae26_ae_unique": int(r26["unique_solves_by_prover"][ae26_prover]),
                "ae24_z3_solved": int(r24["solved_by_prover"][z3_prover]),
                "ae26_z3_solved": int(r26["solved_by_prover"][z3_prover]),
                "ae24_z3_unique": int(r24["unique_solves_by_prover"][z3_prover]),
                "ae26_z3_unique": int(r26["unique_solves_by_prover"][z3_prover]),
                "ae24_cvc5_solved": int(r24["solved_by_prover"][cvc5_prover]),
                "ae26_cvc5_solved": int(r26["solved_by_prover"][cvc5_prover]),
                "ae24_cvc5_unique": int(r24["unique_solves_by_prover"][cvc5_prover]),
                "ae26_cvc5_unique": int(r26["unique_solves_by_prover"][cvc5_prover]),
            }
        )

    # Verdict and Unknown latency shift for Alt-Ergo 2.4.3 vs 2.6.4 (plus Z3/CVC5 control).
    diag24 = ae24_summary["prover_diagnostics_by_budget"][pkey]
    diag26 = ae26_summary["prover_diagnostics_by_budget"][pkey]
    ae24_d = diag24[ae24_prover]
    ae26_d = diag26[ae26_prover]
    verdict_shift_ae = {
        v.value: int(ae26_d["verdict_counts"][v.value]) - int(ae24_d["verdict_counts"][v.value]) for v in Verdict
    }

    # Schedule stability / order-change comparison across budgets.
    schedule_drift_by_budget: dict[str, Any] = {}
    for b in budget_tuple:
        bk = f"{b:g}"
        f24 = ae24_summary["fold_oss_schedules_by_budget"][bk]
        f26 = ae26_summary["fold_oss_schedules_by_budget"][bk]
        role_sigs_24 = {p: _schedule_role_signature(s) for p, s in f24.items()}
        role_sigs_26 = {p: _schedule_role_signature(s) for p, s in f26.items()}
        order_24 = {p: [r for r, _ in sig] for p, sig in role_sigs_24.items()}
        order_26 = {p: [r for r, _ in sig] for p, sig in role_sigs_26.items()}
        schedule_drift_by_budget[bk] = {
            "ae24_fold_schedules": f24,
            "ae26_fold_schedules": f26,
            "order_changed_folds": sorted(p for p in order_26 if order_26[p] != order_24.get(p)),
            "slices_changed_folds": sorted(p for p in role_sigs_26 if role_sigs_26[p] != role_sigs_24.get(p)),
            "any_order_change": any(order_26[p] != order_24.get(p) for p in order_26),
            "any_slice_change": any(role_sigs_26[p] != role_sigs_24.get(p) for p in role_sigs_26),
        }

    transitions_by_budget = {
        f"{b:g}": _compute_ae_transitions(
            pairs,
            ae24_prover=ae24_prover,
            ae26_prover=ae26_prover,
            budget_s=b,
        )
        for b in budget_tuple
    }

    comp24_primary = ae24_summary["complementarity_by_budget"][pkey]
    comp26_primary = ae26_summary["complementarity_by_budget"][pkey]
    gate24_primary = ae24_summary["gates_by_budget"][pkey]
    gate26_primary = ae26_summary["gates_by_budget"][pkey]

    summary: dict[str, Any] = {
        "schema_version": 1,
        "generated_utc": datetime.now(UTC).isoformat(),
        "budgets_s": list(budget_tuple),
        "primary_budget_s": primary_budget_s,
        "hard_wall_threshold_s": hard_wall_threshold_s,
        "objective": objective,
        "alignment": dict(alignment_log) if alignment_log is not None else {"total_aligned_goals": len(pairs)},
        "ae26_collection_metadata": dict(ae26_metadata) if ae26_metadata is not None else None,
        "ae24": ae24_summary,
        "ae26": ae26_summary,
        "comparison": {
            "primary_budget_s": primary_budget_s,
            "total_goals": len(pairs),
            "projects": sorted(proj26_map),
            "max_prover_share_ae24": float(comp24_primary["max_prover_solvable_share"]),
            "max_prover_share_ae26": float(comp26_primary["max_prover_solvable_share"]),
            "max_prover_share_le_95pct_ae24": float(comp24_primary["max_prover_solvable_share"]) <= 0.95,
            "max_prover_share_le_95pct_ae26": float(comp26_primary["max_prover_solvable_share"]) <= 0.95,
            "solvable_goals_ae24": int(comp24_primary["solvable_goals"]),
            "solvable_goals_ae26": int(comp26_primary["solvable_goals"]),
            "per_project_drift": per_project_drift,
            "alt_ergo_verdict_shift_primary": {
                "ae24_counts": ae24_d["verdict_counts"],
                "ae26_counts": ae26_d["verdict_counts"],
                "delta_ae26_minus_ae24": verdict_shift_ae,
                "ae24_unknown_wall_s": {
                    "count": ae24_d["unknown_count"],
                    "median": ae24_d["unknown_wall_median_s"],
                    "mean": ae24_d["unknown_wall_mean_s"],
                    "p90": ae24_d["unknown_wall_p90_s"],
                    "max": ae24_d["unknown_wall_max_s"],
                },
                "ae26_unknown_wall_s": {
                    "count": ae26_d["unknown_count"],
                    "median": ae26_d["unknown_wall_median_s"],
                    "mean": ae26_d["unknown_wall_mean_s"],
                    "p90": ae26_d["unknown_wall_p90_s"],
                    "max": ae26_d["unknown_wall_max_s"],
                },
                "ae24_total_effective_wall_s": ae24_d["total_effective_wall_s"],
                "ae26_total_effective_wall_s": ae26_d["total_effective_wall_s"],
            },
            "unprovable_verdict_tuples_primary": {
                "ae24": _compute_unprovable_tuples(
                    ae24_ds,
                    ae_prover=ae24_prover,
                    cvc5_prover=cvc5_prover,
                    z3_prover=z3_prover,
                    budget_s=primary_budget_s,
                ),
                "ae26": _compute_unprovable_tuples(
                    ae26_ds,
                    ae_prover=ae26_prover,
                    cvc5_prover=cvc5_prover,
                    z3_prover=z3_prover,
                    budget_s=primary_budget_s,
                ),
            },
            "alt_ergo_transitions_by_budget": transitions_by_budget,
            "schedule_drift_by_budget": schedule_drift_by_budget,
            "gate_verdict_ae24_primary": gate24_primary["decision"],
            "gate_verdict_ae26_primary": gate26_primary["decision"],
            "gate_verdict_unchanged": gate24_primary["decision"] == gate26_primary["decision"],
            "ranking_checks_ae24_primary": ae24_summary["ranking_checks_primary"],
            "ranking_checks_ae26_primary": ae26_summary["ranking_checks_primary"],
        },
    }
    return summary, oss_ae26, oss4_ae26, rule3_ae26


# ---------------------------------------------------------------------------
# Markdown Drift Summary Formatter
# ---------------------------------------------------------------------------


def _fmt_opt_s(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val:.3f}s"


def _fmt_pct(val: float | None) -> str:
    if val is None:
        return "-"
    return f"{val * 100.0:.1f}%"


def _fmt_sched(steps: Sequence[Sequence[Any]]) -> str:
    return " -> ".join(f"{s[0]}({float(s[1]):g}s)" for s in steps)


def format_drift_markdown(summary: Mapping[str, Any]) -> str:
    """Format a complete GitHub-style Markdown report of the Alt-Ergo 2.4.3 vs 2.6.4 drift check."""
    comp = summary["comparison"]
    ae24 = summary["ae24"]
    ae26 = summary["ae26"]
    primary_b = float(summary["primary_budget_s"])
    pkey = f"{primary_b:g}"
    budgets = [float(b) for b in summary["budgets_s"]]

    meta = summary.get("ae26_collection_metadata") or {}
    ae_ver = meta.get("alt_ergo_version", "unknown")
    img = meta.get("image", DEFAULT_AE26_IMAGE)
    img_id = meta.get("image_id", "unknown")

    lines: list[str] = [
        "# Wave 2 Alt-Ergo 2.6.4 Toolchain-Skew & Drift Check",
        "",
        f"- **Generated (UTC):** `{summary['generated_utc']}`",
        f"- **Aligned Subset:** `{len(comp['projects'])}` projects, `{comp['total_goals']}` non-Qed VCs",
        f"- **AE 2.6.4 Image:** `{img}` (`{img_id}`), `alt-ergo --version`: `{ae_ver}`",
        f"- **Primary Budget:** `T = {primary_b:g}s` (sensitivity: `T in {{{', '.join(f'{b:g}' for b in budgets)}}}s`)",
        f"- **Three-Way Gate (`T = {primary_b:g}s`):** `AE 2.4.3` = **`{comp['gate_verdict_ae24_primary']}`** -> `AE 2.6.4` = **`{comp['gate_verdict_ae26_primary']}`**",
        f"- **Max Single-Prover Share (`<= 95%` check):** `AE 2.4.3` = `{comp['max_prover_share_ae24'] * 100.0:.2f}%` (`{'PASS' if comp['max_prover_share_le_95pct_ae24'] else 'EXCEEDS 95%'}`) -> `AE 2.6.4` = `{comp['max_prover_share_ae26'] * 100.0:.2f}%` (`{'PASS' if comp['max_prover_share_le_95pct_ae26'] else 'EXCEEDS 95%'}`)",
        "",
        "## 1. Per-Prover Complementarity & Verdict / Latency Shift (`T = 10s`)",
        "",
        "| Run | Prover | `Valid` (% Solv) | Unique | Fastest | `Unknown` | `Unknown` Med / Mean / p90 / Max | `Timeout` | `Failed` | Total Eff. `wall_s` |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |",
    ]

    for label, run_block in (("AE 2.4.3", ae24), ("AE 2.6.4", ae26)):
        c_rep = run_block["complementarity_by_budget"][pkey]
        diags = run_block["prover_diagnostics_by_budget"][pkey]
        for prover in run_block["provers"]:
            d = diags[prover]
            solved = int(c_rep["solved_counts"][prover])
            share = float(c_rep["solved_share_of_solvable"][prover]) * 100.0
            uniq = int(c_rep["unique_solves"][prover])
            fast = int(c_rep["fastest_wins"][prover])
            vc = d["verdict_counts"]
            unk_lat = (
                f"{_fmt_opt_s(d['unknown_wall_median_s'])} / {_fmt_opt_s(d['unknown_wall_mean_s'])} / "
                f"{_fmt_opt_s(d['unknown_wall_p90_s'])} / {_fmt_opt_s(d['unknown_wall_max_s'])}"
            )
            lines.append(
                f"| {label} | `{prover}` | {solved} ({share:.2f}%) | {uniq} | {fast} | "
                f"{vc['Unknown']} | {unk_lat} | {vc['Timeout']} | {vc['Failed']} | "
                f"{float(d['total_effective_wall_s']):.2f}s |"
            )

    trans = comp["alt_ergo_transitions_by_budget"][pkey]
    spd = trans["both_valid_speedup_ae24_over_ae26"]
    lines.extend(
        [
            "",
            f"- **Alt-Ergo 2.4.3 -> 2.6.4 Goal-Level Verdict Transitions (`T = {primary_b:g}s`):** "
            f"`+{trans['gained_valid_count']}` newly proved, `-{trans['lost_valid_count']}` lost (`net {trans['net_valid_delta']:+d}`).",
            f"- **Paired Speedup on Jointly Proved Goals (`n = {trans['both_valid_count']}`):** "
            f"median `{spd['median']:.3f}x`, geomean `{spd['geometric_mean']:.3f}x`, "
            f"p90 `{spd['p90']:.3f}x`, max `{spd['max']:.2f}x` "
            f"(total `wall_s`: `{spd['ae24_total_wall_s']:.2f}s` -> `{spd['ae26_total_wall_s']:.2f}s`)."
            if spd["median"] is not None
            else "- **Paired Speedup on Jointly Proved Goals:** N/A (0 jointly proved goals).",
            "",
            "### 1.1 Alt-Ergo Verdict Transition Matrix (`2.4.3` Row -> `2.6.4` Column)",
            "",
        ]
    )

    all_v = sorted({v for row_k, row_map in trans["transition_matrix"].items() for v in (row_k, *row_map.keys())})
    if all_v:
        lines.append("| `AE 2.4.3` \\ `AE 2.6.4` | " + " | ".join(f"`{v}`" for v in all_v) + " |")
        lines.append("| :--- | " + " | ".join("---:" for _ in all_v) + " |")
        for rv in all_v:
            row_map = trans["transition_matrix"].get(rv, {})
            cells = [str(row_map.get(cv, 0)) for cv in all_v]
            lines.append(f"| `{rv}` | " + " | ".join(cells) + " |")

    lines.extend(
        [
            "",
            "## 2. Per-Project Complementarity Shift (`T = 10s`)",
            "",
            "| Project | VCs | Solv `2.4->2.6` | `AE` Solved `2.4->2.6` (Delta) | `AE` Uniq `2.4->2.6` | `Z3` Solved (Uniq) `2.4->2.6` | `CVC5` Solved (Uniq) `2.4->2.6` |",
            "| :--- | ---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for row in comp["per_project_drift"]:
        lines.append(
            f"| `{row['project']}` | {row['total_goals']} | {row['ae24_solvable']} -> {row['ae26_solvable']} | "
            f"{row['ae24_ae_solved']} -> {row['ae26_ae_solved']} ({row['ae_solved_delta']:+d}) | "
            f"{row['ae24_ae_unique']} -> {row['ae26_ae_unique']} | "
            f"{row['ae24_z3_solved']}({row['ae24_z3_unique']}) -> {row['ae26_z3_solved']}({row['ae26_z3_unique']}) | "
            f"{row['ae24_cvc5_solved']}({row['ae24_cvc5_unique']}) -> {row['ae26_cvc5_solved']}({row['ae26_cvc5_unique']}) |"
        )

    if trans["acsl_slow_ae_unique_goals"]:
        lines.extend(
            [
                "",
                "### 2.1 Slow `acsl-by-example` `Alt-Ergo`-Unique Goals Check",
                "",
                "| Manifest Unit | Source Unit | Goal ID | `AE 2.4.3` | `AE 2.6.4` | `Z3` (`AE 2.6` Run) | `CVC5` (`AE 2.6` Run) |",
                "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
            ]
        )
        for item in trans["acsl_slow_ae_unique_goals"]:
            lines.append(
                f"| `{item['manifest_unit_id']}` | `{item['source_unit']}` | `{item['goal_id']}` | "
                f"{item['ae24_verdict']} ({item['ae24_wall_s']:.3f}s) | "
                f"{item['ae26_verdict']} ({item['ae26_wall_s']:.3f}s) | "
                f"{item['z3_ae26_verdict']} | {item['cvc5_ae26_verdict']} |"
            )

    lines.extend(
        [
            "",
            "## 3. Strict LOPO Schedule & Gate Comparison (`T in {2, 5, 10}s`)",
            "",
            "| Budget `T` | Run | Contested VCs | Max Prover Share | Gate Verdict | `SBS` Proved (CPU) | `Parallel` Proved (CPU) | `OSS` Proved (CPU) | `OSS-4step` Proved (CPU) | `Rule3` Proved (CPU) | `VBS-r` Proved (CPU) |",
            "| :---: | :--- | ---: | ---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for b in budgets:
        bk = f"{b:g}"
        for label, run_block in (("AE 2.4.3", ae24), ("AE 2.6.4", ae26)):
            ev = run_block["lopo"]["by_budget"][str(b)]
            am = ev["all_metrics"]
            gate = run_block["gates_by_budget"][bk]
            oss4_am = run_block["oss_variants_by_budget"][bk]["oss_4step"]["all_metrics"]
            share = float(run_block["complementarity_by_budget"][bk]["max_prover_solvable_share"]) * 100.0
            lines.append(
                f"| {b:g}s | {label} | {ev['contested_goals']} | {share:.2f}% | **`{gate['decision']}`** | "
                f"{am['sbs']['proved_count']} ({am['sbs']['total_cpu_s']:.1f}s) | "
                f"{am['parallel_race']['proved_count']} ({am['parallel_race']['total_cpu_s']:.1f}s) | "
                f"{am['oss']['proved_count']} ({am['oss']['total_cpu_s']:.1f}s) | "
                f"{oss4_am['proved_count']} ({oss4_am['total_cpu_s']:.1f}s) | "
                f"{am['rule3']['proved_count']} ({am['rule3']['total_cpu_s']:.1f}s) | "
                f"{am['vbs_realistic']['proved_count']} ({am['vbs_realistic']['total_cpu_s']:.1f}s) |"
            )

    lines.extend(
        [
            "",
            "### 3.1 LOPO `OSS` Schedule Order & Slice Stability",
            "",
        ]
    )
    for b in budgets:
        bk = f"{b:g}"
        sd = comp["schedule_drift_by_budget"][bk]
        full24 = ae24["full_subset_policies"]["oss"]["schedules"]["s_oss"] if b == primary_b else None
        full26 = ae26["full_subset_policies"]["oss"]["schedules"]["s_oss"] if b == primary_b else None
        lines.append(
            f"- **`T = {b:g}s`:** order changed in `{len(sd['order_changed_folds'])}/{len(sd['ae26_fold_schedules'])}` folds "
            f"(`{sd['order_changed_folds']}`), slices changed in `{len(sd['slices_changed_folds'])}/{len(sd['ae26_fold_schedules'])}` folds."
        )
        if full24 is not None and full26 is not None:
            lines.append(f"  - Full-subset `AE 2.4.3` `OSS`: `{_fmt_sched(full24)}`")
            lines.append(f"  - Full-subset `AE 2.6.4` `OSS`: `{_fmt_sched(full26)}`")
            lines.append(
                f"  - Full-subset `AE 2.6.4` `OSS-4step`: "
                f"`{_fmt_sched(ae26['full_subset_policies']['oss_4step']['schedules']['s_oss'])}`"
            )

    rc26 = comp["ranking_checks_ae26_primary"]
    lines.extend(
        [
            "",
            f"### 3.2 Primary Ranking Checks Under `Alt-Ergo 2.6.4` (`T = {primary_b:g}s`)",
            "",
            f"- `OSS` CPU vs `Stock Parallel`: `{rc26['oss_cpu_delta_vs_parallel_pct']:+.2f}%` (beats Parallel CPU: `{rc26['oss_beats_parallel_cpu']}`)",
            f"- `OSS-4step` CPU vs `Stock Parallel`: `{rc26['oss4_cpu_delta_vs_parallel_pct']:+.2f}%`, `SBS`-unique regressions: `{rc26['oss_4step_sbs_unique_regressions']}`",
            f"- `OSS` vs `SBS`: proved `{rc26['oss_proved_delta_vs_sbs']:+d}`, CPU `{rc26['oss_cpu_delta_vs_sbs_pct']:+.2f}%` (beats SBS: `{rc26['oss_beats_sbs']}`)",
            f"- `OSS` vs `Rule3`: proved `{rc26['oss_proved_delta_vs_rule3']:+d}`, CPU `{rc26['oss_cpu_delta_vs_rule3_pct']:+.2f}%` (beats Rule3: `{rc26['oss_beats_rule3']}`)",
            f"- `AE 2.6.4` Gate Reason (`T = {primary_b:g}s`): {ae26['gates_by_budget'][pkey]['reason']}",
        ]
    )
    if ae26["gates_by_budget"][pkey]["corpus_warnings"]:
        lines.append(f"- Corpus Minimum Warnings: {'; '.join(ae26['gates_by_budget'][pkey]['corpus_warnings'])}")

    lines.extend(
        [
            "",
            f"### 3.3 Unprovable-Goal Verdict Tuples `(Alt-Ergo, CVC5, Z3)` (`T = {primary_b:g}s`)",
            "",
            "| Tuple `(Alt-Ergo, CVC5, Z3)` | `AE 2.4.3` Count | `AE 2.6.4` Count |",
            "| :--- | ---: | ---: |",
        ]
    )
    t24 = comp["unprovable_verdict_tuples_primary"]["ae24"]
    t26 = comp["unprovable_verdict_tuples_primary"]["ae26"]
    all_tuples = sorted(set(t24) | set(t26), key=lambda k: -(t26.get(k, 0) + t24.get(k, 0)))
    for tup in all_tuples:
        lines.append(f"| `{tup}` | {t24.get(tup, 0)} | {t26.get(tup, 0)} |")

    lines.append("")
    lines.append(f"Evaluated baseline policies: {', '.join(POLICY_NAMES)}, oss_3step, oss_4step.")
    return "\n".join(lines) + "\n"


def export_drift_artifacts(
    *,
    summary: Mapping[str, Any],
    oss_policy: Policy,
    oss_4step_policy: Policy,
    rule3_policy: Policy,
    out_dir: Path,
) -> dict[str, Path]:
    """Atomically write drift_summary.json, drift_summary.md, and AE 2.6.4 Contract C policies."""
    out_dir.mkdir(parents=True, exist_ok=True)
    summary_json_path = out_dir / "drift_summary.json"
    summary_md_path = out_dir / "drift_summary.md"
    oss_path = out_dir / "oss_ae26_policy.json"
    oss4_path = out_dir / "oss_4step_ae26_policy.json"
    rule3_path = out_dir / "rule3_ae26_policy.json"

    for pol, target in ((oss_policy, oss_path), (oss_4step_policy, oss4_path), (rule3_policy, rule3_path)):
        save_policy(pol, target)
        reloaded = load_policy(target)
        if reloaded.to_dict() != pol.to_dict():
            raise RuntimeError(f"Round-trip Contract C policy mismatch on {target}")

    atomic_write_json(summary_json_path, summary)
    atomic_write_text(summary_md_path, format_drift_markdown(summary))
    return {
        "drift_summary_json": summary_json_path,
        "drift_summary_md": summary_md_path,
        "oss_ae26_policy": oss_path,
        "oss_4step_ae26_policy": oss4_path,
        "rule3_ae26_policy": rule3_path,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _parse_budgets(raw: str) -> tuple[float, ...]:
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise argparse.ArgumentTypeError("budgets must contain at least one positive float.")
    values: list[float] = []
    for part in parts:
        val = float(part)
        if not math.isfinite(val) or val <= 0.0:
            raise argparse.ArgumentTypeError(f"budget must be positive finite float, got {part!r}")
        values.append(val)
    return tuple(values)


def _resolve_unit_specs(args: argparse.Namespace) -> tuple[str, ...]:
    if getattr(args, "units", None):
        return tuple(args.units)
    if getattr(args, "units_from_summary", None):
        return load_units_from_summary(args.units_from_summary)
    return DEFAULT_SUBSET_UNITS


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Wave 2 Alt-Ergo 2.6.4 drift check (parallel CPU-pinned replay + Step 0 comparison).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def _add_common_selection(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--manifest",
            type=Path,
            default=_default_manifest_path(),
            help="Path to Contract D corpus/manifest.json.",
        )
        p.add_argument(
            "--units-from-summary",
            type=Path,
            default=None,
            help="Optional live-bench summary.json whose config.cold_units defines the subset.",
        )
        p.add_argument(
            "--unit",
            action="append",
            dest="units",
            default=None,
            help="Explicit project/unit_id selector (repeatable; overrides default 16-unit subset).",
        )

    def _add_collect_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument("--image", default=DEFAULT_AE26_IMAGE, help=f"Docker image (default: {DEFAULT_AE26_IMAGE}).")
        p.add_argument("--provers", default=DEFAULT_AE26_PROVERS, help=f"Provers (default: {DEFAULT_AE26_PROVERS}).")
        p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Per-prover timeout seconds.")
        p.add_argument("--memlimit", type=int, default=DEFAULT_MEMLIMIT, help="Frama-C -wp-memlimit in MB.")
        p.add_argument(
            "--cpuset-pool",
            default=",".join(DEFAULT_CPUSET_POOL),
            help="Comma-separated disjoint physical CPU core IDs for parallel procs=1 workers (default: 0,2,4,6).",
        )
        p.add_argument("--cmxs", type=Path, default=None, help="Optional path for compiled wp_sched_probe.cmxs.")
        p.add_argument(
            "--unit-wall-timeout",
            type=float,
            default=DEFAULT_UNIT_WALL_TIMEOUT,
            help="Hard wall timeout per unit container in seconds.",
        )
        p.add_argument("--force-recollect", action="store_true", help="Ignore cached unit JSONLs in out-dir/units/.")
        p.add_argument("--force-recompile", action="store_true", help="Recompile wp_sched_probe.cmxs unconditionally.")
        p.add_argument("--dry-run", action="store_true", help="Validate subset without running Docker.")

    def _add_analyze_opts(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--step0-dir",
            type=Path,
            required=True,
            help="Directory containing Step 0 Alt-Ergo 2.4.3 <project>.jsonl files and metadata.json.",
        )
        p.add_argument("--ae24-prover", default=DEFAULT_AE24_PROVER)
        p.add_argument("--ae26-prover", default=DEFAULT_AE26_PROVER)
        p.add_argument("--z3-prover", default=DEFAULT_Z3_PROVER)
        p.add_argument("--cvc5-prover", default=DEFAULT_CVC5_PROVER)
        p.add_argument("--budgets", type=_parse_budgets, default=DEFAULT_BUDGETS)
        p.add_argument("--primary-budget", type=float, default=DEFAULT_PRIMARY_BUDGET_S)
        p.add_argument("--hard-wall-threshold", type=float, default=DEFAULT_HARD_WALL_THRESHOLD_S)
        p.add_argument("--objective", choices=("par2", "proved_then_cpu"), default="par2")

    p_col = sub.add_parser("collect", help="Collect Alt-Ergo 2.6.4 telemetry for the subset.")
    _add_common_selection(p_col)
    _add_collect_opts(p_col)
    p_col.add_argument("--out-dir", type=Path, required=True, help="Output scratch directory.")

    p_ana = sub.add_parser("analyze", help="Compare Step 0 (AE 2.4.3) vs collected AE 2.6.4 telemetry.")
    _add_common_selection(p_ana)
    _add_analyze_opts(p_ana)
    p_ana.add_argument("--ae26-dir", type=Path, required=True, help="Directory with collected AE 2.6.4 JSONLs.")
    p_ana.add_argument("--out-dir", type=Path, required=True, help="Output directory for drift_summary.{json,md}.")

    p_run = sub.add_parser("run", help="Collect AE 2.6.4 telemetry and immediately run drift analysis.")
    _add_common_selection(p_run)
    _add_collect_opts(p_run)
    _add_analyze_opts(p_run)
    p_run.add_argument("--out-dir", type=Path, required=True, help="Output scratch directory.")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    unit_specs = _resolve_unit_specs(args)

    if args.cmd in ("collect", "run"):
        cpuset_pool = tuple(c.strip() for c in str(args.cpuset_pool).split(",") if c.strip())
        col_meta = collect_ae26_subset(
            manifest_path=args.manifest,
            out_dir=args.out_dir,
            unit_specs=unit_specs,
            image=args.image,
            provers=args.provers,
            timeout_s=args.timeout,
            memlimit=args.memlimit,
            cpuset_pool=cpuset_pool,
            cmxs_path=args.cmxs,
            unit_wall_timeout_s=args.unit_wall_timeout,
            force_recollect=args.force_recollect,
            force_recompile=args.force_recompile,
            dry_run=args.dry_run,
        )
        if args.cmd == "collect" or args.dry_run:
            print(json.dumps({"projects": col_meta["projects"], "total_goals": col_meta["total_goals"]}, indent=2))
            return 0

    ae26_dir = args.out_dir if args.cmd == "run" else args.ae26_dir
    manifest_projects = load_manifest(args.manifest)
    pairs, alignment_log = align_step0_and_ae26(
        manifest_projects=manifest_projects,
        unit_specs=unit_specs,
        step0_dir=args.step0_dir,
        ae26_dir=ae26_dir,
    )
    ae26_meta_path = ae26_dir / "metadata.json"
    ae26_meta = json.loads(ae26_meta_path.read_text(encoding="utf-8")) if ae26_meta_path.is_file() else None
    summary, oss_ae26, oss4_ae26, rule3_ae26 = compute_drift_report(
        pairs,
        alignment_log=alignment_log,
        ae24_prover=args.ae24_prover,
        ae26_prover=args.ae26_prover,
        z3_prover=args.z3_prover,
        cvc5_prover=args.cvc5_prover,
        budgets=args.budgets,
        primary_budget_s=args.primary_budget,
        hard_wall_threshold_s=args.hard_wall_threshold,
        objective=args.objective,
        ae26_metadata=ae26_meta,
    )
    exported = export_drift_artifacts(
        summary=summary,
        oss_policy=oss_ae26,
        oss_4step_policy=oss4_ae26,
        rule3_policy=rule3_ae26,
        out_dir=args.out_dir,
    )
    sys.stdout.write(format_drift_markdown(summary))
    sys.stdout.write("\nExported artifacts:\n")
    for label, path in exported.items():
        sys.stdout.write(f"  - {label}: {path}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
