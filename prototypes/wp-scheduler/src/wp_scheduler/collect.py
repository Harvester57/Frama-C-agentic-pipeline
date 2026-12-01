#!/usr/bin/env python3
"""Step 0 sharded Docker collector for the Adaptive WP Prover Scheduler prototype.

Reads a Contract D corpus manifest (`corpus/manifest.json`), invokes
`framac-analysis:latest` with `--network=none`, optional `--cpuset-cpus`,
`-wp-cache none`, `-wp-prover none`, and `wp_sched_probe.cmxs` in
`WP_SCHED_MODE=collect` (`WP_SCHED_PROCS=1`), validates every emitted Contract B
JSONL record, writes atomic LF `<out>/<project>.jsonl` files, and records
hardware/prover/image metadata in `<out>/metadata.json`.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeGuard

# Frozen Contract B constants (shared verbatim with wp_sched_probe.ml and dataset.py/schedules.py).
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

GOAL_KIND_IDS: dict[str, int] = {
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

VALID_VERDICTS: frozenset[str] = frozenset(
    {
        "Valid",
        "Invalid",
        "Unknown",
        "Timeout",
        "Stepout",
        "Failed",
        "NoResult",
    }
)

VALID_CATEGORIES: frozenset[str] = frozenset({"proved_suite", "real_c_slice", "smoke_only"})

DEFAULT_IMAGE = "framac-analysis:latest"
DEFAULT_TIMEOUT = 10.0
DEFAULT_PROVERS = "Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2"
DEFAULT_MEMLIMIT = 1000
DEFAULT_UNIT_WALL_TIMEOUT = 3600.0

_PARSE_ERROR_MARKERS: tuple[str, ...] = (
    "[kernel] Frama-C aborted:",
    "[kernel] User Error:",
    "[wp] User Error:",
    "Fatal error:",
)
_SHARD_RE = re.compile(r"^(\d+)/(\d+)$")

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class CollectionError(RuntimeError):
    """Raised when corpus validation, container execution, or JSONL verification fails."""


@dataclass(frozen=True)
class CorpusUnit:
    unit_id: str
    files: tuple[str, ...]
    cppflags: tuple[str, ...] = ()
    wp_fct: tuple[str, ...] = ()


@dataclass(frozen=True)
class CorpusProject:
    project: str
    category: str
    host_dir: str
    container_mount: str
    wp_flags: tuple[str, ...]
    units: tuple[CorpusUnit, ...]
    expected_non_qed_vcs: int | None = None
    source_url: str | None = None
    source_revision: str | None = None


@dataclass(frozen=True)
class ShardSpec:
    index: int
    total: int

    def label(self) -> str:
        return f"{self.index}/{self.total}"

    def filename_tag(self) -> str:
        return f"shard-{self.index}-of-{self.total}"


@dataclass(frozen=True)
class UnitRunResult:
    project: str
    unit_id: str
    returncode: int
    goals_written: int
    elapsed_s: float
    command: tuple[str, ...]


@dataclass(frozen=True)
class CollectionSummary:
    projects_run: tuple[str, ...]
    total_goals: int
    unit_results: tuple[UnitRunResult, ...]
    metadata_path: Path
    output_files: dict[str, Path]


def _default_repo_root() -> Path:
    # prototypes/wp-scheduler/src/wp_scheduler/collect.py -> parents[4] is repo root
    return Path(__file__).resolve().parents[4]


def _default_manifest_path() -> Path:
    return Path(__file__).resolve().parents[2] / "corpus" / "manifest.json"


def _is_real_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def normalize_mount_path(path: Path | str) -> str:
    """Normalize a host path to forward slashes for Docker `-v` mounts."""
    return str(path).replace("\\", "/")


def parse_shard(spec: str) -> ShardSpec:
    """Parse a 1-indexed `k/N` shard specification."""
    match = _SHARD_RE.match(spec.strip())
    if not match:
        raise ValueError(f"Invalid shard specification {spec!r}; expected 'k/N' (1-indexed).")
    index = int(match.group(1))
    total = int(match.group(2))
    if total < 1 or index < 1 or index > total:
        raise ValueError(f"Invalid shard bounds {spec!r}; require 1 <= k <= N and N >= 1.")
    return ShardSpec(index=index, total=total)


def _require_str_list(raw: Any, field: str, ctx: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{ctx}: field {field!r} must be a list of strings.")
    return tuple(raw)


def load_manifest(manifest_path: Path) -> list[CorpusProject]:
    """Load and validate a Contract D corpus manifest."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        if data.get("schema_version") != 1:
            raise ValueError(f"Unsupported manifest schema_version: {data.get('schema_version')!r}")
        raw_projects = data.get("projects")
    elif isinstance(data, list):
        raw_projects = data
    else:
        raise ValueError("Manifest JSON must be an object with 'projects' or a list of project entries.")

    if not isinstance(raw_projects, list) or not raw_projects:
        raise ValueError("Manifest 'projects' must be a non-empty list.")

    seen_projects: set[str] = set()
    projects: list[CorpusProject] = []
    for idx, entry in enumerate(raw_projects):
        ctx = f"manifest.projects[{idx}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{ctx}: entry must be a JSON object.")

        slug = entry.get("project")
        if not isinstance(slug, str) or not slug.strip():
            raise ValueError(f"{ctx}: 'project' must be a non-empty string.")
        if slug in seen_projects:
            raise ValueError(f"{ctx}: duplicate project slug {slug!r}.")
        seen_projects.add(slug)

        category = entry.get("category")
        if not isinstance(category, str) or category not in VALID_CATEGORIES:
            raise ValueError(f"{ctx} ({slug}): 'category' must be one of {sorted(VALID_CATEGORIES)}.")

        host_dir = entry.get("host_dir")
        if not isinstance(host_dir, str) or not host_dir.strip():
            raise ValueError(f"{ctx} ({slug}): 'host_dir' must be a non-empty string.")

        container_mount = entry.get("container_mount")
        if not isinstance(container_mount, str) or not container_mount.startswith("/"):
            raise ValueError(f"{ctx} ({slug}): 'container_mount' must be an absolute container path.")

        wp_flags = _require_str_list(entry.get("wp_flags"), "wp_flags", f"{ctx} ({slug})")

        raw_units = entry.get("units")
        if not isinstance(raw_units, list) or not raw_units:
            raise ValueError(f"{ctx} ({slug}): 'units' must be a non-empty list.")

        seen_units: set[str] = set()
        units: list[CorpusUnit] = []
        for u_idx, u_raw in enumerate(raw_units):
            u_ctx = f"{ctx} ({slug}).units[{u_idx}]"
            if not isinstance(u_raw, dict):
                raise ValueError(f"{u_ctx}: unit entry must be a JSON object.")
            unit_id = u_raw.get("unit_id")
            if not isinstance(unit_id, str) or not unit_id.strip():
                raise ValueError(f"{u_ctx}: 'unit_id' must be a non-empty string.")
            if unit_id in seen_units:
                raise ValueError(f"{u_ctx}: duplicate unit_id {unit_id!r} in project {slug!r}.")
            seen_units.add(unit_id)

            files = _require_str_list(u_raw.get("files"), "files", u_ctx)
            if not files:
                raise ValueError(f"{u_ctx}: 'files' must be non-empty.")
            cppflags = _require_str_list(u_raw.get("cppflags", []), "cppflags", u_ctx)
            wp_fct = _require_str_list(u_raw.get("wp_fct", []), "wp_fct", u_ctx)
            units.append(CorpusUnit(unit_id=unit_id, files=files, cppflags=cppflags, wp_fct=wp_fct))

        expected_vcs = entry.get("expected_non_qed_vcs")
        if expected_vcs is not None and (not _is_strict_int(expected_vcs) or expected_vcs < 0):
            raise ValueError(f"{ctx} ({slug}): 'expected_non_qed_vcs' must be a non-negative integer.")

        source_url = entry.get("source_url")
        if source_url is not None and not isinstance(source_url, str):
            raise ValueError(f"{ctx} ({slug}): 'source_url' must be a string if present.")
        source_revision = entry.get("source_revision")
        if source_revision is not None and not isinstance(source_revision, str):
            raise ValueError(f"{ctx} ({slug}): 'source_revision' must be a string if present.")

        projects.append(
            CorpusProject(
                project=slug,
                category=category,
                host_dir=host_dir,
                container_mount=container_mount.rstrip("/"),
                wp_flags=wp_flags,
                units=tuple(units),
                expected_non_qed_vcs=expected_vcs,
                source_url=source_url,
                source_revision=source_revision,
            )
        )

    return projects


def select_projects(
    projects: Sequence[CorpusProject],
    *,
    requested_projects: Sequence[str] | None = None,
    shard: ShardSpec | None = None,
    include_smoke: bool = False,
) -> list[CorpusProject]:
    """Filter manifest projects by slug, smoke policy, and deterministic 1-indexed shard."""
    by_slug = {p.project: p for p in projects}
    if requested_projects:
        unknown = [slug for slug in requested_projects if slug not in by_slug]
        if unknown:
            raise ValueError(f"Unknown project slug(s): {', '.join(unknown)}")
        requested_set = set(requested_projects)
        selected = [p for p in projects if p.project in requested_set]
    elif include_smoke:
        selected = list(projects)
    else:
        selected = [p for p in projects if p.category != "smoke_only"]

    if shard is not None:
        # Partition deterministically across the selected (non-smoke by default) projects.
        selected = [p for idx, p in enumerate(selected) if (idx % shard.total) == (shard.index - 1)]

    return selected


def validate_contract_b_record(
    record: Any,
    *,
    expected_project: str | None = None,
    expected_provers: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Strictly validate one decoded Contract B JSONL telemetry record."""
    if not isinstance(record, dict):
        raise CollectionError("Contract B record must be a JSON object.")
    if record.get("schema_version") != 1:
        raise CollectionError(f"Invalid schema_version: {record.get('schema_version')!r}")

    for str_field in ("project", "unit", "goal_id", "goal_kind"):
        val = record.get(str_field)
        if not isinstance(val, str) or not val.strip():
            raise CollectionError(f"Contract B field {str_field!r} must be a non-empty string.")

    if expected_project is not None and record["project"] != expected_project:
        raise CollectionError(f"Contract B project mismatch: expected {expected_project!r}, got {record['project']!r}.")

    goal_kind = record["goal_kind"]
    if goal_kind not in GOAL_KIND_IDS:
        raise CollectionError(f"Contract B unknown goal_kind: {goal_kind!r}")

    for num_field in ("qed_time_s", "feature_extract_ms"):
        val = record.get(num_field)
        if not _is_real_number(val) or float(val) < 0.0:
            raise CollectionError(f"Contract B field {num_field!r} must be a non-negative finite number.")

    features = record.get("features")
    if not isinstance(features, dict):
        raise CollectionError("Contract B 'features' must be a JSON object.")
    actual_keys = set(features.keys())
    if actual_keys != FEATURE_KEY_SET:
        missing = sorted(FEATURE_KEY_SET - actual_keys)
        extra = sorted(actual_keys - FEATURE_KEY_SET)
        raise CollectionError(f"Contract B 'features' key mismatch (missing={missing}, extra={extra}).")

    for k, v in features.items():
        if not _is_real_number(v):
            raise CollectionError(f"Contract B feature {k!r} must be numeric (int/float, not bool/str); got {v!r}.")

    if int(features["goal_kind_id"]) != GOAL_KIND_IDS[goal_kind]:
        raise CollectionError(
            f"Contract B goal_kind_id={features['goal_kind_id']!r} does not match goal_kind={goal_kind!r} "
            f"(expected {GOAL_KIND_IDS[goal_kind]})."
        )

    results = record.get("results")
    if not isinstance(results, dict):
        raise CollectionError("Contract B 'results' must be a JSON object.")

    if expected_provers is not None:
        missing_provers = [p for p in expected_provers if p not in results]
        if missing_provers:
            raise CollectionError(f"Contract B 'results' missing expected prover(s): {missing_provers}")

    for prover_name, p_res in results.items():
        if not isinstance(prover_name, str) or not prover_name.strip():
            raise CollectionError("Contract B prover key must be a non-empty string.")
        if not isinstance(p_res, dict):
            raise CollectionError(f"Contract B result for {prover_name!r} must be a JSON object.")
        verdict = p_res.get("verdict")
        if not isinstance(verdict, str) or verdict not in VALID_VERDICTS:
            raise CollectionError(f"Contract B invalid verdict {verdict!r} for prover {prover_name!r}.")
        wall_s = p_res.get("wall_s")
        prover_time_s = p_res.get("prover_time_s")
        steps = p_res.get("steps")
        if not _is_real_number(wall_s) or float(wall_s) < 0.0:
            raise CollectionError(f"Contract B invalid wall_s {wall_s!r} for prover {prover_name!r}.")
        if not _is_real_number(prover_time_s) or float(prover_time_s) < 0.0:
            raise CollectionError(f"Contract B invalid prover_time_s {prover_time_s!r} for prover {prover_name!r}.")
        if not _is_strict_int(steps) or steps < 0:
            raise CollectionError(f"Contract B invalid steps {steps!r} for prover {prover_name!r}.")

    return record


def resolve_host_dir(host_dir: str, repo_root: Path) -> Path:
    """Resolve a manifest host_dir (absolute path or repo-root-relative path)."""
    candidate = Path(host_dir)
    if candidate.is_absolute():
        return candidate
    return (repo_root / candidate).resolve()


def _normalize_wp_flags(wp_flags: Sequence[str], *, memlimit: int) -> list[str]:
    """Build cold-cache collect-mode WP flags, preserving target flags without conflicting overrides."""
    cleaned: list[str] = []
    skip_next = False
    for flag in wp_flags:
        if skip_next:
            skip_next = False
            continue
        if flag in ("-wp-cache", "-wp-prover", "-wp-memlimit"):
            skip_next = True
            continue
        if flag.startswith(("-wp-cache=", "-wp-prover=", "-wp-memlimit=")):
            continue
        cleaned.append(flag)

    if "-wp" not in cleaned:
        cleaned.append("-wp")
    cleaned.extend(["-wp-cache", "none", "-wp-prover", "none", "-wp-memlimit", str(memlimit)])
    return cleaned


def build_unit_docker_command(
    *,
    project: CorpusProject,
    unit: CorpusUnit,
    host_dir: Path,
    cmxs_path: Path,
    unit_out_dir: Path,
    image: str = DEFAULT_IMAGE,
    timeout_s: float = DEFAULT_TIMEOUT,
    provers: str = DEFAULT_PROVERS,
    memlimit: int = DEFAULT_MEMLIMIT,
    cpuset_cpus: str | None = None,
) -> list[str]:
    """Build the `docker run` argument list for one corpus unit in `WP_SCHED_MODE=collect`."""
    resolved_host_dir = host_dir.resolve()
    resolved_cmxs = cmxs_path.resolve()
    resolved_out_dir = unit_out_dir.resolve()
    out_filename = f"{unit.unit_id}.jsonl"
    cmd: list[str] = [
        "docker",
        "run",
        "--rm",
        "--network=none",
    ]
    if cpuset_cpus:
        cmd.extend(["--cpuset-cpus", cpuset_cpus])

    cmd.extend(
        [
            "--entrypoint",
            "frama-c",
            "-v",
            f"{normalize_mount_path(resolved_host_dir)}:{project.container_mount}:ro",
            "-v",
            f"{normalize_mount_path(resolved_cmxs.parent)}:/wp-sched-probe:ro",
            "-v",
            f"{normalize_mount_path(resolved_out_dir)}:/wp-sched-out:rw",
            "-e",
            "WP_SCHED_MODE=collect",
            "-e",
            f"WP_SCHED_OUT=/wp-sched-out/{out_filename}",
            "-e",
            f"WP_SCHED_PROVERS={provers}",
            "-e",
            f"WP_SCHED_TIMEOUT={timeout_s}",
            "-e",
            "WP_SCHED_PROCS=1",
            "-e",
            f"WP_SCHED_PROJECT={project.project}",
            image,
            "-load-module",
            f"/wp-sched-probe/{resolved_cmxs.name}",
        ]
    )

    if unit.cppflags:
        cmd.append("-cpp-extra-args=" + " ".join(unit.cppflags))

    cmd.extend(_normalize_wp_flags(project.wp_flags, memlimit=memlimit))

    if unit.wp_fct:
        cmd.extend(["-wp-fct", ",".join(unit.wp_fct)])

    for rel_file in unit.files:
        cmd.append(f"{project.container_mount}/{rel_file.lstrip('/')}")

    return cmd


def atomic_write_text(path: Path, content: str) -> None:
    """Atomically write UTF-8 text with LF line endings via a sibling temporary file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_json(path: Path, payload: Any) -> None:
    """Atomically write formatted UTF-8 JSON with LF line endings."""
    atomic_write_text(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def _detect_cpu_model() -> str:
    proc = platform.processor().strip()
    if proc:
        return proc
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    return platform.machine() or "unknown"


def _run_capture(
    cmd: Sequence[str],
    *,
    runner: CommandRunner = subprocess.run,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    return runner(
        list(cmd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def collect_environment_metadata(
    *,
    image: str,
    repo_root: Path,
    cpuset_cpus: str | None,
    timeout_s: float,
    provers: str,
    memlimit: int,
    shard: ShardSpec | None,
    runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Query hardware, prover list, container digest, and git SHA for provenance metadata."""
    provers_proc = _run_capture(
        [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--entrypoint",
            "frama-c",
            image,
            "-wp-list-provers",
        ],
        runner=runner,
        timeout=60.0,
    )
    prover_lines = [line.strip() for line in provers_proc.stdout.splitlines() if line.strip()]

    inspect_proc = _run_capture(
        [
            "docker",
            "image",
            "inspect",
            image,
            "--format",
            "{{.Id}}|{{json .RepoDigests}}",
        ],
        runner=runner,
        timeout=30.0,
    )
    image_id = ""
    repo_digests: list[str] = []
    if inspect_proc.returncode == 0 and inspect_proc.stdout.strip():
        parts = inspect_proc.stdout.strip().split("|", 1)
        image_id = parts[0].strip()
        if len(parts) == 2 and parts[1].strip():
            try:
                parsed = json.loads(parts[1].strip())
                if isinstance(parsed, list):
                    repo_digests = [str(d) for d in parsed]
            except json.JSONDecodeError:
                repo_digests = []

    git_proc = _run_capture(["git", "-C", str(repo_root), "rev-parse", "HEAD"], runner=runner, timeout=15.0)
    git_sha = git_proc.stdout.strip() if git_proc.returncode == 0 else "unknown"

    return {
        "schema_version": 1,
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "git_sha": git_sha,
        "image": image,
        "image_id": image_id,
        "image_digests": repo_digests,
        "frama_c_provers": prover_lines,
        "host": {
            "platform": platform.platform(),
            "cpu_model": _detect_cpu_model(),
            "cpu_count": os.cpu_count() or 0,
        },
        "collection_config": {
            "cpuset_cpus": cpuset_cpus,
            "timeout_s": timeout_s,
            "provers": [p.strip() for p in provers.split(",") if p.strip()],
            "memlimit_mb": memlimit,
            "procs": 1,
            "wp_cache": "none",
            "shard": shard.label() if shard is not None else None,
        },
    }


def _merge_shard_metadata(out_dir: Path, shard_payload: dict[str, Any], shard: ShardSpec) -> Path:
    """Write per-shard metadata and atomically merge all sibling shard files into metadata.json."""
    shard_path = out_dir / f"metadata.{shard.filename_tag()}.json"
    atomic_write_json(shard_path, shard_payload)

    lock_dir = out_dir / ".metadata.lock"
    acquired = False
    for _ in range(100):
        try:
            lock_dir.mkdir(parents=True, exist_ok=False)
            acquired = True
            break
        except FileExistsError:
            time.sleep(0.05)

    merged_path = out_dir / "metadata.json"
    try:
        shard_files = sorted(out_dir.glob("metadata.shard-*-of-*.json"))
        shards_map: dict[str, Any] = {}
        merged_projects: dict[str, Any] = {}
        for sf in shard_files:
            try:
                loaded = json.loads(sf.read_text(encoding="utf-8"))
            except OSError, json.JSONDecodeError:
                continue
            key = loaded.get("collection_config", {}).get("shard") or sf.stem
            shards_map[str(key)] = loaded
            for proj_slug, proj_info in loaded.get("projects", {}).items():
                merged_projects[proj_slug] = proj_info

        merged = dict(shard_payload)
        merged["shards"] = shards_map
        merged["projects"] = merged_projects
        atomic_write_json(merged_path, merged)
    finally:
        if acquired:
            try:
                lock_dir.rmdir()
            except OSError:
                pass
    return merged_path


def compile_probe_cmxs(
    *,
    ml_source: Path,
    out_cmxs: Path,
    image: str = DEFAULT_IMAGE,
    runner: CommandRunner = subprocess.run,
) -> Path:
    """Compile `wp_sched_probe.ml` inside `framac-analysis:latest` (`--network=none`) when needed."""
    if not ml_source.is_file():
        raise FileNotFoundError(f"OCaml probe source not found: {ml_source}")
    out_cmxs.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="wp-sched-build-") as build_dir_str:
        build_dir = Path(build_dir_str)
        staged_ml = build_dir / ml_source.name
        staged_ml.write_text(ml_source.read_text(encoding="utf-8"), encoding="utf-8", newline="\n")
        cmd = [
            "docker",
            "run",
            "--rm",
            "--network=none",
            "--entrypoint",
            "ocamlfind",
            "-v",
            f"{normalize_mount_path(build_dir)}:/build:rw",
            image,
            "ocamlopt",
            "-shared",
            "-alert",
            "-deprecated",
            "-w",
            "-a",
            "-package",
            "frama-c.kernel,frama-c-wp.core,why3,unix",
            "-o",
            f"/build/{out_cmxs.name}",
            f"/build/{ml_source.name}",
        ]
        proc = _run_capture(cmd, runner=runner, timeout=180.0)
        built = build_dir / out_cmxs.name
        if proc.returncode != 0 or not built.is_file():
            raise CollectionError(
                f"Failed to compile {ml_source} (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
            )
        fd, tmp_name = tempfile.mkstemp(prefix=f".{out_cmxs.name}.", suffix=".tmp", dir=str(out_cmxs.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as dst:
                dst.write(built.read_bytes())
            os.replace(tmp_path, out_cmxs)
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
    return out_cmxs


def _check_parse_errors(stdout: str, stderr: str) -> str | None:
    combined = stdout + "\n" + stderr
    for line in combined.splitlines():
        for marker in _PARSE_ERROR_MARKERS:
            if marker in line:
                return line.strip()
    return None


def collect_corpus(
    *,
    manifest_path: Path,
    cmxs_path: Path,
    out_dir: Path,
    requested_projects: Sequence[str] | None = None,
    shard: ShardSpec | None = None,
    include_smoke: bool = False,
    cpuset_cpus: str | None = None,
    timeout_s: float = DEFAULT_TIMEOUT,
    provers: str = DEFAULT_PROVERS,
    memlimit: int = DEFAULT_MEMLIMIT,
    image: str = DEFAULT_IMAGE,
    repo_root: Path | None = None,
    unit_wall_timeout_s: float = DEFAULT_UNIT_WALL_TIMEOUT,
    allow_empty_unit: bool = False,
    dry_run: bool = False,
    runner: CommandRunner = subprocess.run,
) -> CollectionSummary:
    """Execute Step 0 collection across the selected manifest projects."""
    if timeout_s <= 0:
        raise ValueError(f"timeout_s must be positive, got {timeout_s}")
    if memlimit <= 0:
        raise ValueError(f"memlimit must be positive, got {memlimit}")

    prover_list = [p.strip() for p in provers.split(",") if p.strip()]
    if not prover_list:
        raise ValueError("provers must specify at least one prover.")

    root = repo_root if repo_root is not None else _default_repo_root()
    all_projects = load_manifest(manifest_path)
    selected = select_projects(
        all_projects,
        requested_projects=requested_projects,
        shard=shard,
        include_smoke=include_smoke,
    )
    if not selected:
        raise CollectionError("No projects selected for collection (check --project / --shard / smoke_only settings).")

    if not dry_run and not cmxs_path.is_file():
        default_ml = Path(__file__).resolve().parents[2] / "ocaml" / "wp_sched_probe.ml"
        if default_ml.is_file():
            compile_probe_cmxs(ml_source=default_ml, out_cmxs=cmxs_path, image=image, runner=runner)
        else:
            raise FileNotFoundError(
                f"Compiled probe module not found at {cmxs_path} and fallback source {default_ml} does not exist."
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    if dry_run:
        metadata: dict[str, Any] = {
            "schema_version": 1,
            "dry_run": True,
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "image": image,
            "collection_config": {
                "cpuset_cpus": cpuset_cpus,
                "timeout_s": timeout_s,
                "provers": prover_list,
                "memlimit_mb": memlimit,
                "procs": 1,
                "wp_cache": "none",
                "shard": shard.label() if shard is not None else None,
            },
        }
    else:
        metadata = collect_environment_metadata(
            image=image,
            repo_root=root,
            cpuset_cpus=cpuset_cpus,
            timeout_s=timeout_s,
            provers=provers,
            memlimit=memlimit,
            shard=shard,
            runner=runner,
        )
    metadata["manifest"] = normalize_mount_path(manifest_path)
    metadata["projects"] = {}

    unit_results: list[UnitRunResult] = []
    output_files: dict[str, Path] = {}
    total_goals = 0

    for proj in selected:
        host_dir = resolve_host_dir(proj.host_dir, root)
        if not host_dir.is_dir():
            raise FileNotFoundError(f"Project {proj.project!r} host_dir does not exist: {host_dir}")

        project_lines: list[str] = []
        proj_unit_counts: dict[str, int] = {}

        for unit in proj.units:
            with tempfile.TemporaryDirectory(prefix=f"wp-sched-{proj.project}-{unit.unit_id}-") as tmp_out_str:
                tmp_out = Path(tmp_out_str)
                cmd = build_unit_docker_command(
                    project=proj,
                    unit=unit,
                    host_dir=host_dir,
                    cmxs_path=cmxs_path,
                    unit_out_dir=tmp_out,
                    image=image,
                    timeout_s=timeout_s,
                    provers=provers,
                    memlimit=memlimit,
                    cpuset_cpus=cpuset_cpus,
                )
                if dry_run:
                    unit_results.append(
                        UnitRunResult(
                            project=proj.project,
                            unit_id=unit.unit_id,
                            returncode=0,
                            goals_written=0,
                            elapsed_s=0.0,
                            command=tuple(cmd),
                        )
                    )
                    proj_unit_counts[unit.unit_id] = 0
                    continue

                t0 = time.monotonic()
                proc = _run_capture(cmd, runner=runner, timeout=unit_wall_timeout_s)
                elapsed_s = round(time.monotonic() - t0, 4)

                parse_err = _check_parse_errors(proc.stdout, proc.stderr)
                if proc.returncode != 0 or parse_err is not None:
                    detail = parse_err or proc.stderr.strip() or proc.stdout.strip()
                    raise CollectionError(
                        f"Frama-C WP failed on {proj.project}/{unit.unit_id} (rc={proc.returncode}): {detail}"
                    )

                raw_jsonl = tmp_out / f"{unit.unit_id}.jsonl"
                if not raw_jsonl.is_file():
                    raise CollectionError(
                        f"Probe did not produce output file {raw_jsonl.name} for {proj.project}/{unit.unit_id}."
                    )

                unit_goal_count = 0
                for lineno, raw_line in enumerate(raw_jsonl.read_text(encoding="utf-8").splitlines(), start=1):
                    stripped = raw_line.strip()
                    if not stripped:
                        continue
                    try:
                        decoded = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        raise CollectionError(
                            f"Invalid JSON in {proj.project}/{unit.unit_id} line {lineno}: {exc}"
                        ) from exc
                    validated = validate_contract_b_record(
                        decoded,
                        expected_project=proj.project,
                        expected_provers=prover_list,
                    )
                    project_lines.append(json.dumps(validated, separators=(",", ":"), sort_keys=False))
                    unit_goal_count += 1

                if unit_goal_count == 0 and not allow_empty_unit:
                    raise CollectionError(f"Unit {proj.project}/{unit.unit_id} produced 0 non-Qed Contract B goals.")

                unit_results.append(
                    UnitRunResult(
                        project=proj.project,
                        unit_id=unit.unit_id,
                        returncode=proc.returncode,
                        goals_written=unit_goal_count,
                        elapsed_s=elapsed_s,
                        command=tuple(cmd),
                    )
                )
                proj_unit_counts[unit.unit_id] = unit_goal_count
                total_goals += unit_goal_count

        out_jsonl = out_dir / f"{proj.project}.jsonl"
        if not dry_run:
            payload = "\n".join(project_lines) + ("\n" if project_lines else "")
            atomic_write_text(out_jsonl, payload)
        output_files[proj.project] = out_jsonl
        metadata["projects"][proj.project] = {
            "category": proj.category,
            "units": proj_unit_counts,
            "total_goals": sum(proj_unit_counts.values()),
            "output_file": out_jsonl.name,
        }

    if shard is not None:
        metadata_path = _merge_shard_metadata(out_dir, metadata, shard)
    else:
        metadata_path = out_dir / "metadata.json"
        atomic_write_json(metadata_path, metadata)

    return CollectionSummary(
        projects_run=tuple(p.project for p in selected),
        total_goals=total_goals,
        unit_results=tuple(unit_results),
        metadata_path=metadata_path,
        output_files=output_files,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run Step 0 WP prover telemetry collection inside framac-analysis:latest."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=_default_manifest_path(),
        help="Path to Contract D corpus/manifest.json.",
    )
    parser.add_argument(
        "--cmxs",
        type=Path,
        default=Path(__file__).resolve().parents[2] / "ocaml" / "wp_sched_probe.cmxs",
        help="Path to compiled wp_sched_probe.cmxs (auto-compiled from wp_sched_probe.ml if absent).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory for <project>.jsonl and metadata.json.",
    )
    parser.add_argument(
        "--project",
        action="append",
        dest="projects",
        default=None,
        help="Project slug to collect (repeatable). Explicit selection can include smoke_only projects.",
    )
    parser.add_argument(
        "--shard",
        type=str,
        default=None,
        help="Deterministic 1-indexed shard spec k/N across selected non-smoke projects (e.g. 1/3).",
    )
    parser.add_argument(
        "--cpuset-cpus",
        type=str,
        default=None,
        help="Optional Docker --cpuset-cpus pin (e.g. '0' or '2').",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT,
        help=f"Per-prover timeout in seconds (default: {DEFAULT_TIMEOUT}).",
    )
    parser.add_argument(
        "--provers",
        type=str,
        default=DEFAULT_PROVERS,
        help=f"Comma-separated Why3 WP prover idents (default: {DEFAULT_PROVERS}).",
    )
    parser.add_argument(
        "--memlimit",
        type=int,
        default=DEFAULT_MEMLIMIT,
        help=f"Frama-C -wp-memlimit in MB (default: {DEFAULT_MEMLIMIT}).",
    )
    parser.add_argument(
        "--image",
        type=str,
        default=DEFAULT_IMAGE,
        help=f"Docker image name (default: {DEFAULT_IMAGE}).",
    )
    parser.add_argument(
        "--include-smoke",
        action="store_true",
        help="Include smoke_only entries even when --project is not specified.",
    )
    parser.add_argument(
        "--unit-wall-timeout",
        type=float,
        default=DEFAULT_UNIT_WALL_TIMEOUT,
        help=f"Hard wall-clock timeout per unit container in seconds (default: {DEFAULT_UNIT_WALL_TIMEOUT}).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate manifest and print selected commands without executing Docker collection.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    shard = parse_shard(args.shard) if args.shard else None

    summary = collect_corpus(
        manifest_path=args.manifest,
        cmxs_path=args.cmxs,
        out_dir=args.out,
        requested_projects=args.projects,
        shard=shard,
        include_smoke=args.include_smoke,
        cpuset_cpus=args.cpuset_cpus,
        timeout_s=args.timeout,
        provers=args.provers,
        memlimit=args.memlimit,
        image=args.image,
        unit_wall_timeout_s=args.unit_wall_timeout,
        dry_run=args.dry_run,
    )
    report = {
        "projects": list(summary.projects_run),
        "total_goals": summary.total_goals,
        "metadata_path": str(summary.metadata_path),
        "output_files": {k: str(v) for k, v in summary.output_files.items()},
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
