"""Step 0 corpus sweep and Pareto-headroom collector for the Eva optimizer prototype.

Runs inside a single persistent CPU-pinned ``framac-analysis:latest`` container per
invocation (target or shard) using the frozen Wave 0A interfaces from
``eva_optimizer.runner``, ``eva_optimizer.space``, ``eva_optimizer.hotspots``, and
``eva_optimizer.pareto``.
"""

from __future__ import annotations

import argparse
import copy
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

DEFAULT_IMAGE = "framac-analysis:latest"
DEFAULT_MEMORY = "4g"
DEFAULT_CPUSET = "0"
DEFAULT_TIMEOUT_S = 120
DEFAULT_PROFILE_TIMEOUT_S = 30
DEFAULT_PREPARSE_TIMEOUT_S = 180
DEFAULT_CONTAINER_SRC_DIR = "/work/src"
DEFAULT_CONTAINER_WORK_DIR = "/tmp/eva_opt_work"
DEFAULT_FRAMA_C_SHARE = "/home/opam/.opam/5.5/share/frama-c/share"

REQUIRED_MANIFEST_TARGET_KEYS: frozenset[str] = frozenset(
    {
        "slug",
        "role",
        "oscs_dir",
        "oscs_make_target",
        "entry_fn",
        "ordered_files",
        "cppflags",
        "extra_parse_flags",
        "harness_files",
        "expected_p1_unknowns_min",
    }
)
ALLOWED_TARGET_ROLES: frozenset[str] = frozenset({"benchmark", "smoke_only"})
FORBIDDEN_PARSE_FLAGS: frozenset[str] = frozenset(
    {
        "-rte",
        "-no-warn-signed-overflow",
        "-no-warn-unsigned-overflow",
        "-eva-no-alloc-returns-null",
        "-eva-alloc-returns-null",
        "-eva-use-spec",
        "-eva-builtin",
        "-eva-initialized-locals",
        "-eva-context-depth",
        "-eva-context-width",
        "-eva-context-valid-pointers",
    }
)


class RunnerProtocol(Protocol):
    """Frozen Wave 0A PersistentDockerRunner interface."""

    def __enter__(self) -> RunnerProtocol: ...

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any: ...

    def preparse(
        self,
        target_slug: str,
        entry_fn: str,
        ordered_files: list[str],
        cppflags: list[str] | None = None,
        extra_parse_flags: list[str] | None = None,
        timeout_s: int = 180,
    ) -> dict[str, Any]: ...

    def run_trial(
        self,
        target_slug: str,
        trial_id: str,
        sav_path: str,
        config: dict[str, Any],
        cli_flags: list[str],
        *,
        harness_files: list[str] | None = None,
        timeout_s: int = 120,
        profile_perf: bool = False,
        flamegraph: bool = False,
        dive_from_fns: list[str] | None = None,
        dive_depth_limit: int = 6,
    ) -> dict[str, Any]: ...


class RunnerFactoryProtocol(Protocol):
    """Callable constructing a PersistentDockerRunner."""

    def __call__(
        self,
        *,
        image: str = DEFAULT_IMAGE,
        cpuset_cpus: str = DEFAULT_CPUSET,
        memory: str = DEFAULT_MEMORY,
        host_src_dir: Path | str | None = None,
        container_src_dir: str = DEFAULT_CONTAINER_SRC_DIR,
        container_work_dir: str = DEFAULT_CONTAINER_WORK_DIR,
    ) -> RunnerProtocol: ...


class ValidateConfigFn(Protocol):
    def __call__(
        self,
        config: dict[str, Any],
        ast_defined_functions: Iterable[str] | None = None,
        *,
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]: ...


class SerializeConfigFn(Protocol):
    def __call__(
        self,
        config: dict[str, Any],
        ast_defined_functions: Iterable[str] | None = None,
        *,
        call_graph: dict[str, list[str]] | None = None,
        entry_fn: str | None = None,
    ) -> list[str]: ...


class AppendTrialJsonlFn(Protocol):
    def __call__(self, path: Path, record: dict[str, Any]) -> None: ...


class FoldFlamegraphFn(Protocol):
    def __call__(
        self,
        lines: Iterable[str],
        ast_defined_functions: Iterable[str] | None = None,
    ) -> tuple[dict[str, float], dict[str, float]]: ...


class ParseShowPerfFn(Protocol):
    def __call__(
        self,
        text: str,
        ast_defined_functions: Iterable[str] | None = None,
    ) -> tuple[dict[str, float], dict[str, float]]: ...


class BuildHotspotProfileFn(Protocol):
    def __call__(
        self,
        *,
        target: str,
        p1_trial: dict[str, Any],
        p_hi_trial: dict[str, Any],
        p_hi_precision: int,
        ast_defined_functions: list[str],
        entry_fn: str,
        self_time_share_by_fn: dict[str, float],
        inclusive_time_share_by_fn: dict[str, float],
        dive_json: dict[str, Any] | None = None,
        dive_status: str = "ok",
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]: ...


class AuditTrialTransitionFn(Protocol):
    def __call__(
        self,
        baseline_trial: dict[str, Any],
        candidate_trial: dict[str, Any],
        *,
        entry_fn: str | None = None,
    ) -> dict[str, Any]: ...


class ComputeParetoFrontierFn(Protocol):
    def __call__(
        self,
        trials: list[dict[str, Any]],
        baseline_trial: dict[str, Any] | None = None,
        *,
        entry_fn: str | None = None,
    ) -> list[dict[str, Any]]: ...


class GenerateRulehConfigsFn(Protocol):
    def __call__(
        self,
        hotspot_profile: dict[str, Any],
        *,
        p_hi_precision: int = 4,
        p2_cpu_time_s: float = 0.0,
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, dict[str, Any]]: ...


class GenerateSingleGlobalKnobConfigsFn(Protocol):
    def __call__(self) -> dict[str, dict[str, Any]]: ...


class GenerateLadderConfigsFn(Protocol):
    def __call__(
        self,
        hotspot_profile: dict[str, Any],
        *,
        top_k_perfn: int = 8,
    ) -> dict[str, dict[str, Any]]: ...


@dataclass(frozen=True)
class Step0Deps:
    """Injected Wave 0A collaborators for Step 0 collection."""

    runner_cls: RunnerFactoryProtocol
    validate_config: ValidateConfigFn
    serialize_config: SerializeConfigFn
    append_trial_jsonl: AppendTrialJsonlFn
    fold_flamegraph_stream: FoldFlamegraphFn
    parse_show_perf: ParseShowPerfFn
    build_hotspot_profile: BuildHotspotProfileFn
    audit_trial_transition: AuditTrialTransitionFn
    compute_pareto_frontier: ComputeParetoFrontierFn
    generate_ruleh_configs: GenerateRulehConfigsFn
    generate_single_global_knob_configs: GenerateSingleGlobalKnobConfigsFn
    generate_ladder_configs: GenerateLadderConfigsFn


def load_default_deps() -> Step0Deps:
    """Lazily import the frozen Wave 0A modules at runtime."""
    runner_mod = importlib.import_module("eva_optimizer.runner")
    space_mod = importlib.import_module("eva_optimizer.space")
    hotspots_mod = importlib.import_module("eva_optimizer.hotspots")
    pareto_mod = importlib.import_module("eva_optimizer.pareto")
    return Step0Deps(
        runner_cls=runner_mod.PersistentDockerRunner,
        validate_config=space_mod.validate_config,
        serialize_config=space_mod.serialize_config,
        append_trial_jsonl=runner_mod.append_trial_jsonl,
        fold_flamegraph_stream=hotspots_mod.fold_flamegraph_stream,
        parse_show_perf=hotspots_mod.parse_show_perf,
        build_hotspot_profile=hotspots_mod.build_hotspot_profile,
        audit_trial_transition=pareto_mod.audit_trial_transition,
        compute_pareto_frontier=pareto_mod.compute_pareto_frontier,
        generate_ruleh_configs=pareto_mod.generate_ruleh_configs,
        generate_single_global_knob_configs=pareto_mod.generate_single_global_knob_configs,
        generate_ladder_configs=pareto_mod.generate_ladder_configs,
    )


def default_manifest_path() -> Path:
    """Return the repository-relative path to ``corpus/manifest.json``."""
    return Path(__file__).resolve().parents[2] / "corpus" / "manifest.json"


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Atomically write UTF-8 LF JSON to ``path`` via temp file + rename."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False) + "\n"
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


def load_manifest(manifest_path: Path | str) -> dict[str, Any]:
    """Load and validate Contract D ``corpus/manifest.json``."""
    path = Path(manifest_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Manifest root must be a JSON object")
    if data.get("schema_version") != 1:
        raise ValueError(f"Unsupported manifest schema_version: {data.get('schema_version')!r}")
    oscs_sha = data.get("oscs_sha")
    if not isinstance(oscs_sha, str) or not oscs_sha.strip():
        raise ValueError("Manifest must include a non-empty string 'oscs_sha'")
    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("Manifest 'targets' must be a non-empty list")

    seen_slugs: set[str] = set()
    for idx, entry in enumerate(targets):
        if not isinstance(entry, dict):
            raise ValueError(f"Target entry #{idx} must be a JSON object")
        missing = REQUIRED_MANIFEST_TARGET_KEYS - set(entry.keys())
        if missing:
            raise ValueError(f"Target entry #{idx} missing required keys: {sorted(missing)}")
        slug = entry["slug"]
        if not isinstance(slug, str) or not slug.strip():
            raise ValueError(f"Target entry #{idx} has invalid slug: {slug!r}")
        if slug in seen_slugs:
            raise ValueError(f"Duplicate target slug in manifest: {slug!r}")
        seen_slugs.add(slug)

        role = entry["role"]
        if role not in ALLOWED_TARGET_ROLES:
            raise ValueError(f"Target {slug!r} has invalid role {role!r}; allowed: {sorted(ALLOWED_TARGET_ROLES)}")

        if not isinstance(entry["ordered_files"], list) or not entry["ordered_files"]:
            raise ValueError(f"Target {slug!r} must have a non-empty 'ordered_files' list")
        for list_key in ("cppflags", "extra_parse_flags", "harness_files"):
            if not isinstance(entry[list_key], list):
                raise ValueError(f"Target {slug!r} field {list_key!r} must be a list")

        min_unk = entry["expected_p1_unknowns_min"]
        if not isinstance(min_unk, int) or isinstance(min_unk, bool) or min_unk < 0:
            raise ValueError(f"Target {slug!r} has invalid expected_p1_unknowns_min: {min_unk!r}")
        if role == "benchmark" and min_unk < 15:
            raise ValueError(f"Benchmark target {slug!r} must have expected_p1_unknowns_min >= 15 (got {min_unk})")

        for flag in entry["extra_parse_flags"]:
            if flag in FORBIDDEN_PARSE_FLAGS:
                raise ValueError(f"Target {slug!r} uses forbidden parse flag {flag!r}")

    return data


def parse_shard_spec(spec: str) -> tuple[int, int]:
    """Parse a 1-indexed ``k/N`` shard specifier."""
    match = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", spec)
    if not match:
        raise ValueError(f"Invalid shard spec {spec!r}; expected 'k/N' (1-indexed)")
    shard_idx = int(match.group(1))
    shard_count = int(match.group(2))
    if shard_count < 1 or shard_idx < 1 or shard_idx > shard_count:
        raise ValueError(f"Invalid shard spec {spec!r}: require 1 <= k <= N")
    return shard_idx, shard_count


def select_targets(
    manifest: dict[str, Any],
    *,
    target_slug: str | None = None,
    shard: str | None = None,
    include_smoke: bool = False,
) -> list[dict[str, Any]]:
    """Select manifest targets by slug or 1-indexed shard.

    By default, shard and full-corpus runs exclude ``smoke_only`` fixtures unless
    ``include_smoke=True``. An explicit ``target_slug`` can select any target
    (including ``smoke_only`` fixtures for smoke runs).
    """
    if target_slug is not None and shard is not None:
        raise ValueError("Cannot specify both --target and --shard")

    all_targets: list[dict[str, Any]] = list(manifest["targets"])
    if target_slug is not None:
        matched = [t for t in all_targets if t["slug"] == target_slug]
        if not matched:
            known = [t["slug"] for t in all_targets]
            raise ValueError(f"Unknown target slug {target_slug!r}; known targets: {known}")
        return matched

    pool = all_targets if include_smoke else [t for t in all_targets if t["role"] == "benchmark"]
    if shard is None:
        return pool

    shard_idx, shard_count = parse_shard_spec(shard)
    return [t for i, t in enumerate(pool) if (i % shard_count) == (shard_idx - 1)]


def resolve_target_parse_args(
    target: dict[str, Any],
    *,
    container_src_dir: str = DEFAULT_CONTAINER_SRC_DIR,
    frama_c_share: str = DEFAULT_FRAMA_C_SHARE,
) -> tuple[list[str], list[str], list[str]]:
    """Resolve manifest relative paths and ``$FRAMAC_SHARE`` tokens to container paths."""
    src_root = container_src_dir.rstrip("/")
    share_root = frama_c_share.rstrip("/")

    ordered_files: list[str] = []
    for raw_path in target["ordered_files"]:
        norm = str(raw_path).replace("\\", "/")
        if norm.startswith("$FRAMAC_SHARE/"):
            ordered_files.append(f"{share_root}/{norm.removeprefix('$FRAMAC_SHARE/')}")
        elif norm.startswith("/"):
            ordered_files.append(norm)
        else:
            ordered_files.append(f"{src_root}/{norm.lstrip('./')}")

    cppflags: list[str] = []
    for raw_tok in target["cppflags"]:
        tok = str(raw_tok).replace("$FRAMAC_SHARE", share_root)
        if tok.startswith("-I") and not tok.startswith("-I/"):
            tok = f"-I{src_root}/{tok[2:].lstrip('./')}"
        elif tok.startswith("-include") and "/" in tok[8:] and not tok.startswith("-include/"):
            tok = f"-include{src_root}/{tok[8:].lstrip('./')}"
        cppflags.append(tok)

    extra_parse_flags = [str(f).replace("$FRAMAC_SHARE", share_root) for f in target["extra_parse_flags"]]
    has_sym_path = any(f.startswith("-add-symbolic-path") for f in extra_parse_flags)
    if not has_sym_path:
        extra_parse_flags = [f"-add-symbolic-path={src_root}:.", *extra_parse_flags]

    return ordered_files, cppflags, extra_parse_flags


def detect_frama_c_share(runner: RunnerProtocol, image: str = DEFAULT_IMAGE) -> str:
    """Detect ``FRAMAC_SHARE`` inside the active container if available, else fallback."""
    container_id = getattr(runner, "container_id", None)
    if isinstance(container_id, str) and container_id.strip():
        try:
            proc = subprocess.run(
                ["docker", "exec", container_id, "frama-c", "-print-share-path"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip()
        except OSError, subprocess.SubprocessError:
            pass
    return DEFAULT_FRAMA_C_SHARE


def _slugify(name: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_]+", "_", name).strip("_").lower()


def _make_global_precision_config(precision: int) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "allow_experimental": False,
        "global": {
            "precision": precision,
            "value_tier": "inherit",
            "octagon_through_calls": False,
        },
        "boost": {},
        "throttle": {},
    }


def _top_alarm_functions(
    trial: dict[str, Any],
    ast_defined_functions: list[str],
    entry_fn: str,
    *,
    limit: int = 5,
) -> list[str]:
    ast_set = set(ast_defined_functions)
    counts: Counter[str] = Counter()
    obligations = trial.get("obligations") or {}
    for key in obligations.get("unknown_keys") or []:
        parts = str(key).split("#")
        if len(parts) >= 3:
            fn_name = parts[2].strip()
            if fn_name and fn_name != entry_fn and (not ast_set or fn_name in ast_set):
                counts[fn_name] += 1
    return [fn for fn, _ in counts.most_common(limit)]


def _extract_timing_shares(
    trial: dict[str, Any],
    ast_defined_functions: list[str],
    deps: Step0Deps,
) -> tuple[dict[str, float], dict[str, float]]:
    artifacts = trial.get("artifacts") or {}
    fg = artifacts.get("flamegraph_folded")
    if isinstance(fg, str) and fg.strip():
        return deps.fold_flamegraph_stream(fg.splitlines(), ast_defined_functions)
    if isinstance(fg, list) and fg:
        return deps.fold_flamegraph_stream([str(line) for line in fg], ast_defined_functions)
    if isinstance(fg, dict) and fg:
        lines = [f"{stack} {weight}" for stack, weight in fg.items()]
        return deps.fold_flamegraph_stream(lines, ast_defined_functions)

    show_perf = artifacts.get("show_perf_text")
    if isinstance(show_perf, str) and show_perf.strip():
        return deps.parse_show_perf(show_perf, ast_defined_functions)

    return {}, {}


def _extract_dive_payload(trial: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    artifacts = trial.get("artifacts") or {}
    raw_json = artifacts.get("dive_json")
    raw_status = artifacts.get("dive_status")
    parsed: dict[str, Any] | None = None
    if isinstance(raw_json, dict):
        parsed = raw_json
    elif isinstance(raw_json, str) and raw_json.strip():
        try:
            loaded = json.loads(raw_json)
            if isinstance(loaded, dict):
                parsed = loaded
        except json.JSONDecodeError:
            parsed = None

    if isinstance(raw_status, str) and raw_status.strip():
        return parsed, raw_status.strip()
    return parsed, ("ok" if parsed is not None else "unavailable")


def _select_p_hi_precision(
    precision_trials: dict[int, dict[str, Any]],
    *,
    profile_timeout_s: float,
) -> int:
    fast_ok = [
        p
        for p, rec in precision_trials.items()
        if rec.get("status") == "ok" and float(rec.get("cpu_time_s", float("inf"))) <= profile_timeout_s
    ]
    if fast_ok:
        return max(fast_ok)
    any_ok = [p for p, rec in precision_trials.items() if rec.get("status") == "ok"]
    if any_ok:
        return min(any_ok)
    return 1


def _build_boost_entry(
    *,
    slevel: int | str = "inherit",
    auto_partition_path: int | str = "inherit",
    split_return: str = "inherit",
    domain_bundle: str = "none",
    equality_through_calls: str = "none",
) -> dict[str, Any]:
    return {
        "slevel": slevel,
        "auto_partition_path": auto_partition_path,
        "split_return": split_return,
        "domain_bundle": domain_bundle,
        "equality_through_calls": equality_through_calls,
    }


def build_sensitivity_probes(
    hotspot_profile: dict[str, Any],
    *,
    boost_base_precision: int,
    throttle_base_precision: int,
    max_boost_fns: int = 3,
    max_coupled_pairs: int = 2,
    max_throttle_fns: int = 2,
) -> list[tuple[str, str, int, dict[str, Any]]]:
    """Construct bounded 1-function and 2-function coupled sensitivity probes.

    Returns a list of ``(probe_id, probe_kind, base_precision, config)`` tuples where
    ``probe_kind`` is ``"boost"`` or ``"throttle"``.
    """
    probes: list[tuple[str, str, int, dict[str, Any]]] = []
    boost_fns = [str(f) for f in (hotspot_profile.get("boost_candidates") or [])][:max_boost_fns]
    throttle_fns = [str(f) for f in (hotspot_profile.get("throttle_candidates") or [])][:max_throttle_fns]

    for fn in boost_fns:
        fn_tag = _slugify(fn)
        probes.append(
            (
                f"step0_probe_slevel500_{fn_tag}",
                "boost",
                boost_base_precision,
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": boost_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": {fn: _build_boost_entry(slevel=500)},
                    "throttle": {},
                },
            )
        )
        probes.append(
            (
                f"step0_probe_octagon_{fn_tag}",
                "boost",
                boost_base_precision,
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": boost_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": {fn: _build_boost_entry(domain_bundle="octagon_subtree")},
                    "throttle": {},
                },
            )
        )
        probes.append(
            (
                f"step0_probe_eq_calls_{fn_tag}",
                "boost",
                boost_base_precision,
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": boost_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": {
                        fn: _build_boost_entry(
                            domain_bundle="eq_sym_subtree",
                            equality_through_calls="formals",
                        )
                    },
                    "throttle": {},
                },
            )
        )

    # Coupled 2-function probes: split-return:auto paired with caller+callee slevel:100
    coupled_pairs: list[tuple[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for root in hotspot_profile.get("dive_roots") or []:
        if not isinstance(root, dict):
            continue
        root_fn = str(root.get("function") or "")
        for src_fn in root.get("alarm_sources") or []:
            caller = str(src_fn)
            if caller and root_fn and caller != root_fn and caller in boost_fns and root_fn in boost_fns:
                pair = (caller, root_fn)
                if pair not in seen_pairs:
                    seen_pairs.add(pair)
                    coupled_pairs.append(pair)
    for idx in range(len(boost_fns) - 1):
        pair = (boost_fns[idx], boost_fns[idx + 1])
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            coupled_pairs.append(pair)

    for caller, callee in coupled_pairs[:max_coupled_pairs]:
        probes.append(
            (
                f"step0_probe_coupled_split_{_slugify(caller)}_{_slugify(callee)}",
                "boost",
                boost_base_precision,
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": boost_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": {
                        caller: _build_boost_entry(slevel=100, auto_partition_path=2),
                        callee: _build_boost_entry(slevel=100, split_return="auto"),
                    },
                    "throttle": {},
                },
            )
        )

    for fn in throttle_fns:
        fn_tag = _slugify(fn)
        probes.append(
            (
                f"step0_probe_throttle_slevel0_{fn_tag}",
                "throttle",
                throttle_base_precision,
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": throttle_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": {},
                    "throttle": {fn: "slevel_0"},
                },
            )
        )
        if throttle_base_precision >= 2:
            probes.append(
                (
                    f"step0_probe_throttle_droprel_{fn_tag}",
                    "throttle",
                    throttle_base_precision,
                    {
                        "schema_version": 1,
                        "allow_experimental": False,
                        "global": {
                            "precision": throttle_base_precision,
                            "value_tier": "inherit",
                            "octagon_through_calls": False,
                        },
                        "boost": {},
                        "throttle": {fn: "drop_rel_subtree"},
                    },
                )
            )

    return probes


def _merge_boost_entry(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(existing)
    in_slevel = incoming.get("slevel", "inherit")
    if isinstance(in_slevel, int):
        cur_slevel = merged.get("slevel", "inherit")
        merged["slevel"] = max(cur_slevel, in_slevel) if isinstance(cur_slevel, int) else in_slevel

    in_app = incoming.get("auto_partition_path", "inherit")
    if isinstance(in_app, int) and in_app > 0:
        cur_app = merged.get("auto_partition_path", "inherit")
        merged["auto_partition_path"] = max(cur_app, in_app) if isinstance(cur_app, int) else in_app

    in_split = incoming.get("split_return", "inherit")
    if in_split in {"auto", "full"} and merged.get("split_return", "inherit") != "full":
        merged["split_return"] = in_split

    bundle_rank = {
        "none": 0,
        "bitwise_local": 1,
        "eq_sym_subtree": 2,
        "eq_gauges_subtree": 3,
        "octagon_local": 4,
        "octagon_subtree": 5,
        "all_rel_subtree": 6,
    }
    in_bundle = str(incoming.get("domain_bundle", "none"))
    cur_bundle = str(merged.get("domain_bundle", "none"))
    if bundle_rank.get(in_bundle, 0) > bundle_rank.get(cur_bundle, 0):
        merged["domain_bundle"] = in_bundle

    eq_rank = {"none": 0, "formals": 1, "all": 2}
    in_eq = str(incoming.get("equality_through_calls", "none"))
    cur_eq = str(merged.get("equality_through_calls", "none"))
    if eq_rank.get(in_eq, 0) > eq_rank.get(cur_eq, 0):
        merged["equality_through_calls"] = in_eq

    return merged


def _merge_throttle_mode(existing: str, incoming: str) -> str:
    if existing == incoming:
        return existing
    if existing == "none":
        return incoming
    if incoming == "none":
        return existing
    if {existing, incoming} >= {"slevel_0", "drop_rel_subtree"} or "full_throttle" in {existing, incoming}:
        return "full_throttle"
    return incoming


def build_probe_union_configs(
    winning_boost_probes: list[tuple[int, dict[str, Any]]],
    winning_throttle_probes: list[tuple[float, dict[str, Any]]],
    *,
    boost_base_precision: int,
    throttle_base_precision: int,
) -> list[tuple[str, dict[str, Any]]]:
    """Greedily combine winning non-collapsing boost and throttle probes."""
    if not winning_boost_probes and not winning_throttle_probes:
        return []

    merged_boost: dict[str, dict[str, Any]] = {}
    for _gain, cfg in sorted(winning_boost_probes, key=lambda item: item[0], reverse=True):
        for fn, spec in (cfg.get("boost") or {}).items():
            if fn in merged_boost:
                merged_boost[fn] = _merge_boost_entry(merged_boost[fn], spec)
            else:
                merged_boost[fn] = copy.deepcopy(spec)

    merged_throttle: dict[str, str] = {}
    for _saved, cfg in sorted(winning_throttle_probes, key=lambda item: item[0], reverse=True):
        for fn, mode in (cfg.get("throttle") or {}).items():
            if fn in merged_boost:
                continue
            merged_throttle[fn] = _merge_throttle_mode(merged_throttle.get(fn, "none"), str(mode))

    if not merged_boost and not merged_throttle:
        return []

    configs: list[tuple[str, dict[str, Any]]] = []
    primary_precision = boost_base_precision if merged_boost else throttle_base_precision
    configs.append(
        (
            "step0_probe_union",
            {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {
                    "precision": primary_precision,
                    "value_tier": "inherit",
                    "octagon_through_calls": False,
                },
                "boost": copy.deepcopy(merged_boost),
                "throttle": dict(merged_throttle),
            },
        )
    )
    if merged_boost and merged_throttle and throttle_base_precision != boost_base_precision:
        configs.append(
            (
                "step0_probe_union_throttle_base",
                {
                    "schema_version": 1,
                    "allow_experimental": False,
                    "global": {
                        "precision": throttle_base_precision,
                        "value_tier": "inherit",
                        "octagon_through_calls": False,
                    },
                    "boost": copy.deepcopy(merged_boost),
                    "throttle": dict(merged_throttle),
                },
            )
        )
    return configs


def collect_target_step0(
    target: dict[str, Any],
    *,
    runner: RunnerProtocol,
    deps: Step0Deps,
    out_dir: Path,
    container_src_dir: str = DEFAULT_CONTAINER_SRC_DIR,
    frama_c_share: str = DEFAULT_FRAMA_C_SHARE,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    profile_timeout_s: int = DEFAULT_PROFILE_TIMEOUT_S,
    preparse_timeout_s: int = DEFAULT_PREPARSE_TIMEOUT_S,
) -> dict[str, Any]:
    """Run the complete Step 0 collection protocol for a single manifest target."""
    slug = str(target["slug"])
    entry_fn = str(target["entry_fn"])
    harness_files = [str(h) for h in target["harness_files"]]
    target_out = out_dir / slug
    target_out.mkdir(parents=True, exist_ok=True)
    jsonl_path = target_out / "trial_result.jsonl"
    hotspot_path = target_out / "hotspot_profile.json"
    summary_path = target_out / "step0_summary.json"
    if jsonl_path.exists():
        jsonl_path.unlink()

    ordered_files, cppflags, extra_parse_flags = resolve_target_parse_args(
        target,
        container_src_dir=container_src_dir,
        frama_c_share=frama_c_share,
    )
    preparse_res = runner.preparse(
        slug,
        entry_fn,
        ordered_files,
        cppflags=cppflags,
        extra_parse_flags=extra_parse_flags,
        timeout_s=preparse_timeout_s,
    )
    if int(preparse_res.get("exit_code", 1)) != 0 or not preparse_res.get("sav_path"):
        failure_summary: dict[str, Any] = {
            "schema_version": 1,
            "target": slug,
            "role": target["role"],
            "oscs_dir": target["oscs_dir"],
            "entry_fn": entry_fn,
            "status": "parse_error",
            "preparse": {
                "exit_code": preparse_res.get("exit_code"),
                "wall_time_s": preparse_res.get("wall_time_s"),
                "stderr": str(preparse_res.get("stderr", ""))[-2000:],
            },
        }
        atomic_write_json(summary_path, failure_summary)
        return failure_summary

    sav_path = str(preparse_res["sav_path"])
    ast_fns = [str(f) for f in (preparse_res.get("ast_defined_functions") or [])]
    frama_c_version = str(preparse_res.get("frama_c_version", "unknown"))

    all_trials: list[dict[str, Any]] = []
    trial_groups: dict[str, list[str]] = {
        "global_precision": [],
        "single_global_knob": [],
        "ladder": [],
        "profile": [],
        "ruleh": [],
        "probes": [],
        "probe_union": [],
    }

    def eval_trial(
        trial_id: str,
        config: dict[str, Any],
        group: str,
        *,
        run_timeout_s: int = timeout_s,
        profile_perf: bool = False,
        flamegraph: bool = False,
        dive_from_fns: list[str] | None = None,
    ) -> dict[str, Any]:
        validated = deps.validate_config(config, ast_defined_functions=ast_fns)
        cli_flags = deps.serialize_config(
            validated,
            ast_defined_functions=ast_fns,
            entry_fn=entry_fn,
        )
        record = runner.run_trial(
            slug,
            trial_id,
            sav_path,
            validated,
            cli_flags,
            harness_files=harness_files,
            timeout_s=run_timeout_s,
            profile_perf=profile_perf,
            flamegraph=flamegraph,
            dive_from_fns=dive_from_fns,
            dive_depth_limit=6,
        )
        deps.append_trial_jsonl(jsonl_path, record)
        all_trials.append(record)
        trial_groups[group].append(trial_id)
        return record

    # 1. Global -eva-precision 0..11 sweep (stops after 2 consecutive timeouts)
    precision_trials: dict[int, dict[str, Any]] = {}
    consecutive_timeouts = 0
    stopped_at_precision: int | None = None
    for precision in range(12):
        rec = eval_trial(
            f"step0_p{precision}",
            _make_global_precision_config(precision),
            "global_precision",
        )
        precision_trials[precision] = rec
        if rec.get("status") == "timeout":
            consecutive_timeouts += 1
            if consecutive_timeouts >= 2:
                stopped_at_precision = precision
                break
        else:
            consecutive_timeouts = 0

    p1_trial = precision_trials.get(1) or next(
        (r for r in precision_trials.values() if r.get("status") == "ok"),
        precision_trials[0],
    )
    p2_trial = precision_trials.get(2)
    p_hi_precision = _select_p_hi_precision(precision_trials, profile_timeout_s=float(profile_timeout_s))
    p_hi_trial = precision_trials.get(p_hi_precision, p1_trial)

    # 2. Single-global-knob extensions over P2
    single_knob_trials: list[dict[str, Any]] = []
    for knob_name, knob_cfg in deps.generate_single_global_knob_configs().items():
        trial_id = f"step0_global_{_slugify(knob_name)}"
        single_knob_trials.append(eval_trial(trial_id, knob_cfg, "single_global_knob"))

    # 3. Stage 1 profiling (P_hi show-perf + folded flamegraph + Dive; plus capped first-slow if P_hi < P7)
    dive_fns = _top_alarm_functions(p1_trial, ast_fns, entry_fn, limit=5)
    p_hi_prof_trial = eval_trial(
        f"step0_profile_p{p_hi_precision}",
        _make_global_precision_config(p_hi_precision),
        "profile",
        profile_perf=True,
        flamegraph=True,
        dive_from_fns=dive_fns or None,
    )
    self_shares, incl_shares = _extract_timing_shares(p_hi_prof_trial, ast_fns, deps)
    dive_json, dive_status = _extract_dive_payload(p_hi_prof_trial)

    if dive_json is None and p_hi_precision != 1 and dive_fns:
        p1_dive_trial = eval_trial(
            "step0_profile_p1_dive",
            _make_global_precision_config(1),
            "profile",
            profile_perf=not self_shares,
            flamegraph=not self_shares,
            dive_from_fns=dive_fns,
        )
        dive_json, dive_status = _extract_dive_payload(p1_dive_trial)
        if not self_shares:
            self_shares, incl_shares = _extract_timing_shares(p1_dive_trial, ast_fns, deps)

    first_slow_profile_trial_id: str | None = None
    if p_hi_precision < 7:
        slow_p = p_hi_precision + 1
        first_slow_profile_trial_id = f"step0_profile_slow_p{slow_p}"
        slow_prof_trial = eval_trial(
            first_slow_profile_trial_id,
            _make_global_precision_config(slow_p),
            "profile",
            run_timeout_s=profile_timeout_s,
            profile_perf=True,
            flamegraph=True,
        )
        slow_self, slow_incl = _extract_timing_shares(slow_prof_trial, ast_fns, deps)
        if slow_self and (not self_shares or float(p_hi_trial.get("cpu_time_s", 0.0)) < 1.0):
            self_shares, incl_shares = slow_self, slow_incl

    hotspot_profile = deps.build_hotspot_profile(
        target=slug,
        p1_trial=p1_trial,
        p_hi_trial=p_hi_trial,
        p_hi_precision=p_hi_precision,
        ast_defined_functions=ast_fns,
        entry_fn=entry_fn,
        self_time_share_by_fn=self_shares,
        inclusive_time_share_by_fn=incl_shares,
        dive_json=dive_json,
        dive_status=dive_status,
    )
    atomic_write_json(hotspot_path, hotspot_profile)

    # 4. eva_tuning-style ladder rungs
    for ladder_name, ladder_cfg in deps.generate_ladder_configs(hotspot_profile).items():
        clean_name = _slugify(ladder_name)
        trial_id = f"step0_{clean_name}" if clean_name.startswith("ladder_") else f"step0_ladder_{clean_name}"
        eval_trial(trial_id, ladder_cfg, "ladder")

    # 5. Zero-search RuleH baselines
    p2_cpu = (
        float(p2_trial["cpu_time_s"]) if p2_trial is not None and p2_trial.get("status") == "ok" else float(timeout_s)
    )
    ruleh_configs = deps.generate_ruleh_configs(
        hotspot_profile,
        p_hi_precision=p_hi_precision,
        p2_cpu_time_s=p2_cpu,
    )
    for ruleh_name, ruleh_cfg in ruleh_configs.items():
        eval_trial(f"step0_{_slugify(ruleh_name)}", ruleh_cfg, "ruleh")

    # 6. Bounded 1-function and 2-function coupled sensitivity probes + greedy Probe-Union
    boost_base_p = 2 if (p2_trial is not None and p2_trial.get("status") == "ok" and p2_cpu <= 30.0) else 1
    throttle_base_p = p_hi_precision if p_hi_precision >= 2 else min(5, max(2, p_hi_precision + 1))
    probes = build_sensitivity_probes(
        hotspot_profile,
        boost_base_precision=boost_base_p,
        throttle_base_precision=throttle_base_p,
    )

    winning_boost_probes: list[tuple[int, dict[str, Any]]] = []
    winning_throttle_probes: list[tuple[float, dict[str, Any]]] = []
    winning_probe_ids: list[str] = []

    for probe_id, probe_kind, base_p, probe_cfg in probes:
        probe_rec = eval_trial(probe_id, probe_cfg, "probes")
        base_rec = precision_trials.get(base_p, p1_trial)
        if base_rec.get("status") != "ok":
            base_rec = p1_trial
        audit = deps.audit_trial_transition(base_rec, probe_rec, entry_fn=entry_fn)
        if not audit.get("accepted"):
            continue

        base_unk = int((base_rec.get("obligations") or {}).get("target_unknown_count", 0))
        eff_unk = int(audit.get("effective_unknown_alarms", base_unk))
        base_cpu = float(base_rec.get("cpu_time_s", 0.0))
        probe_cpu = float(probe_rec.get("cpu_time_s", float("inf")))

        if probe_kind == "boost" and eff_unk < base_unk:
            winning_boost_probes.append((base_unk - eff_unk, probe_cfg))
            winning_probe_ids.append(probe_id)
        elif probe_kind == "throttle" and eff_unk <= base_unk and base_cpu > 0.0 and probe_cpu < base_cpu * 0.95:
            winning_throttle_probes.append((base_cpu - probe_cpu, probe_cfg))
            winning_probe_ids.append(probe_id)

    for union_id, union_cfg in build_probe_union_configs(
        winning_boost_probes,
        winning_throttle_probes,
        boost_base_precision=boost_base_p,
        throttle_base_precision=throttle_base_p,
    ):
        eval_trial(union_id, union_cfg, "probe_union")

    # 7. Audit all trials vs P1 baseline and compute Pareto frontiers
    audits: dict[str, dict[str, Any]] = {}
    for rec in all_trials:
        tid = str(rec["trial_id"])
        audits[tid] = deps.audit_trial_transition(p1_trial, rec, entry_fn=entry_fn)

    global_baseline_trials = list(precision_trials.values()) + single_knob_trials
    global_frontier = deps.compute_pareto_frontier(
        global_baseline_trials,
        baseline_trial=p1_trial,
        entry_fn=entry_fn,
    )
    overall_frontier = deps.compute_pareto_frontier(
        all_trials,
        baseline_trial=p1_trial,
        entry_fn=entry_fn,
    )

    summary: dict[str, Any] = {
        "schema_version": 1,
        "target": slug,
        "role": target["role"],
        "oscs_dir": target["oscs_dir"],
        "entry_fn": entry_fn,
        "frama_c_version": frama_c_version,
        "status": "ok",
        "preparse": {
            "sav_path": sav_path,
            "wall_time_s": preparse_res.get("wall_time_s"),
            "ast_defined_functions_count": len(ast_fns),
        },
        "p1_trial_id": str(p1_trial.get("trial_id", "step0_p1")),
        "p_hi_precision": p_hi_precision,
        "p_hi_trial_id": str(p_hi_trial.get("trial_id", f"step0_p{p_hi_precision}")),
        "first_slow_profile_trial_id": first_slow_profile_trial_id,
        "stopped_at_precision": stopped_at_precision,
        "total_trials": len(all_trials),
        "trial_groups": trial_groups,
        "winning_probe_trial_ids": winning_probe_ids,
        "global_pareto_trial_ids": [str(r["trial_id"]) for r in global_frontier],
        "overall_pareto_trial_ids": [str(r["trial_id"]) for r in overall_frontier],
        "hotspot_concentration": hotspot_profile.get("concentration", {}),
        "audits": audits,
    }
    atomic_write_json(summary_path, summary)
    return summary


def run_step0_collection(
    *,
    manifest_path: Path | str,
    oscs_dir: Path | str,
    out_dir: Path | str,
    target_slug: str | None = None,
    shard: str | None = None,
    include_smoke: bool = False,
    cpuset_cpus: str = DEFAULT_CPUSET,
    memory: str = DEFAULT_MEMORY,
    image: str = DEFAULT_IMAGE,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    profile_timeout_s: int = DEFAULT_PROFILE_TIMEOUT_S,
    preparse_timeout_s: int = DEFAULT_PREPARSE_TIMEOUT_S,
    deps: Step0Deps | None = None,
    frama_c_share: str | None = None,
) -> list[dict[str, Any]]:
    """Run Step 0 collection across selected targets inside one persistent container."""
    resolved_deps = deps if deps is not None else load_default_deps()
    manifest = load_manifest(manifest_path)
    targets = select_targets(
        manifest,
        target_slug=target_slug,
        shard=shard,
        include_smoke=include_smoke,
    )
    out_root = Path(out_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    if not targets:
        return []

    summaries: list[dict[str, Any]] = []
    with resolved_deps.runner_cls(
        image=image,
        cpuset_cpus=cpuset_cpus,
        memory=memory,
        host_src_dir=Path(oscs_dir),
        container_src_dir=DEFAULT_CONTAINER_SRC_DIR,
        container_work_dir=DEFAULT_CONTAINER_WORK_DIR,
    ) as runner:
        share_path = frama_c_share if frama_c_share is not None else detect_frama_c_share(runner, image=image)
        for target in targets:
            summary = collect_target_step0(
                target,
                runner=runner,
                deps=resolved_deps,
                out_dir=out_root,
                container_src_dir=DEFAULT_CONTAINER_SRC_DIR,
                frama_c_share=share_path,
                timeout_s=timeout_s,
                profile_timeout_s=profile_timeout_s,
                preparse_timeout_s=preparse_timeout_s,
            )
            summaries.append(summary)
    return summaries


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="collect_step0",
        description="Run Step 0 Eva precision sweeps, Stage 1 profiling, RuleH, and coupled probes.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=default_manifest_path(),
        help="Path to Contract D corpus/manifest.json (default: prototypes/eva-optimizer/corpus/manifest.json).",
    )
    parser.add_argument(
        "--oscs-dir",
        type=Path,
        required=True,
        help="Path to local OSCS checkout mounted read-only into the analysis container.",
    )
    selector = parser.add_mutually_exclusive_group()
    selector.add_argument(
        "--target",
        type=str,
        default=None,
        help="Run a single target slug from the manifest (may be a smoke_only fixture).",
    )
    selector.add_argument(
        "--shard",
        type=str,
        default=None,
        help="1-indexed shard spec 'k/N' over benchmark targets (e.g. '1/3').",
    )
    parser.add_argument(
        "--include-smoke",
        action="store_true",
        help="Include role=='smoke_only' targets when running without --target.",
    )
    parser.add_argument(
        "--cpuset-cpus",
        type=str,
        default=DEFAULT_CPUSET,
        help="Physical CPU core(s) pinned via docker --cpuset-cpus (default: 0).",
    )
    parser.add_argument(
        "--memory",
        type=str,
        default=DEFAULT_MEMORY,
        help="Container memory cap passed to docker --memory (default: 4g).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Output directory receiving <out>/<slug>/{trial_result.jsonl,hotspot_profile.json,step0_summary.json}.",
    )
    parser.add_argument(
        "--image",
        type=str,
        default=DEFAULT_IMAGE,
        help="Docker image for Frama-C analysis (default: framac-analysis:latest).",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_S,
        help="Per-trial timeout in seconds (default: 120).",
    )
    parser.add_argument(
        "--profile-timeout",
        type=int,
        default=DEFAULT_PROFILE_TIMEOUT_S,
        help="Max CPU time for P_hi selection and cap for first-slow profiling (default: 30).",
    )
    parser.add_argument(
        "--preparse-timeout",
        type=int,
        default=DEFAULT_PREPARSE_TIMEOUT_S,
        help="Pre-parse timeout in seconds (default: 180).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    summaries = run_step0_collection(
        manifest_path=args.manifest,
        oscs_dir=args.oscs_dir,
        out_dir=args.out,
        target_slug=args.target,
        shard=args.shard,
        include_smoke=args.include_smoke,
        cpuset_cpus=args.cpuset_cpus,
        memory=args.memory,
        image=args.image,
        timeout_s=args.timeout,
        profile_timeout_s=args.profile_timeout,
        preparse_timeout_s=args.preparse_timeout,
    )
    failed = [s["target"] for s in summaries if s.get("status") != "ok"]
    print(
        json.dumps(
            {
                "targets_run": [s["target"] for s in summaries],
                "failed": failed,
                "out": str(args.out),
            },
            indent=2,
        )
    )
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
