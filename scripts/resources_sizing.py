"""Job budgets, class inference, resource history, and first-build estimation for resources.py."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import shlex
import sys
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from patterns import parse_mem
from resources_probe import (
    AGENT_DUTY,
    CLASSES,
    CONTAINER_RUN_DIR,
    DEFAULT_MAX_AGENTS,
    EVA_SHARD_MEM_FLOOR_SHARE,
    FRAMAC_KERNEL_RESERVE_MB,
    FUZZ_RSS_LIMIT_MB,
    FUZZ_RSS_SAFETY_MARGIN,
    FUZZ_RSS_WORKER_FLOOR_MB,
    FUZZ_SPIKE_CUSHION_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    HISTORY_DIR,
    WP_MEMLIMIT_MB,
    WP_NOMINAL_CPUS,
    Budget,
    JobClass,
    _affinity_count,
    _env_int,
    _facade_attr,
    _load_json,
    _probe_root,
    _unlink,
    _write_json,
    cgroup_view,
    host_memory,
    in_container,
    machine_cpus,
    probe,
)

# ---------------------------------------------------------------------------
# Budgets and sizing (stable API)
# ---------------------------------------------------------------------------


def job_budget(root: Path | str = "/", *, use_available: bool = True) -> Budget:
    """
    CPUs and memory this job may use: the minimum of the broker's grant (FRAMAC_JOB_CPUS /
    FRAMAC_JOB_MEM_MB), the cgroup limits (walked up the hierarchy) and the CPUs/memory the OS
    reports. Cgroup files are re-read on every call, so a resized container is never hidden
    behind a stale grant. When FRAMAC_SUBLEASE_ID is set, FRAMAC_CGROUP_ENFORCED=1 belongs to
    the outer container rather than the inner sub-lease, so the grant is always included in
    min(...) (P7e). `use_available=False` sizes memory from MemTotal instead of MemAvailable
    (the container broker accounts for its own leases' usage itself).
    """
    root = _probe_root(root)
    cpu_sources: list[tuple[float, str]] = []
    mem_sources: list[tuple[int, str]] = []
    sublease = bool((os.environ.get("FRAMAC_SUBLEASE_ID") or "").strip())
    cgroup_enforced = os.environ.get("FRAMAC_CGROUP_ENFORCED", "").strip() == "1" and not sublease
    env_cpus, env_mem = _env_int("FRAMAC_JOB_CPUS"), parse_mem(os.environ.get("FRAMAC_JOB_MEM_MB"))
    view = cgroup_view(root)
    if view.cpu_quota:
        cpu_sources.append((view.cpu_quota, "cgroup"))
    if view.cpuset:
        cpu_sources.append((len(view.cpuset), "cpuset"))
    if env_cpus and not (cgroup_enforced and (view.cpu_quota or view.cpuset)):
        cpu_sources.append((env_cpus, "grant"))
    affinity = _affinity_count(root)
    if affinity:
        cpu_sources.append((affinity, "affinity"))
    else:
        n_machine, _ = _facade_attr("machine_cpus", machine_cpus)(root)
        if n_machine:
            cpu_sources.append((n_machine, "os"))
    if view.mem_limit_mb:
        mem_sources.append((view.mem_limit_mb, "cgroup"))
    if env_mem and not (cgroup_enforced and view.mem_limit_mb):
        mem_sources.append((env_mem, "grant"))
    total, avail, mem_src = host_memory(root)
    machine_mem = avail if use_available else total
    if machine_mem:
        mem_sources.append((machine_mem, mem_src))
    elif not mem_sources:
        mem_sources.append((4096, "default"))
    if not cpu_sources:
        cpu_sources.append((1, "default"))
    cpus, cpu_src = min(cpu_sources, key=lambda t: t[0])
    mem, mem_src = min(mem_sources, key=lambda t: t[0])
    return Budget(
        cpus=max(1, int(math.floor(cpus + 1e-9))), mem_mb=max(256, int(mem)), source=f"cpu:{cpu_src},mem:{mem_src}"
    )


def enforced_memory_mb(root: Path | str = "/") -> int | None:
    """The memory limit actually imposed on this job (its grant or its cgroup), or None when unlimited."""
    cg_mem = cgroup_view(_probe_root(root)).mem_limit_mb
    sublease = bool((os.environ.get("FRAMAC_SUBLEASE_ID") or "").strip())
    cgroup_enforced = os.environ.get("FRAMAC_CGROUP_ENFORCED", "").strip() == "1" and not sublease
    if cgroup_enforced and cg_mem is not None:
        return cg_mem
    limits = [v for v in (parse_mem(os.environ.get("FRAMAC_JOB_MEM_MB")), cg_mem) if v]
    return min(limits) if limits else None


def wp_parallelism(budget: Budget | None = None) -> int:
    """Concurrent provers (-wp-par): bounded by CPUs and by memory at the fixed -wp-memlimit."""
    b = budget or _facade_attr("job_budget", job_budget)()
    by_mem = (b.mem_mb - FRAMAC_KERNEL_RESERVE_MB) // WP_MEMLIMIT_MB
    return max(1, min(b.cpus, by_mem))


def fuzz_workers(budget: Budget | None = None) -> int:
    """LibFuzzer workers: bounded by CPUs and by memory at the fixed -rss_limit_mb."""
    b = budget or _facade_attr("job_budget", job_budget)()
    by_mem = (b.mem_mb - FUZZ_WORKER_OVERHEAD_MB) // int(FUZZ_RSS_LIMIT_MB * 1.25)
    return max(1, min(b.cpus, by_mem))


def fuzz_worker_mem_mb(peak_rss_mb: float | None = None) -> int:
    """Per-worker memory reservation (MiB) from measured libFuzzer peak RSS (P7b)."""
    if peak_rss_mb is None or peak_rss_mb <= 0:
        return int(FUZZ_RSS_LIMIT_MB * 1.25)
    return max(FUZZ_RSS_WORKER_FLOOR_MB, int(math.ceil(FUZZ_RSS_SAFETY_MARGIN * float(peak_rss_mb))))


def fuzz_workers_from_rss(
    budget: Budget | None = None,
    peak_rss_mb: float | None = None,
    cushion_mb: int = FUZZ_SPIKE_CUSHION_MB,
) -> int:
    """
    LibFuzzer workers sized from measured per-worker peak RSS plus a container spike cushion (P7b/P7c).
    Reserves max(512 MiB, ceil(1.5 * peak_rss_mb)) per worker (or the unmeasured 2560 MiB/worker
    fallback when peak_rss_mb is None or <= 0), keeping FUZZ_WORKER_OVERHEAD_MB + cushion_mb
    unallocated so a single worker spiking toward -rss_limit_mb=2048 stays within container memory.max.
    """
    b = budget or _facade_attr("job_budget", job_budget)()
    per_worker = fuzz_worker_mem_mb(peak_rss_mb)
    cushion = max(0, int(cushion_mb))
    usable = b.mem_mb - FUZZ_WORKER_OVERHEAD_MB - cushion
    by_mem = usable // per_worker
    return max(1, min(b.cpus, by_mem))


_OFF_VALUES = frozenset({"off", "0", "false", "no"})


def fuzz_explore_judge_enabled(env: Mapping[str, str] | None = None) -> bool:
    """True unless FRAMAC_FUZZ_EXPLORE_JUDGE is explicitly off/0/false/no (default on)."""
    src = os.environ if env is None else env
    raw = (src.get("FRAMAC_FUZZ_EXPLORE_JUDGE") or "").strip().lower()
    return raw not in _OFF_VALUES


def pool_budget() -> Budget:
    """The whole pipeline pool: FRAMAC_POOL_* (set by the host broker) when present, else run-metadata.json's pool, else the probe."""
    cpus, mem = _env_int("FRAMAC_POOL_CPUS"), parse_mem(os.environ.get("FRAMAC_POOL_MEM_MB"))
    if cpus and mem:
        return Budget(cpus=cpus, mem_mb=mem, source="pool-env")
    if _facade_attr("in_container", in_container)():
        meta_path = Path("run-metadata.json")
        if meta_path.is_file():
            with contextlib.suppress(Exception):
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                meta_pool = ((meta.get("resources") or {}).get("pool") or {}) if isinstance(meta, dict) else {}
                mc = int(meta_pool.get("cpus") or 0)
                mm = int(meta_pool.get("mem_mb") or 0)
                if mc > 0 and mm > 0:
                    return Budget(cpus=cpus or mc, mem_mb=mem or mm, source="run-metadata-pool")
    own = probe(scope="container" if _facade_attr("in_container", in_container)() else "host").budget()
    return Budget(cpus=cpus or own.cpus, mem_mb=mem or own.mem_mb, source=f"pool-from-{own.source}")


def _cpu_bounds(min_cpus: int, max_cpus: int | None, pool_cpus: float, alone: bool = False) -> tuple[int, int]:
    """(lo, hi) CPUs for one grant: hi = min(max or pool, pool if alone else max(min, pool // 2)); both clamped to the pool."""
    pool_i = max(1, int(math.floor(pool_cpus + 1e-9)))
    lo = max(1, min(int(min_cpus), pool_i))
    if alone:
        hi = min(max_cpus if max_cpus else pool_i, pool_i)
    else:
        hi = min(max_cpus if max_cpus else pool_i, max(lo, pool_i // 2))
    return lo, max(lo, hi)


def nominal_grant(cls: JobClass, pool: Budget) -> dict:
    """What the broker grants one job of this class on an idle pool (the elastic formula, memory-fitted)."""
    alone = cls.name == "wp"
    max_c = cls.max_cpus
    if pool.cpus >= 32:
        if cls.name == "wp":
            max_c = 16
        elif cls.name == "guardrail":
            max_c = 4
    lo, hi = _cpu_bounds(cls.min_cpus, max_c, pool.cpus, alone=alone)
    cpus = hi if cls.gated else lo
    while cpus > lo and cls.mem_base_mb + cls.mem_per_cpu_mb * cpus > pool.mem_mb:
        cpus -= 1
    return {"cpus": cpus, "mem_mb": cls.mem_base_mb + cls.mem_per_cpu_mb * cpus}


def recommend(max_agents: int | None = None, pool: Budget | None = None) -> dict:
    """
    Sizing hints for skills, Make and the scheduler, recomputed from the current pool. `make_jobs`
    is the -j of a make that has the whole pool; inside a leased container, size from job_budget().
    """
    warnings: list[str] = []
    if pool is None:
        p = pool_budget()
        with contextlib.suppress(Exception):
            warnings = list(
                probe(scope="container" if _facade_attr("in_container", in_container)() else "host").warnings
            )
    else:
        p = pool
    wp = CLASSES["wp"]
    wp_cpus = max(1, min(WP_NOMINAL_CPUS, p.cpus))
    wp_mem = wp.mem_base_mb + wp.mem_per_cpu_mb * wp_cpus
    duty = 4.0 if p.cpus >= 16 else AGENT_DUTY
    by_cpu = math.floor(p.cpus * duty / wp_cpus)
    by_mem = math.floor(p.mem_mb * AGENT_DUTY / max(1, wp_mem))
    default_cap = 64 if p.cpus >= 64 else (32 if p.cpus >= 32 else DEFAULT_MAX_AGENTS)
    cap = max_agents or _env_int("FRAMAC_MAX_AGENTS") or default_cap
    agents = max(1, min(by_cpu, by_mem, cap))
    return {
        "pool": asdict(p),
        "make_jobs": max(1, p.cpus),
        "max_agents": agents,
        "classes": {name: nominal_grant(cls, p) for name, cls in CLASSES.items()},
        "fixed_limits": {"wp_memlimit_mb": WP_MEMLIMIT_MB, "fuzz_rss_limit_mb": FUZZ_RSS_LIMIT_MB},
        "warnings": warnings,
    }


_CLASS_PATTERNS: tuple[tuple[str, str], ...] = (
    # Phase 0 steps that run the target's own build or programs in the build image: target code, sized
    # like a phase (the capture's build, the seed recording's tests or executables, CodeQL's traced build).
    (r"build_capture\.py\s+(?:[^\s;&|]+\s+)*?run(?:\s|$)", "phase-dynamic"),
    (r"seed_harvest\.py\s+(?:[^\s;&|]+\s+)*?record(?:\s|$)", "phase-dynamic"),
    (r"codeql_trust\.py\s+(?:[^\s;&|]+\s+)*?run(?:\s|$)", "phase-dynamic"),
    (r"run_wp_function\.py", "wp"),
    # Houdini rounds of WP plus E-ACSL builds and corpus replays: sized like the guardrail, not `light`.
    (r"loop_seeds\.py", "guardrail"),
    (r"run_eva_slice\.py", "eva"),
    (r"eva_tuning\.py", "eva"),
    (r"function_facts\.py", "eva"),
    (r"run_eacsl_fuzz\.py\s+(?:\S+\s+)*?campaign(?:\s|$)", "fuzz"),
    (r"run_eacsl_fuzz\.py\s+(?:\S+\s+)*?guardrail(?:\s|$)", "guardrail"),
    (r"run_eacsl_fuzz\.py\s+(?:\S+\s+)*?(?:replay(?:-candidates)?|coverage)(?:\s|$)", "replay"),
    (r"run_eacsl_fuzz\.py\s+(?:\S+\s+)*?selftest(?:\s|$)", "selftest"),
    (r"run_eacsl_fuzz\.py\s+(?:\S+\s+)*?build(?:\s|$)", "build"),
    (r"pipeline_make\.py\s+(?:\S+\s+)*?sweep(?:\s|$)", "phase-static"),
    # build-check runs `run build` (E-ACSL instrumentation of whole modules), so it is sized like it.
    (r"pipeline_make\.py\s+(?:\S+\s+)*?build-check(?:\s|$)", "phase-static"),
    # The Phase 0 model runs its unit parses in parallel, each under a `parse` lease.
    (r"phase0_model\.py\s+(?:\S+\s+)*?run(?:\s|$)", "phase-static"),
    (r"phase0_model\.py\s+(?:\S+\s+)*?selftest(?:\s|$)", "parse"),
    (r"build_callgraph_dag\.py\b", "eva"),
    (r"extract_references\.py\b", "build"),
    # The target's own build under the sandbox (bear -- make, cmake, ninja ...): target code, sized like a phase.
    # Must appear before compiler patterns so sandboxed target builds are not downgraded to "build".
    (
        r"sandbox_exec\.py\s+run\b[^;&|]*?\s--\s+(?:\S*/)?(?:bear|make|gmake|cmake|ninja|meson|scons|configure)\b",
        "phase-dynamic",
    ),
    (r"sandbox_exec\.py\s+run\b", "replay"),
    (r"(?:^|[\s;&|(/])e-acsl-gcc(?:\.sh)?(?:\s|$)", "build"),
    (r"(?:^|[\s;&|(/])(?:clang|gcc)\b[^;&|]*-fsanitize=[^\s;&|]*fuzzer", "build"),
    (r"workspace_overlay\.py\s+merge-(?:agent|batch)\b", "verify"),
    (r"wp_scheduler\.py\s+(?:step|complete|merge-pending)\b", "verify"),
    # `next --prepare` loads Eva reports and prepares agent overlays/briefs in parallel like `step --prepare`.
    (r"wp_scheduler\.py\s+next\b[^\n;|&]*\s--prepare(?![\w-])", "verify"),
    # A direct Frama-C call (parse or annotation check): one single-threaded kernel, like Eva.
    (r"(?:^|[\s;&|(/])frama-c(?:\s|$)", "eva"),
)
# `minimize` replays crash inputs under cvise, so it runs target code like `replay`. `wp-replay`
# re-proves carried-forward contracts through the parent merge, whose guardrail runs the target's
# code; `wp-queue` depends on it in pipeline.mk.
_DYNAMIC_MAKE_TARGETS = frozenset({"selftest", "fuzz", "coverage", "replay", "minimize", "wp-replay", "wp-queue"})
# Per-module targets that run target code (fuzz-<mod>, module-<mod>, ...); build-<mod>/eva-<mod> stay static.
_DYNAMIC_MAKE_PREFIXES = ("module-", "fuzz-", "coverage-", "replay-", "selftest-")
_STATIC_MAKE_PREFIXES = ("build-", "eva-", "facts-", "flamegraph-")


def _is_static_make_target(target: str) -> bool:
    try:
        from pipeline_make import STAGE_OF_TARGET
    except ImportError:  # pragma: no cover
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from pipeline_make import STAGE_OF_TARGET

    if target in STAGE_OF_TARGET:
        return target not in _DYNAMIC_MAKE_TARGETS and not target.startswith(_DYNAMIC_MAKE_PREFIXES)
    return any(target.startswith(p) and bool(target[len(p) :]) for p in _STATIC_MAKE_PREFIXES)


_MAKE_VALUE_OPTIONS = frozenset({"--jobs", "-j"})
_PIPELINE_SCRIPTS = "/opt/framac-pipeline/scripts"
_SCRIPT_VAR_RE = re.compile(r"(?<![A-Za-z0-9_])(?:\$S|\$\{S\})(?=/|\s|$)")


def expand_script_var(cmd: str) -> str:
    """Replace `$S` or `${S}` script-path shorthand with `/opt/framac-pipeline/scripts`."""
    return _SCRIPT_VAR_RE.sub(_PIPELINE_SCRIPTS, cmd or "")


def _make_targets(args: str) -> list[str]:
    """Targets of `pipeline_make.py run [--jobs N] <targets...>`: option tokens and their values dropped."""
    targets: list[str] = []
    skip_value = False
    for token in args.split():
        if skip_value:
            skip_value = False
            if token.isdigit():
                continue
        if token in _MAKE_VALUE_OPTIONS:
            skip_value = True
        elif not token.startswith("-"):
            targets.append(token)
    return targets


def _match_class_patterns(text: str) -> str | None:
    text = expand_script_var(text or "")
    m = re.search(r"pipeline_make\.py(?:\s+--run-dir(?:\s+\S+|=\S+))?\s+run\s+(?P<targets>[^;&|\n]*)", text)
    if m:
        targets = _make_targets(m.group("targets"))
        dynamic = any(t in _DYNAMIC_MAKE_TARGETS or t.startswith(_DYNAMIC_MAKE_PREFIXES) for t in targets)
        return "phase-dynamic" if dynamic else "phase-static"
    for pattern, name in _CLASS_PATTERNS:
        if re.search(pattern, text):
            return name
    return None


def _unwrap_command(cmd: str) -> str:
    text = (cmd or "").strip()
    for _ in range(5):
        m_entry = re.search(r"(?:^|[\s;&|(/])container_entry\.sh(?:\s+-[^\s]+)*\s+(.*)$", text)
        if m_entry:
            inner = m_entry.group(1).strip()
            if (inner.startswith('"') and inner.endswith('"')) or (inner.startswith("'") and inner.endswith("'")):
                inner = inner[1:-1]
            text = inner.strip()
            continue

        m_sh = re.search(
            r"(?:^|[\s;&|(/])(?:bash|sh)\s+(?:-[a-zA-Z0-9_-]*c\s+)(?:'([^']*)'|\"((?:[^\"\\]|\\.)*)\")(?:\s|$)",
            text,
            re.DOTALL,
        )
        if m_sh:
            inner = m_sh.group(1) if m_sh.group(1) is not None else m_sh.group(2)
            text = inner.strip()
            continue

        m_sh_bare = re.search(r"(?:^|[\s;&|(/])(?:bash|sh)\s+(?:-[a-zA-Z0-9_-]*c\s+)(.*)$", text)
        if m_sh_bare:
            inner = m_sh_bare.group(1).strip()
            if (inner.startswith('"') and inner.endswith('"')) or (inner.startswith("'") and inner.endswith("'")):
                inner = inner[1:-1]
            text = inner.strip()
            continue

        break
    return text


_SHELL_SHEBANG_RE = re.compile(r"#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:ba|da)?sh(?:\s|$)")


def _extract_script_paths(cmd: str, base_dir: Path | str | None = None) -> list[tuple[Path, bool]]:
    """Path-like tokens of `cmd`, each with whether a `bash`/`sh` token names it as the script to run.

    Relative paths are resolved against `base_dir` first (the run directory), because a subagent
    often writes `agents/<id>/scratch/run_wp.sh` and invokes it from the host wrapper, whose own
    working directory is the pipeline checkout rather than the run directory.
    """
    paths: list[tuple[Path, bool]] = []
    token_lists: list[list[str]] = []
    try:
        token_lists.append(shlex.split(cmd, posix=(os.name != "nt")))
    except ValueError:
        pass
    token_lists.append(cmd.split())

    container_run_prefix = CONTAINER_RUN_DIR.as_posix().rstrip("/") + "/"

    def resolve(cand: str) -> Path:
        path = Path(cand)
        if base_dir:
            if cand.startswith(container_run_prefix) and not path.is_file():
                candidate = Path(base_dir) / cand[len(container_run_prefix) :]
                if candidate.is_file():
                    return candidate
            elif not path.is_absolute():
                candidate = Path(base_dir) / path
                if candidate.is_file():
                    return candidate
        return path

    seen: set[str] = set()
    for tokens in token_lists:
        for idx, tok in enumerate(tokens):
            clean_tok = tok.strip("\"'")
            if clean_tok in ("bash", "sh", "/bin/bash", "/bin/sh", "/usr/bin/bash", "/usr/bin/sh"):
                for next_tok in tokens[idx + 1 :]:
                    if not next_tok.startswith("-"):
                        cand = next_tok.strip("\"'")
                        if cand not in seen:
                            seen.add(cand)
                            paths.append((resolve(cand), True))
                        break
            elif (
                clean_tok.endswith(".sh")
                or clean_tok.startswith("./")
                or clean_tok.startswith("/")
                or "\\" in clean_tok
            ):
                if clean_tok not in seen:
                    seen.add(clean_tok)
                    paths.append((resolve(clean_tok), False))
    return paths


def infer_class(cmd: str, base_dir: Path | str | None = None) -> str:
    """Job class of a container command line (sizing only; never a security decision)."""
    unwrapped = _unwrap_command(cmd or "")
    matched = _match_class_patterns(unwrapped)
    if matched:
        return matched

    # Check if the command runs an on-disk shell script file. Other files are not scanned: a pipeline
    # script's own source, or a report passed as an argument, can mention commands it does not run.
    for p, run_by_shell in _extract_script_paths(unwrapped, base_dir=base_dir):
        try:
            if p.is_file():
                content = p.read_text(encoding="utf-8", errors="replace")[:65536]
                if not (run_by_shell or p.suffix == ".sh" or _SHELL_SHEBANG_RE.match(content)):
                    continue
                script_matched = _match_class_patterns(content)
                if script_matched:
                    return script_matched
        except OSError:
            pass

    return "light"


# Commands allowed to write the shared cross-run cache (exact token match; see cache_mount_mode).
CACHE_RW_ALLOWLIST: frozenset[tuple[str, ...]] = frozenset(
    {
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "build"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "build-check"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "eva"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "eva-tune"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "facts"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "wp-sweep"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "run", "ingest"),
        ("python3", f"{_PIPELINE_SCRIPTS}/pipeline_make.py", "ingest"),
        ("python3", f"{_PIPELINE_SCRIPTS}/cache.py", "gc"),
        ("python3", f"{_PIPELINE_SCRIPTS}/cache.py", "stats"),
    }
)


def is_known_static_command(cmd: str | None) -> bool:
    """
    True ONLY when `cmd` is known with certainty to run only static analysis, pure Python
    tooling, or compiler instrumentation without executing target binaries.
    Fails closed: any unrecognized command, shell expression, or sandboxed execution returns False.
    """
    if not cmd or not isinstance(cmd, str):
        return False
    text = expand_script_var(cmd.strip())
    if re.search(r"[;&|`$><\n\r]", text):
        return False
    # Any sandbox_exec.py run executes target code
    if "sandbox_exec.py" in text:
        return False
    # Strip python interpreter prefix if present
    clean = re.sub(r"^(?:/usr/bin/|/usr/local/bin/)?(?:python3?|pypy3?)\s+", "", text).strip()
    m = re.match(
        r"^/opt/framac-pipeline/scripts/pipeline_make\.py(?:\s+--run-dir(?:\s+\S+|=\S+))?\s+(?P<sub>gen|plan|params|ingest|sweep|build-check|run)(?:\s+(?P<targets>.*))?$",
        clean,
    )
    if m:
        sub = m.group("sub")
        if sub != "run":
            return True
        targets = _make_targets(m.group("targets") or "")
        if not targets:
            return False
        return all(_is_static_make_target(t) for t in targets)
    if "run_eacsl_fuzz.py" in clean:
        return bool(
            re.match(r"^/opt/framac-pipeline/scripts/run_eacsl_fuzz\.py\s+(?:\S+\s+)*?build(?:\s|$)", clean)
        ) and not any(sub in clean for sub in ("campaign", "guardrail", "replay", "selftest", "coverage"))
    static_tool_res = (
        r"^/opt/framac-pipeline/scripts/run_wp_function\.py\b",
        r"^/opt/framac-pipeline/scripts/run_eva_slice\.py\b",
        r"^/opt/framac-pipeline/scripts/eva_tuning\.py\b",
        r"^/opt/framac-pipeline/scripts/function_facts\.py\b",
        r"^/opt/framac-pipeline/scripts/build_callgraph_dag\.py\b",
        r"^/opt/framac-pipeline/scripts/extract_references\.py\b",
        r"^/opt/framac-pipeline/scripts/generate_harness\.py\b",
        r"^/opt/framac-pipeline/scripts/ledger\.py\b",
        r"^/opt/framac-pipeline/scripts/run_metadata\.py\b",
        r"^/opt/framac-pipeline/scripts/validate_artifacts\.py\b",
        r"^/opt/framac-pipeline/scripts/cache\.py\b",
        r"^/opt/framac-pipeline/scripts/generate_report\.py\b",
        r"^/opt/framac-pipeline/scripts/contract_negotiator\.py\b",
        r"^(?:/usr/bin/|/usr/local/bin/)?(?:e-acsl-gcc(?:\.sh)?|frama-c(?:-gui)?)(?:\s|$)",
    )
    return any(re.search(pat, clean) for pat in static_tool_res)


def cache_mount_mode(cmd: str, cache_rw_requested: bool, cache_dir: str | Path | None = None) -> str:
    """
    How the shared cache is mounted for `cmd`: 'rw' only when rw was requested AND the command
    is exactly an allowlisted trusted step (plain tokens, no shell syntax at all, after expanding
    `$S` / `${S}`); 'off' when the cache dir is 'off' or FRAMAC_CACHE=off; 'ro' otherwise. Class
    inference plays no part.
    """
    if cache_dir is not None and str(cache_dir).strip().lower() == "off":
        return "off"
    if (os.environ.get("FRAMAC_CACHE") or "").strip().lower() == "off":
        return "off"
    text = expand_script_var(cmd or "")
    if cache_rw_requested and tuple(text.split()) in CACHE_RW_ALLOWLIST:
        return "rw"
    return "ro"


# ---------------------------------------------------------------------------
# Resource history (state/resource-history/<class>/<ts>-<rand>.json)
# ---------------------------------------------------------------------------

_HISTORY_KEEP = 50
_SHARED_HISTORY_SUBDIR = "resource-history"
_EVA_SHARD_KEY_RE = re.compile(r"^(?P<mod>[^:#]+):shard(?P<idx>\d+)(?::(?P<rung>[^:#]+))?$")
_EVA_SHARD_DIR = Path("workspace") / "reports" / "eva-shards"
_EVA_HARNESS_DIR = Path("workspace") / "harnesses"


def _parse_eva_shard_key(key: str | None) -> tuple[str, int, str | None] | None:
    """Parse `<module>:shard<N>[:<rung>]` into `(module, index, rung)`, or None."""
    if not key:
        return None
    m = _EVA_SHARD_KEY_RE.fullmatch(key)
    if m is None:
        return None
    return m.group("mod"), int(m.group("idx")), m.group("rung")


def _eva_harness_digest(run_dir: Path, module: str | None) -> str | None:
    """Current harness digest for `module` (`phase0_gates.harness_digest(..., ignore_exempt=True)`), or None."""
    if not module:
        return None
    with contextlib.suppress(Exception):
        import phase0_gates

        return phase0_gates.harness_digest(run_dir, module, ignore_exempt=True)
    return None


def _eva_harness_mtime(run_dir: Path, module: str | None) -> float | None:
    """Modification time of `harness_<module>.c` (else `.json`), or None when missing."""
    if not module:
        return None
    for suffix in (".c", ".json"):
        path = run_dir / _EVA_HARNESS_DIR / f"harness_{module}{suffix}"
        with contextlib.suppress(OSError):
            if path.is_file():
                return path.stat().st_mtime
    return None


def _load_eva_shard_plan(run_dir: Path, module: str | None) -> tuple[dict | None, float | None]:
    """Load `(plan_dict, mtime)` from `workspace/reports/eva-shards/<module>/plan.json`, else `(None, None)`."""
    if not module:
        return None, None
    path = run_dir / _EVA_SHARD_DIR / module / "plan.json"
    data = _load_json(path, max_bytes=16 << 20)
    if not isinstance(data, dict):
        return None, None
    mtime: float | None = None
    with contextlib.suppress(OSError):
        mtime = path.stat().st_mtime
    return data, mtime


def _eva_shard_plan_digest(plan: dict | None) -> str | None:
    """Matches `eva_shards.plan_digest(plan)`: sha256[:16] of the compact JSON shard list."""
    if not isinstance(plan, dict) or not isinstance(plan.get("shards"), list):
        return None
    return hashlib.sha256(json.dumps(plan["shards"], separators=(",", ":")).encode()).hexdigest()[:16]


def _eva_shard_share(plan: dict | None, index: int) -> float | None:
    """
    Fraction of the module's Eva work represented by shard `index` in `plan.json` (in [0, 1]),
    or None when `plan` is missing/malformed or `index` is out of range.
    Prefers `predicted_shard_s[index] / sum(predicted_shard_s)` so skewed dominant-case shards keep
    their proportional memory; falls back to `len(shards[index]) / case_count` for legacy plans.
    """
    if not isinstance(plan, dict):
        return None
    shards = plan.get("shards")
    if not isinstance(shards, list) or not (0 <= index < len(shards)):
        return None
    shard = shards[index]
    if not isinstance(shard, list):
        return None
    pred = plan.get("predicted_shard_s")
    if isinstance(pred, list) and len(pred) == len(shards):
        vals: list[float] = []
        valid = True
        for x in pred:
            if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x) or x < 0:
                valid = False
                break
            vals.append(float(x))
        total_pred = sum(vals)
        if valid and total_pred > 0:
            return min(1.0, max(0.0, vals[index] / total_pred))
    raw_count = plan.get("case_count")
    total_cases = (
        raw_count
        if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count > 0
        else sum(len(s) for s in shards if isinstance(s, list))
    )
    if total_cases <= 0:
        return None
    return min(1.0, max(0.0, len(shard) / total_cases))


def _enrich_eva_record(run_dir: Path, record: dict) -> dict:
    """Attach `harness_digest` (and `shard_plan_digest` for shard keys) to Eva history records when absent."""
    if record.get("class") != "eva":
        return record
    key = record.get("key")
    if not isinstance(key, str) or not key:
        return record
    mod = key.split(":", 1)[0]
    out: dict[str, Any] | None = None
    if "harness_digest" not in record:
        hdig = _eva_harness_digest(run_dir, mod)
        if hdig is not None:
            out = dict(record)
            out["harness_digest"] = hdig
    if "shard_plan_digest" not in record and _parse_eva_shard_key(key) is not None:
        plan, _ = _load_eva_shard_plan(run_dir, mod)
        pdig = _eva_shard_plan_digest(plan)
        if pdig is not None:
            out = dict(record) if out is None else out
            out["shard_plan_digest"] = pdig
    return out if out is not None else record


def _prune_history_dir(d: Path) -> None:
    keep = _facade_attr("_HISTORY_KEEP", _HISTORY_KEEP)
    with contextlib.suppress(OSError):
        names = sorted(n for n in os.listdir(d) if n.endswith(".json"))
        for name in names[: max(0, len(names) - keep)]:
            _unlink(d / name)


def _shared_history_dirs(cls: str, cache_dir: Path | str | None = None) -> list[Path]:
    """Shared cross-run resource-history directories for `cls`, when enabled."""
    if (os.environ.get("FRAMAC_CACHE") or "").strip().lower() == "off":
        return []
    shared = str(cache_dir or os.environ.get("FRAMAC_SHARED_CACHE_DIR") or "").strip()
    if not shared or shared.lower() == "off":
        return []
    sp = Path(shared)
    if not sp.is_dir():
        return []
    return [sp / _SHARED_HISTORY_SUBDIR / cls]


def write_history(run_dir: Path | str, record: dict) -> Path | None:
    """
    Store one usage record of a known class under the run dir (and mirror into the shared
    store when `FRAMAC_CACHE_MODE=rw`); returns the run-dir path.
    """
    cls = record.get("class")
    if cls not in CLASSES:
        return None
    run_p = Path(run_dir)
    stored = _enrich_eva_record(run_p, record)
    d = run_p / HISTORY_DIR / str(cls)
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    fname = f"{stamp}-{secrets.token_hex(4)}.json"
    path = d / fname
    _write_json(path, stored)
    _prune_history_dir(d)
    if cls != "light" and (os.environ.get("FRAMAC_CACHE_MODE") or "").strip().lower() == "rw":
        for sd in _shared_history_dirs(str(cls)):
            with contextlib.suppress(OSError):
                sd.mkdir(parents=True, exist_ok=True)
                _write_json(sd / fname, stored)
                _prune_history_dir(sd)
    return path


def _history_record_value(rec: dict) -> float | None:
    peak = rec.get("peak_mb")
    if isinstance(peak, bool) or not isinstance(peak, (int, float)) or peak <= 0:
        return None
    return float(peak) * (2.0 if rec.get("oom_killed") else 1.25)


def _is_peer_eva_shard(plan: dict | None, idx: int, other_idx: int, share: float | None) -> bool:
    """
    Whether `other_idx` is a comparable peer of shard `idx` within the same shard plan.
    Balanced shards (all within 2x of each other's predicted share) share peaks; heavily skewed
    outliers (e.g. a 95% dominant case vs 1% light shards) do not contaminate each other.
    """
    if idx == other_idx:
        return False
    if share is None:
        return True
    other_share = _eva_shard_share(plan, other_idx)
    if other_share is None:
        return True
    if share <= 0.0 and other_share <= 0.0:
        return True
    if share <= 0.0 or other_share <= 0.0:
        return False
    return 0.5 * share <= other_share <= 2.0 * share


def _eva_history_estimate(
    run_dir: Path,
    key: str | None,
    loaded_entries: list[tuple[dict, bool, float | None]],
    last: int,
) -> int | None:
    """
    Eva-specific history lookup:
    - Prefers records matching the module's current `harness_digest` (falling back to the newest
      prior-harness group rather than the max across all runs when the harness changed).
    - For `<mod>:shard<N>` keys:
      1. Exact shard match under the current `shard_plan_digest`.
      2. Completed or OOM-killed peer sibling shards under the same `shard_plan_digest` (so once the
         first shard of a plan finishes, the remaining shards size from its real measured peak).
      3. Unsharded module fallback scaled by `max(EVA_SHARD_MEM_FLOOR_SHARE, share)` from
         `workspace/reports/eva-shards/<mod>/plan.json` (retaining a fixed program-overhead floor so
         shards never under-lease at 1/k while still never inheriting an unscaled whole-module peak).
    - Excludes shard records when non-shard Eva keys (`<mod>:<rung>`) fall back to module prefix.
    """
    mod = key.split(":", 1)[0] if key else None
    shard_info = _parse_eva_shard_key(key)
    current_harness = _eva_harness_digest(run_dir, mod)
    harness_mtime = _eva_harness_mtime(run_dir, mod) if current_harness is not None else None

    def _is_current_harness(rec: dict, is_local: bool, mtime: float | None) -> bool:
        if current_harness is None:
            return True
        rec_h = rec.get("harness_digest")
        if isinstance(rec_h, str) and rec_h:
            return rec_h == current_harness
        if not is_local:
            return False
        if harness_mtime is not None and mtime is not None:
            return mtime >= harness_mtime - 1e-3
        return True

    def _extract_split(
        match_fn: Callable[[str | None], bool],
        *,
        plan_filter: Callable[[dict, bool, float | None], bool] | None = None,
    ) -> tuple[float | None, float | None]:
        current_vals: list[float] = []
        stale_items: list[tuple[dict, float]] = []
        for rec, is_local, mtime in loaded_entries:
            rec_key = rec.get("key") or None
            if not match_fn(rec_key):
                continue
            if plan_filter is not None and not plan_filter(rec, is_local, mtime):
                continue
            val = _history_record_value(rec)
            if val is None:
                continue
            if _is_current_harness(rec, is_local, mtime):
                if len(current_vals) < last:
                    current_vals.append(val)
            else:
                stale_items.append((rec, val))
        cur_est = max(current_vals) if current_vals else None
        stale_est: float | None = None
        if stale_items:
            newest_rec, newest_val = stale_items[0]
            newest_h = newest_rec.get("harness_digest")
            if isinstance(newest_h, str) and newest_h:
                group = [v for r, v in stale_items if r.get("harness_digest") == newest_h][:last]
                stale_est = max(group) if group else newest_val
            else:
                stale_est = newest_val
        return cur_est, stale_est

    if shard_info is not None:
        s_mod, s_idx, s_rung = shard_info
        plan, plan_mtime = _load_eva_shard_plan(run_dir, s_mod)
        current_plan_digest = _eva_shard_plan_digest(plan)
        share = _eva_shard_share(plan, s_idx)

        def _matches_current_plan(rec: dict, is_local: bool, mtime: float | None) -> bool:
            if current_plan_digest is None:
                return True
            rec_p = rec.get("shard_plan_digest")
            if isinstance(rec_p, str) and rec_p:
                return rec_p == current_plan_digest
            if not is_local:
                return False
            if plan_mtime is not None and mtime is not None:
                return mtime >= plan_mtime - 1e-3
            return True

        def _usable_shard_record(rec: dict, is_local: bool, mtime: float | None) -> bool:
            if not _matches_current_plan(rec, is_local, mtime):
                return False
            # Ignore fast non-OOM aborts so a 100 MiB crash never under-sizes this shard or its peers.
            return rec.get("rc") in (None, 0) or bool(rec.get("oom_killed"))

        cur, stale = _extract_split(lambda rk: rk == key, plan_filter=_usable_shard_record)
        if cur is not None:
            return int(math.ceil(cur))
        if s_rung is not None:
            base_key = f"{s_mod}:shard{s_idx}"
            base_cur, base_stale = _extract_split(lambda rk: rk == base_key, plan_filter=_usable_shard_record)
            if base_cur is not None:
                return int(math.ceil(base_cur))
            if stale is None:
                stale = base_stale

        # Tier 2: completed (or OOM-killed) peer sibling shards of the same shard plan.
        sib_cur: float | None = None
        sib_stale: float | None = None
        if current_plan_digest is not None:

            def _is_peer_sibling_key(rk: str | None) -> bool:
                parsed = _parse_eva_shard_key(rk)
                if parsed is None:
                    return False
                p_mod, p_idx, p_rung = parsed
                if p_mod != s_mod or p_rung not in (None, s_rung):
                    return False
                return _is_peer_eva_shard(plan, s_idx, p_idx, share)

            sib_cur, sib_stale = _extract_split(_is_peer_sibling_key, plan_filter=_usable_shard_record)
            if sib_cur is not None:
                return int(math.ceil(sib_cur))

        # Tier 3: unsharded module fallback with fixed-overhead floor `EVA_SHARD_MEM_FLOOR_SHARE`.
        eff_share = max(EVA_SHARD_MEM_FLOOR_SHARE, share if share is not None else 0.0)

        def _is_unsharded(rk: str | None) -> bool:
            return bool(rk and (rk == s_mod or (rk.startswith(f"{s_mod}:") and _parse_eva_shard_key(rk) is None)))

        un_cur, un_stale = _extract_split(_is_unsharded)
        if un_cur is not None:
            return int(math.ceil(un_cur * eff_share))
        if stale is not None:
            return int(math.ceil(stale))
        if sib_stale is not None:
            return int(math.ceil(sib_stale))
        if un_stale is not None:
            return int(math.ceil(un_stale * eff_share))
        return None

    # Non-shard Eva key (`<mod>` or `<mod>:<rung>`): Tier 1 exact -> Tier 2 TU -> Tier 3 non-shard module.
    cur, stale = _extract_split(lambda rk: rk == (key or None))
    if cur is not None:
        return int(math.ceil(cur))

    tu_cur: float | None = None
    tu_stale: float | None = None
    if key and "#" in key:
        tu_prefix = key.split("#", 1)[0]
        tu_cur, tu_stale = _extract_split(lambda rk: bool(rk and (rk == tu_prefix or rk.startswith(f"{tu_prefix}#"))))
        if tu_cur is not None:
            return int(math.ceil(tu_cur))

    mod_cur: float | None = None
    mod_stale: float | None = None
    if key and ":" in key and mod:
        mod_cur, mod_stale = _extract_split(
            lambda rk: bool(rk and (rk == mod or (rk.startswith(f"{mod}:") and _parse_eva_shard_key(rk) is None)))
        )
        if mod_cur is not None:
            return int(math.ceil(mod_cur))

    for fallback in (stale, tu_stale, mod_stale):
        if fallback is not None:
            return int(math.ceil(fallback))
    return None


def history_estimate(
    run_dir: Path | str | None,
    cls: str,
    key: str | None = None,
    last: int = 5,
    cache_dir: Path | str | None = None,
) -> int | None:
    """Memory (MiB) the history suggests: 1.25 x the max of the last `last` peaks (2 x after an OOM kill)."""
    if run_dir is None or cls not in CLASSES:
        return None
    run_p = Path(run_dir)
    dirs = [(True, run_p / HISTORY_DIR / cls), *((False, d) for d in _shared_history_dirs(cls, cache_dir=cache_dir))]
    candidates: list[tuple[str, Path, bool]] = []
    seen_names: set[str] = set()
    for is_local, d in dirs:
        try:
            names = [n for n in os.listdir(d) if n.endswith(".json")]
        except OSError:
            continue
        for n in names:
            if n not in seen_names:
                seen_names.add(n)
                candidates.append((n, d / n, is_local))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    loaded_entries: list[tuple[dict, bool, float | None]] = []
    for _, path, is_local in candidates[:64]:
        rec = _load_json(path, max_bytes=64 * 1024)
        if isinstance(rec, dict):
            mtime: float | None = None
            if cls == "eva" and is_local and ("harness_digest" not in rec or "shard_plan_digest" not in rec):
                with contextlib.suppress(OSError):
                    mtime = path.stat().st_mtime
            loaded_entries.append((rec, is_local, mtime))

    if cls == "eva":
        return _eva_history_estimate(run_p, key, loaded_entries, last)

    def _extract_values(match_fn: Callable[[str | None], bool]) -> list[float]:
        vals: list[float] = []
        for rec, _, _ in loaded_entries:
            rec_key = rec.get("key") or None
            if not match_fn(rec_key):
                continue
            val = _history_record_value(rec)
            if val is None:
                continue
            vals.append(val)
            if len(vals) >= last:
                break
        return vals

    # Tier 1: exact match
    values = _extract_values(lambda rk: rk == (key or None))
    if values:
        return int(math.ceil(max(values)))

    # Tier 2 (TU prefix): If no exact match and '#' in key
    if key and "#" in key:
        tu_prefix = key.split("#", 1)[0]
        values = _extract_values(lambda rk: bool(rk and (rk == tu_prefix or rk.startswith(f"{tu_prefix}#"))))
        if values:
            return int(math.ceil(max(values)))

    # Tier 3 (Module prefix): If no match and ':' in key
    if key and ":" in key:
        mod_prefix = key.split(":", 1)[0]
        values = _extract_values(lambda rk: bool(rk and (rk == mod_prefix or rk.startswith(f"{mod_prefix}:"))))
        if values:
            return int(math.ceil(max(values)))

    return None


def history_run_dir() -> Path | None:
    """
    The run dir whose state/resource-history/ a `run` job reads and writes: the cwd when it is a run
    dir (Make recipes), else the container's run dir (/framac-run). A Phase 0 parse lease runs with
    the scratch tree as its cwd, and its record must still reach the run (nginx run-3 had none).
    """
    for d in (Path.cwd(), _facade_attr("CONTAINER_RUN_DIR", CONTAINER_RUN_DIR)):
        with contextlib.suppress(OSError):
            if (d / "run-metadata.json").is_file():
                return d
    return None


# Floor of every `build` lease (a first build has no history; a short aborted attempt records a tiny
# peak): sized from Phase 0's measured parse of the link unit(s) its sources come from. nginx run-3: the parse of the 165-file unit peaked at 10471 MiB (the
# model container's record); two E-ACSL builds of 163 and 161 of those files, admitted at the class's
# 2048 MiB, held 8.76 and 8.39 GB each when the 17 GiB container's OOM killer struck. An E-ACSL build
# parses the same files again before instrumenting them, so the parse peak scaled by the share of the
# unit's sources compiled is the measured base; EACSL_BUILD_MARGIN is history_estimate's margin over a
# measured peak (the observed 8.4-8.8 GB were still growing when killed, so they are lower bounds).
PHASE0_MODEL = Path("workspace") / "reports" / "phase0_model.json"
WORK_TREE_PREFIX = "workspace/work/"
SCRATCH_WORK_PREFIX = "/scratch/work/"
EACSL_BUILD_MARGIN = 1.25
MODEL_RECORD_WINDOW_S = 120.0  # the model container records on exit: run-3's landed 1.1 s after the model ended
_MODEL_MAX_BYTES = 512 << 20
_SHELL_DELIMS = frozenset({";", "&&", "||", "|", "&", ">", ">>", "<"})


def command_sources(cmd: list[str]) -> list[str]:
    """The files after `--sources` (run_eacsl_fuzz.py build/guardrail), up to the next option."""
    out: list[str] = []
    for i, arg in enumerate(cmd):
        if arg == "--sources":
            for item in cmd[i + 1 :]:
                if item.startswith("-") or item in _SHELL_DELIMS or any(c in item for c in (";", "|", "&")):
                    break
                out.append(item)
    return out


def _command_sources_argv(cmd: str, base_dir: Path | str | None = None) -> list[str]:
    """
    Tokenize a shell command (or an on-disk shell script it runs) to extract `--sources` for
    Phase 0 memory sizing (`first_build_estimate`).
    """
    unwrapped = _unwrap_command(cmd or "")
    for candidate_text in _iter_command_texts(unwrapped, base_dir=base_dir):
        flat = re.sub(r"\\\r?\n", " ", candidate_text)
        try:
            tokens = shlex.split(flat, posix=True)
        except ValueError:
            tokens = flat.split()
        if command_sources(tokens):
            return tokens
    return []


def _iter_command_texts(unwrapped: str, base_dir: Path | str | None = None) -> Iterator[str]:
    yield unwrapped
    for p, run_by_shell in _extract_script_paths(unwrapped, base_dir=base_dir):
        try:
            if p.is_file():
                content = p.read_text(encoding="utf-8", errors="replace")[:65536]
                if run_by_shell or p.suffix == ".sh" or _SHELL_SHEBANG_RE.match(content):
                    yield content
        except OSError:
            pass


def _tree_relative(path: str, tree: str | None) -> str:
    p = path.replace("\\", "/")
    if WORK_TREE_PREFIX in p:
        return p.rsplit(WORK_TREE_PREFIX, 1)[1]
    if SCRATCH_WORK_PREFIX in p:
        return p.rsplit(SCRATCH_WORK_PREFIX, 1)[1]
    if p.startswith("scratch/work/"):
        return p[len("scratch/work/") :]
    if tree and p.startswith(tree.rstrip("/") + "/"):
        return p[len(tree.rstrip("/")) + 1 :]
    return p[2:] if p.startswith("./") else p


def _parse_ts(value: Any) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.timestamp()


def _model_container_peak(run_dir: Path, model: dict) -> tuple[int, str] | None:
    """
    Peak (MiB) of the container that built the Phase 0 model: its `phase-static` record (null key,
    container scope) is the first one written after the model ended (generated_at + seconds). Later
    containers, such as build-check itself, are other jobs and never count.
    """
    start, seconds = _parse_ts(model.get("generated_at")), model.get("seconds")
    if start is None or isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
        return None
    end = start + float(seconds)
    best: tuple[float, int, str] | None = None
    with contextlib.suppress(OSError):
        for path in (run_dir / HISTORY_DIR / "phase-static").glob("*.json"):
            rec = _load_json(path, max_bytes=64 * 1024)
            if not isinstance(rec, dict) or rec.get("scope") != "container":
                continue
            ts, peak = _parse_ts(rec.get("ts")), rec.get("peak_mb")
            if ts is None or isinstance(peak, bool) or not isinstance(peak, (int, float)) or peak <= 0:
                continue
            if end - 5.0 <= ts <= end + MODEL_RECORD_WINDOW_S and (best is None or ts < best[0]):
                best = (ts, int(peak), str(rec.get("ts")))
    return (best[1], best[2]) if best else None


def first_build_estimate(
    run_dir: Path | str | None, cmd: list[str], cache_dir: Path | str | None = None
) -> tuple[int, str] | None:
    """
    (MiB, basis) for a module's build (cmd_run takes the larger of it and the key's history), or None
    when Phase 0 measured nothing usable:
    EACSL_BUILD_MARGIN x sum over the model's parse jobs of (the job's parse peak x the share of its
    sources the build compiles). A job's parse peak comes from its own `parse` lease history
    (`p0-<job>`, already with history_estimate's margin), else from the model container's record, split
    across the parse jobs by their number of sources. Only admission changes, never the analysis.
    """
    if run_dir is None:
        return None
    run_dir = Path(run_dir)
    sources = command_sources(cmd)
    if not sources:
        return None
    model = _load_json(run_dir / PHASE0_MODEL, max_bytes=_MODEL_MAX_BYTES)
    if not isinstance(model, dict):
        return None
    jobs = [j for j in model.get("parse_jobs") or [] if isinstance(j, dict) and isinstance(j.get("sources"), list)]
    total = sum(len(j["sources"]) for j in jobs)
    if not total:
        return None
    tree = model.get("tree") if isinstance(model.get("tree"), str) else None
    wanted = {_tree_relative(s, tree) for s in sources}
    container: tuple[int, str] | None = None
    container_read = False  # the model container's record is looked up once, on demand
    estimate = 0.0
    basis: list[str] = []
    for job in jobs:
        job_sources = {str(s) for s in job["sources"]}
        overlap = len(wanted & job_sources)
        if not overlap:
            continue
        key = f"p0-{job.get('key')}"
        hist = history_estimate(run_dir, "parse", key, cache_dir=cache_dir)
        if hist is not None:
            estimate += hist * overlap / len(job_sources)
            basis.append(f"{overlap}/{len(job_sources)} of parse {key} ({hist} MiB from its history)")
            continue
        if not container_read:
            container, container_read = _model_container_peak(run_dir, model), True
        if container is None:
            continue
        peak = container[0] * len(job_sources) / total
        estimate += EACSL_BUILD_MARGIN * peak * overlap / len(job_sources)
        basis.append(
            f"{overlap}/{len(job_sources)} of parse job {job.get('key')} "
            f"({peak:.0f} of the model container's {container[0]} MiB peak at {container[1]})"
        )
    if estimate <= 0:
        return None
    return int(math.ceil(estimate)), "; ".join(basis)
