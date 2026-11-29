"""Container and host execution brokers, cache volumes, and prover budget coordination for resources.py."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from patterns import parse_mem
from resources_broker import (
    _MANAGED_FLAGS,
    CORE_ULIMIT_ARGS,
    Broker,
    FileLock,
    Lease,
    _cpuset_placer,
    _default_engine,
    _entry_runs_target_code,
    _norm_run_dir,
    build_engine_argv,
    new_lease_id,
    pin_plan,
)
from resources_probe import (
    _MIB,
    CLASSES,
    CONTAINER_CACHE_MOUNT,
    CONTAINER_RUN_DIR,
    DEFAULT_PIDS_LIMIT,
    EngineInfo,
    Pool,
    _env_float,
    _facade_attr,
    _fmt_cpus,
    _load_json,
    _orphan_killer,
    _probe_root,
    _say,
    _utc_now,
    _windows_remote_path,
    _write_json,
    cgroup_current_mem_mb,
    cgroup_stats,
    container_running,
    engine_info,
    fs_type,
    in_container,
    is_network_fs,
    orphan_grace_s,
    probe,
    selinux_enforcing,
)
from resources_sizing import (
    _command_sources_argv,
    _iter_command_texts,
    _unwrap_command,
    cache_mount_mode,
    first_build_estimate,
    history_estimate,
    history_run_dir,
    infer_class,
    is_known_static_command,
    job_budget,
    write_history,
)

# ---------------------------------------------------------------------------
# Container broker: `run` (sub-leases inside one container) and `record`
# ---------------------------------------------------------------------------


def container_broker_dir() -> Path:
    env = (os.environ.get("FRAMAC_BROKER_DIR") or "").strip()
    if env:
        return Path(env)
    return Path("/tmp/framac-broker") if os.name == "posix" else Path(tempfile.gettempdir()) / "framac-broker"


@contextlib.contextmanager
def _forward_signals(handler: Callable[[int], None]) -> Iterator[None]:
    previous: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            with contextlib.suppress(OSError, ValueError):
                previous[sig] = signal.signal(sig, lambda s, _f: handler(s))
    try:
        yield
    finally:
        for sig, old in previous.items():
            with contextlib.suppress(OSError, ValueError, TypeError):
                signal.signal(sig, old if old is not None else signal.SIG_DFL)


def _shell_rc(rc: int) -> int:
    return 128 - rc if rc < 0 else rc


def _run_child(cmd: list[str], env: dict[str, str]) -> tuple[int, int | None]:
    """Run `cmd`; (returncode, max RSS of its process tree in MiB when the OS reports it)."""
    try:
        proc = subprocess.Popen(cmd, env=env)
    except OSError as exc:
        _say(f"cannot start {cmd[0]!r}: {exc}")
        return 127, None

    def _forward(sig: int) -> None:
        with contextlib.suppress(OSError, ValueError):
            proc.send_signal(sig)

    with _forward_signals(_forward):
        if hasattr(os, "wait4"):
            try:
                _pid, status, usage = os.wait4(proc.pid, 0)
            except ChildProcessError:
                return (proc.returncode if proc.returncode is not None else 0), None
            rc = os.waitstatus_to_exitcode(status)
            proc.returncode = rc
            scale = 1024 if sys.platform.startswith("linux") else _MIB  # KiB on Linux, bytes on macOS
            return rc, (int(-(-usage.ru_maxrss // scale)) if usage.ru_maxrss else None)
        while True:
            try:
                return proc.wait(timeout=0.5), None
            except subprocess.TimeoutExpired:
                continue


def _file_sig(path: str | None) -> tuple[int, int, int] | None:
    if not path:
        return None
    try:
        st = os.stat(path)
    except OSError:
        return None
    return st.st_size, st.st_mtime_ns, st.st_ino


def _output_rc(rc: int, output: str | None, before: tuple[int, int, int] | None) -> int:
    """--output P: success when the command produced P (a stale, untouched P does not count)."""
    if output is None:
        return rc
    after = _file_sig(output)
    if after is not None and (before is None or after != before):
        return 0
    return rc


def oom_kills_during(before: dict, after: dict) -> int | None:
    """New oom_kill events in this container's cgroup between two cgroup_stats() reads (None: unknown)."""
    b, a = before.get("oom_kill"), after.get("oom_kill")
    if a is None or b is None:
        return None
    return max(0, int(a) - int(b))


def oom_evidence(
    rc: int,
    before: dict,
    after: dict,
    *,
    single: bool,
    peak_mb: int | None,
    lease_mb: int,
    gated: bool = True,
) -> str | None:
    """
    Why the cgroup's OOM kills during a job are charged to it, or None. The kill can hit a grandchild
    (E-ACSL's Frama-C under run_eacsl_fuzz.py), after which the job exits with its own code, so a
    kill is charged when the job was SIGKILLed itself (`sigkill`), when it held the only lease from
    grant to release (`alone`: nothing else of the broker ran), or when its own peak overran its
    lease (`overran_lease`: gated grants never exceed the pool, so only jobs above their grant can
    push the container over it; an ungated `light` lease is outside that sum, so it never qualifies).
    A job that stayed within its lease beside others is not charged: the kill may be a neighbour's,
    and its record keeps only `oom_kills_during`.
    """
    if not oom_kills_during(before, after):
        return None
    if rc in (-9, 137):
        return "sigkill"
    if single:
        return "alone"
    if gated and peak_mb is not None and peak_mb > lease_mb:
        return "overran_lease"
    return None


def retry_memory(lease: Lease, peak_mb: int | None) -> int:
    """Memory for the one retry of an OOM-killed job: max(2 x its lease, 1.25 x its peak), capped at the pool."""
    want = max(2 * lease.mem_mb, int(math.ceil(1.25 * peak_mb)) if peak_mb else 0)
    return min(want, lease.pool_mem_mb) if lease.pool_mem_mb > 0 else want


def _record_run_history(
    run_dir: Path | None,
    cls_name: str,
    key: str | None,
    lease: Lease,
    rc: int,
    oom: str | None,
    kills: int | None,
    peak: int | None,
    source: str | None,
    wall: float,
    attempt: int,
) -> None:
    if run_dir is None:
        return
    rec = {
        "class": cls_name,
        "key": key,
        "ts": _utc_now(),
        "rc": rc,
        "peak_mb": peak,
        "oom_killed": oom is not None,
        "oom_evidence": oom,
        "oom_kills_during": kills,
        "cpus": lease.cpus,
        "mem_mb": lease.mem_mb,
        "wall_seconds": round(wall, 3),
        "source": source,
        "scope": "job",
        "attempt": attempt,
    }
    with contextlib.suppress(OSError):
        write_history(run_dir, rec)


# ---------------------------------------------------------------------------
# Prover effort budget coordination (.prover_budget.json)
# ---------------------------------------------------------------------------

_CREDITED_LEASES_KEPT = 64
_PROVER_BUDGET_FILENAME = ".prover_budget.json"
_AGENT_SCRATCH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])agents[/\\]([A-Za-z0-9][A-Za-z0-9._-]*)[/\\]scratch(?=[/\\\s\"'=:,;)]|$)"
)
_RUN_WP_CMD_RE = re.compile(r"\brun_wp_function\.py\b")
_IGNORE_PROVER_BUDGET_RE = re.compile(r"(?:^|\s)--ignore-prover-budget(?:\s|$)")
_PARENT_ORCH_CMD_RE = re.compile(r"\b(?:wp_scheduler\.py|workspace_overlay\.py)\b")
_NON_WP_HEAVY_TOOL_RE = re.compile(
    r"\b(?:run_eacsl_fuzz\.py|run_eva_slice\.py|eva_tuning\.py|function_facts\.py|loop_seeds\.py|"
    r"pipeline_make\.py|sandbox_exec\.py|build_capture\.py|seed_harvest\.py|codeql_trust\.py|"
    r"phase0_model\.py|build_callgraph_dag\.py|workspace_overlay\.py|wp_scheduler\.py)\b"
    r"|(?:^|[\s;&|(/])e-acsl-gcc(?:\.sh)?(?:\s|$)"
)


def _strip_shell_comments(text: str) -> str:
    return "\n".join(line for line in (text or "").splitlines() if not line.lstrip().startswith("#"))


def _command_texts_for_budget(cmd: str | Sequence[str], run_dir: Path | str | None = None) -> list[str]:
    cmd_str = cmd if isinstance(cmd, str) else shlex.join(cmd)
    if not cmd_str.strip():
        return []
    unwrapped = _unwrap_command(cmd_str)
    return [_strip_shell_comments(t) for t in _iter_command_texts(unwrapped, base_dir=run_dir)]


def _scratch_budget_from_path_parts(path_text: str) -> Path | None:
    cand = path_text.strip("\"'")
    if not cand:
        return None
    if cand.startswith("-") and "=" in cand:
        cand = cand.split("=", 1)[1].strip("\"'")
    parts = Path(cand).parts
    for idx, part in enumerate(parts):
        if part == "agents" and idx + 2 < len(parts) and parts[idx + 2] == "scratch":
            agent_id = parts[idx + 1]
            if agent_id and agent_id not in (".", ".."):
                budget = Path(*parts[: idx + 3]) / _PROVER_BUDGET_FILENAME
                if budget.is_file():
                    return budget
    return None


def _locate_prover_budget_path(cmd: str | Sequence[str], run_dir: Path | str | None = None) -> Path | None:
    """
    Locate a unique existing `agents/<id>/scratch/.prover_budget.json` referenced by `cmd` (or an
    invoked shell script under `run_dir`, or the current working directory). Returns None when no
    budget file matches or when multiple distinct agents are referenced.
    """
    texts = _command_texts_for_budget(cmd, run_dir=run_dir)
    if not texts:
        return None

    roots: list[Path] = []
    if run_dir is not None:
        roots.append(Path(run_dir))
    with contextlib.suppress(OSError):
        roots.append(Path.cwd())
    roots.append(_facade_attr("CONTAINER_RUN_DIR", CONTAINER_RUN_DIR))

    found: dict[Path, Path] = {}

    def _add(p: Path) -> None:
        try:
            if p.is_file():
                found[p.resolve()] = p
        except OSError:
            pass

    # 1. Inspect explicit argv tokens directly (preserves Windows paths without POSIX shlex stripping).
    if not isinstance(cmd, str):
        for tok in cmd:
            direct = _scratch_budget_from_path_parts(str(tok))
            if direct is not None:
                _add(direct)

    # 2. Inspect command and invoked script texts for `agents/<id>/scratch` references and full paths.
    for text in texts:
        for m in _AGENT_SCRATCH_RE.finditer(text):
            agent_id = m.group(1)
            for root in roots:
                _add(root / "agents" / agent_id / "scratch" / _PROVER_BUDGET_FILENAME)
        for tok in text.split():
            direct = _scratch_budget_from_path_parts(tok)
            if direct is not None:
                _add(direct)

    # 3. Also check if cwd itself is inside `agents/<id>/scratch`.
    if not found:
        with contextlib.suppress(OSError):
            cwd_budget = _scratch_budget_from_path_parts(str(Path.cwd()))
            if cwd_budget is not None:
                _add(cwd_budget)

    if len(found) == 1:
        return next(iter(found.values()))
    return None


def _credit_prover_budget_lease_wait(
    cmd: str | Sequence[str],
    run_dir: Path | str | None,
    lease_id: str,
    wait_s: float,
    *,
    now: float | None = None,
) -> bool:
    """
    Idempotently credit a broker lease queue wait (`wait_s`) into the referenced prover's
    `.prover_budget.json`, using the exact schema and cap (`min(since_first_s, stored + wait_s)`)
    that `run_wp_function.py` reads. Never credits before `first_wp_at > 0` (the first WP call's
    wait sits outside the wall budget), never double-counts a `lease_id` already in
    `lease_wait_credited`, and never credits parent orchestration commands.
    """
    lid = (lease_id or "").strip()
    if not lid or isinstance(wait_s, bool) or not math.isfinite(wait_s) or wait_s <= 0:
        return False
    texts = _command_texts_for_budget(cmd, run_dir=run_dir)
    if not texts or any(_PARENT_ORCH_CMD_RE.search(t) for t in texts):
        return False
    budget_path = _locate_prover_budget_path(cmd, run_dir=run_dir)
    if budget_path is None:
        return False
    budget_data = _load_json(budget_path)
    if not isinstance(budget_data, dict):
        return False
    first_wp_at = budget_data.get("first_wp_at")
    if (
        isinstance(first_wp_at, bool)
        or not isinstance(first_wp_at, (int, float))
        or not math.isfinite(first_wp_at)
        or first_wp_at <= 0
    ):
        return False
    raw_credited = budget_data.get("lease_wait_credited")
    credited = [x for x in raw_credited if isinstance(x, str)] if isinstance(raw_credited, list) else []
    if lid in credited:
        return False
    stored = budget_data.get("lease_wait_s")
    total = 0.0
    if isinstance(stored, (int, float)) and not isinstance(stored, bool) and math.isfinite(stored) and stored > 0:
        total = float(stored)
    now_ts = time.time() if now is None else float(now)
    since_first_s = max(0.0, now_ts - float(first_wp_at))
    total = min(total + float(wait_s), since_first_s)
    budget_data["lease_wait_credited"] = [*credited, lid][-_CREDITED_LEASES_KEPT:]
    if total > 0 or "lease_wait_s" in budget_data:
        budget_data["lease_wait_s"] = round(total, 1)
    try:
        _write_json(budget_path, budget_data)
    except OSError:
        return False
    return True


def _prover_budget_already_exhausted(
    cmd: str | Sequence[str],
    run_dir: Path | str | None = None,
    *,
    now: float | None = None,
) -> tuple[bool, str | None]:
    """
    Pre-lease check for `wp` jobs: returns `(True, reason)` when `cmd` invokes `run_wp_function.py`
    without `--ignore-prover-budget` (and without another heavy non-WP tool in the same script)
    against an existing `agents/<id>/scratch/.prover_budget.json` whose next call will immediately
    be refused for hitting `max_wp_invocations` or `max_wall_clock_s`. Callers downgrade the job
    to ungated `light` so `run_wp_function.py` reports `budget_exhausted: True` without waiting on
    or wasting a gated `wp` broker lease.
    """
    texts = _command_texts_for_budget(cmd, run_dir=run_dir)
    if not texts:
        return False, None
    if not any(_RUN_WP_CMD_RE.search(t) for t in texts):
        return False, None
    if any(_IGNORE_PROVER_BUDGET_RE.search(t) for t in texts):
        return False, None
    if any(_NON_WP_HEAVY_TOOL_RE.search(t) for t in texts):
        return False, None
    budget_path = _locate_prover_budget_path(cmd, run_dir=run_dir)
    if budget_path is None:
        return False, None
    budget_data = _load_json(budget_path)
    if not isinstance(budget_data, dict):
        return False, None

    def _safe_int(val: Any) -> int:
        if isinstance(val, bool) or val is None:
            return 0
        try:
            return int(val)
        except (TypeError, ValueError):
            return 0

    invocations = _safe_int(budget_data.get("wp_invocations"))
    max_inv = _safe_int(budget_data.get("max_wp_invocations"))
    max_wall_s = _safe_int(budget_data.get("max_wall_clock_s"))
    if max_inv > 0 and invocations + 1 > max_inv:
        return True, f"wp_invocations={invocations}/{max_inv}"

    first_wp_at = budget_data.get("first_wp_at")
    if (
        invocations >= 1
        and max_wall_s > 0
        and isinstance(first_wp_at, (int, float))
        and not isinstance(first_wp_at, bool)
        and math.isfinite(first_wp_at)
        and first_wp_at > 0
    ):
        stored_wait = budget_data.get("lease_wait_s")
        wait_s = (
            float(stored_wait)
            if isinstance(stored_wait, (int, float))
            and not isinstance(stored_wait, bool)
            and math.isfinite(stored_wait)
            and stored_wait > 0
            else 0.0
        )
        now_ts = time.time() if now is None else float(now)
        since_first_s = max(0.0, now_ts - float(first_wp_at))
        queued_s = min(wait_s, since_first_s)
        elapsed_s = max(0.0, since_first_s - queued_s)
        if elapsed_s > max_wall_s:
            return True, f"elapsed={int(elapsed_s)}s/{max_wall_s}s, excluding {int(queued_s)}s queued"
    return False, None


def cmd_run(argv: list[str], root: Path | str = "/") -> int:
    """`run --class C [--key K] [--output P] -- cmd...`: run cmd under a CPU+memory sub-lease of this container."""
    opts, cmd = _split_dashdash(argv)
    parser = argparse.ArgumentParser(prog="resources.py run", description="Run a command under a container sub-lease.")
    parser.add_argument("--class", dest="cls", default="auto", help="Job class (default: inferred from the command)")
    parser.add_argument("--key", default=None, help="History key, e.g. the function or module name")
    parser.add_argument("--output", default=None, help="Exit 0 when the command produced this file")
    args = parser.parse_args(opts)
    if not cmd:
        parser.error("missing command after --")
    cls_name = infer_class(shlex.join(cmd)) if args.cls in ("", "auto") else args.cls
    if cls_name not in CLASSES:
        parser.error(f"unknown class {cls_name!r} (one of: {', '.join(CLASSES)})")
    before_out = _file_sig(args.output)
    if os.environ.get("FRAMAC_SUBLEASE_ID"):
        # Nested inside a sub-lease of this container: the outer lease already covers this command.
        rc, _ = _facade_attr("_run_child", _run_child)(cmd, dict(os.environ))
        return _output_rc(_shell_rc(rc), args.output, before_out)

    root_p = _probe_root(root)
    broker_dir = container_broker_dir()
    problem = prepare_broker_dir(broker_dir, default_location=not os.environ.get("FRAMAC_BROKER_DIR"))
    if problem:
        _say(problem)
        return 2
    run_dir = history_run_dir()
    if cls_name == "wp":
        exhausted, reason = _prover_budget_already_exhausted(cmd, run_dir)
        if exhausted:
            _say(
                f"prover budget already exhausted ({reason}); downgrading wp to light "
                "to report exhaustion without queueing for a wp lease"
            )
            cls_name = "light"
    floor: int | None = None
    attempt = 0

    def estimate(c: str, k: str | None) -> int | None:
        if attempt > 1:
            return None  # the retry's floor already holds what the first attempt measured
        hist = history_estimate(run_dir, c, k)
        if c in ("build", "guardrail"):
            # The Phase 0 estimate stays a floor: a build that aborted in seconds (run-3's missing
            # objs/ngx_modules.c) records a tiny peak, which must not shrink the next whole-program build.
            phase0 = first_build_estimate(run_dir, cmd)
            if phase0 is not None and phase0[0] > (hist or 0):
                _say(f"{c} of {k or 'this module'}: {phase0[0]} MiB from Phase 0's parse ({phase0[1]})")
                return phase0[0]
        return hist

    broker = Broker(
        broker_dir,
        lambda: _facade_attr("job_budget", job_budget)(root_p, use_available=False),
        history_fn=estimate,
        live_mem_fn=lambda: cgroup_current_mem_mb(root_p),
        log=sys.stderr,
    )
    while True:
        attempt += 1
        lease = broker.acquire(cls_name, args.key, mem_floor_mb=floor)
        env = dict(os.environ)
        env.update(
            FRAMAC_JOB_CPUS=_fmt_cpus(lease.cpus),
            FRAMAC_JOB_MEM_MB=str(lease.mem_mb),
            FRAMAC_JOB_CLASS=cls_name,
            FRAMAC_SUBLEASE_ID=lease.id,
        )
        if args.key:
            env["FRAMAC_JOB_KEY"] = args.key
        before = _facade_attr("cgroup_stats", cgroup_stats)(root_p)
        start = time.monotonic()
        try:
            if lease.wait_s > 0 and (lease.waited or lease.wait_s >= 0.05):
                _credit_prover_budget_lease_wait(cmd, run_dir, lease.id, lease.wait_s)
            rc, maxrss = _facade_attr("_run_child", _run_child)(cmd, env)
            wall = time.monotonic() - start
            # Record history before releasing the lease so waiting peer shards immediately see this peak.
            single = broker.is_single(lease)
            after = _facade_attr("cgroup_stats", cgroup_stats)(root_p)
            peak, source = maxrss, ("rusage" if maxrss else None)
            cg_peak, cg_before = after.get("peak_mb"), before.get("peak_mb")
            if single and cg_peak and (cg_before is None or cg_peak > cg_before) and cg_peak > (peak or 0):
                peak, source = cg_peak, "cgroup"  # alone in the container: its new memory.peak is this job's
            oom = oom_evidence(rc, before, after, single=single, peak_mb=peak, lease_mb=lease.mem_mb, gated=lease.gated)
            kills = oom_kills_during(before, after)
            _record_run_history(run_dir, cls_name, args.key, lease, rc, oom, kills, peak, source, wall, attempt)
        finally:
            broker.release(lease)
        # A job that still exited 0 (say, a sanitizer build after its E-ACSL attempt was killed) is not
        # re-run in place; its record says oom_killed, so its next lease doubles.
        if oom and rc != 0 and CLASSES[cls_name].idempotent and attempt == 1:
            floor = retry_memory(lease, peak)
            _say(
                f"{cls_name} job was OOM-killed ({oom}, peak {peak or 'unknown'} MiB) with {lease.mem_mb} MiB; "
                f"retrying once with {floor} MiB"
            )
            continue
        if kills and oom is None:
            _say(
                f"{kills} OOM kill(s) in this container during the {cls_name} job, not charged to it (within its lease)"
            )
        return _output_rc(_shell_rc(rc), args.output, before_out)


def cmd_record(rc: int, cls: str | None = None, key: str | None = None, root: Path | str = "/") -> int:
    """Write this container's usage to state/resource-history/ (when run-metadata.json is in the cwd); return rc."""
    try:
        cls_name = cls or os.environ.get("FRAMAC_JOB_CLASS") or "light"
        key = key or os.environ.get("FRAMAC_JOB_KEY") or None
        stats = _facade_attr("cgroup_stats", cgroup_stats)(_probe_root(root))
        oom = bool(stats.get("oom_kill"))
        peak = stats.get("peak_mb")
        if peak is None and oom:
            peak = stats.get("limit_mb")
        usec = stats.get("cpu_usec")
        rec = {
            "class": cls_name,
            "key": key,
            "ts": _utc_now(),
            "rc": rc,
            "peak_mb": peak,
            "oom_killed": oom,
            "oom_kills": stats.get("oom_kill"),
            "cpu_seconds": round(usec / 1e6, 3) if usec is not None else None,
            "cpus": _env_float("FRAMAC_JOB_CPUS"),
            "mem_mb": parse_mem(os.environ.get("FRAMAC_JOB_MEM_MB")),
            "source": "cgroup",
            "scope": "container",
        }
        written = write_history(Path.cwd(), rec) if Path("run-metadata.json").is_file() else None
        print(json.dumps({**rec, "written": str(written) if written else None}))
    except Exception as exc:  # recording must never change the command's outcome
        _say(f"record failed: {exc}")
    return rc


# ---------------------------------------------------------------------------
# Host broker: `exec` (one lease per container), pinning, engine command line
# ---------------------------------------------------------------------------


def host_broker_dir() -> Path:
    env = (os.environ.get("FRAMAC_BROKER_DIR") or "").strip()
    if env:
        return Path(env)
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "framac-pipeline" / "broker"
    return Path(f"/tmp/framac-pipeline-{os.getuid()}") / "broker"  # type: ignore[attr-defined]


def prepare_broker_dir(path: Path, default_location: bool = False) -> str | None:
    """Create the broker dir; return why it cannot be used (network filesystem, foreign owner, symlink)."""
    try:
        if default_location and os.name == "posix" and str(path.parent).startswith("/tmp/framac-pipeline-"):
            with contextlib.suppress(FileExistsError):
                os.mkdir(path.parent, 0o700)
            st = os.lstat(path.parent)
            if not os.path.isdir(path.parent) or os.path.islink(path.parent) or st.st_uid != os.getuid():  # type: ignore[attr-defined]
                return f"broker dir {path.parent} is not a directory owned by this user; set FRAMAC_BROKER_DIR"
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"cannot create broker dir {path}: {exc}"
    if os.name == "nt":
        if _windows_remote_path(path):
            return f"broker dir {path} is on a network drive; set FRAMAC_BROKER_DIR to a local directory"
        return None
    kind = fs_type(path)
    if is_network_fs(kind):
        return f"broker dir {path} is on {kind}; leases need a local filesystem (set FRAMAC_BROKER_DIR)"
    return None


_REPO_PARTITION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")


def cache_partition() -> str | None:
    """
    This repository's partition of the shared cache: FRAMAC_REPO_KEY (the wrappers' repo name plus
    a hash of the target path, so two targets with the same folder name never share a store),
    else FRAMAC_REPO. A repository's runs only ever read entries its own runs' trusted steps wrote.
    """
    repo = (os.environ.get("FRAMAC_REPO_KEY") or os.environ.get("FRAMAC_REPO") or "").strip()
    if not repo:
        return None
    return repo if _REPO_PARTITION_RE.fullmatch(repo) else hashlib.sha256(repo.encode()).hexdigest()[:16]


def cache_volume_wanted(
    eng: EngineInfo | None,
    host_path: Path | str,
    *,
    setting: str | None = None,
    fstype: str | None = None,
    windows_remote: bool = False,
) -> tuple[bool, str]:
    """
    Whether the shared cache goes in a named volume instead of a bind mount of `host_path`, and why.
    FRAMAC_CACHE_VOLUME=on|off forces it; auto (default) picks the volume when a bind mount would be
    slow or wrong: the engine is remote (the path names a directory on another machine), runs in a
    VM (Docker Desktop, a Podman machine: bind mounts cross the VM boundary over 9p/virtiofs/gRPC
    FUSE), or the path is on a network or virtualized filesystem (NFS, CIFS, 9p as for /mnt/c in
    WSL2, ...). The cache holds many small files, which is where those mounts are slowest.
    """
    raw = (setting if setting is not None else os.environ.get("FRAMAC_CACHE_VOLUME") or "auto").strip().lower()
    if raw in ("on", "1", "yes", "true"):
        return True, "FRAMAC_CACHE_VOLUME=on"
    if raw in ("off", "0", "no", "false"):
        return False, "FRAMAC_CACHE_VOLUME=off"
    if eng is not None and eng.ok and eng.remote:
        return True, "the container engine is remote"
    if eng is not None and eng.ok and eng.vm_backed:
        return True, f"{eng.kind} runs containers in a VM, so a bind mount crosses the VM boundary"
    if windows_remote:
        return True, f"{host_path} is on a network drive"
    if is_network_fs(fstype):
        return True, f"{host_path} is on {fstype} (network or virtualized filesystem)"
    return False, "local disk"


def cache_volume_name(partition: str | None) -> str:
    """`framac-cache-<partition>` (Docker volume names allow [A-Za-z0-9][A-Za-z0-9_.-]*)."""
    return f"framac-cache-{partition}" if partition else "framac-cache-shared"


@dataclass(frozen=True)
class CachePlan:
    """Where the shared cache comes from: a host directory (`host`) or a named volume (`volume`)."""

    mode: str  # off | ro | rw
    host: Path | None = None
    volume: str | None = None
    reason: str = ""

    @property
    def source(self) -> str | None:
        return self.volume or (str(self.host) if self.host else None)


def _cache_plan(
    cache_dir: str | None,
    cache_rw: bool,
    command: str | None,
    eng: EngineInfo | None = None,
    volume_setting: str | None = None,
) -> CachePlan:
    raw = cache_dir if cache_dir is not None else (os.environ.get("FRAMAC_CACHE_DIR") or None)
    mode = cache_mount_mode(command or "", cache_rw, raw)
    if mode == "off":
        return CachePlan("off")
    path = Path(raw).expanduser() if raw else Path.home() / ".cache" / "framac-pipeline"
    part = cache_partition()
    if part:
        path = path / "repos" / part
    probe_path = path
    while not probe_path.exists() and probe_path.parent != probe_path:  # fs type of the nearest existing ancestor
        probe_path = probe_path.parent
    want, reason = cache_volume_wanted(
        eng,
        path,
        setting=volume_setting,
        fstype=None if os.name == "nt" else fs_type(probe_path),
        windows_remote=os.name == "nt" and _windows_remote_path(path),
    )
    if want:
        return CachePlan(mode, volume=cache_volume_name(part), reason=reason)
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        _say(f"shared cache disabled: cannot create {path}: {exc}")
        return CachePlan("off")
    return CachePlan(mode, host=path.resolve(), reason=reason)


def ensure_cache_volume(
    engine_bin: str,
    name: str,
    image: str | None,
    lock_dir: Path,
    *,
    labels: Mapping[str, str] | None = None,
    timeout: float = 300.0,
) -> str | None:
    """
    Create the named cache volume once and make its root writable by the job user (mode 1777, as
    the images create /framac-cache and /framac-scratch); returns why it cannot be used, else None.
    Serialized by a lock in the broker dir, so a concurrent job never mounts a volume whose
    root is not yet initialized. The one-off init container runs `chmod` as root with no network,
    no capabilities (root owns the new directory) and no target code.
    """
    lock = FileLock(lock_dir / "cache-volume.lock")
    lock.acquire()
    try:

        def run(argv: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)

        try:
            if run([engine_bin, "volume", "inspect", name]).returncode == 0:
                return None
            if not image:
                return f"cannot initialize volume {name}: no image id (FRAMAC_IMAGE_ID)"
            create = [engine_bin, "volume", "create", "--label", "framac.cache=1"]
            for k, v in (labels or {}).items():
                create += ["--label", f"{k}={v}"]
            res = run([*create, name])
            if res.returncode != 0:
                return f"cannot create volume {name}: {(res.stderr or res.stdout).strip()}"
            init = [
                engine_bin,
                "run",
                "--rm",
                "--network",
                "none",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges",
                *CORE_ULIMIT_ARGS,
                "--user",
                "0:0",
                "--label",
                "framac.cache-init=1",
                *(arg for k, v in (labels or {}).items() for arg in ("--label", f"{k}={v}")),
                "-v",
                f"{name}:{CONTAINER_CACHE_MOUNT}",
                "--entrypoint",
                "/bin/chmod",
                image,
                "1777",
                CONTAINER_CACHE_MOUNT,
            ]
            res = run(init)
            if res.returncode != 0:
                run([engine_bin, "volume", "rm", "-f", name])  # retried, from scratch, by the next job
                return f"cannot initialize volume {name}: {(res.stderr or res.stdout).strip()}"
            _say(f"created shared cache volume {name}")
            return None
        except (OSError, subprocess.SubprocessError) as exc:
            return f"cannot prepare volume {name}: {exc}"
    finally:
        lock.release()


def _run_engine(argv: list[str], engine_bin: str, name: str) -> int:
    try:
        proc = subprocess.Popen(argv)
    except OSError as exc:
        _say(f"cannot start {argv[0]!r}: {exc}")
        return 127
    killed: list[int] = []

    def _kill(sig: int) -> None:
        if killed:
            return
        killed.append(sig)
        _say(f"signal {sig}: killing container {name}")
        with contextlib.suppress(OSError):
            subprocess.Popen([engine_bin, "kill", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    with _forward_signals(_kill):
        while True:
            try:
                return _shell_rc(proc.wait(timeout=0.5))
            except subprocess.TimeoutExpired:
                continue


def cmd_exec(argv: list[str]) -> int:
    """`exec [--class C] --run-dir R [...] -- <engine> run ...`: run one container under a host lease."""
    opts, engine_argv = _split_dashdash(argv)
    parser = argparse.ArgumentParser(prog="resources.py exec", description="Run a container under a host lease.")
    parser.add_argument(
        "--class", dest="cls", default="auto", help="Job class (default: inferred from FRAMAC_CONTAINER_CMD)"
    )
    parser.add_argument("--key", default=None)
    parser.add_argument("--run-dir", required=True)
    parser.add_argument("--cpus", default=None, help="Fixed CPU grant (still registered with the broker)")
    parser.add_argument("--memory", default=None, help="Fixed memory grant, e.g. 8g")
    parser.add_argument("--pids-limit", type=int, default=None)
    parser.add_argument("--cache-dir", default=None, help="Shared cache dir on the host, or 'off'")
    parser.add_argument("--cache-rw", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--no-cache-rw",
        action="store_true",
        help="Mount the shared cache read-only (equivalent to FRAMAC_CACHE_RW=off).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print the engine command line instead of running it")
    args = parser.parse_args(opts)
    if len(engine_argv) < 2 or engine_argv[1] != "run":
        parser.error("expected: exec [options] -- <engine> run [engine options] <image> [args]")
    engine_bin = shutil.which(engine_argv[0])
    if not engine_bin:
        _say(f"container engine {engine_argv[0]!r} not found on PATH")
        return 127
    clash = next((a for a in engine_argv[2:] if a.split("=", 1)[0] in _MANAGED_FLAGS), None)
    if clash:
        parser.error(f"{clash} is managed by the broker; pass --cpus/--memory/--pids-limit to exec instead")
    command = os.environ.get("FRAMAC_CONTAINER_CMD")
    if args.cls in ("", "auto"):
        cls_name = infer_class(command or "", base_dir=args.run_dir)
        cls = CLASSES[cls_name]
        runs_target_code = cls.runs_target_code or not is_known_static_command(command)
    else:
        cls_name = args.cls
        if cls_name not in CLASSES:
            parser.error(f"unknown class {cls_name!r} (one of: {', '.join(CLASSES)})")
        cls = CLASSES[cls_name]
        runs_target_code = cls.runs_target_code
    if cls_name == "wp" and command:
        exhausted, reason = _prover_budget_already_exhausted(command, args.run_dir)
        if exhausted:
            _say(
                f"prover budget already exhausted ({reason}); downgrading wp to light "
                "to report exhaustion without queueing for a wp lease"
            )
            cls_name = "light"
            cls = CLASSES["light"]
    fixed_cpus = None
    if args.cpus:
        try:
            fixed_cpus = float(args.cpus)
        except ValueError:
            fixed_cpus = None
        if not fixed_cpus or fixed_cpus <= 0:
            parser.error(f"invalid --cpus {args.cpus!r}")
    fixed_mem = parse_mem(args.memory) if args.memory else None
    if args.memory and not fixed_mem:
        parser.error(f"invalid --memory {args.memory!r}")

    broker_dir = host_broker_dir()
    problem = prepare_broker_dir(broker_dir, default_location=not os.environ.get("FRAMAC_BROKER_DIR"))
    if problem:
        _say(problem)
        return 2
    eng = engine_info(engine_bin, cache_dir=broker_dir)
    if not eng.ok:
        _say(f"container engine view unavailable ({eng.error}); sizing from the host and passing every limit flag")
    missing = [n for n, ok in (("memory", eng.memory), ("pids", eng.pids)) if not ok]
    if missing and runs_target_code and os.environ.get("FRAMAC_ALLOW_UNENFORCED_LIMITS") != "1":
        _say(
            f"{eng.kind} cannot enforce {' and '.join(missing)} limits here (cgroup controllers not available or "
            f"not delegated), so class {cls_name}, which runs target code, is refused. Delegate the controllers "
            "(e.g. systemd Delegate=cpu cpuset memory pids) or set FRAMAC_ALLOW_UNENFORCED_LIMITS=1."
        )
        return 2
    run_dir = Path(args.run_dir)
    # The exact allowlist decides; --no-cache-rw or FRAMAC_CACHE_RW=off keeps the shared store read-only.
    cache_rw = not args.no_cache_rw and (
        args.cache_rw
        or (os.environ.get("FRAMAC_CACHE_RW") or "on").strip().lower()
        not in (
            "0",
            "off",
            "no",
            "false",
        )
    )
    cache = _cache_plan(args.cache_dir, cache_rw, command, eng)
    if cache.volume and not args.dry_run:
        labels = {k: v for k, v in (("framac.repo", cache_partition() or ""),) if v}
        problem = ensure_cache_volume(
            engine_bin, cache.volume, os.environ.get("FRAMAC_IMAGE_ID") or None, broker_dir, labels=labels
        )
        if problem:
            _say(f"{problem}; bind-mounting the cache directory instead")
            cache = _cache_plan(args.cache_dir, cache_rw, command, eng, volume_setting="off")
    # The host only reads the cache through a bind mount; a volume lives in the engine.
    cache_host, cache_mode = cache.host, cache.mode

    def pool_fn() -> Pool:
        return probe("host", engine=eng, run_dir=run_dir, cache_dir=cache_host, broker_dir=broker_dir)

    pool = pool_fn()
    plan = pin_plan(pool, eng)
    placer = _cpuset_placer(pool) if plan.exclusive and pool.topology and cls.gated else None
    lease_id = new_lease_id()
    name = f"framac-{lease_id}"

    def _exec_estimate(c: str, k: str | None) -> int | None:
        hist = history_estimate(run_dir, c, k, cache_dir=cache_host)
        if c in ("build", "guardrail") and command:
            src_argv = _command_sources_argv(command, base_dir=run_dir)
            phase0 = first_build_estimate(run_dir, src_argv, cache_dir=cache_host) if src_argv else None
            if phase0 is not None and phase0[0] > (hist or 0):
                _say(f"{c} of {k or 'this module'}: {phase0[0]} MiB from Phase 0's parse ({phase0[1]})")
                return phase0[0]
        return hist

    broker = Broker(
        broker_dir,
        pool_fn,
        history_fn=_exec_estimate,
        placer=placer,
        container_alive=lambda e: container_running(str(e.get("engine") or engine_bin), e["id"]),
        container_kill=_orphan_killer(engine_bin),
        orphan_grace_s=orphan_grace_s() or 0.0,
        log=sys.stderr,
    )
    if cache_mode == "rw" and not args.cache_rw:
        norm_rd = _norm_run_dir(run_dir)
        with broker.locked():
            entries = broker.entries()
        if norm_rd and any(_norm_run_dir(e.get("run_dir")) == norm_rd and _entry_runs_target_code(e) for e in entries):
            cache_mode = "ro"
            _say("shared cache mounted read-only: a target-code job is active on this run directory")
    lease = broker.acquire(
        cls_name,
        args.key,
        fixed_cpus=fixed_cpus,
        fixed_mem_mb=fixed_mem,
        lease_id=lease_id,
        extra={
            "container": name,
            "engine": engine_bin,
            "scope": "host",
            "run_dir": str(run_dir),
            "cache_mode": cache_mode,
            "cache_volume": cache.volume,
            "repo": os.environ.get("FRAMAC_REPO_KEY") or os.environ.get("FRAMAC_REPO") or None,
            "run": os.environ.get("FRAMAC_RUN_TAG") or None,
            "runs_target_code": runs_target_code,
        },
    )
    try:
        if not args.dry_run and command and lease.wait_s > 0 and (lease.waited or lease.wait_s >= 0.05):
            _credit_prover_budget_lease_wait(command, run_dir, lease.id, lease.wait_s)
        for warning in plan.warnings:
            _say(warning)
        full = build_engine_argv(
            [engine_bin, *engine_argv[1:]],
            lease_id=lease.id,
            cls_name=cls_name,
            key=args.key,
            cpus=lease.cpus,
            mem_mb=lease.mem_mb,
            cpu_set=lease.cpu_set,
            confine=plan.confine,
            pids_limit=args.pids_limit or DEFAULT_PIDS_LIMIT,
            eng=eng,
            pool_cpus=lease.pool_cpus,
            pool_mem_mb=lease.pool_mem_mb,
            cache_host=cache_host,
            cache_mode=cache_mode,
            selinux=selinux_enforcing(),
            command=command,
            image_id=os.environ.get("FRAMAC_IMAGE_ID") or None,
            cache_volume=cache.volume if cache_mode != "off" else None,
            lease_wait_s=lease.wait_s,
        )
        if lease.waited or os.environ.get("FRAMAC_RESOURCES_VERBOSE") == "1":
            _say(
                f"{cls_name} lease {lease.id}: {_fmt_cpus(lease.cpus)} CPUs, {lease.mem_mb} MiB "
                f"(pool {lease.pool_cpus} CPUs, {lease.pool_mem_mb} MiB)"
                + (f" after {lease.wait_s:.0f}s queued" if lease.waited else "")
            )
        if args.dry_run:
            print(
                json.dumps(
                    {
                        "argv": full,
                        "class": cls_name,
                        "lease": lease.id,
                        "cpus": lease.cpus,
                        "mem_mb": lease.mem_mb,
                        "cpu_set": lease.cpu_set,
                        "cache_mode": cache_mode,
                        "cache_volume": cache.volume,
                        "cache_reason": cache.reason,
                    },
                    indent=2,
                )
            )
            return 0
        return _run_engine(full, engine_bin, name)
    finally:
        broker.release(lease)
        if lease.gated and not args.dry_run:
            with contextlib.suppress(Exception):
                broker.rebalance(eng=eng)


def _status(scope: str, broker_dir: str | None, gc: bool, engine: str | None = None) -> dict:
    if scope == "auto":
        scope = "container" if _facade_attr("in_container", in_container)() else "host"
    d = Path(broker_dir) if broker_dir else (container_broker_dir() if scope == "container" else host_broker_dir())
    out: dict[str, Any] = {"scope": scope, "broker_dir": str(d), "granted": [], "waiting": [], "reclaimed": []}
    with contextlib.suppress(Exception):
        if scope == "host":
            # The engine's view, as `exec` measures it: on Docker Desktop the VM, not the host's RAM.
            eng = (shutil.which(engine) or engine) if engine else _default_engine()
            out["pool"] = probe("host", engine=eng, broker_dir=d if eng else None).summary()
        else:
            out["pool"] = asdict(_facade_attr("job_budget", job_budget)(use_available=False))
    if not (d / "leases").is_dir():
        return out
    broker = Broker(
        d,
        lambda: None,
        container_alive=(
            (lambda e: container_running(str(e["engine"]), e["id"]) if e.get("engine") else None)
            if scope == "host"
            else None
        ),
        # Only `gc` reaps (status reads with reap=False); only leases that recorded their engine.
        container_kill=_orphan_killer(None) if scope == "host" and gc else None,
        orphan_grace_s=orphan_grace_s() or 0.0,
        orphan_recheck_s=0.0,  # a one-shot command: ask the engine once per orphan, whatever an earlier pass cached
        log=sys.stderr,
    )
    if gc:
        out["reclaimed"] = broker.gc()
    with broker.locked():
        entries = broker.entries(reap=False)
    keys = (
        "id",
        "class",
        "key",
        "state",
        "cpus",
        "mem_mb",
        "cpu_set",
        "pid",
        "host",
        "container",
        "repo",
        "run",
        "run_dir",
        "cache_volume",
        "created_at",
        "granted_at",
        "seq",
        "alive",
        "orphaned",
    )
    for e in sorted(entries, key=lambda e: int(e.get("seq") or 0)):
        row = {k: e.get(k) for k in keys if k in e}
        out["granted" if e.get("state") == "granted" else "waiting"].append(row)
    return out


def _split_dashdash(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        i = argv.index("--")
        return argv[:i], argv[i + 1 :]
    return argv, []
