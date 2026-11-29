"""Telemetry, plateau monitoring, dispatch-harness metadata, and shared helpers for E-ACSL fuzzing."""

import contextlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any, Self, cast

import sandbox_exec
from failure_identity import failure_fingerprint
from framac_common import ArtifactError
from fuzz_common import _artifact_kind
from generate_harness import (
    DISPATCH_RUNTIME_SKIP_MARKER,
    DISPATCH_SELECTOR_MODULO,
    DISPATCH_SKIP_ALL_MARKER,
    DISPATCH_SKIP_FN,
    DISPATCH_SKIP_MACRO,
    DISPATCH_SWITCH_RE,
    dispatch_case_of_bytes,
    dispatch_selector_of,
    dispatch_selector_of_text,
    dispatch_selector_width,
)
from resources import (
    FUZZ_RSS_LIMIT_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    fuzz_workers,
)
from sandbox_exec import Limits


def _facade_attr(name: str, default: Any) -> Any:
    """Look up *name* on the ``run_eacsl_fuzz`` facade if loaded, else *default*.

    Preserves ``monkeypatch.setattr(run_eacsl_fuzz, ...)`` compatibility across split modules.
    """
    mod = sys.modules.get("run_eacsl_fuzz") or sys.modules.get("scripts.run_eacsl_fuzz")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default


# Below this, a single LibFuzzer worker cannot have its fixed -rss_limit_mb=2048 alongside
# runtime/fork overhead without risking cgroup OOM kills (sizing model: 512 + int(2048 * 1.25) = 3072).
FUZZ_MIN_MEMORY_MB = FUZZ_WORKER_OVERHEAD_MB + int(FUZZ_RSS_LIMIT_MB * 1.25)


def fuzz_required_memory_mb(workers: int = 1) -> int:
    """Minimum memory required for `workers` LibFuzzer workers under the 1.25x headroom sizing model."""
    return FUZZ_WORKER_OVERHEAD_MB + max(1, workers) * int(FUZZ_RSS_LIMIT_MB * 1.25)


# Per-input LibFuzzer -timeout of guardrails (contract checks add overhead). The campaign and replay
# value, DEFAULT_PER_INPUT_TIMEOUT_S, is in fuzz_common. Fixed values, never derived from the machine.
GUARDRAIL_PER_INPUT_TIMEOUT_S = 30
DEFAULT_MAX_TIME_S = 60
MIN_FUZZ_WALL_S = 30
# Rounds are bounded by CPU-seconds: wall seconds times LibFuzzer workers, so a campaign runs the same
# rounds whatever its worker count. A new round needs at least this many CPU-seconds left. Fixed, never
# derived from the machine.
MIN_ROUND_CPU_S = 10
# Keep-going campaigns: a fork-mode run saves the same bug over and over, so only this many crash
# inputs are replayed and this many listed per fingerprint. Fixed, never derived from the machine.
MAX_REPLAYED_CRASHES = 64
MAX_ARTIFACTS_PER_FINGERPRINT = 3
# Both selector forms (`% <n>U` and the identity switch): generate_harness.DISPATCH_SWITCH_RE.
_DISPATCH_SWITCH_RE = DISPATCH_SWITCH_RE

_TEST_UNIT_WRITTEN_RE = re.compile(r"Test unit written to\s+(?P<path>\S+)")

# The libc functions libFuzzer starts its -jobs/-workers and -fork processes with (ExecuteCommand: system(),
# popen()). A binary that defines one replaces libc's in the whole process, libFuzzer included: an LD_PRELOAD
# interposer such as sudo_noexec.c returns EACCES, sudo_intercept.c routes it through a port. Such a binary
# is fuzzed in one process (sudo run-1: both engines ended `fuzzer_error` in 0.1 s). exec*/posix_spawn* the
# target replaces do not reach libFuzzer (glibc's system() spawns internally); whatever else keeps the
# workers from starting (a seccomp filter denying execve) is caught by the no-input rerun of run_fuzz_campaign.
PROCESS_LAUNCH_FUNCTIONS = frozenset({"system", "popen"})
# `nm` types of a global function definition: text, weak, indirect (GNU ifunc). A local (`t`) definition
# replaces nothing. A sanitizer runtime defines `popen` as a weak alias of `__interceptor_popen` (LLVM 17+
# also `___interceptor_popen`): that is libc's popen behind the interceptor, not a replacement.
_NM_GLOBAL_FUNCTION_TYPES = frozenset("TWi")
_NM_LINE_RE = re.compile(r"^\s*(?:[0-9a-fA-F]+\s+)?(?P<type>[A-Za-z])\s+(?P<name>\S+)\s*$")
_INTERCEPTOR_PREFIXES = ("___interceptor_", "__interceptor_")
NM_TIMEOUT_S = 120
# libFuzzer output that shows an input ran: a progress line (`#N\tINITED`, `#N\tNEW`, `#N\tpulse`, ...; fork
# mode's `#N: cov: ...`), `Done N runs` or the final stats.
_LIBFUZZER_PROGRESS_RE = re.compile(r"^#\d+(?:\t|:\s)", re.MULTILINE)
_LIBFUZZER_RUNS_RE = re.compile(
    r"^(?:Done (?P<done>\d+) runs|stat::number_of_executed_units:\s*(?P<units>\d+))", re.MULTILINE
)

# P1a/P1b/P2/P5/P6 constants (docs/plans/fuzz-budget-design.md).
DISPATCH_ONLY_CASE_ENV = "FRAMAC_FUZZ_ONLY_CASE"
BLINDING_CASE_THRESHOLD = 16
BLINDING_FORK_JOBS_THRESHOLD = 64
FORK_BLIND_PROBE_S = 5

# W1-D execution-count plateau stop (strictly execution-counted to preserve P3 hardware independence).
PLATEAU_POLL_INTERVAL_S = 15.0
PLATEAU_MAX_FT_REL_GROWTH = 0.005  # < 0.5% relative ft growth
PLATEAU_SIGTERM_GRACE_S = 15.0
PLATEAU_CONFIG_BY_PROFILE: dict[str, tuple[int, int]] = {
    # profile -> (min_execs_per_worker, window_execs)
    "quick": (1_000_000, 1_500_000),
    "standard": (3_000_000, 4_000_000),
    "deep": (10_000_000, 8_000_000),
}

# Multi-worker `-jobs=N -workers=N` crash stop: libFuzzer does not replace a crashed worker when
# jobs == workers and lets surviving workers run until -max_total_time, losing the dead worker's
# budget and leaving the crashed dispatch case live. Ending the round promptly on a fatal worker
# exit lets `run_campaign_rounds` skip the crashed case and restart all workers with the remaining
# budget.
CRASH_POLL_INTERVAL_S = 1.0
_LF_JOB_EXITED_RE = re.compile(
    r"^=+\s*Job\s+(?P<job>\d+)\s+exited\s+with\s+exit\s+code\s+(?P<rc>-?\d+)\s*=+\s*$",
    re.MULTILINE,
)
_FATAL_ARTIFACT_KINDS = frozenset({"crash", "leak", "timeout", "oom"})

_ORIG_RUN_SANDBOXED = sandbox_exec.run_sandboxed


def plateau_config_for_profile(profile: str = "standard") -> tuple[int, int]:
    """Return `(min_execs_per_worker, window_execs)` for `profile`."""
    prof = (profile or "standard").strip().lower()
    return PLATEAU_CONFIG_BY_PROFILE.get(prof, PLATEAU_CONFIG_BY_PROFILE["standard"])


class ExecutionPlateauDetector:
    """
    Execution-counted stagnation detector for multi-worker shared-pass fuzzing (W1-D).

    Preserves P3 hardware independence by tracking stagnation strictly in execution counts
    (`unit`), never wall seconds:
      - Requires every active worker to reach `min_execs_per_worker` (`3M` standard / `1M` quick
        / `10M` deep).
      - Stops only when EVERY active worker has observed at least `window_execs` (`W`: `4M`
        standard / `1.5M` quick / `8M` deep) executions with `0` new `cov` edges AND strictly
        `< max_ft_rel_growth` (`0.5%`) relative `ft` growth over the last `W` executions.
    """

    def __init__(
        self,
        *,
        min_execs_per_worker: int = 3_000_000,
        window_execs: int = 4_000_000,
        max_ft_rel_growth: float = PLATEAU_MAX_FT_REL_GROWTH,
        expected_workers: int = 1,
    ) -> None:
        self.min_execs_per_worker = max(1, int(min_execs_per_worker))
        self.window_execs = max(1, int(window_execs))
        self.max_ft_rel_growth = max(0.0, float(max_ft_rel_growth))
        self.expected_workers = max(1, int(expected_workers))
        self._history: dict[str, list[tuple[int, int, int]]] = {}
        self._exited: set[str] = set()

    def mark_worker_exited(self, worker_id: str) -> None:
        """Record that `worker_id` has exited so a dead worker does not block plateau detection."""
        self._exited.add(worker_id)

    @classmethod
    def from_profile(
        cls,
        profile: str = "standard",
        *,
        expected_workers: int = 1,
        max_ft_rel_growth: float = PLATEAU_MAX_FT_REL_GROWTH,
    ) -> Self:
        min_execs, window_execs = plateau_config_for_profile(profile)
        return cls(
            min_execs_per_worker=min_execs,
            window_execs=window_execs,
            max_ft_rel_growth=max_ft_rel_growth,
            expected_workers=expected_workers,
        )

    def observe(self, worker_id: str, unit: int, cov: int, ft: int) -> None:
        """Record a `(unit, cov, ft)` observation for `worker_id`."""
        u, c, f = int(unit), int(cov), int(ft)
        if u < 0 or c < 0 or f < 0:
            return
        hist = self._history.setdefault(worker_id, [])
        if not hist:
            hist.append((u, c, f))
            return
        last_u, last_c, last_f = hist[-1]
        if u < last_u:
            return
        if u == last_u:
            hist[-1] = (u, max(last_c, c), max(last_f, f))
        else:
            hist.append((u, max(last_c, c), max(last_f, f)))

    def observe_log_text(self, worker_id: str, text: str) -> int:
        """Parse libFuzzer worker status lines from `text` and record them for `worker_id`."""
        count = 0
        for m in _LF_WORKER_STATUS_RE.finditer(text or ""):
            self.observe(worker_id, int(m.group("unit")), int(m.group("cov")), int(m.group("ft")))
            count += 1
        return count

    def is_worker_plateaued(self, worker_id: str) -> bool:
        """True when `worker_id` passed the execution floor and stagnated over the last `W` executions."""
        hist = self._history.get(worker_id)
        if not hist:
            return False
        u_now, cov_now, ft_now = hist[-1]
        if u_now < self.min_execs_per_worker:
            return False
        target_u = u_now - self.window_execs
        if target_u < 0:
            return False
        ref: tuple[int, int, int] | None = None
        for pt in hist:
            if pt[0] <= target_u:
                ref = pt
            else:
                break
        if ref is None:
            return False
        _u_ref, cov_ref, ft_ref = ref
        if cov_now - cov_ref > 0:
            return False
        if ft_ref <= 0:
            ft_rel = 0.0 if ft_now <= 0 else 1.0
        else:
            ft_rel = max(0, ft_now - ft_ref) / float(ft_ref)
        return ft_rel < self.max_ft_rel_growth

    def is_plateaued(self) -> bool:
        """True when all active workers (at least `expected_workers` observed) are simultaneously plateaued."""
        observed = set(self._history) | self._exited
        if len(observed) < self.expected_workers:
            return False
        active = [wid for wid in self._history if wid not in self._exited]
        if not active:
            return False
        return all(self.is_worker_plateaued(wid) for wid in active)

    def summary(self) -> dict[str, Any]:
        """Diagnostic snapshot of per-worker progress and plateau status."""
        per_worker: dict[str, dict[str, Any]] = {}
        for wid, hist in sorted(self._history.items()):
            u_now, cov_now, ft_now = hist[-1]
            per_worker[wid] = {
                "unit": u_now,
                "cov": cov_now,
                "ft": ft_now,
                "samples": len(hist),
                "plateaued": self.is_worker_plateaued(wid),
            }
            if wid in self._exited:
                per_worker[wid]["exited"] = True
        return {
            "workers_observed": len(self._history),
            "expected_workers": self.expected_workers,
            "min_execs_per_worker": self.min_execs_per_worker,
            "window_execs": self.window_execs,
            "max_ft_rel_growth": self.max_ft_rel_growth,
            "plateaued": self.is_plateaued(),
            "per_worker": per_worker,
        }


class _JobExitStream:
    """Read-through wrapper on libFuzzer stderr that records `Job N exited with exit code RC`."""

    def __init__(self, stream: Any, start_time: float) -> None:
        self._stream = stream
        self._start_time = start_time
        self._lock = threading.Lock()
        self._buf = ""
        self._exits: dict[int, tuple[int, float]] = {}

    def read(self, size: int = -1) -> bytes:
        # Use `read1` on BufferedReader pipes so a short `Job N exited` line is observed as soon
        # as the OS delivers it rather than blocking until 64 KiB accumulate or stderr hits EOF.
        read1 = getattr(self._stream, "read1", None)
        chunk: bytes = read1(size) if (read1 is not None and size > 0) else self._stream.read(size)
        if chunk:
            combined = self._buf + chunk.decode("utf-8", errors="replace")
            if "\n" in combined:
                complete, self._buf = combined.rsplit("\n", 1)
                self._scan(complete)
            else:
                self._buf = combined
        elif self._buf:
            self._scan(self._buf)
            self._buf = ""
        return chunk

    def _scan(self, text: str) -> None:
        for m in _LF_JOB_EXITED_RE.finditer(text):
            job_id = int(m.group("job"))
            rc = int(m.group("rc"))
            elapsed = max(0.0, time.monotonic() - self._start_time)
            with self._lock:
                self._exits[job_id] = (rc, elapsed)

    def snapshot(self) -> dict[int, tuple[int, float]]:
        with self._lock:
            return dict(self._exits)


def effective_worker_fuzz_s(
    wall_fuzz_s: float,
    workers: int,
    job_exits: Mapping[int, tuple[int, float]] | Mapping[str, Mapping[str, Any]] | None,
) -> float:
    """
    Effective worker-equivalent seconds spent by a `-jobs=W -workers=W` round when one or more
    workers exited abnormally (`rc != 0`) before the round ended.

    If every worker ran to completion (`rc == 0` or no early abnormal exit), returns `wall_fuzz_s`.
    Otherwise, each worker slot `0 .. workers - 1` that exited with `rc != 0` contributes its actual
    active duration `elapsed_s` (clamped to `[0, wall_fuzz_s]`), and surviving slots contribute
    `wall_fuzz_s`; the mean across `workers` is the wall-equivalent budget consumed.
    """
    wall = max(0.0, float(wall_fuzz_s))
    n = int(workers)
    if n <= 1 or wall <= 0.0 or not job_exits:
        return wall
    abnormal_elapsed: dict[int, float] = {}
    for raw_id, info in job_exits.items():
        try:
            jid = int(raw_id)
        except TypeError, ValueError:
            continue
        if not (0 <= jid < n):
            continue
        if isinstance(info, tuple) and len(info) == 2:
            rc, elapsed = int(info[0]), float(info[1])
        elif isinstance(info, Mapping):
            rc = int(info.get("rc", 0))
            elapsed = float(info.get("elapsed_s", wall))
        else:
            continue
        if rc != 0:
            abnormal_elapsed[jid] = min(wall, max(0.0, elapsed))
    if not abnormal_elapsed:
        return wall
    total_worker_s = sum(abnormal_elapsed.get(i, wall) for i in range(n))
    return min(wall, total_worker_s / float(n))


def _worker_crash_triggers_stop(
    *,
    job_id: int,
    scratch: Path,
    artifacts_dir: Path | None,
    before_meta: Mapping[str, tuple[int, str]] | None,
    dispatch_cases: int | None,
    dispatch_selector: str | None,
) -> bool:
    """
    True when crashed worker `job_id` produced a fatal artifact (`crash-`, `leak-`, `timeout-`,
    `oom-`) that warrants stopping the remaining `-jobs=N -workers=N` workers immediately so
    `run_campaign_rounds` can skip the crashed case and restart all workers.

    For a dispatch harness (`dispatch_cases > 0`), requires at least one fatal artifact to select a
    valid dispatch case (`0 <= c < dispatch_cases`). Artifacts that select no case (such as a 0-byte
    `oom-` input) or worker exits with no artifact keep the surviving workers running instead of
    ending the campaign early with `no_new_case`.
    """
    candidates: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        if _artifact_kind(p.name) not in _FATAL_ARTIFACT_KINDS:
            return
        resolved = p if p.is_file() else (artifacts_dir / p.name if artifacts_dir is not None else p)
        if resolved not in seen:
            seen.add(resolved)
            candidates.append(resolved)

    log_path = scratch / f"fuzz-{job_id}.log"
    if log_path.is_file():
        try:
            tail_limit = 64 * 1024
            sz = log_path.stat().st_size
            with log_path.open("rb") as f:
                if sz > tail_limit:
                    f.seek(sz - tail_limit)
                tail_text = f.read(tail_limit).decode("utf-8", errors="replace")
            for m in _TEST_UNIT_WRITTEN_RE.finditer(tail_text):
                _add(Path(m.group("path").strip()))
        except OSError:
            pass

    if artifacts_dir is not None and artifacts_dir.is_dir():
        prior = before_meta or {}
        try:
            for p in sorted(artifacts_dir.iterdir()):
                if not p.is_file() or p.is_symlink():
                    continue
                if _artifact_kind(p.name) not in _FATAL_ARTIFACT_KINDS:
                    continue
                if p.name not in prior:
                    _add(p)
                else:
                    old_mtime, _old_sha = prior[p.name]
                    with contextlib.suppress(OSError):
                        if p.stat().st_mtime_ns != old_mtime:
                            _add(p)
        except OSError:
            pass

    if not candidates:
        return False
    if dispatch_cases is None or dispatch_cases <= 0:
        return True
    eff_selector = dispatch_selector or DISPATCH_SELECTOR_MODULO
    for art in candidates:
        if not art.is_file():
            continue
        case = artifact_dispatch_case({"artifact": str(art)}, dispatch_cases, eff_selector)
        if case is not None and 0 <= case < dispatch_cases:
            return True
    return False


def _poll_worker_logs(
    scratch: Path,
    detector: ExecutionPlateauDetector,
    offsets: dict[Path, int],
    remainders: dict[Path, str],
) -> None:
    """Incrementally read newly appended bytes from `fuzz-*.log` files into `detector`."""
    for log_path in sorted(scratch.glob("fuzz-*.log")):
        if not log_path.is_file():
            continue
        try:
            sz = log_path.stat().st_size
        except OSError:
            continue
        pos = offsets.get(log_path, 0)
        if sz <= pos:
            continue
        try:
            with log_path.open("rb") as f:
                f.seek(pos)
                chunk = f.read(sz - pos)
        except OSError:
            continue
        offsets[log_path] = pos + len(chunk)
        text = remainders.get(log_path, "") + chunk.decode("utf-8", errors="replace")
        if "\n" in text:
            complete, tail = text.rsplit("\n", 1)
            remainders[log_path] = tail
            detector.observe_log_text(log_path.name, complete)
        else:
            remainders[log_path] = text


def _signal_process_group(proc: subprocess.Popen[bytes], sig: int) -> None:
    """Deliver `sig` to `proc`'s process group when POSIX `os.killpg` is available."""
    killpg = getattr(os, "killpg", None)
    if killpg is not None:
        try:
            killpg(proc.pid, sig)
            return
        except ProcessLookupError, PermissionError, OSError:
            pass
    try:
        if sig == signal.SIGTERM:
            proc.terminate()
        else:
            proc.kill()
    except ProcessLookupError, OSError:
        pass


def _live_pgid_pids(pgid: int) -> list[int]:
    """Non-zombie PIDs belonging to process group `pgid` on Linux `/proc` (empty elsewhere)."""
    if os.name != "posix" or pgid <= 0:
        return []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return []
    live: list[int] = []
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat = (entry / "stat").read_text(encoding="ascii", errors="replace")
        except OSError:
            continue
        rparen = stat.rfind(")")
        if rparen < 0:
            continue
        fields = stat[rparen + 2 :].split()
        if len(fields) < 3:
            continue
        state = fields[0]
        try:
            pgrp = int(fields[2])
        except ValueError:
            continue
        if pgrp == pgid and state != "Z":
            live.append(int(entry.name))
    return live


def _stop_process_group_gracefully(proc: subprocess.Popen[bytes], sigterm_grace_s: float) -> None:
    """
    Send `SIGTERM` to `proc`'s process group and wait up to `sigterm_grace_s` for both the parent
    and any surviving workers in the group to flush final stats and exit; escalate to `SIGKILL` if
    anything remains live past the grace window.
    """
    grace = max(0.5, float(sigterm_grace_s))
    grace_deadline = time.monotonic() + grace
    signal_pg = _facade_attr("_signal_process_group", _signal_process_group)
    live_pgid = _facade_attr("_live_pgid_pids", _live_pgid_pids)
    signal_pg(proc, signal.SIGTERM)
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    pgid = proc.pid
    if proc.returncode is not None:
        while time.monotonic() < grace_deadline and live_pgid(pgid):
            time.sleep(0.05)
    if proc.returncode is None or live_pgid(pgid):
        sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
        signal_pg(proc, sigkill)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass


def _run_sandboxed_with_plateau_monitor(
    argv: Sequence[str],
    writable: Sequence[Path],
    timeout_s: int,
    *,
    scratch: Path,
    detector: ExecutionPlateauDetector | None,
    poll_interval_s: float = PLATEAU_POLL_INTERVAL_S,
    sigterm_grace_s: float = PLATEAU_SIGTERM_GRACE_S,
    cwd: Path | None = None,
    limits: Limits | None = None,
    extra_env: dict[str, str] | None = None,
    stop_on_crash: bool = False,
    crash_poll_interval_s: float = CRASH_POLL_INTERVAL_S,
    artifacts_dir: Path | None = None,
    before_meta: Mapping[str, tuple[int, str]] | None = None,
    dispatch_cases: int | None = None,
    dispatch_selector: str | None = None,
    monitor_stats: dict[str, Any] | None = None,
) -> tuple[sandbox_exec.SandboxResult, bool]:
    """
    Execute `argv` with `sandbox_exec`'s rlimits/env/stream-draining model while monitoring
    multi-worker libFuzzer progress:
      - Watches parent stderr for `Job N exited with exit code RC`. When `stop_on_crash` is True
        and a worker exits abnormally after writing a stop-worthy fatal artifact, sends `SIGTERM`
        to the process group so surviving workers flush stats and `run_campaign_rounds` can skip
        the crashed case and restart all workers immediately.
      - When `detector` is provided, polls `scratch/fuzz-*.log` every `poll_interval_s` seconds
        (marking exited workers inactive) and sends `SIGTERM` when `detector.is_plateaued()` holds.
    """
    mode = sandbox_exec.sandbox_mode()
    eff_limits = limits or Limits()
    resolved_writable = [Path(w).resolve() for w in writable]
    for w in resolved_writable:
        w.mkdir(parents=True, exist_ok=True)
    eff_cwd = Path(cwd).resolve() if cwd else resolved_writable[0]
    env = sandbox_exec.build_env(home=resolved_writable[0], extra=extra_env)

    started_at = time.monotonic()
    if os.name == "posix":
        proc: subprocess.Popen[bytes] = subprocess.Popen(
            list(argv),
            cwd=str(eff_cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            preexec_fn=sandbox_exec._make_preexec(eff_limits),
        )
    else:
        proc = subprocess.Popen(
            list(argv),
            cwd=str(eff_cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    drainer_out = sandbox_exec.BoundedStreamDrainer(proc.stdout)
    job_watcher = _JobExitStream(proc.stderr, started_at) if proc.stderr is not None else None
    drainer_err = sandbox_exec.BoundedStreamDrainer(cast(Any, job_watcher) if job_watcher is not None else proc.stderr)
    t_out = threading.Thread(target=drainer_out.run, daemon=True)
    t_err = threading.Thread(target=drainer_err.run, daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    plateau_stopped = False
    crash_stopped = False
    offsets: dict[Path, int] = {}
    remainders: dict[Path, str] = {}
    checked_failed_jobs: set[int] = set()
    marked_exited_jobs: set[int] = set()
    poll_step = max(0.05, float(poll_interval_s))
    crash_step = max(0.05, float(crash_poll_interval_s))
    wait_step = min(poll_step, crash_step) if stop_on_crash else poll_step
    next_plateau_poll = started_at + poll_step
    deadline = started_at + max(1.0, float(timeout_s))

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            timed_out = True
            sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
            _facade_attr("_signal_process_group", _signal_process_group)(proc, sigkill)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass
            break
        try:
            proc.wait(timeout=min(wait_step, remaining))
            break
        except subprocess.TimeoutExpired:
            if job_watcher is not None:
                exits = job_watcher.snapshot()
                for job_id, (rc, _elapsed_s) in sorted(exits.items()):
                    if job_id not in marked_exited_jobs:
                        marked_exited_jobs.add(job_id)
                        if detector is not None:
                            detector.mark_worker_exited(f"fuzz-{job_id}.log")
                    if stop_on_crash and rc != 0 and job_id not in checked_failed_jobs:
                        checked_failed_jobs.add(job_id)
                        if _worker_crash_triggers_stop(
                            job_id=job_id,
                            scratch=scratch,
                            artifacts_dir=artifacts_dir,
                            before_meta=before_meta,
                            dispatch_cases=dispatch_cases,
                            dispatch_selector=dispatch_selector,
                        ):
                            crash_stopped = True
                            _stop_process_group_gracefully(proc, sigterm_grace_s)
                            break
                if crash_stopped:
                    break
            if detector is not None and (poll_step <= wait_step or time.monotonic() >= next_plateau_poll):
                _poll_worker_logs(scratch, detector, offsets, remainders)
                next_plateau_poll = time.monotonic() + poll_step
                if detector.is_plateaued():
                    plateau_stopped = True
                    _stop_process_group_gracefully(proc, sigterm_grace_s)
                    break

    t_out.join(timeout=5.0)
    t_err.join(timeout=5.0)
    for stream in (proc.stdout, proc.stderr):
        try:
            if stream is not None:
                stream.close()
        except OSError:
            pass

    if monitor_stats is not None:
        final_exits = job_watcher.snapshot() if job_watcher is not None else {}
        monitor_stats["crash_stopped"] = crash_stopped
        monitor_stats["job_exits"] = {
            str(jid): {"rc": rc, "elapsed_s": round(el, 3)} for jid, (rc, el) in sorted(final_exits.items())
        }

    out_bytes = drainer_out.get_bytes()
    err_bytes = drainer_err.get_bytes()
    result = sandbox_exec.SandboxResult(
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=out_bytes.decode("utf-8", errors="replace"),
        stderr=err_bytes.decode("utf-8", errors="replace"),
        timed_out=timed_out,
        sandbox=mode,
        command=list(argv),
    )
    return result, plateau_stopped


FLOOR_PASS_BY_PROFILE: dict[str, tuple[int, int]] = {
    "quick": (5000, 15),
    "standard": (25000, 120),
    "deep": (100000, 600),
}
FLOOR_PASS_MAX_RESTARTS = 4
MAX_TELEMETRY_SERIES_POINTS = 128
CROSS_ENGINE_ADJACENT_LINES = 5
BLINDING_REMEDIES: tuple[str, ...] = (
    "Inspect the blinding fingerprint against docs/references/e-acsl-quickref.md for known E-ACSL runtime issues.",
    "Override this module's engine with `params set --module <mod> --fuzz-engine sanitizers` if E-ACSL is blinded by a toolchain issue.",
    "Or repair the harness/stub setup fault and rerun `judge` (or the blinded campaign) to spend the unspent budget.",
)

# P5a libFuzzer status line regexes (standard worker logs and fork-mode parent logs).
_LF_WORKER_STATUS_RE = re.compile(
    r"^#(?P<unit>\d+)\s+\S+.*?\bcov:\s*(?P<cov>\d+)\s+ft:\s*(?P<ft>\d+)\s+"
    r"corp:\s*(?P<corp>\d+)(?:/\S+)?\b.*?\bexec/s:\s*(?P<exec_s>\d+)"
    r"(?:.*?\brss:\s*(?P<rss_mb>\d+)Mb)?",
    re.MULTILINE,
)
_LF_FORK_STATUS_RE = re.compile(
    r"^#(?P<unit>\d+):\s+cov:\s*(?P<cov>\d+)\s+ft:\s*(?P<ft>\d+)\s+"
    r"corp:\s*(?P<corp>\d+)(?:/\S+)?\b.*?\bexec/s:\s*(?P<exec_s>\d+)"
    r"(?:.*?\boom/timeout/crash:\s*(?P<oom>\d+)/(?P<timeout>\d+)/(?P<crash>\d+))?"
    r"(?:.*?\btime:\s*(?P<time_s>\d+)s)?"
    r"(?:.*?\bjob:\s*(?P<job>\d+))?"
    r"(?:.*?\brss:\s*(?P<rss_mb>\d+)Mb)?",
    re.MULTILINE,
)
_LF_STAT_UNITS_RE = re.compile(r"^stat::number_of_executed_units:\s*(?P<val>\d+)\s*$", re.MULTILINE)
_LF_STAT_EXEC_S_RE = re.compile(r"^stat::average_exec_per_sec:\s*(?P<val>\d+)\s*$", re.MULTILINE)
_LF_STAT_PEAK_RSS_RE = re.compile(r"^stat::peak_rss_mb:\s*(?P<val>\d+)\s*$", re.MULTILINE)
_LF_DONE_RUNS_RE = re.compile(r"^Done\s+(?P<runs>\d+)\s+runs\s+in\s+(?P<secs>\d+)\s+second", re.MULTILINE)


def _downsample_series(series: list[dict[str, Any]], limit: int = MAX_TELEMETRY_SERIES_POINTS) -> list[dict[str, Any]]:
    """Keep up to `limit` points preserving first, last, and evenly spaced interior samples."""
    if limit <= 0 or len(series) <= limit:
        return list(series)
    if limit == 1:
        return [series[-1]]
    step = (len(series) - 1) / (limit - 1)
    indices = sorted({round(i * step) for i in range(limit)})
    return [series[idx] for idx in indices]


def parse_libfuzzer_telemetry(
    outputs: str | Sequence[str],
    *,
    build_s: float = 0.0,
    fuzz_s: float = 0.0,
    replay_s: float = 0.0,
    floor_s: float | None = None,
    shared_s: float | None = None,
    oom_kills_delta: int | None = None,
) -> dict[str, Any]:
    """
    Parse multi-job libFuzzer status lines and final statistics (P5a/P5d) into a compact report
    block with `series`, aggregated executions/exec_s/peak_rss_mb, fork summary (when fork lines
    are present), and wall-time breakdown (`build_s`, `fuzz_s`, `replay_s`).
    """
    streams = [outputs] if isinstance(outputs, str) else [str(s or "") for s in outputs]
    series: list[dict[str, Any]] = []
    total_executions = 0
    total_exec_s = 0.0
    max_cov = 0
    max_ft = 0
    max_corp = 0
    peak_rss_mb: int | None = None
    jobs_observed = 0

    fork_seen = False
    fork_jobs = 0
    fork_crashes = 0
    fork_timeouts = 0
    fork_ooms = 0
    fork_max_corp = 0
    fork_max_unit = 0

    for stream in streams:
        if not stream:
            continue
        stream_points: list[dict[str, Any]] = []
        stream_max_unit = 0
        stream_last_exec_s = 0.0
        stream_peak_rss: int | None = None

        for m in _LF_WORKER_STATUS_RE.finditer(stream):
            unit = int(m.group("unit"))
            cov = int(m.group("cov"))
            ft = int(m.group("ft"))
            corp = int(m.group("corp"))
            exec_s = int(m.group("exec_s"))
            rss = int(m.group("rss_mb")) if m.group("rss_mb") is not None else None
            stream_max_unit = max(stream_max_unit, unit)
            stream_last_exec_s = float(exec_s)
            max_cov = max(max_cov, cov)
            max_ft = max(max_ft, ft)
            max_corp = max(max_corp, corp)
            if rss is not None:
                stream_peak_rss = rss if stream_peak_rss is None else max(stream_peak_rss, rss)
            stream_points.append(
                {
                    "unit": unit,
                    "cov": cov,
                    "ft": ft,
                    "corp": corp,
                    "exec_s": exec_s,
                    "rss_mb": rss,
                }
            )

        for m in _LF_FORK_STATUS_RE.finditer(stream):
            fork_seen = True
            unit = int(m.group("unit"))
            cov = int(m.group("cov"))
            ft = int(m.group("ft"))
            corp = int(m.group("corp"))
            exec_s = int(m.group("exec_s"))
            rss = int(m.group("rss_mb")) if m.group("rss_mb") is not None else None
            oom = int(m.group("oom")) if m.group("oom") is not None else 0
            to = int(m.group("timeout")) if m.group("timeout") is not None else 0
            crash = int(m.group("crash")) if m.group("crash") is not None else 0
            time_s = int(m.group("time_s")) if m.group("time_s") is not None else None
            job = int(m.group("job")) if m.group("job") is not None else None
            stream_max_unit = max(stream_max_unit, unit)
            stream_last_exec_s = float(exec_s)
            max_cov = max(max_cov, cov)
            max_ft = max(max_ft, ft)
            max_corp = max(max_corp, corp)
            fork_max_unit = max(fork_max_unit, unit)
            fork_max_corp = max(fork_max_corp, corp)
            fork_crashes = max(fork_crashes, crash)
            fork_timeouts = max(fork_timeouts, to)
            fork_ooms = max(fork_ooms, oom)
            if job is not None:
                fork_jobs = max(fork_jobs, job)
            if rss is not None:
                stream_peak_rss = rss if stream_peak_rss is None else max(stream_peak_rss, rss)
            point: dict[str, Any] = {
                "unit": unit,
                "cov": cov,
                "ft": ft,
                "corp": corp,
                "exec_s": exec_s,
                "rss_mb": rss,
                "crashes": crash,
            }
            if job is not None:
                point["job"] = job
            if time_s is not None:
                point["time_s"] = time_s
            stream_points.append(point)

        unit_stats = [int(m.group("val")) for m in _LF_STAT_UNITS_RE.finditer(stream)]
        exec_stats = [int(m.group("val")) for m in _LF_STAT_EXEC_S_RE.finditer(stream)]
        rss_stats = [int(m.group("val")) for m in _LF_STAT_PEAK_RSS_RE.finditer(stream)]
        done_runs = [int(m.group("runs")) for m in _LF_DONE_RUNS_RE.finditer(stream)]

        stream_has_activity = bool(stream_points or unit_stats or done_runs or rss_stats)
        if not stream_has_activity:
            continue

        if unit_stats:
            total_executions += sum(unit_stats)
            jobs_observed += len(unit_stats)
        elif done_runs:
            total_executions += sum(done_runs)
            jobs_observed += len(done_runs)
        else:
            total_executions += stream_max_unit
            jobs_observed += 1

        if exec_stats:
            total_exec_s += float(sum(exec_stats))
        elif stream_last_exec_s > 0:
            total_exec_s += stream_last_exec_s

        for rss_val in rss_stats:
            stream_peak_rss = rss_val if stream_peak_rss is None else max(stream_peak_rss, rss_val)
        if stream_peak_rss is not None:
            peak_rss_mb = stream_peak_rss if peak_rss_mb is None else max(peak_rss_mb, stream_peak_rss)

        series.extend(stream_points)

    if total_exec_s <= 0.0 and total_executions > 0 and fuzz_s > 0.0:
        total_exec_s = round(total_executions / fuzz_s, 2)

    out: dict[str, Any] = {
        "build_s": round(max(0.0, float(build_s)), 3),
        "fuzz_s": round(max(0.0, float(fuzz_s)), 3),
        "replay_s": round(max(0.0, float(replay_s)), 3),
        "series": _downsample_series(series),
        "total_executions": int(total_executions),
        "max_cov": int(max_cov),
        "max_ft": int(max_ft),
        "max_corp": int(max_corp),
        "exec_s": round(max(0.0, float(total_exec_s)), 2),
        "peak_rss_mb": peak_rss_mb,
        "jobs_observed": int(jobs_observed),
    }
    if floor_s is not None:
        out["floor_s"] = round(max(0.0, float(floor_s)), 3)
    if shared_s is not None:
        out["shared_s"] = round(max(0.0, float(shared_s)), 3)
    if oom_kills_delta is not None:
        out["oom_kills_delta"] = max(0, int(oom_kills_delta))
    if fork_seen:
        # In libFuzzer fork mode, `#N` counts completed non-crashing executions in the coordinator
        # when `cov > 0` or `corp > 0`, while crashing jobs fail without growing the corpus.
        passing_execs = 0 if (fork_max_corp == 0 and max_cov == 0 and fork_max_unit <= fork_crashes) else fork_max_unit
        out["fork_summary"] = {
            "jobs": max(fork_jobs, fork_crashes + fork_timeouts + fork_ooms),
            "crashes": fork_crashes,
            "timeouts": fork_timeouts,
            "ooms": fork_ooms,
            "max_corp": fork_max_corp,
            "passing_execs": max(0, passing_execs),
        }
    return out


def merge_telemetry(
    items: Sequence[dict[str, Any] | None],
    *,
    build_s: float | None = None,
    floor_s: float | None = None,
    shared_s: float | None = None,
) -> dict[str, Any]:
    """Combine telemetry dicts across rounds, passes, or engines."""
    valid = [t for t in items if isinstance(t, dict)]
    tot_build = sum(float(t.get("build_s") or 0.0) for t in valid) if build_s is None else float(build_s)
    tot_fuzz = sum(float(t.get("fuzz_s") or 0.0) for t in valid)
    tot_replay = sum(float(t.get("replay_s") or 0.0) for t in valid)
    series: list[dict[str, Any]] = []
    total_executions = 0
    max_cov = 0
    max_ft = 0
    max_corp = 0
    peak_rss_mb: float | int | None = None
    jobs_observed = 0
    oom_delta: int | None = None
    fork_summary: dict[str, int] | None = None

    for t in valid:
        series.extend(t.get("series") or [])
        total_executions += int(t.get("total_executions") or 0)
        max_cov = max(max_cov, int(t.get("max_cov") or 0))
        max_ft = max(max_ft, int(t.get("max_ft") or 0))
        max_corp = max(max_corp, int(t.get("max_corp") or 0))
        jobs_observed += int(t.get("jobs_observed") or 0)
        rss = t.get("peak_rss_mb")
        if isinstance(rss, (int, float)) and not isinstance(rss, bool):
            peak_rss_mb = rss if peak_rss_mb is None else max(peak_rss_mb, rss)
        od = t.get("oom_kills_delta")
        if isinstance(od, int) and not isinstance(od, bool):
            oom_delta = (oom_delta or 0) + od
        fs = t.get("fork_summary")
        if isinstance(fs, dict):
            if fork_summary is None:
                fork_summary = {
                    "jobs": int(fs.get("jobs") or 0),
                    "crashes": int(fs.get("crashes") or 0),
                    "timeouts": int(fs.get("timeouts") or 0),
                    "ooms": int(fs.get("ooms") or 0),
                    "max_corp": int(fs.get("max_corp") or 0),
                    "passing_execs": int(fs.get("passing_execs") or 0),
                }
            else:
                fork_summary["jobs"] += int(fs.get("jobs") or 0)
                fork_summary["crashes"] += int(fs.get("crashes") or 0)
                fork_summary["timeouts"] += int(fs.get("timeouts") or 0)
                fork_summary["ooms"] += int(fs.get("ooms") or 0)
                fork_summary["max_corp"] = max(fork_summary["max_corp"], int(fs.get("max_corp") or 0))
                fork_summary["passing_execs"] += int(fs.get("passing_execs") or 0)

    if tot_fuzz > 0.0 and total_executions > 0:
        exec_s = round(total_executions / tot_fuzz, 2)
    else:
        exec_vals = [float(t.get("exec_s") or 0.0) for t in valid if float(t.get("exec_s") or 0.0) > 0.0]
        exec_s = round(sum(exec_vals) / len(exec_vals), 2) if exec_vals else 0.0

    out: dict[str, Any] = {
        "build_s": round(max(0.0, tot_build), 3),
        "fuzz_s": round(max(0.0, tot_fuzz), 3),
        "replay_s": round(max(0.0, tot_replay), 3),
        "series": _downsample_series(series),
        "total_executions": total_executions,
        "max_cov": max_cov,
        "max_ft": max_ft,
        "max_corp": max_corp,
        "exec_s": exec_s,
        "peak_rss_mb": peak_rss_mb,
        "jobs_observed": jobs_observed,
    }
    if floor_s is not None:
        out["floor_s"] = round(max(0.0, float(floor_s)), 3)
    if shared_s is not None:
        out["shared_s"] = round(max(0.0, float(shared_s)), 3)
    if oom_delta is not None:
        out["oom_kills_delta"] = oom_delta
    if fork_summary is not None:
        out["fork_summary"] = fork_summary
    return out


def load_smoke_skipped_cases(smoke_report: Path | None) -> list[int]:
    """
    Read smoke-quarantined dispatch case indices from a `harness_smoke.py` JSON report.
    Returns sorted unique non-negative ints, or `[]` when `smoke_report` is absent/unreadable.
    """
    if smoke_report is None:
        return []
    path = Path(smoke_report)
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return []
    if not isinstance(data, dict):
        return []
    cases: set[int] = set()
    quarantined = data.get("quarantined_cases")
    if isinstance(quarantined, list):
        for item in quarantined:
            if isinstance(item, int) and not isinstance(item, bool) and item >= 0:
                cases.add(item)
    if not cases:
        raw_env = data.get("skip_cases_env")
        if isinstance(raw_env, str) and raw_env.strip():
            for part in raw_env.split(","):
                part = part.strip()
                if part.isdigit():
                    cases.add(int(part))
    return sorted(cases)


def harness_supports_only_case(sources: Sequence[str | Path] | str | Path | None) -> bool:
    """True when at least one harness source supports `FRAMAC_FUZZ_ONLY_CASE` (P6a)."""
    if sources is None:
        return False
    items: Sequence[str | Path] = [sources] if isinstance(sources, (str, Path)) else sources
    for src in items:
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if DISPATCH_ONLY_CASE_ENV in text:
            return True
    return False


def explore_budget_cpu_s(fuzz_budget: int, profile: str = "standard") -> int:
    """CPU-second share for `explore` (P2a): 100% under quick/standard, 4/5 under deep."""
    budget = max(0, int(fuzz_budget))
    if (profile or "").strip().lower() == "deep":
        return (budget * 4) // 5
    return budget


def eacsl_fuzz_budget_cpu_s(fuzz_budget: int, profile: str = "deep") -> int:
    """CPU-second share for `eacsl-fuzz` (P2e): remaining 1/5 under deep, 0 under quick/standard."""
    budget = max(0, int(fuzz_budget))
    if (profile or "").strip().lower() != "deep":
        return 0
    return budget - explore_budget_cpu_s(budget, "deep")


class CaseBlindingTracker:
    """
    Per-case blinding tracker (P1a): a dispatch case (or single-entry module at case=0) that hits
    `threshold` (default K_case = 16) consecutive crashes with 0 passing executions on a single
    fingerprint is marked `blinded`.
    """

    def __init__(self, threshold: int = BLINDING_CASE_THRESHOLD) -> None:
        self.threshold = max(1, int(threshold))
        self._state: dict[int, dict[str, Any]] = {}

    def _entry(self, case: int) -> dict[str, Any]:
        return self._state.setdefault(
            int(case),
            {
                "passes": 0,
                "consecutive_crashes": 0,
                "last_fingerprint": None,
                "blinded": False,
                "blinded_fingerprint": None,
                "blinded_crashes": 0,
                "blinded_reason": None,
                "setup_function": None,
            },
        )

    def record_pass(self, case: int) -> None:
        st = self._entry(case)
        st["passes"] += 1
        st["consecutive_crashes"] = 0
        st["last_fingerprint"] = None

    def record_crash(self, case: int, fingerprint: str | None) -> bool:
        """Record one crashing execution on `case`. Returns True if `case` is newly blinded."""
        st = self._entry(case)
        if st["blinded"]:
            st["blinded_crashes"] += 1
            return False
        if st["passes"] > 0:
            return False
        fp_key = str(fingerprint) if fingerprint else "__unparsed__"
        if st["last_fingerprint"] == fp_key:
            st["consecutive_crashes"] += 1
        else:
            st["last_fingerprint"] = fp_key
            st["consecutive_crashes"] = 1
        if st["consecutive_crashes"] >= self.threshold:
            st["blinded"] = True
            st["blinded_fingerprint"] = fingerprint if fingerprint else None
            st["blinded_crashes"] = st["consecutive_crashes"]
            return True
        return False

    def mark_blinded(
        self,
        case: int,
        fingerprint: str | None,
        crashes: int | None = None,
        *,
        reason: str | None = None,
        setup_function: str | None = None,
    ) -> None:
        st = self._entry(case)
        st["blinded"] = True
        st["blinded_fingerprint"] = fingerprint
        if reason is not None:
            st["blinded_crashes"] = max(1, int(crashes or 1))
            st["blinded_reason"] = reason
        else:
            st["blinded_crashes"] = max(self.threshold, int(crashes or self.threshold))
        if setup_function:
            st["setup_function"] = setup_function

    def is_blinded(self, case: int) -> bool:
        return bool(self._state.get(int(case), {}).get("blinded"))

    def passes_of(self, case: int) -> int:
        return int(self._state.get(int(case), {}).get("passes") or 0)

    def blinded_case_ids(self) -> list[int]:
        return sorted(c for c, st in self._state.items() if st.get("blinded"))

    def blinded_cases_report(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for c in self.blinded_case_ids():
            st = self._state[c]
            row: dict[str, Any] = {
                "case": c,
                "fingerprint": st.get("blinded_fingerprint"),
                "crashes": int(st.get("blinded_crashes") or self.threshold),
                "remedies": list(BLINDING_REMEDIES),
            }
            if st.get("blinded_reason"):
                row["reason"] = str(st["blinded_reason"])
            if st.get("setup_function"):
                row["setup_function"] = str(st["setup_function"])
            out.append(row)
        return out


def detect_fork_blinding(
    telemetry: dict[str, Any] | None,
    artifacts: Sequence[dict[str, Any]],
    *,
    threshold: int = BLINDING_FORK_JOBS_THRESHOLD,
) -> dict[str, Any] | None:
    """
    Detect non-dispatch fork-mode blinding (P1a): `>= threshold` (default 64) crashing jobs with
    `corp == 0` and `0` passing executions. Returns a blinding summary dict or None.
    """
    if not isinstance(telemetry, dict):
        return None
    fs = telemetry.get("fork_summary")
    if not isinstance(fs, dict):
        return None
    crashes = int(fs.get("crashes") or 0)
    max_corp = int(fs.get("max_corp") or 0)
    passing = int(fs.get("passing_execs") or 0)
    if crashes < max(1, int(threshold)) or max_corp > 0 or passing > 0:
        return None
    fps = Counter(str(a.get("fingerprint")) for a in artifacts if isinstance(a, dict) and a.get("fingerprint"))
    dominant_fp = fps.most_common(1)[0][0] if fps else None
    return {
        "blinded": True,
        "crashing_jobs": crashes,
        "fingerprint": dominant_fp,
        "remedies": list(BLINDING_REMEDIES),
    }


def parse_defined_process_launchers(nm_output: str) -> list[str]:
    """
    The PROCESS_LAUNCH_FUNCTIONS that `nm --defined-only` output defines as global functions, sorted. A
    weak definition with a sanitizer interceptor of the same name is the interceptor, not the target's.
    """
    types: dict[str, str] = {}
    intercepted: set[str] = set()
    for line in (nm_output or "").splitlines():
        m = _NM_LINE_RE.match(line)
        if not m or m.group("type") not in _NM_GLOBAL_FUNCTION_TYPES:
            continue
        name = m.group("name").split("@", 1)[0]
        for prefix in _INTERCEPTOR_PREFIXES:
            if name.startswith(prefix):
                intercepted.add(name[len(prefix) :])
                break
        else:
            if name in PROCESS_LAUNCH_FUNCTIONS:
                types[name] = m.group("type")
    return sorted(name for name, typ in types.items() if typ != "W" or name not in intercepted)


def defined_process_launchers(binary: Path, runner=subprocess.run) -> list[str] | None:
    """
    The process-launch functions (PROCESS_LAUNCH_FUNCTIONS) `binary` defines itself, from `nm
    --defined-only`; None when nm cannot read it (no nm, not an ELF file): unknown, not "none".
    """
    try:
        proc = runner(
            ["nm", "--defined-only", str(binary)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=NM_TIMEOUT_S,
        )
    except OSError, subprocess.SubprocessError:
        return None
    if proc.returncode != 0:
        return None
    return parse_defined_process_launchers(proc.stdout or "")


def libfuzzer_executed_inputs(output: str) -> bool:
    """Whether libFuzzer's output (the campaign's and its workers' logs) shows at least one input ran."""
    text = output or ""
    for m in _LIBFUZZER_RUNS_RE.finditer(text):
        if int(m.group("done") or m.group("units") or 0) > 0:
            return True
    return bool(_LIBFUZZER_PROGRESS_RE.search(text))


def _collapse_duplicate_artifacts(artifacts: list[dict]) -> tuple[list[dict], int]:
    """At most MAX_ARTIFACTS_PER_FINGERPRINT entries per fingerprint, in order; and how many were dropped."""
    kept: list[dict] = []
    per_fp: Counter = Counter()
    dropped = 0
    for a in artifacts:
        fp = a.get("fingerprint")
        if fp:
            per_fp[fp] += 1
            if per_fp[fp] > MAX_ARTIFACTS_PER_FINGERPRINT:
                dropped += 1
                continue
        kept.append(a)
    return kept, dropped


def dispatch_case_count(sources: list[str]) -> int | None:
    """
    The number of cases of a `dispatch` harness among `sources` that a build can skip with
    -D<DISPATCH_SKIP_MACRO> (generate_harness.py), or None: no such harness, or one generated
    before the macro existed.

    Only a source that holds the skip macro is a dispatch harness a build can skip cases of. Its
    sidecar's count is preferred over the source's switch. Every sidecar records
    `dispatch_case_count`, 0 for a harness that is not a dispatch harness: a count of 0 (or an empty
    case list) means "no dispatch", never a harness with no case, which would put the campaign in
    dispatch rounds and divide by zero on its first crash (benchmark run ab-fc35dev, 2026-11-13).
    """
    for src in sources:
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if DISPATCH_SKIP_MACRO not in text:
            continue
        sidecar_path = _dispatch_sidecar_path(src)
        if sidecar_path.is_file():
            try:
                sidecar = json.loads(sidecar_path.read_text(encoding="utf-8"))
                for cnt in (
                    sidecar.get("dispatch_case_count"),
                    len(sidecar["api_cases"]) if sidecar.get("api_cases") is not None else None,
                    len(sidecar["dispatch_cases"]) if sidecar.get("dispatch_cases") is not None else None,
                ):
                    if cnt is not None:
                        return int(cnt) if int(cnt) > 0 else None
            except OSError, ValueError, TypeError:
                pass
        found = dispatch_selector_of_text(text)
        if found:
            return found[1]
    return None


def _dispatch_sidecar_path(src: str | Path) -> Path:
    sidecar_path = Path(src).with_suffix(".json")
    if not sidecar_path.is_file():
        sidecar_path = Path(src).parent / f"harness_{Path(src).stem.removeprefix('harness_')}.json"
    return sidecar_path


def dispatch_selector(sources: Sequence[str | Path]) -> str | None:
    """
    How the dispatch harness among `sources` (the source holding the skip macro, as
    `dispatch_case_count` finds it) maps an input's first byte to a case: `identity` or `modulo`
    (generate_harness.dispatch_selector_of: the sidecar's `dispatch_selector`, a sidecar without it is
    modulo; without a readable sidecar, the harness text). None when no source is such a harness.
    """
    for src in sources:
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if DISPATCH_SKIP_MACRO not in text:
            continue
        sidecar: dict | None = None
        sidecar_path = _dispatch_sidecar_path(src)
        if sidecar_path.is_file():
            try:
                loaded = json.loads(sidecar_path.read_text(encoding="utf-8"))
                sidecar = loaded if isinstance(loaded, dict) else None
            except OSError, ValueError:
                sidecar = None
        return dispatch_selector_of(sidecar, text)
    return None


HARNESS_IDENTITY_FIELDS = ("harness_digest", "dispatch_case_count")


def campaign_harness_identity(module: str, sources: Sequence[str | Path], run_dir: Path = Path(".")) -> dict:
    """
    The identity of the harness a campaign fuzzes, stamped on its report and on every artifact it finds:

    - `harness_digest`: `phase0_gates.harness_digest(run_dir, module, ignore_exempt=True)`, as the
      dynamic reach gate computes it, or None when the run has no harness for `module` or the campaign
      does not fuzz it (none of `sources` is `workspace/harnesses/harness_<module>.c`, e.g. a breaker's
      own copy);
    - `dispatch_case_count`: the case count a dispatch harness selects with (`dispatch_case_count`),
      None for any other harness;
    - `dispatch_selector`: how its first byte selects a case (`dispatch_selector`: `identity`, or
      `modulo` for a harness generated before the identity selector, where the same file selects
      another case under another count), None for any other harness. Not part of
      HARNESS_IDENTITY_FIELDS: an artifact without it was found under the modulo selector.
    """
    digest: str | None = None
    if module:
        import phase0_gates  # imported lazily: campaigns outside a run directory do not need it

        own = (Path(run_dir) / phase0_gates.HARNESS_DIR / f"harness_{module}.c").resolve()
        if any(Path(src).resolve() == own for src in sources):
            try:
                digest = phase0_gates.harness_digest(Path(run_dir), module, ignore_exempt=True)
            except OSError:
                digest = None
    n_cases = dispatch_case_count([str(s) for s in sources])
    return {
        "harness_digest": digest,
        "dispatch_case_count": n_cases,
        "dispatch_selector": dispatch_selector(sources) if n_cases is not None else None,
    }


def stamp_harness_identity(report: dict, identity: dict, prior: dict | None = None) -> dict:
    """
    Stamp `identity` (campaign_harness_identity) on a campaign `report` and on each artifact it lists. An
    artifact this campaign found gets the campaign's values. One carried over from an earlier campaign
    (`pre_existing`) keeps the values the `prior` report recorded for the same sha256, or gets none: its
    harness is unknown, and the reach gate never credits an artifact of a stamped report without them.
    """
    # The selector encoding travels with the identity, but its absence means `modulo` (an artifact
    # stamped before it existed), never "unknown harness".
    fields = (*HARNESS_IDENTITY_FIELDS, "dispatch_selector")
    report.update({k: identity.get(k) for k in fields if k in HARNESS_IDENTITY_FIELDS or identity.get(k)})
    earlier: dict[str, dict] = {}
    prior_arts = prior.get("artifacts") if isinstance(prior, dict) else None
    for art in prior_arts if isinstance(prior_arts, list) else []:
        if isinstance(art, dict) and art.get("sha256") and all(k in art for k in HARNESS_IDENTITY_FIELDS):
            earlier.setdefault(str(art["sha256"]), {k: art[k] for k in fields if k in art})
    for art in report.get("artifacts") or []:
        if not isinstance(art, dict):
            continue
        if not art.get("pre_existing"):
            for k in fields:
                if k in HARNESS_IDENTITY_FIELDS or identity.get(k):
                    art.setdefault(k, identity.get(k))
        elif all(k in art for k in HARNESS_IDENTITY_FIELDS):
            continue
        elif str(art.get("sha256") or "") in earlier:
            art.update(earlier[str(art["sha256"])])
    return report


def dispatch_skippable_cases(sources: list[str], n_cases: int) -> int:
    """
    How many of a dispatch harness's `n_cases` (cases 0..result-1) a build can skip: all of them for
    a harness whose guard carries DISPATCH_SKIP_ALL_MARKER, cases 0..63 for one generated before.
    """
    for src in sources:
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if DISPATCH_SKIP_MACRO in text and _DISPATCH_SWITCH_RE.search(text):
            return n_cases if DISPATCH_SKIP_ALL_MARKER in text else min(n_cases, 64)
    return min(n_cases, 64)


def dispatch_skip_cppflags(mask: int) -> str:
    """The -D flags that skip the cases set in `mask`: word 0 always, word k (cases 64k..) when not 0."""
    flags = [f"-D{DISPATCH_SKIP_MACRO}={mask & (2**64 - 1):#x}ULL"]
    k = 1
    while mask >> (64 * k):
        word = (mask >> (64 * k)) & (2**64 - 1)
        if word:
            flags.append(f"-D{DISPATCH_SKIP_MACRO}_{k}={word:#x}ULL")
        k += 1
    return " ".join(flags)


def format_skip_cases_env(cases: Iterable[int]) -> str:
    """Comma-separated sorted non-negative case indices for `FRAMAC_FUZZ_SKIP_CASES`."""
    return ",".join(str(c) for c in sorted({int(c) for c in cases if int(c) >= 0}))


def harness_supports_runtime_skip_cases(sources: Sequence[str | Path] | str | Path | None) -> bool:
    """
    True when at least one harness source in `sources` carries `DISPATCH_RUNTIME_SKIP_MARKER`
    (from `templates/harness_dual.c.template`), calls `DISPATCH_SKIP_FN`, and has a dispatch switch,
    so campaign rounds can skip crashed cases via `FRAMAC_FUZZ_SKIP_CASES` in the environment
    without recompiling.
    """
    if sources is None:
        return False
    items: Sequence[str | Path] = [sources] if isinstance(sources, (str, Path)) else sources
    for src in items:
        try:
            text = Path(src).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if DISPATCH_RUNTIME_SKIP_MARKER in text and DISPATCH_SKIP_FN in text and _DISPATCH_SWITCH_RE.search(text):
            return True
    return False


def artifact_dispatch_case(artifact: dict, n_cases: int, selector: str = DISPATCH_SELECTOR_MODULO) -> int | None:
    """
    The dispatch case an artifact's input selects under `selector` (generate_harness.dispatch_case_of_bytes:
    the first byte for `identity`, the first two bytes little-endian for `identity16`, the first byte
    modulo `n_cases` for `modulo`), or None for an input shorter than the selector or one the harness
    rejects.
    """
    if n_cases <= 0:
        return None
    try:
        with open(artifact["artifact"], "rb") as fh:
            prefix = fh.read(dispatch_selector_width(selector))
    except OSError, KeyError:
        return None
    return dispatch_case_of_bytes(prefix, n_cases, selector)


def resolve_workers(value: int | str | None) -> int:
    """`auto` (or None/0): LibFuzzer workers sized from this job's budget at the fixed -rss_limit_mb."""
    if value is None or str(value).strip().lower() == "auto":
        return fuzz_workers()
    count = int(value)
    return count if count > 0 else fuzz_workers()


def campaign_wall_time(max_time: int | None, fuzz_budget: int | None, workers: int) -> int:
    """`--max-time` when given; else max(30, CPU-second budget / workers); else 60 seconds."""
    if max_time is not None:
        return max_time
    if fuzz_budget:
        return max(MIN_FUZZ_WALL_S, math.ceil(fuzz_budget / max(1, workers)))
    return DEFAULT_MAX_TIME_S


_failure_fingerprint = failure_fingerprint


def _load_json_dict_optional(path: Path | None) -> dict[str, Any] | None:
    if path is None:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
    except OSError, ValueError:
        return None
    return loaded if isinstance(loaded, dict) else None


CAMPAIGN_GATE_NEED = ("reach", "build_check")


def campaign_gate_reasons(run_dir: Path, module: str) -> list[str]:
    """
    Why the Phase 0 gate refuses a campaign on `module` (empty when it may run), checked as
    `phase0_gates.py check --module <mod> --need reach,build_check` checks it before Make's fuzz
    recipe. Only when the run directory has a gate stamp: a campaign outside a pipeline run (no
    workspace/reports/phase0_gates.json) or without --module is not gated. The report is not
    written on a refusal, so nothing ingests a campaign that did not run.
    """
    import phase0_gates  # imported lazily: campaigns outside a run directory do not need it

    if not module or not (Path(run_dir) / phase0_gates.GATES_JSON).is_file():
        return []
    try:
        return phase0_gates.check(Path(run_dir), module, CAMPAIGN_GATE_NEED)
    except (ArtifactError, OSError, ValueError) as exc:
        return [f"cannot read {phase0_gates.GATES_JSON}: {exc}"]


def _encode_dispatch_selector(case_idx: int, selector: str) -> bytes:
    width = dispatch_selector_width(selector)
    return int(case_idx).to_bytes(width, "little")


def _file_dispatch_case(path: Path, n_cases: int | None, selector: str) -> int | None:
    if not n_cases or n_cases <= 0:
        return None
    try:
        with open(path, "rb") as fh:
            prefix = fh.read(dispatch_selector_width(selector))
    except OSError:
        return None
    return dispatch_case_of_bytes(prefix, n_cases, selector)
