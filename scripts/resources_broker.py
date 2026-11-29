"""File locking, lease brokering, CPU pinning, and engine command builders for resources.py."""

from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from resources_probe import (
    CLASSES,
    CONTAINER_CACHE_MOUNT,
    DEFAULT_ORPHAN_GRACE_S,
    DEFAULT_PIDS_LIMIT,
    EngineInfo,
    JobClass,
    Pool,
    _fmt_cpus,
    _load_json,
    _unlink,
    _utc_now,
    _write_json,
    engine_info,
    format_cpu_list,
)
from resources_sizing import _cpu_bounds
from sandbox_exec import CORE_LIMIT_BYTES

try:  # POSIX advisory locks
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]
try:  # Windows byte-range locks
    import msvcrt
except ImportError:  # pragma: no cover - POSIX
    msvcrt = None  # type: ignore[assignment]


@dataclass(frozen=True)
class PinPlan:
    exclusive: bool  # allocate exclusive whole-core CPU sets per lease
    confine: tuple[int, ...] | None  # shared allowed set every container is confined to
    warnings: tuple[str, ...] = ()


def pin_plan(pool: Pool, eng: EngineInfo, mode: str | None = None, platform: str | None = None) -> PinPlan:
    """
    CPU placement policy (FRAMAC_PIN=auto|on|off). On a native Linux engine, a process affinity
    that is a strict subset of the machine (Slurm, cpusets) is always passed as --cpuset-cpus,
    since containers created by the daemon would escape it. `auto` also pins each lease to
    exclusive whole cores when the allowed CPUs span several NUMA nodes or L3 domains.
    """
    mode = (mode or os.environ.get("FRAMAC_PIN") or "auto").strip().lower()
    if mode not in ("auto", "on", "off"):
        mode = "auto"
    native = (platform or sys.platform).startswith("linux") and not eng.vm_backed and not eng.remote
    warnings: list[str] = []
    confine: tuple[int, ...] | None = None
    if native and pool.subset and pool.cpu_ids:
        if eng.cpuset:
            confine = tuple(pool.cpu_ids)
        else:
            warnings.append(
                f"this process may only use CPUs {format_cpu_list(pool.cpu_ids)}, but {eng.kind} cannot "
                "set --cpuset-cpus (cpuset controller not delegated): containers may use other CPUs"
            )
    if not native:
        if mode == "on":
            warnings.append("FRAMAC_PIN=on ignored: the engine runs containers in a VM or on another host")
        return PinPlan(False, confine, tuple(warnings))
    if mode == "off" or not eng.cpuset or not pool.topology:
        return PinPlan(False, confine, tuple(warnings))
    topo = pool.topology
    multi = len(topo.get("numa") or []) > 1 or len(topo.get("l3") or []) > 1
    return PinPlan(mode == "on" or multi, confine, tuple(warnings))


def allocate_cpuset(topology: dict, allowed: Iterable[int], taken: Iterable[int], cpus: int) -> list[int] | None:
    """
    An exclusive set of whole free cores with at least `cpus` logical CPUs. Inside one domain
    when one fits (finest of L3/NUMA first; best fit = the fullest domain that still fits, to
    limit fragmentation), else spread over the emptiest domains. None when not enough free cores.
    """
    allowed_set, taken_set = set(allowed), set(taken)
    cores: list[list[int]] = []
    seen: set[int] = set()
    for core in topology.get("cores") or []:
        members = sorted(set(core) & (allowed_set - seen))
        if members:
            cores.append(members)
            seen.update(members)
    cores.extend([cpu] for cpu in sorted(allowed_set - seen))
    free = [c for c in cores if not taken_set.intersection(c)]
    want = max(1, int(cpus))
    if sum(len(c) for c in free) < want:
        return None

    def take(candidates: list[list[int]]) -> list[int] | None:
        out: list[int] = []
        for core in candidates:
            out.extend(core)
            if len(out) >= want:
                return sorted(out)
        return None

    levels = []
    for name in ("l3", "numa"):
        domains = [s for s in (set(d) & allowed_set for d in topology.get(name) or []) if s]
        if len(domains) > 1:
            levels.append(domains)
    levels.sort(key=len, reverse=True)  # finest partition first
    for domains in levels:
        best: tuple[int, int, list[list[int]]] | None = None
        for dom in domains:
            dcores = [c for c in free if set(c) <= dom]
            threads = sum(len(c) for c in dcores)
            if threads >= want and (best is None or (threads, min(dom)) < best[:2]):
                best = (threads, min(dom), dcores)
        if best is not None:
            return take(best[2])
    if not levels:
        return take(free)
    coarse = levels[-1]
    order = sorted(coarse, key=lambda d: (-sum(len(c) for c in free if set(c) <= d), min(d)))
    ordered = [c for d in order for c in free if set(c) <= d]
    ordered += [c for c in free if c not in ordered]
    return take(ordered)


_MANAGED_FLAGS = frozenset({"--cpus", "--cpuset-cpus", "--memory", "-m", "--memory-swap", "--pids-limit", "--name"})

# Container-wide core size limit, soft = hard = sandbox_exec's 1 byte. Docker Desktop on WSL2 pipes
# cores to /wsl-capture-crash, which ignores a limit of 0 (the engine's default soft limit, with an
# unlimited hard one) and writes the whole core to %TEMP%\wsl-crashes on the Windows host: an E-ACSL
# abort reproduced outside sandbox_exec wrote 23 GB and filled the disk. The wrappers put the same
# flag in their hardening flags (framac-docker.sh HARDENING, framac-docker.ps1 $hardeningArgs), so it
# reaches the broker path through the caller's argv. A
# process can still lower its own limit to 0 (`ulimit -c 0`), which re-enables the pipe dump.
CORE_ULIMIT_ARGS: tuple[str, str] = ("--ulimit", f"core={CORE_LIMIT_BYTES}:{CORE_LIMIT_BYTES}")


def build_engine_argv(
    engine_argv: list[str],
    *,
    lease_id: str,
    cls_name: str,
    cpus: float,
    mem_mb: int,
    eng: EngineInfo,
    pool_cpus: int,
    pool_mem_mb: int,
    key: str | None = None,
    cpu_set: Iterable[int] | None = None,
    confine: Iterable[int] | None = None,
    pids_limit: int | None = DEFAULT_PIDS_LIMIT,
    cache_host: str | Path | None = None,
    cache_mode: str = "off",
    selinux: bool = False,
    command: str | None = None,
    image_id: str | None = None,
    cache_volume: str | None = None,
    lease_wait_s: float | None = None,
) -> list[str]:
    """
    `<engine> run <lease flags> <caller's flags...> [command]`. Inserted right after `run`: the
    lease's --name/--label, --init, the CPU/memory/pids limits (each only when the engine can
    enforce it), the job and pool environment (with FRAMAC_LEASE_ID and, when `lease_wait_s` is
    known, FRAMAC_LEASE_WAITED_S), and the shared cache mount: the named volume
    `cache_volume` when given (no SELinux relabel: the engine labels its own volumes), else the
    host directory `cache_host`.
    """
    if len(engine_argv) < 2 or engine_argv[1] != "run":
        raise ValueError("the engine command line must start with '<engine> run'")
    flags = ["--name", f"framac-{lease_id}", "--label", f"framac.lease={lease_id}", "--init"]
    exclusive = sorted(set(cpu_set or []))
    if exclusive and eng.cpuset:
        flags += ["--cpuset-cpus", format_cpu_list(exclusive)]
    else:
        if eng.cpu:
            flags += ["--cpus", _fmt_cpus(cpus)]
        shared = sorted(set(confine or []))
        if shared and eng.cpuset:
            flags += ["--cpuset-cpus", format_cpu_list(shared)]
    if eng.memory:
        flags += ["--memory", f"{int(mem_mb)}m"]
        if eng.swap:
            flags += ["--memory-swap", f"{int(mem_mb)}m"]
    if pids_limit and eng.pids:
        flags += ["--pids-limit", str(int(pids_limit))]
    env = [
        ("FRAMAC_JOB_CPUS", _fmt_cpus(cpus)),
        ("FRAMAC_JOB_MEM_MB", str(int(mem_mb))),
        ("FRAMAC_JOB_CLASS", cls_name),
    ]
    if eng.cpu or eng.memory:
        env.append(("FRAMAC_CGROUP_ENFORCED", "1"))
    if key:
        env.append(("FRAMAC_JOB_KEY", key))
    env += [("FRAMAC_POOL_CPUS", str(int(pool_cpus))), ("FRAMAC_POOL_MEM_MB", str(int(pool_mem_mb)))]
    if image_id:
        env.append(("FRAMAC_IMAGE_ID", image_id))
    # Queue time of this lease: run_wp_function.py leaves it out of the prover's wall budget.
    env.append(("FRAMAC_LEASE_ID", lease_id))
    if lease_wait_s is not None and math.isfinite(lease_wait_s) and lease_wait_s >= 0:
        env.append(("FRAMAC_LEASE_WAITED_S", f"{lease_wait_s:.1f}"))
    source = cache_volume or (str(cache_host) if cache_host else None)
    mounted = cache_mode in ("ro", "rw") and bool(source)
    env.append(("FRAMAC_CACHE_MODE", cache_mode if mounted else "off"))
    if mounted:
        env.append(("FRAMAC_SHARED_CACHE_DIR", CONTAINER_CACHE_MOUNT))  # read by scripts/cache.py
    for name, value in env:
        flags += ["-e", f"{name}={value}"]
    if mounted:
        opts = [] if cache_mode == "rw" else ["ro"]
        if selinux and not cache_volume:
            opts.append("z")
        flags += ["-v", f"{source}:{CONTAINER_CACHE_MOUNT}" + (":" + ",".join(opts) if opts else "")]
    tail = list(engine_argv[2:]) + ([command] if command is not None else [])
    return [engine_argv[0], "run", *flags, *tail]


def build_engine_update_argv(
    engine_bin: str,
    container: str,
    *,
    cpus: float | None = None,
    mem_mb: int | None = None,
    cpu_set: Iterable[int] | None = None,
    eng: EngineInfo | None = None,
) -> list[str] | None:
    """
    `<engine> update <flags> <container>` for grow-only resizing of a running container.
    Only emits flags the engine can enforce; returns None if no flag applies.
    """
    info = eng or EngineInfo()
    flags: list[str] = []
    exclusive = sorted(set(cpu_set or []))
    if exclusive:
        if info.cpuset:
            flags += ["--cpuset-cpus", format_cpu_list(exclusive)]
    elif cpus is not None and info.cpu:
        flags += ["--cpus", _fmt_cpus(cpus)]
    if mem_mb is not None and info.memory:
        flags += ["--memory", f"{int(mem_mb)}m"]
        if info.swap:
            flags += ["--memory-swap", f"{int(mem_mb)}m"]
    if not flags:
        return None
    return [engine_bin, "update", *flags, container]


def _cpuset_placer(pool: Pool) -> Callable[[int, set[int]], list[int] | None]:
    topo, allowed = dict(pool.topology or {}), list(pool.cpu_ids)

    def place(want: int, taken: set[int]) -> list[int] | None:
        return allocate_cpuset(topo, allowed, taken, want)

    return place


def _default_engine() -> str | None:
    """The engine `exec` would most likely run: FRAMAC_CONTAINER_ENGINE, else docker, else podman."""
    pref = (os.environ.get("FRAMAC_CONTAINER_ENGINE") or "auto").strip().lower()
    for name in [pref] if pref in ("docker", "podman") else ["docker", "podman"]:
        found = shutil.which(name)
        if found:
            return found
    return None


# ---------------------------------------------------------------------------
# Locks and leases
# ---------------------------------------------------------------------------


def _lock_fd(fd: int, blocking: bool) -> bool:
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))  # type: ignore[attr-defined]
            return True
        except BlockingIOError:
            return False
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EACCES):
                return False
            raise
    if sys.platform == "win32" and msvcrt is not None:
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    return True  # no locking primitive at all: best effort


class FileLock:
    """Exclusive lock on a file: fcntl.flock on POSIX, msvcrt.locking on Windows. Released by the OS on death."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self._fd: int | None = None

    @property
    def held(self) -> bool:
        return self._fd is not None

    def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
        if self._fd is not None:
            return True
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = None if timeout is None else time.monotonic() + timeout
        delay = 0.005
        try:
            while True:
                if _lock_fd(fd, blocking=blocking and deadline is None and msvcrt is None):
                    self._fd = fd
                    return True
                if not blocking or (deadline is not None and time.monotonic() >= deadline):
                    os.close(fd)
                    return False
                time.sleep(delay)
                delay = min(delay * 2, 0.05)
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_UN)  # type: ignore[attr-defined]
            elif sys.platform == "win32" and msvcrt is not None:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
        finally:
            os.close(fd)


def lock_is_held(path: Path | str) -> bool:
    """True when some live process holds the lock file (a dead holder's lock is released by the OS)."""
    path = Path(path)
    if not path.exists():
        return False
    probe_lock = FileLock(path)
    try:
        if probe_lock.acquire(blocking=False):
            probe_lock.release()
            return False
        return True
    except OSError:
        return True  # cannot tell: never reclaim on doubt


_LEASE_ID_RE = re.compile(r"^[0-9a-f]{12}$")


def new_lease_id() -> str:
    return secrets.token_hex(6)


@dataclass
class Grant:
    cpus: float
    mem_mb: int
    cpu_set: list[int] | None = None


@dataclass
class Lease:
    id: str
    cls: str
    key: str | None
    cpus: float
    mem_mb: int
    cpu_set: list[int] | None
    gated: bool
    grant_no: int
    single: bool  # no other lease was live when this one was granted
    pool_cpus: int
    pool_mem_mb: int
    waited: bool = False
    wait_s: float = 0.0  # monotonic seconds from the request to the grant (queue time when `waited`)
    warnings: list[str] = field(default_factory=list)
    lock: FileLock | None = field(default=None, repr=False)


def _mem_need(demand: dict, cpus: float) -> int:
    """Memory model of a demand at `cpus`: fixed, else base + per_cpu x cpus, raised to the history floor."""
    if demand.get("fixed_mem_mb"):
        return int(demand["fixed_mem_mb"])
    need = int(demand.get("mem_base_mb") or 0) + int(demand.get("mem_per_cpu_mb") or 0) * int(math.ceil(cpus - 1e-9))
    return max(need, int(demand.get("mem_floor_mb") or 0))


def _mem_for(demand: dict, cpus: float, pool_mem: int) -> int:
    return max(1, min(_mem_need(demand, cpus), int(pool_mem)))  # a demand larger than the pool is clamped to it


def _min_need(demand: dict, pool_cpus: float, pool_mem: int) -> tuple[float, int]:
    fixed = demand.get("fixed_cpus")
    cpus = (
        min(float(fixed), float(max(1, int(pool_cpus))))
        if fixed
        else float(_cpu_bounds(demand.get("min_cpus") or 1, demand.get("max_cpus"), pool_cpus)[0])
    )
    return cpus, _mem_for(demand, cpus, pool_mem)


def _fit(
    demand: dict,
    free_cpus: float,
    free_mem: int,
    pool_cpus: float,
    pool_mem: int,
    waiting_others: int,
    taken: set[int],
    placer: Callable[[int, set[int]], list[int] | None] | None,
    alone: bool = False,
) -> Grant | None:
    fixed = demand.get("fixed_cpus")
    if fixed:
        wanted: list[float] = [min(float(fixed), float(max(1, int(pool_cpus))))]
    else:
        is_wp = demand.get("class") == "wp"
        lo, hi = _cpu_bounds(demand.get("min_cpus") or 1, demand.get("max_cpus"), pool_cpus, alone=(alone and is_wp))
        share = int(max(0.0, free_cpus) + 1e-9) // (1 + max(0, waiting_others))
        top = max(lo, min(share, hi))
        wanted = [float(c) for c in range(top, lo - 1, -1)]  # lower CPUs until the memory fits
    for index, want in enumerate(wanted):
        cpu_set = None
        actual = want
        if placer is not None:
            cpu_set = placer(int(math.ceil(want - 1e-9)), taken)
            if not cpu_set:
                continue
            actual = float(len(cpu_set))
        mem = _mem_need(demand, actual)
        if mem > pool_mem:
            if index < len(wanted) - 1:
                continue  # fewer CPUs need less memory
            mem = max(1, int(pool_mem))  # larger than the whole pool even at the minimum: clamped to it
        if actual <= free_cpus + 1e-9 and mem <= free_mem:
            return Grant(cpus=actual, mem_mb=mem, cpu_set=cpu_set)
    return None


def _norm_run_dir(run_dir: Any) -> str | None:
    if not run_dir:
        return None
    s = str(run_dir).strip()
    if not s:
        return None
    try:
        return os.path.normcase(os.path.realpath(s))
    except OSError:
        return s


def _entry_runs_target_code(entry: dict) -> bool:
    if isinstance(entry.get("runs_target_code"), bool):
        return bool(entry["runs_target_code"])
    cls_obj = CLASSES.get(str(entry.get("class") or ""))
    return bool(cls_obj.runs_target_code) if cls_obj else True


def _run_dir_conflict(a: dict, b: dict) -> bool:
    """
    A `cache_mode='rw'` container and a `runs_target_code=True` container must never run
    concurrently on the same `run_dir`, because both bind-mount `<run_dir>:/workspace:rw`
    and target code could mutate sources/outputs while the `rw` container writes the shared store.
    """
    ra, rb = _norm_run_dir(a.get("run_dir")), _norm_run_dir(b.get("run_dir"))
    if not ra or not rb or ra != rb:
        return False
    a_rw = a.get("cache_mode") == "rw"
    b_rw = b.get("cache_mode") == "rw"
    a_tc = _entry_runs_target_code(a)
    b_tc = _entry_runs_target_code(b)
    return (a_rw and b_tc) or (b_rw and a_tc)


def _queue(entries: list[dict]) -> list[dict]:
    """
    Waiting gated tickets in service order: the run (run dir) holding the fewest granted gated
    leases first, then FIFO. Concurrent runs, of the same target or of different ones, so share
    the pool instead of one run's burst of tickets holding every other run behind it.
    """
    waiting = [e for e in entries if e.get("state") == "waiting" and e.get("gated", True)]
    held: dict[str | None, int] = {}
    for e in entries:
        if e.get("state") == "granted" and e.get("gated", True):
            rd = _norm_run_dir(e.get("run_dir"))
            held[rd] = held.get(rd, 0) + 1
    return sorted(
        waiting,
        key=lambda e: (held.get(_norm_run_dir(e.get("run_dir")), 0), int(e.get("seq") or 0), str(e.get("id"))),
    )


def plan_grant(
    me: dict,
    entries: list[dict],
    pool_cpus: float,
    pool_mem: int,
    placer: Callable[[int, set[int]], list[int] | None] | None = None,
    *,
    live_mem_mb: int | None = None,
) -> Grant | None:
    """
    Grant for ticket `me` now, or None to keep waiting. CPUs are elastic:
    clamp(free // (1 + waiting), min, min(max or pool, max(min, pool // 2))), lowered until the
    memory (base + per_cpu x cpus, raised by history) fits. Tickets are served in `_queue` order
    (the run holding the fewest grants first, then FIFO); a later ticket is granted first
    (backfill) only when the head of the queue still fits afterwards.
    A `cache_mode='rw'` ticket and a `runs_target_code=True` ticket on the same `run_dir` are
    mutually exclusive.
    When `live_mem_mb` is provided (container broker's live cgroup working set) and at least one
    gated lease is already running, memory admission accounts for `max(leased_mem, live_mem_mb)`
    so jobs that overrun their lease reservations cannot push additional concurrent jobs into OOM.
    When no gated lease is running, `live_mem_mb` never blocks the sole next job (no deadlock).
    """
    granted_all = [e for e in entries if e.get("state") == "granted"]
    if any(_run_dir_conflict(me, e) for e in granted_all):
        return None
    granted = [e for e in granted_all if e.get("gated", True)]
    free_cpus = pool_cpus - sum(float(e.get("cpus") or 0) for e in granted)
    lease_used_mem = sum(int(e.get("mem_mb") or 0) for e in granted)
    used_mem = (
        max(lease_used_mem, int(live_mem_mb))
        if (granted and live_mem_mb is not None and live_mem_mb > 0)
        else lease_used_mem
    )
    free_mem = int(pool_mem) - used_mem
    queue = _queue(entries)
    if not any(e.get("id") == me.get("id") for e in queue):
        queue = _queue([*queue, {**me, "state": "waiting", "gated": True}])
    taken: set[int] = set()
    for e in granted:
        taken.update(int(c) for c in e.get("cpu_set") or [])
    waiting_others = len(queue) - 1
    alone = (not granted) and (waiting_others == 0)
    cls_name = me.get("class") or (me.get("demand") or {}).get("class")
    if cls_name and "class" not in me["demand"]:
        me["demand"]["class"] = cls_name
    grant = _fit(me["demand"], free_cpus, free_mem, pool_cpus, pool_mem, waiting_others, taken, placer, alone=alone)
    if grant is None:
        return None
    head = queue[0]
    if head.get("id") != me.get("id"):
        if _run_dir_conflict(me, head):
            return None
        need_cpus, need_mem = _min_need(head["demand"], pool_cpus, pool_mem)
        if need_cpus > free_cpus - grant.cpus + 1e-9 or need_mem > free_mem - grant.mem_mb:
            return None
    return grant


def queue_position(lease_id: str, entries: list[dict]) -> tuple[int, int]:
    ids = [e.get("id") for e in _queue(entries)]
    return (ids.index(lease_id) + 1 if lease_id in ids else 0), len(ids)


def rebalance_grants(
    entries: list[dict],
    pool_cpus: float,
    pool_mem: int,
    placer: Callable[[int, set[int]], list[int] | None] | None = None,
) -> list[dict]:
    """
    Plan grow-only CPU/memory increases for running elastic container leases when the queue is
    empty and free pool resources exist. Never shrinks CPUs or memory (shrinking `--memory` below
    a running container's resident usage can kill or fail it).
    """
    if _queue(entries):
        return []
    granted = sorted(
        (e for e in entries if e.get("state") == "granted" and e.get("gated", True)),
        key=lambda e: (int(e.get("seq") or 0), str(e.get("id"))),
    )
    if not granted:
        return []
    used_cpus = sum(float(e.get("cpus") or 0) for e in granted)
    used_mem = sum(int(e.get("mem_mb") or 0) for e in granted)
    free_cpus = float(pool_cpus) - used_cpus
    free_mem = int(pool_mem) - used_mem
    if free_cpus <= 1e-9 and free_mem <= 0:
        return []

    eligible: list[dict] = []
    for e in granted:
        if not e.get("container"):
            continue
        demand = e.get("demand") or {}
        if demand.get("fixed_cpus") or demand.get("fixed_mem_mb"):
            continue
        cur_cpus = float(e.get("cpus") or 1)
        cur_mem = int(e.get("mem_mb") or 0)
        _lo, hi = _cpu_bounds(demand.get("min_cpus") or 1, demand.get("max_cpus"), pool_cpus)
        target_mem_at_cur = _mem_for(demand, cur_cpus, pool_mem)
        if cur_cpus + 1e-9 < hi or cur_mem < target_mem_at_cur:
            eligible.append(e)
    if not eligible:
        return []

    taken: set[int] = set()
    for e in granted:
        taken.update(int(c) for c in (e.get("cpu_set") or []))

    alone = len(granted) == 1
    updates: list[dict] = []
    for idx, e in enumerate(eligible):
        remaining = len(eligible) - idx
        demand = e.get("demand") or {}
        cls_name = e.get("class") or demand.get("class")
        is_wp = cls_name == "wp"
        cur_cpus = float(e.get("cpus") or 1)
        cur_mem = int(e.get("mem_mb") or 0)
        cur_cpuset = sorted(int(c) for c in (e.get("cpu_set") or []))
        _lo, hi = _cpu_bounds(demand.get("min_cpus") or 1, demand.get("max_cpus"), pool_cpus, alone=(alone and is_wp))
        extra_share = int(math.floor(max(0.0, free_cpus) / remaining + 1e-9))
        if extra_share == 0 and free_cpus >= 1.0 - 1e-9:
            extra_share = 1
        cur_int = int(math.ceil(cur_cpus - 1e-9))
        top = max(cur_int, min(int(hi), int(math.floor(cur_cpus + extra_share + 1e-9))))
        for want in range(top, cur_int - 1, -1):
            actual = max(cur_cpus, float(want))
            new_cpuset: list[int] | None = list(cur_cpuset) if cur_cpuset else None
            if (cur_cpuset or placer is not None) and actual > cur_cpus + 1e-9:
                if placer is None:
                    continue
                need_extra = int(math.ceil(actual - 1e-9)) - len(cur_cpuset)
                if need_extra > 0:
                    added = placer(need_extra, taken)
                    if not added:
                        continue
                    new_cpuset = sorted(set(cur_cpuset) | set(added))
                    actual = float(len(new_cpuset))
            delta_cpus = actual - cur_cpus
            if delta_cpus < -1e-9 or delta_cpus > free_cpus + 1e-9:
                continue
            new_mem = max(cur_mem, _mem_for(demand, actual, pool_mem))
            delta_mem = new_mem - cur_mem
            if delta_mem < 0 or delta_mem > free_mem:
                continue
            if delta_cpus > 1e-9 or delta_mem > 0:
                updates.append(
                    {
                        "id": str(e["id"]),
                        "container": str(e["container"]),
                        "engine": e.get("engine"),
                        "old_cpus": cur_cpus,
                        "cpus": actual,
                        "old_mem_mb": cur_mem,
                        "mem_mb": new_mem,
                        "old_cpu_set": cur_cpuset or None,
                        "cpu_set": new_cpuset,
                    }
                )
                free_cpus -= delta_cpus
                free_mem -= delta_mem
                if new_cpuset:
                    taken.update(new_cpuset)
                break
    return updates


class Broker:
    """
    Leases over a pool, shared by every process using the same broker dir:
    leases/<id>.json records a ticket or grant; leases/<id>.lock is held by its owner for the
    lease's lifetime, so a lock that can be taken means the owner died and the lease is reclaimed
    (unless `container_alive` says its container still runs). broker.lock serializes decisions.
    The pool is re-measured on every attempt, so a shrink blocks new grants; grants are never
    preempted. Light (ungated) classes are registered but never wait and never count.

    A granted lease whose holder died while its container still runs is an orphan: nobody reads
    its output or waits for it (on Windows a killed client runs no signal handler, so it never
    stops its container). It stays counted against the pool while the container runs. With
    `container_kill`, a reaping pass (`entries(reap=True)`: acquire, rebalance, gc) kills
    it once it has been orphaned for `orphan_grace_s`, and again every `orphan_retry_s` while it
    still runs; only containers named `framac-<lease id>`, and only when a fresh `container_alive`
    says True (never when it cannot tell). The lease is dropped once the container is gone.
    """

    def __init__(
        self,
        directory: Path | str,
        pool_fn: Callable[[], Any],
        *,
        history_fn: Callable[[str, str | None], int | None] | None = None,
        live_mem_fn: Callable[[], int | None] | None = None,
        placer: Callable[[int, set[int]], list[int] | None] | None = None,
        container_alive: Callable[[dict], bool | None] | None = None,
        container_kill: Callable[[dict], bool] | None = None,
        poll: float = 0.1,
        max_poll: float = 0.5,
        orphan_recheck_s: float = 5.0,
        orphan_grace_s: float = DEFAULT_ORPHAN_GRACE_S,
        orphan_retry_s: float = 30.0,
        clock: Callable[[], float] = time.time,
        log: Any = None,
    ) -> None:
        self.dir = Path(directory)
        self.leases = self.dir / "leases"
        self.leases.mkdir(parents=True, exist_ok=True)
        self.pool_fn = pool_fn
        self.history_fn = history_fn
        self.live_mem_fn = live_mem_fn
        self.placer = placer
        self.container_alive = container_alive
        self.container_kill = container_kill
        self.poll = poll
        self.max_poll = max_poll
        self.orphan_recheck_s = orphan_recheck_s
        self.orphan_grace_s = orphan_grace_s
        self.orphan_retry_s = orphan_retry_s
        self.clock = clock
        self.log = log
        self._fresh_alive: dict[str, bool | None] = {}  # container_alive answers of the current entries() pass

    def _live_mem_mb(self) -> int | None:
        if self.live_mem_fn is None:
            return None
        with contextlib.suppress(Exception):
            val = self.live_mem_fn()
            return int(val) if val is not None and val >= 0 else None
        return None

    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        lock = FileLock(self.dir / "broker.lock")
        lock.acquire()
        try:
            yield
        finally:
            lock.release()

    def _counters(self) -> dict[str, int]:
        data = _load_json(self.dir / "counters.json")
        data = data if isinstance(data, dict) else {}
        return {"seq": int(data.get("seq") or 0), "grants": int(data.get("grants") or 0)}

    def _write_entry(self, entry: dict) -> None:
        clean = {k: v for k, v in entry.items() if k not in ("alive", "orphaned")}
        _write_json(self.leases / f"{entry['id']}.json", clean)

    def _drop(self, lease_id: str) -> None:
        _unlink(self.leases / f"{lease_id}.json")
        _unlink(self.leases / f"{lease_id}.lock")

    def _container_running(self, entry: dict) -> bool:
        now = self.clock()
        if "orphan_running" in entry and now - float(entry.get("orphan_checked_at") or 0) < self.orphan_recheck_s:
            return bool(entry["orphan_running"])
        running = self.container_alive(entry) if self.container_alive else False
        self._fresh_alive[str(entry.get("id"))] = running  # what _reap_orphan may act on, this pass only
        keep = True if running is None else bool(running)  # cannot tell: keep it, re-check later
        entry["orphan_checked_at"], entry["orphan_running"] = now, keep
        with contextlib.suppress(OSError):
            self._write_entry(entry)
        return keep

    def _reap_orphan(self, entry: dict) -> None:
        """Kill an orphan's container once its grace has passed (see the class docstring); never drops the entry."""
        if self.container_kill is None or self.container_alive is None:
            return
        lid = str(entry.get("id") or "")
        container = entry.get("container")
        if not _LEASE_ID_RE.fullmatch(lid) or container != f"framac-{lid}":
            return  # not a container this broker named: never touch it
        now = self.clock()
        if entry.get("orphan_since") is None:
            entry["orphan_since"] = now
            self._report(f"lease {lid}: holder gone, container {container} still running")
            with contextlib.suppress(OSError):
                self._write_entry(entry)
        if now - float(entry["orphan_since"]) < self.orphan_grace_s:
            return
        last = entry.get("orphan_kill_at")
        if last is not None and now - float(last) < self.orphan_retry_s:
            return
        # Act only on an answer `<engine> ps` gave in this pass (at most one per orphan_recheck_s), and only on a
        # definite True: never on a cached or unknown one.
        if self._fresh_alive.get(lid) is not True:
            return
        entry["orphan_kill_at"] = now
        entry["orphan_kills"] = int(entry.get("orphan_kills") or 0) + 1
        entry.pop("orphan_checked_at", None)  # look again on the next pass
        entry.pop("orphan_running", None)
        with contextlib.suppress(OSError):
            self._write_entry(entry)
        self._report(
            f"lease {lid}: holder gone for {now - float(entry['orphan_since']):.0f}s, "
            f"killing orphaned container {container}"
        )
        try:
            started = self.container_kill(entry)
        except Exception as exc:  # a failed kill is retried after orphan_retry_s
            self._report(f"lease {lid}: cannot kill {container}: {exc}")
            return
        if not started:
            self._report(f"lease {lid}: cannot kill {container}")

    def entries(self, reap: bool = True) -> list[dict]:
        """Live tickets and leases (call under `locked()`); dead holders' entries are reclaimed when `reap`."""
        out: list[dict] = []
        self._fresh_alive = {}
        for path in sorted(self.leases.glob("*.json")):
            lease_id = path.stem
            if not _LEASE_ID_RE.fullmatch(lease_id):
                continue
            entry = _load_json(path)
            alive = lock_is_held(self.leases / f"{lease_id}.lock")
            if not isinstance(entry, dict) or entry.get("id") != lease_id:
                if not alive and reap:
                    self._drop(lease_id)
                continue
            entry["alive"] = alive
            if alive and reap and "orphan_since" in entry:  # its holder is back: restart the grace if it dies
                entry.pop("orphan_since", None)
                entry.pop("orphan_kill_at", None)
                with contextlib.suppress(OSError):
                    self._write_entry(entry)
            if not alive:
                if (
                    entry.get("state") == "granted"
                    and entry.get("container")
                    and self.container_alive is not None
                    and self._container_running(entry)
                ):
                    entry["orphaned"] = True
                    if reap:
                        self._reap_orphan(entry)
                elif reap:
                    self._drop(lease_id)
                    continue
            out.append(entry)
        return out

    def acquire(
        self,
        cls_name: str,
        key: str | None = None,
        *,
        fixed_cpus: float | None = None,
        fixed_mem_mb: int | None = None,
        mem_floor_mb: int | None = None,
        lease_id: str | None = None,
        extra: dict | None = None,
        timeout: float | None = None,
    ) -> Lease:
        cls = CLASSES[cls_name]
        lid = lease_id or new_lease_id()
        started = time.monotonic()
        lock = FileLock(self.leases / f"{lid}.lock")
        lock.acquire()
        try:
            lease = self._acquire(lid, lock, cls, key, fixed_cpus, fixed_mem_mb, mem_floor_mb, extra or {}, timeout)
            lease.wait_s = max(0.0, time.monotonic() - started)
            return lease
        except BaseException:
            with contextlib.suppress(Exception), self.locked():
                _unlink(self.leases / f"{lid}.json")
            lock.release()
            _unlink(self.leases / f"{lid}.lock")
            raise

    def _grant(
        self, entry: dict, grant: Grant, pool: Any, single: bool, warnings: list[str], lock: FileLock, waited: bool
    ) -> Lease:
        counters = self._counters()
        counters["grants"] += 1
        entry.update(
            state="granted",
            cpus=grant.cpus,
            mem_mb=grant.mem_mb,
            cpu_set=grant.cpu_set,
            grant_no=counters["grants"],
            granted_at=_utc_now(),
            pool={"cpus": int(pool.cpus), "mem_mb": int(pool.mem_mb)},
        )
        _write_json(self.dir / "counters.json", counters)
        self._write_entry(entry)
        return Lease(
            id=entry["id"],
            cls=entry["class"],
            key=entry.get("key"),
            cpus=grant.cpus,
            mem_mb=grant.mem_mb,
            cpu_set=grant.cpu_set,
            gated=bool(entry.get("gated", True)),
            grant_no=counters["grants"],
            single=single,
            pool_cpus=int(pool.cpus),
            pool_mem_mb=int(pool.mem_mb),
            waited=waited,
            warnings=warnings,
            lock=lock,
        )

    def _acquire(
        self,
        lid: str,
        lock: FileLock,
        cls: JobClass,
        key: str | None,
        fixed_cpus: float | None,
        fixed_mem_mb: int | None,
        mem_floor_mb: int | None,
        extra: dict,
        timeout: float | None,
    ) -> Lease:
        hist = None
        if self.history_fn is not None:
            with contextlib.suppress(Exception):
                hist = self.history_fn(cls.name, key)
        floor = max(v for v in (mem_floor_mb or 0, hist or 0))
        demand = {
            "class": cls.name,
            "min_cpus": cls.min_cpus,
            "max_cpus": cls.max_cpus,
            "mem_base_mb": cls.mem_base_mb,
            "mem_per_cpu_mb": cls.mem_per_cpu_mb,
            "mem_floor_mb": floor or None,
            "fixed_cpus": float(fixed_cpus) if fixed_cpus else None,
            "fixed_mem_mb": int(fixed_mem_mb) if fixed_mem_mb else None,
        }
        runs_tc = extra.pop("runs_target_code", None)
        if runs_tc is None:
            runs_tc = cls.runs_target_code
        entry = {
            "id": lid,
            "state": "waiting",
            "class": cls.name,
            "key": key,
            "gated": cls.gated,
            "runs_target_code": runs_tc,
            "pid": os.getpid(),
            "host": socket.gethostname(),
            "created_at": _utc_now(),
            "demand": demand,
            **extra,
        }
        warnings: list[str] = []
        pool = self.pool_fn()
        need_cpus = float(fixed_cpus) if fixed_cpus else float(cls.min_cpus)
        if need_cpus > pool.cpus:
            warnings.append(
                f"{cls.name} asks for {_fmt_cpus(need_cpus)} CPUs but the pool has {pool.cpus}: clamped to the pool"
            )
        model_mem = fixed_mem_mb or max(cls.mem_base_mb + cls.mem_per_cpu_mb * int(math.ceil(need_cpus)), floor)
        if model_mem > pool.mem_mb:
            warnings.append(f"{cls.name} needs {model_mem} MiB but the pool has {pool.mem_mb} MiB: clamped to the pool")
        for w in warnings:
            self._report(w)
        with self.locked():
            self._sweep_locks()
            counters = self._counters()
            counters["seq"] += 1
            entry["seq"] = counters["seq"]
            _write_json(self.dir / "counters.json", counters)
            others = [e for e in self.entries() if e.get("state") == "granted"]
            if not cls.gated:
                conflicting = [e for e in others if _run_dir_conflict(entry, e)]
                if not conflicting:
                    cpus = min(need_cpus, float(max(1, pool.cpus)))
                    return self._grant(
                        entry,
                        Grant(cpus, _mem_for(demand, cpus, pool.mem_mb)),
                        pool,
                        not others,
                        warnings,
                        lock,
                        waited=False,
                    )
                self._report(
                    f"{cls.name} lease {lid} waiting on run-dir conflict on {entry.get('run_dir')} "
                    f"with {[c.get('id') for c in conflicting]}"
                )
            self._write_entry(entry)
        deadline = None if timeout is None else time.monotonic() + timeout
        delay, last_pos, last_report, waited = self.poll, None, 0.0, False
        last_granted_ids: frozenset[str] | None = None
        need_history_refresh = False
        while True:
            if need_history_refresh and self.history_fn is not None and not fixed_mem_mb:
                need_history_refresh = False
                new_hist = None
                with contextlib.suppress(Exception):
                    new_hist = self.history_fn(cls.name, key)
                new_floor = max(mem_floor_mb or 0, new_hist or 0) or None
                if new_floor != demand["mem_floor_mb"]:
                    demand["mem_floor_mb"] = new_floor
                    entry["demand"] = dict(demand)
                    with self.locked():
                        self._write_entry(entry)
            live_mem: int | None = None
            with self.locked():
                entries = self.entries()
                if not any(e.get("id") == lid for e in entries):  # reclaimed by mistake: register again
                    self._write_entry(entry)
                    entries.append(dict(entry))
                pool = self.pool_fn()
                if not cls.gated:
                    others = [e for e in entries if e.get("id") != lid and e.get("state") == "granted"]
                    if not any(_run_dir_conflict(entry, e) for e in others):
                        cpus = min(need_cpus, float(max(1, pool.cpus)))
                        return self._grant(
                            entry,
                            Grant(cpus, _mem_for(demand, cpus, pool.mem_mb)),
                            pool,
                            not others,
                            warnings,
                            lock,
                            waited,
                        )
                    grant = None
                else:
                    cur_granted_ids = frozenset(
                        str(e.get("id")) for e in entries if e.get("state") == "granted" and e.get("gated", True)
                    )
                    if (
                        self.history_fn is not None
                        and not fixed_mem_mb
                        and last_granted_ids is not None
                        and cur_granted_ids != last_granted_ids
                    ):
                        # A peer lease finished or started; re-check history (e.g. newly measured sibling shard)
                        # outside broker.lock before admitting this waiting ticket.
                        last_granted_ids = cur_granted_ids
                        if deadline is not None and time.monotonic() >= deadline:
                            raise TimeoutError(f"no {cls.name} lease within {timeout:.0f}s")
                        need_history_refresh = True
                        continue
                    last_granted_ids = cur_granted_ids
                    live_mem = self._live_mem_mb()
                    grant = plan_grant(entry, entries, pool.cpus, pool.mem_mb, self.placer, live_mem_mb=live_mem)
                    if grant is not None:
                        others = [e for e in entries if e.get("id") != lid and e.get("state") == "granted"]
                        return self._grant(entry, grant, pool, not others, warnings, lock, waited)
                pos, total = queue_position(lid, entries)
                used_cpus = sum(
                    float(e.get("cpus") or 0) for e in entries if e.get("state") == "granted" and e.get("gated", True)
                )
                used_mem = sum(
                    int(e.get("mem_mb") or 0) for e in entries if e.get("state") == "granted" and e.get("gated", True)
                )
            waited = True
            now = time.monotonic()
            if pos != last_pos or now - last_report >= 30.0:
                mem_status = (
                    f"{used_mem} MiB leased / {live_mem} MiB live of {pool.mem_mb} MiB"
                    if live_mem is not None and live_mem > used_mem
                    else f"{used_mem}/{pool.mem_mb} MiB"
                )
                self._report(
                    f"{cls.name} lease {lid} waiting: #{pos} of {total} in queue "
                    f"(in use {_fmt_cpus(used_cpus)}/{pool.cpus} CPUs, {mem_status})"
                )
                last_pos, last_report = pos, now
            if deadline is not None and now >= deadline:
                raise TimeoutError(f"no {cls.name} lease within {timeout:.0f}s")
            time.sleep(delay)
            delay = min(delay * 1.5, self.max_poll)

    def is_single(self, lease: Lease) -> bool:
        """Whether `lease` has been the only granted lease since it was granted (call before `release`)."""
        with self.locked():
            counters = self._counters()
            others = [e for e in self.entries(reap=False) if e.get("id") != lease.id and e.get("state") == "granted"]
            return bool(lease.single and counters["grants"] == lease.grant_no and not others)

    def release(self, lease: Lease) -> bool:
        """Drop the lease. True when it was the only lease from grant to release (a single job)."""
        single = False
        try:
            with self.locked():
                counters = self._counters()
                others = [
                    e for e in self.entries(reap=False) if e.get("id") != lease.id and e.get("state") == "granted"
                ]
                single = lease.single and counters["grants"] == lease.grant_no and not others
                _unlink(self.leases / f"{lease.id}.json")
        finally:
            if lease.lock is not None:
                lease.lock.release()
            _unlink(self.leases / f"{lease.id}.lock")
        return single

    def rebalance(
        self,
        *,
        eng: EngineInfo | None = None,
        runner: Callable[..., Any] | None = None,
        dry_run: bool = False,
    ) -> list[dict]:
        """
        Grow running elastic container leases when the queue is empty and free pool resources exist.
        Never shrinks CPUs or memory. Runs `<engine> update` and updates the lease JSON on success.
        """
        run = runner or subprocess.run
        applied: list[dict] = []
        plans_to_run: list[tuple[dict, list[str]]] = []
        with self.locked():
            entries = self.entries(reap=True)
            pool = self.pool_fn()
            if pool is None:
                return []
            placer = self.placer
            if placer is None and isinstance(pool, Pool) and pool.topology and pool.cpu_ids:
                if any(e.get("cpu_set") for e in entries) or (eng and pin_plan(pool, eng).exclusive):
                    placer = _cpuset_placer(pool)
            plans = rebalance_grants(entries, pool.cpus, pool.mem_mb, placer)
            if not plans:
                return []
            by_id = {str(e["id"]): e for e in entries}
            for plan in plans:
                entry = by_id.get(plan["id"])
                if entry is None:
                    continue
                engine_bin = str(plan.get("engine") or _default_engine() or "docker")
                use_eng = eng or engine_info(engine_bin, cache_dir=self.dir, runner=runner)
                argv = build_engine_update_argv(
                    engine_bin,
                    plan["container"],
                    cpus=plan["cpus"] if plan["cpus"] > plan["old_cpus"] + 1e-9 else None,
                    mem_mb=plan["mem_mb"] if plan["mem_mb"] > plan["old_mem_mb"] else None,
                    cpu_set=plan["cpu_set"] if plan["cpu_set"] != plan["old_cpu_set"] else None,
                    eng=use_eng,
                )
                if argv is None:
                    continue
                plans_to_run.append((plan, argv))

        for plan, argv in plans_to_run:
            rec = {**plan, "argv": argv, "applied": False}
            if dry_run:
                applied.append(rec)
                continue
            try:
                proc = run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15)
                if proc.returncode == 0:
                    with self.locked():
                        current = self.entries(reap=False)
                        entry = next((e for e in current if str(e.get("id")) == str(plan["id"])), None)
                        if entry is not None:
                            entry["cpus"] = plan["cpus"]
                            entry["mem_mb"] = plan["mem_mb"]
                            entry["cpu_set"] = plan["cpu_set"]
                            entry["rebalanced_at"] = _utc_now()
                            self._write_entry(entry)
                    rec["applied"] = True
                else:
                    rec["error"] = proc.stderr.strip() or f"exit code {proc.returncode}"
            except subprocess.TimeoutExpired as exc:
                rec["error"] = f"timed out after {exc.timeout}s"
            except (OSError, subprocess.SubprocessError) as exc:
                rec["error"] = str(exc)
            applied.append(rec)
        return applied

    def _sweep_locks(self) -> None:
        """Remove lock files left without a lease (Windows cannot delete a file another process is probing)."""
        leases = {p.stem for p in self.leases.glob("*.json")}
        for path in self.leases.glob("*.lock"):
            if path.stem not in leases and _LEASE_ID_RE.fullmatch(path.stem) and not lock_is_held(path):
                _unlink(path)

    def gc(self) -> list[str]:
        """Reclaim dead holders' leases and stray lock files; returns the reclaimed ids."""
        with self.locked():
            before = {p.stem for p in self.leases.glob("*.json")}
            alive = {e["id"] for e in self.entries(reap=True)}
            self._sweep_locks()
        return sorted(before - alive)

    def _report(self, message: str) -> None:
        if self.log is not None:
            print(f"[resources] {message}", file=self.log, flush=True)
