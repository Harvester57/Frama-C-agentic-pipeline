"""Machine, cgroup, filesystem, container engine, and pool probing for resources.py."""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import secrets
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from patterns import parse_mem


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve an attribute through the resources facade when patched by tests."""
    for mod_name in ("resources", "scripts.resources"):
        mod = sys.modules.get(mod_name)
        if mod is not None and hasattr(mod, name):
            return getattr(mod, name)
    return default


# Fixed per-process limits (never scaled with the machine; see module docstring).
WP_MEMLIMIT_MB = 1000
FUZZ_RSS_LIMIT_MB = 2048
FRAMAC_KERNEL_RESERVE_MB = 768
FUZZ_WORKER_OVERHEAD_MB = 512
FUZZ_RSS_WORKER_FLOOR_MB = 512
FUZZ_RSS_SAFETY_MARGIN = 1.5
FUZZ_SPIKE_CUSHION_MB = 2048
DEFAULT_PIDS_LIMIT = 4096
# Minimum share of an unsharded module's Eva memory retained by any shard before a shard of the
# same plan has been measured. Every shard still parses and annotates the whole program and runs
# Eva over shared library core functions, so memory does not shrink linearly with 1/k (QCBOR run-2:
# 1/8 shards reached 2.9-4.2 GiB RSS vs a 4.78 GiB timed-out unsharded run -> ~0.6-0.88x).
EVA_SHARD_MEM_FLOOR_SHARE = 0.6

PROBE_MEMO_S = 5.0
ENGINE_INFO_MAX_AGE_S = 30.0
HISTORY_DIR = Path("state") / "resource-history"
CONTAINER_CACHE_MOUNT = "/framac-cache"
CONTAINER_RUN_DIR = Path("/framac-run")  # the run dir inside every pipeline container


@dataclass(frozen=True)
class Budget:
    cpus: int
    mem_mb: int
    source: str


@dataclass(frozen=True)
class JobClass:
    name: str
    runs_target_code: bool
    min_cpus: int
    max_cpus: int | None  # None: elastic, up to the pool
    mem_base_mb: int
    mem_per_cpu_mb: int
    gated: bool = True
    idempotent: bool = False
    wall_timeout_s: int | None = None


CLASSES: dict[str, JobClass] = {
    "light": JobClass("light", False, 1, 1, 1024, 0, gated=False, idempotent=True),
    "wp": JobClass("wp", False, 1, 8, FRAMAC_KERNEL_RESERVE_MB, WP_MEMLIMIT_MB, idempotent=True, wall_timeout_s=3600),
    "eva": JobClass("eva", False, 1, 1, 2048, 0, idempotent=True, wall_timeout_s=7200),
    # One Frama-C parse of a link unit for the Phase 0 model (phase0_model.py): one kernel, no analysis.
    "parse": JobClass("parse", False, 1, 1, 2048, 0, idempotent=True, wall_timeout_s=1800),
    "build": JobClass("build", False, 1, 4, 2048, 0, idempotent=True, wall_timeout_s=3600),
    # Stage-1 Frama-C E-ACSL over ~100-TU modules (e.g. c-ares adig, 98 TUs) OOMs at 2048 MiB
    # and compiles cleanly at 4096 MiB; Phase 0 parse peak scaling can raise the floor further.
    "guardrail": JobClass("guardrail", True, 1, 2, 4096, 0, wall_timeout_s=1800),
    "fuzz": JobClass(
        "fuzz",
        True,
        1,
        16,
        FUZZ_WORKER_OVERHEAD_MB,
        int(FUZZ_RSS_LIMIT_MB * 1.25),
        wall_timeout_s=None,
    ),
    "replay": JobClass("replay", True, 1, 1, 1024, 0, idempotent=True, wall_timeout_s=1800),
    "selftest": JobClass("selftest", True, 1, 1, 1024, 0, idempotent=True, wall_timeout_s=1800),
    "verify": JobClass("verify", True, 1, None, 2048, 1024),
    "phase-static": JobClass("phase-static", False, 2, None, 2048, 1024),
    "phase-dynamic": JobClass("phase-dynamic", True, 2, None, 2048, 1536),
}

WP_NOMINAL_CPUS = 4
DEFAULT_MAX_AGENTS = 16
AGENT_DUTY = 2.0  # agents spend at least half their time in LLM inference


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _say(message: str) -> None:
    print(f"[resources] {message}", file=sys.stderr, flush=True)


def _is_real_root(root: Path) -> bool:
    return str(root) in ("/", "\\")


def _probe_root(root: Path | str | None = "/") -> Path:
    """The tree probes read: `root`, or FRAMAC_PROBE_ROOT (a test/debug hook) in place of the real '/'."""
    path = Path(root if root is not None else "/")
    override = (os.environ.get("FRAMAC_PROBE_ROOT") or "").strip()
    if override and _is_real_root(path):
        return Path(override)
    return path


def _join(root: Path, abs_path: str) -> Path:
    return Path(root) / abs_path.lstrip("/")


def _read_file(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError, ValueError):
        return None


def _read(root: Path, rel: str) -> str | None:
    return _read_file(_join(Path(root), rel))


def _env_int(name: str) -> int | None:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return None
    try:
        value = int(float(raw))
    except ValueError:
        return None
    return value if value > 0 else None


def _env_float(name: str) -> float | None:
    raw = (os.environ.get(name) or "").strip()
    try:
        value = float(raw) if raw else None
    except ValueError:
        return None
    return value if value is not None and value > 0 else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return int(str(value).strip())
    except ValueError:
        return None


def _fmt_cpus(value: float) -> str:
    v = float(value)
    if abs(v - round(v)) < 1e-9:
        return str(int(round(v)))
    return f"{v:.2f}".rstrip("0").rstrip(".")


def _load_json(path: Path, max_bytes: int = 1 << 20) -> Any:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _retry_os(fn: Callable[[], Any], attempts: int = 50) -> Any:
    """Retry an operation that Windows refuses while another process briefly has the file open."""
    for attempt in range(attempts):
        try:
            return fn()
        except PermissionError:
            if attempt == attempts - 1:
                raise
            time.sleep(0.01)
    return None


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}.tmp")
    tmp.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    try:
        _retry_os(lambda: os.replace(tmp, path))
    except OSError:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


def _unlink(path: Path) -> None:
    def _rm() -> None:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()

    with contextlib.suppress(OSError):
        _retry_os(_rm, attempts=20)


def parse_cpu_list(text: str | None) -> list[int]:
    """'0-3,8,10-11' -> [0, 1, 2, 3, 8, 10, 11]."""
    out: list[int] = []
    for part in (text or "").replace("\n", ",").split(","):
        part = part.strip()
        if not part:
            continue
        lo, _, hi = part.partition("-")
        try:
            out.extend(range(int(lo), int(hi or lo) + 1))
        except ValueError:
            continue
    return sorted(set(out))


def format_cpu_list(ids: Iterable[int]) -> str:
    """[0, 1, 2, 3, 8, 10, 11] -> '0-3,8,10-11' (the --cpuset-cpus syntax)."""
    values = sorted(set(ids))
    parts: list[str] = []
    start = prev = None
    for v in values:
        if start is None:
            start = prev = v
        elif v == prev + 1:  # type: ignore[operator]
            prev = v
        else:
            parts.append(f"{start}-{prev}" if start != prev else f"{start}")
            start = prev = v
    if start is not None:
        parts.append(f"{start}-{prev}" if start != prev else f"{start}")
    return ",".join(parts)


def parse_slurm_cpus_per_node(value: str | None, node_index: int = 0) -> int | None:
    """SLURM_JOB_CPUS_PER_NODE ('4(x2),2' -> 4, 4, 2 per node): the count of node `node_index`."""
    counts: list[int] = []
    for part in (value or "").split(","):
        m = re.fullmatch(r"\s*(\d+)(?:\(x(\d+)\))?\s*", part)
        if m:
            counts.extend([int(m.group(1))] * int(m.group(2) or 1))
    if not counts:
        return None
    return counts[node_index] if 0 <= node_index < len(counts) else counts[0]


def slurm_limits(env: dict[str, str] | None = None) -> tuple[int | None, int | None]:
    """(CPUs, MiB) of this node's Slurm allocation, from the SLURM_* environment."""
    env = dict(os.environ) if env is None else env
    node = _int(env.get("SLURM_NODEID")) or 0
    cpu_values = [
        v
        for v in (
            _int(env.get("SLURM_CPUS_ON_NODE")),
            _int(env.get("SLURM_CPUS_PER_TASK")),
            parse_slurm_cpus_per_node(env.get("SLURM_JOB_CPUS_PER_NODE"), node),
        )
        if v and v > 0
    ]
    cpus = min(cpu_values) if cpu_values else None
    mem = _int(env.get("SLURM_MEM_PER_NODE"))
    if not mem:
        per_cpu = _int(env.get("SLURM_MEM_PER_CPU"))
        mem = per_cpu * cpus if per_cpu and cpus else None
    return cpus, (mem if mem and mem > 0 else None)


# ---------------------------------------------------------------------------
# cgroups (v2 hierarchy walk, v1 controllers resolved through the mountinfo root)
# ---------------------------------------------------------------------------

_UNLIMITED_BYTES = 1 << 60
_MIB = 1024 * 1024


@dataclass(frozen=True)
class Mount:
    root: str
    point: str
    fstype: str
    source: str
    options: str


def _unescape(text: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), text)


def parse_mountinfo(root: Path | str = "/") -> list[Mount]:
    """/proc/self/mountinfo as Mount records (mount root, mount point, fs type, source, super options)."""
    out: list[Mount] = []
    for line in (_read(Path(root), "/proc/self/mountinfo") or "").splitlines():
        pre, sep, post = line.partition(" - ")
        fields, tail = pre.split(), post.split()
        if not sep or len(fields) < 5 or not tail:
            continue
        out.append(
            Mount(
                root=_unescape(fields[3]),
                point=_unescape(fields[4]),
                fstype=tail[0],
                source=_unescape(tail[1]) if len(tail) > 1 else "",
                options=tail[2] if len(tail) > 2 else "",
            )
        )
    return out


def _parse_bytes(raw: str | None) -> int | None:
    if raw is None or raw.strip() in ("", "max"):
        return None
    try:
        value = int(raw.split()[0])
    except ValueError:
        return None
    if value < 0 or value >= _UNLIMITED_BYTES:
        return None
    return value


def _bytes_mb(raw: str | None, ceil: bool = False) -> int | None:
    value = _parse_bytes(raw)
    if value is None or value <= 0:
        return None
    return -(-value // _MIB) if ceil else value // _MIB


def _cpu_max(raw: str | None) -> float | None:
    if not raw:
        return None
    quota, _, period = raw.partition(" ")
    if quota == "max":
        return None
    try:
        q, p = int(quota), int(period or "100000")
    except ValueError:
        return None
    return q / p if q > 0 and p > 0 else None


def _cfs_quota(d: Path) -> float | None:
    try:
        q, p = int(_read_file(d / "cpu.cfs_quota_us") or ""), int(_read_file(d / "cpu.cfs_period_us") or "")
    except ValueError:
        return None
    return q / p if q > 0 and p > 0 else None


def _kv(text: str | None) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in (text or "").splitlines():
        key, _, value = line.strip().partition(" ")
        with contextlib.suppress(ValueError):
            out[key] = int(value.strip())
    return out


@dataclass
class CgroupView:
    """Limits of this process's cgroup: the minimum over its ancestors (v2) or controller paths (v1)."""

    version: int | None = None
    cpu_quota: float | None = None
    mem_limit_mb: int | None = None
    cpuset: list[int] | None = None
    memory_dir: Path | None = None
    cpu_dir: Path | None = None
    pressure_dir: Path | None = None


def _leaf_dir(root: Path, mount: Mount, path: str) -> Path:
    mroot = mount.root.rstrip("/") or "/"
    if mroot == "/":
        rel = path
    elif path == mroot:
        rel = "/"
    elif path.startswith(mroot + "/"):
        rel = path[len(mroot) :]
    else:
        rel = "/"  # outside the mounted subtree (cgroup namespace, moved process): the mount point is our view
    if ".." in rel.split("/"):
        rel = "/"
    return _join(root, mount.point) / rel.lstrip("/")


def _ancestors(leaf: Path, top: Path) -> list[Path]:
    out = [leaf]
    cur = leaf
    while cur != top and top in cur.parents:
        cur = cur.parent
        out.append(cur)
    return out


def cgroup_view(root: Path | str = "/") -> CgroupView:
    """
    This process's cgroup limits. v2: `/proc/self/cgroup` path under the cgroup2 mount, with
    cpu.max / memory.max / memory.high taken as the minimum over every ancestor up to the mount
    point. v1: each controller's path resolved through its mount root in mountinfo. Without
    /proc/self/cgroup (minimal trees), the classic /sys/fs/cgroup locations are read.
    """
    root = Path(root)
    mounts = parse_mountinfo(root)
    v1: dict[str, tuple[Path, Path]] = {}
    v2: tuple[Path, Path] | None = None
    for line in (_read(root, "/proc/self/cgroup") or "").splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        hier, ctrls, path = parts[0], [c for c in parts[1].split(",") if c], parts[2] or "/"
        if hier == "0" and not ctrls:
            m2 = next((m for m in mounts if m.fstype == "cgroup2"), None)
            if m2 is not None:
                v2 = (_leaf_dir(root, m2, path), _join(root, m2.point))
            continue
        for ctrl in ctrls:
            m1 = next((m for m in mounts if m.fstype == "cgroup" and ctrl in m.options.split(",")), None)
            if m1 is not None:
                v1[ctrl] = (_leaf_dir(root, m1, path), _join(root, m1.point))
    if v2 is None and not v1:
        base = _join(root, "/sys/fs/cgroup")
        if any((base / f).exists() for f in ("cgroup.controllers", "cpu.max", "memory.max", "cpuset.cpus.effective")):
            v2 = (base, base)
        else:
            for ctrl, sub in (
                ("memory", "memory"),
                ("cpu", "cpu,cpuacct"),
                ("cpu", "cpu"),
                ("cpuacct", "cpu,cpuacct"),
                ("cpuacct", "cpuacct"),
                ("cpuset", "cpuset"),
            ):
                if ctrl not in v1 and (base / sub).is_dir():
                    v1[ctrl] = (base / sub, base / sub)

    view = CgroupView()
    if {"memory", "cpu"} & set(v1):
        view.version = 1
        if "memory" in v1:
            leaf, top = v1["memory"]
            mems = [_bytes_mb(_read_file(d / "memory.limit_in_bytes")) for d in _ancestors(leaf, top)]
            view.mem_limit_mb = min((m for m in mems if m), default=None)
            view.memory_dir = leaf
        if "cpu" in v1:
            leaf, top = v1["cpu"]
            quotas = [_cfs_quota(d) for d in _ancestors(leaf, top)]
            view.cpu_quota = min((q for q in quotas if q), default=None)
        acct = v1.get("cpuacct") or v1.get("cpu")
        view.cpu_dir = acct[0] if acct else None
        if "cpuset" in v1:
            leaf, _top = v1["cpuset"]
            raw = _read_file(leaf / "cpuset.effective_cpus") or _read_file(leaf / "cpuset.cpus")
            view.cpuset = parse_cpu_list(raw) or None
        return view
    if v2 is not None:
        leaf, top = v2
        view.version = 2
        dirs = _ancestors(leaf, top)
        quotas = [_cpu_max(_read_file(d / "cpu.max")) for d in dirs]
        view.cpu_quota = min((q for q in quotas if q), default=None)
        mems = [_bytes_mb(_read_file(d / name)) for d in dirs for name in ("memory.max", "memory.high")]
        view.mem_limit_mb = min((m for m in mems if m), default=None)
        for d in dirs:
            raw = _read_file(d / "cpuset.cpus.effective")
            if raw:
                view.cpuset = parse_cpu_list(raw) or None
                break
        view.memory_dir = view.cpu_dir = view.pressure_dir = leaf
    return view


def _cgroup_working_set_mb(view: CgroupView) -> int | None:
    """
    Live non-reclaimable memory usage (MiB, ceil) of this process's cgroup:
    cgroup v2 `max(0, memory.current - inactive_file)`, cgroup v1
    `max(0, memory.usage_in_bytes - total_inactive_file)` (matching Docker / Kubernetes working set,
    so clean reclaimable page cache left by finished jobs does not starve waiting leases).
    """
    if view.memory_dir is None:
        return None
    if view.version == 2:
        cur = _parse_bytes(_read_file(view.memory_dir / "memory.current"))
        if cur is None:
            return None
        stat = _kv(_read_file(view.memory_dir / "memory.stat"))
        reclaimable = max(0, stat.get("inactive_file", 0))
        working = max(0, cur - reclaimable)
        return -(-working // _MIB) if working > 0 else 0
    if view.version == 1:
        cur = _parse_bytes(_read_file(view.memory_dir / "memory.usage_in_bytes"))
        if cur is None:
            return None
        stat = _kv(_read_file(view.memory_dir / "memory.stat"))
        reclaimable = max(0, stat.get("total_inactive_file", stat.get("inactive_file", 0)))
        working = max(0, cur - reclaimable)
        return -(-working // _MIB) if working > 0 else 0
    return None


def cgroup_current_mem_mb(root: Path | str = "/") -> int | None:
    """Live non-reclaimable cgroup memory usage (MiB), or None when unavailable."""
    return _cgroup_working_set_mb(cgroup_view(_probe_root(root)))


def cgroup_stats(root: Path | str = "/") -> dict:
    """Usage of this process's cgroup: peak/current memory (MiB), OOM kills, CPU time (µs), memory limit."""
    view = cgroup_view(root)
    out: dict[str, Any] = {
        "version": view.version,
        "peak_mb": None,
        "current_mb": _cgroup_working_set_mb(view),
        "oom_kill": None,
        "cpu_usec": None,
        "limit_mb": view.mem_limit_mb,
    }
    if view.version == 2 and view.memory_dir is not None:
        out["peak_mb"] = _bytes_mb(_read_file(view.memory_dir / "memory.peak"), ceil=True)
        out["oom_kill"] = _kv(_read_file(view.memory_dir / "memory.events")).get("oom_kill")
        out["cpu_usec"] = _kv(_read_file(view.memory_dir / "cpu.stat")).get("usage_usec")
    elif view.version == 1:
        if view.memory_dir is not None:
            out["peak_mb"] = _bytes_mb(_read_file(view.memory_dir / "memory.max_usage_in_bytes"), ceil=True)
            out["oom_kill"] = _kv(_read_file(view.memory_dir / "memory.oom_control")).get("oom_kill")
        if view.cpu_dir is not None:
            usage = _int(_read_file(view.cpu_dir / "cpuacct.usage"))
            out["cpu_usec"] = usage // 1000 if usage is not None else None
    return out


def read_cgroup_oom_kills(
    root: Path | str = "/",
    *,
    events_path: Path | str | None = None,
    since: int | None = None,
) -> int | None:
    """
    Read the cgroup `oom_kill` event counter (v2 `memory.events` or v1 `memory.oom_control`),
    or return the non-negative delta since `since` when provided (P7d).
    Accepts a probe root directory or a direct `memory.events` file path (`events_path` or `root`).
    Returns None gracefully on non-Linux hosts or when cgroup files do not exist.
    """
    val: int | None = None
    if events_path is not None:
        val = _kv(_read_file(Path(events_path))).get("oom_kill")
    else:
        root_p = _probe_root(root)
        if not _is_real_root(root_p) and root_p.is_file():
            val = _kv(_read_file(root_p)).get("oom_kill")
        else:
            val = _facade_attr("cgroup_stats", cgroup_stats)(root_p).get("oom_kill")
            if val is None:
                val = _kv(_read_file(_join(root_p, "/sys/fs/cgroup/memory.events"))).get("oom_kill")
    if val is None:
        return None
    if since is not None:
        return max(0, int(val) - int(since))
    return int(val)


# ---------------------------------------------------------------------------
# Machine: CPUs, memory, pressure, topology, filesystems
# ---------------------------------------------------------------------------


def meminfo_mb(root: Path) -> dict[str, int]:
    info: dict[str, int] = {}
    for line in (_read(root, "/proc/meminfo") or "").splitlines():
        key, _, rest = line.partition(":")
        num = rest.strip().split(" ")[0]
        if num.isdigit():
            info[key.strip()] = int(num) // 1024
    return info


def _windows_memory() -> tuple[int | None, int | None]:
    """(total, available) physical memory in MiB via GlobalMemoryStatusEx."""
    try:
        import ctypes

        class MEMORYSTATUSEX(ctypes.Structure):
            _fields_ = [
                ("dwLength", ctypes.c_ulong),
                ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong),
                ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong),
                ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong),
                ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
            ]

        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            return int(stat.ullTotalPhys // _MIB), int(stat.ullAvailPhys // _MIB)
    except Exception:
        pass
    return None, None


def host_memory(root: Path | str = "/") -> tuple[int | None, int | None, str]:
    """(total MiB, available MiB, source) from /proc/meminfo, else the OS (real root only)."""
    root = Path(root)
    info = meminfo_mb(root)
    if info.get("MemTotal"):
        return info["MemTotal"], info.get("MemAvailable"), "meminfo"
    if not _is_real_root(root):
        return None, info.get("MemAvailable"), "meminfo"
    if os.name == "nt":
        total, avail = _windows_memory()
        return total, avail, "os"
    total = avail = None
    with contextlib.suppress(AttributeError, ValueError, OSError):
        total = int(os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // _MIB)  # type: ignore[attr-defined]
    with contextlib.suppress(AttributeError, ValueError, OSError):
        avail = int(os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // _MIB)  # type: ignore[attr-defined]
    return total, avail, "os"


def machine_cpus(root: Path | str = "/") -> tuple[int | None, list[int] | None]:
    """(count, ids) of the machine's online CPUs; ids are None where they mean nothing (Windows/macOS)."""
    root = Path(root)
    ids = parse_cpu_list(_read(root, "/sys/devices/system/cpu/online"))
    if ids:
        return len(ids), ids
    if _is_real_root(root):
        n = os.cpu_count()
        return n, (list(range(n)) if n and sys.platform.startswith("linux") else None)
    return None, None


def affinity_cpu_ids(root: Path | str = "/") -> list[int] | None:
    """CPU ids this process may run on (sched_getaffinity; Cpus_allowed_list in a fake tree)."""
    root = Path(root)
    if _is_real_root(root):
        getter = getattr(os, "sched_getaffinity", None)
        if getter is None:
            return None
        try:
            return sorted(getter(0))
        except OSError:
            return None
    m = re.search(r"^Cpus_allowed_list:\s*(\S+)", _read(root, "/proc/self/status") or "", re.M)
    return (parse_cpu_list(m.group(1)) or None) if m else None


def _affinity_count(root: Path) -> int | None:
    ids = affinity_cpu_ids(root)
    if ids:
        return len(ids)
    if _is_real_root(root):
        counter = getattr(os, "process_cpu_count", None)  # Python 3.13+: honours affinity on Windows too
        if counter is not None:
            with contextlib.suppress(OSError):
                return counter()
    return None


def read_psi(root: Path | str = "/", view: CgroupView | None = None) -> dict[str, dict[str, float]]:
    """avg10 pressure ('some'/'full') per resource: the cgroup's own files, else /proc/pressure."""
    out: dict[str, dict[str, float]] = {}
    for res in ("cpu", "memory", "io"):
        text = _read_file(view.pressure_dir / f"{res}.pressure") if view and view.pressure_dir else None
        if not text:
            text = _read(Path(root), f"/proc/pressure/{res}")
        values: dict[str, float] = {}
        for line in (text or "").splitlines():
            kind, _, rest = line.partition(" ")
            m = re.search(r"avg10=([0-9.]+)", rest)
            if m and kind in ("some", "full"):
                values[kind] = float(m.group(1))
        if values:
            out[res] = values
    return out


_TOPO_MEMO: dict[tuple[str, tuple[int, ...]], dict | None] = {}


def _l3_cpus(cache_dir: Path) -> list[int] | None:
    try:
        indexes = sorted(cache_dir.glob("index[0-9]*"))
    except OSError:
        return None
    for idx in indexes:
        if _read_file(idx / "level") == "3":
            return parse_cpu_list(_read_file(idx / "shared_cpu_list"))
    return None


def cpu_topology(root: Path | str, cpu_ids: Iterable[int]) -> dict | None:
    """
    Cores (SMT sibling groups), L3 domains and NUMA nodes of `cpu_ids`, from sysfs:
    topology/thread_siblings_list, cache/index*/shared_cpu_list (level 3), node*/cpulist.
    """
    root = Path(root)
    ids = sorted(set(cpu_ids))
    base = _join(root, "/sys/devices/system/cpu")
    if not ids or not base.is_dir():
        return None
    key = (str(root), tuple(ids))
    if key in _TOPO_MEMO:
        return _TOPO_MEMO[key]
    allowed = set(ids)
    cores: dict[tuple[int, ...], None] = {}
    l3: dict[tuple[int, ...], None] = {}
    for cpu in ids:
        siblings = set(parse_cpu_list(_read_file(base / f"cpu{cpu}" / "topology" / "thread_siblings_list"))) & allowed
        cores.setdefault(tuple(sorted(siblings or {cpu})), None)
        shared = _l3_cpus(base / f"cpu{cpu}" / "cache")
        group = tuple(sorted(set(shared or []) & allowed))
        if group:
            l3.setdefault(group, None)
    numa: list[list[int]] = []
    nodes = _join(root, "/sys/devices/system/node")
    for node in sorted(nodes.glob("node[0-9]*"), key=lambda p: int(p.name[4:]) if p.name[4:].isdigit() else 0):
        members = sorted(set(parse_cpu_list(_read_file(node / "cpulist"))) & allowed)
        if members:
            numa.append(members)
    core_list = sorted((list(c) for c in cores), key=lambda c: c[0])
    topo = {
        "cores": core_list,
        "l3": sorted((list(g) for g in l3), key=lambda g: g[0]),
        "numa": numa,
        "threads_per_core": max(len(c) for c in core_list),
    }
    _TOPO_MEMO[key] = topo
    return topo


_NETWORK_FS = frozenset({"cifs", "smb3", "smbfs", "9p", "virtiofs", "lustre", "gpfs", "beegfs", "ceph", "afs"})


def is_network_fs(fstype: str | None) -> bool:
    """Network or virtualized filesystems: slow I/O and unreliable flock (nfs*, cifs, 9p, fuse.*, ...)."""
    t = (fstype or "").lower()
    return bool(t) and (t.startswith(("nfs", "fuse")) or t in _NETWORK_FS)


def fs_type(path: str | Path, root: Path | str = "/", mounts: list[Mount] | None = None) -> str | None:
    """Filesystem type of `path`: the longest matching mount point in mountinfo (None when unknown)."""
    root = Path(root)
    mounts = parse_mountinfo(root) if mounts is None else mounts
    if not mounts:
        return None
    text = os.path.realpath(str(path)) if _is_real_root(root) and os.name == "posix" else str(path)
    text = text.replace("\\", "/")
    best: Mount | None = None
    best_len = -1
    for m in mounts:
        point = m.point.rstrip("/") or "/"
        if point == "/" or text == point or text.startswith(point + "/"):
            if len(point) >= best_len:  # later mounts on the same point shadow earlier ones
                best, best_len = m, len(point)
    return best.fstype if best else None


def _windows_remote_path(path: Path) -> bool:
    text = str(path)
    if text.startswith("\\\\"):
        return not text.startswith("\\\\?\\") or text.upper().startswith("\\\\?\\UNC\\")
    drive = os.path.splitdrive(text)[0]
    if not drive:
        return False
    try:
        import ctypes

        return ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") == 4  # type: ignore[attr-defined]  # DRIVE_REMOTE
    except Exception:
        return False


def selinux_enforcing(root: Path | str = "/") -> bool:
    return _read(Path(root), "/sys/fs/selinux/enforce") == "1"


def in_container(root: Path | str = "/") -> bool:
    r = _probe_root(root)
    if (r / ".dockerenv").exists() or _join(r, "/run/.containerenv").exists():
        return True
    return _is_real_root(r) and bool(os.environ.get("container") or os.environ.get("FRAMAC_OUTER_SANDBOX"))


# ---------------------------------------------------------------------------
# Container engine view (docker / podman `info`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EngineInfo:
    """What the engine reports about its host and which limit flags it can enforce."""

    kind: str = "unknown"  # docker | podman | unknown
    ncpu: int | None = None
    mem_total_mb: int | None = None
    vm_backed: bool = False  # containers run in a VM (Docker Desktop, podman machine, remote host)
    remote: bool = False  # the engine is on another machine (DOCKER_HOST/CONTAINER_HOST, remote service)
    rootless: bool = False
    cgroup_version: str | None = None
    cpu: bool = True  # --cpus
    cpuset: bool = True  # --cpuset-cpus
    memory: bool = True  # --memory
    swap: bool = True  # --memory-swap
    pids: bool = True  # --pids-limit
    os: str | None = None
    ok: bool = True
    error: str | None = None


def _remote_url(url: str | None) -> bool:
    url = (url or "").strip()
    return bool(url) and not url.startswith(("unix://", "npipe://"))


def is_wsl2(
    env: Mapping[str, str] | None = None,
    root: Path | str | None = None,
    platform: str | None = None,
) -> bool:
    """
    True when running inside a WSL2 Linux environment (where Docker Desktop shares the same
    utility VM kernel and CPUs as the WSL2 distro rather than a separate hypervisor VM).
    """
    plat = platform or sys.platform
    if not plat.startswith("linux"):
        return False
    check_env = os.environ if env is None else env
    if check_env.get("WSL_DISTRO_NAME") or check_env.get("WSL_INTEROP"):
        return True
    if root is not None or env is None:
        osrelease = (_read(_probe_root(root or "/"), "/proc/sys/kernel/osrelease") or "").lower()
        if "microsoft" in osrelease or "wsl" in osrelease:
            return True
    return False


def parse_engine_info(
    data: dict,
    env: dict[str, str] | None = None,
    platform: str | None = None,
    root: Path | str | None = None,
) -> EngineInfo:
    """Parse `<engine> info --format '{{json .}}'` output (Docker or Podman shape)."""
    use_env = dict(os.environ) if env is None else env
    plat = platform or sys.platform
    host_vm = plat.startswith(("win", "cygwin", "darwin"))  # Linux containers on Windows/macOS live in a VM
    host = data.get("host") if isinstance(data, dict) else None
    if isinstance(host, dict):  # podman
        ctrls = {str(c) for c in (host.get("cgroupControllers") or [])}
        raw_sec = host.get("security")
        security = raw_sec if isinstance(raw_sec, dict) else {}
        remote = bool(host.get("serviceIsRemote")) or _remote_url(use_env.get("CONTAINER_HOST"))
        mem = _int(host.get("memTotal"))
        return EngineInfo(
            kind="podman",
            ncpu=_int(host.get("cpus")),
            mem_total_mb=mem // _MIB if mem else None,
            vm_backed=remote or host_vm,
            remote=remote,
            rootless=bool(security.get("rootless")),
            cgroup_version=str(host.get("cgroupVersion") or "") or None,
            cpu="cpu" in ctrls,
            cpuset="cpuset" in ctrls,
            memory="memory" in ctrls,
            swap="memory" in ctrls,
            pids="pids" in ctrls,
            os=str(host.get("os") or "") or None,
        )
    os_name = str(data.get("OperatingSystem") or "")
    remote = _remote_url(use_env.get("DOCKER_HOST"))
    mem = _int(data.get("MemTotal"))
    security_opts = [str(s) for s in data.get("SecurityOptions") or []]
    # On Windows/macOS, Docker Desktop runs in a Hyper-V/Virtualization.framework VM (`host_vm`).
    # Inside WSL2, Docker Desktop's engine runs in the same WSL2 utility VM kernel as the caller,
    # so CPU IDs and topology match the caller's `/sys/devices/system/cpu`.
    desktop_vm = "docker desktop" in os_name.lower() and not _facade_attr("is_wsl2", is_wsl2)(env, root, plat)
    return EngineInfo(
        kind="docker",
        ncpu=_int(data.get("NCPU")),
        mem_total_mb=mem // _MIB if mem else None,
        vm_backed=desktop_vm or remote or host_vm,
        remote=remote,
        rootless=any("name=rootless" in s for s in security_opts),
        cgroup_version=str(data.get("CgroupVersion") or "") or None,
        cpu=bool(data.get("CpuCfsQuota", True)),
        cpuset=bool(data.get("CPUSet", True)),
        memory=bool(data.get("MemoryLimit", True)),
        swap=bool(data.get("SwapLimit", True)),
        pids=bool(data.get("PidsLimit", True)),
        os=os_name or None,
    )


_ENGINE_MEMO: dict[str, tuple[float, EngineInfo]] = {}


def engine_info(
    engine: str,
    cache_dir: Path | str | None = None,
    max_age: float = ENGINE_INFO_MAX_AGE_S,
    runner: Callable[..., Any] | None = None,
) -> EngineInfo:
    """`<engine> info --format '{{json .}}'`, parsed; cached `max_age` seconds (in `cache_dir` when given)."""
    ident = "|".join(
        [
            engine,
            os.environ.get("DOCKER_HOST", ""),
            os.environ.get("CONTAINER_HOST", ""),
            os.environ.get("DOCKER_CONTEXT", ""),
        ]
    )
    digest = hashlib.sha256(ident.encode()).hexdigest()[:16]
    now = time.time()
    hit = _ENGINE_MEMO.get(digest)
    if hit and now - hit[0] < max_age and runner is None:
        return hit[1]
    cache = Path(cache_dir) / f"engine-{digest}.json" if cache_dir else None
    if cache is not None and runner is None:
        cached = _load_json(cache)
        if (
            isinstance(cached, dict)
            and isinstance(cached.get("data"), dict)
            and now - float(cached.get("ts") or 0) < max_age
        ):
            info = parse_engine_info(cached["data"])
            _ENGINE_MEMO[digest] = (now, info)
            return info
    run = runner or subprocess.run
    try:
        proc = run(
            [engine, "info", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return EngineInfo(ok=False, error=f"{engine} info: {exc}")
    out = (proc.stdout or "").strip()
    data = None
    if proc.returncode == 0 and out:
        with contextlib.suppress(ValueError):
            data = json.loads(out[out.find("{") :]) if "{" in out else None
    if not isinstance(data, dict):
        detail = (proc.stderr or out or "").strip().splitlines()
        return EngineInfo(ok=False, error=f"{engine} info failed: {detail[-1] if detail else proc.returncode}")
    info = parse_engine_info(data)
    _ENGINE_MEMO[digest] = (now, info)
    if cache is not None:
        with contextlib.suppress(OSError):
            _write_json(cache, {"ts": now, "engine": engine, "data": data})
    return info


def container_running(engine: str, lease_id: str) -> bool | None:
    """True/False when `<engine> ps` says whether the lease's container runs; None when it cannot tell."""
    try:
        proc = subprocess.run(
            [engine, "ps", "-q", "--filter", f"label=framac.lease={lease_id}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return bool((proc.stdout or "").strip())


def kill_container(engine: str, name: str) -> bool:
    """Start `<engine> kill <name>` without waiting for it (callers hold the broker lock); False if it cannot start."""
    try:
        subprocess.Popen([engine, "kill", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    return True


DEFAULT_ORPHAN_GRACE_S = 60.0


def orphan_grace_s() -> float | None:
    """
    FRAMAC_ORPHAN_GRACE_S: seconds a granted lease's container may keep running after its holder died before a
    reaping pass kills it (default 60); `off`/`never` keeps such containers running (the old behaviour).
    """
    raw = (os.environ.get("FRAMAC_ORPHAN_GRACE_S") or "").strip().lower()
    if raw in ("off", "never", "no", "false"):
        return None
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_ORPHAN_GRACE_S
    return value if math.isfinite(value) and value >= 0 else DEFAULT_ORPHAN_GRACE_S


def _orphan_killer(fallback_engine: str | None) -> Callable[[dict], bool] | None:
    """The kill a host broker uses on an orphaned lease's container, or None when reaping is off."""
    if orphan_grace_s() is None:
        return None

    def kill(entry: dict) -> bool:
        engine = str(entry.get("engine") or fallback_engine or "")
        return bool(engine) and kill_container(engine, str(entry["container"]))

    return kill


# ---------------------------------------------------------------------------
# Pool: everything a decision needs, measured now
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Pool:
    scope: str
    cpus: int
    mem_mb: int
    cpu_ids: tuple[int, ...] = ()
    machine_cpus: int | None = None
    subset: bool = False  # cpu_ids is a strict subset of the machine's online CPUs
    sources: dict = field(default_factory=dict)
    binding: dict = field(default_factory=dict)
    reserve: dict = field(default_factory=dict)
    mem_available_mb: int | None = None
    psi: dict = field(default_factory=dict)
    topology: dict | None = None
    engine: EngineInfo | None = None
    fs: dict = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    def budget(self) -> Budget:
        return Budget(
            cpus=self.cpus,
            mem_mb=self.mem_mb,
            source=f"cpu:{self.binding.get('cpus', '?')},mem:{self.binding.get('mem_mb', '?')}",
        )

    def summary(self) -> dict:
        """Compact record for run-metadata.json."""
        out = {
            "cpus": self.cpus,
            "mem_mb": self.mem_mb,
            "sources": {k: dict(v) for k, v in self.sources.items()},
            "binding": dict(self.binding),
            "reserve": dict(self.reserve),
            "warnings": list(self.warnings),
        }
        if self.scope == "container":
            pool_cpus = (os.environ.get("FRAMAC_POOL_CPUS") or "").strip()
            pool_mem = (os.environ.get("FRAMAC_POOL_MEM_MB") or "").strip()
            if pool_cpus.isdigit() and pool_mem.isdigit() and int(pool_cpus) > 0 and int(pool_mem) > 0:
                out["pool"] = {"cpus": int(pool_cpus), "mem_mb": int(pool_mem), "source": "host broker"}
        return out

    def to_dict(self) -> dict:
        out = asdict(self)
        out["cpu_ids"] = format_cpu_list(self.cpu_ids)
        out["warnings"] = list(self.warnings)
        return out


_PROBE_ENV = (
    "FRAMAC_POOL_CPUS",
    "FRAMAC_POOL_MEMORY",
    "FRAMAC_POOL_MEM_MB",
    "FRAMAC_RESERVE_CPUS",
    "FRAMAC_RESERVE_MEMORY",
    "FRAMAC_JOB_CPUS",
    "FRAMAC_JOB_MEM_MB",
    "SLURM_CPUS_ON_NODE",
    "SLURM_CPUS_PER_TASK",
    "SLURM_JOB_CPUS_PER_NODE",
    "SLURM_MEM_PER_NODE",
    "SLURM_MEM_PER_CPU",
    "SLURM_NODEID",
    "FRAMAC_PROBE_ROOT",
)
_PROBE_MEMO: dict[tuple, tuple[float, Pool]] = {}
_PROBE_LOCK = threading.Lock()


def _memo_seconds() -> float:
    try:
        return float(os.environ.get("FRAMAC_PROBE_MEMO_S", "") or PROBE_MEMO_S)
    except ValueError:
        return PROBE_MEMO_S


def _reserve_amount(raw: str | None, total: float, default: float, memory: bool) -> float:
    text = (raw or "").strip()
    if not text:
        return default
    if text.endswith("%"):
        try:
            return max(0.0, total * float(text[:-1]) / 100.0)
        except ValueError:
            return default
    if memory:
        value = parse_mem(text)
        return float(value) if value is not None else default
    try:
        return max(0.0, float(text))
    except ValueError:
        return default


def probe(
    scope: str = "host",
    engine: str | EngineInfo | None = None,
    root: Path | str = "/",
    *,
    run_dir: Path | str | None = None,
    cache_dir: Path | str | None = None,
    broker_dir: Path | str | None = None,
    fresh: bool = False,
) -> Pool:
    """
    Measure the pool now (memoized PROBE_MEMO_S seconds; FRAMAC_PROBE_MEMO_S=0 disables).
    The pool is the minimum over every source (machine, affinity/cpuset, cgroup limits up the
    hierarchy, Slurm, the engine's NCPU/MemTotal), minus a reserve (FRAMAC_RESERVE_CPUS, default
    max(0.5, 5%); FRAMAC_RESERVE_MEMORY, default max(1 GiB, 10%)), then capped by
    FRAMAC_POOL_CPUS / FRAMAC_POOL_MEMORY. In container scope the reserve only applies to a
    resource bounded by the machine itself: an explicit limit already is the host broker's grant.
    """
    if scope not in ("host", "container"):
        raise ValueError(f"scope must be 'host' or 'container', not {scope!r}")
    root_p = _probe_root(root)
    key = (scope, engine, str(root_p), str(run_dir), str(cache_dir), tuple(os.environ.get(k) for k in _PROBE_ENV))
    ttl = _memo_seconds()
    now = time.monotonic()
    if not fresh and ttl > 0:
        with _PROBE_LOCK:
            hit = _PROBE_MEMO.get(key)
        if hit is not None and now - hit[0] < ttl:
            return hit[1]
    pool = _probe(scope, engine, root_p, run_dir, cache_dir, broker_dir)
    with _PROBE_LOCK:
        if len(_PROBE_MEMO) > 64:
            _PROBE_MEMO.clear()
        _PROBE_MEMO[key] = (now, pool)
    return pool


def _probe(
    scope: str,
    engine: str | EngineInfo | None,
    root: Path,
    run_dir: Path | str | None,
    cache_dir: Path | str | None,
    broker_dir: Path | str | None,
) -> Pool:
    real = _is_real_root(root)
    eng: EngineInfo | None = None
    if scope == "host" and engine is not None:
        eng = engine if isinstance(engine, EngineInfo) else engine_info(engine, cache_dir=broker_dir)
    remote = bool(eng and eng.remote)
    native = not (eng and eng.vm_backed)  # this process's affinity and cgroups confine containers only then
    warnings: list[str] = []
    cpu: dict[str, float] = {}
    mem: dict[str, int] = {}

    n_machine, online = _facade_attr("machine_cpus", machine_cpus)(root)
    view = cgroup_view(root)
    allowed = affinity_cpu_ids(root)
    if view.cpuset:
        allowed = sorted(set(allowed) & set(view.cpuset)) if allowed else list(view.cpuset)
    total_mb, avail_mb, _mem_src = host_memory(root)

    if not remote:
        if n_machine:
            cpu["machine"] = float(n_machine)
        if total_mb:
            mem["machine"] = total_mb
    if native:
        if allowed:
            cpu["affinity"] = float(len(allowed))
        else:
            count = _affinity_count(root)
            if count:
                cpu["affinity"] = float(count)
        if view.cpu_quota:
            cpu["cgroup"] = view.cpu_quota
        if view.mem_limit_mb:
            mem["cgroup"] = view.mem_limit_mb
    s_cpu, s_mem = slurm_limits()
    if s_cpu:
        cpu["slurm"] = float(s_cpu)
    if s_mem:
        mem["slurm"] = s_mem
    if eng is not None and eng.ncpu:
        cpu["engine"] = float(eng.ncpu)
    if eng is not None and eng.mem_total_mb:
        mem["engine"] = eng.mem_total_mb
    if scope == "container":
        grant_cpus, grant_mem = _env_float("FRAMAC_JOB_CPUS"), parse_mem(os.environ.get("FRAMAC_JOB_MEM_MB"))
        if grant_cpus:
            cpu["grant"] = grant_cpus
        if grant_mem:
            mem["grant"] = grant_mem
    if not cpu:
        cpu["default"] = 1.0
    if not mem:
        mem["default"] = 4096

    subset = bool(allowed and online and set(allowed) < set(online))
    machine_level = {"machine", "default"} | (set() if subset else {"affinity"})
    bind_cpu = min(cpu, key=lambda k: cpu[k])
    bind_mem = min(mem, key=lambda k: mem[k])
    raw_cpu, raw_mem = cpu[bind_cpu], mem[bind_mem]
    res_cpu = res_mem = 0.0
    if scope == "host" or bind_cpu in machine_level:
        res_cpu = _reserve_amount(os.environ.get("FRAMAC_RESERVE_CPUS"), raw_cpu, max(0.5, 0.05 * raw_cpu), False)
    if scope == "host" or bind_mem in machine_level:
        res_mem = _reserve_amount(os.environ.get("FRAMAC_RESERVE_MEMORY"), raw_mem, max(1024.0, 0.10 * raw_mem), True)
    eff_cpu, eff_mem = raw_cpu - res_cpu, raw_mem - res_mem
    cap_cpu = _env_float("FRAMAC_POOL_CPUS")
    cap_mem = min(
        (
            v
            for v in (parse_mem(os.environ.get("FRAMAC_POOL_MEMORY")), parse_mem(os.environ.get("FRAMAC_POOL_MEM_MB")))
            if v
        ),
        default=None,
    )
    binding = {"cpus": bind_cpu, "mem_mb": bind_mem}
    if cap_cpu is not None and cap_cpu < eff_cpu:
        eff_cpu, binding["cpus"] = cap_cpu, "cap"
    if cap_mem is not None and cap_mem < eff_mem:
        eff_mem, binding["mem_mb"] = float(cap_mem), "cap"
    if cap_cpu is not None:
        cpu["cap"] = cap_cpu
    if cap_mem is not None:
        mem["cap"] = cap_mem
    cpus = max(1, int(math.floor(eff_cpu + 1e-9)))
    mem_mb = max(256, int(eff_mem))

    if avail_mb is not None and (native or not remote) and avail_mb < mem_mb // 2:
        warnings.append(
            f"only {avail_mb} MiB of memory is available right now for a {mem_mb} MiB pool: "
            "other processes are using memory, so large grants may be OOM-killed"
        )
    psi = read_psi(root, view)
    if psi.get("memory", {}).get("some", 0.0) >= 20.0:
        warnings.append(f"memory pressure: {psi['memory']['some']:.0f}% of the last 10 s stalled on memory")
    if psi.get("cpu", {}).get("some", 0.0) >= 50.0:
        warnings.append(f"CPU pressure: {psi['cpu']['some']:.0f}% of the last 10 s waiting for a CPU")
    if not native and subset:
        warnings.append(
            f"this process may only use CPUs {format_cpu_list(allowed or [])}, but the engine runs "
            "containers in a VM where that restriction does not apply"
        )
    if eng is not None and not eng.ok:
        warnings.append(f"container engine view unavailable ({eng.error}); sizing from the host only")

    # Warn loudly when cgroup limits are much smaller than the broker pool / engine / host capacity.
    # In container scope, a cgroup limit that matches (or exceeds) the host broker's per-job grant
    # (FRAMAC_JOB_CPUS / FRAMAC_JOB_MEM_MB) is the expected lease for this job class (e.g. 1 CPU /
    # 1024 MiB for `light`), not an external cgroup throttle.
    grant_cpu = cpu.get("grant") if scope == "container" else None
    grant_mem = mem.get("grant") if scope == "container" else None
    ref_cpus_candidates = [
        v
        for v in (
            _env_float("FRAMAC_POOL_CPUS") if scope == "container" else None,
            cpu.get("engine"),
            cpu.get("machine"),
        )
        if v and v > 0
    ]
    ref_mem_candidates = [
        v
        for v in (
            parse_mem(os.environ.get("FRAMAC_POOL_MEM_MB")) if scope == "container" else None,
            mem.get("engine"),
            mem.get("machine"),
        )
        if v and v > 0
    ]
    cg_cpu = cpu.get("cgroup")
    if cg_cpu is not None and (grant_cpu is None or cg_cpu < grant_cpu - 1e-6) and ref_cpus_candidates:
        ref_cpu = max(ref_cpus_candidates)
        if (grant_cpu is not None and cg_cpu < grant_cpu - 1e-6) or (ref_cpu >= 2.0 and cg_cpu <= ref_cpu * 0.5):
            warnings.append(
                f"cgroup CPU limit ({_fmt_cpus(cg_cpu)} CPUs) is much smaller than pool/host capacity "
                f"({_fmt_cpus(ref_cpu)} CPUs): tasks in this cgroup are throttled to {_fmt_cpus(cg_cpu)} CPUs"
            )
    cg_mem = mem.get("cgroup")
    if cg_mem is not None and (grant_mem is None or cg_mem < grant_mem) and ref_mem_candidates:
        ref_mem = max(ref_mem_candidates)
        if (grant_mem is not None and cg_mem < grant_mem) or (ref_mem >= 2048 and cg_mem <= ref_mem // 2):
            warnings.append(
                f"cgroup memory limit ({cg_mem} MiB) is much smaller than pool/host capacity "
                f"({ref_mem} MiB): tasks in this cgroup are capped at {cg_mem} MiB"
            )

    if scope == "container" and real:
        if run_dir is None and Path("/framac-run").is_dir():
            run_dir = "/framac-run"
        if cache_dir is None and Path(CONTAINER_CACHE_MOUNT).is_dir():
            cache_dir = CONTAINER_CACHE_MOUNT
    mounts = parse_mountinfo(root)
    fs: dict[str, str | None] = {}
    for label, path in (("run_dir", run_dir), ("cache_dir", cache_dir)):
        if not path:
            continue
        if os.name == "nt" and real:
            remote_path = _windows_remote_path(Path(path))
            fs[label] = "remote" if remote_path else None
            if remote_path:
                warnings.append(f"{label.replace('_', ' ')} {path} is on a network drive: slower I/O than a local disk")
            continue
        kind = fs_type(path, root, mounts)
        fs[label] = kind
        if is_network_fs(kind):
            warnings.append(
                f"{label.replace('_', ' ')} {path} is on {kind} (network or virtualized filesystem): "
                "slower I/O than a local disk"
            )

    ids = tuple(allowed or online or ()) if native else ()
    topology = cpu_topology(root, ids) if ids else None
    return Pool(
        scope=scope,
        cpus=cpus,
        mem_mb=mem_mb,
        cpu_ids=ids,
        machine_cpus=n_machine,
        subset=subset and native,
        sources={"cpus": cpu, "mem_mb": mem},
        binding=binding,
        reserve={"cpus": round(res_cpu, 3), "mem_mb": int(res_mem)},
        mem_available_mb=avail_mb,
        psi=psi,
        topology=topology,
        engine=eng,
        fs=fs,
        warnings=tuple(warnings),
    )
