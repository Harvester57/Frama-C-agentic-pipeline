"""Persistent CPU-pinned Docker worker and Contract B parsers for Frama-C 34 Eva (stdlib only).

Manages a long-lived ``framac-analysis:latest`` container pinned to specific CPU
cores (``--cpuset-cpus``) with memory and network isolation (``--memory``,
``--network=none``), keeping ``parsed.sav`` and per-trial CSV/profiling files in
container-local storage.

Critical Frama-C ``34.0~beta`` invariants enforced here:
- ``parsed.sav`` is built **without ``-rte``** (pre-baking ``-rte`` degrades
  ``octagon`` discharge).
- Every trial pins ``-eva-remove-redundant-alarms`` to eliminate the ``P0`` vs.
  ``P1..11`` deduplication confound.
- Raw ``-eva-flamegraph`` files are folded in a bounded-memory streaming pass
  inside the container so multi-GB files never cross the Docker boundary.
- ``Invalid`` / ``Invalid or unreachable`` rows from ``-report-csv`` are kept
  strictly disjoint from ``partial_red_keys`` parsed from
  ``-eva-report-red-statuses``.
"""

from __future__ import annotations

import csv
import io
import json
import re
import subprocess
import time
import uuid
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from eva_optimizer.space import SCHEMA_VERSION, validate_cli_flags

_TIME_USER_RE = re.compile(r"User time \(seconds\):\s*([0-9]+(?:\.[0-9]+)?)")
_TIME_SYS_RE = re.compile(r"System time \(seconds\):\s*([0-9]+(?:\.[0-9]+)?)")
_TIME_WALL_RE = re.compile(r"Elapsed \(wall clock\) time \(h:mm:ss or m:ss\):\s*([0-9:.]+)")
_TIME_RSS_RE = re.compile(r"Maximum resident set size \(kbytes\):\s*(\d+)")

_SUMMARY_MARK = "ANALYSIS SUMMARY"
_DEGENERATION_MARKS = ("Degeneration occurred", "Stopping analysis at user request")
_FUNCTIONS_RE = re.compile(r"^\s*(\d+)\s+functions?\s+analyzed\s+\(out of\s+(\d+)\)", re.M)
_STATEMENTS_RE = re.compile(r"(\d+)\s+statements?\s+reached\s+\(out of\s+(\d+)\)")
_COVERAGE_RE = re.compile(r"Coverage estimation\s*=\s*([0-9]+(?:\.[0-9]+)?)%")
_FINAL_STATE_RE = re.compile(
    r"^\[eva:final-states\]\s+Values at end of function\s+([A-Za-z_][A-Za-z0-9_]*):[ \t]*\r?\n([^\r\n]*)", re.M
)
_NON_TERMINATING_RE = re.compile(r"^\s*NON TERMINATING FUNCTION\s*$")
_REACHED_STMTS_MARK = "[metrics:eva:reached-stmts]"
_REACHED_STMTS_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*):\s*(\d+)\s+stmts?\s+out of\s+\d+", re.M)
_SECTION_HEADER_RE = re.compile(r"^\[[a-zA-Z0-9_:-]+\]", re.M)

_DEFINED_FNS_START_RE = re.compile(r"Defined functions\s*\(\d+\)\s*\r?\n\s*=+\s*\r?\n")
_DEFINED_FN_ENTRY_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(\d+\s+calls?\)")
_SHOW_PERF_START = "######## Eva execution feedback ########"

_UNKNOWN_STATUSES = frozenset({"Unknown", "Never tried"})
_INVALID_STATUSES = frozenset(
    {
        "Invalid",
        "Invalid or unreachable",
        "Invalid (under hypotheses)",
        "Inconsistent",
    }
)

# Executed inside the container (Python 3.14) to stream-fold raw -eva-flamegraph
# files in bounded memory (hash-bucketed when > 64 MiB).
_CONTAINER_FOLD_SCRIPT = r"""
import os, sys, tempfile, zlib
from collections import defaultdict
from pathlib import Path

path = Path(sys.argv[1])
if not path.is_file():
    sys.exit(0)

BUCKET_BYTES = 64 * 1024 * 1024
MAX_BUCKETS = 128

def parse_sample(line):
    stack, _, raw = line.rstrip().rpartition(" ")
    try:
        t = float(raw)
    except ValueError:
        return None
    if not stack or t < 0 or t != t:
        return None
    return stack, t

def fmt(t):
    r = round(t, 6)
    if r == int(r):
        return str(int(r))
    return f"{r:.6f}".rstrip("0").rstrip(".")

def emit_folded(lines):
    sums = defaultdict(float)
    for line in lines:
        s = parse_sample(line)
        if s is not None:
            sums[s[0]] += s[1]
    out = sys.stdout
    for stack in sorted(sums):
        out.write(f"{stack} {fmt(sums[stack])}\n")

size = path.stat().st_size
n = max(1, min(MAX_BUCKETS, -(-size // BUCKET_BYTES)))
if n == 1:
    with path.open(encoding="utf-8", errors="replace") as fh:
        emit_folded(fh)
else:
    buckets = []
    handles = []
    try:
        for _ in range(n):
            fd, bname = tempfile.mkstemp(dir=str(path.parent), prefix=".fold_b_")
            buckets.append(Path(bname))
            handles.append(os.fdopen(fd, "w", encoding="utf-8", newline="\n"))
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = parse_sample(line)
                if s is None:
                    continue
                k = zlib.crc32(s[0].encode("utf-8")) % n
                handles[k].write(f"{s[0]} {s[1]}\n")
        for h in handles:
            h.close()
        handles.clear()
        for bp in buckets:
            with bp.open(encoding="utf-8", errors="replace") as fh:
                emit_folded(fh)
    finally:
        for h in handles:
            h.close()
        for bp in buckets:
            bp.unlink(missing_ok=True)
"""


def _parse_wall_clock(raw: str) -> float:
    parts = raw.strip().split(":")
    try:
        if len(parts) == 2:
            return int(parts[0]) * 60.0 + float(parts[1])
        if len(parts) == 3:
            return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
        return float(raw)
    except ValueError:
        return 0.0


def parse_time_v(stderr_text: str) -> dict[str, float]:
    """Parse ``/usr/bin/time -v`` stderr into CPU, wall time, and peak RSS MB."""
    text = stderr_text or ""
    user_m = _TIME_USER_RE.search(text)
    sys_m = _TIME_SYS_RE.search(text)
    wall_m = _TIME_WALL_RE.search(text)
    rss_m = _TIME_RSS_RE.search(text)

    user_s = float(user_m.group(1)) if user_m else 0.0
    sys_s = float(sys_m.group(1)) if sys_m else 0.0
    cpu_time_s = round(user_s + sys_s, 6)
    wall_time_s = round(_parse_wall_clock(wall_m.group(1)), 6) if wall_m else 0.0
    peak_rss_mb = round(int(rss_m.group(1)) / 1024.0, 4) if rss_m else 0.0
    return {
        "user_s": user_s,
        "sys_s": sys_s,
        "cpu_time_s": cpu_time_s,
        "wall_time_s": wall_time_s,
        "peak_rss_mb": peak_rss_mb,
    }


def _normalize_row_path(directory: str, filename: str) -> str:
    d = (directory or "").strip().replace("\\", "/").rstrip("/")
    f = (filename or "").strip().replace("\\", "/")
    if d and d != "." and not f.startswith("/"):
        return f"{d}/{f}"
    return f


def _is_framac_share_path(norm_path: str) -> bool:
    return "FRAMAC_SHARE" in norm_path or "/share/frama-c/" in norm_path


def _normalize_harness_patterns(harness_files: Iterable[str]) -> tuple[list[str], set[str]]:
    path_suffixes: list[str] = []
    basenames: set[str] = set()
    for raw in harness_files:
        norm = str(raw).strip().replace("\\", "/")
        while norm.startswith("./"):
            norm = norm[2:]
        if not norm:
            continue
        if "/" in norm:
            path_suffixes.append(norm)
        else:
            basenames.add(norm)
    return path_suffixes, basenames


def _is_harness_path(norm_path: str, path_suffixes: list[str], basenames: set[str]) -> bool:
    if not path_suffixes and not basenames:
        return False
    clean = norm_path
    while clean.startswith("./"):
        clean = clean[2:]
    if basenames and clean.rsplit("/", 1)[-1] in basenames:
        return True
    for suffix in path_suffixes:
        if clean == suffix or clean.endswith("/" + suffix):
            return True
    return False


def _iter_csv_rows(csv_text: str) -> Iterable[dict[str, str]]:
    text = (csv_text or "").lstrip("\ufeff")
    if not text.strip():
        return []
    first_line = ""
    for line in text.splitlines():
        if line.strip():
            first_line = line
            break
    delimiter = "\t" if "\t" in first_line else ","
    reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
    return list(reader)


def _format_alarm_key(norm_path: str, line: str, fn: str, prop_kind: str, prop_text: str) -> str:
    return f"{norm_path}#{line}#{fn}#{prop_kind}#{prop_text}"


def parse_report_csv(csv_text: str, *, harness_files: Iterable[str] = ()) -> dict[str, Any]:
    """Parse Frama-C ``-report-csv`` output into Contract B obligation fields.

    Excludes ``FRAMAC_SHARE`` paths and manifest-listed ``harness_files``.
    Separates ``Unknown`` / ``Never tried`` rows from ``Invalid`` /
    ``Invalid or unreachable`` rows.
    """
    path_suffixes, basenames = _normalize_harness_patterns(harness_files)
    unknown_set: set[str] = set()
    invalid_set: set[str] = set()
    frama_c_share_skipped = 0

    for row in _iter_csv_rows(csv_text):
        status = (row.get("status") or "").strip()
        is_unknown = status in _UNKNOWN_STATUSES
        is_invalid = status in _INVALID_STATUSES
        if not is_unknown and not is_invalid:
            continue

        norm_path = _normalize_row_path(row.get("directory") or "", row.get("file") or "")
        if _is_framac_share_path(norm_path):
            frama_c_share_skipped += 1
            continue
        if _is_harness_path(norm_path, path_suffixes, basenames):
            continue

        line = (row.get("line") or "").strip()
        fn = (row.get("function") or "").strip()
        prop_kind = (row.get("property kind") or row.get("kind") or "").strip()
        prop_text = (row.get("property") or "").strip()
        key = _format_alarm_key(norm_path, line, fn, prop_kind, prop_text)

        if is_invalid:
            invalid_set.add(key)
        else:
            unknown_set.add(key)

    unknown_keys = sorted(unknown_set)
    invalid_keys = sorted(invalid_set)
    return {
        "target_unknown_count": len(unknown_keys),
        "invalid_count": len(invalid_keys),
        "frama_c_share_skipped": frama_c_share_skipped,
        "unknown_keys": unknown_keys,
        "invalid_keys": invalid_keys,
    }


def parse_red_statuses_csv(
    csv_text: str,
    *,
    harness_files: Iterable[str] = (),
    unknown_keys: set[str] | None = None,
) -> list[str]:
    """Parse ``-eva-report-red-statuses`` CSV into ``partial_red_keys``.

    Never double-counts rows whose consolidated status is ``Invalid`` or
    ``Invalid or unreachable``. When ``unknown_keys`` is supplied, restricts
    results to keys present in ``unknown_keys``.
    """
    path_suffixes, basenames = _normalize_harness_patterns(harness_files)
    partial_red: set[str] = set()

    for row in _iter_csv_rows(csv_text):
        status = (row.get("status") or "").strip()
        if status in _INVALID_STATUSES:
            continue
        if status and status not in _UNKNOWN_STATUSES:
            continue

        norm_path = _normalize_row_path(row.get("directory") or "", row.get("file") or "")
        if _is_framac_share_path(norm_path):
            continue
        if _is_harness_path(norm_path, path_suffixes, basenames):
            continue

        line = (row.get("line") or "").strip()
        fn = (row.get("function") or "").strip()
        prop_kind = (row.get("name") or row.get("property kind") or row.get("kind") or "").strip()
        prop_text = (row.get("property") or "").strip()
        key = _format_alarm_key(norm_path, line, fn, prop_kind, prop_text)

        if unknown_keys is not None and key not in unknown_keys:
            continue
        partial_red.add(key)

    return sorted(partial_red)


def parse_eva_log_and_metrics(log_text: str) -> dict[str, Any]:
    """Parse Eva summary, ``-metrics-eva-cover``, non-termination, and degeneration."""
    text = log_text or ""
    has_analysis_summary = _SUMMARY_MARK in text
    degenerated = any(mark in text for mark in _DEGENERATION_MARKS)

    functions_analyzed = 0
    functions_total = 0
    m_fn = _FUNCTIONS_RE.search(text)
    if m_fn:
        functions_analyzed = int(m_fn.group(1))
        functions_total = int(m_fn.group(2))

    statements_reached = 0
    statements_total = 0
    m_st = _STATEMENTS_RE.search(text)
    if m_st:
        statements_reached = int(m_st.group(1))
        statements_total = int(m_st.group(2))

    m_cov = _COVERAGE_RE.search(text)
    if m_cov:
        coverage_estimate_pct = float(m_cov.group(1))
    elif statements_total > 0:
        coverage_estimate_pct = round(100.0 * statements_reached / statements_total, 1)
    else:
        coverage_estimate_pct = 0.0

    reached_stmts_by_fn: dict[str, int] = {}
    start_idx = text.find(_REACHED_STMTS_MARK)
    if start_idx >= 0:
        body_start = start_idx + len(_REACHED_STMTS_MARK)
        next_hdr = _SECTION_HEADER_RE.search(text, body_start)
        section = text[body_start : next_hdr.start()] if next_hdr else text[body_start:]
        for m_rs in _REACHED_STMTS_RE.finditer(section):
            reached_stmts_by_fn[m_rs.group(1)] = int(m_rs.group(2))

    non_terminating: set[str] = set()
    for m_fs in _FINAL_STATE_RE.finditer(text):
        if _NON_TERMINATING_RE.match(m_fs.group(2)):
            non_terminating.add(m_fs.group(1))

    return {
        "functions_analyzed": functions_analyzed,
        "functions_total": functions_total,
        "statements_reached": statements_reached,
        "statements_total": statements_total,
        "coverage_estimate_pct": coverage_estimate_pct,
        "reached_stmts_by_fn": reached_stmts_by_fn,
        "non_terminating_functions": sorted(non_terminating),
        "degenerated": degenerated,
        "has_analysis_summary": has_analysis_summary,
    }


def parse_defined_functions_from_metrics(log_text: str) -> list[str]:
    """Extract AST-defined non-builtin C function names from Frama-C ``-metrics`` output."""
    text = log_text or ""
    m = _DEFINED_FNS_START_RE.search(text)
    if not m:
        return []
    rest = text[m.end() :]
    end_markers = (
        "Specified-only functions",
        "Undefined and unspecified functions",
        "'Extern' global variables",
        "Potential entry points",
        "Global metrics",
    )
    end_pos = len(rest)
    for marker in end_markers:
        idx = rest.find(marker)
        if 0 <= idx < end_pos:
            end_pos = idx
    hdr = _SECTION_HEADER_RE.search(rest)
    if hdr and hdr.start() < end_pos:
        end_pos = hdr.start()

    block = rest[:end_pos]
    names = {
        match.group(1)
        for match in _DEFINED_FN_ENTRY_RE.finditer(block)
        if not match.group(1).startswith(("Frama_C_", "__fc_"))
    }
    return sorted(names)


def extract_show_perf_section(log_text: str) -> str:
    """Extract the ``-eva-show-perf`` block from Eva stdout, or empty string."""
    text = log_text or ""
    idx = text.find(_SHOW_PERF_START)
    if idx < 0:
        return ""
    line_start = text.rfind("\n", 0, idx)
    start = 0 if line_start < 0 else line_start + 1
    next_hdr = _SECTION_HEADER_RE.search(text, idx + len(_SHOW_PERF_START))
    end = next_hdr.start() if next_hdr else len(text)
    return text[start:end].strip()


def append_trial_jsonl(path: Path, record: dict[str, Any]) -> None:
    """Append a Contract B trial record to ``path`` (LF endings), stripping heavy ``artifacts``."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    clean = {k: v for k, v in record.items() if k != "artifacts"}
    line = json.dumps(clean, ensure_ascii=False, separators=(",", ":")) + "\n"
    with out_path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(line)


def _format_cppflags(cppflags: list[str] | None) -> list[str]:
    if not cppflags:
        return []
    cleaned = [str(flag) for flag in cppflags if str(flag).strip()]
    if not cleaned:
        return []
    if cleaned[0].startswith("-cpp-extra-args="):
        return cleaned
    if cleaned[0] == "-cpp-extra-args" and len(cleaned) >= 2:
        return [f"-cpp-extra-args={' '.join(cleaned[1:])}"]
    return [f"-cpp-extra-args={' '.join(cleaned)}"]


def _check_no_rte(extra_parse_flags: list[str] | None) -> list[str]:
    if not extra_parse_flags:
        return []
    tokens = [str(tok) for tok in extra_parse_flags]
    for tok in tokens:
        if tok == "-rte" or tok.startswith("-rte-"):
            raise ValueError(f"preparse forbids -rte flags (got {tok!r}); pre-baking -rte degrades octagon precision")
    return tokens


def _classify_status(
    *,
    exit_code: int,
    timed_out: bool,
    wall_time_s: float,
    timeout_s: int,
    degenerated: bool,
    has_analysis_summary: bool,
    combined_log: str,
) -> str:
    if timed_out or exit_code == 124 or (exit_code == 137 and wall_time_s >= max(0.0, timeout_s - 0.5)):
        return "timeout"
    if exit_code == 137:
        return "oom"
    if degenerated:
        return "degenerated"
    if exit_code != 0:
        if "[kernel] User Error" in combined_log or "[kernel] Frama-C aborted" in combined_log:
            return "parse_error"
        return "analysis_error"
    if not has_analysis_summary:
        return "analysis_error"
    return "ok"


class PersistentDockerRunner:
    """Manage a persistent CPU-pinned ``framac-analysis:latest`` Docker worker."""

    def __init__(
        self,
        image: str = "framac-analysis:latest",
        cpuset_cpus: str = "0",
        memory: str = "4g",
        host_src_dir: Path | str | None = None,
        container_src_dir: str = "/work/src",
        container_work_dir: str = "/tmp/eva_opt_work",
    ) -> None:
        self.image = image
        self.cpuset_cpus = str(cpuset_cpus)
        self.memory = str(memory)
        self.host_src_dir = Path(host_src_dir).resolve() if host_src_dir is not None else None
        self.container_src_dir = container_src_dir.rstrip("/") or "/work/src"
        self.container_work_dir = container_work_dir.rstrip("/") or "/tmp/eva_opt_work"
        self.container_id: str | None = None
        self._frama_c_version: str | None = None

    def __enter__(self) -> PersistentDockerRunner:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def start(self) -> str:
        """Start the persistent CPU-pinned container and return its container ID."""
        if self.container_id is not None:
            return self.container_id

        cmd = [
            "docker",
            "run",
            "-d",
            "--entrypoint",
            "/bin/sleep",
            "--cpuset-cpus",
            self.cpuset_cpus,
            f"--memory={self.memory}",
            "--network=none",
        ]
        if self.host_src_dir is not None:
            host_mount = str(self.host_src_dir).replace("\\", "/")
            cmd.extend(["-v", f"{host_mount}:{self.container_src_dir}:ro"])
        cmd.extend([self.image, "infinity"])

        proc = subprocess.run(cmd, capture_output=True)
        stdout = proc.stdout.decode("utf-8", errors="replace").strip()
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode != 0 or not stdout:
            raise RuntimeError(f"failed to start Docker worker ({proc.returncode}): {stderr or stdout}")

        self.container_id = stdout.splitlines()[0].strip()
        try:
            mk = self._exec(["mkdir", "-p", self.container_work_dir], timeout_s=30)
            if mk.returncode != 0:
                raise RuntimeError(
                    f"failed to initialize container_work_dir {self.container_work_dir}: "
                    f"{mk.stderr.decode('utf-8', errors='replace')}"
                )
        except BaseException:
            self.stop()
            raise
        return self.container_id

    def stop(self) -> None:
        """Force-remove the worker container cleanly."""
        cid = self.container_id
        self.container_id = None
        self._frama_c_version = None
        if cid:
            subprocess.run(["docker", "rm", "-f", cid], capture_output=True)

    def _require_cid(self) -> str:
        if not self.container_id:
            raise RuntimeError("PersistentDockerRunner is not started; call start() or use a 'with' block")
        return self.container_id

    def _exec(
        self,
        cmd: list[str],
        *,
        workdir: str | None = None,
        timeout_s: int | None = None,
        stdin_bytes: bytes | None = None,
    ) -> subprocess.CompletedProcess[bytes]:
        cid = self._require_cid()
        docker_cmd = ["docker", "exec"]
        if stdin_bytes is not None:
            docker_cmd.append("-i")
        if workdir:
            docker_cmd.extend(["-w", workdir])
        docker_cmd.append(cid)
        docker_cmd.extend(cmd)
        return subprocess.run(
            docker_cmd,
            input=stdin_bytes,
            capture_output=True,
            timeout=timeout_s,
        )

    def _read_container_text(self, path: str, *, timeout_s: int = 30) -> str:
        proc = self._exec(["cat", path], timeout_s=timeout_s)
        if proc.returncode != 0:
            return ""
        return proc.stdout.decode("utf-8", errors="replace")

    def _fold_container_flamegraph(self, fg_path: str, *, timeout_s: int = 120) -> str:
        proc = self._exec(
            ["python3", "-", fg_path],
            stdin_bytes=_CONTAINER_FOLD_SCRIPT.encode("utf-8"),
            timeout_s=timeout_s,
        )
        if proc.returncode != 0:
            return ""
        return proc.stdout.decode("utf-8", errors="replace")

    def get_frama_c_version(self) -> str:
        """Return and cache ``frama-c -version`` inside the running container."""
        if self._frama_c_version is not None:
            return self._frama_c_version
        proc = self._exec(["frama-c", "-version"], timeout_s=30)
        version = proc.stdout.decode("utf-8", errors="replace").strip()
        self._frama_c_version = version
        return version

    def preparse(
        self,
        target_slug: str,
        entry_fn: str,
        ordered_files: list[str],
        cppflags: list[str] | None = None,
        extra_parse_flags: list[str] | None = None,
        timeout_s: int = 180,
    ) -> dict[str, Any]:
        """Parse C sources once into ``<container_work_dir>/<target_slug>/parsed.sav`` (never passes ``-rte``)."""
        self._require_cid()
        parse_flags = _check_no_rte(extra_parse_flags)
        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_slug)
        target_dir = f"{self.container_work_dir}/{safe_slug}"
        sav_path = f"{target_dir}/parsed.sav"

        self._exec(["mkdir", "-p", target_dir], timeout_s=30)
        frama_c_version = self.get_frama_c_version()

        fc_cmd = [
            "timeout",
            "-k",
            "5",
            str(timeout_s),
            "frama-c",
            "-no-unicode",
            "-save",
            sav_path,
            "-main",
            entry_fn,
            "-metrics",
            *_format_cppflags(cppflags),
            *parse_flags,
            *ordered_files,
        ]
        workdir = self.container_src_dir if self.host_src_dir is not None else None
        t0 = time.monotonic()
        try:
            proc = self._exec(fc_cmd, workdir=workdir, timeout_s=timeout_s + 15)
            wall_time_s = round(time.monotonic() - t0, 4)
            stdout = proc.stdout.decode("utf-8", errors="replace")
            stderr = proc.stderr.decode("utf-8", errors="replace")
            exit_code = proc.returncode
        except subprocess.TimeoutExpired as exc:
            wall_time_s = round(time.monotonic() - t0, 4)
            stdout = (
                (exc.stdout or b"").decode("utf-8", errors="replace")
                if isinstance(exc.stdout, bytes)
                else (exc.stdout or "")
            )
            stderr = (
                (exc.stderr or b"").decode("utf-8", errors="replace")
                if isinstance(exc.stderr, bytes)
                else (exc.stderr or "")
            )
            exit_code = 124

        ast_defined_functions = parse_defined_functions_from_metrics(stdout) if exit_code == 0 else []
        return {
            "sav_path": sav_path,
            "ast_defined_functions": ast_defined_functions,
            "exit_code": exit_code,
            "wall_time_s": wall_time_s,
            "frama_c_version": frama_c_version,
            "stdout": stdout,
            "stderr": stderr,
        }

    def _build_contract_b_record(
        self,
        *,
        target_slug: str,
        trial_id: str,
        config: dict[str, Any],
        effective_flags: list[str],
        exit_code: int,
        timed_out: bool,
        monotonic_wall_s: float,
        timeout_s: int,
        stdout: str,
        stderr: str,
        alarms_csv_text: str,
        red_csv_text: str,
        harness_files: Iterable[str],
        profile_perf: bool,
        flamegraph_folded: str,
        dive_json: dict[str, Any] | None,
        dive_status: str,
    ) -> dict[str, Any]:
        time_info = parse_time_v(stderr)
        wall_time_s = time_info["wall_time_s"] if time_info["wall_time_s"] > 0 else round(monotonic_wall_s, 4)
        metrics_info = parse_eva_log_and_metrics(stdout)
        status = _classify_status(
            exit_code=exit_code,
            timed_out=timed_out,
            wall_time_s=monotonic_wall_s,
            timeout_s=timeout_s,
            degenerated=metrics_info["degenerated"],
            has_analysis_summary=metrics_info["has_analysis_summary"],
            combined_log=stdout + "\n" + stderr,
        )

        report_info = parse_report_csv(alarms_csv_text, harness_files=harness_files)
        partial_red_keys = parse_red_statuses_csv(
            red_csv_text,
            harness_files=harness_files,
            unknown_keys=set(report_info["unknown_keys"]),
        )
        show_perf_text = extract_show_perf_section(stdout) if profile_perf else ""

        return {
            "schema_version": SCHEMA_VERSION,
            "target": target_slug,
            "trial_id": trial_id,
            "config": config,
            "cli_flags": list(effective_flags),
            "status": status,
            "exit_code": exit_code,
            "cpu_time_s": time_info["cpu_time_s"],
            "wall_time_s": wall_time_s,
            "peak_rss_mb": time_info["peak_rss_mb"],
            "degenerated": metrics_info["degenerated"],
            "has_analysis_summary": metrics_info["has_analysis_summary"],
            "metrics": {
                "functions_analyzed": metrics_info["functions_analyzed"],
                "functions_total": metrics_info["functions_total"],
                "statements_reached": metrics_info["statements_reached"],
                "statements_total": metrics_info["statements_total"],
                "coverage_estimate_pct": metrics_info["coverage_estimate_pct"],
                "reached_stmts_by_fn": metrics_info["reached_stmts_by_fn"],
                "non_terminating_functions": metrics_info["non_terminating_functions"],
            },
            "obligations": {
                "target_unknown_count": report_info["target_unknown_count"],
                "invalid_count": report_info["invalid_count"],
                "partial_red_count": len(partial_red_keys),
                "frama_c_share_skipped": report_info["frama_c_share_skipped"],
                "unknown_keys": report_info["unknown_keys"],
                "invalid_keys": report_info["invalid_keys"],
                "partial_red_keys": partial_red_keys,
            },
            "artifacts": {
                "show_perf_text": show_perf_text,
                "flamegraph_folded": flamegraph_folded,
                "dive_json": dive_json,
                "dive_status": dive_status,
                "stdout": stdout,
                "stderr": stderr,
            },
        }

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
    ) -> dict[str, Any]:
        """Run a bounded Eva trial from ``parsed.sav`` inside the persistent container."""
        self._require_cid()
        allow_exp = bool(config.get("allow_experimental", False))
        effective_flags = validate_cli_flags(cli_flags, allow_experimental=allow_exp)
        if "-eva-remove-redundant-alarms" not in effective_flags:
            effective_flags = [*effective_flags, "-eva-remove-redundant-alarms"]

        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_slug)
        safe_trial = re.sub(r"[^A-Za-z0-9_.-]+", "_", trial_id)
        trial_dir = f"{self.container_work_dir}/{safe_slug}/trials/{safe_trial}_{uuid.uuid4().hex[:8]}"
        alarms_csv = f"{trial_dir}/alarms.csv"
        red_csv = f"{trial_dir}/red.csv"
        fg_txt = f"{trial_dir}/flamegraph.txt"
        eva_sav = f"{trial_dir}/eva_state.sav"
        dive_json_path = f"{trial_dir}/dive.json"

        self._exec(["mkdir", "-p", trial_dir], timeout_s=30)
        try:
            cmd = [
                "/usr/bin/time",
                "-v",
                "timeout",
                "-k",
                "5",
                str(timeout_s),
                "frama-c",
                "-no-unicode",
                "-load",
                sav_path,
                "-eva",
                *effective_flags,
                "-metrics-eva-cover",
                "-report-csv",
                alarms_csv,
                "-eva-report-red-statuses",
                red_csv,
            ]
            if profile_perf:
                cmd.append("-eva-show-perf")
            if flamegraph:
                cmd.extend(["-eva-flamegraph", fg_txt])
            if dive_from_fns:
                cmd.extend(["-save", eva_sav])

            t0 = time.monotonic()
            timed_out = False
            try:
                proc = self._exec(cmd, timeout_s=timeout_s + 15)
                monotonic_wall_s = time.monotonic() - t0
                stdout = proc.stdout.decode("utf-8", errors="replace")
                stderr = proc.stderr.decode("utf-8", errors="replace")
                exit_code = proc.returncode
            except subprocess.TimeoutExpired as exc:
                monotonic_wall_s = time.monotonic() - t0
                stdout = (
                    (exc.stdout or b"").decode("utf-8", errors="replace")
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout or "")
                )
                stderr = (
                    (exc.stderr or b"").decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or "")
                )
                exit_code = 124
                timed_out = True

            alarms_csv_text = self._read_container_text(alarms_csv)
            red_csv_text = self._read_container_text(red_csv)
            flamegraph_folded = self._fold_container_flamegraph(fg_txt) if flamegraph else ""

            dive_json: dict[str, Any] | None = None
            dive_status = "skipped"
            if dive_from_fns:
                if not timed_out and exit_code == 0:
                    dive_timeout = max(30, min(timeout_s, 90))
                    dive_cmd = [
                        "timeout",
                        "-k",
                        "5",
                        str(dive_timeout),
                        "frama-c",
                        "-no-unicode",
                        "-load",
                        eva_sav,
                        "-dive-from-alarms",
                        ",".join(dive_from_fns),
                        "-dive-depth-limit",
                        str(dive_depth_limit),
                        "-dive-output-json",
                        dive_json_path,
                    ]
                    try:
                        dproc = self._exec(dive_cmd, timeout_s=dive_timeout + 15)
                        if dproc.returncode == 124:
                            dive_status = "timeout"
                        elif dproc.returncode != 0:
                            dive_status = "error"
                        else:
                            raw_dive = self._read_container_text(dive_json_path)
                            if raw_dive.strip():
                                dive_json = json.loads(raw_dive)
                                dive_status = "ok"
                            else:
                                dive_status = "error"
                    except subprocess.TimeoutExpired:
                        dive_status = "timeout"
                    except json.JSONDecodeError, OSError:
                        dive_status = "error"
                else:
                    dive_status = "skipped"

            return self._build_contract_b_record(
                target_slug=target_slug,
                trial_id=trial_id,
                config=config,
                effective_flags=effective_flags,
                exit_code=exit_code,
                timed_out=timed_out,
                monotonic_wall_s=monotonic_wall_s,
                timeout_s=timeout_s,
                stdout=stdout,
                stderr=stderr,
                alarms_csv_text=alarms_csv_text,
                red_csv_text=red_csv_text,
                harness_files=harness_files or (),
                profile_perf=profile_perf,
                flamegraph_folded=flamegraph_folded,
                dive_json=dive_json,
                dive_status=dive_status,
            )
        finally:
            try:
                self._exec(["rm", "-rf", trial_dir], timeout_s=30)
            except RuntimeError, subprocess.SubprocessError:
                pass

    def run_cold_trial(
        self,
        target_slug: str,
        trial_id: str,
        entry_fn: str,
        ordered_files: list[str],
        cppflags: list[str] | None,
        extra_parse_flags: list[str] | None,
        config: dict[str, Any],
        cli_flags: list[str],
        *,
        harness_files: list[str] | None = None,
        timeout_s: int = 120,
    ) -> dict[str, Any]:
        """Run a cold Eva trial directly from C sources (without ``parsed.sav``)."""
        self._require_cid()
        parse_flags = _check_no_rte(extra_parse_flags)
        allow_exp = bool(config.get("allow_experimental", False))
        effective_flags = validate_cli_flags(cli_flags, allow_experimental=allow_exp)
        if "-eva-remove-redundant-alarms" not in effective_flags:
            effective_flags = [*effective_flags, "-eva-remove-redundant-alarms"]

        safe_slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", target_slug)
        safe_trial = re.sub(r"[^A-Za-z0-9_.-]+", "_", trial_id)
        trial_dir = f"{self.container_work_dir}/{safe_slug}/cold_{safe_trial}_{uuid.uuid4().hex[:8]}"
        alarms_csv = f"{trial_dir}/alarms.csv"
        red_csv = f"{trial_dir}/red.csv"

        self._exec(["mkdir", "-p", trial_dir], timeout_s=30)
        workdir = self.container_src_dir if self.host_src_dir is not None else None
        try:
            cmd = [
                "/usr/bin/time",
                "-v",
                "timeout",
                "-k",
                "5",
                str(timeout_s),
                "frama-c",
                "-no-unicode",
                "-main",
                entry_fn,
                *_format_cppflags(cppflags),
                *parse_flags,
                *ordered_files,
                "-eva",
                *effective_flags,
                "-metrics-eva-cover",
                "-report-csv",
                alarms_csv,
                "-eva-report-red-statuses",
                red_csv,
            ]
            t0 = time.monotonic()
            timed_out = False
            try:
                proc = self._exec(cmd, workdir=workdir, timeout_s=timeout_s + 15)
                monotonic_wall_s = time.monotonic() - t0
                stdout = proc.stdout.decode("utf-8", errors="replace")
                stderr = proc.stderr.decode("utf-8", errors="replace")
                exit_code = proc.returncode
            except subprocess.TimeoutExpired as exc:
                monotonic_wall_s = time.monotonic() - t0
                stdout = (
                    (exc.stdout or b"").decode("utf-8", errors="replace")
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout or "")
                )
                stderr = (
                    (exc.stderr or b"").decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or "")
                )
                exit_code = 124
                timed_out = True

            alarms_csv_text = self._read_container_text(alarms_csv)
            red_csv_text = self._read_container_text(red_csv)
            return self._build_contract_b_record(
                target_slug=target_slug,
                trial_id=trial_id,
                config=config,
                effective_flags=effective_flags,
                exit_code=exit_code,
                timed_out=timed_out,
                monotonic_wall_s=monotonic_wall_s,
                timeout_s=timeout_s,
                stdout=stdout,
                stderr=stderr,
                alarms_csv_text=alarms_csv_text,
                red_csv_text=red_csv_text,
                harness_files=harness_files or (),
                profile_perf=False,
                flamegraph_folded="",
                dive_json=None,
                dive_status="skipped",
            )
        finally:
            try:
                self._exec(["rm", "-rf", trial_dir], timeout_s=30)
            except RuntimeError, subprocess.SubprocessError:
                pass
