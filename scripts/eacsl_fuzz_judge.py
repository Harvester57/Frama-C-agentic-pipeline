"""E-ACSL judge replay, coverage-frontier selection, slow-mount staging, and cross-engine linking."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from collections import Counter, deque
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import crash_replay
import fuzz_build
import sandbox_exec
from eacsl_fuzz_campaign import _is_harness_self_fault
from eacsl_fuzz_guardrail import TARGETED_CORPUS_PREFIXES
from eacsl_fuzz_telemetry import (
    BLINDING_CASE_THRESHOLD,
    BLINDING_REMEDIES,
    CROSS_ENGINE_ADJACENT_LINES,
    CaseBlindingTracker,
    _collapse_duplicate_artifacts,
    _dispatch_sidecar_path,
    _facade_attr,
    _file_dispatch_case,
    _load_json_dict_optional,
    campaign_harness_identity,
    dispatch_case_count,
    dispatch_selector,
    format_skip_cases_env,
    load_smoke_skipped_cases,
)
from failure_identity import (
    _EACSL_GEN_PREFIX,
    is_harness_fuzz_function,
    is_startup_failure,
    parse_eacsl_resource_abort,
    parse_link_stub_abort,
    parse_runtime_failure,
    stack_frames,
)
from fingerprint import make_fingerprint, normalize_file
from framac_common import utc_now
from fuzz_build import PrebuiltBinaryError
from fuzz_common import (
    DEFAULT_PER_INPUT_TIMEOUT_S,
    SANITIZER_RUNTIME_ENV,
    _artifact_kind,
    derive_seed,
    replay_artifact_dir,
    sha256_file,
)
from fuzz_coverage import _RUNNING_RE
from generate_harness import DISPATCH_SELECTOR_MODULO, DISPATCH_SKIP_MACRO
from resources import FUZZ_RSS_LIMIT_MB
from sandbox_exec import Limits, SandboxUnavailable

JUDGE_SCHEMA_VERSION = 1
JUDGE_CORPUS_CAP_BY_PROFILE: dict[str, int] = {
    "quick": 512,
    "standard": 2048,
    "deep": 4096,
}
JUDGE_BATCH_SIZE = 64
JUDGE_DEFAULT_MAX_TIME_S = 1800
# W1-D two-tier coverage-frontier E-ACSL judge selection (docs/plans/phase1-qcbor-lessons-plan.md).
JUDGE_FRONTIER_CAP_BY_PROFILE: dict[str, int] = {
    "quick": 2048,
    "standard": 8192,
    "deep": 16384,
}
JUDGE_TARGET_REPLAY_S_BY_PROFILE: dict[str, int] = {
    "quick": 30,
    "standard": 120,
    "deep": 300,
}
JUDGE_TIER2_HARD_CAP = 16384
JUDGE_MERGE_TIMEOUT_S = 30
JUDGE_MERGE_FILES_PER_S = 300
JUDGE_MERGE_MAX_TIMEOUT_S = 300
JUDGE_MERGE_BUDGET_FRACTION = 3
JUDGE_MERGE_STAGE_WORKERS = 8
JUDGE_MERGE_STAGE_MAX_BYTES = 512 * 1024 * 1024
JUDGE_MERGE_STAGE_MIN_FREE_BYTES = 64 * 1024 * 1024
JUDGE_MERGE_STDERR_TAIL_BYTES = 2000
_SLOW_MOUNT_FSTYPES: frozenset[str] = frozenset(
    {
        "9p",
        "cifs",
        "smb3",
        "nfs",
        "nfs4",
        "drvfs",
        "vboxsf",
        "virtiofs",
        "fuse",
        "fuseblk",
    }
)


def _judge_input_running_at_exit(output: str, batch: Sequence[Path]) -> int | None:
    """
    Index in `batch` of the input libFuzzer was executing when the process exited (`Running: <p>`
    without a matching `Executed <p>`), resilient to resolved/relative/POSIX path formatting.
    """
    last_running: str | None = None
    for m in _RUNNING_RE.finditer(output or ""):
        if m.group("run") is not None:
            last_running = m.group("run").strip()
        elif m.group("done") is not None and m.group("done").strip() == last_running:
            last_running = None
    if last_running is None:
        return None
    norm_last = last_running.replace("\\", "/")
    for i, path in enumerate(batch):
        p = Path(path)
        if (
            str(p.resolve()) == last_running
            or str(p) == last_running
            or p.resolve().as_posix() == norm_last
            or p.as_posix() == norm_last
        ):
            return i
    base = Path(last_running).name
    matches = [i for i, path in enumerate(batch) if Path(path).name == base]
    return matches[0] if len(matches) == 1 else None


def _count_grown_corpus_files(corpus_dir: Path) -> int:
    """Count non-hidden, non-targeted grown corpus files in `corpus_dir` without reading contents."""
    cdir = Path(corpus_dir)
    if not cdir.is_dir():
        return 0
    count = 0
    with os.scandir(cdir) as it:
        for entry in it:
            name = entry.name
            if name.startswith(".") or name.startswith(TARGETED_CORPUS_PREFIXES):
                continue
            if not entry.is_symlink() and entry.is_file(follow_symlinks=False):
                count += 1
    return count


@dataclass(frozen=True)
class FrontierMergeResult:
    """Outcome and telemetry of `libFuzzer -merge=1` coverage-frontier discovery."""

    frontier_names: set[str] | None
    status: str
    returncode: int | None = None
    timed_out: bool = False
    timeout_s: int = 0
    elapsed_s: float = 0.0
    stage_s: float = 0.0
    staged_locally: bool = False
    corpus_files: int = 0
    merged_files: int = 0
    matched_files: int = 0
    stderr_tail: str = ""
    reason: str | None = None

    def to_report_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "status": self.status,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "timeout_s": max(0, int(self.timeout_s)),
            "elapsed_s": round(max(0.0, float(self.elapsed_s)), 3),
            "stage_s": round(max(0.0, float(self.stage_s)), 3),
            "staged_locally": bool(self.staged_locally),
            "corpus_files": max(0, int(self.corpus_files)),
            "merged_files": max(0, int(self.merged_files)),
            "matched_files": max(0, int(self.matched_files)),
            "stderr_tail": self.stderr_tail,
        }
        if self.reason is not None:
            out["reason"] = self.reason
        return out


def compute_judge_merge_timeout(
    corpus_files: int,
    *,
    base_timeout_s: int = JUDGE_MERGE_TIMEOUT_S,
    max_time_s: int | None = None,
    max_timeout_s: int = JUDGE_MERGE_MAX_TIMEOUT_S,
) -> int:
    """
    Compute the wall-clock limit for `libFuzzer -merge=1` frontier discovery.

    Scales linearly with `corpus_files` above the `base_timeout_s` floor (at
    `JUDGE_MERGE_FILES_PER_S` files/s), capped at `max_timeout_s` and, when a judge
    `max_time_s` budget is given, at a `1 / JUDGE_MERGE_BUDGET_FRACTION` share of
    `max_time_s` so frontier discovery cannot starve E-ACSL batch replay.
    """
    base = max(1, int(base_timeout_s))
    n = max(0, int(corpus_files))
    scaled = max(base, (n + JUDGE_MERGE_FILES_PER_S - 1) // JUDGE_MERGE_FILES_PER_S)
    cap = max(base, int(max_timeout_s))
    if max_time_s is not None:
        budget_share = max(1, int(max_time_s) // JUDGE_MERGE_BUDGET_FRACTION)
        cap = min(cap, budget_share)
        if cap < base:
            return cap
    return min(cap, scaled)


def _unescape_mount_path(raw: str) -> str:
    """Decode octal escapes (e.g. ``\\040`` for space) used in Linux `/proc/self/mountinfo`."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def _filesystem_type_for_path(
    path: Path,
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
) -> str | None:
    """Return the Linux filesystem type hosting `path` from `/proc/self/mountinfo`, or None."""
    try:
        target = os.path.realpath(str(path))
        text = mountinfo_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    best_len = -1
    best_fstype: str | None = None
    for line in text.splitlines():
        sep = " - "
        idx = line.find(sep)
        if idx < 0:
            continue
        left = line[:idx].split()
        right = line[idx + len(sep) :].split()
        if len(left) < 5 or not right:
            continue
        mp = _unescape_mount_path(left[4])
        if not mp:
            continue
        if mp == "/":
            matched = target.startswith("/")
        else:
            mp_norm = mp.rstrip("/")
            matched = target == mp_norm or target.startswith(mp_norm + "/")
        if matched and len(mp) > best_len:
            best_len = len(mp)
            best_fstype = right[0].strip().lower()
    return best_fstype


def _is_slow_mount(
    path: Path,
    mountinfo_path: Path = Path("/proc/self/mountinfo"),
) -> bool:
    """True when `path` resides on a remote/host-bridged mount (9p, fuse.*, cifs, nfs, virtiofs)."""
    fstype = _filesystem_type_for_path(path, mountinfo_path=mountinfo_path)
    if not fstype:
        return False
    return fstype in _SLOW_MOUNT_FSTYPES or fstype.startswith("fuse.")


def _stage_corpus_for_merge(
    dest_dir: Path,
    entries: Sequence[tuple[str, str]],
    *,
    max_bytes: int = JUDGE_MERGE_STAGE_MAX_BYTES,
    min_free_bytes: int = JUDGE_MERGE_STAGE_MIN_FREE_BYTES,
    max_workers: int = JUDGE_MERGE_STAGE_WORKERS,
) -> tuple[bool, float, dict[tuple[int, str], list[str]], str | None]:
    """
    Copy corpus files into container-local `dest_dir` in parallel so `libFuzzer -merge=1`
    reads local storage instead of a slow host mount (e.g. 9p `/framac-run`).

    While copying, computes `(size, sha256) -> sorted original filenames` in memory so
    matching libFuzzer's SHA-1 output files back to non-SHA1 corpus names (like `floor_*`)
    needs zero extra reads on the slow mount.
    """
    t0 = time.monotonic()
    dest_dir.mkdir(parents=True, exist_ok=True)
    try:
        free_bytes = shutil.disk_usage(dest_dir).free
    except OSError:
        free_bytes = max_bytes + min_free_bytes
    eff_max_bytes = min(int(max_bytes), max(0, int(free_bytes) - int(min_free_bytes)))
    if eff_max_bytes <= 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        return False, max(0.0, time.monotonic() - t0), {}, "local staging skipped: insufficient free space on scratch"

    lock = threading.Lock()
    state: dict[str, Any] = {"bytes": 0, "abort": None}
    by_size_sha256: dict[tuple[int, str], list[str]] = {}
    dest_str = str(dest_dir)

    def _copy_one(item: tuple[str, str]) -> tuple[str, int, str] | None:
        if state["abort"] is not None:
            return None
        name, src_path = item
        try:
            with open(src_path, "rb") as rf:
                data = rf.read()
        except FileNotFoundError:
            return None
        except OSError as exc:
            with lock:
                if state["abort"] is None:
                    state["abort"] = f"local staging read failed: {exc}"
            return None
        sz = len(data)
        with lock:
            if state["abort"] is not None:
                return None
            if state["bytes"] + sz > eff_max_bytes:
                state["abort"] = f"local staging skipped: corpus exceeds {eff_max_bytes // (1024 * 1024)} MiB cap"
                return None
            state["bytes"] += sz
        try:
            with open(os.path.join(dest_str, name), "wb") as wf:
                wf.write(data)
        except OSError as exc:
            with lock:
                if state["abort"] is None:
                    state["abort"] = f"local staging write failed: {exc}"
            return None
        return (name, sz, hashlib.sha256(data).hexdigest())

    workers = max(1, min(int(max_workers), len(entries))) if entries else 1
    if workers == 1:
        results = [_copy_one(item) for item in entries]
    else:
        with ThreadPoolExecutor(max_workers=workers) as ex:
            results = list(ex.map(_copy_one, entries))

    stage_s = max(0.0, time.monotonic() - t0)
    if state["abort"] is not None:
        shutil.rmtree(dest_dir, ignore_errors=True)
        return False, stage_s, {}, str(state["abort"])

    for rec in results:
        if rec is None:
            continue
        name, sz, digest = rec
        by_size_sha256.setdefault((sz, digest), []).append(name)
    for names in by_size_sha256.values():
        names.sort()
    return True, stage_s, by_size_sha256, None


def discover_judge_frontier_detailed(
    san_binary: Path,
    corpus_dir: Path,
    *,
    per_input_timeout: int = DEFAULT_PER_INPUT_TIMEOUT_S,
    merge_timeout_s: int | None = None,
    max_time_s: int | None = None,
    smoke_skipped: Sequence[int] = (),
    scratch_dir: Path | None = None,
    stage_locally: bool | None = None,
) -> FrontierMergeResult:
    """
    Run a read-only `libFuzzer -merge=1` pass using the `.san` binary into a temporary
    scratch directory to identify the filenames in `corpus_dir` forming the minimized coverage
    frontier. `corpus_dir` is never modified (all grown corpus files stay on disk).

    - When `merge_timeout_s` is `None`, scales the wall limit with the corpus file count via
      `compute_judge_merge_timeout` (capped by `max_time_s // 3` and `JUDGE_MERGE_MAX_TIMEOUT_S`).
    - When `stage_locally` is `None` (default), copies `corpus_dir` in parallel to container-local
      scratch whenever `corpus_dir` resides on a slow mount (such as 9p `/framac-run`) and scratch
      is local, keeping mount RPC latency out of `-merge=1` and filename matching.
    - Returns a `FrontierMergeResult` recording `status` (`ok`, `timed_out`, `rc=<N>`, `no_files`,
      `sandbox_unavailable`), timing, staging metadata, and the stderr tail.
    """
    cdir = Path(corpus_dir)
    if not cdir.is_dir():
        return FrontierMergeResult(
            frontier_names=None,
            status="no_files",
            reason=f"corpus directory missing: {cdir}",
        )

    entries: list[tuple[str, str]] = []
    with os.scandir(cdir) as it:
        for entry in it:
            name = entry.name
            if name.startswith(".") or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            entries.append((name, entry.path))
    entries.sort(key=lambda item: item[0])
    corpus_files = len(entries)
    if corpus_files == 0:
        return FrontierMergeResult(
            frontier_names=None,
            status="no_files",
            corpus_files=0,
            reason="corpus directory is empty",
        )

    wall = (
        max(1, int(merge_timeout_s))
        if merge_timeout_s is not None
        else compute_judge_merge_timeout(corpus_files, max_time_s=max_time_s)
    )

    own_scratch = scratch_dir is None
    merge_scratch = (
        Path(scratch_dir) if scratch_dir is not None else Path(tempfile.mkdtemp(prefix="judge_frontier_merge_"))
    )
    merge_dst = merge_scratch / "merged"
    merge_dst.mkdir(parents=True, exist_ok=True)
    try:
        is_slow = _facade_attr("_is_slow_mount", _is_slow_mount)
        should_stage = (
            bool(stage_locally) if stage_locally is not None else (is_slow(cdir) and not is_slow(merge_scratch))
        )
        staged_locally = False
        stage_s = 0.0
        staged_by_size_sha256: dict[tuple[int, str], list[str]] = {}
        stage_note: str | None = None
        merge_src = cdir
        if should_stage:
            staged_src = merge_scratch / "src_corpus"
            stage_fn = _facade_attr("_stage_corpus_for_merge", _stage_corpus_for_merge)
            staged_locally, stage_s, staged_by_size_sha256, stage_note = stage_fn(staged_src, entries)
            if staged_locally:
                merge_src = staged_src

        merge_env = dict(SANITIZER_RUNTIME_ENV)
        merge_env["TMPDIR"] = str(merge_scratch.resolve())
        if smoke_skipped:
            merge_env[DISPATCH_SKIP_MACRO] = format_skip_cases_env(smoke_skipped)
        cmd = [
            str(Path(san_binary).resolve()),
            "-merge=1",
            f"-timeout={per_input_timeout}",
            f"-rss_limit_mb={FUZZ_RSS_LIMIT_MB}",
            str(merge_dst.resolve()),
            str(merge_src.resolve()),
        ]
        t_merge = time.monotonic()
        try:
            res = sandbox_exec.run_sandboxed(
                cmd,
                writable=[merge_scratch],
                timeout_s=wall,
                limits=Limits(cpu_seconds=wall * 2, ignore_sigpipe=True),
                extra_env=merge_env,
            )
        except SandboxUnavailable as exc:
            return FrontierMergeResult(
                frontier_names=None,
                status="sandbox_unavailable",
                timeout_s=wall,
                stage_s=stage_s,
                staged_locally=staged_locally,
                corpus_files=corpus_files,
                reason=str(exc),
            )
        elapsed_s = max(0.0, time.monotonic() - t_merge)
        raw_err = res.stderr if res.stderr else res.stdout
        stderr_tail = raw_err[-JUDGE_MERGE_STDERR_TAIL_BYTES:] if raw_err else ""

        if res.timed_out:
            return FrontierMergeResult(
                frontier_names=None,
                status="timed_out",
                returncode=res.returncode,
                timed_out=True,
                timeout_s=wall,
                elapsed_s=elapsed_s,
                stage_s=stage_s,
                staged_locally=staged_locally,
                corpus_files=corpus_files,
                stderr_tail=stderr_tail,
                reason=f"libFuzzer -merge=1 timed out after {wall}s",
            )
        if res.returncode != 0:
            return FrontierMergeResult(
                frontier_names=None,
                status=f"rc={res.returncode}",
                returncode=res.returncode,
                timed_out=False,
                timeout_s=wall,
                elapsed_s=elapsed_s,
                stage_s=stage_s,
                staged_locally=staged_locally,
                corpus_files=corpus_files,
                stderr_tail=stderr_tail,
                reason=f"libFuzzer -merge=1 exited with code {res.returncode}",
            )

        merged_files = [p for p in sorted(merge_dst.iterdir()) if p.is_file() and not p.is_symlink()]
        if not merged_files:
            return FrontierMergeResult(
                frontier_names=None,
                status="no_files",
                returncode=res.returncode,
                timed_out=False,
                timeout_s=wall,
                elapsed_s=elapsed_s,
                stage_s=stage_s,
                staged_locally=staged_locally,
                corpus_files=corpus_files,
                merged_files=0,
                matched_files=0,
                stderr_tail=stderr_tail,
                reason="libFuzzer -merge=1 produced 0 frontier files",
            )

        corpus_by_name = {name: Path(path_str) for name, path_str in entries}
        frontier_names: set[str] = set()
        unmatched_by_size: dict[int, set[str]] = {}
        sha_fn = _facade_attr("sha256_file", sha256_file)
        for mf in merged_files:
            if mf.name in corpus_by_name:
                frontier_names.add(mf.name)
            else:
                try:
                    sz = mf.stat().st_size
                    digest = sha_fn(mf)
                except OSError:
                    continue
                if staged_locally:
                    candidates = staged_by_size_sha256.get((sz, digest))
                    if candidates:
                        for cand in candidates:
                            if cand not in frontier_names:
                                frontier_names.add(cand)
                                break
                else:
                    unmatched_by_size.setdefault(sz, set()).add(digest)

        # Resolve non-SHA1-named corpus files (e.g. `floor_c<k>_...`) by size + content SHA-256
        # when we did not stage locally.
        if unmatched_by_size:
            for name in sorted(corpus_by_name):
                if name in frontier_names:
                    continue
                cf = corpus_by_name[name]
                try:
                    sz = cf.stat().st_size
                except OSError:
                    continue
                wanted = unmatched_by_size.get(sz)
                if not wanted:
                    continue
                try:
                    digest = sha_fn(cf)
                except OSError:
                    continue
                if digest in wanted:
                    frontier_names.add(name)
                    wanted.discard(digest)
                    if not wanted:
                        unmatched_by_size.pop(sz, None)
                        if not unmatched_by_size:
                            break

        if not frontier_names:
            return FrontierMergeResult(
                frontier_names=None,
                status="no_files",
                returncode=res.returncode,
                timed_out=False,
                timeout_s=wall,
                elapsed_s=elapsed_s,
                stage_s=stage_s,
                staged_locally=staged_locally,
                corpus_files=corpus_files,
                merged_files=len(merged_files),
                matched_files=0,
                stderr_tail=stderr_tail,
                reason=f"0 of {len(merged_files)} merged files matched corpus_dir",
            )

        return FrontierMergeResult(
            frontier_names=frontier_names,
            status="ok",
            returncode=res.returncode,
            timed_out=False,
            timeout_s=wall,
            elapsed_s=elapsed_s,
            stage_s=stage_s,
            staged_locally=staged_locally,
            corpus_files=corpus_files,
            merged_files=len(merged_files),
            matched_files=len(frontier_names),
            stderr_tail=stderr_tail,
            reason=stage_note,
        )
    finally:
        if own_scratch:
            shutil.rmtree(merge_scratch, ignore_errors=True)


def discover_judge_frontier(
    san_binary: Path,
    corpus_dir: Path,
    *,
    per_input_timeout: int = DEFAULT_PER_INPUT_TIMEOUT_S,
    merge_timeout_s: int | None = None,
    max_time_s: int | None = None,
    smoke_skipped: Sequence[int] = (),
    scratch_dir: Path | None = None,
    stage_locally: bool | None = None,
) -> set[str] | None:
    """
    Run a read-only `libFuzzer -merge=1` pass using the `.san` binary into a temporary
    scratch directory to identify the filenames in `corpus_dir` forming the minimized coverage
    frontier. `corpus_dir` is never modified (all grown corpus files stay on disk).

    Returns the set of matched filenames in `corpus_dir`, or `None` if the merge fails, times
    out, cannot run, or produces no frontier files. Use `discover_judge_frontier_detailed` for
    structured diagnostics (`FrontierMergeResult`).
    """
    return discover_judge_frontier_detailed(
        san_binary,
        corpus_dir,
        per_input_timeout=per_input_timeout,
        merge_timeout_s=merge_timeout_s,
        max_time_s=max_time_s,
        smoke_skipped=smoke_skipped,
        scratch_dir=scratch_dir,
        stage_locally=stage_locally,
    ).frontier_names


def compute_tier2_expansion(
    *,
    already_selected_total: int,
    already_selected_grown: int,
    mandatory_count: int,
    available_overflow: int,
    inputs_per_s: float,
    target_replay_s: float,
    hard_cap: int = JUDGE_TIER2_HARD_CAP,
) -> int:
    """
    Compute how many additional Tier 2 value-diverse overflow inputs to pull after measuring
    replay throughput (`inputs_per_s`) on the first batch, up to `target_replay_s` wall seconds
    and hard-capped at `hard_cap` grown inputs (so fast modules like QCBOR do not stop early).
    """
    if available_overflow <= 0 or inputs_per_s <= 0.0 or target_replay_s <= 0.0:
        return 0
    target_total = int(inputs_per_s * target_replay_s)
    if target_total <= already_selected_total:
        return 0
    desired_grown = max(already_selected_grown, target_total - max(0, mandatory_count))
    capped_grown = min(max(already_selected_grown, int(hard_cap)), desired_grown)
    extra = max(0, capped_grown - already_selected_grown)
    return min(int(available_overflow), extra)


def _interleave_by_case(items: Sequence[tuple[Path, int | None]], n_cases: int | None) -> list[Path]:
    """Interleave `(path, case)` pairs round-robin across dispatch cases."""
    if not (n_cases and n_cases > 0 and items):
        return [p for p, _ in items]
    inter_buckets: dict[int, deque[Path]] = {}
    for p, c in items:
        bk = c if c is not None else -1
        inter_buckets.setdefault(bk, deque()).append(p)
    ordered: list[Path] = []
    active = sorted(inter_buckets.keys())
    while active:
        nxt: list[int] = []
        for bk in active:
            iq = inter_buckets[bk]
            if iq:
                ordered.append(iq.popleft())
            if iq:
                nxt.append(bk)
        active = nxt
    return ordered


def _format_not_judged_by_case(counts: Mapping[str, int]) -> dict[str, int]:
    """Return a deterministically ordered dict of positive per-case unjudged counts."""
    return {
        k: int(v)
        for k, v in sorted(counts.items(), key=lambda kv: (int(kv[0]) if kv[0].isdigit() else 10**9, kv[0]))
        if int(v) > 0
    }


def select_judge_inputs(
    corpus_dir: Path,
    extra_corpus: Sequence[Path] = (),
    explore_report: dict[str, Any] | None = None,
    *,
    cap: int = 2048,
    n_cases: int | None = None,
    selector: str = DISPATCH_SELECTOR_MODULO,
    smoke_skipped: Sequence[int] = (),
    frontier_names: Iterable[str] | None = None,
    frontier_cap: int | None = None,
) -> dict[str, Any]:
    """
    P2d + W1-D deterministic two-tier case-stratified SHA-256 input selection for E-ACSL judging:
    - Mandatory inputs (always kept): all files from `extra_corpus` (seeds + imported inputs),
      all targeted files in `corpus_dir` (`TARGETED_CORPUS_PREFIXES`), and all explorer crash
      artifacts listed in `explore_report`.
    - When `frontier_names` is provided (`FRAMAC_JUDGE_FRONTIER=on`):
      - Tier 1 (frontier): select all frontier grown files up to `frontier_cap` ahead of
        unmerged intermediate mutations.
      - Tier 2 (value-diverse overflow): fill remaining capacity up to `cap` with case-stratified
        SHA-256 samples from non-frontier grown files, preserving remaining non-frontier files in
        case-stratified order (`tier2_pool`) for speed-aware expansion in `run_judge`.
    - When `frontier_names` is `None` (`FRAMAC_JUDGE_FRONTIER=off` or fallback):
      - Single-tier case-stratified SHA-256 selection across all grown files up to `cap`.
    - Selected inputs are interleaved across dispatch cases (Tier 1 before Tier 2 when tiered)
      for prompt per-case blinding and frontier priority.
    """
    smoke_set = {int(c) for c in smoke_skipped if int(c) >= 0}
    seen_paths: set[str] = set()
    mandatory_raw: list[Path] = []
    grown_raw: list[Path] = []

    def _add_unique(p: Path, dest: list[Path]) -> None:
        if not p.is_file() or p.is_symlink() or p.name.startswith("."):
            return
        key = str(p.resolve())
        if key in seen_paths:
            return
        seen_paths.add(key)
        dest.append(p)

    # 1. Explorer crash artifacts (mandatory)
    if isinstance(explore_report, dict):
        for art in explore_report.get("artifacts") or []:
            if isinstance(art, dict) and art.get("artifact"):
                _add_unique(Path(str(art["artifact"])), mandatory_raw)

    # 2. Extra corpus directories: seeds and imported inputs (mandatory)
    for d in extra_corpus:
        dp = Path(d)
        if dp.is_file():
            _add_unique(dp, mandatory_raw)
        elif dp.is_dir():
            for f in sorted(dp.iterdir()):
                _add_unique(f, mandatory_raw)

    # 3. Corpus directory: targeted files are mandatory, rest are grown corpus
    cdir = Path(corpus_dir)
    if cdir.is_dir():
        cdir_resolved = cdir.resolve()
        with os.scandir(cdir) as it:
            dir_entries = sorted(it, key=lambda e: e.name)
        for entry in dir_entries:
            name = entry.name
            if name.startswith(".") or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            key = str(cdir_resolved / name)
            if key in seen_paths:
                continue
            seen_paths.add(key)
            fp = cdir / name
            if name.startswith(TARGETED_CORPUS_PREFIXES):
                mandatory_raw.append(fp)
            else:
                grown_raw.append(fp)

    # Filter out inputs belonging to smoke-quarantined dispatch cases before cap selection
    smoke_skipped_count = 0
    nj_by_case: Counter[str] = Counter()
    mandatory: list[tuple[Path, int | None]] = []
    for p in mandatory_raw:
        c = _file_dispatch_case(p, n_cases, selector)
        if c is not None and c in smoke_set:
            smoke_skipped_count += 1
            nj_by_case[str(c)] += 1
            continue
        mandatory.append((p, c))

    grown: list[tuple[Path, int | None]] = []
    for p in grown_raw:
        c = _file_dispatch_case(p, n_cases, selector)
        if c is not None and c in smoke_set:
            smoke_skipped_count += 1
            nj_by_case[str(c)] += 1
            continue
        grown.append((p, c))

    def _sha_key(item: tuple[Path, int | None]) -> tuple[str, str]:
        p = item[0]
        digest = hashlib.sha256(p.name.encode("utf-8", errors="surrogateescape")).hexdigest()
        return (digest, p.as_posix())

    def _case_stratified_order(items: list[tuple[Path, int | None]]) -> list[tuple[Path, int | None]]:
        if not items:
            return []
        if not (n_cases and n_cases > 0):
            return sorted(items, key=_sha_key)
        buckets: dict[int, deque[tuple[Path, int | None]]] = {}
        for item in items:
            bucket_key = item[1] if item[1] is not None else -1
            buckets.setdefault(bucket_key, deque()).append(item)
        for bk in buckets:
            buckets[bk] = deque(sorted(buckets[bk], key=_sha_key))
        ordered_items: list[tuple[Path, int | None]] = []
        active_keys = sorted(buckets.keys())
        while active_keys:
            next_keys: list[int] = []
            for bk in active_keys:
                q = buckets[bk]
                if q:
                    ordered_items.append(q.popleft())
                if q:
                    next_keys.append(bk)
            active_keys = next_keys
        return ordered_items

    def _case_stratified_sample(
        items: list[tuple[Path, int | None]], limit: int
    ) -> tuple[list[tuple[Path, int | None]], list[tuple[Path, int | None]]]:
        lim = max(0, int(limit))
        if len(items) <= lim:
            return sorted(items, key=_sha_key), []
        rr = _case_stratified_order(items)
        return rr[:lim], rr[lim:]

    eff_cap = max(0, int(cap))
    frontier_total = 0
    frontier_selected_items: list[tuple[Path, int | None]] = []
    tier2_pool: list[tuple[Path, int | None]] = []
    unchosen: list[tuple[Path, int | None]] = []

    if frontier_names is not None:
        frontier_set = {str(n) for n in frontier_names}
        frontier_grown = [item for item in grown if item[0].name in frontier_set]
        overflow_grown = [item for item in grown if item[0].name not in frontier_set]
        frontier_total = len(frontier_grown)
        eff_frontier_cap = (
            max(0, int(frontier_cap))
            if frontier_cap is not None
            else max(eff_cap, JUDGE_FRONTIER_CAP_BY_PROFILE["standard"])
        )
        frontier_selected_items, tier1_unchosen = _case_stratified_sample(frontier_grown, eff_frontier_cap)
        tier2_initial_cap = max(0, eff_cap - len(frontier_selected_items))
        tier2_selected, tier2_pool = _case_stratified_sample(overflow_grown, tier2_initial_cap)
        grown_selected = [*frontier_selected_items, *tier2_selected]
        unchosen = [*tier1_unchosen, *tier2_pool]
        ordered = [
            *_interleave_by_case([*mandatory, *frontier_selected_items], n_cases),
            *_interleave_by_case(tier2_selected, n_cases),
        ]
    else:
        grown_selected, unchosen = _case_stratified_sample(grown, eff_cap)
        ordered = _interleave_by_case([*mandatory, *grown_selected], n_cases)

    for _p, c in unchosen:
        if c is not None:
            nj_by_case[str(c)] += 1

    not_judged_cap = max(0, len(grown) - len(grown_selected))
    frontier_paths = {str(p.resolve()) for p, _ in frontier_selected_items}
    total_inputs = len(mandatory_raw) + len(grown_raw)
    return {
        "selected": ordered,
        "total": total_inputs,
        "mandatory": len(mandatory),
        "grown_total": len(grown),
        "grown_selected": len(grown_selected),
        "not_judged_cap": not_judged_cap,
        "not_judged_smoke": smoke_skipped_count,
        "frontier_total": frontier_total,
        "frontier_selected": len(frontier_selected_items),
        "frontier_paths": frontier_paths,
        "tier2_pool": tier2_pool,
        "not_judged_by_case": _format_not_judged_by_case(nj_by_case),
    }


def link_cross_engine_findings(
    artifact_sha256: str,
    judge_failure: dict[str, Any] | None,
    judge_fingerprint: str | None,
    explore_report: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """
    D1b cross-engine linking: link an E-ACSL judge finding to explorer findings when they share
    the same artifact sha256 (`same_artifact`), the same normalized file+function+line (`same_site`),
    or adjacent lines within `CROSS_ENGINE_ADJACENT_LINES` in the same file+function (`adjacent_line`).
    """
    if not isinstance(explore_report, dict):
        return []
    exp_arts = explore_report.get("artifacts")
    if not isinstance(exp_arts, list):
        return []

    links: list[dict[str, Any]] = []
    seen: set[tuple[str | None, str | None, str]] = set()
    j_file = (
        normalize_file(str(judge_failure.get("file") or ""))
        if isinstance(judge_failure, dict) and judge_failure.get("file")
        else ""
    )
    j_fn = str(judge_failure.get("function") or "") if isinstance(judge_failure, dict) else ""
    j_line = int(judge_failure.get("line") or 0) if isinstance(judge_failure, dict) else 0

    for exp in exp_arts:
        if not isinstance(exp, dict):
            continue
        exp_fp = exp.get("fingerprint")
        exp_sha = str(exp.get("sha256") or "")
        exp_engine = str(exp.get("engine") or explore_report.get("engine_used") or "sanitizers")
        exp_art = str(exp.get("artifact") or "") or None
        exp_fail = exp.get("failure") if isinstance(exp.get("failure"), dict) else None

        match_kind: str | None = None
        line_delta: int | None = None
        if artifact_sha256 and exp_sha and exp_sha == artifact_sha256:
            match_kind = "same_artifact"
            if exp_fail and j_line > 0 and int(exp_fail.get("line") or 0) > 0:
                line_delta = abs(j_line - int(exp_fail.get("line") or 0))
        elif j_file and j_fn and exp_fail:
            e_file = normalize_file(str(exp_fail.get("file") or "")) if exp_fail.get("file") else ""
            e_fn = str(exp_fail.get("function") or "")
            e_line = int(exp_fail.get("line") or 0)
            if e_file == j_file and e_fn == j_fn:
                if j_line > 0 and e_line > 0:
                    delta = abs(j_line - e_line)
                    if delta == 0:
                        match_kind = "same_site"
                        line_delta = 0
                    elif delta <= CROSS_ENGINE_ADJACENT_LINES:
                        match_kind = "adjacent_line"
                        line_delta = delta
                else:
                    match_kind = "same_site"

        if match_kind is None:
            continue
        key = (judge_fingerprint, exp_fp, match_kind)
        if key in seen:
            continue
        seen.add(key)
        links.append(
            {
                "judge_fingerprint": judge_fingerprint,
                "explore_fingerprint": exp_fp,
                "explore_engine": exp_engine,
                "match": match_kind,
                "artifact_sha256": artifact_sha256 or None,
                "explore_artifact": exp_art,
                "line_delta": line_delta,
            }
        )
    return links


def _judge_error_report(
    module: str,
    *,
    profile: str = "standard",
    reason: str,
    corpus_cap: int | None = None,
    binary: str | None = None,
) -> dict[str, Any]:
    """Schema-valid `judge_report.schema.json` report for judge-level errors (e.g. `SandboxUnavailable`)."""
    prof = (profile or "standard").strip().lower()
    if prof not in JUDGE_CORPUS_CAP_BY_PROFILE:
        prof = "standard"
    cap = int(corpus_cap) if corpus_cap is not None else JUDGE_CORPUS_CAP_BY_PROFILE[prof]
    mod_name = (module or "").strip() or "unknown"
    return {
        "schema_version": JUDGE_SCHEMA_VERSION,
        "mode": "judge",
        "module": mod_name,
        "generated_at": utc_now(),
        "discovering_step": "judge",
        "engine_used": "eacsl" if binary else None,
        "profile": prof,
        "status": "judge_error",
        "binary": binary,
        "corpus_cap": max(0, cap),
        "inputs": {
            "total": 0,
            "mandatory": 0,
            "grown_total": 0,
            "grown_selected": 0,
            "selected": 0,
            "judged": 0,
            "passed": 0,
            "failed": 0,
            "not_judged": 0,
            "not_judged_breakdown": {
                "cap": 0,
                "timeout": 0,
                "blinded": 0,
                "smoke_skipped": 0,
                "error": 0,
            },
        },
        "not_judged": 0,
        "artifacts": [],
        "batch_state_only": [],
        "cross_engine_links": [],
        "smoke_skipped_cases": [],
        "blinded_cases": [],
        "partial_blinded": False,
        "telemetry": {
            "judge_s": 0.0,
            "batch_s": 0.0,
            "confirm_s": 0.0,
            "inputs_per_s": 0.0,
            "batches_run": 0,
            "fresh_confirmations": 0,
        },
        "harness_digest": None,
        "dispatch_case_count": None,
        "dispatch_selector": None,
        "reason": reason,
    }


def _load_dispatch_case_setup_info(sources: Sequence[str | Path]) -> dict[int, dict[str, Any]]:
    """
    Per dispatch case selector, extract deterministic setup metadata from the harness sidecar's
    `api_cases` (if present):
      - `setup_calls`: deterministic 0-fuzz-slot global setup calls executed before the target entry
        in a sequence case (from explicit `setup_calls` or legacy `"global setup call:"` notes).
      - `target_calls`: calls after `setup_calls` in a sequence case.
      - `zero_input_setup`: True for a 0-fuzz-byte single setup case (`slots == []`, `rest is None`,
        and either a global setup reset note or calling a function that appears in `setup_calls`).
      - `entry_fn`: first call name of the case (if any).
    """
    sidecar: dict[str, Any] | None = None
    for src in sources or ():
        sc_path = _dispatch_sidecar_path(src)
        doc = _load_json_dict_optional(sc_path)
        if isinstance(doc, dict) and isinstance(doc.get("api_cases"), list):
            sidecar = doc
            break
    if sidecar is None:
        return {}
    raw_cases = sidecar.get("api_cases") or []
    all_setup_fns: set[str] = set()
    parsed: dict[int, dict[str, Any]] = {}
    for lay in raw_cases:
        if not isinstance(lay, dict):
            continue
        sel = lay.get("selector")
        if not isinstance(sel, int) or isinstance(sel, bool) or sel < 0:
            continue
        calls = [str(c) for c in (lay.get("calls") or []) if isinstance(c, str) and c]
        notes = [str(n) for n in (lay.get("notes") or []) if isinstance(n, str)]
        slots = lay.get("slots") or []
        rest = lay.get("rest")
        kind = str(lay.get("kind") or "")
        setup_calls: list[str] = []
        target_calls: list[str] = []
        if kind == "sequence" and calls:
            raw_setup = lay.get("setup_calls")
            if isinstance(raw_setup, list) and raw_setup:
                setup_calls = [str(c) for c in raw_setup if isinstance(c, str) and c]
                target_calls = calls[len(setup_calls) :]
            else:
                fuzz_call_indices: list[int] = []
                for sl in slots:
                    if isinstance(sl, dict) and isinstance(sl.get("call"), int):
                        fuzz_call_indices.append(sl["call"])
                if isinstance(rest, dict) and isinstance(rest.get("call"), int):
                    fuzz_call_indices.append(rest["call"])
                first_fuzz = min(fuzz_call_indices) if fuzz_call_indices else 0
                if first_fuzz > 0 and any("global setup call:" in n for n in notes):
                    setup_calls = calls[:first_fuzz]
                    target_calls = calls[first_fuzz:]
            all_setup_fns.update(setup_calls)
        has_global_reset = any("global state reset after setup" in n for n in notes)
        parsed[sel] = {
            "kind": kind,
            "setup_calls": setup_calls,
            "target_calls": target_calls,
            "zero_input": kind in ("single", "sequence") and not slots and rest is None,
            "has_global_reset": has_global_reset,
            "entry_fn": calls[0] if calls else None,
        }
    for info in parsed.values():
        entry_fn = info.get("entry_fn")
        info["zero_input_setup"] = bool(
            info["zero_input"]
            and info["kind"] == "single"
            and (info["has_global_reset"] or (entry_fn and entry_fn in all_setup_fns))
        )
    return parsed


def _deterministic_setup_blinding(
    case_idx: int | None,
    failure: dict[str, Any] | None,
    frames: Sequence[dict[str, Any]] | None,
    case_setup_info: Mapping[int, dict[str, Any]],
) -> tuple[str, str | None] | None:
    """
    When a confirmed standalone failure on `case_idx` occurred inside a deterministic 0-fuzz-slot
    setup prefix (before reaching the case's target entry call) or inside a 0-fuzz-byte global
    setup case, return `(reason, setup_function)` so `run_judge` marks the case blinded on the
    first abort instead of repeating identical setup aborts across the rest of the case's inputs.
    """
    if case_idx is None:
        return None
    info = case_setup_info.get(case_idx)
    if not info:
        return None
    setup_calls = info.get("setup_calls") or []
    target_calls = info.get("target_calls") or []
    if setup_calls:
        setup_set = set(setup_calls)
        target_set = set(target_calls)
        cleaned_frames: list[str] = []
        for fr in frames or ():
            fn = str(fr.get("function") or "") if isinstance(fr, dict) else ""
            if fn:
                cleaned_frames.append(fn.removeprefix(_EACSL_GEN_PREFIX))
        harness_pos = next((i for i, fn in enumerate(cleaned_frames) if is_harness_fuzz_function(fn)), None)
        if harness_pos is not None:
            for fn in reversed(cleaned_frames[:harness_pos]):
                if fn in target_set and fn not in setup_set:
                    return None
                if fn in setup_set:
                    return "deterministic_setup_abort", fn
        else:
            if cleaned_frames:
                if any(fn in target_set and fn not in setup_set for fn in cleaned_frames):
                    return None
                for fn in reversed(cleaned_frames):
                    if fn in setup_set:
                        return "deterministic_setup_abort", fn
            fail_fn = str((failure or {}).get("function") or "").removeprefix(_EACSL_GEN_PREFIX)
            if fail_fn and fail_fn in setup_set and fail_fn not in target_set:
                return "deterministic_setup_abort", fail_fn
    if info.get("zero_input_setup"):
        return "deterministic_setup_abort", info.get("entry_fn")
    return None


def _resolve_judge_frontier(
    *,
    module: str,
    build_json: dict[str, Any] | Path | str,
    corpus_dir: Path,
    eacsl_binary: Path | None,
    eff_frontier_enabled: bool,
    frontier_names: Iterable[str] | None,
    cap: int,
    per_input_timeout: int,
    merge_timeout_s: int | None,
    max_time: int,
    smoke_skipped: Sequence[int],
    stage_locally: bool | None,
) -> tuple[set[str] | None, str, dict[str, Any] | None, list[str]]:
    """Resolve the judge coverage frontier (provided, below cap, or via `-merge=1`)."""
    diagnostic_hints: list[str] = []
    if eacsl_binary is None:
        return None, "skipped", None, diagnostic_hints
    if not eff_frontier_enabled:
        return None, "disabled", None, diagnostic_hints
    if frontier_names is not None:
        return {str(n) for n in frontier_names}, "provided", None, diagnostic_hints

    grown_count = _count_grown_corpus_files(corpus_dir)
    if grown_count <= cap:
        return None, "below_cap", None, diagnostic_hints

    san_missing_reason: str | None = None
    try:
        san_binary = fuzz_build.resolve_prebuilt_binary(build_json, "sanitizers")
    except (PrebuiltBinaryError, ValueError, TypeError) as exc:
        san_binary = None
        san_missing_reason = str(exc)

    if san_binary is None:
        reason_text = san_missing_reason or "sanitizer binary unavailable"
        frontier_merge_info: dict[str, Any] = {
            "status": "no_san_binary",
            "returncode": None,
            "timed_out": False,
            "timeout_s": 0,
            "elapsed_s": 0.0,
            "stage_s": 0.0,
            "staged_locally": False,
            "corpus_files": grown_count,
            "merged_files": 0,
            "matched_files": 0,
            "stderr_tail": "",
            "reason": reason_text,
        }
        hint = (
            f"frontier merge skipped: sanitizer binary unavailable ({reason_text}); "
            f"fell back to uniform cap selection (cap={cap})"
        )
        diagnostic_hints.append(hint)
        print(f"[judge] {module}: {hint}", file=sys.stderr)
        return None, "no_san_binary", frontier_merge_info, diagnostic_hints

    merge_res = discover_judge_frontier_detailed(
        san_binary,
        corpus_dir,
        per_input_timeout=per_input_timeout,
        merge_timeout_s=merge_timeout_s,
        max_time_s=max_time,
        smoke_skipped=smoke_skipped,
        stage_locally=stage_locally,
    )
    if merge_res.status == "ok":
        print(
            f"[judge] {module}: frontier merge status=ok matched={merge_res.matched_files}/"
            f"{merge_res.corpus_files} timeout={merge_res.timeout_s}s "
            f"elapsed={merge_res.elapsed_s:.2f}s stage={merge_res.stage_s:.2f}s "
            f"staged_locally={merge_res.staged_locally}",
            file=sys.stderr,
        )
    else:
        hint = (
            f"frontier merge fell back to uniform cap (status={merge_res.status}, "
            f"corpus_files={merge_res.corpus_files}, timeout_s={merge_res.timeout_s}, "
            f"elapsed_s={merge_res.elapsed_s:.2f}, stage_s={merge_res.stage_s:.2f}, "
            f"staged_locally={merge_res.staged_locally}"
            + (f", reason={merge_res.reason}" if merge_res.reason else "")
            + ")"
        )
        diagnostic_hints.append(hint)
        print(f"[judge] {module}: {hint}", file=sys.stderr)
    return merge_res.frontier_names, merge_res.status, merge_res.to_report_dict(), diagnostic_hints


def _build_judge_report(
    *,
    module: str,
    prof: str,
    cap: int,
    selection: Mapping[str, Any],
    grown_selected_count: int,
    selected_count: int,
    not_judged_cap: int,
    not_judged_by_case: Counter[str],
    frontier_total: int,
    frontier_status: str,
    frontier_merge_info: dict[str, Any] | None,
    diagnostic_hints: Sequence[str],
    smoke_skipped: Sequence[int],
    harness_digest: str | None,
    n_cases: int | None,
    selector: str,
    status: str,
    binary_str: str | None,
    passed: int,
    failed: int,
    not_judged_timeout: int = 0,
    not_judged_blinded: int = 0,
    not_judged_error: int = 0,
    frontier_judged_count: int = 0,
    artifacts: list[dict[str, Any]] | None = None,
    batch_state_only: list[dict[str, Any]] | None = None,
    cross_links: list[dict[str, Any]] | None = None,
    blinded_cases: list[dict[str, Any]] | None = None,
    partial_blinded: bool = False,
    blinded_fp: str | None = None,
    judge_s: float = 0.0,
    batch_s: float = 0.0,
    confirm_s: float = 0.0,
    batches_run: int = 0,
    fresh_confirmations: int = 0,
    reason: str | None = None,
    startup_error: str | None = None,
    omitted_dups: int = 0,
    cwd_side_effects_list: list[str] | None = None,
    cwd_isolated_count: int = 0,
) -> dict[str, Any]:
    """Assemble the final JSON-serializable judge report."""
    judged = passed + failed
    nj_cap = int(not_judged_cap)
    nj_smoke = int(selection["not_judged_smoke"])
    nj_total = nj_cap + nj_smoke + not_judged_timeout + not_judged_blinded + not_judged_error
    nj_by_case = _format_not_judged_by_case(not_judged_by_case)
    ips = round(judged / judge_s, 2) if judge_s > 0.0 and judged > 0 else 0.0
    tel_block: dict[str, Any] = {
        "judge_s": round(max(0.0, judge_s), 3),
        "batch_s": round(max(0.0, batch_s), 3),
        "confirm_s": round(max(0.0, confirm_s), 3),
        "inputs_per_s": ips,
        "batches_run": batches_run,
        "fresh_confirmations": fresh_confirmations,
    }
    if cwd_side_effects_list:
        tel_block["cwd_side_effects"] = list(cwd_side_effects_list)
        tel_block["cwd_isolated_inputs"] = int(cwd_isolated_count)
    report: dict[str, Any] = {
        "schema_version": JUDGE_SCHEMA_VERSION,
        "mode": "judge",
        "module": module,
        "generated_at": utc_now(),
        "discovering_step": "judge",
        "engine_used": "eacsl" if binary_str else None,
        "profile": prof,
        "status": status,
        "binary": binary_str,
        "corpus_cap": cap,
        "inputs": {
            "total": int(selection["total"]),
            "mandatory": int(selection["mandatory"]),
            "grown_total": int(selection["grown_total"]),
            "grown_selected": grown_selected_count,
            "selected": selected_count,
            "judged": judged,
            "passed": passed,
            "failed": failed,
            "not_judged": nj_total,
            "not_judged_breakdown": {
                "cap": nj_cap,
                "timeout": not_judged_timeout,
                "blinded": not_judged_blinded,
                "smoke_skipped": nj_smoke,
                "error": not_judged_error,
            },
            "frontier_total": frontier_total,
            "frontier_judged": int(frontier_judged_count),
            "not_judged_by_case": nj_by_case,
        },
        "not_judged": nj_total,
        "frontier_total": frontier_total,
        "frontier_judged": int(frontier_judged_count),
        "frontier_status": frontier_status,
        "not_judged_by_case": nj_by_case,
        "artifacts": list(artifacts or []),
        "batch_state_only": list(batch_state_only or []),
        "cross_engine_links": list(cross_links or []),
        "smoke_skipped_cases": list(smoke_skipped),
        "blinded_cases": list(blinded_cases or []),
        "partial_blinded": bool(partial_blinded),
        "telemetry": tel_block,
        "harness_digest": harness_digest,
        "dispatch_case_count": n_cases,
        "dispatch_selector": selector if n_cases is not None else None,
    }
    if blinded_fp is not None:
        report["blinded_fingerprint"] = blinded_fp
    if blinded_cases or status == "blinded":
        report["blinded_remedies"] = list(BLINDING_REMEDIES)
    if omitted_dups > 0:
        report["artifacts_omitted"] = {"duplicates": omitted_dups}
    if reason is not None:
        report["reason"] = reason
    if startup_error is not None:
        report["startup_error"] = startup_error
    if frontier_merge_info is not None:
        report["frontier_merge"] = frontier_merge_info
    if diagnostic_hints:
        report["diagnostic_hints"] = list(diagnostic_hints)
    return report


@dataclass
class _JudgeLoopState:
    """Mutable state carried across batches and helpers during `run_judge`."""

    module: str
    eacsl_binary: Path
    scratch: Path
    explore_doc: dict[str, Any] | None
    harness_digest: str | None
    n_cases: int | None
    selector: str
    per_input_timeout: int
    eff_batch: int
    mandatory_count: int
    can_expand_tier2: bool
    eff_target_replay_s: int
    tier2_hard_cap: int
    case_setup_info: dict[int, dict[str, Any]]
    frontier_paths: set[str]
    tier2_pool: deque[tuple[Path, int | None]]
    not_judged_by_case: Counter[str]
    pending: deque[list[Path]]
    skipped_cases: set[int]
    tracker: CaseBlindingTracker
    grown_selected_count: int
    selected_count: int
    not_judged_cap: int
    confirmed_standalone_fps: set[str] = field(default_factory=set)
    artifacts: list[dict[str, Any]] = field(default_factory=list)
    batch_state_only: list[dict[str, Any]] = field(default_factory=list)
    cross_links: list[dict[str, Any]] = field(default_factory=list)
    cross_link_keys: set[tuple[str | None, str | None, str, str | None]] = field(default_factory=set)
    cwd_side_effects: set[str] = field(default_factory=set)
    cwd_isolated_inputs: int = 0
    isolate_per_input: bool = False
    cwd_hint_recorded: bool = False
    passed: int = 0
    failed: int = 0
    frontier_judged: int = 0
    not_judged_timeout: int = 0
    not_judged_blinded: int = 0
    not_judged_error: int = 0
    batches_run: int = 0
    fresh_confirmations: int = 0
    batch_s: float = 0.0
    confirm_s: float = 0.0
    startup_err: str | None = None
    sandbox_err: str | None = None
    module_blinded_non_dispatch: bool = False
    non_dispatch_blind_fp: str | None = None
    tier2_expanded: bool = False

    def case_of(self, p: Path) -> int | None:
        return _file_dispatch_case(p, self.n_cases, self.selector)

    def note_not_judged(self, items: Sequence[Path]) -> None:
        for item in items:
            c = self.case_of(item)
            if c is not None:
                self.not_judged_by_case[str(c)] += 1

    def note_judged_path(self, item: Path) -> None:
        if self.frontier_paths and str(item.resolve()) in self.frontier_paths:
            self.frontier_judged += 1


def _record_judge_passes(state: _JudgeLoopState, items: Sequence[Path]) -> None:
    """Record passing inputs and update per-case blinding pass counters."""
    for item in items:
        state.passed += 1
        state.note_judged_path(item)
        if state.n_cases and state.n_cases > 0:
            c = state.case_of(item)
            if c is not None:
                state.tracker.record_pass(c)
        else:
            state.tracker.record_pass(0)


def _maybe_expand_judge_tier2(state: _JudgeLoopState) -> None:
    """After the first measured batch, expand Tier 2 overflow up to `target_replay_s`."""
    if state.tier2_expanded or not state.can_expand_tier2 or not state.tier2_pool:
        return
    judged_now = state.passed + state.failed
    if judged_now <= 0 or state.batch_s <= 0.0:
        return
    state.tier2_expanded = True
    measured_ips = judged_now / state.batch_s
    extra_n = compute_tier2_expansion(
        already_selected_total=state.selected_count,
        already_selected_grown=state.grown_selected_count,
        mandatory_count=state.mandatory_count,
        available_overflow=len(state.tier2_pool),
        inputs_per_s=measured_ips,
        target_replay_s=state.eff_target_replay_s,
        hard_cap=state.tier2_hard_cap,
    )
    if extra_n <= 0:
        return
    pulled: list[Path] = []
    for _ in range(extra_n):
        p_extra, c_extra = state.tier2_pool.popleft()
        pulled.append(p_extra)
        if c_extra is not None:
            ck = str(c_extra)
            if state.not_judged_by_case[ck] > 1:
                state.not_judged_by_case[ck] -= 1
            else:
                state.not_judged_by_case.pop(ck, None)
    state.grown_selected_count += len(pulled)
    state.selected_count += len(pulled)
    state.not_judged_cap = max(0, state.not_judged_cap - len(pulled))
    for i in range(0, len(pulled), state.eff_batch):
        state.pending.append(pulled[i : i + state.eff_batch])


def _handle_judge_failure(
    state: _JudgeLoopState,
    culprit_path: Path,
    batch_output: str,
    batch_rc: int | None,
    batch_to: bool,
) -> None:
    """Confirm a failing culprit in a standalone process, link findings, and update blinding."""
    state.failed += 1
    state.note_judged_path(culprit_path)
    c_idx = state.case_of(culprit_path)
    sha = _facade_attr("sha256_file", sha256_file)(culprit_path)
    size = culprit_path.stat().st_size if culprit_path.is_file() else 0
    stub_abort = parse_link_stub_abort(batch_output)
    batch_failure = None if stub_abort else parse_runtime_failure(batch_output, binary=state.eacsl_binary)
    batch_fp = (
        make_fingerprint(
            batch_failure["file"],
            batch_failure["function"],
            batch_failure["alarm_kind"] or batch_failure["kind"],
            batch_failure["predicate"],
        )
        if batch_failure
        else None
    )

    # Fresh-process standalone confirmation for every new fingerprint (or unparsed crash).
    need_confirm = batch_fp is None or batch_fp not in state.confirmed_standalone_fps
    standalone_rep: dict[str, Any] | None = None
    if need_confirm:
        state.fresh_confirmations += 1
        ct0 = time.monotonic()
        standalone_rep = crash_replay.replay_artifact(
            state.eacsl_binary,
            culprit_path,
            state.scratch,
            module=state.module,
            per_input_timeout=state.per_input_timeout,
        )
        state.confirm_s += max(0.0, time.monotonic() - ct0)
        if not standalone_rep.get("reproduced"):
            state.batch_state_only.append(
                {
                    "input": culprit_path.as_posix(),
                    "sha256": sha,
                    "case": c_idx,
                    "batch_returncode": batch_rc,
                    "batch_timed_out": bool(batch_to),
                    "batch_failure": batch_failure,
                    "batch_fingerprint": batch_fp,
                    "standalone_returncode": standalone_rep.get("returncode"),
                    "standalone_timed_out": bool(standalone_rep.get("timed_out")),
                }
            )
            return

    eff_stub = (standalone_rep.get("link_stub_abort") if standalone_rep else None) or stub_abort
    eff_failure = None if eff_stub else ((standalone_rep.get("failure") if standalone_rep else None) or batch_failure)
    eff_fp = (
        make_fingerprint(
            eff_failure["file"],
            eff_failure["function"],
            eff_failure["alarm_kind"] or eff_failure["kind"],
            eff_failure["predicate"],
        )
        if eff_failure
        else batch_fp
    )
    if eff_fp:
        state.confirmed_standalone_fps.add(eff_fp)

    links = link_cross_engine_findings(sha, eff_failure, eff_fp, state.explore_doc)
    for lk in links:
        lkey = (
            lk.get("judge_fingerprint"),
            lk.get("explore_fingerprint"),
            str(lk.get("match")),
            lk.get("artifact_sha256"),
        )
        if lkey not in state.cross_link_keys:
            state.cross_link_keys.add(lkey)
            state.cross_links.append(lk)

    art_frames = (standalone_rep.get("frames") if standalone_rep else None) or stack_frames(batch_output)
    art_entry: dict[str, Any] = {
        "artifact": culprit_path.as_posix(),
        "kind": _artifact_kind(culprit_path.name) or ("timeout" if batch_to else "crash"),
        "sha256": sha,
        "size_bytes": size,
        "case": c_idx,
        "engine": "eacsl",
        "discovering_step": "judge",
        "reproducible": True,
        "standalone_confirmed": True,
        "returncode": standalone_rep.get("returncode") if standalone_rep else batch_rc,
        "timed_out": bool(standalone_rep.get("timed_out")) if standalone_rep else bool(batch_to),
        "failure": eff_failure,
        "failure_source": "primary" if eff_failure else None,
        "fingerprint": eff_fp,
        "frames": art_frames,
        "replay_log_tail": (standalone_rep.get("log_tail") if standalone_rep else batch_output[-3000:]),
        "cross_engine_links": links,
        "harness_digest": state.harness_digest,
        "dispatch_case_count": state.n_cases,
        "dispatch_selector": state.selector if state.n_cases is not None else None,
    }
    if _is_harness_self_fault(eff_failure, art_frames):
        art_entry["harness_self_fault"] = True
    if eff_stub is not None:
        art_entry["link_stub_abort"] = eff_stub
    elif not eff_failure:
        res_abort = (standalone_rep.get("resource_abort") if standalone_rep else None) or parse_eacsl_resource_abort(
            batch_output
        )
        if res_abort is not None:
            art_entry["eacsl_resource_abort"] = res_abort
    state.artifacts.append(art_entry)

    # Update per-case (or single-entry) blinding tracker.
    if state.n_cases and state.n_cases > 0:
        if c_idx is not None:
            det_blind = (
                _deterministic_setup_blinding(c_idx, eff_failure, art_frames, state.case_setup_info)
                if state.tracker.passes_of(c_idx) == 0
                else None
            )
            if det_blind is not None:
                b_reason, setup_fn = det_blind
                state.tracker.mark_blinded(c_idx, eff_fp, crashes=1, reason=b_reason, setup_function=setup_fn)
                state.skipped_cases.add(c_idx)
            elif state.tracker.record_crash(c_idx, eff_fp):
                state.skipped_cases.add(c_idx)
    else:
        if state.tracker.record_crash(0, eff_fp):
            state.module_blinded_non_dispatch = True
            state.non_dispatch_blind_fp = eff_fp


def _classify_judge_status(
    state: _JudgeLoopState,
    collapsed_arts: Sequence[dict[str, Any]],
    blinded_rep: Sequence[dict[str, Any]],
    smoke_skipped: Sequence[int],
) -> tuple[str, bool]:
    """Derive `(status, partial_blinded)` from final judge loop state."""
    if state.sandbox_err is not None:
        return "judge_error", False
    if state.startup_err is not None:
        return "startup_error", False
    if state.module_blinded_non_dispatch:
        return "blinded", False
    if blinded_rep:
        active_cases = max(0, (state.n_cases or 0) - len(set(smoke_skipped)))
        all_blind = active_cases > 0 and len(state.tracker.blinded_case_ids()) >= active_cases
        return ("blinded" if all_blind else "partial_blinded"), (not all_blind)
    if collapsed_arts:
        return "crash_found", False
    if state.not_judged_timeout > 0:
        return "partial", False
    return "clean", False


def run_judge(
    module: str,
    build_json: dict[str, Any] | Path | str,
    corpus_dir: Path,
    *,
    extra_corpus: Sequence[Path] = (),
    explore_report: dict[str, Any] | Path | None = None,
    smoke_report: Path | None = None,
    profile: str = "standard",
    max_corpus_inputs: int | None = None,
    max_time: int = JUDGE_DEFAULT_MAX_TIME_S,
    per_input_timeout: int = DEFAULT_PER_INPUT_TIMEOUT_S,
    batch_size: int = JUDGE_BATCH_SIZE,
    scratch_dir: Path | None = None,
    sources: Sequence[str] | None = None,
    blinding_threshold: int = BLINDING_CASE_THRESHOLD,
    frontier_enabled: bool | None = None,
    frontier_names: Iterable[str] | None = None,
    frontier_cap: int | None = None,
    target_replay_s: int | None = None,
    tier2_hard_cap: int = JUDGE_TIER2_HARD_CAP,
    merge_timeout_s: int | None = None,
    stage_locally: bool | None = None,
) -> dict[str, Any]:
    """
    P2d + W1-D standalone E-ACSL judge:
    - Resolves the pre-built `.e-acsl` binary from `build_json` via `resolve_prebuilt_binary`.
    - When `FRAMAC_JUDGE_FRONTIER` is enabled (default `on`) and grown corpus exceeds `cap`,
      runs a fast read-only `libFuzzer -merge=1` pass on the `.san` binary into a temporary
      scratch directory to discover the minimized coverage frontier (`frontier_names`) while
      keeping all grown corpus files on disk.
    - Selects all mandatory inputs + Tier 1 coverage frontier (up to `frontier_cap`) + Tier 2
      case-stratified SHA-256 overflow, expanding Tier 2 after the first batch measures
      `inputs_per_s` up to `target_replay_s` (hard-capped at `tier2_hard_cap`).
    - Runs inputs in `O(N)` batches, advancing strictly with `batch[culprit + 1 :]` on failure
      (handling `culprit == last` cleanly with zero infinite loops) and treating `returncode == 0`
      mid-batch exits (`P8a`) as passes before continuing with `batch[idx + 1 :]`.
    - Confirms every new fingerprint in a fresh standalone process (`crash_replay.replay_artifact`),
      separating `batch_state_only` failures from confirmed standalone candidate witnesses.
    - Tracks per-case blinding (`K_case = 16`), D1b cross-engine linking, `frontier_total` /
      `frontier_judged`, and per-case `not_judged_by_case` accounting.
    """
    prof = (profile or "standard").strip().lower()
    cap = int(max_corpus_inputs) if max_corpus_inputs is not None else JUDGE_CORPUS_CAP_BY_PROFILE.get(prof, 2048)
    eff_frontier_enabled = True if frontier_enabled is None else bool(frontier_enabled)
    eff_frontier_cap = (
        max(0, int(frontier_cap)) if frontier_cap is not None else JUDGE_FRONTIER_CAP_BY_PROFILE.get(prof, 8192)
    )
    eff_target_replay_s = (
        max(0, int(target_replay_s)) if target_replay_s is not None else JUDGE_TARGET_REPLAY_S_BY_PROFILE.get(prof, 120)
    )
    can_expand_tier2 = (
        eff_frontier_enabled and eff_target_replay_s > 0 and (max_corpus_inputs is None or target_replay_s is not None)
    )

    build_doc: dict[str, Any] | None = (
        build_json if isinstance(build_json, dict) else _load_json_dict_optional(Path(build_json))
    )
    explore_doc: dict[str, Any] | None = (
        explore_report if isinstance(explore_report, dict) else _load_json_dict_optional(explore_report)
    )
    smoke_skipped = load_smoke_skipped_cases(smoke_report)

    eff_sources = list(sources or [])
    if not eff_sources and isinstance(build_doc, dict) and isinstance(build_doc.get("sources"), list):
        eff_sources = [str(s) for s in build_doc["sources"] if isinstance(s, str)]

    n_cases = dispatch_case_count(eff_sources) if eff_sources else None
    selector = (dispatch_selector(eff_sources) if eff_sources else None) or DISPATCH_SELECTOR_MODULO
    if n_cases is None and isinstance(explore_doc, dict):
        dc = explore_doc.get("dispatch_case_count")
        if isinstance(dc, int) and dc > 0:
            n_cases = dc
            selector = str(explore_doc.get("dispatch_selector") or selector)

    harness_digest = (
        explore_doc.get("harness_digest")
        if isinstance(explore_doc, dict) and explore_doc.get("harness_digest")
        else (campaign_harness_identity(module, eff_sources).get("harness_digest") if eff_sources else None)
    )

    eacsl_binary: Path | None = None
    eacsl_missing_reason: str | None = None
    try:
        eacsl_binary = fuzz_build.resolve_prebuilt_binary(build_json, "eacsl")
    except (PrebuiltBinaryError, ValueError, TypeError) as exc:
        eacsl_missing_reason = str(exc)

    resolved_frontier, frontier_status, frontier_merge_info, diagnostic_hints = _resolve_judge_frontier(
        module=module,
        build_json=build_json,
        corpus_dir=corpus_dir,
        eacsl_binary=eacsl_binary,
        eff_frontier_enabled=eff_frontier_enabled,
        frontier_names=frontier_names,
        cap=cap,
        per_input_timeout=per_input_timeout,
        merge_timeout_s=merge_timeout_s,
        max_time=max_time,
        smoke_skipped=smoke_skipped,
        stage_locally=stage_locally,
    )

    selection = select_judge_inputs(
        corpus_dir,
        extra_corpus,
        explore_doc,
        cap=cap,
        n_cases=n_cases,
        selector=selector,
        smoke_skipped=smoke_skipped,
        frontier_names=resolved_frontier,
        frontier_cap=eff_frontier_cap,
    )
    selected: list[Path] = list(selection["selected"])
    frontier_total = int(selection["frontier_total"])
    not_judged_by_case: Counter[str] = Counter(selection["not_judged_by_case"])

    if eacsl_binary is None:
        for item in selected:
            c = _file_dispatch_case(item, n_cases, selector)
            if c is not None:
                not_judged_by_case[str(c)] += 1
        return _build_judge_report(
            module=module,
            prof=prof,
            cap=cap,
            selection=selection,
            grown_selected_count=int(selection["grown_selected"]),
            selected_count=len(selected),
            not_judged_cap=int(selection["not_judged_cap"]),
            not_judged_by_case=not_judged_by_case,
            frontier_total=frontier_total,
            frontier_status=frontier_status,
            frontier_merge_info=frontier_merge_info,
            diagnostic_hints=diagnostic_hints,
            smoke_skipped=smoke_skipped,
            harness_digest=harness_digest,
            n_cases=n_cases,
            selector=selector,
            status="skipped",
            binary_str=None,
            passed=0,
            failed=0,
            not_judged_error=len(selected),
            reason=eacsl_missing_reason or "eacsl binary unavailable",
        )

    seed = derive_seed(eacsl_binary, module)
    eff_batch = max(1, int(batch_size or JUDGE_BATCH_SIZE))
    own_scratch = scratch_dir is None
    scratch = Path(scratch_dir) if scratch_dir is not None else Path(tempfile.mkdtemp(prefix=f"judge_{module}_"))
    scratch.mkdir(parents=True, exist_ok=True)
    state = _JudgeLoopState(
        module=module,
        eacsl_binary=eacsl_binary,
        scratch=scratch,
        explore_doc=explore_doc,
        harness_digest=harness_digest,
        n_cases=n_cases,
        selector=selector,
        per_input_timeout=per_input_timeout,
        eff_batch=eff_batch,
        mandatory_count=int(selection["mandatory"]),
        can_expand_tier2=can_expand_tier2,
        eff_target_replay_s=eff_target_replay_s,
        tier2_hard_cap=tier2_hard_cap,
        case_setup_info=_load_dispatch_case_setup_info(eff_sources) if (n_cases and n_cases > 0) else {},
        frontier_paths=set(selection["frontier_paths"]),
        tier2_pool=deque(selection["tier2_pool"]),
        not_judged_by_case=not_judged_by_case,
        pending=deque(selected[i : i + eff_batch] for i in range(0, len(selected), eff_batch)),
        skipped_cases=set(smoke_skipped),
        tracker=CaseBlindingTracker(threshold=blinding_threshold),
        grown_selected_count=int(selection["grown_selected"]),
        selected_count=len(selected),
        not_judged_cap=int(selection["not_judged_cap"]),
    )

    judge_started = time.monotonic()
    deadline = judge_started + max(1, int(max_time))
    min_wall = 2 * int(per_input_timeout) + 10
    art_dir = replay_artifact_dir(scratch)
    current_batch: list[Path] = []
    try:
        while state.pending:
            if state.module_blinded_non_dispatch:
                for rem_b in state.pending:
                    state.not_judged_blinded += len(rem_b)
                    state.note_not_judged(rem_b)
                state.pending.clear()
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                for rem_b in state.pending:
                    state.not_judged_timeout += len(rem_b)
                    state.note_not_judged(rem_b)
                state.pending.clear()
                break

            raw_batch = state.pending.popleft()
            if n_cases and n_cases > 0 and state.skipped_cases:
                batch: list[Path] = []
                for item in raw_batch:
                    c = state.case_of(item)
                    if c is not None and c in state.skipped_cases:
                        state.not_judged_blinded += 1
                        state.not_judged_by_case[str(c)] += 1
                    else:
                        batch.append(item)
                if not batch:
                    continue
            else:
                batch = raw_batch

            if state.isolate_per_input and len(batch) > 1:
                for extra_item in reversed(batch[1:]):
                    state.pending.appendleft([extra_item])
                batch = [batch[0]]

            state.batches_run += 1
            wall = min(int(per_input_timeout) * len(batch) + 30, max(int(remaining), min_wall))
            run_env = dict(SANITIZER_RUNTIME_ENV)
            if state.skipped_cases:
                run_env[DISPATCH_SKIP_MACRO] = format_skip_cases_env(state.skipped_cases)
            current_batch = batch
            bt0 = time.monotonic()
            batch_cwd = Path(tempfile.mkdtemp(prefix=f"judge_cwd_{state.batches_run}_", dir=scratch))
            created_in_cwd: list[str] = []
            try:
                res = sandbox_exec.run_sandboxed(
                    [
                        str(eacsl_binary.resolve()),
                        f"-timeout={per_input_timeout}",
                        f"-rss_limit_mb={FUZZ_RSS_LIMIT_MB}",
                        f"-seed={seed}",
                        f"-artifact_prefix={art_dir}/",
                        *[str(Path(f).resolve()) for f in batch],
                    ],
                    writable=[batch_cwd, art_dir],
                    cwd=batch_cwd,
                    timeout_s=wall,
                    limits=Limits(cpu_seconds=wall * 2, ignore_sigpipe=True),
                    extra_env=run_env,
                )
                with contextlib.suppress(OSError):
                    created_in_cwd = sorted(p.name for p in batch_cwd.iterdir())
            finally:
                shutil.rmtree(batch_cwd, ignore_errors=True)
            current_batch = []
            state.batch_s += max(0.0, time.monotonic() - bt0)
            out_text = f"{res.stdout}\n{res.stderr}"

            if created_in_cwd:
                state.cwd_side_effects.update(created_in_cwd)
                if not state.isolate_per_input:
                    state.isolate_per_input = True
                if not state.cwd_hint_recorded:
                    state.cwd_hint_recorded = True
                    names_s = ", ".join(sorted(state.cwd_side_effects)[:5])
                    diagnostic_hints.append(
                        f"target wrote working-directory file(s) ({names_s}); switched to per-input "
                        f"isolated working directories so judge results do not depend on input order"
                    )
            if state.isolate_per_input and len(batch) == 1:
                state.cwd_isolated_inputs += 1

            dirty_multi = bool(created_in_cwd) and len(batch) > 1

            if res.returncode == 0 and not res.timed_out:
                if dirty_multi:
                    # Only batch[0] ran in a clean empty directory; re-run batch[1:] one per directory.
                    _record_judge_passes(state, [batch[0]])
                    for extra_item in reversed(batch[1:]):
                        state.pending.appendleft([extra_item])
                    _maybe_expand_judge_tier2(state)
                    continue
                # P8a: handle clean _Exit(0) mid-batch as a pass for batch[:idx+1], then continue with batch[idx+1:].
                exited_idx = _judge_input_running_at_exit(out_text, batch)
                if exited_idx is not None:
                    _record_judge_passes(state, batch[: exited_idx + 1])
                    rest = batch[exited_idx + 1 :]
                    if rest:
                        state.pending.appendleft(rest)
                else:
                    _record_judge_passes(state, batch)
                _maybe_expand_judge_tier2(state)
                continue

            # Non-zero exit or timeout: check for startup failure before LLVMFuzzerTestOneInput.
            batch_fail_probe = parse_runtime_failure(out_text, binary=eacsl_binary)
            is_start, start_reason = is_startup_failure(batch_fail_probe, out_text)
            if is_start and _judge_input_running_at_exit(out_text, batch) is None:
                state.startup_err = start_reason or "startup failure before LLVMFuzzerTestOneInput"
                state.not_judged_error += len(batch) + sum(len(b) for b in state.pending)
                state.note_not_judged(batch)
                for rem_b in state.pending:
                    state.note_not_judged(rem_b)
                state.pending.clear()
                break

            if len(batch) == 1:
                _handle_judge_failure(state, batch[0], out_text, res.returncode, res.timed_out)
                _maybe_expand_judge_tier2(state)
                continue

            culprit = _judge_input_running_at_exit(out_text, batch)
            if culprit is not None:
                if dirty_multi and culprit > 0:
                    # batch[0] ran clean; batch[1:] may have seen files written into cwd by an earlier input.
                    _record_judge_passes(state, [batch[0]])
                    for extra_item in reversed(batch[1:]):
                        state.pending.appendleft([extra_item])
                    _maybe_expand_judge_tier2(state)
                    continue
                if culprit > 0:
                    _record_judge_passes(state, batch[:culprit])
                _handle_judge_failure(state, batch[culprit], out_text, res.returncode, res.timed_out)
                # P2d O(N) continuation: strictly advance past culprit; when culprit == len(batch) - 1,
                # `rest` is empty so we never re-enqueue or loop.
                rest = batch[culprit + 1 :]
                if rest:
                    if state.isolate_per_input:
                        for extra_item in reversed(rest):
                            state.pending.appendleft([extra_item])
                    else:
                        state.pending.appendleft(rest)
                _maybe_expand_judge_tier2(state)
                continue

            # Output did not identify the running input: bisect deterministically.
            mid = len(batch) // 2
            state.pending.appendleft(batch[mid:])
            state.pending.appendleft(batch[:mid])
    except SandboxUnavailable as exc:
        state.sandbox_err = f"sandbox_unavailable: {exc}"
        accounted = (
            state.passed + state.failed + state.not_judged_timeout + state.not_judged_blinded + state.not_judged_error
        )
        state.not_judged_error += max(0, state.selected_count - accounted)
        if current_batch:
            state.note_not_judged(current_batch)
        for rem_b in state.pending:
            state.note_not_judged(rem_b)
        state.pending.clear()
    finally:
        if own_scratch:
            shutil.rmtree(scratch, ignore_errors=True)

    judge_s = max(0.0, time.monotonic() - judge_started)
    collapsed_arts, omitted_dups = _collapse_duplicate_artifacts(state.artifacts)
    blinded_rep = state.tracker.blinded_cases_report() if (n_cases and n_cases > 0) else []
    status, partial_blinded = _classify_judge_status(state, collapsed_arts, blinded_rep, smoke_skipped)

    return _build_judge_report(
        module=module,
        prof=prof,
        cap=cap,
        selection=selection,
        grown_selected_count=state.grown_selected_count,
        selected_count=state.selected_count,
        not_judged_cap=state.not_judged_cap,
        not_judged_by_case=state.not_judged_by_case,
        frontier_total=frontier_total,
        frontier_status=frontier_status,
        frontier_merge_info=frontier_merge_info,
        diagnostic_hints=diagnostic_hints,
        smoke_skipped=smoke_skipped,
        harness_digest=harness_digest,
        n_cases=n_cases,
        selector=selector,
        status=status,
        binary_str=str(eacsl_binary),
        passed=state.passed,
        failed=state.failed,
        not_judged_timeout=state.not_judged_timeout,
        not_judged_blinded=state.not_judged_blinded,
        not_judged_error=state.not_judged_error,
        frontier_judged_count=state.frontier_judged,
        artifacts=collapsed_arts,
        batch_state_only=state.batch_state_only,
        cross_links=state.cross_links,
        blinded_cases=blinded_rep,
        partial_blinded=partial_blinded,
        blinded_fp=state.non_dispatch_blind_fp,
        judge_s=judge_s,
        batch_s=state.batch_s,
        confirm_s=state.confirm_s,
        batches_run=state.batches_run,
        fresh_confirmations=state.fresh_confirmations,
        reason=state.sandbox_err,
        startup_error=state.startup_err,
        omitted_dups=omitted_dups,
        cwd_side_effects_list=sorted(state.cwd_side_effects) if state.cwd_side_effects else None,
        cwd_isolated_count=state.cwd_isolated_inputs,
    )
