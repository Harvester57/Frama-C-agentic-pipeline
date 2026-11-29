#!/usr/bin/env python3
"""
Core overlay primitives for workspace_overlay: initialization, merge journaling,
path/include/header resolution, link-unit module map helpers, ACSL-only checking,
and WP report lookup / wall-budget scaling.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, TypeVar, cast

sys.path.insert(0, str(Path(__file__).resolve().parent))

import line_endings  # noqa: E402
import prover_candidates  # noqa: E402
import target_env  # noqa: E402
from acsl_ast import (  # noqa: E402
    AcslError,
    extract_top_level_acsl_declarations,
    locate_all_definition_spans,
    locate_all_prototype_spans,
    verify_acsl_only,
)
from fingerprint import normalize_file  # noqa: E402
from framac_common import (  # noqa: E402
    ArtifactError,
    atomic_write_json,
    is_pipeline_output_dir,
    is_safe_agent_id,
    is_safe_relative_path,
    load_json_optional,
    load_json_strict,
    source_tree_relpath,
    utc_now,
)
from module_map import ModuleMap, load_sidecars  # noqa: E402

_T = TypeVar("_T")


def _facade_attr(name: str, default: _T) -> _T:
    """Resolve an attribute through the workspace_overlay facade when loaded so monkeypatches apply."""
    mod = sys.modules.get("workspace_overlay")
    if mod is not None and hasattr(mod, name):
        return cast(_T, getattr(mod, name))
    return default


SOURCE_EXTS = {".c", ".h", ".acsl", ".i"}
ACSL_CHECK_EXTS = {".c", ".h"}
BUILD_FILES = {"compile_commands.json", "Makefile", "GNUmakefile", "CMakeLists.txt"}
_WORK_PREFIX_RE = re.compile(
    r"^(?:/framac-run/)?(?:workspace/(?:work|baseline)/|agents/[A-Za-z0-9_-]+/scratch/(?:work|base)/|/target/)"
)


class StaleBaselineError(RuntimeError):
    """The target changed after the overlay baseline was captured."""


def _journal_path(run_dir: Path) -> Path:
    return run_dir / "state" / "merge-journal.json"


def _write_merge_journal(run_dir: Path, owner: str, backups: dict[str, bytes]) -> None:
    atomic_write_json(
        _journal_path(run_dir),
        {
            "owner": owner,
            "created_at": utc_now(),
            "files": {rel: base64.b64encode(raw).decode("ascii") for rel, raw in sorted(backups.items())},
        },
    )


def _clear_merge_journal(run_dir: Path) -> None:
    try:
        _journal_path(run_dir).unlink()
    except FileNotFoundError:
        pass


def recover_merge_journal(run_dir: Path, overlay_dir: Path | None = None) -> dict | None:
    """
    Restore workspace/work/ files that a killed merge left spliced but unverified. Call it
    while holding the `merge` lock: a journal present then can only belong to a dead merge.
    """
    run_dir = Path(run_dir).resolve()
    path = _journal_path(run_dir)
    if not path.is_file():
        return None
    data = load_json_strict(path)
    shared_work = (overlay_dir or (run_dir / "workspace")).resolve() / "work"
    restored: list[str] = []
    for rel_str, encoded in (data.get("files") or {}).items():
        if not is_safe_relative_path(rel_str):
            continue
        (shared_work / rel_str).write_bytes(base64.b64decode(encoded))
        restored.append(rel_str)
    _clear_merge_journal(run_dir)
    return {"recovered_from": data.get("owner"), "restored_files": restored}


def _parent_wp_report_rel(agent_id: str, function: str) -> str:
    return f"agents/{agent_id}/scratch/parent_wp/{function}.json"


def _function_files(run_dir: Path, function: str) -> set[str]:
    """Distinct source files that define a function of this name (static functions can collide)."""
    units = _facade_attr("load_json_optional", load_json_optional)(run_dir / "coverage-ledger.json", [])
    return {_normalize_work_relpath(u.get("file") or "") for u in units if u.get("function") == function}


_REPORT_FILE_PREFIX_RE = re.compile(
    r"^(?:.*/)?(?:workspace/(?:work|baseline)/|agents/[A-Za-z0-9_-]+/scratch/(?:work|base)/)"
)
_WP_SLUG_LIMIT = 40


def wp_work_slug(c_file: str) -> str:
    """
    Directory stem of a file in `workspace/reports/wp/work/`: its normalised path in `[a-z0-9_]`. A path
    whose slug exceeds the limit keeps a prefix and a hash of the whole path, so two long paths never share a stem.
    """
    norm = _normalize_work_relpath(c_file or "")
    slug = re.sub(r"[^a-z0-9_]+", "_", norm.lower()).strip("_") or "task"
    if len(slug) <= _WP_SLUG_LIMIT:
        return slug
    digest = hashlib.sha1(norm.encode("utf-8")).hexdigest()[:8]
    return f"{slug[: _WP_SLUG_LIMIT - 9].rstrip('_')}_{digest}"


def baseline_wp_report_rel(c_file: str, function: str) -> str:
    """
    Where the Phase-3 baseline writes the WP report of one function of one file, relative to the overlay:
    keyed by file and function, one level below `reports/wp/` so `reports/wp/*.json` globs never see it.
    """
    return f"reports/wp/work/{wp_work_slug(c_file)}_{function}.json"


def wp_report_is_for(report: Any, c_file: str | None, function: str | None) -> bool:
    """
    Whether a WP report describes `function` of `c_file`. A report that names no function or no file is
    not contradicted; one that names another function or another file is not this function's.
    """
    if not isinstance(report, dict):
        return False
    if function and report.get("function") not in (None, function):
        return False
    rep_file = str(report.get("file") or "")
    if not c_file or not rep_file:
        return True
    want = _normalize_work_relpath(c_file)
    got = _REPORT_FILE_PREFIX_RE.sub("", rep_file.replace("\\", "/"))
    got = _normalize_work_relpath(got)
    if got == want:
        return True
    absolute = got.startswith("/") or bool(re.match(r"^[A-Za-z]:/", got))
    return absolute and got.endswith("/" + want)


def load_function_wp_report(overlay: Path, c_file: str | None, function: str) -> dict:
    """
    The latest WP report of `function` in `c_file`: the canonical `reports/wp/<function>.json` when it is this
    file's (a merge refreshes it), else the baseline's report of this file. {} when neither exists.
    """
    candidates = [overlay / "reports" / "wp" / f"{function}.json"]
    if c_file:
        candidates.append(overlay / baseline_wp_report_rel(c_file, function))
    for path in candidates:
        data = _facade_attr("load_json_optional", load_json_optional)(path, {})
        if data and wp_report_is_for(data, c_file, function):
            return data
    return {}


PROVER_WALL_BUDGET_CEILING_S: dict[str, int] = {
    "quick": 600,
    "standard": 2400,
    "deep": 3600,
}
_BUDGET_SCALE_GOAL_THRESHOLD = 40
_BUDGET_SCALE_VC_THRESHOLD = 80
_BUDGET_SCALE_EVA_THRESHOLD = 25
_BUDGET_SCALE_LOC_THRESHOLD = 150
_BUDGET_SCALE_LOOP_THRESHOLD = 3


def _safe_nonneg_int(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _wp_report_size_signals(report: dict) -> tuple[int, int]:
    """Return `(total_goals, vc_total)` from a WP report, including partial_verdicts of a killed run."""
    if not isinstance(report, dict) or not report:
        return 0, 0
    total_goals = _safe_nonneg_int(report.get("total_goals"))
    vc_stats = report.get("wp_vc_stats")
    vc_total = _safe_nonneg_int(vc_stats.get("total")) if isinstance(vc_stats, dict) else 0
    partial = report.get("partial_verdicts")
    if isinstance(partial, dict):
        vc_total = max(vc_total, _safe_nonneg_int(partial.get("scheduled_vcs")))
        vc_total = max(vc_total, _safe_nonneg_int(partial.get("completed_vcs")))
    return total_goals, vc_total


def _latest_earlier_agent_wp_report(run_dir: Path, agent_id: str, function: str, c_file: str | None) -> dict:
    """
    Most recent earlier agent's WP report for `(function, c_file)` that carries goal or VC counts
    (including `partial_verdicts` from a killed WP call). Used only for budget sizing when no
    canonical/baseline report exists yet.
    """
    agents = run_dir / "agents"
    if not function or not agents.is_dir():
        return {}
    best: tuple[float, str, dict] | None = None
    for agent in sorted(agents.iterdir()):
        if agent.name == agent_id or not agent.is_dir():
            continue
        scratch = agent / "scratch"
        load_opt = _facade_attr("load_json_optional", load_json_optional)
        budget = load_opt(scratch / prover_candidates.BUDGET_FILE, None)
        if not isinstance(budget, dict) or budget.get("function") != function:
            continue
        if c_file and _normalize_work_relpath(str(budget.get("file") or "")) != c_file:
            continue
        for candidate in (scratch / f"wp_{function}.json", scratch / "wp" / f"wp_{function}.json"):
            if not candidate.is_file():
                continue
            data = load_opt(candidate, {})
            if not isinstance(data, dict) or not data or not wp_report_is_for(data, c_file, function):
                continue
            goals, vcs = _wp_report_size_signals(data)
            if goals == 0 and vcs == 0:
                continue
            try:
                mtime = candidate.stat().st_mtime
            except OSError:
                mtime = 0.0
            key = (mtime, agent.name)
            if best is None or key > (best[0], best[1]):
                best = (mtime, agent.name, data)
    return best[2] if best is not None else {}


def scale_prover_wall_budget_s(
    base_s: int,
    *,
    profile: str,
    total_goals: int = 0,
    vc_total: int = 0,
    eva_unknowns: int = 0,
    loop_count: int = 0,
    loc: int = 0,
) -> tuple[int, str | None]:
    """
    Scale a prover's wall-clock budget for large functions using already-computed size signals.

    Small and medium functions keep `base_s` unchanged and return `(base_s, None)`.
    When WP counts are present (`total_goals > 0` or `vc_total > 0`), scale from goal and VC counts;
    otherwise fall back to Eva unknown obligations, function LOC, and loop count. Always bounded
    between `base_s` and the profile ceiling (`quick: 600`, `standard: 2400`, `deep: 3600`).
    """
    base = max(1, int(base_s))
    norm_profile = str(profile or "standard").strip().lower()
    ceiling = max(base, PROVER_WALL_BUDGET_CEILING_S.get(norm_profile, PROVER_WALL_BUDGET_CEILING_S["standard"]))

    goals = _safe_nonneg_int(total_goals)
    vcs = _safe_nonneg_int(vc_total)
    unknowns = _safe_nonneg_int(eva_unknowns)
    loops = _safe_nonneg_int(loop_count)
    lines = _safe_nonneg_int(loc)

    has_wp = goals > 0 or vcs > 0
    bump = 0
    parts: list[str] = []

    if has_wp:
        if goals > _BUDGET_SCALE_GOAL_THRESHOLD or vcs > _BUDGET_SCALE_VC_THRESHOLD:
            goal_bump = max(0, goals - _BUDGET_SCALE_GOAL_THRESHOLD) * 10
            vc_bump = max(0, vcs - _BUDGET_SCALE_VC_THRESHOLD) * 5
            bump = max(goal_bump, vc_bump)
            if goals > 0:
                parts.append(f"{goals} WP goals")
            if vcs > 0:
                parts.append(f"{vcs} VCs")
    else:
        eva_bump = max(0, unknowns - _BUDGET_SCALE_EVA_THRESHOLD) * 15
        loc_bump = max(0, lines - _BUDGET_SCALE_LOC_THRESHOLD) * 3
        loop_bump = max(0, loops - (_BUDGET_SCALE_LOOP_THRESHOLD - 1)) * 120
        bump = eva_bump + loc_bump + loop_bump
        if eva_bump > 0:
            parts.append(f"{unknowns} Eva unknowns")
        if loc_bump > 0:
            parts.append(f"{lines} LOC")
        if loop_bump > 0:
            parts.append(f"{loops} loops")

    if bump <= 0:
        return base, None

    scaled = min(ceiling, base + bump)
    if scaled <= base:
        return base, None

    detail = ", ".join(parts)
    if base + bump > ceiling:
        reason = f"scaled from {base}s to {scaled}s cap for large function ({detail})"
    else:
        reason = f"scaled from {base}s for large function ({detail})"
    return scaled, reason


class OverlayMergeError(RuntimeError):
    """An agent scratch overlay failed scope, ACSL-only, or parent re-verification checks."""


def should_copy(path: Path, rel_parts: tuple) -> bool:
    if any(p.startswith(".framac") or p == ".git" or p == "node_modules" for p in rel_parts):
        return False
    if path.suffix.lower() in SOURCE_EXTS:
        return True
    if path.name in BUILD_FILES:
        return True
    return False


def _rewrite_compile_commands(cc_path: Path, old_dir: Path, new_dir: Path) -> None:
    if not cc_path.exists():
        return
    try:
        entries = json.loads(cc_path.read_text(encoding="utf-8"))
        old_str = str(old_dir).replace("\\", "/")
        new_str = str(new_dir).replace("\\", "/")
        for entry in entries:
            if isinstance(entry, dict):
                for key in ("directory", "file", "command"):
                    if key in entry and isinstance(entry[key], str):
                        entry[key] = entry[key].replace(old_str, new_str)
        cc_path.write_text(json.dumps(entries, indent=2) + "\n", encoding="utf-8")
    except (OSError, json.JSONDecodeError):
        pass


def init_overlay(target_dir: Path, overlay_dir: Path, force: bool = False) -> dict:
    target_dir = target_dir.resolve()
    overlay_dir = overlay_dir.resolve()

    if overlay_dir.exists() and force:
        shutil.rmtree(overlay_dir)

    baseline_dir = overlay_dir / "baseline"
    work_dir = overlay_dir / "work"
    contracts_dir = overlay_dir / "contracts"
    harnesses_dir = overlay_dir / "harnesses"
    reports_dir = overlay_dir / "reports"

    to_copy: list[tuple[Path, Path]] = []
    stale: list[str] = []
    skipped_output: list[str] = []
    for root, dirs, files in os.walk(target_dir):
        rel_root = Path(root).relative_to(target_dir)
        dirs[:] = [d for d in dirs if not d.startswith(".framac") and d not in {".git", "__pycache__", "build_framac"}]
        # Run results kept inside the target are not source: copying them would hand their
        # annotated headers and harnesses to this run.
        skipped_output += [(rel_root / d).as_posix() for d in dirs if is_pipeline_output_dir(Path(root) / d)]
        dirs[:] = [d for d in dirs if not is_pipeline_output_dir(Path(root) / d)]
        for fname in files:
            src_file = Path(root) / fname
            rel_path = rel_root / fname
            if should_copy(src_file, rel_path.parts):
                to_copy.append((src_file, rel_path))
                base_file = baseline_dir / rel_path
                if base_file.exists() and base_file.read_bytes() != src_file.read_bytes():
                    stale.append(str(rel_path).replace("\\", "/"))
    if stale:
        raise StaleBaselineError(
            f"{len(stale)} target file(s) changed since this overlay was initialized "
            f"(e.g. {', '.join(stale[:5])}). Start a new run directory instead of resuming."
        )

    for d in (baseline_dir, work_dir, contracts_dir, harnesses_dir, reports_dir):
        d.mkdir(parents=True, exist_ok=True)

    copied_files: list[str] = []
    for src_file, rel_path in to_copy:
        for dest_base in (baseline_dir, work_dir):
            dest_file = dest_base / rel_path
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            if not dest_file.exists():
                shutil.copy2(src_file, dest_file)
        copied_files.append(str(rel_path).replace("\\", "/"))

    _rewrite_compile_commands(work_dir / "compile_commands.json", target_dir, work_dir)

    # A Windows checkout (core.autocrlf=true) has CRLF scripts the build container cannot run: said
    # here, before the build capture or the test command fails on them with a bare `not found`.
    crlf = line_endings.scan_crlf_scripts(target_dir)
    crlf_warning = line_endings.overlay_warning(crlf)
    meta = {
        "target_dir": str(target_dir),
        "overlay_dir": str(overlay_dir),
        "work_dir": str(work_dir),
        "baseline_dir": str(baseline_dir),
        "copied_count": len(copied_files),
        "skipped_pipeline_output": sorted(skipped_output),
        "crlf_scripts": line_endings.summary(crlf),
        "warnings": [crlf_warning] if crlf_warning else [],
    }
    (overlay_dir / "overlay_meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    # A capture that already ran (a resumed or re-initialized overlay): the C sources its build generated
    # (nginx's objs/ngx_modules.c) are in the snapshot, not in the target. Installed into baseline/ and
    # work/ like the target's own files; the capture installs them itself when it runs after init.
    generated = target_env.install_generated_sources(overlay_dir)
    if any(generated.values()):
        meta = _facade_attr("load_json_optional", load_json_optional)(overlay_dir / "overlay_meta.json", meta)
    return meta


def _copy_tree(src: Path, dest: Path) -> None:
    """
    Copy a directory tree to a new `dest`: `cp -a --reflink=auto` on POSIX (copy-on-write
    clones where the filesystem supports them, a plain copy elsewhere), else shutil.copytree.
    Always independent copies, never symlinks or hardlinks.
    """
    dest.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix" and shutil.which("cp"):
        try:
            proc = subprocess.run(
                ["cp", "-a", "--reflink=auto", str(src), str(dest)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if proc.returncode == 0 and dest.is_dir():
                return
        except OSError:
            pass
        if dest.exists():
            shutil.rmtree(dest)  # a partial copy (e.g. a cp without --reflink)
    shutil.copytree(src, dest)


def init_agent_overlay(run_dir: Path, agent_id: str, overlay_dir: Path | None = None) -> dict:
    """Create an isolated per-agent scratch copy of workspace/work/ under agents/<agent-id>/scratch/."""
    if not is_safe_agent_id(agent_id):
        raise ArtifactError(f"invalid canonical agent_id: {agent_id!r}")
    run_dir = run_dir.resolve()
    overlay = (overlay_dir or (run_dir / "workspace")).resolve()
    shared_work = overlay / "work"
    if not shared_work.is_dir():
        raise ArtifactError(f"shared work directory does not exist: {shared_work}")

    agent_root = run_dir / "agents" / agent_id
    scratch_work = agent_root / "scratch" / "work"
    scratch_base = agent_root / "scratch" / "base"
    artifacts_dir = agent_root / "artifacts"

    for dest in (scratch_work, scratch_base):
        if dest.exists():
            shutil.rmtree(dest)
        _copy_tree(shared_work, dest)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    _rewrite_compile_commands(scratch_work / "compile_commands.json", shared_work, scratch_work)

    return {
        "agent_id": agent_id,
        "scratch_work": str(scratch_work.relative_to(run_dir)).replace("\\", "/"),
        "scratch_base": str(scratch_base.relative_to(run_dir)).replace("\\", "/"),
        "artifacts_dir": str(artifacts_dir.relative_to(run_dir)).replace("\\", "/"),
    }


def _resolve_baseline_and_work(overlay_dir: Path, work_dir: Path | None = None) -> tuple[Path, Path]:
    """
    Resolve `(baseline_dir, target_work)` for both `workspace/` (`baseline/` + `work/`)
    and agent scratch directories (`agents/<id>/scratch` with `base/` + `work/`).
    """
    overlay_dir = overlay_dir.resolve()
    baseline_dir = overlay_dir / "baseline"
    if not baseline_dir.is_dir() and (overlay_dir / "base").is_dir() and (overlay_dir / "work").is_dir():
        baseline_dir = overlay_dir / "base"
    if work_dir is not None:
        resolved_work = work_dir.resolve()
        if (resolved_work / "base").is_dir() and (resolved_work / "work").is_dir():
            if not baseline_dir.is_dir():
                baseline_dir = resolved_work / "base"
            resolved_work = resolved_work / "work"
        elif (resolved_work / "baseline").is_dir() and (resolved_work / "work").is_dir():
            baseline_dir = resolved_work / "baseline"
            resolved_work = resolved_work / "work"
        elif resolved_work.name == "work" and (resolved_work.parent / "base").is_dir() and not baseline_dir.is_dir():
            baseline_dir = resolved_work.parent / "base"
        target_work = resolved_work
    else:
        target_work = (overlay_dir / "work").resolve()
    return baseline_dir, target_work


def map_work_to_baseline_line(
    file_rel: str,
    line: int,
    run_dir: Path | None = None,
    overlay_dir: Path | None = None,
) -> tuple[int, int]:
    """
    Map a line number in `workspace/work/<file_rel>` (or `workspace/baseline/<file_rel>`) to
    `(canonical_baseline_line, current_work_line)` by aligning C tokens between baseline and work.
    If `line` already matches a statement in `baseline` that shifted to a later line in `work`,
    returns `(line, shifted_work_line)`; if `line` matches the shifted statement in `work`,
    returns `(canonical_baseline_line, line)`.
    """
    if line <= 0:
        return (line, line)
    root = (run_dir or Path.cwd()).resolve()
    ov = (overlay_dir or (root / "workspace")).resolve()
    norm_rel = _normalize_work_relpath(file_rel)
    base_file = ov / "baseline" / norm_rel
    if not base_file.is_file():
        base_file = ov / "base" / norm_rel
    work_file = ov / "work" / norm_rel
    if not base_file.is_file() or not work_file.is_file():
        return (line, line)
    try:
        base_text = base_file.read_text(encoding="utf-8", errors="replace")
        work_text = work_file.read_text(encoding="utf-8", errors="replace")
        if base_text == work_text:
            return (line, line)
        from acsl_ast import tokenize_c_acsl

        base_c = [
            t
            for t in tokenize_c_acsl(base_text, path=norm_rel)
            if t.kind not in ("whitespace", "acsl_block", "acsl_line")
        ]
        work_c = [
            t
            for t in tokenize_c_acsl(work_text, path=norm_rel)
            if t.kind not in ("whitespace", "acsl_block", "acsl_line")
        ]
        if len(base_c) != len(work_c) or not base_c:
            return (line, line)
        w2b: dict[int, int] = {}
        b2w: dict[int, int] = {}
        for bt, wt in zip(base_c, work_c, strict=True):
            w2b.setdefault(wt.line, bt.line)
            b2w.setdefault(bt.line, wt.line)
        if line in w2b and w2b[line] != line:
            return (w2b[line], line)
        if line in b2w and b2w[line] != line:
            return (line, b2w[line])
        if line in w2b:
            b_line = w2b[line]
            return (b_line, b2w.get(b_line, line))
    except Exception:
        return (line, line)
    return (line, line)


def check_acsl_only(
    overlay_dir: Path,
    work_dir: Path | None = None,
    files: list[str] | None = None,
) -> dict:
    """Verify that work_dir (default: overlay_dir/work) differs from overlay_dir/baseline only in ACSL comments."""
    baseline_dir, target_work = _resolve_baseline_and_work(overlay_dir, work_dir)

    errors: list[str] = []
    checked = 0

    if files:
        rel_list = [f.replace("\\", "/") for f in files]
    else:
        rel_set = set()
        for base in (baseline_dir, target_work):
            if base.is_dir():
                for root, _, fnames in os.walk(base):
                    for fname in fnames:
                        p = Path(root) / fname
                        if p.suffix.lower() in ACSL_CHECK_EXTS:
                            rel_set.add(p.relative_to(base).as_posix())
        rel_list = sorted(rel_set)

    for rel_str in rel_list:
        if not is_safe_relative_path(rel_str):
            errors.append(f"{rel_str}: unsafe relative path")
            continue
        base_file = baseline_dir / rel_str
        work_file = target_work / rel_str
        if not base_file.is_file() and work_file.is_file():
            errors.append(
                f"{rel_str}: new source file created outside baseline "
                f"(compared work_dir={target_work.as_posix()} against baseline_dir={baseline_dir.as_posix()})"
            )
            continue
        if base_file.is_file() and not work_file.is_file():
            errors.append(
                f"{rel_str}: baseline source file deleted "
                f"(compared work_dir={target_work.as_posix()} against baseline_dir={baseline_dir.as_posix()})"
            )
            continue
        if not base_file.is_file():
            continue
        base_text = base_file.read_text(encoding="utf-8", errors="replace")
        work_text = work_file.read_text(encoding="utf-8", errors="replace")
        checked += 1
        if base_text != work_text:
            errors.extend(verify_acsl_only(base_text, work_text, path=rel_str))

    return {
        "ok": len(errors) == 0,
        "checked_files": checked,
        "baseline_dir": baseline_dir.as_posix(),
        "work_dir": target_work.as_posix(),
        "errors": errors,
    }


def _collect_changed_files(base_dir: Path, work_dir: Path) -> list[str]:
    changed: list[str] = []
    seen = set()
    for root_dir in (base_dir, work_dir):
        for root, _, files in os.walk(root_dir):
            for fname in files:
                p = Path(root) / fname
                if p.suffix.lower() not in SOURCE_EXTS:
                    continue
                rel = p.relative_to(root_dir).as_posix()
                if rel in seen:
                    continue
                seen.add(rel)
                bf = base_dir / rel
                wf = work_dir / rel
                if not bf.is_file() or not wf.is_file() or bf.read_bytes() != wf.read_bytes():
                    changed.append(rel)
    return sorted(changed)


def _normalize_work_relpath(raw_path: str) -> str:
    norm = (raw_path or "").replace("\\", "/").strip()
    norm = _WORK_PREFIX_RE.sub("", norm)
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def _include_dirs_in_order(cppflags: str, run_dir: Path, work_dir: Path) -> list[str]:
    """Tree-relative include directories of `cppflags` in the order `#include "x.h"` searches them."""
    try:
        words = shlex.split(cppflags or "")
    except ValueError:
        words = (cppflags or "").split()
    by_option: dict[str, list[str]] = {o: [] for o in ("-iquote", "-I", "-isystem", "-idirafter")}
    i = 0
    while i < len(words):
        option = next((o for o in sorted(by_option, key=len, reverse=True) if words[i].startswith(o)), None)
        if option is None:
            i += 1
            continue
        path = words[i][len(option) :]
        if not path and i + 1 < len(words):
            i += 1
            path = words[i]
        i += 1
        rel = source_tree_relpath(f"{path.rstrip('/')}/_", run_dir, work_dir) if path else None
        if rel is not None:
            by_option[option].append(rel[:-1].strip("/"))
    return [d for option in by_option for d in by_option[option]]


def _resolve_include_header(run_dir: Path, work_dir: Path, header: str | None, cppflags: str) -> str | None:
    """
    The tree-relative file a harness sidecar's `header` names. The sidecar records the name the
    harness includes (`qcbor.h`), which is a tree path only when the module's flags put the tree root
    on the include path; otherwise search the include directories as the preprocessor would. A name
    that matches nothing is returned unchanged.
    """
    if not header:
        return header
    norm = _normalize_work_relpath(header)
    if "/" in norm and (work_dir / norm).is_file():
        return norm
    for d in _include_dirs_in_order(cppflags, run_dir, work_dir):
        cand = f"{d}/{norm}" if d else norm
        if (work_dir / cand).is_file():
            return posixpath.normpath(cand)
    if (work_dir / norm).is_file():
        return norm
    tails = [p.relative_to(work_dir).as_posix() for p in work_dir.rglob(Path(norm).name) if p.is_file()]
    tails = [t for t in tails if t == norm or t.endswith("/" + norm)]
    return tails[0] if len(tails) == 1 else norm


def header_function_names(text: str, path: str = "<input>") -> list[str]:
    """
    The functions a header declares (prototypes and `static inline` definitions): the ones whose contracts a
    header architect may write. Its guardrails check these (`--functions` in its brief, `--reach-functions`
    in the parent's re-check), so a failure in other code of the module is never its `code_fault`.
    An architect adds no declaration, so the work tree's header gives the same set as its patched one.
    An unreadable header gives [] (the guardrail then checks the whole module, as before).
    """
    try:
        names = {s.function for s in locate_all_prototype_spans(text, path=path)}
        names |= set(locate_all_definition_spans(text, path=path))
    except (AcslError, ValueError):
        return []
    return sorted(n for n in names if n)


def _header_functions_of(
    run_dir: Path, overlay: Path, module: str | None, header: str | None, cppflags: str
) -> list[str]:
    """header_function_names of `header` (as named by a brief or a merge entry) in the shared work tree."""
    if not header:
        return []
    rel = _resolve_include_header(
        run_dir, overlay / "work", _normalize_work_relpath(header), _module_header_flags(overlay, module, cppflags)
    )
    if not rel:
        return []
    try:
        text = (overlay / "work" / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return header_function_names(text, rel)


def _declares_function(text: str, function: str) -> bool:
    """Whether comment-stripped header `text` has a prototype (not a definition) of `function`."""
    text = re.sub(r"/\*.*?\*/|//[^\n]*", " ", text, flags=re.S)
    for m in re.finditer(rf"\b{re.escape(function)}\s*\(", text):
        depth = 1
        j = m.end()
        while j < len(text) and depth:
            depth += {"(": 1, ")": -1}.get(text[j], 0)
            j += 1
        tail = re.match(r"[^;{}]*?([;{])", text[j:], flags=re.S)
        if depth == 0 and tail and tail.group(1) == ";":
            return True
    return False


def _prover_header(
    run_dir: Path, work_dir: Path, c_file: str | None, function: str | None, header: str | None, cppflags: str
) -> str | None:
    """
    The header a prover may edit for `function`: the one that declares its prototype. The sidecar's
    header is the one the harness includes, often an umbrella that only includes the real one
    (`qcbor.h` for `inc/qcbor/qcbor_main_decode.h`), so when the resolved header does not hold the
    declaration look at the C file's sibling header, then at the one header in the tree that does.
    """
    resolved = _resolve_include_header(run_dir, work_dir, header, cppflags)
    if not function:
        return resolved

    def declares(rel: str | None) -> bool:
        path = work_dir / rel if rel else None
        if path is None or not path.is_file():
            return False
        try:
            return _declares_function(path.read_text(encoding="utf-8", errors="replace"), function)
        except OSError:
            return False

    if declares(resolved):
        return resolved
    sibling = Path(c_file).with_suffix(".h").as_posix() if c_file else None
    if declares(sibling):
        return sibling
    holders = [
        rel for rel in (p.relative_to(work_dir).as_posix() for p in sorted(work_dir.rglob("*.h"))) if declares(rel)
    ]
    return holders[0] if len(holders) == 1 else resolved


# ------------------------------------------- link units and harness sub-modules (step I5b)
#
# A ledger unit's `module` is a DAG module, which is a link unit (`libqcbor_a`; there is no DAG without
# the Phase 0 model) whose harnesses may be sub-modules (`harness_qcbor_main_decode.json`, sidecar
# `unit`). Whatever needs a sidecar, a harness, a corpus or a per-harness report "for a unit" resolves
# it here: the unit's own harness when it has one, else its sub-modules (flags and sources: their
# union). Under a DAG without link units (an old run directory, a test fixture) the DAG modules are the
# harness modules and every helper is the identity.

_MODULE_MAP_CACHE: dict[tuple, ModuleMap] = {}
# Flags whose argument is the next word: kept together when flag strings are merged.
_FLAGS_WITH_ARG = frozenset(
    {"-include", "-imacros", "-isystem", "-iquote", "-idirafter", "-I", "-D", "-U", "-L", "-l", "-x", "-Xlinker"}
)


def _stamp(path: Path) -> tuple[int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_mtime_ns, st.st_size


def module_map_for(overlay: Path) -> ModuleMap:
    """The ModuleMap of a workspace overlay (`reports/callgraph_dag.json`, `harnesses/`), reused while unchanged."""
    overlay = Path(overlay)
    dag_path = overlay / "reports" / "callgraph_dag.json"
    hdir = overlay / "harnesses"
    sidecar_stamps = tuple((p.name, _stamp(p)) for p in sorted(hdir.glob("harness_*.json"))) if hdir.is_dir() else ()
    key = (str(overlay.resolve()), _stamp(dag_path), sidecar_stamps)
    mm = _MODULE_MAP_CACHE.get(key)
    if mm is None:
        try:
            dag = _facade_attr("load_json_optional", load_json_optional)(dag_path, {})
        except ArtifactError:
            dag = {}
        mm = ModuleMap(dag if isinstance(dag, dict) else {}, load_sidecars(hdir))
        _MODULE_MAP_CACHE.clear()
        _MODULE_MAP_CACHE[key] = mm
    return mm


def harness_modules_of(mm: ModuleMap, module: str | None) -> list[str]:
    """
    The harness modules (sidecars) standing for `module`: for a DAG module, every harness of its unit
    (its own included); for a harness module, itself. Empty when nothing has a sidecar.
    """
    if not module:
        return []
    if module in mm.modules:
        subs = mm.submodules(module)
        if subs:
            return subs
    return [module] if module in mm.sidecars else []


def scope_keys(mm: ModuleMap, module: str) -> set[tuple[str, str]] | None:
    """
    (file, function) of what a sub-module harness answers for (ModuleMap.scope_functions); None
    when the harness answers for its whole unit: a unit's own harness, any harness without link
    units, or a sub-module whose scope comes out empty.
    """
    if not mm.is_submodule(module):
        return None
    out: set[tuple[str, str]] = set()
    for key in mm.scope_functions(module):
        rec = mm.functions.get(key) or {}
        out.add((normalize_file(str(rec.get("file") or "")), str(rec.get("name") or key)))
    return out or None


def dag_function_record(dag_fns: dict, function: str | None, c_file: str | None = None) -> dict:
    """
    The DAG record of `function` (defined in `c_file` when given). The DAG keys a function by its
    plain name, or by `file#name` when the name collides; `function` may also be that key. Without
    `c_file`, a colliding name resolves only when one record has it. {} when nothing matches.
    """
    if not function or not isinstance(dag_fns, dict):
        return {}
    want = _normalize_work_relpath(c_file) if c_file else None

    def file_ok(rec: dict) -> bool:
        return not want or not rec.get("file") or _normalize_work_relpath(str(rec["file"])) == want

    direct = dag_fns.get(function)
    if isinstance(direct, dict) and file_ok(direct):
        return direct
    name = function.rpartition("#")[2] if "#" in function else function
    matches = [
        rec
        for key, rec in dag_fns.items()
        if isinstance(rec, dict) and str(rec.get("name") or str(key).rpartition("#")[2]) == name and file_ok(rec)
    ]
    if want:
        matches = [rec for rec in matches if rec.get("file")] or matches
    return matches[0] if len(matches) == 1 else {}


def harness_module_for_function(
    mm: ModuleMap, module: str | None, file: str | None = None, function: str | None = None
) -> str | None:
    """
    The harness module to build, replay or read per-harness reports of on behalf of `module` (a
    ledger unit's module): `module` itself when it is a harness module or has its own harness, else
    the sub-module whose scope holds `file#function`, else the unit's first sub-module.
    """
    if not module or module not in mm.modules or module in mm.sidecars:
        return module
    subs = mm.submodules(module)
    if not subs:
        return module
    if file and function:
        key = (normalize_file(file), function)
        for sub in subs:
            scope = scope_keys(mm, sub)
            if scope and key in scope:
                return sub
    return mm.harness_module_for(module) or module


def merge_flags(values: list[str | None]) -> str:
    """Every distinct flag (with its argument) of several flag strings, first-seen order."""
    present = [v for v in values if v]
    if len(set(present)) <= 1:
        return present[0] if present else ""
    groups: list[tuple[str, ...]] = []
    for value in present:
        try:
            words = shlex.split(value)
        except ValueError:
            words = value.split()
        i = 0
        while i < len(words):
            group = (words[i], words[i + 1]) if words[i] in _FLAGS_WITH_ARG and i + 1 < len(words) else (words[i],)
            i += len(group)
            if group not in groups:
                groups.append(group)
    return " ".join(shlex.quote(w) for g in groups for w in g)


def merged_sidecar(mm: ModuleMap, module: str | None) -> dict:
    """
    The sidecar standing for `module`: its own; for a unit with several harnesses, their union
    (`sources`, `headers`, `cppflags`, `ldflags`; the first `header`), naming them in
    `harness_modules`. Per-harness fields (entry function, repair counts) are not merged: use
    `harness_modules_of` for those.
    """
    mods = harness_modules_of(mm, module)
    metas = [mm.sidecars[m] for m in mods if isinstance(mm.sidecars.get(m), dict)]
    if len(metas) <= 1:
        return dict(metas[0]) if metas else {}
    sources: list[str] = []
    headers: list[str] = []
    for meta in metas:
        sources += [s for s in meta.get("sources") or [] if isinstance(s, str) and s not in sources]
        headers += [h for h in meta.get("headers") or [] if isinstance(h, str) and h not in headers]
    merged: dict[str, Any] = {
        "module": module,
        "harness_modules": mods,
        "sources": sources,
        "cppflags": merge_flags([m.get("cppflags") for m in metas]),
        "ldflags": merge_flags([m.get("ldflags") for m in metas]),
    }
    header = next((m["header"] for m in metas if m.get("header")), None)
    if header:
        merged["header"] = header
    if headers:
        merged["headers"] = headers
    return merged


def module_param(modules_params: dict, mm: ModuleMap, module: str | None, key: str) -> list | None:
    """
    A list parameter of `workspace/build/params.json` for `module`: its own entry, else the union over
    its unit's harness modules (None when no entry sets it).
    """
    if not module or not isinstance(modules_params, dict):
        return None
    own = (modules_params.get(module) or {}).get(key)
    if own is not None:
        return own
    out: list | None = None
    for sub in harness_modules_of(mm, module):
        vals = (modules_params.get(sub) or {}).get(key)
        if vals is not None:
            out = [*(out or []), *(v for v in vals if v not in (out or []))]
    return out


def _module_header_flags(overlay: Path, module: str | None, cppflags: str | None) -> str:
    """The flags a header name is resolved with: the caller's, then the module's own."""
    own = merged_sidecar(module_map_for(overlay), module).get("cppflags") if module else None
    return " ".join(f for f in (cppflags, own) if f)


def _resolve_overlay_source(run_dir: Path, work_dir: Path, src: str) -> str:
    """
    Resolve a `--sources` entry to a concrete file path:
    - Strips leading `workspace/work/` or `agents/<id>/scratch/work/` so paths never double.
    - Resolves `workspace/stubs/...` or run-relative external files against `run_dir` when
      they live outside `work_dir`.
    """
    norm = (src or "").replace("\\", "/").strip()
    stripped = _normalize_work_relpath(norm)
    in_work = work_dir / stripped
    if in_work.is_file():
        return str(in_work)
    run_rel = norm.removeprefix("/framac-run/")
    in_run = run_dir / run_rel
    if in_run.is_file():
        return str(in_run)
    direct = Path(src)
    if direct.is_file():
        return str(direct.resolve())
    return str(in_work)


_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*["<]([^">]+)[">]', re.MULTILINE)


def resolve_acsl_vocabulary_path(work_dir: Path | None = None) -> Path | None:
    """Locate the canonical templates/acsl/acsl_vocabulary.h header."""
    if work_dir is not None:
        cand = work_dir / "templates" / "acsl" / "acsl_vocabulary.h"
        if cand.is_file():
            return cand
        cand = work_dir / "acsl_vocabulary.h"
        if cand.is_file():
            return cand
    container_path = Path("/opt/framac-pipeline/templates/acsl/acsl_vocabulary.h")
    if container_path.is_file():
        return container_path
    local_path = Path(__file__).resolve().parent.parent / "templates" / "acsl" / "acsl_vocabulary.h"
    if local_path.is_file():
        return local_path
    return None


def _find_transitive_includes(
    header_rel: str,
    work_dir: Path,
    header_text: str | None = None,
) -> set[str]:
    """
    Find all relative paths of headers in `work_dir` transitively included by `header_rel`.
    `header_text` can be provided if `header_rel` in memory differs from disk.
    """
    if not work_dir.is_dir():
        return set()

    all_headers: dict[str, list[Path]] = {}
    for root, _, files in os.walk(work_dir):
        for fname in files:
            p = Path(root) / fname
            if p.suffix.lower() in {".h", ".acsl"}:
                all_headers.setdefault(p.name, []).append(p)

    norm_root = _normalize_work_relpath(header_rel)
    visited: set[str] = set()
    queue: list[tuple[str, str | None]] = [(norm_root, header_text)]

    while queue:
        current_rel, curr_text = queue.pop(0)
        curr_path = work_dir / current_rel
        if curr_text is None:
            if not curr_path.is_file():
                continue
            try:
                curr_text = curr_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

        for m in _INCLUDE_RE.finditer(curr_text):
            target = m.group(1).replace("\\", "/").strip()
            cand = (curr_path.parent / target).resolve()
            if not cand.is_file():
                cand = (work_dir / target).resolve()
            if not cand.is_file():
                target_fname = Path(target).name
                candidates = all_headers.get(target_fname, [])
                if len(candidates) == 1:
                    cand = candidates[0].resolve()
                elif len(candidates) > 1:
                    for c in candidates:
                        if c.as_posix().endswith(target):
                            cand = c.resolve()
                            break

            if cand.is_file():
                try:
                    rel = cand.relative_to(work_dir.resolve()).as_posix()
                except ValueError:
                    continue
                if rel != norm_root and rel not in visited:
                    visited.add(rel)
                    queue.append((rel, None))

    return visited


def _collect_all_header_declarations_with_metadata(
    work_dir: Path,
    exclude_rels: set[str] | None = None,
) -> list[dict]:
    """Collect all top-level ACSL declarations across all headers in work_dir and acsl_vocabulary.h."""
    exclude = exclude_rels or set()
    decls: list[dict] = []

    vocab_p = resolve_acsl_vocabulary_path(work_dir)
    if vocab_p and vocab_p.is_file():
        try:
            vocab_text = vocab_p.read_text(encoding="utf-8", errors="replace")
            for d in extract_top_level_acsl_declarations(vocab_text, path=vocab_p.name):
                d_copy = dict(d)
                d_copy["path"] = vocab_p.name
                decls.append(d_copy)
        except Exception:
            pass

    if not work_dir.is_dir():
        return decls

    for root, _, files in os.walk(work_dir):
        for fname in sorted(files):
            p = Path(root) / fname
            if p.suffix.lower() not in {".h", ".acsl"}:
                continue
            rel = p.relative_to(work_dir).as_posix()
            if rel in exclude:
                continue
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
                for d in extract_top_level_acsl_declarations(text, path=rel):
                    d_copy = dict(d)
                    d_copy["path"] = rel
                    decls.append(d_copy)
            except Exception:
                continue

    return decls


def _collect_in_scope_header_declarations(
    work_dir: Path,
    header_rel: str,
    header_text: str | None = None,
) -> set[str]:
    """
    Collect top-level ACSL declaration identifiers and profile keys that are in scope
    for `header_rel`: ONLY declarations from `acsl_vocabulary.h` and transitively included
    headers in `work_dir`.
    """
    names: set[str] = set()

    # 1. Canonical acsl_vocabulary.h
    vocab_p = resolve_acsl_vocabulary_path(work_dir)
    if vocab_p and vocab_p.is_file():
        try:
            vocab_text = vocab_p.read_text(encoding="utf-8", errors="replace")
            for d in extract_top_level_acsl_declarations(vocab_text, path=vocab_p.name):
                names.add(d.get("profile_key") or d["name"])
                if d.get("full_profile"):
                    names.add(d["full_profile"])
        except Exception:
            pass

    # 2. Transitive includes of header_rel
    transitive_rels = _find_transitive_includes(header_rel, work_dir, header_text=header_text)
    for inc_rel in sorted(transitive_rels):
        p = work_dir / inc_rel
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
            for d in extract_top_level_acsl_declarations(text, path=inc_rel):
                names.add(d.get("profile_key") or d["name"])
                if d.get("full_profile"):
                    names.add(d["full_profile"])
        except Exception:
            continue

    return names
