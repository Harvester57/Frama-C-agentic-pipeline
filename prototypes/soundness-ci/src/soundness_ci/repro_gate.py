"""Prototype 4: Upstream reproducer & patch-queue regression gate.

Executes packaged shell reproducers from ``docs/upstream/frama-c/repro/`` against the
installed Frama-C toolchain and correlates each reproducer with the applied patch queue
recorded in ``opam/patches-manifest.json``.

Scopes:
  - ``applied``: reproducers matching an applied patch in ``--manifest`` (frama_c or
    metacsl). Any regression or timeout exits 1; any infrastructure error exits 2.
  - ``sentinel``: reproducers in ``--repro-dir`` NOT present in ``--manifest``. Executed
    in informational audit mode to detect when an upstream Frama-C upgrade fixes an open
    bug; never causes a non-zero exit code.
  - ``all``: runs both ``applied`` and ``sentinel`` scopes.

Runs either:
  - ``--mode local``: directly inside ``framac-analysis:latest`` (where ``frama-c``,
    ``ocamlfind``, ``e-acsl-gcc``, and provers are on PATH), or
  - ``--mode container``: from the host (Windows/Linux/CI), invoking
    ``docker run --rm --network=none`` on ``--image framac-analysis:latest`` and
    mounting the prototype, manifest, reproducer directory, and output directory.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

RunMode = Literal["auto", "local", "container"]
GateScope = Literal["applied", "sentinel", "all"]
CaseScope = Literal["applied", "sentinel"]
CaseStatus = Literal[
    "passed",
    "regressed",
    "sentinel_still_repro",
    "sentinel_fixed_upstream",
    "skipped",
    "timeout",
    "error",
]


def _resolve_prototype_root(module_file: Path) -> Path:
    """Resolve the ``prototypes/soundness-ci`` root from ``module_file`` safely."""
    parents = module_file.parents
    if len(parents) > 2:
        return parents[2]
    return parents[-1] if parents else module_file.parent


def _resolve_repo_root(module_file: Path) -> Path:
    """Resolve the repository root from ``module_file``, tolerating shallow container mounts.

    Inside ``--mode container``, ``prototypes/soundness-ci`` is mounted at ``/soundness-ci``,
    so ``Path('/soundness-ci/src/soundness_ci/repro_gate.py').parents`` has length 4 and
    indexing ``parents[4]`` directly would raise ``IndexError`` on import.
    """
    parents = module_file.parents
    if len(parents) > 4:
        return parents[4]
    return _resolve_prototype_root(module_file)


_MODULE_FILE = Path(__file__).resolve()
PROTOTYPE_ROOT = _resolve_prototype_root(_MODULE_FILE)
REPO_ROOT = _resolve_repo_root(_MODULE_FILE)

DEFAULT_MANIFEST = "opam/patches-manifest.json"
DEFAULT_REPRO_DIR = "docs/upstream/frama-c/repro"
DEFAULT_IMAGE = "framac-analysis:latest"

_PKG_FILENAME_RE = re.compile(r"^(\d+[a-z]?)-(.+)\.(patch|sh)$", re.IGNORECASE)
_PKG_ID_RE = re.compile(r"^0*(\d+)([a-z]?)$", re.IGNORECASE)
_CMD_EXIT_NONZERO_RE = re.compile(r"(?:^|[;&|{]|\b(?:then|else|do)\b)\s*exit\s+(?:1\b|\"?\$[A-Za-z_])")
_CD_EXIT1_RE = re.compile(r"\bcd\b.*\|\|\s*exit\s+1\b")
_PRLIMIT_CORE0_RE = re.compile(r"prlimit\s+--core=0\b")

_MAX_TAIL_LINES = 25
_MAX_TAIL_CHARS = 2000


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def canonical_pkg_id(raw: str) -> str:
    """Normalize a package identifier such as ``'4'``, ``'04'``, ``'4B'``, or ``'89'``.

    Single-digit IDs are zero-padded to two digits to match repo filenames (e.g. ``04b``),
    while multi-digit IDs preserve their exact digits (e.g. ``89``, ``101``).
    """
    cleaned = raw.strip()
    m = _PKG_ID_RE.match(cleaned)
    if not m:
        raise ValueError(f"Invalid package ID: {raw!r}")
    num = int(m.group(1))
    suffix = m.group(2).lower()
    return f"{num:02d}{suffix}"


def pkg_sort_key(pkg_id: str) -> tuple[int, str]:
    """Natural numeric sort key for package IDs (``01 < 04 < 04b < 89 < 101``)."""
    m = _PKG_ID_RE.match(pkg_id.strip())
    if not m:
        return (10**9, pkg_id)
    return (int(m.group(1)), m.group(2).lower())


def parse_only_filter(raw: str | None) -> tuple[str, ...] | None:
    """Parse ``--only`` comma-separated package IDs into sorted canonical IDs."""
    if raw is None or not raw.strip():
        return None
    seen: dict[str, None] = {}
    for token in raw.split(","):
        tok = token.strip()
        if not tok:
            continue
        seen[canonical_pkg_id(tok)] = None
    if not seen:
        return None
    return tuple(sorted(seen.keys(), key=pkg_sort_key))


def is_self_judging_script(script_text: str) -> bool:
    """Return True if a reproducer shell script encodes a pass/fail exit-code verdict.

    Older diagnostic scripts (e.g. 01, 03, 04b, 09, 32) print comparison tables and always
    exit 0 regardless of whether the bug is present; running them as exit-code gates would
    produce false passes (in ``applied``) or false upstream-fix alerts (in ``sentinel``).
    """
    for raw_line in script_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "RESULT:" in line:
            return True
        if _CD_EXIT1_RE.search(line):
            continue
        if _CMD_EXIT_NONZERO_RE.search(line):
            return True
    return False


@dataclass(frozen=True)
class PatchEntry:
    """One applied patch recorded in ``opam/patches-manifest.json``."""

    pkg_id: str
    section: str
    filename: str
    slug: str
    issue: str | None = None
    mr: str | None = None
    summary: str = ""
    files: tuple[str, ...] = ()


@dataclass(frozen=True)
class ManifestData:
    """Parsed ``opam/patches-manifest.json`` metadata and patch index."""

    schema_version: int
    frama_c_version: str
    metacsl_version: str
    digest: str
    patches: dict[str, PatchEntry]


@dataclass(frozen=True)
class ReproScript:
    """Discovered shell reproducer and its companion files in ``repro_dir``."""

    pkg_id: str
    slug: str
    script_path: Path
    companion_files: tuple[Path, ...]
    self_judging: bool


@dataclass(frozen=True)
class ReproCase:
    """Planned reproducer execution case combining manifest and repro-dir metadata."""

    pkg_id: str
    slug: str
    scope: CaseScope
    script_path: Path | None
    companion_files: tuple[Path, ...]
    self_judging: bool
    patch: PatchEntry | None = None

    @property
    def script_name(self) -> str | None:
        return self.script_path.name if self.script_path is not None else None


@dataclass(frozen=True)
class CaseResult:
    """Execution verdict for one reproducer package."""

    pkg_id: str
    slug: str
    script: str | None
    scope: CaseScope
    status: CaseStatus
    self_judging: bool
    returncode: int | None
    elapsed_s: float
    result_line: str | None = None
    detail: str = ""
    output_tail: str = ""
    section: str | None = None
    patch_filename: str | None = None
    issue: str | None = None
    mr: str | None = None
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "pkg_id": self.pkg_id,
            "slug": self.slug,
            "script": self.script,
            "scope": self.scope,
            "section": self.section,
            "patch_filename": self.patch_filename,
            "issue": self.issue,
            "mr": self.mr,
            "summary": self.summary,
            "self_judging": self.self_judging,
            "status": self.status,
            "returncode": self.returncode,
            "elapsed_s": round(self.elapsed_s, 3),
            "result_line": self.result_line,
            "detail": self.detail,
            "output_tail": self.output_tail,
        }


@dataclass
class GateTotals:
    total: int = 0
    applied_total: int = 0
    sentinel_total: int = 0
    passed: int = 0
    regressed: int = 0
    sentinel_still_repro: int = 0
    sentinel_fixed_upstream: int = 0
    skipped: int = 0
    timeout: int = 0
    error: int = 0
    applied_timeout: int = 0
    applied_error: int = 0
    sentinel_timeout: int = 0
    sentinel_error: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "applied_total": self.applied_total,
            "sentinel_total": self.sentinel_total,
            "passed": self.passed,
            "regressed": self.regressed,
            "sentinel_still_repro": self.sentinel_still_repro,
            "sentinel_fixed_upstream": self.sentinel_fixed_upstream,
            "skipped": self.skipped,
            "timeout": self.timeout,
            "error": self.error,
            "applied_timeout": self.applied_timeout,
            "applied_error": self.applied_error,
            "sentinel_timeout": self.sentinel_timeout,
            "sentinel_error": self.sentinel_error,
        }


@dataclass
class ReproGateReport:
    """Complete JSON-serializable report for Prototype 4."""

    frama_c_version: str
    manifest_frama_c_version: str
    manifest_metacsl_version: str
    manifest_digest: str
    scope: GateScope
    only: list[str] | None
    unmatched_only: list[str]
    workers: int
    timeout_s: int
    wall_s: float
    totals: GateTotals
    verdict: Literal["PASS", "FAIL", "ERROR"]
    results: list[CaseResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "repro_gate",
            "schema_version": 1,
            "frama_c_version": self.frama_c_version,
            "manifest_frama_c_version": self.manifest_frama_c_version,
            "manifest_metacsl_version": self.manifest_metacsl_version,
            "manifest_digest": self.manifest_digest,
            "scope": self.scope,
            "only": self.only,
            "unmatched_only": self.unmatched_only,
            "workers": self.workers,
            "timeout_s": self.timeout_s,
            "wall_s": round(self.wall_s, 3),
            "verdict": self.verdict,
            "totals": self.totals.to_dict(),
            "results": [r.to_dict() for r in self.results],
        }


def resolve_input_path(raw: str) -> Path:
    """Resolve a path relative to CWD first, falling back to repository root if relative."""
    p = Path(raw)
    if p.exists() or p.is_absolute():
        return p.resolve()
    repo_candidate = REPO_ROOT / p
    if repo_candidate.exists():
        return repo_candidate.resolve()
    return p.resolve()


def load_manifest(path: Path) -> ManifestData:
    """Load and validate ``opam/patches-manifest.json``."""
    if not path.is_file():
        raise FileNotFoundError(f"Patch manifest not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Invalid manifest JSON object in {path}")

    patches: dict[str, PatchEntry] = {}
    for section in ("frama_c", "metacsl"):
        raw_entries = data.get(section, [])
        if not isinstance(raw_entries, list):
            raise ValueError(f"Manifest section {section!r} must be a list in {path}")
        for entry in raw_entries:
            if not isinstance(entry, dict) or "filename" not in entry:
                raise ValueError(f"Malformed manifest entry in section {section!r}: {entry!r}")
            fname = str(entry["filename"])
            m = _PKG_FILENAME_RE.match(fname)
            if not m or m.group(3).lower() != "patch":
                raise ValueError(f"Unexpected patch filename format in manifest: {fname!r}")
            pkg_id = canonical_pkg_id(m.group(1))
            slug = m.group(2)
            raw_files = entry.get("files") or []
            patches[pkg_id] = PatchEntry(
                pkg_id=pkg_id,
                section=section,
                filename=fname,
                slug=slug,
                issue=str(entry["issue"]) if entry.get("issue") is not None else None,
                mr=str(entry["mr"]) if entry.get("mr") is not None else None,
                summary=str(entry.get("summary") or ""),
                files=tuple(str(f) for f in raw_files),
            )

    return ManifestData(
        schema_version=int(data.get("schema_version", 1)),
        frama_c_version=str(data.get("frama_c_version") or ""),
        metacsl_version=str(data.get("metacsl_version") or ""),
        digest=str(data.get("digest") or ""),
        patches=patches,
    )


def discover_reproducers(repro_dir: Path) -> dict[str, ReproScript]:
    """Discover all ``NN-<slug>.sh`` reproducers and their companion files in ``repro_dir``."""
    if not repro_dir.is_dir():
        raise FileNotFoundError(f"Reproducer directory not found: {repro_dir}")

    all_files = sorted(p for p in repro_dir.iterdir() if p.is_file())
    by_pkg_files: dict[str, list[Path]] = {}
    sh_by_pkg: dict[str, tuple[Path, str]] = {}

    for p in all_files:
        if p.name == "README.md":
            continue
        m_prefix = re.match(r"^(\d+[a-z]?)-(.+)$", p.name, re.IGNORECASE)
        if not m_prefix:
            continue
        pkg_id = canonical_pkg_id(m_prefix.group(1))
        by_pkg_files.setdefault(pkg_id, []).append(p)

        m_sh = _PKG_FILENAME_RE.match(p.name)
        if m_sh and m_sh.group(3).lower() == "sh":
            sh_by_pkg[pkg_id] = (p, m_sh.group(2))

    discovered: dict[str, ReproScript] = {}
    for pkg_id in sorted(sh_by_pkg.keys(), key=pkg_sort_key):
        script_path, slug = sh_by_pkg[pkg_id]
        text = script_path.read_text(encoding="utf-8", errors="replace")
        companions = tuple(p for p in by_pkg_files.get(pkg_id, []) if p != script_path)
        discovered[pkg_id] = ReproScript(
            pkg_id=pkg_id,
            slug=slug,
            script_path=script_path,
            companion_files=companions,
            self_judging=is_self_judging_script(text),
        )
    return discovered


def plan_cases(
    *,
    manifest: ManifestData,
    reproducers: dict[str, ReproScript],
    scope: GateScope,
    only: tuple[str, ...] | None = None,
) -> tuple[list[ReproCase], list[str]]:
    """Build the ordered list of reproducer cases for ``scope`` and optional ``--only`` filter.

    Returns ``(cases, unmatched_only_ids)``.
    """
    cases: list[ReproCase] = []

    if scope in ("applied", "all"):
        for pkg_id in sorted(manifest.patches.keys(), key=pkg_sort_key):
            patch = manifest.patches[pkg_id]
            script = reproducers.get(pkg_id)
            cases.append(
                ReproCase(
                    pkg_id=pkg_id,
                    slug=script.slug if script is not None else patch.slug,
                    scope="applied",
                    script_path=script.script_path if script is not None else None,
                    companion_files=script.companion_files if script is not None else (),
                    self_judging=script.self_judging if script is not None else False,
                    patch=patch,
                )
            )

    if scope in ("sentinel", "all"):
        for pkg_id in sorted(reproducers.keys(), key=pkg_sort_key):
            if pkg_id in manifest.patches:
                continue
            script = reproducers[pkg_id]
            cases.append(
                ReproCase(
                    pkg_id=pkg_id,
                    slug=script.slug,
                    scope="sentinel",
                    script_path=script.script_path,
                    companion_files=script.companion_files,
                    self_judging=script.self_judging,
                    patch=None,
                )
            )

    cases.sort(key=lambda c: pkg_sort_key(c.pkg_id))

    if only is None:
        return cases, []

    only_set = set(only)
    filtered = [c for c in cases if c.pkg_id in only_set]
    matched_ids = {c.pkg_id for c in filtered}
    unmatched = [pid for pid in only if pid not in matched_ids]
    return filtered, unmatched


def extract_result_line(output: str) -> str | None:
    """Return the last ``RESULT: ...`` line from script output, if present."""
    found: str | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if "RESULT:" in line:
            found = line
    return found


def trim_output_tail(output: str, *, max_lines: int = _MAX_TAIL_LINES, max_chars: int = _MAX_TAIL_CHARS) -> str:
    """Keep a concise trailing snippet of script output for JSON/Markdown diagnostics."""
    lines = [ln.rstrip() for ln in output.splitlines() if ln.strip()]
    if not lines:
        return ""
    tail = "\n".join(lines[-max_lines:])
    if len(tail) > max_chars:
        tail = "...\n" + tail[-(max_chars - 4) :]
    return tail


def classify_verdict(
    *,
    scope: CaseScope,
    returncode: int,
    output: str,
) -> tuple[CaseStatus, str]:
    """Map a self-judging script exit code and output into a ``CaseStatus`` and detail string.

    Exit code convention across ``docs/upstream/frama-c/repro/*.sh``:
      - ``0``: bug is fixed (``passed`` for applied, ``sentinel_fixed_upstream`` for sentinel).
      - ``1`` (or positive failure counts ``3..125`` such as script 105): bug is present
        (``regressed`` for applied, ``sentinel_still_repro`` for sentinel).
      - ``2``, ``>= 126``, or negative signal codes: tool/environment/build error (``error``).
    """
    result_line = extract_result_line(output)

    if returncode == 0:
        if scope == "applied":
            return "passed", result_line or "exit 0 (fixed)"
        return "sentinel_fixed_upstream", result_line or "exit 0 (fixed upstream)"

    if returncode == 1 or (3 <= returncode <= 125):
        if scope == "applied":
            return "regressed", result_line or f"exit {returncode} (bug reproduced on applied patch)"
        return "sentinel_still_repro", result_line or f"exit {returncode} (bug still present)"

    return "error", result_line or f"infrastructure/tool error (exit {returncode})"


def _stage_case_workdir(case: ReproCase, work_dir: Path) -> Path:
    """Copy a case's script (normalized to LF) and companion files into an isolated work dir."""
    assert case.script_path is not None
    script_text = case.script_path.read_text(encoding="utf-8", errors="replace")
    script_text = script_text.replace("\r\n", "\n").replace("\r", "\n")
    script_text = _PRLIMIT_CORE0_RE.sub("prlimit --core=1:1", script_text)

    staged_script = work_dir / case.script_path.name
    _write_text_lf(staged_script, script_text)

    for comp in case.companion_files:
        dst = work_dir / comp.name
        dst.write_bytes(comp.read_bytes())

    return staged_script


def _decode_partial_output(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def run_single_case(case: ReproCase, *, timeout_s: int, bash_bin: str = "bash") -> CaseResult:
    """Execute a single reproducer case in an isolated temporary working directory."""
    patch = case.patch
    base_kwargs: dict[str, Any] = {
        "pkg_id": case.pkg_id,
        "slug": case.slug,
        "script": case.script_name,
        "scope": case.scope,
        "self_judging": case.self_judging,
        "section": patch.section if patch else None,
        "patch_filename": patch.filename if patch else None,
        "issue": patch.issue if patch else None,
        "mr": patch.mr if patch else None,
        "summary": patch.summary if patch else "",
    }

    if case.script_path is None:
        return CaseResult(
            **base_kwargs,
            status="skipped",
            returncode=None,
            elapsed_s=0.0,
            detail="no reproducer script found in repro-dir",
        )

    if not case.self_judging:
        return CaseResult(
            **base_kwargs,
            status="skipped",
            returncode=None,
            elapsed_s=0.0,
            detail="non-self-judging diagnostic script (no exit-code verdict)",
        )

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"fc_repro_{case.pkg_id}_") as tmp_s:
        work_dir = Path(tmp_s)
        case_tmp = work_dir / "_tmp"
        case_tmp.mkdir(parents=True, exist_ok=True)
        staged_script = _stage_case_workdir(case, work_dir)

        env = os.environ.copy()
        env["TMPDIR"] = str(case_tmp)
        env["PYTHONIOENCODING"] = "utf-8"
        env.setdefault("LANG", "C.UTF-8")
        env.setdefault("LC_ALL", "C.UTF-8")

        try:
            proc = subprocess.run(
                [bash_bin, staged_script.name],
                cwd=work_dir,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed = time.monotonic() - t0
            combined = _decode_partial_output(exc.stdout) + "\n" + _decode_partial_output(exc.stderr)
            return CaseResult(
                **base_kwargs,
                status="timeout",
                returncode=None,
                elapsed_s=elapsed,
                result_line=extract_result_line(combined),
                detail=f"timed out after {timeout_s}s",
                output_tail=trim_output_tail(combined),
            )
        except OSError as exc:
            elapsed = time.monotonic() - t0
            return CaseResult(
                **base_kwargs,
                status="error",
                returncode=None,
                elapsed_s=elapsed,
                detail=f"failed to launch {bash_bin}: {exc}",
                output_tail=str(exc),
            )

    elapsed = time.monotonic() - t0
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    status, detail = classify_verdict(scope=case.scope, returncode=proc.returncode, output=combined)
    tail = "" if status == "passed" else trim_output_tail(combined)

    return CaseResult(
        **base_kwargs,
        status=status,
        returncode=proc.returncode,
        elapsed_s=elapsed,
        result_line=extract_result_line(combined),
        detail=detail,
        output_tail=tail,
    )


def compute_exit_code(totals: GateTotals) -> int:
    """Compute gate exit code: 2 on applied error, 1 on applied regression/timeout, 0 otherwise.

    Sentinel cases are strictly informational and never cause a non-zero exit code.
    """
    if totals.applied_error > 0:
        return 2
    if totals.regressed > 0 or totals.applied_timeout > 0:
        return 1
    return 0


def finalize_report(
    results: list[CaseResult],
    *,
    frama_c_version: str,
    manifest: ManifestData,
    scope: GateScope,
    only: tuple[str, ...] | None,
    unmatched_only: list[str],
    workers: int,
    timeout_s: int,
    wall_s: float,
) -> ReproGateReport:
    """Aggregate per-package outcomes into totals and overall gate verdict."""
    ordered = sorted(results, key=lambda r: pkg_sort_key(r.pkg_id))
    totals = GateTotals()

    for res in ordered:
        totals.total += 1
        if res.scope == "applied":
            totals.applied_total += 1
        else:
            totals.sentinel_total += 1

        if res.status == "passed":
            totals.passed += 1
        elif res.status == "regressed":
            totals.regressed += 1
        elif res.status == "sentinel_still_repro":
            totals.sentinel_still_repro += 1
        elif res.status == "sentinel_fixed_upstream":
            totals.sentinel_fixed_upstream += 1
        elif res.status == "skipped":
            totals.skipped += 1
        elif res.status == "timeout":
            totals.timeout += 1
            if res.scope == "applied":
                totals.applied_timeout += 1
            else:
                totals.sentinel_timeout += 1
        elif res.status == "error":
            totals.error += 1
            if res.scope == "applied":
                totals.applied_error += 1
            else:
                totals.sentinel_error += 1

    rc = compute_exit_code(totals)
    verdict: Literal["PASS", "FAIL", "ERROR"] = "PASS" if rc == 0 else ("ERROR" if rc == 2 else "FAIL")

    return ReproGateReport(
        frama_c_version=frama_c_version,
        manifest_frama_c_version=manifest.frama_c_version,
        manifest_metacsl_version=manifest.metacsl_version,
        manifest_digest=manifest.digest,
        scope=scope,
        only=list(only) if only is not None else None,
        unmatched_only=list(unmatched_only),
        workers=workers,
        timeout_s=timeout_s,
        wall_s=wall_s,
        totals=totals,
        verdict=verdict,
        results=ordered,
    )


def _escape_md_cell(text: str, max_len: int = 120) -> str:
    cleaned = " ".join(text.split()).replace("|", "/")
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def render_summary_markdown(report: ReproGateReport) -> str:
    """Render a concise GitHub-flavored Markdown summary for CI step summaries."""
    t = report.totals
    only_desc = ",".join(report.only) if report.only else "all"
    lines = [
        f"# Frama-C Upstream Reproducer & Patch-Queue Regression Gate ({report.verdict})",
        "",
        f"- **Frama-C:** `{report.frama_c_version}`",
        f"- **Manifest Target:** Frama-C `{report.manifest_frama_c_version}` / MetAcsl `{report.manifest_metacsl_version}`",
        f"- **Scope / Filter:** `{report.scope}` / `{only_desc}`",
        f"- **Workers / Per-Case Timeout / Wall Time:** `{report.workers}` / `{report.timeout_s}s` / `{report.wall_s:.2f}s`",
        (
            f"- **Totals:** `{t.total}` cases (`{t.applied_total}` applied, `{t.sentinel_total}` sentinel) -- "
            f"`{t.passed}` passed, `{t.regressed}` regressed, "
            f"`{t.sentinel_still_repro}` sentinel_still_repro, `{t.sentinel_fixed_upstream}` sentinel_fixed_upstream, "
            f"`{t.skipped}` skipped, `{t.timeout}` timeout (`{t.applied_timeout}` applied), "
            f"`{t.error}` error (`{t.applied_error}` applied)"
        ),
        "",
    ]

    if report.unmatched_only:
        lines.append(
            f"> Note: `--only` package ID(s) not present in scope `{report.scope}`: "
            + ", ".join(f"`{pid}`" for pid in report.unmatched_only)
        )
        lines.append("")

    applied_failures = [
        r for r in report.results if r.scope == "applied" and r.status in ("regressed", "timeout", "error")
    ]
    if applied_failures:
        lines.extend(
            [
                "## Applied Patch Regressions and Errors",
                "",
                "| Package | Script | Status | Exit | Time | Detail |",
                "| :--- | :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        for r in applied_failures:
            rc_s = str(r.returncode) if r.returncode is not None else "-"
            lines.append(
                f"| `{r.pkg_id}` | `{r.script or '-'}` | `{r.status}` | {rc_s} | {r.elapsed_s:.2f}s | "
                f"{_escape_md_cell(r.detail)} |"
            )
        lines.append("")
        for r in applied_failures:
            if not r.output_tail:
                continue
            lines.extend(
                [
                    f"<details><summary>Failure tail: <code>{r.pkg_id}</code> ({r.status})</summary>",
                    "",
                    "```text",
                    r.output_tail,
                    "```",
                    "",
                    "</details>",
                    "",
                ]
            )

    fixed_upstream = [r for r in report.results if r.status == "sentinel_fixed_upstream"]
    if fixed_upstream:
        lines.extend(
            [
                "## Sentinel Upstream Fixes Detected (Informational)",
                "",
                "| Package | Script | Time | Detail |",
                "| :--- | :--- | ---: | :--- |",
            ]
        )
        for r in fixed_upstream:
            lines.append(f"| `{r.pkg_id}` | `{r.script or '-'}` | {r.elapsed_s:.2f}s | {_escape_md_cell(r.detail)} |")
        lines.append("")

    applied_passed = [r for r in report.results if r.scope == "applied" and r.status == "passed"]
    if applied_passed:
        lines.extend(
            [
                f"## Applied Patches Passed ({len(applied_passed)})",
                "",
                "| Package | Section | Script | Time | Detail |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for r in applied_passed:
            lines.append(
                f"| `{r.pkg_id}` | `{r.section or '-'}` | `{r.script or '-'}` | {r.elapsed_s:.2f}s | "
                f"{_escape_md_cell(r.detail)} |"
            )
        lines.append("")

    sentinel_other = [r for r in report.results if r.scope == "sentinel" and r.status != "sentinel_fixed_upstream"]
    if sentinel_other:
        lines.extend(
            [
                f"## Sentinel Audit Results ({len(sentinel_other)} remaining)",
                "",
                "| Package | Script | Status | Exit | Time | Detail |",
                "| :--- | :--- | :--- | ---: | ---: | :--- |",
            ]
        )
        for r in sentinel_other:
            rc_s = str(r.returncode) if r.returncode is not None else "-"
            lines.append(
                f"| `{r.pkg_id}` | `{r.script or '-'}` | `{r.status}` | {rc_s} | {r.elapsed_s:.2f}s | "
                f"{_escape_md_cell(r.detail)} |"
            )
        lines.append("")

    applied_skipped = [r for r in report.results if r.scope == "applied" and r.status == "skipped"]
    if applied_skipped:
        lines.extend(
            [
                f"## Applied Patches Skipped ({len(applied_skipped)})",
                "",
                "| Package | Script | Reason |",
                "| :--- | :--- | :--- |",
            ]
        )
        for r in applied_skipped:
            lines.append(f"| `{r.pkg_id}` | `{r.script or '-'}` | {_escape_md_cell(r.detail)} |")
        lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"


def write_report_artifacts(report: ReproGateReport, out_dir: Path) -> None:
    """Write ``report.json`` and ``summary.md`` with LF endings."""
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_text_lf(out_dir / "report.json", json.dumps(report.to_dict(), indent=2) + "\n")
    _write_text_lf(out_dir / "summary.md", render_summary_markdown(report))


def _frama_c_version_local() -> str:
    try:
        proc = subprocess.run(
            ["frama-c", "-version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError:
        return "unavailable"
    return proc.stdout.strip() or proc.stderr.strip() or "unknown"


def run_local(args: argparse.Namespace) -> int:
    """Execute planned reproducer cases locally using a bounded thread pool."""
    t0 = time.monotonic()
    out_dir = Path(args.out).resolve()
    manifest_path = resolve_input_path(args.manifest)
    repro_dir = resolve_input_path(args.repro_dir)

    manifest = load_manifest(manifest_path)
    reproducers = discover_reproducers(repro_dir)
    only = parse_only_filter(args.only)
    cases, unmatched_only = plan_cases(
        manifest=manifest,
        reproducers=reproducers,
        scope=args.scope,
        only=only,
    )

    fc_version = _frama_c_version_local()
    workers = max(1, int(args.workers))
    timeout_s = max(1, int(args.timeout))

    results: list[CaseResult] = []
    if workers == 1 or len(cases) <= 1:
        for case in cases:
            results.append(run_single_case(case, timeout_s=timeout_s))
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(run_single_case, case, timeout_s=timeout_s) for case in cases]
            for fut in as_completed(futs):
                results.append(fut.result())

    report = finalize_report(
        results,
        frama_c_version=fc_version,
        manifest=manifest,
        scope=args.scope,
        only=only,
        unmatched_only=unmatched_only,
        workers=workers,
        timeout_s=timeout_s,
        wall_s=time.monotonic() - t0,
    )
    write_report_artifacts(report, out_dir)
    print(render_summary_markdown(report))
    return compute_exit_code(report.totals)


def build_docker_command(args: argparse.Namespace, *, create_out_dir: bool = True) -> list[str]:
    """Construct the offline ``docker run --rm --network=none`` command delegating to ``--mode local``."""
    out_dir = Path(args.out).resolve()
    if create_out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = resolve_input_path(args.manifest)
    repro_dir = resolve_input_path(args.repro_dir)

    proto_mount = PROTOTYPE_ROOT.resolve().as_posix()
    out_mount = out_dir.as_posix()
    manifest_mount = manifest_path.as_posix()
    repro_mount = repro_dir.as_posix()

    cmd = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "-v",
        f"{proto_mount}:/soundness-ci:ro",
        "-v",
        f"{manifest_mount}:/manifest.json:ro",
        "-v",
        f"{repro_mount}:/repro:ro",
        "-v",
        f"{out_mount}:/out",
    ]

    inner_argv = [
        "python3",
        "-m",
        "soundness_ci.repro_gate",
        "--mode",
        "local",
        "--manifest",
        "/manifest.json",
        "--repro-dir",
        "/repro",
        "--scope",
        str(args.scope),
        "--workers",
        str(args.workers),
        "--timeout",
        str(args.timeout),
        "--out",
        "/out",
    ]
    if args.only:
        inner_argv.extend(["--only", str(args.only)])

    inner_cmd = "PYTHONPATH=/soundness-ci/src " + shlex.join(inner_argv)
    cmd.extend([str(args.image), inner_cmd])
    return cmd


def format_dry_run_plan(
    *,
    cases: list[ReproCase],
    unmatched_only: list[str],
    scope: GateScope,
    mode: RunMode,
    docker_cmd: list[str] | None = None,
) -> str:
    """Format planned reproducer cases (and optional container command) for ``--dry-run``."""
    runnable = sum(1 for c in cases if c.script_path is not None and c.self_judging)
    skipped = len(cases) - runnable
    lines = [
        f"[dry-run {mode}] scope={scope} planned={len(cases)} runnable={runnable} skipped={skipped}",
    ]
    if unmatched_only:
        lines.append(f"[dry-run {mode}] unmatched --only IDs: {','.join(unmatched_only)}")
    for c in cases:
        state = "run" if (c.script_path is not None and c.self_judging) else "skip"
        reason = ""
        if c.script_path is None:
            reason = " (no script)"
        elif not c.self_judging:
            reason = " (non-self-judging)"
        lines.append(f"  [{c.scope:>8}] [{state:>4}] {c.pkg_id:>4}  {c.script_name or c.slug}{reason}")
    if docker_cmd is not None:
        lines.append("Container command:")
        lines.append(" ".join(docker_cmd))
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Prototype 4: Upstream reproducer and patch-queue regression gate.",
    )
    p.add_argument("--mode", choices=["auto", "local", "container"], default="auto")
    p.add_argument("--image", default=DEFAULT_IMAGE, help="Docker image for --mode container")
    p.add_argument("--manifest", default=DEFAULT_MANIFEST, help="Path to opam/patches-manifest.json")
    p.add_argument("--repro-dir", default=DEFAULT_REPRO_DIR, help="Path to docs/upstream/frama-c/repro")
    p.add_argument(
        "--scope",
        choices=["applied", "sentinel", "all"],
        default="applied",
        help="applied (gating), sentinel (informational audit), or all",
    )
    p.add_argument("--workers", type=int, default=4, help="Parallel reproducer workers")
    p.add_argument("--timeout", type=int, default=60, help="Timeout in seconds per reproducer")
    p.add_argument("--only", default=None, help="Optional comma-separated package IDs, e.g. 89,91,98")
    p.add_argument("--out", required=True, help="Output directory for report.json and summary.md")
    p.add_argument("--dry-run", action="store_true", help="Print planned cases and container command without executing")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    mode: RunMode = args.mode
    if mode == "auto":
        has_local = shutil.which("frama-c") is not None or os.path.exists("/home/opam/.opam")
        mode = "local" if has_local else "container"

    if args.dry_run:
        try:
            manifest = load_manifest(resolve_input_path(args.manifest))
            reproducers = discover_reproducers(resolve_input_path(args.repro_dir))
            only = parse_only_filter(args.only)
        except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        cases, unmatched = plan_cases(
            manifest=manifest,
            reproducers=reproducers,
            scope=args.scope,
            only=only,
        )
        docker_cmd = build_docker_command(args, create_out_dir=False) if mode == "container" else None
        print(
            format_dry_run_plan(
                cases=cases, unmatched_only=unmatched, scope=args.scope, mode=mode, docker_cmd=docker_cmd
            )
        )
        return 0

    if mode == "container":
        manifest_path = resolve_input_path(args.manifest)
        repro_dir = resolve_input_path(args.repro_dir)
        if not manifest_path.is_file():
            print(f"error: Patch manifest not found: {manifest_path}", file=sys.stderr)
            return 2
        if not repro_dir.is_dir():
            print(f"error: Reproducer directory not found: {repro_dir}", file=sys.stderr)
            return 2
        try:
            parse_only_filter(args.only)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        cmd = build_docker_command(args)
        proc = subprocess.run(cmd, check=False)
        return proc.returncode

    try:
        return run_local(args)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
