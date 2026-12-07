r"""Prototype 2: Automated Frama-C share/libc vacuity and contract-consistency scanner.

Audits every public C/POSIX header in `$(frama-c -print-share-path)/libc/` using four
complementary checks inside `framac-analysis:latest` (no modifications to Frama-C):
  1. Static typed-AST checks (`libc_probe.ml`):
     - `missing_reads_on_axiomatic_pred` (state-dependent abstract predicate with LBnone)
     - `assigns_from_fc_global_addr` (`assigns *formal \from ... &__fc_*`)
     - `unbounded_range_in_spec` (`(0..)` / `(..)` ranges) [advisory]
     - `missing_assigns_on_spec` (`WritesAny` on specified functions) [advisory]
  2. WP contract vacuity / contradiction checks (`frama-c -wp -wp-prop pre_unsat,post_unsat`):
     - `wp_pre_unsat`: `requires` (or `requires && assumes`) itself proves `\false`
     - `wp_post_unsat`: `requires` is consistent, yet `requires + assigns + ensures` proves `\false`
  3. Eva call-feasibility & postcondition-false checks (`frama-c -eva`):
     - `eva_ensures_false`: `[eva:ensures-false]` triggered on a valid synthetic call
     - `eva_post_call_dead`: post-call line unreachable with zero invalid precondition alarms
     - `eva_outptr_never_matches_buf`: reentrant `*_r` output pointer never equals caller struct buffer
  4. Eva builtin consistency checks (`-eva-builtins-auto` vs `-eva-no-builtins-auto`):
     - Targets builtin-backed headers (`string.h`, `stdlib.h`, `wchar.h`)
     - `eva_builtin_crash`: fatal/internal crash under `-eva-builtins-auto`
     - `eva_builtin_error`: new User Error emitted under `-eva-builtins-auto`
     - `eva_builtin_dead_post_call`: enabling builtins marks a spec-reachable post-call point dead
     - `eva_builtin_invalid_assertion`: enabling builtins proves an assertion Invalid that spec-only keeps reachable
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

PROTOTYPE_ROOT = Path(__file__).resolve().parents[2]
LIBC_PROBE_SRC = PROTOTYPE_ROOT / "ocaml" / "libc_probe.ml"

Severity = Literal["error", "advisory"]
RunMode = Literal["auto", "local", "container"]

DEFAULT_MACHDEP = "gcc_x86_64"
VALID_CHECKS: frozenset[str] = frozenset({"static", "wp", "eva", "builtins"})
BUILTIN_BACKED_HEADERS: frozenset[str] = frozenset({"string.h", "stdlib.h", "wchar.h"})

HIGH_CONFIDENCE_KINDS: frozenset[str] = frozenset(
    {
        "wp_post_unsat",
        "wp_pre_unsat",
        "wp_spec_error",
        "eva_spec_error",
        "eva_ensures_false",
        "eva_post_call_dead",
        "eva_outptr_never_matches_buf",
        "eva_builtin_crash",
        "eva_builtin_error",
        "eva_builtin_dead_post_call",
        "eva_builtin_invalid_assertion",
        "missing_reads_on_axiomatic_pred",
        "assigns_from_fc_global_addr",
    }
)

ADVISORY_KINDS: frozenset[str] = frozenset(
    {
        "unbounded_range_in_spec",
        "missing_assigns_on_spec",
    }
)

_SHOW_REACHED_RE = re.compile(r"Frama_C_show_each_reached_(\d+)\s*:")
_SHOW_OUTPTR_RE = re.compile(r"Frama_C_show_each_outptr_match_(\d+)\s*:")
_EVA_ENSURES_FALSE_RE = re.compile(
    r"\[eva:ensures-false\]\s*(?P<file>[^:\s]+):(?P<line>\d+):(?P<msg>.*)",
    re.IGNORECASE,
)
_EVA_FN_NAME_RE = re.compile(r"function\s+([A-Za-z_]\w*)\b")
_WP_USER_ERROR_RE = re.compile(r"\[wp\]\s*(?P<loc>[^:\s]+:\d+):\s*User Error:\s*(?P<msg>.*)")
_EVA_USER_ERROR_RE = re.compile(r"\[eva(?::[^\]]+)?\]\s*(?P<loc>[^:\s]+:\d+):\s*User Error:\s*(?P<msg>.*)")
_EVA_RED_PRECOND_RE = re.compile(
    r"\[eva(?::alarm)?\]\s*(?P<file>[^:\s]+):(?P<line>\d+):.*(?:function\s+(?P<fn>[A-Za-z_]\w*).*invalid|invalid\s+precondition)",
    re.IGNORECASE,
)
_EVA_INVALID_PROP_RE = re.compile(
    r"function\s+(?P<fn>[A-Za-z_]\w*)\s*:\s*precondition.*status\s+invalid",
    re.IGNORECASE,
)
_EVA_CASE_LINE_RE = re.compile(r"^\s*case\s+(\d+)\s*:")
_WP_READS_NOTHING_RE = re.compile(r"No definition for '([^']+)' interpreted as reads nothing")
_EVA_CRASH_RE = re.compile(
    r"(?:Fatal error:|Unexpected error|AbortFatal|Assert_failure|Current source was|Stack overflow|Out of memory|SIGSEGV|SIGABRT)",
    re.IGNORECASE,
)
_ANY_USER_ERROR_RE = re.compile(r"\[(?P<plugin>[^\]]+)\]\s*(?:(?P<loc>[^:\s]+:\d+):\s*)?User Error:\s*(?P<msg>.*)")
_EVA_INVALID_ASSERT_RE = re.compile(
    r"\[eva(?::[^\]]+)?\]\s*(?P<file>[^:\s]+):(?P<line>\d+):\s*(?:Warning:\s*)?"
    r"(?P<msg>.*?\b(?:assertion|check)\b.*?\bgot\s+status\s+invalid\b.*)",
    re.IGNORECASE,
)


def parse_checks(raw: str) -> list[str]:
    """Parse and validate comma-separated check names."""
    checks: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = part.strip().lower()
        if not item:
            continue
        if item not in VALID_CHECKS:
            allowed = ",".join(sorted(VALID_CHECKS))
            raise ValueError(f"Unknown check '{item}'; expected a subset of: {allowed}")
        if item not in seen:
            seen.add(item)
            checks.append(item)
    if not checks:
        raise ValueError("At least one check must be specified in --checks")
    return checks


def parse_machdeps(raw: str) -> list[str]:
    """Parse comma-separated Frama-C machdep names preserving order."""
    machdeps: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        if item not in seen:
            seen.add(item)
            machdeps.append(item)
    if not machdeps:
        raise ValueError("At least one machdep must be specified in --machdeps")
    return machdeps


def build_audit_plan(headers: list[str], machdeps: list[str]) -> list[tuple[str, str]]:
    """Build ordered `(machdep, header)` work items across all requested machdeps."""
    return [(machdep, header) for machdep in machdeps for header in headers]


def _iter_eva_diagnostic_lines(output: str) -> list[str]:
    """Join 2-space indented continuation lines onto their preceding `[...]` diagnostic line."""
    joined: list[str] = []
    for raw in output.splitlines():
        if raw.startswith("  ") and joined and joined[-1].lstrip().startswith("["):
            joined[-1] = joined[-1].rstrip() + " " + raw.strip()
        else:
            joined.append(raw)
    return joined


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


@dataclass(frozen=True)
class LibcFinding:
    kind: str
    severity: Severity
    header: str
    symbol: str
    loc: str
    detail: str
    behavior: str = "default"
    prover: str | None = None
    allowlisted: bool = False
    machdep: str = DEFAULT_MACHDEP

    @property
    def base_key(self) -> str:
        return f"{self.kind}:{self.header}:{self.symbol}"

    @property
    def key(self) -> str:
        if self.machdep and self.machdep != DEFAULT_MACHDEP:
            return f"{self.base_key}@{self.machdep}"
        return self.base_key

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "header": self.header,
            "symbol": self.symbol,
            "behavior": self.behavior,
            "machdep": self.machdep,
            "loc": self.loc,
            "detail": self.detail,
            "prover": self.prover,
            "allowlisted": self.allowlisted,
            "key": self.key,
        }


@dataclass
class HeaderResult:
    header: str
    status: Literal["ok", "skipped", "error"] = "ok"
    reason: str | None = None
    machdep: str = DEFAULT_MACHDEP
    functions_total: int = 0
    functions_specified: int = 0
    wp_wrappers: int = 0
    eva_cases: int = 0
    wp_status: str = "skipped"
    eva_status: str = "skipped"
    builtins_status: str = "skipped"
    wall_s: float = 0.0
    findings: list[LibcFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "header": self.header,
            "machdep": self.machdep,
            "status": self.status,
            "reason": self.reason,
            "functions_total": self.functions_total,
            "functions_specified": self.functions_specified,
            "wp_wrappers": self.wp_wrappers,
            "eva_cases": self.eva_cases,
            "wp_status": self.wp_status,
            "eva_status": self.eva_status,
            "builtins_status": self.builtins_status,
            "wall_s": round(self.wall_s, 3),
            "findings_count": len(self.findings),
        }


@dataclass
class LibcAuditReport:
    schema_version: int = 1
    tool: str = "share_libc_audit"
    frama_c_version: str = ""
    checks: list[str] = field(default_factory=list)
    machdeps: list[str] = field(default_factory=lambda: [DEFAULT_MACHDEP])
    wp_provers: str = "qed,alt-ergo,z3"
    wp_timeout_s: int = 2
    wall_s: float = 0.0
    headers_scanned: int = 0
    headers_ok: int = 0
    headers_skipped: int = 0
    headers_error: int = 0
    functions_total: int = 0
    functions_specified: int = 0
    wp_wrappers_total: int = 0
    eva_cases_total: int = 0
    unexpected_errors: int = 0
    allowlisted_errors: int = 0
    advisory_findings: int = 0
    stale_allowlist: list[str] = field(default_factory=list)
    headers: list[HeaderResult] = field(default_factory=list)
    findings: list[LibcFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "frama_c_version": self.frama_c_version,
            "checks": self.checks,
            "machdeps": self.machdeps,
            "wp_provers": self.wp_provers,
            "wp_timeout_s": self.wp_timeout_s,
            "wall_s": round(self.wall_s, 3),
            "headers_scanned": self.headers_scanned,
            "headers_ok": self.headers_ok,
            "headers_skipped": self.headers_skipped,
            "headers_error": self.headers_error,
            "functions_total": self.functions_total,
            "functions_specified": self.functions_specified,
            "wp_wrappers_total": self.wp_wrappers_total,
            "eva_cases_total": self.eva_cases_total,
            "unexpected_errors": self.unexpected_errors,
            "allowlisted_errors": self.allowlisted_errors,
            "advisory_findings": self.advisory_findings,
            "stale_allowlist": self.stale_allowlist,
            "headers": [h.to_dict() for h in self.headers],
            "findings": [f.to_dict() for f in self.findings],
        }


def load_allowlist(path: Path | None) -> set[str]:
    """Load allowlisted finding keys (`<kind>:<header>:<symbol>` or `<kind>:<symbol>`)."""
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return {str(k) for k in data.get("allowlisted", [])}
    if isinstance(data, list):
        return {str(k) for k in data}
    raise ValueError(f"Invalid libc allowlist JSON in {path}")


def matched_allowlist_entries(finding: LibcFinding, allowlist: set[str]) -> set[str]:
    """Return all allowlist patterns that match `finding`."""
    if not allowlist:
        return set()
    candidates = {
        finding.key,
        finding.base_key,
        f"{finding.base_key}@{finding.machdep}",
        f"{finding.kind}:{finding.symbol}",
        f"{finding.kind}:{finding.symbol}@{finding.machdep}",
        f"{finding.kind}:{finding.header}:*",
        f"{finding.kind}:{finding.header}:*@{finding.machdep}",
    }
    return candidates & allowlist


def is_allowlisted(finding: LibcFinding, allowlist: set[str]) -> bool:
    return bool(matched_allowlist_entries(finding, allowlist))


def _frama_c_version_local() -> str:
    proc = subprocess.run(["frama-c", "-version"], capture_output=True, text=True, encoding="utf-8", check=False)
    return proc.stdout.strip() or proc.stderr.strip()


def discover_public_libc_headers() -> list[str]:
    """Return sorted relative paths of all public headers under `$(frama-c -print-share-path)/libc`."""
    proc = subprocess.run(
        ["frama-c", "-print-share-path"], capture_output=True, text=True, encoding="utf-8", check=True
    )
    libc_dir = Path(proc.stdout.strip()) / "libc"
    headers: list[str] = []
    for p in sorted(libc_dir.rglob("*.h")):
        rel = p.relative_to(libc_dir).as_posix()
        base = p.name
        if base.startswith("__fc_"):
            continue
        headers.append(rel)
    return headers


def compile_libc_probe_local(probe_ml: Path, build_dir: Path) -> Path:
    ml_copy = build_dir / "libc_probe.ml"
    cmxs = build_dir / "libc_probe.cmxs"
    ml_copy.write_bytes(probe_ml.read_bytes())
    cmd = [
        "ocamlfind",
        "ocamlopt",
        "-package",
        "frama-c.kernel",
        "-shared",
        "-open",
        "Frama_c_kernel",
        str(ml_copy),
        "-o",
        str(cmxs),
    ]
    comp = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    if comp.returncode != 0:
        raise RuntimeError(f"Failed to compile {probe_ml}:\n{comp.stderr}\n{comp.stdout}")
    return cmxs


def _build_line_to_case_map(eva_c_text: str) -> dict[int, int]:
    """Map each 1-based line number inside `eva.c` to its enclosing `case <id>:`."""
    mapping: dict[int, int] = {}
    current_case: int | None = None
    for lineno, line in enumerate(eva_c_text.splitlines(), start=1):
        m = _EVA_CASE_LINE_RE.match(line)
        if m:
            current_case = int(m.group(1))
        elif line.strip().startswith("default:"):
            current_case = None
        if current_case is not None:
            mapping[lineno] = current_case
    return mapping


def parse_wp_vacuity_report(
    *,
    header: str,
    wp_json_data: list[dict[str, Any]],
    wrapper_map: dict[str, dict[str, str]],
    machdep: str = DEFAULT_MACHDEP,
) -> list[LibcFinding]:
    """Classify WP check_pre_unsat / check_post_unsat verdicts into vacuity findings."""
    by_wrapper: dict[str, dict[str, dict[str, Any]]] = {}
    for goal in wp_json_data:
        fn = str(goal.get("function", ""))
        prop = str(goal.get("property", ""))
        if fn not in wrapper_map:
            continue
        if prop.endswith("pre_unsat"):
            by_wrapper.setdefault(fn, {})["pre"] = goal
        elif prop.endswith("post_unsat"):
            by_wrapper.setdefault(fn, {})["post"] = goal

    findings: list[LibcFinding] = []
    for wname, goals in sorted(by_wrapper.items()):
        meta = wrapper_map[wname]
        pre = goals.get("pre")
        post = goals.get("post")
        pre_valid = pre is not None and str(pre.get("verdict", "")).lower() == "valid"
        post_valid = post is not None and str(post.get("verdict", "")).lower() == "valid"

        def _winning_prover(goal_obj: dict[str, Any] | None) -> str | None:
            if not goal_obj:
                return None
            for p in goal_obj.get("provers", []):
                if p.get("success"):
                    return str(p.get("prover"))
            return None

        if pre_valid:
            prover = _winning_prover(pre)
            bhv = meta["behavior"]
            detail = (
                f"WP proved precondition unsatisfiable (`check pre_unsat: \\false` valid via {prover}) "
                f"for `{meta['func']}` (behavior `{bhv}`)"
            )
            findings.append(
                LibcFinding(
                    kind="wp_pre_unsat",
                    severity="error",
                    header=header,
                    symbol=meta["func"],
                    behavior=bhv,
                    loc=meta["loc"],
                    detail=detail,
                    prover=prover,
                    machdep=machdep,
                )
            )
        elif post_valid:
            prover = _winning_prover(post)
            bhv = meta["behavior"]
            detail = (
                f"WP proved post-call state contradictory (`check post_unsat: \\false` valid via {prover} "
                f"while preconditions were not refuted) for `{meta['func']}` (behavior `{bhv}`)"
            )
            findings.append(
                LibcFinding(
                    kind="wp_post_unsat",
                    severity="error",
                    header=header,
                    symbol=meta["func"],
                    behavior=bhv,
                    loc=meta["loc"],
                    detail=detail,
                    prover=prover,
                    machdep=machdep,
                )
            )
    return findings


def parse_eva_feasibility_output(
    *,
    header: str,
    eva_output: str,
    eva_c_text: str,
    eva_cases: list[dict[str, Any]],
    machdep: str = DEFAULT_MACHDEP,
) -> list[LibcFinding]:
    """Classify Eva `[eva:ensures-false]`, unexpected dead post-calls, and dead reentrant out-pointers."""
    case_by_id = {int(c["case_id"]): c for c in eva_cases}
    line_to_case = _build_line_to_case_map(eva_c_text)

    reached_ids = {int(m.group(1)) for m in _SHOW_REACHED_RE.finditer(eva_output)}
    outptr_matched_ids = {int(m.group(1)) for m in _SHOW_OUTPTR_RE.finditer(eva_output)}

    # Track cases/functions that had an invalid (Red) precondition alarm so we never false-positive
    # on a synthetic argument that simply failed a domain-specific precondition (e.g. open fd / open pipe).
    red_precond_cases: set[int] = set()
    red_precond_funcs: set[str] = set()
    for line in eva_output.splitlines():
        if "invalid" in line.lower() and "precondition" in line.lower():
            m_fn = _EVA_INVALID_PROP_RE.search(line)
            if m_fn:
                red_precond_funcs.add(m_fn.group("fn"))
            m_red = _EVA_RED_PRECOND_RE.search(line)
            if m_red:
                ln = int(m_red.group("line"))
                if ln in line_to_case:
                    red_precond_cases.add(line_to_case[ln])
                if m_red.group("fn"):
                    red_precond_funcs.add(m_red.group("fn"))

    findings: list[LibcFinding] = []
    seen_ensures_false: set[tuple[str, str]] = set()

    eva_lines = eva_output.splitlines()
    for idx, line in enumerate(eva_lines):
        m_ef = _EVA_ENSURES_FALSE_RE.search(line)
        if m_ef:
            # Frama-C often wraps the message onto the next indented line.
            msg_parts = [m_ef.group("msg").strip()]
            if idx + 1 < len(eva_lines) and eva_lines[idx + 1].startswith("  "):
                msg_parts.append(eva_lines[idx + 1].strip())
            full_msg = " ".join(p for p in msg_parts if p)
            file_s = m_ef.group("file")
            ln = int(m_ef.group("line"))
            m_fn = _EVA_FN_NAME_RE.search(full_msg)
            cid = line_to_case.get(ln) if file_s.endswith("eva.c") else None
            meta = case_by_id.get(cid) if cid is not None else None
            if m_fn:
                sym = m_fn.group(1)
                variant = meta["variant"] if meta else "eva"
                loc = f"{file_s}:{ln}"
            elif meta:
                sym = str(meta["func"])
                variant = str(meta["variant"])
                loc = str(meta["loc"])
            else:
                sym = f"line_{ln}"
                variant = "unknown"
                loc = f"{file_s}:{ln}"
            key = (sym, variant)
            if key not in seen_ensures_false:
                seen_ensures_false.add(key)
                findings.append(
                    LibcFinding(
                        kind="eva_ensures_false",
                        severity="error",
                        header=header,
                        symbol=sym,
                        behavior=variant,
                        loc=loc,
                        detail=f"Eva emitted [eva:ensures-false] on `{sym}` ({variant}): {full_msg}",
                        machdep=machdep,
                    )
                )

    for cid, meta in sorted(case_by_id.items()):
        func = str(meta["func"])
        variant = str(meta["variant"])
        loc = str(meta["loc"])
        if cid not in reached_ids:
            if (func, variant) in seen_ensures_false:
                continue
            if cid in red_precond_cases or func in red_precond_funcs:
                continue
            findings.append(
                LibcFinding(
                    kind="eva_post_call_dead",
                    severity="error",
                    header=header,
                    symbol=func,
                    behavior=variant,
                    loc=loc,
                    detail=(
                        f"Eva marked post-call statement unreachable for `{func}` ({variant}) "
                        "despite zero invalid precondition alarms"
                    ),
                    machdep=machdep,
                )
            )
        elif bool(meta.get("has_outptr_match")) and func.endswith("_r") and cid not in outptr_matched_ids:
            findings.append(
                LibcFinding(
                    kind="eva_outptr_never_matches_buf",
                    severity="error",
                    header=header,
                    symbol=func,
                    behavior=variant,
                    loc=loc,
                    detail=(
                        f"Reentrant `{func}` ({variant}) returned normally in Eva, yet `*result == buf` "
                        "was eliminated as dead (check assigns \\from on output pointer)"
                    ),
                    machdep=machdep,
                )
            )

    return findings


def _extract_user_errors(output: str) -> list[tuple[str, str]]:
    errors: list[tuple[str, str]] = []
    for line in _iter_eva_diagnostic_lines(output):
        m = _ANY_USER_ERROR_RE.search(line)
        if m:
            loc = (m.group("loc") or "").strip()
            msg = m.group("msg").strip()
            errors.append((loc, msg))
    return errors


def _extract_invalid_assertions(output: str) -> list[tuple[str, int, str]]:
    hits: list[tuple[str, int, str]] = []
    for line in _iter_eva_diagnostic_lines(output):
        m = _EVA_INVALID_ASSERT_RE.search(line)
        if m:
            hits.append((m.group("file").strip(), int(m.group("line")), m.group("msg").strip()))
    return hits


def parse_eva_builtins_comparison(
    *,
    header: str,
    no_builtins_rc: int,
    no_builtins_output: str,
    with_builtins_rc: int,
    with_builtins_output: str,
    eva_c_text: str,
    eva_cases: list[dict[str, Any]],
    machdep: str = DEFAULT_MACHDEP,
) -> list[LibcFinding]:
    """Compare `-eva-builtins-auto` against `-eva-no-builtins-auto` on the Eva harness.

    Flags:
      - `eva_builtin_crash`: internal/fatal crash or non-zero exit without User Error under builtins.
      - `eva_builtin_error`: new User Error emitted under `-eva-builtins-auto`.
      - `eva_builtin_invalid_assertion`: assertion newly proved Invalid under builtins on a case
        that spec-only (`-eva-no-builtins-auto`) kept reachable.
      - `eva_builtin_dead_post_call`: post-call point reachable under spec-only became dead under
        `-eva-builtins-auto`.
    """
    case_by_id = {int(c["case_id"]): c for c in eva_cases}
    line_to_case = _build_line_to_case_map(eva_c_text)
    findings: list[LibcFinding] = []

    no_user_errors = set(_extract_user_errors(no_builtins_output))
    with_user_errors = _extract_user_errors(with_builtins_output)
    new_user_errors = [err for err in with_user_errors if err not in no_user_errors]

    has_crash_banner = bool(_EVA_CRASH_RE.search(with_builtins_output))
    if has_crash_banner or (with_builtins_rc != 0 and not with_user_errors):
        crash_lines = [ln.strip() for ln in with_builtins_output.splitlines() if _EVA_CRASH_RE.search(ln)]
        if crash_lines:
            excerpt = "; ".join(crash_lines[:2])[:220]
        else:
            tail = [ln.strip() for ln in with_builtins_output.splitlines() if ln.strip()][-3:]
            excerpt = "; ".join(tail)[:220] or f"exit code {with_builtins_rc}"
        findings.append(
            LibcFinding(
                kind="eva_builtin_crash",
                severity="error",
                header=header,
                symbol=header,
                behavior="builtins",
                loc=header,
                detail=f"Eva with -eva-builtins-auto crashed (rc={with_builtins_rc}): {excerpt}",
                machdep=machdep,
            )
        )
        return findings

    seen_uerr: set[tuple[str, str]] = set()
    for err_loc, err_msg in new_user_errors:
        dedup = (err_loc, err_msg)
        if dedup in seen_uerr:
            continue
        seen_uerr.add(dedup)
        sym = header
        if err_loc and ":" in err_loc:
            file_part, line_part = err_loc.rsplit(":", 1)
            if file_part.endswith("eva.c") and line_part.isdigit():
                cid = line_to_case.get(int(line_part))
                meta = case_by_id.get(cid) if cid is not None else None
                if meta is not None:
                    sym = str(meta["func"])
        if sym == header:
            m_fn = _EVA_FN_NAME_RE.search(err_msg)
            if m_fn:
                sym = m_fn.group(1)
        findings.append(
            LibcFinding(
                kind="eva_builtin_error",
                severity="error",
                header=header,
                symbol=sym,
                behavior="builtins",
                loc=err_loc or header,
                detail=f"Eva with -eva-builtins-auto emitted User Error ({err_loc or header}): {err_msg}",
                machdep=machdep,
            )
        )

    if (with_builtins_rc != 0 and new_user_errors) or no_builtins_rc != 0:
        return findings

    no_reached = {int(m.group(1)) for m in _SHOW_REACHED_RE.finditer(no_builtins_output)}
    with_reached = {int(m.group(1)) for m in _SHOW_REACHED_RE.finditer(with_builtins_output)}

    no_invalid_set = set(_extract_invalid_assertions(no_builtins_output))
    no_invalid_cases = {line_to_case[ln] for f, ln, _ in no_invalid_set if f.endswith("eva.c") and ln in line_to_case}
    invalid_assert_cases: set[int] = set()
    seen_invalid: set[tuple[str, int, str]] = set()

    for file_s, ln, msg in _extract_invalid_assertions(with_builtins_output):
        key_tuple = (file_s, ln, msg)
        if key_tuple in no_invalid_set or key_tuple in seen_invalid:
            continue
        cid = line_to_case.get(ln) if file_s.endswith("eva.c") else None
        if cid is not None:
            if cid not in no_reached or cid in no_invalid_cases:
                continue
            meta = case_by_id.get(cid)
            sym = str(meta["func"]) if meta is not None else f"case_{cid}"
            variant = str(meta["variant"]) if meta is not None else "builtins"
            loc = str(meta["loc"]) if meta is not None else f"{file_s}:{ln}"
            invalid_assert_cases.add(cid)
        else:
            m_fn = _EVA_FN_NAME_RE.search(msg)
            sym = m_fn.group(1) if m_fn else header
            variant = "builtins"
            loc = f"{file_s}:{ln}"
        seen_invalid.add(key_tuple)
        findings.append(
            LibcFinding(
                kind="eva_builtin_invalid_assertion",
                severity="error",
                header=header,
                symbol=sym,
                behavior=variant,
                loc=loc,
                detail=(
                    f"Eva with -eva-builtins-auto proved assertion Invalid for `{sym}` ({variant}) "
                    f"while spec-only kept it reachable: {msg}"
                ),
                machdep=machdep,
            )
        )

    for cid in sorted(no_reached - with_reached):
        if cid in invalid_assert_cases:
            continue
        meta = case_by_id.get(cid)
        sym = str(meta["func"]) if meta is not None else f"case_{cid}"
        variant = str(meta["variant"]) if meta is not None else "builtins"
        loc = str(meta["loc"]) if meta is not None else f"eva.c:case_{cid}"
        findings.append(
            LibcFinding(
                kind="eva_builtin_dead_post_call",
                severity="error",
                header=header,
                symbol=sym,
                behavior=variant,
                loc=loc,
                detail=(
                    f"Enabling -eva-builtins-auto marked reachable post-call point dead for `{sym}` ({variant}) "
                    "while spec-only (-eva-no-builtins-auto) reached it"
                ),
                machdep=machdep,
            )
        )

    return findings


def audit_single_header(
    *,
    header: str,
    cmxs: Path,
    checks: set[str],
    wp_provers: str,
    wp_timeout_s: int,
    save_harnesses_dir: Path | None,
    machdep: str = DEFAULT_MACHDEP,
) -> HeaderResult:
    t0 = time.monotonic()
    res = HeaderResult(header=header, machdep=machdep)
    safe_h = header.replace("/", "__").replace(".", "_")
    if machdep != DEFAULT_MACHDEP:
        safe_h = f"{safe_h}__{machdep}"

    with tempfile.TemporaryDirectory(prefix="fc_libc_hdr_") as tmp_s:
        tmp = Path(tmp_s)
        stub_c = tmp / "stub.c"
        meta_json = tmp / "meta.json"
        wp_c = tmp / "wp.c"
        eva_c = tmp / "eva.c"
        _write_text_lf(stub_c, f"#include <{header}>\n")

        env = os.environ.copy()
        env["LIBC_HEADER"] = header
        env["LIBC_META_OUT"] = str(meta_json)
        env["LIBC_WP_OUT"] = str(wp_c)
        env["LIBC_EVA_OUT"] = str(eva_c)

        probe_cmd = [
            "frama-c",
            "-machdep",
            machdep,
            "-no-autoload-plugins",
            "-no-unicode",
            "-keep-unused-functions",
            "all",
            "-keep-unused-types",
            "-load-module",
            str(cmxs),
            str(stub_c),
        ]
        probe_proc = subprocess.run(
            probe_cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30
        )
        if probe_proc.returncode != 0 or not meta_json.exists():
            res.status = "skipped"
            err_lines = [ln.strip() for ln in (probe_proc.stdout + "\n" + probe_proc.stderr).splitlines() if ln.strip()]
            res.reason = "; ".join(err_lines[-4:])[:240]
            res.wall_s = time.monotonic() - t0
            return res

        meta = json.loads(meta_json.read_text(encoding="utf-8"))
        funcs = meta.get("functions", [])
        res.functions_total = len(funcs)
        res.functions_specified = sum(1 for f in funcs if f.get("has_spec"))
        wp_wrappers = meta.get("wp_wrappers", [])
        eva_cases = meta.get("eva_cases", [])
        res.wp_wrappers = len(wp_wrappers)
        res.eva_cases = len(eva_cases)

        # 1. Static AST findings
        if "static" in checks:
            seen_static: set[tuple[str, str, str]] = set()
            for sf in meta.get("static_findings", []):
                kind = str(sf["kind"])
                sym = str(sf["symbol"])
                detail = str(sf["detail"])
                dedup = (kind, sym, detail)
                if dedup in seen_static:
                    continue
                seen_static.add(dedup)
                sev: Severity = "error" if kind in HIGH_CONFIDENCE_KINDS else "advisory"
                res.findings.append(
                    LibcFinding(
                        kind=kind,
                        severity=sev,
                        header=header,
                        symbol=sym,
                        loc=str(sf["loc"]),
                        detail=detail,
                        machdep=machdep,
                    )
                )

        # 2. WP vacuity checks
        if "wp" in checks and wp_wrappers:
            wp_report_json = tmp / "wp_report.json"
            wp_cmd = [
                "frama-c",
                "-machdep",
                machdep,
                "-wp",
                "-wp-cache",
                "none",
                "-wp-prop",
                "pre_unsat,post_unsat",
                "-wp-prover",
                wp_provers,
                "-wp-timeout",
                str(wp_timeout_s),
                "-wp-par",
                "2",
                "-wp-report-json",
                str(wp_report_json),
                str(wp_c),
            ]
            try:
                wp_proc = subprocess.run(
                    wp_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120
                )
            except subprocess.TimeoutExpired:
                res.wp_status = "timeout"
            else:
                wp_log = wp_proc.stdout + "\n" + wp_proc.stderr
                if wp_proc.returncode != 0 or not wp_report_json.exists():
                    # Check if WP rejected a contract directly (e.g. Invalid infinite range in getsockopt).
                    wp_lines = wp_log.splitlines()
                    spec_errs = []
                    for i, ln in enumerate(wp_lines):
                        m_we = _WP_USER_ERROR_RE.search(ln)
                        if m_we and "FRAMAC_SHARE" in m_we.group("loc"):
                            msg = m_we.group("msg").strip()
                            if not msg and i + 1 < len(wp_lines):
                                msg = wp_lines[i + 1].strip()
                            spec_errs.append((m_we.group("loc"), msg))
                    if spec_errs:
                        res.wp_status = "spec_error"
                        for err_loc, err_msg in spec_errs:
                            res.findings.append(
                                LibcFinding(
                                    kind="wp_spec_error",
                                    severity="error",
                                    header=header,
                                    symbol=header,
                                    loc=err_loc,
                                    detail=f"WP rejected share/libc contract at {err_loc}: {err_msg}",
                                    machdep=machdep,
                                )
                            )
                    else:
                        res.wp_status = "parse_error"
                    if save_harnesses_dir is not None:
                        _write_text_lf(save_harnesses_dir / f"err_wp_{safe_h}.c", wp_c.read_text(encoding="utf-8"))
                        _write_text_lf(save_harnesses_dir / f"err_wp_{safe_h}.log", wp_log)
                else:
                    res.wp_status = "ok"
                    wrapper_map = {str(w["wrapper"]): w for w in wp_wrappers}
                    wp_data = json.loads(wp_report_json.read_text(encoding="utf-8"))
                    wp_findings = parse_wp_vacuity_report(
                        header=header, wp_json_data=wp_data, wrapper_map=wrapper_map, machdep=machdep
                    )
                    res.findings.extend(wp_findings)
                    if wp_findings and save_harnesses_dir is not None:
                        _write_text_lf(save_harnesses_dir / f"wp_{safe_h}.c", wp_c.read_text(encoding="utf-8"))

        # 3. Eva feasibility & ensures-false checks
        if "eva" in checks and eva_cases:
            eva_cmd = [
                "frama-c",
                "-machdep",
                machdep,
                "-eva",
                "-eva-warn-key",
                "ensures-false=active",
                "-eva-warn-key",
                "garbled-mix=inactive",
                str(eva_c),
            ]
            try:
                eva_proc = subprocess.run(
                    eva_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90
                )
            except subprocess.TimeoutExpired:
                res.eva_status = "timeout"
            else:
                eva_log = eva_proc.stdout + "\n" + eva_proc.stderr
                eva_lines = eva_log.splitlines()
                eva_spec_errs: list[tuple[str, str]] = []
                for i, ln in enumerate(eva_lines):
                    m_ee = _EVA_USER_ERROR_RE.search(ln)
                    if m_ee and "FRAMAC_SHARE" in m_ee.group("loc"):
                        msg = m_ee.group("msg").strip()
                        if not msg and i + 1 < len(eva_lines):
                            msg = eva_lines[i + 1].strip()
                        eva_spec_errs.append((m_ee.group("loc"), msg))
                if eva_spec_errs:
                    for err_loc, err_msg in eva_spec_errs:
                        res.findings.append(
                            LibcFinding(
                                kind="eva_spec_error",
                                severity="error",
                                header=header,
                                symbol=err_loc.split("/")[-1],
                                loc=err_loc,
                                detail=f"Eva User Error on share/libc contract at {err_loc}: {err_msg}",
                                machdep=machdep,
                            )
                        )
                if eva_proc.returncode != 0 and not eva_spec_errs:
                    res.eva_status = "parse_error"
                    if save_harnesses_dir is not None:
                        _write_text_lf(save_harnesses_dir / f"err_eva_{safe_h}.c", eva_c.read_text(encoding="utf-8"))
                        _write_text_lf(save_harnesses_dir / f"err_eva_{safe_h}.log", eva_log)
                else:
                    res.eva_status = "spec_error" if eva_spec_errs else "ok"
                    eva_c_text = eva_c.read_text(encoding="utf-8")
                    eva_findings = parse_eva_feasibility_output(
                        header=header, eva_output=eva_log, eva_c_text=eva_c_text, eva_cases=eva_cases, machdep=machdep
                    )
                    res.findings.extend(eva_findings)
                    if (eva_findings or eva_spec_errs) and save_harnesses_dir is not None:
                        _write_text_lf(save_harnesses_dir / f"eva_{safe_h}.c", eva_c_text)

        # 4. Eva builtins consistency checks (-eva-builtins-auto vs -eva-no-builtins-auto)
        if "builtins" in checks and header in BUILTIN_BACKED_HEADERS and eva_cases:
            base_eva_cmd = [
                "frama-c",
                "-machdep",
                machdep,
                "-eva",
                "-eva-warn-key",
                "ensures-false=active",
                "-eva-warn-key",
                "garbled-mix=inactive",
            ]
            no_b_cmd = [*base_eva_cmd, "-eva-no-builtins-auto", str(eva_c)]
            with_b_cmd = [*base_eva_cmd, "-eva-builtins-auto", str(eva_c)]
            try:
                no_b_proc = subprocess.run(
                    no_b_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90
                )
                with_b_proc = subprocess.run(
                    with_b_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90
                )
            except subprocess.TimeoutExpired:
                res.builtins_status = "timeout"
            else:
                no_b_log = no_b_proc.stdout + "\n" + no_b_proc.stderr
                with_b_log = with_b_proc.stdout + "\n" + with_b_proc.stderr
                eva_c_text = eva_c.read_text(encoding="utf-8")
                builtins_findings = parse_eva_builtins_comparison(
                    header=header,
                    no_builtins_rc=no_b_proc.returncode,
                    no_builtins_output=no_b_log,
                    with_builtins_rc=with_b_proc.returncode,
                    with_builtins_output=with_b_log,
                    eva_c_text=eva_c_text,
                    eva_cases=eva_cases,
                    machdep=machdep,
                )
                res.findings.extend(builtins_findings)
                finding_kinds = {f.kind for f in builtins_findings}
                if "eva_builtin_crash" in finding_kinds:
                    res.builtins_status = "crash"
                elif "eva_builtin_error" in finding_kinds:
                    res.builtins_status = "error"
                elif no_b_proc.returncode != 0:
                    res.builtins_status = "baseline_error"
                elif builtins_findings:
                    res.builtins_status = "regression"
                else:
                    res.builtins_status = "ok"
                if (builtins_findings or no_b_proc.returncode != 0) and save_harnesses_dir is not None:
                    _write_text_lf(save_harnesses_dir / f"builtins_{safe_h}.c", eva_c_text)
                    _write_text_lf(save_harnesses_dir / f"builtins_no_{safe_h}.log", no_b_log)
                    _write_text_lf(save_harnesses_dir / f"builtins_with_{safe_h}.log", with_b_log)

    res.wall_s = time.monotonic() - t0
    return res


def finalize_report(
    header_results: list[HeaderResult],
    *,
    frama_c_version: str,
    checks: list[str],
    wp_provers: str,
    wp_timeout_s: int,
    wall_s: float,
    allowlist: set[str],
    machdeps: list[str] | None = None,
) -> LibcAuditReport:
    resolved_machdeps: list[str] = []
    if machdeps:
        resolved_machdeps = list(machdeps)
    else:
        seen_md: set[str] = set()
        for hr in header_results:
            if hr.machdep not in seen_md:
                seen_md.add(hr.machdep)
                resolved_machdeps.append(hr.machdep)
        if not resolved_machdeps:
            resolved_machdeps = [DEFAULT_MACHDEP]

    report = LibcAuditReport(
        frama_c_version=frama_c_version,
        checks=checks,
        machdeps=resolved_machdeps,
        wp_provers=wp_provers,
        wp_timeout_s=wp_timeout_s,
        wall_s=wall_s,
    )
    matched_entries: set[str] = set()
    for hr in sorted(header_results, key=lambda r: (r.machdep, r.header)):
        report.headers.append(hr)
        report.headers_scanned += 1
        if hr.status == "ok":
            report.headers_ok += 1
        elif hr.status == "skipped":
            report.headers_skipped += 1
        else:
            report.headers_error += 1
        report.functions_total += hr.functions_total
        report.functions_specified += hr.functions_specified
        report.wp_wrappers_total += hr.wp_wrappers
        report.eva_cases_total += hr.eva_cases

        for f in hr.findings:
            hits = matched_allowlist_entries(f, allowlist)
            matched_entries.update(hits)
            al = bool(hits)
            ff = LibcFinding(
                kind=f.kind,
                severity=f.severity,
                header=f.header,
                symbol=f.symbol,
                loc=f.loc,
                detail=f.detail,
                behavior=f.behavior,
                prover=f.prover,
                allowlisted=al,
                machdep=f.machdep,
            )
            report.findings.append(ff)
            if ff.severity == "error":
                if al:
                    report.allowlisted_errors += 1
                else:
                    report.unexpected_errors += 1
            else:
                report.advisory_findings += 1

    report.stale_allowlist = sorted(allowlist - matched_entries)
    report.findings.sort(
        key=lambda f: (0 if f.severity == "error" else 1, f.allowlisted, f.kind, f.machdep, f.header, f.symbol)
    )
    return report


def render_summary_markdown(report: LibcAuditReport, *, fail_on_stale_allowlist: bool = False) -> str:
    stale_failed = fail_on_stale_allowlist and bool(report.stale_allowlist)
    verdict = "PASS" if (report.unexpected_errors == 0 and report.headers_error == 0 and not stale_failed) else "FAIL"
    multi_machdep = len(report.machdeps) > 1 or any(h.machdep != DEFAULT_MACHDEP for h in report.headers)
    lines = [
        f"# Frama-C `share/libc` Vacuity & Contract-Consistency Report ({verdict})",
        "",
        f"- **Tool:** `{report.tool}`",
        f"- **Frama-C:** `{report.frama_c_version}`",
        f"- **Machdeps:** `{','.join(report.machdeps)}`",
        f"- **Checks / WP provers:** `{','.join(report.checks)}` / `{report.wp_provers}` (`{report.wp_timeout_s}s` timeout)",
        f"- **Wall time:** `{report.wall_s:.2f}s`",
        f"- **Coverage:** `{report.headers_ok}/{report.headers_scanned}` headers audited (`{report.headers_skipped}` skipped), "
        f"`{report.functions_specified}/{report.functions_total}` functions specified, "
        f"`{report.wp_wrappers_total}` WP vacuity wrappers, `{report.eva_cases_total}` Eva call cases",
        f"- **Findings:** `{report.unexpected_errors}` unexpected soundness/consistency errors, "
        f"`{report.allowlisted_errors}` allowlisted errors, `{report.advisory_findings}` advisory findings, "
        f"`{len(report.stale_allowlist)}` stale allowlist entries",
        "",
    ]

    err_findings = [f for f in report.findings if f.severity == "error"]
    if err_findings:
        show_md_col = multi_machdep or any(f.machdep != DEFAULT_MACHDEP for f in err_findings)
        lines.append("## High-Confidence Soundness & Consistency Findings")
        lines.append("")
        if show_md_col:
            lines.extend(
                [
                    "| Kind | Machdep | Header | Symbol | Behavior/Variant | Allowlisted | Detail |",
                    "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
                ]
            )
            for f in err_findings:
                al = "yes" if f.allowlisted else "no"
                det = f.detail[:130].replace("|", "/")
                lines.append(
                    f"| `{f.kind}` | `{f.machdep}` | `{f.header}` | `{f.symbol}` | `{f.behavior}` | {al} | {det} |"
                )
        else:
            lines.extend(
                [
                    "| Kind | Header | Symbol | Behavior/Variant | Allowlisted | Detail |",
                    "| :--- | :--- | :--- | :--- | :---: | :--- |",
                ]
            )
            for f in err_findings:
                al = "yes" if f.allowlisted else "no"
                det = f.detail[:130].replace("|", "/")
                lines.append(f"| `{f.kind}` | `{f.header}` | `{f.symbol}` | `{f.behavior}` | {al} | {det} |")
        lines.append("")

    if report.stale_allowlist:
        lines.extend(
            [
                "## Stale Allowlist Entries",
                "",
                "The following allowlist entries had 0 hits in this run (prune if fixed upstream):",
                "",
            ]
        )
        for entry in report.stale_allowlist:
            lines.append(f"- `{entry}`")
        lines.append("")

    adv_by_kind: dict[str, list[LibcFinding]] = {}
    for f in report.findings:
        if f.severity == "advisory":
            adv_by_kind.setdefault(f.kind, []).append(f)
    if adv_by_kind:
        lines.extend(
            [
                "## Advisory Contract Hygiene Summary",
                "",
                "| Kind | Count | Sample Symbols |",
                "| :--- | ---: | :--- |",
            ]
        )
        for kind, items in sorted(adv_by_kind.items()):
            samples = ", ".join(sorted({f"`{x.header}:{x.symbol}`" for x in items})[:10])
            lines.append(f"| `{kind}` | {len(items)} | {samples} |")
        lines.append("")

    parse_issues = [
        h
        for h in report.headers
        if h.wp_status == "parse_error"
        or h.eva_status == "parse_error"
        or h.builtins_status in {"baseline_error", "crash", "timeout"}
    ]
    if parse_issues:
        lines.append("## Harness Parse Diagnostics")
        lines.append("")
        if multi_machdep:
            lines.extend(
                [
                    "| Machdep | Header | WP Status | Eva Status | Builtins Status |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                ]
            )
            for h in parse_issues:
                lines.append(
                    f"| `{h.machdep}` | `{h.header}` | `{h.wp_status}` | `{h.eva_status}` | `{h.builtins_status}` |"
                )
        else:
            lines.extend(
                [
                    "| Header | WP Status | Eva Status | Builtins Status |",
                    "| :--- | :--- | :--- | :--- |",
                ]
            )
            for h in parse_issues:
                lines.append(f"| `{h.header}` | `{h.wp_status}` | `{h.eva_status}` | `{h.builtins_status}` |")
        lines.append("")

    return "\n".join(lines) + "\n"


def write_report_artifacts(report: LibcAuditReport, out_dir: Path, *, fail_on_stale_allowlist: bool = False) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_text_lf(out_dir / "report.json", json.dumps(report.to_dict(), indent=2) + "\n")
    _write_text_lf(
        out_dir / "summary.md",
        render_summary_markdown(report, fail_on_stale_allowlist=fail_on_stale_allowlist),
    )
    if report.findings:
        _write_text_lf(
            out_dir / "findings.jsonl",
            "\n".join(json.dumps(f.to_dict()) for f in report.findings) + "\n",
        )


def run_local(args: argparse.Namespace) -> int:
    t0 = time.monotonic()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    harnesses_dir = out_dir / "harnesses" if args.save_harnesses else None

    checks = parse_checks(args.checks)
    check_set = set(checks)
    machdeps = parse_machdeps(args.machdeps)
    allowlist = load_allowlist(Path(args.allowlist).resolve() if args.allowlist else None)
    fc_version = _frama_c_version_local()

    if args.headers.strip().lower() == "all":
        headers = discover_public_libc_headers()
    else:
        headers = [h.strip() for h in args.headers.split(",") if h.strip()]

    plan = build_audit_plan(headers, machdeps)

    header_results: list[HeaderResult] = []
    with tempfile.TemporaryDirectory(prefix="fc_libc_probe_") as tmp_s:
        cmxs = compile_libc_probe_local(Path(args.probe_ml).resolve(), Path(tmp_s))
        workers = max(1, int(args.workers))
        if workers == 1 or len(plan) <= 1:
            for machdep, hdr in plan:
                header_results.append(
                    audit_single_header(
                        header=hdr,
                        cmxs=cmxs,
                        checks=check_set,
                        wp_provers=args.wp_provers,
                        wp_timeout_s=args.wp_timeout,
                        save_harnesses_dir=harnesses_dir,
                        machdep=machdep,
                    )
                )
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [
                    pool.submit(
                        audit_single_header,
                        header=hdr,
                        cmxs=cmxs,
                        checks=check_set,
                        wp_provers=args.wp_provers,
                        wp_timeout_s=args.wp_timeout,
                        save_harnesses_dir=harnesses_dir,
                        machdep=machdep,
                    )
                    for machdep, hdr in plan
                ]
                for fut in as_completed(futs):
                    header_results.append(fut.result())

    fail_on_stale = bool(args.fail_on_stale_allowlist)
    report = finalize_report(
        header_results,
        frama_c_version=fc_version,
        checks=checks,
        machdeps=machdeps,
        wp_provers=args.wp_provers,
        wp_timeout_s=args.wp_timeout,
        wall_s=time.monotonic() - t0,
        allowlist=allowlist,
    )
    write_report_artifacts(report, out_dir, fail_on_stale_allowlist=fail_on_stale)
    print(render_summary_markdown(report, fail_on_stale_allowlist=fail_on_stale))

    if report.headers_error > 0:
        return 2
    if report.unexpected_errors > 0:
        return 1
    if args.strict_advisory and report.advisory_findings > 0:
        return 1
    if fail_on_stale and report.stale_allowlist:
        return 1
    return 0


def build_docker_command(args: argparse.Namespace) -> list[str]:
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    proto_mount = PROTOTYPE_ROOT.resolve().as_posix()
    out_mount = out_dir.as_posix()

    cmd = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "-v",
        f"{proto_mount}:/soundness-ci:ro",
        "-v",
        f"{out_mount}:/out",
    ]
    inner_args = [
        "PYTHONPATH=/soundness-ci/src",
        "python3",
        "-m",
        "soundness_ci.libc_audit",
        "--mode",
        "local",
        "--probe-ml",
        "/soundness-ci/ocaml/libc_probe.ml",
        "--out",
        "/out",
        "--headers",
        args.headers,
        "--checks",
        args.checks,
        "--machdeps",
        args.machdeps,
        "--wp-provers",
        args.wp_provers,
        "--wp-timeout",
        str(args.wp_timeout),
        "--workers",
        str(args.workers),
    ]
    if args.save_harnesses:
        inner_args.append("--save-harnesses")
    if args.strict_advisory:
        inner_args.append("--strict-advisory")
    if args.fail_on_stale_allowlist:
        inner_args.append("--fail-on-stale-allowlist")
    if args.allowlist:
        allow_path = Path(args.allowlist).resolve()
        cmd.extend(["-v", f"{allow_path.as_posix()}:/libc_allowlist.json:ro"])
        inner_args.extend(["--allowlist", "/libc_allowlist.json"])

    cmd.extend([args.image, " ".join(inner_args)])
    return cmd


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Prototype 2: Automated Frama-C share/libc vacuity and contract-consistency scanner.",
    )
    p.add_argument("--mode", choices=["auto", "local", "container"], default="auto")
    p.add_argument("--image", default="framac-analysis:latest", help="Docker image for --mode container")
    p.add_argument("--probe-ml", default=str(LIBC_PROBE_SRC), help="Path to libc_probe.ml")
    p.add_argument("--out", required=True, help="Output directory for report.json, summary.md, findings.jsonl")
    p.add_argument("--headers", default="all", help="Comma-separated header list (e.g. stdio.h,signal.h) or 'all'")
    p.add_argument("--checks", default="static,wp,eva", help="Comma-separated checks: static,wp,eva,builtins")
    p.add_argument(
        "--machdeps",
        default=DEFAULT_MACHDEP,
        help="Comma-separated Frama-C machdeps (e.g. gcc_x86_64,gcc_x86_32,ppc_32)",
    )
    p.add_argument("--wp-provers", default="qed,z3", help="WP prover list for vacuity checks")
    p.add_argument("--wp-timeout", type=int, default=1, help="Per-goal WP timeout in seconds")
    p.add_argument("--workers", type=int, default=4, help="Parallel header workers")
    p.add_argument("--allowlist", default=None, help="Optional JSON allowlist of known open upstream findings")
    p.add_argument(
        "--fail-on-stale-allowlist",
        action="store_true",
        help="Exit 1 if any allowlist entry had 0 hits during this run",
    )
    p.add_argument(
        "--save-harnesses", action="store_true", help="Save generated WP/Eva C harnesses for findings/errors"
    )
    p.add_argument("--strict-advisory", action="store_true", help="Also exit 1 on advisory findings")
    p.add_argument("--dry-run", action="store_true", help="Print planned command without executing")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        checks = parse_checks(args.checks)
        machdeps = parse_machdeps(args.machdeps)
    except ValueError as exc:
        parser.error(str(exc))

    mode: RunMode = args.mode
    if mode == "auto":
        mode = "local" if os.path.exists("/home/opam/.opam") else "container"

    if mode == "container":
        cmd = build_docker_command(args)
        if args.dry_run:
            print(" ".join(cmd))
            return 0
        proc = subprocess.run(cmd, check=False)
        return proc.returncode

    if args.dry_run:
        print(
            f"[dry-run local] out={args.out} headers={args.headers} checks={','.join(checks)} "
            f"machdeps={','.join(machdeps)} fail_on_stale_allowlist={args.fail_on_stale_allowlist}"
        )
        return 0
    return run_local(args)


if __name__ == "__main__":
    raise SystemExit(main())
