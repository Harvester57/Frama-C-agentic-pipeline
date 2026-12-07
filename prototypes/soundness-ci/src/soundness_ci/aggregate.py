"""Cross-tool and cross-shard aggregator for Soundness CI reports.

Recursively discovers `report.json` files produced by all five Soundness CI tools:
  - `transfer_function_smt` (Prototype 1a: kernel transfer-function SMT verifier/fuzzer)
  - `domain_api_probe` (Prototype 1b: OCaml kernel & Eva domain API property probe)
  - `share_libc_audit` (Prototype 2: share/libc vacuity, consistency & builtins scanner)
  - `diff_fuzz` (Prototype 3: cross-oracle differential C11/ACSL fuzzer)
  - `repro_gate` (Prototype 4: upstream reproducer & patch-queue regression gate)

Deduplicates findings across shards, sums check counts, timeouts, errors, and stale-allowlist
entries, and emits `<out_dir>/aggregate_report.json` and `<out_dir>/summary.md` with exit code 0.
"""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

KNOWN_TOOLS: tuple[str, ...] = (
    "repro_gate",
    "domain_api_probe",
    "transfer_function_smt",
    "share_libc_audit",
    "diff_fuzz",
)


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_int(mapping: dict[str, Any], *keys: str, default: int = 0) -> int:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            try:
                return int(mapping[key])
            except TypeError, ValueError:
                continue
    return default


def _as_float(mapping: dict[str, Any], *keys: str, default: float = 0.0) -> float:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            try:
                return float(mapping[key])
            except TypeError, ValueError:
                continue
    return default


def detect_tool(data: dict[str, Any]) -> str | None:
    """Identify which Soundness CI tool produced `data`."""
    raw_tool = data.get("tool")
    if isinstance(raw_tool, str) and raw_tool.strip():
        return raw_tool.strip()
    if "totals" in data and "counterexamples" in data and "solver" in data:
        return "transfer_function_smt"
    if "headers_scanned" in data and "findings" in data:
        return "share_libc_audit"
    if "cases_generated" in data and "by_oracle" in data:
        return "diff_fuzz"
    if "scope" in data and any(
        k in data for k in ("regressed", "sentinel_fixed_upstream", "cases", "results", "totals")
    ):
        return "repro_gate"
    if any(k in data for k in ("groups", "groups_requested", "probe_ml")) and (
        "findings" in data or "violations" in data or "totals" in data
    ):
        return "domain_api_probe"
    return None


@dataclass(frozen=True)
class NormalizedFinding:
    tool: str
    kind: str
    key: str
    allowlisted: bool
    sample_id: str
    detail: str
    source: str
    witness: str | None = None
    artifact_path: str | None = None
    occurrences: int = 1


@dataclass
class DeduplicatedFinding:
    tool: str
    kind: str
    key: str
    allowlisted: bool
    sample_id: str
    detail: str
    occurrences: int = 0
    shards: list[str] = field(default_factory=list)
    witness: str | None = None
    artifact_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "kind": self.kind,
            "key": self.key,
            "allowlisted": self.allowlisted,
            "sample_id": self.sample_id,
            "occurrences": self.occurrences,
            "shards": self.shards,
            "detail": self.detail,
            "witness": self.witness,
            "artifact_path": self.artifact_path,
        }


@dataclass
class NormalizedReport:
    path: str
    label: str
    tool: str
    frama_c_version: str = ""
    checks: int = 0
    passed: int = 0
    unexpected_findings: int = 0
    allowlisted_findings: int = 0
    advisory_findings: int = 0
    timeouts: int = 0
    unknown: int = 0
    errors: int = 0
    wall_s: float = 0.0
    stale_allowlist: list[str] = field(default_factory=list)
    findings: list[NormalizedFinding] = field(default_factory=list)
    sentinel_fixed: list[dict[str, Any]] = field(default_factory=list)

    @property
    def status(self) -> str:
        return "FAIL" if (self.unexpected_findings > 0 or self.errors > 0) else "PASS"

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "label": self.label,
            "tool": self.tool,
            "frama_c_version": self.frama_c_version,
            "status": self.status,
            "checks": self.checks,
            "passed": self.passed,
            "unexpected_findings": self.unexpected_findings,
            "allowlisted_findings": self.allowlisted_findings,
            "advisory_findings": self.advisory_findings,
            "timeouts": self.timeouts,
            "unknown": self.unknown,
            "errors": self.errors,
            "stale_allowlist_count": len(self.stale_allowlist),
            "wall_s": round(self.wall_s, 3),
        }


@dataclass
class ToolAggregate:
    tool: str
    reports: int = 0
    checks: int = 0
    passed: int = 0
    unexpected_findings: int = 0
    allowlisted_findings: int = 0
    advisory_findings: int = 0
    timeouts: int = 0
    unknown: int = 0
    errors: int = 0
    wall_s: float = 0.0
    stale_allowlist: list[str] = field(default_factory=list)

    @property
    def status(self) -> str:
        return "FAIL" if (self.unexpected_findings > 0 or self.errors > 0) else "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "reports": self.reports,
            "checks": self.checks,
            "passed": self.passed,
            "unexpected_findings": self.unexpected_findings,
            "allowlisted_findings": self.allowlisted_findings,
            "advisory_findings": self.advisory_findings,
            "timeouts": self.timeouts,
            "unknown": self.unknown,
            "errors": self.errors,
            "stale_allowlist": self.stale_allowlist,
            "wall_s": round(self.wall_s, 3),
        }


@dataclass
class AggregateReport:
    schema_version: int = 1
    title: str = "Soundness CI Aggregate Report"
    reports_found: int = 0
    tools_present: list[str] = field(default_factory=list)
    checks: int = 0
    passed: int = 0
    unexpected_findings: int = 0
    allowlisted_findings: int = 0
    advisory_findings: int = 0
    timeouts: int = 0
    unknown: int = 0
    errors: int = 0
    wall_s: float = 0.0
    by_tool: dict[str, ToolAggregate] = field(default_factory=dict)
    findings: list[DeduplicatedFinding] = field(default_factory=list)
    stale_allowlist: list[dict[str, str]] = field(default_factory=list)
    sentinel_fixed: list[dict[str, Any]] = field(default_factory=list)
    reports: list[NormalizedReport] = field(default_factory=list)
    skipped_files: list[dict[str, str]] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.unexpected_findings > 0 or self.errors > 0:
            return "FAIL"
        return "PASS"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": "soundness_ci_aggregate",
            "title": self.title,
            "verdict": self.verdict,
            "totals": {
                "reports_found": self.reports_found,
                "tools_present": self.tools_present,
                "checks": self.checks,
                "passed": self.passed,
                "unexpected_findings": self.unexpected_findings,
                "allowlisted_findings": self.allowlisted_findings,
                "advisory_findings": self.advisory_findings,
                "timeouts": self.timeouts,
                "unknown": self.unknown,
                "errors": self.errors,
                "stale_allowlist": len(self.stale_allowlist),
                "unique_unexpected_findings": sum(1 for f in self.findings if not f.allowlisted),
                "unique_allowlisted_findings": sum(1 for f in self.findings if f.allowlisted),
                "sentinel_fixed_upstream": len(self.sentinel_fixed),
                "wall_s": round(self.wall_s, 3),
            },
            "by_tool": {name: agg.to_dict() for name, agg in self.by_tool.items()},
            "findings": [f.to_dict() for f in self.findings],
            "stale_allowlist": self.stale_allowlist,
            "sentinel_fixed": self.sentinel_fixed,
            "reports": [r.to_summary_dict() for r in self.reports],
            "skipped_files": self.skipped_files,
        }


def discover_report_files(inputs: list[Path]) -> list[Path]:
    """Recursively find all `report.json` files across input directories or explicit file paths."""
    found: list[Path] = []
    seen: set[Path] = set()
    for raw_path in inputs:
        if not raw_path.exists():
            continue
        if raw_path.is_file():
            resolved = raw_path.resolve()
            if resolved not in seen and resolved.name != "aggregate_report.json":
                seen.add(resolved)
                found.append(resolved)
            continue
        for candidate in sorted(raw_path.rglob("report.json")):
            if not candidate.is_file():
                continue
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                found.append(resolved)
    return sorted(found, key=lambda p: p.as_posix())


def _report_label(path: Path) -> str:
    parent = path.parent.name
    return parent if parent else path.name


def _normalize_transfer_function_smt(data: dict[str, Any], path: Path, label: str) -> NormalizedReport:
    totals = _as_dict(data.get("totals"))
    by_op = _as_dict(data.get("by_op"))
    findings: list[NormalizedFinding] = []
    grouped_seen: set[tuple[str, str, bool]] = set()
    for ce in _as_list(data.get("counterexamples")):
        if not isinstance(ce, dict):
            continue
        op = str(ce.get("op", "unknown"))
        domain = str(ce.get("domain", ""))
        logic = str(ce.get("logic", ""))
        kind = "crash" if logic == "CRASH" else "smt_unsound"
        key = f"{domain}:{op}:{kind}" if domain else f"{op}:{kind}"
        allowlisted = bool(ce.get("allowlisted", False))
        # Record per-op hit count once per report when by_op stats are available; otherwise count each row.
        dedup_sig = (key, kind, allowlisted)
        if dedup_sig in grouped_seen:
            continue
        grouped_seen.add(dedup_sig)
        raw_op_stat = by_op.get(op)
        op_stat = raw_op_stat if isinstance(raw_op_stat, dict) else None
        if op_stat is not None:
            occ = _as_int(op_stat, "unsound_allowlisted" if allowlisted else "unsound", default=1) or 1
        else:
            occ = 1
        findings.append(
            NormalizedFinding(
                tool="transfer_function_smt",
                kind=kind,
                key=key,
                allowlisted=allowlisted,
                sample_id=str(ce.get("id", op)),
                detail=str(ce.get("pretty") or ce.get("detail") or ""),
                source=label,
                witness=str(ce["witness"]) if ce.get("witness") else None,
                artifact_path=str(ce["smt2_path"]) if ce.get("smt2_path") else None,
                occurrences=occ,
            )
        )

    return NormalizedReport(
        path=path.as_posix(),
        label=label,
        tool="transfer_function_smt",
        frama_c_version=str(data.get("frama_c_version", "")),
        checks=_as_int(totals, "total"),
        passed=_as_int(totals, "sound"),
        unexpected_findings=_as_int(totals, "unsound"),
        allowlisted_findings=_as_int(totals, "unsound_allowlisted"),
        timeouts=_as_int(totals, "timeout"),
        unknown=_as_int(totals, "unknown"),
        errors=_as_int(totals, "error"),
        wall_s=_as_float(data, "wall_s"),
        stale_allowlist=[str(x) for x in (data.get("stale_allowlist") or [])],
        findings=findings,
    )


def _normalize_domain_api_probe(data: dict[str, Any], path: Path, label: str) -> NormalizedReport:
    totals = _as_dict(data.get("totals"))
    src = totals if totals else data
    checks = _as_int(src, "total", "checked", "cases_total", "checks_total") or _as_int(
        data, "total", "checked", "cases_total", "checks_total"
    )
    passed = _as_int(src, "ok", "passed") or _as_int(data, "ok", "passed")

    if "unexpected" in src or "unexpected_findings" in src:
        unexpected = _as_int(src, "unexpected", "unexpected_findings")
    elif "unexpected_violations" in src or "unexpected_crashes" in src:
        unexpected = _as_int(src, "unexpected_violations") + _as_int(src, "unexpected_crashes")
    elif "violations" in src or "crashes" in src:
        unexpected = _as_int(src, "violations") + _as_int(src, "crashes")
    else:
        unexpected = _as_int(data, "unexpected_findings", "unexpected")

    if "allowlisted" in src or "allowlisted_findings" in src:
        allowlisted = _as_int(src, "allowlisted", "allowlisted_findings")
    elif "allowlisted_violations" in src or "allowlisted_crashes" in src:
        allowlisted = _as_int(src, "allowlisted_violations") + _as_int(src, "allowlisted_crashes")
    else:
        allowlisted = _as_int(data, "allowlisted_findings", "allowlisted")

    timeouts = _as_int(src, "timeout", "timeouts")
    errors = _as_int(src, "error", "errors")

    raw_findings = _as_list(data.get("findings")) or _as_list(data.get("violations"))

    findings: list[NormalizedFinding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", "violation"))
        if status == "ok":
            continue
        group = str(item.get("group", ""))
        op = str(item.get("op", ""))
        check = str(item.get("check", ""))
        key = str(item.get("key") or ":".join(p for p in (group, op, check, status) if p) or "api_probe_finding")
        findings.append(
            NormalizedFinding(
                tool="domain_api_probe",
                kind=status,
                key=key,
                allowlisted=bool(item.get("allowlisted", False)),
                sample_id=str(item.get("id") or key),
                detail=str(item.get("detail", "")),
                source=label,
                witness=str(item["witness"]) if item.get("witness") else None,
            )
        )

    return NormalizedReport(
        path=path.as_posix(),
        label=label,
        tool="domain_api_probe",
        frama_c_version=str(data.get("frama_c_version", "")),
        checks=checks,
        passed=passed,
        unexpected_findings=unexpected,
        allowlisted_findings=allowlisted,
        timeouts=timeouts,
        errors=errors,
        wall_s=_as_float(data, "wall_s"),
        stale_allowlist=[str(x) for x in (data.get("stale_allowlist") or [])],
        findings=findings,
    )


def _normalize_share_libc_audit(data: dict[str, Any], path: Path, label: str) -> NormalizedReport:
    headers_scanned = _as_int(data, "headers_scanned")
    wp_wrappers = _as_int(data, "wp_wrappers_total")
    eva_cases = _as_int(data, "eva_cases_total")
    checks = _as_int(data, "checks_total") or (headers_scanned + wp_wrappers + eva_cases)

    timeouts = _as_int(data, "timeouts", default=-1)
    if timeouts < 0:
        timeouts = 0
        for hdr in data.get("headers", []) or []:
            if not isinstance(hdr, dict):
                continue
            for status_key in ("wp_status", "eva_status", "builtins_status"):
                if hdr.get(status_key) == "timeout":
                    timeouts += 1

    findings: list[NormalizedFinding] = []
    for item in data.get("findings", []) or []:
        if not isinstance(item, dict):
            continue
        if str(item.get("severity", "error")) == "advisory":
            continue
        kind = str(item.get("kind", "libc_error"))
        header = str(item.get("header", ""))
        symbol = str(item.get("symbol", ""))
        machdep = str(item.get("machdep", ""))
        base_key = str(item.get("key") or f"{kind}:{header}:{symbol}")
        key = f"{machdep}:{base_key}" if machdep and not base_key.startswith(f"{machdep}:") else base_key
        findings.append(
            NormalizedFinding(
                tool="share_libc_audit",
                kind=kind,
                key=key,
                allowlisted=bool(item.get("allowlisted", False)),
                sample_id=f"{header}:{symbol}" if header else symbol or key,
                detail=str(item.get("detail", "")),
                source=label,
                artifact_path=str(item["loc"]) if item.get("loc") else None,
            )
        )

    return NormalizedReport(
        path=path.as_posix(),
        label=label,
        tool="share_libc_audit",
        frama_c_version=str(data.get("frama_c_version", "")),
        checks=checks,
        passed=_as_int(data, "headers_ok"),
        unexpected_findings=_as_int(data, "unexpected_errors"),
        allowlisted_findings=_as_int(data, "allowlisted_errors"),
        advisory_findings=_as_int(data, "advisory_findings"),
        timeouts=timeouts,
        errors=_as_int(data, "headers_error"),
        wall_s=_as_float(data, "wall_s"),
        stale_allowlist=[str(x) for x in (data.get("stale_allowlist") or [])],
        findings=findings,
    )


def _normalize_diff_fuzz(data: dict[str, Any], path: Path, label: str) -> NormalizedReport:
    checks = _as_int(data, "cases_checked") or _as_int(data, "cases_generated")
    unexpected = _as_int(data, "unexpected_disagreements")
    allowlisted = _as_int(data, "allowlisted_disagreements")
    errors = _as_int(data, "oracle_errors")
    by_oracle = _as_dict(data.get("by_oracle"))
    timeouts = sum((_as_int(v, "timeout") for v in by_oracle.values() if isinstance(v, dict)), 0)
    passed = max(0, checks - unexpected - allowlisted - errors)

    findings: list[NormalizedFinding] = []
    for item in data.get("findings", []) or []:
        if not isinstance(item, dict):
            continue
        oracle = str(item.get("oracle", ""))
        submode = str(item.get("submode", ""))
        kind = str(item.get("kind", "disagreement"))
        family = str(item.get("family", ""))
        base_key = str(item.get("key") or f"{oracle}:{kind}:{family}")
        key = f"{base_key}[{submode}]" if submode and submode not in base_key else base_key
        findings.append(
            NormalizedFinding(
                tool="diff_fuzz",
                kind=f"{oracle}:{kind}" if oracle else kind,
                key=key,
                allowlisted=bool(item.get("allowlisted", False)),
                sample_id=str(item.get("case_id", key)),
                detail=str(item.get("detail", "")),
                source=label,
                artifact_path=str(item["reproducer_path"]) if item.get("reproducer_path") else None,
            )
        )

    return NormalizedReport(
        path=path.as_posix(),
        label=label,
        tool="diff_fuzz",
        frama_c_version=str(data.get("frama_c_version", "")),
        checks=checks,
        passed=passed,
        unexpected_findings=unexpected,
        allowlisted_findings=allowlisted,
        timeouts=timeouts,
        errors=errors,
        wall_s=_as_float(data, "wall_s"),
        stale_allowlist=[str(x) for x in (data.get("stale_allowlist") or [])],
        findings=findings,
    )


def _normalize_repro_gate(data: dict[str, Any], path: Path, label: str) -> NormalizedReport:
    totals = _as_dict(data.get("totals"))
    src = totals if totals else data
    raw_cases = _as_list(data.get("cases")) or _as_list(data.get("results"))

    checks = _as_int(src, "total", "cases_total", "checked") or len(raw_cases)
    passed = _as_int(src, "passed")
    regressed = _as_int(src, "regressed")
    applied_timeout = _as_int(src, "applied_timeout")
    sentinel_still = _as_int(src, "sentinel_still_repro")
    sentinel_timeout = _as_int(src, "sentinel_timeout")
    sentinel_error = _as_int(src, "sentinel_error")
    timeouts = _as_int(src, "timeout", "timeouts")
    errors = _as_int(src, "applied_error") if "applied_error" in src else _as_int(src, "error", "errors")

    findings: list[NormalizedFinding] = []
    sentinel_fixed: list[dict[str, Any]] = []
    for item in raw_cases:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status", ""))
        scope = str(item.get("scope", ""))
        is_sentinel = scope == "sentinel"
        pkg_id = str(item.get("package_id") or item.get("pkg_id") or item.get("id") or item.get("name") or "unknown")
        script = str(item.get("script") or item.get("path") or "")
        detail = str(item.get("detail") or item.get("output_tail") or item.get("stderr_tail") or "")
        if status == "regressed":
            findings.append(
                NormalizedFinding(
                    tool="repro_gate",
                    kind=status,
                    key=f"{pkg_id}:{status}",
                    allowlisted=False,
                    sample_id=pkg_id,
                    detail=detail or f"Package {pkg_id} regressed",
                    source=label,
                    artifact_path=script or None,
                )
            )
        elif status in ("timeout", "error"):
            kind = f"sentinel_{status}" if is_sentinel else status
            findings.append(
                NormalizedFinding(
                    tool="repro_gate",
                    kind=kind,
                    key=f"{pkg_id}:{kind}",
                    allowlisted=is_sentinel,
                    sample_id=pkg_id,
                    detail=detail or f"Package {pkg_id} ended with status {status}",
                    source=label,
                    artifact_path=script or None,
                )
            )
        elif status == "sentinel_still_repro":
            findings.append(
                NormalizedFinding(
                    tool="repro_gate",
                    kind="sentinel_still_repro",
                    key=f"{pkg_id}:sentinel",
                    allowlisted=True,
                    sample_id=pkg_id,
                    detail=detail or f"Open upstream sentinel {pkg_id} still reproduces",
                    source=label,
                    artifact_path=script or None,
                )
            )
        elif status == "sentinel_fixed_upstream":
            sentinel_fixed.append(
                {
                    "package_id": pkg_id,
                    "script": script,
                    "detail": detail,
                    "source": label,
                }
            )

    return NormalizedReport(
        path=path.as_posix(),
        label=label,
        tool="repro_gate",
        frama_c_version=str(data.get("frama_c_version", "")),
        checks=checks,
        passed=passed,
        unexpected_findings=regressed + applied_timeout,
        allowlisted_findings=sentinel_still + sentinel_timeout + sentinel_error,
        timeouts=timeouts,
        errors=errors,
        wall_s=_as_float(data, "wall_s"),
        stale_allowlist=[str(x) for x in (data.get("stale_allowlist") or [])],
        findings=findings,
        sentinel_fixed=sentinel_fixed,
    )


def normalize_report_file(path: Path) -> NormalizedReport:
    """Load and normalize a single `report.json` file."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    tool = detect_tool(data)
    if tool is None:
        raise ValueError(f"Unrecognized Soundness CI report schema in {path}")
    label = _report_label(path)
    if tool == "transfer_function_smt":
        return _normalize_transfer_function_smt(data, path, label)
    if tool == "domain_api_probe":
        return _normalize_domain_api_probe(data, path, label)
    if tool == "share_libc_audit":
        return _normalize_share_libc_audit(data, path, label)
    if tool == "diff_fuzz":
        return _normalize_diff_fuzz(data, path, label)
    if tool == "repro_gate":
        return _normalize_repro_gate(data, path, label)
    raise ValueError(f"Unsupported tool '{tool}' in {path}")


def aggregate_reports(inputs: list[Path], *, title: str = "Soundness CI Aggregate Report") -> AggregateReport:
    """Discover, normalize, and merge all Soundness CI reports across `inputs`."""
    agg = AggregateReport(title=title)
    report_files = discover_report_files(inputs)

    per_tool_stale: dict[str, set[str]] = {}
    dedup_map: dict[tuple[str, str, bool], DeduplicatedFinding] = {}
    dedup_shards: dict[tuple[str, str, bool], set[str]] = {}
    seen_sentinel_fixed: set[tuple[str, str]] = set()

    for rf in report_files:
        try:
            norm = normalize_report_file(rf)
        except Exception as exc:
            agg.skipped_files.append({"path": rf.as_posix(), "error": str(exc)})
            continue

        agg.reports.append(norm)
        agg.reports_found += 1
        agg.checks += norm.checks
        agg.passed += norm.passed
        agg.unexpected_findings += norm.unexpected_findings
        agg.allowlisted_findings += norm.allowlisted_findings
        agg.advisory_findings += norm.advisory_findings
        agg.timeouts += norm.timeouts
        agg.unknown += norm.unknown
        agg.errors += norm.errors
        agg.wall_s += norm.wall_s

        t_agg = agg.by_tool.setdefault(norm.tool, ToolAggregate(tool=norm.tool))
        t_agg.reports += 1
        t_agg.checks += norm.checks
        t_agg.passed += norm.passed
        t_agg.unexpected_findings += norm.unexpected_findings
        t_agg.allowlisted_findings += norm.allowlisted_findings
        t_agg.advisory_findings += norm.advisory_findings
        t_agg.timeouts += norm.timeouts
        t_agg.unknown += norm.unknown
        t_agg.errors += norm.errors
        t_agg.wall_s += norm.wall_s

        if norm.stale_allowlist:
            per_tool_stale.setdefault(norm.tool, set()).update(norm.stale_allowlist)

        for finding in norm.findings:
            sig = (finding.tool, finding.key, finding.allowlisted)
            existing = dedup_map.get(sig)
            if existing is None:
                existing = DeduplicatedFinding(
                    tool=finding.tool,
                    kind=finding.kind,
                    key=finding.key,
                    allowlisted=finding.allowlisted,
                    sample_id=finding.sample_id,
                    detail=finding.detail,
                    occurrences=finding.occurrences,
                    witness=finding.witness,
                    artifact_path=finding.artifact_path,
                )
                dedup_map[sig] = existing
                dedup_shards[sig] = {finding.source}
            else:
                existing.occurrences += finding.occurrences
                dedup_shards[sig].add(finding.source)
                if not existing.detail and finding.detail:
                    existing.detail = finding.detail
                if not existing.witness and finding.witness:
                    existing.witness = finding.witness
                if not existing.artifact_path and finding.artifact_path:
                    existing.artifact_path = finding.artifact_path

        for sf in norm.sentinel_fixed:
            sf_key = (str(sf.get("package_id", "")), str(sf.get("script", "")))
            if sf_key not in seen_sentinel_fixed:
                seen_sentinel_fixed.add(sf_key)
                agg.sentinel_fixed.append(sf)

    # Finalize ordered tool map (canonical order first, then any extras).
    ordered_tools: dict[str, ToolAggregate] = {}
    for name in KNOWN_TOOLS:
        if name in agg.by_tool:
            ordered_tools[name] = agg.by_tool[name]
    for name in sorted(agg.by_tool):
        if name not in ordered_tools:
            ordered_tools[name] = agg.by_tool[name]
    agg.by_tool = ordered_tools
    agg.tools_present = list(ordered_tools.keys())

    for tool_name, t_agg in agg.by_tool.items():
        stale_sorted = sorted(per_tool_stale.get(tool_name, set()))
        t_agg.stale_allowlist = stale_sorted
        for entry in stale_sorted:
            agg.stale_allowlist.append({"tool": tool_name, "entry": entry})

    for sig, df in dedup_map.items():
        df.shards = sorted(dedup_shards[sig])

    agg.findings = sorted(
        dedup_map.values(),
        key=lambda f: (1 if f.allowlisted else 0, f.tool, f.kind, f.key),
    )
    agg.sentinel_fixed.sort(key=lambda item: str(item.get("package_id", "")))
    return agg


def render_summary_markdown(report: AggregateReport) -> str:
    """Render a concise GitHub Step Summary Markdown dashboard for the aggregated run."""
    lines = [
        f"# {report.title} ({report.verdict})",
        "",
        f"- **Reports aggregated:** `{report.reports_found}` across `{len(report.tools_present)}` tool(s)",
        f"- **Total checks:** `{report.checks}` (`{report.passed}` passed)",
        f"- **Findings:** `{report.unexpected_findings}` unexpected, `{report.allowlisted_findings}` allowlisted, "
        f"`{report.advisory_findings}` advisory",
        f"- **Diagnostics:** `{report.timeouts}` timeouts, `{report.unknown}` unknown, `{report.errors}` errors, "
        f"`{len(report.stale_allowlist)}` stale allowlist entries",
        f"- **Cumulative tool wall time:** `{report.wall_s:.2f}s`",
        "",
    ]

    if not report.by_tool:
        lines.append("No `report.json` artifacts were discovered under the provided input paths.")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "## Summary by Tool",
            "",
            "| Tool | Status | Reports | Checks | Unexpected | Allowlisted | Timeouts | Errors | Stale Allowlist | Wall (s) |",
            "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for name, t in report.by_tool.items():
        lines.append(
            f"| `{name}` | **{t.status}** | {t.reports} | {t.checks} | {t.unexpected_findings} | "
            f"{t.allowlisted_findings} | {t.timeouts} | {t.errors} | {len(t.stale_allowlist)} | {t.wall_s:.1f} |"
        )
    lines.append("")

    unexpected_list = [f for f in report.findings if not f.allowlisted]
    if unexpected_list:
        lines.extend(
            [
                "## Deduplicated Unexpected Findings",
                "",
                "| Tool | Kind | Key | Occurrences | Shards | Sample / Detail |",
                "| :--- | :--- | :--- | ---: | :--- | :--- |",
            ]
        )
        for f in unexpected_list[:100]:
            shards_s = ", ".join(f.shards[:4]) + ("..." if len(f.shards) > 4 else "")
            det = (f.detail or f.witness or f.sample_id)[:110].replace("|", "/").replace("\n", " ")
            lines.append(f"| `{f.tool}` | `{f.kind}` | `{f.key}` | {f.occurrences} | `{shards_s}` | {det} |")
        if len(unexpected_list) > 100:
            lines.append(f"\n_Showing first 100 of {len(unexpected_list)} unique unexpected findings._")
        lines.append("")

    allowlisted_list = [f for f in report.findings if f.allowlisted]
    if allowlisted_list:
        lines.extend(
            [
                "## Deduplicated Allowlisted / Sentinel Findings",
                "",
                "| Tool | Kind | Key | Occurrences | Shards |",
                "| :--- | :--- | :--- | ---: | :--- |",
            ]
        )
        for f in allowlisted_list[:50]:
            shards_s = ", ".join(f.shards[:4]) + ("..." if len(f.shards) > 4 else "")
            lines.append(f"| `{f.tool}` | `{f.kind}` | `{f.key}` | {f.occurrences} | `{shards_s}` |")
        lines.append("")

    if report.sentinel_fixed:
        lines.extend(
            [
                "## Upstream Sentinels Fixed",
                "",
                "| Package | Script | Source |",
                "| :--- | :--- | :--- |",
            ]
        )
        for sf in report.sentinel_fixed:
            lines.append(f"| `{sf['package_id']}` | `{sf.get('script', '')}` | `{sf.get('source', '')}` |")
        lines.append("")

    if report.stale_allowlist:
        lines.extend(
            [
                "## Stale Allowlist Entries (0 Hits)",
                "",
                "| Tool | Entry |",
                "| :--- | :--- |",
            ]
        )
        for item in report.stale_allowlist:
            lines.append(f"| `{item['tool']}` | `{item['entry']}` |")
        lines.append("")

    if report.skipped_files:
        lines.extend(
            [
                "## Skipped / Malformed Report Files",
                "",
                "| Path | Error |",
                "| :--- | :--- |",
            ]
        )
        for sk in report.skipped_files:
            err = sk["error"][:120].replace("|", "/")
            lines.append(f"| `{sk['path']}` | {err} |")
        lines.append("")

    return "\n".join(lines)


def write_aggregate_artifacts(report: AggregateReport, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_text_lf(out_dir / "aggregate_report.json", json.dumps(report.to_dict(), indent=2) + "\n")
    _write_text_lf(out_dir / "summary.md", render_summary_markdown(report))


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Aggregate Soundness CI report.json artifacts across tools and parallel shards.",
    )
    p.add_argument(
        "--inputs",
        nargs="+",
        required=True,
        help="One or more directories (recursively searched for report.json) or explicit report.json files",
    )
    p.add_argument(
        "--out",
        required=True,
        help="Output directory for aggregate_report.json and summary.md",
    )
    p.add_argument(
        "--title",
        default="Soundness CI Aggregate Report",
        help="Markdown summary title",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    input_paths = [Path(p) for p in args.inputs]
    out_dir = Path(args.out).resolve()
    report = aggregate_reports(input_paths, title=args.title)
    write_aggregate_artifacts(report, out_dir)
    print(render_summary_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
