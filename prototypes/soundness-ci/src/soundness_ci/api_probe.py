"""Prototype 1b: Fast OCaml Kernel & Eva Domain Lattice/API Property Probe.

Compiles `ocaml/domain_api_probe.ml` with `ocamlfind ocamlopt` against
`frama-c.kernel` and `frama-c-eva.core`, loads it into Frama-C via
`-load-module`, parses the emitted JSONL property records, applies optional
allowlisting (distinguishing soundness/invariant violations from crashes),
tracks stale allowlist entries on deterministic runs, and emits `report.json`,
`summary.md`, and `findings.jsonl`.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

RunMode = Literal["auto", "local", "container"]
RecordStatus = Literal["ok", "violation", "crash"]

ALL_GROUPS: tuple[str, ...] = ("cvalue_lattice", "offsetmap_model", "eva_domains_api")

PROTOTYPE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_PROBE_ML = PROTOTYPE_ROOT / "ocaml" / "domain_api_probe.ml"

_MAX_STORED_ALLOWLISTED_FINDINGS = 500
_MAX_STORED_UNEXPECTED_FINDINGS = 1000


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def resolve_seed(raw_seed: str | None) -> int:
    """Resolve `--seed` (`auto` or integer). Uses fresh 31-bit entropy for `auto`."""
    if raw_seed is None or not raw_seed.strip():
        return 42
    cleaned = raw_seed.strip().lower()
    if cleaned == "auto":
        return secrets.randbits(31)
    return int(cleaned) & 0x7FFFFFFF


@dataclass(frozen=True)
class AllowlistConfig:
    allowlisted_ops: frozenset[str] = field(default_factory=frozenset)
    allowlisted_crash_ops: frozenset[str] = field(default_factory=frozenset)


def load_allowlist(path: Path | None) -> AllowlistConfig:
    """Load an optional JSON allowlist of known open upstream API bugs.

    Supports schema_version 1 dicts with:
      - `allowlisted_ops`: ops (or `op:check` keys) whose `violation` findings are allowlisted.
      - `allowlisted_crash_ops`: ops (or `op:check` keys) whose `crash` findings are allowlisted.
    Unlike `allowlisted_ops`, `allowlisted_crash_ops` never suppresses a `violation`,
    and `allowlisted_ops` never suppresses a `crash`.
    """
    if path is None:
        return AllowlistConfig()
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        ops = frozenset(str(x).strip() for x in data.get("allowlisted_ops", []) if str(x).strip())
        crash_ops = frozenset(str(x).strip() for x in data.get("allowlisted_crash_ops", []) if str(x).strip())
        return AllowlistConfig(allowlisted_ops=ops, allowlisted_crash_ops=crash_ops)
    if isinstance(data, list):
        return AllowlistConfig(
            allowlisted_ops=frozenset(str(x).strip() for x in data if str(x).strip()),
            allowlisted_crash_ops=frozenset(),
        )
    raise ValueError(f"Invalid allowlist JSON in {path}")


@dataclass(frozen=True)
class ProbeRecord:
    record_id: str
    group: str
    op: str
    check: str
    status: RecordStatus
    detail: str
    witness: str
    allowlisted: bool = False

    @property
    def key(self) -> str:
        return f"{self.group}:{self.op}:{self.check}:{self.status}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.record_id,
            "group": self.group,
            "op": self.op,
            "check": self.check,
            "status": self.status,
            "allowlisted": self.allowlisted,
            "key": self.key,
            "detail": self.detail,
            "witness": self.witness,
        }


def parse_probe_record(raw: dict[str, Any]) -> ProbeRecord:
    """Validate and parse a single JSONL record emitted by `domain_api_probe.ml`."""
    status_raw = str(raw.get("status", "")).strip()
    if status_raw not in ("ok", "violation", "crash"):
        raise ValueError(f"Invalid probe record status {status_raw!r} in record {raw!r}")
    status: RecordStatus = status_raw  # type: ignore[assignment]
    record_id = str(raw.get("id", "")).strip()
    group = str(raw.get("group", "")).strip()
    op = str(raw.get("op", "")).strip()
    check = str(raw.get("check", "")).strip()
    if not record_id or not group or not op or not check:
        raise ValueError(f"Missing required field(s) in probe record: {raw!r}")
    return ProbeRecord(
        record_id=record_id,
        group=group,
        op=op,
        check=check,
        status=status,
        detail=str(raw.get("detail", "")),
        witness=str(raw.get("witness", "")),
    )


def load_probe_records(jsonl_path: Path) -> list[ProbeRecord]:
    """Read and parse all JSONL lines produced by `domain_api_probe.ml`."""
    records: list[ProbeRecord] = []
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                raw = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Malformed JSONL at {jsonl_path}:{lineno}: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"Expected JSON object at {jsonl_path}:{lineno}")
            records.append(parse_probe_record(raw))
    return records


@dataclass
class BucketStats:
    total: int = 0
    ok: int = 0
    unexpected_violations: int = 0
    unexpected_crashes: int = 0
    allowlisted_violations: int = 0
    allowlisted_crashes: int = 0
    error: int = 0

    @property
    def unexpected(self) -> int:
        return self.unexpected_violations + self.unexpected_crashes

    @property
    def allowlisted(self) -> int:
        return self.allowlisted_violations + self.allowlisted_crashes

    def to_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "ok": self.ok,
            "violations": self.unexpected_violations + self.allowlisted_violations,
            "crashes": self.unexpected_crashes + self.allowlisted_crashes,
            "unexpected_violations": self.unexpected_violations,
            "unexpected_crashes": self.unexpected_crashes,
            "allowlisted_violations": self.allowlisted_violations,
            "allowlisted_crashes": self.allowlisted_crashes,
            "unexpected": self.unexpected,
            "allowlisted": self.allowlisted,
            "error": self.error,
        }


@dataclass
class ApiProbeReport:
    frama_c_version: str
    profile: str
    groups_requested: str
    seed: int
    probe_ml: str
    compile_wall_s: float = 0.0
    probe_wall_s: float = 0.0
    wall_s: float = 0.0
    totals: BucketStats = field(default_factory=BucketStats)
    by_group: dict[str, BucketStats] = field(default_factory=dict)
    by_op: dict[str, BucketStats] = field(default_factory=dict)
    findings: list[ProbeRecord] = field(default_factory=list)
    stale_allowlist: list[str] = field(default_factory=list)
    error_message: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schema_version": 1,
            "tool": "domain_api_probe",
            "frama_c_version": self.frama_c_version,
            "profile": self.profile,
            "groups_requested": self.groups_requested,
            "seed": self.seed,
            "probe_ml": self.probe_ml,
            "compile_wall_s": round(self.compile_wall_s, 3),
            "probe_wall_s": round(self.probe_wall_s, 3),
            "wall_s": round(self.wall_s, 3),
            "totals": self.totals.to_dict(),
            "by_group": {k: v.to_dict() for k, v in sorted(self.by_group.items())},
            "by_op": {k: v.to_dict() for k, v in sorted(self.by_op.items())},
            "findings": [f.to_dict() for f in self.findings],
            "stale_allowlist": list(self.stale_allowlist),
        }
        if self.error_message:
            payload["error_message"] = self.error_message
        return payload


def _match_allowlist_entry(rec: ProbeRecord, entries: frozenset[str]) -> str | None:
    """Return the matching allowlist entry for `rec` (`op` or `op:check`), or None."""
    specific = f"{rec.op}:{rec.check}"
    if specific in entries:
        return specific
    if rec.op in entries:
        return rec.op
    return None


def _bump_bucket(stats: BucketStats, rec: ProbeRecord) -> None:
    stats.total += 1
    if rec.status == "ok":
        stats.ok += 1
    elif rec.status == "violation":
        if rec.allowlisted:
            stats.allowlisted_violations += 1
        else:
            stats.unexpected_violations += 1
    elif rec.status == "crash":
        if rec.allowlisted:
            stats.allowlisted_crashes += 1
        else:
            stats.unexpected_crashes += 1


def evaluate_records(
    records: list[ProbeRecord],
    *,
    allowlist: AllowlistConfig,
    frama_c_version: str,
    profile: str,
    groups_requested: str,
    seed: int,
    probe_ml: str,
    compile_wall_s: float = 0.0,
    probe_wall_s: float = 0.0,
    compute_stale: bool = True,
) -> tuple[ApiProbeReport, list[ProbeRecord]]:
    """Aggregate parsed JSONL records, apply allowlist, and compute stale entries.

    Returns `(report, all_non_ok_findings)` where `report.findings` is capped for
    JSON size while `all_non_ok_findings` contains every non-ok finding for
    `findings.jsonl`.
    """
    report = ApiProbeReport(
        frama_c_version=frama_c_version,
        profile=profile,
        groups_requested=groups_requested,
        seed=seed,
        probe_ml=probe_ml,
        compile_wall_s=compile_wall_s,
        probe_wall_s=probe_wall_s,
        wall_s=compile_wall_s + probe_wall_s,
    )

    matched_ops: set[str] = set()
    matched_crash_ops: set[str] = set()
    all_non_ok: list[ProbeRecord] = []
    stored_unexpected = 0
    stored_allowlisted = 0

    for rec in records:
        is_allowlisted = False
        if rec.status == "violation":
            hit = _match_allowlist_entry(rec, allowlist.allowlisted_ops)
            if hit is not None:
                is_allowlisted = True
                matched_ops.add(hit)
        elif rec.status == "crash":
            hit = _match_allowlist_entry(rec, allowlist.allowlisted_crash_ops)
            if hit is not None:
                is_allowlisted = True
                matched_crash_ops.add(hit)

        final_rec = ProbeRecord(
            record_id=rec.record_id,
            group=rec.group,
            op=rec.op,
            check=rec.check,
            status=rec.status,
            detail=rec.detail,
            witness=rec.witness,
            allowlisted=is_allowlisted,
        )
        _bump_bucket(report.totals, final_rec)
        _bump_bucket(report.by_group.setdefault(final_rec.group, BucketStats()), final_rec)
        _bump_bucket(report.by_op.setdefault(final_rec.op, BucketStats()), final_rec)

        if final_rec.status != "ok":
            all_non_ok.append(final_rec)
            if not is_allowlisted:
                if stored_unexpected < _MAX_STORED_UNEXPECTED_FINDINGS:
                    report.findings.append(final_rec)
                    stored_unexpected += 1
            elif stored_allowlisted < _MAX_STORED_ALLOWLISTED_FINDINGS:
                report.findings.append(final_rec)
                stored_allowlisted += 1

    # On deterministic runs, compute allowlist entries that had zero hits.
    # If only a subset of groups was requested, restrict stale detection to ops that executed.
    if compute_stale and profile != "fuzz":
        all_groups_run = groups_requested.strip().lower() == "all"
        executed_ops = set(report.by_op.keys())

        def _entry_in_scope(entry: str) -> bool:
            if all_groups_run:
                return True
            base_op = entry.split(":", 1)[0]
            return base_op in executed_ops

        stale_ops = [entry for entry in sorted(allowlist.allowlisted_ops - matched_ops) if _entry_in_scope(entry)]
        stale_crashes = [
            f"crash:{entry}"
            for entry in sorted(allowlist.allowlisted_crash_ops - matched_crash_ops)
            if _entry_in_scope(entry)
        ]
        report.stale_allowlist = stale_ops + stale_crashes

    return report, all_non_ok


def render_summary_markdown(
    report: ApiProbeReport,
    *,
    fail_on_stale_allowlist: bool = False,
) -> str:
    t = report.totals
    stale_failed = fail_on_stale_allowlist and bool(report.stale_allowlist) and report.profile != "fuzz"
    verdict = "PASS" if (t.error == 0 and t.unexpected == 0 and not stale_failed) else "FAIL"
    lines = [
        f"# Frama-C OCaml Kernel & Eva Domain API Probe Report ({verdict})",
        "",
        f"- **Frama-C:** `{report.frama_c_version}`",
        f"- **Profile / Groups / Seed:** `{report.profile}` / `{report.groups_requested}` / `{report.seed}`",
        f"- **Wall time:** `{report.wall_s:.2f}s` (compile `{report.compile_wall_s:.2f}s`, probe `{report.probe_wall_s:.2f}s`)",
        f"- **Totals:** `{t.total}` checked - `{t.ok}` ok, "
        f"`{t.unexpected_violations}` unexpected violations, `{t.unexpected_crashes}` unexpected crashes, "
        f"`{t.allowlisted_violations}` allowlisted violations, `{t.allowlisted_crashes}` allowlisted crashes, "
        f"`{t.error}` errors",
    ]
    if report.error_message:
        lines.extend(["", f"- **Harness Error:** `{report.error_message[:300]}`"])

    if report.by_group:
        lines.extend(
            [
                "",
                "## Results by Group",
                "",
                "| Group | Total | OK | Unexpected Viol | Unexpected Crash | Allowlisted Viol | Allowlisted Crash |",
                "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for grp, st in sorted(report.by_group.items()):
            lines.append(
                f"| `{grp}` | {st.total} | {st.ok} | {st.unexpected_violations} | {st.unexpected_crashes} | "
                f"{st.allowlisted_violations} | {st.allowlisted_crashes} |"
            )

    if report.findings:
        lines.extend(
            [
                "",
                "## Findings (Grouped by Op and Status)",
                "",
                "| Group | Op | Status | Count | Allowlisted | First Check | Detail |",
                "| :--- | :--- | :--- | ---: | :---: | :--- | :--- |",
            ]
        )
        grouped: dict[tuple[str, str, str, bool], list[ProbeRecord]] = {}
        for f in report.findings:
            grouped.setdefault((f.group, f.op, f.status, f.allowlisted), []).append(f)
        for (grp, op, status_str, is_al), items in sorted(
            grouped.items(), key=lambda kv: (0 if not kv[0][3] else 1, kv[0][0], kv[0][1], kv[0][2])
        ):
            first = items[0]
            op_stats = report.by_op.get(op)
            if op_stats is not None:
                if status_str == "violation":
                    cnt = op_stats.allowlisted_violations if is_al else op_stats.unexpected_violations
                else:
                    cnt = op_stats.allowlisted_crashes if is_al else op_stats.unexpected_crashes
            else:
                cnt = len(items)
            det = first.detail[:100].replace("|", "/")
            chk = first.check[:60].replace("|", "/")
            al = "yes" if is_al else "no"
            lines.append(f"| `{grp}` | `{op}` | `{status_str}` | {cnt} | {al} | `{chk}` | `{det}` |")

    if report.stale_allowlist:
        lines.extend(
            [
                "",
                f"## Stale Allowlist Entries ({len(report.stale_allowlist)})",
                "",
                "The following allowlisted entries had zero hits (possibly fixed upstream or in local patch queue):",
                "",
            ]
        )
        for entry in report.stale_allowlist:
            lines.append(f"- `{entry}`")

    return "\n".join(lines) + "\n"


def write_report_artifacts(
    report: ApiProbeReport,
    findings: list[ProbeRecord],
    out_dir: Path,
    *,
    fail_on_stale_allowlist: bool = False,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_text_lf(out_dir / "report.json", json.dumps(report.to_dict(), indent=2) + "\n")
    _write_text_lf(
        out_dir / "summary.md",
        render_summary_markdown(report, fail_on_stale_allowlist=fail_on_stale_allowlist),
    )
    findings_text = "\n".join(json.dumps(f.to_dict()) for f in findings)
    if findings_text:
        findings_text += "\n"
    _write_text_lf(out_dir / "findings.jsonl", findings_text)


def compute_exit_code(report: ApiProbeReport, *, fail_on_stale_allowlist: bool) -> int:
    """Return 2 on harness/compile error, 1 on unexpected finding or stale allowlist, else 0."""
    if report.totals.error > 0:
        return 2
    if report.totals.unexpected > 0:
        return 1
    if fail_on_stale_allowlist and report.profile != "fuzz" and report.stale_allowlist:
        return 1
    return 0


def _frama_c_version_local() -> str:
    proc = subprocess.run(["frama-c", "-version"], capture_output=True, text=True, encoding="utf-8", check=False)
    return proc.stdout.strip() or proc.stderr.strip()


def compile_ocaml_probe_local(probe_ml: Path, build_dir: Path) -> tuple[Path, float]:
    """Compile `domain_api_probe.ml` into a native `.cmxs` shared plugin."""
    if not probe_ml.is_file():
        raise FileNotFoundError(f"OCaml probe source not found: {probe_ml}")
    t0 = time.monotonic()
    ml_copy = build_dir / "domain_api_probe.ml"
    cmxs = build_dir / "domain_api_probe.cmxs"
    ml_copy.write_bytes(probe_ml.read_bytes())

    compile_cmd = [
        "ocamlfind",
        "ocamlopt",
        "-package",
        "frama-c.kernel,frama-c-eva.core",
        "-shared",
        "-open",
        "Frama_c_kernel",
        str(ml_copy),
        "-o",
        str(cmxs),
    ]
    comp = subprocess.run(compile_cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    if comp.returncode != 0:
        raise RuntimeError(f"Failed to compile {probe_ml}:\n{comp.stderr}\n{comp.stdout}")
    return cmxs, time.monotonic() - t0


def execute_ocaml_probe_local(
    *,
    cmxs: Path,
    out_jsonl: Path,
    profile: str,
    groups: str,
    seed: int,
) -> float:
    """Execute the compiled `.cmxs` probe under Frama-C."""
    t0 = time.monotonic()
    env = os.environ.copy()
    env["API_PROBE_OUT"] = str(out_jsonl)
    env["API_PROBE_PROFILE"] = profile
    env["API_PROBE_GROUPS"] = groups
    env["API_PROBE_SEED"] = str(seed)

    run_cmd = ["frama-c", "-load-module", str(cmxs)]
    run = subprocess.run(run_cmd, env=env, capture_output=True, text=True, encoding="utf-8", check=False)
    if run.returncode != 0:
        raise RuntimeError(f"Frama-C API probe failed (rc={run.returncode}):\n{run.stderr}\n{run.stdout}")
    if not out_jsonl.is_file():
        raise RuntimeError(f"Frama-C API probe did not produce output file: {out_jsonl}")
    return time.monotonic() - t0


def run_local(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    seed = resolve_seed(args.seed)
    probe_ml_path = Path(args.probe_ml).resolve()
    fail_on_stale = bool(args.fail_on_stale_allowlist)

    try:
        allowlist_path = Path(args.allowlist).resolve() if args.allowlist else None
        allowlist = load_allowlist(allowlist_path)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err_report = ApiProbeReport(
            frama_c_version="unknown",
            profile=args.profile,
            groups_requested=args.groups,
            seed=seed,
            probe_ml=str(probe_ml_path),
            totals=BucketStats(error=1),
            error_message=f"Allowlist load error: {exc}",
        )
        write_report_artifacts(err_report, [], out_dir, fail_on_stale_allowlist=fail_on_stale)
        print(f"ERROR: {err_report.error_message}", file=sys.stderr)
        return 2

    compile_s = 0.0
    probe_s = 0.0
    try:
        if args.input_jsonl:
            fc_version = "external-jsonl"
            records = load_probe_records(Path(args.input_jsonl).resolve())
        else:
            fc_version = _frama_c_version_local()
            with tempfile.TemporaryDirectory(prefix="fc_api_probe_") as tmp_s:
                tmp = Path(tmp_s)
                cmxs, compile_s = compile_ocaml_probe_local(probe_ml_path, tmp)
                raw_jsonl = out_dir / "probe.jsonl"
                probe_s = execute_ocaml_probe_local(
                    cmxs=cmxs,
                    out_jsonl=raw_jsonl,
                    profile=args.profile,
                    groups=args.groups,
                    seed=seed,
                )
                records = load_probe_records(raw_jsonl)
    except (OSError, ValueError, RuntimeError) as exc:
        err_report = ApiProbeReport(
            frama_c_version="unknown",
            profile=args.profile,
            groups_requested=args.groups,
            seed=seed,
            probe_ml=str(probe_ml_path),
            compile_wall_s=compile_s,
            probe_wall_s=probe_s,
            wall_s=compile_s + probe_s,
            totals=BucketStats(error=1),
            error_message=str(exc),
        )
        write_report_artifacts(err_report, [], out_dir, fail_on_stale_allowlist=fail_on_stale)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    report, all_non_ok = evaluate_records(
        records,
        allowlist=allowlist,
        frama_c_version=fc_version,
        profile=args.profile,
        groups_requested=args.groups,
        seed=seed,
        probe_ml=str(probe_ml_path),
        compile_wall_s=compile_s,
        probe_wall_s=probe_s,
        compute_stale=(allowlist_path is not None and args.profile != "fuzz"),
    )
    write_report_artifacts(report, all_non_ok, out_dir, fail_on_stale_allowlist=fail_on_stale)
    print(render_summary_markdown(report, fail_on_stale_allowlist=fail_on_stale))
    return compute_exit_code(report, fail_on_stale_allowlist=fail_on_stale)


def build_docker_command(args: argparse.Namespace) -> list[str]:
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    proto_root = PROTOTYPE_ROOT.resolve()
    proto_mount = proto_root.as_posix()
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

    probe_ml_path = Path(args.probe_ml).resolve()
    try:
        rel_probe = probe_ml_path.relative_to(proto_root).as_posix()
        container_probe_ml = f"/soundness-ci/{rel_probe}"
    except ValueError:
        cmd.extend(["-v", f"{probe_ml_path.as_posix()}:/probe.ml:ro"])
        container_probe_ml = "/probe.ml"

    inner_args = [
        "PYTHONPATH=/soundness-ci/src",
        "python3",
        "-m",
        "soundness_ci.api_probe",
        "--mode",
        "local",
        "--probe-ml",
        container_probe_ml,
        "--profile",
        args.profile,
        "--groups",
        args.groups,
        "--seed",
        str(args.seed),
        "--out",
        "/out",
    ]
    if args.allowlist:
        allow_path = Path(args.allowlist).resolve()
        cmd.extend(["-v", f"{allow_path.as_posix()}:/allowlist.json:ro"])
        inner_args.extend(["--allowlist", "/allowlist.json"])
    if args.fail_on_stale_allowlist:
        inner_args.append("--fail-on-stale-allowlist")
    if args.input_jsonl:
        in_path = Path(args.input_jsonl).resolve()
        cmd.extend(["-v", f"{in_path.as_posix()}:/input.jsonl:ro"])
        inner_args.extend(["--input-jsonl", "/input.jsonl"])

    cmd.extend([args.image, " ".join(inner_args)])
    return cmd


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Prototype 1b: Fast OCaml Kernel & Eva Domain Lattice/API Property Probe.",
    )
    p.add_argument("--mode", choices=["auto", "local", "container"], default="auto")
    p.add_argument("--image", default="framac-analysis:latest", help="Docker image for --mode container")
    p.add_argument(
        "--probe-ml",
        default=str(DEFAULT_PROBE_ML),
        help="Path to domain_api_probe.ml",
    )
    p.add_argument(
        "--input-jsonl",
        default=None,
        help="Evaluate an existing JSONL output file instead of compiling/running Frama-C",
    )
    p.add_argument("--profile", choices=["quick", "full", "fuzz"], default="quick")
    p.add_argument(
        "--groups",
        default="all",
        help="Comma-separated probe groups (cvalue_lattice,offsetmap_model,eva_domains_api) or 'all'",
    )
    p.add_argument(
        "--seed",
        default="42",
        help="Integer RNG seed or 'auto' for fresh entropy (default: 42)",
    )
    p.add_argument("--allowlist", default=None, help="Optional JSON file listing known upstream API bugs")
    p.add_argument(
        "--fail-on-stale-allowlist",
        action="store_true",
        help="Exit 1 if any allowlisted op/crash had zero hits on a deterministic run",
    )
    p.add_argument("--out", required=True, help="Output directory for report.json, summary.md, and findings.jsonl")
    p.add_argument("--dry-run", action="store_true", help="Print planned execution command without running it")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    mode: RunMode = args.mode
    if mode == "auto":
        has_local_tools = bool(args.input_jsonl) or (
            shutil.which("frama-c") is not None and shutil.which("ocamlfind") is not None
        )
        mode = "local" if has_local_tools else "container"

    if mode == "container":
        cmd = build_docker_command(args)
        if args.dry_run:
            print(" ".join(cmd))
            return 0
        proc = subprocess.run(cmd, check=False)
        return proc.returncode

    if args.dry_run:
        print(
            f"[dry-run local] out={args.out} profile={args.profile} groups={args.groups} "
            f"seed={args.seed} probe_ml={args.probe_ml} allowlist={args.allowlist or 'none'} "
            f"fail_on_stale_allowlist={args.fail_on_stale_allowlist}"
        )
        return 0
    return run_local(args)


if __name__ == "__main__":
    raise SystemExit(main())
