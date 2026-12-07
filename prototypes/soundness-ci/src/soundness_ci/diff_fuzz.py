"""CLI orchestrator for Prototype 3: Targeted Cross-Oracle Differential Fuzzer.

Compares GCC/Clang (-O0 -fsanitize=undefined) against:
  - Frama-C -print & -constfold -print (recompiled with GCC)
  - Frama-C -eva
  - Frama-C -wp -wp-rte (Typed, +real, Bytes)
  - e-acsl-gcc (default and -g gmp-only)

Supports deterministic baseline grids (`--profile quick|full`) and time-budgeted
randomized fuzzing (`--budget-seconds`), allowlisting, and `cvise` auto-minimization.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Literal

from soundness_ci.diff_generators import generate_fuzz_wave, generate_grid
from soundness_ci.diff_minimize import minimize_reproducer
from soundness_ci.diff_oracles import CaseEvaluation, OracleConfig, evaluate_case
from soundness_ci.diff_schema import (
    ALL_GENERATORS,
    ALL_ORACLES,
    DiffFinding,
    DiffFuzzReport,
    GeneratedCase,
    GeneratorStats,
    OracleStats,
    load_diff_allowlist,
    match_diff_allowlist_entries,
    resolve_eva_configs,
)

RunMode = Literal["auto", "local", "container"]

PROTOTYPE_ROOT = Path(__file__).resolve().parents[2]
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_STORED_FINDINGS = 500


def _write_text_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def resolve_seed(raw_seed: str | None, *, default_auto: bool) -> int:
    """Resolve `--seed` (`auto` or integer). Uses fresh 31-bit entropy for `auto`."""
    if raw_seed is None or not raw_seed.strip():
        return secrets.randbits(31) if default_auto else 42
    cleaned = raw_seed.strip().lower()
    if cleaned == "auto":
        return secrets.randbits(31)
    return int(cleaned) & 0x7FFFFFFF


def derive_wave_seed(base_seed: int, wave_idx: int) -> int:
    return (base_seed + wave_idx * 1_000_003) & 0x7FFFFFFF


def parse_csv_selection(raw: str, valid: tuple[str, ...], *, label: str) -> tuple[str, ...]:
    cleaned = raw.strip().lower()
    if cleaned == "all":
        return valid
    items = [item.strip() for item in cleaned.split(",") if item.strip()]
    unknown = [item for item in items if item not in valid]
    if unknown:
        raise ValueError(f"Unknown {label}: {', '.join(unknown)} (valid: {', '.join(valid)})")
    if not items:
        raise ValueError(f"No {label} selected")
    # Preserve canonical order while deduplicating
    selected = tuple(v for v in valid if v in items)
    return selected


def _tool_version(cmd: list[str]) -> str:
    if not shutil.which(cmd[0]):
        return "unavailable"
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    text = (proc.stdout or proc.stderr).strip()
    return text.splitlines()[0].strip() if text else "unknown"


def _sanitize_filename(text: str) -> str:
    return _SAFE_FILENAME_RE.sub("_", text).strip("_")


def _format_reproducer_file(
    *,
    source: str,
    case: GeneratedCase,
    finding: DiffFinding,
    frama_c_version: str,
) -> str:
    extra_c = " ".join(case.extra_c_flags)
    extra_fc = " ".join(case.extra_fc_flags)
    header_lines = [
        "/*",
        f" * Prototype 3 Reproducer: {finding.case_id}",
        f" * Frama-C: {frama_c_version}",
        f" * Generator / Family: {finding.generator} / {finding.family}",
        f" * Oracle / Submode / Kind: {finding.oracle} / {finding.submode} / {finding.kind}",
        f" * Wave / Seed: {finding.wave} / {finding.seed}",
        f" * Expected truth: {case.expected_truth}",
        f" * Minimized: {finding.minimized} ({finding.original_bytes} -> {finding.minimized_bytes} bytes)",
        f" * Detail: {finding.detail.replace('*/', '* /')}",
        f" * Extra C flags: {extra_c or 'none'} | Extra Frama-C flags: {extra_fc or 'none'}",
        " */",
        "",
    ]
    return "\n".join(header_lines) + source.lstrip("\n")


class DiffReportAccumulator:
    """Streaming aggregator across waves, flushing reproducers and findings incrementally."""

    def __init__(
        self,
        *,
        out_dir: Path,
        frama_c_version: str,
        gcc_version: str,
        clang_version: str,
        profile: str,
        seed: int,
        generators_requested: str,
        oracles_requested: str,
        budget_seconds: float,
        fuzz_only: bool,
        wave_size: int,
        allowlist: set[str],
        cfg: OracleConfig,
        eva_configs_requested: str = "default",
        machdeps_requested: str = "gcc_x86_64",
        native_asan: bool = True,
        native_opt_check: bool = False,
        minimize: bool = False,
        minimize_timeout_s: int = 60,
        max_minimize: int = 10,
        max_reproducers: int = 200,
    ) -> None:
        self.out_dir = out_dir
        self.repro_dir = out_dir / "reproducers"
        self.allowlist = allowlist
        self.hit_allowlist: set[str] = set()
        self.cfg = cfg
        self.minimize = minimize
        self.minimize_timeout_s = minimize_timeout_s
        self.max_minimize = max_minimize
        self.max_reproducers = max_reproducers
        self.minimized_keys: set[tuple[str, str, str]] = set()
        self.minimized_count = 0
        self.written_reproducers = 0
        self.report = DiffFuzzReport(
            frama_c_version=frama_c_version,
            gcc_version=gcc_version,
            clang_version=clang_version,
            profile=profile,
            seed=seed,
            generators_requested=generators_requested,
            oracles_requested=oracles_requested,
            eva_configs_requested=eva_configs_requested,
            machdeps_requested=machdeps_requested,
            native_asan=native_asan,
            native_opt_check=native_opt_check,
            budget_seconds=budget_seconds,
            fuzz_only=fuzz_only,
            wave_size=wave_size,
        )

    def ingest_wave(self, evaluations: list[CaseEvaluation]) -> list[DiffFinding]:
        """Aggregate one wave of CaseEvaluation objects and return new unexpected disagreements."""
        new_unexpected: list[DiffFinding] = []

        for ev in sorted(evaluations, key=lambda item: item.case.case_id):
            case = ev.case
            self.report.cases_generated += 1
            gst = self.report.by_generator.setdefault(case.generator, GeneratorStats())
            gst.generated += 1

            if ev.skipped_reason is not None:
                if ev.skipped_reason == "compiler_disagreement":
                    self.report.cases_skipped_compiler_disagreement += 1
                    gst.skipped_compiler_disagreement += 1
                else:
                    self.report.cases_skipped_ub += 1
                    gst.skipped_ub += 1
                for v in ev.verdicts:
                    ost = self.report.by_oracle.setdefault(v.oracle, OracleStats())
                    ost.checked += 1
                    if v.status == "error":
                        ost.error += 1
                        gst.errors += 1
                        self.report.oracle_errors += 1
                    else:
                        ost.skipped += 1
                continue

            self.report.cases_checked += 1
            gst.checked += 1

            for v in ev.verdicts:
                ost = self.report.by_oracle.setdefault(v.oracle, OracleStats())
                ost.checked += 1
                if v.status == "ok":
                    ost.ok += 1
                    continue
                if v.status == "skipped":
                    ost.skipped += 1
                    continue
                if v.status == "timeout":
                    ost.timeout += 1
                    continue
                if v.status == "error":
                    ost.error += 1
                    gst.errors += 1
                    self.report.oracle_errors += 1
                    continue

                # Disagreement
                base_finding = DiffFinding(
                    case_id=case.case_id,
                    generator=case.generator,
                    family=case.family,
                    oracle=v.oracle,
                    submode=v.submode,
                    kind=v.kind or "disagreement",
                    detail=v.detail,
                    wave=case.wave,
                    seed=case.seed,
                    original_bytes=len(case.source.encode("utf-8")),
                    minimized_bytes=len(case.source.encode("utf-8")),
                )
                matched_entries = match_diff_allowlist_entries(base_finding, self.allowlist)
                al = bool(matched_entries)
                if matched_entries:
                    self.hit_allowlist.update(matched_entries)
                repro_text = case.source
                did_min = False

                if not al and self.minimize:
                    min_key = (base_finding.oracle, base_finding.kind, base_finding.family)
                    if min_key not in self.minimized_keys and self.minimized_count < self.max_minimize:
                        self.minimized_keys.add(min_key)
                        self.minimized_count += 1
                        repro_text, did_min = minimize_reproducer(
                            case=case,
                            finding=base_finding,
                            cfg=self.cfg,
                            timeout_s=self.minimize_timeout_s,
                        )

                min_bytes = len(repro_text.encode("utf-8"))
                repro_rel: str | None = None
                if (not al) or self.written_reproducers < self.max_reproducers:
                    fname = _sanitize_filename(f"{case.case_id}_{v.oracle}_{v.submode}") + ".c"
                    repro_rel = f"reproducers/{fname}"
                    updated_meta = DiffFinding(
                        case_id=base_finding.case_id,
                        generator=base_finding.generator,
                        family=base_finding.family,
                        oracle=base_finding.oracle,
                        submode=base_finding.submode,
                        kind=base_finding.kind,
                        detail=base_finding.detail,
                        wave=base_finding.wave,
                        seed=base_finding.seed,
                        allowlisted=al,
                        reproducer_path=repro_rel,
                        minimized=did_min,
                        original_bytes=base_finding.original_bytes,
                        minimized_bytes=min_bytes,
                    )
                    if (not al) or self.written_reproducers < self.max_reproducers:
                        _write_text_lf(
                            self.repro_dir / fname,
                            _format_reproducer_file(
                                source=repro_text,
                                case=case,
                                finding=updated_meta,
                                frama_c_version=self.report.frama_c_version,
                            ),
                        )
                        self.written_reproducers += 1
                else:
                    updated_meta = DiffFinding(
                        case_id=base_finding.case_id,
                        generator=base_finding.generator,
                        family=base_finding.family,
                        oracle=base_finding.oracle,
                        submode=base_finding.submode,
                        kind=base_finding.kind,
                        detail=base_finding.detail,
                        wave=base_finding.wave,
                        seed=base_finding.seed,
                        allowlisted=al,
                        reproducer_path=None,
                        minimized=did_min,
                        original_bytes=base_finding.original_bytes,
                        minimized_bytes=min_bytes,
                    )

                if al:
                    ost.allowlisted += 1
                    gst.allowlisted += 1
                    self.report.allowlisted_disagreements += 1
                else:
                    ost.disagreement += 1
                    gst.disagreements += 1
                    self.report.unexpected_disagreements += 1
                    new_unexpected.append(updated_meta)

                if len(self.report.findings) < _MAX_STORED_FINDINGS:
                    self.report.findings.append(updated_meta)

        return new_unexpected


def render_summary_markdown(report: DiffFuzzReport, *, fail_on_stale_allowlist: bool = False) -> str:
    stale_failed = fail_on_stale_allowlist and bool(report.stale_allowlist)
    verdict = (
        "PASS" if (report.unexpected_disagreements == 0 and report.oracle_errors == 0 and not stale_failed) else "FAIL"
    )
    mode_desc = (
        f"fuzz-only ({report.waves_completed} wave(s), wave_size={report.wave_size})"
        if report.fuzz_only or report.profile == "fuzz"
        else (
            f"{report.profile} + {report.waves_completed} fuzz wave(s) (wave_size={report.wave_size})"
            if report.waves_completed > 0
            else report.profile
        )
    )
    budget_desc = (
        f"{report.budget_seconds:.0f}s ({'stopped at budget' if report.stopped_by_budget else 'finished within budget'})"
        if report.budget_seconds > 0
        else "single-pass (no fuzz budget)"
    )
    lines = [
        f"# Frama-C Cross-Oracle Differential Fuzzer Report ({verdict})",
        "",
        f"- **Frama-C:** `{report.frama_c_version}`",
        f"- **Native compilers:** `{report.gcc_version}` / `{report.clang_version}` "
        f"(ASan=`{report.native_asan}`, O0-vs-O2=`{report.native_opt_check}`)",
        f"- **Mode / Base Seed / Generators:** `{mode_desc}` / `{report.seed}` / `{report.generators_requested}`",
        f"- **Oracles / Eva configs / Machdeps:** `{report.oracles_requested}` / `{report.eva_configs_requested}` / `{report.machdeps_requested}`",
        f"- **Budget / Wall time:** `{budget_desc}` / `{report.wall_s:.2f}s`",
        f"- **Coverage:** `{report.cases_checked}/{report.cases_generated}` cases checked "
        f"(`{report.cases_skipped_ub}` skipped UB/compile, `{report.cases_skipped_compiler_disagreement}` compiler disagreement)",
        f"- **Disagreements:** `{report.unexpected_disagreements}` unexpected, "
        f"`{report.allowlisted_disagreements}` allowlisted, `{report.oracle_errors}` oracle errors, "
        f"`{len(report.stale_allowlist)}` stale allowlist",
        "",
        "## Results by Generator",
        "",
        "| Generator | Generated | Checked | Skipped UB | Compiler Diff | Unexpected | Allowlisted | Errors |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for gname, gst in sorted(report.by_generator.items()):
        lines.append(
            f"| `{gname}` | {gst.generated} | {gst.checked} | {gst.skipped_ub} | "
            f"{gst.skipped_compiler_disagreement} | {gst.disagreements} | {gst.allowlisted} | {gst.errors} |"
        )

    lines.extend(
        [
            "",
            "## Results by Oracle",
            "",
            "| Oracle | Checked | OK | Unexpected | Allowlisted | Skipped | Timeout | Error |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for oname, ost in sorted(report.by_oracle.items()):
        lines.append(
            f"| `{oname}` | {ost.checked} | {ost.ok} | {ost.disagreement} | "
            f"{ost.allowlisted} | {ost.skipped} | {ost.timeout} | {ost.error} |"
        )

    if report.findings:
        lines.extend(
            [
                "",
                "## Disagreements (Grouped by Oracle / Kind / Family)",
                "",
                "| Key | Submode | Count | Allowlisted | Sample Case | Reproducer | Detail |",
                "| :--- | :--- | ---: | :---: | :--- | :--- | :--- |",
            ]
        )
        grouped: dict[tuple[str, str, bool], list[DiffFinding]] = {}
        for f in report.findings:
            grouped.setdefault((f.key, f.submode, f.allowlisted), []).append(f)
        for (key, submode, is_al), items in sorted(grouped.items()):
            first = items[0]
            al_s = "yes" if is_al else "no"
            rep_s = first.reproducer_path or "-"
            if first.minimized:
                rep_s += f" ({first.original_bytes}->{first.minimized_bytes}B)"
            det = first.detail[:110].replace("|", "/")
            lines.append(f"| `{key}` | `{submode}` | {len(items)} | {al_s} | `{first.case_id}` | `{rep_s}` | {det} |")

    if report.stale_allowlist:
        lines.extend(
            [
                "",
                "## Stale Allowlist Entries (0 hits)",
                "",
            ]
        )
        for entry in report.stale_allowlist:
            lines.append(f"- `{entry}`")

    return "\n".join(lines) + "\n"


def write_report_artifacts(report: DiffFuzzReport, out_dir: Path, *, fail_on_stale_allowlist: bool = False) -> None:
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


def _evaluate_wave(cases: list[GeneratedCase], cfg: OracleConfig, workers: int) -> list[CaseEvaluation]:
    if workers <= 1 or len(cases) <= 1:
        return [evaluate_case(c, cfg) for c in cases]
    evals: list[CaseEvaluation] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(evaluate_case, c, cfg) for c in cases]
        for fut in as_completed(futs):
            evals.append(fut.result())
    return evals


def run_local(args: argparse.Namespace) -> int:
    t_start = time.monotonic()
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    generators = parse_csv_selection(args.generators, ALL_GENERATORS, label="generators")
    oracles = parse_csv_selection(args.oracles, ALL_ORACLES, label="oracles")
    eva_configs = resolve_eva_configs(args.eva_configs)
    machdeps = tuple(m.strip() for m in args.machdeps.split(",") if m.strip())
    if not machdeps:
        raise ValueError("No machdeps selected")
    wp_models = tuple(m.strip() for m in args.wp_models.split(",") if m.strip())
    eacsl_modes = tuple(m.strip() for m in args.eacsl_modes.split(",") if m.strip())

    budget_s = float(args.budget_seconds)
    fuzz_only = bool(args.fuzz_only) or args.profile == "fuzz"
    base_seed = resolve_seed(args.seed, default_auto=(budget_s > 0.0 or fuzz_only))
    deadline: float | None = (t_start + budget_s) if budget_s > 0.0 else None

    allowlist_path = Path(args.allowlist).resolve() if args.allowlist else None
    allowlist = load_diff_allowlist(allowlist_path)
    fail_on_stale = bool(args.fail_on_stale_allowlist)

    cfg = OracleConfig(
        machdep=machdeps[0],
        machdeps=machdeps,
        eva_configs=eva_configs,
        native_asan=bool(args.native_asan),
        native_opt_check=bool(args.native_opt_check),
        wp_provers=args.wp_provers,
        wp_timeout_s=int(args.wp_timeout),
        wp_models=wp_models,
        eacsl_modes=eacsl_modes,
        enabled_oracles=oracles,
    )

    acc = DiffReportAccumulator(
        out_dir=out_dir,
        frama_c_version=_tool_version(["frama-c", "-version"]),
        gcc_version=_tool_version(["gcc", "--version"]),
        clang_version=_tool_version(["clang", "--version"]),
        profile=args.profile,
        seed=base_seed,
        generators_requested=",".join(generators),
        oracles_requested=",".join(oracles),
        eva_configs_requested=",".join(eva_configs),
        machdeps_requested=",".join(machdeps),
        native_asan=bool(args.native_asan),
        native_opt_check=bool(args.native_opt_check),
        budget_seconds=budget_s,
        fuzz_only=fuzz_only,
        wave_size=int(args.wave_size),
        allowlist=allowlist,
        cfg=cfg,
        minimize=bool(args.minimize),
        minimize_timeout_s=int(args.minimize_timeout),
        max_minimize=int(args.max_minimize),
    )
    report = acc.report
    seen_keys: set[tuple[str, str, str]] = set()
    workers = max(1, int(args.workers))
    gen_set = set(generators)

    def _log_new(new_items: list[DiffFinding]) -> None:
        for f in new_items:
            k = (f.oracle, f.kind, f.family)
            if k not in seen_keys:
                seen_keys.add(k)
                print(
                    f"[NEW DISAGREEMENT] key={f.key} submode={f.submode} case={f.case_id} "
                    f"repro={f.reproducer_path or '-'} detail={f.detail[:140]}",
                    flush=True,
                )

    if not fuzz_only:
        grid_cases = generate_grid(args.profile, gen_set, base_seed)
        evals = _evaluate_wave(grid_cases, cfg, workers)
        _log_new(acc.ingest_wave(evals))
        report.wall_s = time.monotonic() - t_start
        if budget_s > 0.0:
            write_report_artifacts(report, out_dir)
            print(
                f"[wave 0 baseline] checked={report.cases_checked}/{report.cases_generated} "
                f"unexpected={report.unexpected_disagreements} allowlisted={report.allowlisted_disagreements} "
                f"wall={report.wall_s:.1f}s",
                flush=True,
            )
        if deadline is not None and time.monotonic() >= deadline:
            report.stopped_by_budget = True

    should_fuzz = fuzz_only or (budget_s > 0.0 and not report.stopped_by_budget)
    wave_idx = 0
    while should_fuzz:
        if args.stop_on_new_bug and report.unexpected_disagreements > 0:
            break
        if deadline is not None and time.monotonic() + 1.0 >= deadline:
            report.stopped_by_budget = True
            break

        wave_idx += 1
        w_seed = (
            base_seed if (fuzz_only and wave_idx == 1 and budget_s <= 0.0) else derive_wave_seed(base_seed, wave_idx)
        )
        if len(report.wave_seeds) < 500:
            report.wave_seeds.append(w_seed)

        wave_cases = generate_fuzz_wave(wave_idx, w_seed, int(args.wave_size), gen_set)
        evals = _evaluate_wave(wave_cases, cfg, workers)
        _log_new(acc.ingest_wave(evals))
        report.waves_completed += 1
        report.wall_s = time.monotonic() - t_start

        if budget_s > 0.0:
            write_report_artifacts(report, out_dir)
            print(
                f"[wave {wave_idx} | seed={w_seed}] checked={report.cases_checked}/{report.cases_generated} "
                f"unexpected={report.unexpected_disagreements} allowlisted={report.allowlisted_disagreements} "
                f"wall={report.wall_s:.1f}s/{budget_s:.0f}s",
                flush=True,
            )

        if deadline is None:
            break
        if time.monotonic() >= deadline:
            report.stopped_by_budget = True
            break

    if not fuzz_only and allowlist:
        report.stale_allowlist = sorted(allowlist - acc.hit_allowlist)

    report.wall_s = time.monotonic() - t_start
    write_report_artifacts(report, out_dir, fail_on_stale_allowlist=fail_on_stale)
    print(render_summary_markdown(report, fail_on_stale_allowlist=fail_on_stale))

    if report.oracle_errors > 0:
        return 2
    if report.unexpected_disagreements > 0:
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
        "soundness_ci.diff_fuzz",
        "--mode",
        "local",
        "--out",
        "/out",
        "--profile",
        args.profile,
        "--generators",
        args.generators,
        "--oracles",
        args.oracles,
        "--eva-configs",
        args.eva_configs,
        "--machdeps",
        args.machdeps,
        "--budget-seconds",
        str(args.budget_seconds),
        "--wave-size",
        str(args.wave_size),
        "--workers",
        str(args.workers),
        "--wp-provers",
        args.wp_provers,
        "--wp-timeout",
        str(args.wp_timeout),
        "--wp-models",
        args.wp_models,
        "--eacsl-modes",
        args.eacsl_modes,
        "--minimize-timeout",
        str(args.minimize_timeout),
        "--max-minimize",
        str(args.max_minimize),
    ]
    inner_args.append("--native-asan" if args.native_asan else "--no-native-asan")
    if args.native_opt_check:
        inner_args.append("--native-opt-check")
    if args.fail_on_stale_allowlist:
        inner_args.append("--fail-on-stale-allowlist")
    if args.seed is not None:
        inner_args.extend(["--seed", str(args.seed)])
    if args.fuzz_only:
        inner_args.append("--fuzz-only")
    if args.minimize:
        inner_args.append("--minimize")
    if args.stop_on_new_bug:
        inner_args.append("--stop-on-new-bug")
    if args.allowlist:
        allow_path = Path(args.allowlist).resolve()
        cmd.extend(["-v", f"{allow_path.as_posix()}:/diff_allowlist.json:ro"])
        inner_args.extend(["--allowlist", "/diff_allowlist.json"])

    cmd.extend([args.image, " ".join(inner_args)])
    return cmd


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Prototype 3: Targeted cross-oracle differential fuzzer for Frama-C.",
    )
    p.add_argument("--mode", choices=["auto", "local", "container"], default="auto")
    p.add_argument("--image", default="framac-analysis:latest", help="Docker image for --mode container")
    p.add_argument("--out", required=True, help="Output directory for report.json, summary.md, and reproducers/")
    p.add_argument("--profile", choices=["quick", "full", "fuzz"], default="quick")
    p.add_argument(
        "--generators",
        default="all",
        help="Comma-separated generators (gen_a,gen_b,gen_c,gen_d,gen_e,gen_f) or 'all'",
    )
    p.add_argument(
        "--oracles",
        default="all",
        help="Comma-separated oracles (native,print,constfold,eva,wp,eacsl) or 'all'",
    )
    p.add_argument(
        "--eva-configs",
        default="default",
        help="Named Eva configs, 'pr-matrix', 'full-matrix', or comma-separated list",
    )
    p.add_argument(
        "--machdeps",
        default="gcc_x86_64",
        help="Comma-separated Frama-C machdeps (e.g. gcc_x86_64,ppc_32)",
    )
    p.add_argument(
        "--native-asan",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable ASan+UBSan in native oracle with automatic UBSan fallback (default: True)",
    )
    p.add_argument(
        "--native-opt-check",
        action="store_true",
        help="Compare native GCC -O0 vs -O2 execution results",
    )
    p.add_argument(
        "--seed",
        default=None,
        help="Integer RNG seed or 'auto' for fresh entropy (defaults to 42 for grid runs, 'auto' when fuzzing)",
    )
    p.add_argument(
        "--budget-seconds",
        type=float,
        default=0.0,
        help="Time budget in seconds for continuous randomized fuzzing waves (0 = single pass)",
    )
    p.add_argument(
        "--fuzz-only",
        action="store_true",
        help="Skip deterministic baseline grid and run randomized fuzz waves immediately",
    )
    p.add_argument("--wave-size", type=int, default=12, help="Randomized cases per generator per fuzz wave")
    p.add_argument("--workers", type=int, default=4, help="Parallel worker threads")
    p.add_argument("--wp-provers", default="qed,z3,alt-ergo", help="WP prover list")
    p.add_argument("--wp-timeout", type=int, default=1, help="WP per-goal timeout in seconds")
    p.add_argument("--wp-models", default="Typed,Typed+real,Bytes", help="Comma-separated WP models")
    p.add_argument("--eacsl-modes", default="default,gmp-only", help="Comma-separated E-ACSL modes")
    p.add_argument("--minimize", action="store_true", help="Minimize new disagreements using cvise")
    p.add_argument("--minimize-timeout", type=int, default=60, help="Per-finding cvise timeout in seconds")
    p.add_argument("--max-minimize", type=int, default=10, help="Maximum unique disagreements to minimize per run")
    p.add_argument("--allowlist", default=None, help="Optional JSON allowlist of known disagreements")
    p.add_argument(
        "--fail-on-stale-allowlist",
        action="store_true",
        help="Exit 1 on deterministic runs when any allowlist entry has 0 hits",
    )
    p.add_argument("--stop-on-new-bug", action="store_true", help="Stop fuzzing after first wave with new bug")
    p.add_argument("--dry-run", action="store_true", help="Print container command without executing")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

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
            f"[dry-run local] out={args.out} profile={args.profile} generators={args.generators} "
            f"oracles={args.oracles} budget={args.budget_seconds}s"
        )
        return 0
    return run_local(args)


if __name__ == "__main__":
    raise SystemExit(main())
