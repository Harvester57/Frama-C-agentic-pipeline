"""CLI orchestrator for Prototype 1: Frama-C kernel transfer-function SMT soundness verifier.

Supports both:
  - Deterministic PR regression gating (`--profile quick --seed 42`), and
  - Time-budgeted randomized fuzzing (`--budget-seconds 19200 --seed auto`), which compiles the
    OCaml probe once, streams results wave-by-wave in O(1) memory across all 11 domains until
    the budget expires, prints real-time progress + immediate alerts on new soundness bugs, and
    records exact replay seeds and standalone .smt2 reproducers.

Runs either:
  - `--mode local`: directly inside `framac-analysis:latest` (where `frama-c`, `ocamlfind`,
    `z3`, and `cvc5` are on PATH), or
  - `--mode container`: from the host (Windows/Linux/CI), invoking `docker run --rm --network=none`
    on `--image framac-analysis:latest` and mounting the prototype + output directory.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Literal

from soundness_ci.schema import (
    CheckResult,
    DomainStats,
    EncodedQuery,
    ProbeRecord,
    RunReport,
    parse_probe_record,
)
from soundness_ci.smt_encoder import encode_record
from soundness_ci.solver import SolverName, solver_available, verify_queries

RunMode = Literal["auto", "local", "container"]

PROTOTYPE_ROOT = Path(__file__).resolve().parents[2]
OCAML_PROBE_SRC = PROTOTYPE_ROOT / "ocaml" / "transfer_probe.ml"

_MAX_STORED_NON_SOUND_OTHER = 200
_MAX_STORED_ALLOWLISTED_CE = 200
_MAX_STORED_UNEXPECTED_CE = 500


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


def load_allowlist(path: Path | None) -> set[str]:
    """Load an optional JSON allowlist of known open upstream ops (e.g. `ival_backward_mult_int_left`)."""
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        ops = data.get("allowlisted_ops", [])
        return {str(op) for op in ops}
    if isinstance(data, list):
        return {str(op) for op in data}
    raise ValueError(f"Invalid allowlist JSON in {path}")


def load_allowlist_crashes(path: Path | None) -> set[str]:
    """Load ops whose known upstream kernel crash (`logic == 'CRASH'`) is allowlisted.

    Unlike `allowlisted_ops`, crash allowlisting never suppresses an SMT `sat`
    soundness counterexample for the same op.
    """
    if path is None:
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        ops = data.get("allowlisted_crash_ops", [])
        return {str(op) for op in ops}
    if isinstance(data, list):
        return set()
    raise ValueError(f"Invalid allowlist JSON in {path}")


def _frama_c_version_local() -> str:
    proc = subprocess.run(["frama-c", "-version"], capture_output=True, text=True, encoding="utf-8", check=False)
    return proc.stdout.strip() or proc.stderr.strip()


def compile_ocaml_probe_local(probe_ml: Path, build_dir: Path) -> tuple[Path, float]:
    """Compile transfer_probe.ml once into a native .cmxs shared plugin."""
    t0 = time.monotonic()
    ml_copy = build_dir / "transfer_probe.ml"
    cmxs = build_dir / "transfer_probe.cmxs"
    ml_copy.write_bytes(probe_ml.read_bytes())

    compile_cmd = [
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
    comp = subprocess.run(compile_cmd, capture_output=True, text=True, encoding="utf-8", check=False)
    if comp.returncode != 0:
        raise RuntimeError(f"Failed to compile {probe_ml}:\n{comp.stderr}\n{comp.stdout}")
    return cmxs, time.monotonic() - t0


def execute_ocaml_probe_local(
    *,
    cmxs: Path,
    out_jsonl: Path,
    profile: str,
    seed: int,
    wave: int,
    wave_size: int,
    domains: str,
    extra_random: int | None,
) -> float:
    """Execute the already-compiled probe .cmxs for one grid or fuzz wave."""
    t0 = time.monotonic()
    env = os.environ.copy()
    env["SOUNDNESS_OUT"] = str(out_jsonl)
    env["SOUNDNESS_PROFILE"] = profile
    env["SOUNDNESS_SEED"] = str(seed)
    env["SOUNDNESS_WAVE"] = str(wave)
    env["SOUNDNESS_WAVE_SIZE"] = str(wave_size)
    env["SOUNDNESS_DOMAINS"] = domains
    if extra_random is not None:
        env["SOUNDNESS_EXTRA_RANDOM"] = str(extra_random)
    else:
        env.pop("SOUNDNESS_EXTRA_RANDOM", None)

    run_cmd = ["frama-c", "-no-autoload-plugins", "-load-module", str(cmxs)]
    run = subprocess.run(run_cmd, env=env, capture_output=True, text=True, encoding="utf-8", check=False)
    if run.returncode != 0:
        raise RuntimeError(f"Frama-C probe failed (rc={run.returncode}):\n{run.stderr}\n{run.stdout}")
    return time.monotonic() - t0


def _load_records(jsonl_path: Path) -> list[ProbeRecord]:
    records: list[ProbeRecord] = []
    with jsonl_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            records.append(parse_probe_record(json.loads(line)))
    return records


def _bump_stats(stats: DomainStats, res: CheckResult) -> None:
    stats.total += 1
    if res.status == "sound":
        stats.sound += 1
        if res.detail == "trivial":
            stats.trivial_sound += 1
    elif res.status == "unsound":
        if res.allowlisted:
            stats.unsound_allowlisted += 1
        else:
            stats.unsound += 1
    elif res.status == "unknown":
        stats.unknown += 1
    elif res.status == "timeout":
        stats.timeout += 1
    else:
        stats.error += 1


class ReportAccumulator:
    """Streaming O(1)-memory aggregator across waves, flushing counterexamples as they are found."""

    def __init__(
        self,
        *,
        out_dir: Path,
        frama_c_version: str,
        solver: SolverName,
        cross_check_solver: SolverName | None,
        profile: str,
        seed: int,
        domains: str,
        budget_seconds: float,
        fuzz_only: bool,
        wave_size: int,
        allowlisted_ops: set[str],
        allowlisted_crash_ops: set[str] | None = None,
        max_smt2_files: int = 100,
        max_smt2_per_op: int = 10,
    ) -> None:
        self.out_dir = out_dir
        self.allowlisted_ops = allowlisted_ops
        self.allowlisted_crash_ops = allowlisted_crash_ops if allowlisted_crash_ops is not None else set()
        self.max_smt2_files = max_smt2_files
        self.max_smt2_per_op = max_smt2_per_op
        self.smt2_dir = out_dir / "counterexamples"
        self.written_smt2 = 0
        self.written_per_op: dict[str, int] = {}
        self.allowlisted_ce_stored = 0
        self.unexpected_ce_stored = 0
        self.new_op_smt2_samples: dict[str, tuple[CheckResult, str]] = {}
        self.matched_allowlisted_ops: set[str] = set()
        self.matched_allowlisted_crash_ops: set[str] = set()
        self.report = RunReport(
            frama_c_version=frama_c_version,
            solver=solver,
            cross_check_solver=cross_check_solver,
            profile=profile,
            seed=seed,
            domains_requested=domains,
            budget_seconds=budget_seconds,
            fuzz_only=fuzz_only,
            wave_size=wave_size,
        )

    def _is_allowlisted(self, res: CheckResult) -> bool:
        if res.status != "unsound":
            return False
        if res.op in self.allowlisted_ops:
            return True
        return res.logic == "CRASH" and res.op in self.allowlisted_crash_ops

    def _record_allowlist_hit(self, res: CheckResult) -> None:
        if res.status != "unsound":
            return
        if res.op in self.allowlisted_ops:
            self.matched_allowlisted_ops.add(res.op)
        if res.logic == "CRASH" and res.op in self.allowlisted_crash_ops:
            self.matched_allowlisted_crash_ops.add(res.op)

    def compute_stale_allowlist(self) -> list[str]:
        """Return sorted allowlisted ops and crash-ops that had zero hits."""
        stale_ops = sorted(self.allowlisted_ops - self.matched_allowlisted_ops)
        stale_crashes = [
            f"crash:{op}" for op in sorted(self.allowlisted_crash_ops - self.matched_allowlisted_crash_ops)
        ]
        return stale_ops + stale_crashes

    def ingest_wave(self, results: list[tuple[CheckResult, EncodedQuery]]) -> list[CheckResult]:
        """Ingest one wave of results; return any newly discovered non-allowlisted counterexamples."""
        new_unexpected: list[CheckResult] = []
        # Process non-allowlisted counterexamples first so they always get .smt2 slots.
        ordered = sorted(
            results,
            key=lambda pair: (
                0 if (pair[0].status == "unsound" and not self._is_allowlisted(pair[0])) else 1,
                pair[0].record_id,
            ),
        )
        for res, query in ordered:
            is_allowlisted = self._is_allowlisted(res)
            if is_allowlisted:
                self._record_allowlist_hit(res)
            smt2_rel: str | None = None
            smt2_text: str | None = None
            op_written = self.written_per_op.get(res.op, 0)
            if res.status == "unsound" and not query.precheck_failure:
                # Always allow non-allowlisted bugs up to per-op cap even if allowlisted filled earlier slots.
                can_write = (op_written < self.max_smt2_per_op) and (
                    (not is_allowlisted) or (self.written_smt2 < self.max_smt2_files)
                )
                if can_write:
                    smt2_text = query.to_standalone_smt2()
                    smt2_path = self.smt2_dir / f"{res.record_id}.smt2"
                    _write_text_lf(smt2_path, smt2_text)
                    smt2_rel = f"counterexamples/{res.record_id}.smt2"
                    self.written_smt2 += 1
                    self.written_per_op[res.op] = op_written + 1

            final_res = CheckResult(
                record_id=res.record_id,
                domain=res.domain,
                op=res.op,
                status=res.status,
                pretty=res.pretty,
                elapsed_ms=res.elapsed_ms,
                logic=res.logic,
                witness=res.witness,
                detail=res.detail,
                cross_check=res.cross_check,
                smt2_path=smt2_rel,
                allowlisted=is_allowlisted,
                wave=res.wave,
                seed=res.seed,
            )

            _bump_stats(self.report.totals, final_res)
            d_stats = self.report.by_domain.setdefault(final_res.domain, DomainStats())
            _bump_stats(d_stats, final_res)
            o_stats = self.report.by_op.setdefault(final_res.op, DomainStats())
            _bump_stats(o_stats, final_res)

            if final_res.status == "unsound":
                if not is_allowlisted:
                    new_unexpected.append(final_res)
                    if self.unexpected_ce_stored < _MAX_STORED_UNEXPECTED_CE:
                        self.report.counterexamples.append(final_res)
                        self.unexpected_ce_stored += 1
                    if (
                        not query.precheck_failure
                        and final_res.op not in self.new_op_smt2_samples
                        and len(self.new_op_smt2_samples) < 20
                    ):
                        self.new_op_smt2_samples[final_res.op] = (
                            final_res,
                            smt2_text if smt2_text is not None else query.to_standalone_smt2(),
                        )
                elif self.allowlisted_ce_stored < _MAX_STORED_ALLOWLISTED_CE:
                    self.report.counterexamples.append(final_res)
                    self.allowlisted_ce_stored += 1
            elif final_res.status in ("unknown", "timeout", "error"):
                if len(self.report.non_sound_other) < _MAX_STORED_NON_SOUND_OTHER:
                    self.report.non_sound_other.append(final_res)

        return new_unexpected


def render_summary_markdown(
    report: RunReport,
    *,
    new_op_smt2_samples: dict[str, tuple[CheckResult, str]] | None = None,
    stale_allowlist: list[str] | None = None,
    fail_on_stale_allowlist: bool = False,
) -> str:
    t = report.totals
    stale = list(stale_allowlist or [])
    verdict = "PASS" if (t.unsound == 0 and t.error == 0 and not (fail_on_stale_allowlist and stale)) else "FAIL"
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
        f"# Frama-C Transfer-Function SMT Soundness Report ({verdict})",
        "",
        f"- **Frama-C:** `{report.frama_c_version}`",
        f"- **Mode / Base Seed / Domains:** `{mode_desc}` / `{report.seed}` / `{report.domains_requested}`",
        f"- **Budget:** `{budget_desc}`",
        f"- **Solver / Cross-check:** `{report.solver}` / `{report.cross_check_solver or 'none'}`",
        f"- **Wall time:** `{report.wall_s:.2f}s` (probe `{report.probe_wall_s:.2f}s`, verify `{report.verify_wall_s:.2f}s`)",
        f"- **Totals:** `{t.total}` checked — `{t.sound}` sound (`{t.trivial_sound}` trivial), "
        f"`{t.unsound}` unexpected unsound, `{t.unsound_allowlisted}` allowlisted unsound, "
        f"`{t.unknown}` unknown, `{t.timeout}` timeout, `{t.error}` error",
    ]
    if stale:
        lines.append(f"- **Stale allowlist entries:** `{len(stale)}` ({', '.join(f'`{entry}`' for entry in stale)})")
    lines.extend(
        [
            "",
            "## Results by Domain",
            "",
            "| Domain | Total | Sound | Unsound | Allowlisted | Unknown | Timeout | Error |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for dom, st in sorted(report.by_domain.items()):
        lines.append(
            f"| `{dom}` | {st.total} | {st.sound} | {st.unsound} | {st.unsound_allowlisted} | "
            f"{st.unknown} | {st.timeout} | {st.error} |"
        )

    if report.counterexamples:
        lines.extend(
            [
                "",
                "## Soundness Counterexamples (Grouped by Op)",
                "",
                "| Op | Count | Allowlisted | Wave / Seed | First Example | Witness | Cross-Check |",
                "| :--- | ---: | :---: | :--- | :--- | :--- | :--- |",
            ]
        )
        by_op_ce: dict[tuple[str, bool], list[CheckResult]] = {}
        for ce in report.counterexamples:
            by_op_ce.setdefault((ce.op, ce.allowlisted), []).append(ce)
        for (op, is_al), ces in sorted(by_op_ce.items()):
            first = ces[0]
            op_st = report.by_op.get(op)
            total_for_op = (op_st.unsound_allowlisted if is_al else op_st.unsound) if op_st else len(ces)
            wit = (first.witness or first.detail or "")[:110].replace("|", "/")
            pretty = first.pretty[:90].replace("|", "/")
            cc = first.cross_check or ("CRASH" if first.logic == "CRASH" else "-")
            al = "yes" if is_al else "no"
            ws = f"w{first.wave}/{first.seed}" if first.seed is not None else f"w{first.wave}"
            lines.append(f"| `{op}` | {total_for_op} | {al} | `{ws}` | `{pretty}` | `{wit}` | `{cc}` |")

        fuzz_new = [c for c in report.counterexamples if not c.allowlisted and c.wave > 0 and c.seed is not None]
        if fuzz_new:
            sample = fuzz_new[0]
            lines.extend(
                [
                    "",
                    "### Replay Command for First New Fuzz Counterexample",
                    "",
                    "```bash",
                    (
                        f"PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.runner "
                        f"--mode container --profile fuzz --seed {sample.seed} --wave-size {report.wave_size} "
                        f"--domains {sample.domain} --out /tmp/soundness-replay"
                    ),
                    "```",
                ]
            )

    if new_op_smt2_samples:
        lines.extend(["", "## Standalone SMT-LIB2 Reproducers (New Non-Allowlisted Ops)", ""])
        for op, (res, smt2_text) in sorted(new_op_smt2_samples.items()):
            lines.extend(
                [
                    f"<details><summary><code>{op}</code> ({res.record_id}, {res.cross_check or res.logic})</summary>",
                    "",
                    f"- **Pretty:** `{res.pretty}`",
                    f"- **Witness:** `{res.witness or res.detail or '-'}`",
                    "",
                    "```smt2",
                    smt2_text.rstrip("\n"),
                    "```",
                    "",
                    "</details>",
                    "",
                ]
            )

    if report.non_sound_other:
        lines.extend(
            [
                "",
                "## Unknown / Timeout / Error Cases (First 20)",
                "",
                "| ID | Op | Status | Logic | Detail |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for item in report.non_sound_other[:20]:
            det = (item.detail or "")[:100].replace("|", "/")
            lines.append(f"| `{item.record_id}` | `{item.op}` | `{item.status}` | `{item.logic}` | `{det}` |")

    if stale:
        lines.extend(
            [
                "",
                "## Stale Allowlist Entries (0 Hits)",
                "",
                "The following allowlisted entries produced zero hits on this deterministic run:",
                "",
            ]
        )
        for entry in stale:
            lines.append(f"- `{entry}`")

    return "\n".join(lines) + "\n"


def write_report_artifacts(
    report: RunReport,
    out_dir: Path,
    *,
    new_op_smt2_samples: dict[str, tuple[CheckResult, str]] | None = None,
    stale_allowlist: list[str] | None = None,
    fail_on_stale_allowlist: bool = False,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    stale = list(stale_allowlist or [])
    payload = {
        "tool": "transfer_function_smt",
        **report.to_dict(),
        "stale_allowlist": stale,
    }
    _write_text_lf(out_dir / "report.json", json.dumps(payload, indent=2) + "\n")
    _write_text_lf(
        out_dir / "summary.md",
        render_summary_markdown(
            report,
            new_op_smt2_samples=new_op_smt2_samples,
            stale_allowlist=stale,
            fail_on_stale_allowlist=fail_on_stale_allowlist,
        ),
    )
    if report.counterexamples:
        ce_lines = [json.dumps(ce.to_dict()) for ce in report.counterexamples]
        _write_text_lf(out_dir / "counterexamples.jsonl", "\n".join(ce_lines) + "\n")


def run_local(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    budget_s = float(args.budget_seconds)
    fuzz_only = bool(args.fuzz_only) or args.profile == "fuzz"
    base_seed = resolve_seed(args.seed, default_auto=(budget_s > 0.0 or fuzz_only))
    cross_solver: SolverName | None = None if args.cross_check_solver == "none" else args.cross_check_solver
    allowlist_path = Path(args.allowlist).resolve() if args.allowlist else None
    allowlist = load_allowlist(allowlist_path)
    allowlist_crashes = load_allowlist_crashes(allowlist_path)

    t_start = time.monotonic()
    deadline: float | None = (t_start + budget_s) if budget_s > 0.0 else None

    fc_version = "external-jsonl" if args.input_jsonl else _frama_c_version_local()
    acc = ReportAccumulator(
        out_dir=out_dir,
        frama_c_version=fc_version,
        solver=args.solver,
        cross_check_solver=cross_solver,
        profile=args.profile,
        seed=base_seed,
        domains=args.domains,
        budget_seconds=budget_s,
        fuzz_only=fuzz_only,
        wave_size=args.wave_size,
        allowlisted_ops=allowlist,
        allowlisted_crash_ops=allowlist_crashes,
        max_smt2_files=args.max_smt2_files,
        max_smt2_per_op=args.max_smt2_per_op,
    )
    report = acc.report
    seen_new_ops: set[str] = set()

    def _log_new_bugs(new_ces: list[CheckResult]) -> None:
        for ce in new_ces:
            key = f"{ce.op}:{ce.logic}" if ce.logic == "CRASH" else ce.op
            if key not in seen_new_ops:
                seen_new_ops.add(key)
                print(
                    f"[NEW SOUNDNESS BUG] op={ce.op} wave={ce.wave} seed={ce.seed} "
                    f"cross={ce.cross_check or ce.logic} pretty={ce.pretty} witness={ce.witness or ce.detail}",
                    flush=True,
                )

    if args.input_jsonl:
        records = _load_records(Path(args.input_jsonl).resolve())
        encoded = [(rec, encode_record(rec)) for rec in records]
        t_v = time.monotonic()
        res = verify_queries(
            encoded,
            solver=args.solver,
            cross_check_solver=cross_solver,
            timeout_ms=args.timeout_ms,
            workers=args.workers,
            deadline=deadline,
        )
        report.verify_wall_s += time.monotonic() - t_v
        _log_new_bugs(acc.ingest_wave(res))
        if deadline is not None and time.monotonic() >= deadline:
            report.stopped_by_budget = True
    else:
        with tempfile.TemporaryDirectory(prefix="fc_soundness_probe_") as tmp_s:
            tmp = Path(tmp_s)
            cmxs, comp_s = compile_ocaml_probe_local(Path(args.probe_ml).resolve(), tmp)
            report.probe_wall_s += comp_s

            # Optional deterministic baseline pass (wave 0)
            if not fuzz_only:
                grid_jsonl = out_dir / "probe.jsonl"
                report.probe_wall_s += execute_ocaml_probe_local(
                    cmxs=cmxs,
                    out_jsonl=grid_jsonl,
                    profile=args.profile,
                    seed=base_seed,
                    wave=0,
                    wave_size=args.wave_size,
                    domains=args.domains,
                    extra_random=args.extra_random,
                )
                encoded = [(rec, encode_record(rec)) for rec in _load_records(grid_jsonl)]
                t_v = time.monotonic()
                wave_res = verify_queries(
                    encoded,
                    solver=args.solver,
                    cross_check_solver=cross_solver,
                    timeout_ms=args.timeout_ms,
                    workers=args.workers,
                    deadline=deadline,
                )
                report.verify_wall_s += time.monotonic() - t_v
                _log_new_bugs(acc.ingest_wave(wave_res))
                report.wall_s = report.probe_wall_s + report.verify_wall_s
                if budget_s > 0.0:
                    checkpoint_stale = acc.compute_stale_allowlist() if allowlist_path is not None else []
                    write_report_artifacts(
                        report,
                        out_dir,
                        new_op_smt2_samples=acc.new_op_smt2_samples,
                        stale_allowlist=checkpoint_stale,
                        fail_on_stale_allowlist=bool(args.fail_on_stale_allowlist),
                    )
                    print(
                        f"[wave 0 baseline] total={report.totals.total} sound={report.totals.sound} "
                        f"new_unsound={report.totals.unsound} allowlisted={report.totals.unsound_allowlisted} "
                        f"wall={report.wall_s:.1f}s",
                        flush=True,
                    )

                if deadline is not None and time.monotonic() >= deadline:
                    report.stopped_by_budget = True

            # Randomized fuzzing waves: loop while budget remains (or 1 wave if --fuzz-only without budget)
            should_fuzz = fuzz_only or (budget_s > 0.0 and not report.stopped_by_budget)
            wave_idx = 0
            while should_fuzz:
                if args.stop_on_new_bug and report.totals.unsound > 0:
                    break
                if deadline is not None and time.monotonic() + 1.0 >= deadline:
                    report.stopped_by_budget = True
                    break

                wave_idx += 1
                w_seed = (
                    base_seed
                    if (fuzz_only and wave_idx == 1 and budget_s <= 0.0)
                    else derive_wave_seed(base_seed, wave_idx)
                )
                if len(report.wave_seeds) < 500:
                    report.wave_seeds.append(w_seed)
                wave_jsonl = tmp / f"wave_{wave_idx:04d}.jsonl"
                report.probe_wall_s += execute_ocaml_probe_local(
                    cmxs=cmxs,
                    out_jsonl=wave_jsonl,
                    profile="fuzz",
                    seed=w_seed,
                    wave=wave_idx,
                    wave_size=args.wave_size,
                    domains=args.domains,
                    extra_random=None,
                )
                encoded = [(rec, encode_record(rec)) for rec in _load_records(wave_jsonl)]
                wave_jsonl.unlink(missing_ok=True)
                t_v = time.monotonic()
                wave_res = verify_queries(
                    encoded,
                    solver=args.solver,
                    cross_check_solver=cross_solver,
                    timeout_ms=args.timeout_ms,
                    workers=args.workers,
                    deadline=deadline,
                )
                report.verify_wall_s += time.monotonic() - t_v
                _log_new_bugs(acc.ingest_wave(wave_res))
                report.waves_completed += 1
                report.wall_s = report.probe_wall_s + report.verify_wall_s

                if budget_s > 0.0:
                    # Flush checkpoint every wave so crashes/preemption never lose discoveries.
                    checkpoint_stale = (
                        acc.compute_stale_allowlist() if (not fuzz_only and allowlist_path is not None) else []
                    )
                    write_report_artifacts(
                        report,
                        out_dir,
                        new_op_smt2_samples=acc.new_op_smt2_samples,
                        stale_allowlist=checkpoint_stale,
                        fail_on_stale_allowlist=bool(args.fail_on_stale_allowlist),
                    )
                    if wave_idx <= 5 or wave_idx % 5 == 0 or report.totals.unsound > 0:
                        print(
                            f"[wave {wave_idx} | seed={w_seed}] total={report.totals.total} "
                            f"sound={report.totals.sound} new_unsound={report.totals.unsound} "
                            f"allowlisted={report.totals.unsound_allowlisted} "
                            f"timeout={report.totals.timeout} wall={report.wall_s:.1f}s/{budget_s:.0f}s",
                            flush=True,
                        )

                if deadline is None:
                    break
                if time.monotonic() >= deadline:
                    report.stopped_by_budget = True
                    break

    report.wall_s = report.probe_wall_s + report.verify_wall_s
    stale_allowlist = acc.compute_stale_allowlist() if (not fuzz_only and allowlist_path is not None) else []
    fail_on_stale = bool(args.fail_on_stale_allowlist)
    write_report_artifacts(
        report,
        out_dir,
        new_op_smt2_samples=acc.new_op_smt2_samples,
        stale_allowlist=stale_allowlist,
        fail_on_stale_allowlist=fail_on_stale,
    )

    print(
        render_summary_markdown(
            report,
            new_op_smt2_samples=acc.new_op_smt2_samples,
            stale_allowlist=stale_allowlist,
            fail_on_stale_allowlist=fail_on_stale,
        )
    )
    if report.totals.error > 0:
        return 2
    if report.totals.unsound > 0:
        return 1
    if args.fail_on_unknown and (report.totals.unknown > 0 or report.totals.timeout > 0):
        return 1
    if fail_on_stale and stale_allowlist:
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
        "soundness_ci.runner",
        "--mode",
        "local",
        "--probe-ml",
        "/soundness-ci/ocaml/transfer_probe.ml",
        "--out",
        "/out",
        "--profile",
        args.profile,
        "--domains",
        args.domains,
        "--solver",
        args.solver,
        "--cross-check-solver",
        args.cross_check_solver,
        "--timeout-ms",
        str(args.timeout_ms),
        "--workers",
        str(args.workers),
        "--max-smt2-files",
        str(args.max_smt2_files),
        "--max-smt2-per-op",
        str(args.max_smt2_per_op),
        "--budget-seconds",
        str(args.budget_seconds),
        "--wave-size",
        str(args.wave_size),
    ]
    if args.seed is not None:
        inner_args.extend(["--seed", str(args.seed)])
    if args.extra_random is not None:
        inner_args.extend(["--extra-random", str(args.extra_random)])
    if args.fuzz_only:
        inner_args.append("--fuzz-only")
    if args.stop_on_new_bug:
        inner_args.append("--stop-on-new-bug")
    if args.fail_on_unknown:
        inner_args.append("--fail-on-unknown")
    if args.fail_on_stale_allowlist:
        inner_args.append("--fail-on-stale-allowlist")
    if args.allowlist:
        allow_path = Path(args.allowlist).resolve()
        cmd.extend(["-v", f"{allow_path.as_posix()}:/allowlist.json:ro"])
        inner_args.extend(["--allowlist", "/allowlist.json"])

    cmd.extend([args.image, " ".join(inner_args)])
    return cmd


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Prototype 1: SMT transfer-function soundness verifier & fuzzer for Frama-C kernel lattices.",
    )
    p.add_argument("--mode", choices=["auto", "local", "container"], default="auto")
    p.add_argument("--image", default="framac-analysis:latest", help="Docker image for --mode container")
    p.add_argument("--probe-ml", default=str(OCAML_PROBE_SRC), help="Path to transfer_probe.ml")
    p.add_argument("--input-jsonl", default=None, help="Verify an existing probe JSONL file instead of running Frama-C")
    p.add_argument("--out", required=True, help="Output directory for report.json, summary.md, and counterexamples")
    p.add_argument("--profile", choices=["quick", "full", "fuzz"], default="quick")
    p.add_argument(
        "--seed",
        default=None,
        help="Integer RNG seed or 'auto' for fresh entropy (defaults to 42 for grid runs, 'auto' when fuzzing)",
    )
    p.add_argument("--domains", default="all", help="Comma-separated domain groups or 'all'")
    p.add_argument(
        "--extra-random", type=int, default=None, help="Override extra random sample count for grid profiles"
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
        help="Skip the deterministic boundary grid and run randomized fuzz waves immediately",
    )
    p.add_argument(
        "--wave-size",
        type=int,
        default=10,
        help="Random samples per op group in each fuzz wave (default: 10 -> ~580 cases/wave)",
    )
    p.add_argument(
        "--stop-on-new-bug",
        action="store_true",
        help="Stop fuzzing immediately after the first wave containing a non-allowlisted counterexample",
    )
    p.add_argument("--solver", choices=["z3", "cvc5"], default="z3")
    p.add_argument("--cross-check-solver", choices=["none", "z3", "cvc5"], default="cvc5")
    p.add_argument("--timeout-ms", type=int, default=2000)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--max-smt2-files", type=int, default=100)
    p.add_argument("--max-smt2-per-op", type=int, default=10)
    p.add_argument("--allowlist", default=None, help="Optional JSON file listing known allowlisted upstream ops")
    p.add_argument("--fail-on-unknown", action="store_true", help="Exit 1 if any query returns unknown or timeout")
    p.add_argument(
        "--fail-on-stale-allowlist",
        action="store_true",
        help="Exit 1 on deterministic runs when any allowlisted op or crash-op had zero hits",
    )
    p.add_argument("--dry-run", action="store_true", help="Print the container command without executing it")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    mode: RunMode = args.mode
    if mode == "auto":
        has_local_tools = (args.input_jsonl is not None or os.path.exists("/home/opam/.opam")) and solver_available(
            args.solver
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
            f"[dry-run local] out={args.out} profile={args.profile} domains={args.domains} "
            f"budget={args.budget_seconds}s fuzz_only={args.fuzz_only} solver={args.solver}"
        )
        return 0
    return run_local(args)


if __name__ == "__main__":
    raise SystemExit(main())
