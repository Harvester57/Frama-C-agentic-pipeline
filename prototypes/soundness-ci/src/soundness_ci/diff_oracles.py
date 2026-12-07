"""Five cross-checked verification/compilation oracles for Prototype 3.

Oracles:
  1. native: GCC + Clang (-O0 -ffp-contract=off -fsanitize=address,undefined) ground truth
     with graceful UBSan fallback and optional -O0 vs -O2 agreement check
  2. print / constfold: `frama-c -print` and `frama-c -constfold -print` recompiled with GCC
  3. eva: `frama-c -eva` across configurable domains, flags, and machdeps
  4. wp: `frama-c -wp -wp-rte` across Typed, +real, and Bytes (false Valid assertions, crashes)
  5. eacsl: `e-acsl-gcc` (default and -g gmp-only; compilation, false aborts, missed violations)
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from soundness_ci.diff_schema import (
    ALL_ORACLES,
    EVA_CONFIG_FLAGS,
    EvaConfigName,
    GeneratedCase,
    OracleVerdict,
)

_CRASH_MARKERS: tuple[str, ...] = (
    "Unexpected error",
    "Please report as 'crash'",
    "Fatal error",
    "AbortFatal",
    "Assert_failure",
    "Invalid_argument",
    "Match_failure",
    "Not_found",
    "Stack_overflow",
    "Segmentation fault",
    "Uncaught exception",
    "[kernel] Anomaly",
)

_UBSAN_MARKERS: tuple[str, ...] = (
    "runtime error:",
    "UndefinedBehaviorSanitizer",
)

_ASAN_MARKERS: tuple[str, ...] = (
    "AddressSanitizer",
    "ERROR: AddressSanitizer",
    "LeakSanitizer",
    "SUMMARY: AddressSanitizer",
)

_ASAN_INIT_FAIL_MARKERS: tuple[str, ...] = (
    "LeakSanitizer has encountered a fatal error",
    "Shadow memory range interleaves",
    "AddressSanitizer failed to allocate",
    "ASan runtime does not come first",
    "failed to intercept",
    "ptrace",
    "Unable to open /proc",
)

_ASAN_REAL_BUG_MARKERS: tuple[str, ...] = (
    "heap-buffer-overflow",
    "stack-buffer-overflow",
    "global-buffer-overflow",
    "heap-use-after-free",
    "stack-use-after-return",
    "stack-use-after-scope",
    "attempting free on address",
    "attempting double-free",
    "SEGV on unknown address",
)

_ASAN_COMPILE_UNSUPPORTED_MARKERS: tuple[str, ...] = (
    "cannot find -lasan",
    "libasan",
    "unrecognized command-line option '-fsanitize=address",
    "unsupported option '-fsanitize=address",
)

_SAFE_TAG_RE = re.compile(r"[^A-Za-z0-9._-]+")

_EVA_NONTERM_RE = re.compile(r"NON\s+TERMINATING\s+FUNCTION", re.IGNORECASE)
_REPORT_PROP_LINE_RE = re.compile(
    r"^\[\s*(?P<tag>Valid|Unknown|Alarm|Dead|Unreachable|Invalid)\s*\]\s+"
    r"(?P<kind>Assertion|Check|Invariant|Post-condition|Pre-condition|Instance|Assigns|Terminates|Behavior|Default behavior)"
    r"(?:\s+'(?P<label>[^']+)')?"
    r"(?:\s*\(\s*\"(?P<file>[^\"]+)\"\s*,\s*line\s+(?P<line>\d+)\s*\))?",
    re.IGNORECASE,
)
_EACSL_IGNORED_RE = re.compile(
    r"(?:E-ACSL construct.*not yet supported|Ignoring annotation|not yet implemented|unimplemented feature)",
    re.IGNORECASE | re.DOTALL,
)
_EACSL_USER_ERR_RE = re.compile(r"\[(?:e-acsl|kernel)[^\]]*\]\s*(?:[^:\n]+:\d+:\s*)?User Error:", re.IGNORECASE)
_EACSL_ABORT_MARKERS: tuple[str, ...] = (
    "Assertion failed:",
    "Precondition failed:",
    "Postcondition failed:",
    "E-ACSL RTE failed:",
)


@dataclass(frozen=True)
class OracleConfig:
    """Configuration for cross-oracle evaluation."""

    machdep: str = "gcc_x86_64"
    machdeps: tuple[str, ...] = ("gcc_x86_64",)
    eva_configs: tuple[str, ...] = ("default",)
    native_asan: bool = True
    native_opt_check: bool = False
    compile_timeout_s: int = 15
    run_timeout_s: int = 5
    fc_timeout_s: int = 25
    wp_provers: str = "qed,z3,alt-ergo"
    wp_timeout_s: int = 1
    wp_models: tuple[str, ...] = ("Typed", "Typed+real", "Bytes")
    eacsl_modes: tuple[str, ...] = ("default", "gmp-only")
    require_both_compilers: bool = True
    enabled_oracles: tuple[str, ...] = ALL_ORACLES


@dataclass(frozen=True)
class NativeResult:
    """Exact ground-truth behavior from native compiler execution."""

    returncode: int
    stdout: str
    gcc_ok: bool
    clang_ok: bool


@dataclass
class CaseEvaluation:
    """Full cross-oracle result for one generated micro-program."""

    case: GeneratedCase
    native: NativeResult | None = None
    verdicts: list[OracleVerdict] = field(default_factory=list)
    skipped_reason: str | None = None


def has_crash_signature(text: str, returncode: int) -> bool:
    """Return True if tool output or exit code indicates an internal crash/exception."""
    if returncode < 0 or returncode >= 125:
        return True
    return any(marker in text for marker in _CRASH_MARKERS)


def _has_ubsan(text: str) -> bool:
    return any(marker in text for marker in _UBSAN_MARKERS)


def _has_sanitizer_error(text: str) -> bool:
    return _has_ubsan(text) or any(marker in text for marker in _ASAN_MARKERS)


def _is_asan_init_failure(text: str) -> bool:
    if any(bug in text for bug in _ASAN_REAL_BUG_MARKERS):
        return False
    lower = text.lower()
    return any(marker.lower() in lower for marker in _ASAN_INIT_FAIL_MARKERS)


def _is_asan_compile_unsupported(text: str) -> bool:
    lower = text.lower()
    return any(marker.lower() in lower for marker in _ASAN_COMPILE_UNSUPPORTED_MARKERS)


def build_native_compile_cmd(
    cbin: str,
    src_path: Path,
    exe_path: Path,
    case: GeneratedCase,
    *,
    opt_level: str = "-O0",
    use_asan: bool = True,
) -> list[str]:
    """Construct the native GCC/Clang compile command with ASan+UBSan or UBSan-only."""
    san_flag = "-fsanitize=address,undefined" if use_asan else "-fsanitize=undefined"
    return [
        cbin,
        opt_level,
        "-ffp-contract=off",
        san_flag,
        "-fno-sanitize-recover=all",
        *case.extra_c_flags,
        str(src_path),
        "-lm",
        "-o",
        str(exe_path),
    ]


def build_sanitizer_env(*, use_asan: bool) -> dict[str, str]:
    """Build runtime environment for native sanitizer execution."""
    env = dict(os.environ)
    env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
    if use_asan:
        env["ASAN_OPTIONS"] = "detect_leaks=0:halt_on_error=1"
    return env


def _effective_machdeps(cfg: OracleConfig) -> tuple[str, ...]:
    if cfg.machdeps and cfg.machdeps != ("gcc_x86_64",):
        return cfg.machdeps
    if cfg.machdep != "gcc_x86_64":
        return (cfg.machdep,)
    return cfg.machdeps or (cfg.machdep,)


def _run_cmd(
    cmd: list[str],
    *,
    timeout_s: int,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str, bool]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr, False
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return -1, out, err, True


def _compile_and_run_native(
    *,
    cname: str,
    cbin: str,
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    cfg: OracleConfig,
    opt_level: str,
    allow_asan: bool,
    tag_suffix: str = "",
) -> tuple[tuple[int, str] | None, str | None, bool]:
    """Compile and run with one compiler; falls back from ASan+UBSan to UBSan-only on ASan init limits.

    Returns ((rc, stdout), error_detail, is_sanitizer_or_crash).
    """
    modes = (True, False) if allow_asan else (False,)
    last_detail = ""
    for idx, use_asan in enumerate(modes):
        san_tag = "asan" if use_asan else "ubsan"
        exe_path = work_dir / f"native_{cname}_{san_tag}{tag_suffix}"
        comp_cmd = build_native_compile_cmd(
            cbin,
            src_path,
            exe_path,
            case,
            opt_level=opt_level,
            use_asan=use_asan,
        )
        rc_c, out_c, err_c, to_c = _run_cmd(comp_cmd, timeout_s=cfg.compile_timeout_s)
        comp_log = (err_c or out_c).strip()
        if to_c or rc_c != 0:
            if use_asan and idx + 1 < len(modes) and _is_asan_compile_unsupported(out_c + "\n" + err_c):
                continue
            last_detail = f"{cname} {opt_level} compile failed (rc={rc_c}, timeout={to_c}): {comp_log[:240]}"
            return None, last_detail, True

        run_env = build_sanitizer_env(use_asan=use_asan)
        rc_r, out_r, err_r, to_r = _run_cmd([str(exe_path)], timeout_s=cfg.run_timeout_s, env=run_env)
        combined = out_r + "\n" + err_r
        if to_r or rc_r < 0 or rc_r >= 125 or _has_sanitizer_error(combined):
            if use_asan and idx + 1 < len(modes) and not to_r and _is_asan_init_failure(combined):
                continue
            last_detail = (
                f"{cname} {opt_level} runtime UB/crash/timeout (rc={rc_r}, timeout={to_r}): {combined.strip()[:240]}"
            )
            return None, last_detail, True
        return (rc_r, out_r), None, False

    return None, last_detail, True


def run_native_oracle(
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    cfg: OracleConfig,
) -> tuple[NativeResult | None, OracleVerdict, str | None]:
    """Oracle 1: Compile and execute with GCC and Clang under ASan+UBSan (with UBSan fallback)."""
    t0 = time.monotonic()
    gcc_bin = shutil.which("gcc")
    clang_bin = shutil.which("clang")
    if not gcc_bin:
        return (
            None,
            OracleVerdict("native", "gcc+clang", "error", "missing_compiler", "gcc not found on PATH", 0.0),
            None,
        )
    use_clang = bool(clang_bin) and ("gcc_only_native" not in case.oracle_hints)
    if cfg.require_both_compilers and not clang_bin and ("gcc_only_native" not in case.oracle_hints):
        return (
            None,
            OracleVerdict("native", "gcc+clang", "error", "missing_compiler", "clang not found on PATH", 0.0),
            None,
        )

    outputs: dict[str, tuple[int, str]] = {}
    compilers = [("gcc", gcc_bin)] + ([("clang", clang_bin)] if use_clang and clang_bin else [])
    for cname, cbin in compilers:
        res, err_detail, _ = _compile_and_run_native(
            cname=cname,
            cbin=cbin,
            src_path=src_path,
            work_dir=work_dir,
            case=case,
            cfg=cfg,
            opt_level="-O0",
            allow_asan=cfg.native_asan,
        )
        if res is None:
            elapsed = (time.monotonic() - t0) * 1000.0
            return (
                None,
                OracleVerdict("native", cname, "skipped", "ub_or_compile", err_detail or "native failed", elapsed),
                "ub_or_compile",
            )
        outputs[cname] = res

    gcc_rc, gcc_out = outputs["gcc"]
    if "clang" in outputs:
        clang_rc, clang_out = outputs["clang"]
        if (gcc_rc, gcc_out) != (clang_rc, clang_out):
            elapsed = (time.monotonic() - t0) * 1000.0
            detail = f"gcc (rc={gcc_rc}) != clang (rc={clang_rc})"
            return (
                None,
                OracleVerdict("native", "gcc+clang", "skipped", "compiler_disagreement", detail, elapsed),
                "compiler_disagreement",
            )

    if cfg.native_opt_check:
        res_o2, err_o2, _ = _compile_and_run_native(
            cname="gcc",
            cbin=gcc_bin,
            src_path=src_path,
            work_dir=work_dir,
            case=case,
            cfg=cfg,
            opt_level="-O2",
            allow_asan=False,
            tag_suffix="_o2",
        )
        if res_o2 is None:
            elapsed = (time.monotonic() - t0) * 1000.0
            return (
                None,
                OracleVerdict("native", "gcc-O2", "skipped", "ub_or_compile", err_o2 or "gcc -O2 failed", elapsed),
                "ub_or_compile",
            )
        if res_o2 != (gcc_rc, gcc_out):
            elapsed = (time.monotonic() - t0) * 1000.0
            detail = f"gcc -O0 (rc={gcc_rc}) != gcc -O2 (rc={res_o2[0]})"
            return (
                None,
                OracleVerdict("native", "gcc-O0-vs-O2", "skipped", "compiler_disagreement", detail, elapsed),
                "compiler_disagreement",
            )

    if case.c_truth_encoded and case.expected_truth is not None:
        observed_truth = (gcc_rc & 1) == 1
        if observed_truth != case.expected_truth:
            elapsed = (time.monotonic() - t0) * 1000.0
            detail = f"Encoded C truth {observed_truth} != generator expected_truth {case.expected_truth} (rc={gcc_rc})"
            return (
                None,
                OracleVerdict("native", "gcc+clang", "skipped", "generator_truth_mismatch", detail, elapsed),
                "ub_or_compile",
            )

    elapsed = (time.monotonic() - t0) * 1000.0
    nat = NativeResult(returncode=gcc_rc, stdout=gcc_out, gcc_ok=True, clang_ok=("clang" in outputs))
    return nat, OracleVerdict("native", "gcc+clang", "ok", None, f"rc={gcc_rc}", elapsed), None


def run_print_oracle(
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    native: NativeResult,
    cfg: OracleConfig,
    *,
    constfold: bool,
) -> OracleVerdict:
    """Oracle 2: `frama-c [-constfold] -print` recompiled with GCC and executed."""
    oracle_name = "constfold" if constfold else "print"
    submode = "-constfold -print" if constfold else "-print"
    if "skip_print" in case.oracle_hints:
        return OracleVerdict(oracle_name, submode, "skipped", "hint_skip_print", "Skipped by oracle_hints", 0.0)
    t0 = time.monotonic()

    printed_c = work_dir / f"{oracle_name}.c"
    fc_cmd = [
        "frama-c",
        "-no-frama-c-stdlib",
        "-machdep",
        cfg.machdep,
        "-no-unicode",
        *case.extra_fc_flags,
    ]
    if constfold:
        fc_cmd.append("-constfold")
    fc_cmd.extend(["-print", str(src_path), "-ocode", str(printed_c)])

    rc_fc, out_fc, err_fc, to_fc = _run_cmd(fc_cmd, timeout_s=cfg.fc_timeout_s)
    elapsed = (time.monotonic() - t0) * 1000.0
    fc_log = out_fc + "\n" + err_fc
    if to_fc:
        return OracleVerdict(oracle_name, submode, "timeout", f"{oracle_name}_timeout", "frama-c timed out", elapsed)
    if has_crash_signature(fc_log, rc_fc):
        return OracleVerdict(
            oracle_name, submode, "disagreement", f"{oracle_name}_fc_crash", fc_log.strip()[:300], elapsed
        )
    if rc_fc != 0 or not printed_c.exists():
        return OracleVerdict(
            oracle_name,
            submode,
            "disagreement",
            f"{oracle_name}_fc_reject",
            f"frama-c rc={rc_fc}: {fc_log.strip()[:260]}",
            elapsed,
        )

    exe_path = work_dir / f"{oracle_name}_bin"
    gcc_cmd = [
        "gcc",
        "-O0",
        "-ffp-contract=off",
        "-fsanitize=undefined",
        "-fno-sanitize-recover=all",
        *case.extra_c_flags,
        str(printed_c),
        "-lm",
        "-o",
        str(exe_path),
    ]
    rc_g, out_g, err_g, to_g = _run_cmd(gcc_cmd, timeout_s=cfg.compile_timeout_s)
    elapsed = (time.monotonic() - t0) * 1000.0
    if to_g or rc_g != 0:
        return OracleVerdict(
            oracle_name,
            submode,
            "disagreement",
            f"{oracle_name}_compile_fail",
            f"GCC failed to compile printed C (rc={rc_g}): {(err_g or out_g).strip()[:260]}",
            elapsed,
        )

    rc_r, out_r, err_r, to_r = _run_cmd([str(exe_path)], timeout_s=cfg.run_timeout_s)
    elapsed = (time.monotonic() - t0) * 1000.0
    run_combined = out_r + "\n" + err_r
    if to_r or rc_r < 0 or rc_r >= 125 or _has_ubsan(run_combined):
        return OracleVerdict(
            oracle_name,
            submode,
            "disagreement",
            f"{oracle_name}_runtime_ub",
            f"Printed binary crashed/UB (rc={rc_r}, timeout={to_r}): {run_combined.strip()[:240]}",
            elapsed,
        )
    if (rc_r, out_r) != (native.returncode, native.stdout):
        return OracleVerdict(
            oracle_name,
            submode,
            "disagreement",
            f"{oracle_name}_runtime_mismatch",
            f"Printed binary (rc={rc_r}) != native (rc={native.returncode})",
            elapsed,
        )
    return OracleVerdict(oracle_name, submode, "ok", None, f"rc={rc_r}", elapsed)


def parse_eva_report(
    *,
    stdout: str,
    csv_text: str,
    returncode: int,
    case: GeneratedCase,
    elapsed_ms: float = 0.0,
    submode: str = "-eva",
    crash_only: bool = False,
) -> OracleVerdict:
    """Pure parser for Eva + Report outputs."""
    if has_crash_signature(stdout, returncode):
        return OracleVerdict("eva", submode, "disagreement", "eva_crash", stdout.strip()[:300], elapsed_ms)

    if returncode != 0:
        lower = stdout.lower()
        if (
            "does not support" in lower
            or "not yet supported" in lower
            or "not yet implemented" in lower
            or "unimplemented feature" in lower
        ):
            return OracleVerdict("eva", submode, "skipped", "eva_unsupported", stdout.strip()[:300], elapsed_ms)
        return OracleVerdict("eva", submode, "disagreement", "eva_user_error", stdout.strip()[:300], elapsed_ms)

    if crash_only:
        return OracleVerdict("eva", submode, "ok", None, "crash_only_ok", elapsed_ms)

    has_false_ensures = (case.expected_truth is False) and ("has_false_ensures" in case.oracle_hints)
    if _EVA_NONTERM_RE.search(stdout) and not has_false_ensures:
        return OracleVerdict(
            "eva",
            submode,
            "disagreement",
            "eva_dead_reached",
            "Eva reported NON TERMINATING FUNCTION on UB-free concrete program",
            elapsed_ms,
        )

    labels_status: dict[str, str] = {}
    label_lines: dict[str, int] = {}
    for raw_ln in stdout.splitlines():
        m = _REPORT_PROP_LINE_RE.match(raw_ln.strip())
        if not m:
            continue
        lbl = m.group("label")
        tag = m.group("tag")
        ln_s = m.group("line")
        if lbl:
            labels_status[lbl] = tag
            if ln_s:
                label_lines[lbl] = int(ln_s)

    if (
        not has_false_ensures
        and case.reach_prop
        and labels_status.get(case.reach_prop, "").lower() in ("dead", "unreachable")
    ):
        return OracleVerdict(
            "eva",
            submode,
            "disagreement",
            "eva_dead_reached",
            f"Eva marked reachable property '{case.reach_prop}' as {labels_status[case.reach_prop]}",
            elapsed_ms,
        )

    target_line = label_lines.get(case.target_prop) if case.target_prop else None
    csv_rows: list[dict[str, str]] = []
    if csv_text.strip():
        reader = csv.DictReader(io.StringIO(csv_text), delimiter="\t")
        for row in reader:
            csv_rows.append({(k or "").strip().lower(): (v or "").strip() for k, v in row.items()})

    for row in csv_rows:
        p_kind = row.get("property kind", "").lower()
        p_status = row.get("status", "").lower()
        p_line_s = row.get("line", "")
        p_line = int(p_line_s) if p_line_s.isdigit() else None
        p_text = row.get("property", "")

        is_target_false = (
            case.expected_truth is False
            and (
                p_kind in ("user assertion", "user check", "ensures", "user ensures", "post-condition", "postcondition")
                or (
                    has_false_ensures
                    and ("ensures" in p_kind or "post-condition" in p_kind or "postcondition" in p_kind)
                )
            )
            and (target_line is None or p_line == target_line)
        )
        if p_status in ("invalid", "invalid or unreachable") and not is_target_false:
            return OracleVerdict(
                "eva",
                submode,
                "disagreement",
                "eva_red_alarm",
                f"Eva emitted red '{row.get('status')}' on {p_kind} at line {p_line_s}: {p_text[:160]}",
                elapsed_ms,
            )

    if case.target_prop and case.target_prop in labels_status:
        t_status = labels_status[case.target_prop].lower()
        if case.expected_truth is True and t_status in ("invalid", "alarm", "dead", "unreachable"):
            return OracleVerdict(
                "eva",
                submode,
                "disagreement",
                "eva_false_invalid_assert",
                f"Eva marked runtime-true '{case.target_prop}' as {labels_status[case.target_prop]}",
                elapsed_ms,
            )
        if case.expected_truth is False and t_status == "valid":
            return OracleVerdict(
                "eva",
                submode,
                "disagreement",
                "eva_unsound_valid",
                f"Eva proved runtime-false '{case.target_prop}' Valid",
                elapsed_ms,
            )

    return OracleVerdict("eva", submode, "ok", None, f"csv_rows={len(csv_rows)}", elapsed_ms)


def build_eva_command(
    src_path: Path,
    eva_csv: Path,
    case: GeneratedCase,
    *,
    config_name: str,
    machdep: str,
) -> list[str]:
    """Construct the `frama-c -eva` command line for a named Eva configuration and machdep."""
    if config_name not in EVA_CONFIG_FLAGS:
        raise ValueError(f"Unknown Eva configuration: {config_name}")
    base_cmd = [
        "frama-c",
        "-machdep",
        machdep,
        "-no-unicode",
        *case.extra_fc_flags,
        str(src_path),
        "-eva",
    ]
    if config_name == "then-roundtrip":
        base_cmd.extend(
            [
                "-eva-warn-key",
                "alarm=active",
                "-then",
                "-eva-slevel",
                "40",
                "-then",
                "-eva-slevel",
                "0",
                "-then",
                "-report",
                "-report-csv",
                str(eva_csv),
            ]
        )
        return base_cmd

    eva_flags = EVA_CONFIG_FLAGS[config_name]  # type: ignore[index]
    base_cmd.extend(
        [
            *eva_flags,
            "-eva-warn-key",
            "alarm=active",
            "-then",
            "-report",
            "-report-csv",
            str(eva_csv),
        ]
    )
    return base_cmd


def run_eva_oracle(
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    cfg: OracleConfig,
    *,
    config_name: EvaConfigName | str | None = None,
    machdep: str | None = None,
    submode: str | None = None,
    crash_only: bool = False,
) -> OracleVerdict:
    """Oracle 3 (single config): Frama-C Eva + Report."""
    resolved_config = config_name if config_name is not None else (cfg.eva_configs[0] if cfg.eva_configs else "default")
    resolved_machdep = machdep if machdep is not None else cfg.machdep
    resolved_submode = submode if submode is not None else resolved_config
    safe_tag = _SAFE_TAG_RE.sub("_", f"{resolved_config}_{resolved_machdep}").strip("_")

    t0 = time.monotonic()
    eva_csv = work_dir / f"eva_report_{safe_tag}.csv"
    cmd = build_eva_command(
        src_path,
        eva_csv,
        case,
        config_name=resolved_config,
        machdep=resolved_machdep,
    )
    rc, out, err, timed_out = _run_cmd(cmd, timeout_s=cfg.fc_timeout_s)
    elapsed = (time.monotonic() - t0) * 1000.0
    if timed_out:
        return OracleVerdict(
            "eva",
            resolved_submode,
            "timeout",
            "eva_timeout",
            f"frama-c -eva ({resolved_submode}) timed out",
            elapsed,
        )
    csv_text = eva_csv.read_text(encoding="utf-8", errors="replace") if eva_csv.exists() else ""
    return parse_eva_report(
        stdout=out + "\n" + err,
        csv_text=csv_text,
        returncode=rc,
        case=case,
        elapsed_ms=elapsed,
        submode=resolved_submode,
        crash_only=crash_only,
    )


def run_eva_oracles(
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    cfg: OracleConfig,
) -> list[OracleVerdict]:
    """Oracle 3 (multi-config & multi-machdep): Frama-C Eva + Report."""
    configs = cfg.eva_configs or ("default",)
    machdeps = _effective_machdeps(cfg)
    primary_machdep = machdeps[0]

    verdicts: list[OracleVerdict] = []
    for m_idx, machdep in enumerate(machdeps):
        is_secondary = m_idx > 0 or (len(machdeps) > 1 and machdep != primary_machdep)
        crash_only = is_secondary and (
            "endian_sensitive" in case.oracle_hints or "machdep_sensitive" in case.oracle_hints
        )
        for config_name in configs:
            submode = f"{config_name}@{machdep}" if is_secondary else config_name
            verdicts.append(
                run_eva_oracle(
                    src_path,
                    work_dir,
                    case,
                    cfg,
                    config_name=config_name,
                    machdep=machdep,
                    submode=submode,
                    crash_only=crash_only,
                )
            )
    return verdicts


def _wp_goal_matches_target(goal: dict[str, Any], target_prop: str) -> bool:
    prop = str(goal.get("property", ""))
    goal_name = str(goal.get("goal", ""))
    return (
        prop == target_prop
        or prop.endswith(f"_{target_prop}")
        or prop.startswith(target_prop)
        or goal_name.endswith(f"_{target_prop}")
    )


def parse_wp_report(
    *,
    stdout: str,
    wp_json_data: list[dict[str, Any]] | None,
    returncode: int,
    model: str,
    case: GeneratedCase,
    elapsed_ms: float = 0.0,
) -> OracleVerdict:
    """Pure parser for WP JSON report and CLI output."""
    if has_crash_signature(stdout, returncode):
        return OracleVerdict("wp", model, "disagreement", "wp_crash", stdout.strip()[:300], elapsed_ms)

    if returncode != 0 or wp_json_data is None:
        lower = stdout.lower()
        if "unimplemented feature" in lower or "not yet implemented" in lower or "not supported" in lower:
            return OracleVerdict("wp", model, "skipped", "wp_unimplemented", stdout.strip()[:220], elapsed_ms)
        if "user error" in lower:
            if model != "Typed":
                return OracleVerdict("wp", model, "skipped", "wp_model_unsupported", stdout.strip()[:220], elapsed_ms)
            return OracleVerdict("wp", model, "disagreement", "wp_user_error", stdout.strip()[:260], elapsed_ms)
        return OracleVerdict("wp", model, "error", "wp_failed", f"rc={returncode}: {stdout.strip()[:240]}", elapsed_ms)

    if model == "Typed+real" and "fp_rounding_sensitive" in case.oracle_hints:
        return OracleVerdict("wp", model, "ok", None, "fp_rounding_sensitive (crash check only)", elapsed_ms)

    if case.expected_truth is False and case.target_prop:
        for goal in wp_json_data:
            if not _wp_goal_matches_target(goal, case.target_prop):
                continue
            verdict = str(goal.get("verdict", "")).lower()
            if verdict == "valid":
                provers = [str(p.get("prover")) for p in goal.get("provers", []) if p.get("success")]
                prover_s = ",".join(provers) or "unknown"
                return OracleVerdict(
                    "wp",
                    model,
                    "disagreement",
                    "wp_unsound_valid",
                    f"WP ({model}, {prover_s}) proved false property '{goal.get('property')}' Valid",
                    elapsed_ms,
                )

    return OracleVerdict("wp", model, "ok", None, f"goals={len(wp_json_data)}", elapsed_ms)


def run_wp_oracles(src_path: Path, work_dir: Path, case: GeneratedCase, cfg: OracleConfig) -> list[OracleVerdict]:
    """Oracle 4: Frama-C WP + RTE across configured memory/arithmetic models."""
    if "skip_wp" in case.oracle_hints or "eva_only" in case.oracle_hints:
        default_model = cfg.wp_models[0] if cfg.wp_models else "Typed"
        return [OracleVerdict("wp", default_model, "skipped", "hint_skip_wp", "Skipped by oracle_hints", 0.0)]
    verdicts: list[OracleVerdict] = []
    for model in cfg.wp_models:
        t0 = time.monotonic()
        wp_json = work_dir / f"wp_{model.replace('+', '_')}.json"
        cmd = [
            "frama-c",
            "-machdep",
            cfg.machdep,
            "-no-unicode",
            *case.extra_fc_flags,
            str(src_path),
            "-wp",
        ]
        if model == "Typed+real":
            cmd.extend(["-wp-model", "+real"])
        elif model == "Bytes":
            cmd.extend(["-wp-model", "Bytes"])
        elif model != "Typed":
            cmd.extend(["-wp-model", model])

        cmd.extend(
            [
                "-wp-rte",
                "-wp-cache",
                "none",
                "-wp-prover",
                cfg.wp_provers,
                "-wp-timeout",
                str(cfg.wp_timeout_s),
                "-wp-par",
                "2",
                "-wp-report-json",
                str(wp_json),
            ]
        )
        rc, out, err, timed_out = _run_cmd(cmd, timeout_s=cfg.fc_timeout_s)
        elapsed = (time.monotonic() - t0) * 1000.0
        if timed_out:
            verdicts.append(OracleVerdict("wp", model, "timeout", "wp_timeout", f"WP ({model}) timed out", elapsed))
            continue

        data: list[dict[str, Any]] | None = None
        if wp_json.exists():
            try:
                loaded = json.loads(wp_json.read_text(encoding="utf-8", errors="replace"))
                if isinstance(loaded, list):
                    data = loaded
            except json.JSONDecodeError:
                data = None

        verdicts.append(
            parse_wp_report(
                stdout=out + "\n" + err,
                wp_json_data=data,
                returncode=rc,
                model=model,
                case=case,
                elapsed_ms=elapsed,
            )
        )
    return verdicts


def parse_eacsl_result(
    *,
    build_rc: int,
    build_log: str,
    run_rc: int | None,
    run_log: str,
    native_rc: int,
    gmp_only: bool,
    case: GeneratedCase,
    inst_c_exists: bool = True,
    elapsed_ms: float = 0.0,
) -> OracleVerdict:
    """Pure parser for E-ACSL instrumentation, compilation, and execution."""
    submode = "gmp-only" if gmp_only else "default"
    if has_crash_signature(build_log, build_rc):
        return OracleVerdict("eacsl", submode, "disagreement", "eacsl_crash", build_log.strip()[:300], elapsed_ms)

    if build_rc != 0:
        if inst_c_exists and "+ gcc" in build_log:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_compile_fail",
                f"E-ACSL generated C failed GCC compile: {build_log.strip()[-280:]}",
                elapsed_ms,
            )
        if _EACSL_USER_ERR_RE.search(build_log) or _EACSL_IGNORED_RE.search(build_log):
            return OracleVerdict("eacsl", submode, "skipped", "eacsl_unsupported", build_log.strip()[:240], elapsed_ms)
        return OracleVerdict(
            "eacsl",
            submode,
            "disagreement",
            "eacsl_build_fail",
            f"e-acsl-gcc failed (rc={build_rc}): {build_log.strip()[-260:]}",
            elapsed_ms,
        )

    ignored = bool(_EACSL_IGNORED_RE.search(build_log))
    if ignored and case.expected_truth is False:
        return OracleVerdict(
            "eacsl",
            submode,
            "skipped",
            "eacsl_ignored_annotation",
            "E-ACSL explicitly declined to instrument annotation",
            elapsed_ms,
        )

    if run_rc is None:
        return OracleVerdict(
            "eacsl", submode, "error", "eacsl_no_run", "Instrumented binary was not executed", elapsed_ms
        )

    violated = (run_rc in (-6, 134)) or any(tok in run_log for tok in _EACSL_ABORT_MARKERS)

    if case.expected_truth is True:
        if violated:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_false_abort",
                f"E-ACSL reported/aborted on runtime-true property (rc={run_rc}): {run_log.strip()[:240]}",
                elapsed_ms,
            )
        if run_rc < 0 or run_rc >= 125:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_runtime_crash",
                f"E-ACSL binary crashed (rc={run_rc}): {run_log.strip()[:240]}",
                elapsed_ms,
            )
        if run_rc != native_rc:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_runtime_mismatch",
                f"E-ACSL rc={run_rc} != native rc={native_rc}",
                elapsed_ms,
            )
    elif case.expected_truth is False:
        if not violated:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_missed_violation",
                f"E-ACSL binary exited normally (rc={run_rc}) on runtime-false property",
                elapsed_ms,
            )
    else:
        if run_rc != native_rc:
            return OracleVerdict(
                "eacsl",
                submode,
                "disagreement",
                "eacsl_runtime_mismatch",
                f"E-ACSL rc={run_rc} != native rc={native_rc}",
                elapsed_ms,
            )

    return OracleVerdict("eacsl", submode, "ok", None, f"run_rc={run_rc}", elapsed_ms)


def run_eacsl_oracles(
    src_path: Path,
    work_dir: Path,
    case: GeneratedCase,
    native: NativeResult,
    cfg: OracleConfig,
) -> list[OracleVerdict]:
    """Oracle 5: `e-acsl-gcc` (default and optional `-g` gmp-only)."""
    if "wp_contract_only" in case.oracle_hints:
        return [OracleVerdict("eacsl", "default", "skipped", "wp_contract_only", "Contract-only WP case", 0.0)]
    if "skip_eacsl" in case.oracle_hints or "eva_only" in case.oracle_hints:
        return [OracleVerdict("eacsl", "default", "skipped", "hint_skip_eacsl", "Skipped by oracle_hints", 0.0)]

    modes_to_run: list[bool] = []
    if "default" in cfg.eacsl_modes:
        modes_to_run.append(False)
    if "gmp-only" in cfg.eacsl_modes and "eacsl_gmp_relevant" in case.oracle_hints:
        modes_to_run.append(True)
    if not modes_to_run:
        modes_to_run = [False]

    verdicts: list[OracleVerdict] = []
    fc_flags = " ".join(["-machdep", cfg.machdep, *case.extra_fc_flags])
    c_flags = " ".join(["-ffp-contract=off", *case.extra_c_flags])

    for gmp_only in modes_to_run:
        t0 = time.monotonic()
        tag = "gmp" if gmp_only else "def"
        inst_c = work_dir / f"eacsl_{tag}.frama.c"
        out_base = work_dir / f"eacsl_{tag}_bin"
        exe_path = Path(f"{out_base}.e-acsl")
        cmd = ["e-acsl-gcc", "-c"]
        if gmp_only:
            cmd.append("-g")
        cmd.extend(["-F", fc_flags, "-e", c_flags, "-o", str(inst_c), "-O", str(out_base), str(src_path)])

        rc_b, out_b, err_b, to_b = _run_cmd(cmd, timeout_s=cfg.fc_timeout_s)
        build_log = out_b + "\n" + err_b
        if to_b:
            elapsed = (time.monotonic() - t0) * 1000.0
            verdicts.append(
                OracleVerdict(
                    "eacsl",
                    "gmp-only" if gmp_only else "default",
                    "timeout",
                    "eacsl_build_timeout",
                    "e-acsl-gcc build timed out",
                    elapsed,
                )
            )
            continue

        run_rc: int | None = None
        run_log = ""
        if rc_b == 0 and exe_path.exists():
            rc_r, out_r, err_r, to_r = _run_cmd([str(exe_path)], timeout_s=cfg.run_timeout_s)
            if to_r:
                elapsed = (time.monotonic() - t0) * 1000.0
                verdicts.append(
                    OracleVerdict(
                        "eacsl",
                        "gmp-only" if gmp_only else "default",
                        "timeout",
                        "eacsl_run_timeout",
                        "E-ACSL binary timed out",
                        elapsed,
                    )
                )
                continue
            run_rc = rc_r
            run_log = out_r + "\n" + err_r

        elapsed = (time.monotonic() - t0) * 1000.0
        verdicts.append(
            parse_eacsl_result(
                build_rc=rc_b,
                build_log=build_log,
                run_rc=run_rc,
                run_log=run_log,
                native_rc=native.returncode,
                gmp_only=gmp_only,
                case=case,
                inst_c_exists=inst_c.exists(),
                elapsed_ms=elapsed,
            )
        )
    return verdicts


def evaluate_case(case: GeneratedCase, cfg: OracleConfig, *, source_path: Path | None = None) -> CaseEvaluation:
    """Evaluate one GeneratedCase across all configured oracles."""
    with tempfile.TemporaryDirectory(prefix=f"fc_diff_{case.case_id[:16]}_") as tmp_s:
        tmp = Path(tmp_s)
        src_path = tmp / "case.c"
        if source_path is not None:
            src_path.write_bytes(source_path.read_bytes())
        else:
            with src_path.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(case.source)

        nat, nat_verdict, skip_reason = run_native_oracle(src_path, tmp, case, cfg)
        verdicts: list[OracleVerdict] = [nat_verdict] if "native" in cfg.enabled_oracles else []
        if nat is None:
            return CaseEvaluation(case=case, native=None, verdicts=verdicts, skipped_reason=skip_reason)

        if "print" in cfg.enabled_oracles:
            verdicts.append(run_print_oracle(src_path, tmp, case, nat, cfg, constfold=False))
        if "constfold" in cfg.enabled_oracles:
            verdicts.append(run_print_oracle(src_path, tmp, case, nat, cfg, constfold=True))
        if "eva" in cfg.enabled_oracles:
            verdicts.extend(run_eva_oracles(src_path, tmp, case, cfg))
        if "wp" in cfg.enabled_oracles:
            verdicts.extend(run_wp_oracles(src_path, tmp, case, cfg))
        if "eacsl" in cfg.enabled_oracles:
            verdicts.extend(run_eacsl_oracles(src_path, tmp, case, nat, cfg))

        return CaseEvaluation(case=case, native=nat, verdicts=verdicts, skipped_reason=None)
