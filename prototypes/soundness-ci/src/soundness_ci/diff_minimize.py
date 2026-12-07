"""C-Vise auto-minimization for Prototype 3 differential-fuzzing reproducers."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from soundness_ci.diff_oracles import OracleConfig
from soundness_ci.diff_schema import DiffFinding, GeneratedCase


def _extract_preserved_line(case: GeneratedCase, finding: DiffFinding) -> str | None:
    need_preserve = (
        finding.oracle in ("eva", "wp", "eacsl")
        or "preserve_target_line" in case.oracle_hints
        or not case.c_truth_encoded
    )
    if not need_preserve or not case.target_prop:
        return None
    for line in case.source.splitlines():
        if case.target_prop in line:
            return line.strip()
    return None


def build_interestingness_script(
    *,
    case: GeneratedCase,
    finding: DiffFinding,
    cfg: OracleConfig,
    src_root: Path,
) -> str:
    """Build a standalone Python interestingness test script for `cvise`."""
    preserved_line = _extract_preserved_line(case, finding)
    cfg_payload = {
        "machdep": cfg.machdep,
        "compile_timeout_s": cfg.compile_timeout_s,
        "run_timeout_s": cfg.run_timeout_s,
        "fc_timeout_s": cfg.fc_timeout_s,
        "wp_provers": cfg.wp_provers,
        "wp_timeout_s": cfg.wp_timeout_s,
        "require_both_compilers": cfg.require_both_compilers,
    }
    case_payload = {
        "case_id": case.case_id,
        "generator": case.generator,
        "family": case.family,
        "expected_truth": case.expected_truth,
        "c_truth_encoded": case.c_truth_encoded,
        "target_prop": case.target_prop,
        "reach_prop": case.reach_prop,
        "oracle_hints": list(case.oracle_hints),
        "extra_c_flags": list(case.extra_c_flags),
        "extra_fc_flags": list(case.extra_fc_flags),
        "wave": case.wave,
        "seed": case.seed,
    }

    return f"""#!/usr/bin/env python3
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, {repr(str(src_root))})

from soundness_ci.diff_oracles import (
    OracleConfig,
    run_eacsl_oracles,
    run_eva_oracle,
    run_native_oracle,
    run_print_oracle,
    run_wp_oracles,
)
from soundness_ci.diff_schema import GeneratedCase

PRESERVED_LINE = {repr(preserved_line)}
TARGET_ORACLE = {repr(finding.oracle)}
TARGET_SUBMODE = {repr(finding.submode)}
TARGET_KIND = {repr(finding.kind)}
CFG_DATA = {repr(cfg_payload)}
CASE_DATA = {repr(case_payload)}


def main() -> int:
    repro_path = Path("repro.c")
    if not repro_path.exists():
        return 1
    text = repro_path.read_text(encoding="utf-8", errors="replace")
    if PRESERVED_LINE is not None:
        if not any(ln.strip() == PRESERVED_LINE for ln in text.splitlines()):
            return 1

    case = GeneratedCase(
        case_id=CASE_DATA["case_id"],
        generator=CASE_DATA["generator"],
        family=CASE_DATA["family"],
        source=text,
        expected_truth=CASE_DATA["expected_truth"],
        c_truth_encoded=CASE_DATA["c_truth_encoded"],
        target_prop=CASE_DATA["target_prop"],
        reach_prop=CASE_DATA["reach_prop"],
        oracle_hints=tuple(CASE_DATA["oracle_hints"]),
        extra_c_flags=tuple(CASE_DATA["extra_c_flags"]),
        extra_fc_flags=tuple(CASE_DATA["extra_fc_flags"]),
        wave=CASE_DATA["wave"],
        seed=CASE_DATA["seed"],
    )

    if TARGET_ORACLE == "wp":
        wp_models = (TARGET_SUBMODE,)
        eacsl_modes = ("default",)
    elif TARGET_ORACLE == "eacsl":
        wp_models = ("Typed",)
        eacsl_modes = (TARGET_SUBMODE,)
    else:
        wp_models = ("Typed",)
        eacsl_modes = ("default",)

    cfg = OracleConfig(
        machdep=CFG_DATA["machdep"],
        compile_timeout_s=CFG_DATA["compile_timeout_s"],
        run_timeout_s=CFG_DATA["run_timeout_s"],
        fc_timeout_s=CFG_DATA["fc_timeout_s"],
        wp_provers=CFG_DATA["wp_provers"],
        wp_timeout_s=CFG_DATA["wp_timeout_s"],
        wp_models=wp_models,
        eacsl_modes=eacsl_modes,
        require_both_compilers=CFG_DATA["require_both_compilers"],
        enabled_oracles=(TARGET_ORACLE,),
    )

    with tempfile.TemporaryDirectory(prefix="cvise_chk_") as tmp_s:
        tmp = Path(tmp_s)
        nat, _, _ = run_native_oracle(repro_path, tmp, case, cfg)
        if nat is None:
            return 1
        if TARGET_ORACLE == "print":
            verdicts = [run_print_oracle(repro_path, tmp, case, nat, cfg, constfold=False)]
        elif TARGET_ORACLE == "constfold":
            verdicts = [run_print_oracle(repro_path, tmp, case, nat, cfg, constfold=True)]
        elif TARGET_ORACLE == "eva":
            verdicts = [run_eva_oracle(repro_path, tmp, case, cfg)]
        elif TARGET_ORACLE == "wp":
            verdicts = run_wp_oracles(repro_path, tmp, case, cfg)
        elif TARGET_ORACLE == "eacsl":
            verdicts = run_eacsl_oracles(repro_path, tmp, case, nat, cfg)
        else:
            return 1

    for v in verdicts:
        if v.oracle == TARGET_ORACLE and v.submode == TARGET_SUBMODE and v.status == "disagreement" and v.kind == TARGET_KIND:
            return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
"""


def minimize_reproducer(
    *,
    case: GeneratedCase,
    finding: DiffFinding,
    cfg: OracleConfig,
    timeout_s: int = 60,
    cvise_workers: int = 1,
    src_root: Path | None = None,
) -> tuple[str, bool]:
    """Shrink a failing C + ACSL reproducer with `cvise` while preserving native UB-freedom and failure."""
    cvise_bin = shutil.which("cvise")
    if not cvise_bin:
        return case.source, False

    resolved_src_root = src_root or Path(__file__).resolve().parents[1]
    script_text = build_interestingness_script(
        case=case,
        finding=finding,
        cfg=cfg,
        src_root=resolved_src_root,
    )

    with tempfile.TemporaryDirectory(prefix="fc_cvise_") as tmp_s:
        tmp = Path(tmp_s)
        repro_path = tmp / "repro.c"
        script_path = tmp / "interesting.py"
        with repro_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(case.source)
        with script_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write(script_text)
        os.chmod(script_path, 0o755)

        per_test_timeout = max(15, cfg.fc_timeout_s + cfg.compile_timeout_s + 5)
        cmd = [
            cvise_bin,
            "--n",
            str(max(1, cvise_workers)),
            "--tidy",
            "--timeout",
            str(per_test_timeout),
            str(script_path),
            "repro.c",
        ]
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(tmp),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=max(10, timeout_s),
                check=False,
            )
            cvise_ok = proc.returncode == 0
        except subprocess.TimeoutExpired:
            # C-Vise updates repro.c in-place; validate whatever best shrink was saved.
            cvise_ok = True

        if not cvise_ok or not repro_path.exists():
            return case.source, False

        verify = subprocess.run(
            [sys.executable, str(script_path)],
            cwd=str(tmp),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=per_test_timeout + 10,
            check=False,
        )
        if verify.returncode != 0:
            return case.source, False

        minimized_text = repro_path.read_text(encoding="utf-8", errors="replace")
        if 0 < len(minimized_text.encode("utf-8")) < len(case.source.encode("utf-8")):
            return minimized_text, True
        return case.source, False
