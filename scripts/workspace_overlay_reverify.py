#!/usr/bin/env python3
"""
Parent WP re-verification, E-ACSL guardrail status/limits, contract refinement,
frame and contract-change merge gates, trust-boundary checks, and function facts.
"""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract_refinement  # noqa: E402
import function_facts  # noqa: E402
from acsl_ast import (  # noqa: E402
    DEFAULT_BEHAVIOR,
    AcslError,
    check_frame_preserved,
    compare_function_contracts,
    contract_declaration_spans,
    contract_has_whole_frame,
    declaration_contract_text,
    declaration_param_names,
    entry_requires_violations,
    function_declaration_spans,
    function_trust_records,
    is_trust_boundary,
)
from framac_common import (  # noqa: E402
    is_safe_agent_id,
    load_json_optional,
    wp_model_problem,
)
from workspace_overlay_core import (  # noqa: E402
    ACSL_CHECK_EXTS,
    _facade_attr,
    _function_files,
    _module_header_flags,
    _normalize_work_relpath,
    _parent_wp_report_rel,
    _prover_header,
    _resolve_overlay_source,
    baseline_wp_report_rel,
    harness_module_for_function,
    harness_modules_of,
    header_function_names,
    merged_sidecar,
    module_map_for,
    wp_report_is_for,
)


def assigns_verified_for_partial_merge(wp_report: dict | None) -> bool:
    """
    Return True when a WP report has 0 unproven step_a_assigns VCs.
    Tolerates legacy reports where Frama-C 33+ 'Partially proven' (Consolidation.Pending)
    assigns clauses were placed in step_a_assigns despite having 100% proven VCs.
    """
    if not isinstance(wp_report, dict):
        return False
    if wp_report.get("assigns_vcs_proven") is False:
        return False
    step_a = ((wp_report.get("unproven_by_bucket") or {}).get("step_a_assigns")) or []
    unproven = [
        g for g in step_a if not isinstance(g, dict) or str(g.get("status") or "").strip().lower() != "partially proven"
    ]
    return len(unproven) == 0


def infer_prover_wp_flags(
    run_dir: Path,
    overlay_dir: Path | None = None,
    agent_id: str | None = None,
    c_file: str | None = None,
    function: str | None = None,
) -> list[str]:
    """
    Infer the WP RTE check and memory-model CLI flags used by the prover for `function`
    so parent merge re-checks, contract re-checks, and final WP sweeps run with matching
    reduced-check assumptions (which `ledger.py` records explicitly on covered units) and
    WP model. Defaults to `['--no-warn-unsigned-downcast']`. A memory model that
    `framac_common.wp_model_problem` rejects (`cast`, `Hoare`, `Region`, `nat`, ...) is never
    replayed; `prover_wp_model_problem` refuses the merge of a prover that used one.
    """
    reduced, wp_model, _own, wrap_code_lines = _prover_wp_config(run_dir, overlay_dir, agent_id, c_file, function)
    flags: list[str] = []
    if any("-warn-unsigned-overflow / -warn-unsigned-downcast OFF" in r for r in reduced):
        flags.append("--no-warn-unsigned")
        if wrap_code_lines:
            flags.append(f"--wrap-code-lines={','.join(str(n) for n in wrap_code_lines)}")
            # The signed-downcast waiver on declared wrap lines (run_wp_function.py), valid only
            # together with --no-warn-unsigned and declared lines.
            if any("-warn-signed-downcast OFF" in r for r in reduced):
                flags.append("--waive-signed-downcast")
    else:
        flags.append("--no-warn-unsigned-downcast")
    if any("-warn-invalid-pointer OFF" in r for r in reduced):
        flags.append("--no-warn-invalid-pointer")
    # Replay only an accepted model; never the unsound `cast` option or a model that is not evidence.
    if (
        wp_model
        and wp_model != "Typed"
        and re.fullmatch(r"[A-Za-z0-9_+,-]+", wp_model)
        and wp_model_problem(wp_model) is None
    ):
        flags.extend(["--wp-model", wp_model])
    return flags


def prover_wp_model_problem(
    run_dir: Path,
    overlay_dir: Path | None = None,
    agent_id: str | None = None,
    c_file: str | None = None,
    function: str | None = None,
) -> str | None:
    """
    Why the memory model of the prover's own WP report (the one `infer_prover_wp_flags` replays,
    read from the agent's scratch, artifacts or result evidence) is not evidence, or None. The
    parent re-check cannot replay such a model, so the prover's proof is not the one re-checked.
    """
    _reduced, wp_model, own, _lines = _prover_wp_config(run_dir, overlay_dir, agent_id, c_file, function)
    return wp_model_problem(wp_model) if own and wp_model else None


def _prover_wp_config(
    run_dir: Path,
    overlay_dir: Path | None,
    agent_id: str | None,
    c_file: str | None,
    function: str | None,
) -> tuple[list[str], str | None, bool, list[int]]:
    """
    (reduced checks, WP model, whether the model comes from the prover's own report, declared
    wrap lines) of the report the prover's proof is replayed from.
    """
    overlay = (overlay_dir or (run_dir / "workspace")).resolve()
    norm_c = _normalize_work_relpath(c_file) if c_file else None
    cand_paths: list[tuple[Path, bool]] = []  # (report, the prover's own)
    load_opt = _facade_attr("load_json_optional", load_json_optional)
    if agent_id and function and is_safe_agent_id(agent_id):
        agent_dir = run_dir / "agents" / agent_id
        cand_paths.append((agent_dir / "scratch" / f"wp_{function}.json", True))
        cand_paths.append((agent_dir / "artifacts" / f"wp_{function}.json", True))
        res_file = agent_dir / "scratch" / "result.json"
        if res_file.is_file():
            res_data = load_opt(res_file, {}) or {}
            if isinstance(res_data, dict):
                for ev in res_data.get("evidence") or []:
                    tout = str((ev or {}).get("tool_output") or "").replace("\\", "/").strip()
                    if tout.startswith(f"agents/{agent_id}/") and tout.endswith(".json"):
                        cand_paths.append((run_dir / tout, True))
        cand_paths.append((agent_dir / "scratch" / "parent_wp" / f"{function}.json", False))
    if function:
        cand_paths.append((overlay / "reports" / "wp" / f"{function}.json", False))
        if norm_c:
            cand_paths.append((overlay / baseline_wp_report_rel(norm_c, function), False))

    reduced: list[str] = []
    wp_model: str | None = None
    model_own = False
    wrap_code_lines: list[int] = []

    def _note_wraps(report: dict) -> None:
        declared = (report.get("unsigned_wraps") or {}).get("declared_code_lines")
        if isinstance(declared, list) and not wrap_code_lines:
            wrap_code_lines.extend(n for n in declared if isinstance(n, int) and not isinstance(n, bool))

    for p, own in cand_paths:
        if not p.is_file() or p.is_symlink():
            continue
        rep = load_opt(p, {}) or {}
        if not isinstance(rep, dict) or rep.get("mode") == "guardrail":
            continue
        if function and rep.get("function") not in (None, function):
            continue
        if not own and not wp_report_is_for(rep, norm_c, function):
            continue  # another file's report of a same-named static function
        rc = (rep.get("soundness") or {}).get("reduced_checks")
        if isinstance(rc, list):
            for item in rc:
                if isinstance(item, str) and item not in reduced:
                    reduced.append(item)
        m = rep.get("wp_model") or (
            (rep.get("bitwise_retry") or {}).get("wp_model")
            if (rep.get("bitwise_retry") or {}).get("triggered")
            else None
        )
        if isinstance(m, str) and m.strip() and wp_model is None:
            wp_model = m.strip()
            model_own = own
        _note_wraps(rep)
        if reduced or wp_model:
            break

    if function and not reduced:
        ledger_units = load_opt(run_dir / "coverage-ledger.json", [])
        if isinstance(ledger_units, list):
            for u in ledger_units:
                if not isinstance(u, dict) or u.get("function") != function:
                    continue
                if norm_c and _normalize_work_relpath(str(u.get("file") or "")) != norm_c:
                    continue
                for a in u.get("assumptions") or []:
                    desc = str((a or {}).get("description") or "")
                    if "-warn-unsigned-overflow / -warn-unsigned-downcast OFF" in desc:
                        reduced.append("-warn-unsigned-overflow / -warn-unsigned-downcast OFF")
                    if "-warn-invalid-pointer OFF" in desc:
                        reduced.append("-warn-invalid-pointer OFF")
                    if "-warn-signed-downcast OFF" in desc:
                        reduced.append("-warn-signed-downcast OFF on declared wrap lines")
                for ev in u.get("evidence") or []:
                    if not isinstance(ev, dict) or ev.get("phase") != "wp":
                        continue
                    tout = str(ev.get("tool_output") or "").replace("\\", "/").strip()
                    if tout and tout.endswith(".json"):
                        ep = run_dir / tout
                        if ep.is_file() and not ep.is_symlink():
                            rep = load_opt(ep, {}) or {}
                            if isinstance(rep, dict):
                                _note_wraps(rep)
                                for item in ((rep.get("soundness") or {}).get("reduced_checks")) or []:
                                    if isinstance(item, str) and item not in reduced:
                                        reduced.append(item)
                                m = rep.get("wp_model") or (
                                    (rep.get("bitwise_retry") or {}).get("wp_model")
                                    if (rep.get("bitwise_retry") or {}).get("triggered")
                                    else None
                                )
                                if isinstance(m, str) and m.strip() and wp_model is None:
                                    wp_model = m.strip()
    return reduced, wp_model, model_own, wrap_code_lines


def _supports_kwarg(func: Any, kwarg: str) -> bool:
    """Return True if `func` accepts `kwarg` as a named parameter or via `**kwargs`."""
    try:
        sig = inspect.signature(func)
        return kwarg in sig.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    except (ValueError, TypeError):
        return True


def _wp_report_detail(wp_report: dict) -> str:
    """`: <reason>; <first error line>` of a WP report (run_wp_function.py), or '' when it has neither."""
    parts: list[str] = []
    reason = wp_report.get("reason")
    if isinstance(reason, str) and reason.strip():
        parts.append(reason.strip())
    syntax = wp_report.get("syntax_check")
    soundness = wp_report.get("soundness")
    for errors in (
        wp_report.get("preprocess_errors"),
        syntax.get("errors") if isinstance(syntax, dict) else None,
        soundness.get("tier_a_aborts") if isinstance(soundness, dict) else None,
        soundness.get("tier_b_unsound") if isinstance(soundness, dict) else None,
    ):
        first = (
            next((e for e in errors if isinstance(e, str) and e.strip()), None) if isinstance(errors, list) else None
        )
        if first is not None:
            line = first.strip().splitlines()[0][:300]
            if not any(line in p for p in parts):
                parts.append(line)
            break
    return (": " + "; ".join(parts)) if parts else ""


PARENT_WP_WALL_TIMEOUT_ENV = "FRAMAC_PARENT_WP_WALL_TIMEOUT"
DEFAULT_PARENT_WP_WALL_TIMEOUT_S = 600
PARENT_WP_SUBPROCESS_GRACE_S = 60


def parent_wp_wall_timeout(explicit: int | None = None) -> int | None:
    """
    Wall-clock limit (seconds) for the parent WP re-check inside `_run_parent_reverify`.
    Reads `explicit` if given, else `FRAMAC_PARENT_WP_WALL_TIMEOUT`, else `DEFAULT_PARENT_WP_WALL_TIMEOUT_S` (600 s).
    `0` or `off` (also `none`/`false`/`no`/`disabled`) disables the limit and returns None.
    """
    if explicit is not None:
        return explicit if explicit > 0 else None
    raw = (os.environ.get(PARENT_WP_WALL_TIMEOUT_ENV) or "").strip().lower()
    if raw:
        if raw in ("0", "off", "none", "false", "no", "disabled"):
            return None
        try:
            val = int(float(raw))
        except ValueError:
            return DEFAULT_PARENT_WP_WALL_TIMEOUT_S
        return val if val > 0 else None
    return DEFAULT_PARENT_WP_WALL_TIMEOUT_S


def _run_parent_reverify(
    run_dir: Path,
    agent_id: str,
    role: str,
    overlay_dir: Path,
    c_file: str | None,
    function: str | None,
    module: str | None,
    sources: list[str] | None,
    cppflags: str,
    ldflags: str = "",
    wp_par: int | None = None,
    allow_partial_wp: bool = False,
    wp_extra_sources: list[str] | None = None,
    reach_functions: list[str] | None = None,
    baseline_had_assigns: bool | None = None,
    guardrail_note: dict | None = None,
    wp_wall_timeout: int | None = None,
) -> tuple[bool, str]:
    """
    Run dynamic guardrail (and WP for provers) on the merged workspace/work/ tree. `wp_par`
    caps the WP run's concurrent provers when several re-checks share the job budget (default:
    `auto`, the whole budget). The guardrail binary is built outside the agent's scratch, at a
    path fixed per module build, so an unchanged module is restored from the build cache.
    `reach_functions`: functions whose reach a module-wide guardrail (no `function`) measures,
    without narrowing its instrumentation; the report is at `_parent_guard_json(...)`.
    `baseline_had_assigns`: whether the contract this merge replaces had an `assigns` clause. When it
    had, a full proof whose WP report says the function has no frame (`frame_summary.assigns_clause`
    `absent` or `behaviors_only`) is refused; None (a re-check of a merged function) refuses nothing.

    The guardrail runs only with a `module` and its harness `sources`. Without them a prover's WP report
    gets `limits.guardrail` = {"status": "not_run", "reason": ...} (`guardrail_note` when the caller knows
    the reason better, e.g. the batch, whose module guardrail is a check of its own); with them, the
    guardrail's status. A report without `limits.guardrail` was written before this field existed.
    """
    scripts_dir = Path(__file__).resolve().parent
    work_dir = overlay_dir / "work"
    guard_report: dict | None = None
    guardrail_gap = _guardrail_gap(module, sources)
    if guardrail_gap and (function or module):
        # No guardrail runs in this call: a report left by an earlier one must not be read as its result.
        _parent_guard_json(run_dir, agent_id, function, module).unlink(missing_ok=True)

    if role == "prover" and c_file and function:
        # A proof under a memory model that is not evidence is never replayed, so the parent check
        # would re-prove under another model than the prover's: refuse it outright.
        model_problem = prover_wp_model_problem(
            run_dir,
            overlay_dir=overlay_dir,
            agent_id=agent_id,
            c_file=_normalize_work_relpath(c_file),
            function=function,
        )
        if model_problem:
            return False, f"prover's WP report used a memory model that is not accepted: {model_problem}"

    if module and sources:
        # A link unit is built through one of its harnesses (the one answering for `function`).
        mm = module_map_for(overlay_dir)
        hmod = harness_module_for_function(mm, module, c_file, function) or module
        # Use that harness's own sources: the merged sidecar of a unit also carries its target-fuzz
        # sub-modules, and compiling their `<fuzzer>.c` here renames the fuzz entry and leaves
        # libFuzzer's `main` with no real `LLVMFuzzerTestOneInput` (minmea run-1, 2026-11-14).
        h_sources = (mm.sidecars.get(hmod) or {}).get("sources")
        if isinstance(h_sources, list) and h_sources:
            sources = [str(s) for s in h_sources if isinstance(s, str) and s]
        harness = overlay_dir / "harnesses" / f"harness_{hmod}.c"
        corpus = overlay_dir / "corpus" / hmod
        # The parent re-check must use the same reduced checks as the module's build:
        # a module fuzzed with -no-rte-initialized would otherwise re-trip an
        # initialization alarm the module opted out of and be misread as code_fault.
        # Same for --no-fuzz-libc-checks (a false `... unallocated` report on a string libc allocated).
        rte_initialized = True
        libc_checks = True
        try:
            import pipeline_make  # imported lazily; the overlay also works without the Make layer

            _plan = pipeline_make.build_plan(run_dir)
            _eff = pipeline_make.effective_params(pipeline_make.load_params(run_dir), hmod, _plan.profile)
            rte_initialized = bool(_eff.get("fuzz_rte_initialized", True))
            libc_checks = bool(_eff.get("fuzz_libc_checks", True))
        except Exception:
            rte_initialized = True
            libc_checks = True
        build_tag_items: list = [list(sources), cppflags, ldflags, rte_initialized]
        if not libc_checks:
            build_tag_items.append("no-libc-checks")
        if function:
            build_tag_items.append(function)
        build_tag = hashlib.sha256(json.dumps(build_tag_items).encode()).hexdigest()[:10]
        safe_module = re.sub(r"[^A-Za-z0-9_.-]+", "_", hmod)
        bin_name = f"guard_{safe_module}_{function}" if function else f"guard_{safe_module}"
        guard_bin = run_dir / "state" / "parent_guard" / f"{safe_module}-{build_tag}" / bin_name
        guard_scratch = run_dir / "agents" / agent_id / "scratch" / "parent_guard"
        guard_json = _parent_guard_json(run_dir, agent_id, function, module)
        work_sources = [_resolve_overlay_source(run_dir, work_dir, s) for s in sources]
        if not any(Path(ws).name == harness.name for ws in work_sources):
            work_sources.append(str(harness))
        cmd = [
            sys.executable,
            str(scripts_dir / "run_eacsl_fuzz.py"),
            "guardrail",
            "--sources",
            *work_sources,
            "--out-bin",
            str(guard_bin),
            "--scratch-dir",
            str(guard_scratch),
            "--corpus-dir",
            str(corpus),
            "--extra-runs",
            "50",
            # `--opt=value`: argparse rejects a separate value that starts with '-' (e.g. `-I.`).
            f"--cppflags={cppflags}",
            "--module",
            hmod,
            "--no-verdict-cache",
            "--out-json",
            str(guard_json),
        ]
        if function:
            cmd.extend(["--functions", function])
        elif reach_functions:
            cmd.extend(["--reach-functions", *sorted(set(reach_functions))])
        if not rte_initialized:
            cmd.append("--no-rte-initialized")
        if not libc_checks:
            cmd.append("--no-libc-checks")
        if ldflags:
            cmd.append(f"--ldflags={ldflags}")
        proc = subprocess.run(cmd, cwd=str(run_dir), capture_output=True, text=True, encoding="utf-8", errors="replace")
        if proc.returncode != 0 or not guard_json.is_file():
            return (
                False,
                f"parent guardrail failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}",
            )
        report = json.loads(guard_json.read_text(encoding="utf-8"))
        if report.get("status") != "passed_dynamic_oracle":
            return False, f"parent guardrail returned status={report.get('status')!r}"
        guard_report = report

    if role == "prover" and c_file and function:
        norm_c = _normalize_work_relpath(c_file)
        wp_out_dir = run_dir / "agents" / agent_id / "scratch" / "parent_wp"
        # Written per agent: same-named static functions re-checked in parallel must never
        # read each other's report. Published under reports/wp/ only after success.
        wp_json = run_dir / _parent_wp_report_rel(agent_id, function)
        if wp_json.exists():
            wp_json.unlink()
        wp_extra_flags = infer_prover_wp_flags(
            run_dir,
            overlay_dir=overlay_dir,
            agent_id=agent_id,
            c_file=norm_c,
            function=function,
        )
        wall_timeout = parent_wp_wall_timeout(wp_wall_timeout)
        cmd = [
            sys.executable,
            str(scripts_dir / "run_wp_function.py"),
            "--file",
            str(work_dir / norm_c),
            "--function",
            function,
            "--out-dir",
            str(wp_out_dir),
            f"--cppflags={cppflags}",
            "--wp-par",
            str(wp_par) if wp_par else "auto",
            "--wall-timeout",
            str(wall_timeout if wall_timeout is not None else 0),
            *wp_extra_flags,
            # Witness models for failed goals, so crash verifiers get a concrete counter-example
            # for any Invalid the merged candidate still carries (report: counter_example_goals).
            "--counter-examples",
            "--sarif",
            "--ignore-prover-budget",
            "--out-json",
            str(wp_json),
        ]
        if wp_extra_sources:
            cmd.extend(["--extra-sources", *wp_extra_sources])
        proc_timeout = wall_timeout + PARENT_WP_SUBPROCESS_GRACE_S if wall_timeout is not None else None
        run_kwargs: dict[str, Any] = {
            "cwd": str(run_dir),
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if proc_timeout is not None and _supports_kwarg(subprocess.run, "timeout"):
            run_kwargs["timeout"] = proc_timeout
        try:
            proc = subprocess.run(cmd, **run_kwargs)
        except subprocess.TimeoutExpired:
            wp_json.unlink(missing_ok=True)
            return (
                False,
                f"parent WP re-check timed out after {proc_timeout}s (wall limit {wall_timeout}s) for {function}",
            )
        if proc.returncode != 0 or not wp_json.is_file():
            return False, f"parent WP check failed (rc={proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        wp_report = json.loads(wp_json.read_text(encoding="utf-8"))
        wp_status = wp_report.get("status")
        if allow_partial_wp:
            sound_ok = bool((wp_report.get("soundness") or {}).get("ok"))
            assigns_ok = assigns_verified_for_partial_merge(wp_report)
            if wp_status not in ("all_proven", "unproven_goals_remain") or not sound_ok or not assigns_ok:
                return (
                    False,
                    f"parent partial WP check rejected (status={wp_status!r}, sound_ok={sound_ok}, "
                    f"assigns_verified={assigns_ok}){_wp_report_detail(wp_report)}",
                )
        elif wp_status != "all_proven":
            return False, f"parent WP check on merged tree returned status={wp_status!r}{_wp_report_detail(wp_report)}"
        else:
            frame_state = (wp_report.get("frame_summary") or {}).get("assigns_clause")
            if baseline_had_assigns and frame_state in NO_FRAME_STATES:
                return False, _no_frame_refusal(function, str(frame_state))
        if guard_report is not None:
            _apply_guard_limits(wp_report, function, guard_report)
        else:
            # The proof stands on WP alone: the report says so, in a shape no reader can take for a pass.
            limits = wp_report.get("limits")
            if not isinstance(limits, dict):
                limits = wp_report["limits"] = {}
            limits["guardrail"] = guardrail_note or guardrail_not_run(guardrail_gap or "no guardrail report")
        wp_json.write_text(json.dumps(wp_report, indent=2) + "\n", encoding="utf-8")
        _publish_canonical_wp(run_dir, overlay_dir, wp_json, norm_c, function)

    return True, "verified"


GUARDRAIL_PASSED = "passed_dynamic_oracle"
GUARDRAIL_NOT_RUN = "not_run"


def guardrail_not_run(reason: str) -> dict:
    """The `guardrail` value of a merge result or of a WP report's limits when no guardrail ran: never a pass."""
    return {"status": GUARDRAIL_NOT_RUN, "reason": reason}


def _guardrail_gap(module: str | None, sources: list[str] | None) -> str | None:
    """Why `_run_parent_reverify` cannot run the E-ACSL guardrail with these inputs, or None when it can."""
    if not module:
        return "no module was named for the re-check, so there is no harness to build the guardrail from"
    if not sources:
        return (
            f"module {module} has no harness sidecar with sources (workspace/harnesses/harness_*.json), "
            "so no guardrail binary can be built for it"
        )
    return None


def _guardrail_outcome(
    run_dir: Path, agent_id: str, function: str | None, module: str | None, sources: list[str] | None
) -> dict:
    """
    What the guardrail of a parent re-check that succeeded established, for the merge result: its status and
    report, or `not_run` with the reason. Read from the report `_run_parent_reverify` wrote in this call (it
    removes an older one when it runs no guardrail), so a missing report is `not_run`, never a pass.
    """
    gap = _guardrail_gap(module, sources)
    if gap:
        return guardrail_not_run(gap)
    path = _parent_guard_json(run_dir, agent_id, function, module)
    report = _facade_attr("load_json_optional", load_json_optional)(path, {}) if path.is_file() else None
    if not isinstance(report, dict) or not report.get("status"):
        return guardrail_not_run(
            f"the parent re-check left no guardrail report at {path.relative_to(run_dir).as_posix()}"
        )
    return {"status": report["status"], "report": path.relative_to(run_dir).as_posix()}


# `frame_summary.assigns_clause` of a WP report (run_wp_function.frame_clause_state) when nothing was proved
# about what the function writes.
NO_FRAME_STATES = ("absent", "behaviors_only")


def _no_frame_refusal(function: str | None, frame_state: str) -> str:
    detail = (
        "WP found no `assigns` clause for the function"
        if frame_state == "absent"
        else "only some named behaviors have an `assigns` clause and they do not cover the function"
    )
    return (
        f"parent WP check on merged tree proved every goal of {function}, but its contract has no frame "
        f"(frame_summary.assigns_clause={frame_state!r}: {detail}), and the contract it replaces had an `assigns` "
        "clause. Nothing was proved about what the function writes. Put an `assigns` clause back in the default "
        "behavior (or one in each behavior of a `complete behaviors` set); when a callee without a usable contract "
        "makes it unprovable, keep the clause, return the function as not proven and file a strengthening request."
    )


def _merged_contract(
    work_dir: Path, c_file: str | None, function: str | None, cppflags: str
) -> contract_refinement.FunctionContract | None:
    """The contract of `function` as it stands in `work_dir` (None when it cannot be read)."""
    if not c_file or not function:
        return None
    try:
        return contract_refinement.read_function_contract(work_dir / c_file, function, cppflags)
    except (OSError, AcslError):
        return None


def record_contract_refinement(
    run_dir: Path,
    overlay_dir: Path,
    agent_id: str,
    c_file: str,
    function: str,
    cppflags: str,
    previous: contract_refinement.FunctionContract | None,
) -> dict | None:
    """
    Merge re-check, use 1 of scripts/contract_refinement.py: whether the contract just merged for
    `function` gives everything the contract it replaced did. Runs on the merged tree after the parent
    WP re-check passed, and writes the verdict into the parent WP report (`contract_refinement`) and its
    canonical copy. `weaker` and `undecided` never block the merge: the scheduler re-checks the merged
    callers against the new contract and reopens any whose proof no longer holds. None (nothing recorded)
    when no contract was merged before.
    """
    if previous is not None and not previous.pieces:
        return None
    work_dir = overlay_dir / "work"
    new = _merged_contract(work_dir, c_file, function, cppflags)
    if previous is None or new is None:
        res: dict = {
            "verdict": contract_refinement.UNDECIDED,
            "reason": "the previous or the merged contract could not be read",
            "probe_run": False,
        }
    else:
        try:
            res = contract_refinement.refinement_check(new, previous, work_dir / c_file, cppflags)
        except Exception as exc:  # the check is a record: it never fails a merge that passed its re-check
            res = {"verdict": contract_refinement.UNDECIDED, "reason": f"{type(exc).__name__}: {exc}"}
    wp_json = run_dir / _parent_wp_report_rel(agent_id, function)
    try:
        wp_report = json.loads(wp_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        wp_report = None
    if isinstance(wp_report, dict):
        wp_report["contract_refinement"] = res
        wp_json.write_text(json.dumps(wp_report, indent=2) + "\n", encoding="utf-8")
        _publish_canonical_wp(run_dir, overlay_dir, wp_json, c_file, function)
    return res


def _parent_guard_json(run_dir: Path, agent_id: str, function: str | None, module: str | None) -> Path:
    """Where `_run_parent_reverify` writes its guardrail report."""
    return run_dir / "agents" / agent_id / "scratch" / f"parent_guard_{function or module}.json"


def function_name_is_shared(run_dir: Path, function: str, norm_c: str) -> bool:
    """Whether the ledger has `function` in a file other than `norm_c` (a same-named static function)."""
    return len(_function_files(run_dir, function) - {norm_c}) > 0


def _publish_canonical_wp(run_dir: Path, overlay_dir: Path, wp_json: Path, norm_c: str, function: str) -> None:
    """Copy a parent WP report to reports/wp/<function>.json unless the name is ambiguous across files."""
    if not function_name_is_shared(run_dir, function, norm_c):
        canonical = overlay_dir / "reports" / "wp" / f"{function}.json"
        canonical.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(wp_json, canonical)


def _apply_guard_limits(wp_report: dict, function: str, guard_report: dict) -> bool:
    """
    Record in `wp_report["limits"]` what the parent guardrail established for `function`:
    `dynamic_oracle` {exercised, hits, executed_inputs} from its reach and `guardrail_corpus`
    {total, replayed, sampled, empty}. A pass on an empty corpus replayed no real input, so it is
    recorded as not exercised (an open assumption in the ledger), never as a pass on inputs.
    `guardrail` {status} says that this guardrail ran (`_run_parent_reverify` writes `not_run` there
    when none did). `dynamic_oracle` also gets `unchecked_clauses` (list, or None when not known) and,
    when there are any, `unattributed`. Returns whether anything was recorded (always, since
    `guardrail` is).
    """
    limits = wp_report.setdefault("limits", {})
    limits["guardrail"] = {"status": guard_report.get("status")}
    corpus_empty = bool(guard_report.get("corpus_empty"))
    changed = True
    if "corpus_total" in guard_report:
        limits["guardrail_corpus"] = {
            "total": guard_report.get("corpus_total"),
            "replayed": guard_report.get("corpus_replayed"),
            "sampled": bool(guard_report.get("corpus_sampled")),
            "empty": corpus_empty,
        }
        changed = True
    reach = guard_report.get("reach")
    if isinstance(reach, dict) and reach.get("measured"):
        limits["dynamic_oracle"] = {
            "exercised": function not in (reach.get("unreached") or []) and not corpus_empty,
            "hits": (reach.get("functions") or {}).get(function),
            "executed_inputs": reach.get("executed_inputs"),
        }
        changed = True
    elif corpus_empty:
        limits["dynamic_oracle"] = {
            "exercised": False,
            "hits": None,
            "executed_inputs": reach.get("executed_inputs") if isinstance(reach, dict) else None,
        }
        changed = True
    # What E-ACSL generated no check for (run_eacsl_fuzz.dynamic_oracle_fields): a pass says nothing
    # about those clauses. `unchecked_clauses` is this function's items; None when the guardrail had no
    # build report to read them from (not known, which is not "none"). `unattributed` lists the
    # ignored annotations no function could be read for, whichever function they belong to.
    oracle = limits.setdefault("dynamic_oracle", {})
    unchecked = guard_report.get("unchecked_clauses")
    oracle["unchecked_clauses"] = (
        [c for c in unchecked if isinstance(c, dict) and c.get("function") == function]
        if isinstance(unchecked, list)
        else None
    )
    unattributed = guard_report.get("unattributed_ignored_annotations")
    if isinstance(unattributed, list) and unattributed:
        oracle["unattributed"] = unattributed
    return changed


def _record_batch_reach(run_dir: Path, overlay_dir: Path, item: dict, guard_report: dict) -> None:
    """Add the module guardrail's limits to a batch prover's parent WP report (and its canonical copy)."""
    if not item.get("function") or not item.get("c_file"):
        return
    wp_json = run_dir / _parent_wp_report_rel(item["agent_id"], item["function"])
    try:
        wp_report = json.loads(wp_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    if not isinstance(wp_report, dict) or not _apply_guard_limits(wp_report, item["function"], guard_report):
        return
    wp_json.write_text(json.dumps(wp_report, indent=2) + "\n", encoding="utf-8")
    _publish_canonical_wp(run_dir, overlay_dir, wp_json, _normalize_work_relpath(item["c_file"]), item["function"])


def _load_function_facts(overlay: Path, module: str | None, c_file: str | None, function: str | None) -> dict | None:
    """
    A function's facts (`reports/facts/<harness module>.json`): the module's own report, then that
    of the harness answering for the function, then those of its unit's other harnesses.
    """
    if not (module and c_file and function):
        return None
    mm = module_map_for(overlay)
    first = harness_module_for_function(mm, module, c_file, function)
    candidates: list[str] = [module, *([first] if first else []), *harness_modules_of(mm, module)]
    for name in dict.fromkeys(candidates):
        record = function_facts.load_function_facts(overlay, name, c_file, function)
        if record is not None:
            return record
    return None


def _function_frame_skeleton(
    overlay: Path, module: str | None, c_file: str | None, function: str | None
) -> dict | None:
    """The projected frame skeleton of `function` from the module's facts, or None (fail-open)."""
    if not (module and c_file and function):
        return None
    record = _facade_attr("_load_function_facts", _load_function_facts)(overlay, module, c_file, function)
    if not isinstance(record, dict):
        return None
    skel = record.get("frame_skeleton")
    return skel if isinstance(skel, dict) else None


def _frame_contract_files(
    run_dir: Path,
    overlay: Path,
    c_file: str | None,
    function: str | None,
    header_file: str | None,
    module: str | None,
    header_flags: str,
    changed_rels: list[str],
) -> list[str]:
    """
    The files that can hold `function`'s contract: its source, the header declaring it and whatever the
    agent changed. Only read by the frame check: what the agent may edit is decided by the merge's scope check.
    """
    header = header_file
    if not header and module:
        named = merged_sidecar(module_map_for(overlay), module).get("header")
        header = _prover_header(run_dir, overlay / "work", c_file, function, named and str(named), header_flags)
    return list(dict.fromkeys(rel for rel in (c_file, header, *changed_rels) if rel))


def _merged_contract_acsl(shared_work: Path, rels: list[str], new_contents: dict[str, str], function: str) -> str:
    """
    The function contract of `function`'s declarations in `rels` as the merge leaves them: the spliced text of
    a file the agent changed, the shared tree's text of any other. An unchanged file that cannot be read
    contributes no clause, so it can only make the frame check refuse. Annotations inside the body are not
    part of the contract: a statement contract there says nothing about what the function writes.
    """
    parts: list[str] = []
    for rel in rels:
        spliced = new_contents.get(rel)
        try:
            text = spliced if spliced is not None else (shared_work / rel).read_text(encoding="utf-8")
            # A header may declare the function twice (prototype and `static inline` definition); the
            # contract can sit on either declaration, so read the contract of every one. Frama-C merges
            # the contracts and takes the union of their `assigns`, which is what "some clause lists the
            # location" checks.
            pieces = [
                declaration_contract_text(decl, rel)
                for decl in contract_declaration_spans(text, function, is_header=rel.endswith(".h"), path=rel)
            ]
        except (AcslError, ValueError, OSError):  # UnicodeDecodeError is a ValueError
            if spliced is not None:
                raise
            continue
        for piece in pieces:
            if piece and piece not in parts:
                parts.append(piece)
    return "\n".join(parts)


FRAME_REFUSAL = "frame-preservation check failed"


def _frame_refusal(
    skeleton: dict,
    run_dir: Path,
    overlay: Path,
    c_file: str | None,
    function: str | None,
    header_file: str | None,
    module: str | None,
    header_flags: str,
    new_contents: dict[str, str],
) -> str | None:
    """
    Why the merge refuses this result, or None. The projected frame skeleton is a required minimum: a prover
    candidate that deletes or weakens a projected \\separated / assigns...\\from clause is rejected. The contract
    may live in the .c or the .h, whichever of them the agent changed (possibly neither), so the function's
    contract is checked as the merge would leave it in all of them together.
    """
    rels = _frame_contract_files(run_dir, overlay, c_file, function, header_file, module, header_flags, [*new_contents])
    acsl = _merged_contract_acsl(overlay / "work", rels, new_contents, function or "")
    errors = check_frame_preserved(skeleton, acsl, path=c_file or "<work>")
    return f"{FRAME_REFUSAL}:\n  " + "\n  ".join(errors) if errors else None


def _had_contract(texts: dict[str, str], function: str) -> bool | None:
    """Whether a declaration of `function` in `texts` carries a contract; None when a text cannot be read."""
    try:
        return any(
            declaration_contract_text(decl, rel).strip()
            for rel, text in texts.items()
            for decl in function_declaration_spans(text, function, path=rel)
        )
    except AcslError:
        return None


def _has_whole_frame(change: Mapping[str, Any], side: str) -> bool:
    """
    Whether `side` (`"baseline"` or `"candidate"`) of a `contract_change` dict frames the whole function:
    explicit `*_has_whole_frame` when present, else whether `DEFAULT_BEHAVIOR` has an `assigns` clause.
    """
    key = f"{side}_has_whole_frame"
    if key in change:
        return bool(change[key])
    return DEFAULT_BEHAVIOR in (change.get(f"{side}_assigns_in") or ())


def contract_change(shared_work: Path, rels: list[str], new_contents: dict[str, str], function: str) -> dict:
    """
    What a prover or architect merge changes in the contract of `function` (the merge result's `contract_changes`):
    the contract in `rels` on the shared tree against the one the merge leaves there (`new_contents` for the files
    it changes), compared clause by clause (acsl_ast.compare_function_contracts).

    - `available`, `reason`: whether the two could be compared, and why not;
    - `had_contract`: the shared tree had a contract for the function (None: its text cannot be read);
    - `baseline_assigns_in`, `candidate_assigns_in`: the behaviors with an `assigns` clause before and after
      (`default!` is the contract outside every named behavior);
    - `baseline_has_whole_frame`, `candidate_has_whole_frame`: whether the baseline / candidate frames the
      whole function (a default `assigns` clause, or a `complete behaviors` set whose behaviors all have one);
    - `assigns_removed`, `ensures_removed`: `{behavior, clauses}` per behavior that lost its `assigns` clause
      altogether, or some `ensures` clause; `behaviors_removed`, `completeness_removed`: the named behaviors
      and the `complete` / `disjoint` clauses that are gone.

    An unchanged file that cannot be read is left out of both sides: what it holds is there before and after.
    """
    before: dict[str, str] = {}
    after: dict[str, str] = {}
    for rel in rels:
        try:
            text = (shared_work / rel).read_text(encoding="utf-8")
        except (OSError, ValueError):  # UnicodeDecodeError is a ValueError
            if rel in new_contents:
                raise
            continue
        before[rel] = text
        after[rel] = new_contents.get(rel, text)
    cmp = _facade_attr("compare_function_contracts", compare_function_contracts)(before, after, function)
    behaviors = cmp["behaviors"]
    return {
        "function": function,
        "files": list(before),
        "available": bool(cmp["available"]),
        "reason": cmp["reason"],
        "had_contract": bool(cmp["had_contract"]) if cmp["available"] else _had_contract(before, function),
        "baseline_assigns_in": [n for n, e in behaviors.items() if e["assigns"]["baseline"]],
        "candidate_assigns_in": [n for n, e in behaviors.items() if e["assigns"]["candidate"]],
        "baseline_has_whole_frame": contract_has_whole_frame(cmp, "baseline"),
        "candidate_has_whole_frame": contract_has_whole_frame(cmp, "candidate"),
        "assigns_removed": [
            {"behavior": n, "clauses": [c["text"] for c in behaviors[n]["assigns"]["baseline"]]}
            for n in cmp["summary"]["assigns_removed_in"]
        ],
        "ensures_removed": [
            {"behavior": n, "clauses": list(behaviors[n]["ensures"]["removed"])}
            for n in cmp["summary"]["ensures_removed_in"]
        ],
        "behaviors_removed": list(cmp["summary"]["behaviors_removed"]),
        "completeness_removed": list(cmp["completeness"]["removed"]),
    }


def contract_change_errors(change: dict) -> list[str]:
    """
    Why the merge refuses the contract change `change` (contract_change), or []. Refused:

    - an `assigns` clause the contract had, in the default behavior or in a named one, with none left in that
      behavior. A tightened or rewritten clause is not a removal. Replacing a default `assigns` with a
      `complete behaviors` set whose behaviors each have an `assigns` clause is not a removal either (the whole
      function remains framed). A named behavior removed as a whole takes its clause with it only when the result
      still frames the whole function (default `assigns`, or a `complete behaviors` set where every behavior has
      one);
    - removing `complete behaviors` coverage that was the baseline's only whole-function frame;
    - a comparison that cannot be made, unless the function is known to have had no contract.

    A removed `ensures` or behavior is not refused: `change` records it for the ledger and the report.
    """
    fn = change["function"]
    if not change["available"]:
        if change["had_contract"] is False:
            return []
        had = "had a contract" if change["had_contract"] else "may have had a contract (its text cannot be read)"
        return [
            f"{fn}: its contract before and after the merge cannot be compared ({change['reason']}), and the "
            f"function {had}. A result that may remove a clause is not merged unchecked: keep every declaration "
            f"of {fn} and its C text as they are, change ACSL annotations only, and return the result again."
        ]
    errors: list[str] = []
    candidate_framed = _has_whole_frame(change, "candidate")
    for item in change["assigns_removed"]:
        name = item["behavior"]
        if (name == DEFAULT_BEHAVIOR or name in change["behaviors_removed"]) and candidate_framed:
            continue
        where = "its contract" if name == DEFAULT_BEHAVIOR else f"behavior '{name}' of its contract"
        clauses = ", ".join(f"`assigns {c}`" for c in item["clauses"])
        errors.append(
            f"{fn}: the result removes {clauses} from {where} and leaves no `assigns` clause there, so nothing "
            f"would be proved about what {fn} writes. Keep an `assigns` clause there: it may be tightened or "
            "rewritten, never deleted. When a callee without a usable contract makes it unprovable, keep the "
            "clause, return the function as not proven and file a strengthening request for that callee."
        )
    if not errors and _has_whole_frame(change, "baseline") and not candidate_framed:
        errors.append(
            f"{fn}: the result removes `complete behaviors` coverage of its `assigns` clauses and leaves no "
            f"whole-function `assigns` clause, so nothing would be proved about what {fn} writes. Keep a "
            "default `assigns` clause or a `complete behaviors` set whose behaviors each have an `assigns` clause."
        )
    return errors


def _contract_refusal(change: dict) -> str | None:
    errors = contract_change_errors(change)
    return f"{FRAME_REFUSAL}:\n  " + "\n  ".join(errors) if errors else None


def _architect_contract_changes(
    shared_work: Path, rels: list[str], new_contents: dict[str, str]
) -> tuple[dict | None, list[str]]:
    """
    Check every function declared in modified header files `rels` against the shared tree so an architect
    merge cannot silently delete an existing `assigns` clause. Returns `(aggregated_changes, refusal_errors)`.
    """
    hdr_rels = [rel for rel in rels if rel.endswith(".h") and rel in new_contents]
    if not hdr_rels:
        return None, []
    per_fn: dict[str, dict] = {}
    errors: list[str] = []
    for rel in hdr_rels:
        before_text = (shared_work / rel).read_text(encoding="utf-8")
        after_text = new_contents[rel]
        fns = sorted(set(header_function_names(before_text, rel)) | set(header_function_names(after_text, rel)))
        for fn in fns:
            change = contract_change(shared_work, [rel], new_contents, fn)
            errors.extend(contract_change_errors(change))
            per_fn[fn] = change
    if errors:
        return None, errors
    if not per_fn:
        return None, []
    reasons = [c["reason"] for c in per_fn.values() if not c["available"] and c.get("reason")]
    return (
        {
            "files": hdr_rels,
            "available": all(c["available"] for c in per_fn.values()),
            "reason": "; ".join(reasons),
            "functions": per_fn,
            "assigns_removed": [{**item, "function": fn} for fn, c in per_fn.items() for item in c["assigns_removed"]],
            "ensures_removed": [{**item, "function": fn} for fn, c in per_fn.items() for item in c["ensures_removed"]],
            "behaviors_removed": [f"{fn}:{b}" for fn, c in per_fn.items() for b in c["behaviors_removed"]],
            "completeness_removed": [f"{fn}: {cl}" for fn, c in per_fn.items() for cl in c["completeness_removed"]],
        },
        [],
    )


def _changed_prover_header(
    run_dir: Path,
    overlay: Path,
    c_file: str,
    function: str,
    module: str | None,
    header_flags: str,
    changed_rels: list[str],
) -> str | None:
    """The header of a prover merge that names none: the one it changed beside its source, or its module's."""
    sibling = Path(c_file).with_suffix(".h").as_posix()
    if sibling in changed_rels:
        return sibling
    stem_matches = [r for r in changed_rels if r.endswith(".h") and Path(r).stem == Path(c_file).stem]
    if len(stem_matches) == 1:
        return stem_matches[0]
    named = merged_sidecar(module_map_for(overlay), module).get("header") if module else None
    header = _prover_header(run_dir, overlay / "work", c_file, function, str(named), header_flags) if named else None
    return header if header in changed_rels else None


def merged_frame_refusal(
    run_dir: Path,
    c_file: str | None,
    function: str | None,
    header_file: str | None,
    module: str | None,
    cppflags: str,
    new_contents: dict[str, str],
    *,
    role: str = "prover",
) -> str | None:
    """The merge's own frame check, run dry on a prover or architect result spliced into `new_contents`."""
    run_dir = Path(run_dir).resolve()
    overlay = run_dir / "workspace"
    if role == "architect" or (not c_file and not function):
        _changes, arch_errors = _architect_contract_changes(overlay / "work", [*new_contents], new_contents)
        return f"{FRAME_REFUSAL}:\n  " + "\n  ".join(arch_errors) if arch_errors else None
    c_rel = _normalize_work_relpath(c_file or "")
    fn = function or ""
    skeleton = _facade_attr("_function_frame_skeleton", _function_frame_skeleton)(overlay, module, c_rel, fn)
    flags = _module_header_flags(overlay, module, cppflags)
    header = (
        _prover_header(run_dir, overlay / "work", c_rel, fn, _normalize_work_relpath(header_file), flags)
        if header_file
        else _changed_prover_header(run_dir, overlay, c_rel, fn, module, flags, [*new_contents])
    )
    rels = _frame_contract_files(run_dir, overlay, c_rel, fn, header, module, flags, [*new_contents])
    refusal = _contract_refusal(contract_change(overlay / "work", rels, new_contents, fn))
    if refusal or skeleton is None:
        return refusal
    return _frame_refusal(skeleton, run_dir, overlay, c_rel, fn, header, module, flags, new_contents)


TRUST_BOUNDARY_REASON = "trust-boundary check failed"


def _untrusted_entry_metas(
    overlay: Path, module: str | None, function: str | None = None, file: str | None = None
) -> list[dict]:
    """
    The harness sidecars standing for `module` (all of its unit's harnesses for a link unit) whose
    entry function is an untrusted_surface entry. Each sidecar is read from disk, so a malformed one
    fails the merge instead of being skipped. `function` is checked too when its trust (step I7)
    puts it on the trust boundary and no harness enters through it: a dispatch harness drives
    several API functions but names one entry. Its trust is that of `function` in `file` (a
    same-named static elsewhere keeps its own), and the entry records the file.
    """
    out = _sidecar_untrusted_entries(overlay, module)
    if function and not any(m.get("entry_fn") == function for m in out):
        if is_trust_boundary(function_trust_records(overlay), function, file):
            entry: dict = {"entry_fn": function, "reachability": "untrusted_surface", "trust_boundary": True}
            if file:
                entry["file"] = file
            # The harnesses of the same unit may NUL-terminate the input even though none of them
            # is the entry named here (`minmea_checksum` is called by the `minmea` harness from its
            # NUL-terminated copy). Carry that shape fact, or `valid_read_string` on the attacker
            # string is misread as a value constraint (minmea run-1, 2026-11-14).
            if any(bool(m.get("null_terminate")) or m.get("entry_style") in ("c_string", "argv") for m in out):
                entry["null_terminate"] = True
            out.append(entry)
    return out


def _sidecar_untrusted_entries(overlay: Path, module: str | None) -> list[dict]:
    if not module:
        return []
    names = harness_modules_of(module_map_for(overlay), module)
    if (overlay / "harnesses" / f"harness_{module}.json").is_file() and module not in names:
        names = [module, *names]
    out: list[dict] = []
    for name in names:
        hmeta = _facade_attr("load_json_optional", load_json_optional)(
            overlay / "harnesses" / f"harness_{name}.json", {}
        )
        if not isinstance(hmeta, dict) or not hmeta.get("entry_fn"):
            continue
        # prepare_agent treats a sidecar without `reachability` as untrusted_surface; so does this check.
        if (hmeta.get("reachability") or "untrusted_surface") == "untrusted_surface":
            out.append(hmeta)
    return out


def entry_trust_boundary_errors(
    hmeta: dict, rel: str, merged_text: str, agent_text: str, base_text: str, baseline_text: str
) -> list[str]:
    """
    Trust-boundary violations an agent adds to the untrusted_surface entry function's contract in
    `rel` (docs/guides/v2-design.md §6). Only the entry function is checked, and only when the agent
    changed its contract; violations already in the target's own baseline ACSL are not the agent's.
    An entry that records its `file` (one the function's trust put on the boundary) is checked in
    that source and in headers, never in another source's same-named static.

    In a header, every declaration of the entry is checked (a `static inline` function is often
    declared twice and a contract may sit on either), each against its own formal names: the
    prototype may call a parameter `pUOutBuf` and the definition `pMe` (QCBOR run-6).
    """
    entry = str(hmeta.get("entry_fn") or "")
    if not entry or Path(rel).suffix not in ACSL_CHECK_EXTS:
        return []
    is_hdr = rel.endswith(".h")
    entry_file = _normalize_work_relpath(str(hmeta.get("file") or ""))
    if entry_file and not is_hdr and _normalize_work_relpath(rel) != entry_file:
        return []
    try:
        if [declaration_contract_text(d, rel) for d in contract_declaration_spans(agent_text, entry, is_hdr, rel)] == [
            declaration_contract_text(d, rel) for d in contract_declaration_spans(base_text, entry, is_hdr, rel)
        ]:
            return []
        merged_decls = contract_declaration_spans(merged_text, entry, is_hdr, rel)
        baseline_decls = contract_declaration_spans(baseline_text, entry, is_hdr, rel)
    except AcslError:
        return []  # the ACSL-only check reports unparsable files
    globals_ = {str(hmeta[k]) for k in ("global_buf", "global_len") if hmeta.get(k)}
    nul = bool(hmeta.get("null_terminate")) or hmeta.get("entry_style") in ("c_string", "argv")

    def violations(decls: list) -> list[str]:
        out: list[str] = []
        for decl in decls:
            params = set(declaration_param_names(decl, rel)) | globals_
            for v in entry_requires_violations(declaration_contract_text(decl, rel), params, nul_terminated=nul):
                if v not in out:
                    out.append(v)
        return out

    found = violations(merged_decls)
    if not found:
        return []
    pre_existing = set(violations(baseline_decls))
    return [f"{rel}: {entry}: {v}" for v in found if v not in pre_existing]
