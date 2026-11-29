"""Phase 1 fuzz and judge report ingestion, harness fault triage, and candidate superseding."""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
from pathlib import Path
from typing import Any

import cache
import failure_identity
import phase0_gates
from failure_identity import (
    is_sanitizer_allocation_cap,
    parse_eacsl_resource_abort,
    parse_link_stub_abort,
)
from fingerprint import is_valid_fingerprint, make_fingerprint, normalize_file
from framac_common import (
    ArtifactError,
    is_safe_relative_path,
    load_json_optional,
    load_json_strict,
    run_lock,
    utc_now,
)
from ledger_core import (
    COVERAGE_REPORT_DIR,
    FINDINGS,
    HARNESS_DIR,
    METACSL_CLASSES,
    _candidate_harness_module,
    _candidate_site,
    _dag_line_index,
    _detection_engine,
    _facade_attr,
    _harness_state,
    _located_function,
    _model_kernel_names,
    _module_units,
    _rejected_resolution,
    _report_scope,
    add_evidence,
    commit,
    landing_candidate,
    ledger_locked,
    load_state,
    mark_candidate,
    rel,
    tool_evidence_on_verified_candidate,
    units_for_function,
    upsert_candidate,
)
from module_map import ModuleMap
from run_wp_function import goal_obligation_class


def fuzz_keep_going_errors(report: dict) -> list[str]:
    """
    Why a campaign's keep-going rounds stopped before every dispatch case was fuzzed (`keep_going.status:
    error`, e.g. a crash in a case the round had skipped), from the report and each engine's part.
    """
    engines = report.get("engines")
    parts = [report, *(engines.values() if isinstance(engines, dict) else [])]
    errors: list[str] = []
    for part in parts:
        kg = part.get("keep_going") if isinstance(part, dict) else None
        if isinstance(kg, dict) and kg.get("status") == "error":
            text = str(kg.get("error") or "no reason recorded")
            if text not in errors:
                errors.append(text)
    return errors


def fuzz_engine_note(report: dict) -> str:
    """Human-readable engine qualifier for fuzz evidence (sanitizer fallback has narrower checks)."""
    if report.get("engine_used") == "sanitizers":
        reason = report.get("engine_fallback_reason")
        suffix = f"; E-ACSL fallback reason: {reason}" if reason else ""
        return f"Clang ASan+UBSan + LibFuzzer (no E-ACSL contract checks, no intra-object bounds checks{suffix})"
    if report.get("engine_used") == "eacsl+sanitizers":
        reduced = (
            f"; E-ACSL reduced checks: {', '.join(report['reduced_checks'])}" if report.get("reduced_checks") else ""
        )
        return f"Clang ASan+UBSan + LibFuzzer, then E-ACSL + LibFuzzer (each artifact names its engine{reduced})"
    if report.get("reduced_checks"):
        return f"E-ACSL + LibFuzzer (reduced checks: {', '.join(report['reduced_checks'])})"
    return "E-ACSL + LibFuzzer"


def _fuzz_coverage_executions(module: str) -> tuple[dict[tuple[str, str], int] | None, str]:
    """
    Executions per (file, function) in the module's coverage report, or None with the reason the report
    cannot say which functions ran. A usable report (D21) is `ok`, or `partial` with no input left
    unreplayed. A function the report does not list did not run; the file is compared normalized, as
    every ledger match is (`units_for_function`), not by suffix.
    """
    path = COVERAGE_REPORT_DIR / f"{module}.json"
    if not path.is_file():
        return None, "no coverage report"
    try:
        cov = load_json_optional(path, None)
    except (ArtifactError, OSError, ValueError):
        return None, "coverage report unreadable"
    if not isinstance(cov, dict):
        return None, "coverage report unreadable"
    status = cov.get("status")
    if status == "partial":
        inputs: dict = cov["inputs"] if isinstance(cov.get("inputs"), dict) else {}
        missing = inputs.get("not_replayed") or 0
        if missing:
            return None, f"partial coverage: {missing} of {inputs.get('total') or '?'} inputs not replayed"
    elif status != "ok":
        return None, f"coverage report status {status or 'unknown'}"
    counts: dict[tuple[str, str], int] = {}
    for row in cov.get("functions") or []:
        if not isinstance(row, dict) or not isinstance(row.get("function"), str) or not row.get("file"):
            continue
        key = (normalize_file(str(row["file"])), row["function"])
        executions = row.get("executions")
        counts[key] = counts.get(key, 0) + (executions if isinstance(executions, int) else 0)
    return counts, ""


def _link_stub_abort(art: dict) -> dict | None:
    """
    The address-flow link-stub abort of an artifact (recorded as `link_stub_abort`, or parsed from
    `replay_log_tail`), or None. Always a pipeline reach defect, never a target candidate.
    """
    marked = art.get("link_stub_abort")
    if isinstance(marked, dict) and marked.get("symbol"):
        return marked
    return parse_link_stub_abort(str(art.get("replay_log_tail") or ""))


def _eacsl_resource_abort(art: dict) -> dict | None:
    """
    The E-ACSL runtime resource abort of an artifact without a failure (run_eacsl_fuzz.py marks it as
    `eacsl_resource_abort`; an older report is read from its replay tail's stack), or None.
    """
    if art.get("failure") or art.get("engine") not in (None, "eacsl"):
        return None
    marked = art.get("eacsl_resource_abort")
    if isinstance(marked, dict):
        return marked
    found = parse_eacsl_resource_abort(str(art.get("replay_log_tail") or ""))
    if found is None:
        return None
    attribution = art.get("attribution")
    san_failure = attribution.get("failure") if isinstance(attribution, dict) else None
    if is_sanitizer_allocation_cap(san_failure):
        # ASan's own allocator cap on the same input (run-4 reports, before allocator_may_return_null=1).
        return {**found, "sanitizer_replay": "allocation_size_too_big"}
    if san_failure:
        return None
    if art.get("kind") == "oom" and isinstance(attribution, dict) and attribution.get("out_of_memory"):
        # libFuzzer's OOM, and the sanitizer build ran out of memory too: not the E-ACSL limit alone.
        return None
    return {**found, "sanitizer_replay": "unavailable" if not attribution else "no_failure"}


def _fuzz_meta_route(units: dict[str, dict], failure: dict, file: str, function: str, report: dict) -> dict | None:
    """
    Where the failed run-time check of a MetAcsl property lands (a failure with `meta_property`,
    failure_identity._meta_failure), None for any other failure. `file` and `function` are the
    failure's, as the campaign located them. Returns {harness_induced} or {cls, linked, notes}:

      a guard (`meta_guard`)   E-ACSL could not evaluate the property's predicate there (an invalid
                               read, an uninitialized value): class `rte` at the function, never a
                               violation of the property. Read first: a guard carries the property's
                               class too.
      `harness_induced`        a `requires` the harness broke by calling the protected function
                               itself: no candidate against the target, no unit.
      a precondition           the unit is the caller's (`caller`), in which a WP or Eva run places
                               the same obligation; without a known caller it links nothing.
      any other check          the unit `file#function::class` of the property's class.
    The class is the failure's `obligation_class` when the ledger knows it (_facade_attr("METACSL_CLASSES", METACSL_CLASSES)), else the
    one its predicate spells. A function the build reports as an unplanned instance of the property
    (the report's `security_props.unplanned_instances`: MetAcsl instantiated it where
    security_props.json lists no instance) links nothing, even when it has a unit of the class for
    another property. Units are looked up as for any other failure (`units_for_function`).
    """
    name = failure.get("meta_property")
    if not isinstance(name, str) or not name:
        return None

    def _linked(fn: str, cls: str) -> list[str]:
        return [
            u["coverage_id"]
            for u in units_for_function(units, file, fn)
            if u["obligation_class"] == cls and u["status"] not in ("out_of_scope", "not_applicable")
        ]

    guard = failure.get("meta_guard")
    if guard:
        return {
            "cls": "rte",
            "linked": _linked(function, "rte"),
            "notes": [
                f"a guard ({guard}) of the run-time check of {name} failed: E-ACSL could not evaluate the "
                "property there, which is an alarm of its own (class rte), not a violation of the property"
            ],
        }
    if failure.get("harness_induced") is True:
        return {"harness_induced": True}
    own = failure.get("obligation_class")
    cls = (
        own
        if isinstance(own, str) and own in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
        else goal_obligation_class({"kind": failure.get("kind", ""), "annotation": failure.get("predicate", "")})
    )
    notes: list[str] = []
    where = function
    if failure.get("kind") == "precondition":
        caller = failure.get("caller")
        if not isinstance(caller, str) or not caller:
            return {
                "cls": cls,
                "linked": [],
                "notes": [
                    f"the precondition {name} of {function} failed and the report names no caller: "
                    "no unit is linked (the obligation is its callers')"
                ],
            }
        where = caller
        notes.append(f"the precondition {name} of {function} failed at its call in {caller}: the unit is the caller's")
    section = report.get("security_props")
    unplanned = section.get("unplanned_instances") if isinstance(section, dict) else None
    listed = unplanned.get(name) if isinstance(unplanned, dict) else None
    if isinstance(listed, list) and where in listed:
        notes.append(
            f"{where} is not an instance of {name} in security_props.json (an unplanned instance: MetAcsl "
            "checks the property there, the plan seeded no unit for it): no unit is linked"
        )
        return {"cls": cls, "linked": [], "notes": notes}
    linked = _linked(where, cls)
    if not linked:
        notes.append(f"no ledger unit for {where}::{cls} of {name} (harness, unplanned or unseeded code)")
    return {"cls": cls, "linked": linked, "notes": notes}


def _fuzz_security_props_lost(report: dict) -> str | None:
    """
    Why the campaign's E-ACSL binary checked none of the run's MetAcsl properties although the engine
    is on (the report's `security_props`: a build the properties broke, an unreadable file, a
    toolchain that cannot take them), or None. A module no property has an instance in is not that.
    """
    section = report.get("security_props")
    if not isinstance(section, dict):
        return None
    status, reason = section.get("status"), str(section.get("reason") or "no reason recorded")
    if status in ("dropped", "error"):
        return f"{status}: {reason}"
    if status == "skipped" and not reason.startswith("no property has an instance"):
        return f"skipped: {reason}"
    return None


JUDGE_REPORT_DIR = Path("workspace/reports/judge")
SMOKE_REPORT_DIR = Path("workspace/reports/smoke")

_PHASE1_STATUS_RESULTS = frozenset(
    {
        "fuzz_clean",
        "fuzz_not_executed",
        "fuzz_not_judged",
        "fuzz_blinded",
        "fuzz_partial_blinded",
        "fuzz_unspent_blinded",
        "fuzz_skipped",
        "fuzz_startup_error",
        "fuzz_compile_error",
        "fuzz_fuzzer_error",
        "fuzz_sandbox_unavailable",
        "fuzz_not_run",
        "fuzz_insufficient_memory",
        "fuzz_container_oom",
        "fuzz_gate_failed",
        "fuzz_keep_going_error",
        "fuzz_meta_not_checked",
        "harness_smoke_quarantined",
        "harness_self_fault_rejected",
        "judge_clean",
        "judge_blinded",
        "judge_partial_blinded",
        "judge_partial",
        "judge_skipped",
        "judge_error",
        "judge_not_judged",
        "judge_batch_state_only",
    }
)


def _is_startup_error_artifact(art: dict) -> tuple[bool, str | None]:
    """True with reason when a fuzz/judge artifact represents a binary/toolchain startup failure (P3)."""
    if art.get("kind") == "toolchain_startup_error":
        return True, "toolchain_startup_error"
    if art.get("classification") == "startup_error":
        return True, str(art.get("reason") or "startup_error")
    failure = art.get("failure")
    if isinstance(failure, dict) and failure.get("kind") == "toolchain_startup_error":
        return True, "toolchain_startup_error"
    log_tail = str(art.get("replay_log_tail") or "")
    is_startup, reason = failure_identity.is_startup_failure(
        failure if isinstance(failure, dict) else None,
        log_tail,
    )
    if is_startup:
        return True, reason or "startup_error"
    return False, None


def _smoke_quarantined_cases(module: str, report: dict) -> set[int]:
    """Dispatch case indices quarantined by the standalone smoke gate for `module`."""
    cases: set[int] = set()
    for raw in report.get("smoke_skipped_cases") or []:
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            cases.add(raw)
    smoke_path = SMOKE_REPORT_DIR / f"{module}.json"
    if smoke_path.is_file():
        try:
            smoke_doc = load_json_optional(smoke_path, None)
        except (ArtifactError, OSError, ValueError):
            smoke_doc = None
        if isinstance(smoke_doc, dict):
            for raw in smoke_doc.get("quarantined_cases") or []:
                if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
                    cases.add(raw)
    return cases


def _is_smoke_quarantined_artifact(art: dict, smoke_skipped: set[int]) -> tuple[bool, str | None]:
    """True with reason when an artifact was quarantined by the standalone harness smoke gate (P3)."""
    if art.get("status") == "quarantined_by_smoke":
        return True, str(art.get("reason") or "quarantined_by_smoke")
    if art.get("status") == "quarantined" and art.get("classification") == "harness_setup_fault":
        return True, str(art.get("reason") or "harness_setup_fault")
    case_idx = art.get("case")
    if isinstance(case_idx, int) and not isinstance(case_idx, bool) and case_idx in smoke_skipped:
        return True, f"dispatch case {case_idx} quarantined by smoke gate"
    return False, None


def _is_pure_harness_self_fault(art: dict) -> bool:
    """True when a fuzz/judge artifact represents a pure-harness fault with zero target stack frames."""
    if art.get("harness_self_fault") is True:
        return True
    if art.get("harness_self_fault") is False:
        return False
    failure = art.get("failure")
    if not isinstance(failure, dict):
        return False
    if failure.get("harness_self_fault") is True:
        return True
    frames = art.get("frames")
    if isinstance(frames, list):
        return failure_identity.is_pure_harness_crash(failure, frames)
    log_tail = str(art.get("replay_log_tail") or "")
    if log_tail:
        return failure_identity.is_pure_harness_crash(failure, failure_identity.stack_frames(log_tail))
    return False


def _auto_reject_pure_harness_fault(
    candidates: dict[str, dict],
    findings: dict[str, dict],
    *,
    art: dict,
    artifact_rel: str,
    module: str,
    tool_output: str,
    engine_note: str,
    report: dict,
    art_digest: str | None,
    art_step: str | None,
    reopen: bool,
    stats: dict[str, Any],
) -> dict[str, Any]:
    """
    Classify a pure-harness fault (`harness_self_fault: True`) directly as `rejected`
    (`rejection_class="harness_induced"`, `evidence_basis="pure_harness_stack_frame"`) and emit
    a repair hint without queuing an LLM Crash Verifier subagent (0 pending verifier tasks).
    """
    raw_failure = art.get("failure")
    failure: dict[str, Any] = raw_failure if isinstance(raw_failure, dict) else {}
    function = str(failure.get("function") or "LLVMFuzzerTestOneInput").strip() or "LLVMFuzzerTestOneInput"
    raw_file = normalize_file(str(failure.get("file") or ""))
    loc_file = raw_file if (raw_file and is_safe_relative_path(raw_file)) else f"harness_{module}.c"
    raw_line = int(failure.get("line") or 0)
    loc_line = max(1, raw_line)
    prop_kind = str(failure.get("alarm_kind") or failure.get("kind") or "mem_access").strip() or "mem_access"
    prop_pred = (
        str(failure.get("predicate") or failure.get("message") or f"pure harness fault in {function}").strip()
        or f"pure harness fault in {function}"
    )
    raw_fp = art.get("fingerprint")
    if isinstance(raw_fp, str) and is_valid_fingerprint(raw_fp) and f"#{function}::" in raw_fp:
        fp = raw_fp
    else:
        fp = make_fingerprint(loc_file, function, prop_kind, prop_pred)

    art_case = art.get("case")
    case_idx = art_case if isinstance(art_case, int) and not isinstance(art_case, bool) and art_case >= 0 else None
    case_desc = f" (dispatch case {case_idx})" if case_idx is not None else ""
    harness_path = f"workspace/harnesses/harness_{module}.c"
    repair_hint = (
        f"Fix harness setup in {harness_path}{case_desc}: {function} aborted with zero target frames "
        f"({prop_pred}). Guard input slicing, zero-length copies, and buffer setup before calling target APIs."
    )
    note = (
        "auto-rejected pure-harness fault "
        f"(rejection_class=harness_induced, evidence_basis=pure_harness_stack_frame); {repair_hint}"
    )
    cand = upsert_candidate(
        candidates,
        fp,
        "fuzz",
        "confirmed" if art.get("reproducible") else "needs_validation",
        module,
        {"file": loc_file, "line": raw_line, "function": function},
        {"kind": prop_kind, "predicate": prop_pred},
        [artifact_rel],
        tool_output,
        [],
        note,
        engine=_detection_engine(art, report),
        harness_digest=art_digest,
        discovering_step=art_step,
    )
    fp = cand["fingerprint"]
    cand["status"] = "verified"
    cand["resolved_fingerprints"] = [fp]
    if reopen:
        harness = _harness_state(module)
        cand["last_rejection"] = {
            "at": utc_now(),
            "rejection_class": "harness_induced",
            "refutation_basis": "checked",
            "refutation_basis_source": "pure_harness_stack_frame",
            "harness_sha256": harness["sha256"],
            "repair_attempts": harness["repair_attempts"],
        }

    ev_entry = {
        "phase": "fuzz",
        "tool_output": tool_output,
        "description": (
            f"{engine_note} pure-harness fault on {artifact_rel} "
            f"({function}{case_desc}, zero target frames): {prop_pred}"
        ),
    }
    existing = findings.get(fp)
    if existing is not None and existing.get("verdict") == "rejected":
        if all(e.get("tool_output") != tool_output for e in existing.get("evidence") or []):
            existing.setdefault("evidence", []).append(ev_entry)
        existing.setdefault("evidence_basis", "pure_harness_stack_frame")
        existing.setdefault("repair_hint", repair_hint)
    else:
        findings[fp] = {
            "verdict": "rejected",
            "fingerprint": fp,
            "title": f"Auto-rejected pure-harness fault in {function}{case_desc}",
            "description": (
                f"{engine_note} aborted directly inside harness function {function}{case_desc} "
                f"with zero target stack frames ({prop_pred})."
            ),
            "location": {"file": loc_file, "line": loc_line, "function": function},
            "property": {"kind": prop_kind, "predicate": prop_pred},
            "claimed_root_cause": f"Pure-harness {prop_kind} fault in {function}{case_desc}: {prop_pred}",
            "evidence": [ev_entry],
            "rejection_class": "harness_induced",
            "reason": (
                f"Pure-harness fault in {function}{case_desc} with zero target frames on the crash stack "
                "(evidence_basis=pure_harness_stack_frame); auto-rejected without Crash Verifier dispatch."
            ),
            "refutation_basis": "checked",
            "evidence_basis": "pure_harness_stack_frame",
            "repair_hint": repair_hint,
            "linked_units": [],
            "verifier": {
                "agent_id": "pre_triage",
                "method": "reproduced",
                "notes": (
                    f"Deterministic pre-triage auto-rejected pure-harness fault ({fp}): "
                    f"zero target frames between runtime abort and {function}. Repair hint: {repair_hint}"
                ),
            },
        }

    hint_entry: dict[str, Any] = {
        "module": module,
        "case": case_idx,
        "fingerprint": fp,
        "artifact": artifact_rel,
        "rejection_class": "harness_induced",
        "evidence_basis": "pure_harness_stack_frame",
        "hint": repair_hint,
    }
    stats["auto_rejected_harness_faults"] = stats.get("auto_rejected_harness_faults", 0) + 1
    stats.setdefault("repair_hints", []).append(hint_entry)
    return hint_entry


def _supersede_phase1_status_evidence(
    mod_units: list[dict],
    module: str,
    tool_output: str,
    *,
    step: str,
    ensure_nonempty_if_active: bool = False,
) -> int:
    """
    Supersede prior Phase 1 status evidence for `module` on rerun (F7), so rerunning `fuzz` or
    `judge` after a fix does not leave contradictory append-only rows. Never removes concrete
    `fuzz_failure`, `rejection_contradicted`, or non-`fuzz` phase evidence.
    """
    judge_rel = f"workspace/reports/judge/{module}.json"
    fuzz_rel = f"workspace/reports/fuzz/{module}.json"
    removed = 0
    for u in mod_units:
        kept: list[dict] = []
        dropped: list[dict] = []
        for ev in u["evidence"]:
            if ev.get("phase") != "fuzz" or ev.get("discharging") or ev.get("result") not in _PHASE1_STATUS_RESULTS:
                kept.append(ev)
                continue
            ev_out = str(ev.get("tool_output") or "")
            det = ev.get("details") if isinstance(ev.get("details"), dict) else {}
            ev_mod = det.get("module")
            ev_step = det.get("step")
            if step == "judge":
                match = (
                    ev_out == tool_output
                    or ev_out == judge_rel
                    or (ev_mod == module and ev_step in (None, "judge", "campaign"))
                    or (ev_out == fuzz_rel and ev_step != "explore")
                )
            else:
                match = (
                    ev_out == tool_output
                    or (ev_mod == module and ev_step in (None, step))
                    or (ev_out == fuzz_rel and ev_step in (None, step))
                )
            if match:
                dropped.append(ev)
            else:
                kept.append(ev)
        if ensure_nonempty_if_active and not kept and dropped and u.get("status") in ("blocked", "candidate"):
            kept.append(dropped.pop())
        if dropped:
            u["evidence"] = kept
            removed += len(dropped)
    return removed


def _dispatch_reaching_cases(module: str, dag: dict | None) -> dict[tuple[str, str], set[int]]:
    """
    Map `(normalized_file, function_name)` -> set of dispatch case indices reaching it via the
    harness sidecar (`api_cases` / `dispatch_cases`) and the call-graph DAG (`internal_callees`).
    Returns `{}` when the harness is not a dispatch harness or has no readable sidecar.
    """
    sidecar_path = HARNESS_DIR / f"harness_{module}.json"
    if not sidecar_path.is_file():
        return {}
    try:
        sidecar = load_json_optional(sidecar_path, None)
    except (ArtifactError, OSError, ValueError):
        return {}
    if not isinstance(sidecar, dict) or sidecar.get("entry_style") != "dispatch":
        return {}

    raw_dag_fns = dag.get("functions") if isinstance(dag, dict) else None
    dag_fns: dict[str, Any] = raw_dag_fns if isinstance(raw_dag_fns, dict) else {}
    by_name: dict[str, list[str]] = {}
    for key, rec in dag_fns.items():
        if isinstance(rec, dict) and isinstance(rec.get("name"), str):
            by_name.setdefault(rec["name"], []).append(key)

    case_roots: dict[int, set[str]] = {}
    api_cases = sidecar.get("api_cases")
    if isinstance(api_cases, list) and api_cases:
        for idx, item in enumerate(api_cases):
            if not isinstance(item, dict):
                continue
            sel = item.get("selector", idx)
            if not isinstance(sel, int) or isinstance(sel, bool):
                continue
            roots = case_roots.setdefault(sel, set())
            entry = item.get("entry")
            if isinstance(entry, str) and entry:
                roots.add(entry)
            for field in ("calls", "methods"):
                for name in item.get(field) or []:
                    if isinstance(name, str) and name:
                        roots.add(name)
            for init_rec in item.get("inits") or []:
                if isinstance(init_rec, dict) and isinstance(init_rec.get("fn"), str) and init_rec["fn"]:
                    roots.add(init_rec["fn"])
    else:
        dispatch_cases = sidecar.get("dispatch_cases")
        if isinstance(dispatch_cases, list) and dispatch_cases:
            for idx, stmt in enumerate(dispatch_cases):
                if not isinstance(stmt, str):
                    continue
                roots = case_roots.setdefault(idx, set())
                for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b", stmt):
                    if tok in dag_fns or tok in by_name:
                        roots.add(tok)

    if not case_roots:
        return {}

    reaching: dict[tuple[str, str], set[int]] = {}
    for sel, raw_roots in case_roots.items():
        queue: list[str] = []
        visited: set[str] = set()
        for r in raw_roots:
            if r in dag_fns:
                queue.append(r)
            elif r in by_name:
                queue.extend(by_name[r])
            else:
                reaching.setdefault(("", r), set()).add(sel)
        while queue:
            cur = queue.pop()
            if cur in visited:
                continue
            visited.add(cur)
            cur_rec = dag_fns.get(cur)
            if not isinstance(cur_rec, dict):
                continue
            fn_name = str(cur_rec.get("name") or "")
            fn_file = normalize_file(str(cur_rec.get("file") or ""))
            if fn_name:
                reaching.setdefault((fn_file, fn_name), set()).add(sel)
            for callee in cur_rec.get("internal_callees") or []:
                if isinstance(callee, str) and callee not in visited and callee in dag_fns:
                    queue.append(callee)
    return reaching


def _record_related_link(candidates: dict[str, dict], fp_a: str, fp_b: str, reason: str) -> None:
    """Record a bidirectional D1b `related` link between two existing candidates."""
    if not fp_a or not fp_b or fp_a == fp_b:
        return
    if not (is_valid_fingerprint(fp_a) and is_valid_fingerprint(fp_b)):
        return
    if fp_a not in candidates or fp_b not in candidates:
        return
    for src, dst in ((fp_a, fp_b), (fp_b, fp_a)):
        rel_list = candidates[src].setdefault("related", [])
        if not any(isinstance(r, dict) and r.get("fingerprint") == dst for r in rel_list):
            rel_list.append({"fingerprint": dst, "reason": reason})


def _ingest_fuzz_artifacts(
    units: dict[str, dict],
    candidates: dict[str, dict],
    findings: dict[str, dict],
    mm: ModuleMap,
    index: dict[str, list[tuple[int, int, str]]],
    kernel: dict[tuple[str, str], dict[str, str]],
    *,
    report: dict,
    module: str,
    mod_units: list[dict],
    tool_output: str,
    engine_note: str,
    reopen: bool,
    stats: dict[str, Any],
    default_step: str | None = None,
) -> dict[str, Any]:
    """
    Ingest crash/timeout/OOM artifacts from a fuzz or judge report into `units` and `candidates`.
    Skips startup failures (`toolchain_startup_error` / `failure_identity.is_startup_failure`) and
    smoke-quarantined artifacts (`quarantined_by_smoke` or case in `smoke_skipped_cases`), recording
    unit evidence (`fuzz_startup_error` / `harness_smoke_quarantined`) instead of creating candidates.
    """
    smoke_skipped = _smoke_quarantined_cases(module, report)
    report_digest = report.get("harness_digest") if isinstance(report.get("harness_digest"), str) else None
    report_step = report.get("discovering_step") if isinstance(report.get("discovering_step"), str) else default_step
    resource_aborts: list[tuple[str, dict]] = []
    link_stub_aborts: list[tuple[str, dict]] = []
    startup_aborts: list[tuple[str, str]] = []
    smoke_quarantined: list[tuple[str, str]] = []
    auto_rejected_harness: list[dict[str, Any]] = []
    failed_unit_ids: set[str] = set()
    failed_cases: set[int] = set()

    for art in report.get("artifacts", []):
        if not isinstance(art, dict) or not art.get("artifact"):
            continue
        artifact_rel = rel(str(art["artifact"]))
        is_startup, startup_reason = _is_startup_error_artifact(art)
        if is_startup:
            startup_aborts.append((artifact_rel, startup_reason or "toolchain_startup_error"))
            continue
        is_quarantined, quarantine_reason = _is_smoke_quarantined_artifact(art, smoke_skipped)
        if is_quarantined:
            smoke_quarantined.append((artifact_rel, quarantine_reason or "quarantined_by_smoke"))
            continue
        if (stub_abort := _link_stub_abort(art)) is not None:
            # Address-flow link-stub hit: pipeline reach defect, never a target vulnerability candidate.
            link_stub_aborts.append((artifact_rel, stub_abort))
            continue

        art_case = art.get("case")
        if isinstance(art_case, int) and not isinstance(art_case, bool):
            failed_cases.add(art_case)
        art_digest = art.get("harness_digest") if isinstance(art.get("harness_digest"), str) else report_digest
        art_step = art.get("discovering_step") if isinstance(art.get("discovering_step"), str) else report_step

        if _is_pure_harness_self_fault(art):
            hint_entry = _auto_reject_pure_harness_fault(
                candidates,
                findings,
                art=art,
                artifact_rel=artifact_rel,
                module=module,
                tool_output=tool_output,
                engine_note=engine_note,
                report=report,
                art_digest=art_digest,
                art_step=art_step,
                reopen=reopen,
                stats=stats,
            )
            auto_rejected_harness.append(hint_entry)
            continue

        failure = art.get("failure")
        if failure and art.get("fingerprint"):
            fp = art["fingerprint"]
            file = normalize_file(failure["file"])
            # The fingerprint and the location keep the reported name: replay and minimization
            # match the failures they reproduce against it.
            function = failure["function"]
            link_unit = str((mm.modules.get(mm.unit_of(module)) or {}).get("unit") or mm.unit_of(module))
            source_fn = _located_function(file, failure.get("line"), function, index, kernel, link_unit)
            # A failed run-time check of a MetAcsl property goes by its own rules (_fuzz_meta_route).
            meta = _fuzz_meta_route(units, failure, file, source_fn, report)
            if meta is not None and meta.get("harness_induced"):
                # The harness called a protected function itself: listed, never a candidate, no unit.
                stats.setdefault("meta_harness_induced", []).append(
                    {
                        "module": module,
                        "property": failure.get("meta_property"),
                        "function": function,
                        "caller": failure.get("caller"),
                        "artifact": artifact_rel,
                        "fingerprint": fp,
                    }
                )
                continue
            cls = (
                meta["cls"]
                if meta is not None
                else goal_obligation_class(
                    {"kind": failure.get("kind", ""), "annotation": failure.get("predicate", "")}
                )
            )
            # A leak has no obligation class (D5): it links no unit, whatever the units of its function are.
            leak = failure.get("alarm_kind") == "memory_leak"
            if meta is not None:
                linked = list(meta["linked"])
            else:
                linked = (
                    []
                    if leak
                    else [
                        u["coverage_id"]
                        for u in units_for_function(units, file, source_fn)
                        if u["obligation_class"] == cls and u["status"] not in ("out_of_scope", "not_applicable")
                    ]
                )
            proposed = "confirmed" if art.get("reproducible") else "needs_validation"
            notes = [] if art.get("reproducible") else ["crash did not reproduce on replay"]
            if source_fn != function:
                notes.append(f"reported in {function}, which is {source_fn} in the source")
            if meta is not None:
                notes.extend(meta["notes"])
            elif leak:
                notes.append("a memory leak has no obligation class: no unit is linked (D5)")
            elif not linked:
                notes.append(f"no ledger unit for {file}#{source_fn}::{cls} (harness or unseeded code)")
            note = "; ".join(notes) or None
            # The state read is of the candidate this detection lands on (its key, or the site's unverified one).
            site = _candidate_site(file, failure.get("line"), source_fn, index)
            prior = landing_candidate(candidates, fp, site)
            already_listed = prior is not None and artifact_rel in prior["reproducers"]
            rejected_before = reopen and prior is not None and _rejected_resolution(prior, findings) is not None
            cand = upsert_candidate(
                candidates,
                fp,
                "fuzz",
                proposed,
                module,
                {"file": file, "line": failure.get("line", 0), "function": function},
                {
                    "kind": failure.get("alarm_kind") or failure.get("kind") or "assertion",
                    "predicate": failure.get("predicate", ""),
                },
                [artifact_rel],
                tool_output,
                linked,
                note,
                site=site,
                engine=_detection_engine(art, report),
                harness_digest=art_digest,
                discovering_step=art_step,
            )
            # A detection at a known site lands on that site's candidate: its key, not `fp`, from here on.
            fp = cand["fingerprint"]
            for link in art.get("cross_engine_links") or []:
                if isinstance(link, dict):
                    other_fp = str(link.get("explore_fingerprint") or "")
                    match_kind = str(link.get("match") or "same_artifact")
                    _record_related_link(candidates, fp, other_fp, f"judge cross-engine link ({match_kind})")
            for cid in linked:
                failed_unit_ids.add(cid)
                add_evidence(
                    units[cid],
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_failure",
                    False,
                    tool_output,
                    f"{engine_note} failure {failure.get('alarm_kind') or failure.get('kind')} at line {failure.get('line')}.",
                    {"artifact": artifact_rel, "reproducible": art.get("reproducible")},
                )
                if not rejected_before:
                    mark_candidate(units[cid], fp)
            if rejected_before and art.get("reproducible"):
                # A reproducer replayed by the campaign on a rejected candidate: reopen it or
                # record the contradiction. Its units stay as the rejection left them otherwise.
                outcome = tool_evidence_on_verified_candidate(
                    units,
                    findings,
                    candidates[fp],
                    source="fuzz_reproducer",
                    phase="fuzz",
                    producer="run_eacsl_fuzz.py",
                    artifact=artifact_rel,
                    tool_output=tool_output,
                    linked=linked,
                    already_listed=already_listed,
                )
                if outcome in ("reopened", "contradicted"):
                    stats[outcome] = stats.get(outcome, 0) + 1
        elif (resource_abort := _eacsl_resource_abort(art)) is not None:
            # The E-ACSL runtime stopped on its own limit (its tracked heap zone): no target check
            # failed and no sanitizer replay located a failure. Not a candidate; the units say so.
            resource_aborts.append((artifact_rel, resource_abort))
            continue
        else:
            kind = art.get("kind", "crash")
            # An OOM is keyed by its input too: `module:oom:` alone merged every OOM of a module (mpack run-4).
            digest = hashlib.sha256(
                f"{module}:{kind}:{art.get('sha256', '') if kind in ('crash', 'leak', 'oom') else ''}".encode()
            ).hexdigest()[:10]
            fp = f"harness_{re.sub(r'[^A-Za-z0-9_.-]', '_', module)}.c#unknown_function::{'unparsed_' + kind if kind in ('crash', 'leak') else kind}::{digest}"
            cand = upsert_candidate(
                candidates,
                fp,
                "fuzz",
                "needs_validation",
                module,
                {"file": f"harness_{module}.c", "line": 0, "function": "unknown_function"},
                {"kind": kind, "predicate": ""},
                [artifact_rel],
                tool_output,
                [],
                "no E-ACSL failure report could be parsed; verifier must triage and link units"
                + ("; did not reproduce on replay" if art.get("reproducible") is False else ""),
                engine=_detection_engine(art, report),
                harness_digest=art_digest,
                discovering_step=art_step,
            )
            fp = cand["fingerprint"]
        stats["candidates"] += 1

    if startup_aborts:
        stats["startup_errors"] = stats.get("startup_errors", 0) + len(startup_aborts)
        reasons = sorted({r for _, r in startup_aborts})
        shown_s = [a for a, _ in startup_aborts[:5]]
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_startup_error",
                False,
                tool_output,
                f"{len(startup_aborts)} artifact(s) failed during binary/runtime startup "
                f"({'; '.join(reasons[:3])}): toolchain/harness startup error, no target candidate created.",
                {"module": module, "step": report_step or "campaign", "artifacts": shown_s, "reasons": reasons[:5]},
            )
    if smoke_quarantined:
        stats["smoke_quarantined"] = stats.get("smoke_quarantined", 0) + len(smoke_quarantined)
        reasons = sorted({r for _, r in smoke_quarantined})
        shown_q = [a for a, _ in smoke_quarantined[:5]]
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "harness_smoke_quarantined",
                False,
                tool_output,
                f"{len(smoke_quarantined)} artifact(s) were quarantined by the harness smoke gate "
                f"({'; '.join(reasons[:3])}): no target candidate created.",
                {
                    "module": module,
                    "step": report_step or "campaign",
                    "artifacts": shown_q,
                    "quarantined_cases": sorted(smoke_skipped),
                },
            )
    elif report.get("smoke_skipped_cases"):
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "harness_smoke_quarantined",
                False,
                tool_output,
                f"Dispatch case(s) {sorted(smoke_skipped)} were quarantined by the harness smoke gate and skipped.",
                {"module": module, "step": report_step or "campaign", "quarantined_cases": sorted(smoke_skipped)},
            )
    if link_stub_aborts:
        stats["link_stub_aborts"] = stats.get("link_stub_aborts", 0) + len(link_stub_aborts)
        details = [
            {
                "module": module,
                "symbol": a.get("symbol"),
                "caller": a.get("caller"),
                "artifact": art_rel,
                "message": a.get("message"),
            }
            for art_rel, a in link_stub_aborts
        ]
        stats.setdefault("link_stub_abort_details", []).extend(details)
        rendered = [f"{d['module']}: {d['symbol']} (caller: {d['caller'] or 'unknown'})" for d in details]
        stats.setdefault("warnings", []).append(f"link_stub_aborts: [{', '.join(rendered)}]")
        shown_stubs = [r for r, _ in link_stub_aborts[:5]]
        more_stubs = f" and {len(link_stub_aborts) - 5} more" if len(link_stub_aborts) > 5 else ""
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_link_stub_abort",
                False,
                tool_output,
                f"{len(link_stub_aborts)} input(s) called an address-flow link stub "
                f"({', '.join(rendered[:5])}): pipeline reach defect, no target candidate created.",
                {"artifacts": shown_stubs + ([more_stubs.strip()] if more_stubs else []), "stubs": details[:5]},
            )
    if resource_aborts:
        stats["eacsl_resource_aborts"] = stats.get("eacsl_resource_aborts", 0) + len(resource_aborts)
        limits = sorted(
            {
                f"{a.get('resource')} limit"
                + (f" of {a['limit_mb']} MiB" if a.get("limit_mb") else "")
                + f" (sanitizer replay: {a.get('sanitizer_replay', 'unavailable')})"
                for _, a in resource_aborts
            }
        )
        shown = [r for r, _ in resource_aborts[:5]]
        more = f" and {len(resource_aborts) - 5} more" if len(resource_aborts) > 5 else ""
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_eacsl_resource_limit",
                False,
                tool_output,
                f"{len(resource_aborts)} input(s) stopped the E-ACSL runtime on its own {'; '.join(limits)}, "
                "not on a target check: no candidate. E-ACSL checked nothing past that allocation for these "
                "inputs; replay them on the sanitizer build to cover them.",
                {"artifacts": shown + ([more.strip()] if more else [])},
            )
    if auto_rejected_harness:
        fault_cases = {int(h["case"]) for h in auto_rejected_harness if isinstance(h.get("case"), int)}
        reaching_for_faults = _dispatch_reaching_cases(module, mm.dag) if fault_cases else {}
        target_units: list[dict] = []
        if fault_cases and reaching_for_faults:
            for u in mod_units:
                fn_key = (normalize_file(u["file"]), u["function"])
                fn_cases = reaching_for_faults.get(fn_key) or reaching_for_faults.get(("", u["function"])) or set()
                if fn_cases & fault_cases:
                    target_units.append(u)
        if not target_units:
            target_units = mod_units
        shown_h = [str(h["artifact"]) for h in auto_rejected_harness[:5]]
        hints_h = [str(h["hint"]) for h in auto_rejected_harness[:5]]
        fps_h = [str(h["fingerprint"]) for h in auto_rejected_harness[:5]]
        for u in target_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "harness_self_fault_rejected",
                False,
                tool_output,
                f"{len(auto_rejected_harness)} pure-harness fault(s) auto-rejected as harness_induced "
                f"(evidence_basis=pure_harness_stack_frame, 0 verifier tasks queued): {hints_h[0]}",
                {
                    "module": module,
                    "step": report_step or "campaign",
                    "rejection_class": "harness_induced",
                    "evidence_basis": "pure_harness_stack_frame",
                    "artifacts": shown_h,
                    "fingerprints": fps_h,
                    "repair_hints": hints_h,
                    **({"cases": sorted(fault_cases)} if fault_cases else {}),
                },
            )
    return {
        "failed_unit_ids": failed_unit_ids,
        "failed_cases": failed_cases,
        "startup_aborts": len(startup_aborts),
        "smoke_quarantined": len(smoke_quarantined),
        "auto_rejected_harness": len(auto_rejected_harness),
    }


def _ingest_judge_report_into_state(
    units: dict[str, dict],
    candidates: dict[str, dict],
    findings: dict[str, dict],
    mm: ModuleMap,
    index: dict[str, list[tuple[int, int, str]]],
    kernel: dict[tuple[str, str], dict[str, str]],
    *,
    path: Path,
    report: dict,
    reopen: bool,
    stats: dict[str, Any],
) -> str:
    """
    Ingest one P2d E-ACSL judge report (`workspace/reports/judge/<mod>.json`):
      - Supersedes prior Phase 1 status evidence of `module` on rerun (F7).
      - Never creates candidates for startup errors, smoke-quarantined artifacts, or `batch_state_only`.
      - Grants E-ACSL `fuzz_clean` ONLY for dynamically executed functions (`coverage` executions > 0)
        whose reaching cases were judged without blinding or `not_judged` gaps (P2c).
    """
    tool_output = rel(str(path))
    module = str(report.get("module") or path.stem)
    status = str(report.get("status") or "unknown")
    mod_units = _module_units(units, *_report_scope(mm, module))
    stats["judge_reports"] = stats.get("judge_reports", 0) + 1

    superseded = _supersede_phase1_status_evidence(
        mod_units,
        module,
        tool_output,
        step="judge",
        ensure_nonempty_if_active=False,
    )
    if superseded:
        stats["superseded_phase1_evidence"] = stats.get("superseded_phase1_evidence", 0) + superseded

    if status == "startup_error":
        reason = str(report.get("startup_error") or report.get("reason") or "startup_error")
        stats["startup_errors"] = stats.get("startup_errors", 0) + 1
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_startup_error",
                False,
                tool_output,
                f"E-ACSL judge failed during binary/runtime startup ({reason}); no candidates created.",
                {"module": module, "step": "judge", "engine": "eacsl", "reason": reason},
            )
        return module

    if status in ("skipped", "judge_error"):
        reason = str(report.get("reason") or status)
        ev_res = "judge_skipped" if status == "skipped" else "judge_error"
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                ev_res,
                False,
                tool_output,
                f"E-ACSL judge did not complete ({status}: {reason}); E-ACSL fuzz_clean not granted.",
                {"module": module, "step": "judge", "engine": "eacsl", "reason": reason},
            )
        return module

    art_info = _ingest_fuzz_artifacts(
        units,
        candidates,
        findings,
        mm,
        index,
        kernel,
        report=report,
        module=module,
        mod_units=mod_units,
        tool_output=tool_output,
        engine_note="E-ACSL judge",
        reopen=reopen,
        stats=stats,
        default_step="judge",
    )

    # Link top-level cross-engine links as well (when both fingerprints exist in candidates).
    for link in report.get("cross_engine_links") or []:
        if isinstance(link, dict):
            _record_related_link(
                candidates,
                str(link.get("judge_fingerprint") or ""),
                str(link.get("explore_fingerprint") or ""),
                f"judge cross-engine link ({link.get('match') or 'same_artifact'})",
            )

    raw_inputs = report.get("inputs")
    inputs: dict[str, Any] = raw_inputs if isinstance(raw_inputs, dict) else {}
    judged_count = int(inputs.get("judged", 0) or 0)
    not_judged = int(report.get("not_judged", inputs.get("not_judged", 0)) or 0)
    raw_nj_bd = inputs.get("not_judged_breakdown")
    nj_bd: dict[str, Any] = raw_nj_bd if isinstance(raw_nj_bd, dict) else {}
    nj_cap = int(nj_bd.get("cap", 0) or 0)
    nj_timeout = int(nj_bd.get("timeout", 0) or 0)
    nj_blinded = int(nj_bd.get("blinded", 0) or 0)
    nj_smoke = int(nj_bd.get("smoke_skipped", 0) or 0)
    nj_error = int(nj_bd.get("error", 0) or 0)

    raw_frontier_total = report.get("frontier_total")
    if raw_frontier_total is None:
        raw_frontier_total = inputs.get("frontier_total", 0)
    frontier_total = int(raw_frontier_total or 0)

    raw_frontier_judged = report.get("frontier_judged")
    if raw_frontier_judged is None:
        raw_frontier_judged = inputs.get("frontier_judged", 0)
    frontier_judged = int(raw_frontier_judged or 0)
    raw_frontier_status = report.get("frontier_status")
    frontier_status = (
        str(raw_frontier_status).strip()
        if isinstance(raw_frontier_status, str) and raw_frontier_status.strip()
        else None
    )

    raw_nj_by_case = report.get("not_judged_by_case")
    if not isinstance(raw_nj_by_case, dict):
        raw_nj_by_case = inputs.get("not_judged_by_case")
    not_judged_by_case: dict[str, int] = (
        {str(k): int(v or 0) for k, v in raw_nj_by_case.items()} if isinstance(raw_nj_by_case, dict) else {}
    )

    frontier_complete = frontier_total > 0 and frontier_judged == frontier_total
    can_check_per_case_cap = nj_cap > 0 and bool(not_judged_by_case) and sum(not_judged_by_case.values()) > 0

    raw_blinded = report.get("blinded_cases")
    blinded_cases_raw: list[Any] = raw_blinded if isinstance(raw_blinded, list) else []
    blinded_case_ids = {
        int(b["case"])
        for b in blinded_cases_raw
        if isinstance(b, dict) and isinstance(b.get("case"), int) and not isinstance(b.get("case"), bool)
    }
    smoke_skipped_ids = _smoke_quarantined_cases(module, report)
    failed_case_ids: set[int] = set(art_info["failed_cases"])
    failed_unit_ids: set[str] = set(art_info["failed_unit_ids"])

    if status == "blinded":
        blind_fp = report.get("blinded_fingerprint")
        for u in mod_units:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_blinded",
                False,
                tool_output,
                "E-ACSL judge was blinded across the module"
                + (f" ({blind_fp})" if blind_fp else "")
                + "; E-ACSL fuzz_clean not granted.",
                {
                    "module": module,
                    "step": "judge",
                    "engine": "eacsl",
                    "blinded_cases": sorted(blinded_case_ids),
                    "not_judged": not_judged,
                },
            )
        return module

    hard_module_gap = nj_timeout > 0 or nj_error > 0 or judged_count <= 0 or status == "partial"
    unscoped_cap_gap = nj_cap > 0 and not frontier_complete and not can_check_per_case_cap

    if hard_module_gap or unscoped_cap_gap:
        reason_parts = []
        if judged_count <= 0:
            reason_parts.append("0 inputs judged")
        if nj_cap:
            reason_parts.append(f"cap={nj_cap}")
        if nj_timeout:
            reason_parts.append(f"timeout={nj_timeout}")
        if nj_error:
            reason_parts.append(f"error={nj_error}")
        if not reason_parts and not_judged > 0:
            reason_parts.append(f"not_judged={not_judged}")
        gap_desc = ", ".join(reason_parts) or status
        for u in mod_units:
            if u["coverage_id"] in failed_unit_ids:
                continue
            gap_details: dict[str, Any] = {
                "module": module,
                "step": "judge",
                "engine": "eacsl",
                "judged": judged_count,
                "not_judged": not_judged,
                "not_judged_breakdown": dict(nj_bd),
            }
            if nj_cap > 0:
                gap_details["overflow_not_judged"] = nj_cap
            if frontier_total > 0:
                gap_details["frontier_total"] = frontier_total
                gap_details["frontier_judged"] = frontier_judged
                gap_details["judge_frontier_complete"] = frontier_complete
            if frontier_status is not None:
                gap_details["frontier_status"] = frontier_status
            frontier_note = (
                f", frontier_status={frontier_status}"
                if nj_cap > 0 and frontier_total == 0 and frontier_status is not None
                else ""
            )
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_not_judged",
                False,
                tool_output,
                f"E-ACSL judge left inputs unjudged ({gap_desc}{frontier_note}); E-ACSL fuzz_clean not granted.",
                gap_details,
            )
        return module

    # At this point: status is clean, crash_found, or partial_blinded, judged_count > 0,
    # and no timeout/error gap exists. Any cap overflow is either covered by a complete
    # coverage frontier (frontier_judged == frontier_total > 0) or checked per reaching case
    # against not_judged_by_case. Check dynamic execution (F7) and per-case cleanliness (P2c).
    executions, unmeasured = _fuzz_coverage_executions(module)
    needs_per_case_cap_check = nj_cap > 0 and not frontier_complete
    needs_case_isolation = bool(
        blinded_case_ids or smoke_skipped_ids or failed_case_ids or status != "clean" or needs_per_case_cap_check
    )
    reaching_cases = _dispatch_reaching_cases(module, mm.dag) if needs_case_isolation else {}
    bd_total = nj_cap + nj_timeout + nj_blinded + nj_smoke + nj_error
    has_unattributed_not_judged = (
        (nj_blinded > 0 and not blinded_case_ids) or (nj_smoke > 0 and not smoke_skipped_ids) or (not_judged > bd_total)
    )

    for u in mod_units:
        if u["coverage_id"] in failed_unit_ids:
            continue
        if has_unattributed_not_judged:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_not_judged",
                False,
                tool_output,
                f"E-ACSL judge left {not_judged} input(s) unjudged; E-ACSL fuzz_clean not granted.",
                {"module": module, "step": "judge", "engine": "eacsl", "not_judged": not_judged},
            )
            continue

        if executions is None:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_not_judged",
                False,
                tool_output,
                f"E-ACSL judge ran ({judged_count} inputs), but dynamic function execution was not measured "
                f"({unmeasured}); E-ACSL fuzz_clean not granted.",
                {"module": module, "step": "judge", "engine": "eacsl", "judged": judged_count},
            )
            continue

        fn_key = (normalize_file(u["file"]), u["function"])
        if executions.get(fn_key, 0) == 0:
            add_evidence(
                u,
                "fuzz",
                "run_eacsl_fuzz.py",
                "fuzz_not_executed",
                False,
                tool_output,
                "E-ACSL judge: no replayed input executed this function (not evidence of anything).",
                {"module": module, "step": "judge", "engine": "eacsl"},
            )
            continue

        fn_cases = (
            reaching_cases.get(fn_key) or reaching_cases.get(("", u["function"])) or set()
            if needs_case_isolation
            else set()
        )

        # Check reaching-case cleanliness when any case was blinded, smoke-skipped, or failed.
        if blinded_case_ids or smoke_skipped_ids or failed_case_ids or status != "clean":
            if not fn_cases:
                # Fail closed: cannot prove this function's reaching cases were unaffected.
                if blinded_case_ids:
                    add_evidence(
                        u,
                        "fuzz",
                        "run_eacsl_fuzz.py",
                        "fuzz_blinded",
                        False,
                        tool_output,
                        f"E-ACSL judge had blinded case(s) {sorted(blinded_case_ids)} and reaching cases for "
                        f"{u['function']} could not be isolated; E-ACSL fuzz_clean not granted.",
                        {
                            "module": module,
                            "step": "judge",
                            "engine": "eacsl",
                            "blinded_cases": sorted(blinded_case_ids),
                        },
                    )
                elif smoke_skipped_ids:
                    add_evidence(
                        u,
                        "fuzz",
                        "run_eacsl_fuzz.py",
                        "harness_smoke_quarantined",
                        False,
                        tool_output,
                        f"E-ACSL judge skipped smoke-quarantined case(s) {sorted(smoke_skipped_ids)} and reaching "
                        f"cases for {u['function']} could not be isolated; E-ACSL fuzz_clean not granted.",
                        {
                            "module": module,
                            "step": "judge",
                            "engine": "eacsl",
                            "quarantined_cases": sorted(smoke_skipped_ids),
                        },
                    )
                continue
            hit_blinded = sorted(fn_cases & blinded_case_ids)
            if hit_blinded:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_blinded",
                    False,
                    tool_output,
                    f"E-ACSL judge blinded on reaching case(s) {hit_blinded}; E-ACSL fuzz_clean not granted.",
                    {"module": module, "step": "judge", "engine": "eacsl", "blinded_cases": hit_blinded},
                )
                continue
            hit_quarantined = sorted(fn_cases & smoke_skipped_ids)
            if hit_quarantined:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "harness_smoke_quarantined",
                    False,
                    tool_output,
                    f"Reaching case(s) {hit_quarantined} were quarantined by smoke gate; E-ACSL fuzz_clean not granted.",
                    {"module": module, "step": "judge", "engine": "eacsl", "quarantined_cases": hit_quarantined},
                )
                continue
            if fn_cases & failed_case_ids:
                # A reaching case had an E-ACSL failure; do not grant fuzz_clean.
                continue

        # When frontier is incomplete and nj_cap > 0, grant fuzz_clean only if every reaching
        # case k satisfies not_judged_by_case.get(str(k), 0) == 0 (fail closed if unmapped).
        if needs_per_case_cap_check:
            if not fn_cases:
                cap_unmapped_details: dict[str, Any] = {
                    "module": module,
                    "step": "judge",
                    "engine": "eacsl",
                    "judged": judged_count,
                    "not_judged": not_judged,
                    "overflow_not_judged": nj_cap,
                }
                if frontier_total > 0:
                    cap_unmapped_details["frontier_total"] = frontier_total
                    cap_unmapped_details["frontier_judged"] = frontier_judged
                    cap_unmapped_details["judge_frontier_complete"] = False
                if frontier_status is not None:
                    cap_unmapped_details["frontier_status"] = frontier_status
                frontier_note = (
                    f" (frontier_status={frontier_status})"
                    if frontier_total == 0 and frontier_status is not None
                    else ""
                )
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_not_judged",
                    False,
                    tool_output,
                    f"E-ACSL judge had capped overflow (cap={nj_cap}) with incomplete frontier{frontier_note} and reaching "
                    f"cases for {u['function']} could not be isolated; E-ACSL fuzz_clean not granted.",
                    cap_unmapped_details,
                )
                continue
            capped_cases = sorted(k for k in fn_cases if not_judged_by_case.get(str(k), 0) > 0)
            if capped_cases:
                capped_details: dict[str, Any] = {
                    "module": module,
                    "step": "judge",
                    "engine": "eacsl",
                    "judged": judged_count,
                    "not_judged": not_judged,
                    "overflow_not_judged": nj_cap,
                    "capped_cases": capped_cases,
                    "not_judged_by_case": {str(k): not_judged_by_case[str(k)] for k in capped_cases},
                }
                if frontier_total > 0:
                    capped_details["frontier_total"] = frontier_total
                    capped_details["frontier_judged"] = frontier_judged
                    capped_details["judge_frontier_complete"] = False
                if frontier_status is not None:
                    capped_details["frontier_status"] = frontier_status
                if frontier_total > 0:
                    frontier_desc = f", frontier={frontier_judged}/{frontier_total}"
                elif frontier_status is not None:
                    frontier_desc = f", frontier_status={frontier_status}"
                else:
                    frontier_desc = ""
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_not_judged",
                    False,
                    tool_output,
                    f"E-ACSL judge left inputs unjudged on reaching case(s) {capped_cases} "
                    f"(cap={nj_cap}{frontier_desc}); E-ACSL fuzz_clean not granted.",
                    capped_details,
                )
                continue

        clean_details: dict[str, Any] = {
            "module": module,
            "step": "judge",
            "engine": "eacsl",
            "judged": judged_count,
        }
        if frontier_complete:
            clean_details["judge_frontier_complete"] = True
            clean_details["frontier_total"] = frontier_total
            clean_details["frontier_judged"] = frontier_judged
        if nj_cap > 0 or frontier_complete:
            clean_details["overflow_not_judged"] = nj_cap
        if nj_cap > 0 and frontier_complete:
            clean_summary = (
                f"E-ACSL judge found no failure across the complete coverage frontier "
                f"({frontier_judged}/{frontier_total}; {nj_cap} overflow input(s) not judged; not a proof)."
            )
        elif nj_cap > 0:
            clean_summary = (
                f"E-ACSL judge found no failure on all inputs for this function's reaching case(s) "
                f"({nj_cap} overflow input(s) unjudged in other cases; not a proof)."
            )
        else:
            clean_summary = "E-ACSL judge found no failure (not a proof)."
        add_evidence(
            u,
            "fuzz",
            "run_eacsl_fuzz.py",
            "fuzz_clean",
            False,
            tool_output,
            clean_summary,
            clean_details,
        )
    return module


@ledger_locked
def cmd_ingest_fuzz(paths: list[Path], judge_reports: list[Path] | None = None) -> dict:
    units, candidates = load_state()
    reopen = True
    findings = {f["fingerprint"]: f for f in load_json_optional(FINDINGS, [])}
    mm = ModuleMap.load(".")
    # A failure lands on the function its line lies in, as Eva rows do (a renamed static, `f_0`,
    # still credits `f`); the reported name, through the model's kernel_names, only without a line.
    index = _dag_line_index(dag=mm.dag)
    kernel = _model_kernel_names()
    stats: dict[str, Any] = {"reports": 0, "candidates": 0}
    ingested_modules: list[str] = []
    explicit_judge_paths: list[Path] = list(judge_reports or [])
    judged_modules: set[str] = set()

    for path in paths:
        report = load_json_strict(path)
        if report.get("mode") == "judge":
            stats["reports"] += 1
            jmod = _ingest_judge_report_into_state(
                units,
                candidates,
                findings,
                mm,
                index,
                kernel,
                path=path,
                report=report,
                reopen=reopen,
                stats=stats,
            )
            judged_modules.add(jmod)
            ingested_modules.append(jmod)
            continue

        stats["reports"] += 1
        tool_output = rel(str(path))
        module = report.get("module") or path.stem
        status = report.get("status", "unknown")
        step = str(
            report.get("discovering_step") or ("eacsl_fuzz" if report.get("mode") == "eacsl-fuzz" else "campaign")
        )
        # A sub-module's campaign speaks for the functions in its scope, within its link unit.
        mod_units = _module_units(units, *_report_scope(mm, module))
        engine_note = fuzz_engine_note(report)

        superseded = _supersede_phase1_status_evidence(
            mod_units,
            module,
            tool_output,
            step=step,
            ensure_nonempty_if_active=(status in ("crash_found", "timeout_found", "oom_found")),
        )
        if superseded:
            stats["superseded_phase1_evidence"] = stats.get("superseded_phase1_evidence", 0) + superseded

        # Each engine that failed is recorded on the module's units whatever the merged status is: a crash
        # by the other engine does not hide it (F9). Placed before the status dispatch, so every branch reaches it.
        engine_errors = report.get("engine_errors")
        for engine, err in engine_errors.items() if isinstance(engine_errors, dict) else []:
            reason = str((err or {}).get("reason") or "no reason recorded")
            for u in mod_units:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_fuzzer_error",
                    False,
                    tool_output,
                    f"{engine} campaign did not run to completion ({reason}); the other engine's results are ingested.",
                )
        # The run's MetAcsl properties and this campaign's build (the report's `security_props`, only
        # with `eacsl` in meta_engines): what the user must see goes to the command's output, and a
        # build that lost every property is recorded on the units those properties stand for.
        meta_warnings = report.get("security_props_warnings")
        if isinstance(meta_warnings, list) and meta_warnings:
            stats.setdefault("security_props_warnings", {})[module] = [str(w) for w in meta_warnings]
        meta_lost = _fuzz_security_props_lost(report)
        if meta_lost and status not in (
            "compile_error",
            "fuzzer_error",
            "sandbox_unavailable",
            "not_run",
            "startup_error",
        ):
            for u in mod_units:
                if u["obligation_class"] in _facade_attr("METACSL_CLASSES", METACSL_CLASSES):
                    add_evidence(
                        u,
                        "fuzz",
                        "run_eacsl_fuzz.py",
                        "fuzz_meta_not_checked",
                        False,
                        tool_output,
                        f"The campaign's E-ACSL binary checked no MetAcsl property at run time ({meta_lost}): "
                        "its result says nothing about this unit's property.",
                    )

        if status == "startup_error":
            reason = str(report.get("reason") or report.get("startup_error") or "startup_error")
            stats["startup_errors"] = stats.get("startup_errors", 0) + 1
            for u in mod_units:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_startup_error",
                    False,
                    tool_output,
                    f"Fuzz binary failed during startup ({reason}); no target candidates created.",
                    {"module": module, "step": step, "reason": reason},
                )
            continue

        if status == "clean":
            ingested_modules.append(module)
            executions, unmeasured = _fuzz_coverage_executions(module)
            ev_details = {"module": module, "step": step} if step != "campaign" else None
            smoke_skipped = _smoke_quarantined_cases(module, report)
            judge_skipped = {
                int(c)
                for c in (report.get("judge_skipped_cases") or [])
                if isinstance(c, int) and not isinstance(c, bool) and c >= 0
            }
            skipped_cases = smoke_skipped | judge_skipped
            reaching_cases = _dispatch_reaching_cases(module, mm.dag) if skipped_cases else {}
            for u in mod_units:
                fn_key = (normalize_file(u["file"]), u["function"])
                if skipped_cases:
                    if executions is None:
                        if smoke_skipped:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "harness_smoke_quarantined",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped smoke-quarantined case(s) {sorted(smoke_skipped)} "
                                f"and dynamic function execution was not measured ({unmeasured}); "
                                "fuzz_clean not granted.",
                                {
                                    "module": module,
                                    "step": step,
                                    "quarantined_cases": sorted(smoke_skipped),
                                    **({"judge_skipped_cases": sorted(judge_skipped)} if judge_skipped else {}),
                                },
                            )
                        else:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "fuzz_not_judged",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped judge-skipped case(s) {sorted(judge_skipped)} "
                                f"and dynamic function execution was not measured ({unmeasured}); "
                                "fuzz_clean not granted.",
                                {
                                    "module": module,
                                    "step": step,
                                    "judge_skipped_cases": sorted(judge_skipped),
                                },
                            )
                        continue
                    fn_cases = reaching_cases.get(fn_key) or reaching_cases.get(("", u["function"])) or set()
                    if executions.get(fn_key, 0) == 0:
                        hit_quarantined = sorted(fn_cases & smoke_skipped)
                        if hit_quarantined:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "harness_smoke_quarantined",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped smoke-quarantined reaching case(s) {hit_quarantined} "
                                "and no replayed input executed this function; fuzz_clean not granted.",
                                {"module": module, "step": step, "quarantined_cases": hit_quarantined},
                            )
                            continue
                        hit_judge_skipped = sorted(fn_cases & judge_skipped)
                        if hit_judge_skipped:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "fuzz_not_judged",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped judge-skipped reaching case(s) {hit_judge_skipped} "
                                "and no replayed input executed this function; fuzz_clean not granted.",
                                {"module": module, "step": step, "judge_skipped_cases": hit_judge_skipped},
                            )
                            continue
                        add_evidence(
                            u,
                            "fuzz",
                            "run_eacsl_fuzz.py",
                            "fuzz_not_executed",
                            False,
                            tool_output,
                            f"{engine_note} campaign: no replayed input executed this function (not evidence of anything).",
                            ev_details,
                        )
                        continue
                    if not fn_cases:
                        if smoke_skipped:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "harness_smoke_quarantined",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped smoke-quarantined case(s) {sorted(smoke_skipped)} "
                                f"and reaching cases for {u['function']} could not be isolated; "
                                "fuzz_clean not granted.",
                                {
                                    "module": module,
                                    "step": step,
                                    "quarantined_cases": sorted(smoke_skipped),
                                    **({"judge_skipped_cases": sorted(judge_skipped)} if judge_skipped else {}),
                                },
                            )
                        else:
                            add_evidence(
                                u,
                                "fuzz",
                                "run_eacsl_fuzz.py",
                                "fuzz_not_judged",
                                False,
                                tool_output,
                                f"{engine_note} campaign skipped judge-skipped case(s) {sorted(judge_skipped)} "
                                f"and reaching cases for {u['function']} could not be isolated; "
                                "fuzz_clean not granted.",
                                {
                                    "module": module,
                                    "step": step,
                                    "judge_skipped_cases": sorted(judge_skipped),
                                },
                            )
                        continue
                    hit_quarantined = sorted(fn_cases & smoke_skipped)
                    if hit_quarantined:
                        add_evidence(
                            u,
                            "fuzz",
                            "run_eacsl_fuzz.py",
                            "harness_smoke_quarantined",
                            False,
                            tool_output,
                            f"Reaching case(s) {hit_quarantined} were quarantined by smoke gate; "
                            "fuzz_clean not granted.",
                            {"module": module, "step": step, "quarantined_cases": hit_quarantined},
                        )
                        continue
                    hit_judge_skipped = sorted(fn_cases & judge_skipped)
                    if hit_judge_skipped:
                        add_evidence(
                            u,
                            "fuzz",
                            "run_eacsl_fuzz.py",
                            "fuzz_not_judged",
                            False,
                            tool_output,
                            f"Reaching case(s) {hit_judge_skipped} were skipped after judge failure/blinding; "
                            "fuzz_clean not granted.",
                            {"module": module, "step": step, "judge_skipped_cases": hit_judge_skipped},
                        )
                        continue
                else:
                    if executions is None:
                        add_evidence(
                            u,
                            "fuzz",
                            "run_eacsl_fuzz.py",
                            "fuzz_clean",
                            False,
                            tool_output,
                            f"{engine_note} campaign found no failure (not a proof). "
                            f"Which functions ran was not measured ({unmeasured}).",
                            ev_details,
                        )
                        continue
                    if executions.get(fn_key, 0) == 0:
                        add_evidence(
                            u,
                            "fuzz",
                            "run_eacsl_fuzz.py",
                            "fuzz_not_executed",
                            False,
                            tool_output,
                            f"{engine_note} campaign: no replayed input executed this function (not evidence of anything).",
                            ev_details,
                        )
                        continue
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_clean",
                    False,
                    tool_output,
                    f"{engine_note} campaign found no failure (not a proof).",
                    ev_details,
                )
            continue
        if status in (
            "compile_error",
            "fuzzer_error",
            "sandbox_unavailable",
            "not_run",
            "insufficient_memory",
            "skipped",
            "unspent_blinded",
            "container_oom",
            "gate_failed",
        ):
            if status == "not_run":
                summary = f"Fuzz campaign was never run ({report.get('reason') or 'no report produced'})."
            elif status == "insufficient_memory":
                reason_text = (
                    report.get("reason")
                    or "; ".join(str(x) for x in (report.get("error_summary") or []) if x)
                    or "insufficient_memory"
                )
                summary = f"Fuzz campaign could not run ({reason_text})."
            else:
                summary = f"Fuzz campaign did not run to completion ({status})."
            for u in mod_units:
                add_evidence(u, "fuzz", "run_eacsl_fuzz.py", f"fuzz_{status}", False, tool_output, summary)
            continue

        ingested_modules.append(module)
        if status in ("blinded", "partial_blinded"):
            blind_cases = [
                int(b["case"])
                for b in (report.get("blinded_cases") or [])
                if isinstance(b, dict) and isinstance(b.get("case"), int) and not isinstance(b.get("case"), bool)
            ]
            blind_fp = report.get("blinded_fingerprint")
            for u in mod_units:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    f"fuzz_{status}",
                    False,
                    tool_output,
                    f"{engine_note} campaign ended {status}"
                    + (f" (cases {sorted(blind_cases)})" if blind_cases else "")
                    + (f" ({blind_fp})" if blind_fp else "")
                    + ".",
                    {"module": module, "step": step, "blinded_cases": sorted(blind_cases)},
                )
        for kg_error in fuzz_keep_going_errors(report):
            # The crashes below are still ingested; the cases the rounds never got to were not fuzzed.
            for u in mod_units:
                add_evidence(
                    u,
                    "fuzz",
                    "run_eacsl_fuzz.py",
                    "fuzz_keep_going_error",
                    False,
                    tool_output,
                    f"Keep-going fuzz rounds stopped early, the remaining dispatch cases were not fuzzed: {kg_error}",
                )
        _ingest_fuzz_artifacts(
            units,
            candidates,
            findings,
            mm,
            index,
            kernel,
            report=report,
            module=module,
            mod_units=mod_units,
            tool_output=tool_output,
            engine_note=engine_note,
            reopen=reopen,
            stats=stats,
            default_step=step if step in ("explore", "judge", "eacsl_fuzz") else None,
        )

    # Ingest any explicit --judge-report paths, then auto-discover workspace/reports/judge/<mod>.json
    # for modules ingested in this call that did not already have an explicit judge report.
    seen_judge_paths: set[Path] = set()
    for jpath in explicit_judge_paths:
        resolved = jpath.resolve()
        if resolved in seen_judge_paths:
            continue
        seen_judge_paths.add(resolved)
        jreport = load_json_strict(jpath)
        stats["reports"] += 1
        jmod = _ingest_judge_report_into_state(
            units,
            candidates,
            findings,
            mm,
            index,
            kernel,
            path=jpath,
            report=jreport,
            reopen=reopen,
            stats=stats,
        )
        judged_modules.add(jmod)
        ingested_modules.append(jmod)

    for mod_name in list(dict.fromkeys(ingested_modules)):
        if mod_name in judged_modules:
            continue
        auto_judge = JUDGE_REPORT_DIR / f"{mod_name}.json"
        if not auto_judge.is_file():
            continue
        resolved = auto_judge.resolve()
        if resolved in seen_judge_paths:
            continue
        seen_judge_paths.add(resolved)
        jreport = load_json_strict(auto_judge)
        stats["reports"] += 1
        jmod = _ingest_judge_report_into_state(
            units,
            candidates,
            findings,
            mm,
            index,
            kernel,
            path=auto_judge,
            report=jreport,
            reopen=reopen,
            stats=stats,
        )
        judged_modules.add(jmod)

    commit(units, candidates, findings if stats.get("auto_rejected_harness_faults") else None)
    if cache.shared_mode() == "rw" and ingested_modules:
        published_corpora: dict[str, int] = {}
        for mod_name in sorted(set(ingested_modules)):
            c_dirs = [
                Path("workspace") / "corpus" / mod_name,
                Path("workspace") / "corpora" / mod_name,
            ]
            pub_count = 0
            for cd in c_dirs:
                if cd.is_dir():
                    pub_count += cache.publish_corpus(mod_name, cd)
            if pub_count > 0:
                published_corpora[mod_name] = pub_count
        if published_corpora:
            stats["published_corpora"] = published_corpora
    return stats


@ledger_locked
def cmd_ingest_judge(paths: list[Path]) -> dict:
    """Ingest one or more P2d E-ACSL judge reports (`workspace/reports/judge/<mod>.json`)."""
    units, candidates = load_state()
    reopen = True
    findings = {f["fingerprint"]: f for f in load_json_optional(FINDINGS, [])}
    mm = ModuleMap.load(".")
    index = _dag_line_index(dag=mm.dag)
    kernel = _model_kernel_names()
    stats: dict[str, Any] = {"reports": 0, "judge_reports": 0, "candidates": 0}
    for path in paths:
        report = load_json_strict(path)
        stats["reports"] += 1
        _ingest_judge_report_into_state(
            units,
            candidates,
            findings,
            mm,
            index,
            kernel,
            path=path,
            report=report,
            reopen=reopen,
            stats=stats,
        )
    commit(units, candidates, findings if stats.get("auto_rejected_harness_faults") else None)
    return stats


@contextlib.contextmanager
def _maybe_chdir(target: Path | None):
    if target is None or target.resolve() == Path.cwd().resolve():
        yield
        return
    prev = Path.cwd()
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(prev)


def _tool_output_module(tool_output: Any) -> str | None:
    if not isinstance(tool_output, str) or not tool_output:
        return None
    p = Path(tool_output)
    if p.suffix == ".json" and p.stem:
        return p.stem
    return None


def _candidate_observed_by_module(cand: dict, module: str) -> bool:
    for obs in cand.get("observations") or []:
        if not isinstance(obs, dict):
            continue
        if obs.get("module") == module or _tool_output_module(obs.get("tool_output")) == module:
            return True
    return False


def cmd_supersede_candidates(
    module: str,
    old_harness_digest: str | None = None,
    reason: str = "superseded_by_repair",
    *,
    run_dir: Path | None = None,
) -> dict[str, Any]:
    """
    Mark unverified candidates of `module` from `old_harness_digest` as `superseded_by_repair`
    (P5 verifier circuit breaker).

    When a candidate was observed by multiple modules (`module_harness_digests`), repairing one
    module removes only that module's active digest (recording it under `superseded_module_digests`
    and deterministically re-homing `module`/`harness_digest` when needed) so the candidate remains
    `unverified` until every observing module is repaired.

    CRITICAL INVARIANT: Never modifies `findings.json`, never touches any candidate whose status
    is not `"unverified"`, and never touches any candidate whose fingerprint (or resolved
    fingerprints) has a `"confirmed"` verdict in `findings.json`.
    """
    with _maybe_chdir(run_dir), run_lock("ledger"):
        units, candidates = load_state()
        findings = {f["fingerprint"]: f for f in load_json_optional(FINDINGS, [])}
        mm = ModuleMap.load(".")
        now = utc_now()
        reason_text = str(reason or "superseded_by_repair")
        current_digest = phase0_gates.harness_digest(Path("."), module, ignore_exempt=True)

        superseded_fps: list[str] = []
        partially_superseded_fps: list[str] = []
        untouched_confirmed = 0
        for fp, cand in sorted(candidates.items()):
            cand_mod = str(cand.get("module") or "")
            cand_harness = _candidate_harness_module(mm, cand)
            raw_mod_digests = cand.get("module_harness_digests")
            mod_digests: dict[str, str] = (
                {
                    str(k): str(v)
                    for k, v in raw_mod_digests.items()
                    if isinstance(k, str) and k and isinstance(v, str) and v
                }
                if isinstance(raw_mod_digests, dict)
                else {}
            )
            has_mod_digests = bool(mod_digests)

            matched_mod_key: str | None = None
            direct_module_match = module in (cand_mod, cand_harness)
            if has_mod_digests:
                if module in mod_digests:
                    matched_mod_key = module
                elif cand_harness == module and cand_mod in mod_digests:
                    matched_mod_key = cand_mod
                else:
                    continue
            else:
                observed_match = _candidate_observed_by_module(cand, module)
                if not (direct_module_match or observed_match):
                    continue

            resolved_fps = list(cand.get("resolved_fingerprints") or [fp])
            is_confirmed = cand.get("status") == "confirmed" or any(
                (findings.get(rfp) or {}).get("verdict") == "confirmed" for rfp in resolved_fps
            )
            if is_confirmed:
                untouched_confirmed += 1
                continue
            if cand.get("status") != "unverified":
                continue

            if has_mod_digests and matched_mod_key is not None:
                active_digest = mod_digests[matched_mod_key]
                if old_harness_digest is not None and active_digest != old_harness_digest:
                    continue
                remaining = {m: d for m, d in mod_digests.items() if m != matched_mod_key}
                sup_map = cand.setdefault("superseded_module_digests", {})
                sup_map[matched_mod_key] = active_digest
                if remaining:
                    cand["module_harness_digests"] = dict(sorted(remaining.items()))
                    if cand_mod == matched_mod_key or cand_mod not in remaining:
                        next_mod, next_digest = sorted(remaining.items())[0]
                        cand["module"] = next_mod
                        cand["harness_digest"] = next_digest
                    else:
                        cand["harness_digest"] = remaining[cand_mod]
                    partially_superseded_fps.append(fp)
                    continue
                cand["module_harness_digests"] = {}
            else:
                cand_digest = cand.get("harness_digest") if isinstance(cand.get("harness_digest"), str) else None
                if not direct_module_match:
                    # Legacy multi-module candidate without `module_harness_digests` where `module`
                    # appears in observations: match only on an explicit digest match.
                    if old_harness_digest is None or cand_digest != old_harness_digest:
                        continue
                elif old_harness_digest is not None:
                    if cand_digest is not None:
                        if cand_digest != old_harness_digest:
                            continue
                    else:
                        # Legacy candidate without an embedded harness_digest: supersede only when
                        # the harness was repaired away from old_harness_digest and origin is harness-based.
                        if cand.get("origin") not in ("fuzz", "eva"):
                            continue
                        if current_digest is not None and current_digest == old_harness_digest:
                            continue

            cand["status"] = "superseded_by_repair"
            cand["superseded_reason"] = reason_text
            cand["superseded_at"] = now
            if old_harness_digest:
                cand["superseded_from_harness_digest"] = str(old_harness_digest)
            superseded_fps.append(fp)

            for cid in cand.get("linked_units") or []:
                u = units.get(cid)
                if u is None:
                    continue
                if fp in u["result_fingerprints"]:
                    u["result_fingerprints"] = [x for x in u["result_fingerprints"] if x != fp]
                    u["attempts"].append(
                        {
                            "phase": "verifier",
                            "agent_id": None,
                            "decision": "superseded_by_repair",
                            "reason": reason_text,
                            "result_fingerprints": [fp],
                        }
                    )
                    add_evidence(
                        u,
                        "verifier",
                        "ledger.py",
                        "candidate_superseded_by_repair",
                        False,
                        (cand.get("tool_outputs") or [None])[0],
                        f"Unverified candidate {fp} superseded after harness repair ({reason_text}).",
                        {"fingerprint": fp, "module": module, "old_harness_digest": old_harness_digest},
                    )
                    if u["status"] == "candidate" and not u["result_fingerprints"]:
                        u["status"] = "planned"
                        u["agent_id"] = None
                        u["unresolved"] = []

        if superseded_fps or partially_superseded_fps:
            commit(units, candidates)

        return {
            "module": module,
            "old_harness_digest": old_harness_digest,
            "reason": reason_text,
            "superseded": len(superseded_fps),
            "superseded_fingerprints": superseded_fps,
            "partially_superseded": len(partially_superseded_fps),
            "partially_superseded_fingerprints": partially_superseded_fps,
            "untouched_confirmed": untouched_confirmed,
        }
