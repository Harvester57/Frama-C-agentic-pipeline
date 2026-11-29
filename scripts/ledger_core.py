"""Core ledger state, locking, schema validation, MetAcsl facts, and seeding for ledger.py."""

from __future__ import annotations

import contextlib
import copy
import functools
import hashlib
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

import phase0_gates
from failure_identity import (
    site_key,
)
from fingerprint import normalize_file
from framac_common import (
    STUB_REPORT_REL,
    ArtifactError,
    atomic_write_json,
    load_json_optional,
    load_json_strict,
    run_lock,
    utc_now,
)
from module_map import ModuleMap
from patterns import KERNEL_RENAME_RE
from validate_artifacts import (
    validate_candidates,
    validate_findings,
    validate_ledger,
)
from workspace_overlay import harness_module_for_function, scope_keys


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve an attribute through the ledger facade when patched by tests."""
    for mod_name in ("ledger", "scripts.ledger"):
        mod = sys.modules.get(mod_name)
        if mod is not None and hasattr(mod, name):
            return getattr(mod, name)
    return default


LEDGER = Path("coverage-ledger.json")
CANDIDATES = Path("candidates.json")
FINDINGS = Path("findings.json")

# The DAG's own layer facts (build_callgraph_dag.py). Layers 4-6, and the isolation of an asset in
# Layer 3, are the MetAcsl classes below.
LAYER_TO_CLASS = {2: "l2_termination", 3: "l3_frame"}
# Step I9: classes keyed to the MetAcsl properties of scripts/security_props.py. l3_isolation (asset
# writers and readers), l4_invariant and l4_call_rule are the kinds of
# docs/plans/metacsl-exploitation-plan.md, section 3.3; l3_frame is the plain assigns obligation, which
# WP's own goals credit, and is no MetAcsl class.
METACSL_CLASSES = (
    "l3_isolation",
    "l4_auth_state",
    "l4_auth_required",
    "l4_invariant",
    "l4_call_rule",
    "l5_sanitized",
    "l6_wiped",
    "l6_no_leak",
)
SECURITY_CLASSES = ("l3_frame", *METACSL_CLASSES)
DEFAULT_SECURITY_PROPS = Path("workspace/reports/security_props.json")
# The stub overlay's report (scripts/stub_gen.py) and its stub-check (scripts/stub_check.py).
DEFAULT_STUB_REPORT = Path(STUB_REPORT_REL)
DEFAULT_STUB_CHECK = Path("workspace/reports/stub_check.json")
# Plan step M2: obligations security_props.py decided from the model, recorded at seed time as
# evidence of this phase. A seed refresh re-derives a unit whose only evidence is of this phase.
DECIDED_VERDICTS = ("satisfied", "violated")
STATIC_PHASE = "static"
MODEL_JSON = Path("workspace/reports/phase0_model.json")
UNIT_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@+-]*$")
FN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
NO_TOUCH = {"deferred", "out_of_scope", "not_applicable"}
NO_EVIDENCE_STATES = NO_TOUCH
ALLOWED_MANUAL_STATUSES = frozenset({"planned", "in_progress", "blocked", "deferred", "out_of_scope", "not_applicable"})


class LedgerError(RuntimeError):
    pass


_F = TypeVar("_F", bound=Callable)


def ledger_locked(fn: _F) -> _F:
    """Run a read-modify-write ledger command under the run-wide `ledger` lock."""

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        with run_lock("ledger"):
            return fn(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


def unit_id(file: str, function: str, cls: str) -> str:
    return f"{file}#{function}::{cls}"


def new_unit(file, function, cls, module, tier, wave, source, status, unresolved=None, reason="") -> dict:
    unit = {
        "coverage_id": unit_id(file, function, cls),
        "file": file,
        "function": function,
        "obligation_class": cls,
        "module": module,
        "tier": tier,
        "wave": wave,
        "callgraph_source": source,
        "status": status,
        "agent_id": None,
        "evidence": [],
        "result_fingerprints": [],
        "unresolved": list(unresolved or []),
        "assumptions": [],
        "attempts": [],
    }
    if reason:
        unit["inference_reason"] = reason
    return unit


def load_state() -> tuple[dict[str, dict], dict[str, dict]]:
    ledger = load_json_optional(LEDGER, [])
    candidates = load_json_optional(CANDIDATES, [])
    return {u["coverage_id"]: u for u in ledger}, {c["fingerprint"]: c for c in candidates}


def load_all_state() -> tuple[dict[str, dict], dict[str, dict], dict[str, dict]]:
    units, candidates = load_state()
    findings = load_json_optional(FINDINGS, [])
    return units, candidates, {f["fingerprint"]: f for f in findings}


def commit(
    units: dict[str, dict],
    candidates: dict[str, dict],
    findings: dict[str, dict] | None = None,
    run_dir: Path | None = None,
) -> None:
    ledger = [units[k] for k in sorted(units)]
    cands = [candidates[k] for k in sorted(candidates)]
    errors = list(validate_ledger(ledger, run_dir)) + [f"candidates: {e}" for e in validate_candidates(cands)]
    recs: list[dict] | None = None
    if findings is not None:
        recs = [findings[k] for k in sorted(findings)]
        errors.extend(f"findings: {e}" for e in validate_findings(recs, run_dir))
    if errors:
        raise LedgerError("refusing to write invalid ledger/candidates/findings:\n  " + "\n  ".join(errors[:50]))
    atomic_write_json(LEDGER, ledger)
    atomic_write_json(CANDIDATES, cands)
    if recs is not None:
        atomic_write_json(FINDINGS, recs)

    # Workstream 5: Auto-transition run-metadata.json from "complete" to "in_progress"
    # whenever an unverified candidate or an active planned/in_progress unit exists.
    has_unverified_cand = any(c.get("status") == "unverified" for c in cands)
    has_open_unit = any(u.get("status") in ("planned", "in_progress") for u in ledger)
    meta_path = (run_dir or Path.cwd()) / "run-metadata.json"
    if meta_path.is_file():
        try:
            meta = load_json_strict(meta_path)
            changed_meta = False
            reopened = False
            if (
                (has_unverified_cand or has_open_unit)
                and isinstance(meta, dict)
                and meta.get("run_status") == "complete"
            ):
                meta["run_status"] = "in_progress"
                meta["incomplete_reason"] = None
                changed_meta = True
                reopened = True
            if reopened or (isinstance(meta, dict) and meta.get("run_status") == "in_progress"):
                if meta.get("snapshot_manifest") or meta.get("snapshot_digest"):
                    meta["snapshot_manifest"] = None
                    meta["snapshot_digest"] = None
                    changed_meta = True
                snap_manifest = (run_dir or Path.cwd()) / "state" / "snapshot-manifest.json"
                if snap_manifest.is_file():
                    with contextlib.suppress(OSError):
                        snap_manifest.unlink()
            if changed_meta:
                atomic_write_json(meta_path, meta)
        except ArtifactError:
            pass


# details.gap_kind of a proof_gap whose reason starts with "inductive lemma required" (prover brief, Step B: Inductive Lemmas).
INDUCTIVE_LEMMA_GAP = "inductive_lemma_required"


def add_evidence(
    unit: dict,
    phase: str,
    producer: str,
    result: str,
    discharging: bool,
    tool_output: str | None,
    summary: str,
    details: dict | None = None,
) -> None:
    ev = {
        "phase": phase,
        "producer": producer,
        "result": result,
        "discharging": discharging,
        "tool_output": tool_output,
        "summary": summary,
    }
    if details:
        ev["details"] = details
    if ev not in unit["evidence"]:
        unit["evidence"].append(ev)


def add_assumption(unit: dict, kind: str, description: str, related: list[str] | None = None) -> None:
    a = {"kind": kind, "description": description, "related_units": sorted(set(related or []))}
    if a not in unit["assumptions"]:
        unit["assumptions"].append(a)


def wp_report_models(report: dict) -> list[str]:
    """The WP memory models a report's verdict was obtained under: its own and a triggered bitwise retry's."""
    retry = report.get("bitwise_retry") or {}
    models = [report.get("wp_model"), retry.get("wp_model") if retry.get("triggered") else None]
    return [m for m in models if isinstance(m, str) and m.strip()]


def add_wp_limit_assumptions(unit: dict, limits: dict, function: str, model_assumption: str | None = None) -> None:
    """What a credited proof did not establish stays visible as an open assumption on the unit."""
    if model_assumption:
        add_assumption(unit, "other", model_assumption)
    if limits["vacuity"]["status"] == "inconclusive":
        add_assumption(unit, "other", f"The consistency check of {function}'s contract was inconclusive.")
    oracle = limits.get("dynamic_oracle") or {}
    if (limits.get("guardrail_corpus") or {}).get("empty"):
        add_assumption(
            unit,
            "other",
            f"The guardrail corpus was empty: {function}'s contract was proven but never exercised on a real input.",
        )
    elif oracle.get("exercised") is False:
        add_assumption(
            unit,
            "other",
            f"No guardrail input reached {function}: its contract was proven but not exercised at runtime.",
        )
    guardrail = guardrail_limit_note(limits, function)
    if guardrail:
        add_assumption(unit, "other", guardrail)
    for text in unchecked_clause_notes(limits, function):
        add_assumption(unit, "other", text)
    mm_hyps = limits.get("memory_model_hypotheses") or []
    if isinstance(mm_hyps, list) and mm_hyps:
        parts: list[str] = []
        for entry in mm_hyps:
            if isinstance(entry, dict):
                fn_label = str(entry.get("function") or function).strip()
                reqs = [str(r).strip() for r in (entry.get("requires") or []) if str(r).strip()]
                if reqs:
                    parts.append(f"{fn_label}: {'; '.join(reqs)}")
                elif fn_label:
                    parts.append(fn_label)
            elif isinstance(entry, str) and entry.strip():
                parts.append(entry.strip())
        if parts:
            add_assumption(
                unit,
                "memory_model_hypothesis",
                f"WP Typed memory-model separation hypothesis assumed (not written in contract): {'; '.join(parts)}.",
            )


# `limits.guardrail.status` of a parent WP report (workspace_overlay.py): the E-ACSL guardrail ran and passed.
GUARDRAIL_PASSED_STATUS = "passed_dynamic_oracle"


def guardrail_limit_note(limits: dict, function: str) -> str | None:
    """
    The assumption text for a credited WP result whose limits say its guardrail did not pass
    (`limits.guardrail`: {status: `not_run`, reason} when the parent re-check ran none, a contract
    re-check included), or None when it passed or the report does not record the key (written before
    it existed). `not_run` is never a pass. An earlier result of the same unit whose guardrail passed
    keeps its evidence entry; this note is about the result credited now, and says so.
    """
    record = limits.get("guardrail")
    status = record.get("status") if isinstance(record, dict) else None
    if not isinstance(record, dict) or status == GUARDRAIL_PASSED_STATUS:
        return None
    reason = _one_line(record.get("reason"), 200) or "no reason recorded"
    if status != "not_run":
        return (
            f"The E-ACSL guardrail of the WP result credited for {function} did not pass (status "
            f"`{_one_line(status, 60) or 'not recorded'}`, {reason}): the proof stands on WP alone."
        )
    return (
        f"No E-ACSL guardrail ran for the WP result credited for {function} ({reason}): this proof was not "
        "exercised at runtime. A guardrail that passed for an earlier result of the unit, if any, is in its "
        "evidence and checked the contract as it was then."
    )


# Clauses named one by one on a unit; the rest are counted (the evidence's `details.limits` has them all).
UNCHECKED_CLAUSES_NAMED = 20


def _one_line(text: object, limit: int) -> str:
    flat = " ".join(str(text or "").split())
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def unchecked_clause_text(clause: dict) -> str:
    """`requires `label: predicate` at file:line` for one record of `limits.dynamic_oracle.unchecked_clauses`."""
    label, body = _one_line(clause.get("label"), 60), _one_line(clause.get("clause"), 160)
    shown = f"{label}: {body}" if label and body else label or body
    where = f"{clause.get('file') or 'an unknown file'}:{clause.get('line') or '?'}"
    via = f", through `{_one_line(clause.get('via'), 60)}`" if clause.get("via") else ""
    return f"{clause.get('kind') or 'clause'}" + (f" `{shown}`" if shown else "") + f" at {where}{via}"


def unchecked_clause_notes(limits: dict, function: str) -> list[str]:
    """
    What the parent guardrail of a credited proof did not execute, as assumption texts: one per clause
    of `limits.dynamic_oracle.unchecked_clauses` ({function, kind, label, clause, file, line, reason,
    via}: E-ACSL warned `Ignoring annotation` and generated no check, run_eacsl_fuzz.py
    dynamic_oracle_fields), and one for the ignored annotations no function could be read for
    (`unattributed`). A guardrail that `passed` says nothing about these clauses: WP alone stands for
    them. `unchecked_clauses: None` means the guardrail had no build report to read them from: not
    known, which is not "none", and an assumption of its own. A report without the key (written before
    it existed) adds nothing.
    """
    oracle = limits.get("dynamic_oracle")
    if not isinstance(oracle, dict):
        return []
    notes: list[str] = []
    raw = oracle.get("unchecked_clauses")
    if "unchecked_clauses" in oracle and not isinstance(raw, list):
        notes.append(
            f"The guardrail of {function} did not report which clauses E-ACSL generated no check for: whether "
            f"the dynamic oracle executed every clause of {function} is not known."
        )
    clauses = [c for c in raw if isinstance(c, dict)] if isinstance(raw, list) else []
    for clause in clauses[:UNCHECKED_CLAUSES_NAMED]:
        owner = str(clause.get("function") or function)
        notes.append(
            f"The dynamic oracle never executed the {unchecked_clause_text(clause)} of {owner}: E-ACSL generated "
            f"no check for it ({_one_line(clause.get('reason'), 200) or 'no reason recorded'}). The guardrail "
            f"that passed for {function} says nothing about this clause; it rests on the WP proof alone."
        )
    if len(clauses) > UNCHECKED_CLAUSES_NAMED:
        notes.append(
            f"The dynamic oracle never executed {len(clauses) - UNCHECKED_CLAUSES_NAMED} more clause(s) of "
            f"{function}'s guardrail build (E-ACSL generated no check; see the limits of the WP evidence)."
        )
    loose = oracle.get("unattributed")
    if isinstance(loose, list) and loose:
        first = loose[0] if isinstance(loose[0], dict) else {}
        where = f"{first.get('file') or 'an unknown file'}:{first.get('line') or '?'}"
        notes.append(
            f"E-ACSL ignored {len(loose)} annotation(s) in {function}'s guardrail build that could not be tied to "
            f"a function (first: {where}, {_one_line(first.get('reason'), 160) or 'no reason recorded'}): whether "
            f"a clause of {function} was among them is not known."
        )
    return notes


def mark_candidate(unit: dict, fingerprint: str) -> None:
    if unit["status"] in ("out_of_scope", "not_applicable"):
        return
    if fingerprint not in unit["result_fingerprints"]:
        unit["result_fingerprints"].append(fingerprint)
    unit["status"] = "candidate"
    unit["agent_id"] = None
    unit["unresolved"] = []


def _observe(cand: dict, fp: str, origin: str, engine: str | None, prop: dict, tool_output: str, reproducers) -> None:
    """Append what one detection saw at the candidate's site (`observations`), once per fingerprint, origin and engine."""
    observations = cand.setdefault("observations", [])
    if any(o["fingerprint"] == fp and o["origin"] == origin and o["engine"] == engine for o in observations):
        return
    observations.append(
        {
            "fingerprint": fp,
            "origin": origin,
            "engine": engine,
            "kind": str((prop or {}).get("kind") or ""),
            "message": str((prop or {}).get("predicate") or ""),
            "tool_output": tool_output or "",
            "reproducer": str(reproducers[0]) if reproducers else None,
        }
    )


def landing_candidate(candidates, fp, site: str | None) -> dict | None:
    """
    The candidate a detection with fingerprint `fp` at `site` is recorded on, by upsert_candidate's rule: the
    candidate keyed by `fp`, else the unverified candidate at the site. None when the detection opens a new one.
    Callers read a candidate's state through this before recording the detection.
    """
    cand = candidates.get(fp)
    if cand is None and site is not None:
        cand = next(
            (c for c in candidates.values() if c.get("site") == site and c.get("status") == "unverified"),
            None,
        )
    return cand


def upsert_candidate(
    candidates,
    fp,
    origin,
    proposed,
    module,
    location,
    prop,
    reproducers,
    tool_output,
    linked,
    note=None,
    *,
    site: str | None = None,
    engine: str | None = None,
    harness_digest: str | None = None,
    discovering_step: str | None = None,
) -> dict:
    """
    Record one detection and return the candidate it landed on. Its key is `cand["fingerprint"]`, which
    is not always `fp`: a detection at the `site` of an unverified candidate that `fp` does not key takes
    that candidate (D1, F5). Callers use the returned candidate's fingerprint for everything after this.
    """
    cand = landing_candidate(candidates, fp, site)
    if cand is None:
        cand = {
            "fingerprint": fp,
            "status": "unverified",
            "origin": origin,
            "proposed_verdict": proposed,
            "module": module or "",
            "location": location,
            "property": prop,
            "reproducers": [],
            "tool_outputs": [],
            "linked_units": [],
            "first_seen": utc_now(),
            "observations": [],
        }
        if site is not None:
            cand["site"] = site
        candidates[fp] = cand
    else:
        first_engine = (cand.get("observations") or [{}])[0].get("engine")
        if (origin == "eva" or engine == "eacsl") and first_engine == "sanitizers":
            # The E-ACSL or Eva reading of a site a sanitizer saw first names the bug better.
            cand["property"] = prop
    if isinstance(harness_digest, str) and harness_digest:
        mod_digests = cand.setdefault("module_harness_digests", {})
        primary_mod = str(cand.get("module") or "").strip()
        primary_digest = cand.get("harness_digest")
        if primary_mod and isinstance(primary_digest, str) and primary_digest and primary_mod not in mod_digests:
            mod_digests[primary_mod] = primary_digest
        obs_mod = str(module or "").strip()
        if obs_mod:
            mod_digests[obs_mod] = harness_digest
        if not primary_mod or primary_mod == obs_mod or not primary_digest:
            cand["harness_digest"] = harness_digest
    if discovering_step in ("explore", "judge", "eacsl_fuzz") and not cand.get("discovering_step"):
        cand["discovering_step"] = discovering_step
    if proposed == "confirmed":
        cand["proposed_verdict"] = "confirmed"
    for r in reproducers:
        if r not in cand["reproducers"]:
            cand["reproducers"].append(r)
    if tool_output and tool_output not in cand["tool_outputs"]:
        cand["tool_outputs"].append(tool_output)
    for cid in linked:
        if cid not in cand["linked_units"]:
            cand["linked_units"].append(cid)
    if note:
        cand.setdefault("notes", [])
        if note not in cand["notes"]:
            cand["notes"].append(note)
    _observe(cand, fp, origin, engine, prop, tool_output, reproducers)
    return cand


# ------------------------------------------------- reopening a rejected candidate
#
# A rejection made on reasoning alone must not silence a later reproduced crash at the same sink.
UNSTATED_BASIS = "unstated"
# `checked` because ingest read "not reached" from a report (see _dead_code_on_disk): a reproduced
# crash at that location contradicts the report's reading, so such a rejection is reopened.
INGEST_RAISED_BASIS_SOURCES = frozenset({"eva_dead", "fuzz_coverage"})
# Reopenings per candidate when the harness sidecar names no repair budget (generate_harness.py:
# MAX_HARNESS_REPAIR_ATTEMPTS). The bound is the harness repair budget: a rejected crash can only
# legitimately come back after a repair of the harness it was found through, and the harness gets
# `max_repair_attempts` repairs.
DEFAULT_MAX_REOPENINGS = 2
HARNESS_DIR = Path("workspace/harnesses")


def _harness_state(module: str) -> dict:
    """Digest of the module's harness source and its repair budget (cwd is the run directory)."""
    state: dict[str, Any] = {"sha256": None, "repair_attempts": None, "max_reopenings": DEFAULT_MAX_REOPENINGS}
    source = HARNESS_DIR / f"harness_{module}.c"
    try:
        if source.is_file():
            state["sha256"] = hashlib.sha256(source.read_bytes()).hexdigest()
    except OSError:
        pass
    try:
        meta = load_json_optional(HARNESS_DIR / f"harness_{module}.json", {})
    except ArtifactError:
        meta = {}
    if isinstance(meta, dict):
        with contextlib.suppress(TypeError, ValueError):
            state["repair_attempts"] = int(meta.get("repair_attempts", 0))
        with contextlib.suppress(TypeError, ValueError):
            state["max_reopenings"] = max(0, int(meta.get("max_repair_attempts", DEFAULT_MAX_REOPENINGS)))
    return state


def _rejected_resolution(cand: dict, findings: dict[str, dict]) -> list[dict] | None:
    """The rejected records a verified candidate resolved to; None unless every resolved record is one."""
    if cand.get("status") != "verified":
        return None
    recs = [findings.get(fp) for fp in cand.get("resolved_fingerprints") or [cand["fingerprint"]]]
    if not recs or any(r is None or r.get("verdict") != "rejected" for r in recs):
        return None
    return [r for r in recs if r is not None]


def _attempt_basis_source(units: dict[str, dict], cand: dict, fp: str) -> str | None:
    """How the last rejection of `fp` got its basis, read from the linked units' attempt entries."""
    for cid in cand.get("linked_units") or []:
        for attempt in reversed((units.get(cid) or {}).get("attempts") or []):
            if attempt.get("decision") == "rejected" and fp in (attempt.get("result_fingerprints") or []):
                return attempt.get("refutation_basis_source")
    return None


def tool_evidence_on_verified_candidate(
    units: dict[str, dict],
    findings: dict[str, dict],
    cand: dict,
    *,
    source: str,
    phase: str,
    producer: str,
    artifact: str,
    tool_output: str,
    linked: list[str],
    already_listed: bool,
    override_checked: bool = False,
) -> str:
    """
    A tool-reproduced signal (`artifact`: a crash input a tool replayed) arrived for a verified
    candidate. Returns what was done:

    - `not_rejected`: the candidate is not a verified rejection; nothing done.
    - `known`: the artifact was already listed on the candidate (and the harness of a
      `harness_induced` rejection has not changed since): no new information, nothing done.
    - `reopened`: the candidate is `unverified` again, its units are `candidate` again, and a
      `reopened` entry records the time, the evidence and the rejection's class and basis. The
      rejected record stays in findings.json until the next verdict supersedes it (ingest-verifier).
    - `contradicted`: not reopened, the evidence is recorded on the candidate
      (`contradicting_evidence`) and on the units, with the reason:
      `checked_rejection` (the verifier cited a tool output that refutes the candidate; for a
      `harness_induced` rejection this holds only while the harness is the one it was made on),
      `harness_unchanged` (a `harness_induced` rejection and the same harness source: the crash
      recurring through the unrepaired harness says nothing new; not for the `sibling_verdict`
      source, an opposite verdict on the same sink) or `reopen_limit`.

    `override_checked`: the evidence outweighs a `checked` rejection (a sibling verdict that
    confirmed the same sink with a reproducer: one of the two verifiers is wrong, and a cited tool
    output does not say which). The reopening limit still applies.
    """
    recs = _rejected_resolution(cand, findings)
    if recs is None:
        return "not_rejected"
    fp = cand["fingerprint"]
    primary = recs[0]
    rej_class = primary["rejection_class"]
    basis = primary.get("refutation_basis") or UNSTATED_BASIS
    last = cand.get("last_rejection")
    ctx: dict = last if isinstance(last, dict) else {}

    def source_of(rec: dict) -> str | None:
        recorded = ctx.get("refutation_basis_source") if rec is primary else None
        return recorded or _attempt_basis_source(units, cand, rec["fingerprint"])

    basis_source = source_of(primary)
    harness = _harness_state(_candidate_harness_module(ModuleMap.load("."), cand))
    rejected_sha = ctx.get("harness_sha256")
    harness_known = bool(rejected_sha and harness["sha256"])
    harness_changed = harness_known and rejected_sha != harness["sha256"]

    if already_listed and not (rej_class == "harness_induced" and harness_changed):
        return "known"

    # What a verifier cited about a `harness_induced` rejection speaks for the harness it was made on.
    verifier_checked = (
        not override_checked
        and not (rej_class == "harness_induced" and harness_changed)
        and any(
            r.get("refutation_basis") == "checked" and source_of(r) not in INGEST_RAISED_BASIS_SOURCES for r in recs
        )
    )
    reason: str | None = None
    if verifier_checked:
        reason = "checked_rejection"
    elif rej_class == "harness_induced" and harness_known and not harness_changed and source != "sibling_verdict":
        # A sibling's opposite verdict on the same crash is not the harness speaking again.
        reason = "harness_unchanged"
    elif len(cand.get("reopened") or []) >= harness["max_reopenings"]:
        reason = "reopen_limit"

    described = {"rejection_class": rej_class, "refutation_basis": basis}
    if basis_source:
        described["refutation_basis_source"] = basis_source
    evidence = {"source": source, "artifact": artifact, "tool_output": tool_output}
    affected = [cid for cid in dict.fromkeys([*linked, *(cand.get("linked_units") or [])]) if cid in units]

    if reason is not None:
        seen = cand.setdefault("contradicting_evidence", [])
        if all((e.get("artifact"), e.get("reason")) != (artifact, reason) for e in seen):
            seen.append({"at": utc_now(), **evidence, "reason": reason, **described})
        for cid in affected:
            add_evidence(
                units[cid],
                phase,
                producer,
                "rejection_contradicted",
                False,
                tool_output,
                f"A reproduced failure contradicts the rejection ({rej_class}, basis {basis}) of {fp}; "
                f"not reopened: {reason}.",
                {"artifact": artifact, "fingerprint": fp, "reason": reason},
            )
        return "contradicted"

    entry: dict[str, Any] = {
        "at": utc_now(),
        "evidence": evidence,
        **described,
        "rejected_fingerprints": [r["fingerprint"] for r in recs],
    }
    if rej_class == "harness_induced" and harness_known:
        entry["harness_changed"] = harness_changed
    if cand.get("refingerprint_reason"):
        entry["refingerprint_reason"] = cand["refingerprint_reason"]
    cand.setdefault("reopened", []).append(entry)
    cand["status"] = "unverified"
    cand["proposed_verdict"] = "confirmed"
    cand.pop("resolved_fingerprints", None)
    cand.pop("refingerprint_reason", None)
    for cid in affected:
        u = units[cid]
        if u["status"] in ("out_of_scope", "not_applicable"):
            continue
        u["attempts"].append(
            {
                "phase": phase,
                "agent_id": None,
                "decision": "reopened",
                **described,
                "evidence": artifact,
                "result_fingerprints": [fp],
            }
        )
        mark_candidate(u, fp)
    return "reopened"


def rel(path: str) -> str:
    """Run-relative, forward-slash form of a tool output path (cwd is the run directory)."""
    p = Path(path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(Path.cwd().resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    text = p.as_posix()
    while text.startswith("./"):
        text = text[2:]
    return text


def units_for_function(units: dict[str, dict], file: str, function: str) -> list[dict]:
    nf = normalize_file(file)
    exact = [u for u in units.values() if u["function"] == function and u["file"] == nf]
    if exact:
        return exact
    by_name = [u for u in units.values() if u["function"] == function]
    files = {u["file"] for u in by_name}
    return by_name if len(files) == 1 else []


# --------------------------------------------------------------------- seed

VALID_PROFILES = ("quick", "standard", "deep")


def _resolve_seed_profile(profile: str | None, dag_path: Path) -> str:
    if profile in VALID_PROFILES:
        return profile
    for cand in (Path("run-metadata.json"), dag_path.parent.parent.parent / "run-metadata.json"):
        if cand.is_file():
            meta = load_json_optional(cand, {})
            if isinstance(meta, dict) and meta.get("profile") in VALID_PROFILES:
                return str(meta["profile"])
    return "standard"


HEADER_UNREACHED = "header_unreached: no entry point of the build reaches this header function"
# The prefix of a unit deferred because its link unit is on the GCC fallback (Eva and WP blocked).
CALLGRAPH_FALLBACK = "callgraph_fallback"


def _apply_decided(unit: dict, decided: list[dict], tool_output: str | None) -> None:
    """
    Record the security obligations security_props.py decided from the model (plan step M2: a text
    sink handed string literals only) on a freshly derived unit: under `bookkeeping.decided_properties`,
    and, for a planned unit, as its status. A violation blocks the unit; a unit whose every property
    of its class was decided satisfied is covered by that decision (evidence phase `static`). A unit
    that still has undecided properties stays planned for WP.
    """
    bk = unit.setdefault("bookkeeping", {})
    bk["decided_properties"] = sorted(decided, key=lambda d: (d["property"], d["verdict"]))
    if unit["status"] != "planned":
        return
    violated = [d for d in decided if d["verdict"] == "violated"]
    if violated:
        add_evidence(
            unit,
            STATIC_PHASE,
            "security_props.py",
            "decided_violated",
            False,
            tool_output,
            f"Decided from the model: {violated[0]['property']} does not hold ({violated[0]['reason']})."[:400],
        )
        unit["status"] = "blocked"
        unit["unresolved"] = list(
            dict.fromkeys(f"{d['property']} violated (decided from the model): {d['reason']}"[:240] for d in violated)
        )
    elif not bk.get("security_properties"):
        names = ", ".join(sorted({d["property"] for d in decided}))
        add_evidence(
            unit,
            STATIC_PHASE,
            "security_props.py",
            "decided_syntactically",
            True,
            tool_output,
            f"Decided from the model, no WP goal: {names} holds ({decided[0]['reason']})."[:400],
        )
        unit["status"] = "covered"


def _decided_violation(unit: dict) -> bool:
    """Whether security_props.py decided, from the model, that a property of this unit is violated."""
    return any(d.get("verdict") == "violated" for d in (unit.get("bookkeeping") or {}).get("decided_properties") or [])


def _decided_only(unit: dict) -> bool:
    """Whether every property of this unit was decided from the model: no WP goal is generated for it."""
    bk = unit.get("bookkeeping") or {}
    return bool(bk.get("decided_properties")) and not bk.get("security_properties")


def _meta_facts(path: Path | None = None) -> dict:
    """
    What security_props.json says about where its MetAcsl properties are not checked, or are checked
    by an in-code check rather than by MetAcsl (package E of docs/plans/metacsl-exploitation-plan.md:
    MetAcsl gives a call placed in an initializer no \\calling, \\writing or \\strong_invariant
    instance). Keys are (`file#function`, property):

      gaps    -> [why]: the property does not check something in the function. From the property's
                 `unchecked` (an initializer site no check could be written for, a caller left out of
                 the targets), the obligation entry's `unchecked`, and the `init_checks` of the
                 function that `code_checks` does not hold (listed, never written into the work tree);
      placed  -> [line]: the in-code checks written there (`code_checks`), which a WP run of the
                 function must report as goals.

    `initializers` is the document's `initializer_flags` (whether the model says which calls are
    initializers), None when the document does not say: no such field, or no readable file.

    Empty without the file. Read as the generator precomputed it; nothing is derived from the model.
    """
    out: dict = {"gaps": {}, "placed": {}, "initializers": None}
    try:
        doc = load_json_optional(path or DEFAULT_SECURITY_PROPS, {})
    except ArtifactError:
        return out
    if not isinstance(doc, dict):
        return out
    flags = doc.get("initializer_flags")
    if isinstance(flags, dict) and isinstance(flags.get("known"), bool):
        out["initializers"] = flags

    def fid(ref: object) -> str:
        file, _, name = str(ref or "").rpartition("#")
        return f"{normalize_file(file)}#{name}"

    def gap(key: tuple[str, str], why: str) -> None:
        found = out["gaps"].setdefault(key, [])
        if why not in found:
            found.append(why)

    placed_count: dict[tuple[str, str], int] = {}
    for c in doc.get("code_checks") or []:
        if isinstance(c, dict) and c.get("function") and c.get("property"):
            key = (fid(c["function"]), str(c["property"]))
            out["placed"].setdefault(key, []).append(int(c.get("line") or 0))
            placed_count[key] = placed_count.get(key, 0) + 1
    for prop in doc.get("properties") or []:
        if not isinstance(prop, dict) or not prop.get("name"):
            continue
        name = str(prop["name"])
        for u in prop.get("unchecked") or []:
            if isinstance(u, dict) and u.get("function"):
                where = f" (line {u['line']})" if u.get("line") else ""
                gap((fid(u["function"]), name), f"{u.get('reason') or 'not checked'}{where}")
        listed: dict[tuple[str, str], list[dict]] = {}
        for c in prop.get("init_checks") or []:
            if isinstance(c, dict) and c.get("function"):
                listed.setdefault((fid(c["function"]), name), []).append(c)
        for key, sites in listed.items():
            if len(sites) > placed_count.get(key, 0):
                calls = ", ".join(f"{s.get('callee')} at line {s.get('line')}" for s in sites)
                gap(
                    key,
                    f"its check(s) at the initializer call(s) of {calls} are listed but not written into the work tree",
                )
    for ref, items in (doc.get("obligations") or {}).items():
        for ob in items if isinstance(items, list) else []:
            if isinstance(ob, dict) and ob.get("unchecked") and ob.get("property"):
                gap((fid(ref), str(ob["property"])), str(ob["unchecked"]))
    return out


def _unit_fid(unit: dict) -> str:
    return f"{normalize_file(unit['file'])}#{unit['function']}"


def _meta_unchecked(unit: dict, facts: dict | None) -> list[str]:
    """`<property>: <why>` for each property of the unit security_props.json says is not checked in its function."""
    if unit["obligation_class"] not in _facade_attr("METACSL_CLASSES", METACSL_CLASSES) or not facts:
        return []
    fid = _unit_fid(unit)
    names = (unit.get("bookkeeping") or {}).get("security_properties") or []
    return [f"{n}: {why}" for n in sorted(names) for why in facts["gaps"].get((fid, str(n))) or []]


def _meta_initializers_unknown(unit: dict, facts: dict | None) -> str | None:
    """
    Why the unit's properties may have an unchecked call placed in an initializer, or None. MetAcsl
    gives such a call no \\calling, \\writing (from the callee's `assigns`) or \\strong_invariant
    instance, so "no goal left" proves nothing when the model cannot say where those calls are. This
    bars the no-goal credit only: a goal WP proved, or an Eva check, is a check that did run.

    A document without `initializer_flags` was written before the field: it may come from a model
    with or without flags, so it is refused too, and re-running `security_props.py run` settles it.
    """
    if facts is None:
        return None
    flags = facts["initializers"]
    if flags is None:
        return (
            "security_props.json has no `initializer_flags` (older than that field), so a call placed in an "
            "initializer may be unchecked: re-run `security_props.py run`"
        )
    if flags["known"]:
        return None
    skipped = {str(n) for n in flags.get("properties") or []}
    names = sorted(
        str(n) for n in (unit.get("bookkeeping") or {}).get("security_properties") or [] if str(n) in skipped
    )
    if not names:
        return None
    return (
        f"the model does not say which calls are initializers, where MetAcsl generates no instance of {', '.join(names)}: "
        "rebuild the model (dump schema 5) and re-run `security_props.py run`"
    )


def _meta_no_goal_bar(unit: dict, facts: dict | None) -> tuple[str, str] | None:
    """(evidence result, why) of _meta_no_goal_credit_barred."""
    verdicts = (unit.get("bookkeeping") or {}).get("eva_verdicts") or {}
    blocking = sorted(m for m, v in verdicts.items() if v in EVA_BLOCKING)
    if blocking:
        return (
            "wp_meta_simplified_eva_open",
            "Eva left a check of them open in module(s) "
            + ", ".join(f"'{m}' ({verdicts[m]})" for m in blocking)
            + ", so an instance exists that this run did not prove",
        )
    gaps = _meta_unchecked(unit, facts)
    if gaps:
        return "wp_meta_unchecked", "; ".join(gaps)
    fid = _unit_fid(unit)
    names = (unit.get("bookkeeping") or {}).get("security_properties") or []
    placed = {str(n): (facts or {}).get("placed", {}).get((fid, str(n))) for n in names}
    placed = {n: lines for n, lines in placed.items() if lines}
    if placed:
        where = "; ".join(f"{n} at line(s) {', '.join(map(str, sorted(set(ls))))}" for n, ls in sorted(placed.items()))
        return (
            "wp_meta_check_not_reported",
            f"the in-code check(s) written into the function ({where}) are not among this run's goals "
            "(a work tree without them, or rows the runner could not name)",
        )
    unknown = _meta_initializers_unknown(unit, facts)
    if unknown:
        return "wp_meta_initializers_unknown", unknown
    return None


def _meta_no_goal_credit_barred(unit: dict, facts: dict | None = None) -> str | None:
    """
    Why a MetAcsl-class unit WP has no goal for must not be credited as decided statically
    (`wp_meta_simplified`), or None. The no-goal credit rests on MetAcsl having dropped every instance
    as obviously true in the per-function parse; it has no proof behind it, so anything that says an
    instance exists and is open, or that something is not checked at all, outweighs it:

      - an Eva module left a check of the unit's properties Unknown, Invalid or unclassified
        (`bookkeeping.eva_verdicts`, the verdicts of EVA_BLOCKING that keep `ingest-eva` from covering
        the unit): the module parse generated a check the per-function parse did not;
      - security_props.json (`facts`, _meta_facts) says a property of the unit is not checked in its
        function: a site under the property's `unchecked`, an obligation entry with `unchecked`, or an
        initializer check listed under `init_checks` that `code_checks` does not hold. `ingest-wp`
        refuses every credit to such a unit (wp_meta_unchecked), not only this one;
      - an in-code check was written into the function (`code_checks`) and the run has no goal of
        the class: the run did not see it;
      - the model does not say which calls are initializers (_meta_initializers_unknown) and a property
        of the unit has a context MetAcsl skips at such a call.

    A goal WP proves is concerned by none but the second: it credits the unit whatever Eva left open.
    """
    found = _meta_no_goal_bar(unit, facts)
    return found[1] if found else None


def _meta_decided_statically(unit: dict, report: dict) -> bool:
    """
    Whether a WP run that ended `all_proven` with no goal of a MetAcsl unit's class decided it: MetAcsl
    loaded every property the unit must discharge (`security_props.properties` of the report) and its
    simplification (-meta-simpl, the default) dropped each instance in the function as obviously true
    (a global separated from the secret, a write of a local). Without a loaded property, an error
    loading them, or no property named on the unit, nothing was decided.
    """
    sp = report.get("security_props")
    names = set((unit.get("bookkeeping") or {}).get("security_properties") or [])
    if not isinstance(sp, dict) or sp.get("error") or not names:
        return False
    return names <= {str(n) for n in sp.get("properties") or []}


def _meta_not_evaluated(unit: dict, report: dict, has_goals: bool) -> str | None:
    """
    Why a WP report does not show that MetAcsl evaluated the properties of an L4-L6 unit, or None.

    A property stated on a call (`\\called == f`) generates no instance, and no message, when `f` is
    not in the files WP parsed: the run looks exactly like one whose every instance MetAcsl decided
    statically. libmodbus run-1: `send_msg` and `_modbus_receive_msg` (modbus.c) carry
    `L5_sanitized__modbus_tcp_send`, whose sink is a static function of modbus-tcp.c reached through
    `ctx->backend->send` only. run_wp_function.py records, per such property, whether the function's name
    occurs in the parsed files (`security_props.call_targets`); a unit naming a property whose function
    was not seen is not credited, with or without goals of its class. Without goals, a report that does
    not record the field (written before it existed) shows nothing either.
    """
    sp = report.get("security_props")
    names = set((unit.get("bookkeeping") or {}).get("security_properties") or [])
    if not isinstance(sp, dict) or sp.get("error") or not names:
        return None
    targets = sp.get("call_targets")
    if not isinstance(targets, dict):
        if has_goals or not names <= {str(n) for n in sp.get("properties") or []}:
            return None
        return (
            "the report does not say whether the functions its properties are stated on are in the files WP "
            "parsed (security_props.call_targets: not recorded; a report written before the field existed)"
        )
    unseen = [
        f"{n} (on the calls of {t.get('function')})"
        for n in sorted(names)
        if isinstance(t := targets.get(n), dict) and t.get("seen") is not True
    ]
    if not unseen:
        return None
    return (
        f"MetAcsl generated no instance of {', '.join(unseen)}: the files WP parsed do not name that function, "
        "so a call that reaches it through a function pointer was not checked"
    )


def wp_frame_problem(report: dict) -> tuple[str, str] | None:
    """
    Why an `all_proven` WP report does not show a proven frame for its function, as (evidence result,
    reason), or None when it does: the report says the contract has an `assigns` clause
    (`frame_summary.assigns_clause: present`, read by run_wp_function.py from Frama-C's own output) and
    that no assigns goal is unproven. A contract without the clause has no assigns goal that could
    fail, so zero unproven frame goals prove nothing there (libmodbus run-1, modbus_write_register).
    `unknown` is never a frame: the report CSV does not say which behavior an `assigns clause` row
    belongs to, so a proven row may be one named behavior's. A report written before the field
    existed reads as `unknown`.
    """
    raw = report.get("frame_summary")
    frame: dict = raw if isinstance(raw, dict) else {}
    state = frame.get("assigns_clause")
    function = report.get("function")
    if state == "absent":
        return "wp_no_frame_clause", f"the contract WP proved for {function} has no `assigns` clause"
    if state == "behaviors_only":
        named = ", ".join(str(b) for b in frame.get("assigns_behaviors") or []) or "some"
        return (
            "wp_no_frame_clause",
            f"the contract WP proved for {function} has an `assigns` clause in named behaviors only ({named}), "
            "which do not cover the function: it has no `assigns` clause of its own",
        )
    if state != "present":
        return (
            "wp_frame_not_shown",
            f"the report does not show that the contract of {function} has an `assigns` clause "
            f"(frame_summary.assigns_clause: {state if isinstance(state, str) else 'not recorded'}; a run limited "
            "with --prop, a log without a property report, or a report written before the field existed)",
        )
    if frame.get("assigns_vcs_proven") is not True or report.get("assigns_vcs_proven") is False:
        return "wp_frame_not_shown", f"the report does not say that the assigns goals of {function} are proven"
    return None


def _load_security_obligations(path: Path | None) -> tuple[dict[str, list[dict]] | None, str]:
    """security_props.py's obligations per `file#name`, and a status (`ok`, `absent`, `invalid`)."""
    path = path or DEFAULT_SECURITY_PROPS
    if not path.is_file():
        return None, "absent"
    data = load_json_optional(path, None)
    if not isinstance(data, dict) or not isinstance(data.get("obligations"), dict):
        return None, "invalid"
    return data["obligations"], "ok"


def _derive_units(
    dag: dict,
    dag_path: Path,
    scope: list[str],
    callgraph_source: str,
    profile: str | None,
    obligations: dict[str, list[dict]] | None,
    sec_props_output: str | None = None,
) -> tuple[dict[str, dict], dict[str, str], list[str], set[str], set[tuple[str, str]]]:
    """
    Every unit the DAG derives, whatever the ledger already holds: coverage id -> unit; the ids
    deferred for an unreached header (`unreached`) or the GCC fallback (`fallback`); the names
    skipped as unsupported; the functions security_props.py's obligations matched; and the DAG's
    (file, name) pairs. `sec_props_output` is the security_props.json the decided obligations
    (plan step M2) cite as their evidence.
    """
    modules = dag.get("modules", {})
    # With link units (step I5b) each function has its own tier (scripts/tiers.py, step I8).
    link_units = dag.get("module_kind") == "link_unit"
    resolved_profile = _resolve_seed_profile(profile, dag_path)
    derived: dict[str, dict] = {}
    tags: dict[str, str] = {}
    skipped: list[str] = []
    sec_matched: set[str] = set()
    dag_fns: set[tuple[str, str]] = set()
    for fn_name, fn in sorted(dag.get("functions", {}).items()):
        name = fn.get("name", fn_name)
        file = normalize_file(fn.get("file", ""))
        if not FN_RE.fullmatch(name) or not UNIT_PATH_RE.fullmatch(file):
            skipped.append(f"{file}#{name}")
            continue
        dag_fns.add((file, name))
        module = fn.get("module") or "unknown"
        if link_units:
            tier = fn.get("tier") or modules.get(module, {}).get("tier") or "unclassified"
        else:
            tier = modules.get(module, {}).get("tier") or fn.get("tier") or "unclassified"
        concurrent = link_units and bool(modules.get(module, {}).get("concurrent"))
        wave = fn.get("wave")
        # A header (static inline) function no entry point of the build reaches: deferred until a
        # harness reaches it (Eva ingest re-plans it then). Public inline API is such a function.
        unreached_header = bool(fn.get("header")) and not fn.get("reached", True)
        source = fn.get("callgraph_source") or callgraph_source
        in_scope = not scope or any(file == s.rstrip("/") or file.startswith(s.rstrip("/") + "/") for s in scope)

        classes = [("rte", "")]
        if fn.get("has_loops"):
            classes.append(("l2_termination", "function contains loops"))
        for prop in fn.get("security_properties", []):
            cls = LAYER_TO_CLASS.get(prop.get("layer"))
            if cls and cls not in [c for c, _ in classes]:
                classes.append((cls, prop.get("reason", "")))
        sec_names: dict[str, list[str]] = {}
        sec_decided: dict[str, list[dict]] = {}
        for ob in (obligations or {}).get(f"{file}#{name}") or []:
            cls = ob.get("class")
            if cls not in SECURITY_CLASSES:
                continue
            sec_matched.add(f"{file}#{name}")
            if ob.get("decided") in DECIDED_VERDICTS:
                sec_decided.setdefault(cls, []).append(
                    {
                        "property": str(ob.get("property")),
                        "verdict": ob["decided"],
                        "reason": str(ob.get("decided_reason") or ob["decided"]),
                    }
                )
            else:
                sec_names.setdefault(cls, []).append(str(ob.get("property")))
            if cls not in [c for c, _ in classes]:
                classes.append((cls, str(ob.get("reason") or "")))

        for cls, reason in classes:
            cid = unit_id(file, name, cls)
            if cid in derived:
                continue
            if not in_scope:
                unit = new_unit(
                    file,
                    name,
                    cls,
                    module,
                    tier,
                    wave,
                    source,
                    "out_of_scope",
                    ["outside requested scope_paths"],
                    reason,
                )
            elif tier.startswith("NO_TOUCH"):
                unit = new_unit(
                    file,
                    name,
                    cls,
                    module,
                    tier,
                    wave,
                    source,
                    "out_of_scope",
                    ["no_touch_tier: excluded by risk tier classification"],
                    reason,
                )
            elif tier.startswith("Tier 3"):
                # Step I8 (scripts/tiers.py): Tier 3 is deferred under quick; otherwise its RTE is planned.
                if resolved_profile != "quick" and cls == "rte":
                    unit = new_unit(file, name, cls, module, tier, wave, source, "planned", None, reason)
                elif resolved_profile != "quick":
                    unit = new_unit(
                        file,
                        name,
                        cls,
                        module,
                        tier,
                        wave,
                        source,
                        "deferred",
                        [
                            f"tier3_not_scheduled: Layers 2-6 are not scheduled for Tier 3 in the {resolved_profile} profile"
                        ],
                        reason,
                    )
                else:
                    unit = new_unit(
                        file,
                        name,
                        cls,
                        module,
                        tier,
                        wave,
                        source,
                        "deferred",
                        ["tier3_not_scheduled: Tier 3 is deferred under the quick profile"],
                        reason,
                    )
            else:
                unit = new_unit(file, name, cls, module, tier, wave, source, "planned", None, reason)
            if fn.get("eva_wp_blocked") and unit["status"] == "planned":
                # Its unit is on the GCC fallback: Eva and WP cannot run on it, fuzzing still does.
                unit["status"] = "deferred"
                unit["unresolved"] = [f"{CALLGRAPH_FALLBACK}: {fn['eva_wp_blocked']}"]
                tags[cid] = "fallback"
            if unreached_header and unit["status"] == "planned":
                unit["status"] = "deferred"
                unit["unresolved"] = [HEADER_UNREACHED]
                tags[cid] = "unreached"
            if sec_names.get(cls):
                unit.setdefault("bookkeeping", {})["security_properties"] = sorted(set(sec_names[cls]))
            if sec_decided.get(cls):
                _apply_decided(unit, sec_decided[cls], sec_props_output)
            if fn.get("callgraph_fallback"):
                unit.setdefault("bookkeeping", {})["callgraph_fallback"] = fn["callgraph_fallback"]
            if concurrent:
                # The link unit starts threads: Eva and WP results assume sequential execution.
                unit.setdefault("bookkeeping", {})["concurrent"] = True
            if fn.get("model_only"):
                # Only Frama-C's configuration compiles it: Eva and WP may analyse it, but the real
                # build (and so every fuzz harness) does not contain it.
                unit.setdefault("bookkeeping", {})["model_only"] = fn["model_only"]
            if fn.get("verifiability") or fn.get("wp_blockers") or fn.get("wp_notes"):
                bk = unit.setdefault("bookkeeping", {})
                if fn.get("verifiability"):
                    bk["verifiability"] = fn["verifiability"]
                if fn.get("wp_blockers"):
                    bk["wp_blockers"] = fn["wp_blockers"]
                if fn.get("wp_notes"):
                    bk["wp_notes"] = fn["wp_notes"]
            derived[cid] = unit
    return derived, tags, skipped, sec_matched, dag_fns


# What `seed --refresh` may re-derive: a unit in one of these statuses that carries no evidence, or
# one whose only evidence is the seed's own decision from the model (phase `static`, plan step M2).
REFRESHABLE = frozenset({"planned", "deferred", "out_of_scope"})
# The bookkeeping keys the seed writes (a refresh replaces them; any other key is kept).
SEED_BOOKKEEPING = (
    "security_properties",
    "decided_properties",
    "callgraph_fallback",
    "concurrent",
    "model_only",
    "verifiability",
    "wp_blockers",
    "wp_notes",
)
LEFT_DAG = "left_dag: the function is no longer in the call-graph DAG"
CLASS_NOT_DERIVED = "class_not_derived: the call-graph DAG no longer derives this obligation class for the function"
REFRESH_LIST_MAX = 50


def _has_evidence(unit: dict) -> bool:
    """
    Whether a phase has worked on the unit: what `seed --refresh` never rewrites. The seed's own
    decisions from the model (evidence phase `static`) do not count: a refresh decides again.
    """
    return bool(
        any(e.get("phase") != STATIC_PHASE for e in unit.get("evidence") or [])
        or unit.get("result_fingerprints")
        or unit.get("attempts")
        or unit.get("assumptions")
        or unit.get("agent_id")
    )


def _rederived(unit: dict, new: dict | None, reason: str) -> dict:
    """The unit as the current DAG derives it (`new`), or retired `out_of_scope` with `reason`."""
    out = copy.deepcopy(unit)
    if new is None:
        out["status"] = "out_of_scope"
        out["unresolved"] = [reason]
        out["agent_id"] = None
        return out
    for key in ("module", "tier", "wave", "callgraph_source", "status", "unresolved", "agent_id"):
        out[key] = copy.deepcopy(new[key])
    # Only reached without evidence of a phase (_has_evidence): the seed's decisions follow the model.
    out["evidence"] = copy.deepcopy(new.get("evidence") or [])
    if "inference_reason" in new:
        out["inference_reason"] = new["inference_reason"]
    else:
        out.pop("inference_reason", None)
    bk = {k: v for k, v in (out.get("bookkeeping") or {}).items() if k not in SEED_BOOKKEEPING}
    bk.update(copy.deepcopy(new.get("bookkeeping") or {}))
    if bk:
        out["bookkeeping"] = bk
    else:
        out.pop("bookkeeping", None)
    return out


def _refresh_units(
    units: dict[str, dict], derived: dict[str, dict], added: set[str], dag_fns: set[tuple[str, str]]
) -> dict:
    """
    Re-derive the ledger's units without evidence (planned, deferred, out of scope) from the
    current DAG; a unit the DAG no longer derives is retired `out_of_scope` with the reason. A unit
    with evidence is never touched: it is counted under `kept_with_evidence` when the DAG changed it.
    """
    changed: dict[str, list[str]] = {"updated": [], "retired": [], "kept_with_evidence": []}
    for cid in sorted(units):
        if cid in added:
            continue
        unit = units[cid]
        new = derived.get(cid)
        reason = LEFT_DAG if (normalize_file(unit["file"]), unit["function"]) not in dag_fns else CLASS_NOT_DERIVED
        target = _rederived(unit, new, reason)
        if target == unit:
            continue
        seed_decided = bool(unit.get("evidence")) and not _has_evidence(unit)
        if (unit["status"] not in REFRESHABLE and not seed_decided) or _has_evidence(unit):
            changed["kept_with_evidence"].append(cid)
            continue
        units[cid] = target
        changed["updated" if new is not None else "retired"].append(cid)
    return {
        "added": len(added),
        **{k: len(v) for k, v in changed.items()},
        "units": {"added": sorted(added)[:REFRESH_LIST_MAX], **{k: v[:REFRESH_LIST_MAX] for k, v in changed.items()}},
    }


PROPERTY_RELOCATED = "property_relocated"


def relocated_properties(doc: object) -> dict[str, dict[str, str]]:
    """
    `file#name` -> {property: where it is checked instead}, from the `relocated` records of a
    security_props.json (a wrapper sink, threat-model field `checked_at`): the functions the wrapper's
    property is no longer generated at (`not_generated_at`), and the inner sinks' properties its in-code
    check stands for inside the wrapper (`superseded`). Empty for a report without relocations.
    """
    moved: dict[str, dict[str, str]] = {}
    props = doc.get("properties") if isinstance(doc, dict) else None
    for prop in props if isinstance(props, list) else []:
        rel_rec = prop.get("relocated") if isinstance(prop, dict) else None
        if not isinstance(rel_rec, dict):
            continue
        name, wrapper = str(prop.get("name")), str(rel_rec.get("wrapper"))
        for fid in rel_rec.get("not_generated_at") or []:
            moved.setdefault(str(fid), {})[name] = f"{name} is checked inside {wrapper}, where it hands the buffer over"
        for item in rel_rec.get("superseded") or []:
            if isinstance(item, dict) and item.get("function") and item.get("property"):
                moved.setdefault(str(item["function"]), {})[str(item["property"])] = (
                    f"{name}, written before the call in {wrapper}, is checked in its place"
                )
    return moved


def _refresh_relocated(units: dict[str, dict], derived: dict[str, dict], doc: object, tool_output: str | None) -> dict:
    """
    `seed --refresh` after security_props.py moved a property (`relocated_properties`): a unit that a
    phase already worked on is never re-derived by `_refresh_units`, so it would stay keyed on a
    property no run generates any more (libmodbus run-1: twelve callers of `send_msg` blocked on
    `L5_sanitized_send_msg`). Such a unit keeps its evidence and gets a note; its
    `bookkeeping.security_properties` follow the report; it is retired when the report derives no
    property of its class for the function any more, and planned again otherwise: no earlier result on
    the moved property says anything about the one that replaces it. A retired unit is `blocked` with
    the reason `property_relocated: ...`, not `out_of_scope`: the ledger refuses an `out_of_scope` unit
    that carries evidence (validate_artifacts.py), and the evidence is kept. A unit with an open
    candidate is left as it is and listed.
    """
    moved = relocated_properties(doc)
    out: dict[str, list[str]] = {"retired": [], "replanned": [], "kept_candidate": []}
    for cid in sorted(units):
        unit = units[cid]
        bk = unit.get("bookkeeping") or {}
        new = derived.get(cid)
        kept = set((new or {}).get("bookkeeping", {}).get("security_properties") or [])
        here = moved.get(f"{normalize_file(unit['file'])}#{unit['function']}") or {}
        stale = sorted(n for n in bk.get("security_properties") or [] if n in here and n not in kept)
        if not stale or not _has_evidence(unit):
            continue
        if unit["status"] == "candidate":
            out["kept_candidate"].append(cid)
            continue
        why = "; ".join(here[n] for n in stale)
        add_evidence(
            unit,
            STATIC_PHASE,
            "security_props.py",
            PROPERTY_RELOCATED,
            False,
            tool_output,
            f"No longer generated at this function: {why}. Earlier results on {', '.join(stale)} do not decide the unit."[
                :400
            ],
        )
        unit["agent_id"] = None
        if new is None:
            unit["status"] = "blocked"
            unit["unresolved"] = [f"{PROPERTY_RELOCATED}: {why}"[:240]]
            unit["bookkeeping"] = {k: v for k, v in bk.items() if k != "security_properties"}
            if not unit["bookkeeping"]:
                unit.pop("bookkeeping")
            out["retired"].append(cid)
        else:
            unit["status"] = new["status"]
            unit["unresolved"] = copy.deepcopy(new["unresolved"])
            unit["bookkeeping"] = {
                k: v for k, v in bk.items() if k not in ("security_properties", "decided_properties")
            }
            for key in ("security_properties", "decided_properties"):
                if key in (new.get("bookkeeping") or {}):
                    unit["bookkeeping"][key] = copy.deepcopy(new["bookkeeping"][key])
            unit["evidence"] += copy.deepcopy(new.get("evidence") or [])
            out["replanned"].append(cid)
    return {k: v[:REFRESH_LIST_MAX] for k, v in out.items()} | {"count": sum(len(v) for v in out.values())}


@ledger_locked
def cmd_seed(
    dag_path: Path,
    scope: list[str],
    callgraph_source: str,
    profile: str | None = None,
    security_props: Path | None = None,
    refresh: bool = False,
    stub_report: Path = DEFAULT_STUB_REPORT,
    stub_check: Path | None = DEFAULT_STUB_CHECK,
) -> dict:
    """
    Add the units the DAG derives that the ledger lacks; an existing unit is never rewound. With
    `refresh` (a Phase 0 re-run on a changed target), the units without evidence also follow the
    current DAG (`_refresh_units`), the units keyed on a property security_props.py moved elsewhere
    are retired or planned again (`_refresh_relocated`), and the result reports what changed
    (`refresh`, `refresh.relocated`). The stub overlay's active
    contracts (`stub_report`, when present) are recorded as `stub_contract` assumptions as
    `record-stub-contracts` does, so a seed run by hand records them too.
    """
    dag = load_json_strict(dag_path)
    units, candidates = load_state()
    obligations, sec_status = _load_security_obligations(security_props)
    derived, tags, skipped, sec_matched, dag_fns = _derive_units(
        dag, dag_path, scope, callgraph_source, profile, obligations, rel(str(security_props or DEFAULT_SECURITY_PROPS))
    )
    added = [cid for cid in sorted(derived) if cid not in units]
    for cid in added:
        units[cid] = derived[cid]
    changes = _refresh_units(units, derived, set(added), dag_fns) if refresh else None
    if changes is not None and sec_status == "ok":
        props_path = security_props or DEFAULT_SECURITY_PROPS
        changes["relocated"] = _refresh_relocated(
            units, derived, load_json_optional(props_path, None), rel(str(props_path))
        )
    stubs = _apply_stub_contracts(units, stub_report, stub_check)
    commit(units, candidates)
    out: dict[str, Any] = {
        "added_units": len(added),
        "total_units": len(units),
        "skipped_unsupported_names": skipped,
        "deferred_unreached_header_units": sum(1 for cid in added if tags.get(cid) == "unreached"),
        "deferred_callgraph_fallback_units": sum(1 for cid in added if tags.get(cid) == "fallback"),
        "security_props": {
            "status": sec_status,
            "functions": len(sec_matched),
            "unmatched": sorted(set(obligations or {}) - sec_matched)[:20],
        },
        "stub_contracts": stubs,
    }
    if changes is not None:
        out["refresh"] = changes
    return out


def seed_input_problems(security_props: Path | None = None, run_dir: Path = Path(".")) -> list[str]:
    """
    Why the seed must not run yet: a failed or stale reach gate (as `wp_scheduler.py init`), or a
    model with a threat model but no security_props.py report, which would leave out the MetAcsl
    classes. Empty when the inputs are ready.
    """
    reasons = [f"Phase 0 reach gate: {r}" for r in phase0_gates.check(run_dir, need=("reach",))]
    model = load_json_optional(run_dir / MODEL_JSON, None)
    trust_block = model.get("trust") if isinstance(model, dict) else None
    threat = trust_block.get("threat_model") if isinstance(trust_block, dict) else None
    if isinstance(threat, dict) and threat.get("status") == "ok":
        path = security_props or DEFAULT_SECURITY_PROPS
        _, status = _load_security_obligations(path)
        if status != "ok":
            what = "is missing" if status == "absent" else "is not a security_props.py report"
            reasons.append(
                f"{path.as_posix()} {what} while the model has a threat model: run "
                "`security_props.py run` first, or the seed leaves out the MetAcsl classes"
            )
    return reasons


# ---------------------------------------------------------------- ingestion


def _module_units(units: dict[str, dict], module: str, scope: set[tuple[str, str]] | None = None) -> list[dict]:
    """Open units of DAG module `module`, limited to `scope` ((file, function) pairs) when given."""
    return [
        u
        for u in units.values()
        if u["module"] == module
        and u["status"] not in NO_TOUCH
        and (scope is None or (normalize_file(u["file"]), u["function"]) in scope)
    ]


def _report_scope(mm: ModuleMap, module: str) -> tuple[str, set[tuple[str, str]] | None]:
    """
    The DAG module (unit) a harness module's report credits and the functions it answers for: a
    sub-module of a link unit answers for its own scope (its lexer module's functions, as its report
    did before step I5b), a unit's own harness for the whole unit (None).
    """
    return mm.unit_of(module), scope_keys(mm, module)


_KERNEL_RENAME_RE = KERNEL_RENAME_RE


def _kernel_renames(reported: set[str], unit_names: set[str]) -> dict[str, str]:
    """
    Eva names -> ledger function names for the copies the Frama-C kernel renamed: a static (often a
    header `static inline`) defined in several translation units of one analysis keeps its name once
    and becomes `f_0`, `f_1`... elsewhere. Only a name no unit has, whose stem one does, is mapped; the
    alarms keep their file, which still has to match the unit's.
    """
    out: dict[str, str] = {}
    for name in reported:
        m = _KERNEL_RENAME_RE.fullmatch(name)
        if m and name not in unit_names and m.group(1) in unit_names:
            out[name] = m.group(1)
    return out


DAG_REPORT = Path("workspace/reports/callgraph_dag.json")
# One module's Eva verdict on one function, kept per unit in bookkeeping.eva_verdicts (module ->
# verdict). A module's newest report replaces its verdicts; the unit's Eva status is decided from all
# of them, so the order reports arrive in, and which of them are new, does not matter.
EVA_BLOCKING = frozenset({"invalid", "unknown", "other"})
_EVA_ASSUMPTION_PREFIXES = ("Eva result holds", "Eva slice '")


def _dag_line_index(dag_path: Path = DAG_REPORT, dag: dict | None = None) -> dict[str, list[tuple[int, int, str]]]:
    """file -> (first line, last line, function name) of every DAG function with a known extent."""
    if dag is None:
        dag = load_json_optional(dag_path, {})
    out: dict[str, list[tuple[int, int, str]]] = {}
    for key, rec in ((dag or {}).get("functions") or {}).items() if isinstance(dag, dict) else []:
        if not isinstance(rec, dict):
            continue
        line, end = rec.get("line"), rec.get("end_line")
        if isinstance(line, int) and isinstance(end, int) and 0 < line <= end:
            out.setdefault(normalize_file(str(rec.get("file") or "")), []).append(
                (line, end, str(rec.get("name") or key))
            )
    return out


def _detection_engine(art: dict, report: dict) -> str | None:
    """The engine that found a fuzz artifact: its own `engine`, else the report's `engine_used` (None for a dual run without one)."""
    for value in (art.get("engine"), report.get("engine_used")):
        if value in ("eacsl", "sanitizers"):
            return value
    return None


def _candidate_site(file: str, line: object, function: str, index: dict[str, list[tuple[int, int, str]]]) -> str | None:
    """
    The statement site (failure_identity.site_key) of a detection at `file`:`line` in `function`, the
    DAG function the line lies in when it is known (the function's line range numbers identical lines).
    None when the line is not positive or cannot be read: such a detection keys on its own fingerprint.
    """
    if not isinstance(line, int) or line <= 0 or not file or file == "unknown":
        return None
    norm = normalize_file(file)
    spans = [s for s in (index or {}).get(norm, []) if s[0] <= line <= s[1]]
    if not spans:
        return site_key(file, function, line)
    # The DAG's name for the line, so that every engine's report of the site names the same function.
    span = min(spans, key=lambda s: s[1] - s[0])
    return site_key(file, span[2], line, (span[0], span[1]))


def _model_kernel_names(model_path: Path = MODEL_JSON) -> dict[tuple[str, str], dict[str, str]]:
    """
    (file, kernel name) -> {link unit: source name} for every function the Frama-C kernel renamed in
    some unit's parse (the model's `kernel_names`: a same-named static becomes `f_0`).
    """
    try:
        model = load_json_optional(model_path, None)
    except ArtifactError:
        return {}
    out: dict[tuple[str, str], dict[str, str]] = {}
    fns = model.get("functions") if isinstance(model, dict) else None
    for rec in fns.values() if isinstance(fns, dict) else []:
        if not isinstance(rec, dict) or not isinstance(rec.get("kernel_names"), dict):
            continue
        name, file = str(rec.get("name") or ""), normalize_file(str(rec.get("file") or ""))
        for unit, kernel in rec["kernel_names"].items():
            if name and isinstance(kernel, str) and kernel != name:
                out.setdefault((file, kernel), {})[str(unit)] = name
    return out


def _located_function(
    file: str,
    line: object,
    reported: str,
    index: dict[str, list[tuple[int, int, str]]],
    kernel: dict[tuple[str, str], dict[str, str]],
    link_unit: str,
) -> str:
    """
    The DAG function a failure at `file`:`line` lies in, by line range (as Eva ingest places its
    rows). Only a location the line cannot place uses the reported name, mapped back to its source
    name when the kernel renamed it (the report's link unit first).
    """
    spans = index.get(file)
    if spans and isinstance(line, int) and line > 0:
        inside = [s for s in spans if s[0] <= line <= s[1]]
        if inside:
            return min(inside, key=lambda s: s[1] - s[0])[2]
    names = kernel.get((file, reported))
    if names:
        if link_unit in names:
            return names[link_unit]
        if len(set(names.values())) == 1:
            return next(iter(names.values()))
    return reported


# --------------------------------------------- M2 hypotheses & crash verifier


def _infer_module_for_function(units: dict[str, dict], file: str, function: str) -> str:
    """The DAG module (with link units: the unit) of a function's ledger units."""
    matched = units_for_function(units, file, function)
    if matched:
        return matched[0].get("module") or "unknown"
    return "unknown"


def _candidate_harness_module(mm: ModuleMap, cand: dict) -> str:
    """
    The harness module a candidate is replayed and verified through (its sidecar, build, fuzz
    report). Candidates name their harness module; one recorded before step I5b may name a link
    unit instead, which resolves to the unit's harness answering for the candidate's function.
    """
    module = cand.get("module") or "unknown"
    loc = cand.get("location") or {}
    return harness_module_for_function(mm, module, loc.get("file"), loc.get("function")) or module


STUB_ASSUMPTION_PREFIX = "Overlay stub contract of "
STUB_ACTIVE_STATES = ("incomplete", "filled", "manual")


def stub_check_status(check: dict | None, header: str, digest: str | None, fn: str) -> str | None:
    """
    What scripts/stub_check.py found for `fn` of `header` at this `digest` (None when it was not checked, or
    checked at another digest): the dynamic check's status, else Eva's, else the header's.
    """
    rec = ((check or {}).get("headers") or {}).get(header)
    if not isinstance(rec, dict) or not digest or rec.get("digest") != digest:
        return None
    for kind in ("dynamic", "eva"):
        f = ((rec.get(kind) or {}).get("functions") or {}).get(fn)
        if isinstance(f, dict) and f.get("status"):
            return f"{kind} {f['status']}" + ("" if rec.get("status") != "failed" else ", header failed")
    status = rec.get("status")
    return str(status) if status else None


def stub_contract_descriptions(report: dict, check: dict | None = None) -> dict[tuple[str, str], list[str]]:
    """
    (caller file, caller function) -> the `stub_contract` descriptions of the overlay contracts it calls
    (scripts/stub_gen.py's report): one per active contract (filled, incomplete, manual), naming the header
    and its digest, so a report can say what a proof rests on, and, from `check` (stub_check.py's report),
    what the stub-check of that same header content found.
    """
    out: dict[tuple[str, str], list[str]] = {}
    for header, rec in sorted((report.get("headers") or {}).items()):
        if not isinstance(rec, dict):
            continue
        full_digest = rec.get("digest")
        digest = str(full_digest or "")[:12]
        for fn, f in sorted((rec.get("functions") or {}).items()):
            state = f.get("state")
            if state not in STUB_ACTIVE_STATES:
                continue
            check_status = stub_check_status(check, header, full_digest, fn)
            text = (
                f"{STUB_ASSUMPTION_PREFIX}{fn} in {header} (sha256 {digest}, {state}) is assumed, not proven"
                + (f"; stub-check: {check_status}" if check_status else "")
                + "."
            )
            for caller in f.get("callers") or []:
                file, _, name = str(caller).rpartition("#")
                if file and name:
                    out.setdefault((file, name), []).append(text)
    return out


def _apply_stub_contracts(units: dict[str, dict], report_path: Path, check_path: Path | None) -> dict:
    """
    Make the `stub_contract` assumptions of `units` match the stub report at `report_path` (and the
    stub-check statuses at `check_path`), in memory; the caller commits when `units_changed` is not 0.
    """
    report = load_json_optional(report_path, None)
    if not isinstance(report, dict):
        return {
            "recorded": 0,
            "units_changed": 0,
            "skipped_reason": f"no stub report at {report_path}: run `stubs` first",
        }
    check = load_json_optional(check_path, None) if check_path is not None else None
    wanted = stub_contract_descriptions(report, check if isinstance(check, dict) else None)
    changed = 0
    recorded = 0
    for u in units.values():
        kept = [
            a
            for a in u["assumptions"]
            if not (
                a.get("kind") == "stub_contract" and str(a.get("description") or "").startswith(STUB_ASSUMPTION_PREFIX)
            )
        ]
        new = list(kept)
        if u["status"] not in NO_TOUCH:
            for text in wanted.get((u["file"], u["function"]), []):
                a = {"kind": "stub_contract", "description": text, "related_units": []}
                if a not in new:
                    new.append(a)
                    recorded += 1
        if new != u["assumptions"]:
            u["assumptions"] = new
            changed += 1
    return {"recorded": recorded, "units_changed": changed, "callers": len(wanted)}


EVA_REPORT_DIR = Path("workspace/reports/eva")
COVERAGE_REPORT_DIR = Path("workspace/reports/coverage")
