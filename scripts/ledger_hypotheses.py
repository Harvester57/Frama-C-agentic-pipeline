"""Agent hypothesis, breaker crash, prover code-fault, boundary, and stub-contract ingestion."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from contract_negotiator import cmd_ingest_prover
from fingerprint import make_fingerprint, normalize_file, normalize_kind
from framac_common import (
    ArtifactError,
    is_safe_relative_path,
    load_agent_result_json,
    load_json_optional,
    load_json_strict,
)
from ledger_core import (
    FINDINGS,
    INDUCTIVE_LEMMA_GAP,
    LEDGER,
    NO_TOUCH,
    LedgerError,
    _apply_stub_contracts,
    _candidate_site,
    _dag_line_index,
    _infer_module_for_function,
    _located_function,
    _model_kernel_names,
    add_assumption,
    add_evidence,
    commit,
    ledger_locked,
    load_state,
    mark_candidate,
    rel,
    tool_evidence_on_verified_candidate,
    units_for_function,
    upsert_candidate,
)
from module_map import ModuleMap
from promote_artifact import PromotionError, promote_file, promote_seeds
from run_wp_function import goal_obligation_class
from validate_artifacts import (
    validate_agent_result,
)
from workspace_overlay import harness_module_for_function


def _find_matching_sink_candidate(
    candidates: dict[str, dict],
    file: str,
    function: str,
    kind_or_cls: str,
    predicate: str,
    site: str | None = None,
) -> dict | None:
    """
    Find an existing candidate for the same `(file, function, normalized_kind)` sink
    so a prover/breaker hypothesis or breaker crash merges with an existing fuzz/Eva
    candidate instead of inflating `candidates.json` with a second fingerprint.

    With a `site` (a detection with a line, D1c), the candidate at that site wins; the function-and-kind
    rule applies only when no candidate has the site, or when the detection has none.
    """
    if site is not None:
        at_site = next((c for c in candidates.values() if c.get("site") == site), None)
        if at_site is not None:
            return at_site
    norm_f = normalize_file(file)
    norm_k = normalize_kind(kind_or_cls, predicate)
    for cand in candidates.values():
        loc = cand.get("location") or {}
        if normalize_file(loc.get("file") or "") != norm_f or loc.get("function") != function:
            continue
        prop = cand.get("property") or {}
        cand_k = normalize_kind(prop.get("kind") or "", prop.get("predicate") or "")
        if cand_k == norm_k or norm_k in ("rte", "assertion", "property") or cand_k in ("rte", "assertion", "property"):
            return cand
    return None


def _breaker_campaign_failures(aid: str) -> dict[str, dict]:
    """
    sha256 -> artifact record (with a parsed `failure`) of every campaign report directly under the
    breaker's scratch (`run_eacsl_fuzz.py campaign --out-json`, `"mode": "campaign"`). The location of a
    breaker crash is taken from these tool records when one matches the crash file, never from the
    agent's own words. Replay and driver reports are not campaign reports and are ignored.
    """
    found: dict[str, dict] = {}
    scratch = Path("agents") / aid / "scratch"
    try:
        paths = sorted(p for p in scratch.glob("*.json") if p.name != "result.json")
    except OSError:
        return found
    for p in paths:
        report = _read_scratch_json(aid, p.as_posix())
        if not isinstance(report, dict) or report.get("mode") != "campaign":
            continue
        for art in report.get("artifacts") or []:
            if isinstance(art, dict) and isinstance(art.get("failure"), dict) and art.get("sha256"):
                found.setdefault(str(art["sha256"]), art)
    return found


class _BreakerCrashContext:
    """What every crash of one breaker result is recorded with (`_ingest_breaker_crash`)."""

    def __init__(
        self,
        units: dict[str, dict],
        candidates: dict[str, dict],
        aid: str,
        mod: str,
        result_path: Path,
        campaign: dict[str, dict],
        findings: dict[str, dict] | None,
        reopen_outcomes: list[str],
    ) -> None:
        self.units = units
        self.candidates = candidates
        self.aid = aid
        self.mod = mod
        self.result_path = result_path
        self.campaign = campaign
        self.findings = findings
        self.reopen_outcomes = reopen_outcomes
        # Placed as cmd_ingest_fuzz places a campaign failure, so the same failure gets the same candidate.
        mm = ModuleMap.load(".")
        self.index = _dag_line_index(dag=mm.dag)
        self.kernel = _model_kernel_names()
        self.link_unit = str((mm.modules.get(mm.unit_of(mod)) or {}).get("unit") or mm.unit_of(mod))


def _ingest_breaker_crash(
    ctx: _BreakerCrashContext, crash_src: str, claimed: dict, *, note: str, assigned: bool
) -> int:
    """
    Record one crashing input of a breaker as an unverified candidate; 1 when a new candidate was created.

    `assigned` is the breaker's own `crash_found` (located in the assigned function, as before);
    otherwise an `other_function_crashes` entry. An entry whose input has a failure record in a campaign
    report of the breaker's scratch (`_breaker_campaign_failures`, matched by sha256) is placed exactly
    as `cmd_ingest_fuzz` places that record: the same fingerprint, the function its line lies in, the
    same site, so a failure Phase 1 already ledgered lands on its candidate. Without a record the
    breaker's own fields are used and the candidate is only proposed for validation. The input is
    promoted to workspace/crashes/<harness module>/ and listed as the reproducer: the scheduler replays
    it on that module's binary before a verifier's verdict is ingested, so the agent's claim is never a
    finding by itself. Deduplicated like a guardrail `code_fault`: the exact fingerprint first, then the
    candidate at the same statement site, then the same function and kind (`_find_matching_sink_candidate`).
    """
    crash_rel = rel(crash_src)
    record: dict | None = None
    if crash_rel.startswith(f"agents/{ctx.aid}/scratch/"):
        prom_crash = promote_file(Path.cwd(), ctx.aid, crash_rel, kind="crash", module=ctx.mod)
        crash_rel = str(prom_crash["dest"])
        record = ctx.campaign.get(str(prom_crash["sha256"]))
    failure = (record or {}).get("failure") or {}
    claimed_line = claimed.get("line") if isinstance(claimed.get("line"), int) else 0
    leak = False
    tool_backed = False
    if assigned:
        ffile, ffn = normalize_file(str(claimed["file"])), str(claimed["function"])
        source_fn = ffn
        pred = str(claimed["failing_predicate"])
        kind = goal_obligation_class({"kind": "assertion", "annotation": pred})
        cls = kind
        tool_fn = str(failure.get("function") or "").removeprefix("__gen_e_acsl_")
        tool_file = normalize_file(str(failure.get("file") or ""))
        same_place = bool(failure) and tool_fn == ffn and tool_file in ("unknown", ffile)
        line = int(failure.get("line") or 0) if same_place else claimed_line
        proposed = "confirmed"
        tool_backed = True
    elif failure:
        # The reported name stays in the fingerprint and the location, as cmd_ingest_fuzz keeps it.
        ffile = normalize_file(str(failure.get("file") or ""))
        ffn = str(failure.get("function") or "") or "unknown_function"
        pred = str(failure.get("predicate") or "")
        kind = str(failure.get("alarm_kind") or failure.get("kind") or "assertion")
        line = failure.get("line") if isinstance(failure.get("line"), int) else 0
        source_fn = _located_function(ffile, line, ffn, ctx.index, ctx.kernel, ctx.link_unit)
        cls = goal_obligation_class({"kind": failure.get("kind", ""), "annotation": pred})
        leak = failure.get("alarm_kind") == "memory_leak"
        proposed = "confirmed" if record and record.get("reproducible") else "needs_validation"
        tool_backed = True
    else:
        ffile = normalize_file(str(claimed.get("file") or ""))
        if not is_safe_relative_path(ffile):
            ffile = "unknown"
        ffn = str(claimed.get("function") or "") or "unknown_function"
        source_fn = ffn
        pred = str(claimed.get("failing_predicate") or "")
        kind = goal_obligation_class({"kind": "assertion", "annotation": pred})
        cls = kind
        line = claimed_line
        proposed = "needs_validation"
        note += "; location as the breaker reported it (no campaign record of this input in its scratch)"
    exact_fp = make_fingerprint(ffile, ffn, kind, pred)
    site = _candidate_site(ffile, line, source_fn, ctx.index)
    existing_cand = ctx.candidates.get(exact_fp) or _find_matching_sink_candidate(
        ctx.candidates, ffile, source_fn, kind, pred, site=site
    )
    fp = existing_cand["fingerprint"] if existing_cand is not None else exact_fp
    fn_units = [
        u
        for u in units_for_function(ctx.units, ffile, source_fn)
        if u["status"] not in ("out_of_scope", "not_applicable")
    ]
    # A leak has no obligation class (D5): it links no unit. Otherwise the class's units, else all of them.
    linked = (
        []
        if leak
        else [u["coverage_id"] for u in fn_units if u["obligation_class"] == cls]
        or [u["coverage_id"] for u in fn_units]
    )
    if not linked:
        note += f"; no ledger unit for {ffile}#{source_fn}::{cls}"
    tool_out = str(promote_file(Path.cwd(), ctx.aid, rel(str(ctx.result_path)), kind="artifact")["dest"])
    already_listed = existing_cand is not None and crash_rel in existing_cand["reproducers"]
    verified_before = existing_cand is not None and existing_cand.get("status") == "verified"
    keys_before = len(ctx.candidates)
    cand = upsert_candidate(
        ctx.candidates,
        fp,
        "breaker",
        proposed,
        ctx.mod,
        {"file": ffile, "line": line, "function": ffn},
        {"kind": normalize_kind(kind, pred), "predicate": pred},
        [crash_rel],
        tool_out,
        linked,
        note,
        site=site,
    )
    fp = cand["fingerprint"]
    evidence_kind = "breaker_crash_found" if assigned else "breaker_other_function_crash"
    for cid in linked:
        add_evidence(
            ctx.units[cid],
            "breaker",
            ctx.aid,
            evidence_kind,
            False,
            tool_out,
            f"Breaker reproduced failure on {pred[:120]}",
            {"artifact": crash_rel},
        )
        if existing_cand is None or existing_cand.get("status") == "unverified":
            mark_candidate(ctx.units[cid], fp)
    # Only a tool's report of the failure reopens a rejected candidate; a breaker's own words never do.
    if ctx.findings is not None and existing_cand is not None and verified_before and tool_backed:
        ctx.reopen_outcomes.append(
            tool_evidence_on_verified_candidate(
                ctx.units,
                ctx.findings,
                existing_cand,
                source="breaker_crash_found",
                phase="breaker",
                producer=ctx.aid,
                artifact=crash_rel,
                tool_output=tool_out,
                linked=linked,
                already_listed=already_listed,
            )
        )
    return 1 if len(ctx.candidates) > keys_before else 0


@ledger_locked
def cmd_ingest_agent_hypothesis(result_path: Path, module: str | None = None) -> dict:
    """
    Promote breaker seeds (if any), record prover strengthening_requests into
    contract_negotiator, and record a prover/breaker fault_hypothesis (or breaker
    crash_found artifact) as an unverified candidate in candidates.json.
    """
    res = load_agent_result_json(result_path)
    errs = validate_agent_result(res)
    if errs:
        raise LedgerError("invalid agent-result:\n  " + "\n  ".join(errs[:20]))

    role = res["role"]
    if role not in ("prover", "breaker"):
        raise LedgerError(f"ingest-agent-hypothesis expects prover or breaker result (got {role!r})")

    units, candidates = load_state()
    reopen = True
    findings = {f["fingerprint"]: f for f in load_json_optional(FINDINGS, [])}
    reopen_outcomes: list[str] = []
    aid = res["agent_id"]
    file = normalize_file(res["file"])
    fn = res["function"]
    # A harness module: seeds and crashes go to its corpus, the candidate is verified through it.
    mod = harness_module_for_function(
        ModuleMap.load("."), module or _infer_module_for_function(units, file, fn), file, fn
    )
    mod = mod or "unknown"

    seeds_promoted: list[dict] = []
    seeds_refused_hanging: list[dict] = []
    if role == "breaker" and res.get("seeds"):
        prom = promote_seeds(Path.cwd(), aid, mod, list(res["seeds"]))
        seeds_promoted = list(prom["promoted"])
        seeds_refused_hanging = list(prom["refused_hanging"])

    strengthening_requests_added = 0
    if role == "prover" and res.get("strengthening_requests"):
        neg_res = cmd_ingest_prover(
            Path("workspace/reports/strengthen_requests.json"),
            result_path,
        )
        strengthening_requests_added = int(neg_res.get("added_count", 0))

    candidates_added = 0
    fh = res.get("fault_hypothesis")
    pg = res.get("proof_gap")
    if pg is not None:
        cls = goal_obligation_class({"kind": "assertion", "annotation": pg["predicate"]})
        fn_units = [
            u for u in units_for_function(units, file, fn) if u["status"] not in ("out_of_scope", "not_applicable")
        ]
        linked = [u["coverage_id"] for u in fn_units if u["obligation_class"] == cls] or [
            u["coverage_id"] for u in fn_units
        ]
        if res.get("evidence"):
            tool_out = res["evidence"][0]["tool_output"]
        else:
            prom_res = promote_file(Path.cwd(), aid, rel(str(result_path)), kind="artifact")
            tool_out = str(prom_res["dest"])
        phase = "breaker" if role == "breaker" else "wp"
        gap_note = f"proof_gap: {pg['predicate']}: {pg['reason']}"
        # Counted per target in REPORT.md (prover brief, Step B: Inductive Lemmas): the input to the shared-lemma-library decision.
        gap_details = (
            {"gap_kind": INDUCTIVE_LEMMA_GAP}
            if str(pg["reason"]).lstrip().lower().startswith("inductive lemma required")
            else None
        )
        for cid in linked:
            u = units[cid]
            add_evidence(
                u,
                phase,
                aid,
                "proof_gap",
                False,
                tool_out,
                f"Proof gap on {pg['predicate'][:120]}: {pg['reason'][:140]}",
                gap_details,
            )
            u["status"] = "blocked"
            u["agent_id"] = None
            if gap_note not in u["unresolved"]:
                u["unresolved"] = sorted(set(u["unresolved"] + [gap_note]))

    if fh is not None:
        cls = goal_obligation_class({"kind": "assertion", "annotation": fh["predicate"]})
        # A breaker may name the line of its hypothesis (`line`): the candidate then has a statement site.
        fh_line = res.get("line") if role == "breaker" and isinstance(res.get("line"), int) else 0
        fh_site = _candidate_site(file, fh_line, fn, _dag_line_index()) if fh_line else None
        existing_cand = _find_matching_sink_candidate(candidates, file, fn, cls, fh["predicate"], site=fh_site)
        fp = (
            existing_cand["fingerprint"]
            if existing_cand is not None
            else make_fingerprint(file, fn, cls, fh["predicate"])
        )
        fn_units = [
            u for u in units_for_function(units, file, fn) if u["status"] not in ("out_of_scope", "not_applicable")
        ]
        linked = [u["coverage_id"] for u in fn_units if u["obligation_class"] == cls] or [
            u["coverage_id"] for u in fn_units
        ]
        if res.get("evidence"):
            tool_out = res["evidence"][0]["tool_output"]
        else:
            prom_res = promote_file(Path.cwd(), aid, rel(str(result_path)), kind="artifact")
            tool_out = str(prom_res["dest"])
        note = f"input_condition: {fh['input_condition']}; why_not_reproduced: {fh['why_not_reproduced']}"
        cand = upsert_candidate(
            candidates,
            fp,
            role,
            "needs_validation",
            mod,
            {"file": file, "line": fh_line, "function": fn},
            {"kind": cls, "predicate": fh["predicate"]},
            [],
            tool_out,
            linked,
            note,
            site=fh_site,
        )
        fp = cand["fingerprint"]
        phase = "breaker" if role == "breaker" else "wp"
        for cid in linked:
            add_evidence(
                units[cid],
                phase,
                aid,
                f"{role}_fault_hypothesis",
                False,
                tool_out,
                f"Fault hypothesis on {fh['predicate'][:120]}",
            )
            if existing_cand is None or existing_cand.get("status") == "unverified":
                mark_candidate(units[cid], fp)
        if existing_cand is None:
            candidates_added += 1

    other_crashes_recorded = 0
    other_crashes_skipped: list[dict] = []
    if role == "breaker":
        campaign = _breaker_campaign_failures(aid)
        ctx = _BreakerCrashContext(
            units, candidates, aid, mod, result_path, campaign, findings if reopen else None, reopen_outcomes
        )
        if res.get("status") == "crash_found" and res.get("crash_artifact"):
            pred = str(res.get("failing_predicate") or (fh["predicate"] if fh else "") or "crash_found")
            candidates_added += _ingest_breaker_crash(
                ctx,
                str(res["crash_artifact"]),
                {"file": file, "function": fn, "line": res.get("line"), "failing_predicate": pred},
                note=str(res.get("analysis") or "breaker reproduced crash"),
                assigned=True,
            )
        main_crash = rel(str(res.get("crash_artifact") or ""))
        for idx, entry in enumerate(res.get("other_function_crashes") or []):
            src = rel(str(entry.get("crash_artifact") or ""))
            if not src or src == main_crash:
                continue
            try:
                candidates_added += _ingest_breaker_crash(
                    ctx,
                    src,
                    entry,
                    note=(
                        f"breaker {aid} (assigned {file}#{fn}): its campaign failed in another function; "
                        "the parent replays the input before any verdict"
                    ),
                    assigned=False,
                )
                other_crashes_recorded += 1
            except (PromotionError, ArtifactError, OSError, ValueError) as exc:
                # One unreadable entry must not cost the main crash, the seeds or the other entries.
                other_crashes_skipped.append({"index": idx, "crash_artifact": src, "reason": f"{exc}"[:300]})

    code_faults_recorded = 0
    if role == "prover":
        for report_rel in _prover_code_fault_reports(res, aid):
            added = _ingest_prover_code_fault(
                units, candidates, aid, mod, report_rel, findings if reopen else None, reopen_outcomes
            )
            code_faults_recorded += 1
            candidates_added += added

    commit(units, candidates, run_dir=Path.cwd())
    return {
        "agent_id": aid,
        "role": role,
        "seeds_promoted": seeds_promoted,
        **({"seeds_refused_hanging": seeds_refused_hanging} if seeds_refused_hanging else {}),
        "candidates_added": candidates_added,
        "strengthening_requests_added": strengthening_requests_added,
        "proof_gaps_recorded": 1 if pg is not None else 0,
        "code_faults_recorded": code_faults_recorded,
        **({"other_function_crashes_recorded": other_crashes_recorded} if other_crashes_recorded else {}),
        **({"other_function_crashes_skipped": other_crashes_skipped} if other_crashes_skipped else {}),
        **({"candidates_reopened": reopen_outcomes.count("reopened")} if "reopened" in reopen_outcomes else {}),
        **(
            {"rejections_contradicted": reopen_outcomes.count("contradicted")}
            if "contradicted" in reopen_outcomes
            else {}
        ),
    }


_MAX_GUARDRAIL_REPORT_BYTES = 8 * 1024 * 1024
_TEST_UNIT_WRITTEN_RE = re.compile(r"Test unit written to\s+(?P<path>\S+)")


def _read_scratch_json(aid: str, src_rel: str) -> Any:
    """Parse a JSON file under agents/<aid>/scratch/ (None when absent, unsafe, oversized or malformed)."""
    norm = src_rel.replace("\\", "/")
    if not is_safe_relative_path(norm) or not norm.startswith(f"agents/{aid}/scratch/"):
        return None
    p = Path(norm)
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > _MAX_GUARDRAIL_REPORT_BYTES:
            return None
        return json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None


def _prover_code_fault_reports(res: dict, aid: str) -> list[str]:
    """
    The guardrail reports a prover named in `evidence` whose status is `code_fault`: the dual-oracle
    guardrail reproduced an RTE failure in target code on a real input (prover_brief.md, Oracle 1).
    """
    found: list[str] = []
    for ev in res.get("evidence") or []:
        src = rel(str(ev.get("tool_output") or ""))
        if src in found or not src.endswith(".json"):
            continue
        report = _read_scratch_json(aid, src)
        if (
            isinstance(report, dict)
            and report.get("status") == "code_fault"
            and isinstance(report.get("failure"), dict)
        ):
            found.append(src)
    return found


def _guardrail_crash_input(report: dict, aid: str) -> str | None:
    """Run-relative crashing input libFuzzer wrote under agents/<aid>/scratch/ (from `runtime_trace`)."""
    marker = f"agents/{aid}/scratch/"
    # The guardrail names the input itself; the truncated trace is the fallback for older reports.
    explicit = str(report.get("crash_input") or "").replace("\\", "/")
    if explicit.startswith(marker) and is_safe_relative_path(explicit):
        p = Path(explicit)
        if p.is_file() and not p.is_symlink():
            return explicit
    for m in _TEST_UNIT_WRITTEN_RE.finditer(str(report.get("runtime_trace") or "")):
        path = m.group("path").replace("\\", "/")
        idx = path.find(marker)
        if idx < 0:
            continue
        cand = path[idx:]
        if is_safe_relative_path(cand) and Path(cand).is_file() and not Path(cand).is_symlink():
            return cand
    return None


def _ingest_prover_code_fault(
    units: dict[str, dict],
    candidates: dict[str, dict],
    aid: str,
    mod: str,
    report_rel: str,
    findings: dict[str, dict] | None = None,
    reopen_outcomes: list[str] | None = None,
) -> int:
    """
    Turn a prover's guardrail `code_fault` into a candidate (remediation plan H8), mirroring the breaker
    `crash_found` branch: the guardrail report is promoted and recorded as the tool output, the crashing
    input (when libFuzzer wrote one under the agent's scratch) is promoted as a crash reproducer, and the
    function's units of the failing obligation class are linked and marked `candidate`. Returns 1 when a
    new candidate was created. With `findings` (FRAMAC_REJECTION_REOPEN on), a crash input on a rejected
    candidate reopens it or is recorded as contradicting evidence (tool_evidence_on_verified_candidate).
    """
    src = Path(report_rel)
    prom_report = promote_file(
        Path.cwd(), aid, report_rel, kind="artifact", dest_name=f"code_fault_{src.parent.name}_{src.name}"
    )
    tool_out = str(prom_report["dest"])
    report = load_json_strict(Path(tool_out))
    failure = report["failure"]
    ffile = normalize_file(str(failure.get("file") or ""))
    ffn = str(failure.get("function") or "")
    if ffn.startswith("__gen_e_acsl_"):
        ffn = ffn[len("__gen_e_acsl_") :]
    kind = str(failure.get("alarm_kind") or failure.get("kind") or "assertion")
    pred = str(failure.get("predicate") or "")
    exact_fp = make_fingerprint(ffile, ffn, kind, pred)
    line = int(failure.get("line") or 0)
    site = _candidate_site(ffile, line, ffn or "unknown_function", _dag_line_index())
    existing_cand = candidates.get(exact_fp) or _find_matching_sink_candidate(
        candidates, ffile, ffn, kind, pred, site=site
    )
    fp = existing_cand["fingerprint"] if existing_cand is not None else exact_fp
    cls = goal_obligation_class({"kind": failure.get("kind", ""), "annotation": pred})
    fn_units = [
        u for u in units_for_function(units, ffile, ffn) if u["status"] not in ("out_of_scope", "not_applicable")
    ]
    linked = [u["coverage_id"] for u in fn_units if u["obligation_class"] == cls] or [
        u["coverage_id"] for u in fn_units
    ]
    crash_rel: str | None = None
    crash_src = _guardrail_crash_input(report, aid)
    if crash_src is not None:
        crash_rel = str(promote_file(Path.cwd(), aid, crash_src, kind="crash", module=mod)["dest"])
    proposed = "confirmed" if crash_rel else "needs_validation"
    note = "prover dual-oracle guardrail reproduced an RTE failure on a real input (code_fault)"
    if crash_rel is None:
        note += "; the crashing input was not found under the agent scratch, verifier must reproduce"
    if not linked:
        note += f"; no ledger unit for {ffile}#{ffn}::{cls} (harness or unseeded code)"
    already_listed = existing_cand is not None and crash_rel is not None and crash_rel in existing_cand["reproducers"]
    verified_before = existing_cand is not None and existing_cand.get("status") == "verified"
    keys_before = len(candidates)
    cand = upsert_candidate(
        candidates,
        fp,
        "prover",
        proposed,
        mod,
        {"file": ffile or "unknown", "line": line, "function": ffn or "unknown_function"},
        {"kind": kind, "predicate": pred},
        [crash_rel] if crash_rel else [],
        tool_out,
        linked,
        note,
        site=site,
    )
    fp = cand["fingerprint"]
    created = len(candidates) > keys_before
    for cid in linked:
        add_evidence(
            units[cid],
            "wp",
            aid,
            "guardrail_code_fault",
            False,
            tool_out,
            f"Guardrail code_fault {kind} at line {failure.get('line')}: {pred[:120]}",
            {"artifact": crash_rel} if crash_rel else None,
        )
        if existing_cand is None or existing_cand.get("status") == "unverified":
            mark_candidate(units[cid], fp)
    if findings is not None and existing_cand is not None and verified_before and crash_rel is not None:
        outcome = tool_evidence_on_verified_candidate(
            units,
            findings,
            existing_cand,
            source="guardrail_code_fault",
            phase="wp",
            producer=aid,
            artifact=crash_rel,
            tool_output=tool_out,
            linked=linked,
            already_listed=already_listed,
        )
        if reopen_outcomes is not None:
            reopen_outcomes.append(outcome)
    return 1 if created else 0


@ledger_locked
def cmd_record_boundary_assumptions(result_path: Path) -> dict:
    """
    Record an agent's `boundary_assumptions` (remediation plan H8) as `boundary_assumption` entries on
    the units its work credits: every unit that is not deferred / out_of_scope / not_applicable of the
    prover's function, or of each function an architect lists in `functions` (an architect result
    without that list records nothing and says so). Idempotent: an assumption already on a unit is
    not added again.
    """
    res = load_agent_result_json(result_path)
    errs = validate_agent_result(res)
    if errs:
        raise LedgerError("invalid agent-result:\n  " + "\n  ".join(errs[:20]))
    role = res["role"]
    if role not in ("prover", "architect"):
        raise LedgerError(f"record-boundary-assumptions expects a prover or architect result (got {role!r})")
    descriptions: list[str] = []
    for text in res.get("boundary_assumptions") or []:
        d = str(text).strip()
        if d and d not in descriptions:
            descriptions.append(d)
    out: dict[str, Any] = {"agent_id": res["agent_id"], "role": role, "assumptions": len(descriptions)}
    if role == "architect":
        functions = [(str(f["file"]), str(f["function"])) for f in res.get("functions") or []]
    else:
        functions = [(str(res["file"]), str(res["function"]))]
    if not functions:
        out.update(
            {
                "units": [],
                "added": 0,
                "skipped_reason": "architect result does not name the functions it contracted",
            }
        )
        return out
    units, candidates = load_state()
    targets = [
        u
        for file, function in functions
        for u in units_for_function(units, file, function)
        if u["status"] not in NO_TOUCH
    ]
    added = 0
    for u in targets:
        for d in descriptions:
            if any(a["kind"] == "boundary_assumption" and a["description"] == d for a in u["assumptions"]):
                continue
            add_assumption(u, "boundary_assumption", d)
            added += 1
    if added:
        commit(units, candidates, run_dir=Path.cwd())
    out.update({"units": sorted(u["coverage_id"] for u in targets), "added": added})
    if descriptions and not targets:
        names = ", ".join(f"{file}#{function}" for file, function in functions)
        out["skipped_reason"] = f"no schedulable ledger unit for {names}"
    return out


@ledger_locked
def cmd_record_stub_contracts(report_path: Path, check_path: Path | None = None) -> dict:
    """
    Record the run's stub overlay contracts (`stub_gen.py run`) as `stub_contract` assumptions on the
    units of the functions that call them. Replaces the overlay assumptions recorded before, so an
    edited header (a new digest) or a contract back in draft never leaves a stale one, and running it
    again changes nothing. No ledger yet: nothing to do, `seed` records them when it creates the units.
    """
    if not Path(LEDGER).is_file():
        return {"recorded": 0, "skipped_reason": "no ledger yet: `ledger.py seed` records the stub contracts"}
    units, candidates = load_state()
    out = _apply_stub_contracts(units, report_path, check_path)
    if out["units_changed"]:
        commit(units, candidates, run_dir=Path.cwd())
    return out
