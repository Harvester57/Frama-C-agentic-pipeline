"""Verifier verdict ingestion, manual transitions, reach gating, scaffolding, and summary queries."""

import copy
import hashlib
import json
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import decision_point_check
import phase0_gates
from acsl_ast import is_trivial_predicate
from fingerprint import make_fingerprint, normalize_file, normalize_kind
from framac_common import (
    DEFAULT_JSON_MAX_BYTES,
    EVA_REPORT_MAX_BYTES,
    ArtifactError,
    atomic_write_json,
    eva_alarm_in_file,
    is_safe_relative_path,
    load_agent_result_json,
    load_json_optional,
    load_json_strict,
    utc_now,
    wp_model_parts,
)
from ledger_core import (
    ALLOWED_MANUAL_STATUSES,
    COVERAGE_REPORT_DIR,
    EVA_REPORT_DIR,
    FINDINGS,
    NO_EVIDENCE_STATES,
    NO_TOUCH,
    UNSTATED_BASIS,
    LedgerError,
    _candidate_harness_module,
    _candidate_site,
    _dag_line_index,
    _facade_attr,
    _harness_state,
    _located_function,
    _model_kernel_names,
    _module_units,
    _report_scope,
    add_assumption,
    add_evidence,
    commit,
    ledger_locked,
    load_all_state,
    load_state,
    mark_candidate,
    rel,
    tool_evidence_on_verified_candidate,
    units_for_function,
    wp_report_models,
)
from module_map import ModuleMap
from promote_artifact import promote_file
from validate_artifacts import (
    validate_agent_result,
)


def _collect_reproducible_artifacts(
    run_dir: Path, report_paths: list[Path], tool_outputs: list[str]
) -> dict[str, list[tuple[str, dict]]]:
    """
    sha256 -> (report, artifact record) of every input a parent report (the replay reports, then the
    candidate's tool outputs) replayed and saw fail. The record says what the replay failed on.
    """
    found: dict[str, list[tuple[str, dict]]] = {}
    all_paths = list(report_paths) + [run_dir / t for t in tool_outputs]
    seen_paths: set[Path] = set()
    for p in all_paths:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp in seen_paths or not rp.is_file():
            continue
        seen_paths.add(rp)
        try:
            data = load_json_strict(rp)
        except ArtifactError:
            continue
        if isinstance(data, dict):
            for art in data.get("artifacts", []):
                if isinstance(art, dict) and art.get("reproducible") is True and art.get("sha256"):
                    found.setdefault(str(art["sha256"]), []).append((rel(str(rp)), art))
    return found


# ------------------------------------------- what the parent's replay of a reproducer failed on
#
# A `confirmed` reproducer counts only when the parent's replay of it failed on the defect the record is
# about, not on any failure. Fingerprints differ per engine by design (D1), so the comparison is the one
# candidates are grouped by: the candidate's key, an observation's fingerprint, the candidate's statement
# site, the same of a `related` candidate (D1b), or the record's own fingerprint and site (only for a
# record the verifier refingerprinted; an additional record has nothing else). Where one side has no
# statement (a hypothesis without a line, a failure a runtime reports without one), function and kind
# stand for it, as hypotheses merge (D1c).
UNLOCATED_FUNCTION = "unknown_function"
# How the evidence entry of a counted reproducer whose failure could not be compared starts (ingest-verifier);
# generate_report.py finds such findings by it.
IDENTITY_NOT_COMPARED = "Failure identity not compared:"


class _FailurePlacer:
    """
    Places a failure's line for comparison with a candidate's site. The DAG's extents and the sites
    recorded in Phases 1 and 2 are in baseline lines. A report replayed after annotations were merged
    names lines of the work tree; one replayed before names baseline lines, and says nothing of which.
    `sites` therefore reads a line each way it can have been meant: at most three keys, one of them the
    site `ingest-fuzz` would record for the line now.
    """

    def __init__(self, mm: ModuleMap, module: str, run_dir: Path) -> None:
        self.index = _dag_line_index(dag=mm.dag)
        self.kernel = _model_kernel_names()
        self.link_unit = str((mm.modules.get(mm.unit_of(module)) or {}).get("unit") or mm.unit_of(module))
        self.run_dir = run_dir
        self._readings: dict[tuple[str, int], list[tuple[str, int]]] = {}

    def readings(self, file: str, line: object) -> list[tuple[str, int]]:
        """(source path, line) for each reading of `file`:`line`; none for a line that is not positive."""
        if not isinstance(line, int) or line <= 0 or file in ("", "unknown"):
            return []
        if (file, line) not in self._readings:
            from workspace_overlay import map_work_to_baseline_line

            baseline = f"workspace/baseline/{file}"
            mapped = map_work_to_baseline_line(file, line, run_dir=self.run_dir)[0]
            # As ingest-fuzz reads it; a work-tree line mapped back to the baseline; a baseline line.
            self._readings[(file, line)] = list(dict.fromkeys([(file, line), (baseline, mapped), (baseline, line)]))
        return self._readings[(file, line)]

    def functions(self, file: str, line: object, reported: str) -> set[str]:
        """The names the function of a failure can go by: the reported one and the DAG's for each reading."""
        names = {
            _located_function(file, at, reported, self.index, self.kernel, self.link_unit)
            for _, at in self.readings(file, line)
        }
        return {n for n in (reported, *names) if n and n != UNLOCATED_FUNCTION}

    def sites(self, file: str, line: object, reported: str) -> set[str]:
        """The statement site of `file`:`line` under each reading (failure_identity.site_key)."""
        found: set[str] = set()
        for path, at in self.readings(file, line):
            function = _located_function(file, at, reported, self.index, self.kernel, self.link_unit)
            site = _candidate_site(path, at, function or UNLOCATED_FUNCTION, self.index)
            if site:
                found.add(site)
        return found


def _candidate_input_shas(run_dir: Path, cand: dict, replayed: dict[str, list[tuple[str, dict]]]) -> set[str]:
    """sha256 of the inputs recorded on the candidate before its verdict (its `reproducers`)."""
    own: set[str] = set()
    for raw in cand.get("reproducers") or []:
        path = raw.get("input") if isinstance(raw, dict) else raw
        if isinstance(path, str) and path:
            own.add(rel(path))
    shas: set[str] = set()
    for path in own:
        try:
            shas.add(hashlib.sha256((run_dir / path).read_bytes()).hexdigest())
        except OSError:
            continue
    for sha, arts in replayed.items():
        if any(rel(str(art.get("artifact") or "")) in own for _, art in arts):
            shas.add(sha)
    return shas


def _accepted_failures(
    cand: dict, candidates: dict[str, dict], rec: dict, placer: _FailurePlacer, split_off: bool = False
) -> dict:
    """
    The failures that are the defect of `rec`, a verdict record on `cand`: `fingerprints`, statement
    `sites` and recorded `lines` (file, line), each mapped to whose it is; the `sink` (file, function,
    kind) that stands for a missing statement, and whether there is one to compare with (`has_statement`).

    The record is the verifier's, so its own fingerprint and location count only where it says it
    names another failure than the candidate's key (a refingerprinted record, which needs a reason): a
    record that keeps the key cannot move the statement to where its input failed. A `split_off`
    record (an additional record) is another defect: only its own fingerprint and location count.
    """
    fingerprints: dict[str, str] = {}
    sites: dict[str, str] = {}
    lines: dict[tuple[str, int], str] = {}

    def place(loc: dict, stored: object, whose: str) -> bool:
        file, line = normalize_file(str(loc.get("file") or "")), loc.get("line")
        found = (
            {stored} if isinstance(stored, str) and stored else placer.sites(file, line, str(loc.get("function") or ""))
        )
        for site in sorted(found):
            sites.setdefault(site, whose)
        if isinstance(line, int) and line > 0 and file != "unknown":
            lines.setdefault((file, line), whose)
            return True
        return bool(found)

    def add(other: dict, whose: str) -> bool:
        fingerprints.setdefault(str(other.get("fingerprint") or ""), whose)
        for obs in other.get("observations") or []:
            if isinstance(obs, dict) and obs.get("fingerprint"):
                fingerprints.setdefault(str(obs["fingerprint"]), f"an observation of {whose}")
        return place(other.get("location") or {}, other.get("site"), whose)

    has_statement = False
    if not split_off:
        has_statement = add(cand, "the candidate")
        for link in cand.get("related") or []:
            other = candidates.get(str(link.get("fingerprint") or "")) if isinstance(link, dict) else None
            if other is not None and other is not cand:
                add(other, f"related candidate {other['fingerprint']}")
    if split_off or rec.get("fingerprint") != cand.get("fingerprint"):
        fingerprints.setdefault(str(rec.get("fingerprint") or ""), "the record")
        placed = place(rec.get("location") or {}, None, "the record")
        has_statement = placed if split_off else has_statement
    fingerprints.pop("", None)

    sink: tuple[str, str, str] | None = None
    named = rec if split_off else cand
    loc, prop = named.get("location") or {}, named.get("property") or {}
    function = str(loc.get("function") or "")
    if function not in ("", UNLOCATED_FUNCTION):
        sink = (
            normalize_file(str(loc.get("file") or "")),
            function,
            normalize_kind(str(prop.get("kind") or ""), str(prop.get("predicate") or "")),
        )
    return {
        "fingerprints": fingerprints,
        "sites": sites,
        "lines": lines,
        "sink": sink,
        "sink_of": "the record" if split_off else "the candidate",
        "has_statement": has_statement,
    }


def _replayed_failure(art: dict, placer: _FailurePlacer) -> dict:
    """
    What a replayed artifact failed on. `statement` is False when the report gives no file and line to
    compare with a candidate's: no failure was parsed (a crash without a report, a timeout, a runtime
    resource abort), the failure has no source line (a runtime's libc check, an `unknown_function`
    one), or an older report kept only the fingerprint. `what` says which.
    """
    raw = art.get("failure")
    failure: dict = raw if isinstance(raw, dict) else {}
    fingerprint = str(art.get("fingerprint") or "")
    file = normalize_file(str(failure.get("file") or "")) if failure else "unknown"
    reported = str(failure.get("function") or "")
    kind = str(failure.get("alarm_kind") or failure.get("kind") or "")
    if not failure and "#" in fingerprint:
        # An older report: the fingerprint is all it says (`<file>#<function>::<kind>::<hash>`).
        file, _, tail = fingerprint.partition("#")
        reported, kind = (tail.split("::") + [""])[:2]
    raw_line = failure.get("line")
    line: int = raw_line if isinstance(raw_line, int) else 0
    if art.get("timed_out"):
        what = "the replay timed out"
    elif isinstance(art.get("link_stub_abort"), dict):
        what = f"called address-flow link stub {art['link_stub_abort'].get('symbol') or '(unknown)'} (pipeline reach defect)"
    elif isinstance(art.get("eacsl_resource_abort"), dict):
        what = "the E-ACSL runtime stopped on its own resource limit"
    elif not failure and not fingerprint:
        what = f"no failure report could be parsed from its output (return code {art.get('returncode')})"
    else:
        what = f"the failure it reports ({fingerprint or kind or 'no fingerprint'}) has no source line"
    return {
        "fingerprint": fingerprint,
        "file": file,
        "line": line,
        "function": reported,
        "functions": placer.functions(file, line, reported),
        "kind": normalize_kind(kind, str(failure.get("predicate") or "")) if kind else "",
        "predicate": str(failure.get("predicate") or ""),
        "sites": placer.sites(file, line, reported),
        "statement": file != "unknown" and line > 0,
        "what": what,
    }


def _failure_match(seen: dict, accepted: dict) -> str | None:
    """Why the failure a replay hit is the record's defect (`_accepted_failures`), or None."""
    whose = accepted["fingerprints"].get(seen["fingerprint"])
    if whose:
        return f"the fingerprint of {whose}"
    for site in sorted(seen["sites"]):
        if site in accepted["sites"]:
            return f"the statement site of {accepted['sites'][site]}"
    if seen["statement"] and not seen["sites"]:
        # The line could not be read (no source under the run directory): the recorded line stands for the site.
        whose = accepted["lines"].get((seen["file"], seen["line"]))
        if whose:
            return f"the recorded line of {whose}"
    sink = accepted["sink"]
    if sink is not None and not (accepted["has_statement"] and seen["statement"]):
        same_file = seen["file"] == sink[0] or "unknown" in (seen["file"], sink[0])
        # A hypothesis may leave its kind open (`rte`); a replay that does is not shown to be of the sink's kind.
        same_kind = seen["kind"] == sink[2] or sink[2] in SINK_KIND_WILDCARDS
        if same_file and same_kind and sink[1] in seen["functions"]:
            return f"the function and kind of {accepted['sink_of']} (one of the two has no statement to compare)"
    return None


def _judge_reproducer(arts: list[tuple[str, dict]], accepted: dict, placer: _FailurePlacer) -> tuple[str, dict]:
    """
    How the parent's replays of one input compare with the record's defect: `match` when one of them
    failed on it, else `mismatch` when one failed at another statement (the input shows another
    defect), else `uncompared`: no replay of it names a statement. With it, the replay that decided.
    """
    other: dict | None = None
    blind: dict | None = None
    for report, art in arts:
        seen = {**_replayed_failure(art, placer), "report": report}
        basis = _failure_match(seen, accepted)
        if basis is not None:
            return "match", {**seen, "basis": basis}
        if seen["statement"]:
            other = other or seen
        else:
            blind = blind or seen
    if other is not None:
        return "mismatch", other
    return "uncompared", blind or {}


def _failure_text(fingerprint: str, loc: dict, prop: dict) -> str:
    """`<fingerprint> at <file>:<line> in <function> (<kind>: <predicate>)`, for a refusal message."""
    kind, predicate = str(prop.get("kind") or ""), " ".join(str(prop.get("predicate") or "").split())[:160]
    return (
        f"{fingerprint or 'a failure without a fingerprint'} at {loc.get('file') or 'unknown'}:{loc.get('line') or 0}"
        f" in {loc.get('function') or UNLOCATED_FUNCTION}"
        + (f" ({': '.join(x for x in (kind, predicate) if x)})" if kind or predicate else "")
    )


def _other_failure_refusal(
    fp: str, sha: str, cand: dict, rec: dict, seen: dict, candidates: dict[str, dict], split_off: bool = False
) -> str:
    """The refusal of a reproducer whose replay failed on another failure: it names both, and whose the other is."""
    own = _failure_text(fp, rec.get("location") or {}, rec.get("property") or {})
    if split_off:
        wanted = f"this additional record's own failure: {own}"
        rule = "An additional record counts only reproducers whose parent replay fails on its own failure."
    else:
        wanted = "the candidate's failure: " + _failure_text(
            str(cand.get("fingerprint") or ""), cand.get("location") or {}, cand.get("property") or {}
        )
        if fp != cand.get("fingerprint"):
            wanted += f"; the record's: {own}"
        rule = (
            "List only reproducers whose parent replay fails on the candidate's failure, at its statement, or on a "
            "failure recorded as its observation or as a related candidate."
        )
    hit = _failure_text(
        seen["fingerprint"],
        {"file": seen["file"], "line": seen["line"], "function": seen["function"]},
        {"kind": seen["kind"], "predicate": seen["predicate"]},
    )
    owner = next(
        (
            key
            for key, other in candidates.items()
            if seen["fingerprint"]
            and (
                key == seen["fingerprint"]
                or any(o.get("fingerprint") == seen["fingerprint"] for o in other.get("observations") or [])
            )
        ),
        None,
    )
    if owner is not None:
        whose = f"That failure is candidate {owner} ({candidates[owner].get('status')}), which gets its own verdict."
    else:
        whose = (
            "No candidate records that failure: if it is a defect, return it as its own record (additional_records, "
            "its own fingerprint, the file and line the replay names, this reproducer, refingerprint_reason)."
        )
    return (
        f"confirmed finding {fp}: the parent's replay of reproducer sha256 {sha} failed, but on another failure "
        f"than this record's. Expected {wanted}. The replay hit: {hit} (report {seen['report']}). {whose} {rule}"
    )


# A generic kind matches any kind at the same sink line (a prover's `rte` goal and a fuzz `mem_access`).
SINK_KIND_WILDCARDS = ("rte", "assertion", "property")
type SinkKey = tuple[str, str, int, str]


def _sink_key(rec: dict, run_dir: Path | None = None) -> SinkKey | None:
    """
    The canonical sink of a verdict record: `(normalized_file, function, baseline_line, normalized_kind)`,
    or None when the record has no usable location. The decision point plays no part (a rejected
    record has none).
    """
    loc = rec.get("location") or {}
    rec_file = normalize_file(loc.get("file") or "")
    rec_fn = loc.get("function") or ""
    rec_line = int(loc.get("line") or 0)
    if not rec_file or not rec_fn or rec_line <= 0:
        return None
    from workspace_overlay import map_work_to_baseline_line

    base_line, _ = map_work_to_baseline_line(rec_file, rec_line, run_dir=run_dir)
    prop = rec.get("property") or {}
    return rec_file, rec_fn, base_line, normalize_kind(prop.get("kind") or "", prop.get("predicate") or "")


def _same_sink(a: SinkKey, b: SinkKey) -> bool:
    return a[:3] == b[:3] and (a[3] == b[3] or a[3] in SINK_KIND_WILDCARDS or b[3] in SINK_KIND_WILDCARDS)


def _find_matching_sink_finding(
    findings: dict[str, dict],
    rec: dict,
    run_dir: Path | None = None,
) -> dict | None:
    """
    Find an already-recorded finding with the same verdict and the same canonical sink (_sink_key)
    so two different fingerprints for the same root cause (e.g. a prover hypothesis predicate and a
    fuzz crash predicate at the same line) merge into a single finding instead of inflating the
    report count.
    """
    key = _sink_key(rec, run_dir)
    if key is None:
        return None
    for existing in findings.values():
        if existing.get("verdict") != rec.get("verdict"):
            continue
        ekey = _sink_key(existing, run_dir)
        if ekey is not None and _same_sink(key, ekey):
            return existing
    return None


SIBLING_VERDICT_SOURCE = "sibling_verdict"


def _verdict_family(rec: dict) -> str | None:
    """`positive` (confirmed, needs_validation), `negative` (rejected, but not as a duplicate) or None."""
    if rec.get("verdict") in ("confirmed", "needs_validation"):
        return "positive"
    if rec.get("verdict") == "rejected" and rec.get("rejection_class") != "duplicate":
        return "negative"
    return None


def sink_conflicts(findings: dict[str, dict], run_dir: Path | None = None) -> list[tuple[str, str]]:
    """Pairs `(positive, negative)` of verdict records at the same sink with opposite verdicts, sorted."""
    keyed: dict[str, list[tuple[str, SinkKey]]] = {"positive": [], "negative": []}
    for fp, rec in sorted(findings.items()):
        family = _verdict_family(rec)
        key = _sink_key(rec, run_dir) if family else None
        if family and key is not None:
            keyed[family].append((fp, key))
    return [(pos, neg) for pos, pkey in keyed["positive"] for neg, nkey in keyed["negative"] if _same_sink(pkey, nkey)]


def _refresh_conflicts_with(findings: dict[str, dict], pairs: list[tuple[str, str]]) -> None:
    """Rewrite `conflicts_with` of every record from the current pairs (a superseded or merged record drops out)."""
    partners: dict[str, set[str]] = {}
    for pos, neg in pairs:
        partners.setdefault(pos, set()).add(neg)
        partners.setdefault(neg, set()).add(pos)
    for fp, rec in findings.items():
        if fp in partners:
            rec["conflicts_with"] = sorted(partners[fp])
        else:
            rec.pop("conflicts_with", None)


def _sibling_evidence(rec: dict) -> tuple[str, str]:
    """What a re-verification is handed from the positive sibling: (artifact, tool_output)."""
    tool_output = rec["evidence"][0]["tool_output"] if rec.get("evidence") else FINDINGS.as_posix()
    reproducers = rec.get("reproducers") or []
    artifact = reproducers[0]["input"] if reproducers else tool_output
    return artifact, tool_output


def _reconcile_sink_conflicts(
    units: dict[str, dict],
    candidates: dict[str, dict],
    findings: dict[str, dict],
    run_dir: Path,
    ingested: list[str],
) -> list[dict]:
    """
    Record opposite verdicts at one sink on both records (`conflicts_with`) and give the rejected
    candidate of each pair that involves a record of this ingest one re-verification: it is reopened
    through tool_evidence_on_verified_candidate with the `sibling_verdict` source, which skips the
    `harness_unchanged` suppression and keeps the reopening limit. A `checked` rejection is kept
    against a `needs_validation` sibling and re-verified against a `confirmed` one (a reproduced
    crash and a cited refutation at one sink cannot both hold; QCBOR run-6, EncodeHead). A candidate
    already reopened by a sibling verdict is not reopened again (`already_reverified`), so a second
    rejection leaves the pair flagged for the report. Nothing picks a side.
    """
    pairs = sink_conflicts(findings, run_dir)
    _refresh_conflicts_with(findings, pairs)
    out: list[dict] = []
    for pos, neg in pairs:
        if pos not in ingested and neg not in ingested:
            continue
        entry: dict[str, Any] = {"positive": pos, "negative": neg}
        cands = [
            c
            for _, c in sorted(candidates.items())
            if c.get("status") == "verified" and neg in (c.get("resolved_fingerprints") or [c["fingerprint"]])
        ]
        cand = next((c for c in cands if c["fingerprint"] == neg), cands[0] if cands else None)
        if cand is None:
            entry["outcome"] = "awaiting_verdict"
        elif any((r.get("evidence") or {}).get("source") == SIBLING_VERDICT_SOURCE for r in cand.get("reopened") or []):
            entry["outcome"] = "already_reverified"
        else:
            artifact, tool_output = _sibling_evidence(findings[pos])
            entry["outcome"] = tool_evidence_on_verified_candidate(
                units,
                findings,
                cand,
                source=SIBLING_VERDICT_SOURCE,
                phase="verifier",
                producer="ledger.py",
                artifact=artifact,
                tool_output=tool_output,
                linked=[],
                already_listed=False,
                override_checked=findings[pos].get("verdict") == "confirmed",
            )
            if entry["outcome"] == "contradicted":
                entry["reason"] = next(
                    e["reason"]
                    for e in reversed(cand["contradicting_evidence"])
                    if (e["source"], e["artifact"]) == (SIBLING_VERDICT_SOURCE, artifact)
                )
        out.append(entry)
    return out


def _merge_finding_record(existing: dict, incoming: dict) -> None:
    if existing["verdict"] != incoming["verdict"]:
        raise LedgerError(
            f"cannot merge conflicting verdicts for {existing['fingerprint']}: "
            f"{existing['verdict']} vs {incoming['verdict']}"
        )
    for key in ("reproducers", "evidence", "linked_units"):
        if key in existing and key in incoming:
            for item in incoming[key]:
                if item not in existing[key]:
                    existing[key].append(item)


def _row_line(row: dict) -> int:
    try:
        return int(row.get("line") or 0)
    except TypeError, ValueError:
        return 0


def _dead_code_on_disk(run_dir: Path, module: str, location: dict) -> dict | None:
    """
    Tool output already on disk that agrees with a `dead_code` rejection at `location`, or None.

    - Eva: the module's report completed and lists a Dead property at the file and line, and no Invalid,
      Unknown or inconsistent property there.
    - Phase 1 coverage: the module's coverage report is complete (`status: ok`) and the function was
      never executed.

    Both say "not reached under this module's harness", which is what the verifier claims. A missing,
    unreadable or incomplete report agrees with nothing.
    """
    loc_file = normalize_file(str(location.get("file") or ""))
    loc_fn = str(location.get("function") or "")
    loc_line = _row_line(location)
    if not loc_file or loc_line < 1:
        return None

    def load(path: Path, max_bytes: int = DEFAULT_JSON_MAX_BYTES) -> dict:
        try:
            data = _facade_attr("load_json_optional", load_json_optional)(run_dir / path, {}, max_bytes=max_bytes)
        except ArtifactError:
            return {}
        return data if isinstance(data, dict) else {}

    def here(row: object) -> bool:
        return (
            isinstance(row, dict)
            and bool(row.get("file"))
            and eva_alarm_in_file(row, loc_file)
            and _row_line(row) == loc_line
        )

    eva_path = EVA_REPORT_DIR / f"{module}.json"
    eva = load(eva_path, max_bytes=EVA_REPORT_MAX_BYTES)
    if eva.get("status") == "ok":
        dead = eva.get("dead_alarms")
        unknown = eva.get("unknown_obligations_by_function")
        live: list = [
            *(eva.get("invalid_alarms") or []),
            *(eva.get("other_properties") or []),
            *(row for rows in (unknown.values() if isinstance(unknown, dict) else []) for row in rows or []),
        ]
        if any(here(r) for r in (dead if isinstance(dead, list) else [])) and not any(here(r) for r in live):
            return {
                "source": "eva_dead",
                "phase": "eva",
                "tool_output": eva_path.as_posix(),
                "description": f"Eva reports the properties at {loc_file}:{loc_line} Dead under the module harness.",
            }

    cov_path = COVERAGE_REPORT_DIR / f"{module}.json"
    cov = load(cov_path)
    if cov.get("status") == "ok" and loc_fn:
        rows = [
            f
            for f in cov.get("functions") or []
            if isinstance(f, dict)
            and f.get("function") == loc_fn
            and normalize_file(str(f.get("file") or "")) == loc_file
        ]
        if rows and all(f.get("executions") == 0 for f in rows):
            return {
                "source": "fuzz_coverage",
                "phase": "fuzz",
                "tool_output": cov_path.as_posix(),
                "description": f"Phase 1 coverage: no corpus input executed {loc_fn} ({loc_file}).",
            }
    return None


def _open_reopening(cand: dict) -> dict | None:
    """The `reopened` entry of a candidate that awaits its next verdict, else None."""
    entries = cand.get("reopened") or []
    if cand.get("status") != "unverified" or not entries or "resolved" in entries[-1]:
        return None
    return entries[-1]


def _prior_verdict(old: dict, reopening: dict) -> dict:
    """What stays in findings.json of a rejected record superseded after its candidate was reopened."""
    prior = {k: old[k] for k in ("verdict", "fingerprint", "rejection_class", "reason", "evidence", "verifier")}
    if old.get("refutation_basis"):
        prior["refutation_basis"] = old["refutation_basis"]
    prior["superseded_at"] = utc_now()
    prior["reopened_by"] = dict(reopening["evidence"])
    return prior


def _settle_decision_point_basis(run_dir: Path, cand_fp: str, rec: dict) -> dict | None:
    """
    Settle `decision_point.basis` of a confirmed / needs_validation record against the patch-and-replay
    report on disk (decision_point_check.py), as _dead_code_on_disk does for a `dead_code` rejection:

    - an agreeing report (same candidate, same decision point, the patch at that location, status
      `checked`) raises the basis to `checked` and is cited in the record's evidence;
    - a stated `checked` without one is lowered to `located`.

    Returns the fields for the units' attempt entry, or None for a record with no basis at all.
    Recorded and reported only: no unit status and no severity depends on it.
    """
    dp = rec["decision_point"]
    stated = dp.get("basis")
    agrees = decision_point_check.agreeing_report(run_dir, cand_fp, rec["fingerprint"], dp)
    basis = stated
    fields: dict[str, Any] = {}
    if agrees is not None:
        basis = "checked"
        fields["decision_point_basis_source"] = "patch_replay"
        fields.update(agrees["flags"])
        cited = {"phase": "verifier", "tool_output": agrees["tool_output"], "description": agrees["description"]}
        if all(e.get("tool_output") != cited["tool_output"] for e in rec["evidence"]):
            rec["evidence"].append(cited)
    elif stated == "checked":
        basis = "located"
        fields["decision_point_basis_lowered"] = decision_point_check.disagreement(
            run_dir, cand_fp, rec["fingerprint"], dp
        )
    if basis is None:
        return None
    dp["basis"] = basis
    if basis != stated:
        fields["decision_point_basis_stated"] = stated or UNSTATED_BASIS
    return {"decision_point_basis": basis, **fields}


@ledger_locked
def cmd_ingest_verifier(
    result_path: Path,
    replay_reports: list[Path] | None = None,
    harness_meta_path: Path | None = None,
) -> dict:
    """
    Validate and ingest a crash_verifier subagent result, promoting scratch artifacts/crashes,
    mechanically verifying confirmed reproducers against parent replay reports, updating
    findings.json and candidates.json, and transitioning coverage-ledger.json units.
    """
    run_dir = Path.cwd().resolve()
    res = load_agent_result_json(result_path)
    errs = validate_agent_result(res)
    if errs:
        raise LedgerError("invalid crash_verifier result:\n  " + "\n  ".join(errs[:25]))
    if res.get("role") != "crash_verifier":
        raise LedgerError(f"expected role='crash_verifier', got {res.get('role')!r}")

    units, candidates, findings = load_all_state()
    aid = res["agent_id"]
    cand_fp = res["candidate_fingerprint"]
    if cand_fp not in candidates:
        raise LedgerError(f"unknown candidate_fingerprint: {cand_fp}")
    cand = candidates[cand_fp]
    mm = ModuleMap.load(run_dir)
    module = _candidate_harness_module(mm, cand)

    # A reopened candidate: this verdict supersedes the rejected record(s) it was reopened from. They
    # leave findings.json here and come back as `prior_verdicts` of the new record (see below).
    reopening = _open_reopening(cand)
    superseded: list[dict] = []
    for old_fp in (reopening or {}).get("rejected_fingerprints") or []:
        if (findings.get(old_fp) or {}).get("verdict") == "rejected":
            superseded.append(findings.pop(old_fp))
    rejection_sources: dict[str, str | None] = {}

    replayed = _collect_reproducible_artifacts(
        run_dir,
        list(replay_reports or []),
        list(cand.get("tool_outputs") or []),
    )
    placer = _FailurePlacer(mm, module, run_dir)
    own_inputs = _candidate_input_shas(run_dir, cand, replayed)
    uncompared: list[str] = []

    meta_file = harness_meta_path or (run_dir / "workspace" / "harnesses" / f"harness_{module}.json")
    harness_exhausted = False
    if meta_file and meta_file.is_file():
        try:
            hmeta = load_json_strict(meta_file)
            harness_exhausted = int(hmeta.get("repair_attempts", 0)) >= int(hmeta.get("max_repair_attempts", 2))
        except ArtifactError:
            harness_exhausted = False

    records = [copy.deepcopy(res["record"])] + [copy.deepcopy(r) for r in (res.get("additional_records") or [])]
    resolved_fps: list[str] = []

    for rec in records:
        fp = rec["fingerprint"]
        if fp not in resolved_fps:
            resolved_fps.append(fp)

        # Promote any verifier evidence files residing in agents/<aid>/scratch/
        for ev in rec.get("evidence", []):
            tout = ev.get("tool_output")
            if isinstance(tout, str) and tout.replace("\\", "/").startswith(f"agents/{aid}/scratch/"):
                prom_ev = promote_file(run_dir, aid, tout, kind="artifact")
                ev["tool_output"] = str(prom_ev["dest"])

        verdict = rec["verdict"]
        primary_ev_out = rec["evidence"][0]["tool_output"] if rec.get("evidence") else None
        rec.pop("prior_verdicts", None)  # written by this command only, never taken from a verifier
        rec.pop("conflicts_with", None)  # likewise (_reconcile_sink_conflicts)
        dp_attempt: dict | None = None
        if verdict in ("confirmed", "needs_validation") and isinstance(rec.get("decision_point"), dict):
            fields = _settle_decision_point_basis(run_dir, cand_fp, rec)
            if fields is not None:
                dp_attempt = {
                    "phase": "verifier",
                    "agent_id": aid,
                    "decision": verdict,
                    **fields,
                    "result_fingerprints": [fp],
                }

        if verdict == "confirmed":
            split_off = rec is not records[0]  # an additional record: another defect than the candidate's
            accepted = _accepted_failures(cand, candidates, rec, placer, split_off)
            for rep in rec["reproducers"]:
                inp = rep["input"].replace("\\", "/")
                if inp.startswith(f"agents/{aid}/scratch/"):
                    prom_crash = promote_file(run_dir, aid, inp, kind="crash", module=module)
                    rep["input"] = str(prom_crash["dest"])
                    rep["sha256"] = str(prom_crash["sha256"])
                    rep["size_bytes"] = int(prom_crash["size_bytes"])
                if rep["sha256"] not in replayed:
                    raise LedgerError(
                        f"confirmed finding {fp} requires a parent-verified reproducible crash report "
                        f"matching sha256 {rep['sha256']}"
                    )
                # The replay must have failed on this record's defect, not on any failure.
                outcome, seen = _judge_reproducer(replayed[rep["sha256"]], accepted, placer)
                if outcome == "mismatch":
                    raise LedgerError(_other_failure_refusal(fp, rep["sha256"], cand, rec, seen, candidates, split_off))
                if outcome == "uncompared":
                    if split_off:
                        wanted = "this additional record's own failure: " + _failure_text(
                            fp, rec.get("location") or {}, rec.get("property") or {}
                        )
                        why = "Such a replay does not count for an additional record."
                    else:
                        wanted = "the candidate's failure: " + _failure_text(
                            cand_fp, cand.get("location") or {}, cand.get("property") or {}
                        )
                        why = (
                            "Such a replay counts only for an input recorded on the candidate before verification, "
                            "and this one is not."
                        )
                    if split_off or rep["sha256"] not in own_inputs:
                        raise LedgerError(
                            f"confirmed finding {fp}: the parent's replay of reproducer sha256 {rep['sha256']} failed, "
                            f"but {seen.get('what')} (report {seen.get('report')}), so it cannot be compared with "
                            f"{wanted}. {why} List a reproducer whose parent replay reports that failure"
                            + ("" if split_off else ", or one recorded on the candidate")
                            + ", and cite this input in record.evidence."
                        )
                    # Counted, and said: the finding states that the parent could not compare the failure.
                    report = str(seen.get("report") or "")
                    note = {
                        "phase": "fuzz",
                        "tool_output": report if is_safe_relative_path(report) else rec["evidence"][0]["tool_output"],
                        "description": (
                            f"{IDENTITY_NOT_COMPARED} the parent's replay of {rep['input']} (sha256 "
                            f"{rep['sha256']}) failed, but {seen.get('what')} (report {report}). It is not shown to "
                            f"be {wanted}. It counts because the input was recorded on the candidate before "
                            "verification."
                        ),
                    }
                    if note not in rec["evidence"]:
                        rec["evidence"].append(note)
                    if rep["sha256"] not in uncompared:
                        uncompared.append(rep["sha256"])

            fix_patch = rec["remediation"].get("fix_patch")
            if isinstance(fix_patch, str) and fix_patch.replace("\\", "/").startswith(f"agents/{aid}/scratch/"):
                prom_fix = promote_file(run_dir, aid, fix_patch, kind="artifact")
                rec["remediation"]["fix_patch"] = str(prom_fix["dest"])

            # Expand linked_units to all active or deferred units of the confirmed-buggy function so it is excluded from WP
            fn_units = [
                u
                for u in units_for_function(units, rec["location"]["file"], rec["location"]["function"])
                if u["status"] not in ("out_of_scope", "not_applicable")
            ]
            for u in fn_units:
                if u["coverage_id"] not in rec["linked_units"]:
                    rec["linked_units"].append(u["coverage_id"])

            for cid in rec["linked_units"]:
                if cid not in units:
                    raise LedgerError(f"confirmed record {fp} references unknown unit {cid}")
                u = units[cid]
                if cand_fp != fp and cand_fp in u["result_fingerprints"]:
                    u["result_fingerprints"].remove(cand_fp)
                add_evidence(
                    u,
                    "verifier",
                    aid,
                    "confirmed",
                    False,
                    primary_ev_out,
                    f"Crash verifier confirmed {fp} ({rec['severity']}).",
                )
                if dp_attempt is not None and dp_attempt not in u["attempts"]:
                    u["attempts"].append(dp_attempt)
                mark_candidate(u, fp)

        elif verdict == "needs_validation":
            for cid in rec["linked_units"]:
                if cid not in units:
                    raise LedgerError(f"needs_validation record {fp} references unknown unit {cid}")
                u = units[cid]
                if cand_fp != fp and cand_fp in u["result_fingerprints"]:
                    u["result_fingerprints"].remove(cand_fp)
                add_evidence(
                    u,
                    "verifier",
                    aid,
                    "needs_validation",
                    False,
                    primary_ev_out,
                    f"Crash verifier classified {fp} as needs_validation.",
                )
                if dp_attempt is not None and dp_attempt not in u["attempts"]:
                    u["attempts"].append(dp_attempt)
                mark_candidate(u, fp)

        elif verdict == "rejected":
            rej_class = rec["rejection_class"]
            # Evidence basis of the rejection (record and report only: no unit status depends on it).
            stated_basis = rec.get("refutation_basis") or UNSTATED_BASIS
            basis = stated_basis
            basis_source: str | None = None
            if rej_class == "dead_code" and basis != "checked":
                agrees = _dead_code_on_disk(run_dir, module, rec["location"])
                if agrees is not None:
                    basis = "checked"
                    basis_source = agrees["source"]
                    rec["refutation_basis"] = basis
                    cited = {k: agrees[k] for k in ("phase", "tool_output", "description")}
                    if all(e.get("tool_output") != cited["tool_output"] for e in rec["evidence"]):
                        rec["evidence"].append(cited)
            rejection_sources[fp] = basis_source
            affected_cids = set(rec["linked_units"]) | set(cand.get("linked_units") or [])
            for cid in sorted(affected_cids):
                if cid not in units:
                    raise LedgerError(f"rejected record {fp} references unknown unit {cid}")
                u = units[cid]
                for old_fp in (cand_fp, fp):
                    if old_fp in u["result_fingerprints"]:
                        u["result_fingerprints"].remove(old_fp)
                attempt_entry = {
                    "phase": "verifier",
                    "agent_id": aid,
                    "decision": "rejected",
                    "rejection_class": rej_class,
                    "refutation_basis": basis,
                    "reason": rec["reason"],
                    "result_fingerprints": [fp],
                }
                if basis != stated_basis:
                    attempt_entry["refutation_basis_stated"] = stated_basis
                    attempt_entry["refutation_basis_source"] = basis_source
                if attempt_entry not in u["attempts"]:
                    u["attempts"].append(attempt_entry)
                add_evidence(
                    u,
                    "verifier",
                    aid,
                    f"rejected:{rej_class}",
                    False,
                    primary_ev_out,
                    f"Rejected ({rej_class}, basis {basis}): {rec['reason'][:140]}",
                )
                if not u["result_fingerprints"] and u["status"] == "candidate":
                    if rej_class == "harness_induced" and not harness_exhausted:
                        u["status"] = "covered" if any(e.get("discharging") for e in u["evidence"]) else "planned"
                        u["agent_id"] = None
                        u["unresolved"] = []
                    elif rej_class == "harness_induced" and harness_exhausted:
                        u["status"] = "blocked"
                        u["unresolved"] = sorted(set(u["unresolved"] + [f"harness_repair_exhausted: {rec['reason']}"]))
                        u["agent_id"] = None
                    else:
                        has_discharging = any(e.get("discharging") for e in u["evidence"])
                        u["status"] = "covered" if has_discharging else "blocked"
                        u["agent_id"] = None
                        if has_discharging:
                            u["unresolved"] = []
                        else:
                            u["unresolved"] = [
                                f"candidate_rejected ({rej_class}): {rec.get('reason') or 'candidate disproved'}"
                            ]
                elif u["status"] in NO_EVIDENCE_STATES:
                    # Its deferral reason no longer explains a blocked unit: the rejection comes first.
                    u["status"] = "blocked"
                    reason = f"candidate_rejected ({rej_class}): {rec.get('reason') or 'candidate disproved'}"
                    u["unresolved"] = list(dict.fromkeys([reason, *(u.get("unresolved") or [])]))

        if fp in findings:
            _merge_finding_record(findings[fp], rec)
        else:
            existing_sink = _find_matching_sink_finding(findings, rec, run_dir=run_dir)
            if existing_sink is not None:
                canon_fp = existing_sink["fingerprint"]
                _merge_finding_record(existing_sink, rec)
                if fp in resolved_fps:
                    resolved_fps = [canon_fp if x == fp else x for x in resolved_fps]
                    resolved_fps = list(dict.fromkeys(resolved_fps))
                for cid in rec.get("linked_units") or []:
                    if cid in units:
                        u = units[cid]
                        if fp != canon_fp and fp in u["result_fingerprints"]:
                            u["result_fingerprints"].remove(fp)
                        if u["status"] == "candidate" and canon_fp not in u["result_fingerprints"]:
                            u["result_fingerprints"].append(canon_fp)
                if not res.get("refingerprint_reason") and not cand.get("refingerprint_reason"):
                    cand["refingerprint_reason"] = (
                        f"Merged duplicate sink finding {fp} into canonical finding {canon_fp}."
                    )
            else:
                findings[fp] = rec

    if reopening is not None:
        # The history stays in findings.json: the superseded rejection(s), oldest first, on the record
        # that now answers for the candidate.
        target = findings[resolved_fps[0]]
        history = list(target.get("prior_verdicts") or [])
        for old in superseded:
            for prior in [*(old.get("prior_verdicts") or []), _prior_verdict(old, reopening)]:
                if all((h["fingerprint"], h["reason"]) != (prior["fingerprint"], prior["reason"]) for h in history):
                    history.append(prior)
        if history:
            target["prior_verdicts"] = history
        for old in superseded:
            old_fp = old["fingerprint"]
            if old_fp in findings:
                continue
            # Another candidate merged into the superseded record follows it to the new one.
            for other in candidates.values():
                other_fps = other.get("resolved_fingerprints") or [other["fingerprint"]]
                if other is cand or other.get("status") != "verified" or old_fp not in other_fps:
                    continue
                other["resolved_fingerprints"] = list(
                    dict.fromkeys(resolved_fps[0] if x == old_fp else x for x in other_fps)
                )
                if not other.get("refingerprint_reason"):
                    other["refingerprint_reason"] = (
                        f"Rejected finding {old_fp} was superseded by {resolved_fps[0]} "
                        f"after candidate {cand_fp} was reopened."
                    )
        reopening["resolved"] = {
            "at": utc_now(),
            "decision": res["decision"],
            "resolved_fingerprints": list(resolved_fps),
        }

    cand["status"] = "verified"
    cand["resolved_fingerprints"] = resolved_fps
    if res.get("refingerprint_reason"):
        cand["refingerprint_reason"] = res["refingerprint_reason"]

    # What a later tool signal needs to know about this rejection (tool_evidence_on_verified_candidate).
    cand.pop("last_rejection", None)
    resolved_recs = [findings[x] for x in resolved_fps]
    if all(r["verdict"] == "rejected" for r in resolved_recs):
        harness = _harness_state(module)
        last: dict[str, Any] = {
            "at": utc_now(),
            "rejection_class": resolved_recs[0]["rejection_class"],
            "refutation_basis": resolved_recs[0].get("refutation_basis") or UNSTATED_BASIS,
            "harness_sha256": harness["sha256"],
            "repair_attempts": harness["repair_attempts"],
        }
        source = rejection_sources.get(records[0]["fingerprint"])
        if source:
            last["refutation_basis_source"] = source
        cand["last_rejection"] = last

    # Opposite verdicts at one sink (this verdict against an earlier one, either way round).
    conflicts = _reconcile_sink_conflicts(units, candidates, findings, run_dir, resolved_fps)

    commit(units, candidates, findings, run_dir=run_dir)
    return {
        "candidate_fingerprint": cand_fp,
        "decision": res["decision"],
        "resolved_fingerprints": resolved_fps,
        "harness_exhausted": harness_exhausted,
        # Reproducers counted although the parent's replay named no failure to compare (see the record's evidence).
        **({"reproducers_not_compared": uncompared} if uncompared else {}),
        **({"superseded_rejections": [o["fingerprint"] for o in superseded]} if superseded else {}),
        **({"sink_conflicts": conflicts} if conflicts else {}),
    }


# ---------------------------------------------------------------- transition


def _apply_transition(
    units: dict[str, dict],
    cid: str,
    status: str,
    agent_id: str | None = None,
    reason: str | None = None,
    expected: list[str] | None = None,
) -> dict:
    if status not in ALLOWED_MANUAL_STATUSES:
        raise LedgerError(
            f"cannot manually transition to {status!r}; allowed manual statuses: {sorted(ALLOWED_MANUAL_STATUSES)}"
        )
    if cid not in units:
        raise LedgerError(f"unknown coverage id {cid}")
    u = units[cid]
    if expected and u["status"] not in expected:
        raise LedgerError(
            f"{cid} is {u['status']!r}, expected one of {sorted(expected)}; transition to {status!r} refused"
        )
    if status in ("in_progress",):
        if not agent_id:
            raise LedgerError("in_progress requires --agent-id")
        u["agent_id"] = agent_id
        u["unresolved"] = []
    elif status in NO_TOUCH:
        if u["evidence"]:
            raise LedgerError(f"{cid} carries evidence; use 'blocked' with a reason instead of hiding it in {status}")
        if not reason:
            raise LedgerError(f"{status} requires --reason")
        u["agent_id"] = None
        u["unresolved"] = [reason]
    elif status == "blocked":
        if not reason:
            raise LedgerError("blocked requires --reason")
        u["unresolved"] = sorted(set(u["unresolved"] + [reason]))
    elif status == "planned":
        u["agent_id"] = None
        u["unresolved"] = []
    u["status"] = status
    return u


@ledger_locked
def cmd_transition(
    cid: str,
    status: str,
    agent_id: str | None,
    reason: str | None,
    expected: list[str] | None = None,
) -> dict:
    """
    Move one unit to `status`. With `expected`, this is a compare-and-set: the transition is
    refused unless the unit is currently in one of those statuses (a scheduler preparing a
    prover must never overwrite a unit that an ingest just marked `candidate`).
    """
    units, candidates = load_state()
    u = _apply_transition(units, cid, status, agent_id, reason, expected)
    commit(units, candidates)
    return u


@ledger_locked
def cmd_transition_many(items: list[dict]) -> list[dict]:
    """
    Apply a batch of unit status transitions atomically in one load + validate + commit cycle.
    Each item is `{"id": cid, "status": status, "agent_id": ..., "reason": ..., "expected": ...}`.
    If any transition fails, no change is committed.
    """
    if not items:
        return []
    units, candidates = load_state()
    updated: list[dict] = []
    for item in items:
        cid = item.get("id") or item.get("coverage_id")
        status = item.get("status")
        if not cid or not status:
            raise LedgerError("transition_many item requires 'id' and 'status'")
        updated.append(
            _apply_transition(
                units,
                str(cid),
                str(status),
                item.get("agent_id"),
                item.get("reason"),
                item.get("expected"),
            )
        )
    commit(units, candidates)
    return updated


MEMORY_REFUSAL_REASON = "insufficient_memory"


def _is_memory_refused_evidence(ev: object) -> bool:
    """Whether `ev` is a non-discharging `wp_analysis_error` evidence entry caused by `insufficient_memory`."""
    if not isinstance(ev, dict):
        return False
    if ev.get("phase") != "wp" or ev.get("result") != "wp_analysis_error":
        return False
    if ev.get("discharging"):
        return False
    details = ev.get("details")
    reason = str(details.get("reason") or "") if isinstance(details, dict) else ""
    summary = str(ev.get("summary") or "")
    return MEMORY_REFUSAL_REASON in reason or MEMORY_REFUSAL_REASON in summary


@ledger_locked
def clear_memory_refused_evidence(coverage_ids: Iterable[str] | None = None) -> dict:
    """
    Prune non-discharging `wp_analysis_error` evidence entries caused by `insufficient_memory`
    from the named units (or all units when `coverage_ids` is None). Never removes discharging
    verdicts, non-memory `wp_analysis_error` entries, or the sole evidence of a `blocked` or
    `candidate` unit (preserving coverage-ledger invariants). Idempotent.
    """
    units, candidates = load_state()
    if coverage_ids is None:
        target_ids = sorted(units)
    else:
        target_ids = list(dict.fromkeys(str(cid) for cid in coverage_ids if str(cid) in units))
    removed_total = 0
    cleaned_units: list[str] = []
    skipped_sole: list[str] = []
    changed = False
    for cid in target_ids:
        u = units[cid]
        ev_list = u.get("evidence") or []
        kept = [e for e in ev_list if not _is_memory_refused_evidence(e)]
        removed = len(ev_list) - len(kept)
        if removed <= 0:
            continue
        if u.get("status") in ("blocked", "candidate") and not kept:
            skipped_sole.append(cid)
            continue
        u["evidence"] = kept
        removed_total += removed
        cleaned_units.append(cid)
        changed = True
    if changed:
        commit(units, candidates)
    return {
        "ok": True,
        "removed": removed_total,
        "units": cleaned_units,
        **({"skipped_sole_evidence": skipped_sole} if skipped_sole else {}),
    }


@ledger_locked
def cmd_close_remaining(reason: str) -> dict:
    """
    Close all remaining 'planned' or 'in_progress' units at the end of a bounded campaign:
    - Units that already carry non-discharging evidence (e.g. fuzz_clean, eva_unknown)
      transition to 'blocked' with `reason` appended to `unresolved` (preserving evidence).
    - Units with no evidence transition to 'deferred' with `unresolved = [reason]`.
    """
    if not (reason or "").strip():
        raise LedgerError("close-remaining requires a non-empty --reason")
    clean_reason = reason.strip()
    units, candidates = load_state()
    to_blocked = 0
    to_deferred = 0
    for u in units.values():
        if u["status"] in ("planned", "in_progress"):
            u["agent_id"] = None
            if u["evidence"]:
                u["status"] = "blocked"
                u["unresolved"] = sorted(set(u["unresolved"] + [clean_reason]))
                to_blocked += 1
            else:
                u["status"] = "deferred"
                u["unresolved"] = [clean_reason]
                to_deferred += 1
    commit(units, candidates)
    return {
        "transitioned_to_blocked": to_blocked,
        "transitioned_to_deferred": to_deferred,
    }


# D2, D18: a dynamic reach gap holds back the planned units of its module from WP. Such a unit is `blocked`,
# with this reason and a `reach_gated` evidence entry (non-discharging). When the gap is gone it returns to
# `planned`, unless another reason still blocks it.
DYNAMIC_GAP_REASON = "dynamic_reach_gap: "
REACH_GATED_RESULT = "reach_gated"
REACH_GATE_TOOL_OUTPUT = "workspace/reports/harness_reach_dynamic.json"


def _is_reach_gated(evidence: dict) -> bool:
    return evidence.get("result") == REACH_GATED_RESULT


@ledger_locked
def cmd_gate_reach(run_dir: Path = Path(".")) -> dict:
    """
    Hold the planned units of each dynamically gated module out of WP, and release them once the gap is gone.

    For each module of `phase0_gates.dynamic_gaps`: every `planned` unit in its scope becomes `blocked`, with
    the reason `dynamic_reach_gap: <entry points>` and `reach_gated` evidence; a unit already blocked by that
    reason has both refreshed. Every other unit is left as it is. A `blocked` unit whose dynamic reason is
    not among the current gaps loses that reason, and returns to `planned` only when no reason is left (a
    unit blocked for another reason stays blocked). Its `reach_gated` evidence goes too, unless the unit would
    stay blocked with no other evidence: `blocked` needs partial evidence.
    """
    gaps = phase0_gates.dynamic_gaps(Path(run_dir))
    units, candidates = load_state()
    gated_cids: set[str] = set()
    blocked = 0
    if gaps:
        mm = ModuleMap.load(run_dir)
        for module, entry_points in gaps.items():
            reason = DYNAMIC_GAP_REASON + ", ".join(entry_points)
            for u in _module_units(units, *_report_scope(mm, module)):
                others = [r for r in u["unresolved"] if not r.startswith(DYNAMIC_GAP_REASON)]
                has_dynamic = len(others) != len(u["unresolved"])
                if not (u["status"] == "planned" or (u["status"] == "blocked" and has_dynamic)):
                    continue
                u["status"] = "blocked"
                u["unresolved"] = sorted(set(others + [reason]))
                u["evidence"] = [e for e in u["evidence"] if not _is_reach_gated(e)]
                add_evidence(
                    u,
                    "fuzz",
                    "harness_reach.py",
                    REACH_GATED_RESULT,
                    False,
                    REACH_GATE_TOOL_OUTPUT,
                    f"Dynamic reach gate: {module} never executed {', '.join(entry_points)} in its corpus; "
                    "the unit waits for the gap to close (not a proof).",
                )
                gated_cids.add(u["coverage_id"])
                blocked += 1
    reopened = 0
    for cid, u in units.items():
        if cid in gated_cids or u["status"] != "blocked":
            continue
        if not any(r.startswith(DYNAMIC_GAP_REASON) for r in u["unresolved"]):
            continue
        others = [r for r in u["unresolved"] if not r.startswith(DYNAMIC_GAP_REASON)]
        kept = [e for e in u["evidence"] if not _is_reach_gated(e)]
        if others:
            u["unresolved"] = others
            if kept:
                u["evidence"] = kept
        else:
            u["status"] = "planned"
            u["agent_id"] = None
            u["unresolved"] = []
            u["evidence"] = kept
        reopened += 1
    commit(units, candidates)
    return {"gated_modules": gaps, "blocked": blocked, "reopened": reopened}


def cmd_scaffold_verifier(
    cand_fp: str,
    decision: str,
    agent_id: str,
    file_override: str | None = None,
    fn_override: str | None = None,
    line_override: int | None = None,
    severity: str = "high",
    out_path: Path | None = None,
) -> dict:
    """
    Generate a schema-valid crash_verifier result skeleton from `candidates.json`
    and its referenced fuzz/Eva tool reports so verifiers do not hand-craft 20-field JSONs.
    """
    units, candidates = load_state()
    if cand_fp not in candidates:
        raise LedgerError(f"unknown candidate_fingerprint: {cand_fp}")
    cand = candidates[cand_fp]
    module = _candidate_harness_module(ModuleMap.load("."), cand)
    loc = cand.get("location") or {}
    prop = cand.get("property") or {}

    loc_file = normalize_file(file_override or loc.get("file") or "unknown.c")
    loc_fn = (fn_override or loc.get("function") or "unknown_function").strip()
    loc_line = int(line_override if line_override is not None else (loc.get("line") or 1))
    if loc_line < 1:
        loc_line = 1

    p_kind = prop.get("kind") or "mem_access"
    p_pred = prop.get("predicate") or p_kind

    if loc_file != normalize_file(loc.get("file") or "") or loc_fn != (loc.get("function") or ""):
        rec_fp = make_fingerprint(loc_file, loc_fn, p_kind, p_pred)
        refp_reason: str | None = (
            f"Resolved candidate location {loc.get('file')}#{loc.get('function')} "
            f"to {loc_file}#{loc_fn} at line {loc_line}."
        )
    else:
        rec_fp = cand_fp
        refp_reason = None

    if decision == "confirmed":
        fn_units = [
            u["coverage_id"]
            for u in units_for_function(units, loc_file, loc_fn)
            if u["status"] not in ("out_of_scope", "not_applicable")
        ]
        linked = fn_units or list(cand.get("linked_units") or [])
    else:
        # The candidate's own units; failing those, the resolved function's units that may carry evidence
        # (a deferred or out-of-scope unit must not, so a rejection never links one). A candidate in a libc
        # stub or harness code with no target function links nothing.
        linked = list(cand.get("linked_units") or []) or [
            u["coverage_id"]
            for u in units_for_function(units, loc_file, loc_fn)
            if u["status"] not in NO_EVIDENCE_STATES
        ]
    tool_outputs = list(cand.get("tool_outputs") or [])
    primary_tool = tool_outputs[0] if tool_outputs else f"workspace/reports/fuzz/{module}.json"
    ev_phase = "eva" if cand.get("origin") == "eva" else "fuzz"

    harness_file = f"workspace/harnesses/harness_{module}.c"
    entry_fn = loc_fn
    hmeta_path = Path("workspace/harnesses") / f"harness_{module}.json"
    if hmeta_path.is_file():
        try:
            hmeta = load_json_strict(hmeta_path)
            harness_file = hmeta.get("harness_file") or harness_file
            entry_fn = hmeta.get("entry_fn") or entry_fn
        except ArtifactError:
            pass

    # The module's own build, as the fuzz report names it (`<out-bin>.e-acsl` for E-ACSL builds).
    try:
        fuzz_report = load_json_optional(Path("workspace/reports/fuzz") / f"{module}.json", {})
    except ArtifactError:
        fuzz_report = {}
    compile_info = fuzz_report.get("compile") if isinstance(fuzz_report, dict) else None
    binary = (compile_info or {}).get("binary") if isinstance(compile_info, dict) else None
    binary = binary or f"workspace/harnesses/fuzz_{module}.e-acsl"
    reproducers: list[dict] = []
    for rep_rel in cand.get("reproducers") or []:
        rep_path = Path(rep_rel)
        sha = "0" * 64
        sz = 0
        if rep_path.is_file():
            raw = rep_path.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            sz = len(raw)
        reproducers.append(
            {
                "input": rep_rel,
                "sha256": sha,
                "size_bytes": sz,
                "command": (
                    f"python3 /opt/framac-pipeline/scripts/run_eacsl_fuzz.py replay --module {module} "
                    f"--inputs {rep_rel} --binary {binary}"
                ),
                "observed_result": f"{p_kind}: {p_pred}",
            }
        )

    base_fields = {
        "verdict": decision,
        "fingerprint": rec_fp,
        "title": f"{p_kind} in {loc_fn} ({loc_file}:{loc_line})",
        "description": f"Runtime or static violation of {p_pred} at {loc_file}:{loc_line} in {loc_fn}.",
        "location": {"file": loc_file, "line": loc_line, "function": loc_fn},
        "property": {"kind": p_kind, "predicate": p_pred},
    }

    # A placeholder at the sink: the verifier moves it to the earliest outside choice that makes the
    # failure inevitable and names who controls it (attacker_input, harness_choice or environment).
    decision_point = {
        "file": loc_file,
        "line": loc_line,
        "function": loc_fn,
        "controlled_by": "attacker_input",
        "description": f"Placeholder: fuzz input bytes reach {loc_fn} unvalidated; name the deciding step.",
        # The weakest basis: `located` once the step is traced in the source; `checked` comes only from
        # a decision_point_check.py report, which ingest-verifier reads itself.
        "basis": "model",
    }

    if decision == "confirmed":
        record = {
            **base_fields,
            "root_cause": f"Unchecked input reaches {loc_file}:{loc_line} in {loc_fn}.",
            "decision_point": decision_point,
            "intended_behavior": f"Validate bounds and preconditions before executing line {loc_line} in {loc_fn}.",
            "trace": [
                {
                    "kind": "entrypoint",
                    "file": loc_file,
                    "line": loc_line,
                    "function": entry_fn,
                    "description": f"Harness invokes {entry_fn}.",
                },
                {
                    "kind": "sink",
                    "file": loc_file,
                    "line": loc_line,
                    "function": loc_fn,
                    "description": f"Violation of {p_pred} at {loc_file}:{loc_line}.",
                },
            ],
            "evidence": [
                {
                    "phase": ev_phase,
                    "tool_output": primary_tool,
                    "description": f"Reproduced {p_kind} failure in {loc_fn}.",
                }
            ],
            "reachability": "untrusted_surface",
            "harness": {
                "file": harness_file,
                "entry_function": entry_fn,
                "contract_respected": True,
                "notes": f"Reproduced via {harness_file}.",
            },
            "reproducers": reproducers,
            "severity": severity,
            "severity_rationale": f"Reproducible {p_kind} reachable from {entry_fn}.",
            "remediation": {
                "summary": f"Enforce bounds check in {loc_fn} before line {loc_line}.",
                "invariant": p_pred,
                "fix_patch": None,
            },
            "linked_units": linked,
            "verifier": {
                "agent_id": agent_id,
                "method": "reproduced_and_source_review",
                "notes": f"Verified reproducibility and root cause at {loc_file}:{loc_line}.",
            },
        }
    elif decision == "needs_validation":
        nv_origin = (
            "eva_invalid_no_witness"
            if cand.get("origin") == "eva"
            else ("fuzz_timeout_or_oom" if p_kind in ("timeout", "oom") else "fault_hypothesis")
        )
        record = {
            **base_fields,
            "origin": nv_origin,
            "claimed_root_cause": f"Potential {p_kind} at {loc_file}:{loc_line} in {loc_fn}.",
            "decision_point": decision_point,
            "trace": [
                {
                    "kind": "sink",
                    "file": loc_file,
                    "line": loc_line,
                    "function": loc_fn,
                    "description": f"Candidate {p_kind} at {loc_file}:{loc_line}.",
                }
            ],
            "evidence": [
                {
                    "phase": ev_phase,
                    "tool_output": primary_tool,
                    "description": f"Tool reported {p_kind} candidate in {loc_fn}.",
                }
            ],
            "reachability": "untrusted_surface",
            "blockers": [f"Requires caller/environment state validation for {loc_fn}."],
            "validation_plan": {"local": f"Replay with full state initialization in {harness_file}."},
            "linked_units": linked,
            "verifier": {
                "agent_id": agent_id,
                "method": "source_review",
                "notes": f"Triaged {p_kind} candidate at {loc_file}:{loc_line}.",
            },
        }
    else:
        record = {
            **base_fields,
            "claimed_root_cause": f"Candidate {p_kind} at {loc_file}:{loc_line}.",
            "evidence": [
                {
                    "phase": ev_phase,
                    "tool_output": primary_tool,
                    "description": f"Tool output for rejected candidate {cand_fp}.",
                }
            ],
            "rejection_class": "harness_induced",
            "reason": f"Candidate in {loc_fn} does not occur under valid entry preconditions.",
            # The weakest basis: the verifier raises it to `located` or `checked` with what it cites.
            "refutation_basis": "model",
            "linked_units": linked,
            "verifier": {
                "agent_id": agent_id,
                "method": "source_review",
                "notes": f"Rejected candidate {cand_fp} after source review.",
            },
        }

    result_obj = {
        "role": "crash_verifier",
        "agent_id": agent_id,
        "candidate_fingerprint": cand_fp,
        "decision": decision,
        "refingerprint_reason": refp_reason,
        "record": record,
    }
    if out_path is not None:
        atomic_write_json(out_path, result_obj)
    return result_obj


_EVA_USE_SPEC_ASSUMPTION_PREFIX = "Eva slice "


def _load_report_cached(tool_output: str | None, report_cache: dict[str, dict | None]) -> dict | None:
    """Safely load a run-relative JSON report at most once per `audit-hypotheses` call."""
    if not tool_output or not is_safe_relative_path(tool_output):
        return None
    if tool_output not in report_cache:
        p = Path(tool_output)
        if not p.is_file():
            report_cache[tool_output] = None
        else:
            try:
                loaded = load_json_strict(p, max_bytes=EVA_REPORT_MAX_BYTES)
                report_cache[tool_output] = loaded if isinstance(loaded, dict) else None
            except ArtifactError:
                report_cache[tool_output] = None
    return report_cache[tool_output]


def _extract_use_spec_from_options(eva_options: object) -> list[str]:
    if not isinstance(eva_options, dict):
        return []
    raw = eva_options.get("use-spec")
    if raw is None:
        raw = eva_options.get("use_spec")
    items: list[str] = []
    if isinstance(raw, str):
        items = [p.strip() for p in raw.split(",") if p.strip()]
    elif isinstance(raw, list):
        for entry in raw:
            if isinstance(entry, str):
                items.extend(p.strip() for p in entry.split(",") if p.strip())
    return sorted(set(items))


def _clean_digests_map(raw: object) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {
        str(k).strip(): str(v).strip()
        for k, v in raw.items()
        if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip() and v.strip() != "missing"
    }


def _unit_wp_audit(unit_obj: dict, report_cache: dict[str, dict | None]) -> dict:
    """
    Cross-session WP provenance of a WP-discharged unit: `{wp_models, machdep, header_digests,
    requires_clauses}`. Reads `bookkeeping.wp_audit` first, falling back to the latest discharging
    WP evidence entry's `details.limits` and on-disk report JSON for ledgers written before `wp_audit`.
    """
    bk = (unit_obj.get("bookkeeping") or {}).get("wp_audit")
    audit: dict[str, Any] = dict(bk) if isinstance(bk, dict) else {}
    wp_evs = [
        e
        for e in (unit_obj.get("evidence") or [])
        if isinstance(e, dict) and e.get("phase") == "wp" and e.get("discharging")
    ]
    latest_ev = wp_evs[-1] if wp_evs else None
    if latest_ev is not None:
        limits = (latest_ev.get("details") or {}).get("limits")
        if (
            "requires_clauses" not in audit
            and isinstance(limits, dict)
            and isinstance(limits.get("requires_clauses"), list)
        ):
            audit["requires_clauses"] = [
                str(c).strip()
                for c in limits["requires_clauses"]
                if isinstance(c, str) and str(c).strip() and not is_trivial_predicate(str(c))
            ]
        tool_out = str(audit.get("tool_output") or latest_ev.get("tool_output") or "")
        need_report = (
            "wp_models" not in audit
            or "machdep" not in audit
            or "header_digests" not in audit
            or "requires_clauses" not in audit
        )
        if need_report and tool_out:
            rep = _load_report_cached(tool_out, report_cache)
            if isinstance(rep, dict):
                if "wp_models" not in audit:
                    audit["wp_models"] = wp_report_models(rep)
                if "machdep" not in audit and isinstance(rep.get("machdep"), str) and rep["machdep"].strip():
                    audit["machdep"] = rep["machdep"].strip()
                if "header_digests" not in audit:
                    hd = _clean_digests_map(rep.get("header_digests"))
                    if hd:
                        audit["header_digests"] = hd
                if "requires_clauses" not in audit:
                    raw_rep_limits = rep.get("limits")
                    rep_limits = raw_rep_limits if isinstance(raw_rep_limits, dict) else {}
                    raw_reqs = (
                        rep_limits.get("requires_clauses")
                        if "requires_clauses" in rep_limits
                        else rep.get("requires_clauses")
                    )
                    if isinstance(raw_reqs, list):
                        audit["requires_clauses"] = [
                            str(c).strip()
                            for c in raw_reqs
                            if isinstance(c, str) and str(c).strip() and not is_trivial_predicate(str(c))
                        ]
    return audit


def _unit_eva_audit(unit_obj: dict, module: str, report_cache: dict[str, dict | None]) -> dict:
    """Per-module Eva provenance (`machdep`, `header_digests`, `use_spec`) with on-disk report fallback."""
    bk = ((unit_obj.get("bookkeeping") or {}).get("eva_audit") or {}).get(module)
    if isinstance(bk, dict):
        return dict(bk)
    eva_evs = [
        e
        for e in (unit_obj.get("evidence") or [])
        if isinstance(e, dict) and e.get("phase") == "eva" and e.get("discharging") and e.get("tool_output")
    ]
    for ev in reversed(eva_evs):
        rep = _load_report_cached(str(ev["tool_output"]), report_cache)
        if not isinstance(rep, dict):
            continue
        rep_mod = str(rep.get("module") or Path(str(ev["tool_output"])).stem)
        if rep_mod != module:
            continue
        out: dict[str, Any] = {"tool_output": str(ev["tool_output"])}
        if isinstance(rep.get("machdep"), str) and rep["machdep"].strip():
            out["machdep"] = rep["machdep"].strip()
        hd = _clean_digests_map(rep.get("header_digests"))
        if hd:
            out["header_digests"] = hd
        use_spec = _extract_use_spec_from_options(rep.get("eva_options"))
        if use_spec:
            out["use_spec"] = use_spec
        return out
    return {}


def _wp_base_models(models: object) -> list[str]:
    """Canonical base WP memory model names (`typed` / `bytes`), defaulting to `['typed']` when omitted."""
    if not isinstance(models, list) or not models:
        return ["typed"]
    bases = {"bytes" if "bytes" in wp_model_parts(m) else "typed" for m in models if isinstance(m, str) and m.strip()}
    return sorted(bases) or ["typed"]


def _cross_session_mismatches(caller_audit: dict, callee_audit: dict, *, check_wp_model: bool = True) -> list[str]:
    """
    Detect cross-session verification drift across a call edge:
    - incompatible WP base memory models (`bytes` vs `typed`),
    - differing `machdep` architectures when both sessions record one,
    - differing SHA-256 digests on any overlapping included header.
    """
    reasons: list[str] = []
    if check_wp_model:
        b1 = _wp_base_models(caller_audit.get("wp_models"))
        b2 = _wp_base_models(callee_audit.get("wp_models"))
        if b1 != b2:
            reasons.append(f"wp_model differs ({'+'.join(b1)} vs {'+'.join(b2)})")
    md1 = str(caller_audit.get("machdep") or "").strip()
    md2 = str(callee_audit.get("machdep") or "").strip()
    if md1 and md2 and md1 != md2:
        reasons.append(f"machdep differs ({md1} vs {md2})")
    h1 = _clean_digests_map(caller_audit.get("header_digests"))
    h2 = _clean_digests_map(callee_audit.get("header_digests"))
    for hdr in sorted(set(h1) & set(h2)):
        if h1[hdr] != h2[hdr]:
            reasons.append(f"header '{hdr}' digest differs")
    return reasons


def _is_wp_hyp_assumption(assumption: dict) -> bool:
    kind = assumption.get("kind")
    if kind == "valid_under_hyp":
        return True
    if kind == "callee_contract_hypothesis":
        return not str(assumption.get("description") or "").startswith(_EVA_USE_SPEC_ASSUMPTION_PREFIX)
    return False


def _is_eva_use_spec_assumption(assumption: dict) -> bool:
    return assumption.get("kind") == "callee_contract_hypothesis" and str(
        assumption.get("description") or ""
    ).startswith(_EVA_USE_SPEC_ASSUMPTION_PREFIX)


@ledger_locked
def cmd_audit_hypotheses(dag_path: Path = Path("workspace/reports/callgraph_dag.json")) -> dict:
    """
    Audit cross-session proof hypotheses and soundness consistency against the call graph:
    1. WP -> callee (`callee_contract_hypothesis`): resolve `valid_under_hyp` transitively, keeping
       callers conditional whenever a callee is unproven OR proved under an incompatible session
       (`wp_model` base, `machdep`, or overlapping `header_digests` drift).
    2. Reverse-DAG + indirect-call `caller_requires_unverified`: flag every WP-covered unit whose
       contract carries non-trivial `requires_clauses` when any internal caller is not WP-covered
       (or has `machdep`/header drift), or when the function is an external entry / open-indirect
       target; clear the assumption automatically once all callers are WP-verified.
    3. Eva `-eva-use-spec` audit: flag Eva-covered callers reaching a `-eva-use-spec` callee whose
       contract is not WP-proven (or drifted on `machdep`/headers).
    """
    units, candidates = load_state()
    dag = load_json_optional(dag_path, {}) if dag_path else {}
    dag_fns = dag.get("functions", {}) if isinstance(dag, dict) else {}
    dag_fns = dag_fns if isinstance(dag_fns, dict) else {}

    def _ref(key: str) -> tuple[str, str]:
        """(file, name) of a DAG key: its record's, else the key itself (`file#name` or a plain name)."""
        fmeta = dag_fns.get(key)
        file_part, sep, name_part = str(key).partition("#")
        if isinstance(fmeta, dict) and fmeta.get("name"):
            return normalize_file(fmeta.get("file") or (file_part if sep else "")), str(fmeta["name"])
        return (normalize_file(file_part), name_part) if sep else ("", str(key))

    # A DAG key is the plain name, or `file#name` when the name collides: callees and callers are
    # resolved to (file, name) through their own records, never matched by name alone.
    callees_by_key: dict[tuple[str, str], list[tuple[str, str]]] = {}
    callees_by_name: dict[str, list[tuple[str, str]]] = {}
    callers_by_key: dict[tuple[str, str], set[tuple[str, str]]] = {}
    callers_by_name: dict[str, set[tuple[str, str]]] = {}
    entry_refs: set[tuple[str, str]] = set()
    address_taken_refs: set[tuple[str, str]] = set()
    has_open_indirect = False

    for section_key in ("modules", "submodules"):
        section = dag.get(section_key) if isinstance(dag, dict) else None
        if isinstance(section, dict):
            for mod_meta in section.values():
                if not isinstance(mod_meta, dict):
                    continue
                for ep in mod_meta.get("candidate_entry_points") or []:
                    if isinstance(ep, str) and ep:
                        entry_refs.add(_ref(ep))

    if isinstance(dag, dict) and isinstance(dag.get("global_variables"), dict):
        for gmeta in dag["global_variables"].values():
            if not isinstance(gmeta, dict):
                continue
            for fn_key in gmeta.get("init_functions") or []:
                if isinstance(fn_key, str) and fn_key:
                    address_taken_refs.add(_ref(fn_key))

    for key, fmeta in dag_fns.items():
        if not isinstance(fmeta, dict):
            continue
        fn_file, fn_name = _ref(key)
        fn_ref = (fn_file, fn_name)
        raw_callees = fmeta.get("internal_callees") or fmeta.get("direct_callees") or fmeta.get("callees") or []
        raw_indirect = fmeta.get("indirect_callees") or []
        refs = [_ref(c) for c in raw_callees if isinstance(c, str) and c and c != key]
        clean_callees = [r for r in refs if r != fn_ref]
        if fn_file and fn_name:
            callees_by_key[fn_ref] = clean_callees
        if fn_name and fn_name not in callees_by_name:
            callees_by_name[fn_name] = clean_callees

        all_callee_refs = list(
            dict.fromkeys([*clean_callees, *(_ref(c) for c in raw_indirect if isinstance(c, str) and c and c != key)])
        )
        for cref in all_callee_refs:
            if cref == fn_ref:
                continue
            if cref[0] and cref[1]:
                callers_by_key.setdefault(cref, set()).add(fn_ref)
            if cref[1]:
                callers_by_name.setdefault(cref[1], set()).add(fn_ref)

        for raw_caller in fmeta.get("internal_callers") or []:
            if not isinstance(raw_caller, str) or not raw_caller or raw_caller == key:
                continue
            caller_ref = _ref(raw_caller)
            if caller_ref == fn_ref:
                continue
            if fn_file and fn_name:
                callers_by_key.setdefault(fn_ref, set()).add(caller_ref)
            if fn_name:
                callers_by_name.setdefault(fn_name, set()).add(caller_ref)

        trust = fmeta.get("trust")
        if isinstance(trust, dict) and trust.get("input_role") == "entry":
            entry_refs.add(fn_ref)
        if fmeta.get("open_indirect_calls"):
            has_open_indirect = True
        for addr_key in fmeta.get("address_refs") or []:
            if isinstance(addr_key, str) and addr_key:
                address_taken_refs.add(_ref(addr_key))

    units_by_fn_name: dict[str, list[dict]] = {}
    units_by_ref: dict[tuple[str, str], list[dict]] = {}
    for u in units.values():
        units_by_fn_name.setdefault(u["function"], []).append(u)
        units_by_ref.setdefault((normalize_file(u["file"]), u["function"]), []).append(u)

    def _has_wp_discharge(unit_obj: dict) -> bool:
        return any(
            isinstance(e, dict) and e.get("phase") == "wp" and e.get("discharging")
            for e in (unit_obj.get("evidence") or [])
        )

    def _resolve_units_for_ref(
        target_ref: tuple[str, str],
        origin_file: str,
        origin_fn: str,
        *,
        warn_role: str | None = None,
    ) -> list[dict]:
        tfile, tname = target_ref
        if tfile:
            pool = units_by_ref.get((tfile, tname), [])
        else:
            pool = units_by_fn_name.get(tname, [])
            if pool and warn_role is not None:
                warnings.add(
                    f"{warn_role} {tname} of {origin_file}#{origin_fn} has no DAG record: its units are matched by name"
                )
        cand_units = [
            cu
            for cu in pool
            if cu["status"] not in ("out_of_scope", "not_applicable")
            and not (normalize_file(cu["file"]) == origin_file and cu["function"] == origin_fn)
        ]
        same_file = [cu for cu in cand_units if normalize_file(cu["file"]) == origin_file]
        return cand_units if tfile else (same_file or cand_units)

    report_cache: dict[str, dict | None] = {}
    wp_audit_by_id: dict[str, dict] = {}
    audited: dict[str, list[dict]] = {}
    # Name-only resolutions: a stale DAG (no record for the caller, or a callee key without one).
    warnings: set[str] = set()
    for u in units.values():
        if u["status"] != "covered" or not _has_wp_discharge(u):
            continue
        wp_audit_by_id[u["coverage_id"]] = _unit_wp_audit(u, report_cache)
        u_file = normalize_file(u["file"])
        u_fn = u["function"]
        callee_names = callees_by_key.get((u_file, u_fn))
        if callee_names is None:
            callee_names = callees_by_name.get(u_fn, [])
            if u_fn in callees_by_name:
                warnings.add(
                    f"{u_file}#{u_fn} has no DAG record: its callees are those of the first record named {u_fn}"
                )

        callee_units: list[dict] = []
        for cref in callee_names:
            callee_units.extend(_resolve_units_for_ref(cref, u_file, u_fn, warn_role="callee"))
        audited[u["coverage_id"]] = callee_units

    # Cross-session drift per (caller_cid -> list[(callee_cid, reasons)]) across WP-covered callees.
    edge_mismatches: dict[str, list[tuple[str, list[str]]]] = {}
    for cid, callee_units in audited.items():
        u_audit = wp_audit_by_id[cid]
        found_mismatches: list[tuple[str, list[str]]] = []
        for cu in callee_units:
            cu_id = cu["coverage_id"]
            if cu["status"] != "covered" or not _has_wp_discharge(cu):
                continue
            reasons = _cross_session_mismatches(u_audit, wp_audit_by_id[cu_id], check_wp_model=True)
            if reasons:
                found_mismatches.append((cu_id, reasons))
        if found_mismatches:
            edge_mismatches[cid] = found_mismatches

    # Conditionality is transitive: a caller is proven unconditionally only when each callee is
    # WP-proven AND compatible in memory model, machdep, and overlapping headers. Seed the open set
    # with unproven/mismatched callees and units keeping an unanchored hypothesis, then propagate.
    open_ids: set[str] = set()
    for cid, callee_units in audited.items():
        u = units[cid]
        has_vuh = any(_is_wp_hyp_assumption(a) for a in u["assumptions"])
        if (
            any(cu["status"] != "covered" or not _has_wp_discharge(cu) for cu in callee_units)
            or cid in edge_mismatches
            or (has_vuh and not callee_units)
        ):
            open_ids.add(cid)
    changed = True
    while changed:
        changed = False
        for cid, callee_units in audited.items():
            if cid not in open_ids and any(cu["coverage_id"] in open_ids for cu in callee_units):
                open_ids.add(cid)
                changed = True

    discharged = 0
    conditional = 0
    cross_session_mismatches = 0
    for cid, callee_units in audited.items():
        u = units[cid]
        unproven_callees = [
            cu
            for cu in callee_units
            if cu["status"] != "covered" or not _has_wp_discharge(cu) or cu["coverage_id"] in open_ids
        ]
        mismatched = edge_mismatches.get(cid) or []
        has_vuh = any(_is_wp_hyp_assumption(a) for a in u["assumptions"])

        if unproven_callees or mismatched:
            rel_ids = sorted({*(cu["coverage_id"] for cu in unproven_callees), *(m_id for m_id, _ in mismatched)})
            u["assumptions"] = [a for a in u["assumptions"] if not _is_wp_hyp_assumption(a)]
            parts: list[str] = []
            if unproven_callees:
                unp_ids = sorted({cu["coverage_id"] for cu in unproven_callees})
                parts.append(
                    "Caller proof relies on callee contract(s) not deductively proven by WP, or proven only under "
                    f"open hypotheses: {', '.join(unp_ids[:5])}."
                )
            if mismatched:
                mismatch_details = [f"{m_id} ({'; '.join(reasons)})" for m_id, reasons in mismatched[:3]]
                parts.append(f"Cross-session WP verification mismatch with callee(s): {', '.join(mismatch_details)}.")
                cross_session_mismatches += 1
            add_assumption(
                u,
                "callee_contract_hypothesis",
                " ".join(parts),
                related=rel_ids,
            )
            conditional += 1
        elif has_vuh and callee_units:
            u["assumptions"] = [a for a in u["assumptions"] if not _is_wp_hyp_assumption(a)]
            add_evidence(
                u,
                "audit",
                "ledger.py",
                "hypotheses_discharged",
                False,
                None,
                "All callee contracts in the call graph are deductively proven by WP.",
            )
            discharged += 1

    # Check 2: Reverse-DAG + indirect-call verification of WP-covered units' own `requires` clauses.
    unverified_preconditions = 0
    for cid in audited:
        u = units[cid]
        u["assumptions"] = [a for a in u["assumptions"] if a.get("kind") != "caller_requires_unverified"]
        u_audit = wp_audit_by_id[cid]
        reqs = [
            str(c).strip()
            for c in (u_audit.get("requires_clauses") or [])
            if isinstance(c, str) and str(c).strip() and not is_trivial_predicate(str(c))
        ]
        if not reqs:
            continue
        u_file = normalize_file(u["file"])
        u_fn = u["function"]
        u_ref = (u_file, u_fn)
        caller_refs = callers_by_key.get(u_ref)
        if caller_refs is None:
            caller_refs = callers_by_name.get(u_fn, set())
        unverified_caller_units: set[str] = set()
        unverified_caller_names: set[str] = set()
        caller_drift_notes: list[str] = []

        for cref in sorted(caller_refs):
            c_units = _resolve_units_for_ref(cref, u_file, u_fn)
            if not c_units:
                unverified_caller_names.add(f"{cref[0]}#{cref[1]}" if cref[0] else cref[1])
                continue
            wp_c_units = [cu for cu in c_units if cu["status"] == "covered" and _has_wp_discharge(cu)]
            has_open_fault = any(cu["status"] in ("blocked", "candidate") for cu in c_units)
            has_unverified_rte = any(
                cu["obligation_class"] == "rte" and (cu["status"] != "covered" or not _has_wp_discharge(cu))
                for cu in c_units
            )
            caller_checked = bool(wp_c_units) and not has_open_fault and not has_unverified_rte
            drift_msgs: list[str] = []
            if caller_checked:
                for cu in wp_c_units:
                    drift_msgs.extend(
                        _cross_session_mismatches(wp_audit_by_id[cu["coverage_id"]], u_audit, check_wp_model=True)
                    )
            if not caller_checked or drift_msgs:
                chosen = [cu["coverage_id"] for cu in c_units if cu["obligation_class"] == "rte"] or [
                    cu["coverage_id"] for cu in c_units
                ]
                unverified_caller_units.update(chosen)
                if drift_msgs:
                    dedup_drift = sorted(set(drift_msgs))
                    caller_drift_notes.append(f"{chosen[0]} ({'; '.join(dedup_drift)})")

        is_entry = u_ref in entry_refs or not caller_refs
        open_indirect_exposed = has_open_indirect and u_ref in address_taken_refs
        if unverified_caller_units or unverified_caller_names or is_entry or open_indirect_exposed:
            reasons_parts: list[str] = []
            listed_callers = [*sorted(unverified_caller_units), *sorted(unverified_caller_names)]
            if listed_callers:
                extra = f" (+{len(listed_callers) - 5} more)" if len(listed_callers) > 5 else ""
                reasons_parts.append(f"unverified caller(s): {', '.join(listed_callers[:5])}{extra}")
            if caller_drift_notes:
                reasons_parts.append(f"caller/callee drift: {', '.join(caller_drift_notes[:3])}")
                cross_session_mismatches += 1
            if is_entry:
                reasons_parts.append(
                    "external/entry boundary (callers outside the analyzed call graph)"
                    if caller_refs or not dag_fns
                    else "no internal callers in the call graph (external/entry boundary)"
                )
            if open_indirect_exposed:
                reasons_parts.append("address taken with open indirect call site(s) in program")
            add_assumption(
                u,
                "caller_requires_unverified",
                f"WP proof assumes {len(reqs)} non-trivial requires clause(s) with unverified call site(s) "
                f"({'; '.join(reasons_parts)}).",
                related=sorted(unverified_caller_units),
            )
            unverified_preconditions += 1

    # Check 3: Eva-covered callers relying on `-eva-use-spec` callees.
    def _transitive_callees(start: tuple[str, str]) -> list[tuple[str, str]]:
        seen: set[tuple[str, str]] = {start}
        queue: list[tuple[str, str]] = [start]
        out: list[tuple[str, str]] = []
        while queue:
            cur = queue.pop(0)
            nxt = callees_by_key.get(cur)
            if nxt is None:
                nxt = callees_by_name.get(cur[1], [])
            for child in nxt:
                if child not in seen:
                    seen.add(child)
                    out.append(child)
                    queue.append(child)
        return out

    eva_use_spec_conditional = 0
    for u in units.values():
        u["assumptions"] = [a for a in u["assumptions"] if not _is_eva_use_spec_assumption(a)]
        if u["status"] != "covered" or _has_wp_discharge(u):
            continue
        verdicts = (u.get("bookkeeping") or {}).get("eva_verdicts")
        if not isinstance(verdicts, dict):
            continue
        valid_mods = sorted(m for m, v in verdicts.items() if v == "valid")
        if not valid_mods:
            continue
        u_file = normalize_file(u["file"])
        u_fn = u["function"]
        reachable = _transitive_callees((u_file, u_fn))
        if not reachable:
            continue
        unit_flagged = False
        unit_had_drift = False
        for mod in valid_mods:
            ea = _unit_eva_audit(u, mod, report_cache)
            use_spec = set(ea.get("use_spec") or [])
            if not use_spec:
                continue
            specced_refs = [
                cref for cref in reachable if cref[1] in use_spec or (cref[0] and f"{cref[0]}#{cref[1]}" in use_spec)
            ]
            if not specced_refs:
                continue
            unproved_rel: set[str] = set()
            unseeded_names: set[str] = set()
            drift_details: list[str] = []
            for cref in specced_refs:
                c_units = _resolve_units_for_ref(cref, u_file, u_fn)
                if not c_units:
                    unseeded_names.add(cref[1])
                    continue
                for cu in c_units:
                    cu_id = cu["coverage_id"]
                    if cu["status"] != "covered" or not _has_wp_discharge(cu) or cu_id in open_ids:
                        unproved_rel.add(cu_id)
                        continue
                    drift = _cross_session_mismatches(ea, wp_audit_by_id[cu_id], check_wp_model=False)
                    if drift:
                        unproved_rel.add(cu_id)
                        drift_details.append(f"{cu_id} ({'; '.join(drift)})")
            if unproved_rel or unseeded_names:
                listed = [*sorted(unproved_rel), *sorted(unseeded_names)]
                desc = (
                    f"{_EVA_USE_SPEC_ASSUMPTION_PREFIX}'{mod}' used -eva-use-spec on callee(s) not deductively "
                    f"proven by WP: {', '.join(listed[:5])}."
                )
                if drift_details:
                    desc += f" Cross-session drift: {', '.join(drift_details[:3])}."
                    unit_had_drift = True
                add_assumption(u, "callee_contract_hypothesis", desc, related=sorted(unproved_rel))
                unit_flagged = True
        if unit_flagged:
            eva_use_spec_conditional += 1
        if unit_had_drift:
            cross_session_mismatches += 1

    commit(units, candidates)
    for warning in sorted(warnings):
        print(f"audit-hypotheses: warning: {warning}; rebuild the DAG", file=sys.stderr)
    result: dict[str, Any] = {"discharged": discharged, "conditional": conditional, "warnings": sorted(warnings)}
    if unverified_preconditions:
        result["unverified_preconditions"] = unverified_preconditions
    if cross_session_mismatches:
        result["cross_session_mismatches"] = cross_session_mismatches
    if eva_use_spec_conditional:
        result["eva_use_spec_conditional"] = eva_use_spec_conditional
    return result


def cmd_summary() -> dict:
    units, candidates, findings = load_all_state()
    by_status: dict[str, int] = {}
    by_class: dict[str, dict[str, int]] = {}
    for u in units.values():
        by_status[u["status"]] = by_status.get(u["status"], 0) + 1
        c = by_class.setdefault(u["obligation_class"], {})
        c[u["status"]] = c.get(u["status"], 0) + 1
    by_verdict: dict[str, int] = {}
    for f in findings.values():
        v = f.get("verdict", "unknown")
        by_verdict[v] = by_verdict.get(v, 0) + 1
    return {
        "units": len(units),
        "by_status": by_status,
        "by_class": by_class,
        "candidates_unverified": sum(1 for c in candidates.values() if c["status"] == "unverified"),
        "findings_by_verdict": by_verdict,
    }


def _parse_transitions_spec(raw: str) -> list[dict]:
    text = (raw or "").strip()
    if not text:
        return []
    path = Path(text)
    if not text.startswith("[") and path.is_file():
        data = load_json_strict(path)
    else:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise LedgerError(f"invalid --spec-json: {exc}") from exc
    if not isinstance(data, list):
        raise LedgerError("--spec-json must be a JSON list of transition objects")
    return data
