"""Phase 2 Eva and Phase 3 WP report ingestion, taint/code checks, carry, and related links."""

import re
from pathlib import Path

from acsl_ast import is_trivial_predicate
from fingerprint import make_fingerprint, normalize_file
from framac_common import (
    EVA_REPORT_MAX_BYTES,
    ArtifactError,
    eva_alarm_in_file,
    load_json_optional,
    load_json_strict,
    wp_limits_problem,
    wp_model_assumption,
    wp_model_problem,
)
from ledger_core import (
    _EVA_ASSUMPTION_PREFIXES,
    DEFAULT_SECURITY_PROPS,
    EVA_BLOCKING,
    HEADER_UNREACHED,
    METACSL_CLASSES,
    NO_TOUCH,
    _candidate_site,
    _dag_line_index,
    _decided_only,
    _decided_violation,
    _facade_attr,
    _kernel_renames,
    _meta_decided_statically,
    _meta_facts,
    _meta_no_goal_bar,
    _meta_not_evaluated,
    _meta_unchecked,
    _module_units,
    _report_scope,
    add_assumption,
    add_evidence,
    add_wp_limit_assumptions,
    commit,
    ledger_locked,
    load_state,
    mark_candidate,
    rel,
    units_for_function,
    upsert_candidate,
    wp_frame_problem,
    wp_report_models,
)
from module_map import ModuleMap


def _alarm_in_file(alarm: dict, unit_file: str) -> bool:
    """Whether an Eva report row lies in `unit_file` (delegates to framac_common.eva_alarm_in_file)."""
    return eva_alarm_in_file(alarm, unit_file)


def _clean_header_digests(raw: object) -> dict[str, str]:
    """Validated `{header_key: sha256}` mapping from a WP or Eva report."""
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        if isinstance(k, str) and isinstance(v, str):
            ks, vs = k.strip(), v.strip()
            if ks and vs and vs != "missing":
                out[ks] = vs
    return out


def _parse_use_spec(eva_options: object) -> list[str]:
    """Function names configured under `eva_options['use-spec']` (list or comma-separated string)."""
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


def _record_wp_audit(
    unit: dict,
    *,
    models: list[str],
    machdep: str | None,
    header_digests: dict[str, str],
    requires_clauses: list[str] | None,
    tool_output: str,
) -> None:
    """Persist cross-session WP proof provenance on the unit for `audit-hypotheses`."""
    entry: dict[str, object] = {"wp_models": list(models), "tool_output": tool_output}
    if machdep:
        entry["machdep"] = machdep
    if header_digests:
        entry["header_digests"] = dict(header_digests)
    if requires_clauses is not None:
        entry["requires_clauses"] = list(requires_clauses)
    unit.setdefault("bookkeeping", {})["wp_audit"] = entry


def _record_eva_audit(
    unit: dict,
    module: str,
    *,
    machdep: str | None,
    header_digests: dict[str, str],
    use_spec: list[str],
    tool_output: str,
) -> None:
    """Persist per-module Eva provenance (`machdep`, headers, `-eva-use-spec`) for `audit-hypotheses`."""
    entry: dict[str, object] = {"tool_output": tool_output}
    if machdep:
        entry["machdep"] = machdep
    if header_digests:
        entry["header_digests"] = dict(header_digests)
    if use_spec:
        entry["use_spec"] = list(use_spec)
    unit.setdefault("bookkeeping", {}).setdefault("eva_audit", {})[module] = entry


def _extract_eva_report_sources(report: dict) -> set[str] | None:
    """
    Collect normalized target source files covered by an Eva report when `report["sources"]`
    is present.
    When `include_source: true` is used, `report["sources"]` lists only
    `workspace/harnesses/harness_<mod>.c` while the actual analyzed C files appear in
    `functions_with_properties_by_file`, `invalid_alarms`, `unknown_obligations_by_function`,
    `dead_alarms`, and `assumed_properties` (or, if none of those carry file paths, all module
    units are in scope of the `#include`-based slice).
    """
    raw_sources = report.get("sources")
    if not raw_sources:
        return None
    files: set[str] = set()
    for s in raw_sources:
        nf = normalize_file(str(s))
        if nf and not nf.startswith("workspace/harnesses/") and not Path(nf).name.startswith("harness_"):
            files.add(nf)
    if files:
        return files

    # All entries in `report["sources"]` were harness files (`include_source: true`).
    # Extract target files from `functions_with_properties_by_file` when present; otherwise
    # return `None` so all units of the module are eligible (individual alarm matching still
    # checks `_alarm_in_file(alarm, u_file)`).
    raw_props_by_file = report.get("functions_with_properties_by_file") or []
    if isinstance(raw_props_by_file, dict):
        for fpath in raw_props_by_file:
            nf = normalize_file(str(fpath))
            if nf and not Path(nf).name.startswith("harness_"):
                files.add(nf)
    elif isinstance(raw_props_by_file, list):
        for item in raw_props_by_file:
            if isinstance(item, dict) and item.get("file"):
                nf = normalize_file(str(item["file"]))
                if nf and not Path(nf).name.startswith("harness_"):
                    files.add(nf)
    for key in ("invalid_alarms", "dead_alarms", "assumed_properties"):
        for alarm in report.get(key) or []:
            if isinstance(alarm, dict):
                joined = (
                    f"{alarm['directory'].rstrip('/')}/{alarm['file']}"
                    if alarm.get("directory") and alarm.get("file")
                    else (alarm.get("file") or "")
                )
                nf = normalize_file(str(joined))
                if nf and not Path(nf).name.startswith("harness_"):
                    files.add(nf)
    unknown_by_fn = report.get("unknown_obligations_by_function") or {}
    if isinstance(unknown_by_fn, dict):
        for items in unknown_by_fn.values():
            if isinstance(items, list):
                for alarm in items:
                    if isinstance(alarm, dict):
                        joined = (
                            f"{alarm['directory'].rstrip('/')}/{alarm['file']}"
                            if alarm.get("directory") and alarm.get("file")
                            else (alarm.get("file") or "")
                        )
                        nf = normalize_file(str(joined))
                        if nf and not Path(nf).name.startswith("harness_"):
                            files.add(nf)
    return files or None


def _wp_discharged(unit: dict) -> bool:
    """Whether a WP proof, not only Eva, discharges this unit."""
    return any(
        isinstance(e, dict) and e.get("phase") == "wp" and e.get("discharging") for e in unit.get("evidence") or []
    )


# What the summary of the no-goal credit says. cmd_mark_carried renames a carried credit's result and
# keeps this text.
_NO_GOAL_CREDIT_TEXT = "decided every instance in this function statically"


def _is_no_goal_credit(evidence: dict) -> bool:
    """The evidence of `wp_meta_simplified`, also under the name a proof carried forward gets."""
    result = evidence.get("result")
    if result == "carried_forward_reproven":
        return _NO_GOAL_CREDIT_TEXT in str(evidence.get("summary") or "")
    return result == "wp_meta_simplified"


def _wp_cover_is_no_goal(unit: dict) -> bool:
    """Whether the unit's latest WP credit is the no-goal credit: no proven goal stands behind its cover."""
    credits = [
        e for e in unit.get("evidence") or [] if isinstance(e, dict) and e.get("phase") == "wp" and e.get("discharging")
    ]
    return bool(credits) and _is_no_goal_credit(credits[-1])


def _withdraw_no_goal_credit(unit: dict, blocking: list[str]) -> bool:
    """
    An Eva module left a check of the unit open, so an instance exists that the no-goal credit said did
    not: the credit stops discharging (a rejected candidate must not fall back on it) and a cover
    resting on it goes back to planned, as a unit Eva left open before WP ran stays. True when a cover
    was withdrawn.
    """
    for e in unit["evidence"]:
        if isinstance(e, dict) and e.get("phase") == "wp" and _is_no_goal_credit(e):
            e["discharging"] = False
    reopened = unit["status"] == "covered"
    if reopened:
        unit["status"] = "planned"
        unit["agent_id"] = None
        unit["unresolved"] = []
    add_evidence(
        unit,
        "eva",
        "run_eva_slice.py",
        "eva_no_goal_credit_withdrawn",
        False,
        (unit["evidence"][-1] or {}).get("tool_output") if unit["evidence"] else None,
        "MetAcsl left WP no goal here, but Eva leaves a check of this unit's properties open in module(s) "
        + ", ".join(f"'{m}'" for m in blocking)
        + ": the no-goal credit (`wp_meta_simplified`) is withdrawn.",
    )
    return reopened


def _eva_row_function(row: object, index: dict[str, list[tuple[int, int, str]]], reported: str) -> str:
    """
    The DAG function an Eva row lies in, by file and line: exact even when the kernel renamed the
    function (`f_0`) or the row names a caller's inlined copy. Falls back to the name Eva reported.
    """
    if isinstance(row, dict):
        line = row.get("line")
        spans = index.get(_eva_alarm_path(row)) if index else None
        if spans and isinstance(line, int) and line > 0:
            inside = [s for s in spans if s[0] <= line <= s[1]]
            if inside:
                return min(inside, key=lambda s: s[1] - s[0])[2]
    return reported


def _unit_eva_verdicts(unit: dict) -> dict:
    return unit.setdefault("bookkeeping", {}).setdefault("eva_verdicts", {})


# Plan step M3: the Eva taint checks security_props.py writes into the work tree (`run --eva-taint`)
# report as user assertions on `\tainted(...)`. Their status belongs to the property's l6_no_leak
# unit, never to the function's rte unit: bookkeeping.eva_taint (module -> verdict), and a taint
# Unknown or Invalid keeps the unit from being credited (a copy of the secret may reach the sink).
TAINT_CLASS = "l6_no_leak"
TAINT_UNRESOLVED = "Eva taint: "
TAINT_BLOCKING = frozenset({"invalid", "unknown"})


def _is_taint_row(row: object) -> bool:
    return isinstance(row, dict) and "\\tainted(" in str(row.get("annotation") or "")


def _code_key(row: dict) -> tuple[str, int]:
    return _eva_alarm_path(row), int(row.get("line") or 0)


def _is_taint_or_code_row(row: object, code: set[tuple[str, int]]) -> bool:
    if not isinstance(row, dict):
        return False
    return _is_taint_row(row) or ("check" in str(row.get("kind") or "") and _code_key(row) in code)


def _split_taint_rows(report: dict, code: set[tuple[str, int]] | None = None) -> tuple[dict, list[tuple[str, dict]]]:
    """
    The report without its taint rows and the rows of in-code checks security_props.py placed (`code`:
    file and line, plan step M6), and those rows with their verdict (unknown, invalid, dead).
    """
    code = code or set()

    def _is_taint_row(row: object) -> bool:
        return _is_taint_or_code_row(row, code)

    out = dict(report)
    rows: list[tuple[str, dict]] = []
    raw = report.get("unknown_obligations_by_function")
    if isinstance(raw, dict):
        kept: dict[str, list] = {}
        for fn, found in raw.items():
            keep = []
            for row in found if isinstance(found, list) else []:
                if _is_taint_row(row):
                    rows.append(("unknown", row))
                else:
                    keep.append(row)
            if keep:
                kept[fn] = keep
        out["unknown_obligations_by_function"] = kept
    for key, verdict in (("invalid_alarms", "invalid"), ("dead_alarms", "dead")):
        found = report.get(key)
        if isinstance(found, list):
            rows += [(verdict, r) for r in found if _is_taint_row(r)]
            out[key] = [r for r in found if not _is_taint_row(r)]
    return out, rows


def _taint_checks(path: Path = DEFAULT_SECURITY_PROPS) -> list[dict]:
    """The taint checks security_props.py placed ([] without its report or without taint)."""
    try:
        doc = load_json_optional(path, {})
    except ArtifactError:
        return []
    record = doc.get("eva_taint") if isinstance(doc, dict) else None
    checks = record.get("checks") if isinstance(record, dict) and record.get("enabled") else None
    return [c for c in checks or [] if isinstance(c, dict) and c.get("function")]


def _code_checks(path: Path = DEFAULT_SECURITY_PROPS) -> dict[tuple[str, int, int], dict]:
    """
    (file, line, index) -> the in-code check security_props.py placed there (plan steps M6 and M7, and
    package E's checks at calls placed in initializers). One line can carry several checks (one
    initializer, two properties): `index` is a check's position among them (absent: 0, the M6 and
    M7 checks are alone on their line). A second check without an index on the same line takes the
    next free position.
    """
    try:
        doc = load_json_optional(path, {})
    except ArtifactError:
        return {}
    checks = doc.get("code_checks") if isinstance(doc, dict) else None
    out: dict[tuple[str, int, int], dict] = {}
    for c in checks or []:
        if not isinstance(c, dict) or not c.get("function"):
            continue
        file, line = normalize_file(str(c.get("file"))), int(c.get("line") or 0)
        index = int(c["index"]) if isinstance(c.get("index"), int) else 0
        while (file, line, index) in out:
            index += 1
        out[(file, line, index)] = c
    return out


def _code_lines(checks: dict[tuple[str, int, int], dict]) -> dict[tuple[str, int], list[dict]]:
    """(file, line) -> the in-code checks of that line, in index order: what an Eva row (file and line only) can match."""
    out: dict[tuple[str, int], list[dict]] = {}
    for file, line, index in sorted(checks):
        out.setdefault((file, line), []).append(checks[(file, line, index)])
    return out


def _ingest_code_checks(
    units: dict[str, dict],
    rows: list[tuple[str, dict]],
    lines: dict[tuple[str, int], list[dict]],
    module: str,
    tool_output: str,
) -> None:
    """
    Eva's statuses of the in-code checks (M6 wipes, M7 gate failures, initializer checks): evidence on
    their property's unit (WP decides it). Eva's report lists only the open rows, so a row on a line
    that holds several checks cannot be told apart by its position there: it is filed under every
    check of the line.
    """
    for verdict, row in rows:
        for check in lines.get(_code_key(row)) or []:
            for u in units.values():
                if (
                    str(check.get("property")) in ((u.get("bookkeeping") or {}).get("security_properties") or [])
                    and u["function"] == str(row.get("function") or "")
                    and _alarm_in_file(row, u["file"])
                ):
                    add_evidence(
                        u,
                        "eva",
                        "run_eva_slice.py",
                        f"eva_check_{verdict}",
                        False,
                        tool_output,
                        f"Eva slice '{module}': {check.get('property')} at line {row.get('line')} is {verdict}; "
                        "WP proves the check.",
                    )


def _open_code_checks(
    unit: dict, code_rows: list[tuple[str, dict]], lines: dict[tuple[str, int], list[dict]]
) -> list[str]:
    """The verdicts of the open Eva rows of in-code checks of the unit's properties in its function."""
    names = set((unit.get("bookkeeping") or {}).get("security_properties") or [])
    out = []
    for verdict, row in code_rows:
        if str(row.get("function") or "") != unit["function"] or not _alarm_in_file(row, unit["file"]):
            continue
        if any(str(c.get("property")) in names for c in lines.get(_code_key(row)) or []):
            out.append(verdict)
    return out


def _file_open_code_checks_of_no_goal_covers(
    units: dict[str, dict],
    code_rows: list[tuple[str, dict]],
    lines: dict[tuple[str, int], list[dict]],
    module: str,
    touched: set[str],
) -> None:
    """
    An in-code check Eva left Unknown or Invalid in a unit covered by the no-goal credit is the module's
    verdict on that unit, also when the report has no MetAcsl instance of its properties there (a
    check placed after the credit, an Eva run that did not load the properties).
    """
    for u in units.values() if code_rows else ():
        if (
            u["obligation_class"] not in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
            or u["status"] != "covered"
            or not _wp_cover_is_no_goal(u)
        ):
            continue
        found = _open_code_checks(u, code_rows, lines)
        if "invalid" in found or "unknown" in found:
            _unit_eva_verdicts(u).setdefault(module, "invalid" if "invalid" in found else "unknown")
            touched.add(u["coverage_id"])


def _taint_open(unit: dict) -> list[str]:
    """The modules whose Eva taint verdict on this unit is Unknown or Invalid."""
    verdicts = (unit.get("bookkeeping") or {}).get("eva_taint") or {}
    return sorted(m for m, v in verdicts.items() if v in TAINT_BLOCKING)


def _ingest_taint(
    units: dict[str, dict],
    rows: list[tuple[str, dict]],
    checks: list[dict],
    module: str,
    report: dict,
    tool_output: str,
) -> int:
    """File one Eva report's taint statuses under the l6_no_leak units; returns how many units it touched."""
    names = {(normalize_file(str(c["file"])), int(c.get("line") or 0)): str(c["property"]) for c in checks}
    found: dict[str, list[tuple[str, dict]]] = {}
    for verdict, row in rows:
        fn = str(row.get("function") or "")
        for u in units.values():
            if u["obligation_class"] == TAINT_CLASS and u["function"] == fn and _alarm_in_file(row, u["file"]):
                found.setdefault(u["coverage_id"], []).append((verdict, row))
    # A placed check with no Unknown, Invalid or Dead row in a function Eva analysed held: Valid.
    analysed = set(report.get("functions_with_properties") or [])
    for c in checks:
        file, _, fn = str(c["function"]).rpartition("#")
        if fn not in analysed:
            continue
        for u in units.values():
            if (
                u["obligation_class"] == TAINT_CLASS
                and u["function"] == fn
                and normalize_file(u["file"]) == normalize_file(file)
            ):
                found.setdefault(u["coverage_id"], [])
    for cid, unit_rows in found.items():
        u = units[cid]
        verdicts = {v for v, _ in unit_rows}
        verdict = next((v for v in ("invalid", "unknown", "dead") if v in verdicts), "valid")
        u.setdefault("bookkeeping", {}).setdefault("eva_taint", {})[module] = verdict
        where = [
            f"{names.get((_eva_alarm_path(r), int(r.get('line') or 0)), 'taint check')} at line {r.get('line')}"
            for _, r in unit_rows
        ]
        summary = {
            "valid": f"Eva slice '{module}': every taint check here holds (no copy of the secret reaches a sink "
            "from eva_main's contexts); the direct-flow proof is still WP's.",
            "dead": f"Eva slice '{module}': the taint check(s) are dead ({', '.join(where[:5])}): not reached.",
            "unknown": f"Eva slice '{module}': the secret's taint may reach a sink ({', '.join(where[:5])}).",
            "invalid": f"Eva slice '{module}': the secret's taint reaches a sink ({', '.join(where[:5])}).",
        }[verdict]
        add_evidence(u, "eva", "run_eva_slice.py", f"eva_taint_{verdict}", False, tool_output, summary)
        if verdict in TAINT_BLOCKING and u["status"] in ("planned", "blocked", "covered"):
            u["status"] = "blocked"
            u["unresolved"] = [x for x in u.get("unresolved") or [] if not x.startswith(TAINT_UNRESOLVED)] + [
                f"{TAINT_UNRESOLVED}{w}: the secret's taint may reach the sink (indirect flow)" for w in where[:5]
            ]
    return len(found)


def _taint_reopen(unit: dict) -> None:
    """A unit blocked only by Eva taint verdicts that no longer block: planned again (WP decides)."""
    unresolved = unit.get("unresolved") or []
    if unit["status"] != "blocked" or _taint_open(unit) or not unresolved:
        return
    if all(str(x).startswith(TAINT_UNRESOLVED) for x in unresolved):
        unit["status"] = "planned"
        unit["unresolved"] = []


# MetAcsl under Eva (docs/plans/metacsl-exploitation-plan.md, package B). With `eva` in
# security_props.json's `meta_engines`, run_eva_slice.py loads the module's meta-properties and reports
# the checks MetAcsl generated under `security_props`, outside the status lists the rte units read. Each
# planned instance there (`instances`: property, `file#name`, rows per status) is one property of one
# L4-L6 unit, filed with the rules of the rte rows: bookkeeping.eva_verdicts (module -> verdict), a cover
# only when some module proves every check and none leaves one open, an Unknown left to WP, an Invalid a
# candidate. Rows in harness code (`outside_instances`) and in target functions that are no instance
# (`unplanned_instances`) are in the report only: they never reach a unit.
_META_VERDICT_ORDER = ("invalid", "other", "unknown", "dead", "none", "valid")
_META_ROW_RE = re.compile(r"^\s*[A-Za-z_]\w*\s*[:,]\s*meta\s*[:,]")
_META_ROW_LISTS = ("invalid_alarms", "dead_alarms", "assumed_properties", "other_properties")


def _eva_meta_section(report: dict) -> dict | None:
    """The report's `security_props` when the run parsed a meta file and filed its rows; else None."""
    section = report.get("security_props")
    if not isinstance(section, dict) or section.get("error") or not section.get("meta_file"):
        return None
    return section


def _is_eva_meta_row(row: object, meta_name: str) -> bool:
    if not isinstance(row, dict):
        return False
    return Path(str(row.get("file") or "")).name == meta_name or bool(
        _META_ROW_RE.match(str(row.get("annotation") or ""))
    )


def _without_eva_meta_rows(report: dict, section: dict) -> dict:
    """
    The report without any MetAcsl row in its status lists. run_eva_slice.py never puts one there; a
    report from another writer must not turn a property's check into an RTE verdict of its function.
    """
    meta_name = Path(str(section.get("meta_file"))).name
    out = dict(report)
    raw = report.get("unknown_obligations_by_function")
    if isinstance(raw, dict):
        kept = {
            fn: [r for r in rows if not _is_eva_meta_row(r, meta_name)]
            for fn, rows in raw.items()
            if isinstance(rows, list)
        }
        out["unknown_obligations_by_function"] = {fn: rows for fn, rows in kept.items() if rows}
    for key in _META_ROW_LISTS:
        found = report.get(key)
        if isinstance(found, list):
            out[key] = [r for r in found if not _is_eva_meta_row(r, meta_name)]
    return out


def _eva_meta_instance_verdict(entry: object) -> str:
    """One planned instance's verdict from its row counts; `none` when MetAcsl generated no row for it."""
    if not isinstance(entry, dict):
        return "none"
    for bucket in ("invalid", "other", "unknown", "dead"):
        if entry.get(bucket):
            return bucket
    return "valid" if entry.get("valid") else "none"


def _eva_meta_cover_barred(unit: dict, facts: dict | None = None) -> bool:
    """
    An L4-L6 unit Eva's checks cannot cover: decided violated from the model, its taint check is open,
    or security_props.json says a property of it is not checked in its function (_meta_unchecked: Eva's
    module parse skips the same initializer calls MetAcsl skips under WP).
    """
    return unit["obligation_class"] in _facade_attr("METACSL_CLASSES", METACSL_CLASSES) and (
        _decided_violation(unit) or bool(_taint_open(unit)) or bool(_meta_unchecked(unit, facts))
    )


def _ingest_eva_meta(
    units: dict[str, dict],
    candidates: dict[str, dict],
    section: dict,
    module: str,
    report: dict,
    tool_output: str,
    index: dict[str, list[tuple[int, int, str]]],
    touched: set[str],
    code_rows: list[tuple[str, dict]] | None = None,
    lines: dict[tuple[str, int], list[dict]] | None = None,
) -> tuple[int, int]:
    """
    File one Eva report's MetAcsl statuses under the L4-L6 units; returns (units given a verdict,
    candidates opened). A unit gets a verdict when the report lists an instance of one of its
    properties in its function; the unit's verdict is the worst of its properties', and an in-code
    check of one of them that Eva left open in the function (`code_rows`: Unknown, Invalid or Dead
    rows of the checks `lines` lists, package E's initializer checks) counts as `unknown`, since it is
    the same obligation at a call MetAcsl gave no instance:

      invalid  a check is Invalid: a candidate per Invalid row, the unit becomes `candidate`;
      other    a status Eva left unclassified, or a row that cannot be told apart from another file's
               same-named function: not credited;
      unknown  a check is Unknown: evidence only, WP proves the property;
      dead     the checks are dead under this harness (a harness gap);
      none     MetAcsl generated no check for a property here (it decided the instance statically, or
               did not instantiate it in this parse): not credited, WP's own MetAcsl run decides;
      valid    every property has checks and all are Valid: discharging evidence.

    The caller's loop over `touched` then covers or reopens the unit from every module's verdict.
    """
    entries: dict[tuple[str, str, str], dict] = {}
    for entry in section.get("instances") or []:
        if not isinstance(entry, dict):
            continue
        file, _, fn = str(entry.get("instance") or "").rpartition("#")
        entries[(str(entry.get("property")), normalize_file(file), fn)] = entry
    invalid_rows: dict[tuple[str, str], list[dict]] = {}
    for row in section.get("open_rows") or []:
        if isinstance(row, dict) and row.get("role") == "instance" and row.get("status_bucket") == "invalid":
            invalid_rows.setdefault((str(row.get("property")), str(row.get("instance"))), []).append(row)
    reduced_checks = [str(x) for x in (report.get("reduced_checks") or []) if str(x).strip()]
    filed = opened = 0
    for u in units.values():
        if (
            u["obligation_class"] not in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
            or u["status"] in NO_TOUCH
            or _decided_violation(u)
        ):
            continue
        names = [str(n) for n in (u.get("bookkeeping") or {}).get("security_properties") or []]
        u_file, fn = u["file"], u["function"]
        mine = {n: entries.get((n, normalize_file(u_file), fn)) for n in names}
        if not any(e is not None for e in mine.values()):
            continue  # this slice has no instance of the unit's properties in its function
        filed += 1
        touched.add(u["coverage_id"])
        per = {n: _eva_meta_instance_verdict(e) for n, e in mine.items()}
        open_code = _open_code_checks(u, code_rows, lines) if code_rows and lines else []
        if open_code:
            per["in-code checks"] = "unknown"
        verdict = min(per.values(), key=_META_VERDICT_ORDER.index)
        _unit_eva_verdicts(u)[module] = verdict
        listed = ", ".join(sorted(per))
        where = f"Eva slice '{module}': "
        if verdict == "invalid":
            for name in sorted(n for n, v in per.items() if v == "invalid"):
                instance = str((mine[name] or {}).get("instance"))
                rows = invalid_rows.get((name, instance)) or [
                    {"kind": "meta", "annotation": f"{name}: meta: (the report does not list the row)", "line": 0}
                ]
                for row in rows:
                    # A generated precondition is reported at its call site, in this function's own
                    # file; a generated assertion sits in the meta file and has no line here.
                    line = int(row.get("line") or 0) if row.get("file") and _alarm_in_file(row, u_file) else 0
                    kind = str(row.get("kind") or "assertion")
                    annotation = str(row.get("annotation") or "")
                    cand = upsert_candidate(
                        candidates,
                        make_fingerprint(u_file, fn, kind, annotation),
                        "eva",
                        "needs_validation",
                        module,
                        {"file": normalize_file(u_file), "line": line, "function": fn},
                        {"kind": kind, "predicate": annotation},
                        [],
                        tool_output,
                        [u["coverage_id"]],
                        f"Eva Invalid status of a check MetAcsl generated from {name}, without a concrete witness input",
                        site=_candidate_site(u_file, line, fn, index),
                    )
                    add_evidence(
                        u,
                        "eva",
                        "run_eva_slice.py",
                        "eva_meta_invalid",
                        False,
                        tool_output,
                        f"{where}Invalid{f' at line {line}' if line else ''}: {annotation[:200] or name}",
                    )
                    mark_candidate(u, cand["fingerprint"])
                    opened += 1
            continue
        count = sum(int((e or {}).get(verdict) or 0) for e in mine.values())
        if verdict == "unknown":
            count += len(open_code)
        if verdict == "other":
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_meta_unclassified",
                False,
                tool_output,
                f"{where}{count} check(s) of {listed} have a status Eva left unclassified, or sit in a function "
                "several files define under one name; not credited.",
            )
        elif verdict == "unknown":
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_meta_unknown",
                False,
                tool_output,
                f"{where}{count} check(s) of {listed} remain Unknown; WP proves the property.",
            )
        elif verdict == "dead":
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_meta_dead",
                False,
                tool_output,
                f"{where}the checks of {listed} are dead under the module harness: not reached from eva_main "
                "(harness gap).",
            )
        elif verdict == "none":
            missing = ", ".join(sorted(n for n, v in per.items() if v == "none"))
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_meta_no_instance",
                False,
                tool_output,
                f"{where}MetAcsl generated no check for {missing} in this function (decided statically, or not "
                "instantiated in this slice); not credited, WP's own MetAcsl run decides.",
            )
        else:
            summary = f"every check MetAcsl generated from {listed} in this function is Valid under Eva"
            if reduced_checks:
                summary += f" (reduced_checks: {', '.join(reduced_checks)})"
            add_evidence(u, "eva", "run_eva_slice.py", "eva_meta_valid", True, tool_output, f"{where}{summary}.")
            if reduced_checks:
                add_assumption(
                    u,
                    "boundary_assumption",
                    f"Eva slice '{module}' ran with reduced checks ({', '.join(reduced_checks)}).",
                )
    return filed, opened


@ledger_locked
def cmd_ingest_eva(paths: list[Path]) -> dict:
    units, candidates = load_state()
    stats = {"reports": 0, "covered": 0, "candidates": 0}
    mm = ModuleMap.load(".")
    index = _dag_line_index(dag=mm.dag)
    unit_names = {u["function"] for u in units.values()}
    touched: set[str] = set()
    taint_checks = _taint_checks()
    code_lines = _code_lines(_code_checks())
    meta_facts = _meta_facts()
    for path in paths:
        report = _facade_attr("load_json_strict", load_json_strict)(path, max_bytes=EVA_REPORT_MAX_BYTES)
        stats["reports"] += 1
        tool_output = rel(str(path))
        # `module` is the report's harness module; verdicts and candidates stay keyed by it. With link
        # units it is a unit or a sub-module of one, and its report speaks for the unit's functions.
        module = report.get("module") or path.stem
        unit_module, scope = _report_scope(mm, module)
        report_sources = _extract_eva_report_sources(report)

        def owned(u: dict, unit_module: str = unit_module, report_sources: set[str] | None = report_sources) -> bool:
            if u["obligation_class"] != "rte" or u["module"] != unit_module:
                return False
            if report_sources and normalize_file(u["file"]) not in report_sources:
                # A report lists the .c files it analysed; header functions are compiled into them.
                return not normalize_file(u["file"]).endswith(".c")
            return True

        def answers(u: dict, scope: set[tuple[str, str]] | None = scope) -> bool:
            """Owned and in the harness's scope: what it records even when it analysed nothing there."""
            return owned(u) and (scope is None or (normalize_file(u["file"]), u["function"]) in scope)

        if report.get("status") != "ok":
            for u in _module_units(units, unit_module, scope):
                if owned(u):
                    add_evidence(
                        u,
                        "eva",
                        "run_eva_slice.py",
                        "eva_analysis_error",
                        False,
                        tool_output,
                        "Eva did not complete; no property statuses are available.",
                    )
            continue

        # This module's newest report replaces every verdict its earlier ones gave.
        taint_reset: list[dict] = []
        for u in units.values():
            bk = u.get("bookkeeping") or {}
            verdicts = bk.get("eva_verdicts")
            if isinstance(verdicts, dict) and module in verdicts:
                del verdicts[module]
                touched.add(u["coverage_id"])
            eva_audit = bk.get("eva_audit")
            if isinstance(eva_audit, dict) and module in eva_audit:
                del eva_audit[module]
            taint = bk.get("eva_taint")
            if isinstance(taint, dict) and module in taint:
                del taint[module]
                taint_reset.append(u)
        report, split_rows = _split_taint_rows(report, set(code_lines))
        code_rows = [(v, r) for v, r in split_rows if _code_key(r) in code_lines and not _is_taint_row(r)]
        taint_rows = [(v, r) for v, r in split_rows if _is_taint_row(r)]
        _ingest_code_checks(units, code_rows, code_lines, module, tool_output)
        taint_units = _ingest_taint(units, taint_rows, taint_checks, module, report, tool_output)
        if taint_units:
            stats["taint_units"] = stats.get("taint_units", 0) + taint_units
        for u in taint_reset:
            _taint_reopen(u)
        meta_section = _eva_meta_section(report)
        if meta_section is not None:
            report = _without_eva_meta_rows(report, meta_section)
            meta_units, meta_candidates = _ingest_eva_meta(
                units, candidates, meta_section, module, report, tool_output, index, touched, code_rows, code_lines
            )
            if meta_units:
                stats["meta_units"] = stats.get("meta_units", 0) + meta_units
            stats["candidates"] += meta_candidates
        _file_open_code_checks_of_no_goal_covers(units, code_rows, code_lines, module, touched)

        def by_function(rows: object, reported: str | None = None) -> dict[str, list]:
            out: dict[str, list] = {}
            for row in rows if isinstance(rows, list) else []:
                name = reported if reported is not None else str((row or {}).get("function") or "")
                out.setdefault(_eva_row_function(row, index, name), []).append(row)
            return out

        unknown_by_fn: dict[str, list] = {}
        raw_unknown = report.get("unknown_obligations_by_function") or {}
        for fn_name, rows in raw_unknown.items() if isinstance(raw_unknown, dict) else []:
            for key, found in by_function(rows, str(fn_name)).items():
                unknown_by_fn.setdefault(key, []).extend(found)
        invalid_by_fn = by_function(report.get("invalid_alarms", []))
        dead_by_fn = by_function(report.get("dead_alarms", []))
        assumed_by_fn = by_function(report.get("assumed_properties", []))
        other_by_fn = by_function(report.get("other_properties", []))
        props_by_fn: dict[str, list[dict]] = {}
        raw_props_by_file = report.get("functions_with_properties_by_file") or []
        if isinstance(raw_props_by_file, dict):
            for fpath, fns in raw_props_by_file.items():
                for fn_name in fns or []:
                    props_by_fn.setdefault(str(fn_name), []).append({"file": str(fpath), "function": str(fn_name)})
        else:
            for item in raw_props_by_file:
                if isinstance(item, dict) and item.get("function"):
                    props_by_fn.setdefault(str(item["function"]), []).append(item)
        with_props = set(report.get("functions_with_properties", []))
        # Names no row's line placed (the property lists carry none): the kernel's renamed copies.
        for renamed, original in _kernel_renames(
            {*unknown_by_fn, *invalid_by_fn, *dead_by_fn, *assumed_by_fn, *other_by_fn, *props_by_fn, *with_props},
            unit_names,
        ).items():
            for by_fn in (unknown_by_fn, invalid_by_fn, dead_by_fn, assumed_by_fn, other_by_fn, props_by_fn):
                if renamed in by_fn:
                    by_fn[original] = [*(by_fn.get(original) or []), *by_fn.pop(renamed)]
            if renamed in with_props:
                with_props.add(original)
        reported_fns = {*unknown_by_fn, *invalid_by_fn, *dead_by_fn, *assumed_by_fn, *other_by_fn, *props_by_fn}
        reduced_checks = [str(x) for x in (report.get("reduced_checks") or []) if str(x).strip()]
        eva_machdep = str(report.get("machdep") or "").strip() or None
        eva_headers = _clean_header_digests(report.get("header_digests"))
        eva_use_spec = _parse_use_spec(report.get("eva_options"))
        tuning = report.get("tuning")
        combination = tuning.get("combination") if isinstance(tuning, dict) else None
        upgraded = combination.get("upgraded") if isinstance(combination, dict) else None
        combined_fns = {str(item.get("function")) for item in upgraded or [] if isinstance(item, dict)}
        # Invalid alarms already turned into a candidate for a unit; the rest are ingested after the
        # loop so none is dropped (remediation plan H7).
        consumed: set[int] = set()

        def in_file(rows: list, u_file: str) -> list:
            return [a for a in rows if not isinstance(a, dict) or _alarm_in_file(a, u_file)]

        for u in units.values():
            if u["obligation_class"] != "rte" or u["status"] in ("out_of_scope", "not_applicable"):
                continue
            if u["status"] == "deferred" and u.get("unresolved") != [HEADER_UNREACHED]:
                continue
            own = owned(u)
            fn = u["function"]
            if not answers(u) and fn not in reported_fns:
                continue
            u_file = u["file"]
            unit_invalids = [a for a in invalid_by_fn.get(fn, []) if isinstance(a, dict) and _alarm_in_file(a, u_file)]
            unit_unknowns = in_file(unknown_by_fn.get(fn) or [], u_file)
            unit_deads = in_file(dead_by_fn.get(fn, []), u_file)
            unit_assumed = in_file(assumed_by_fn.get(fn, []), u_file)
            unit_others = in_file(other_by_fn.get(fn, []), u_file)
            if props_by_fn:
                has_props = any(_alarm_in_file(p, u_file) for p in props_by_fn.get(fn, []))
            elif report_sources:
                has_props = fn in with_props and (normalize_file(u_file) in report_sources)
            else:
                has_props = own and fn in with_props
            has_props = has_props or bool(unit_invalids or unit_unknowns or unit_deads or unit_assumed or unit_others)
            if not answers(u) and not has_props:
                continue  # another harness's slice that never analysed this function
            if has_props and u["status"] == "deferred":
                # A harness reaches this header function after all: it is work again.
                u["status"] = "planned"
                u["unresolved"] = []
            if u["status"] == "deferred":
                continue  # still unreached: no evidence on a deferred unit
            touched.add(u["coverage_id"])
            where = "" if own else f"Eva slice '{module}' (another module's harness): "

            for alarm in unit_invalids:
                consumed.add(id(alarm))
                fp = make_fingerprint(u_file, fn, alarm.get("kind", ""), alarm.get("annotation", ""))
                cand = upsert_candidate(
                    candidates,
                    fp,
                    "eva",
                    "needs_validation",
                    # The harness module: a candidate is replayed and verified through its harness.
                    module,
                    {"file": normalize_file(u_file), "line": int(alarm.get("line") or 0), "function": fn},
                    {"kind": alarm.get("kind") or "assertion", "predicate": alarm.get("annotation", "")},
                    [],
                    tool_output,
                    [u["coverage_id"]],
                    "Eva Invalid status without a concrete witness input"
                    if own
                    else f"Eva Invalid status in cross-module slice '{module}' without a concrete witness input",
                    site=_candidate_site(u_file, alarm.get("line"), fn, index),
                )
                fp = cand["fingerprint"]  # the site's candidate may be another detection's key
                add_evidence(
                    u,
                    "eva",
                    "run_eva_slice.py",
                    "eva_invalid",
                    False,
                    tool_output,
                    (
                        f"Eva reports Invalid at line {alarm.get('line')}: "
                        if own
                        else f"Eva slice '{module}' reports Invalid at line {alarm.get('line')}: "
                    )
                    + (alarm.get("annotation", "")[:200] or alarm.get("kind", "")),
                )
                mark_candidate(u, fp)
                stats["candidates"] += 1
            if unit_assumed:
                add_assumption(
                    u,
                    "stub_contract",
                    f"{len(unit_assumed)} property status(es) 'Considered valid' (libc/stub specifications) under Eva.",
                )
            if unit_invalids:
                verdict = "invalid"
            elif unit_others:
                verdict = "other"
            elif unit_unknowns:
                verdict = "unknown"
            elif has_props and not unit_deads:
                verdict = "valid"
            elif unit_deads:
                verdict = "dead"
            else:
                verdict = "none"
            _unit_eva_verdicts(u)[module] = verdict
            if verdict == "valid" and (eva_machdep or eva_headers or eva_use_spec):
                _record_eva_audit(
                    u,
                    module,
                    machdep=eva_machdep,
                    header_digests=eva_headers,
                    use_spec=eva_use_spec,
                    tool_output=tool_output,
                )
            if unit_invalids:
                continue
            if unit_others:
                # Inconsistent or unrecognized statuses settle nothing: the unit stays open for WP.
                statuses = sorted({str(a.get("status") or "?") for a in unit_others if isinstance(a, dict)})
                add_evidence(
                    u,
                    "eva",
                    "run_eva_slice.py",
                    "eva_unclassified_status",
                    False,
                    tool_output,
                    f"{where}{len(unit_others)} property status(es) Eva left unclassified "
                    f"({', '.join(statuses)[:120]}); not credited.",
                )
            if unit_unknowns:
                add_evidence(
                    u,
                    "eva",
                    "run_eva_slice.py",
                    "eva_unknown",
                    False,
                    tool_output,
                    f"{where}{len(unit_unknowns)} RTE obligation(s) remain Unknown; queued for WP.",
                )
            elif verdict == "valid":
                summary_msg = "Every RTE obligation in this function is Valid under Eva"
                if reduced_checks:
                    summary_msg += f" (reduced_checks: {', '.join(reduced_checks)})"
                add_evidence(u, "eva", "run_eva_slice.py", "eva_all_valid", True, tool_output, f"{where}{summary_msg}.")
                if reduced_checks:
                    # Say what each reduced check means only when it is the one in force: most runs only
                    # carry -no-warn-unsigned-downcast (C11 modular conversions).
                    recursion = any("assigns" in rc or "recursi" in rc for rc in reduced_checks)
                    add_assumption(
                        u,
                        "boundary_assumption",
                        f"Eva slice '{module}' ran with reduced checks ({', '.join(reduced_checks)})"
                        + (
                            "; recursive or missing assigns specifications were treated as warnings."
                            if recursion
                            else "."
                        ),
                    )
                if fn in combined_fns:
                    add_assumption(
                        u,
                        "boundary_assumption",
                        f"Eva slice '{module}': some obligations here are discharged by per-obligation combination "
                        "of tuning runs, each Valid in a complete run of the same sources and harness.",
                    )
            elif unit_others:
                pass
            elif unit_deads:
                add_evidence(
                    u,
                    "eva",
                    "run_eva_slice.py",
                    "eva_dead",
                    False,
                    tool_output,
                    f"{where}Properties are dead under the module harness: function not reached from eva_main "
                    "(harness gap).",
                )
            else:
                add_evidence(
                    u,
                    "eva",
                    "run_eva_slice.py",
                    "eva_no_properties",
                    False,
                    tool_output,
                    "Eva reported no property for this function (trivial or not reached).",
                )

        for alarm in report.get("invalid_alarms", []):
            if id(alarm) in consumed or not isinstance(alarm, dict):
                continue
            consumed.add(id(alarm))
            _ingest_unscheduled_eva_invalid(units, candidates, alarm, module, tool_output, unit_module, index)
            stats["candidates"] += 1

    # Each touched unit's Eva status, from every module's verdict: covered only when some module's
    # harness proves every RTE obligation in it and none leaves one Unknown, Invalid or unclassified.
    # An L4-L6 unit follows the same rule over the checks MetAcsl generated for its properties
    # (_ingest_eva_meta), unless the model decided it violated or its taint check is open.
    for cid in sorted(touched):
        u = units[cid]
        verdicts = (u.get("bookkeeping") or {}).get("eva_verdicts") or {}
        valid = sorted(m for m, v in verdicts.items() if v == "valid")
        blocking = sorted(m for m, v in verdicts.items() if v in EVA_BLOCKING)
        established = bool(valid) and not blocking and not _eva_meta_cover_barred(u, meta_facts)
        u["assumptions"] = [
            a
            for a in u["assumptions"]
            if not (
                a.get("kind") == "boundary_assumption"
                and str(a.get("description") or "").startswith("Eva result holds")
            )
        ]
        if established:
            names = ", ".join(f"'{m}'" for m in valid)
            add_assumption(
                u,
                "boundary_assumption",
                f"Eva result holds for calling contexts reachable from eva_main of module{'s' if len(valid) > 1 else ''} {names}.",
            )
            if u["status"] in ("planned", "blocked"):
                u["status"] = "covered"
                u["unresolved"] = []
                stats["covered"] += 1
            continue
        u["assumptions"] = [
            a
            for a in u["assumptions"]
            if not (
                a.get("kind") == "boundary_assumption"
                and str(a.get("description") or "").startswith(_EVA_ASSUMPTION_PREFIXES)
            )
        ]
        if blocking and u["status"] in ("covered", "candidate") and _wp_cover_is_no_goal(u):
            # WP gave the no-goal credit before this report opened a check of the unit. An Invalid
            # check has already made the unit a candidate: only the credit is left to take away.
            if _withdraw_no_goal_credit(u, blocking):
                stats["reopened"] = stats.get("reopened", 0) + 1
        elif u["status"] == "covered" and not _wp_discharged(u):
            # Covered by Eva alone, and a module's report no longer establishes it (a repaired harness
            # reaching new contexts, or another module's harness leaving obligations open): open again.
            u["status"] = "planned"
            u["agent_id"] = None
            u["unresolved"] = []
            why = ", ".join(f"'{m}'" for m in blocking) or "none proves it"
            what = (
                "check of this unit's properties"
                if u["obligation_class"] in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
                else "RTE obligation"
            )
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_cover_withdrawn",
                False,
                (u["evidence"][-1] or {}).get("tool_output") if u["evidence"] else None,
                f"Eva no longer proves every {what} here (module(s) leaving obligations open: {why}); back to planned.",
            )
            stats["reopened"] = stats.get("reopened", 0) + 1
    commit(units, candidates)
    return stats


def _eva_alarm_path(alarm: dict) -> str:
    """Repository-relative file of an Eva report row ('' when the row carries no file)."""
    raw_file = str(alarm.get("file") or "").replace("\\", "/").strip()
    raw_dir = str(alarm.get("directory") or "").replace("\\", "/").strip().rstrip("/")
    if raw_file and raw_dir and raw_dir != "." and not raw_file.startswith("/"):
        raw_file = f"{raw_dir}/{raw_file}"
    return normalize_file(raw_file) if raw_file else ""


def _ingest_unscheduled_eva_invalid(
    units: dict[str, dict],
    candidates: dict[str, dict],
    alarm: dict,
    module: str,
    tool_output: str,
    unit_module: str | None = None,
    index: dict[str, list[tuple[int, int, str]]] | None = None,
) -> None:
    """
    An Eva Invalid alarm no scheduled rte unit took (remediation plan H7), mirroring the fuzz path:
    a deferred (Tier 3) unit of the function is linked and becomes `candidate`; a function with no
    eligible unit (out_of_scope / not_applicable / unseeded / harness code) still gets an unlinked
    `needs_validation` candidate rather than being dropped. `module` is the report's harness module
    (the candidate's), `unit_module` the DAG module it belongs to (default: the same).
    """
    unit_module = unit_module or module
    index = _dag_line_index() if index is None else index
    fn = str(alarm.get("function") or "")
    alarm_file = _eva_alarm_path(alarm)
    linked_units = [
        u
        for u in units_for_function(units, alarm_file, fn)
        if u["obligation_class"] == "rte"
        and u["status"] not in ("out_of_scope", "not_applicable")
        and _alarm_in_file(alarm, u["file"])
    ]
    kind = alarm.get("kind", "")
    annotation = alarm.get("annotation", "")
    line = int(alarm.get("line") or 0)
    prop = {"kind": kind or "assertion", "predicate": annotation}
    if linked_units:
        u_file = linked_units[0]["file"]
        fp = make_fingerprint(u_file, fn, kind, annotation)
        cand = upsert_candidate(
            candidates,
            fp,
            "eva",
            "needs_validation",
            module,
            {"file": normalize_file(u_file), "line": line, "function": fn},
            prop,
            [],
            tool_output,
            [u["coverage_id"] for u in linked_units],
            # Same note the module / cross-module loops write once the unit is `candidate`, so
            # re-ingesting the report is a no-op.
            "Eva Invalid status without a concrete witness input"
            if linked_units[0]["module"] == unit_module
            else f"Eva Invalid status in cross-module slice '{module}' without a concrete witness input",
            site=_candidate_site(u_file, line, fn, index),
        )
        fp = cand["fingerprint"]
        for u in linked_units:
            _unit_eva_verdicts(u)[module] = "invalid"
            add_evidence(
                u,
                "eva",
                "run_eva_slice.py",
                "eva_invalid",
                False,
                tool_output,
                f"Eva slice '{module}' reports Invalid at line {alarm.get('line')}: {annotation[:200] or kind}",
            )
            mark_candidate(u, fp)
        return
    file = alarm_file or "unknown"
    function = fn or "unknown_function"
    fp = make_fingerprint(file, function, kind, annotation)
    upsert_candidate(
        candidates,
        fp,
        "eva",
        "needs_validation",
        module,
        {"file": file, "line": line, "function": function},
        prop,
        [],
        tool_output,
        [],
        f"Eva Invalid status without a concrete witness input; no ledger unit for {file}#{function}::rte "
        "(out of scope, not applicable, harness or unseeded code)",
        site=_candidate_site(file, line, function, index),
    )


@ledger_locked
def cmd_ingest_wp(paths: list[Path], sweep: bool = False) -> dict:
    """
    Ingest WP reports. With `sweep`, each report is the trusted end-of-run re-proof of its function
    (`pipeline_make.py sweep`): a WP-covered unit the report does not credit again, whatever the
    reason (unproven goals, analysis or ACSL error, unmet limits, a missing report), stops counting
    as covered and becomes `blocked`.
    """
    units, candidates = load_state()
    stats = {"reports": 0, "covered": 0, "blocked": 0}
    credited: set[str] = set()
    sweep_checks: list[tuple[str, str, list[str]]] = []
    meta_facts = _meta_facts()
    for path in paths:
        report = load_json_strict(path)
        if "function" not in report or "status" not in report or report.get("mode") == "guardrail":
            continue
        stats["reports"] += 1
        tool_output = rel(str(path))
        fn = report["function"]
        targets = [u for u in units_for_function(units, report.get("file", ""), fn) if u["status"] not in NO_TOUCH]
        if sweep:
            wp_covered = [
                u["coverage_id"]
                for u in targets
                if u["status"] == "covered"
                and any(e.get("phase") == "wp" and e.get("discharging") for e in u.get("evidence") or [])
            ]
            sweep_checks.append((str(report["status"]), tool_output, wp_covered))
        models = wp_report_models(report)
        model_problem = next((p for p in map(wp_model_problem, models) if p), None)
        model_assumption = next((a for a in map(wp_model_assumption, models) if a), None)
        if report["status"] == "all_proven" and model_problem:
            # A model that is not evidence (`cast`, `Hoare`, `nat`, ...), including a report written
            # before run_wp_function.py refused the model itself: the proof is unsound.
            soundness = dict(report.get("soundness") or {})
            soundness["tier_b_unsound"] = [*(soundness.get("tier_b_unsound") or []), model_problem]
            report = {**report, "status": "unsound_proof", "soundness": soundness}
        if report["status"] == "acsl_syntax_error":
            for u in targets:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_acsl_syntax_error",
                    False,
                    tool_output,
                    "ACSL kernel check failed; WP did not run.",
                )
            continue
        if report["status"] == "analysis_error":
            # Frama-C was killed or crashed (OOM, wall-clock limit): no goal was decided, so the
            # unit status is left to the scheduler (retry once, then blocked).
            reason = str(report.get("reason") or "unknown")
            for u in targets:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_analysis_error",
                    False,
                    tool_output,
                    f"WP did not complete ({reason}); no goal was credited.",
                    details={"reason": reason},
                )
            continue
        if report["status"] in ("wp_aborted", "unsound_proof"):
            soundness = report.get("soundness", {})
            issues = (
                soundness.get("tier_a_aborts", [])
                + soundness.get("tier_a_abort_errors", [])
                + soundness.get("tier_b_unsound", [])
                + soundness.get("tier_b_unsound_warnings", [])
                + soundness.get("memory_model_hypotheses", [])
                + [
                    f"Memory model hypotheses for function '{fn_name}'"
                    for fn_name in soundness.get("checked_memory_model_functions", [])
                ]
                + soundness.get("unproven_global_lemmas", [])
            )
            summary = "; ".join(issues[:3]) if issues else f"WP reported {report['status']}"
            for u in targets:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    f"wp_{report['status']}",
                    False,
                    tool_output,
                    f"WP soundness gate rejected proof ({report['status']}): {summary[:220]}",
                )
                if u["status"] != "candidate":
                    u["status"] = "blocked"
                    u["unresolved"] = list(
                        dict.fromkeys(f"{report['status']}: {msg[:180]}" for msg in (issues[:10] or [summary]))
                    )
                    stats["blocked"] += 1
            continue
        soundness = report.get("soundness", {})
        by_class = report.get("by_obligation_class", {})
        all_proven = report["status"] == "all_proven"
        raw_limits = report.get("limits")
        limits_problem = wp_limits_problem(raw_limits)
        # Every branch that reads the limits is guarded by `all_proven` after the `limits_problem` branch,
        # so it only runs on a dict; the fallback just keeps that visible to the type checker.
        limits: dict = raw_limits if isinstance(raw_limits, dict) else {}
        wp_machdep = str(report.get("machdep") or "").strip() or None
        wp_headers = _clean_header_digests(report.get("header_digests"))
        raw_reqs = limits.get("requires_clauses") if "requires_clauses" in limits else report.get("requires_clauses")
        wp_requires: list[str] | None = (
            [
                str(c).strip()
                for c in raw_reqs
                if isinstance(c, str) and str(c).strip() and not is_trivial_predicate(str(c))
            ]
            if isinstance(raw_reqs, list)
            else None
        )
        frame_problem = wp_frame_problem(report) if all_proven else None
        unproven_by_class: dict[str, list[dict]] = {}
        for g in report.get("unproven_goals", []):
            unproven_by_class.setdefault(g.get("obligation_class", "rte"), []).append(g)

        for u in targets:
            if u["status"] == "candidate":
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    f"wp_{report['status']}",
                    False,
                    tool_output,
                    "WP result recorded on a unit with an open candidate; candidate verdict takes precedence.",
                )
                continue
            if _decided_violation(u):
                # Decided from the model (plan step M2): no WP result outweighs the literal it was shown.
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    f"wp_{report['status']}",
                    False,
                    tool_output,
                    "WP result recorded on a unit decided violated from the model; not credited.",
                )
                continue
            if _decided_only(u):
                # Every property of the unit was decided from the model: WP has no goal of it to report.
                continue
            if _taint_open(u):
                # Plan step M3: Eva's taint domain says a copy of the secret may reach a sink here.
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    f"wp_{report['status']}",
                    False,
                    tool_output,
                    f"WP result recorded on a unit whose Eva taint check is open (module(s) "
                    f"{', '.join(_taint_open(u))}); not credited.",
                )
                continue
            gaps = _meta_unchecked(u, meta_facts)
            if gaps:
                # Package E: a site the property does not check (an initializer call no check could be
                # written for, a caller left out of the targets). A goal proven elsewhere in the
                # function, or none at all, says nothing about it.
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_meta_unchecked",
                    False,
                    tool_output,
                    f"WP result recorded on a unit whose property is not checked everywhere in the function: "
                    f"{gaps[0]}; not credited."[:400],
                )
                if u["status"] != "blocked":
                    stats["blocked"] += 1
                u["status"] = "blocked"
                u["unresolved"] = [f"not checked: {g}"[:240] for g in gaps[:10]]
                continue
            cls = u["obligation_class"]
            counts = by_class.get(cls)
            if counts and counts.get("unproven", 0) > 0:
                goals = unproven_by_class.get(cls, [])
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_unproven",
                    False,
                    tool_output,
                    f"{counts['unproven']} goal(s) unproven, {counts.get('proven', 0)} proven.",
                )
                u["status"] = "blocked"
                u["unresolved"] = list(
                    dict.fromkeys(
                        f"unproven {g.get('kind') or 'goal'} at line {g.get('line')}: {(g.get('annotation') or '')[:160]}".strip()
                        for g in goals[:10]
                    )
                ) or [f"{counts['unproven']} unproven goal(s)"]
                stats["blocked"] += 1
            elif all_proven and limits_problem:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_limits_unmet",
                    False,
                    tool_output,
                    f"Proof not credited: {limits_problem}.",
                )
            elif all_proven and cls in limits.get("classes_without_real_clause", []):
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_trivial_clause_only",
                    False,
                    tool_output,
                    f"Every {cls} clause holds whatever the function does "
                    f"({', '.join(limits.get('trivial_layer_clauses', []))}); not credited.",
                )
            elif all_proven and cls == "l3_frame" and frame_problem:
                # Both credits below (proven goals of the class, and none left by Qed) need a frame to be about.
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    frame_problem[0],
                    False,
                    tool_output,
                    f"Frame not credited: {frame_problem[1]}. The unit stays open until WP proves an `assigns` "
                    "clause of the function's own contract.",
                )
            elif (
                all_proven
                and cls in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
                and (not_evaluated := _meta_not_evaluated(u, report, bool(counts)))
            ):
                # Before both credits below: proven goals of the class, and none left by MetAcsl's simplification.
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_meta_not_evaluated",
                    False,
                    tool_output,
                    f"Not credited: {not_evaluated}."[:400],
                )
            elif counts and (counts.get("proven", 0) + counts.get("proven_under_hyp", 0)) > 0 and all_proven:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_proven",
                    True,
                    tool_output,
                    f"{counts.get('proven', 0)} goal(s) proven, {counts.get('proven_under_hyp', 0)} valid under hypotheses.",
                    details={"limits": limits},
                )
                add_wp_limit_assumptions(u, limits, report["function"], model_assumption)
                if counts.get("proven_under_hyp", 0):
                    add_assumption(
                        u,
                        "valid_under_hyp",
                        f"{counts['proven_under_hyp']} goal(s) valid under hypotheses (callee contracts); resolved by the proof audit.",
                    )
                if soundness.get("reduced_checks"):
                    add_assumption(
                        u,
                        "other",
                        f"WP run with reduced RTE check flags: {', '.join(soundness['reduced_checks'])}.",
                    )
                if soundness.get("assumed_function_pointer_goals"):
                    add_assumption(
                        u,
                        "other",
                        f"WP assumed degenerated \\valid_function goals: {len(soundness['assumed_function_pointer_goals'])} goal(s).",
                    )
                _record_wp_audit(
                    u,
                    models=models,
                    machdep=wp_machdep,
                    header_digests=wp_headers,
                    requires_clauses=wp_requires,
                    tool_output=tool_output,
                )
                u["status"] = "covered"
                u["unresolved"] = []
                credited.add(u["coverage_id"])
                stats["covered"] += 1
            elif cls in ("rte", "l2_termination", "l3_frame") and all_proven and not counts:
                ev_result = "wp_no_rte_goals" if cls == "rte" else "wp_qed_simplified"
                ev_summary = (
                    "WP generated no RTE goal for this function."
                    if cls == "rte"
                    else f"WP soundness passed and Qed discharged {cls} with zero remaining prover goals."
                )
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    ev_result,
                    True,
                    tool_output,
                    ev_summary,
                    details={"limits": limits},
                )
                add_wp_limit_assumptions(u, limits, report["function"], model_assumption)
                if soundness.get("reduced_checks"):
                    add_assumption(
                        u,
                        "other",
                        f"WP run with reduced RTE check flags: {', '.join(soundness['reduced_checks'])}.",
                    )
                _record_wp_audit(
                    u,
                    models=models,
                    machdep=wp_machdep,
                    header_digests=wp_headers,
                    requires_clauses=wp_requires,
                    tool_output=tool_output,
                )
                u["status"] = "covered"
                u["unresolved"] = []
                credited.add(u["coverage_id"])
                stats["covered"] += 1
            elif (
                cls in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
                and all_proven
                and not counts
                and _meta_decided_statically(u, report)
                and (bar := _meta_no_goal_bar(u, meta_facts))
            ):
                # No goal, and something says an instance is open (docs/troubleshooting/eva.md) or an
                # in-code check of the function was not among the goals: the unit keeps its status,
                # and the next Eva report or a WP run with a goal decides.
                names = ", ".join(sorted((u.get("bookkeeping") or {}).get("security_properties") or []))
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    bar[0],
                    False,
                    tool_output,
                    f"MetAcsl loaded {names} and left no {cls} goal in this function, but {bar[1]}; not credited."[
                        :400
                    ],
                )
            elif (
                cls in _facade_attr("METACSL_CLASSES", METACSL_CLASSES)
                and all_proven
                and not counts
                and _meta_decided_statically(u, report)
            ):
                # MetAcsl's -meta-simpl drops an instance it decides statically: no goal is left, the
                # property still holds in this function (docs/troubleshooting/security-properties.md, M1).
                names = ", ".join(sorted((u.get("bookkeeping") or {}).get("security_properties") or []))
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_meta_simplified",
                    True,
                    tool_output,
                    f"MetAcsl loaded {names} and decided every instance in this function statically "
                    f"(no {cls} goal left); WP soundness passed.",
                    details={"limits": limits},
                )
                add_wp_limit_assumptions(u, limits, report["function"], model_assumption)
                _record_wp_audit(
                    u,
                    models=models,
                    machdep=wp_machdep,
                    header_digests=wp_headers,
                    requires_clauses=wp_requires,
                    tool_output=tool_output,
                )
                u["status"] = "covered"
                u["unresolved"] = []
                credited.add(u["coverage_id"])
                stats["covered"] += 1
            elif counts and not all_proven:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_function_incomplete",
                    False,
                    tool_output,
                    f"Goals of class {cls} are proven, but the function proof is incomplete; not credited.",
                )
            else:
                add_evidence(
                    u,
                    "wp",
                    "run_wp_function.py",
                    "wp_no_credited_goals",
                    False,
                    tool_output,
                    f"No WP goal could be credited to {cls}.",
                )
    for status, tool_output, wp_covered in sweep_checks:
        for cid in wp_covered:
            u = units[cid]
            if cid in credited or u["status"] != "covered":
                continue
            add_evidence(
                u,
                "wp",
                "pipeline_make.py",
                "wp_sweep_not_reproven",
                False,
                tool_output,
                f"The trusted end-of-run re-proof did not re-establish this unit (WP status: {status}).",
            )
            u["status"] = "blocked"
            u["unresolved"] = [f"wp-sweep re-proof did not re-establish this unit (WP status: {status})"]
            stats["blocked"] += 1
    commit(units, candidates)
    return stats


@ledger_locked
def cmd_mark_carried(report: Path, entry: str, key: str) -> dict:
    """
    Record that the covered units a WP report just credited (`ingest-wp <report>`) were carried
    forward from an earlier run's wp-sweep (scripts/proof_carry.py) and re-proven on the current
    tree: their discharging WP evidence from that report becomes `carried_forward_reproven`, with
    the restored cache entry (`entry`, run-relative) and its key under `details.proof_carry`. The
    credit itself still comes from the re-proof; this only names where the contract came from.
    """
    units, candidates = load_state()
    tool_output = rel(str(report))
    marked: list[str] = []
    for cid in sorted(units):
        u = units[cid]
        if u["status"] != "covered":
            continue
        for ev in u.get("evidence") or []:
            if ev.get("phase") == "wp" and ev.get("discharging") and ev.get("tool_output") == tool_output:
                ev["result"] = "carried_forward_reproven"
                ev["producer"] = "proof_carry.py"
                if not str(ev.get("summary") or "").startswith("Carried forward"):
                    ev["summary"] = (
                        "Carried forward from an earlier run's wp-sweep and re-proven on the current tree: "
                        f"{ev.get('summary') or ''}"
                    ).strip()
                details = ev.setdefault("details", {})
                details["proof_carry"] = {"entry": rel(entry), "key": key}
                if cid not in marked:
                    marked.append(cid)
    if marked:
        commit(units, candidates)
    return {"report": tool_output, "marked": marked}


def _add_related(cand: dict, other_fp: str, reason: str) -> bool:
    """Record a `related` link on a candidate, once per other fingerprint. True when it was added."""
    related = cand.setdefault("related", [])
    if any(r.get("fingerprint") == other_fp for r in related):
        return False
    related.append({"fingerprint": other_fp, "reason": reason})
    return True


@ledger_locked
def cmd_link_related(index_path: Path) -> dict:
    """
    D1b: link candidates that other engines report on one reproducer. A replay index entry's
    `cross_engine.failures` names the failures its reproducer makes on the other engine. A failure whose
    fingerprint keys another candidate, or is one of its observations, and that lies in the same file and
    function as the entry's candidate, gives both candidates a `related` entry, once. The verifier then sees
    one bug (D17: the second is rejected as `duplicate`).
    """
    index = load_json_strict(index_path)
    units, candidates = load_state()
    owner: dict[str, str] = {}
    for key, cand in candidates.items():
        owner.setdefault(key, key)
        for obs in cand.get("observations") or []:
            owner.setdefault(obs["fingerprint"], key)
    links = 0
    for entry_fp, entry in (index.get("by_fingerprint") or {}).items():
        cross = entry.get("cross_engine") if isinstance(entry, dict) else None
        found = candidates.get(entry_fp)
        if not isinstance(cross, dict) or found is None:
            continue
        loc = found.get("location") or {}
        file, function = normalize_file(loc.get("file") or ""), loc.get("function")
        for failure in cross.get("failures") or []:
            other_key = owner.get(str(failure.get("fingerprint") or ""))
            if other_key is None or other_key == entry_fp:
                continue
            if normalize_file(str(failure.get("file") or "")) != file or failure.get("function") != function:
                continue
            reason = (
                f"cross-engine replay: {cross.get('engine')} fails at "
                f"{failure.get('file')}:{failure.get('line')} on the same reproducer"
            )
            links += _add_related(found, other_key, reason)
            links += _add_related(candidates[other_key], entry_fp, reason)
    if links:
        commit(units, candidates)
    return {"index": str(index_path), "links_added": links}
