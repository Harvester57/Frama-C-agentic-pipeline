"""Agent result completion, contract negotiation lifecycle, and verifier/breaker handling for wp_scheduler."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acsl_ast  # noqa: E402
import crash_triage  # noqa: E402
import loop_seeds  # noqa: E402
import phase0_gates  # noqa: E402
import workspace_overlay  # noqa: E402
from framac_common import (  # noqa: E402
    EVA_REPORT_MAX_BYTES,
    ArtifactError,
    atomic_write_json,
    eva_alarm_in_file,
    load_agent_result_json,
    load_json_optional,
    run_lock,
    utc_now,
)
from promote_artifact import promote_file  # noqa: E402
from wp_scheduler_dispatch import _replay_reports, _requests  # noqa: E402
from wp_scheduler_graph import (  # noqa: E402
    DEFAULT_CONTRACT_CLAUSE,
    _module_verify_verdicts,
    _negotiate_deps,
    _negotiate_skip_verdict,
    _sync,
    _verify_task_belongs_to_module,
)
from wp_scheduler_state import (  # noqa: E402
    _INCOMPLETE_SUFFIX_RE,
    _STARTS_WITH_ACSL_CLAUSE_RE,
    _TOLERATED,
    DEPS,
    EVA_DIR,
    HARNESS_DIR,
    MAX_ANALYSIS_ERRORS,
    MAX_INGEST_ERRORS,
    MAX_INVALID_RESULTS,
    MAX_NEGOTIATION_ROUNDS_PER_CALLEE,
    MAX_NEGOTIATIONS_PER_PAIR,
    NEGOTIATION_CLOSED_AFTER_DISPATCH,
    NOT_DISPATCHED,
    PROVER_KINDS,
    REPLAY_DIR,
    REQUESTS,
    TERMINAL,
    Ctx,
    SchedulerError,
    _event,
    _facade_attr,
    _finish,
    _job_sidecar,
    _key,
    _load_report,
    _memory_deferral,
    _memory_too_small,
    _new_task,
    _park_units,
    _release_units,
    _reopen,
    _repair_verify_deps,
    _try,
    _validate_result_for_task,
    _verify_harness_module,
    load_schedule,
    norm_path,
    save_schedule,
)

# ---------------------------------------------------------------------------
# complete
# ---------------------------------------------------------------------------


def _load_result(path: Path, task: dict, agent_id: str) -> tuple[dict | None, list[str]]:
    try:
        res = load_agent_result_json(path)
    except ArtifactError as exc:
        return None, [str(exc)]
    errors = _validate_result_for_task(res, task, agent_id)
    if not isinstance(res, dict):
        return None, errors
    return res, errors


def _find_agent_wp_report(agent_id: str, res: dict, function: str) -> str | None:
    prefix = f"agents/{agent_id}/scratch/"
    paths = []
    for ev in res.get("evidence") or []:
        p = str((ev or {}).get("tool_output") or "").replace("\\", "/")
        if p.startswith(prefix) and p.endswith(".json") and p not in paths:
            paths.append(p)
    default = f"{prefix}wp_{function}.json"
    if default not in paths:
        paths.append(default)
    for p in paths:
        path = Path(p)
        if path.is_symlink() or not path.is_file():
            continue
        data = _load_report(path)
        if data and "status" in data and data.get("function") == function and data.get("mode") != "guardrail":
            return p
    return None


def _promote_agent_wp(task: dict, agent_id: str, res: dict, errors: list) -> tuple[str | None, dict | None]:
    """
    Promote the agent's own WP report into agents/<id>/artifacts/ (symlink, size and TOCTOU checks),
    rewriting its `file` to the repository path so ingestion matches the right unit even when
    same-named static functions exist.
    """
    src = _find_agent_wp_report(agent_id, res, task["function"])
    if src is None:
        return None, None
    promoted = _try(
        errors,
        f"promote {src}",
        _facade_attr("promote_file", promote_file),
        Path.cwd(),
        agent_id,
        src,
        kind="artifact",
        dest_name=f"wp_{task['function']}.json",
    )
    if not promoted:
        return None, None
    dest = Path(promoted["dest"])
    report = _load_report(dest)
    if report is None:
        errors.append(f"{dest.as_posix()}: unreadable WP report")
        return None, None
    if report.get("file") != task["file"]:
        report["agent_file"] = report.get("file")
        report["file"] = task["file"]
        atomic_write_json(dest, report)
    return dest.as_posix(), report


LOOP_SEEDS_MAX_BYTES = 1 << 20


def _promote_loop_seeds(task: dict, agent_id: str, errors: list) -> str | None:
    """
    Keep the prover's loop-seeds report (loop_seeds.py) under workspace/reports/loop_seeds/, so a run
    records which seeds each prover was offered. Hints only: nothing that decides a status reads it,
    and a missing or malformed report is simply not copied.
    """
    function = str(task.get("function") or "")
    src = Path("agents") / agent_id / "scratch" / f"loop_seeds_{function}.json"
    try:
        if src.is_symlink() or not src.is_file() or src.stat().st_size > LOOP_SEEDS_MAX_BYTES:
            return None
    except OSError:
        return None
    data = _load_report(src)
    if not data or data.get("function") != function or not isinstance(data.get("candidates"), list):
        return None
    dest = loop_seeds.default_out_json(task.get("module"), function)
    promoted = {**data, "agent_id": agent_id, "agent_file": data.get("file"), "file": task.get("file")}
    _try(errors, f"promote {src.as_posix()}", atomic_write_json, dest, promoted)
    return dest.as_posix() if dest.is_file() else None


def _resolve_request(errors: list, rid: str, status: str, note: str) -> None:
    _try(errors, f"resolve {rid}", DEPS.resolve_request, REQUESTS, rid, status, note)


def _emit_negotiations(
    state: dict, ctx: Ctx, caller: dict, new_requests: list[dict], out: dict, dry_run: bool = False
) -> None:
    """
    Each new strengthening request becomes (or joins) negotiate:<callee> right away, capped per pair.
    `dry_run` (an in-memory sync, `status`) leaves the request store alone.
    """
    tasks = state["tasks"]
    caller_key = _key(caller)

    def resolve(errors: list, rid: str, status: str, note: str) -> None:
        if not dry_run:
            _resolve_request(errors, rid, status, note)

    for req in new_requests:
        rid = str(req.get("id"))
        name = str(req.get("callee_function") or "")
        cfile = norm_path(req.get("callee_file") or "")
        defs = ctx.resolve(name, caller["file"]) if name else []
        match = [d for d in defs if d[0] == cfile] or defs
        if not match and cfile and name:
            match = [(cfile, name, ctx.file_module.get(cfile, ""))]
        if not match:
            resolve(
                out["errors"],
                rid,
                "rejected_by_callee",
                "not dispatched: callee not found in the ledger or the call graph",
            )
            continue
        cfile, cname, cmod = match[0]
        key = f"{cfile}#{cname}"
        if key == caller_key:
            resolve(
                out["errors"],
                rid,
                "rejected_by_callee",
                "not dispatched: a function cannot strengthen its own contract by request",
            )
            continue
        neg_verdict = _facade_attr("_negotiate_skip_verdict", _negotiate_skip_verdict)(
            ctx.fn_units(cfile, cname), set(), ctx.verifiability(cfile, cname)
        )
        if neg_verdict:
            resolve(
                out["errors"],
                rid,
                "rejected_by_callee",
                f"not dispatched: callee {key} is {neg_verdict}",
            )
            out.setdefault("negotiations_skipped", []).append({"request": rid, "callee": key, "reason": neg_verdict})
            continue
        existing = tasks.get(f"negotiate:{key}")
        if existing is not None and _negotiation_capped(existing):
            # Whatever its state: a terminal task would reopen, a pending one is refused at dispatch, and a
            # running one is the last round, so the request would only wait for a round that never comes.
            resolve(out["errors"], rid, "rejected_by_callee", f"{NOT_DISPATCHED} {_negotiation_cap_reason(existing)}")
            out.setdefault("negotiations_capped", []).append({"request": rid, "callee": key})
            continue
        pair = f"{caller['id']}|{key}"
        count = int(state["negotiation_counts"].get(pair, 0))
        if count >= MAX_NEGOTIATIONS_PER_PAIR:
            resolve(
                out["errors"],
                rid,
                "rejected_by_callee",
                f"not dispatched: negotiation cap ({MAX_NEGOTIATIONS_PER_PAIR}) reached for {caller_key} -> {key}",
            )
            out.setdefault("negotiations_capped", []).append({"request": rid, "callee": key})
            continue
        state["negotiation_counts"][pair] = count + 1
        tid = f"negotiate:{key}"
        header = norm_path(req.get("header_file") or "") or None
        task = tasks.get(tid)
        if task is None:
            task = _new_task(
                state,
                tid,
                "negotiate",
                cname,
                module=cmod,
                file=cfile,
                function=cname,
                header=header,
                requests=[rid],
                callers=[caller["id"]],
                followup_requests=[],
                followup_callers=[],
                merge_attempts=0,
                analysis_errors=0,
                invalid_results=0,
            )
            task["deps"] = _negotiate_deps(state, ctx, task)  # the callee's prove task, else what it would wait on
        elif task["state"] == "pending":
            task["requests"] = list(dict.fromkeys([*task.get("requests", []), rid]))
            task["callers"] = list(dict.fromkeys([*task.get("callers", []), caller["id"]]))
            task["header"] = header or task.get("header")
        elif task["state"] in TERMINAL:
            task.update(requests=[rid], callers=[caller["id"]], header=header or task.get("header"))
            _reopen(state, task, f"new strengthening request {rid}")
            task["deps"] = _negotiate_deps(state, ctx, task)
        else:  # running or merging: the next round handles it
            task.setdefault("followup_requests", []).append(rid)
            task.setdefault("followup_callers", []).append(caller["id"])
        out.setdefault("new_tasks", []).append(tid)


def _requeue_caller(state: dict, caller_id: str) -> bool:
    caller = state["tasks"].get(caller_id)
    if caller is None or caller["kind"] != "prove":
        return False
    caller["extra_deps"] = sorted(
        tid
        for tid, t in state["tasks"].items()
        if t["kind"] == "negotiate" and t["state"] not in TERMINAL and caller_id in (t.get("callers") or [])
    )
    if caller["state"] == "blocked":
        _reopen(state, caller, "a callee contract was strengthened on request")
        return True
    return False


def _negotiation_capped(task: dict) -> bool:
    """Whether the callee's negotiate task has used up its rounds (`MAX_NEGOTIATION_ROUNDS_PER_CALLEE`)."""
    return int(task.get("dispatches") or 0) >= MAX_NEGOTIATION_ROUNDS_PER_CALLEE


def _negotiation_cap_reason(task: dict) -> str:
    return (
        f"callee {_key(task)} reached the negotiation round cap "
        f"({int(task.get('dispatches') or 0)} dispatches, cap {MAX_NEGOTIATION_ROUNDS_PER_CALLEE})"
    )


def _negotiation_request_note(task: dict, rid: str, reason: str) -> str:
    """
    The resolution note of a request closed without a result of its own: `not dispatched:` only when no
    negotiate agent was ever handed the request (Tier 1 then leaves it out of "Known Dead Ends").
    """
    agents = (task.get("request_agents") or {}).get(str(rid))
    if agents:
        return f"{NEGOTIATION_CLOSED_AFTER_DISPATCH} to {agents[-1]}: {reason}"
    return f"{NOT_DISPATCHED} {reason}"


def _close_negotiation_unrun(
    state: dict,
    task: dict,
    new_state: str,
    outcome: str,
    reason: str,
    errors: list,
    *,
    persist: bool = True,
) -> None:
    """Close a negotiate task that will not run (again): its requests are rejected, each with its own note."""
    if persist:
        for rid in task.get("requests") or []:
            _resolve_request(errors, str(rid), "rejected_by_callee", _negotiation_request_note(task, str(rid), reason))
    prefix = NOT_DISPATCHED if not int(task.get("dispatches") or 0) else "not dispatched again:"
    _finish(state, task, new_state, outcome, reason=f"{prefix} {reason}")


def _open_followup_negotiation(state: dict, task: dict, out: dict) -> None:
    """Promote queued follow-up strengthening requests to the next round, unless the callee hit its round cap."""
    followups = list(dict.fromkeys(task.get("followup_requests") or []))
    if not followups:
        return
    followup_callers = list(dict.fromkeys(task.get("followup_callers") or []))
    task["followup_requests"], task["followup_callers"] = [], []
    if _negotiation_capped(task):
        reason = _negotiation_cap_reason(task)
        for rid in followups:
            _resolve_request(out["errors"], rid, "rejected_by_callee", _negotiation_request_note(task, rid, reason))
            out.setdefault("negotiations_capped", []).append({"request": rid, "callee": _key(task)})
        return
    task["requests"], task["callers"] = followups, followup_callers
    _reopen(state, task, "follow-up strengthening requests")


def _resolve_negotiation(state: dict, task: dict, applied: bool, note: str, out: dict) -> None:
    """
    Close a negotiation round: resolve its requests, requeue the callers whose request was applied.
    Follow-up requests get the next round, unless the callee is at its round cap.
    """
    status = "verified_and_applied" if applied else "rejected_by_callee"
    if note.startswith(NOT_DISPATCHED):
        # Every call site closes a round an agent was handed, so its requests were dispatched (libmnl run 1 closed
        # `req_0015` by hand with this prefix, and Tier 1 dropped it from "Known Dead Ends").
        note = f"{NEGOTIATION_CLOSED_AFTER_DISPATCH}: {note[len(NOT_DISPATCHED) :].strip()}"
    for rid in task.get("requests") or []:
        _resolve_request(out["errors"], rid, status, note)
    _finish(state, task, "done", "applied" if applied else "rejected", reason=note)
    requeued = [c for c in (task.get("callers") or []) if applied and _requeue_caller(state, c)]
    out.setdefault("negotiation", []).append({"task": task["id"], "status": status, "requeued_callers": requeued})
    _open_followup_negotiation(state, task, out)


_IDENT_LEAD_RE = re.compile(r"[A-Za-z_]\w*")


def _merged_contract_text_for_task(task: dict, requests: list[dict]) -> tuple[str | None, list[str]]:
    """
    Read the function's current merged contract across its source and header files in `workspace/work/`.
    Returns `(None, [])` when none of those files exist on disk (e.g., synthetic tests with no work tree),
    or `(contract_text, checked_files)` when at least one file exists.
    """
    fn = str(task.get("function") or "")
    if not fn:
        return None, []
    work_dir = Path("workspace/work")
    candidates: list[str] = []
    for raw in (
        task.get("file"),
        task.get("header"),
        *(r.get("header_file") for r in requests if isinstance(r, dict)),
        *(r.get("callee_file") for r in requests if isinstance(r, dict)),
    ):
        rel = norm_path(str(raw or ""))
        if rel and rel not in candidates:
            candidates.append(rel)
    existing = [rel for rel in candidates if (work_dir / rel).is_file()]
    if not existing:
        return None, []
    parts: list[str] = []
    for rel in existing:
        try:
            text = (work_dir / rel).read_text(encoding="utf-8", errors="replace")
            is_h = rel.endswith(".h")
            decls = acsl_ast.contract_declaration_spans(text, fn, is_header=is_h, path=rel)
            if decls:
                for decl in decls:
                    piece = acsl_ast.declaration_contract_text(decl, rel)
                    if piece and piece not in parts:
                        parts.append(piece)
            else:
                piece = acsl_ast.function_contract_text(text, fn, is_header=is_h, path=rel)
                if piece and piece not in parts:
                    parts.append(piece)
        except (acsl_ast.AcslError, OSError, ValueError):
            continue
    return "\n".join(parts), existing


def _parse_needed_clauses(needed_clause: str) -> list[tuple[str, str, str]]:
    """
    Parse ACSL `(kind, label, predicate)` tuples from a request's `needed_clause` after stripping
    any scheduler `[INCOMPLETE: ...]` suffix. Returns `[]` for empty or unparseable prose text.
    """
    cleaned = _INCOMPLETE_SUFFIX_RE.sub("", needed_clause or "").strip()
    if not cleaned or cleaned == DEFAULT_CONTRACT_CLAUSE:
        return []
    if not _STARTS_WITH_ACSL_CLAUSE_RE.match(cleaned) and "/*@" not in cleaned and "//@" not in cleaned:
        return []
    parsed = [(k, lab, pred) for k, lab, pred, _span in acsl_ast.iter_clauses(cleaned) if pred]
    if not parsed and not cleaned.endswith(";") and "*/" not in cleaned:
        parsed = [(k, lab, pred) for k, lab, pred, _span in acsl_ast.iter_clauses(cleaned + ";") if pred]
    return parsed


def _norm_acsl_pred(text: str) -> str:
    return acsl_ast._norm_clause(acsl_ast._strip_outer_parens((text or "").strip()))


def _pred_atoms(pred: str) -> list[str]:
    stripped = acsl_ast._strip_outer_parens((pred or "").strip())
    parts = acsl_ast._split_top_level(stripped, "&&")
    return [_norm_acsl_pred(p) for p in parts if p.strip()]


def _separated_covered(req_atom: str, merged_sep: list[list[str]]) -> bool:
    if not req_atom.startswith("\\separated(") or not req_atom.endswith(")"):
        return False
    inner = req_atom[len("\\separated(") : -1]
    want_roots = set()
    for arg in acsl_ast._split_top_level(inner, ","):
        m = _IDENT_LEAD_RE.match(arg.strip())
        if m:
            want_roots.add(m.group(0))
    if not want_roots:
        return False
    for args in merged_sep:
        have_roots = set()
        for arg in args:
            m = _IDENT_LEAD_RE.match(arg.strip())
            if m:
                have_roots.add(m.group(0))
        if want_roots <= have_roots:
            return True
    return False


def _clause_in_contract(
    req_kind: str,
    req_pred: str,
    merged_clauses: list[tuple[str, str, str]],
    merged_sep: list[list[str]],
) -> bool:
    """Whether one parsed `(kind, pred)` from `needed_clause` is present/satisfied in `merged_clauses`."""
    if req_kind == "assigns":
        req_a = acsl_ast._split_assigns(req_pred)
        req_locs = {acsl_ast._norm_clause(loc) for loc in req_a["locs"] if loc.strip()}
        if not req_locs:
            return True
        have_assigns = [acsl_ast._split_assigns(p) for k, _lab, p in merged_clauses if k == "assigns"]
        if not have_assigns:
            return False
        have_locs = {acsl_ast._norm_clause(loc) for cl in have_assigns for loc in cl["locs"] if loc.strip()}
        return all(loc in have_locs for loc in req_locs)

    same_kind = [p for k, _lab, p in merged_clauses if k == req_kind]
    if not same_kind:
        return False
    req_norm = _norm_acsl_pred(req_pred)
    have_full = {_norm_acsl_pred(p) for p in same_kind}
    if req_norm in have_full:
        return True
    have_atoms = {atom for p in same_kind for atom in _pred_atoms(p)}
    req_atoms = _pred_atoms(req_pred)
    if not req_atoms:
        return False
    for atom in req_atoms:
        if atom in have_atoms:
            continue
        if req_kind == "requires" and _separated_covered(atom, merged_sep):
            continue
        return False
    return True


def _missing_needed_clause(needed_clause: str, merged_contract: str) -> str | None:
    """
    Compare a request's `needed_clause` against `merged_contract` on disk.
    Returns `None` when satisfied (or when `needed_clause` is empty/prose on a non-empty contract),
    otherwise a concise description of the missing requested clause(s).
    """
    cleaned = _INCOMPLETE_SUFFIX_RE.sub("", needed_clause or "").strip()
    if not cleaned:
        return None
    merged_clauses = [(k, lab, p) for k, lab, p, _span in acsl_ast.iter_clauses(merged_contract) if p]
    if cleaned == DEFAULT_CONTRACT_CLAUSE:
        return None if merged_clauses else DEFAULT_CONTRACT_CLAUSE
    requested = _parse_needed_clauses(cleaned)
    if not requested:
        # Unparseable prose: fail-open if the function has a contract at all; reject if it has none.
        return None if merged_clauses else cleaned[:160]
    merged_sep = acsl_ast.extract_frame_clauses(merged_contract).get("separated") or []
    missing: list[str] = []
    for kind, label, pred in requested:
        if not _clause_in_contract(kind, pred, merged_clauses, merged_sep):
            prefix = f"{kind} {label}: " if label else f"{kind} "
            missing.append(f"{prefix}{' '.join(pred.split())}"[:160])
    return "; ".join(missing) if missing else None


def _resolve_noop_negotiation(state: dict, task: dict, aid: str, entry: dict, out: dict) -> None:
    """
    Resolve a negotiation whose merge changed no files (`modified_files == []`).
    Checks each open request's `needed_clause` against the function's current merged contract in
    `workspace/work/`. Satisfied requests are marked `verified_and_applied`; any request whose
    clause is absent from the merged contract is marked `rejected_by_callee` with a clear note
    and recorded in `task["merge_notes"]`.
    """
    req_ids = [str(rid) for rid in (task.get("requests") or [])]
    store = {str(r.get("id")): r for r in _requests()}
    reqs = [store[rid] for rid in req_ids if rid in store]
    merged_contract, checked_files = _merged_contract_text_for_task(task, reqs)
    if merged_contract is None:
        _resolve_negotiation(state, task, True, f"applied by {aid}; the parent WP re-check passed", out)
        return

    applied_rids: list[str] = []
    missing_items: list[dict[str, Any]] = []
    for rid in req_ids:
        req = store.get(rid)
        if req is None:
            applied_rids.append(rid)
            continue
        needed = str(req.get("needed_clause") or "")
        missing = _missing_needed_clause(needed, merged_contract)
        if missing is None:
            applied_rids.append(rid)
        else:
            missing_items.append(
                {
                    "id": rid,
                    "caller_function": str(req.get("caller_function") or ""),
                    "needed_clause": needed,
                    "missing": missing,
                }
            )

    if not missing_items:
        _resolve_negotiation(state, task, True, f"applied by {aid}; the parent WP re-check passed", out)
        return

    noop_note = [
        {
            "request": item["id"],
            "needed_clause": item["needed_clause"],
            "missing": item["missing"],
            "checked_files": checked_files,
        }
        for item in missing_items
    ]
    notes = dict(task.get("merge_notes") or {})
    notes["noop_missing_clauses"] = noop_note
    task["merge_notes"] = notes
    entry["merge_notes"] = notes

    for rid in applied_rids:
        _resolve_request(
            out["errors"],
            rid,
            "verified_and_applied",
            f"applied by {aid}; already present in merged contract and parent WP re-check passed",
        )
    for item in missing_items:
        note = f"no-op merge ({aid}): merged contract does not contain requested clause ({item['missing']})"
        _resolve_request(out["errors"], item["id"], "rejected_by_callee", note)

    missing_summary = "; ".join(f"{item['id']}: {item['missing']}" for item in missing_items)[:360]
    if applied_rids:
        applied_callers = {str((store.get(rid) or {}).get("caller_function") or "") for rid in applied_rids}
        missing_callers = {item["caller_function"] for item in missing_items}
        requeued = [
            c
            for c in (task.get("callers") or [])
            if (state["tasks"].get(c) or {}).get("function") in applied_callers
            and (state["tasks"].get(c) or {}).get("function") not in missing_callers
            and _requeue_caller(state, c)
        ]
        reason = (
            f"no-op merge ({aid}): applied {len(applied_rids)} request(s); "
            f"merged contract does not contain requested clause(s): {missing_summary}"
        )
        _finish(state, task, "done", "applied", reason=reason)
        out.setdefault("negotiation", []).append(
            {
                "task": task["id"],
                "status": "partially_applied",
                "applied_requests": applied_rids,
                "rejected_requests": [item["id"] for item in missing_items],
                "requeued_callers": requeued,
                "missing_clauses": noop_note,
            }
        )
    else:
        reason = f"no-op merge ({aid}): merged contract does not contain requested clause(s): {missing_summary}"
        _finish(state, task, "done", "rejected", reason=reason)
        out.setdefault("negotiation", []).append(
            {
                "task": task["id"],
                "status": "rejected_by_callee",
                "requeued_callers": [],
                "missing_clauses": noop_note,
            }
        )
    _open_followup_negotiation(state, task, out)


def _ensure_breaker(state: dict, prove_task: dict, agent_id: str, wp_report: str | None, out: dict) -> None:
    tid = f"breaker:{_key(prove_task)}"
    task = state["tasks"].get(tid)
    if task is None:
        task = _new_task(
            state,
            tid,
            "breaker",
            prove_task["function"],
            module=prove_task["module"],
            file=prove_task["file"],
            function=prove_task["function"],
            invalid_results=0,
        )
    elif task["state"] in TERMINAL:
        _reopen(state, task, "the prover stalled again")
    else:
        return
    task["origin_agent"] = agent_id
    task["wp_report"] = wp_report
    out.setdefault("new_tasks", []).append(tid)


def _ensure_repair(state: dict, module: str, reason: str, out: dict, ctx: Ctx | None = None) -> None:
    tid = f"repair:{module}"
    task = state["tasks"].get(tid)
    if task is None:
        task = _new_task(state, tid, "repair", module, module=module, reasons=[reason])
    elif task["state"] in TERMINAL:
        task["reasons"] = [reason]
        _reopen(state, task, reason)
    elif task["state"] == "running":  # the parent is repairing already: one more round afterwards
        task.setdefault("followup_reasons", []).append(reason)
    elif reason not in task.setdefault("reasons", []):
        task["reasons"].append(reason)
    task["deps"] = _repair_verify_deps(state["tasks"], module, ctx, state=state)
    new_tasks = out.setdefault("new_tasks", [])
    if tid not in new_tasks:
        new_tasks.append(tid)


def _on_invalid_result(state: dict, task: dict, agent_id: str, errors: list[str], out: dict) -> None:
    """
    Malformed results are discarded, never repaired: one re-run with a fresh agent, then blocked.
    The re-run's brief names the validation errors and the discarded agent (`rejected_result`).
    """
    task["invalid_results"] = int(task.get("invalid_results") or 0) + 1
    out["validation_errors"] = errors
    if task["invalid_results"] < MAX_INVALID_RESULTS:
        out["units_released"] = _release_units(task)
        _reopen(state, task, "invalid agent result")
        task["invalid_result"] = {"agent_id": agent_id, "errors": [str(e)[:300] for e in errors[:10]]}
        out["rejected_result"] = task["invalid_result"]
        out["action"] = "requeued_invalid_result"
        return
    out["units"] = _park_units(task, agent_id, f"agent result invalid {task['invalid_results']} times")
    if task["kind"] == "negotiate":
        _resolve_negotiation(state, task, False, "the callee prover returned invalid results", out)
    else:
        _finish(state, task, "blocked", "invalid_result", reason="; ".join(errors)[:400])
    out["action"] = "blocked_invalid_result"


def _on_analysis_error(state: dict, task: dict, agent_id: str, report_rel: str, report: dict, out: dict) -> None:
    """WP was killed or timed out: retried once with a fresh agent (a larger lease), then blocked."""
    reason = str(report.get("reason") or "unknown")
    _try(out["errors"], "ingest-wp", DEPS.ingest_wp, [Path(report_rel)])  # evidence only, no status change
    task["analysis_errors"] = int(task.get("analysis_errors") or 0) + 1
    out["reason"] = reason
    if task["analysis_errors"] < MAX_ANALYSIS_ERRORS:
        out["units_released"] = _release_units(task)
        _reopen(state, task, f"analysis_error ({reason}): retried once")
        out["action"] = "retry_analysis_error"
        return
    out["units"] = _park_units(task, agent_id, f"analysis_error: WP did not complete twice ({reason})")
    if task["kind"] == "negotiate":
        _resolve_negotiation(state, task, False, f"WP did not complete twice ({reason})", out)
    else:
        _finish(state, task, "blocked", "analysis_error", reason=reason)
    out["action"] = "blocked_analysis_error"


def _eva_has_invalid(file: str, fn: str) -> bool:
    """Whether any module's Eva report holds an Invalid alarm for the function."""
    if not EVA_DIR.is_dir():
        return False
    for path in sorted(EVA_DIR.glob("*.json")):
        try:
            data = load_json_optional(path, {}, max_bytes=EVA_REPORT_MAX_BYTES) or {}
        except ArtifactError:
            continue
        for alarm in (data.get("invalid_alarms") if isinstance(data, dict) else None) or []:
            if isinstance(alarm, dict) and alarm.get("function") == fn and eva_alarm_in_file(alarm, file):
                return True
    return False


# Kinds of the RTE goals WP generates for a body (Frama-C RTE plugin names), as opposed to contract goals
# (`postcondition`, `precondition`, `assigns clause`, loop goals), which only a proof discharges.
_RTE_GOAL_KINDS = frozenset(
    {
        "pointer_value",
        "mem_access",
        "index_bound",
        "initialization",
        "pointer_alignment",
        "dangling_pointer",
        "signed_overflow",
        "unsigned_overflow",
        "signed_downcast",
        "unsigned_downcast",
        "division_by_zero",
        "shift",
        "float_to_int",
        "function_pointer",
    }
)


def _unproven_rte_goals(report: dict) -> list[dict] | None:
    """The unproven goals when every one is an RTE goal of the body; None when any is a contract goal.

    The kind decides, not WP's bucket: an RTE goal on a `return` expression lands in the postcondition bucket.
    """
    goals = report.get("unproven_goals")
    if not isinstance(goals, list) or not goals:
        return None
    if any(not isinstance(g, dict) or g.get("kind") not in _RTE_GOAL_KINDS for g in goals):
        return None
    return goals


def _eva_backs_unproven_rte(ctx: Ctx, file: str, fn: str, goals: list[dict]) -> bool:
    """
    Whether Eva discharged every RTE kind that WP left unproven for the function, and found no Invalid alarm in it.
    A negotiated contract is merged without a proof of its body only when this holds: the unproven goals are then
    memory-model limits of WP (e.g. pointer casts), with Eva and the dynamic oracle as the evidence behind them.
    """
    if _eva_has_invalid(file, fn):
        return False
    kinds = {str(g.get("kind") or "") for g in goals}
    if not goals or "" in kinds:
        return False
    for items in ctx._eva_items_by_fn.get(fn) or []:
        for alarm in items if isinstance(items, list) else []:
            if isinstance(alarm, dict) and alarm.get("kind") in kinds and eva_alarm_in_file(alarm, file):
                return False
    return True


def _partial_contract_merge_job(task: dict, aid: str, report: dict | None, ctx: Ctx | None = None) -> dict | None:
    """
    Return a partial-merge spec when a stalled `prove` task has a sound, assigns-verified
    contract in its scratch overlay that did not fail the E-ACSL dynamic oracle, so callers
    can verify against the callee's contract while the callee itself remains `blocked`.

    A stalled `negotiate` task qualifies only on stronger evidence, because its contract was strengthened on a
    caller's request: the dynamic oracle must have passed, every unproven goal must be an RTE goal of the body
    (by kind, whatever bucket WP put it in), and Eva must have discharged those RTE kinds. A strengthened
    postcondition WP could not prove never merges.
    """
    kind = task.get("kind")
    if kind not in PROVER_KINDS or not isinstance(report, dict):
        return None
    if report.get("status") != "unproven_goals_remain":
        return None
    if not bool((report.get("soundness") or {}).get("ok")):
        return None
    if not workspace_overlay.assigns_verified_for_partial_merge(report):
        return None
    fn = str(task.get("function") or "")
    c_rel = norm_path(str(task.get("file") or ""))
    if not fn or not c_rel:
        return None
    guard_path = Path("agents") / aid / "scratch" / f"guard_{fn}.json"
    if kind == "negotiate":
        rte_goals = _unproven_rte_goals(report)
        if rte_goals is None or ctx is None or not _eva_backs_unproven_rte(ctx, c_rel, fn, rte_goals):
            return None
        guard_data = load_json_optional(guard_path, {}) or {} if guard_path.is_file() else {}
        if not isinstance(guard_data, dict) or guard_data.get("status") != "passed_dynamic_oracle":
            return None
        # A guardrail that never executed the function says nothing about its contract.
        reach = guard_data.get("reach") or {}
        if not reach.get("measured") or int((reach.get("functions") or {}).get(fn) or 0) <= 0:
            return None
        # Nor does one whose build generated no check for a clause of the function (E-ACSL `Ignoring
        # annotation`), or that cannot say which clauses it executed: the pass is not about them.
        unchecked = guard_data.get("unchecked_clauses")
        if not isinstance(unchecked, list):
            return None
        if any(isinstance(c, dict) and c.get("function") == fn for c in unchecked):
            return None
    elif guard_path.is_file():
        guard_data = load_json_optional(guard_path, {}) or {}
        if isinstance(guard_data, dict) and guard_data.get("status") not in (None, "passed_dynamic_oracle"):
            return None
    scratch_c = Path("agents") / aid / "scratch" / "work" / c_rel
    if not scratch_c.is_file():
        return None
    try:
        c_text = scratch_c.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    has_contract = acsl_ast.has_function_contract(c_text, fn, is_header=False, path=c_rel)
    header_rel = norm_path(str(task.get("header") or ""))
    scratch_h = Path("agents") / aid / "scratch" / "work" / header_rel if header_rel else None
    if not has_contract and scratch_h is not None and scratch_h.is_file():
        # Public functions carry their contract on the header prototype.
        try:
            h_text = scratch_h.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
        has_contract = acsl_ast.has_function_contract(h_text, fn, is_header=True, path=header_rel)
    if not has_contract:
        return None
    return {
        "task": task["id"],
        "prove_task": f"prove:{c_rel}#{fn}",
        "requeue_callers": list(task.get("callers") or []) if kind == "negotiate" else [],
        "agent_id": aid,
        "file": task["file"],
        "function": fn,
        "header": task.get("header"),
        "module": task["module"],
    }


def _merge_partial_prover(job: dict) -> dict:
    side = _job_sidecar(job["module"])
    try:
        return DEPS.merge_agent_overlay(
            Path.cwd(),
            job["agent_id"],
            "prover",
            c_file=job["file"],
            function=job["function"],
            header_file=job.get("header"),
            module=job["module"],
            sources=side.get("sources") or None,
            cppflags=side.get("cppflags") or "-I.",
            ldflags=side.get("ldflags") or "",
            allow_partial_wp=True,
        )
    except Exception as exc:
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}


def _restore_best_candidate(aid: str, out: dict) -> dict | None:
    """Put a stalled prover's best candidate back into its scratch tree; a failure never blocks its completion."""
    out["best_candidate"] = None
    try:
        out["best_candidate"] = DEPS.restore_best(Path("agents") / aid / "scratch")
    except Exception as exc:
        out["errors"].append(f"restore best candidate: {type(exc).__name__}: {exc}")
    return out["best_candidate"]


def _analysis_error_will_retry(task: dict, aid: str, res: dict) -> bool:
    """Whether the prover's last WP report is an analysis_error that still gets its retry."""
    if int(task.get("analysis_errors") or 0) + 1 >= MAX_ANALYSIS_ERRORS:
        return False
    src = _find_agent_wp_report(aid, res, task["function"])
    report = _load_report(src) if src is not None else None
    return report is not None and report.get("status") == "analysis_error"


def _complete_prover(
    state: dict, ctx: Ctx, task: dict, aid: str, res: dict, result_path: Path, out: dict
) -> dict | None:
    status = res["status"]
    out["result_status"] = status
    seeds_report = _promote_loop_seeds(task, aid, out["errors"])
    if seeds_report:
        out["loop_seeds"] = seeds_report
    if status == "all_proven":
        # Never restored: the parent re-verifies on merge, and a last iteration that skipped the guardrail must not
        # be replaced by an older partial.
        task["state"] = "merge_queued"
        task["merge"] = {"agent_id": aid, "queued_at": utc_now(), "queued_ts": DEPS.now(), "analysis_retries": 0}
        _event(state, "merge_queued", task["id"], agent_id=aid)
        out["action"] = "queued_for_merge"
        return None
    # The retry comes first: exceeding the WP job limit is an analysis_error, so settling for the best candidate here
    # would make results depend on machine speed. The best candidate is for a task that ends without a proof.
    # Then the promoted report and the partial contract merge below come from it. Its report is at the default path,
    # so the result's evidence, which may name a report of the last iteration, must not take precedence.
    out["best_candidate"] = None
    restored = None if _analysis_error_will_retry(task, aid, res) else _restore_best_candidate(aid, out)
    report_rel, report = _promote_agent_wp(task, aid, {**res, "evidence": []} if restored else res, out["errors"])
    if report is not None and report_rel and report.get("status") == "analysis_error":
        _on_analysis_error(state, task, aid, report_rel, report, out)
        return None
    if task["kind"] == "negotiate":
        if res.get("fault_hypothesis"):
            # The callee's fault hypothesis is still worth verifying; its own strengthening requests are
            # not chained into further negotiations.
            copy = Path("agents") / aid / "artifacts" / "result.hypothesis.json"
            atomic_write_json(copy, {**res, "strengthening_requests": []})
            out["hypothesis"] = _try(
                out["errors"], "ingest-agent-hypothesis", DEPS.ingest_agent_hypothesis, copy, task["module"]
            )
        _resolve_negotiation(state, task, False, f"callee prover {aid} returned {status}", out)
        out["action"] = "negotiation_rejected"
        return _partial_contract_merge_job(task, aid, report, ctx)
    # A stalled report that claims all_proven is not parent-verified: never credit it.
    if report_rel and report and report.get("status") != "all_proven":
        out["ingest_wp"] = _try(out["errors"], "ingest-wp", DEPS.ingest_wp, [Path(report_rel)])
    before = {r.get("id") for r in _requests()}
    out["hypothesis"] = _try(
        out["errors"], "ingest-agent-hypothesis", DEPS.ingest_agent_hypothesis, result_path, task["module"]
    )
    _emit_negotiations(state, ctx, task, [r for r in _requests() if r.get("id") not in before], out)
    if not (report and report.get("wp_allocation_limitation") is True):
        _ensure_breaker(state, task, aid, report_rel, out)
    reason = f"prover {aid} returned {status}"
    if report and report.get("wp_cast_limitation"):
        # Goals only the unsound `Typed+cast` model discharges: a WP memory-model limit, not a weak contract.
        reason = f"wp_typed_cast_limit: remaining goals are not provable in WP Typed (pointer casts); {reason}"
    out["units"] = _park_units(task, aid, reason)
    _finish(state, task, "blocked", status, reason=reason)  # terminal: its callers are released
    out["action"] = "blocked"
    # A restored best candidate can be fully proved while the prover stalled on a later, stronger contract. It is not
    # credited above, but its callers still get its contract: the partial merge re-verifies it on the merged tree.
    if restored and report and report.get("status") == "all_proven":
        report = {**report, "status": "unproven_goals_remain"}
    return _partial_contract_merge_job(task, aid, report, ctx)


def _complete_architect(state: dict, task: dict, aid: str, res: dict, out: dict) -> dict | None:
    if res["status"] != "passed":
        _finish(state, task, "done", "failed", reason=res.get("notes"))
        out["action"] = "architect_failed"  # provers still proceed, with whatever contracts exist
        return None
    task["state"] = "merging"
    task["merge"] = {"agent_id": aid, "started_at": utc_now(), "started_ts": DEPS.now()}
    out["action"] = "merging"
    return {
        "task": task["id"],
        "agent_id": aid,
        "module": task["module"],
        "header": task.get("header") or res.get("header"),
    }


def _is_architect_analysis_error(merged: dict, task: dict, aid: str) -> bool:
    if merged.get("analysis_error") or merged.get("status") == "analysis_error":
        return True
    reason = str(merged.get("reason") or "").lower()
    if any(
        k in reason
        for k in (
            "analysis_error",
            "timed out",
            "timeout",
            "oom",
            "memory limit",
            "killed",
            "sandbox_unavailable",
            "rc=-9",
            "rc=137",
        )
    ):
        return True
    mod = task.get("module") or ""
    rep_path = Path("agents") / aid / "scratch" / f"parent_guard_{mod}.json"
    if rep_path.is_file():
        rep = load_json_optional(rep_path, {}) or {}
        if rep.get("status") in ("analysis_error", "sandbox_unavailable") or rep.get("timed_out"):
            return True
        if "analysis_error" in str(rep.get("reason") or "").lower():
            return True
    return False


def _merge_architect(job: dict) -> dict:
    side = _job_sidecar(job["module"])
    try:
        return DEPS.merge_agent_overlay(
            Path.cwd(),
            job["agent_id"],
            "architect",
            header_file=job["header"],
            module=job["module"],
            sources=side.get("sources") or None,
            cppflags=side.get("cppflags") or "-I.",
            ldflags=side.get("ldflags") or "",
        )
    except Exception as exc:  # a refused or crashed merge is an outcome, never a stuck task
        return {"ok": False, "reason": f"{type(exc).__name__}: {exc}"}


def _parent_replay(fp: str, cand: dict, out: dict) -> list[str]:
    """
    The parent's own replay reports for a candidate. Phase 2 replays only the candidates known then,
    so a Phase 3 candidate (breaker crash, reproduced hypothesis) gets its replay here, before its
    verdict is ingested: `ingest-verifier` confirms only reproducers the parent itself replayed.
    """
    replays = _replay_reports(fp, cand)
    if replays or not cand.get("reproducers"):
        return replays
    cmd = [
        sys.executable or "python3",
        str(Path(__file__).resolve().parent / "run_eacsl_fuzz.py"),
        "replay-candidates",
        "--candidates",
        "candidates.json",
        "--harness-dir",
        HARNESS_DIR.as_posix(),
        "--out-dir",
        REPLAY_DIR.as_posix(),
    ]
    try:
        proc = DEPS.run_cmd(cmd, capture_output=True, text=True, check=False, timeout=3600)
        out["parent_replay"] = {"returncode": getattr(proc, "returncode", None)}
    except (OSError, subprocess.SubprocessError) as exc:
        out["parent_replay"] = {"error": f"{type(exc).__name__}: {exc}"}
    return _replay_reports(fp, cand)


def _verifier_scratch_reproducers(res: dict) -> list[str]:
    """The reproducers of a verifier's `confirmed` records that live in its own scratch (existing files)."""
    prefix = f"agents/{res.get('agent_id')}/scratch/"
    found: list[str] = []
    for rec in [res.get("record") or {}, *(res.get("additional_records") or [])]:
        if rec.get("verdict") != "confirmed":
            continue
        for rep in rec.get("reproducers") or []:
            inp = str((rep.get("input") if isinstance(rep, dict) else None) or "").replace("\\", "/")
            if inp.startswith(prefix) and ".." not in inp.split("/") and inp not in found and Path(inp).is_file():
                found.append(inp)
    return found


def _parent_replay_verifier_inputs(fp: str, res: dict, out: dict) -> list[str]:
    """
    The parent's replay of the reproducers a verifier lists from its own scratch (a seed it wrote, a
    crash of its own campaign): the candidate's replay report covers only the candidate's reproducers,
    and `ingest-verifier` confirms only inputs the parent itself replayed. The inputs run on the
    candidate's module binary, built by the parent, never on a binary the verifier names. A replay
    that fails or reproduces nothing leaves the refusal to `ingest-verifier`.
    """
    inputs = _verifier_scratch_reproducers(res)
    if not inputs:
        return []
    report = REPLAY_DIR / "verifier" / f"{res['agent_id']}.json"  # a sub-directory: never a candidate's own report
    report.unlink(missing_ok=True)
    cmd = [
        sys.executable or "python3",
        str(Path(__file__).resolve().parent / "run_eacsl_fuzz.py"),
        "replay-candidates",
        "--candidates",
        "candidates.json",
        "--harness-dir",
        HARNESS_DIR.as_posix(),
        "--fingerprint",
        fp,
        "--inputs",
        *inputs,
        "--out-json",
        report.as_posix(),
    ]
    info: dict[str, Any] = {"report": report.as_posix(), "inputs": inputs}
    try:
        proc = DEPS.run_cmd(cmd, capture_output=True, text=True, check=False, timeout=3600)
        info = {"returncode": getattr(proc, "returncode", None), **info}
    except (OSError, subprocess.SubprocessError) as exc:
        info = {"error": f"{type(exc).__name__}: {exc}", **info}
    # `fingerprint_matches` is false when the inputs fail, but not with the candidate's failure.
    replayed = _load_report(report) or {}
    info.update(status=replayed.get("status"), fingerprint_matches=replayed.get("fingerprint_matches"))
    out["verifier_replay"] = info
    return [report.as_posix()] if report.is_file() else []


def _maybe_trip_verifier_breaker(state: dict, harness_mod: str, ctx: Ctx, out: dict) -> None:
    """
    Evaluate the per-module verifier circuit breaker after any verifier verdict for `harness_mod`.
    When tripped, records `state["breaker_tripped"][harness_mod]`, pauses all remaining `pending`
    `verify:*` tasks of `harness_mod` to `state = "paused_by_breaker"`, and opens/updates
    `repair:<harness_mod>` immediately so it waits only on currently `running` verifiers.
    """
    verdicts = _module_verify_verdicts(state, harness_mod, ctx, include_active=False)
    breaker = crash_triage.evaluate_circuit_breaker(verdicts)
    if not breaker["tripped"]:
        return
    probe_fps = sorted(str(v["fingerprint"]) for v in verdicts if v.get("fingerprint"))
    current_digest = phase0_gates.harness_digest(Path("."), harness_mod, ignore_exempt=True)
    tripped_map = state.setdefault("breaker_tripped", {})
    prior = tripped_map.get(harness_mod)
    tripped_rec: dict[str, Any] = {
        "module": harness_mod,
        "tripped_at": (prior.get("tripped_at") if isinstance(prior, dict) else None) or utc_now(),
        "harness_digest": current_digest,
        "harness_induced": int(breaker["harness_induced"]),
        "verified": int(breaker["verified"]),
        "ratio": float(breaker["ratio"]),
        "probe_fingerprints": probe_fps,
        "reason": str(breaker["reason"]),
    }
    tripped_map[harness_mod] = tripped_rec

    ratio_str = f"{breaker['harness_induced']}/{breaker['verified']} ({breaker['ratio']:.1%})"
    pause_reason = f"paused_by_breaker: {ratio_str} harness_induced; probes=[{', '.join(probe_fps)}]"
    paused_ids: list[str] = []
    for tid, t in sorted(state["tasks"].items()):
        if t.get("state") == "pending" and _verify_task_belongs_to_module(t, harness_mod, ctx):
            t["state"] = "paused_by_breaker"
            t["last_reason"] = pause_reason[:500]
            t["paused_by_breaker"] = {
                "at": utc_now(),
                "module": harness_mod,
                "harness_digest": t.get("harness_digest") or current_digest,
                "ratio": float(breaker["ratio"]),
                "harness_induced": int(breaker["harness_induced"]),
                "verified": int(breaker["verified"]),
                "probe_fingerprints": probe_fps,
                "reason": pause_reason,
            }
            paused_ids.append(tid)
            _event(state, "paused_by_breaker", tid, module=harness_mod, ratio=breaker["ratio"])

    _ensure_repair(state, harness_mod, f"circuit_breaker: {breaker['reason']}", out, ctx=ctx)
    out["circuit_breaker"] = {**tripped_rec, "paused_tasks": paused_ids}
    if prior is None or paused_ids:
        _event(
            state,
            "circuit_breaker_tripped",
            f"repair:{harness_mod}",
            module=harness_mod,
            ratio=breaker["ratio"],
            paused=len(paused_ids),
        )


def _complete_verifier(state: dict, ctx: Ctx, task: dict, res: dict, result_path: Path, out: dict) -> None:
    fp = task["fingerprint"]
    replays = _parent_replay(fp, ctx.candidates.get(fp) or {}, out)
    replays = [*replays, *_parent_replay_verifier_inputs(fp, res, out)]
    harness_mod = _verify_harness_module(task, ctx)
    meta = HARNESS_DIR / f"harness_{harness_mod}.json"
    out["replay_reports"] = replays
    try:
        ing = DEPS.ingest_verifier(result_path, [Path(p) for p in replays], meta if meta.is_file() else None)
    except _TOLERATED as exc:
        task["ingest_errors"] = int(task.get("ingest_errors") or 0) + 1
        out["error"] = str(exc)
        if task["ingest_errors"] < MAX_INGEST_ERRORS:
            _reopen(state, task, f"ingest-verifier refused the result: {exc}")
            out["action"] = "requeued_ingest_error"
        else:
            # The candidate stays unverified (the run will be incomplete), but its gate opens.
            _finish(state, task, "blocked", "ingest_failed", reason=str(exc))
            out["action"] = "blocked_ingest_error"
        return
    records = [res.get("record") or {}, *(res.get("additional_records") or [])]
    harness_induced = any(
        r.get("verdict") == "rejected" and r.get("rejection_class") == "harness_induced" for r in records
    )
    raw_primary = res.get("record")
    primary_rec: dict[str, Any] = raw_primary if isinstance(raw_primary, dict) else {}
    task["harness_induced"] = bool(harness_induced)
    if primary_rec.get("rejection_class"):
        task["rejection_class"] = str(primary_rec["rejection_class"])
    elif harness_induced:
        task["rejection_class"] = "harness_induced"
    if not task.get("harness_digest"):
        task["harness_digest"] = phase0_gates.harness_digest(Path("."), harness_mod, ignore_exempt=True)
    _finish(state, task, "done", str(ing.get("decision")))
    if harness_induced and not ing.get("harness_exhausted"):
        # The harness to repair (`pipeline_make.py run module-<harness>`), never a bare link unit.
        _ensure_repair(state, harness_mod, f"harness_induced: {fp}", out, ctx=ctx)
    if not ing.get("harness_exhausted"):
        _maybe_trip_verifier_breaker(state, harness_mod, ctx, out)
    out.update(action="ingested", decision=ing.get("decision"), harness_exhausted=ing.get("harness_exhausted"))
    if ing.get("sink_conflicts"):
        # Opposite verdicts at one sink (ledger.py): shown to the parent now, not only in the final report.
        out["sink_conflicts"] = ing["sink_conflicts"]
    if ing.get("reproducers_not_compared"):
        # Reproducers the ledger counted although the parent's replay named no failure to compare them with.
        out["reproducers_not_compared"] = ing["reproducers_not_compared"]


def _complete_breaker(state: dict, task: dict, aid: str, res: dict, result_path: Path, out: dict) -> None:
    out["hypothesis"] = _try(
        out["errors"], "ingest-agent-hypothesis", DEPS.ingest_agent_hypothesis, result_path, task["module"]
    )
    # Failures the campaign hit outside the assigned function became unverified candidates in the ingest
    # above (each gets its verify task from the next sync, and its input is replayed by the parent). They
    # are not promoted as corpus seeds: every later guardrail would spend an exclusion slot on each.
    ingested = out["hypothesis"] if isinstance(out["hypothesis"], dict) else {}
    if res.get("other_function_crashes"):
        out["other_function_crashes"] = {
            "listed": len(res["other_function_crashes"]),
            "recorded": int(ingested.get("other_function_crashes_recorded") or 0),
            "skipped": ingested.get("other_function_crashes_skipped") or [],
        }
    if res["status"] == "crash_found":
        artifact = res.get("crash_artifact")
        # A `timeout-` artifact hangs: in the corpus it would cost every later guardrail a whole per-input timeout.
        if artifact and artifact not in (res.get("seeds") or []) and not Path(artifact).name.startswith("timeout-"):
            # Promote the crashing input into the module corpus; repair:<module> is only created
            # when a verifier rejects a candidate as harness_induced.
            _try(
                out["errors"],
                "promote crash seed",
                _facade_attr("promote_file", promote_file),
                Path.cwd(),
                aid,
                artifact,
                kind="seed",
                # The corpus of the harness answering for the function (a link unit has several).
                module=workspace_overlay.harness_module_for_function(
                    workspace_overlay.module_map_for(Path("workspace")),
                    task["module"],
                    task.get("file"),
                    task.get("function"),
                ),
            )
    _finish(state, task, "done", res["status"])
    out["action"] = "ingested"
    out["result_status"] = res["status"]


def cmd_complete(agent_id: str) -> dict:
    """
    Validate agents/<id>/scratch/result.json and dispatch it by role (ledger functions in-process),
    then mine the finished agents into the spec KB (spec_kb.mine_after_complete; never fails the command).
    """
    out = _complete_agent(agent_id)
    if out.get("action") not in ("stale_agent", "already_completed", "merge_deferred"):
        try:
            out["spec_kb"] = DEPS.mine_kb(Path.cwd())
        except Exception as exc:  # the KB is advisory: a mining failure never blocks the schedule
            out.setdefault("errors", []).append(f"spec_kb mine: {type(exc).__name__}: {exc}")
    return out


def _complete_agent(agent_id: str) -> dict:
    from wp_scheduler_merge import (
        _contract_change_reason,
        _keep_merge_notes,
        _queue_rechecks_for,
        _queue_rechecks_for_module,
    )

    merge_job: dict | None = None
    partial_merge_job: dict | None = None
    with run_lock("ledger"):
        state = load_schedule()
        tid = state["agents"].get(agent_id)
        task = state["tasks"].get(tid) if tid else None
        if task is None:
            raise SchedulerError(f"unknown agent id {agent_id!r}: it was not handed out by this scheduler")
        out: dict[str, Any] = {"ok": True, "agent_id": agent_id, "task": tid, "kind": task["kind"], "errors": []}
        if task["state"] == "pending" and task.get("requeued_from") == agent_id:
            # Requeued as stale but not re-dispatched yet: the late result is still welcome.
            task.update(state="running", agent_id=agent_id)
            task.pop("requeued_from", None)
            if task.pop("dispatch_refunded", None):
                task["dispatches"] = int(task.get("dispatches") or 0) + 1
                if task["kind"] == "negotiate":
                    handed = task.setdefault("request_agents", {})
                    for rid in task.get("requests") or []:
                        if agent_id not in handed.setdefault(str(rid), []):
                            handed[str(rid)].append(agent_id)
            out["late_result"] = True
        elif task.get("agent_id") != agent_id:
            out.update(action="stale_agent", current_agent=task.get("agent_id"))
            return out
        elif task["state"] != "running":
            out.update(action="already_completed", state=task["state"])
            return out
        if (task["kind"] in PROVER_KINDS or task["kind"] == "arch") and _memory_too_small():
            # Completing may merge a contract (an architect's, a stalled prover's partial one) under the parent WP
            # re-check. The agent stays running: its result is read by the next, properly sized call.
            out.update(ok=False, action="merge_deferred", merge_deferred=_memory_deferral(tasks=[task["id"]]))
            return out
        result_path = Path("agents") / agent_id / "scratch" / "result.json"
        res, errors = _load_result(result_path, task, agent_id)
        task.pop("invalid_result", None)  # about the previous agent's result; set again below if this one fails
        ctx = Ctx()
        if errors or res is None:
            _on_invalid_result(state, task, agent_id, errors or ["unreadable result"], out)
        elif task["kind"] in PROVER_KINDS:
            partial_merge_job = _complete_prover(state, ctx, task, agent_id, res, result_path, out)
        elif task["kind"] == "arch":
            merge_job = _complete_architect(state, task, agent_id, res, out)
        elif task["kind"] == "verify":
            _complete_verifier(state, ctx, task, res, result_path, out)
        else:
            _complete_breaker(state, task, agent_id, res, result_path, out)
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)
    if partial_merge_job is not None:
        pmerged = _merge_partial_prover(partial_merge_job)
        out["partial_merge"] = pmerged
        if pmerged.get("ok"):
            with run_lock("ledger"):
                state = load_schedule()
                ptask = state["tasks"].get(partial_merge_job["task"])
                if ptask is not None and ptask["kind"] == "negotiate":
                    # The contract belongs to the callee's prove task, whose callers are already released.
                    ptask = state["tasks"].get(partial_merge_job.get("prove_task") or "") or ptask
                if ptask is not None:
                    ptask["partial_contract_merged"] = True
                    ptask["partial_merged_at"] = utc_now()
                    _keep_merge_notes(ptask, pmerged, out)
                    if pmerged.get("modified_files"):
                        reason = _contract_change_reason(ptask, agent_id, pmerged.get("contract_refinement"))
                        out["rechecks_queued"] = _facade_attr("_queue_rechecks_for", _queue_rechecks_for)(
                            state, ptask, "partial " + reason
                        )
                    if isinstance(pmerged.get("contract_refinement"), dict):
                        out["contract_refinement"] = pmerged["contract_refinement"]
                    out["requeued_callers"] = [
                        c for c in partial_merge_job.get("requeue_callers") or [] if _requeue_caller(state, c)
                    ]
                    save_schedule(state)
    if merge_job is None:
        return out

    while merge_job is not None:
        merged = _merge_architect(merge_job)
        retry_needed = False
        with run_lock("ledger"):
            state = load_schedule()
            task = state["tasks"].get(merge_job["task"])
            if (
                task is None
                or task["state"] not in ("merging", "merge_queued")
                or (task.get("merge") or {}).get("agent_id") != agent_id
            ):
                out["errors"].append("the architect task changed while it was being merged")
                break
            if merged.get("ok"):
                _finish(state, task, "done", "merged")
                out.update(action="merged", modified_files=merged.get("modified_files") or [])
                _keep_merge_notes(task, merged, out)
                arch_result = Path("agents") / agent_id / "scratch" / "result.json"
                if arch_result.is_file():
                    out["boundary_assumptions"] = _try(
                        out["errors"],
                        f"record-boundary-assumptions {task['id']}",
                        DEPS.record_boundary_assumptions,
                        arch_result,
                    )
                if merged.get("modified_files"):
                    out["rechecks_queued"] = _queue_rechecks_for_module(
                        state, Ctx(), task["module"], f"architect {agent_id} changed module contracts"
                    )
                out["sync"] = _sync(state, Ctx())
                save_schedule(state)
                break

            retries = int(task.get("analysis_retries") or (task.get("merge") or {}).get("analysis_retries") or 0)
            if _is_architect_analysis_error(merged, task, agent_id) and retries < MAX_ANALYSIS_ERRORS - 1:
                task["analysis_retries"] = retries + 1
                if task.get("merge"):
                    task["merge"]["analysis_retries"] = task["analysis_retries"]
                task["state"] = "merge_queued"
                out["action"] = "retry_merge"
                save_schedule(state)
                retry_needed = True

            if not retry_needed:
                _finish(state, task, "done", "merge_failed", reason=merged.get("reason"))
                out.update(action="merge_failed", reason=merged.get("reason"))
                out["sync"] = _sync(state, Ctx())
                save_schedule(state)
                break

        if retry_needed:
            with run_lock("ledger"):
                state = load_schedule()
                task = state["tasks"].get(merge_job["task"])
                if task:
                    task["state"] = "merging"
                    save_schedule(state)
            continue
    return out
