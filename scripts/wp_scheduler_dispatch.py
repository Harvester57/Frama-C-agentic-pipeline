"""Parent task descriptions, brief rendering, and init/next dispatch commands for wp_scheduler."""

from __future__ import annotations

import concurrent.futures
import contextlib
import inspect
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import contract_negotiator  # noqa: E402
import ledger  # noqa: E402
import prover_candidates  # noqa: E402
import workspace_overlay  # noqa: E402
from framac_common import atomic_write_json, is_safe_agent_id, run_lock, utc_now  # noqa: E402
from wp_scheduler_graph import _negotiate_skip_verdict, _priority_key, _ready, _sync, _verify_sibling_fingerprints  # noqa: E402
from wp_scheduler_state import (  # noqa: E402
    _PLACEHOLDER_RE,
    _SEAM_BUCKETS,
    AGENT_KINDS,
    DEPS,
    EVA_DIR,
    HARNESS_DIR,
    LAST_PREPARED_BRIEFS,
    LIVE,
    MAX_EVIDENCE_GOALS_PER_CALLER,
    MAX_PREPARE_ERRORS,
    NO_TOUCH,
    REPLAY_DIR,
    REQUESTS,
    ROLE_BY_KIND,
    SCHEDULE,
    SCRIPTS,
    TERMINAL,
    WP_QUEUE,
    Ctx,
    _agent_has_brief,
    _assign_agent,
    _assign_parent,
    _batch_or_individual_transitions,
    _can_batch_transitions,
    _claim_units,
    _facade_attr,
    _finish,
    _fp_slug,
    _key,
    _load_report,
    _open_units,
    _over_budget_tasks,
    _prove_dispatch_check,
    _reopen,
    _unit_ids,
    _verify_harness_module,
    load_schedule,
    save_schedule,
    scheduler_mode,
)

# ---------------------------------------------------------------------------
# Descriptions handed to the parent
# ---------------------------------------------------------------------------


def _requests() -> list[dict]:
    data = contract_negotiator.load_ledger(REQUESTS)
    return [r for r in (data.get("requests") or []) if isinstance(r, dict)]


def _replay_reports(fingerprint: str, cand: dict) -> list[str]:
    """Deterministic replay reports for a candidate: replay/<fingerprint slug>.json, replay/<module>.json,
    or any replay report that names the fingerprint."""
    if not REPLAY_DIR.is_dir():
        return []
    names = {f"{_fp_slug(fingerprint)}.json"}
    if cand.get("module"):
        names.add(f"{cand['module']}.json")
    found = []
    for path in sorted(REPLAY_DIR.glob("*.json")):
        if path.name in names:
            found.append(path.as_posix())
            continue
        data = _load_report(path)
        if not data:
            continue
        raw_arts = data.get("artifacts")
        arts: list[Any] = raw_arts if isinstance(raw_arts, list) else []
        if (
            data.get("fingerprint") == fingerprint
            # run_eacsl_fuzz.py replay-candidates names its reports <slug>-<hash>.json and records
            # the candidate here, whatever fingerprint the replay itself produced.
            or data.get("candidate_fingerprint") == fingerprint
            or fingerprint in (data.get("fingerprints") or [])
            or fingerprint in (data.get("candidates") or [])
            or any(isinstance(a, dict) and a.get("fingerprint") == fingerprint for a in arts)
        ):
            found.append(path.as_posix())
    return found


def _agents_of(state: dict | None, task_id: str) -> list[str]:
    """Agent ids assigned to a task, most recent first (state["agents"] keeps assignment order)."""
    agents = (state or {}).get("agents") or {}
    return [aid for aid, tid in reversed(list(agents.items())) if tid == task_id and is_safe_agent_id(str(aid))]


def _caller_report(state: dict | None, caller: dict) -> tuple[str | None, dict | None]:
    """
    A stalled caller's most recent WP report: the task's own `wp_report`, else the report promoted from its
    latest agent (agents/<id>/artifacts/wp_<fn>.json, the breaker's source), else the canonical
    workspace/reports/wp/<fn>.json, which may be stale.
    """
    fn = str(caller.get("function") or "")
    paths: list[str] = [caller["wp_report"]] if caller.get("wp_report") else []
    aids = [caller.get("agent_id")] if is_safe_agent_id(str(caller.get("agent_id") or "")) else []
    for aid in dict.fromkeys([*aids, *_agents_of(state, str(caller.get("id") or ""))]):
        paths.append(f"agents/{aid}/artifacts/wp_{fn}.json")
    breaker = ((state or {}).get("tasks") or {}).get(f"breaker:{_key(caller)}") or {}
    if breaker.get("wp_report"):
        paths.append(breaker["wp_report"])
    c_file = str(caller.get("file") or "")
    # Name-only canonical report (another file's when the name is shared), then the baseline's of this file.
    shared = [f"workspace/reports/wp/{fn}.json"]
    if c_file:
        shared.append(f"workspace/{workspace_overlay.baseline_wp_report_rel(c_file, fn)}")
    paths.extend(shared)
    for path in dict.fromkeys(paths):
        try:
            report = _load_report(path)
        except OSError:
            report = None
        if report is None or report.get("function") not in (None, fn):
            continue
        if path in shared and not workspace_overlay.wp_report_is_for(report, c_file or None, fn):
            continue
        return path, report
    return None, None


def _caller_evidence(state: dict | None, task: dict) -> list[dict]:
    """
    For a negotiate task, each caller's unproven goals at the seam with the callee: goals in the caller-precondition
    or contract-postcondition buckets, or whose annotation names the callee. At most 12 goals per caller.
    """
    tasks = (state or {}).get("tasks") or {}
    callee = str(task.get("function") or "")
    names_callee = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(callee)}(?![A-Za-z0-9_])") if callee else None
    out: list[dict] = []
    for cid in task.get("callers") or []:
        caller = tasks.get(cid) or {}
        _, _, ckey = str(cid).partition(":")
        cfile, _, cfn = ckey.rpartition("#")
        entry: dict[str, Any] = {
            "caller": caller.get("function") or cfn,
            "caller_file": caller.get("file") or cfile,
            "report": None,
            "goals": [],
        }
        path, report = _caller_report(
            state, {"id": cid, "function": entry["caller"], "file": entry["caller_file"], **caller}
        )
        if report is not None:
            entry["report"] = Path(path).as_posix() if path else None
            raw = report.get("unproven_goals")
            for goal in raw if isinstance(raw, list) else []:
                if not isinstance(goal, dict):
                    continue
                annotation = str(goal.get("annotation") or "")
                if goal.get("diagnostic_bucket") in _SEAM_BUCKETS or (names_callee and names_callee.search(annotation)):
                    entry["goals"].append(
                        {k: goal.get(k) for k in ("line", "kind", "status", "annotation", "diagnostic_bucket")}
                    )
                    if len(entry["goals"]) >= MAX_EVIDENCE_GOALS_PER_CALLER:
                        break
        out.append(entry)
    return out


def _callee_history(state: dict | None, task: dict) -> dict | None:
    """
    The callee's previous prover run (prover_candidates.status of its latest prover scratch other than this task's
    own agent), trimmed for the brief. None when no prover of the callee recorded a candidate.
    """
    current = task.get("agent_id")
    key = _key(task)
    # Newest first across both tasks: a later negotiate attempt on the callee knows more than its first prove agent.
    tids = {f"prove:{key}", str(task.get("id") or "")}
    agents = (state or {}).get("agents") or {}
    aids = [
        str(a) for a, tid in reversed(list(agents.items())) if tid in tids and a != current and is_safe_agent_id(str(a))
    ]
    scratches = [Path("agents") / a / "scratch" for a in aids]
    if not any((sc / prover_candidates.STATE_FILE).is_file() for sc in scratches):
        # Fallback: a prover scratch of the same function whose budget names the same file, newest first.
        found = []
        for budget in Path("agents").glob(f"*/scratch/{prover_candidates.BUDGET_FILE}"):
            aid = budget.parent.parent.name
            if aid == current or not is_safe_agent_id(aid):
                continue
            data = _load_report(budget) or {}
            if data.get("function") == task.get("function") and data.get("file") in (None, "", task.get("file")):
                found.append((budget.stat().st_mtime, budget.parent))
        scratches = [sc for _, sc in sorted(found, key=lambda x: x[0], reverse=True)]
    for scratch in scratches:
        if not (scratch / prover_candidates.STATE_FILE).is_file():
            continue
        st = prover_candidates.status(scratch)
        history = [h for h in st.get("history") or [] if isinstance(h, dict)]
        return {
            "agent_id": st.get("agent_id"),
            "iterations": st.get("iterations"),
            "best_rank": st.get("best_rank"),
            "highest_proved": st.get("highest_proved"),
            "last_wp_status": next((h["wp_status"] for h in reversed(history) if h.get("wp_status")), None),
            "last_guardrail_status": next(
                (h["guardrail_status"] for h in reversed(history) if h.get("guardrail_status")), None
            ),
        }
    return None


def _negotiate_evidence(state: dict | None, task: dict) -> dict:
    """caller_evidence and callee_history for a negotiate brief; never raises (a failure leaves a key out)."""
    out: dict[str, Any] = {}
    try:
        out["caller_evidence"] = _caller_evidence(state, task)
    except Exception:  # evidence is advisory: a broken report never blocks a dispatch
        out["caller_evidence"] = []
    try:
        out["callee_history"] = _callee_history(state, task)
    except Exception:
        out["callee_history"] = None
    return out


def _prepare_kwargs(task: dict, state: dict | None = None) -> dict:
    kwargs = _task_prepare_kwargs(task, state)
    if task.get("invalid_result"):  # a re-run after `requeued_invalid_result`: the brief names the errors
        kwargs["rejected_result"] = task["invalid_result"]
    return kwargs


def _task_prepare_kwargs(task: dict, state: dict | None = None) -> dict:
    kind = task["kind"]
    module = task.get("module") if task.get("module") != "unknown" else None
    if kind == "prove":
        return {"module": module, "function": task["function"], "c_file": task["file"]}
    if kind == "breaker":  # the stalled prover's report, not the stale workspace/reports/wp/<fn>.json
        return {
            "module": module,
            "function": task["function"],
            "c_file": task["file"],
            "wp_report": task.get("wp_report"),
        }
    if kind == "negotiate":
        by_id = {r.get("id"): r for r in _requests()}
        return {
            "module": module,
            "function": task["function"],
            "c_file": task["file"],
            "header_file": task.get("header"),
            "requests": [by_id[r] for r in task.get("requests") or [] if r in by_id],
            **_negotiate_evidence(state, task),
        }
    if kind == "arch":
        return {"module": module, "header_file": task.get("header")}
    return {"module": module, "candidate_fp": task["fingerprint"]}


def _describe(task: dict, ctx: Ctx | None = None, state: dict | None = None) -> dict:
    out: dict[str, Any] = {
        "task": task["id"],
        "kind": task["kind"],
        "agent_id": task.get("agent_id"),
        "role": ROLE_BY_KIND.get(task["kind"]),
        "module": task.get("module"),
        "attempt": int(task.get("dispatches") or 0),
        "priority": {"height": int(task.get("height") or 0), "eva_unknowns": int(task.get("eva_unknowns") or 0)},
    }
    for field in ("file", "function", "header", "fingerprint"):
        if task.get(field):
            out[field] = task[field]
    if task["kind"] == "prove":
        out["coverage_ids"] = list(task.get("units") or [])
        if task.get("callees_without_contract"):  # `file#name` of callees the proof sees without a contract
            out["callees_without_contract"] = list(task["callees_without_contract"])
    elif task["kind"] == "verify":
        cand = (ctx.candidates.get(task["fingerprint"]) if ctx else None) or {}
        out["candidate_fingerprint"] = task["fingerprint"]
        out["replay_reports"] = _replay_reports(task["fingerprint"], cand)
        meta = HARNESS_DIR / f"harness_{_verify_harness_module(task, ctx)}.json"
        out["harness_meta"] = meta.as_posix() if meta.is_file() else None
    elif task["kind"] == "negotiate":
        by_id = {r.get("id"): r for r in _requests()}
        out["requests"] = [by_id[r] for r in task.get("requests") or [] if r in by_id]
        out["callers"] = list(task.get("callers") or [])
        try:
            evidence = _caller_evidence(state, task)
        except Exception:
            evidence = []
        out["caller_evidence_goals"] = sum(len(e["goals"]) for e in evidence)
    elif task["kind"] == "breaker" and task.get("wp_report"):
        out["wp_report"] = task["wp_report"]  # the stalled prover's promoted WP report (unproven goals)
    if task.get("brief_file"):
        out["brief_file"] = task["brief_file"]
    if task.get("wall_budget_s") is not None:
        out["wall_budget_s"] = int(task["wall_budget_s"])
    return out


def _describe_repair(task: dict) -> dict:
    mod = task["module"]
    actions = []
    if any(str(r).startswith(("harness_induced", "circuit_breaker")) for r in task.get("reasons") or []):
        actions.append(
            f'python3 {SCRIPTS}/generate_harness.py --record-repair workspace/harnesses/harness_{mod}.json --reason "<reason>"'
        )
        actions.append(
            f"repair workspace/harnesses/harness_{mod}.c (or regenerate it with --auto-args / --entry-style auto_prototype)"
        )
    # A repaired harness has a new digest, so `build-`/`fuzz-<mod>` refuse it until the reach gate
    # records it again; build-check needs no re-run (the gate reads the current build report).
    actions.append(f"python3 {SCRIPTS}/pipeline_make.py run reach-gate")
    eva_report = EVA_DIR / f"{mod}.json"
    if not eva_report.is_file():
        # Fast fuzz-only repair before Phase 2 Eva: avoid multi-hour module-<mod> (Fuzz + Eva)
        # when no Eva report exists on disk yet.
        actions.append(f"python3 {SCRIPTS}/pipeline_make.py run build-{mod}")
        actions.append(f"python3 {SCRIPTS}/pipeline_make.py run smoke-{mod}")
        actions.append(f"python3 {SCRIPTS}/pipeline_make.py run fuzz-{mod}")
        actions.append(f"python3 {SCRIPTS}/pipeline_make.py run judge-{mod}")
        actions.append(
            f"python3 {SCRIPTS}/wp_scheduler.py refresh --module {mod}"
            "  # refuses to close (repair: stale_evidence) until fuzz was re-run on the repaired harness"
        )
    else:
        # module-<mod> re-runs fuzz, Eva and facts on the repaired harness. Skipping Eva leaves the alarms, the
        # facts and the WP queue resting on the old harness, so `refresh` refuses to close the repair until the
        # fuzz and Eva reports carry the repaired harness's digest (and names the targets still to run).
        actions.append(f"python3 {SCRIPTS}/pipeline_make.py run module-{mod}")
        actions.append(
            f"python3 {SCRIPTS}/wp_scheduler.py refresh --module {mod}"
            "  # refuses to close (repair: stale_evidence) until Eva and fuzz were re-run on the repaired harness"
        )
    return {
        "task": task["id"],
        "kind": "repair",
        "role": "parent",
        "module": mod,
        "reasons": list(task.get("reasons") or []),
        "actions": actions,
    }


# ---------------------------------------------------------------------------
# init / next
# ---------------------------------------------------------------------------


def _reconcile_units(state: dict, errors: list) -> list[dict]:
    """in_progress units whose agent holds no live task go back to planned (compare-and-set)."""
    live = {t.get("agent_id") for t in state["tasks"].values() if t["state"] in LIVE and t.get("agent_id")}
    units, _ = ledger.load_state()
    to_reset = [
        (cid, units[cid].get("agent_id"))
        for cid in sorted(units)
        if units[cid]["status"] == "in_progress" and units[cid].get("agent_id") not in live
    ]
    if not to_reset:
        return []
    specs = [
        {"id": cid, "status": "planned", "agent_id": None, "reason": None, "expected": ["in_progress"]}
        for cid, _ in to_reset
    ]
    aid_map = dict(to_reset)
    succeeded = _batch_or_individual_transitions(specs, errors=errors, tag="reconcile")
    return [{"coverage_id": cid, "agent_id": aid_map[cid]} for cid in succeeded]


def _newest_template_mtime() -> float | None:
    newest = None
    here = Path(__file__).resolve().parent
    for base in (here.parent / "skills" / "framac-wp", Path("/opt/framac-pipeline/skills/framac-wp")):
        if base.is_dir():
            # run_commands.md is spliced into every brief.
            for tpl in [*base.glob("*_brief.md"), base / "run_commands.md"]:
                with contextlib.suppress(OSError):
                    mtime = tpl.stat().st_mtime
                    newest = mtime if newest is None else max(newest, mtime)
    return newest


def _stale_briefs(state: dict) -> list[dict]:
    """Rendered briefs that predate their template or still carry unrendered placeholders."""
    agents_dir = Path("agents")
    if not agents_dir.is_dir():
        return []
    template_mtime = _newest_template_mtime()
    out = []
    for brief in sorted(agents_dir.glob("*/brief.md")):
        try:
            text = brief.read_text(encoding="utf-8", errors="replace")
            mtime = brief.stat().st_mtime
        except OSError:
            continue
        reasons = []
        left = sorted(set(_PLACEHOLDER_RE.findall(text)))
        if left:
            reasons.append("unrendered placeholders: " + ", ".join("{" + p + "}" for p in left))
        if template_mtime is not None and mtime < template_mtime:
            reasons.append("older than the brief templates")
        if reasons:
            aid = brief.parent.name
            task = state["tasks"].get(state["agents"].get(aid, ""))
            live = bool(task and task["state"] in LIVE and task.get("agent_id") == aid)
            out.append(
                {
                    "brief": brief.as_posix(),
                    "agent_id": aid,
                    "live": live,
                    "reasons": reasons,
                    "action": "re-render with next --prepare" if not live else "let the running agent finish",
                }
            )
    return out


def _adopt_merged_architects(state: dict) -> list[str]:
    """
    A run started before the scheduler already merged some architects (agent id arch-<module>): their
    merge left agents/arch-<module>/artifacts/<header stem>.patch. Those modules are not re-architected.
    """
    adopted = []
    for tid, task in sorted(state["tasks"].items()):
        if task["kind"] != "arch" or task["state"] != "pending" or not task.get("header"):
            continue
        patch = Path("agents") / f"arch-{task['slug']}" / "artifacts" / f"{Path(task['header']).stem}.patch"
        if patch.is_file():
            _finish(state, task, "done", "merged_before_scheduler", reason=patch.as_posix())
            adopted.append(tid)
    return adopted


def _write_wp_queue(state: dict) -> None:
    """workspace/reports/wp_queue.json: the ordered prove queue and its waves (compatibility view)."""
    tasks = state["tasks"]
    prove = sorted((t for t in tasks.values() if t["kind"] == "prove" and t["state"] != "skipped"), key=_priority_key)
    waves: dict[int, list[str]] = defaultdict(list)
    groups: dict[str, list[str]] = defaultdict(list)
    for task in sorted(prove, key=lambda t: (int(t.get("wave") or 0), t["id"])):
        waves[int(task.get("wave") or 0)].append(_key(task))
        if task.get("scc"):
            groups[task["scc"]].append(_key(task))
    atomic_write_json(
        WP_QUEUE,
        {
            "generated_by": "wp_scheduler.py init",
            "generated_at": utc_now(),
            "scheduler": "ready_queue",
            "queue": [
                {
                    "task": t["id"],
                    "file": t["file"],
                    "function": t["function"],
                    "module": t["module"],
                    "wave": int(t.get("wave") or 0),
                    "height": int(t.get("height") or 0),
                    "eva_unknowns": int(t.get("eva_unknowns") or 0),
                    "coverage_ids": list(t.get("units") or []),
                    "state": t["state"],
                }
                for t in prove
            ],
            "waves": [{"wave": w, "count": len(waves[w]), "functions": waves[w]} for w in sorted(waves)],
            "recursion_groups": [sorted(v) for _, v in sorted(groups.items())],
            "architects": [
                {"task": t["id"], "module": t["module"], "header": t.get("header")}
                for t in sorted(tasks.values(), key=lambda x: x["id"])
                if t["kind"] == "arch"
            ],
            "verify": sorted(
                t["fingerprint"] for t in tasks.values() if t["kind"] == "verify" and t["state"] not in TERMINAL
            ),
        },
    )


def _summary(state: dict) -> dict:
    tasks = state["tasks"]
    by_kind: dict[str, dict[str, int]] = defaultdict(dict)
    for task in tasks.values():
        by_kind[task["kind"]][task["state"]] = by_kind[task["kind"]].get(task["state"], 0) + 1
    prove = [t for t in tasks.values() if t["kind"] == "prove"]
    return {
        "counts": dict(Counter(t["state"] for t in tasks.values())),
        "by_kind": {k: by_kind[k] for k in sorted(by_kind)},
        "waves": 1 + max((int(t.get("wave") or 0) for t in prove), default=-1),
        "recursion_groups": len({t["scc"] for t in prove if t.get("scc")}),
        "gate_count": len(state.get("gates") or {}),
    }


def cmd_init(reconcile: bool = False) -> dict:
    """
    Build (or re-sync, idempotently) the task graph from planned units and unverified candidates and
    write wp_queue.json. --reconcile adopts an existing run: in_progress units whose agent holds no
    live task return to planned, and briefs that need re-rendering are reported.
    """
    with run_lock("ledger"):
        state = load_schedule()
        out: dict[str, Any] = {"ok": True, "mode": scheduler_mode(), "errors": []}
        if reconcile:
            out["reconciled_units"] = _reconcile_units(state, out["errors"])
            out["stale_briefs"] = _stale_briefs(state)
            rechecks_reclaimed = []
            for rid, entry in list((state.get("rechecks") or {}).items()):
                if entry.get("state") == "running":
                    entry["state"] = "queued"
                    rechecks_reclaimed.append(rid)
            if rechecks_reclaimed:
                out["rechecks_reclaimed"] = rechecks_reclaimed
        out["sync"] = _sync(state, Ctx())
        if reconcile:
            out["adopted_architects"] = _adopt_merged_architects(state)
        _write_wp_queue(state)
        save_schedule(state)
        out["schedule"] = SCHEDULE.as_posix()
        out["wp_queue"] = WP_QUEUE.as_posix()
        out.update(_summary(state))
    return out


def _forget_request_agent(task: dict, aid: str | None) -> None:
    """A refunded dispatch (no agent ever ran): its requests were not handed to anyone."""
    handed = task.get("request_agents") or {}
    for rid in list(handed):
        handed[rid] = [a for a in handed[rid] if a != aid]
        if not handed[rid]:
            del handed[rid]


def _prepare_failed(state: dict, task: dict, error: str) -> None:
    task["prepare_errors"] = int(task.get("prepare_errors") or 0) + 1
    task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
    _forget_request_agent(task, task.get("agent_id"))
    if task["prepare_errors"] >= MAX_PREPARE_ERRORS:
        _finish(state, task, "blocked", "prepare_failed", reason=error)
    else:
        _reopen(state, task, f"prepare-agent failed: {error}")


def _is_done(state: dict, ctx: Ctx | None = None) -> bool:
    if state.get("rechecks"):
        return False
    if not all(t["state"] in TERMINAL for t in state["tasks"].values()):
        return False
    if ctx is not None:
        units: list[dict] = list(ctx.units.values())
    else:
        try:
            raw_units, _ = ledger.load_state()
            units = list(raw_units.values())
        except Exception:
            units = []
    return not any(u.get("status") in ("planned", "in_progress") for u in units)


def _already_claimed_by_agent(task: dict, fn_units: list[dict]) -> list[str]:
    """Units already in `in_progress` owned by this task's current agent (for retroactive prepare)."""
    aid = task.get("agent_id")
    if not aid or any(u["status"] == "candidate" for u in fn_units):
        return []
    return [u["coverage_id"] for u in fn_units if u["status"] == "in_progress" and u.get("agent_id") == aid]


def _write_last_prepared_briefs(tasks_desc: list[dict]) -> str:
    """Atomically write the full prepared brief list to `state/last_prepared_briefs.json`."""
    brief_entries = [
        {
            "task": t["task"],
            "kind": t["kind"],
            "agent_id": t["agent_id"],
            "brief_file": t["brief_file"],
        }
        for t in tasks_desc
        if t.get("brief_file")
    ]
    atomic_write_json(
        LAST_PREPARED_BRIEFS,
        {
            "timestamp": utc_now(),
            "count": len(brief_entries),
            "tasks": brief_entries,
        },
    )
    return LAST_PREPARED_BRIEFS.as_posix()


def cmd_next(slots: str = "auto", prepare: bool = False, max_agents: int | None = None) -> dict:
    """
    Hand out the highest-priority ready tasks. `auto` slots = recommend().max_agents minus the agent
    tasks already running; a number hands out at most that many. Repair tasks go to the parent and
    take no slot. With --prepare, every agent gets its scratch overlay and brief (including any
    existing running tasks left without brief.md by an earlier call without --prepare), a prover's
    units move to in_progress with a compare-and-set, and the full brief list is written to
    `state/last_prepared_briefs.json`.
    """
    from wp_scheduler_complete import _close_negotiation_unrun, _negotiation_cap_reason, _negotiation_capped

    mode = scheduler_mode()
    out: dict[str, Any] = {
        "ok": True,
        "mode": mode,
        "tasks": [],
        "parent_tasks": [],
        "skipped": [],
        "errors": [],
        "briefs": [],
    }
    with run_lock("ledger"):
        state = load_schedule()
        ctx = Ctx()
        out["sync"] = _sync(state, ctx)
        running = sum(1 for t in state["tasks"].values() if t["state"] == "running" and t["kind"] in AGENT_KINDS)
        if slots == "auto":
            limit = int(DEPS.recommend(max_agents).get("max_agents") or 1)
            budget = max(0, limit - running)
            out["slots"] = {"mode": "auto", "max_agents": limit, "running": running, "available": budget}
        else:
            budget = max(0, int(slots))
            out["slots"] = {"mode": "fixed", "running": running, "available": budget}
        retro_ids: list[str] = []
        if prepare:
            # Self-heal running agent tasks left without `brief.md` (e.g., an earlier `step`/`next` without --prepare).
            now_iso = utc_now()
            now_ts = DEPS.now()
            for tid, task in sorted(state["tasks"].items()):
                if (
                    task["state"] == "running"
                    and task["kind"] in AGENT_KINDS
                    and task.get("agent_id")
                    and not _agent_has_brief(task.get("agent_id"))
                ):
                    task["assigned_at"] = now_iso
                    task["assigned_ts"] = now_ts
                    retro_ids.append(tid)
        picked: list[str] = []
        ready = _ready(state, mode, ctx=ctx)
        # A breaker has no waiter, so its height is 0 and every taller prover outranks it: without reserved
        # slots no breaker is ever dispatched while provers are ready (run-6: 19 created, none dispatched).
        # A quarter of the budget (at least one slot) goes to ready breakers; unused reserved slots fall back
        # to the normal order.
        ready_breakers = [t["id"] for t in ready if t["kind"] == "breaker"]
        reserved = set(ready_breakers[: min(len(ready_breakers), max(1, budget // 4), budget)])
        for task in ready:
            if task["kind"] == "repair":
                _assign_parent(state, task)
                out["parent_tasks"].append(_describe_repair(task))
                continue
            if task["id"] not in reserved and len(picked) + len(reserved - set(picked)) >= budget:
                continue
            if len(picked) >= budget:
                continue
            if task["kind"] == "prove":
                refusal = _prove_dispatch_check(task, ctx.fn_units(task["file"], task["function"]))
                if refusal:
                    _finish(state, task, "skipped", refusal, reason=f"not dispatched ({refusal})")
                    out["skipped"].append({"task": task["id"], "reason": refusal})
                    continue
            elif task["kind"] == "negotiate":
                neg_refusal = _facade_attr("_negotiate_skip_verdict", _negotiate_skip_verdict)(
                    ctx.fn_units(task["file"], task["function"]),
                    set(),
                    ctx.verifiability(task["file"], task["function"]),
                )
                if neg_refusal:
                    _close_negotiation_unrun(
                        state, task, "skipped", neg_refusal, f"callee unit is {neg_refusal}", out["errors"]
                    )
                    out["skipped"].append({"task": task["id"], "reason": neg_refusal})
                    continue
                if _negotiation_capped(task):
                    _close_negotiation_unrun(
                        state, task, "done", "rejected", _negotiation_cap_reason(task), out["errors"]
                    )
                    out["skipped"].append({"task": task["id"], "reason": "negotiation_round_cap"})
                    out.setdefault("negotiations_capped", []).extend(
                        {"request": str(rid), "callee": _key(task)} for rid in task.get("requests") or []
                    )
                    continue
            _assign_agent(state, task)
            picked.append(task["id"])
        over_budget = _over_budget_tasks(state)
        if over_budget:
            out["over_budget_tasks"] = over_budget
        save_schedule(state)
        to_prepare = [*retro_ids, *picked]
        retro_set = set(retro_ids)
        snapshot = {tid: json.loads(json.dumps(state["tasks"][tid])) for tid in to_prepare}
        if not prepare:
            out["tasks"] = [_describe(snapshot[tid], ctx, state) for tid in picked]
            out["pending"] = sum(1 for t in state["tasks"].values() if t["state"] == "pending")
            out["done"] = _is_done(state, ctx)
            return out
        pre_eva = {
            tid: ctx.eva_unknown_obligations(
                snapshot[tid].get("module"),
                snapshot[tid].get("file"),
                snapshot[tid].get("function"),
            )
            for tid in to_prepare
        }

    # Scratch overlays are snapshotted under the `merge` lock: never while holding the ledger lock.
    prepared: dict[str, dict] = {}
    failures: dict[str, str] = {}
    if to_prepare:
        worker_cap = min(len(to_prepare), os.cpu_count() or 4, 16)
        sched = state  # the schedule the snapshot was taken from: negotiate evidence reads callers and agents
        try:
            _prepare_params = inspect.signature(DEPS.prepare_agent).parameters
        except (TypeError, ValueError):
            _prepare_params = {}  # type: ignore[assignment]
        _pass_eva_obligations = "eva_unknown_obligations" in _prepare_params
        # Passed once prepare_agent accepts it (the brief then names the calls whose callee has no contract).
        _pass_no_contract = "callees_without_contract" in _prepare_params
        # A verifier's root-cause siblings, keyed like `_hold_verify_siblings` (the task's module, not the
        # candidate's possibly empty `module` field): the brief lists their verified records.
        _pass_siblings = "sibling_fingerprints" in _prepare_params

        def _do_prepare(tid: str) -> tuple[str, dict | None, str | None]:
            task = snapshot[tid]
            try:
                kw = _prepare_kwargs(task, sched)
                if _pass_eva_obligations:
                    kw["eva_unknown_obligations"] = pre_eva[tid]
                if _pass_no_contract and task.get("callees_without_contract"):
                    kw["callees_without_contract"] = list(task["callees_without_contract"])
                if _pass_siblings and task["kind"] == "verify":
                    kw["sibling_fingerprints"] = _verify_sibling_fingerprints(sched, task)
                res = DEPS.prepare_agent(Path.cwd(), task["agent_id"], ROLE_BY_KIND[task["kind"]], **kw)
                return tid, res, None
            except Exception as exc:  # any failure leaves the task re-dispatchable, never stuck running
                return tid, None, f"{type(exc).__name__}: {exc}"

        with run_lock("merge"):
            with concurrent.futures.ThreadPoolExecutor(max_workers=worker_cap) as executor:
                for tid, res, err in executor.map(_do_prepare, to_prepare):
                    if err is not None:
                        failures[tid] = err
                    elif res is not None:
                        prepared[tid] = res

    with run_lock("ledger"):
        state = load_schedule()
        ready_tids: list[str] = []
        prove_tasks: list[dict] = []
        for tid in to_prepare:
            task = state["tasks"].get(tid)
            aid = snapshot[tid]["agent_id"]
            if task is None or task["state"] != "running" or task.get("agent_id") != aid:
                out["errors"].append({"task": tid, "agent_id": aid, "error": "task changed while preparing"})
                continue
            if tid in failures:
                _prepare_failed(state, task, failures[tid])
                out["errors"].append({"task": tid, "agent_id": aid, "error": failures[tid]})
                continue
            ready_tids.append(tid)
            if task["kind"] == "prove":
                prove_tasks.append(task)

        prove_refusals: dict[str, str | None] = {}
        if prove_tasks and _can_batch_transitions():
            units, _ = ledger.load_state()
            batch_items: list[dict] = []
            task_open_cids: dict[str, list[str]] = {}
            for task in prove_tasks:
                fn_units = [units[cid] for cid in _unit_ids(task, units) if units[cid]["status"] not in NO_TOUCH]
                already_owned = _already_claimed_by_agent(task, fn_units) if task["id"] in retro_set else []
                refusal = _prove_dispatch_check(task, fn_units)
                if refusal == "no_open_units" and already_owned:
                    task["units"] = already_owned
                    prove_refusals[task["id"]] = None
                    continue
                if refusal:
                    _finish(state, task, "skipped", refusal, reason=f"claim refused at dispatch ({refusal})")
                    prove_refusals[task["id"]] = refusal
                    continue
                open_list = _open_units(task, fn_units)
                task_open_cids[task["id"]] = sorted(set(already_owned) | {u["coverage_id"] for u in open_list})
                for u in open_list:
                    batch_items.append(
                        {
                            "id": u["coverage_id"],
                            "status": "in_progress",
                            "agent_id": task["agent_id"],
                            "reason": None,
                            "expected": ["planned", "blocked"],
                        }
                    )
            if batch_items:
                try:
                    DEPS.transition_many(batch_items)
                    for p_tid, cids in task_open_cids.items():
                        state["tasks"][p_tid]["units"] = cids
                        prove_refusals[p_tid] = None
                except ledger.LedgerError:
                    for p_tid in task_open_cids:
                        prove_refusals[p_tid] = _claim_units(state, state["tasks"][p_tid])

        units_for_neg: dict[str, dict] | None = None
        for tid in ready_tids:
            task = state["tasks"][tid]
            aid = snapshot[tid]["agent_id"]
            if task["kind"] == "prove":
                if tid in prove_refusals:
                    refusal = prove_refusals[tid]
                else:
                    if tid in retro_set:
                        u_now, _ = ledger.load_state()
                        fn_u = [u_now[cid] for cid in _unit_ids(task, u_now) if u_now[cid]["status"] not in NO_TOUCH]
                        already_owned = _already_claimed_by_agent(task, fn_u)
                        if already_owned and _prove_dispatch_check(task, fn_u) == "no_open_units":
                            task["units"] = already_owned
                            refusal = None
                        else:
                            refusal = _claim_units(state, task)
                    else:
                        refusal = _claim_units(state, task)
                if refusal:
                    out["skipped"].append({"task": tid, "agent_id": aid, "reason": refusal})
                    continue
            elif task["kind"] == "negotiate":
                if units_for_neg is None:
                    units_for_neg, _ = ledger.load_state()
                neg_units = [
                    units_for_neg[cid]
                    for cid in _unit_ids(task, units_for_neg)
                    if units_for_neg[cid]["status"] not in NO_TOUCH
                ]
                neg_refusal = _facade_attr("_negotiate_skip_verdict", _negotiate_skip_verdict)(
                    neg_units, set(), task.get("verifiability")
                )
                if neg_refusal:
                    task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
                    _forget_request_agent(task, aid)
                    _close_negotiation_unrun(
                        state,
                        task,
                        "skipped",
                        neg_refusal,
                        f"claim refused at dispatch: callee unit is {neg_refusal}",
                        out["errors"],
                    )
                    out["skipped"].append({"task": tid, "agent_id": aid, "reason": neg_refusal})
                    continue
            task["brief_file"] = prepared[tid].get("brief_file")
            desc = _describe(task, ctx, state)
            if tid in retro_set:
                desc["retroactively_prepared"] = True
            out["tasks"].append(desc)
            if task["brief_file"]:
                out["briefs"].append(task["brief_file"])
        over_budget = _over_budget_tasks(state)
        if over_budget:
            out["over_budget_tasks"] = over_budget
        else:
            out.pop("over_budget_tasks", None)
        out["briefs_file"] = _write_last_prepared_briefs(out["tasks"])
        out["pending"] = sum(1 for t in state["tasks"].values() if t["state"] == "pending")
        out["done"] = _is_done(state, ctx)
        save_schedule(state)
    return out
