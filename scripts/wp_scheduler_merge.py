"""Micro-batch prover merging and contract re-check orchestration for wp_scheduler."""

import concurrent.futures
import os
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import workspace_overlay  # noqa: E402
from framac_common import run_lock, utc_now  # noqa: E402
from wp_scheduler_complete import _resolve_negotiation, _resolve_noop_negotiation  # noqa: E402
from wp_scheduler_graph import _sync, _View  # noqa: E402
from wp_scheduler_state import (  # noqa: E402
    DEPS,
    MAX_ANALYSIS_ERRORS,
    MAX_MERGE_ATTEMPTS,
    MEMORY_REFUSAL,
    MERGE_BATCH_TRIGGER,
    MERGE_MAX_WAIT_S,
    PROVER_KINDS,
    Ctx,
    _block_covered_units,
    _deps,
    _facade_attr,
    _finish,
    _key,
    _load_report,
    _memory_deferral,
    _memory_too_small,
    _note_refused_check,
    _park_units,
    _release_units,
    _reopen,
    _try,
    load_schedule,
    save_schedule,
)

# ---------------------------------------------------------------------------
# merge-pending and contract re-checks
# ---------------------------------------------------------------------------


def _add_recheck(state: dict, caller: dict, reason: str) -> str:
    rid = f"recheck:{_key(caller)}"
    entry = state["rechecks"].get(rid)
    if entry is not None and entry.get("state") == "running":
        entry["again"] = True  # the change landed after the running check read the tree
    elif entry is None:
        state["rechecks"][rid] = {
            "id": rid,
            "task": caller["id"],
            "reason": reason,
            "queued_at": utc_now(),
            "queued_ts": DEPS.now(),
            "retries": 0,
            "state": "queued",
        }
    return rid


def _merged_provers(state: dict) -> list[dict]:
    return [
        t
        for _, t in sorted(state["tasks"].items())
        if t["kind"] == "prove" and t["state"] == "done" and t.get("outcome") == "merged"
    ]


def _queue_rechecks_for(state: dict, merged: dict, reason: str) -> list[str]:
    """A merged contract changed: re-check the already-merged callers and recursion-group peers."""
    key = _key(merged)
    skip = {merged["id"], f"prove:{key}"}
    scc = merged.get("scc") if merged["kind"] == "prove" else None
    return [
        _add_recheck(state, c, reason)
        for c in _merged_provers(state)
        if c["id"] not in skip and (key in (c.get("callees") or []) or (scc and c.get("scc") == scc))
    ]


def _queue_rechecks_for_module(state: dict, ctx: Ctx, module: str, reason: str) -> list[str]:
    """An architect rewrote a module header: re-check merged functions of the module and their callers."""
    return [
        _add_recheck(state, c, reason)
        for c in _merged_provers(state)
        if c["module"] == module or any(ctx.key_module(k) == module for k in c.get("callees") or [])
    ]


def _waiting_caller_modules(state: dict, queued: set[str]) -> set[str]:
    """Modules with a queued result that a pending task would be ready without."""
    now_view = _View(state)
    if_merged = _View(state, assume_terminal=queued)
    tasks = state["tasks"]
    modules: set[str] = set()
    for task in tasks.values():
        if task["state"] != "pending" or now_view.ready(task) or not if_merged.ready(task):
            continue
        for member in now_view.group(task["id"]):
            for dep in _deps(tasks[member]):
                for other in now_view.group(dep) if dep in tasks else []:
                    if other in queued:
                        modules.add(tasks[other]["module"])
    return modules


def _merge_entry(task: dict) -> dict:
    entry = {
        "agent_id": task["merge"]["agent_id"],
        "role": "prover",
        "file": task["file"],
        "function": task["function"],
        "module": task["module"],
    }
    if task.get("header"):
        entry["header"] = task["header"]
    return entry


CONTRACT_REMOVAL_KEYS = ("assigns_removed", "ensures_removed", "behaviors_removed", "completeness_removed")


def _merge_notes(merged: dict) -> dict:
    """
    What a merge result (workspace_overlay.merge_agent_overlay) says beside `ok`, kept on the task as `merge_notes`
    so it outlives the call: `contract_changes` when the merged contract lost a clause or could not be compared
    with the one it replaced, `frame_state` when WP proved the function without a frame (`assigns_clause` is
    not `present`), and `guardrail` when the dual-oracle guardrail did not pass because it did not run.
    """
    notes: dict[str, Any] = {}
    changes = merged.get("contract_changes")
    if isinstance(changes, dict) and (
        changes.get("available") is False or any(changes.get(k) for k in CONTRACT_REMOVAL_KEYS)
    ):
        notes["contract_changes"] = changes
    frame = merged.get("frame_state")
    if isinstance(frame, dict) and frame.get("assigns_clause") != "present":
        notes["frame_state"] = frame
    guardrail = merged.get("guardrail")
    if isinstance(guardrail, dict) and guardrail.get("status") != workspace_overlay.GUARDRAIL_PASSED:
        notes["guardrail"] = guardrail  # `not_run` with its reason: the merge stands on WP alone
    return notes


def _keep_merge_notes(task: dict, merged: dict, entry: dict) -> None:
    notes = _merge_notes(merged)
    if notes:
        task["merge_notes"] = notes
        entry["merge_notes"] = notes
    else:
        task.pop("merge_notes", None)  # an earlier merge of this task is no longer the one on the tree


def _on_merged(state: dict, task: dict, aid: str, merged: dict, out: dict) -> None:
    rep = merged.get("parent_wp_report") or f"agents/{aid}/scratch/parent_wp/{task['function']}.json"
    rep_path = Path(rep)
    entry: dict[str, Any] = {"task": task["id"], "agent_id": aid}
    _keep_merge_notes(task, merged, entry)
    if rep_path.is_file():
        _try(out["errors"], f"ingest-wp {rep}", DEPS.ingest_wp, [rep_path])
        # The environment facts the merged proof relies on become assumptions of its units.
        result_path = Path("agents") / aid / "scratch" / "result.json"
        if result_path.is_file():
            _try(
                out["errors"],
                f"record-boundary-assumptions {task['id']}",
                DEPS.record_boundary_assumptions,
                result_path,
            )
        if any(state["tasks"].get(f"prove:{c}", {}).get("state") == "blocked" for c in (task.get("callees") or [])):
            _try(out["errors"], f"audit-hypotheses {task['id']}", DEPS.audit_hypotheses)
        entry["checkpoint"] = _try(out["errors"], f"checkpoint {task['id']}", DEPS.save_shard, task["slug"], rep_path)
        entry["parent_wp_report"] = rep_path.as_posix()
    else:
        out["errors"].append(f"{task['id']}: merged without a parent WP report")
    parked = _park_units(task, aid, "merged, but no WP goal was credited to this obligation class")
    entry["units_not_credited"] = parked["blocked"] + parked["planned"]
    task["merged_at"] = utc_now()
    task["parent_wp_report"] = entry.get("parent_wp_report")
    if task["kind"] == "negotiate":
        if not merged.get("modified_files"):
            _resolve_noop_negotiation(state, task, aid, entry, out)
        else:
            _resolve_negotiation(state, task, True, f"applied by {aid}; the parent WP re-check passed", out)
    else:
        _finish(state, task, "done", "merged")
    refinement = merged.get("contract_refinement")
    weaker = isinstance(refinement, dict) and refinement.get("verdict") == "weaker"
    if isinstance(refinement, dict):
        entry["contract_refinement"] = {
            k: refinement[k] for k in ("verdict", "reason", "clauses") if refinement.get(k) is not None
        }
    if merged.get("modified_files") or weaker:
        entry["rechecks_queued"] = _facade_attr("_queue_rechecks_for", _queue_rechecks_for)(
            state, task, _contract_change_reason(task, aid, refinement)
        )
    out["merged"].append(entry)


def _contract_change_reason(task: dict, aid: str, refinement: object) -> str:
    """
    Why the merged callers are re-checked. A merge whose contract is weaker than the one it replaced
    (workspace_overlay.record_contract_refinement) is not rejected: the re-checks reopen exactly the
    callers whose proof needed what the old contract gave, and the reason names those clauses.
    """
    reason = f"contract of {_key(task)} changed by {aid}"
    if isinstance(refinement, dict) and refinement.get("verdict") == "weaker":
        clauses = "; ".join(
            f"{c.get('kind')} {c.get('text')}" for c in refinement.get("clauses") or [] if isinstance(c, dict)
        )
        reason += f"; weaker than the contract it replaced, no longer gives: {clauses[:300]}"
    return reason


def _on_merge_failed(state: dict, task: dict, aid: str, failure: dict, out: dict) -> None:
    reason = str(failure.get("reason") or "merge failed")
    if MEMORY_REFUSAL in reason:
        # WP never started: no verdict, no retry spent, the units stay with the agent.
        task["state"] = "merge_queued"
        task["merge"].pop("started_at", None)
        task["merge"].pop("started_ts", None)
        _note_refused_check(out, task["id"])
        return
    rep_path = Path(f"agents/{aid}/scratch/parent_wp/{task['function']}.json")
    report = _load_report(rep_path) if rep_path.is_file() else None
    if report and report.get("reason") == MEMORY_REFUSAL:
        report = None  # left by an earlier refused round: this failure (a splice, say) never reached WP
    entry: dict[str, Any] = {"task": task["id"], "agent_id": aid, "reason": reason}
    if report and report.get("status") == "analysis_error":
        if int(task["merge"].get("analysis_retries") or 0) < MAX_ANALYSIS_ERRORS - 1:
            # Retried by the next merge-pending call, in a fresh container with a larger lease.
            task["merge"]["analysis_retries"] = int(task["merge"].get("analysis_retries") or 0) + 1
            task["state"] = "merge_queued"
            entry["action"] = "retry_merge"
        else:
            _try(out["errors"], "ingest-wp", DEPS.ingest_wp, [rep_path])
            entry["units"] = _park_units(
                task, aid, f"analysis_error: the parent WP re-check did not complete twice ({report.get('reason')})"
            )
            if task["kind"] == "negotiate":
                _resolve_negotiation(
                    state, task, False, f"parent WP re-check did not complete ({report.get('reason')})", out
                )
            else:
                _finish(state, task, "blocked", "analysis_error", reason=reason)
            entry["action"] = "blocked_analysis_error"
        out["failed"].append(entry)
        return
    task["merge_attempts"] = int(task.get("merge_attempts") or 0) + 1
    if task["merge_attempts"] < MAX_MERGE_ATTEMPTS:
        entry["units_released"] = _release_units(task)
        _reopen(state, task, f"merge failed: {reason}")
        entry["action"] = "requeued"
    else:
        # A report that says `all_proven` here is of a contract the merge refused and rolled back (the frame
        # refusal of workspace_overlay._run_parent_reverify): ingested, it would cover units with a proof
        # of text the shared tree does not hold. A report of unproven goals is kept: it credits nothing.
        if report and report.get("status") != "all_proven":
            _try(out["errors"], "ingest-wp", DEPS.ingest_wp, [rep_path])
        entry["units"] = _park_units(task, aid, f"merge_failed: {reason[:160]}")
        if task["kind"] == "negotiate":
            _resolve_negotiation(state, task, False, f"merge failed: {reason}", out)
        else:
            _finish(state, task, "blocked", "merge_failed", reason=reason)
        entry["action"] = "blocked"
    out["failed"].append(entry)


def _apply_merge_result(state: dict, entries: list[dict], res: dict, out: dict) -> None:
    tasks = state["tasks"]
    if res.get("error"):
        for e in entries:
            task = tasks.get(state["agents"].get(e["agent_id"], ""))
            if task and task["state"] == "merging":
                task["state"] = "merge_queued"
        out["errors"].append(res["error"])
        return
    merged = {m.get("agent_id"): m for m in res.get("merged") or []}
    failed = {f.get("agent_id"): f for f in res.get("failed") or []}
    for e in entries:
        aid = e["agent_id"]
        task = tasks.get(state["agents"].get(aid, ""))
        if task is None or task["state"] != "merging" or (task.get("merge") or {}).get("agent_id") != aid:
            continue
        if aid in merged:
            _on_merged(state, task, aid, merged[aid], out)
        else:
            _on_merge_failed(state, task, aid, failed.get(aid) or {"reason": "missing from the merge result"}, out)


def _apply_recheck(state: dict, job: dict, result: dict, out: dict) -> None:
    entry_state = state["rechecks"].get(job["id"])
    caller = state["tasks"].get(job["task"])
    if entry_state is None or caller is None:
        return
    rep = result.get("report")
    report = _load_report(rep) if rep else None
    entry: dict[str, Any] = {"recheck": job["id"], "task": caller["id"], "reason": result.get("reason")}
    if not result.get("ok") and MEMORY_REFUSAL in str(result.get("reason")):
        entry_state["state"] = "queued"  # WP never started: no retry spent, the merged proof stands
        entry["action"] = "deferred"
        _note_refused_check(out, caller["id"])
    elif result.get("ok"):
        if rep:
            _try(out["errors"], f"ingest-wp {rep}", DEPS.ingest_wp, [Path(rep)])
        entry["action"] = "ok"
        if entry_state.get("again"):
            entry_state.update(state="queued", again=False)
        else:
            del state["rechecks"][job["id"]]
    elif (report is None or report.get("status") == "analysis_error") and int(entry_state.get("retries") or 0) < 1:
        entry_state.update(state="queued", retries=int(entry_state.get("retries") or 0) + 1)
        entry["action"] = "retry"
    else:
        if rep:
            _try(out["errors"], f"ingest-wp {rep}", DEPS.ingest_wp, [Path(rep)])
        del state["rechecks"][job["id"]]
        if caller["state"] == "done":
            entry["units"] = _block_covered_units(caller, f"recheck_failed: {str(result.get('reason') or '')[:160]}")
            _reopen(state, caller, f"contract re-check failed: {result.get('reason')}")
            entry["action"] = "reprove"
        else:
            entry["action"] = "dropped"
    out["rechecks"].setdefault(entry["action"], []).append(entry)


def _run_rechecks(module: str | None, out: dict) -> None:
    with run_lock("ledger"):
        state = load_schedule()
        now = DEPS.now()
        for entry in (state.get("rechecks") or {}).values():
            if entry.get("state") == "running" and (now - float(entry.get("started_ts") or now) >= 1800.0):
                entry["state"] = "queued"
        jobs = []
        for rid, entry in sorted(state["rechecks"].items()):
            caller = state["tasks"].get(entry.get("task", ""))
            if caller is None or caller["state"] != "done" or caller.get("outcome") != "merged":
                del state["rechecks"][rid]  # the function is being re-proved anyway
                continue
            if entry.get("state") != "queued" or (module and caller["module"] != module):
                continue
            entry.update(state="running", started_ts=now)
            jobs.append(
                {
                    "id": rid,
                    "task": caller["id"],
                    "file": caller["file"],
                    "function": caller["function"],
                    "module": caller["module"],
                    "agent_id": f"recheck-{caller['slug']}",
                }
            )
        save_schedule(state)
    if not jobs:
        return
    results = {}
    worker_cap = min(len(jobs), os.cpu_count() or 4, 16)
    with run_lock("merge"):
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_cap) as executor:
            future_to_job = {
                executor.submit(
                    DEPS.recheck_function,
                    Path.cwd().resolve(),
                    job["agent_id"],
                    job["file"],
                    job["function"],
                    job["module"],
                ): job
                for job in jobs
            }
            for fut in concurrent.futures.as_completed(future_to_job):
                job = future_to_job[fut]
                try:
                    results[job["id"]] = fut.result()
                except Exception as exc:  # treated like an analysis error: retried once, then a re-proof
                    results[job["id"]] = {"ok": False, "reason": f"{type(exc).__name__}: {exc}", "report": None}
    with run_lock("ledger"):
        state = load_schedule()
        for job in jobs:
            _apply_recheck(state, job, results[job["id"]], out)
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)


def cmd_merge_pending(module: str | None = None, force: bool = False) -> dict:
    """
    Merge queued prover results per module when the module has no running prover, a ready caller waits
    on a queued callee, MERGE_BATCH_TRIGGER results are queued, the oldest waited MERGE_MAX_WAIT_S,
    or --force. Then ingest each parent WP report, save checkpoint shards and run contract re-checks.
    """
    out: dict[str, Any] = {
        "ok": True,
        "fired": [],
        "waiting": [],
        "merged": [],
        "failed": [],
        "rechecks": {},
        "errors": [],
    }
    if _memory_too_small():
        # Every merge and re-check would be refused: start none, and leave them queued for a properly sized call.
        with run_lock("ledger"):
            state = load_schedule()
        merges = sorted(
            tid
            for tid, t in state["tasks"].items()
            if t["state"] == "merge_queued" and (module is None or t["module"] == module)
        )
        rechecks = sorted(rid for rid, e in (state.get("rechecks") or {}).items() if e.get("state") == "queued")
        if merges or rechecks:
            out.update(ok=False, merge_deferred=_memory_deferral(queued_merges=merges, queued_rechecks=rechecks))
        return out
    jobs: list[tuple[str, list[dict]]] = []
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        queued_all = {tid for tid, t in tasks.items() if t["state"] == "merge_queued"}
        by_module: dict[str, list[dict]] = defaultdict(list)
        for tid in sorted(queued_all):
            if module is None or tasks[tid]["module"] == module:
                by_module[tasks[tid]["module"]].append(tasks[tid])
        running_modules = {t["module"] for t in tasks.values() if t["state"] == "running" and t["kind"] in PROVER_KINDS}
        waiting_modules = _waiting_caller_modules(state, queued_all) if by_module else set()
        now = DEPS.now()
        for mod in sorted(by_module):
            items = sorted(by_module[mod], key=lambda t: (float(t["merge"].get("queued_ts") or now), t["id"]))
            oldest = now - float(items[0]["merge"].get("queued_ts") or now)
            reasons = [
                name
                for name, hit in (
                    ("forced", force),
                    ("no_running_provers", mod not in running_modules),
                    ("caller_waiting", mod in waiting_modules),
                    ("batch_full", len(items) >= MERGE_BATCH_TRIGGER),
                    ("max_wait", oldest >= MERGE_MAX_WAIT_S),
                )
                if hit
            ]
            if not reasons:
                out["waiting"].append({"module": mod, "queued": len(items), "oldest_s": round(oldest, 1)})
                continue
            for task in items:
                task["state"] = "merging"
                task["merge"].update(started_at=utc_now(), started_ts=now)
            jobs.append((mod, [_merge_entry(t) for t in items]))
            out["fired"].append({"module": mod, "reasons": reasons, "agents": [t["merge"]["agent_id"] for t in items]})
        save_schedule(state)

    results: dict[str, dict] = {}
    for mod, entries in jobs:  # outside the ledger lock: merges take the `merge` lock themselves
        try:
            results[mod] = DEPS.merge_agent_batch(Path.cwd(), entries)
        except Exception as exc:  # the results go back to the queue; nothing is lost
            results[mod] = {"error": f"merge-batch for {mod} raised {type(exc).__name__}: {exc}"}
    if jobs:
        with run_lock("ledger"):
            state = load_schedule()
            for mod, entries in jobs:
                _apply_merge_result(state, entries, results[mod], out)
            out["sync"] = _sync(state, Ctx())
            save_schedule(state)
        try:
            out["spec_kb"] = DEPS.mine_kb(Path.cwd())
        except Exception as exc:  # advisory: mining never blocks merge-pending
            out.setdefault("errors", []).append(f"spec_kb mine: {type(exc).__name__}: {exc}")
    _run_rechecks(module, out)
    return out
