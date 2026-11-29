"""Maintenance and diagnostic commands (refresh, requeue*, status, baseline) for wp_scheduler."""

import contextlib
import fnmatch
import inspect
import io
import json
import shutil
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ledger  # noqa: E402
import phase0_gates  # noqa: E402
import spec_kb  # noqa: E402
import workspace_overlay  # noqa: E402
from framac_common import (  # noqa: E402
    EVA_REPORT_MAX_BYTES,
    ArtifactError,
    atomic_write_json,
    load_json_optional,
    load_json_strict,
    run_lock,
    utc_now,
)
from wp_scheduler_complete import (  # noqa: E402
    _find_agent_wp_report,
    _load_result,
    _merge_partial_prover,
    _partial_contract_merge_job,
)
from wp_scheduler_dispatch import _forget_request_agent, _is_done, _requests, _summary, _write_wp_queue, cmd_init  # noqa: E402
from wp_scheduler_graph import (  # noqa: E402
    _chain_heights,
    _gate_blockers,
    _negotiate_deps,
    _ready,
    _sync,
    _verify_task_belongs_to_module,
    _View,
)
from wp_scheduler_merge import _contract_change_reason, _keep_merge_notes, _queue_rechecks_for  # noqa: E402
from wp_scheduler_state import (  # noqa: E402
    AGENT_KINDS,
    DEPS,
    DISPATCH_LOST_GRACE_S,
    FRAME_REFUSED_ENDINGS,
    HARNESS_DIR,
    HUNG_ENDINGS,
    LIVE,
    LOCATE_FAILURE,
    MAX_ANALYSIS_ERRORS,
    MEMORY_REFUSAL,
    PARENT_GUARD_ERROR,
    PROVER_KINDS,
    REQUESTS,
    SCHEDULE,
    SCRIPTS,
    TERMINAL,
    WP_BASELINE,
    WP_QUEUE,
    Ctx,
    SchedulerError,
    _agent_has_brief,
    _batch_or_individual_transitions,
    _event,
    _facade_attr,
    _finish,
    _is_dispatch_lost,
    _key,
    _load_report,
    _memory_too_small,
    _note_refused_check,
    _over_budget_tasks,
    _release_units,
    _reopen,
    _result_waiting_tasks,
    _task_wall_budget_s,
    _try,
    _unit_ids,
    _waiting_result_entry,
    load_schedule,
    norm_path,
    save_schedule,
    scheduler_mode,
)

# ---------------------------------------------------------------------------
# refresh / requeue / status
# ---------------------------------------------------------------------------


def _harness_run_flags(ctx: Ctx, harness: str) -> tuple[bool, bool]:
    """(fuzz, eva): whether Make runs `fuzz-<harness>` and `eva-<harness>`, from the record its plan uses."""
    import pipeline_make  # noqa: PLC0415 (lazy: only refresh needs the Make layer's module records)

    try:
        rec = pipeline_make._harness_record(ctx.mm, harness, ctx.modules)
    except KeyError:
        rec = ctx.modules.get(harness) or {}
    eva = bool(rec.get("run_eva")) and not pipeline_make.is_target_fuzzer(ctx.sidecars.get(harness))
    return bool(rec.get("run_eacsl_fuzz")), eva


def _stale_repair_evidence(ctx: Ctx, module: str) -> tuple[list[dict], list[str]]:
    """
    Reports of `module`'s harnesses that were not produced from the current (repaired) harness, and the
    Make targets that still have to run. A fuzz or Eva report must carry the current
    `phase0_gates.harness_digest(..., ignore_exempt=True)` as `harness_digest`; a report without the field
    is accepted only when it is newer than the harness files (written before the field existed). The facts
    must be newer than the Eva report they were joined with.
    """
    stale: list[dict] = []
    targets: list[str] = []
    run_dir = Path(".")
    for harness in ctx.harness_modules(module) or [module]:
        digest = phase0_gates.harness_digest(run_dir, harness, ignore_exempt=True)
        if digest is None:
            continue  # no harness of its own: nothing was repaired here
        # The harness source (the sidecar when there is none): the sidecar is rewritten for bookkeeping.
        files = [
            p for p in (HARNESS_DIR / f"harness_{harness}.c", HARNESS_DIR / f"harness_{harness}.json") if p.is_file()
        ]
        harness_mtime = files[0].stat().st_mtime if files else 0.0
        fuzz, eva = _harness_run_flags(ctx, harness)
        eva_stale = False
        for kind, runs in (("fuzz", fuzz), ("eva", eva)):
            if not runs:
                continue
            path = Path(f"workspace/reports/{kind}/{harness}.json")
            reason = None
            if not path.is_file():
                if kind == "eva":
                    # Pre-Phase-2 fast fuzz-only repair: no Eva report exists on disk yet.
                    continue
                reason = "missing"
            else:
                try:
                    report = _facade_attr("load_json_strict", load_json_strict)(path, max_bytes=EVA_REPORT_MAX_BYTES)
                except ArtifactError:
                    report = None
                recorded = report.get("harness_digest") if isinstance(report, dict) else None
                if not isinstance(report, dict):
                    reason = "unreadable"
                elif recorded is None:
                    if path.stat().st_mtime <= harness_mtime:
                        reason = "no harness_digest and older than the harness"
                elif recorded != digest:
                    reason = "harness_digest differs from the current harness"
            if reason:
                stale.append({"module": harness, "report": path.as_posix(), "reason": reason})
                targets.append(f"{kind}-{harness}")
                eva_stale = eva_stale or kind == "eva"
        if eva:
            facts = Path(f"workspace/reports/facts/{harness}.json")
            eva_path = Path(f"workspace/reports/eva/{harness}.json")
            if eva_stale or (
                eva_path.is_file() and (not facts.is_file() or facts.stat().st_mtime < eva_path.stat().st_mtime)
            ):
                targets.append(f"facts-{harness}")
    return stale, targets


def _supersede_ledger_candidates(
    run_dir: Path,
    module: str,
    old_harness_digest: str | None,
    reason: str,
) -> dict[str, Any]:
    """
    Notify `ledger.py` to supersede stale unverified candidates of `module` from `old_harness_digest`.
    Invokes `ledger.cmd_supersede_candidates` or `ledger.main(["supersede-candidates", ...])` in-process
    so the re-entrant `run_lock("ledger")` never deadlocks, and fails soft when Wave 3's subcommand is not
    wired yet. Never touches confirmed findings.
    """
    cmd_fn = getattr(ledger, "cmd_supersede_candidates", None)
    if callable(cmd_fn):
        try:
            sig = inspect.signature(cmd_fn)
            kwargs: dict[str, Any] = {}
            if "run_dir" in sig.parameters:
                kwargs["run_dir"] = Path(run_dir)
            if "module" in sig.parameters:
                kwargs["module"] = str(module)
            if "old_harness_digest" in sig.parameters:
                kwargs["old_harness_digest"] = old_harness_digest
            elif "harness_digest" in sig.parameters:
                kwargs["harness_digest"] = old_harness_digest
            if "reason" in sig.parameters:
                kwargs["reason"] = str(reason)
            res = cmd_fn(**kwargs)
            return {"ok": True, "supported": True, "result": res}
        except Exception as exc:
            return {"ok": False, "supported": True, "error": str(exc)}

    argv = ["supersede-candidates", "--module", str(module), "--reason", str(reason)]
    if old_harness_digest:
        argv.extend(["--old-harness-digest", str(old_harness_digest)])
    buf_out, buf_err = io.StringIO(), io.StringIO()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            rc = ledger.main(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        err_text = buf_err.getvalue().strip()
        if code == 2 and "invalid choice" in err_text:
            return {"ok": True, "supported": False, "reason": "ledger.py supersede-candidates not yet available"}
        return {"ok": False, "supported": False, "error": err_text or f"ledger.py exited with code {code}"}
    except Exception as exc:
        return {"ok": False, "supported": False, "error": str(exc)}
    raw = buf_out.getvalue().strip()
    try:
        parsed = json.loads(raw) if raw else {}
    except ValueError:
        parsed = {"raw": raw}
    return {"ok": rc == 0, "supported": True, "returncode": rc, "result": parsed}


def _supersede_after_repair(state: dict, ctx: Ctx, module: str, out: dict[str, Any]) -> bool:
    """
    After `repair:<module>` closes on a fresh repaired `harness_digest`:
      - Transition `paused_by_breaker` `verify:*` tasks from the old `harness_digest` to
        `state = "done"`, `outcome = "superseded_by_repair"`.
      - Invoke `_supersede_ledger_candidates(...)` (failing soft if not yet wired).
      - Clear `state["breaker_tripped"][mod]`.
      - Never touch any previously `confirmed` task or finding.
    Returns True when ledger supersession was attempted (so caller should reload `Ctx()`).
    """
    run_dir = Path(".")
    tripped_map = state.get("breaker_tripped")
    if not isinstance(tripped_map, dict):
        tripped_map = {}

    superseded_all: list[str] = []
    cleared_mods: list[str] = []
    ledger_results: dict[str, Any] = {}
    reloaded_needed = False

    raw_candidates: list[str] = [str(module), *(ctx.harness_modules(str(module)) or [])]
    mod_candidates: list[str] = list(dict.fromkeys(raw_candidates))
    for mod_name in mod_candidates:
        new_digest = phase0_gates.harness_digest(run_dir, mod_name, ignore_exempt=True)
        if new_digest is None:
            continue
        tripped_rec = tripped_map.get(mod_name)
        tripped_old_digest = tripped_rec.get("harness_digest") if isinstance(tripped_rec, dict) else None

        mod_superseded: list[str] = []
        old_digests: list[str] = []
        for tid, t in sorted(state["tasks"].items()):
            if t.get("state") != "paused_by_breaker":
                continue
            if not _verify_task_belongs_to_module(t, mod_name, ctx):
                continue
            pause_meta = t.get("paused_by_breaker")
            old_dig = (
                (pause_meta.get("harness_digest") if isinstance(pause_meta, dict) else None)
                or t.get("harness_digest")
                or tripped_old_digest
            )
            if old_dig == new_digest:
                continue
            sup_reason = f"superseded_by_repair: harness {mod_name} repaired ({old_dig or 'unknown'} -> {new_digest})"
            _finish(state, t, "done", "superseded_by_repair", reason=sup_reason)
            mod_superseded.append(tid)
            if isinstance(old_dig, str) and old_dig and old_dig not in old_digests:
                old_digests.append(old_dig)

        should_clear = bool(mod_superseded) or (isinstance(tripped_rec, dict) and tripped_old_digest != new_digest)
        if not should_clear:
            continue

        primary_old = (
            str(tripped_old_digest)
            if isinstance(tripped_old_digest, str) and tripped_old_digest
            else (old_digests[0] if old_digests else None)
        )
        reason = f"harness {mod_name} repaired ({primary_old or 'unknown'} -> {new_digest})"
        ledger_results[mod_name] = _facade_attr("_supersede_ledger_candidates", _supersede_ledger_candidates)(
            run_dir, mod_name, primary_old, reason
        )
        reloaded_needed = True
        if mod_name in tripped_map:
            del tripped_map[mod_name]
            cleared_mods.append(mod_name)
            _event(state, "circuit_breaker_cleared", f"repair:{mod_name}", module=mod_name, harness_digest=new_digest)
        superseded_all.extend(mod_superseded)

    if superseded_all:
        out["superseded_tasks"] = superseded_all
    if cleared_mods:
        out["breaker_cleared"] = cleared_mods
    if ledger_results:
        out["ledger_supersede"] = ledger_results
    return reloaded_needed


def cmd_refresh(module: str | None = None) -> dict:
    """
    After the parent repaired a harness (or re-ran a module): close repair:<module> and re-sync. The repair
    stays open (`repair: "stale_evidence"`, `targets` to run) while a fuzz or Eva report of the module's
    harnesses was produced from another harness than the current one. Facts older than the Eva report are
    named in `targets` but do not hold the repair.
    """
    with run_lock("ledger"):
        state = load_schedule()
        out: dict[str, Any] = {"ok": True, "repair": None}
        ctx = Ctx()
        task = state["tasks"].get(f"repair:{module}") if module else None
        if task is not None and task["state"] not in TERMINAL:
            stale, targets = _stale_repair_evidence(ctx, str(module))
            if task.get("followup_reasons"):
                task["reasons"] = task.pop("followup_reasons")
                _reopen(state, task, "new reasons arrived during the repair")
                out["repair"] = "reopened"
            elif stale:
                out.update(ok=False, repair="stale_evidence", stale_evidence=stale, targets=targets)
                out["actions"] = [
                    f"python3 {SCRIPTS}/pipeline_make.py run {' '.join(targets)}",
                    f"python3 {SCRIPTS}/wp_scheduler.py refresh --module {module}",
                ]
                _event(state, "refresh_refused", task["id"], reason=f"stale evidence: {', '.join(targets)}")
            else:
                _finish(state, task, "done", "refreshed")
                out["repair"] = "done"
                if _supersede_after_repair(state, ctx, str(module), out):
                    ctx = Ctx()
                if targets:
                    # Only the facts lag behind the Eva report. `facts-<mod>` tolerates a failure (Make `-`), so a
                    # missing facts file must not hold the repair: it is named, not enforced.
                    out["targets"] = targets
        elif module and (state.get("breaker_tripped") or {}).get(str(module)):
            stale, _targets = _stale_repair_evidence(ctx, str(module))
            if not stale and _supersede_after_repair(state, ctx, str(module), out):
                ctx = Ctx()
        out["sync"] = _sync(state, ctx)
        save_schedule(state)
    return out


def cmd_requeue(
    agent_id: str | None = None,
    stale_minutes: float | None = None,
    force: bool = False,
) -> dict:
    """
    Tasks whose agents never returned go back to ready; their units return to planned (CAS).

    Unless `force=True`, a running agent whose `agents/<id>/scratch/result.json` already validates is left alone and
    reported in `result_waiting` (so finished work is completed instead of discarded), and a stale-minutes requeue
    leaves prepared running agents younger than their `wall_budget_s` alone under `skipped_active`.
    """
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        now = DEPS.now()
        out: dict[str, Any] = {
            "ok": True,
            "requeued": [],
            "merges_requeued": [],
            "result_waiting": [],
            "skipped_active": [],
        }
        if agent_id is not None:
            task = tasks.get(state["agents"].get(agent_id, ""))
            if task is None:
                raise SchedulerError(f"unknown agent id {agent_id!r}")
            if task.get("agent_id") != agent_id or task["state"] not in ("running", "merging"):
                out["note"] = f"{task['id']} is {task['state']} (agent {task.get('agent_id')}); nothing to requeue"
                return out
            targets = [task]
        else:
            limit = float(stale_minutes or 0) * 60.0
            targets = [
                t
                for _, t in sorted(tasks.items())
                if (t["state"] == "running" and now - float(t.get("assigned_ts") or now) >= limit)
                or (t["state"] == "merging" and now - float((t.get("merge") or {}).get("started_ts") or now) >= limit)
            ]
        for task in targets:
            if task["state"] == "merging":  # a merge-pending or complete that died mid-merge
                task["state"] = "merge_queued" if task["kind"] in PROVER_KINDS else "running"
                out["merges_requeued"].append(
                    {"task": task["id"], "agent_id": (task.get("merge") or {}).get("agent_id")}
                )
                continue
            waiting = _waiting_result_entry(task)
            if waiting is not None and not force:
                out["result_waiting"].append(waiting)
                continue
            previous = task.get("agent_id")
            had_brief = _agent_has_brief(previous)
            dispatch_lost = had_brief and _is_dispatch_lost(task, now)
            if agent_id is None and not force and had_brief and not dispatch_lost:
                age_s = round(now - float(task.get("assigned_ts") or now), 1)
                budget_s = _task_wall_budget_s(task)
                if age_s < budget_s:
                    out["skipped_active"].append(
                        {
                            "task": task["id"],
                            "kind": task["kind"],
                            "agent_id": previous,
                            "age_s": age_s,
                            "wall_budget_s": budget_s,
                            "reason": (
                                f"running agent is younger than its wall_budget_s ({age_s}s < {budget_s}s); "
                                "pass --force to requeue anyway"
                            ),
                        }
                    )
                    continue
            released = _release_units(task)
            if not had_brief:
                # `step --prepare` / `next --prepare` died after saving `running` before writing brief.md:
                # no agent ever ran for `previous`, so do not burn the task's dispatch budget.
                _reopen(state, task, f"requeued: agent {previous} was never prepared (missing brief.md)")
                task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
                _forget_request_agent(task, previous)
            elif dispatch_lost:
                # Brief existed but no post-prepare agent activity occurred past grace period:
                # refund the dispatch while still accepting a late result before re-dispatch.
                _reopen(state, task, f"requeued: agent {previous} had no activity past grace period (dispatch_lost)")
                task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
                _forget_request_agent(task, previous)
                task["requeued_from"] = previous
                task["dispatch_refunded"] = True
            else:
                _reopen(state, task, f"requeued: agent {previous} never returned")
                task["requeued_from"] = previous  # its result, should it still arrive, is accepted
            entry_info: dict[str, Any] = {"task": task["id"], "agent_id": previous, "units_released": released}
            if not had_brief:
                entry_info["unprepared"] = True
            elif dispatch_lost:
                entry_info["dispatch_lost"] = True
                entry_info["dispatch_refunded"] = True
            out["requeued"].append(entry_info)
        limit = float(stale_minutes or 0) * 60.0
        rechecks_requeued = []
        for rid, entry in list((state.get("rechecks") or {}).items()):
            if entry.get("state") == "running" and (now - float(entry.get("started_ts") or now) >= limit):
                entry["state"] = "queued"
                rechecks_requeued.append(rid)
        if rechecks_requeued:
            out["rechecks_requeued"] = rechecks_requeued
        if out["requeued"] or out["merges_requeued"] or rechecks_requeued:
            save_schedule(state)
    return out


def _refused_result(task: dict) -> tuple[str | None, str | None]:
    """(the agent whose result can be merged again, None), or (None, why this task cannot be restored)."""
    aid = (task.get("merge") or {}).get("agent_id")
    if not aid:
        return None, "no result was queued for merge: the agent's own WP run was refused, so it has to run again"
    if not (Path("agents") / str(aid) / "scratch" / "result.json").is_file():
        return None, f"agents/{aid}/scratch/result.json is gone: there is no result left to merge"
    return str(aid), None


def _requeue_refused_merge(state: dict, task: dict, aid: str, reason: str = MEMORY_REFUSAL) -> None:
    """Back to the merge queue, at its old place: `queued_ts` keeps a callee's proof ahead of later results."""
    task["merge"]["analysis_retries"] = 0
    task["merge"].pop("started_at", None)
    task["merge"].pop("started_ts", None)
    task.update(state="merge_queued", outcome=None, completed_at=None, last_reason=None)
    _event(state, "merge_requeued", task["id"], agent_id=aid, reason=reason)


def _reclaim_parked_units(task: dict, aid: str, errors: list, reason: str = MEMORY_REFUSAL) -> list[str]:
    """Undo `_park_units` for a refused merge: the units it parked go back to the agent whose result is queued."""
    units, _ = ledger.load_state()
    owned = set(task.get("units") or [])
    specs = []
    for cid in _unit_ids(task, units):
        u = units[cid]
        notes = u.get("unresolved") or []
        parked = u["status"] == "blocked" and notes and all(reason in str(n) for n in notes)
        if parked or (u["status"] == "planned" and cid in owned):
            specs.append(
                {"id": cid, "status": "in_progress", "agent_id": aid, "reason": None, "expected": [u["status"]]}
            )
    return _batch_or_individual_transitions(specs, errors=errors, tag=f"reclaim units of {task['id']}")


def _rerun_negotiation(
    state: dict,
    ctx: Ctx,
    task: dict,
    reason: str = "the callee's own proof merges first: the negotiation runs again on its contract",
) -> None:
    """
    The callee's own proof merges first, and this result was proved from the tree without it: its splice would be
    refused as diverged. The round is run again on the merged contract, and does not count against the round cap.
    """
    task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
    _reopen(state, task, reason)
    task["deps"] = _negotiate_deps(state, ctx, task)


def _hold_callers(state: dict, task: dict) -> dict[str, str]:
    """A pending caller waits for the negotiation again. Returns each caller's state, for the report."""
    seen: dict[str, str] = {}
    for cid in task.get("callers") or []:
        caller = state["tasks"].get(cid)
        if caller is None:
            continue
        seen[cid] = caller["state"]
        if caller["kind"] == "prove" and caller["state"] == "pending":
            caller["extra_deps"] = sorted({*(caller.get("extra_deps") or []), task["id"]})
            caller["held_negotiations"] = sorted({*(caller.get("held_negotiations") or []), task["id"]})
    return seen


def _partial_merge_job_for_refused(task: dict, aid: str, ctx: Ctx) -> dict | None:
    """
    Build a partial-merge job for a stalled prover whose partial contract merge was refused for
    memory inside `complete`, or `None` when `scratch/result.json`, the agent's sound assigns-verified
    WP report, or its contracted scratch file is no longer available.
    """
    result_path = Path("agents") / aid / "scratch" / "result.json"
    if not result_path.is_file():
        return None
    fn = str(task.get("function") or "")
    if not fn:
        return None
    report: dict | None = None
    promoted = Path("agents") / aid / "artifacts" / f"wp_{fn}.json"
    if promoted.is_file() and not promoted.is_symlink():
        report = _load_report(promoted)
    if report is None:
        res, _errors = _load_result(result_path, task, aid)
        if isinstance(res, dict):
            src = _find_agent_wp_report(aid, res, fn)
            if src is not None:
                report = _load_report(src)
    if not isinstance(report, dict):
        return None
    # Mirror `_complete_prover`: a restored best candidate's WP report may say `all_proven` while the
    # stalled prover's final result was `stalled_after_k_retries`.
    if report.get("status") == "all_proven":
        report = {**report, "status": "unproven_goals_remain"}
    return _partial_contract_merge_job(task, aid, report, ctx)


def cmd_requeue_memory_refused() -> dict:
    """
    Repair what a parent WP re-check refused for memory did before such refusals were deferred: merges blocked or
    rejected without WP having run go back to the merge queue, their units to the agent (with stale
    `insufficient_memory` `wp_analysis_error` evidence pruned), their strengthening requests to pending, and
    eligible stalled-prover partial contract merges are retried. Idempotent. Tasks blocked for any other reason
    are not touched; what cannot be restored is listed.
    """
    out: dict[str, Any] = {
        "ok": True,
        "restored": [],
        "negotiations_restored": [],
        "negotiations_rerun": [],
        "requests_restored": [],
        "retries_reset": [],
        "partial_merges_retried": [],
        "partial_merges_refused": [],
        "evidence_cleaned": 0,
        "left": [],
        "requests_left": [],
        "blocked_callers_to_review": [],
        "errors": [],
    }
    partial_jobs: list[tuple[str, dict]] = []
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        ctx = Ctx()
        store = {str(r.get("id")): r for r in _requests()}
        refused = [t for _, t in sorted(tasks.items()) if MEMORY_REFUSAL in str(t.get("last_reason") or "")]
        cleaned_tasks: list[dict] = []

        for task in refused:
            if task["kind"] != "prove" or (task["state"], task.get("outcome")) != ("blocked", "analysis_error"):
                continue
            aid, why = _refused_result(task)
            negotiation = tasks.get(f"negotiate:{_key(task)}") or {}
            if negotiation.get("outcome") == "applied":
                # Its splice would be refused as diverged, and a new prover would redo a function already proved.
                aid, why = None, f"{negotiation['id']} has merged a proved contract for this function since"
            if aid is None:
                out["left"].append({"task": task["id"], "reason": why})
                continue
            reclaimed = _reclaim_parked_units(task, aid, out["errors"])
            _requeue_refused_merge(state, task, aid)
            cleaned_tasks.append(task)
            out["restored"].append({"task": task["id"], "agent_id": aid, "units": reclaimed})

        def callee_merges_first(task: dict) -> bool:
            callee = tasks.get(f"prove:{_key(task)}")
            return callee is not None and callee["state"] in ("merge_queued", "merging")

        for task in refused:
            if task["kind"] != "negotiate" or (task["state"], task.get("outcome")) != ("done", "rejected"):
                continue
            aid, why = _refused_result(task)
            if aid is None:
                out["left"].append({"task": task["id"], "reason": why})
                continue
            reopened = [
                rid
                for rid in map(str, task.get("requests") or [])
                if (store.get(rid) or {}).get("status") == "rejected_by_callee"
                and MEMORY_REFUSAL in str((store.get(rid) or {}).get("resolution_note"))
            ]
            for rid in reopened:
                _try(out["errors"], f"reopen {rid}", DEPS.resolve_request, REQUESTS, rid, "pending", "")
            out["requests_restored"].extend(reopened)
            entry = {"task": task["id"], "agent_id": aid, "requests": reopened}
            if callee_merges_first(task):
                _rerun_negotiation(state, ctx, task)
                out["negotiations_rerun"].append(entry)
            else:
                _requeue_refused_merge(state, task, aid)
                out["negotiations_restored"].append(entry)
            cleaned_tasks.append(task)
            entry["callers"] = _hold_callers(state, task)

        # Still queued, but a refusal already spent the retry a real analysis error is entitled to.
        for tid, task in sorted(tasks.items()):
            merge = task.get("merge") or {}
            if task["state"] != "merge_queued" or not int(merge.get("analysis_retries") or 0):
                continue
            report = _load_report(Path(f"agents/{merge.get('agent_id')}/scratch/parent_wp/{task.get('function')}.json"))
            if (report or {}).get("reason") != MEMORY_REFUSAL:
                continue
            merge["analysis_retries"] = 0
            out["retries_reset"].append(tid)
            cleaned_tasks.append(task)
            if task["kind"] == "negotiate" and callee_merges_first(task):
                _rerun_negotiation(state, ctx, task)
                out["negotiations_rerun"].append({"task": tid, "agent_id": merge.get("agent_id"), "requests": []})

        if cleaned_tasks:
            units_now, _ = ledger.load_state()
            cids = sorted({cid for t in cleaned_tasks for cid in _unit_ids(t, units_now)})
            if cids:
                cleaned = _try(out["errors"], "clear memory-refused evidence", DEPS.clear_memory_refused_evidence, cids)
                out["evidence_cleaned"] += int((cleaned or {}).get("removed") or 0)

        for rid, req in sorted(store.items()):
            if (
                rid not in out["requests_restored"]
                and req.get("status") == "rejected_by_callee"
                and MEMORY_REFUSAL in str(req.get("resolution_note"))
            ):
                reason = "its negotiate task moved on or holds no result to merge: the caller has to ask again"
                out["requests_left"].append({"request": rid, "reason": reason})

        # A blocked caller of a restored negotiation is requeued when its request is applied; these have no such path.
        restored_keys = {_key(tasks[r["task"]]) for r in out["restored"]}
        held = {c for n in out["negotiations_restored"] + out["negotiations_rerun"] for c in n.get("callers") or {}}
        out["blocked_callers_to_review"] = [
            {"task": tid, "callees": sorted(restored_keys & set(t.get("callees") or []))}
            for tid, t in sorted(tasks.items())
            if t["kind"] == "prove"
            and t["state"] == "blocked"
            and tid not in held
            and restored_keys & set(t.get("callees") or [])
        ]
        # Stalled provers whose partial contract merge was refused for memory inside `complete`:
        # retry when the agent's result/contract is still intact and not superseded; otherwise list in `partial_merges_refused`.
        for tid, t in sorted(tasks.items()):
            if (
                t["kind"] != "prove"
                or t["state"] != "blocked"
                or t.get("outcome") != "stalled_after_k_retries"
                or t.get("partial_contract_merged")
            ):
                continue
            aid = str(t.get("agent_id") or "")
            if not aid:
                continue
            p_report = _load_report(Path(f"agents/{aid}/scratch/parent_wp/{t.get('function')}.json")) or {}
            if p_report.get("reason") != MEMORY_REFUSAL:
                continue
            negotiation = tasks.get(f"negotiate:{_key(t)}") or {}
            if negotiation.get("outcome") == "applied":
                out["left"].append(
                    {
                        "task": tid,
                        "reason": f"{negotiation['id']} has merged a proved contract for this function since",
                    }
                )
                continue
            job = _partial_merge_job_for_refused(t, aid, ctx)
            if job is None:
                out["partial_merges_refused"].append(tid)
            else:
                partial_jobs.append((tid, job))
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)

    if partial_jobs:
        if _memory_too_small():
            for tid, _job in partial_jobs:
                out["partial_merges_refused"].append(tid)
                _note_refused_check(out, tid)
        else:
            for tid, job in partial_jobs:
                pmerged = _merge_partial_prover(job)
                if pmerged.get("ok"):
                    with run_lock("ledger"):
                        state = load_schedule()
                        ptask = state["tasks"].get(tid)
                        if ptask is not None and not ptask.get("partial_contract_merged"):
                            ptask["partial_contract_merged"] = True
                            ptask["partial_merged_at"] = utc_now()
                            pentry: dict[str, Any] = {"task": tid, "agent_id": job["agent_id"]}
                            _keep_merge_notes(ptask, pmerged, pentry)
                            if pmerged.get("modified_files"):
                                pentry["modified_files"] = list(pmerged["modified_files"])
                                reason = _contract_change_reason(
                                    ptask, job["agent_id"], pmerged.get("contract_refinement")
                                )
                                pentry["rechecks_queued"] = _facade_attr("_queue_rechecks_for", _queue_rechecks_for)(
                                    state, ptask, "partial " + reason
                                )
                            if isinstance(pmerged.get("contract_refinement"), dict):
                                pentry["contract_refinement"] = pmerged["contract_refinement"]
                            _event(state, "partial_merge_retried", tid, agent_id=job["agent_id"])
                            units_now, _ = ledger.load_state()
                            cids = _unit_ids(ptask, units_now)
                            if cids:
                                cleaned = _try(
                                    out["errors"],
                                    f"clear memory-refused evidence {tid}",
                                    DEPS.clear_memory_refused_evidence,
                                    cids,
                                )
                                out["evidence_cleaned"] += int((cleaned or {}).get("removed") or 0)
                            out["sync"] = _sync(state, Ctx())
                            save_schedule(state)
                            out["partial_merges_retried"].append(pentry)
                else:
                    reason = str(pmerged.get("reason") or "partial merge failed")
                    if MEMORY_REFUSAL in reason:
                        _note_refused_check(out, tid)
                    out["partial_merges_refused"].append(tid)
                    out["left"].append({"task": tid, "reason": f"partial merge retry failed: {reason}"})

    out["obstructions_forgotten"] = (
        _try(out["errors"], "forget refused obstructions", spec_kb.forget_memory_refusals, Path.cwd()) or 0
    )
    out["ok"] = not out["errors"] and not out.get("merge_deferred")
    return out


def _frame_refused_verdict(tasks: dict, task: dict, store: dict) -> tuple[str | None, str | None]:
    """(the agent whose result the merge would take now, None), or (that agent if any, why the task is left alone)."""
    aid, why = _refused_result(task)
    if aid is None:
        return None, why
    latest = (task.get("agents") or [aid])[-1]
    if latest != aid:
        return aid, f"{latest} has been given the task since the merge of {aid}"
    if task["kind"] == "negotiate":
        requests = [str(rid) for rid in task.get("requests") or []]
        moved = [
            rid
            for rid in requests
            if (store.get(rid) or {}).get("status") != "rejected_by_callee"
            or workspace_overlay.FRAME_REFUSAL not in str((store.get(rid) or {}).get("resolution_note"))
        ]
        if moved or not requests:
            return aid, f"its requests are no longer rejected by this refusal: {moved}"
        if (tasks.get(f"prove:{_key(task)}") or {}).get("state") in ("merge_queued", "merging"):
            return aid, "the callee's own proof merges first"
    why = DEPS.splice_refusal(task, aid)
    if why:
        return aid, why
    negotiation = tasks.get(f"negotiate:{_key(task)}") or {}
    if task["kind"] == "prove" and (negotiation.get("outcome") == "applied" or negotiation.get("state") in LIVE):
        return (
            aid,
            f"{negotiation['id']} ({negotiation['state']}, {negotiation.get('outcome')}) answers for this function",
        )
    return aid, None


def cmd_requeue_frame_refused() -> dict:
    """
    Repair what the frame check refused by mistake: a result that passes the real check on the current tree goes back
    to the merge queue with its units and strengthening requests, at no dispatch cost. Every verdict is reached before
    anything is written. Idempotent. A result still refused, a negotiation whose requests have moved on and a task
    running or queued are listed and left alone; tasks ended for any other reason are not looked at.
    """
    out: dict[str, Any] = {"ok": True, "merge_restored": [], "requests_restored": [], "left": [], "errors": []}
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        store = {str(r.get("id")): r for r in _requests()}
        restorable: list[tuple[dict, str]] = []
        why: str | None
        for tid, task in sorted(tasks.items()):
            if task["kind"] not in PROVER_KINDS or workspace_overlay.FRAME_REFUSAL not in str(task.get("last_reason")):
                continue
            if (task["state"], task.get("outcome")) != FRAME_REFUSED_ENDINGS[task["kind"]]:
                if task["state"] in LIVE or task["state"] == "pending":
                    why = f"{task['state']} as {task.get('agent_id')}: the run still has this task in hand"
                    out["left"].append({"task": tid, "agent_id": task.get("agent_id"), "reason": why})
                continue
            aid, why = _frame_refused_verdict(tasks, task, store)
            if why or aid is None:
                out["left"].append({"task": tid, "agent_id": aid, "reason": why})
            else:
                restorable.append((task, aid))

        for task, aid in restorable:
            entry: dict[str, Any] = {"task": task["id"], "agent_id": aid}
            if task["kind"] == "prove":
                entry["units"] = _reclaim_parked_units(task, aid, out["errors"], workspace_overlay.FRAME_REFUSAL)
            else:
                entry["requests"] = [str(rid) for rid in task.get("requests") or []]
                for rid in entry["requests"]:
                    _try(out["errors"], f"reopen {rid}", DEPS.resolve_request, REQUESTS, rid, "pending", "")
                out["requests_restored"].extend(entry["requests"])
            task["merge_attempts"] = 0
            _requeue_refused_merge(state, task, aid, workspace_overlay.FRAME_REFUSAL)
            if task["kind"] == "negotiate":
                entry["callers"] = _hold_callers(state, task)
            out["merge_restored"].append(entry)
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)
    _try(out["errors"], "forget reopened requests", spec_kb.forget_requests, Path.cwd(), out["requests_restored"])
    out["ok"] = not out["errors"]
    return out


def cmd_requeue_locate_failed() -> dict:
    """
    Repair what the locator's blindness to conditionals did: results whose merge ended in "could not locate
    definition" go back to the merge queue with their units and strengthening requests. A result the tree has moved
    past is proved again instead. Idempotent. Tasks ended for any other reason are not touched, and nothing is
    restored while this checkout's locator still fails on the function.
    """
    out: dict[str, Any] = {
        "ok": True,
        "restored": [],
        "pending_restored": [],
        "reopened": [],
        "negotiations_restored": [],
        "negotiations_rerun": [],
        "requests_restored": [],
        "left": [],
        "requests_left": [],
        "blocked_callers_to_review": [],
        "errors": [],
    }
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        ctx = Ctx()
        store = {str(r.get("id")): r for r in _requests()}
        failed = [t for _, t in sorted(tasks.items()) if LOCATE_FAILURE in str(t.get("last_reason") or "")]
        why: str | None

        def refusal_of(task: dict, aid: str) -> tuple[str | None, bool]:
            """(why the result cannot merge, whether this checkout still has the locator bug)."""
            why = DEPS.splice_refusal(task, aid)
            return why, why is not None and LOCATE_FAILURE in why

        for task in failed:
            if task["kind"] != "prove":
                continue
            ended = (task["state"], task.get("outcome")) == ("blocked", "merge_failed")
            if task["state"] in LIVE:
                why = f"{task['state']} as {task.get('agent_id')}: the run has given it to a new agent since"
                out["left"].append({"task": task["id"], "reason": why})
            if not ended and task["state"] != "pending":
                continue
            aid = (task.get("merge") or {}).get("agent_id") if ended else (task.get("agents") or [None])[-1]
            negotiation = tasks.get(f"negotiate:{_key(task)}") or {}
            if not aid or negotiation.get("outcome") == "applied":
                why = f"{negotiation.get('id')} has merged a proved contract" if aid else "no agent result on record"
                out["left"].append({"task": task["id"], "reason": why})
                continue
            why, unfixed = refusal_of(task, str(aid))
            if unfixed or (why and not ended):
                out["left"].append({"task": task["id"], "agent_id": aid, "reason": why})
                continue
            task["merge_attempts"] = 0
            if why:  # blocked, and its result cannot merge any more: a new prover, from the units it had
                units = _reclaim_parked_units(task, str(aid), out["errors"], LOCATE_FAILURE)
                released = _release_units(task)
                task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
                _reopen(state, task, f"the merge never saw this function, and the result cannot merge now: {why}")
                out["reopened"].append({"task": task["id"], "agent_id": aid, "reason": why, "units": units or released})
                continue
            if not ended:  # `_reopen` dropped the queue entry: rebuild what `_complete_prover` left
                now = {"queued_at": utc_now(), "queued_ts": DEPS.now(), "analysis_retries": 0}
                task.update(agent_id=aid, merge={"agent_id": aid, **now})
                task["reopened"] = max(0, int(task.get("reopened") or 0) - 1)
            reclaimed = _reclaim_parked_units(task, str(aid), out["errors"], LOCATE_FAILURE)
            _requeue_refused_merge(state, task, str(aid), LOCATE_FAILURE)
            entry = {"task": task["id"], "agent_id": aid, "units": reclaimed}
            out["restored" if ended else "pending_restored"].append(entry)

        for task in failed:
            if task["kind"] != "negotiate" or (task["state"], task.get("outcome")) != ("done", "rejected"):
                continue
            aid = (task.get("merge") or {}).get("agent_id")
            why, unfixed = refusal_of(task, str(aid)) if aid else ("no agent result on record", False)
            if unfixed:
                out["left"].append({"task": task["id"], "agent_id": aid, "reason": why})
                continue
            reopened = [
                rid
                for rid in map(str, task.get("requests") or [])
                if (store.get(rid) or {}).get("status") == "rejected_by_callee"
                and LOCATE_FAILURE in str((store.get(rid) or {}).get("resolution_note"))
            ]
            for rid in reopened:
                _try(out["errors"], f"reopen {rid}", DEPS.resolve_request, REQUESTS, rid, "pending", "")
            out["requests_restored"].extend(reopened)
            task["merge_attempts"] = 0
            entry = {"task": task["id"], "agent_id": aid, "requests": reopened}
            callee = tasks.get(f"prove:{_key(task)}")
            if callee is not None and callee["state"] in ("merge_queued", "merging"):
                why = "the callee's own proof merges first"
            if why:
                _rerun_negotiation(state, ctx, task, f"the negotiation runs again: {why}")
                entry["reason"] = why
                out["negotiations_rerun"].append(entry)
            else:
                _requeue_refused_merge(state, task, str(aid), LOCATE_FAILURE)
                out["negotiations_restored"].append(entry)
            entry["callers"] = _hold_callers(state, task)

        for rid, req in sorted(store.items()):
            if (
                rid not in out["requests_restored"]
                and req.get("status") == "rejected_by_callee"
                and LOCATE_FAILURE in str(req.get("resolution_note"))
            ):
                reason = "its negotiate task moved on or holds no result to merge: the caller has to ask again"
                out["requests_left"].append({"request": rid, "reason": reason})

        restored_keys = {_key(tasks[r["task"]]) for r in out["restored"] + out["pending_restored"] + out["reopened"]}
        held = {c for n in out["negotiations_restored"] + out["negotiations_rerun"] for c in n.get("callers") or {}}
        out["blocked_callers_to_review"] = [
            {"task": tid, "callees": sorted(restored_keys & set(t.get("callees") or []))}
            for tid, t in sorted(tasks.items())
            if t["kind"] == "prove"
            and t["state"] == "blocked"
            and tid not in held
            and restored_keys & set(t.get("callees") or [])
        ]
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)
    out["ok"] = not out["errors"]
    return out


def _hung_report_input(path: Path) -> str | None:
    """The `timeout-` input a guardrail report stopped on, when that guardrail gave no verdict; else None."""
    report = _load_report(path) or {}
    crash_input = str(report.get("crash_input") or "")
    hung = report.get("status") == "guardrail_error" and report.get("returncode") == 70
    return crash_input if hung and Path(crash_input).name.startswith("timeout-") else None


def _hung_guardrail_input(aid: str | None, function: str | None) -> str | None:
    """The hanging input of the agent's own last guardrail."""
    return _hung_report_input(Path(f"agents/{aid}/scratch/guard_{function}.json")) if aid and function else None


def _hung_parent_guard_input(aid: str, task: dict) -> str | None:
    """The hanging input of the parent guardrail of this agent's merge: the function's, or the module-wide one."""
    names = [n for n in (task.get("function"), task.get("module")) if n]
    found = (_hung_report_input(Path(f"agents/{aid}/scratch/parent_guard_{n}.json")) for n in names)
    return next((crash_input for crash_input in found if crash_input), None)


def _release_parked_units(task: dict, aid: str, errors: list) -> list[str]:
    """Units the agent's stall parked, with no other note, go back to planned; in_progress ones are released too."""
    released = _release_units(task)
    units, _ = ledger.load_state()
    parked_note = f"prover {aid} returned "
    specs = [
        {"id": cid, "status": "planned", "agent_id": None, "reason": None, "expected": ["blocked"]}
        for cid in _unit_ids(task, units)
        if units[cid]["status"] == "blocked"
        and units[cid].get("unresolved")
        and all(parked_note in str(note) for note in units[cid]["unresolved"])
    ]
    return released + _batch_or_individual_transitions(specs, errors=errors, tag=f"release units of {task['id']}")


def _reopen_hung(state: dict, task: dict, aid: str) -> None:
    """A fresh agent runs the task again: the hung run spent no dispatch, and its result can no longer be completed."""
    _reopen(state, task, f"the guardrail of {aid} hung on a corpus input: the dynamic oracle gave no verdict")
    task["dispatches"] = max(0, int(task.get("dispatches") or 0) - 1)
    task.pop("requeued_from", None)
    _forget_request_agent(task, aid)


def _restore_hung_merge(state: dict, ctx: Ctx, task: dict, aid: str, crash_input: str, out: dict) -> dict:
    """
    A proved result whose parent guardrail hung goes back to the merge queue, where that guardrail runs again. A result
    that can no longer merge gets a fresh agent. Neither costs a dispatch. Returns the callers a negotiation holds.
    """
    entry: dict[str, Any] = {"task": task["id"], "agent_id": aid, "crash_input": crash_input}
    callee = state["tasks"].get(f"prove:{_key(task)}") if task["kind"] == "negotiate" else None
    merges_first = callee is not None and callee["state"] in ("merge_queued", "merging")
    why = "the callee's own proof merges first" if merges_first else DEPS.splice_refusal(task, aid)
    task["merge_attempts"] = 0
    task["reopened"] = max(0, int(task.get("reopened") or 0) - 1)  # the failed merge reopened it
    if why:
        _reopen_hung(state, task, aid)
        if task["kind"] == "negotiate":
            task["deps"] = _negotiate_deps(state, ctx, task)
        entry.update(reason=why, was_running=False)
    else:
        now = {"queued_at": utc_now(), "queued_ts": DEPS.now(), "analysis_retries": 0}
        task.update(agent_id=aid, merge={"agent_id": aid, **now})
        if task["kind"] == "prove":
            entry["units"] = _reclaim_parked_units(task, aid, out["errors"], PARENT_GUARD_ERROR)
        else:
            entry["requests"] = [str(rid) for rid in task.get("requests") or []]
        _requeue_refused_merge(state, task, aid, PARENT_GUARD_ERROR)
    callers = _hold_callers(state, task) if task["kind"] == "negotiate" else {}
    if callers:
        entry["callers"] = callers
    out["reopened" if why else "merge_restored"].append(entry)
    return callers


def cmd_requeue_guardrail_hung() -> dict:
    """
    Recover the tasks a guardrail that hung on a corpus input (`guardrail_error`, exit 70, a `timeout-` crash input)
    left without a dynamic verdict. A proved result whose parent guardrail hung at merge time goes back to the merge
    queue with its agent's result. Provers and negotiations that ended on their own hung guardrail, and agents still
    `running` with such a finished result, are reopened for a fresh agent. Idempotent. An agent still working, or one
    that proved everything (the parent re-check runs the guardrail again), is listed and left alone.
    """
    out: dict[str, Any] = {
        "ok": True,
        "merge_restored": [],
        "reopened": [],
        "requests_restored": [],
        "left": [],
        "running_left": [],
        "blocked_callers_to_review": [],
        "errors": [],
    }
    with run_lock("ledger"):
        state = load_schedule()
        tasks = state["tasks"]
        ctx = Ctx()
        store = {str(r.get("id")): r for r in _requests()}
        reopened_keys: set[str] = set()
        held: set[str] = set()

        for tid, task in sorted(tasks.items()):
            if task["kind"] not in PROVER_KINDS or PARENT_GUARD_ERROR not in str(task.get("last_reason") or ""):
                continue
            agents = [str(a) for a in task.get("agents") or []]
            hung = next((a for a in reversed(agents) if _hung_parent_guard_input(a, task)), None)
            if hung is None:
                continue
            crash_input = _hung_parent_guard_input(hung, task)
            if task["state"] != "pending" or hung != agents[-1]:
                why = f"{task['state']} as {task.get('agent_id')}: the task has moved on since the merge of {hung}"
                out["left"].append({"task": tid, "agent_id": hung, "crash_input": crash_input, "reason": why})
                continue
            held.update(_restore_hung_merge(state, ctx, task, hung, str(crash_input), out))
            if task["kind"] == "prove":
                reopened_keys.add(_key(task))

        for tid, task in sorted(tasks.items()):
            aid = task.get("agent_id")
            crash_input = _hung_guardrail_input(aid, task.get("function")) if task["kind"] in PROVER_KINDS else None
            if crash_input is None:
                continue
            entry: dict[str, Any] = {"task": tid, "agent_id": aid, "crash_input": crash_input}
            was_running = task["state"] == "running"
            if was_running:
                result = _load_report(Path(f"agents/{aid}/scratch/result.json"))
                if result is None or result.get("status") == "all_proven":
                    why = "still working" if result is None else "all_proven: the parent re-check runs the guardrail"
                    out["running_left"].append({**entry, "reason": why})
                    continue
            elif (task["state"], task.get("outcome")) not in HUNG_ENDINGS[task["kind"]]:
                if task["state"] == "blocked":
                    why = f"ended {task.get('outcome')}, which is not the agent's own stall: review it by hand"
                    out["left"].append({**entry, "reason": why})
                continue
            requests: list[str] = []
            if task["kind"] == "prove":
                negotiation = tasks.get(f"negotiate:{_key(task)}") or {}
                if task.get("partial_contract_merged"):
                    out["left"].append({**entry, "reason": "its partial contract is merged and callers rely on it"})
                    continue
                if negotiation.get("outcome") == "applied":
                    why = f"{negotiation['id']} has merged a proved contract for this function since"
                    out["left"].append({**entry, "reason": why})
                    continue
                entry["units_released"] = _release_parked_units(task, str(aid), out["errors"])
            elif not was_running:
                note = f"callee prover {aid} returned "
                requests = [
                    rid
                    for rid in map(str, task.get("requests") or [])
                    if (store.get(rid) or {}).get("status") == "rejected_by_callee"
                    and str((store.get(rid) or {}).get("resolution_note")).startswith(note)
                ]
                if not requests:
                    why = "none of its requests is still rejected by this run: the callers have moved on"
                    out["left"].append({**entry, "reason": why})
                    continue
                for rid in requests:
                    _try(out["errors"], f"reopen {rid}", DEPS.resolve_request, REQUESTS, rid, "pending", "")
                out["requests_restored"].extend(requests)
                entry["requests"] = requests
            _reopen_hung(state, task, str(aid))
            if task["kind"] == "negotiate":
                task["deps"] = _negotiate_deps(state, ctx, task)
                entry["callers"] = _hold_callers(state, task)
                held.update(entry["callers"])
            else:
                reopened_keys.add(_key(task))
            entry["was_running"] = was_running
            out["reopened"].append(entry)

        out["blocked_callers_to_review"] = [
            {"task": tid, "callees": sorted(reopened_keys & set(t.get("callees") or []))}
            for tid, t in sorted(tasks.items())
            if t["kind"] == "prove"
            and t["state"] == "blocked"
            and tid not in held
            and reopened_keys & set(t.get("callees") or [])
        ]
        out["sync"] = _sync(state, Ctx())
        save_schedule(state)
    out["obstructions_forgotten"] = (
        _try(out["errors"], "forget reopened requests", spec_kb.forget_requests, Path.cwd(), out["requests_restored"])
        or 0
    )
    out["ok"] = not out["errors"]
    return out


def cmd_status() -> dict:
    """Counts by state, ready and running tasks, the merge queue, gates and the remaining critical path."""
    with run_lock("ledger"):
        state = load_schedule()
        ctx = Ctx()
        _sync(state, ctx, persist=False)  # in memory only: what `next` would see
    mode = scheduler_mode()
    tasks = state["tasks"]
    now = DEPS.now()
    ready = _ready(state, mode, ctx=ctx)
    view = _View(state, ctx=ctx)
    running: list[dict[str, Any]] = []
    never_prepared: list[dict[str, Any]] = []
    dispatch_lost: list[dict[str, Any]] = []
    for _, t in sorted(tasks.items()):
        if t["state"] != "running":
            continue
        aid = t.get("agent_id")
        entry: dict[str, Any] = {
            "task": t["id"],
            "kind": t["kind"],
            "agent_id": aid,
            "age_s": round(now - float(t.get("assigned_ts") or now), 1),
            "wall_budget_s": _task_wall_budget_s(t),
        }
        if t["kind"] in AGENT_KINDS and not _agent_has_brief(aid):
            entry["never_prepared"] = True
            never_prepared.append(
                {
                    "task": t["id"],
                    "kind": t["kind"],
                    "agent_id": aid,
                    "age_s": entry["age_s"],
                    "reason": "never prepared (missing brief.md)",
                    "action": f"wp_scheduler.py requeue --agent-id {aid or ''}",
                }
            )
        elif t["kind"] in AGENT_KINDS and _is_dispatch_lost(t, now):
            aid_str = str(aid or "")
            brief_rel = t.get("brief_file") or f"agents/{aid_str}/brief.md"
            entry["dispatch_lost"] = True
            dispatch_lost.append(
                {
                    "task": t["id"],
                    "kind": t["kind"],
                    "agent_id": aid,
                    "age_s": entry["age_s"],
                    "brief_file": brief_rel,
                    "reason": (
                        f"no agent activity after {entry['age_s']}s (grace {DISPATCH_LOST_GRACE_S}s; "
                        "brief prepared but never spawned?)"
                    ),
                    "action": f"spawn {brief_rel} or run wp_scheduler.py requeue --agent-id {aid_str}",
                }
            )
        running.append(entry)
    result_waiting = _result_waiting_tasks(state)
    over_budget = _over_budget_tasks(state, now)
    merge_queue = [
        {
            "task": t["id"],
            "state": t["state"],
            "module": t["module"],
            "agent_id": (t.get("merge") or {}).get("agent_id"),
            "age_s": round(now - float((t.get("merge") or {}).get("queued_ts") or now), 1),
        }
        for _, t in sorted(tasks.items())
        if t["state"] in ("merge_queued", "merging")
    ]
    gates = {}
    for gate_id, gate in sorted((state.get("gates") or {}).items()):
        mod = gate["module"]
        if not any(
            t["kind"] in ("prove", "arch") and t["module"] == mod and t["state"] not in TERMINAL for t in tasks.values()
        ):
            continue
        waiting_on = sorted(b for b in _gate_blockers(state, mod, view.index) if tasks[b]["state"] not in TERMINAL)
        gates[gate_id] = {"open": not waiting_on, "waiting_on": waiting_on}
    _, critical = _chain_heights(state, open_only=True)
    done = _is_done(state, ctx)
    out = {
        "ok": True,
        "mode": mode,
        **_summary(state),
        "ready": [
            {
                "task": t["id"],
                "kind": t["kind"],
                "height": int(t.get("height") or 0),
                "eva_unknowns": int(t.get("eva_unknowns") or 0),
            }
            for t in ready
        ],
        "running": running,
        "result_waiting": result_waiting,
        "never_prepared": never_prepared,
        "dispatch_lost": dispatch_lost,
        "over_budget_tasks": over_budget,
        "merge_queue": merge_queue,
        "rechecks": sorted(state.get("rechecks") or {}),
        "gates": gates,
        "critical_path": critical,
        "done": done,
    }
    out["stuck"] = not done and not ready and not running and not merge_queue and not state.get("rechecks")
    # Read-only: covered units whose contract `wp-replay` carried forward from an earlier run and re-proved.
    out["carried_forward"] = sum(
        1
        for u in ctx.units.values()
        if u.get("status") == "covered"
        and any(e.get("result") == "carried_forward_reproven" for e in u.get("evidence") or [])
    )
    return out


def _matches_exclude(file_path: str, patterns: list[str]) -> bool:
    norm_file = norm_path(file_path)
    file_name = Path(norm_file).name
    for pat in patterns:
        norm_pat = norm_path(pat)
        if norm_file == norm_pat or norm_file.endswith("/" + norm_pat.lstrip("/")):
            return True
        if fnmatch.fnmatch(norm_file, norm_pat) or fnmatch.fnmatch(file_name, norm_pat):
            return True
        if fnmatch.fnmatch(norm_file, f"*/{norm_pat}"):
            return True
    return False


def cmd_baseline(
    run_dir: Path | str = ".",
    jobs: int | None = None,
    recheck_all: bool = False,
) -> dict:
    """
    Mechanical Phase-3 WP baseline wave using a rolling ThreadPoolExecutor pool.
    Pulls tasks from workspace/reports/wp_queue.json (or state/wp_schedule.json),
    filters tasks matching module wp_exclude_files, skips already proven tasks (unless recheck_all),
    runs each task via resources.py run --class wp --key <module>:<file>#<fn> -- run_wp_function.py ...,
    passes wp_extra_sources if configured, and incrementally ingests results into ledger under run_lock("ledger").
    """
    run_dir = Path(run_dir).resolve()
    scripts_dir = Path(__file__).resolve().parent
    py = sys.executable or "python3"
    resources_py = str(scripts_dir / "resources.py")
    run_wp_py = str(scripts_dir / "run_wp_function.py")
    work_dir = run_dir / "workspace" / "work"

    rec_jobs = DEPS.recommend().get("make_jobs") or DEPS.recommend().get("max_agents") or 4
    max_workers = int(jobs) if jobs and int(jobs) > 0 else int(rec_jobs)
    max_workers = max(1, max_workers)

    raw_tasks: list[dict] = []
    if (run_dir / WP_QUEUE).is_file():
        q_data = _facade_attr("load_json_strict", load_json_strict)(run_dir / WP_QUEUE)
        raw_tasks = list(q_data.get("queue") or [])
    elif (run_dir / SCHEDULE).is_file():
        s_data = _facade_attr("load_json_strict", load_json_strict)(run_dir / SCHEDULE)
        raw_tasks = [t for t in s_data.get("tasks", {}).values() if t.get("kind") == "prove"]
    else:
        with run_lock("ledger", run_dir):
            cmd_init()
        if (run_dir / WP_QUEUE).is_file():
            raw_tasks = list(_facade_attr("load_json_strict", load_json_strict)(run_dir / WP_QUEUE).get("queue") or [])

    params_doc = load_json_optional(run_dir / "workspace" / "build" / "params.json", None)
    if params_doc is None:
        params_doc = load_json_optional(run_dir / "build" / "params.json", {})
    modules_params = params_doc.get("modules", {}) if isinstance(params_doc, dict) else {}
    sweep_mm = workspace_overlay.module_map_for(run_dir / "workspace")

    filtered: list[dict] = []
    skipped_proven: list[dict] = []
    to_run: list[dict] = []

    for t in raw_tasks:
        tid = t.get("task") or t.get("id") or ""
        c_file = t.get("file")
        fn = t.get("function")
        mod = t.get("module") or "unknown"
        if not c_file or not fn:
            continue

        mod_params = dict(modules_params.get(mod) or {})
        for key in ("wp_exclude_files", "wp_extra_sources"):
            if key not in mod_params:  # a link unit: its harnesses' entries
                vals = workspace_overlay.module_param(modules_params, sweep_mm, mod, key)
                if vals is not None:
                    mod_params[key] = vals
        exclude_pats = mod_params.get("wp_exclude_files", [])
        if _matches_exclude(c_file, exclude_pats):
            filtered.append({"task": tid, "file": c_file, "function": fn, "module": mod, "reason": "wp_exclude_files"})
            continue

        if not recheck_all:
            # Only a report of this very file and function counts: the task's own baseline report, else the
            # name-only canonical one when its `file` is this file's (a same-named static function of another
            # file shares that name).
            is_proven = False
            for wp_rep_path in (
                run_dir / "workspace" / workspace_overlay.baseline_wp_report_rel(c_file, fn),
                run_dir / "workspace" / "reports" / "wp" / f"{fn}.json",
                run_dir / "reports" / "wp" / f"{fn}.json",
            ):
                if not wp_rep_path.is_file():
                    continue
                try:
                    rdata = json.loads(wp_rep_path.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if (
                    isinstance(rdata, dict)
                    and rdata.get("status") == "all_proven"
                    and workspace_overlay.wp_report_is_for(rdata, c_file, fn)
                ):
                    is_proven = True
                    break
            if not is_proven and t.get("state") == "done" and t.get("outcome") in ("all_proven", "merged"):
                is_proven = True
            if is_proven:
                skipped_proven.append(
                    {"task": tid, "file": c_file, "function": fn, "module": mod, "reason": "already_proven"}
                )
                continue

        to_run.append(
            {
                "task_id": tid,
                "file": c_file,
                "function": fn,
                "module": mod,
                "mod_params": mod_params,
            }
        )

    # Update filtered tasks in state if any
    if filtered:
        with run_lock("ledger", run_dir):
            state = load_schedule()
            changed = False
            for f_item in filtered:
                t_obj = state.get("tasks", {}).get(f_item["task"])
                if t_obj and t_obj.get("state") != "skipped":
                    _finish(state, t_obj, "skipped", "wp_exclude_files", reason="filtered by wp_exclude_files")
                    changed = True
            if changed:
                save_schedule(state)
                _write_wp_queue(state)

    # Files that define each function name in the queue: a name in several files has no name-only report.
    name_files: dict[str, set[str]] = {}
    for t in raw_tasks:
        if t.get("file") and t.get("function"):
            name_files.setdefault(str(t["function"]), set()).add(norm_path(t["file"]))

    task_plans: list[dict] = []
    for item in to_run:
        tid = item["task_id"]
        c_file = item["file"]
        fn = item["function"]
        mod = item["module"]
        mod_params = item["mod_params"]

        norm_c = norm_path(c_file)
        c_file_path = (work_dir / norm_c) if (work_dir / norm_c).is_file() else (run_dir / norm_c)
        hmeta = workspace_overlay.merged_sidecar(sweep_mm, mod)
        if not hmeta:
            hmeta = load_json_optional(run_dir / "harnesses" / f"harness_{mod}.json", {})
        cppflags = (hmeta.get("cppflags") if isinstance(hmeta, dict) else None) or "-I."
        extra_sources = mod_params.get("wp_extra_sources", [])

        # The report, like the work dir, is keyed by file and function: same-named static functions of
        # different files never share it. The name-only reports/wp/<fn>.json is published afterwards, and
        # only for a name no other file defines.
        slug = workspace_overlay.wp_work_slug(c_file)
        out_dir = run_dir / "workspace" / "reports" / "wp" / "work" / f"{slug}_{fn}"
        out_json = run_dir / "workspace" / workspace_overlay.baseline_wp_report_rel(c_file, fn)
        canonical_json = run_dir / "workspace" / "reports" / "wp" / f"{fn}.json"
        shared_name = bool(name_files.get(fn, set()) - {norm_c}) or workspace_overlay.function_name_is_shared(
            run_dir, fn, norm_c
        )
        key = f"{mod}:{c_file}#{fn}"

        cmd = [
            py,
            resources_py,
            "run",
            "--class",
            "wp",
            "--key",
            key,
            "--output",
            str(out_json),
            "--",
            py,
            run_wp_py,
            "--file",
            str(c_file_path),
            "--function",
            fn,
            "--out-dir",
            str(out_dir),
            f"--cppflags={cppflags}",
            "--wp-par",
            "auto",
            "--sarif",
            "--out-json",
            str(out_json),
        ]
        if extra_sources:
            cmd.extend(["--extra-sources", *extra_sources])

        task_plans.append(
            {
                "task_id": tid,
                "file": c_file,
                "function": fn,
                "module": mod,
                "out_dir": out_dir,
                "out_json": out_json,
                "canonical_json": canonical_json,
                "shared_name": shared_name,
                "cmd": cmd,
            }
        )

    def _run_single(plan: dict) -> dict:
        plan["out_dir"].mkdir(parents=True, exist_ok=True)
        stale = [plan["out_json"]]
        if not plan["shared_name"]:
            stale.append(plan["canonical_json"])  # an unambiguous name: its one report is about to be replaced
        for path in stale:
            if path.is_file():
                try:
                    path.unlink()
                except OSError:
                    pass
        proc = DEPS.run_cmd(
            plan["cmd"],
            cwd=str(run_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        report = load_json_optional(plan["out_json"], None)
        status = (report.get("status") if isinstance(report, dict) else None) or (
            "failed" if getattr(proc, "returncode", 0) != 0 else "no_report"
        )
        return {
            "task_id": plan["task_id"],
            "function": plan["function"],
            "file": plan["file"],
            "module": plan["module"],
            "out_json": plan["out_json"],
            "canonical_json": plan["canonical_json"],
            "shared_name": plan["shared_name"],
            "returncode": getattr(proc, "returncode", 0),
            "status": status,
            "report": report,
        }

    results: list[dict] = []
    if task_plans:
        workers = min(max_workers, len(task_plans))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_to_plan = {pool.submit(_run_single, p): p for p in task_plans}
            for future in as_completed(future_to_plan):
                res = future.result()
                results.append(res)
                out_json_path = res["out_json"]
                if out_json_path.is_file() and not res["shared_name"]:
                    # The name-only report older readers know, for a name only this file defines.
                    try:
                        shutil.copy2(out_json_path, res["canonical_json"])
                    except OSError:
                        pass

                with run_lock("ledger", run_dir):
                    # Only a full proof reaches the ledger: a baseline that fails on code without
                    # contracts is the prover's starting point, not a verdict that blocks its units.
                    if out_json_path.is_file() and res["status"] == "all_proven":
                        try:
                            DEPS.ingest_wp([out_json_path])
                        except Exception as exc:
                            res["ingest_error"] = str(exc)

                    state = load_schedule()
                    task_obj = state.get("tasks", {}).get(res["task_id"])
                    if task_obj:
                        status_str = res["status"]
                        raw_rep = res.get("report")
                        rep_dict: dict[str, Any] = raw_rep if isinstance(raw_rep, dict) else {}
                        rep_reason = rep_dict.get("reason")
                        if status_str == "analysis_error":
                            task_obj["analysis_errors"] = int(task_obj.get("analysis_errors") or 0) + 1
                            if task_obj["analysis_errors"] >= MAX_ANALYSIS_ERRORS:
                                _finish(
                                    state, task_obj, "blocked", "analysis_error", reason=rep_reason or "analysis_error"
                                )
                            else:
                                task_obj["state"] = "pending"
                        elif status_str == "all_proven" and not res.get("ingest_error"):
                            # The work tree itself is proven, as after a merge: the outcome keeps the
                            # function in the re-check set when a callee contract changes later.
                            _finish(state, task_obj, "done", "merged", reason="baseline: all_proven")
                        else:
                            # Not proven by the baseline: the task stays open for a prover.
                            task_obj["state"] = "pending"
                            task_obj["baseline"] = {"status": status_str, "report": out_json_path.as_posix()}
                        save_schedule(state)
                        _write_wp_queue(state)

    proven_count = sum(1 for r in results if r["status"] == "all_proven")
    unproven_count = sum(1 for r in results if r["status"] in ("unproven", "partial_proof"))
    errors_count = sum(
        1
        for r in results
        if r["status"] in ("analysis_error", "failed", "no_report", "wp_aborted", "acsl_syntax_error")
    )

    summary = {
        "ok": True,
        "total_tasks": len(raw_tasks),
        "filtered": len(filtered),
        "already_proven": len(skipped_proven),
        "executed": len(results),
        "proven": proven_count,
        "unproven": unproven_count,
        "errors": errors_count,
        "filtered_tasks": filtered,
        "already_proven_tasks": skipped_proven,
        "results": [
            {
                "task": r["task_id"],
                "file": r["file"],
                "function": r["function"],
                "module": r["module"],
                "status": r["status"],
                "returncode": r["returncode"],
            }
            for r in results
        ],
    }
    (run_dir / WP_BASELINE).parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(run_dir / WP_BASELINE, summary)
    return summary
