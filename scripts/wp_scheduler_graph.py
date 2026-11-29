"""Call-graph synchronisation, dependency DAG, contract-first speculative dispatch, and readiness for wp_scheduler."""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acsl_ast  # noqa: E402
import crash_triage  # noqa: E402
import phase0_gates  # noqa: E402
import workspace_overlay  # noqa: E402
from fingerprint import root_cause_sibling_key  # noqa: E402
from wp_scheduler_state import (  # noqa: E402
    _VERIFIER_DECISIONS,
    DEPS,
    HARNESS_DIR,
    LIVE,
    NO_TOUCH,
    REOPENABLE_SKIPS,
    REQUESTS,
    TERMINAL,
    Ctx,
    _batch_or_individual_transitions,
    _candidate_excluded_reason,
    _deps,
    _facade_attr,
    _finish,
    _key,
    _new_task,
    _open_units,
    _reopen,
    _repair_verify_deps,
    _short_hash,
    _tarjan,
    _try,
    _verify_harness_module,
    norm_path,
)

# ---------------------------------------------------------------------------
# Graph: synchronisation with the ledger, dependencies, recursion groups, priorities
# ---------------------------------------------------------------------------


def _skip_verdict(
    task: dict, fn_units: list[dict], open_verify: set[str], verifiability: str | None = None
) -> str | None:
    """
    Why a prove task must not run: a unit of its function is a candidate whose verification is over
    (never prove broken code), the function is statically classified as `shell_unverifiable_wp`,
    or nothing is left to prove. A candidate still being verified only keeps the task waiting
    behind its gate.
    """
    cand_units = [u for u in fn_units if u["status"] == "candidate"]
    if cand_units and not any(fp in open_verify for u in cand_units for fp in u.get("result_fingerprints") or []):
        return "candidate"
    verif = verifiability or task.get("verifiability")
    if verif == "shell_unverifiable_wp":
        return "shell_unverifiable_wp"
    if not _open_units(task, fn_units):
        return "no_open_units"
    return None


def _negotiate_skip_verdict(
    fn_units: list[dict], open_verify: set[str], verifiability: str | None = None
) -> str | None:
    """Why a negotiate task must not run: its callee has a confirmed/unverified candidate unit or is shell_unverifiable_wp."""
    cand_units = [u for u in fn_units if u["status"] == "candidate"]
    if cand_units:
        return "candidate"
    if verifiability == "shell_unverifiable_wp":
        return "shell_unverifiable_wp"
    return None


def _park_shell_unverifiable_units(task: dict, fn_units: list[dict], wp_blockers: list[str], errors: list) -> None:
    """
    Park planned units of a `shell_unverifiable_wp` function without dispatching a prover:
    - Harness entrypoints (`fuzz_or_eva_harness_entrypoint`) with no evidence become `not_applicable`
      (or `blocked` if they already carry fuzz/Eva evidence).
    - Other `shell_unverifiable_wp` functions become `blocked` (if they carry evidence) or `deferred`
      (if no evidence is recorded yet) with the `shell_unverifiable_wp` blocker reason.
    """
    is_harness_entry = "fuzz_or_eva_harness_entrypoint" in wp_blockers
    blocker_detail = ", ".join(wp_blockers) if wp_blockers else "unsupported C construct"
    reason = f"shell_unverifiable_wp ({blocker_detail}): skipped WP prover dispatch"
    specs: list[dict] = []
    for u in fn_units:
        if u["status"] != "planned":
            continue
        if u.get("evidence"):
            target_status = "blocked"
        elif is_harness_entry:
            target_status = "not_applicable"
        else:
            target_status = "deferred"
        specs.append(
            {
                "id": u["coverage_id"],
                "status": target_status,
                "agent_id": None,
                "reason": reason,
                "expected": ["planned"],
            }
        )
    if specs:
        _batch_or_individual_transitions(specs, errors=errors, tag="shell_unverifiable_wp")


QUICK_OFF_CHAIN_REASON = "quick_profile_wp_not_scheduled: outside the Tier 1A entry chain WP covers in quick"


def _park_quick_off_chain(ctx: Ctx, off_chain: list[tuple[str, str]], changes: dict) -> None:
    """
    Close the planned units of functions `quick` never gives a prover (docs/guides/v2-design.md Section 9),
    so the run can reach `done` instead of `stuck`: units with earlier evidence become `blocked`,
    the others `deferred`, both with the reason, as `ledger.py close-remaining` does.
    """
    specs: list[dict] = []
    for file, fn in off_chain:
        for u in ctx.fn_units(file, fn):
            if u["status"] != "planned":
                continue
            specs.append(
                {
                    "id": u["coverage_id"],
                    "status": "blocked" if u.get("evidence") else "deferred",
                    "agent_id": None,
                    "reason": QUICK_OFF_CHAIN_REASON,
                    "expected": ["planned"],
                }
            )
    errors: list[str] = []
    done = set(_batch_or_individual_transitions(specs, errors=errors, tag="quick_off_chain"))
    for spec in specs:
        if spec["id"] in done and spec["id"] in ctx.units:
            ctx.units[spec["id"]]["status"] = spec["status"]
    if done:
        changes.setdefault("parked", []).extend(sorted(done))
    if errors:
        changes.setdefault("errors", []).extend(errors)


def _arch_task_id(tasks: dict, mod: str, harness: str, header: str) -> str:
    """`arch:<module>` for a module's first architect (the id before defect 13), then `arch:<harness>`."""
    for tid in (f"arch:{mod}", f"arch:{harness}"):
        if tid not in tasks:
            return tid
    return f"arch:{mod}#{_short_hash(header)}"


def _sync_architects(state: dict, ctx: Ctx, mod: str, changes: dict[str, list[str]]) -> None:
    """
    One architect per header of `mod`'s harness sidecars (a unit with two harnesses and two headers
    gets two). A pending architect whose header left the sidecars takes a new header, or is skipped.
    """
    tasks = state["tasks"]
    wanted = ctx.headers(mod)
    if not wanted:
        return
    mine = [tasks[tid] for tid in sorted(tasks) if tasks[tid]["kind"] == "arch" and tasks[tid]["module"] == mod]
    by_header = {t.get("header"): t for t in mine}
    missing = [(h, hdr) for h, hdr in wanted if hdr not in by_header]
    wanted_headers = {hdr for _, hdr in wanted}
    for task in mine:
        if task["state"] != "pending" or task.get("header") in wanted_headers:
            continue
        if missing:
            harness, header = missing.pop(0)
            task.update(header=header, harness_module=harness)
            by_header[header] = task
        else:
            _finish(
                state, task, "skipped", "header_gone", reason=f"no harness sidecar of {mod} names {task.get('header')}"
            )
            changes["skipped"].append(task["id"])
    for harness, header in wanted:
        task = by_header.get(header)
        if task is None:
            tid = _arch_task_id(tasks, mod, harness, header)
            _new_task(
                state,
                tid,
                "arch",
                tid[len("arch:") :],
                module=mod,
                header=header,
                harness_module=harness,
                invalid_results=0,
            )
            changes["created"].append(tid)
        elif task["state"] == "pending":
            task["harness_module"] = harness


def _sync(state: dict, ctx: Ctx, persist: bool = True) -> dict:
    """
    Bring the task set in line with the ledger and candidates (idempotent): a verify task per
    unverified candidate, a prove task per function with planned units, an architect per module
    with prove work and a header; then recompute dependencies, gates, recursion groups, waves and
    priorities, and handle callees without a contract (`_contract_less_callees`). `persist=False`
    is for a sync whose state is not saved: it writes nothing to the ledger or request store.
    """
    from wp_scheduler_complete import _close_negotiation_unrun, _ensure_breaker

    tasks = state["tasks"]
    changes: dict[str, list[str]] = {"created": [], "reopened": [], "skipped": [], "closed": []}

    for fp, cand in sorted(ctx.candidates.items()):
        tid = f"verify:{fp}"
        task = tasks.get(tid)
        excluded = _candidate_excluded_reason(cand)
        if excluded is not None:
            if task is not None and task["state"] in ("pending", "paused_by_breaker"):
                _finish(state, task, "done", excluded, reason=f"candidate excluded ({excluded})")
                changes["closed"].append(tid)
            continue
        if cand.get("status") == "unverified":
            if task is None:
                loc = cand.get("location") or {}
                loc_file = norm_path(loc.get("file") or "")
                fn = str(loc.get("function") or fp.split("#", 1)[-1].split("::", 1)[0])
                task_mod = cand.get("module") or ctx.file_module.get(loc_file) or "unknown"
                h_mod = workspace_overlay.harness_module_for_function(ctx.mm, task_mod, loc_file, fn) or task_mod
                cand_digest = cand.get("harness_digest") or phase0_gates.harness_digest(
                    Path("."), h_mod, ignore_exempt=True
                )
                _new_task(
                    state,
                    tid,
                    "verify",
                    f"{fn[:28]}_{fp.rsplit('::', 1)[-1]}",
                    module=task_mod,
                    fingerprint=fp,
                    location_file=loc_file,
                    location_function=fn,
                    harness_digest=cand_digest,
                    ingest_errors=0,
                    invalid_results=0,
                )
                changes["created"].append(tid)
            elif task["state"] in TERMINAL and task.get("outcome") != "superseded_by_repair":
                # The ledger reopened a rejected candidate on new tool evidence (`reopened` entries on
                # the candidate): it needs a second verdict. One task reopening per ledger reopening,
                # so a verify task that ended blocked for another reason is not dispatched again.
                ledger_reopens = len(cand.get("reopened") or [])
                if ledger_reopens > int(task.get("candidate_reopens") or 0):
                    task["candidate_reopens"] = ledger_reopens
                    _reopen(state, task, "candidate reopened by tool evidence after a rejection")
                    changes["reopened"].append(tid)
        elif task is not None and task["state"] in ("pending", "paused_by_breaker"):
            _finish(state, task, "done", "verified_elsewhere")
            changes["closed"].append(tid)
    open_verify = {t["fingerprint"] for t in tasks.values() if t["kind"] == "verify" and t["state"] not in TERMINAL}

    planned = sorted({(norm_path(u["file"]), u["function"]) for u in ctx.units.values() if u["status"] == "planned"})
    if ctx.profile == "quick":
        allowed_quick = ctx.quick_entry_chain(planned)
        if persist:
            _park_quick_off_chain(ctx, [pair for pair in planned if pair not in allowed_quick], changes)
        planned = [pair for pair in planned if pair in allowed_quick]
    for file, fn in planned:
        tid = f"prove:{file}#{fn}"
        task = tasks.get(tid)
        fn_units = ctx.fn_units(file, fn)
        planned_ids = [u["coverage_id"] for u in fn_units if u["status"] == "planned"]
        verifiability = ctx.verifiability(file, fn)
        wp_blockers = ctx.wp_blockers(file, fn)
        if task is None:
            module = next((u["module"] for u in fn_units if u.get("module")), None) or ctx.file_module.get(file)
            _new_task(
                state,
                tid,
                "prove",
                fn,
                module=module,
                file=file,
                function=fn,
                units=planned_ids,
                callees=[],
                verifiability=verifiability,
                wp_blockers=wp_blockers,
                merge_attempts=0,
                analysis_errors=0,
                invalid_results=0,
            )
            changes["created"].append(tid)
        elif task["state"] in TERMINAL:
            # A skip that no longer applies, or units this task never held becoming planned (a rejected
            # candidate, a unit added later): prove the function again. Units the task itself left
            # planned (no evidence to block them with) never reopen it.
            fresh = bool(set(planned_ids) - set(task.get("units") or [])) or any(
                bool(u.get("attempts") and u["attempts"][-1].get("phase") == "verifier")
                for u in fn_units
                if u["coverage_id"] in planned_ids
            )
            reopenable = task["state"] == "skipped" and task.get("outcome") in REOPENABLE_SKIPS
            merged_units = sorted(set(task.get("units") or []) | set(planned_ids))
            if (reopenable or fresh) and _skip_verdict(
                {**task, "units": merged_units, "verifiability": verifiability}, fn_units, open_verify, verifiability
            ) is None:
                task["units"] = merged_units
                task["verifiability"] = verifiability
                task["wp_blockers"] = wp_blockers
                _reopen(state, task, "units are planned again")
                changes["reopened"].append(tid)

    for tid in sorted(tasks):
        task = tasks[tid]
        if task["state"] != "pending":
            continue
        if task["kind"] == "prove":
            fn_units = ctx.fn_units(task["file"], task["function"])
            verifiability = ctx.verifiability(task["file"], task["function"])
            wp_blockers = ctx.wp_blockers(task["file"], task["function"])
            task["verifiability"] = verifiability
            task["wp_blockers"] = wp_blockers
            verdict = _skip_verdict(task, fn_units, open_verify, verifiability)
            if verdict:
                if verdict == "shell_unverifiable_wp":
                    if persist:
                        _park_shell_unverifiable_units(task, fn_units, wp_blockers, [])
                    blocker_str = ", ".join(wp_blockers) if wp_blockers else "unsupported C construct"
                    _finish(
                        state,
                        task,
                        "skipped",
                        verdict,
                        reason=f"not dispatched: {verdict} ({blocker_str})",
                    )
                    eva_unk = ctx.eva_unknown_count(task.get("file"), task["function"])
                    if eva_unk > 0 and "fuzz_or_eva_harness_entrypoint" not in wp_blockers:
                        _ensure_breaker(
                            state,
                            task,
                            "scheduler",
                            None,
                            {"new_tasks": changes["created"], "errors": []},
                        )
                else:
                    _finish(state, task, "skipped", verdict, reason=f"not dispatched ({verdict})")
                changes["skipped"].append(tid)
        elif task["kind"] == "negotiate":
            fn_units = ctx.fn_units(task["file"], task["function"])
            verifiability = ctx.verifiability(task["file"], task["function"])
            neg_verdict = _facade_attr("_negotiate_skip_verdict", _negotiate_skip_verdict)(
                fn_units, open_verify, verifiability
            )
            if neg_verdict:
                _close_negotiation_unrun(
                    state,
                    task,
                    "skipped",
                    neg_verdict,
                    f"callee unit is {neg_verdict}",
                    [],
                    persist=persist,
                )
                changes["skipped"].append(tid)

    prove_modules = sorted({t["module"] for t in tasks.values() if t["kind"] == "prove" and t["state"] != "skipped"})
    for mod in prove_modules:
        _sync_architects(state, ctx, mod, changes)

    gate_modules = sorted({t["module"] for t in tasks.values() if t["kind"] in ("prove", "arch")})
    state["gates"] = {
        f"gate:{mod}": {
            "module": mod,
            "contributors": ctx.contributors(mod),
            "files": sorted(ctx.module_files.get(mod, set())),
            "harness_modules": ctx.harness_modules(mod),
        }
        for mod in gate_modules
    }
    _compute_deps(state, ctx)
    _compute_graph(state)
    if _contract_less_callees(state, ctx, changes, persist=persist):
        # A negotiation opened later in the pass may be the open negotiation an earlier one waits on.
        _refresh_negotiate_deps(state, ctx)
        _compute_graph(state)  # new negotiate tasks and their waiting callers change the heights
    return changes


CONTRACT_REQUEST_REASON = "caller needs a contract"
DEFAULT_CONTRACT_CLAUSE = "a function contract with a sound assigns clause"


def _callee_frame_clause(ctx: Ctx, cfile: str, cname: str, cmod: str | None) -> str:
    """
    The callee's projected frame skeleton (its `assigns` clauses, from the module's facts), else a generic ask.

    The skeleton lists under `unprojected` the writes it could not state as a clause. They are named after
    the clauses, so that a frame that leaves a write out is not read as the callee's whole frame.
    """
    try:
        skel = workspace_overlay._function_frame_skeleton(
            Path("workspace"), cmod or ctx.file_module.get(cfile), cfile, cname
        )
    except Exception:  # the clause only guides the negotiator: never block the scheduler on the facts
        skel = None
    skel = skel if isinstance(skel, dict) else {}
    clauses = [str(a["clause"]) for a in skel.get("assigns") or [] if isinstance(a, dict) and a.get("clause")]
    text = " ".join(clauses) or DEFAULT_CONTRACT_CLAUSE
    writes = []
    for item in skel.get("unprojected") or []:
        if not isinstance(item, dict):
            continue
        # No line number: it is a line of the facts' file, and the text is the request's identity.
        what = f"`{item['lval']}`" if item.get("lval") else f"memory reached from `{item.get('root') or '?'}`"
        if what not in writes:
            writes.append(what)
    if writes:
        text += (
            f" [INCOMPLETE: the function also writes {', '.join(writes)}, which the facts could not state as a "
            "clause; its `assigns` must cover these writes too]"
        )
    return text


def _callee_header(cfile: str) -> str:
    """
    The callee's header when it is certain (the callee lives in a header, or its sibling `.h` exists), else "":
    the merge infers the header from the agent's changes (a module header may not declare a static callee).
    """
    if cfile.endswith(".h"):
        return cfile
    sibling = Path(cfile).with_suffix(".h").as_posix()
    return sibling if (Path("workspace/work") / sibling).is_file() else ""


def _contract_less_callees(state: dict, ctx: Ctx, changes: dict, persist: bool = True) -> bool:
    """
    Pending provers whose callee has no contract the caller's proof can see (QCBOR run-6: callers were released
    because `_View` counts a blocked or skipped callee task, or none, as satisfied):

    - the callee's prove task is open: the caller waits on it (`_compute_deps`, class A);
    - the callee's prove task is done or merged a stalled prover's contract, or a negotiation applied one:
      satisfied;
    - the callee is in the caller's recursion group: ignored (the group is proved together);
    - otherwise, when a negotiation may run (`_negotiate_skip_verdict` is None and the callee has a unit in
      scope), the scheduler files one `caller needs a contract` request per (caller, callee), recorded in the
      caller's `contract_requests`; `_emit_negotiations` opens or joins `negotiate:<callee>` under its round
      caps, and the caller waits on it while it is open (class B);
    - every other contract-less callee (a crash candidate or `shell_unverifiable_wp`, out of scope, a
      negotiation that ended without a contract or was refused by a cap) is named in the caller's
      `callees_without_contract`: the caller is dispatched after the untagged ready tasks (class C).

    The wait is derived again at every sync, so a caller waits only on an open negotiate task, which its round
    caps bound. `persist=False` (an in-memory sync) files nothing in the request store. Returns whether a
    dependency or a task changed.
    """
    from wp_scheduler_complete import _emit_negotiations

    tasks = state["tasks"]
    prove_by_key = {_key(t): tid for tid, t in tasks.items() if t["kind"] == "prove"}
    out: dict[str, Any] = {"errors": []}
    changed = False
    open_groups = {t["scc"] for t in tasks.values() if t.get("scc") and t["state"] not in TERMINAL}

    def live_negotiation(caller_id: str, key: str) -> str | None:
        neg = tasks.get(f"negotiate:{key}")
        if neg is None or neg["state"] in TERMINAL:
            return None
        waiting = [*(neg.get("callers") or []), *(neg.get("followup_callers") or [])]
        return neg["id"] if caller_id in waiting else None

    for tid in sorted(tasks):
        task = tasks[tid]
        if task["kind"] != "prove" or task["state"] != "pending":
            continue
        filed: dict[str, str] = dict(task.get("contract_requests") or {})
        waits: set[str] = set()
        untagged: list[str] = []
        for key in task.get("callees") or []:
            cfile, _, cname = key.rpartition("#")
            callee = tasks.get(prove_by_key.get(key, ""))
            if callee is not None and callee["state"] not in TERMINAL:
                continue  # class A: _compute_deps holds the caller on the callee's open task
            if callee is not None and task.get("scc") and callee.get("scc") == task.get("scc"):
                continue
            if callee is not None and callee.get("scc") in open_groups:
                continue  # class A: _View waits for the callee's whole recursion group
            if callee is not None and (callee["state"] == "done" or callee.get("partial_contract_merged")):
                continue  # its contract was merged (a stalled prover's sound contract too)
            neg = tasks.get(f"negotiate:{key}")
            if neg is not None and neg["state"] == "done" and neg.get("outcome") == "applied":
                continue
            cmod = ctx.key_module(key) or None
            if callee_has_contract(ctx, cfile, cname, cmod, caller_file=task["file"]):
                continue
            in_scope = any(u["status"] not in NO_TOUCH for u in ctx.units_by_fn.get((cfile, cname), []))
            verdict = _facade_attr("_negotiate_skip_verdict", _negotiate_skip_verdict)(
                ctx.fn_units(cfile, cname), set(), ctx.verifiability(cfile, cname)
            )
            if verdict is None and in_scope and key not in filed:
                req = {
                    "caller_function": task["function"],
                    "callee_function": cname,
                    "callee_file": cfile,
                    "header_file": _callee_header(cfile),
                    "needed_clause": _callee_frame_clause(ctx, cfile, cname, cmod),
                    "reason": CONTRACT_REQUEST_REASON,
                }
                if persist:
                    entry = _try(
                        out["errors"],
                        f"contract request {tid} -> {key}",
                        DEPS.file_request,
                        REQUESTS,
                        req["caller_function"],
                        cname,
                        cfile,
                        req["header_file"],
                        req["needed_clause"],
                        CONTRACT_REQUEST_REASON,
                        origin="scheduler",
                    )
                else:
                    entry = {**req, "id": f"dry:{tid}|{key}"}
                if isinstance(entry, dict) and entry.get("id"):
                    filed[key] = str(entry["id"])
                    task["contract_requests"] = filed
                    _emit_negotiations(state, ctx, task, [entry], out, dry_run=not persist)
                    changes.setdefault("contract_requests", []).append(f"{tid} -> negotiate:{key}")
                    changed = True
            neg_id = live_negotiation(tid, key)
            if neg_id:
                waits.add(neg_id)  # class B
            else:
                untagged.append(key)  # class C
        held = {d for d in task.get("held_negotiations") or [] if d in tasks and tasks[d]["state"] not in TERMINAL}
        if sorted(held) != sorted(task.get("held_negotiations") or []):
            if held:
                task["held_negotiations"] = sorted(held)
            else:
                task.pop("held_negotiations", None)
            changed = True
        if filed or task.get("extra_deps") or held:
            # Open deps stay (a prover's own request still being negotiated, or a restored negotiation held by
            # `_hold_callers` until it reaches TERMINAL); a negotiation filed here counts only while this caller
            # is waiting on it.
            extra = {d for d in task.get("extra_deps") or [] if d in tasks and tasks[d]["state"] not in TERMINAL}
            extra = {d for d in extra if d in waits or d in held or d.removeprefix("negotiate:") not in filed}
            extra |= waits | held
            if sorted(extra) != sorted(task.get("extra_deps") or []):
                task["extra_deps"] = sorted(extra)
                changed = True
        if untagged:
            if task.get("callees_without_contract") != sorted(untagged):
                task["callees_without_contract"] = sorted(untagged)
                changed = True
        elif task.pop("callees_without_contract", None) is not None:
            changed = True
    if out["errors"]:
        changes.setdefault("errors", []).extend(str(e) for e in out["errors"])
    return changed


# ---------------------------------------------------------------------------
# Contract-first speculative dispatch helpers & call-cone reachability
# ---------------------------------------------------------------------------

# Cache for file-level ACSL function contract checks:
# Key: (resolved_path_str, st_mtime, st_size, function_name, is_header) -> bool
_FILE_CONTRACT_CACHE: dict[tuple[str, float, int, str, bool], bool] = {}


def _file_has_contract(path: Path, fn_name: str, is_header: bool) -> bool:
    """Check if `path` contains an ACSL contract for `fn_name`, with mtime/size caching."""
    try:
        st = path.stat()
    except OSError:
        return False
    key = (str(path.resolve()), st.st_mtime, st.st_size, fn_name, is_header)
    if key in _FILE_CONTRACT_CACHE:
        return _FILE_CONTRACT_CACHE[key]
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    res = acsl_ast.has_function_contract(text, fn_name, is_header=is_header, path=str(path))
    _FILE_CONTRACT_CACHE[key] = res
    return res


def callee_has_contract(
    ctx: Ctx,
    cfile: str,
    cname: str,
    cmod: str | None,
    work_dir: Path | None = None,
    caller_file: str | None = None,
) -> bool:
    """
    Check whether `cname` in `cfile` (module `cmod`) has an ACSL function contract in workspace/work/
    that a caller in `caller_file` can see. Inspects:
    1. Sibling header: workspace/work/<stem>.h (both prototype and inline definition)
    2. Module header(s): workspace/work/<header> for each harness sidecar's `header` and `headers`
    3. C source definition / prototype: workspace/work/<cfile>, only for a caller in the same file (or
       when no caller is named): a caller in another file includes the headers, never the callee's `.c`,
       so its proof cannot see a contract written there.
    """
    cfile_norm = norm_path(cfile)
    work_root = Path(work_dir) if work_dir is not None else Path("workspace/work")
    if not work_root.is_dir():
        return False
    source_visible = caller_file is None or norm_path(caller_file) == cfile_norm or cfile_norm.endswith(".h")

    # Check per-command Ctx cache
    cache: dict[tuple[str, str, str | None, str, bool], bool] = getattr(ctx, "_callee_contract_cache", None)  # type: ignore[assignment]
    if cache is None:
        cache = ctx._callee_contract_cache = {}  # type: ignore[attr-defined]
    cache_key = (cfile_norm, cname, cmod, str(work_root.resolve()), source_visible)
    if cache_key in cache:
        return cache[cache_key]

    # 1. Check sibling header (<stem>.h)
    c_p = Path(cfile_norm)
    if c_p.suffix.lower() in (".c", ".i"):
        sib_path = work_root / c_p.with_suffix(".h")
        if sib_path.is_file():
            if _file_has_contract(sib_path, cname, is_header=True) or _file_has_contract(
                sib_path, cname, is_header=False
            ):
                cache[cache_key] = True
                return True
    elif cfile_norm.endswith(".h"):
        h_path = work_root / cfile_norm
        if h_path.is_file():
            if _file_has_contract(h_path, cname, is_header=True) or _file_has_contract(h_path, cname, is_header=False):
                cache[cache_key] = True
                return True

    # 2. Check module header(s)
    mod = cmod or ctx.file_module.get(cfile_norm)
    if mod:
        # Every harness's header and the headers its sidecar lists (the DAG carries none).
        cand_headers: set[str] = {header for _, header in ctx.headers(mod)}
        for h in ctx.sidecar(mod).get("headers") or []:
            cand_headers.add(norm_path(str(h)))

        for h_rel in sorted(cand_headers):
            hdr_path = work_root / h_rel
            if hdr_path.is_file():
                if _file_has_contract(hdr_path, cname, is_header=True) or _file_has_contract(
                    hdr_path, cname, is_header=False
                ):
                    cache[cache_key] = True
                    return True

    # 3. Check C source definition or prototype
    src_path = work_root / cfile_norm
    if source_visible and src_path.is_file():
        if _file_has_contract(src_path, cname, is_header=False) or _file_has_contract(src_path, cname, is_header=True):
            cache[cache_key] = True
            return True

    cache[cache_key] = False
    return False


def touches_module_header(
    ctx: Ctx,
    file: str,
    fn: str,
    module: str | None,
    work_dir: Path | None = None,
) -> bool:
    """
    Check whether `fn` is declared in one of the module's harness headers: a prototype, or a `static inline`
    definition (a header that holds only the definition takes the prover's contract too).
    """
    if not module:
        return False
    cand_headers = [header for _, header in ctx.headers(module)]
    if not cand_headers:
        return False

    root = Path(work_dir) if work_dir is not None else Path.cwd()
    for hdr_rel in cand_headers:
        hdr_path = root / "workspace" / "work" / hdr_rel
        if not hdr_path.is_file():
            hdr_path = root / hdr_rel
        if not hdr_path.is_file():
            # Conservative fallback if configured header file does not exist on disk
            return True
        try:
            hdr_text = hdr_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
        if not re.search(r"\b" + re.escape(fn) + r"\b", hdr_text):
            continue
        if acsl_ast.function_declaration_spans(hdr_text, fn, path=hdr_rel):
            return True
    return False


def is_static_fn(ctx: Ctx, file: str, fn: str, work_dir: Path | None = None) -> bool:
    """Check whether `fn` in `file` is an internal static function."""
    rec = ctx.dag_by_key.get((norm_path(file), fn))
    if rec and rec.get("is_static"):
        return True
    root = Path(work_dir) if work_dir is not None else Path.cwd()
    c_path = root / "workspace" / "work" / file
    if not c_path.is_file():
        c_path = root / file
    if c_path.is_file():
        try:
            c_text = c_path.read_text(encoding="utf-8", errors="replace")
            span = acsl_ast.locate_function_span(c_text, fn, is_header=False, path=file)
            if span:
                brace_off = acsl_ast._find_body_brace_offset(span.text, path=file)
                decl_part = span.text[:brace_off] if brace_off is not None else span.text
                if re.search(r"\bstatic\b", decl_part):
                    return True
        except OSError:
            pass
    return False


def _call_cone(file: str, fn: str, ctx: Ctx | None = None) -> set[tuple[str, str]]:
    """
    Compute the reachable set of functions (file, fn) in the call graph DAG starting from (file, fn).
    Includes (file, fn) itself and all transitive callees.
    """
    start = (norm_path(file), fn)
    cone: set[tuple[str, str]] = {start}
    if ctx is None:
        return cone
    queue = [start]
    while queue:
        cur_file, cur_fn = queue.pop()
        for callee in ctx.callees(cur_file, cur_fn):
            for cfile, cname, _cmod in ctx.resolve(callee, cur_file):
                pair = (norm_path(cfile), cname)
                if pair not in cone:
                    cone.add(pair)
                    queue.append(pair)
    return cone


def _compute_deps(state: dict, ctx: Ctx) -> None:
    tasks = state["tasks"]
    prove_by_key = {_key(t): tid for tid, t in tasks.items() if t["kind"] == "prove"}
    # A module's architects: one per header of its harnesses (defect 13).
    arch_of = _architects_by_module(tasks)
    for tid in sorted(tasks):
        task = tasks[tid]
        if task["kind"] == "prove":
            own = _key(task)
            deps: set[str] = {f"gate:{task['module']}"}

            callees: set[str] = set()
            for callee in ctx.callees(task["file"], task["function"]):
                for cfile, cname, cmod in ctx.resolve(callee, task["file"]):
                    key = f"{cfile}#{cname}"
                    if key == own:
                        continue  # self-recursion
                    callees.add(key)
                    # Speculative contract-first dispatch (Option A):
                    # If callee already has a contract in workspace/work/, caller does not wait
                    # for the callee's body proof or callee module architect.
                    has_contract = callee_has_contract(ctx, cfile, cname, cmod, caller_file=task["file"])
                    if not has_contract:
                        if key in prove_by_key:
                            deps.add(prove_by_key[key])
                        if cmod:
                            deps.update(arch_of.get(cmod, ()))

            # Omit the module's architects for leaf and static functions that do not touch a module header
            touches_hdr = touches_module_header(ctx, task["file"], task["function"], task.get("module"))
            is_leaf = len(callees) == 0
            is_static = is_static_fn(ctx, task["file"], task["function"])
            if not ((is_leaf or is_static) and not touches_hdr):
                deps.update(arch_of.get(task["module"], ()))

            task["deps"] = sorted(deps)
            task["callees"] = sorted(callees)
            task["eva_unknowns"] = ctx.eva_unknown_count(task.get("file"), task["function"])
            task["verifiability"] = ctx.verifiability(task["file"], task["function"])
            task["wp_blockers"] = ctx.wp_blockers(task["file"], task["function"])
        elif task["kind"] == "arch":
            task["deps"] = [f"gate:{task['module']}"]
        elif task["kind"] == "repair":
            task["deps"] = _repair_verify_deps(tasks, task["module"], ctx, state=state)
        elif task["kind"] in ("breaker", "negotiate"):
            task["eva_unknowns"] = ctx.eva_unknown_count(task.get("file"), task.get("function") or "")
    _refresh_negotiate_deps(state, ctx, arch_of)
    # Architects of modules sharing a header run one after the other: the second merge would
    # otherwise see a concurrent edit of the header and be refused.
    by_header: dict[str, list[str]] = defaultdict(list)
    for tid in sorted(tasks):
        if tasks[tid]["kind"] == "arch" and tasks[tid].get("header"):
            by_header[tasks[tid]["header"]].append(tid)
    for ids in by_header.values():
        for i in range(1, len(ids)):
            tasks[ids[i]]["deps"] = sorted(set(tasks[ids[i]]["deps"]) | {ids[i - 1]})


def _architects_by_module(tasks: dict) -> dict[str, list[str]]:
    arch_of: dict[str, list[str]] = defaultdict(list)
    for tid in sorted(tasks):
        if tasks[tid]["kind"] == "arch" and tasks[tid]["state"] != "skipped":
            arch_of[tasks[tid]["module"]].append(tid)
    return arch_of


def _negotiate_deps(state: dict, ctx: Ctx, task: dict, arch_of: dict[str, list[str]] | None = None) -> list[str]:
    """
    What `negotiate:<callee>` waits on. With a live prove task for the callee, that task (never strengthen a
    contract still being proved). Without one (Eva closed the callee, or its prove task was skipped), what a
    prove task of the callee would wait on (mpack run-4, S19: the negotiators ran before the module's architect
    and gate and before the callee's own callees were proved, and stalled on contract-less calls): its module's
    gate, its architects (same exemption as `_compute_deps`), and per callee without a visible contract its
    prove task, or its open negotiation, and the architects of the callee's module.

    A callee whose call cone reaches the negotiated function is left out: its proof (or a caller waiting on this
    negotiation) waits on this negotiation, so waiting on it would deadlock. Negotiate tasks have no recursion
    group; the negotiator then sees that callee without a contract, as before.
    """
    tasks = state["tasks"]
    key = _key(task)
    own = tasks.get(f"prove:{key}")
    if own is not None and own["state"] != "skipped":
        return [own["id"]]
    if arch_of is None:
        arch_of = _architects_by_module(tasks)
    file, fn, mod = str(task.get("file") or ""), str(task.get("function") or ""), task.get("module")
    deps: set[str] = set()
    if mod and f"gate:{mod}" in (state.get("gates") or {}):
        deps.add(f"gate:{mod}")
    callees: set[str] = set()
    for callee in ctx.callees(file, fn):
        for cfile, cname, cmod in ctx.resolve(callee, file):
            ckey = f"{cfile}#{cname}"
            if ckey == key:
                continue
            callees.add(ckey)
            if callee_has_contract(ctx, cfile, cname, cmod, caller_file=file):
                continue
            if (file, fn) in _call_cone(cfile, cname, ctx):
                continue  # the callee (or a caller waiting on this negotiation) waits on it: no cycle
            if f"prove:{ckey}" in tasks:
                deps.add(f"prove:{ckey}")
            else:
                neg = tasks.get(f"negotiate:{ckey}")
                if neg is not None and neg["state"] not in TERMINAL:
                    deps.add(neg["id"])
            if cmod:
                deps.update(arch_of.get(cmod, ()))
    if mod:
        touches_hdr = touches_module_header(ctx, file, fn, mod)
        if not ((not callees or is_static_fn(ctx, file, fn)) and not touches_hdr):
            deps.update(arch_of.get(mod, ()))
    return sorted(deps)


def _refresh_negotiate_deps(state: dict, ctx: Ctx, arch_of: dict[str, list[str]] | None = None) -> bool:
    """Recompute the deps of every pending negotiation (a running or finished one keeps its own). Returns a change."""
    tasks = state["tasks"]
    if arch_of is None:
        arch_of = _architects_by_module(tasks)
    changed = False
    for tid in sorted(tasks):
        task = tasks[tid]
        if task["kind"] != "negotiate" or task["state"] != "pending":
            continue
        deps = _negotiate_deps(state, ctx, task, arch_of)
        if deps != list(task.get("deps") or []):
            task["deps"] = deps
            changed = True
    return changed


def _compute_graph(state: dict) -> None:
    """Recursion groups (SCCs of the prove graph), waves over the condensed graph, and heights."""
    tasks = state["tasks"]
    prove_ids = sorted(tid for tid, t in tasks.items() if t["kind"] == "prove")
    prove_by_key = {_key(t): tid for tid, t in tasks.items() if t["kind"] == "prove"}
    # Tarjan call graph SCCs are computed from the full call graph, decoupled from pruned execution deps
    succ = {
        tid: sorted(
            {prove_by_key[c] for c in tasks[tid].get("callees", []) if c in prove_by_key and prove_by_key[c] != tid}
        )
        for tid in prove_ids
    }
    comps = _tarjan(prove_ids, succ)
    comp_of: dict[str, int] = {}
    for i, comp in enumerate(comps):
        scc = f"scc:{comp[0]}" if len(comp) > 1 else None
        for member in comp:
            comp_of[member] = i
            tasks[member]["scc"] = scc
    waves = [0] * len(comps)
    for i, comp in enumerate(comps):  # callees' components are emitted first
        wave = 0
        for member in comp:
            for dep in succ[member]:
                if comp_of[dep] != i:
                    wave = max(wave, waves[comp_of[dep]] + 1)
        waves[i] = wave
    for member, i in comp_of.items():
        tasks[member]["wave"] = waves[i]
    heights, _ = _chain_heights(state, open_only=False)
    for tid, height in heights.items():
        tasks[tid]["height"] = height


def _blocker_index(
    state: dict,
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[tuple[str, str], set[str]]]:
    by_module: dict[str, set[str]] = defaultdict(set)
    by_file: dict[str, set[str]] = defaultdict(set)
    by_fn: dict[tuple[str, str], set[str]] = defaultdict(set)
    for tid, task in state["tasks"].items():
        if task["kind"] in ("verify", "repair"):
            by_module[task.get("module") or ""].add(tid)
        if task["kind"] == "verify":
            loc_file = norm_path(task.get("location_file") or "")
            if loc_file:
                by_file[loc_file].add(tid)
            loc_fn = task.get("location_function") or task.get("function") or ""
            if not loc_fn and task.get("fingerprint"):
                fp = task["fingerprint"]
                if "#" in fp and "::" in fp:
                    loc_fn = fp.split("#", 1)[-1].split("::", 1)[0]
            if loc_file and loc_fn:
                by_fn[(loc_file, loc_fn)].add(tid)
    return by_module, by_file, by_fn


def _gate_blockers(
    state: dict,
    module: str,
    index: tuple[Any, ...],
    task: dict | None = None,
    ctx: Ctx | None = None,
) -> set[str]:
    """
    Verify and repair tasks blocking a gate or a task.
    When task is None (or neither prove nor arch): coarse module gating for _chain_heights and cmd_status.
    When task has kind == 'prove' (or 'negotiate', which proves its function the same way): fine-grained
    gating blocking only on verify tasks in task's call cone,
    external contributor slices, and the verify and repair tasks of the module's harnesses whose scope
    meets the call cone (a sub-module's candidates do not hold another sub-module's functions).
    When task has kind == 'arch': the repairs of its own harness and of the unit.
    """
    by_module = index[0]
    by_file = index[1]
    by_fn = index[2] if len(index) > 2 else {}
    gate_rec = state.get("gates", {}).get(f"gate:{module}") or {}
    # The module and its harnesses: a link unit's verify and repair tasks name its sub-modules.
    own = {module, *(gate_rec.get("harness_modules") or [])}

    def repairs(mods: Iterable[str]) -> set[str]:
        tasks = state["tasks"]
        return {tid for mod in mods for tid in by_module.get(mod, set()) if tasks.get(tid, {}).get("kind") == "repair"}

    if task is not None and task.get("kind") == "arch":
        # An architect waits for the repair of its own harness (and of the unit's), not of its siblings.
        harness = task.get("harness_module")
        return repairs({module, harness} if harness else own)

    # Active repair tasks on the module always block
    active_repairs = repairs(own)

    if task is None or task.get("kind") not in ("prove", "negotiate"):
        # Coarse module gate for _chain_heights, and cmd_status reporting
        gate = state.get("gates", {}).get(f"gate:{module}") or {"contributors": [module], "files": []}
        out = set(active_repairs)
        for mod in set(gate.get("contributors") or []) | own:
            out |= by_module.get(mod, set())
        for file in gate.get("files") or []:
            out |= by_file.get(file, set())
        return out

    # Fine-grained gate for prove:<fn> and negotiate:<fn>
    fn_file, fn_name = str(task.get("file") or ""), str(task.get("function") or "")
    cone_memo: list[set[tuple[str, str]]] = []

    def cone() -> set[tuple[str, str]]:
        if not cone_memo:
            cone_memo.append(_call_cone(fn_file, fn_name, ctx))
        return cone_memo[0]

    def in_cone() -> set[str]:
        return {tid for cfile, cfn in cone() for tid in by_fn.get((cfile, cfn), ())}

    # Sub-module scope (defect 13): a sub-module harness answers for its own functions, so its
    # candidates and repairs hold only the provers whose call cone meets that scope. The unit's own
    # harness answers for the whole unit. Without the inputs (no ctx), every harness counts.
    relevant = set(own)
    if ctx is not None:
        relevant = {module}
        for mod in own - {module}:
            scope = ctx.harness_scope(mod)
            if scope is None or scope & cone():
                relevant.add(mod)
    out = repairs(relevant)

    # 1. External contributor slices covering this module's files:
    # If another slice compiles this module's sources, verify tasks from that contributor slice hold the gate.
    external_contributors = set(gate_rec.get("contributors") or []) - own
    for ext_mod in external_contributors:
        out |= by_module.get(ext_mod, set())

    # 2. Harness-induced candidates:
    # If the module has a harness sidecar (harness_<module>.json, or a relevant sub-module's for a link
    # unit), any candidate of that harness may trigger a harness rejection and repair:<harness>, holding
    # the gate.
    if any((HARNESS_DIR / f"harness_{mod}.json").is_file() for mod in relevant):
        for mod in relevant:
            out |= by_module.get(mod, set())
        # An out-of-scope sub-module's candidate still holds the provers whose call cone it lies in.
        if own - relevant:
            out |= {tid for tid in in_cone() if state["tasks"][tid].get("module") in own - relevant}
    else:
        # Fine-grained: only verify tasks whose candidate belongs to this function or its transitive callees
        out |= in_cone()

    return out


def _chain_heights(state: dict, open_only: bool) -> tuple[dict[str, int], int]:
    """
    Longest chain of tasks waiting on each task (gates weigh nothing; a recursion group counts once),
    and the longest chain overall. With `open_only`, only non-terminal tasks count: the remaining
    critical path.
    """
    tasks = state["tasks"]
    live = {tid for tid, t in tasks.items() if not open_only or t["state"] not in TERMINAL}
    index = _blocker_index(state)
    waiters: dict[str, set[str]] = defaultdict(set)
    gates: set[str] = set()
    for tid in live:
        task = tasks[tid]
        for dep in _deps(task):
            if dep.startswith("gate:"):
                waiters[dep].add(tid)
                gates.add(dep)
            elif dep in live:
                waiters[dep].add(tid)
        if task["kind"] == "negotiate":
            for caller in task.get("callers") or []:
                if caller in live:  # the caller is requeued once the negotiation resolves
                    waiters[tid].add(caller)
    for gate in gates:
        for blocker in _gate_blockers(state, gate[len("gate:") :], index):
            if blocker in live:
                waiters[blocker].add(gate)
    nodes = sorted(live | gates)
    comps = _tarjan(nodes, {n: sorted(waiters.get(n, ())) for n in nodes})
    comp_of = {n: i for i, comp in enumerate(comps) for n in comp}
    weight = [1 if any(n in tasks for n in comp) else 0 for comp in comps]
    height = [0] * len(comps)
    for i, comp in enumerate(comps):  # waiters' components are emitted first
        best = 0
        for node in comp:
            for waiter in waiters.get(node, ()):
                j = comp_of[waiter]
                if j != i:
                    best = max(best, height[j] + weight[j])
        height[i] = best
    longest = max((height[i] + weight[i] for i in range(len(comps)) if weight[i]), default=0)
    return {tid: height[comp_of[tid]] for tid in live}, longest


# ---------------------------------------------------------------------------
# Readiness
# ---------------------------------------------------------------------------


class _View:
    """Readiness queries over one loaded state; `assume_terminal` asks "ready if these were done?"."""

    def __init__(self, state: dict, assume_terminal: Iterable[str] = (), ctx: Ctx | None = None) -> None:
        self.state = state
        self.tasks = state["tasks"]
        if ctx is None:
            try:
                ctx = Ctx()
            except Exception:
                ctx = None
        self.ctx = ctx
        self.index = _blocker_index(state)
        self.assume = frozenset(assume_terminal)
        self.scc: dict[str, list[str]] = defaultdict(list)
        for tid in sorted(self.tasks):
            if self.tasks[tid].get("scc"):
                self.scc[self.tasks[tid]["scc"]].append(tid)
        self._gates: dict[tuple[str, str | None], bool] = {}
        self._group_done: dict[str, bool] = {}
        self._group_ready: dict[str, bool] = {}

    def terminal(self, tid: str) -> bool:
        task = self.tasks.get(tid)
        return task is None or task["state"] in TERMINAL or tid in self.assume

    def gate_open(self, module: str, task: dict | None = None) -> bool:
        task_id = task["id"] if task else None
        key = (module, task_id)
        if key not in self._gates:
            blockers = _gate_blockers(self.state, module, self.index, task=task, ctx=self.ctx)
            self._gates[key] = all(self.terminal(b) for b in blockers)
        return self._gates[key]

    def group(self, tid: str) -> list[str]:
        task = self.tasks.get(tid)
        return self.scc[task["scc"]] if task and task.get("scc") else [tid]

    def dep_ok(self, dep: str, task: dict | None = None) -> bool:
        if dep.startswith("gate:"):
            return self.gate_open(dep[len("gate:") :], task=task)
        # A callee inside a recursion group is done only when the whole group is.
        scc = (self.tasks.get(dep) or {}).get("scc")
        if not scc:
            if self.terminal(dep):
                return True
            # Dynamic contract unblocking: if callee acquired a contract in workspace/work/, caller proceeds
            if dep.startswith("prove:"):
                t = self.tasks.get(dep)
                if t:
                    cctx = self.ctx or Ctx()
                    caller_file = task.get("file") if task and task.get("kind") in ("prove", "negotiate") else None
                    if callee_has_contract(cctx, t["file"], t["function"], t.get("module"), caller_file=caller_file):
                        return True
            return False
        if scc not in self._group_done:
            self._group_done[scc] = all(self.terminal(m) for m in self.scc[scc])
        return self._group_done[scc]

    def ready(self, task: dict) -> bool:
        if task["state"] != "pending":
            return False
        scc = task.get("scc")
        if scc and scc in self._group_ready:
            return self._group_ready[scc]
        members = self.group(task["id"])
        inside = set(members)
        # Recursion-group members become ready together: the group waits on every member's
        # outside dependencies, never on its own members.
        ok = all(
            dep in inside or self.dep_ok(dep, task=self.tasks[member])
            for member in members
            for dep in _deps(self.tasks[member])
        )
        if ok and task["kind"] == "repair":
            ok = all(
                self.terminal(vtid)
                for vtid in _repair_verify_deps(self.tasks, task["module"], self.ctx, state=self.state)
            )
        if scc:
            self._group_ready[scc] = ok
        return ok


def _priority_key(task: dict) -> tuple:
    # Leaf/unverifiable shell tasks (height == 0 and shell_unverifiable_wp) are scheduled after
    # core_provable tasks so a single-agent queue does not stall behind a known WP limitation.
    shell_leaf = (
        1
        if (
            task.get("kind") == "prove"
            and task.get("verifiability") == "shell_unverifiable_wp"
            and int(task.get("height") or 0) == 0
        )
        else 0
    )
    # A prover with a callee that has no contract and cannot get one (`_contract_less_callees`, class C) runs
    # after every untagged ready task: its proof sees only WP's default spec of those callees.
    tagged = 1 if task.get("kind") == "prove" and task.get("callees_without_contract") else 0
    return (tagged, shell_leaf, -int(task.get("height") or 0), -int(task.get("eva_unknowns") or 0), task["id"])


def _verify_task_belongs_to_module(task: dict, module: str, ctx: Ctx | None) -> bool:
    return task.get("kind") == "verify" and (
        task.get("module") == module or _verify_harness_module(task, ctx) == module
    )


def _module_verify_verdicts(
    state: dict,
    module: str,
    ctx: Ctx | None,
    *,
    include_active: bool = True,
) -> list[dict[str, Any]]:
    """
    Collect current-harness-generation active and completed verifier verdicts for `module`
    in the shape consumed by `crash_triage.evaluate_circuit_breaker` / `select_probe_batch`.
    """
    current_digest = phase0_gates.harness_digest(Path("."), module, ignore_exempt=True)
    cands = ctx.candidates if ctx is not None else {}
    verdicts: list[dict[str, Any]] = []
    for _tid, t in sorted(state["tasks"].items()):
        if not _verify_task_belongs_to_module(t, module, ctx):
            continue
        fp = str(t.get("fingerprint") or "")
        st = str(t.get("state") or "")
        if include_active and st in LIVE:
            raw_cand = cands.get(fp) or {}
            entry: dict[str, Any] = dict(raw_cand) if isinstance(raw_cand, dict) else {}
            entry.update({"fingerprint": fp, "state": "running"})
            verdicts.append(entry)
        elif st == "done" and str(t.get("outcome") or "") in _VERIFIER_DECISIONS:
            task_digest = t.get("harness_digest")
            if current_digest is not None and task_digest is not None and task_digest != current_digest:
                continue
            verdicts.append(
                {
                    "fingerprint": fp,
                    "state": "done",
                    "outcome": t.get("outcome"),
                    "rejection_class": t.get("rejection_class"),
                    "harness_induced": bool(t.get("harness_induced")),
                }
            )
    return verdicts


def _probe_allowed_verify_ids(
    state: dict,
    ready_tasks: list[dict],
    ctx: Ctx | None,
) -> tuple[set[str] | None, dict[str, int]]:
    """
    Restrict ready `verify:*` tasks per module via the verifier circuit breaker:
      - If `state["breaker_tripped"][mod]` is set, suppress all pending `verify:*` tasks of `mod`.
      - Otherwise delegate to `crash_triage.select_probe_batch(...)` so modules with `> 3` candidates
        dispatch only up to 2 clustered probes until the probe batch resolves, while modules with
        `<= 3` candidates release immediately.
    """
    ready_verify_mods: dict[str, list[dict]] = defaultdict(list)
    for t in ready_tasks:
        if t.get("kind") == "verify":
            hmod = _verify_harness_module(t, ctx)
            ready_verify_mods[hmod].append(t)
    if not ready_verify_mods:
        return set(), {}

    tripped = state.get("breaker_tripped") or {}
    cands = ctx.candidates if ctx is not None else {}
    allowed_ids: set[str] = set()
    probe_rank: dict[str, int] = {}

    for mod in sorted(ready_verify_mods):
        if tripped.get(mod):
            continue
        open_mod_cands: list[dict[str, Any]] = []
        for _tid, t in sorted(state["tasks"].items()):
            if not _verify_task_belongs_to_module(t, mod, ctx):
                continue
            if t.get("state") != "pending" and t.get("state") not in LIVE:
                continue
            fp = str(t.get("fingerprint") or "")
            raw_cand = cands.get(fp) or {}
            cand_entry: dict[str, Any] = dict(raw_cand) if isinstance(raw_cand, dict) else {}
            cand_entry["fingerprint"] = fp
            cand_entry["status"] = "unverified"
            if "location" not in cand_entry:
                cand_entry["location"] = {
                    "file": t.get("location_file") or "",
                    "function": t.get("location_function") or "",
                }
            open_mod_cands.append(cand_entry)

        verdicts = _module_verify_verdicts(state, mod, ctx, include_active=True)
        selected_fps = crash_triage.select_probe_batch(open_mod_cands, verdicts)
        for rank, fp in enumerate(selected_fps):
            vtid = f"verify:{fp}"
            allowed_ids.add(vtid)
            probe_rank[vtid] = rank

    return allowed_ids, probe_rank


def _verify_sibling_key(task: dict) -> str | None:
    """`fingerprint.root_cause_sibling_key` of a verify task (module, kind, predicate hash), else None."""
    if task.get("kind") != "verify":
        return None
    return root_cause_sibling_key(str(task.get("module") or ""), str(task.get("fingerprint") or ""))


def _verify_sibling_fingerprints(state: dict, task: dict) -> list[str]:
    """The fingerprints of `task`'s root-cause siblings (same `_verify_sibling_key`), itself excluded."""
    key = _verify_sibling_key(task)
    if key is None:
        return []
    return sorted(
        str(t["fingerprint"])
        for t in state["tasks"].values()
        if t.get("id") != task.get("id") and _verify_sibling_key(t) == key
    )


def _hold_verify_siblings(state: dict, ordered: list[dict]) -> list[dict]:
    """
    Verify tasks of one module that fail the same normalized predicate in different functions (same
    `_verify_sibling_key`) are likely one root cause: verify one of them first (QCBOR run-2: twenty such
    candidates released in parallel got four different verdicts). Per group of two or more tasks:
      - a member is terminal (a verdict, or blocked/skipped without one; a task superseded by a harness
        repair does not count): every ready member is released, and their briefs list the verified
        records (`workspace_overlay._verified_siblings_section`);
      - else a member is running: every ready member waits;
      - else the first ready member in `ordered` (already filtered by the verifier breaker's probe batch)
        is the representative and the others wait. Whatever the probe batch allows, one member of each
        group it allows is dispatched, so the two filters never stall together.
    Groups of one, and every other task, pass unchanged.
    """
    groups: dict[str, list[dict]] = defaultdict(list)
    for t in state["tasks"].values():
        key = _verify_sibling_key(t)
        if key is not None:
            groups[key].append(t)
    released: set[str] = set()
    held: set[str] = set()
    for key, members in groups.items():
        if len(members) < 2:
            released.add(key)
        elif any(m["state"] in TERMINAL and m.get("outcome") != "superseded_by_repair" for m in members):
            released.add(key)
        elif any(m["state"] in LIVE for m in members):
            held.add(key)
    out: list[dict] = []
    for task in ordered:
        key = _verify_sibling_key(task)
        if key is None or key in released:
            out.append(task)
        elif key not in held:
            held.add(key)  # the representative: its siblings wait for its verdict
            out.append(task)
    return out


def _ready(state: dict, mode: str = "ready_queue", ctx: Ctx | None = None) -> list[dict]:
    del mode
    view = _View(state, ctx=ctx)
    ready_tasks = [t for t in state["tasks"].values() if view.ready(t)]
    allowed_verify, probe_rank = _probe_allowed_verify_ids(state, ready_tasks, view.ctx)
    if allowed_verify is not None:
        ready_tasks = [t for t in ready_tasks if t["kind"] != "verify" or t["id"] in allowed_verify]
    if not probe_rank:
        return _hold_verify_siblings(state, sorted(ready_tasks, key=_priority_key))

    def _sort_key(task: dict) -> tuple:
        base = _priority_key(task)
        if task["kind"] == "verify" and task["id"] in probe_rank:
            return (*base[:-1], probe_rank[task["id"]], base[-1])
        return (*base[:-1], 0, base[-1])

    return _hold_verify_siblings(state, sorted(ready_tasks, key=_sort_key))
