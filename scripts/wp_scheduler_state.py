"""Shared state, constants, collaborators (DEPS), input loaders, and ledger unit helpers for wp_scheduler."""

import contextlib
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import acsl_ast  # noqa: E402
import checkpoint  # noqa: E402
import contract_negotiator  # noqa: E402
import ledger  # noqa: E402
import prover_candidates  # noqa: E402
import resources  # noqa: E402
import spec_kb  # noqa: E402
import workspace_overlay  # noqa: E402
from framac_common import (  # noqa: E402
    EVA_REPORT_MAX_BYTES,
    PROVER_WALL_BUDGET_S,
    ArtifactError,
    atomic_write_json,
    eva_alarm_in_file,
    is_safe_agent_id,
    load_json_optional,
    load_json_strict,
    repair_acsl_json_text,
    run_lock,
    utc_now,
)
from module_map import ModuleMap  # noqa: E402
from validate_artifacts import validate_agent_result  # noqa: E402


def _facade_attr(name: str, default: Any) -> Any:
    """Resolve an attribute through the wp_scheduler facade when loaded so monkeypatch.setattr(wp_scheduler, ...) works."""
    mod = sys.modules.get("wp_scheduler") or sys.modules.get("scripts.wp_scheduler")
    if mod is not None and hasattr(mod, name):
        return getattr(mod, name)
    return default


SCHEDULE = Path("state/wp_schedule.json")
LAST_PREPARED_BRIEFS = Path("state/last_prepared_briefs.json")
WP_QUEUE = Path("workspace/reports/wp_queue.json")
WP_BASELINE = Path("workspace/reports/wp_baseline.json")
DAG_PATH = Path("workspace/reports/callgraph_dag.json")
REQUESTS = Path("workspace/reports/strengthen_requests.json")
HARNESS_DIR = Path("workspace/harnesses")
EVA_DIR = Path("workspace/reports/eva")
REPLAY_DIR = Path("workspace/reports/replay")
SCRIPTS = "/opt/framac-pipeline/scripts"

SCHEMA_VERSION = 1
TERMINAL = frozenset({"done", "blocked", "skipped"})
LIVE = frozenset({"running", "merge_queued", "merging"})
AGENT_KINDS = frozenset({"verify", "arch", "prove", "breaker", "negotiate"})
PROVER_KINDS = frozenset({"prove", "negotiate"})
# Role passed to workspace_overlay.prepare_agent, and the role the returned result must carry.
ROLE_BY_KIND = {
    "verify": "verifier",
    "arch": "architect",
    "prove": "prover",
    "breaker": "breaker",
    "negotiate": "prover",
    "repair": "parent",
}
RESULT_ROLE = {
    "verify": "crash_verifier",
    "arch": "architect",
    "prove": "prover",
    "breaker": "breaker",
    "negotiate": "prover",
}
NO_TOUCH = ledger.NO_TOUCH

MAX_NEGOTIATIONS_PER_PAIR = 2  # negotiation rounds per (caller, callee) pair
# Dispatches of one callee's negotiation task: many callers can each ask for a stronger contract the callee cannot
# be proved to give, and every round costs an agent run for the same stall. Checked where requests join the task
# (`_emit_negotiations`), where a round would reopen for follow-ups (`_resolve_negotiation`) and before every dispatch
# (`cmd_next`), so no reopen path (follow-up, new request, requeue, retry) goes past it.
MAX_NEGOTIATION_ROUNDS_PER_CALLEE = 3
# The note prefix of a request no negotiate agent was ever handed: Tier 1 (`spec_kb`) reads it as a structural
# rejection and leaves the request out of "Known Dead Ends". A request closed after it was assigned gets
# NEGOTIATION_CLOSED_AFTER_DISPATCH instead (`_negotiation_request_note`).
NOT_DISPATCHED = spec_kb.STRUCTURAL_REJECTION_PREFIX
NEGOTIATION_CLOSED_AFTER_DISPATCH = "closed after dispatch"
# Seam evidence in a negotiate brief: each caller's unproven goals at the call site and the callee's previous prover run.
MAX_EVIDENCE_GOALS_PER_CALLER = 12
_SEAM_BUCKETS = frozenset({"step_c_caller_precondition", "step_c_contract_postcondition"})
MAX_MERGE_ATTEMPTS = 2  # a prover whose merge fails twice is blocked
PARENT_GUARD_ERROR = "parent guardrail returned status='guardrail_error'"
# How an agent whose own guardrail hung ends its task: the ones `requeue --guardrail-hung` reopens.
HUNG_ENDINGS = {
    "prove": (("blocked", "stalled_after_k_retries"), ("blocked", "blocked")),
    "negotiate": (("done", "rejected"),),
}
MAX_ANALYSIS_ERRORS = 2  # a WP analysis_error is retried once, then the units are blocked
# run_wp_function.py refuses to start WP below this: nothing ran, so the refusal says nothing about the proof.
MEMORY_REFUSAL = "insufficient_memory"
# The splice could not find the function: said of the locator, never of the agent's proof.
LOCATE_FAILURE = "could not locate definition of function"
# How a merge the frame check refused ends its task: the ones `requeue --frame-refused` looks at again.
FRAME_REFUSED_ENDINGS = {"prove": ("blocked", "merge_failed"), "negotiate": ("done", "rejected")}
WP_MIN_MEMORY_MB = resources.FRAMAC_KERNEL_RESERVE_MB + resources.WP_MEMLIMIT_MB
MAX_INVALID_RESULTS = 2  # a malformed result is re-run once with a fresh agent
MAX_PREPARE_ERRORS = 3
MAX_INGEST_ERRORS = 2  # a verifier result refused by ingest-verifier is re-run once
MERGE_BATCH_TRIGGER = 4  # queued results of one module that fire a merge
MERGE_MAX_WAIT_S = 300.0  # the oldest queued result never waits longer than this
HISTORY_LIMIT = 400
REOPENABLE_SKIPS = frozenset({"candidate", "no_open_units"})
DEFAULT_WALL_BUDGET_S = PROVER_WALL_BUDGET_S
DISPATCH_LOST_GRACE_S = 600  # 10 min with brief.md present and zero post-prepare agent activity
# Entries created inside agents/<id>/scratch/ by prepare_agent itself (not post-prepare agent activity).
_PREPARE_SCRATCH_ENTRIES = frozenset({"base", "work", "context", ".prover_budget.json"})
_INCOMPLETE_SUFFIX_RE = re.compile(r"\s*\[INCOMPLETE:.*\]\s*$", re.DOTALL)
_STARTS_WITH_ACSL_CLAUSE_RE = re.compile(
    r"^(?:/\*@|//@)?\s*(?:behavior\s+\w+\s*:\s*)?"
    r"(?:loop\s+(?:invariant|assigns|variant|allocates|frees)|"
    r"requires|ensures|assumes|assigns|allocates|frees|terminates|exits|breaks|continues|returns|decreases|invariant|variant)\b"
)
_EXCLUDED_CANDIDATE_STATUSES = frozenset({"quarantined_by_smoke", "superseded_by_repair"})
_EXCLUDED_CANDIDATE_KINDS = frozenset({"toolchain_startup_error"})
_VERIFIER_DECISIONS = frozenset({"confirmed", "needs_validation", "rejected"})


def _candidate_excluded_reason(cand: dict) -> str | None:
    """
    Return the exclusion reason when a candidate must never receive a `verify:*` task:
    startup errors (`toolchain_startup_error`, flat or nested under `property`/`failure`/`observations`),
    smoke-quarantined candidates (`quarantined_by_smoke`), or repair-superseded candidates (`superseded_by_repair`).
    """
    status = str(cand.get("status") or "").strip()
    if status in _EXCLUDED_CANDIDATE_STATUSES:
        return status
    if str(cand.get("kind") or "").strip() in _EXCLUDED_CANDIDATE_KINDS:
        return "toolchain_startup_error"
    prop = cand.get("property")
    if isinstance(prop, dict) and str(prop.get("kind") or "").strip() in _EXCLUDED_CANDIDATE_KINDS:
        return "toolchain_startup_error"
    failure = cand.get("failure")
    if isinstance(failure, dict) and str(failure.get("kind") or "").strip() in _EXCLUDED_CANDIDATE_KINDS:
        return "toolchain_startup_error"
    for obs in cand.get("observations") or []:
        if isinstance(obs, dict) and str(obs.get("kind") or "").strip() in _EXCLUDED_CANDIDATE_KINDS:
            return "toolchain_startup_error"
    return None


def _agent_wall_budget_s() -> int:
    env_wall = (os.environ.get("FRAMAC_PROVER_WALL_BUDGET_S") or "").strip()
    if env_wall.isdigit() and int(env_wall) > 0:
        return int(env_wall)
    meta = load_json_optional(Path("run-metadata.json"), {}) or {}
    profile = str(meta.get("profile") or "standard").strip().lower()
    return DEFAULT_WALL_BUDGET_S.get(profile, 900)


def _task_wall_budget_s(task: dict) -> int:
    raw = task.get("wall_budget_s")
    if isinstance(raw, (int, float)) and raw > 0:
        return int(raw)
    aid = task.get("agent_id")
    if aid and is_safe_agent_id(str(aid)):
        budget_data = load_json_optional(Path("agents") / str(aid) / "scratch" / ".prover_budget.json", None)
        if isinstance(budget_data, dict):
            val = budget_data.get("max_wall_clock_s")
            if isinstance(val, (int, float)) and val > 0:
                return int(val)
    return _agent_wall_budget_s()


def _agent_has_brief(agent_id: str | None) -> bool:
    return bool(
        agent_id and is_safe_agent_id(str(agent_id)) and (Path("agents") / str(agent_id) / "brief.md").is_file()
    )


def _agent_has_activity(agent_id: str | None, task: dict | None = None) -> bool:
    """
    True when an agent directory shows any post-prepare activity: files in `artifacts/`,
    entries in `scratch/` beyond what `prepare_agent` creates (`base`, `work`, `context`,
    `.prover_budget.json`), `.prover_budget.json` recording any WP invocation, or edits to
    the task's target source/header in `scratch/work/` relative to `scratch/base/`.
    """
    if not agent_id or not is_safe_agent_id(str(agent_id)):
        return False
    agent_root = Path("agents") / str(agent_id)
    artifacts_dir = agent_root / "artifacts"
    try:
        if artifacts_dir.is_dir() and any(artifacts_dir.iterdir()):
            return True
    except OSError:
        pass
    scratch = agent_root / "scratch"
    if not scratch.is_dir():
        return False
    try:
        for child in scratch.iterdir():
            if child.name not in _PREPARE_SCRATCH_ENTRIES:
                return True
    except OSError:
        pass
    budget_path = scratch / ".prover_budget.json"
    if budget_path.is_file() and not budget_path.is_symlink():
        budget_data = load_json_optional(budget_path, None)
        if isinstance(budget_data, dict) and (
            int(budget_data.get("wp_invocations") or 0) > 0 or budget_data.get("first_wp_at") is not None
        ):
            return True
    if isinstance(task, dict):
        for raw_rel in (task.get("file"), task.get("header")):
            rel = norm_path(str(raw_rel or ""))
            if not rel:
                continue
            work_file = scratch / "work" / rel
            base_file = scratch / "base" / rel
            try:
                if work_file.is_file() and base_file.is_file() and work_file.read_bytes() != base_file.read_bytes():
                    return True
            except OSError:
                continue
    return False


def _is_dispatch_lost(task: dict, now: float | None = None) -> bool:
    """
    True for a `running` agent task whose `agents/<id>/brief.md` exists, whose elapsed time
    since assignment (or `brief.md` mtime) is at least `DISPATCH_LOST_GRACE_S`, and whose
    scratch/artifacts show zero post-prepare agent activity.
    """
    if task.get("state") != "running" or task.get("kind") not in AGENT_KINDS:
        return False
    aid = task.get("agent_id")
    if not _agent_has_brief(aid):
        return False
    now_ts = DEPS.now() if now is None else now
    assigned = task.get("assigned_ts")
    if isinstance(assigned, (int, float)):
        since = float(assigned)
    else:
        try:
            since = (Path("agents") / str(aid) / "brief.md").stat().st_mtime
        except OSError:
            return False
    if (now_ts - since) < DISPATCH_LOST_GRACE_S:
        return False
    return not _agent_has_activity(aid, task)


def _waiting_result_entry(task: dict) -> dict | None:
    """If a running agent task already has a valid `agents/<id>/scratch/result.json` on disk, describe it (read-only)."""
    if task.get("state") != "running" or task.get("kind") not in AGENT_KINDS:
        return None
    aid = task.get("agent_id")
    if not aid or not is_safe_agent_id(str(aid)):
        return None
    aid_str = str(aid)
    result_path = Path("agents") / aid_str / "scratch" / "result.json"
    try:
        if result_path.is_symlink() or not result_path.is_file() or result_path.stat().st_size > 64 * 1024 * 1024:
            return None
        raw = result_path.read_text(encoding="utf-8")
        repaired, _ = repair_acsl_json_text(raw)
        res = json.loads(repaired)
    except OSError, UnicodeDecodeError, json.JSONDecodeError:
        return None
    if _validate_result_for_task(res, task, aid_str):
        return None
    return {
        "task": task["id"],
        "kind": task["kind"],
        "agent_id": aid_str,
        "result_file": result_path.as_posix(),
        "action": f"wp_scheduler.py step --complete {aid_str}",
    }


def _result_waiting_tasks(state: dict) -> list[dict]:
    waiting: list[dict] = []
    for _, t in sorted(state["tasks"].items()):
        entry = _waiting_result_entry(t)
        if entry is not None:
            waiting.append(entry)
    return waiting


def _over_budget_tasks(state: dict, now: float | None = None) -> list[dict]:
    now_ts = DEPS.now() if now is None else now
    over: list[dict] = []
    for _, t in sorted(state["tasks"].items()):
        if t["state"] != "running" or t["kind"] not in AGENT_KINDS:
            continue
        assigned = float(t.get("assigned_ts") or now_ts)
        budget_s = _task_wall_budget_s(t)
        age_s = round(now_ts - assigned, 1)
        waiting = _waiting_result_entry(t)
        lost = waiting is None and _is_dispatch_lost(t, now_ts)
        if age_s >= budget_s or lost:
            aid = t.get("agent_id")
            aid_str = str(aid or "")
            entry: dict[str, Any] = {
                "task": t["id"],
                "kind": t["kind"],
                "agent_id": aid,
                "age_s": age_s,
                "wall_budget_s": budget_s,
            }
            if waiting is not None:
                entry["result_waiting"] = True
                entry["reason"] = "valid result.json already waiting on disk"
                entry["action"] = waiting["action"]
            elif not _agent_has_brief(aid):
                entry["never_prepared"] = True
                entry["reason"] = "never prepared (missing brief.md)"
                entry["action"] = f"wp_scheduler.py requeue --agent-id {aid_str}"
            elif lost:
                brief_rel = t.get("brief_file") or f"agents/{aid_str}/brief.md"
                entry["dispatch_lost"] = True
                entry["brief_file"] = brief_rel
                entry["reason"] = (
                    f"no agent activity after {age_s}s (grace {DISPATCH_LOST_GRACE_S}s; "
                    "brief prepared but never spawned?)"
                )
                entry["action"] = f"spawn {brief_rel} or run wp_scheduler.py requeue --agent-id {aid_str}"
            else:
                entry["action"] = (
                    "FINALIZE NOW: inject 'FINALIZE NOW — write agents/<agent-id>/scratch/result.json immediately' "
                    "or run wp_scheduler.py requeue --agent-id " + aid_str
                )
            over.append(entry)
    return over


BRIEF_RENDER_KEYS: tuple[str, ...] = (
    "agent_id",
    "module_name",
    "harness_module_name",
    "header_file",
    "c_file",
    "function_name",
    "wave_index",
    "scratch_module_sources",
    "module_sources",
    "cppflags",
    "scratch_cppflags",
    "ldflags",
    "security_properties_json",
    "untrusted_entry_functions_json",
    "coverage_ids_json",
    "unknown_obligations_json",
    "reachability",
    "max_retries",
    "unproven_goals_json",
    "candidate_fingerprint",
    "candidate_short",
    "candidate_json",
    "target_dir",
    "run_dir",
    "references_dir",
    "pipeline_dir",
    "header_functions_args",
)


def placeholder_re(keys: Iterable[str] | None = None) -> re.Pattern[str]:
    """Derive prompt placeholder regex dynamically from the render keys."""
    render_keys: Iterable[str] = (
        keys if keys is not None else getattr(workspace_overlay, "BRIEF_RENDER_KEYS", BRIEF_RENDER_KEYS)
    )
    escaped = "|".join(re.escape(k) for k in sorted(render_keys))
    return re.compile(rf"\{{({escaped})\}}")


_PLACEHOLDER_RE = placeholder_re()
_SCRATCH_PREFIX_RE = re.compile(r"^(?:.*/)?agents/[A-Za-z0-9_-]+/scratch/(?:work|base)/")
_WORK_PREFIX_RE = re.compile(r"^(?:.*/)?workspace/(?:work|baseline)/")
_TOLERATED = (ledger.LedgerError, ArtifactError, KeyError, OSError, ValueError)


class SchedulerError(RuntimeError):
    """A scheduler command was used inconsistently (unknown agent id, bad arguments, foreign state file)."""


# ---------------------------------------------------------------------------
# Collaborators (replaced by fakes in tests)
# ---------------------------------------------------------------------------


def _save_shard(shard_id: str, report: Path) -> dict:
    """Phase-3 checkpoint shard; checkpoint.py prints its own JSON, which must not mix with ours."""
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            checkpoint.cmd_save_shard(Path("state"), 3, shard_id, report)
    except RuntimeError as exc:  # state/progress.json missing (checkpoint init never ran) or unreadable
        return {"saved": False, "shard": shard_id, "reason": str(exc)}
    return {"saved": True, "shard": shard_id}


RECHECK_NO_GUARDRAIL = (
    "a contract re-check runs WP only: the guardrail of the function's own merge is not repeated for a callee's "
    "changed contract"
)


def _default_recheck(run_dir: Path, agent_id: str, file: str, function: str, module: str | None) -> dict:
    """
    Re-run the parent WP check of one already-merged function on the current workspace/work/ tree
    (its callee contracts changed). Holds the `merge` lock so no merge splices files underneath it.
    """
    # A link unit's flags: the union over its harnesses' sidecars (workspace_overlay.merged_sidecar).
    mm = workspace_overlay.module_map_for(run_dir / "workspace")
    side = workspace_overlay.merged_sidecar(mm, module) if module else {}
    cppflags = side.get("cppflags") or "-I."
    report = run_dir / "agents" / agent_id / "scratch" / "parent_wp" / f"{function}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    extra_sources = None
    if module:
        params_file = run_dir / "workspace" / "build" / "params.json"
        if not params_file.is_file():
            params_file = run_dir / "build" / "params.json"
        if params_file.is_file():
            try:
                pdata = json.loads(params_file.read_text(encoding="utf-8"))
                extra_sources = workspace_overlay.module_param(pdata.get("modules", {}), mm, module, "wp_extra_sources")
            except Exception:
                pass
    kwargs: dict[str, Any] = {}
    if workspace_overlay._supports_kwarg(workspace_overlay._run_parent_reverify, "guardrail_note"):
        # A re-check proves the caller again against a changed callee contract, with WP only (`sources=None`).
        # Its report says so, instead of looking like a proof whose guardrail was never asked for.
        kwargs["guardrail_note"] = workspace_overlay.guardrail_not_run(RECHECK_NO_GUARDRAIL)
    with run_lock("merge", run_dir):
        ok, reason = workspace_overlay._run_parent_reverify(
            run_dir=run_dir,
            agent_id=agent_id,
            role="prover",
            overlay_dir=run_dir / "workspace",
            c_file=file,
            function=function,
            module=module,
            sources=None,
            cppflags=cppflags,
            wp_extra_sources=extra_sources,
            **kwargs,
        )
    return {"ok": ok, "reason": reason, "report": report.relative_to(run_dir).as_posix() if report.is_file() else None}


class Deps:
    """Everything the scheduler calls outside itself; tests replace attributes with fakes."""

    def __init__(self) -> None:
        self.prepare_agent: Callable[..., dict] = workspace_overlay.prepare_agent
        self.merge_agent_batch: Callable[..., dict] = workspace_overlay.merge_agent_batch
        self.merge_agent_overlay: Callable[..., dict] = workspace_overlay.merge_agent_overlay
        self.recheck_function: Callable[..., dict] = _default_recheck
        self.splice_refusal: Callable[[dict, str], str | None] = lambda task, aid: _splice_refusal(task, aid)
        self.recommend: Callable[..., dict] = resources.recommend
        self.enforced_memory_mb: Callable[[], int | None] = resources.enforced_memory_mb
        self.transition: Callable[..., dict] = ledger.cmd_transition
        self.transition_many: Callable[[list[dict]], list[dict]] = ledger.cmd_transition_many
        self.clear_memory_refused_evidence: Callable[[Iterable[str] | None], dict] = (
            ledger.clear_memory_refused_evidence
        )
        self.ingest_wp: Callable[..., dict] = ledger.cmd_ingest_wp
        self.audit_hypotheses: Callable[..., dict] = ledger.cmd_audit_hypotheses
        self.ingest_agent_hypothesis: Callable[..., dict] = ledger.cmd_ingest_agent_hypothesis
        self.record_boundary_assumptions: Callable[..., dict] = ledger.cmd_record_boundary_assumptions
        self.ingest_verifier: Callable[..., dict] = ledger.cmd_ingest_verifier
        self.resolve_request: Callable[..., dict] = contract_negotiator.cmd_resolve
        self.file_request: Callable[..., dict] = contract_negotiator.cmd_request
        self.save_shard: Callable[[str, Path], dict] = _save_shard
        self.restore_best: Callable[[Path], dict | None] = prover_candidates.restore_best
        self.mine_kb: Callable[[Path], dict] = spec_kb.mine_after_complete
        self.now: Callable[[], float] = time.time
        self.run_cmd: Callable[..., Any] = subprocess.run


DEPS = Deps()


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def norm_path(value: str | None) -> str:
    """Repository-relative, forward-slash form of a source path seen from any pipeline view."""
    text = (value or "").replace("\\", "/").strip()
    text = _SCRATCH_PREFIX_RE.sub("", text)
    text = _WORK_PREFIX_RE.sub("", text)
    for prefix in ("/framac-run/", "/target/"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    while text.startswith("./"):
        text = text[2:]
    return re.sub(r"/+", "/", text).strip("/")


def _short_hash(text: str, n: int = 6) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:n]


def _slugify(text: str, limit: int = 40) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", (text or "").lower()).strip("_")[:limit] or "task"


def _fp_slug(fingerprint: str) -> str:
    """File name stem of a candidate's replay report: workspace/reports/replay/<slug>.json."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", fingerprint).strip("_")


def _try(errors: list, label: str, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run one bookkeeping step; a refusal is recorded instead of aborting the whole command."""
    try:
        return fn(*args, **kwargs)
    except _TOLERATED as exc:
        errors.append(f"{label}: {exc}")
        return None


def _load_report(path: Path | str | None) -> dict | None:
    if not path:
        return None
    try:
        data = load_json_optional(Path(path), None)
    except ArtifactError:
        return None
    return data if isinstance(data, dict) else None


def _deps(task: dict) -> list[str]:
    return list(task.get("deps") or []) + list(task.get("extra_deps") or [])


def _key(task: dict) -> str:
    return f"{task.get('file')}#{task.get('function')}"


def scheduler_mode() -> str:
    return "ready_queue"


def _tarjan(nodes: Iterable[str], succ: dict[str, list[str]]) -> list[list[str]]:
    """
    Strongly connected components, iteratively (deep call chains must not hit the recursion
    limit). A component is emitted only after every component reachable from it.
    """
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    comps: list[list[str]] = []
    counter = 0
    for root in nodes:
        if root in index:
            continue
        index[root] = low[root] = counter
        counter += 1
        stack.append(root)
        on_stack.add(root)
        work = [(root, iter(succ.get(root, ())))]
        while work:
            node, it = work[-1]
            descended = False
            for nxt in it:
                if nxt not in index:
                    index[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(succ.get(nxt, ()))))
                    descended = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index[nxt])
            if descended:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                comp = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    comp.append(member)
                    if member == node:
                        break
                comps.append(sorted(comp))
    return comps


# ---------------------------------------------------------------------------
# State file
# ---------------------------------------------------------------------------


def _empty_state() -> dict:
    now = utc_now()
    return {
        "schema_version": SCHEMA_VERSION,
        "created_at": now,
        "updated_at": now,
        "tasks": {},
        "agents": {},
        "rechecks": {},
        "negotiation_counts": {},
        "gates": {},
        "history": [],
    }


def load_schedule() -> dict:
    data = load_json_optional(SCHEDULE, None)
    if data is None:
        return _empty_state()
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), dict):
        raise SchedulerError(f"{SCHEDULE} is not a scheduler state file")
    state = _empty_state()
    state.update(data)
    return state


def save_schedule(state: dict) -> None:
    state["updated_at"] = utc_now()
    atomic_write_json(SCHEDULE, state)


def _event(state: dict, event: str, task_id: str | None = None, **detail: Any) -> None:
    entry: dict[str, Any] = {"at": utc_now(), "event": event}
    if task_id:
        entry["task"] = task_id
    entry.update({k: v for k, v in detail.items() if v is not None})
    history = state.setdefault("history", [])
    history.append(entry)
    if len(history) > HISTORY_LIMIT:
        del history[: len(history) - HISTORY_LIMIT]


def _make_slug(state: dict, kind: str, text: str, tid: str) -> str:
    """Agent-id stem: readable, unique per kind (same-named statics get a short hash)."""
    base = _slugify(text)
    taken = {t.get("slug") for t in state["tasks"].values() if t["kind"] == kind}
    if base not in taken:
        return base
    slug = f"{base[:33]}_{_short_hash(tid)}"
    n = 2
    while slug in taken:
        slug = f"{base[:30]}_{_short_hash(tid)}_{n}"
        n += 1
    return slug


def _new_task(state: dict, tid: str, kind: str, slug_text: str, **fields: Any) -> dict:
    task: dict[str, Any] = {
        "id": tid,
        "kind": kind,
        "state": "pending",
        "outcome": None,
        "module": fields.pop("module", None) or "unknown",
        "deps": [],
        "extra_deps": [],
        "height": 0,
        "eva_unknowns": 0,
        "wave": 0,
        "scc": None,
        "dispatches": 0,
        "agent_id": None,
        "agents": [],
        "created_at": utc_now(),
        "assigned_at": None,
        "assigned_ts": None,
        "completed_at": None,
        "last_reason": None,
    }
    task.update(fields)
    task["slug"] = _make_slug(state, kind, slug_text, tid)
    state["tasks"][tid] = task
    _event(state, "created", tid)
    return task


def _finish(state: dict, task: dict, new_state: str, outcome: str, reason: str | None = None) -> None:
    task["state"] = new_state
    task["outcome"] = outcome
    task["completed_at"] = utc_now()
    if reason:
        task["last_reason"] = str(reason)[:500]
    _event(state, f"{new_state}:{outcome}", task["id"], agent_id=task.get("agent_id"))


def _reopen(state: dict, task: dict, reason: str) -> None:
    """Back to pending; the next dispatch gets a fresh agent id (<kind>-<slug>-<n>)."""
    task.update(
        state="pending",
        outcome=None,
        agent_id=None,
        assigned_at=None,
        assigned_ts=None,
        completed_at=None,
        last_reason=str(reason)[:500],
    )
    task["reopened"] = int(task.get("reopened") or 0) + 1
    task.pop("merge", None)
    _event(state, "reopened", task["id"], reason=str(reason)[:200])


def _assign_agent(state: dict, task: dict) -> str:
    base = f"{task['kind']}-{task['slug']}"
    attempt = int(task.get("dispatches") or 0) + 1
    seq = attempt
    while True:
        aid = base if seq == 1 else f"{base}-{seq}"
        # Never reuse an id (or the agents/<id>/ directory of an earlier run): its scratch/result.json
        # would be read as this agent's answer.
        if aid not in state["agents"] and not (Path("agents") / aid).exists():
            break
        seq += 1
    now_iso = utc_now()
    now_ts = DEPS.now()
    task.update(
        dispatches=attempt,
        agent_id=aid,
        state="running",
        assigned_at=now_iso,
        assigned_ts=now_ts,
        dispatched_at=now_iso,
        wall_budget_s=_agent_wall_budget_s(),
    )
    task.pop("requeued_from", None)
    task.pop("dispatch_refunded", None)
    task.setdefault("agents", []).append(aid)
    if task["kind"] == "negotiate":
        # The agents each request was handed to: a request closed later is no longer "not dispatched".
        handed = task.setdefault("request_agents", {})
        for rid in task.get("requests") or []:
            handed.setdefault(str(rid), []).append(aid)
    state["agents"][aid] = task["id"]
    _event(state, "assigned", task["id"], agent_id=aid)
    return aid


def _assign_parent(state: dict, task: dict) -> None:
    task.update(state="running", agent_id="parent", assigned_at=utc_now(), assigned_ts=DEPS.now())
    task["dispatches"] = int(task.get("dispatches") or 0) + 1
    _event(state, "assigned", task["id"], agent_id="parent")


# ---------------------------------------------------------------------------
# Inputs: call graph, ledger, candidates, harness sidecars, Eva reports
# ---------------------------------------------------------------------------


class Ctx:
    """The read-only inputs of one scheduling decision, loaded once per command."""

    def __init__(self) -> None:
        dag = load_json_optional(DAG_PATH, {})
        self.dag: dict = dag if isinstance(dag, dict) else {}
        meta = load_json_optional(Path("run-metadata.json"), {}) or {}
        self.profile: str = (
            str(meta.get("profile") or "standard").strip().lower() if isinstance(meta, dict) else "standard"
        )
        self.units, self.candidates = ledger.load_state()
        self.modules: dict[str, dict] = {
            str(k): v for k, v in (self.dag.get("modules") or {}).items() if isinstance(v, dict)
        }
        self.sidecars = self._load_sidecars()
        # Link units (step I5b): a DAG module's harnesses may be sub-modules with their own sidecars.
        self.mm = ModuleMap(self.dag, self.sidecars)
        self.eva_unknowns, self._eva_items_by_fn, self._eva_by_report = self._load_eva()

        # DAG function records, by (file, name) and by bare name. `functions` is keyed by the bare name,
        # or by `file#name` when several functions share the name (build_callgraph_dag): both key forms
        # land under the record's own file and name.
        self.dag_by_key: dict[tuple[str, str], dict] = {}
        self.dag_by_name: dict[str, list[dict]] = defaultdict(list)
        for key, rec in sorted((self.dag.get("functions") or {}).items()):
            if not isinstance(rec, dict):
                continue
            name = str(rec.get("name") or str(key).rsplit("#", 1)[-1])
            file = norm_path(rec.get("file") or (str(key).rsplit("#", 1)[0] if "#" in str(key) else ""))
            self.dag_by_key[(file, name)] = rec
            self.dag_by_name[name].append(rec)

        self.module_files: dict[str, set[str]] = defaultdict(set)
        self.file_module: dict[str, str] = {}
        self.unit_tier: dict[str, str] = {}
        self.units_by_fn: dict[tuple[str, str], list[dict]] = defaultdict(list)
        for mod, rec in sorted(self.modules.items()):
            for f in rec.get("files") or []:
                nf = norm_path(f)
                self.module_files[mod].add(nf)
                self.file_module.setdefault(nf, mod)
        for (file, _name), rec in sorted(self.dag_by_key.items()):
            raw_mod = rec.get("module")
            if raw_mod and file:
                self.module_files[str(raw_mod)].add(file)
                self.file_module.setdefault(file, str(raw_mod))
        for cid in sorted(self.units):
            u = self.units[cid]
            nf = norm_path(u["file"])
            self.units_by_fn[(nf, u["function"])].append(u)
            raw_mod = u.get("module")
            if raw_mod:
                mod_str = str(raw_mod)
                self.module_files[mod_str].add(nf)
                self.file_module.setdefault(nf, mod_str)
                if u.get("tier"):
                    self.unit_tier.setdefault(mod_str, str(u["tier"]))

        # Every definition of a name: {name: {file: module}}, from the ledger and the DAG. The DAG keeps
        # one record per definition (`file#name` keys when a name collides) and lists each colliding
        # name's files in `name_collisions`, which also places a definition no record or unit covers.
        self.defs: dict[str, dict[str, str]] = defaultdict(dict)
        for (file, fn), fn_units in sorted(self.units_by_fn.items()):
            self.defs[fn].setdefault(file, fn_units[0].get("module") or self.file_module.get(file, ""))
        for (file, name), rec in sorted(self.dag_by_key.items()):
            if file:
                self.defs[name].setdefault(file, str(rec.get("module") or self.file_module.get(file, "")))
        for col in self.dag.get("name_collisions") or []:
            if isinstance(col, dict) and col.get("function"):
                for f in col.get("files") or []:
                    nf = norm_path(f)
                    self.defs[str(col["function"])].setdefault(nf, self.file_module.get(nf, ""))

        # Files compiled by each module's fuzz/Eva slice (DAG required_sources, the sidecar's sources).
        all_modules = set(self.modules) | set(self.module_files) | set(self.sidecars)
        all_modules |= {str(c.get("module")) for c in self.candidates.values() if c.get("module")}
        self.slice_files: dict[str, set[str]] = {}
        for mod in sorted(all_modules):
            files = set(self.module_files.get(mod, set()))
            files |= {norm_path(f) for f in (self.modules.get(mod) or {}).get("required_sources") or []}
            # A unit's slice: the sources of every harness of the unit.
            for src in self.sidecar(mod).get("sources") or []:
                nf = norm_path(str(src))
                if nf and not nf.startswith("workspace/") and not Path(nf).name.startswith("harness_"):
                    files.add(nf)
            self.slice_files[mod] = files

    @staticmethod
    def _load_sidecars() -> dict[str, dict]:
        out: dict[str, dict] = {}
        if HARNESS_DIR.is_dir():
            for path in sorted(HARNESS_DIR.glob("harness_*.json")):
                try:
                    data = _facade_attr("load_json_strict", load_json_strict)(path)
                except ArtifactError:
                    continue
                if isinstance(data, dict):
                    out[str(data.get("module") or path.stem[len("harness_") :])] = data
        return out

    @staticmethod
    def _load_eva() -> tuple[dict[str, int], dict[str, list[Any]], dict[str, dict[str, list[Any]]]]:
        counts: dict[str, int] = {}
        items_by_fn: dict[str, list[Any]] = defaultdict(list)
        by_report: dict[str, dict[str, list[Any]]] = {}
        if EVA_DIR.is_dir():
            for path in sorted(EVA_DIR.glob("*.json")):
                try:
                    data = _facade_attr("load_json_strict", load_json_strict)(path, max_bytes=EVA_REPORT_MAX_BYTES)
                except ArtifactError:
                    continue
                by_fn = data.get("unknown_obligations_by_function") if isinstance(data, dict) else None
                if isinstance(by_fn, dict):
                    report_map: dict[str, list[Any]] = {}
                    for fn, items in by_fn.items():
                        n = len(items) if isinstance(items, list) else int(bool(items))
                        counts[fn] = max(counts.get(fn, 0), n)
                        items_by_fn[fn].append(items)
                        if isinstance(items, list):
                            report_map[str(fn)] = items
                    by_report[path.stem] = report_map
                    raw_mod = data.get("module") if isinstance(data, dict) else None
                    if isinstance(raw_mod, str) and raw_mod and raw_mod not in by_report:
                        by_report[raw_mod] = report_map
        return counts, dict(items_by_fn), by_report

    def eva_unknown_obligations(self, module: str | None, file: str | None, fn: str | None) -> list[dict]:
        """
        Pre-extract the function-scoped Eva unknown obligations that `workspace_overlay.prepare_agent`
        embeds into a prover/breaker/negotiate brief so worker threads do not re-parse large Eva JSONs.
        """
        if not fn:
            return []
        norm_c_file = norm_path(file) if file else None
        mod = module if module and module != "unknown" else None
        harness_names = self.harness_modules(mod) if mod else []
        raw_names: list[str] = [*([mod] if mod else []), *harness_names]
        names: list[str] = list(dict.fromkeys(raw_names))
        out: list[dict] = []
        for name in names:
            raw_unknowns = (self._eva_by_report.get(name) or {}).get(fn, [])
            if not isinstance(raw_unknowns, list):
                continue
            rows = [
                a
                for a in raw_unknowns
                if isinstance(a, dict) and (not norm_c_file or eva_alarm_in_file(a, norm_c_file))
            ]
            seen = list(out)
            out += [a for a in rows if a not in seen]
        return out

    def eva_unknown_count(self, file: str | None, fn: str) -> int:
        if not fn:
            return 0
        if not file:
            return self.eva_unknowns.get(fn, 0)
        slices = self._eva_items_by_fn.get(fn)
        if not slices:
            return self.eva_unknowns.get(fn, 0)
        best = 0
        for items in slices:
            if isinstance(items, list):
                n = sum(1 for a in items if not (isinstance(a, dict) and a.get("file")) or eva_alarm_in_file(a, file))
            else:
                n = int(bool(items))
            best = max(best, n)
        return best

    def tier(self, mod: str) -> str:
        return str((self.modules.get(mod) or {}).get("tier") or self.unit_tier.get(mod) or "")

    def inert(self, mod: str) -> bool:
        """
        Tier-3 modules, and modules with neither fuzz nor Eva, run no slice of their own: their gate
        work counts as done. A sub-module answers from its own record (its path module's or its
        split cluster's, scripts/module_map.py), else from its unit's.
        """
        if self.mm.is_submodule(mod):
            rec = self.mm.submodule_record(mod) or self.mm.unit_record(mod)
            tier = self.mm.tier_of(mod) or ""
        else:
            rec = self.modules.get(mod) or {}
            tier = self.tier(mod)
        if tier.startswith("Tier 3"):
            return True
        return rec.get("run_eacsl_fuzz") is False and rec.get("run_eva") is False

    def harness_modules(self, mod: str) -> list[str]:
        """The harness modules (sidecars) standing for `mod`: a unit's harnesses, or `mod` itself."""
        return workspace_overlay.harness_modules_of(self.mm, mod)

    def sidecar(self, mod: str) -> dict:
        """`mod`'s sidecar; for a link unit, its harnesses' merged (sources and flags: their union)."""
        return workspace_overlay.merged_sidecar(self.mm, mod)

    def harness_module(self, mod: str | None, file: str | None = None, fn: str | None = None) -> str | None:
        """The harness to build, repair or replay for `mod` (for a unit: the one answering for `fn`)."""
        return workspace_overlay.harness_module_for_function(self.mm, mod, file, fn)

    def headers(self, mod: str) -> list[tuple[str, str]]:
        """
        (harness module, header) for each distinct `header` among `mod`'s harness sidecars, in
        harness order: each one gets its own architect (defect 13). The DAG carries no header.
        """
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for harness in self.harness_modules(mod):
            value = (self.sidecars.get(harness) or {}).get("header")
            if not value:
                continue
            header = norm_path(str(value))
            if header and header not in seen:
                seen.add(header)
                out.append((harness, header))
        return out

    def header(self, mod: str) -> str | None:
        """`mod`'s first header (see `headers`)."""
        found = self.headers(mod)
        return found[0][1] if found else None

    def harness_scope(self, harness: str) -> set[tuple[str, str]] | None:
        """(file, function) a sub-module harness answers for; None for a whole unit (module_map scope)."""
        cache: dict[str, set[tuple[str, str]] | None] = self.__dict__.setdefault("_harness_scopes", {})
        if harness not in cache:
            scope = workspace_overlay.scope_keys(self.mm, harness)
            cache[harness] = None if scope is None else {(norm_path(f), fn) for f, fn in scope}
        return cache[harness]

    def contributors(self, mod: str) -> list[str]:
        """Modules whose fuzz/Eva slice compiles one of `mod`'s files (their candidates gate `mod`)."""
        files = self.module_files.get(mod, set())
        # A unit's own harnesses (sub-modules) always contribute: their candidates are its functions'.
        out = {mod, *self.harness_modules(mod)}
        for other, slice_files in self.slice_files.items():
            if other != mod and not self.inert(other) and slice_files & files:
                out.add(other)
        return sorted(out)

    def callees(self, file: str, fn: str) -> list[str]:
        rec = self.dag_by_key.get((file, fn))
        if rec is None:
            # A function with no DAG record of its own (a ledger unit from an older DAG, or a path
            # spelled differently): over-approximate with the first record of that name.
            recs = self.dag_by_name.get(fn) or []
            rec = recs[0] if recs else {}
        return sorted({str(c) for c in rec.get("internal_callees") or [] if c})

    def _fn_dag_rec(self, file: str, fn: str) -> dict:
        rec = self.dag_by_key.get((file, fn))
        if rec is None:
            recs = self.dag_by_name.get(fn) or []
            rec = recs[0] if recs else {}
        return rec if isinstance(rec, dict) else {}

    def verifiability(self, file: str, fn: str) -> str:
        rec = self._fn_dag_rec(file, fn)
        if rec.get("verifiability"):
            return str(rec["verifiability"])
        for u in self.fn_units(file, fn):
            bk = u.get("bookkeeping") or {}
            if bk.get("verifiability"):
                return str(bk["verifiability"])
        return "core_provable"

    def wp_blockers(self, file: str, fn: str) -> list[str]:
        rec = self._fn_dag_rec(file, fn)
        if rec.get("wp_blockers"):
            return [str(b) for b in rec["wp_blockers"] if b]
        for u in self.fn_units(file, fn):
            bk = u.get("bookkeeping") or {}
            if bk.get("wp_blockers"):
                return [str(b) for b in bk["wp_blockers"] if b]
        return []

    def resolve(self, callee: str, caller_file: str) -> list[tuple[str, str, str]]:
        """(file, name, module) definitions a call may reach. A definition in the caller's own file wins
        (a static there shadows every other); an ambiguous name reaches every same-named function."""
        if "#" in callee:
            cfile, name = callee.rsplit("#", 1)
            cfile = norm_path(cfile)
            return [(cfile, name, (self.defs.get(name) or {}).get(cfile) or self.file_module.get(cfile, ""))]
        defs = self.defs.get(callee) or {}
        if caller_file in defs:
            return [(caller_file, callee, defs[caller_file])]
        return [(f, callee, m) for f, m in sorted(defs.items())]

    def fn_units(self, file: str, fn: str) -> list[dict]:
        return [u for u in self.units_by_fn.get((file, fn), []) if u["status"] not in NO_TOUCH]

    def key_module(self, key: str) -> str:
        file, name = key.rsplit("#", 1)
        return (self.defs.get(name) or {}).get(file) or self.file_module.get(file, "")

    def quick_entry_chain(self, planned: list[tuple[str, str]]) -> set[tuple[str, str]]:
        """
        Under `--profile quick`, WP restricts prove tasks to Tier 1A entry functions and their
        transitive callees (docs/guides/v2-design.md Section 9). If no Tier 1A function exists in the
        run, all `planned` functions remain eligible so `quick` is never vacuous.
        """
        all_fns = set(self.units_by_fn) | set(self.dag_by_key)
        seeds: list[tuple[str, str]] = []
        for file, fn in sorted(all_fns):
            fn_units = self.fn_units(file, fn)
            mod = next((u["module"] for u in fn_units if u.get("module")), None) or self.file_module.get(file, "")
            tier = next((str(u["tier"]) for u in fn_units if u.get("tier")), "") or self.tier(str(mod))
            if tier.startswith("Tier 1A"):
                seeds.append((file, fn))
        if not seeds:
            return set(planned)
        reachable: set[tuple[str, str]] = set(seeds)
        queue = list(seeds)
        while queue:
            cur_file, cur_fn = queue.pop()
            for callee in self.callees(cur_file, cur_fn):
                for cfile, cname, _cmod in self.resolve(callee, cur_file):
                    pair = (cfile, cname)
                    if pair not in reachable:
                        reachable.add(pair)
                        queue.append(pair)
        return set(planned) & reachable


def _open_units(task: dict, fn_units: list[dict]) -> list[dict]:
    """Units a dispatch would claim: planned ones, plus blocked ones this task worked on before."""
    mine = set(task.get("units") or [])
    return [u for u in fn_units if u["status"] == "planned" or (u["status"] == "blocked" and u["coverage_id"] in mine)]


# ---------------------------------------------------------------------------
# Ledger unit handling (always under the ledger lock)
# ---------------------------------------------------------------------------


def _unit_ids(task: dict, units: dict[str, dict]) -> list[str]:
    ids = set(task.get("units") or [])
    for cid, u in units.items():
        if u["function"] == task.get("function") and norm_path(u["file"]) == task.get("file"):
            ids.add(cid)
    return sorted(cid for cid in ids if cid in units)


def _can_batch_transitions() -> bool:
    return DEPS.transition is ledger.cmd_transition and callable(DEPS.transition_many)


def _batch_or_individual_transitions(
    specs: list[dict],
    *,
    errors: list | None = None,
    tag: str = "transition",
) -> list[str]:
    """
    Attempt DEPS.transition_many(specs) first; on failure, fall back to individual
    DEPS.transition calls. Returns the IDs of successfully transitioned units.
    """
    if not specs:
        return []
    if _can_batch_transitions():
        try:
            DEPS.transition_many(specs)
            return [s["id"] for s in specs]
        except (ledger.LedgerError, Exception) as exc:
            if errors is not None:
                errors.append(f"{tag} batch failed, falling back to individual: {exc}")
    succeeded: list[str] = []
    for s in specs:
        cid = s["id"]
        try:
            DEPS.transition(
                cid,
                s["status"],
                s.get("agent_id"),
                s.get("reason"),
                expected=s.get("expected"),
            )
            succeeded.append(cid)
        except (ledger.LedgerError, Exception) as exc:
            if errors is not None:
                errors.append(f"{tag} {cid}: {exc}")
    return succeeded


def _release_units(task: dict) -> list[str]:
    """in_progress units held by this task's agents go back to planned (compare-and-set)."""
    if task["kind"] != "prove":
        return []
    units, _ = ledger.load_state()
    mine = set(task.get("agents") or [])
    cids = [
        cid
        for cid in _unit_ids(task, units)
        if units[cid]["status"] == "in_progress" and units[cid].get("agent_id") in mine
    ]
    specs = [
        {"id": cid, "status": "planned", "agent_id": None, "reason": None, "expected": ["in_progress"]} for cid in cids
    ]
    return _batch_or_individual_transitions(specs)


def _park_units(task: dict, agent_id: str, reason: str) -> dict:
    """
    A terminal prove outcome: units this task still holds (in_progress, or planned ones it owns)
    become blocked with the reason. A unit without any evidence cannot be blocked (state table), so it
    returns to planned instead. No unit is ever left in_progress.
    """
    out: dict[str, list[str]] = {"blocked": [], "planned": [], "errors": []}
    if task["kind"] != "prove":
        return out
    units, _ = ledger.load_state()
    mine = set(task.get("agents") or []) | {agent_id}
    owned = set(task.get("units") or [])
    eligible: list[tuple[str, dict, str]] = []
    for cid in _unit_ids(task, units):
        u = units[cid]
        status = u["status"]
        if (status == "in_progress" and u.get("agent_id") in mine) or (status == "planned" and cid in owned):
            eligible.append((cid, u, status))
    if not eligible:
        return out
    has_reason = bool((reason or "").strip())
    if _can_batch_transitions():
        batch_items: list[dict] = []
        planned_blocked: list[str] = []
        planned_planned: list[str] = []
        for cid, u, status in eligible:
            if u.get("evidence") and has_reason:
                batch_items.append(
                    {"id": cid, "status": "blocked", "agent_id": None, "reason": reason, "expected": [status]}
                )
                planned_blocked.append(cid)
            elif status == "planned":
                planned_planned.append(cid)
            else:
                batch_items.append(
                    {"id": cid, "status": "planned", "agent_id": None, "reason": None, "expected": ["in_progress"]}
                )
                planned_planned.append(cid)
        try:
            if batch_items:
                DEPS.transition_many(batch_items)
            out["blocked"].extend(planned_blocked)
            out["planned"].extend(planned_planned)
            return out
        except ledger.LedgerError:
            pass
    for cid, _u, status in eligible:
        try:
            DEPS.transition(cid, "blocked", None, reason, expected=[status])
            out["blocked"].append(cid)
        except ledger.LedgerError:
            if status == "planned":
                out["planned"].append(cid)
                continue
            try:
                DEPS.transition(cid, "planned", None, None, expected=["in_progress"])
                out["planned"].append(cid)
            except ledger.LedgerError as exc:
                out["errors"].append(f"{cid}: {exc}")
    return out


def _block_covered_units(task: dict, reason: str) -> list[str]:
    """A failed contract re-check: the function's covered units are no longer credited."""
    units, _ = ledger.load_state()
    cids = [cid for cid in _unit_ids(task, units) if units[cid]["status"] == "covered"]
    specs = [
        {"id": cid, "status": "blocked", "agent_id": None, "reason": reason, "expected": ["covered"]} for cid in cids
    ]
    return _batch_or_individual_transitions(specs)


def _restore_unit(cid: str, previous: str, unresolved: list[str]) -> None:
    if previous == "blocked":
        DEPS.transition(
            cid, "blocked", None, "; ".join(unresolved) or "restored after a refused claim", expected=["in_progress"]
        )
    else:
        DEPS.transition(cid, "planned", None, None, expected=["in_progress"])


def _prove_dispatch_check(task: dict, fn_units: list[dict]) -> str | None:
    if any(u["status"] == "candidate" for u in fn_units):
        return "candidate"
    if not _open_units(task, fn_units):
        return "no_open_units"
    return None


def _claim_units(state: dict, task: dict) -> str | None:
    """
    Move the prove task's open units to in_progress with a compare-and-set. A unit that became a
    candidate in the meantime is never overwritten: the task is skipped instead. Returns the refusal.
    """
    units, _ = ledger.load_state()
    fn_units = [units[cid] for cid in _unit_ids(task, units) if units[cid]["status"] not in NO_TOUCH]
    refusal = _prove_dispatch_check(task, fn_units)
    if refusal:
        _finish(state, task, "skipped", refusal, reason=f"claim refused at dispatch ({refusal})")
        return refusal
    open_list = _open_units(task, fn_units)
    if _can_batch_transitions():
        try:
            DEPS.transition_many(
                [
                    {
                        "id": u["coverage_id"],
                        "status": "in_progress",
                        "agent_id": task["agent_id"],
                        "reason": None,
                        "expected": ["planned", "blocked"],
                    }
                    for u in open_list
                ]
            )
        except ledger.LedgerError as exc:
            refusal = "candidate" if "'candidate'" in str(exc) else "cas_refused"
            _finish(state, task, "skipped", refusal, reason=str(exc))
            return refusal
        task["units"] = [u["coverage_id"] for u in open_list]
        return None
    claimed: list[tuple[str, str, list[str]]] = []
    try:
        for u in open_list:
            DEPS.transition(u["coverage_id"], "in_progress", task["agent_id"], None, expected=["planned", "blocked"])
            claimed.append((u["coverage_id"], u["status"], list(u.get("unresolved") or [])))
    except ledger.LedgerError as exc:
        for cid, previous, unresolved in claimed:
            _try([], "restore", _restore_unit, cid, previous, unresolved)
        refusal = "candidate" if "'candidate'" in str(exc) else "cas_refused"
        _finish(state, task, "skipped", refusal, reason=str(exc))
        return refusal
    task["units"] = [cid for cid, _, _ in claimed]
    return None


def _verify_harness_module(task: dict, ctx: Ctx | None = None) -> str:
    """
    The harness module a verify task's candidate runs through: the task's module (the candidate's
    harness module); a link unit recorded on an older candidate resolves to its harness.
    """
    mod = str(task.get("module") or "unknown")
    mm = ctx.mm if ctx is not None else workspace_overlay.module_map_for(Path("workspace"))
    return (
        workspace_overlay.harness_module_for_function(
            mm, mod, task.get("location_file"), task.get("location_function") or task.get("function")
        )
        or mod
    )


def _repair_verify_deps(
    tasks: dict[str, dict],
    module: str,
    ctx: Ctx | None = None,
    state: dict | None = None,
) -> list[str]:
    """
    `verify:*` tasks that `repair:<module>` waits on before dispatching.

    Normally `repair:<module>` waits until all verifiers of `module` reach a terminal state.
    When the verifier circuit breaker has tripped for `module` (`state["breaker_tripped"][module]`),
    it waits ONLY on currently `running` verifiers (never `paused_by_breaker` or `pending` ones),
    so `repair:<module>` dispatches immediately once in-flight probes finish.
    """
    if not module or module == "unknown":
        return []
    tripped = bool(state is not None and (state.get("breaker_tripped") or {}).get(module))
    if tripped:
        return sorted(
            tid
            for tid, t in tasks.items()
            if t["kind"] == "verify"
            and t.get("state") == "running"
            and (t.get("module") == module or _verify_harness_module(t, ctx) == module)
        )
    return sorted(
        tid
        for tid, t in tasks.items()
        if t["kind"] == "verify" and (t.get("module") == module or _verify_harness_module(t, ctx) == module)
    )


def _validate_result_for_task(res: Any, task: dict, agent_id: str) -> list[str]:
    if not isinstance(res, dict):
        return ["the result is not a JSON object"]
    errors = list(validate_agent_result(res))[:10]
    if errors:
        return errors
    if res.get("agent_id") != agent_id:
        errors.append(f"agent_id is {res.get('agent_id')!r}, expected {agent_id!r}")
    if res.get("role") != RESULT_ROLE[task["kind"]]:
        errors.append(f"role is {res.get('role')!r}, expected {RESULT_ROLE[task['kind']]!r}")
    if task["kind"] in ("prove", "negotiate", "breaker"):
        if res.get("function") != task["function"] or norm_path(res.get("file")) != task["file"]:
            errors.append(f"result is for {res.get('file')}#{res.get('function')}, expected {_key(task)}")
    if task["kind"] == "verify" and res.get("candidate_fingerprint") != task["fingerprint"]:
        errors.append(
            f"candidate_fingerprint is {res.get('candidate_fingerprint')!r}, expected {task['fingerprint']!r}"
        )
    return errors


def _job_sidecar(module: str | None) -> dict:
    """The sidecar a merge of `module` builds with (a link unit's: its harnesses' merged)."""
    return workspace_overlay.merged_sidecar(workspace_overlay.module_map_for(Path("workspace")), module)


def _memory_too_small() -> bool:
    """Whether this container is below what the parent WP re-check needs to start at all."""
    limit = DEPS.enforced_memory_mb()
    return limit is not None and limit < WP_MIN_MEMORY_MB


def _memory_deferral(**detail: Any) -> dict:
    """The `merge_deferred` field: nothing was decided, and the same command in a larger container continues."""
    return {
        "reason": MEMORY_REFUSAL,
        "enforced_memory_mb": DEPS.enforced_memory_mb(),
        "required_memory_mb": WP_MIN_MEMORY_MB,
        "action": (
            "the parent WP re-check cannot start in this container; nothing was lost and the work stays queued: "
            "rerun this command with -Class verify (or without -Class, so the wrapper infers it)"
        ),
        **detail,
    }


def _note_refused_check(out: dict, task_id: str) -> None:
    out["ok"] = False  # exit 1: the caller has to act, or the queue never moves
    out.setdefault("merge_deferred", _memory_deferral(tasks=[]))["tasks"].append(task_id)


def _splice_refusal(task: dict, aid: str) -> str | None:
    """Why the merge would refuse this agent's result on the current tree, or None: splice and frame check, run dry."""
    scratch = Path("agents") / aid / "scratch"
    try:
        result = json.loads((scratch / "result.json").read_text(encoding="utf-8"))
        if result.get("status") != "all_proven":
            return f"agents/{aid}/scratch/result.json has status {result.get('status')!r}: there is no proof to merge"
        spliced = {
            rel: acsl_ast.splice_prover_changes(
                (scratch / "base" / rel).read_text(encoding="utf-8"),
                (scratch / "work" / rel).read_text(encoding="utf-8"),
                (Path("workspace/work") / rel).read_text(encoding="utf-8"),
                task["function"],
                is_header=rel.endswith(".h"),
                path=rel,
            )
            for rel in workspace_overlay._collect_changed_files(scratch / "base", scratch / "work")
        }
        module = task.get("module")
        cppflags = (_job_sidecar(module).get("cppflags") if module else None) or "-I."
        return workspace_overlay.merged_frame_refusal(
            Path.cwd(), task["file"], task["function"], task.get("header"), module, cppflags, spliced
        )
    except (acsl_ast.AcslError, ArtifactError, workspace_overlay.OverlayMergeError, OSError, ValueError) as exc:
        return f"{type(exc).__name__}: {exc}"
