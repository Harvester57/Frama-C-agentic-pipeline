"""WP execution locking, sizing, counter-example models, vacuity checks, and retry passes.

Extracted from `scripts/run_wp_function.py` as Layer 2 (depends on `wp_function_parse`
and `wp_function_diagnostics`).
"""

import contextlib
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import cache
from framac_common import (
    WP_UNSOUND_MODEL_ISSUE,
    augment_framac_cppflags,
    scan_undeclared_functions,
    utc_now,
)
from resources import CLASSES, WP_MEMLIMIT_MB, wp_parallelism
from wp_function_diagnostics import derive_wp_diagnostic_hints
from wp_function_parse import (
    _BYTES_RETRY_SUFFIX,
    _WHY3_MEMADDR_ERR_RE,
    BYTES_RETRY_MODEL,
    WP_PROP_EXCLUDE,
    _bytes_retry_trigger,
    _dag_function_record,
    _find_and_load_dag,
    _has_bitwise_unproven_goals,
    _is_pointer_cast_goal,
    _resolve_facade_attr,
    decide_bytes_retry,
    parse_failed_wp_goals,
)

# Only a doomed `requires` makes a proof vacuous. Doomed dead_code / dead_call goals also fire on
# correct defensive code (`if (p == NULL)` under `requires \valid(p)`), so they are only counted.
_DOOMED_REQUIRES_RE = re.compile(r"\(Doomed\)\s+[A-Za-z0-9_]*?_wp_smoke_([A-Za-z0-9_]+)_requires\b")
_DOOMED_DEAD_RE = re.compile(r"\(Doomed\)\s+([A-Za-z0-9_]*?_wp_smoke_dead_[a-z_]+_[A-Za-z0-9_]+)")
_ANY_DOOMED_RE = re.compile(r"\(Doomed\)\s+([A-Za-z_]\w*)")
_SMOKE_COUNT_RE = re.compile(r"Smoke Tests\s*:\s*(\d+)\s*/\s*(\d+)")
VACUITY_GOAL_TIMEOUT_S = 1
VACUITY_SMOKE_TIMEOUT_S = 5
VACUITY_WALL_TIMEOUT_S = 300


# Artifact suffix of the -wp-counter-examples pass (run_wp_on_function): it never decides a status.
_MODEL_PASS_SUFFIX = "_cex"


def _locate_agent_scratch_dir(c_file: Path, out_dir: Path) -> Path | None:
    """If `c_file` or `out_dir` is inside `.../agents/<agent_id>/scratch/...`, return that `scratch` dir."""
    for candidate in (c_file, out_dir):
        parts = candidate.parts
        for idx, part in enumerate(parts):
            if part == "agents" and idx + 2 < len(parts) and parts[idx + 2] == "scratch":
                return Path(*parts[: idx + 3])
    return None


def _is_synthetic_probe_file(c_file: Path, scratch_dir: Path | None) -> bool:
    """True when `c_file` is a synthetic `probe_*.c` file or sits in `agents/<id>/scratch` outside `scratch/work`."""
    if c_file.name.lower().startswith("probe_"):
        return True
    if scratch_dir is None:
        return False
    try:
        rel = c_file.resolve(strict=False).relative_to(scratch_dir.resolve(strict=False))
    except ValueError:
        return False
    return not rel.parts or rel.parts[0] != "work"


def _lease_wait_from_env() -> tuple[str, float] | None:
    """(lease id, queued seconds) of the host lease this container runs under, or None when unknown.

    `resources.py exec` passes FRAMAC_LEASE_ID and FRAMAC_LEASE_WAITED_S into the container. Without
    both (no broker, an older wrapper, a garbled value) the wait is unknown and nothing is credited.
    """
    lease_id = (os.environ.get("FRAMAC_LEASE_ID") or "").strip()
    raw = (os.environ.get("FRAMAC_LEASE_WAITED_S") or "").strip()
    if not lease_id or not raw:
        return None
    try:
        waited = float(raw)
    except ValueError:
        return None
    if not math.isfinite(waited) or waited < 0:
        return None
    return lease_id, waited


# Lease ids already credited to a prover budget are kept to this many, newest last.
_CREDITED_LEASES_KEPT = 64


def _prover_budget_lease_wait(budget_data: dict, since_first_s: float, first_call: bool) -> float:
    """Seconds queued for WP leases since `first_wp_at`, to leave out of the prover's wall budget.

    Accumulates `lease_wait_s` in `budget_data` (the `.prover_budget.json` payload, updated in
    place). The first call's lease wait came before `first_wp_at` and is never credited; each lease
    is credited once (`lease_wait_credited`), even if one container runs the script twice. The
    total never exceeds the time since `first_wp_at`.
    """
    stored = budget_data.get("lease_wait_s")
    total = 0.0
    if isinstance(stored, (int, float)) and not isinstance(stored, bool) and math.isfinite(stored) and stored > 0:
        total = float(stored)
    raw_credited = budget_data.get("lease_wait_credited")
    credited = [x for x in raw_credited if isinstance(x, str)] if isinstance(raw_credited, list) else []
    lease = _lease_wait_from_env()
    if lease is not None and lease[0] not in credited:
        if not first_call:
            total += lease[1]
        credited = [*credited, lease[0]][-_CREDITED_LEASES_KEPT:]
        budget_data["lease_wait_credited"] = credited
    total = min(total, max(0.0, since_first_s))
    if total > 0 or "lease_wait_s" in budget_data:
        budget_data["lease_wait_s"] = round(total, 1)
    return total


def resolve_wp_par(value: int | str | None) -> int:
    """`auto` (or None/0): concurrent provers sized from this job's budget; otherwise the given count."""
    if value is None or (isinstance(value, str) and value.strip().lower() == "auto"):
        return wp_parallelism()
    count = int(value)
    return count if count > 0 else wp_parallelism()


def resolve_wp_cache_dir(value: str | Path | None) -> Path | None:
    """`auto`: <run>/state/cache/wp when caching is enabled; `off`/None: no cache; else that directory."""
    if value is None or cache.forced_off():
        return None
    text = str(value).strip()
    if text.lower() == "off" or not text:
        return None
    if text.lower() == "auto":
        return cache.wp_cache_dir()
    path = Path(text)
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_wall_timeout(cli_value: int | None) -> int | None:
    """--wall-timeout, else FRAMAC_WP_WALL_TIMEOUT, else the `wp` job class limit; 0 means none."""
    if cli_value is not None:
        return cli_value or None
    raw = (os.environ.get("FRAMAC_WP_WALL_TIMEOUT") or "").strip()
    if raw:
        try:
            return int(float(raw)) or None
        except ValueError:
            pass
    return CLASSES["wp"].wall_timeout_s


def _decode_output(data) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return str(data)


def _analysis_error_result(
    fn_name: str,
    c_file: Path,
    reason: str,
    returncode: int | None,
    soundness: dict,
    combined_log: str,
    metacsl_failure: dict | None = None,
    partial_verdicts: dict[str, Any] | None = None,
) -> dict:
    res: dict[str, Any] = {
        "status": "analysis_error",
        "reason": reason,
        "returncode": returncode,
        "function": fn_name,
        "file": str(c_file),
        "total_goals": 0,
        "proven_count": 0,
        "proven_under_hyp_count": 0,
        "unproven_count": 0,
        "dead_count": 0,
        "soundness": soundness,
        "undeclared_functions": scan_undeclared_functions(combined_log),
        "by_obligation_class": {},
        "next_synthesis_focus": "analysis_error_rerun_required",
        "unproven_by_bucket": {},
        "unproven_goals": [],
        "proven_under_hyp_goals": [],
        "goal_dumps": [],
        "sarif_file": None,
        "wp_log_tail": combined_log[-3000:],
    }
    if metacsl_failure is not None:
        res["metacsl_failure"] = metacsl_failure
    if partial_verdicts is not None:
        res["partial_verdicts"] = partial_verdicts
    res["diagnostic_hints"] = derive_wp_diagnostic_hints(res, combined_log)
    return res


def _check_internal_variadic(
    c_file: Path,
    fn_name: str,
    out_dir: Path,
    wp_blockers: list[str] | None = None,
) -> tuple[bool, str]:
    if wp_blockers is not None and "internal_variadic" in wp_blockers:
        return True, "Target function explicitly marked with wp_blocker 'internal_variadic'"

    dag = _find_and_load_dag(c_file, out_dir)
    if dag:
        fn_data = _dag_function_record(dag, c_file, fn_name)
        if fn_data and "internal_variadic" in fn_data.get("wp_blockers", []):
            return (
                True,
                f"Target function '{fn_name}' in '{c_file}' is marked with wp_blocker 'internal_variadic' in callgraph DAG",
            )

    if c_file.is_file():
        try:
            from c_definitions import extract_functions_from_code

            raw_code = c_file.read_text(encoding="utf-8", errors="replace")
            for item in extract_functions_from_code(raw_code, path=str(c_file)):
                if item["name"] == fn_name:
                    # `...` may come as one token or as three `.` tokens.
                    params = "".join(t.text for t in item["param_tokens"] if t.text.strip())
                    if "..." in params:
                        return True, f"Target function '{fn_name}' in '{c_file}' has variadic parameter '...'"
        except Exception:
            pass

    return False, ""


def _find_unframed_variadic_callees(c_file: Path, fn_name: str, out_dir: Path) -> list[str]:
    dag = _find_and_load_dag(c_file, out_dir)
    variadic_callees: list[str] = []
    if dag:
        fn_data = dag.get("functions", {}).get(fn_name)
        if not fn_data:
            c_str = str(c_file).replace("\\", "/")
            for v in dag.get("functions", {}).values():
                if v.get("name") == fn_name:
                    v_file = v.get("file", "").replace("\\", "/")
                    if v_file == c_str or c_str.endswith("/" + v_file) or c_str == v_file:
                        fn_data = v
                        break
        if fn_data:
            for callee in fn_data.get("internal_callees", []):
                callee_data = dag.get("functions", {}).get(callee, {})
                if "internal_variadic" in callee_data.get("wp_blockers", []):
                    variadic_callees.append(callee)
    return variadic_callees


def _sources_hold_eva_taint(sources: list[str]) -> bool:
    """True when a source holds an assertion named `eva_taint` (security_props.py --eva-taint)."""
    for src in sources:
        try:
            if WP_PROP_EXCLUDE[1:] + ":" in Path(src).read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def _resolve_run_wp_fn(
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> Callable[..., dict[str, Any]]:
    """Return the recursive `run_wp_on_function` callable, respecting facade monkeypatches."""
    if run_wp_fn is not None:
        return run_wp_fn
    resolved = _resolve_facade_attr("run_wp_on_function", None)
    if callable(resolved):
        return resolved
    main_mod = sys.modules.get("__main__")
    main_fn = getattr(main_mod, "run_wp_on_function", None) if main_mod is not None else None
    if callable(main_fn):
        return main_fn
    import run_wp_function

    return run_wp_function.run_wp_on_function


def _prove_then_collect_models(
    call_args: dict[str, Any],
    *,
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict:
    """--counter-examples: prove without -wp-counter-examples, then take models for the goals still failing.

    Frama-C 34 WP builds weaker goals under -wp-counter-examples (the model probes keep memory variables
    apart, and the frame equalities Qed uses are lost: `ensures p->ptr == \\old(p->ptr)` for an untouched
    pointer field is `Prove: true` normally, `Prove: Mptr_0[a] = Mptr_1[a]` with nothing relating the two
    memories in counter-example mode). So the verdict, counts, report CSV and SARIF all come from the normal
    proof pass, retries included; the model pass runs only when goals fail, writes its own `_cex` artifacts,
    and only contributes `counter_example_goals` for goals the proof pass also failed. Its models are hints
    for the crash verifiers, not proofs that a clause is false.
    """
    resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
    res = resolved_run_wp_fn(**{**call_args, "counter_examples": False})
    return collect_counter_example_models(res, call_args, run_wp_fn=resolved_run_wp_fn)


def needs_model_pass(res: dict) -> bool:
    """Whether a verdict leaves failed goals a counter-example pass could give models for."""
    return res.get("status") == "unproven_goals_remain" and bool(res.get("unproven_goals"))


def collect_counter_example_models(
    res: dict,
    call_args: dict[str, Any],
    *,
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict:
    """The -wp-counter-examples pass for the verdict `res` of a proof run with `call_args`.

    It never changes the verdict. It is skipped when no goal failed, and when the verdict pass found the
    prover budget exhausted: the model pass ignores the budget (it is no proof iteration), so starting it
    then would be a full WP run the budget had just refused.
    """
    res["counter_examples"] = True
    res["counter_example_goals"] = []
    if not needs_model_pass(res):
        res.pop("counter_example_pass", None)
        return res
    if res.get("budget_exhausted"):
        res["counter_example_pass"] = {
            "status": "skipped",
            "reason": "prover budget exhausted: the verdict pass ran no WP, so no model pass either",
        }
        return res
    out_dir = Path(call_args["out_dir"])
    fn_name = str(call_args["fn_name"])
    base_suffix = str(call_args.get("artifact_suffix") or "")
    suffix = base_suffix
    if res.get("bitwise_retry"):
        suffix += "_retry"
    elif res.get("tail_retry"):
        suffix += "_tail"
    elif (res.get("bytes_retry") or {}).get("kept"):
        suffix += _BYTES_RETRY_SUFFIX
    proof_log = out_dir / f"wp_{fn_name}{suffix}.log"
    try:
        failed = parse_failed_wp_goals(proof_log.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        failed = set()
    model_suffix = f"{base_suffix}{_MODEL_PASS_SUFFIX}"
    model_res: dict[str, object]
    try:
        resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
        model_res = resolved_run_wp_fn(
            **{
                **call_args,
                "counter_examples": True,
                "wp_model": res.get("wp_model") or call_args.get("wp_model") or "Typed",
                "artifact_suffix": model_suffix,
                "retry_bitwise": False,
                "retry_tail": False,
                "retry_cast_probe": False,
                "retry_bytes": False,
                "smoke_tests": False,
                "sarif": False,
                "keep_goals": False,
                "dump_goal": False,
                "session_dir": None,
                "ignore_prover_budget": True,
            }
        )
    except Exception as exc:  # a failed model pass never changes the proof result
        model_res = {"status": "model_pass_error", "reason": f"{type(exc).__name__}: {exc}"}
    raw_ce_goals = model_res.get("counter_example_goals")
    ce_goals = raw_ce_goals if isinstance(raw_ce_goals, list) else []
    res["counter_example_goals"] = [g for g in ce_goals if isinstance(g, dict) and g.get("goal") in failed]
    res["counter_example_pass"] = {
        "status": model_res.get("status"),
        "log": str(out_dir / f"wp_{fn_name}{model_suffix}.log"),
        "models_dropped_for_proved_goals": len(ce_goals) - len(res["counter_example_goals"]),
    }
    return res


OUT_DIR_LOCK_NAME = ".wp_out_dir.lock"
OUT_DIR_LOCK_STALE_ENV = "FRAMAC_WP_OUT_DIR_LOCK_STALE"
OUT_DIR_LOCK_STALE_DEFAULT_S = 180.0

_HELD_OUT_DIR_LOCKS: dict[str, tuple[int, int]] = {}
_HELD_OUT_DIR_GUARD = threading.Lock()


class OutDirLockedError(RuntimeError):
    """Another active WP run already holds the exclusive lock on `out_dir`."""

    def __init__(self, out_dir: Path, owner: dict[str, Any]) -> None:
        self.out_dir = out_dir
        self.owner = owner
        parts: list[str] = []
        if owner.get("pid") is not None:
            parts.append(f"pid={owner['pid']}")
        if owner.get("host"):
            parts.append(f"host={owner['host']}")
        if owner.get("function"):
            parts.append(f"function={owner['function']}")
        if owner.get("started_at"):
            parts.append(f"started_at={owner['started_at']}")
        holder = ", ".join(parts) if parts else "unknown holder"
        super().__init__(
            f"WP output directory '{out_dir}' is already locked by another active run ({holder}); "
            "wait for it to finish or pass a separate --out-dir."
        )


def _pid_is_alive(pid: int) -> bool:
    """Return True if process `pid` currently exists on this host."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        win_dll = getattr(ctypes, "WinDLL", None)
        if win_dll is None:
            return True
        kernel32 = win_dll("kernel32", use_last_error=True)
        process_query_limited_info = 0x1000
        still_active = 259
        handle = kernel32.OpenProcess(process_query_limited_info, False, pid)
        if not handle:
            # ERROR_ACCESS_DENIED (5): process exists, caller lacks permission to query it.
            get_last_error = getattr(ctypes, "get_last_error", None)
            return get_last_error is not None and int(get_last_error()) == 5
        try:
            exit_code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return True
            return int(exit_code.value) == still_active
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _out_dir_lock_stale_seconds(stale_after: float | None) -> float:
    if stale_after is not None:
        return max(0.0, float(stale_after))
    raw = (os.environ.get(OUT_DIR_LOCK_STALE_ENV) or "").strip()
    if raw:
        try:
            val = float(raw)
            if math.isfinite(val) and val > 0:
                return val
        except ValueError:
            pass
    return OUT_DIR_LOCK_STALE_DEFAULT_S


def _read_lock_owner(lock_dir: Path, wait_s: float = 0.25) -> dict[str, Any]:
    """Read `lock_dir/owner.json`, waiting briefly if the creator is mid-write."""
    owner_file = lock_dir / "owner.json"
    deadline = time.monotonic() + wait_s
    while True:
        try:
            data = json.loads(owner_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
            return {}
        except OSError, ValueError:
            if not lock_dir.exists() or time.monotonic() >= deadline:
                return {}
            time.sleep(0.02)


def _out_dir_lock_age(lock_dir: Path) -> float | None:
    for probe in (lock_dir / "owner.json", lock_dir):
        try:
            return time.time() - probe.stat().st_mtime
        except OSError:
            continue
    return None


def _is_out_dir_lock_stale(lock_dir: Path, owner: dict[str, Any], stale_s: float) -> bool:
    pid = owner.get("pid")
    host = owner.get("host")
    if host and host == socket.gethostname() and isinstance(pid, int) and not isinstance(pid, bool):
        if not _pid_is_alive(pid):
            return True
    age = _out_dir_lock_age(lock_dir)
    return age is not None and age > stale_s


def _break_stale_out_dir_lock(lock_dir: Path) -> None:
    tomb = lock_dir.with_name(f"{lock_dir.name}.stale-{os.getpid()}-{time.time_ns()}")
    try:
        os.replace(lock_dir, tomb)
    except OSError:
        return
    shutil.rmtree(tomb, ignore_errors=True)


@contextlib.contextmanager
def _out_dir_lock(out_dir: Path, fn_name: str, stale_after: float | None = None) -> Iterator[Path]:
    """Non-blocking exclusive cross-process lock on `out_dir`, re-entrant on the holding thread."""
    out_path = Path(out_dir)
    key = str(out_path.resolve())
    tid = threading.get_ident()
    with _HELD_OUT_DIR_GUARD:
        held = _HELD_OUT_DIR_LOCKS.get(key)
        if held is not None:
            owner_tid, depth = held
            if owner_tid == tid:
                _HELD_OUT_DIR_LOCKS[key] = (owner_tid, depth + 1)
            else:
                lock_dir = out_path / OUT_DIR_LOCK_NAME
                owner = (
                    _read_lock_owner(lock_dir, wait_s=0.05)
                    if lock_dir.exists()
                    else {"pid": os.getpid(), "host": socket.gethostname()}
                )
                raise OutDirLockedError(out_path, owner)
    if held is not None:
        try:
            yield out_path / OUT_DIR_LOCK_NAME
        finally:
            with _HELD_OUT_DIR_GUARD:
                cur = _HELD_OUT_DIR_LOCKS.get(key)
                if cur is not None:
                    if cur[1] > 1:
                        _HELD_OUT_DIR_LOCKS[key] = (cur[0], cur[1] - 1)
                    else:
                        _HELD_OUT_DIR_LOCKS.pop(key, None)
        return

    stale_s = _out_dir_lock_stale_seconds(stale_after)
    out_path.mkdir(parents=True, exist_ok=True)
    lock_dir = out_path / OUT_DIR_LOCK_NAME
    stale_breaks = 0
    transient_deadline = time.monotonic() + 1.0
    while True:
        try:
            os.mkdir(lock_dir)
            break
        except FileNotFoundError:
            out_path.mkdir(parents=True, exist_ok=True)
            continue
        except PermissionError:
            # Windows: lock_dir may be pending delete while a releasing holder removes it.
            if time.monotonic() >= transient_deadline:
                raise
            time.sleep(0.02)
            continue
        except FileExistsError:
            owner = _read_lock_owner(lock_dir)
            if not lock_dir.exists():
                continue
            if stale_breaks < 3 and _is_out_dir_lock_stale(lock_dir, owner, stale_s):
                _break_stale_out_dir_lock(lock_dir)
                stale_breaks += 1
                continue
            raise OutDirLockedError(out_path, owner) from None

    owner_file = lock_dir / "owner.json"
    try:
        payload = (
            json.dumps(
                {
                    "pid": os.getpid(),
                    "host": socket.gethostname(),
                    "started_at": utc_now(),
                    "function": fn_name,
                },
                indent=2,
            )
            + "\n"
        )
        tmp_owner = lock_dir / f"owner.json.tmp.{os.getpid()}.{tid}"
        tmp_owner.write_text(payload, encoding="utf-8")
        os.replace(tmp_owner, owner_file)
    except Exception:
        shutil.rmtree(lock_dir, ignore_errors=True)
        raise

    stop = threading.Event()

    def _heartbeat() -> None:
        interval = max(1.0, min(15.0, stale_s / 4)) if stale_s > 0 else 15.0
        while not stop.wait(interval):
            try:
                os.utime(owner_file)
            except OSError:
                return

    beat = threading.Thread(target=_heartbeat, name=f"wp-out-lock-{fn_name}", daemon=True)
    beat.start()
    with _HELD_OUT_DIR_GUARD:
        _HELD_OUT_DIR_LOCKS[key] = (tid, 1)
    try:
        yield lock_dir
    finally:
        with _HELD_OUT_DIR_GUARD:
            _HELD_OUT_DIR_LOCKS.pop(key, None)
        stop.set()
        beat.join(timeout=5)
        shutil.rmtree(lock_dir, ignore_errors=True)


def run_vacuity_check(
    c_file: Path,
    fn_name: str,
    out_dir: Path,
    machdep: str = "gcc_x86_64",
    cppflags: str = "-I.",
    provers: str = "alt-ergo,z3,cvc5",
    wp_model: str = "Typed",
    wp_par: int | str | None = None,
    extra_sources: list[str] | None = None,
) -> dict:
    """
    Ask WP whether the contract of `fn_name` can hold at all.

    A separate pass, so smoke goals never mix with the proof's own counts. It needs no RTE goals,
    and contract goals get a short timeout: only the smoke goals matter here. A prover that cannot
    refute a `requires` within the timeout leaves it `consistent`, meaning "not refuted".
    """
    cmd = [
        "frama-c",
        "-pp-annot",
        "-no-unicode",
        "-machdep",
        machdep,
        f"-cpp-extra-args={augment_framac_cppflags(cppflags)}",
        str(c_file),
        *(extra_sources or []),
        "-wp",
        "-wp-fct",
        fn_name,
        "-wp-model",
        wp_model,
    ]
    for p in [p.strip() for p in provers.split(",") if p.strip()]:
        cmd.extend(["-wp-prover", p])
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vacuity_", dir=out_dir) as wp_out:
        cmd.extend(
            [
                "-wp-par",
                str(resolve_wp_par(wp_par)),
                "-wp-timeout",
                str(VACUITY_GOAL_TIMEOUT_S),
                "-wp-memlimit",
                str(WP_MEMLIMIT_MB),
                "-wp-out",
                wp_out,
                "-wp-cache",
                "none",
                "-wp-smoke-tests",
                "-wp-smoke-timeout",
                str(VACUITY_SMOKE_TIMEOUT_S),
            ]
        )
        try:
            proc = _resolve_facade_attr("subprocess", subprocess).run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=VACUITY_WALL_TIMEOUT_S,
            )
        except subprocess.TimeoutExpired:
            return {"status": "inconclusive", "reason": f"timed out after {VACUITY_WALL_TIMEOUT_S}s", "doomed": []}
        except OSError as exc:
            return {"status": "inconclusive", "reason": str(exc), "doomed": []}
    return classify_vacuity_log(proc.stdout + proc.stderr, proc.returncode)


def classify_vacuity_log(log_text: str, returncode: int | None = 0) -> dict:
    doomed = sorted(set(_DOOMED_REQUIRES_RE.findall(log_text)))
    dead_matches = _DOOMED_DEAD_RE.findall(log_text)
    dead = sorted(set(dead_matches))
    if doomed:
        return {"status": "contradictory", "doomed": doomed, "dead_goals": len(dead)}
    if returncode != 0:
        return {
            "status": "inconclusive",
            "reason": f"smoke pass produced no result (rc={returncode})",
            "doomed": [],
            "dead_goals": len(dead),
        }
    if "Smoke Tests" not in log_text:
        # Clean leaf functions without `requires`, branches, loops, or calls emit `Proved goals:` with
        # 0 smoke goals and no `Smoke Tests:` line. Treat a clean rc=0 pass with no failures or doomed
        # goals as consistent (`smoke_goals: 0`) rather than inconclusive.
        has_failed = bool(
            "[wp] [Failed]" in log_text
            or "[wp] [Failure]" in log_text
            or re.search(r"^\s*Failed\s*:", log_text, re.MULTILINE)
        )
        if "Proved goals:" in log_text and not _ANY_DOOMED_RE.search(log_text) and not has_failed:
            return {"status": "consistent", "doomed": [], "dead_goals": 0, "smoke_goals": 0}
        unknown_no_summary = sorted({g for g in _ANY_DOOMED_RE.findall(log_text) if g not in set(dead)})
        out: dict[str, Any] = {
            "status": "inconclusive",
            "reason": f"smoke pass produced no result (rc={returncode})",
            "doomed": [],
            "dead_goals": len(dead),
        }
        if unknown_no_summary:
            out["unknown_doomed"] = unknown_no_summary
        return out
    m_count = _SMOKE_COUNT_RE.search(log_text)
    if not m_count:
        return {
            "status": "inconclusive",
            "reason": "malformed smoke test results line",
            "doomed": [],
            "dead_goals": len(dead),
        }
    k, n = int(m_count.group(1)), int(m_count.group(2))
    if n <= 0 or k > n or k < 0:
        return {
            "status": "inconclusive",
            "reason": f"invalid smoke test counts ({k}/{n})",
            "doomed": [],
            "dead_goals": len(dead),
        }
    dead_set = set(dead)
    unknown_doomed = sorted({g for g in _ANY_DOOMED_RE.findall(log_text) if g not in dead_set})
    # Frama-C 34 WP with P configured provers prints `[Failed] (Doomed) <goal>` once per prover
    # and counts each report in the `Smoke Tests: k / n` denominator (e.g. 1 dead_code goal under
    # alt-ergo,z3,cvc5 prints 3 lines and `Smoke Tests: 2 / 5`), so match `n - k` against the raw
    # recognised dead-goal occurrences while keeping `dead_goals` as the unique goal count.
    unexplained_fails = (n - k) - len(dead_matches)
    if unknown_doomed or (k < n and not dead) or (unexplained_fails > 0):
        return {
            "status": "inconclusive",
            "reason": f"smoke test failure ({k}/{n}) without recognised doomed goals",
            "doomed": [],
            "dead_goals": len(dead),
            "unknown_doomed": unknown_doomed,
            "unexplained_fails": max(0, unexplained_fails),
        }
    return {"status": "consistent", "doomed": [], "dead_goals": len(dead), "smoke_goals": n}


def _maybe_retry_bitwise(
    call_args: dict[str, Any],
    *,
    par: int,
    wp_cache: Path | None,
    unproven_goals: list[dict],
    soundness: dict[str, Any],
    model_parts: set[str],
    combined_log: str,
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict | None:
    """Automatic bitwise/shift solver retry with Typed+ref+int and extended timeout."""
    if not (
        call_args["retry_bitwise"]
        and len(unproven_goals) > 0
        and not soundness["tier_a_aborts"]
        and "int" not in model_parts
        and _has_bitwise_unproven_goals(unproven_goals, combined_log)
    ):
        return None
    retry_model = "Typed+ref+int"
    retry_timeout = max(call_args["timeout"], 30)
    resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
    try:
        retry_res = resolved_run_wp_fn(
            c_file=call_args["c_file"],
            fn_name=call_args["fn_name"],
            out_dir=call_args["out_dir"],
            machdep=call_args["machdep"],
            cppflags=call_args["cppflags"],
            provers=call_args["provers"],
            wp_par=par,
            timeout=retry_timeout,
            wp_steps=call_args["wp_steps"],
            wp_model=retry_model,
            check_memory_model=call_args["check_memory_model"],
            warn_invalid_pointer=call_args["warn_invalid_pointer"],
            unsigned_reduced=call_args["unsigned_reduced"],
            warn_unsigned_downcast=call_args["warn_unsigned_downcast"],
            warn_signed_downcast=call_args["warn_signed_downcast"],
            retry_bitwise=False,
            retry_tail=False,
            retry_cast_probe=False,
            security_meta=call_args["security_meta"],
            smoke_tests=call_args["smoke_tests"],
            counter_examples=call_args["counter_examples"],
            prop=call_args["prop"],
            dump_goal=call_args["dump_goal"],
            session_dir=call_args["session_dir"],
            extra_sources=call_args["extra_sources"],
            wall_timeout=call_args["wall_timeout"],
            artifact_suffix=f"{call_args['artifact_suffix']}_retry",
            # The same prover cache: goals unchanged by the model switch are not re-proved.
            cache_dir=wp_cache if wp_cache is not None else "off",
            sarif=call_args["sarif"],
            keep_goals=call_args["keep_goals"],
        )
        if (
            retry_res.get("status") not in ("analysis_error", "acsl_syntax_error")
            and retry_res.get("soundness", {}).get("ok", False)
            and retry_res.get("unproven_count", len(unproven_goals)) < len(unproven_goals)
        ):
            retry_res["bitwise_retry"] = {
                "triggered": True,
                "wp_model": retry_model,
                "timeout": retry_timeout,
                "initial_unproven_count": len(unproven_goals),
            }
            return retry_res
    except Exception:
        pass
    return None


def _maybe_retry_tail(
    call_args: dict[str, Any],
    *,
    par: int,
    wp_cache: Path | None,
    proven_goals: list[dict],
    under_hyp_goals: list[dict],
    unproven_goals: list[dict],
    soundness: dict[str, Any],
    vc_proved: int,
    vc_total: int,
    vc_timeouts: int,
    combined_log: str,
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict | None:
    """Automatic focused tail retry when >=90% of VCs (or >=75% of properties) are proven and a few VCs timed out."""
    if not (
        call_args["retry_tail"]
        and not call_args["prop"]
        and not call_args["dump_goal"]
        and len(unproven_goals) > 0
        and soundness["ok"]
        and not _WHY3_MEMADDR_ERR_RE.search(combined_log)
    ):
        return None
    proven_props = len(proven_goals) + len(under_hyp_goals)
    high_vc_ratio = vc_total >= 10 and (vc_proved / vc_total) >= 0.90
    high_prop_ratio = (
        proven_props >= 5
        and len(unproven_goals) <= 6
        and (proven_props / max(1, proven_props + len(unproven_goals))) >= 0.75
    )
    has_timeout_tail = (1 <= vc_timeouts <= 30) or (vc_total == 0 and high_prop_ratio)
    if not ((high_vc_ratio or high_prop_ratio) and has_timeout_tail):
        return None
    timeout = call_args["timeout"]
    wp_steps = call_args["wp_steps"]
    tail_timeout = max(timeout * 2, 45)
    # Never introduce a -wp-steps cap when wp_steps == 0 (unbounded steps up to timeout);
    # capping at 50k steps causes [Stepout] regressions on heavy goals that otherwise
    # finish within the extended timeout.
    tail_steps = max(wp_steps * 2, 50000) if wp_steps > 0 else 0
    if not (tail_timeout > timeout or tail_steps > wp_steps):
        return None
    resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
    try:
        tail_res = resolved_run_wp_fn(
            c_file=call_args["c_file"],
            fn_name=call_args["fn_name"],
            out_dir=call_args["out_dir"],
            machdep=call_args["machdep"],
            cppflags=call_args["cppflags"],
            provers=call_args["provers"],
            wp_par=par,
            timeout=tail_timeout,
            wp_steps=tail_steps,
            wp_model=call_args["wp_model"],
            check_memory_model=call_args["check_memory_model"],
            warn_invalid_pointer=call_args["warn_invalid_pointer"],
            unsigned_reduced=call_args["unsigned_reduced"],
            warn_unsigned_downcast=call_args["warn_unsigned_downcast"],
            warn_signed_downcast=call_args["warn_signed_downcast"],
            retry_bitwise=False,
            retry_tail=False,
            retry_cast_probe=False,
            security_meta=call_args["security_meta"],
            smoke_tests=call_args["smoke_tests"],
            counter_examples=call_args["counter_examples"],
            prop=call_args["prop"],
            dump_goal=call_args["dump_goal"],
            session_dir=call_args["session_dir"],
            extra_sources=call_args["extra_sources"],
            wall_timeout=call_args["wall_timeout"],
            artifact_suffix=f"{call_args['artifact_suffix']}_tail",
            cache_dir=wp_cache if wp_cache is not None else "off",
            sarif=call_args["sarif"],
            keep_goals=call_args["keep_goals"],
        )
        tail_unproven = tail_res.get("unproven_count", len(unproven_goals))
        tail_vc_proved = int((tail_res.get("wp_vc_stats") or {}).get("proved") or 0)
        improved = (tail_unproven < len(unproven_goals)) or (
            tail_unproven == len(unproven_goals) and vc_total > 0 and tail_vc_proved > vc_proved
        )
        if (
            tail_res.get("status") not in ("analysis_error", "acsl_syntax_error")
            and tail_res.get("soundness", {}).get("ok", False)
            and improved
        ):
            tail_res["tail_retry"] = {
                "triggered": True,
                "timeout": tail_timeout,
                "wp_steps": tail_steps,
                "initial_unproven_count": len(unproven_goals),
                "initial_vc_proved": vc_proved,
            }
            return tail_res
    except Exception:
        pass
    return None


def _maybe_run_cast_probe(
    res: dict[str, Any],
    call_args: dict[str, Any],
    *,
    par: int,
    status: str,
    soundness: dict[str, Any],
    model_parts: set[str],
    unproven_goals: list[dict],
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> None:
    """Diagnostic-only Typed+cast probe to distinguish cast memory-model limits from weak contracts."""
    if not (
        call_args["retry_cast_probe"]
        and status == "unproven_goals_remain"
        and not call_args["prop"]
        and not call_args["dump_goal"]
        and soundness["ok"]
        and not model_parts & {"cast", "nocast", "bytes"}
        and any(_is_pointer_cast_goal(g) for g in unproven_goals)
    ):
        return
    resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
    try:
        probe: dict = resolved_run_wp_fn(
            c_file=call_args["c_file"],
            fn_name=call_args["fn_name"],
            out_dir=call_args["out_dir"],
            machdep=call_args["machdep"],
            cppflags=call_args["cppflags"],
            provers=call_args["provers"],
            wp_par=par,
            timeout=call_args["timeout"],
            wp_steps=call_args["wp_steps"],
            wp_model="Typed+cast",
            check_memory_model=call_args["check_memory_model"],
            warn_invalid_pointer=call_args["warn_invalid_pointer"],
            unsigned_reduced=call_args["unsigned_reduced"],
            warn_unsigned_downcast=call_args["warn_unsigned_downcast"],
            warn_signed_downcast=call_args["warn_signed_downcast"],
            retry_bitwise=False,
            retry_tail=False,
            retry_cast_probe=False,
            security_meta=call_args["security_meta"],
            smoke_tests=False,
            extra_sources=call_args["extra_sources"],
            wall_timeout=call_args["wall_timeout"],
            artifact_suffix=f"{call_args['artifact_suffix']}_castprobe",
            cache_dir="off",
        )
    except Exception as exc:  # a failed probe never changes the real result
        probe = {"status": "probe_error", "reason": f"{type(exc).__name__}: {exc}"}
    probe_soundness = probe.get("soundness") or {}
    proves_all = probe.get("status") == "all_proven" or (
        probe.get("status") == "unsound_proof"
        and probe.get("unproven_count") == 0
        and list(probe_soundness.get("tier_b_unsound") or []) == [WP_UNSOUND_MODEL_ISSUE]
        and not probe_soundness.get("tier_a_aborts")
    )
    res["cast_model_probe"] = {
        "wp_model": "Typed+cast",
        "status": probe.get("status"),
        "unproven_count": probe.get("unproven_count"),
        "proves_all": proves_all,
        "evidence": False,  # unsound model: never credited as a proof
    }
    if proves_all:
        res["wp_cast_limitation"] = True
        res["next_synthesis_focus"] = "wp_typed_cast_limitation_stop_now"


def _maybe_retry_bytes(
    res: dict[str, Any],
    call_args: dict[str, Any],
    *,
    par: int,
    wp_cache: Path | None,
    status: str,
    soundness: dict[str, Any],
    model_parts: set[str],
    unproven_goals: list[dict],
    combined_log: str,
    run_wp_fn: Callable[..., dict[str, Any]] | None = None,
) -> dict | None:
    """Automatic Bytes-model retry when Typed hits union/cast/mem-builtin barriers."""
    bytes_trigger = (
        _bytes_retry_trigger(res, combined_log)
        if call_args["retry_bytes"]
        and not call_args["prop"]
        and not call_args["dump_goal"]
        and status != "all_proven"
        and model_parts == {"typed"}
        else None
    )
    if not bytes_trigger:
        return None
    resolved_run_wp_fn = _resolve_run_wp_fn(run_wp_fn)
    try:
        bytes_res: dict = resolved_run_wp_fn(
            c_file=call_args["c_file"],
            fn_name=call_args["fn_name"],
            out_dir=call_args["out_dir"],
            machdep=call_args["machdep"],
            cppflags=call_args["cppflags"],
            provers=call_args["provers"],
            wp_par=par,
            timeout=call_args["timeout"],
            wp_steps=call_args["wp_steps"],
            wp_model=BYTES_RETRY_MODEL,
            check_memory_model=call_args["check_memory_model"],
            warn_invalid_pointer=call_args["warn_invalid_pointer"],
            unsigned_reduced=call_args["unsigned_reduced"],
            warn_unsigned_downcast=call_args["warn_unsigned_downcast"],
            warn_signed_downcast=call_args["warn_signed_downcast"],
            retry_bitwise=False,
            retry_tail=False,
            retry_cast_probe=False,
            retry_bytes=False,
            security_meta=call_args["security_meta"],
            smoke_tests=call_args["smoke_tests"],
            session_dir=call_args["session_dir"],
            extra_sources=call_args["extra_sources"],
            wall_timeout=call_args["wall_timeout"],
            artifact_suffix=f"{call_args['artifact_suffix']}{_BYTES_RETRY_SUFFIX}",
            cache_dir=wp_cache if wp_cache is not None else "off",
            sarif=call_args["sarif"],
            keep_goals=call_args["keep_goals"],
        )
    except Exception as exc:  # a failed retry never changes the Typed result
        bytes_res = {"status": "retry_error", "reason": f"{type(exc).__name__}: {exc}"}
    kept, why = decide_bytes_retry(status, len(unproven_goals), soundness["ok"], bytes_res)
    record = {
        "triggered": True,
        "trigger": bytes_trigger,
        "kept": kept,
        "reason": why,
        "wp_model": BYTES_RETRY_MODEL,
        "typed_status": status,
        "typed_unproven_count": len(unproven_goals),
        "bytes_status": bytes_res.get("status"),
        "bytes_unproven_count": bytes_res.get("unproven_count"),
    }
    if kept:
        # The report's wp_model is Bytes, so the parent's merge check, the sweep and the ledger replay
        # and record it (framac_common.wp_model_assumption).
        bytes_res["bytes_retry"] = record
        return bytes_res
    res["bytes_retry"] = record
    return None
