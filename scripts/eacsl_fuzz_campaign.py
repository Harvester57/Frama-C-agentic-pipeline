"""Campaign round orchestration, multi-engine merging, single-process fallback, and floor passes."""

import contextlib
import hashlib
import os
import re
import shutil
import tempfile
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import crash_replay
import resources
import sandbox_exec
from eacsl_fuzz_telemetry import (
    _ORIG_RUN_SANDBOXED,
    _TEST_UNIT_WRITTEN_RE,
    BLINDING_CASE_THRESHOLD,
    BLINDING_FORK_JOBS_THRESHOLD,
    BLINDING_REMEDIES,
    CRASH_POLL_INTERVAL_S,
    DISPATCH_ONLY_CASE_ENV,
    FLOOR_PASS_BY_PROFILE,
    FLOOR_PASS_MAX_RESTARTS,
    FORK_BLIND_PROBE_S,
    MAX_REPLAYED_CRASHES,
    MIN_ROUND_CPU_S,
    PLATEAU_POLL_INTERVAL_S,
    CaseBlindingTracker,
    ExecutionPlateauDetector,
    _collapse_duplicate_artifacts,
    _encode_dispatch_selector,
    _facade_attr,
    _file_dispatch_case,
    _run_sandboxed_with_plateau_monitor,
    artifact_dispatch_case,
    defined_process_launchers,
    detect_fork_blinding,
    effective_worker_fuzz_s,
    format_skip_cases_env,
    fuzz_required_memory_mb,
    libfuzzer_executed_inputs,
    merge_telemetry,
    parse_libfuzzer_telemetry,
)
from failure_identity import (
    is_pure_harness_crash,
    needs_attribution,
    parse_eacsl_resource_abort,
    parse_link_stub_abort,
    parse_runtime_failure,
)
from fingerprint import make_fingerprint
from fuzz_common import (
    DEFAULT_PER_INPUT_TIMEOUT_S,
    SANITIZER_RUNTIME_ENV,
    _artifact_kind,
    derive_seed,
    sha256_file,
)
from fuzz_dictionary import sanitize_fuzzer_dictionary
from generate_harness import (
    DISPATCH_RUNTIME_SKIP_MAX_CASES,
    DISPATCH_SELECTOR_MODULO,
    DISPATCH_SKIP_MACRO,
    dispatch_selector_width,
)
from resources import (
    FUZZ_RSS_LIMIT_MB,
    FUZZ_WORKER_OVERHEAD_MB,
    enforced_memory_mb,
)
from sandbox_exec import Limits


def run_campaign_rounds(
    binary: Path,
    max_time: int,
    *,
    campaign,
    rebuild,
    n_cases: int | None,
    keep_going: bool = True,
    skippable: int | None = None,
    runtime_skip: bool = False,
    selector: str = DISPATCH_SELECTOR_MODULO,
    workers: int = 1,
    initial_skipped: Iterable[int] | None = None,
    explore_judge: bool | None = None,
    blinding_threshold: int = BLINDING_CASE_THRESHOLD,
    fork_blinding_threshold: int = BLINDING_FORK_JOBS_THRESHOLD,
    build_s: float = 0.0,
    pre_blinded_cases: Sequence[dict[str, Any]] | None = None,
    smoke_skipped_cases: Sequence[int] | None = None,
) -> dict:
    """
    A campaign that keeps going after a crash, within `max_time` wall seconds of fuzzing in all, which
    is `max_time * workers` CPU-seconds. A crash's
    case is its input's first byte decoded with the harness's `selector` (`dispatch_selector`).

    `campaign(binary, max_time, fork)` runs one libFuzzer campaign (run_fuzz_campaign) and
    `rebuild(mask)` returns (binary, build record) for a build skipping the dispatch cases set in
    `mask`, binary None when the build failed. When `runtime_skip` is True, `campaign` is called with
    `extra_env={FRAMAC_FUZZ_SKIP_CASES: ...}` on the existing `binary` and `rebuild` is never called.

    P1c pure execution timing: when a round's result carries `fuzz_s` (measured strictly around
    the libFuzzer subprocess, excluding post-exit replay and attribution), only `fuzz_s` is charged
    against the round budget `max_time`. `telemetry` records `{build_s, fuzz_s, replay_s, ...}`.

    When `explore_judge` is enabled (via `FRAMAC_FUZZ_EXPLORE_JUDGE` or explicit `explore_judge=True`):
    - Dispatch harnesses track per-case blinding (`K_case = 16` consecutive crashes with 0 passes
      on one fingerprint), adding blinded cases to `FRAMAC_FUZZ_SKIP_CASES` so healthy cases
      continue (`status: "partial_blinded"` or `"blinded"` when all active cases blind).
    - Non-dispatch fork mode stops early as `blinded` at `64` crashing jobs with `corp == 0` and
      `0` passing executions, recording remaining budget as `unspent_budget_s`.
    """
    eff_explore_judge = True if explore_judge is None else bool(explore_judge)
    smoke_list = sorted({int(c) for c in (smoke_skipped_cases or []) if int(c) >= 0})

    def _strip_private(doc: dict[str, Any]) -> dict[str, Any]:
        doc.pop("_raw_crashes", None)
        doc.pop("_case_passes", None)
        return doc

    if not keep_going:
        res = _strip_private(dict(campaign(binary, max_time, False)))
        if smoke_list:
            res["smoke_skipped_cases"] = smoke_list
        return res

    if not n_cases:
        if not eff_explore_judge:
            res = _strip_private(dict(campaign(binary, max_time, True)))
            kg_no_judge: dict[str, object] = {"mode": "fork"}
            if res.get("single_process_reason"):
                kg_no_judge["single_process_reason"] = res["single_process_reason"]
                kg_no_judge["stops_at_first_crash"] = True
            res["keep_going"] = kg_no_judge
            if isinstance(res.get("telemetry"), dict):
                res["telemetry"] = merge_telemetry([res["telemetry"]], build_s=build_s)
            return res

        # P1a non-dispatch fork mode under FRAMAC_FUZZ_EXPLORE_JUDGE: probe briefly on long runs
        # so an immediately blinded binary (64+ crashing jobs, corp == 0, 0 passing execs) stops
        # early instead of burning its entire budget.
        probe_budget = min(max_time, FORK_BLIND_PROBE_S) if max_time > FORK_BLIND_PROBE_S else max_time
        t0 = time.monotonic()
        first = campaign(binary, probe_budget, True)
        wall1 = max(0.0, time.monotonic() - t0)
        spent1 = float(first["fuzz_s"]) if isinstance(first.get("fuzz_s"), (int, float)) else wall1
        eff_w = 1 if first.get("single_process_reason") else max(1, workers)
        blind_info = detect_fork_blinding(
            first.get("telemetry"),
            first.get("artifacts") or [],
            threshold=fork_blinding_threshold,
        )
        if blind_info is not None:
            out = _strip_private(dict(first))
            out["status"] = "blinded"
            out["partial_blinded"] = False
            out["blinded_fingerprint"] = blind_info.get("fingerprint")
            out["blinded_remedies"] = list(blind_info.get("remedies") or BLINDING_REMEDIES)
            out["unspent_budget_s"] = round(max(0.0, max_time - spent1) * eff_w, 3)
            out["keep_going"] = {
                "mode": "fork",
                "stopped": "blinded",
                "fuzz_seconds": round(spent1, 1),
                "workers": eff_w,
                "cpu_seconds_spent": round(spent1 * eff_w, 1),
            }
            if out.get("single_process_reason"):
                out["keep_going"]["single_process_reason"] = out["single_process_reason"]
                out["keep_going"]["stops_at_first_crash"] = True
            if isinstance(out.get("telemetry"), dict):
                out["telemetry"] = merge_telemetry([out["telemetry"]], build_s=build_s)
            return out

        rem_wall = int(max_time - spent1)
        if (
            probe_budget < max_time
            and rem_wall >= 1
            and (max_time - spent1) * eff_w >= MIN_ROUND_CPU_S
            and first.get("status") != "insufficient_memory"
        ):
            t1 = time.monotonic()
            second = campaign(binary, rem_wall, True)
            wall2 = max(0.0, time.monotonic() - t1)
            spent2 = float(second["fuzz_s"]) if isinstance(second.get("fuzz_s"), (int, float)) else wall2
            total_spent = spent1 + spent2
            combined_arts: list[dict] = []
            seen_keys: set[str] = set()
            for a in [*(first.get("artifacts") or []), *(second.get("artifacts") or [])]:
                key = str(a.get("sha256") or a.get("artifact") or "")
                if key not in seen_keys:
                    seen_keys.add(key)
                    combined_arts.append(a)
            merged_arts, dropped_dups = _collapse_duplicate_artifacts(combined_arts)
            merged_tel = merge_telemetry([first.get("telemetry"), second.get("telemetry")], build_s=build_s)
            out = _strip_private(dict(second))
            out["artifacts"] = merged_arts
            out["telemetry"] = merged_tel
            out["fuzz_s"] = round(total_spent, 3)
            out["replay_s"] = round(float(first.get("replay_s") or 0.0) + float(second.get("replay_s") or 0.0), 3)
            if dropped_dups:
                omitted = dict(out.get("artifacts_omitted") or {})
                omitted["duplicates"] = omitted.get("duplicates", 0) + dropped_dups
                out["artifacts_omitted"] = omitted
            blind2 = detect_fork_blinding(merged_tel, merged_arts, threshold=fork_blinding_threshold)
            kg_second: dict[str, object]
            if blind2 is not None:
                out["status"] = "blinded"
                out["partial_blinded"] = False
                out["blinded_fingerprint"] = blind2.get("fingerprint")
                out["blinded_remedies"] = list(blind2.get("remedies") or BLINDING_REMEDIES)
                out["unspent_budget_s"] = round(max(0.0, max_time - total_spent) * eff_w, 3)
                kg_second = {"mode": "fork", "stopped": "blinded"}
            else:
                if out.get("status") != "insufficient_memory":
                    out["status"] = classify_campaign(
                        out.get("returncode") or 0, bool(out.get("timed_out")), merged_arts
                    )
                kg_second = {"mode": "fork"}
            if out.get("single_process_reason"):
                kg_second["single_process_reason"] = out["single_process_reason"]
                kg_second["stops_at_first_crash"] = True
            out["keep_going"] = kg_second
            return out

        res = _strip_private(dict(first))
        kg_first: dict[str, object] = {"mode": "fork"}
        if res.get("single_process_reason"):
            kg_first["single_process_reason"] = res["single_process_reason"]
            kg_first["stops_at_first_crash"] = True
        res["keep_going"] = kg_first
        if isinstance(res.get("telemetry"), dict):
            res["telemetry"] = merge_telemetry([res["telemetry"]], build_s=build_s)
        return res

    skippable = n_cases if skippable is None else min(skippable, n_cases)
    if runtime_skip:
        skippable = min(skippable, DISPATCH_RUNTIME_SKIP_MAX_CASES)

    skipped: set[int] = {int(c) for c in (initial_skipped or []) if 0 <= int(c) < n_cases}
    skipped.update(c for c in smoke_list if 0 <= c < n_cases)
    tracker = CaseBlindingTracker(threshold=blinding_threshold)
    for entry in pre_blinded_cases or []:
        if isinstance(entry, dict) and isinstance(entry.get("case"), int):
            c_idx = int(entry["case"])
            if 0 <= c_idx < n_cases:
                tracker.mark_blinded(c_idx, entry.get("fingerprint"), entry.get("crashes"))
                skipped.add(c_idx)

    rounds: list[dict] = []
    collected: list[dict] = []
    telemetries: list[dict[str, Any]] = []
    spent = 0.0
    wall_fuzz_spent = 0.0
    total_replay_s = 0.0
    total_rebuild_s = 0.0
    last: dict = {}
    fallback_reason: str | None = None
    skip_error: str | None = None
    single_process_reason: str | None = None

    def _record_round_blinding(result: dict) -> list[int]:
        if not eff_explore_judge:
            return []
        newly_blinded: list[int] = []
        raw_crashes = result.get("_raw_crashes")
        crash_records = raw_crashes if isinstance(raw_crashes, list) else (result.get("artifacts") or [])
        # When a round reports passing executions for cases that didn't crash, or an explicit
        # per-case pass map, keep healthy cases from blinding.
        case_passes = result.get("_case_passes")
        if isinstance(case_passes, dict):
            for c_key, p_cnt in case_passes.items():
                if int(p_cnt or 0) > 0:
                    tracker.record_pass(int(c_key))
        for rec in crash_records:
            if not isinstance(rec, dict) or rec.get("pre_existing"):
                continue
            if rec.get("reproducible") is False:
                continue
            if rec.get("kind") not in ("crash", "leak", "timeout", "oom"):
                continue
            c = rec.get("case")
            if not isinstance(c, int):
                c = artifact_dispatch_case(rec, n_cases, selector)
            if c is None or not (0 <= c < n_cases):
                continue
            if tracker.record_crash(c, rec.get("fingerprint")):
                newly_blinded.append(c)
        return sorted(set(newly_blinded))

    # If every case is already skipped before round 1 (e.g. smoke + floor pass skipped all cases):
    if len(skipped) >= n_cases:
        out_empty: dict[str, Any] = {
            "status": "clean",
            "returncode": 0,
            "timed_out": False,
            "artifacts": [],
            "keep_going": {
                "mode": "dispatch_rounds",
                "dispatch_cases": n_cases,
                "dispatch_selector": selector,
                "skippable_cases": skippable,
                "skipped_cases": sorted(skipped),
                "fuzz_seconds": 0.0,
                "workers": max(1, workers),
                "cpu_seconds_spent": 0.0,
                "stopped": "every_case_skipped",
                "rounds": [],
            },
            "telemetry": merge_telemetry([], build_s=build_s),
        }
        if runtime_skip:
            out_empty["keep_going"]["runtime_skip"] = True
        if smoke_list:
            out_empty["smoke_skipped_cases"] = smoke_list
        if eff_explore_judge:
            blinded_rep = tracker.blinded_cases_report()
            if blinded_rep:
                active_cases = max(0, n_cases - len(set(smoke_list)))
                all_blind = active_cases > 0 and len(tracker.blinded_case_ids()) >= active_cases
                out_empty["blinded_cases"] = blinded_rep
                out_empty["partial_blinded"] = not all_blind
                out_empty["status"] = "blinded" if all_blind else "partial_blinded"
                out_empty["blinded_remedies"] = list(BLINDING_REMEDIES)
        return out_empty

    consecutive_non_reproducing = 0
    max_non_reproducing_rounds = 3
    while True:
        # A round never runs longer than the wall time the campaign has left. The first round always runs.
        budget = max(1, int(max_time - spent)) if not rounds else int(max_time - spent)
        started = time.monotonic()
        if runtime_skip:
            skip_env = {DISPATCH_SKIP_MACRO: format_skip_cases_env(skipped)} if skipped else None
            last = campaign(binary, budget, False, extra_env=skip_env)
        else:
            last = campaign(binary, budget, False)
        wall_elapsed = max(0.0, time.monotonic() - started)
        # P1c: charge ONLY libFuzzer execution time (`fuzz_s`) when reported, never replay/attribution time.
        # When workers exited early in `-jobs=N -workers=N` mode, `effective_fuzz_s` accounts for the
        # actual worker-seconds consumed so lost worker time returns to the next round.
        round_fuzz_s = float(last["fuzz_s"]) if isinstance(last.get("fuzz_s"), (int, float)) else wall_elapsed
        round_budget_s = (
            float(last["effective_fuzz_s"]) if isinstance(last.get("effective_fuzz_s"), (int, float)) else round_fuzz_s
        )
        spent += max(0.0, round_budget_s)
        wall_fuzz_spent += max(0.0, round_fuzz_s)
        total_replay_s += max(0.0, float(last.get("replay_s") or 0.0))
        if isinstance(last.get("telemetry"), dict):
            telemetries.append(last["telemetry"])
        else:
            telemetries.append(
                parse_libfuzzer_telemetry(
                    str(last.get("log_tail") or ""),
                    fuzz_s=round_fuzz_s,
                    replay_s=float(last.get("replay_s") or 0.0),
                )
            )
        single_process_reason = single_process_reason or last.get("single_process_reason")
        if single_process_reason:
            workers = 1
        newly_blinded = _record_round_blinding(last)
        arts = last.get("artifacts") or []
        collected.extend(arts)
        crashed = sorted(
            {
                c
                for a in arts
                if a.get("kind") in ("crash", "leak", "timeout", "oom")
                and not a.get("pre_existing")
                and a.get("reproducible") is not False
                for c in [artifact_dispatch_case(a, n_cases, selector)]
                if c is not None
            }
        )
        non_reproducing_cases = sorted(
            {
                c
                for a in arts
                if a.get("kind") in ("crash", "leak", "timeout", "oom")
                and not a.get("pre_existing")
                and a.get("reproducible") is False
                for c in [artifact_dispatch_case(a, n_cases, selector)]
                if c is not None and c not in crashed
            }
        )
        rnd: dict[str, Any] = {
            "skipped_cases": sorted(skipped),
            "max_time": budget,
            "status": last.get("status"),
            "returncode": last.get("returncode"),
            "artifacts": len(arts),
            "crashed_cases": crashed,
        }
        if non_reproducing_cases:
            rnd["non_reproducing_cases"] = non_reproducing_cases
        if last.get("crash_stopped"):
            rnd["crash_stopped"] = True
        if round_budget_s < round_fuzz_s - 0.5:
            rnd["effective_fuzz_s"] = round(round_budget_s, 3)
        if newly_blinded:
            rnd["blinded_cases"] = newly_blinded
        rounds.append(rnd)
        if in_skipped := [c for c in crashed if c in skipped]:
            # The round ran with these cases skipped and an input still crashed in one: the skip did
            # not take (runtime skip without a visible environment), or the crash is in harness code
            # every case runs. Another round would find the same crash again.
            rnd["stopped"] = "crash_in_skipped_case"
            rnd["skipped_crashed_cases"] = in_skipped
            skip_error = (
                f"round {len(rounds)} crashed in skipped case{'s' if len(in_skipped) > 1 else ''} "
                f"{', '.join(map(str, in_skipped))}"
                f" ({'FRAMAC_FUZZ_SKIP_CASES in the environment' if runtime_skip else 'skip rebuild'}"
                "): the cases were not skipped, or the crash is in harness code before the dispatch"
            )
            break
        fresh = [c for c in crashed if c not in skipped]
        new = [c for c in fresh if c < skippable]
        if last.get("status") == "insufficient_memory":
            rnd["stopped"] = "insufficient_memory"
            break
        if not fresh:
            if non_reproducing_cases:
                if (max_time - spent) * max(1, workers) < MIN_ROUND_CPU_S or int(max_time - spent) < 1:
                    rnd["stopped"] = "time_budget_spent"
                    break
                consecutive_non_reproducing += 1
                if consecutive_non_reproducing < max_non_reproducing_rounds:
                    rnd["retried_non_reproducing"] = True
                    continue
                rnd["stopped"] = "non_reproducing_crashes"
                break
            rnd["stopped"] = "plateau" if last.get("stopped_reason") == "plateau" else "no_new_case"
            break
        consecutive_non_reproducing = 0
        # The next round needs the CPU floor and at least one whole second of wall time left.
        if (max_time - spent) * max(1, workers) < MIN_ROUND_CPU_S or int(max_time - spent) < 1:
            rnd["stopped"] = "time_budget_spent"
            break
        if not new:
            rnd["stopped"] = fallback_reason = "unskippable_case"
            rnd["unskippable_cases"] = fresh
            break
        skipped.update(new)
        if len(skipped) >= n_cases:
            rnd["stopped"] = "every_case_skipped"
            break
        if not runtime_skip:
            mask = sum(1 << c for c in skipped)
            rb_t0 = time.perf_counter()
            next_binary, build = rebuild(mask)
            total_rebuild_s += max(0.0, time.perf_counter() - rb_t0)
            if next_binary is None:
                comp = (build or {}).get("compile") or {}
                rnd["stopped"] = fallback_reason = "rebuild_failed"
                rnd["rebuild_log_tail"] = str(comp.get("log_tail") or comp.get("stderr") or "")[-2000:]
                break
            binary = next_binary

    fallback: dict | None = None
    left = int(max_time - spent)
    if fallback_reason and left >= 1 and (max_time - spent) * max(1, workers) >= MIN_ROUND_CPU_S:
        # The cases still crashing cannot be skipped: the time left goes to fork mode, which keeps
        # fuzzing past each crash, on the last binary built (its skipped cases stay skipped).
        started = time.monotonic()
        if runtime_skip:
            skip_env = {DISPATCH_SKIP_MACRO: format_skip_cases_env(skipped)} if skipped else None
            last = campaign(binary, left, True, extra_env=skip_env)
        else:
            last = campaign(binary, left, True)
        wall_elapsed = max(0.0, time.monotonic() - started)
        fb_fuzz_s = float(last["fuzz_s"]) if isinstance(last.get("fuzz_s"), (int, float)) else wall_elapsed
        spent += max(0.0, fb_fuzz_s)
        wall_fuzz_spent += max(0.0, fb_fuzz_s)
        total_replay_s += max(0.0, float(last.get("replay_s") or 0.0))
        if isinstance(last.get("telemetry"), dict):
            telemetries.append(last["telemetry"])
        single_process_reason = single_process_reason or last.get("single_process_reason")
        if single_process_reason:
            workers = 1
        _record_round_blinding(last)
        arts = last.get("artifacts") or []
        collected.extend(arts)
        fallback = {
            "reason": fallback_reason,
            "max_time": left,
            "status": last.get("status"),
            "returncode": last.get("returncode"),
            "artifacts": len(arts),
        }
        if last.get("single_process_reason"):
            fallback["stops_at_first_crash"] = True

    seen: set[str] = set()
    unique = []
    for a in collected:
        key = str(a.get("sha256") or a.get("artifact") or "")
        if key not in seen:
            seen.add(key)
            unique.append(a)
    merged, dropped = _collapse_duplicate_artifacts(unique)
    out = dict(last)
    out.pop("_raw_crashes", None)
    out.pop("_case_passes", None)
    out["artifacts"] = merged
    if last.get("status") != "insufficient_memory":
        eff_rc = (
            0
            if (last.get("stopped_reason") == "plateau" and not merged and not last.get("timed_out"))
            else (last.get("returncode") or 0)
        )
        out["status"] = classify_campaign(eff_rc, bool(last.get("timed_out")), merged)
    if last.get("stopped_reason") == "plateau":
        out["stopped_reason"] = "plateau"
        out["cpu_saved_s"] = round(max(0.0, float(max_time) - spent) * max(1, workers), 3)
    elif last.get("stopped_reason") in ("crash", "budget"):
        out["stopped_reason"] = str(last["stopped_reason"])
        out["cpu_saved_s"] = 0.0
    elif rounds and rounds[-1].get("stopped") in ("crash_in_skipped_case", "every_case_skipped"):
        out["stopped_reason"] = "crash"
        out["cpu_saved_s"] = 0.0
    else:
        out["stopped_reason"] = "budget"
        out["cpu_saved_s"] = 0.0
    if dropped:
        omitted = dict(out.get("artifacts_omitted") or {})
        omitted["duplicates"] = omitted.get("duplicates", 0) + dropped
        out["artifacts_omitted"] = omitted
    merged_tel = merge_telemetry(telemetries, build_s=build_s + total_rebuild_s)
    merged_tel["fuzz_s"] = round(wall_fuzz_spent, 3)
    merged_tel["replay_s"] = round(total_replay_s, 3)
    out["telemetry"] = merged_tel
    out["fuzz_s"] = round(wall_fuzz_spent, 3)
    out["replay_s"] = round(total_replay_s, 3)
    out["keep_going"] = {
        "mode": "dispatch_rounds",
        "dispatch_cases": n_cases,
        "dispatch_selector": selector,
        "skippable_cases": skippable,
        "skipped_cases": sorted(skipped),
        "fuzz_seconds": round(spent, 1),
        "workers": max(1, workers),
        "cpu_seconds_spent": round(spent * max(1, workers), 1),
        "stopped": rounds[-1].get("stopped"),
        "rounds": rounds,
    }
    if runtime_skip:
        out["keep_going"]["runtime_skip"] = True
    if single_process_reason:
        out["keep_going"]["single_process_reason"] = single_process_reason
    if skip_error:
        # Not ok: the campaign did not fuzz the cases it meant to. The crashes found stay listed (and
        # `status` keeps them for ingest); `error_summary` carries the reason to the reader.
        out["keep_going"].update(status="error", error=skip_error)
        out["error_summary"] = [*(out.get("error_summary") or []), f"keep-going rounds: {skip_error}"]
    if fallback is not None:
        out["keep_going"]["fork_fallback"] = fallback
    if smoke_list:
        out["smoke_skipped_cases"] = smoke_list
    if eff_explore_judge:
        blinded_rep = tracker.blinded_cases_report()
        if blinded_rep and out.get("status") != "insufficient_memory":
            active_cases = max(0, n_cases - len(set(smoke_list)))
            all_blind = active_cases > 0 and len(tracker.blinded_case_ids()) >= active_cases
            out["blinded_cases"] = blinded_rep
            out["partial_blinded"] = not all_blind
            out["status"] = "blinded" if all_blind else "partial_blinded"
            out["blinded_remedies"] = list(BLINDING_REMEDIES)
        else:
            out.setdefault("blinded_cases", [])
            out.setdefault("partial_blinded", False)
    return out


def merge_engine_campaigns(runs: dict[str, dict]) -> dict:
    """
    One report for a module fuzzed with several engines, in the order run: every artifact (each
    carries its `engine`), the most severe status, and each engine's own outcome under `engines`.
    """
    artifacts: list[dict] = []
    engines: dict[str, dict] = {}
    for engine, run in runs.items():
        artifacts.extend(run.get("artifacts") or [])
        engines[engine] = {
            key: run[key]
            for key in (
                "status",
                "returncode",
                "timed_out",
                "keep_going",
                "artifacts_omitted",
                "fork",
                "single_process_reason",
                "multi_process_attempt",
                "telemetry",
            )
            if key in run
        }
        engines[engine]["artifacts"] = len(run.get("artifacts") or [])
    statuses = [r.get("status") for r in runs.values()]
    if "insufficient_memory" in statuses:
        status = "insufficient_memory"
    elif all(st in ("clean", "fuzzer_error") for st in statuses) and "fuzzer_error" in statuses:
        status = "fuzzer_error"  # a run that did not complete is never reported as clean
    else:
        status = classify_campaign(0, False, artifacts)
    last = list(runs.values())[-1]
    merged: dict[str, Any] = {
        "status": status,
        "returncode": last.get("returncode"),
        "timed_out": any(bool(r.get("timed_out")) for r in runs.values()),
        "sandbox": last.get("sandbox"),
        "artifacts": artifacts,
        "engines": engines,
        "log_tail": "\n".join(f"--- {e}\n{(r.get('log_tail') or '')[-2000:]}" for e, r in runs.items()),
    }
    if any(r.get("stopped_reason") == "plateau" for r in runs.values()):
        merged["stopped_reason"] = "plateau"
        merged["cpu_saved_s"] = round(sum(float(r.get("cpu_saved_s") or 0.0) for r in runs.values()), 3)
    elif any(r.get("stopped_reason") == "crash" for r in runs.values()):
        merged["stopped_reason"] = "crash"
        merged["cpu_saved_s"] = 0.0
    elif any("stopped_reason" in r for r in runs.values()):
        merged["stopped_reason"] = "budget"
        merged["cpu_saved_s"] = 0.0
    tels = [r.get("telemetry") for r in runs.values() if isinstance(r.get("telemetry"), dict)]
    if tels:
        merged["telemetry"] = merge_telemetry(tels)
    if errors := [f"{engine}: {e}" for engine, run in runs.items() for e in run.get("error_summary") or []]:
        merged["error_summary"] = errors
    # An engine that did not run to completion stays visible even when another engine's crash is the
    # merged status (F9): ledger ingest reads this, not only the status.
    if engine_errors := {
        engine: {
            "status": "fuzzer_error",
            "reason": "; ".join(str(e) for e in run.get("error_summary") or [])
            or f"returncode {run.get('returncode')}",
        }
        for engine, run in runs.items()
        if run.get("status") == "fuzzer_error"
    }:
        merged["engine_errors"] = engine_errors
    return merged


def _is_harness_self_fault(
    failure: dict[str, Any] | None,
    frames: Sequence[dict[str, Any] | re.Match[str]] | None,
) -> bool:
    """True when `failure` + `frames` indicate a pure-harness fault with zero target stack frames."""
    if not isinstance(failure, dict):
        return False
    return bool(failure.get("harness_self_fault") is True or is_pure_harness_crash(failure, frames))


def classify_campaign(returncode: int, timed_out: bool, artifacts: list[dict]) -> str:
    kinds = {a["kind"] for a in artifacts}
    if "crash" in kinds or "leak" in kinds:
        return "crash_found"
    if "timeout" in kinds:
        return "timeout_found"
    if "oom" in kinds:
        return "oom_found"
    if timed_out:
        return "fuzzer_error"
    if returncode == 0:
        return "clean"
    return "fuzzer_error"


def run_fuzz_campaign(
    binary: Path,
    corpus_dir: Path,
    artifacts_dir: Path,
    max_time: int = 60,
    dict_file: Path | None = None,
    per_input_timeout: int = DEFAULT_PER_INPUT_TIMEOUT_S,
    rss_limit_mb: int = FUZZ_RSS_LIMIT_MB,
    extra_corpus: list[Path] | None = None,
    attribution_builder=None,
    jobs: int = 1,
    workers: int = 1,
    fork: bool = False,
    extra_env: dict[str, str] | None = None,
    single_process_reason: str | None = None,
    runs: int | None = None,
    seed: int | None = None,
    profile: str = "standard",
    dispatch_cases: int | None = None,
    dispatch_selector: str | None = None,
    stop_on_crash: bool | None = None,
    plateau_enabled: bool | None = None,
) -> dict:
    """
    `corpus_dir` receives new units (writable); `extra_corpus` directories are read-only
    seed inputs (e.g. the shared module corpus when a breaker works in its own scratch).

    `fork` runs libFuzzer's fork mode with `-ignore_crashes=1` instead of -jobs/-workers: a crash
    is saved and fuzzing goes on until `max_time`. The same bug is then usually saved many times,
    so at most MAX_REPLAYED_CRASHES crash inputs are replayed and the report lists at most
    MAX_ARTIFACTS_PER_FINGERPRINT per fingerprint (`artifacts_omitted` counts the rest).

    `attribution_builder` is an optional zero-argument callable returning the path of a
    Clang ASan+UBSan build of the same slice (or None). It is called at most once, only when
    an E-ACSL crash has no usable location (failure missing, line 0, or a runtime-internal
    function), and the crash input is replayed on that build to attribute file:line.

    A multi-process campaign (`fork`, or more than one job or worker) runs in one process instead,
    with `-print_funcs=0`, when:
      - `single_process_reason` is given (an earlier round of the same engine ran in one process);
      - the binary defines a process-launch function (PROCESS_LAUNCH_FUNCTIONS, `nm`): libFuzzer
        starts its processes through system(), which the target replaced;
      - it ends `fuzzer_error` with no artifact and no input run (the workers never started: a
        replaced launcher nm did not see, or a seccomp filter denying execve as sudo_noexec.c's
        constructor installs). It is then rerun once in one process; `multi_process_attempt` keeps
        the first attempt's returncode and log tail.
    The result then says why (`single_process_reason`) and `workers_used: 1`. NEW_FUNC lines are
    turned off because libFuzzer symbolizes them through a child process, which such a target can
    deny (sudo_noexec_so died of SIGPIPE at its first NEW_FUNC line).
    """
    common = {
        "dict_file": dict_file,
        "per_input_timeout": per_input_timeout,
        "rss_limit_mb": rss_limit_mb,
        "extra_corpus": extra_corpus,
        "attribution_builder": attribution_builder,
        "extra_env": extra_env,
        "runs": runs,
        "seed": seed,
        "profile": profile,
        "dispatch_cases": dispatch_cases,
        "dispatch_selector": dispatch_selector,
        "stop_on_crash": stop_on_crash,
        "plateau_enabled": plateau_enabled,
    }
    multi = fork or max(1, int(workers or 1)) > 1 or max(1, int(jobs or 1)) > 1
    reason = single_process_reason if multi else None
    if multi and reason is None:
        launchers = _facade_attr("defined_process_launchers", defined_process_launchers)(binary)
        if launchers:
            reason = (
                f"the binary defines {', '.join(launchers)}, replacing libc's in the whole process: libFuzzer "
                "starts its -jobs/-workers/-fork processes through system(), so the campaign runs in one process"
            )
    if reason is not None:
        out = _run_fuzz_campaign_once(binary, corpus_dir, artifacts_dir, max_time, **common, print_funcs=False)
        return _single_process_result(out, reason)
    out = _run_fuzz_campaign_once(
        binary, corpus_dir, artifacts_dir, max_time, **common, jobs=jobs, workers=workers, fork=fork
    )
    executed = out.pop("_executed_inputs", True)
    if not multi or out.get("status") != "fuzzer_error" or out.get("artifacts") or out.get("timed_out") or executed:
        return out
    eff_workers = max(1, int(workers or 1), int(jobs or 1))
    mode = f"-fork={eff_workers}" if fork else f"-jobs/-workers={eff_workers}"
    reason = (
        f"the multi-process campaign ({mode}) ended with returncode {out.get('returncode')} before any input ran: "
        "its worker processes did not start (a target that replaces system()/exec*, or a seccomp filter "
        "denying execve), so it was rerun in one process"
    )
    attempt = {"returncode": out.get("returncode"), "log_tail": str(out.get("log_tail") or "")[-1500:]}
    retry = _single_process_result(
        _run_fuzz_campaign_once(binary, corpus_dir, artifacts_dir, max_time, **common, print_funcs=False), reason
    )
    retry["multi_process_attempt"] = attempt
    if retry.get("status") == "fuzzer_error":
        retry["error_summary"] = [
            *(retry.get("error_summary") or []),
            "no input ran in the multi-process campaign nor in its single-process rerun: the binary fails "
            "before fuzzing, not only its worker processes",
        ]
    return retry


def _single_process_result(out: dict, reason: str) -> dict:
    out.pop("_executed_inputs", None)
    out["single_process_reason"] = reason
    out["workers_used"] = 1
    return out


def _run_fuzz_campaign_once(
    binary: Path,
    corpus_dir: Path,
    artifacts_dir: Path,
    max_time: int,
    dict_file: Path | None,
    per_input_timeout: int,
    rss_limit_mb: int,
    extra_corpus: list[Path] | None,
    attribution_builder,
    extra_env: dict[str, str] | None,
    jobs: int = 1,
    workers: int = 1,
    fork: bool = False,
    print_funcs: bool = True,
    runs: int | None = None,
    seed: int | None = None,
    profile: str = "standard",
    plateau_poll_interval_s: float = PLATEAU_POLL_INTERVAL_S,
    plateau_enabled: bool | None = None,
    dispatch_cases: int | None = None,
    dispatch_selector: str | None = None,
    stop_on_crash: bool | None = None,
    crash_poll_interval_s: float = CRASH_POLL_INTERVAL_S,
) -> dict:
    """One libFuzzer campaign as run_fuzz_campaign describes; `_executed_inputs` says whether any input ran."""
    req_mem = fuzz_required_memory_mb(workers)
    mem_limit = _facade_attr("enforced_memory_mb", enforced_memory_mb)()
    if mem_limit is not None and mem_limit < req_mem:
        note = (
            f"this job may use {mem_limit} MiB, but LibFuzzer needs at least {req_mem} MiB "
            f"({FUZZ_WORKER_OVERHEAD_MB} MiB overhead plus {workers} worker(s) at "
            f"{int(FUZZ_RSS_LIMIT_MB * 1.25)} MiB each for the fixed {FUZZ_RSS_LIMIT_MB} MiB -rss_limit_mb)"
        )
        return {
            "status": "insufficient_memory",
            "reason": "insufficient_memory",
            "error_summary": [note],
            "memory_limit_mb": mem_limit,
            "min_memory_mb": req_mem,
            "returncode": None,
            "timed_out": False,
            "artifacts": [],
            "new_A2_artifacts": [],
            "log_tail": note,
        }
    corpus_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.gettempdir()) / f"fuzz_scratch_{artifacts_dir.name}_{os.getpid()}"
    scratch.mkdir(parents=True, exist_ok=True)
    try:
        sha_fn = _facade_attr("sha256_file", sha256_file)
        before_meta = {
            p.name: (p.stat().st_mtime_ns, sha_fn(p))
            for p in artifacts_dir.iterdir()
            if p.is_file() and not p.is_symlink()
        }

        cmd = [
            str(binary.resolve()),
            f"-max_total_time={max_time}",
            f"-timeout={per_input_timeout}",
            f"-rss_limit_mb={rss_limit_mb}",
            f"-artifact_prefix={artifacts_dir.resolve()}/",
            "-print_final_stats=1",
            str(corpus_dir.resolve()),
        ]
        if runs is not None and runs >= 0:
            cmd.insert(-1, f"-runs={int(runs)}")
        if seed is not None:
            cmd.insert(-1, f"-seed={int(seed)}")
        if not print_funcs:
            cmd.insert(-1, "-print_funcs=0")
        cmd += [str(Path(d).resolve()) for d in (extra_corpus or []) if Path(d).is_dir()]
        eff_jobs = max(1, int(jobs or 1))
        eff_workers = max(1, int(workers or 1))
        if eff_workers > 1 and eff_jobs == 1:
            eff_jobs = eff_workers
        elif eff_jobs > 1 and eff_workers == 1:
            eff_workers = eff_jobs

        run_env = dict(SANITIZER_RUNTIME_ENV)
        if extra_env:
            run_env.update(extra_env)
        if fork:
            # Fork mode keeps its per-job directories under TMPDIR; keep them in the scratch.
            cmd[1:1] = [f"-fork={eff_workers}", "-ignore_crashes=1"]
            run_env["TMPDIR"] = str(scratch.resolve())
            waves = 1
        else:
            if eff_workers > 1:
                cmd.insert(1, f"-workers={eff_workers}")
            if eff_jobs > 1:
                cmd.insert(1, f"-jobs={eff_jobs}")
            waves = max(1, (eff_jobs + eff_workers - 1) // eff_workers)
        if dict_file and dict_file.exists():
            sanitized_dict = sanitize_fuzzer_dictionary(dict_file, scratch / f"{dict_file.stem}.sanitized.dict")
            cmd.insert(1, f"-dict={sanitized_dict.resolve()}")

        wall_timeout = max_time * waves + 180
        cpu_mult = max(2, eff_workers + 1)
        oom_before = resources.read_cgroup_oom_kills()
        eff_plateau = True if plateau_enabled is None else bool(plateau_enabled)
        eff_crash_stop = True if stop_on_crash is None else bool(stop_on_crash)
        use_monitor = (
            (eff_plateau or eff_crash_stop)
            and not fork
            and runs is None
            and eff_workers > 1
            and sandbox_exec.run_sandboxed is _facade_attr("_ORIG_RUN_SANDBOXED", _ORIG_RUN_SANDBOXED)
        )
        plateau_stopped = False
        monitor_stats: dict[str, Any] = {}
        fuzz_started = time.monotonic()
        if use_monitor:
            plateau_detector = (
                ExecutionPlateauDetector.from_profile(profile, expected_workers=eff_workers) if eff_plateau else None
            )
            res, plateau_stopped = _facade_attr(
                "_run_sandboxed_with_plateau_monitor", _run_sandboxed_with_plateau_monitor
            )(
                cmd,
                writable=[scratch, corpus_dir, artifacts_dir],
                timeout_s=wall_timeout,
                scratch=scratch,
                detector=plateau_detector,
                poll_interval_s=plateau_poll_interval_s,
                limits=Limits(cpu_seconds=wall_timeout * cpu_mult, ignore_sigpipe=True),
                extra_env=run_env,
                stop_on_crash=eff_crash_stop,
                crash_poll_interval_s=crash_poll_interval_s,
                artifacts_dir=artifacts_dir,
                before_meta=before_meta,
                dispatch_cases=dispatch_cases,
                dispatch_selector=dispatch_selector,
                monitor_stats=monitor_stats,
            )
        else:
            res = sandbox_exec.run_sandboxed(
                cmd,
                writable=[scratch, corpus_dir, artifacts_dir],
                timeout_s=wall_timeout,
                limits=Limits(cpu_seconds=wall_timeout * cpu_mult, ignore_sigpipe=True),
                extra_env=run_env,
            )
        fuzz_s = max(0.0, time.monotonic() - fuzz_started)
        crash_stopped = bool(monitor_stats.get("crash_stopped"))
        job_exits = monitor_stats.get("job_exits") if isinstance(monitor_stats.get("job_exits"), dict) else None
        eff_fuzz_s = (
            effective_worker_fuzz_s(fuzz_s, eff_workers, job_exits)
            if (not fork and waves == 1 and eff_workers > 1 and job_exits)
            else fuzz_s
        )
        oom_after = resources.read_cgroup_oom_kills() if oom_before is not None else None
        oom_delta = max(0, oom_after - oom_before) if (oom_before is not None and oom_after is not None) else None
        MAX_WORKER_LOG_BYTES = 1024 * 1024
        worker_logs: list[str] = []
        for log_path in sorted(scratch.glob("fuzz-*.log")):
            if log_path.is_file():
                try:
                    sz = log_path.stat().st_size
                    if sz <= MAX_WORKER_LOG_BYTES:
                        worker_logs.append(log_path.read_text(encoding="utf-8", errors="replace"))
                    else:
                        with log_path.open("rb") as f:
                            f.seek(sz - MAX_WORKER_LOG_BYTES)
                            tail_bytes = f.read(MAX_WORKER_LOG_BYTES)
                        worker_logs.append(
                            "... [truncated earlier worker log] ...\n" + tail_bytes.decode("utf-8", errors="replace")
                        )
                except OSError:
                    pass
        combined_out = "\n".join([res.stdout, res.stderr, *worker_logs])
        written_names = {Path(m.group("path").strip()).name for m in _TEST_UNIT_WRITTEN_RE.finditer(combined_out)}

        all_artifact_files = [
            p for p in sorted(artifacts_dir.iterdir()) if _artifact_kind(p.name) and p.is_file() and not p.is_symlink()
        ]
        selected_files: list[tuple[Path, bool]] = []
        for p in all_artifact_files:
            if p.name not in before_meta:
                selected_files.append((p, False))
            else:
                old_mtime, old_sha = before_meta[p.name]
                new_mtime = p.stat().st_mtime_ns
                new_sha = sha_fn(p)
                if new_mtime != old_mtime or new_sha != old_sha or p.name in written_names:
                    selected_files.append((p, False))

        # If the fuzzer exited non-zero and hit an identical content-addressed crash artifact
        # within the same filesystem timestamp granularity, collect existing artifacts rather
        # than reporting fuzzer_error with an empty artifacts list.
        if not selected_files and res.returncode != 0 and all_artifact_files:
            selected_files = [(p, True) for p in all_artifact_files]

        replay_started = time.monotonic()
        artifacts: list[dict] = []
        attribution_state: dict = {"built": False, "binary": None}

        def _attribution_binary() -> Path | None:
            if attribution_builder is None:
                return None
            if not attribution_state["built"]:
                attribution_state["built"] = True
                try:
                    attribution_state["binary"] = attribution_builder()
                except Exception:
                    attribution_state["binary"] = None
            return attribution_state["binary"]

        crash_like = sum(1 for p, _ in selected_files if _artifact_kind(p.name) in ("crash", "leak"))
        replayed = 0
        unreplayed = 0
        for p, pre_existing in selected_files:
            kind = _artifact_kind(p.name)
            if not kind:
                continue
            # An `oom-` input is replayed like a crash (mpack run-4: one never was, and kept no outcome).
            # Past the replay budget it is still listed, unreplayed, as before: only crashes and leaks are dropped.
            replay_it = kind in ("crash", "leak", "oom")
            if replay_it:
                if replayed >= _facade_attr("MAX_REPLAYED_CRASHES", MAX_REPLAYED_CRASHES):
                    replay_it = False
                    if kind != "oom":
                        unreplayed += 1
                        continue
                else:
                    replayed += 1
            entry = {
                "artifact": str(p),
                "kind": kind,
                "sha256": sha_fn(p),
                "size_bytes": p.stat().st_size,
                "failure": None,
                "fingerprint": None,
                "reproducible": None,
            }
            if pre_existing:
                entry["pre_existing"] = True
            if replay_it:
                replay = crash_replay.replay_artifact(binary, p, scratch, per_input_timeout=per_input_timeout)
                # The campaign log names one failure; it can only stand for this input if it is the only one.
                # Never for an oom: libFuzzer's out-of-memory is no parsed failure, and an E-ACSL heap-limit
                # abort ends its input as a deadly signal (crash-), so the log's failure or abort is another input's.
                from_log = crash_like == 1 and kind != "oom"
                stub_abort = replay.get("link_stub_abort") or (
                    parse_link_stub_abort(combined_out) if from_log else None
                )
                failure = (
                    None
                    if stub_abort
                    else (replay["failure"] or (parse_runtime_failure(combined_out) if from_log else None))
                )
                entry["reproducible"] = replay["reproduced"]
                entry["replay_log_tail"] = replay["log_tail"]
                eff_frames: list[dict[str, Any]] = list(replay.get("frames") or [])
                entry["frames"] = eff_frames
                entry["failure_source"] = "primary" if failure else None
                if not stub_abort and needs_attribution(failure):
                    san_bin = _attribution_binary()
                    if san_bin is not None:
                        san_replay = crash_replay.replay_artifact(
                            Path(san_bin), p, scratch, per_input_timeout=per_input_timeout
                        )
                        entry["attribution"] = {
                            "source": "sanitizer_replay",
                            "binary": str(san_bin),
                            "reproduced": san_replay["reproduced"],
                            "failure": san_replay["failure"],
                            "out_of_memory": bool(san_replay.get("out_of_memory")),
                        }
                        if san_replay.get("link_stub_abort"):
                            stub_abort = san_replay["link_stub_abort"]
                            failure = None
                        elif san_replay["failure"] and not needs_attribution(san_replay["failure"]):
                            failure = san_replay["failure"]
                            entry["failure_source"] = "sanitizer_replay"
                            eff_frames = list(san_replay.get("frames") or eff_frames)
                entry["failure"] = failure
                if stub_abort is not None:
                    entry["link_stub_abort"] = stub_abort
                elif not failure:
                    # The E-ACSL runtime stopped on its own limit (its tracked heap zone): no target
                    # check failed. Kept as a crash artifact so keep-going skips its case like any
                    # other, but marked, so ingest makes no candidate of it (ledger.cmd_ingest_fuzz).
                    abort = replay.get("resource_abort") or (
                        parse_eacsl_resource_abort(combined_out) if from_log else None
                    )
                    attribution = entry.get("attribution")
                    record = (
                        crash_replay.resource_abort_record(
                            abort, attribution if isinstance(attribution, dict) else None, kind
                        )
                        if abort
                        else None
                    )
                    if record is not None:
                        entry["eacsl_resource_abort"] = record
                if failure:
                    entry["fingerprint"] = make_fingerprint(
                        failure["file"],
                        failure["function"],
                        failure["alarm_kind"] or failure["kind"],
                        failure["predicate"],
                    )
                    if _is_harness_self_fault(failure, eff_frames):
                        entry["harness_self_fault"] = True
            artifacts.append(entry)
        replay_s = max(0.0, time.monotonic() - replay_started)

        raw_crashes = [
            {
                "artifact": a.get("artifact"),
                "kind": a.get("kind"),
                "fingerprint": a.get("fingerprint"),
                "pre_existing": bool(a.get("pre_existing")),
                "reproducible": a.get("reproducible"),
            }
            for a in artifacts
        ]
        # P7d: if container OOM kills increased during libFuzzer execution, drop artifacts lacking
        # any parsed failure or libFuzzer OOM/sanitizer report so container kills never become findings.
        container_oom_dropped = 0
        if oom_delta and oom_delta > 0:
            kept_after_oom: list[dict] = []
            for a in artifacts:
                if a.get("failure") is None and a.get("kind") != "oom" and not a.get("link_stub_abort"):
                    container_oom_dropped += 1
                    continue
                kept_after_oom.append(a)
            artifacts = kept_after_oom

        artifacts, omitted = _collapse_duplicate_artifacts(artifacts)
        eff_rc = 0 if (plateau_stopped and not artifacts and not res.timed_out) else res.returncode
        status = classify_campaign(eff_rc, res.timed_out, artifacts)
        if oom_delta and oom_delta > 0 and container_oom_dropped > 0 and status in ("fuzzer_error", "clean"):
            status = "container_oom"

        if plateau_stopped and not artifacts:
            stopped_reason = "plateau"
            cpu_saved_s = round(max(0.0, float(max_time) - fuzz_s) * eff_workers, 3)
        elif artifacts or status in ("crash_found", "timeout_found", "oom_found"):
            stopped_reason = "crash"
            cpu_saved_s = 0.0
        else:
            stopped_reason = "budget"
            cpu_saved_s = 0.0

        telemetry_streams = [f"{res.stdout}\n{res.stderr}", *worker_logs]
        telemetry = parse_libfuzzer_telemetry(
            telemetry_streams,
            build_s=0.0,
            fuzz_s=fuzz_s,
            replay_s=replay_s,
            oom_kills_delta=oom_delta,
        )
        out: dict[str, Any] = {
            "status": status,
            "returncode": res.returncode,
            "timed_out": res.timed_out,
            "sandbox": res.sandbox,
            "artifacts": artifacts,
            "fuzz_s": round(fuzz_s, 3),
            "replay_s": round(replay_s, 3),
            "stopped_reason": stopped_reason,
            "cpu_saved_s": cpu_saved_s,
            "telemetry": telemetry,
            "log_tail": combined_out[-4000:],
            "_executed_inputs": libfuzzer_executed_inputs(combined_out),
            "_raw_crashes": raw_crashes,
        }
        if fork:
            out["fork"] = eff_workers
        if crash_stopped:
            out["crash_stopped"] = True
        if eff_fuzz_s < fuzz_s:
            out["effective_fuzz_s"] = round(eff_fuzz_s, 3)
        if omitted or unreplayed:
            out["artifacts_omitted"] = {"duplicates": omitted, "not_replayed": unreplayed}
        return out
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def run_floor_pass(
    binary: Path,
    corpus_dir: Path,
    artifacts_dir: Path,
    *,
    n_cases: int,
    selector: str,
    supports_only_case: bool,
    profile: str = "standard",
    extra_corpus: Sequence[Path] = (),
    smoke_skipped: Sequence[int] = (),
    dict_file: Path | None = None,
    per_input_timeout: int = DEFAULT_PER_INPUT_TIMEOUT_S,
    rss_limit_mb: int = FUZZ_RSS_LIMIT_MB,
    module: str = "",
    blinding_threshold: int = BLINDING_CASE_THRESHOLD,
    max_restarts: int = FLOOR_PASS_MAX_RESTARTS,
    runs_override: int | None = None,
    safety_time_override: int | None = None,
    campaign_runner=None,
    single_process: dict[str, str] | None = None,
) -> dict[str, Any]:
    """
    P6a per-case floor pass for multi-case dispatch harnesses under FRAMAC_FUZZ_EXPLORE_JUDGE.
    Isolates each non-smoke-skipped case via `FRAMAC_FUZZ_ONLY_CASE=<k>` (falling back to
    `FRAMAC_FUZZ_SKIP_CASES` + a bootstrap selector seed for legacy harnesses), merges grown
    per-case corpora into `corpus_dir` with normalized selector bytes, detects per-case blinding
    (`K_case = 16`), and returns peak per-worker RSS for P7b/P7c sizing.
    """
    runner = campaign_runner or _facade_attr("run_fuzz_campaign", run_fuzz_campaign)
    prof = (profile or "standard").strip().lower()
    default_runs, default_safety = FLOOR_PASS_BY_PROFILE.get(prof, FLOOR_PASS_BY_PROFILE["standard"])
    case_runs = max(1, int(runs_override if runs_override is not None else default_runs))
    case_safety_s = max(1, int(safety_time_override if safety_time_override is not None else default_safety))
    smoke_set = {int(c) for c in smoke_skipped if 0 <= int(c) < n_cases}
    width = dispatch_selector_width(selector)

    # Partition existing seeds/imported inputs once by dispatch case.
    seeds_by_case: dict[int, list[Path]] = {k: [] for k in range(n_cases)}
    for root in (corpus_dir, *extra_corpus):
        p = Path(root)
        if not p.is_dir():
            continue
        for f in sorted(p.iterdir()):
            if not f.is_file() or f.is_symlink() or f.name.startswith("."):
                continue
            c = _file_dispatch_case(f, n_cases, selector)
            if c is not None and 0 <= c < n_cases:
                seeds_by_case[c].append(f)

    tracker = CaseBlindingTracker(threshold=blinding_threshold)
    case_results: list[dict[str, Any]] = []
    all_artifacts: list[dict[str, Any]] = []
    telemetries: list[dict[str, Any]] = []
    skip_for_shared: set[int] = set(smoke_set)
    peak_per_worker_mb: float | int | None = None
    floor_started = time.monotonic()

    scratch_root = Path(tempfile.mkdtemp(prefix=f"floor_{module or 'mod'}_"))
    try:
        for k in range(n_cases):
            if k in smoke_set:
                case_results.append(
                    {
                        "case": k,
                        "status": "smoke_skipped",
                        "attempts": 0,
                        "reached_executions": 0,
                        "edges": 0,
                        "corpus_files": 0,
                        "peak_rss_mb": None,
                        "fingerprints": [],
                    }
                )
                continue

            case_corpus = scratch_root / f"case_{k}" / "corpus"
            case_seeds = scratch_root / f"case_{k}" / "seeds"
            case_corpus.mkdir(parents=True, exist_ok=True)
            case_seeds.mkdir(parents=True, exist_ok=True)
            for idx, seed_path in enumerate(seeds_by_case.get(k) or []):
                with contextlib.suppress(OSError):
                    shutil.copy2(seed_path, case_seeds / f"s{idx}_{seed_path.name}")
            if not supports_only_case and not any(case_seeds.iterdir()):
                (case_seeds / f"bootstrap_case_{k}").write_bytes(_encode_dispatch_selector(k, selector))

            if supports_only_case:
                case_env = {DISPATCH_ONLY_CASE_ENV: str(k)}
            else:
                others = [c for c in range(n_cases) if c != k]
                case_env = {DISPATCH_SKIP_MACRO: format_skip_cases_env(others)}

            remaining_runs = case_runs
            restarts = 0
            case_attempts = 0
            case_edges = 0
            case_peak_rss: float | int | None = None
            case_fps: list[str] = []
            case_crashed = False
            case_blinded = False
            case_hit_safety = False
            case_seed_val = derive_seed(binary, f"{module}:floor:{k}")

            while remaining_runs > 0:
                sp_kwargs: dict[str, Any] = (
                    {"single_process_reason": single_process.get("reason")} if single_process is not None else {}
                )
                run = runner(
                    binary,
                    case_corpus,
                    artifacts_dir,
                    case_safety_s,
                    dict_file=dict_file,
                    per_input_timeout=per_input_timeout,
                    rss_limit_mb=rss_limit_mb,
                    extra_corpus=[case_seeds],
                    jobs=1,
                    workers=1,
                    fork=False,
                    extra_env=case_env,
                    runs=remaining_runs,
                    seed=case_seed_val + restarts,
                    **sp_kwargs,
                )
                if single_process is not None and run.get("single_process_reason") and "reason" not in single_process:
                    single_process["reason"] = str(run["single_process_reason"])
                tel = run.get("telemetry")
                if isinstance(tel, dict):
                    telemetries.append(tel)
                    execs = int(tel.get("total_executions") or 0)
                    case_attempts += execs
                    case_edges = max(case_edges, int(tel.get("max_cov") or 0))
                    rss = tel.get("peak_rss_mb")
                    if isinstance(rss, (int, float)) and not isinstance(rss, bool):
                        case_peak_rss = rss if case_peak_rss is None else max(case_peak_rss, rss)
                        peak_per_worker_mb = rss if peak_per_worker_mb is None else max(peak_per_worker_mb, rss)
                else:
                    execs = 0

                arts = [a for a in (run.get("artifacts") or []) if not a.get("pre_existing")]
                raw_crashes = run.get("_raw_crashes")
                crash_list = (
                    [r for r in raw_crashes if isinstance(r, dict) and not r.get("pre_existing")]
                    if isinstance(raw_crashes, list)
                    else arts
                )
                for a in arts:
                    all_artifacts.append(a)
                    if a.get("fingerprint") and str(a["fingerprint"]) not in case_fps:
                        case_fps.append(str(a["fingerprint"]))

                if not crash_list and run.get("status") == "clean":
                    if execs > 0:
                        tracker.record_pass(k)
                    if execs < remaining_runs and float(run.get("fuzz_s") or 0.0) >= case_safety_s:
                        case_hit_safety = True
                    break

                if crash_list:
                    case_crashed = True
                    if execs > len(crash_list):
                        tracker.record_pass(k)
                    for cr in crash_list:
                        if tracker.record_crash(k, cr.get("fingerprint")):
                            case_blinded = True
                    if case_blinded or tracker.is_blinded(k):
                        case_blinded = True
                        break
                    restarts += 1
                    remaining_runs = max(0, remaining_runs - max(1, execs))
                    # Allow up to blinding_threshold probes when 0 passes so blinding is detected cleanly,
                    # otherwise cap restarts at max_restarts (4).
                    allowed_restarts = blinding_threshold if tracker.passes_of(k) == 0 else max_restarts
                    if restarts >= allowed_restarts:
                        break
                    continue

                # Non-crash failure (fuzzer_error / insufficient_memory / timeout)
                if run.get("timed_out"):
                    case_hit_safety = True
                break

            # Merge case_corpus into shared corpus_dir with normalized selector bytes.
            corpus_dir.mkdir(parents=True, exist_ok=True)
            merged_files = 0
            sel_prefix = _encode_dispatch_selector(k, selector)
            for cf in sorted(case_corpus.iterdir()):
                if not cf.is_file() or cf.is_symlink() or cf.name.startswith("."):
                    continue
                with contextlib.suppress(OSError):
                    raw_bytes = cf.read_bytes()
                    if len(raw_bytes) >= width:
                        norm = sel_prefix + raw_bytes[width:]
                    else:
                        norm = sel_prefix + raw_bytes
                    digest = hashlib.sha256(norm).hexdigest()
                    dest = corpus_dir / f"floor_c{k}_{digest[:16]}"
                    if not dest.exists():
                        dest.write_bytes(norm)
                    merged_files += 1

            if case_blinded:
                c_status = "blinded"
                skip_for_shared.add(k)
            elif case_crashed:
                c_status = "crashing"
                skip_for_shared.add(k)
            elif case_hit_safety or (
                case_attempts > 0 and case_edges == 0 and merged_files == 0 and restarts >= max_restarts
            ):
                c_status = "floor_not_reached"
            else:
                c_status = "ok"

            case_results.append(
                {
                    "case": k,
                    "status": c_status,
                    "attempts": case_attempts,
                    "reached_executions": case_attempts,
                    "edges": case_edges,
                    "corpus_files": merged_files,
                    "peak_rss_mb": case_peak_rss,
                    "fingerprints": case_fps,
                }
            )
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)

    floor_s = max(0.0, time.monotonic() - floor_started)
    merged_tel = merge_telemetry(telemetries, floor_s=floor_s)
    return {
        "cases": case_results,
        "artifacts": all_artifacts,
        "blinded_cases": tracker.blinded_cases_report(),
        "skip_for_shared": sorted(skip_for_shared),
        "peak_per_worker_mb": peak_per_worker_mb,
        "floor_s": round(floor_s, 3),
        "telemetry": merged_tel,
    }
