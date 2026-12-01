"""Per-obligation anti-collapse guards, 2D Pareto frontier, hypervolume, RuleH/ladder configs, and Step 0 gate."""

from __future__ import annotations

import copy
import math
from typing import Any

SCHEMA_VERSION = 1
MAX_PRUNED_STMTS_RATIO = 0.20
MIN_STEP0_TARGETS = 6
MIN_STEP0_PASSING_TARGETS = 3
MIN_CONCENTRATION_SHARE = 0.50
MIN_CPU_DOMINANCE_BASELINE_S = 15.0
MIN_CPU_DOMINANCE_REDUCTION = 0.30
MIN_ALARM_DOMINANCE_GAIN = 0.10
MIN_SEARCH_HEADROOM_CPU = 0.15
MIN_SEARCH_HEADROOM_ALARM = 0.10
RULEH_CAPTURE_PIVOT_RATIO = 0.80
STEP0_CPU_BUDGETS_S: tuple[float, ...] = (30.0, 60.0, 120.0)

_NEVER_BOOST_NAMES: frozenset[str] = frozenset({"main", "eva_main"})
_LIBC_BUILTIN_PREFIXES: tuple[str, ...] = ("Frama_C_", "__fc_", "__builtin_")


def _is_libc_or_builtin(fn: str) -> bool:
    return fn.startswith(_LIBC_BUILTIN_PREFIXES)


def _key_function(key: str) -> str | None:
    parts = key.split("#", 4)
    if len(parts) < 3:
        return None
    fn = parts[2].strip()
    return fn if fn else None


def _finite_nonneg_float(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        num = float(value)
    except TypeError, ValueError:
        return None
    if not math.isfinite(num) or num < 0.0:
        return None
    return num


def _make_contract_a_config(
    *,
    precision: int | None = 2,
    auto_loop_unroll: int | None = None,
    value_tier: str = "inherit",
    octagon_through_calls: bool = False,
    slevel: int | None = None,
    partition_path: int | None = None,
    split_return: str | None = None,
    extra_domains: list[str] | None = None,
    boost: dict[str, dict[str, Any]] | None = None,
    throttle: dict[str, str] | None = None,
) -> dict[str, Any]:
    global_cfg: dict[str, Any] = {
        "precision": precision,
        "value_tier": value_tier,
        "octagon_through_calls": octagon_through_calls,
    }
    if auto_loop_unroll is not None:
        global_cfg["auto_loop_unroll"] = auto_loop_unroll
    if slevel is not None:
        global_cfg["slevel"] = slevel
    if partition_path is not None:
        global_cfg["partition_path"] = partition_path
    if split_return is not None:
        global_cfg["split_return"] = split_return
    if extra_domains is not None:
        global_cfg["extra_domains"] = list(extra_domains)

    return {
        "schema_version": SCHEMA_VERSION,
        "allow_experimental": False,
        "global": global_cfg,
        "boost": copy.deepcopy(boost) if boost else {},
        "throttle": dict(throttle) if throttle else {},
    }


def audit_trial_transition(
    baseline_trial: dict[str, Any],
    candidate_trial: dict[str, Any],
    *,
    entry_fn: str | None = None,
) -> dict[str, Any]:
    """Audit a candidate trial against a baseline trial under Section 4.2 anti-collapse guards.

    Returns a verdict dictionary distinguishing genuinely discharged alarms (`discharged_reached`),
    valid dead-branch pruning (`pruned_dead_branch`), and alarms masked by new `Invalid` stops
    (`masked_by_invalid`, added back into `effective_unknown_alarms`).
    """
    reasons: list[str] = []

    cand_status = candidate_trial.get("status")
    cand_exit = candidate_trial.get("exit_code")
    cand_degen = bool(candidate_trial.get("degenerated", False))
    cand_summary = bool(candidate_trial.get("has_analysis_summary", False))

    if cand_status != "ok":
        reasons.append(f"status={cand_status}")
    if cand_exit != 0:
        reasons.append(f"exit_code={cand_exit}")
    if cand_degen:
        reasons.append("degenerated")
    if not cand_summary:
        reasons.append("missing_analysis_summary")

    base_metrics = baseline_trial.get("metrics") or {}
    cand_metrics = candidate_trial.get("metrics") or {}
    base_obs = baseline_trial.get("obligations") or {}
    cand_obs = candidate_trial.get("obligations") or {}

    base_stmts = int(base_metrics.get("statements_reached", 0))
    cand_stmts = int(cand_metrics.get("statements_reached", 0))
    cand_funcs = int(cand_metrics.get("functions_analyzed", 0))
    base_reached_by_fn: dict[str, int] = {
        str(k): int(v) for k, v in (base_metrics.get("reached_stmts_by_fn") or {}).items()
    }
    cand_reached_by_fn: dict[str, int] = {
        str(k): int(v) for k, v in (cand_metrics.get("reached_stmts_by_fn") or {}).items()
    }

    if isinstance(cand_metrics.get("entry_reached"), bool):
        entry_reached = bool(cand_metrics["entry_reached"])
    elif entry_fn:
        if cand_reached_by_fn:
            entry_reached = cand_reached_by_fn.get(entry_fn, 0) > 0
        else:
            entry_reached = cand_stmts > 0 and cand_funcs > 0
    else:
        entry_reached = cand_stmts > 0 or cand_funcs > 0

    if not entry_reached:
        reasons.append("entry_not_reached")

    base_unknown_keys = set(base_obs.get("unknown_keys") or ())
    cand_unknown_keys = set(cand_obs.get("unknown_keys") or ())
    base_unknown_count = int(base_obs.get("target_unknown_count", len(base_unknown_keys)))
    cand_unknown_count = int(cand_obs.get("target_unknown_count", len(cand_unknown_keys)))

    base_invalid_keys = set(base_obs.get("invalid_keys") or ())
    cand_invalid_keys = set(cand_obs.get("invalid_keys") or ())
    base_invalid_count = int(base_obs.get("invalid_count", len(base_invalid_keys)))
    cand_invalid_count = int(cand_obs.get("invalid_count", len(cand_invalid_keys)))
    new_invalid_keys = cand_invalid_keys - base_invalid_keys
    has_new_invalid = (cand_invalid_count > base_invalid_count) or bool(new_invalid_keys)

    base_nonterm = set(base_metrics.get("non_terminating_functions") or ())
    cand_nonterm = set(cand_metrics.get("non_terminating_functions") or ())
    new_nonterm = cand_nonterm - base_nonterm

    invalid_induced_stop = False
    if new_nonterm:
        if has_new_invalid:
            invalid_induced_stop = True
        else:
            reasons.append(f"new_non_terminating_functions:{','.join(sorted(new_nonterm))}")

    if base_stmts > 0:
        pruned_branch_ratio = round(max(0.0, (base_stmts - cand_stmts) / base_stmts), 6)
    else:
        base_cov = float(base_metrics.get("coverage_estimate_pct", 0.0) or 0.0)
        cand_cov = float(cand_metrics.get("coverage_estimate_pct", 0.0) or 0.0)
        if base_cov > 0.0:
            pruned_branch_ratio = round(max(0.0, (base_cov - cand_cov) / base_cov), 6)
        else:
            pruned_branch_ratio = 0.0

    # Classify vanished Unknown alarms.
    discharged_reached = 0
    pruned_dead_branch = 0
    masked_by_invalid = 0

    stmts_dropped_globally = base_stmts > 0 and cand_stmts < base_stmts

    if base_unknown_keys:
        vanished_keys = base_unknown_keys - cand_unknown_keys
        for key in vanished_keys:
            if key in cand_invalid_keys:
                # Directly promoted from Unknown to Invalid (precision finding, not downstream masking).
                discharged_reached += 1
                continue

            fn = _key_function(key)
            if fn is not None and fn in base_reached_by_fn:
                fn_stmts_maintained = cand_reached_by_fn.get(fn, 0) >= base_reached_by_fn[fn]
            else:
                fn_stmts_maintained = not stmts_dropped_globally

            fn_nonterm = fn is not None and fn in new_nonterm
            if fn_stmts_maintained and not fn_nonterm:
                discharged_reached += 1
            elif has_new_invalid or invalid_induced_stop or bool(new_nonterm):
                masked_by_invalid += 1
            else:
                pruned_dead_branch += 1
    else:
        vanished_count = max(0, base_unknown_count - cand_unknown_count)
        if vanished_count > 0:
            if (not stmts_dropped_globally) and not new_nonterm:
                discharged_reached = vanished_count
            elif has_new_invalid or invalid_induced_stop or bool(new_nonterm):
                masked_by_invalid = vanished_count
            else:
                pruned_dead_branch = vanished_count

    if pruned_branch_ratio > MAX_PRUNED_STMTS_RATIO:
        reasons.append(f"statements_reached_drop_gt_20pct:{pruned_branch_ratio:.4f}")

    # Failed/degenerated trials cannot claim reduced alarms.
    completion_failed = (cand_status != "ok") or (cand_exit != 0) or cand_degen or (not cand_summary)
    if completion_failed:
        effective_unknown_alarms = max(cand_unknown_count + masked_by_invalid, base_unknown_count)
    else:
        effective_unknown_alarms = cand_unknown_count + masked_by_invalid

    accepted = len(reasons) == 0

    return {
        "accepted": accepted,
        "reasons": reasons,
        "discharged_reached": discharged_reached,
        "pruned_dead_branch": pruned_dead_branch,
        "masked_by_invalid": masked_by_invalid,
        "effective_unknown_alarms": effective_unknown_alarms,
        "pruned_branch_ratio": pruned_branch_ratio,
        "invalid_induced_stop": invalid_induced_stop,
        "entry_reached": entry_reached,
    }


def _trial_basic_ok(trial: dict[str, Any]) -> bool:
    if trial.get("status") != "ok":
        return False
    if trial.get("exit_code") != 0:
        return False
    if bool(trial.get("degenerated", False)):
        return False
    if not bool(trial.get("has_analysis_summary", False)):
        return False
    audit = trial.get("audit")
    if isinstance(audit, dict) and audit.get("accepted") is False:
        return False
    return True


def _extract_effective_alarms(trial: dict[str, Any]) -> int:
    if "effective_unknown_alarms" in trial and trial["effective_unknown_alarms"] is not None:
        return int(trial["effective_unknown_alarms"])
    audit = trial.get("audit")
    if isinstance(audit, dict) and "effective_unknown_alarms" in audit:
        return int(audit["effective_unknown_alarms"])
    obs = trial.get("obligations") or {}
    if "target_unknown_count" in obs:
        return int(obs["target_unknown_count"])
    return len(obs.get("unknown_keys") or ())


def compute_pareto_frontier(
    trials: list[dict[str, Any]],
    baseline_trial: dict[str, Any] | None = None,
    *,
    entry_fn: str | None = None,
) -> list[dict[str, Any]]:
    """Compute the 2D non-dominated frontier minimizing `(effective_unknown_alarms, cpu_time_s)`."""
    evaluated: list[tuple[int, float, str, dict[str, Any]]] = []

    for idx, trial in enumerate(trials):
        cpu_s = _finite_nonneg_float(trial.get("cpu_time_s"))
        if cpu_s is None:
            continue

        entry = dict(trial)
        if baseline_trial is not None:
            audit = audit_trial_transition(baseline_trial, trial, entry_fn=entry_fn)
            if not audit["accepted"]:
                continue
            eff_alarms = int(audit["effective_unknown_alarms"])
            entry["audit"] = audit
            entry["effective_unknown_alarms"] = eff_alarms
        else:
            if not _trial_basic_ok(trial):
                continue
            eff_alarms = _extract_effective_alarms(trial)
            entry["effective_unknown_alarms"] = eff_alarms

        tid = str(entry.get("trial_id") or f"trial_{idx}")
        evaluated.append((eff_alarms, cpu_s, tid, entry))

    if not evaluated:
        return []

    evaluated.sort(key=lambda item: (item[0], item[1], item[2]))

    frontier: list[dict[str, Any]] = []
    best_cpu = math.inf
    last_pair: tuple[int, float] | None = None

    for eff_alarms, cpu_s, _tid, entry in evaluated:
        if cpu_s < best_cpu:
            frontier.append(entry)
            best_cpu = cpu_s
            last_pair = (eff_alarms, cpu_s)
        elif last_pair == (eff_alarms, cpu_s):
            # Exact ties are mutually non-dominated.
            frontier.append(entry)

    return frontier


def compute_hypervolume(frontier: list[dict[str, Any]], ref_point: tuple[float, float]) -> float:
    """Compute exact 2D dominated hypervolume wrt `ref_point = (max_alarms, max_cpu_s)`."""
    ref_x = float(ref_point[0])
    ref_y = float(ref_point[1])
    if not math.isfinite(ref_x) or not math.isfinite(ref_y):
        return 0.0

    points: list[tuple[float, float]] = []
    for trial in frontier:
        cpu_s = _finite_nonneg_float(trial.get("cpu_time_s"))
        if cpu_s is None:
            continue
        x = float(_extract_effective_alarms(trial))
        if x < ref_x and cpu_s < ref_y:
            points.append((x, cpu_s))

    if not points:
        return 0.0

    points.sort(key=lambda pt: (pt[0], pt[1]))

    hv = 0.0
    prev_y = ref_y
    for x, y in points:
        if y < prev_y:
            hv += (ref_x - x) * (prev_y - y)
            prev_y = y

    return round(hv, 6)


def generate_ruleh_configs(
    hotspot_profile: dict[str, Any],
    *,
    p_hi_precision: int = 4,
    p2_cpu_time_s: float = 0.0,
    call_graph: dict[str, list[str]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Generate deterministic Contract A JSON configs: `RuleH-Boost`, `RuleH-Throttle`, `RuleH-Both`."""
    boost_precision = 1 if p2_cpu_time_s > 30.0 else 2
    throttle_precision = p_hi_precision if 1 <= p_hi_precision <= 11 else 5

    ast_list = hotspot_profile.get("ast_defined_functions") or []
    ast_set = {fn for fn in ast_list if isinstance(fn, str) and not _is_libc_or_builtin(fn)}
    boost_candidates = [
        fn
        for fn in (hotspot_profile.get("boost_candidates") or [])
        if isinstance(fn, str) and (not ast_set or fn in ast_set) and fn not in _NEVER_BOOST_NAMES
    ]
    throttle_candidates = [
        fn
        for fn in (hotspot_profile.get("throttle_candidates") or [])
        if isinstance(fn, str) and (not ast_set or fn in ast_set) and fn not in _NEVER_BOOST_NAMES
    ]

    boost_map: dict[str, dict[str, Any]] = {}
    for fn in boost_candidates[:5]:
        boost_map[fn] = {
            "slevel": 200,
            "auto_partition_path": 2,
            "split_return": "inherit",
            "domain_bundle": "octagon_subtree",
            "equality_through_calls": "none",
        }

    # Enable `split_return="auto"` on callees of alarm sites with `slevel >= 50`.
    if call_graph:
        alarm_counts = hotspot_profile.get("alarm_counts_by_fn") or {}
        alarm_fns = [
            fn for fn, cnt in sorted(alarm_counts.items(), key=lambda kv: (-int(kv[1]), str(kv[0]))) if int(cnt) > 0
        ]
        for alarm_fn in alarm_fns:
            for callee in call_graph.get(alarm_fn, ()):
                if not isinstance(callee, str) or _is_libc_or_builtin(callee) or callee in _NEVER_BOOST_NAMES:
                    continue
                if ast_set and callee not in ast_set:
                    continue
                if callee in boost_map:
                    boost_map[callee]["split_return"] = "auto"
                    boost_map[callee]["slevel"] = max(int(boost_map[callee].get("slevel") or 0), 50)
                elif len(boost_map) < 6:
                    boost_map[callee] = {
                        "slevel": 50,
                        "auto_partition_path": 0,
                        "split_return": "auto",
                        "domain_bundle": "none",
                        "equality_through_calls": "none",
                    }
                if alarm_fn in boost_map:
                    boost_map[alarm_fn]["slevel"] = max(int(boost_map[alarm_fn].get("slevel") or 0), 50)

    throttle_map: dict[str, str] = {fn: "full_throttle" for fn in throttle_candidates[:3]}
    both_throttle_map: dict[str, str] = {fn: mode for fn, mode in throttle_map.items() if fn not in boost_map}

    ruleh_boost = _make_contract_a_config(
        precision=boost_precision,
        value_tier="inherit",
        octagon_through_calls=False,
        boost=boost_map,
        throttle={},
    )
    ruleh_throttle = _make_contract_a_config(
        precision=throttle_precision,
        value_tier="inherit",
        octagon_through_calls=False,
        boost={},
        throttle=throttle_map,
    )
    ruleh_both = _make_contract_a_config(
        precision=boost_precision,
        value_tier="inherit",
        octagon_through_calls=False,
        boost=boost_map,
        throttle=both_throttle_map,
    )

    return {
        "RuleH-Boost": ruleh_boost,
        "RuleH-Throttle": ruleh_throttle,
        "RuleH-Both": ruleh_both,
    }


def generate_single_global_knob_configs() -> dict[str, dict[str, Any]]:
    """Generate Contract A configs for single-global-knob extensions over `P2`."""
    return {
        "P2+octagon": _make_contract_a_config(
            precision=2,
            value_tier="inherit",
            octagon_through_calls=False,
            extra_domains=["octagon"],
        ),
        "P2+split_return_auto": _make_contract_a_config(
            precision=2,
            value_tier="inherit",
            octagon_through_calls=False,
            split_return="auto",
        ),
        "P2+value_tier_high": _make_contract_a_config(
            precision=2,
            value_tier="high",
            octagon_through_calls=False,
        ),
    }


def generate_ladder_configs(
    hotspot_profile: dict[str, Any],
    *,
    top_k_perfn: int = 8,
) -> dict[str, dict[str, Any]]:
    """Generate deterministic `eva_tuning`-style ladder Contract A configs."""
    ast_list = hotspot_profile.get("ast_defined_functions") or []
    ast_set = {fn for fn in ast_list if isinstance(fn, str) and not _is_libc_or_builtin(fn)}
    alarm_counts = hotspot_profile.get("alarm_counts_by_fn") or {}
    ranked_alarm_fns = [
        fn
        for fn, cnt in sorted(alarm_counts.items(), key=lambda kv: (-int(kv[1]), str(kv[0])))
        if int(cnt) > 0 and (not ast_set or fn in ast_set) and not _is_libc_or_builtin(fn)
    ]

    perfn_boost: dict[str, dict[str, Any]] = {
        fn: {
            "slevel": 1000,
            "auto_partition_path": 0,
            "split_return": "inherit",
            "domain_bundle": "none",
            "equality_through_calls": "none",
        }
        for fn in ranked_alarm_fns[: max(0, top_k_perfn)]
    }

    return {
        "ladder_slevel": _make_contract_a_config(
            precision=2,
            slevel=1000,
            value_tier="inherit",
            octagon_through_calls=False,
        ),
        "ladder_unroll": _make_contract_a_config(
            precision=2,
            auto_loop_unroll=256,
            value_tier="inherit",
            octagon_through_calls=False,
        ),
        "ladder_history": _make_contract_a_config(
            precision=2,
            partition_path=2,
            slevel=500,
            value_tier="inherit",
            octagon_through_calls=False,
        ),
        "ladder_values": _make_contract_a_config(
            precision=2,
            value_tier="high",
            octagon_through_calls=False,
        ),
        "ladder_relational": _make_contract_a_config(
            precision=2,
            value_tier="inherit",
            octagon_through_calls=True,
            extra_domains=["octagon"],
        ),
        "ladder_returns": _make_contract_a_config(
            precision=2,
            split_return="auto",
            slevel=500,
            value_tier="inherit",
            octagon_through_calls=False,
        ),
        "ladder_perfn": _make_contract_a_config(
            precision=2,
            value_tier="inherit",
            octagon_through_calls=False,
            boost=perfn_boost,
        ),
    }


def _best_cpu_reduction_over_ref(
    candidate_frontier: list[dict[str, Any]],
    ref_frontier: list[dict[str, Any]],
    *,
    min_ref_cpu_s: float = 0.0,
) -> tuple[float, float]:
    """Return `(max_cpu_reduction, matched_ref_cpu_s)` at equal or fewer effective unknown alarms."""
    best_red = 0.0
    matched_ref_cpu = 0.0

    for cand in candidate_frontier:
        cand_alarms = _extract_effective_alarms(cand)
        cand_cpu = _finite_nonneg_float(cand.get("cpu_time_s"))
        if cand_cpu is None:
            continue
        # Compare against Pareto-optimal reference points whose alarms `cand` matches or beats
        # (`cand_alarms <= ref_alarms`). Because `ref_frontier` is non-dominated, beating any
        # such `ref` by >= 30% CPU time means `cand` strictly dominates that frontier point.
        for ref in ref_frontier:
            ref_alarms = _extract_effective_alarms(ref)
            if cand_alarms > ref_alarms:
                continue
            ref_cpu = _finite_nonneg_float(ref.get("cpu_time_s"))
            if ref_cpu is None or ref_cpu < min_ref_cpu_s or ref_cpu <= 0.0:
                continue
            red = (ref_cpu - cand_cpu) / ref_cpu
            if red > best_red:
                best_red = red
                matched_ref_cpu = ref_cpu

    return round(best_red, 6), round(matched_ref_cpu, 6)


def _best_alarm_gain_over_ref(
    candidate_frontier: list[dict[str, Any]],
    ref_frontier: list[dict[str, Any]],
    baseline_alarms: int,
    *,
    budgets_s: tuple[float, ...] = STEP0_CPU_BUDGETS_S,
) -> float:
    """Return max fractional additional discharged Unknown alarms within the same CPU budget."""
    best_gain = 0.0
    for budget in budgets_s:
        cand_in_budget = [
            t for t in candidate_frontier if (_finite_nonneg_float(t.get("cpu_time_s")) or math.inf) <= budget
        ]
        ref_in_budget = [t for t in ref_frontier if (_finite_nonneg_float(t.get("cpu_time_s")) or math.inf) <= budget]
        if not cand_in_budget or not ref_in_budget:
            continue

        best_cand_u = min(_extract_effective_alarms(t) for t in cand_in_budget)
        best_ref_u = min(_extract_effective_alarms(t) for t in ref_in_budget)
        if best_cand_u >= best_ref_u:
            continue

        ref_discharged = max(0, baseline_alarms - best_ref_u)
        cand_discharged = max(0, baseline_alarms - best_cand_u)
        if ref_discharged > 0:
            gain = (cand_discharged - ref_discharged) / ref_discharged
        elif best_ref_u > 0:
            gain = (best_ref_u - best_cand_u) / best_ref_u
        else:
            gain = 0.0

        if gain > best_gain:
            best_gain = gain

    return round(best_gain, 6)


def _evaluate_single_target_summary(summary: dict[str, Any]) -> dict[str, Any]:
    target = str(summary.get("target") or summary.get("slug") or "unknown")
    raw_conc = summary.get("concentration")
    conc: dict[str, Any] = raw_conc if isinstance(raw_conc, dict) else {}

    alarm_conc = float(
        conc.get(
            "top20pct_alarm_share",
            summary.get("top20pct_alarm_share", summary.get("top25pct_alarm_share", 0.0)),
        )
        or 0.0
    )
    time_conc = float(
        conc.get(
            "top20pct_time_share",
            summary.get("top20pct_time_share", summary.get("top25pct_time_share", 0.0)),
        )
        or 0.0
    )
    concentration_ok = (alarm_conc >= MIN_CONCENTRATION_SHARE) or (time_conc >= MIN_CONCENTRATION_SHARE)

    ruleh_capture_ratio: float | None = None

    # Support either raw trial lists OR pre-computed summary metrics.
    if "global_trials" in summary:
        baseline_trial = summary.get("baseline_trial") or summary.get("p1_trial")
        entry_fn = summary.get("entry_fn")
        global_trials = list(summary.get("global_trials") or [])
        ruleh_trials = list(summary.get("ruleh_trials") or []) + list(summary.get("ladder_trials") or [])
        probe_trials = list(summary.get("probe_trials") or [])

        global_frontier = compute_pareto_frontier(global_trials, baseline_trial=baseline_trial, entry_fn=entry_fn)
        ruleh_frontier = compute_pareto_frontier(ruleh_trials, baseline_trial=baseline_trial, entry_fn=entry_fn)
        probe_frontier = compute_pareto_frontier(probe_trials, baseline_trial=baseline_trial, entry_fn=entry_fn)
        perfn_frontier = compute_pareto_frontier(
            ruleh_trials + probe_trials, baseline_trial=baseline_trial, entry_fn=entry_fn
        )
        global_plus_ruleh_frontier = compute_pareto_frontier(
            global_trials + ruleh_trials, baseline_trial=baseline_trial, entry_fn=entry_fn
        )

        if baseline_trial is not None:
            baseline_alarms = _extract_effective_alarms(baseline_trial)
        elif global_frontier:
            baseline_alarms = max(_extract_effective_alarms(t) for t in global_frontier)
        else:
            baseline_alarms = 0

        cpu_red, matched_ref_cpu = _best_cpu_reduction_over_ref(
            perfn_frontier,
            global_frontier,
            min_ref_cpu_s=MIN_CPU_DOMINANCE_BASELINE_S,
        )
        baseline_cpu_s = max(
            matched_ref_cpu,
            max((float(t.get("cpu_time_s") or 0.0) for t in global_frontier), default=0.0),
        )
        alarm_gain = _best_alarm_gain_over_ref(perfn_frontier, global_frontier, baseline_alarms)

        probe_extra_cpu, _ = _best_cpu_reduction_over_ref(
            probe_frontier,
            global_plus_ruleh_frontier,
            min_ref_cpu_s=0.0,
        )
        probe_extra_alarm = _best_alarm_gain_over_ref(probe_frontier, global_plus_ruleh_frontier, baseline_alarms)

        ruleh_cpu_red, _ = _best_cpu_reduction_over_ref(
            ruleh_frontier,
            global_frontier,
            min_ref_cpu_s=MIN_CPU_DOMINANCE_BASELINE_S,
        )
        ruleh_alarm_gain = _best_alarm_gain_over_ref(ruleh_frontier, global_frontier, baseline_alarms)
        probe_cpu_red, _ = _best_cpu_reduction_over_ref(
            probe_frontier,
            global_frontier,
            min_ref_cpu_s=MIN_CPU_DOMINANCE_BASELINE_S,
        )
        probe_alarm_gain = _best_alarm_gain_over_ref(probe_frontier, global_frontier, baseline_alarms)

        capture_ratios: list[float] = []
        if probe_cpu_red > 0.0:
            capture_ratios.append(min(1.0, ruleh_cpu_red / probe_cpu_red))
        if probe_alarm_gain > 0.0:
            capture_ratios.append(min(1.0, ruleh_alarm_gain / probe_alarm_gain))
        ruleh_capture_ratio = round(min(capture_ratios), 6) if capture_ratios else 1.0
    else:
        baseline_cpu_s = float(summary.get("baseline_cpu_time_s", 0.0) or 0.0)
        cpu_red = float(summary.get("perfn_beats_global_cpu_reduction", 0.0) or 0.0)
        alarm_gain = float(summary.get("perfn_beats_global_alarm_gain", 0.0) or 0.0)
        probe_extra_cpu = float(summary.get("probe_beats_ruleh_and_global_cpu_reduction", 0.0) or 0.0)
        probe_extra_alarm = float(summary.get("probe_beats_ruleh_and_global_alarm_gain", 0.0) or 0.0)
        raw_cap = summary.get("ruleh_capture_ratio")
        ruleh_capture_ratio = float(raw_cap) if raw_cap is not None else None

    cpu_dominates = (baseline_cpu_s >= MIN_CPU_DOMINANCE_BASELINE_S) and (cpu_red >= MIN_CPU_DOMINANCE_REDUCTION)
    alarm_dominates = alarm_gain >= MIN_ALARM_DOMINANCE_GAIN
    dominates_global = (cpu_dominates or alarm_dominates) and concentration_ok

    has_probe_headroom_metric = (probe_extra_cpu >= MIN_SEARCH_HEADROOM_CPU) or (
        probe_extra_alarm >= MIN_SEARCH_HEADROOM_ALARM
    )
    if (
        ruleh_capture_ratio is not None
        and ruleh_capture_ratio >= RULEH_CAPTURE_PIVOT_RATIO
        and not has_probe_headroom_metric
    ):
        has_search_headroom = False
    else:
        has_search_headroom = dominates_global and has_probe_headroom_metric

    return {
        "target": target,
        "concentration_ok": concentration_ok,
        "top20pct_alarm_share": round(alarm_conc, 6),
        "top20pct_time_share": round(time_conc, 6),
        "baseline_cpu_time_s": round(baseline_cpu_s, 6),
        "perfn_beats_global_cpu_reduction": round(cpu_red, 6),
        "perfn_beats_global_alarm_gain": round(alarm_gain, 6),
        "cpu_dominates_global": cpu_dominates,
        "alarm_dominates_global": alarm_dominates,
        "dominates_global": dominates_global,
        "probe_beats_ruleh_and_global_cpu_reduction": round(probe_extra_cpu, 6),
        "probe_beats_ruleh_and_global_alarm_gain": round(probe_extra_alarm, 6),
        "ruleh_capture_ratio": ruleh_capture_ratio,
        "has_search_headroom": has_search_headroom,
    }


def evaluate_step0_gate(target_summaries: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate the Plan Section 3.2 Three-Way Step 0 Gate (`STOP` | `PIVOT` | `GO`)."""
    per_target = [_evaluate_single_target_summary(item) for item in target_summaries]

    total_targets = len(per_target)
    concentration_ok_count = sum(1 for r in per_target if r["concentration_ok"])
    dominates_global_count = sum(1 for r in per_target if r["dominates_global"])
    search_headroom_count = sum(1 for r in per_target if r["has_search_headroom"])

    reasons: list[str] = []
    if total_targets < MIN_STEP0_TARGETS:
        verdict = "STOP"
        reasons.append(f"insufficient_targets:{total_targets}<{MIN_STEP0_TARGETS}")
    elif concentration_ok_count < MIN_STEP0_PASSING_TARGETS or dominates_global_count < MIN_STEP0_PASSING_TARGETS:
        verdict = "STOP"
        if concentration_ok_count < MIN_STEP0_PASSING_TARGETS:
            reasons.append(
                f"hotspot_concentration_failed:{concentration_ok_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}"
            )
        if dominates_global_count < MIN_STEP0_PASSING_TARGETS:
            reasons.append(
                f"global_dominance_failed:{dominates_global_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}"
            )
    elif search_headroom_count >= MIN_STEP0_PASSING_TARGETS:
        verdict = "GO"
        reasons.append(f"perfn_dominates_global:{dominates_global_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
        reasons.append(f"probe_search_headroom:{search_headroom_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
    else:
        verdict = "PIVOT"
        reasons.append(f"perfn_dominates_global:{dominates_global_count}/{total_targets}>={MIN_STEP0_PASSING_TARGETS}")
        reasons.append(f"ruleh_captures_headroom:{search_headroom_count}/{total_targets}<{MIN_STEP0_PASSING_TARGETS}")

    return {
        "verdict": verdict,
        "reasons": reasons,
        "counts": {
            "total_targets": total_targets,
            "concentration_ok": concentration_ok_count,
            "dominates_global": dominates_global_count,
            "search_headroom": search_headroom_count,
        },
        "per_target": per_target,
    }
