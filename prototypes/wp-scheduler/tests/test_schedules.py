"""Deterministic unit tests for Contract B dataset validation, Contract C simulator,
LOPO baselines, and the Step 0 Three-Way Gate.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

_PROTO_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_PROTO_SRC) not in sys.path:
    sys.path.insert(0, str(_PROTO_SRC))

from wp_scheduler.dataset import (  # noqa: E402
    CONTRACT_B_SCHEMA_VERSION,
    FEATURE_KEYS,
    GOAL_KIND_TO_ID,
    VALID_VERDICTS,
    Dataset,
    GoalRecord,
    ProverResult,
    SchemaValidationError,
    Verdict,
    classify_contested_goals,
    compute_complementarity,
    compute_project_breakdowns,
    parse_goal_record,
    select_sbs_prover,
)
from wp_scheduler.schedules import (  # noqa: E402
    DEFAULT_BUDGETS,
    POLICY_NAMES,
    GateDecision,
    GateThresholds,
    LeafNode,
    Policy,
    PolicyValidationError,
    ScheduleStep,
    SplitNode,
    _encode_goals_for_search,
    _score_schedule_fast,
    evaluate_tree,
    fit_oss,
    fit_rule3,
    format_pareto_markdown,
    generate_candidate_schedules,
    load_policy,
    run_lopo_evaluation,
    save_policy,
    simulate_parallel_race_goal,
    simulate_policy,
    simulate_schedule,
    simulate_vbs_realistic_goal,
    simulate_vbs_unconstrained_goal,
    validate_policy_dict,
)

_PROVERS = ("Alt-Ergo:2.4.3", "Z3:4.13.3", "CVC5:1.1.2")
_AE, _Z3, _CVC5 = _PROVERS


def _base_features(
    *,
    goal_kind: str = "ensures",
    has_bitvec: int = 0,
    has_float: int = 0,
    has_nonlinear: int = 0,
    forall_count: int = 1,
    qed_time_ms: float = 2.1,
) -> dict[str, int | float]:
    return {
        "hyp_steps": 14,
        "ast_nodes": 182,
        "max_depth": 9,
        "branch_steps": 2,
        "let_eq_count": 11,
        "forall_count": forall_count,
        "exists_count": 0,
        "max_quant_depth": 1 if forall_count > 0 else 0,
        "quant_in_goal": 0,
        "lin_arith_ops": 18,
        "nonlin_arith_ops": 2 if has_nonlinear else 0,
        "float_ops": 3 if has_float else 0,
        "bitvec_ops": 3 if has_bitvec else 0,
        "mem_ops": 12,
        "array_ops": 6,
        "havoc_count": 1,
        "has_bitvec": has_bitvec,
        "has_float": has_float,
        "has_nonlinear": has_nonlinear,
        "goal_kind_id": GOAL_KIND_TO_ID[goal_kind],
        "qed_time_ms": qed_time_ms,
    }


def _make_raw_record(
    *,
    project: str = "libmnl",
    unit: str = "attr.c",
    goal_id: str = "g1",
    goal_kind: str = "ensures",
    results: dict[str, dict[str, Any]] | None = None,
    feature_overrides: dict[str, Any] | None = None,
) -> dict[str, Any]:
    feats: dict[str, Any] = _base_features(goal_kind=goal_kind)
    if feature_overrides:
        feats.update(feature_overrides)
    default_results = {
        _AE: {"verdict": "Valid", "wall_s": 0.031, "prover_time_s": 0.019, "steps": 131},
        _Z3: {"verdict": "Valid", "wall_s": 0.025, "prover_time_s": 0.013, "steps": 42636},
        _CVC5: {"verdict": "Unknown", "wall_s": 0.472, "prover_time_s": 0.0, "steps": 0},
    }
    return {
        "schema_version": CONTRACT_B_SCHEMA_VERSION,
        "project": project,
        "unit": unit,
        "goal_id": goal_id,
        "goal_kind": goal_kind,
        "qed_time_s": 0.0021,
        "feature_extract_ms": 0.18,
        "features": feats,
        "results": default_results if results is None else results,
    }


def _make_goal(
    *,
    project: str,
    goal_id: str,
    ae: tuple[str, float],
    z3: tuple[str, float],
    cvc5: tuple[str, float],
    has_bitvec: int = 0,
    has_float: int = 0,
    has_nonlinear: int = 0,
    forall_count: int = 1,
    goal_kind: str = "ensures",
) -> GoalRecord:
    def _res(verdict: str, wall: float) -> dict[str, Any]:
        ptime = wall * 0.8 if verdict == "Valid" else 0.0
        steps = 500 if verdict == "Valid" else 0
        return {"verdict": verdict, "wall_s": wall, "prover_time_s": ptime, "steps": steps}

    raw = _make_raw_record(
        project=project,
        unit="mod.c",
        goal_id=goal_id,
        goal_kind=goal_kind,
        feature_overrides={
            "has_bitvec": has_bitvec,
            "has_float": has_float,
            "has_nonlinear": has_nonlinear,
            "bitvec_ops": 4 if has_bitvec else 0,
            "float_ops": 4 if has_float else 0,
            "nonlin_arith_ops": 4 if has_nonlinear else 0,
            "forall_count": forall_count,
        },
        results={
            _AE: _res(ae[0], ae[1]),
            _Z3: _res(z3[0], z3[1]),
            _CVC5: _res(cvc5[0], cvc5[1]),
        },
    )
    return parse_goal_record(raw, require_results=True)


# ---------------------------------------------------------------------------
# 1. Contract B schema validation, anti-leakage, SQLite cache, complementarity
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_contract_b_pinned_constants() -> None:
    assert len(FEATURE_KEYS) == 21
    assert GOAL_KIND_TO_ID == {
        "other": 0,
        "rte_overflow": 1,
        "rte_mem_access": 2,
        "rte_shift": 3,
        "loop_inv_est": 4,
        "loop_inv_pres": 5,
        "loop_variant": 6,
        "ensures": 7,
        "assigns": 8,
        "assert": 9,
        "call_requires": 10,
        "lemma": 11,
    }
    assert VALID_VERDICTS == {"Valid", "Invalid", "Unknown", "Timeout", "Stepout", "Failed", "NoResult"}


@pytest.mark.unit
def test_contract_b_validation_and_anti_leakage() -> None:
    rec = parse_goal_record(_make_raw_record(), require_results=True)
    assert rec.project == "libmnl"
    assert rec.results[_CVC5].verdict == Verdict.UNKNOWN
    assert rec.results[_CVC5].wall_s == pytest.approx(0.472)

    # Leakage keys inside features must be rejected with clear error.
    for bad_key in ("path", "file", "function", "goal_id", "project", "symbol_hash"):
        bad = _make_raw_record(feature_overrides={bad_key: 1})
        with pytest.raises(SchemaValidationError, match="leakage"):
            parse_goal_record(bad)

    # Missing feature key rejected.
    missing = _make_raw_record()
    del missing["features"]["havoc_count"]
    with pytest.raises(SchemaValidationError, match="missing required feature"):
        parse_goal_record(missing)

    # Boolean / string / NaN feature values rejected.
    with pytest.raises(SchemaValidationError, match="finite int or float"):
        parse_goal_record(_make_raw_record(feature_overrides={"has_bitvec": True}))
    with pytest.raises(SchemaValidationError, match="finite int or float"):
        parse_goal_record(_make_raw_record(feature_overrides={"ast_nodes": "182"}))
    with pytest.raises(SchemaValidationError, match="finite int or float"):
        parse_goal_record(_make_raw_record(feature_overrides={"qed_time_ms": float("nan")}))

    # Mismatched goal_kind vs goal_kind_id rejected.
    with pytest.raises(SchemaValidationError, match="does not match goal_kind"):
        parse_goal_record(_make_raw_record(goal_kind="lemma", feature_overrides={"goal_kind_id": 7}))

    # Unknown verdict rejected.
    bad_verdict = _make_raw_record()
    bad_verdict["results"][_AE]["verdict"] = "Proved"
    with pytest.raises(SchemaValidationError, match="invalid verdict"):
        parse_goal_record(bad_verdict)


@pytest.mark.unit
def test_jsonl_and_sqlite_roundtrip(tmp_path: Path) -> None:
    goals = [
        _make_goal(
            project="proj_a",
            goal_id="g1",
            ae=("Valid", 0.05),
            z3=("Valid", 0.08),
            cvc5=("Unknown", 0.30),
            has_bitvec=1,
        ),
        _make_goal(
            project="proj_b",
            goal_id="g2",
            ae=("Timeout", 10.0),
            z3=("Valid", 1.2),
            cvc5=("Failed", 0.4),
            has_float=1,
            goal_kind="rte_overflow",
        ),
    ]
    ds = Dataset.from_records(goals, require_uniform_provers=True)

    jsonl_path = tmp_path / "telemetry.jsonl"
    ds.save_jsonl(jsonl_path)
    raw_bytes = jsonl_path.read_bytes()
    assert b"\r\n" not in raw_bytes

    reloaded_jsonl = Dataset.from_jsonl(jsonl_path, require_results=True, require_uniform_provers=True)
    assert reloaded_jsonl == ds

    db_path = tmp_path / "telemetry.sqlite"
    ds.save_sqlite(db_path)
    reloaded_sql = Dataset.from_sqlite(db_path, require_results=True, require_uniform_provers=True)
    assert reloaded_sql == ds


@pytest.mark.unit
def test_contested_classification_and_complementarity() -> None:
    goals = [
        # Easy unanimous fast VC (not contested: all Valid, SBS wall_s = 0.05 <= 0.2).
        _make_goal(project="p1", goal_id="easy", ae=("Valid", 0.05), z3=("Valid", 0.10), cvc5=("Valid", 0.15)),
        # Hard unanimous VC (contested: SBS wall_s = 0.50 > 0.2).
        _make_goal(project="p1", goal_id="hard", ae=("Valid", 0.50), z3=("Valid", 0.25), cvc5=("Valid", 1.00)),
        # Verdict disagreement (contested: AE Valid, Z3 Unknown, CVC5 Timeout).
        _make_goal(project="p2", goal_id="ae_only", ae=("Valid", 0.08), z3=("Unknown", 0.12), cvc5=("Timeout", 10.0)),
        # Z3 unique solve (contested).
        _make_goal(project="p2", goal_id="z3_only", ae=("Unknown", 0.15), z3=("Valid", 0.60), cvc5=("Timeout", 10.0)),
        # Unprovable timeout VC (contested: SBS wall_s = 10.0 > 0.2).
        _make_goal(project="p2", goal_id="unprov", ae=("Timeout", 10.0), z3=("Timeout", 10.0), cvc5=("Timeout", 10.0)),
    ]
    sbs = select_sbs_prover(goals, _PROVERS, budget_s=10.0)
    assert sbs == _AE  # AE and Z3 both solve 3; AE has lower total wall_s (10.78 vs 11.07).

    mask = classify_contested_goals(goals, provers=_PROVERS, sbs_prover=sbs, budget_s=10.0)
    assert mask == [False, True, True, True, True]

    comp = compute_complementarity(goals, _PROVERS, budget_s=10.0)
    assert comp.total_goals == 5
    assert comp.solvable_goals == 4
    assert comp.unprovable_goals == 1
    assert comp.unprovable_share == pytest.approx(0.2)
    assert comp.solved_counts == {_AE: 3, _Z3: 3, _CVC5: 2}
    assert comp.unique_solves == {_AE: 1, _Z3: 1, _CVC5: 0}
    assert comp.fastest_wins == {_AE: 2, _Z3: 2, _CVC5: 0}
    assert comp.pairwise_both_solved[_AE][_Z3] == 2
    assert comp.pairwise_p1_only[_AE][_Z3] == 1
    assert comp.pairwise_p1_only[_Z3][_AE] == 1
    assert comp.pairwise_p1_faster_count[_AE][_Z3] == 1
    assert comp.pairwise_speedups[_Z3][_AE].count == 2
    assert comp.pairwise_speedups[_Z3][_AE].max_speedup == pytest.approx(2.0)

    breakdowns = compute_project_breakdowns(goals, _PROVERS, sbs_prover=sbs, budget_s=10.0)
    assert [b.project for b in breakdowns] == ["p1", "p2"]
    assert breakdowns[0].contested_goals == 1
    assert breakdowns[1].contested_goals == 3
    assert breakdowns[1].unprovable_goals == 1


# ---------------------------------------------------------------------------
# 2. Exact early-Unknown rollover arithmetic & Contract C policy engine
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_exact_early_unknown_rollover_arithmetic() -> None:
    # Step 1: AE returns Unknown in 0.2s out of 1.0s slice -> carry = 0.8s, remaining = 9.8s.
    # Step 2: Z3 has slice 4.0s -> eff_t = min(4.0 + 0.8, 9.8) = 4.8s.
    # Z3 is Valid in 4.5s -> succeeds ONLY with rollover=True!
    goal = _make_goal(
        project="p1",
        goal_id="rollover_win",
        ae=("Unknown", 0.2),
        z3=("Valid", 4.5),
        cvc5=("Timeout", 10.0),
    )
    steps = (ScheduleStep(_AE, 1.0), ScheduleStep(_Z3, 4.0), ScheduleStep(_CVC5, 5.0))

    with_rollover = simulate_schedule(goal, steps, budget_s=10.0, rollover_early_unknown=True)
    assert with_rollover.proved is True
    assert with_rollover.winning_prover == _Z3
    assert with_rollover.wall_s == pytest.approx(4.7)
    assert with_rollover.cpu_s == pytest.approx(4.7)
    assert len(with_rollover.steps) == 2
    assert with_rollover.steps[0].effective_s == pytest.approx(1.0)
    assert with_rollover.steps[0].elapsed_wall_s == pytest.approx(0.2)
    assert with_rollover.steps[1].effective_s == pytest.approx(4.8)
    assert with_rollover.steps[1].elapsed_wall_s == pytest.approx(4.5)

    without_rollover = simulate_schedule(goal, steps, budget_s=10.0, rollover_early_unknown=False)
    assert without_rollover.proved is False
    assert without_rollover.final_verdict == Verdict.TIMEOUT
    # 0.2 (AE Unknown) + 4.0 (Z3 capped at 4.0) + 5.0 (CVC5 capped at 5.0) = 9.2s.
    assert without_rollover.wall_s == pytest.approx(9.2)
    assert without_rollover.steps[1].effective_s == pytest.approx(4.0)


@pytest.mark.unit
def test_rollover_cascade_and_timeout_reset_and_exact_boundaries() -> None:
    # Cascading rollover across two early non-Valid/non-Timeout steps (Unknown + Failed)
    # into step 3, hitting exact boundary p_wall == eff_t for Valid (<= eff_t succeeds!).
    goal_cascade = _make_goal(
        project="p1",
        goal_id="cascade",
        ae=("Unknown", 0.2),
        z3=("Failed", 0.8),
        cvc5=("Valid", 9.0),
    )
    steps = (ScheduleStep(_AE, 1.0), ScheduleStep(_Z3, 4.0), ScheduleStep(_CVC5, 5.0))
    # Step 1: eff=1.0, elapsed=0.2, rem=9.8, carry=0.8
    # Step 2: eff=min(4.8, 9.8)=4.8, elapsed=0.8, rem=9.0, carry=4.0
    # Step 3: eff=min(9.0, 9.0)=9.0, CVC5 Valid at 9.0 <= 9.0 -> proved in 0.2+0.8+9.0 = 10.0s!
    res = simulate_schedule(goal_cascade, steps, budget_s=10.0, rollover_early_unknown=True)
    assert res.proved is True
    assert res.winning_prover == _CVC5
    assert res.steps[2].effective_s == pytest.approx(9.0)
    assert res.wall_s == pytest.approx(10.0)

    # Timeout at step 1 resets carry to 0.0; Unknown with wall_s == eff_t does NOT count as early (< eff_t).
    goal_boundary = _make_goal(
        project="p1",
        goal_id="boundary",
        ae=("Unknown", 1.0),  # wall_s == eff_t (1.0), so NOT strictly < eff_t -> Timeout, carry=0
        z3=("Valid", 4.1),
        cvc5=("Timeout", 10.0),
    )
    res_b = simulate_schedule(goal_boundary, steps, budget_s=10.0, rollover_early_unknown=True)
    assert res_b.proved is False
    assert res_b.steps[0].observed_verdict == Verdict.TIMEOUT
    assert res_b.steps[1].effective_s == pytest.approx(4.0)
    assert res_b.wall_s == pytest.approx(10.0)


@pytest.mark.unit
def test_fast_scorer_matches_discrete_simulator() -> None:
    goals = [
        _make_goal(project="p1", goal_id="g1", ae=("Unknown", 0.15), z3=("Valid", 4.6), cvc5=("Timeout", 10.0)),
        _make_goal(project="p1", goal_id="g2", ae=("Valid", 0.25), z3=("Valid", 0.50), cvc5=("Valid", 0.10)),
        _make_goal(project="p1", goal_id="g3", ae=("Timeout", 10.0), z3=("Failed", 0.30), cvc5=("Invalid", 0.40)),
        _make_goal(project="p1", goal_id="g4", ae=("Stepout", 0.10), z3=("NoResult", 0.20), cvc5=("Valid", 9.6)),
    ]
    encoded = _encode_goals_for_search(goals, _PROVERS)
    candidates = generate_candidate_schedules(_PROVERS, 10.0)

    for cand in candidates[:25]:
        fast_loss, fast_neg_proved, fast_cpu = _score_schedule_fast(
            encoded,
            cand,
            budget_s=10.0,
            rollover_early_unknown=True,
            objective="par2",
        )
        sim_results = [simulate_schedule(g, cand, budget_s=10.0, rollover_early_unknown=True) for g in goals]
        ref_proved = sum(1 for r in sim_results if r.proved)
        ref_cpu = sum(r.cpu_s for r in sim_results)
        ref_loss = sum(r.cpu_s if r.proved else (r.cpu_s + 20.0) for r in sim_results)
        assert -fast_neg_proved == ref_proved
        assert fast_cpu == pytest.approx(ref_cpu)
        assert fast_loss == pytest.approx(ref_loss)


@pytest.mark.unit
def test_parallel_race_and_vbs_baselines() -> None:
    # Provable goal: AE returns Unknown at 0.05s, Z3 proves at 0.40s, CVC5 would take 5.0s (cancelled at 0.40s).
    g_prov = _make_goal(
        project="p1",
        goal_id="prov",
        ae=("Unknown", 0.05),
        z3=("Valid", 0.40),
        cvc5=("Valid", 5.00),
    )
    par_p = simulate_parallel_race_goal(g_prov, _PROVERS, budget_s=10.0)
    assert par_p.proved is True
    assert par_p.winning_prover == _Z3
    assert par_p.wall_s == pytest.approx(0.40)
    assert par_p.cpu_s == pytest.approx(0.05 + 0.40 + 0.40)

    vbs_r_p = simulate_vbs_realistic_goal(g_prov, _PROVERS, budget_s=10.0)
    vbs_u_p = simulate_vbs_unconstrained_goal(g_prov, _PROVERS, budget_s=10.0)
    assert vbs_r_p.wall_s == pytest.approx(0.40)
    assert vbs_u_p.wall_s == pytest.approx(0.40)

    # Unprovable goal where all 3 time out -> Parallel uses wall=T, cpu=3*T; VBS-realistic uses T; VBS-unc uses 0.
    g_unprov = _make_goal(
        project="p1",
        goal_id="unprov",
        ae=("Timeout", 10.0),
        z3=("Timeout", 10.0),
        cvc5=("Timeout", 10.0),
    )
    par_u = simulate_parallel_race_goal(g_unprov, _PROVERS, budget_s=10.0)
    assert par_u.proved is False
    assert par_u.wall_s == pytest.approx(10.0)
    assert par_u.cpu_s == pytest.approx(30.0)

    vbs_r_u = simulate_vbs_realistic_goal(g_unprov, _PROVERS, budget_s=10.0)
    assert vbs_r_u.proved is False
    assert vbs_r_u.wall_s == pytest.approx(10.0)
    assert vbs_r_u.cpu_s == pytest.approx(10.0)

    vbs_u_u = simulate_vbs_unconstrained_goal(g_unprov, _PROVERS, budget_s=10.0)
    assert vbs_u_u.proved is False
    assert vbs_u_u.wall_s == pytest.approx(0.0)
    assert vbs_u_u.cpu_s == pytest.approx(0.0)

    # Unprovable goal where all 3 return fast Unknown (0.1 + 0.2 + 0.3 = 0.6s < 10.0s):
    # Sound completeness floor keeps VBS-realistic <= OSS (0.6s), while explicit override returns 10.0s.
    g_fast_unk = _make_goal(
        project="p1",
        goal_id="fast_unk",
        ae=("Unknown", 0.1),
        z3=("Unknown", 0.2),
        cvc5=("Unknown", 0.3),
    )
    assert simulate_vbs_realistic_goal(g_fast_unk, _PROVERS, budget_s=10.0).cpu_s == pytest.approx(0.6)
    assert simulate_vbs_realistic_goal(
        g_fast_unk, _PROVERS, budget_s=10.0, cap_unprovable_by_early_unknown=False
    ).cpu_s == pytest.approx(10.0)


@pytest.mark.unit
def test_contract_c_policy_serialization_and_tree_eval(tmp_path: Path) -> None:
    raw_policy = {
        "schema_version": 1,
        "policy_name": "rule3_v1",
        "budget_s": 10.0,
        "rollover_early_unknown": True,
        "schedules": {
            "s_ae_first": [[_AE, 0.3], [_Z3, 2.5], [_CVC5, 3.5], [_AE, 3.7]],
            "s_z3_first": [[_Z3, 3.0], [_CVC5, 4.0], [_AE, 3.0]],
        },
        "tree": {
            "feature": "has_bitvec",
            "threshold": 0.5,
            "le": {"schedule": "s_ae_first"},
            "gt": {"schedule": "s_z3_first"},
        },
    }
    policy = validate_policy_dict(raw_policy)
    out = tmp_path / "policy.json"
    save_policy(policy, out)
    assert b"\r\n" not in out.read_bytes()
    reloaded = load_policy(out)
    assert reloaded == policy

    # Exact threshold boundary: <= threshold goes to le, > threshold goes to gt.
    assert evaluate_tree(reloaded.tree, {"has_bitvec": 0.0}) == "s_ae_first"
    assert evaluate_tree(reloaded.tree, {"has_bitvec": 0.5}) == "s_ae_first"
    assert evaluate_tree(reloaded.tree, {"has_bitvec": 1.0}) == "s_z3_first"

    # Simulate policy end-to-end on a bitvec goal.
    bv_goal = _make_goal(
        project="p1",
        goal_id="bv",
        ae=("Timeout", 10.0),
        z3=("Valid", 1.2),
        cvc5=("Timeout", 10.0),
        has_bitvec=1,
    )
    sim = simulate_policy(bv_goal, reloaded)
    assert sim.schedule_id == "s_z3_first"
    assert sim.proved is True
    assert sim.winning_prover == _Z3
    assert sim.wall_s == pytest.approx(1.2)

    # Validation rejections.
    bad_over_budget = json.loads(json.dumps(raw_policy))
    bad_over_budget["schedules"]["s_z3_first"] = [[_Z3, 6.0], [_CVC5, 5.0]]
    with pytest.raises(PolicyValidationError, match="exceeds budget_s"):
        validate_policy_dict(bad_over_budget)

    bad_feature = json.loads(json.dumps(raw_policy))
    bad_feature["tree"]["feature"] = "project"
    with pytest.raises(PolicyValidationError, match="not one of the 21"):
        validate_policy_dict(bad_feature)

    bad_leaf = json.loads(json.dumps(raw_policy))
    bad_leaf["tree"]["gt"]["schedule"] = "s_missing"
    with pytest.raises(PolicyValidationError, match="unknown schedule"):
        validate_policy_dict(bad_leaf)


# ---------------------------------------------------------------------------
# 3. Zero LOPO leakage verification (training-only SBS / OSS / Rule3 fitting)
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_lopo_zero_leakage_training_only_fitting(tmp_path: Path) -> None:
    goals: list[GoalRecord] = []
    # Training projects p1 and p2: Alt-Ergo dominates everything (both default and bitvec).
    for proj in ("p1", "p2"):
        for i in range(6):
            goals.append(
                _make_goal(
                    project=proj,
                    goal_id=f"{proj}_bv_{i}",
                    ae=("Valid", 0.10),
                    z3=("Timeout", 10.0),
                    cvc5=("Timeout", 10.0),
                    has_bitvec=1,
                )
            )
            goals.append(
                _make_goal(
                    project=proj,
                    goal_id=f"{proj}_lin_{i}",
                    ae=("Valid", 0.10),
                    z3=("Timeout", 10.0),
                    cvc5=("Timeout", 10.0),
                    has_bitvec=0,
                )
            )

    # Held-out project p_adversary has 10x as many goals where ONLY CVC5 succeeds.
    # If ANY held-out data leaked into training, SBS/OSS/Rule3 for p_adversary would pick CVC5 first!
    for i in range(120):
        goals.append(
            _make_goal(
                project="p_adversary",
                goal_id=f"adv_{i}",
                ae=("Timeout", 10.0),
                z3=("Timeout", 10.0),
                cvc5=("Valid", 0.10),
                has_bitvec=1 if i % 2 == 0 else 0,
            )
        )

    ds = Dataset.from_records(goals, provers=_PROVERS, require_uniform_provers=True)
    # Sanity check: globally (with leakage), CVC5 would be SBS.
    assert select_sbs_prover(ds.goals, _PROVERS, budget_s=10.0) == _CVC5

    report = run_lopo_evaluation(ds, budgets=(10.0,), gate_budget_s=10.0)
    fold_by_proj = {f.project: f for f in report.by_budget[10.0].folds}
    adv_fold = fold_by_proj["p_adversary"]

    # On p_adversary fold, training set is strictly {p1, p2} -> must pick AE, never CVC5!
    assert adv_fold.train_goal_count == 24
    assert adv_fold.test_goal_count == 120
    assert adv_fold.sbs_prover == _AE
    assert adv_fold.oss_policy.schedules["s_oss"][0].prover == _AE
    assert adv_fold.rule3_policy.schedules["s_bitvec"][0].prover == _AE
    assert adv_fold.rule3_policy.schedules["s_default"][0].prover == _AE

    # Both exported policies must validate cleanly as Contract C policy.json.
    save_policy(adv_fold.oss_policy, tmp_path / "oss.json")
    save_policy(adv_fold.rule3_policy, tmp_path / "rule3.json")
    assert isinstance(load_policy(tmp_path / "oss.json").tree, LeafNode)
    assert isinstance(load_policy(tmp_path / "rule3.json").tree, SplitNode)


# ---------------------------------------------------------------------------
# 4. Step 0 Three-Way Gate: STOP, PIVOT (OSS & Rule3), and GO
# ---------------------------------------------------------------------------


def _build_stop_dataset() -> Dataset:
    """6 projects, 600 contested VCs: Alt-Ergo solves 98% fast; VBS-realistic gains < 2% proved & < 10% CPU."""
    goals: list[GoalRecord] = []
    for p_idx in range(6):
        proj = f"proj_{p_idx}"
        for i in range(100):
            if i < 98:
                # AE solves in 0.50s (>0.2 so contested); Z3/CVC5 slower or identical.
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"g_{i}",
                        ae=("Valid", 0.50),
                        z3=("Valid", 0.49),  # only 2% CPU gain for VBS
                        cvc5=("Valid", 0.80),
                    )
                )
            elif i == 98:
                # 1% Z3-unique solve (below 2% proved gain threshold; AE still solves 98/99 = 99% > 95%).
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"g_{i}",
                        ae=("Unknown", 0.60),
                        z3=("Valid", 0.55),
                        cvc5=("Unknown", 0.70),
                    )
                )
            else:
                # 1% unprovable timeout.
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"g_{i}",
                        ae=("Timeout", 10.0),
                        z3=("Timeout", 10.0),
                        cvc5=("Timeout", 10.0),
                    )
                )
    return Dataset.from_records(goals, provers=_PROVERS, require_uniform_provers=True)


def _build_pivot_oss_dataset() -> Dataset:
    """6 projects, 600 contested VCs: AE solves 50% fast & returns 0.05s Unknown on the other 50% solved by Z3.
    Early-Unknown rollover lets static OSS close > 90% of SBS-to-VBS-realistic gap -> PIVOT.
    """
    goals: list[GoalRecord] = []
    for p_idx in range(6):
        proj = f"proj_{p_idx}"
        for i in range(100):
            if i < 50:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"ae_{i}",
                        ae=("Valid", 0.25),
                        z3=("Timeout", 10.0),
                        cvc5=("Timeout", 10.0),
                    )
                )
            else:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"z3_{i}",
                        ae=("Unknown", 0.05),
                        z3=("Valid", 0.40),
                        cvc5=("Timeout", 10.0),
                    )
                )
    return Dataset.from_records(goals, provers=_PROVERS, require_uniform_provers=True)


def _build_pivot_rule3_dataset() -> Dataset:
    """6 projects, 600 contested VCs: has_bitvec cleanly separates Z3 vs AE (each times out on the other).
    OSS wastes timeout slices, while Rule3 routes cleanly on has_bitvec and closes > 90% of gap -> PIVOT.
    """
    goals: list[GoalRecord] = []
    for p_idx in range(6):
        proj = f"proj_{p_idx}"
        for i in range(100):
            if i < 50:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"lin_{i}",
                        ae=("Valid", 0.40),
                        z3=("Timeout", 10.0),
                        cvc5=("Timeout", 10.0),
                        has_bitvec=0,
                    )
                )
            else:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"bv_{i}",
                        ae=("Timeout", 10.0),
                        z3=("Valid", 0.40),
                        cvc5=("Timeout", 10.0),
                        has_bitvec=1,
                    )
                )
    return Dataset.from_records(goals, provers=_PROVERS, require_uniform_provers=True)


def _build_go_dataset() -> Dataset:
    """6 projects, 600 contested VCs: non-Rule3 structural feature (forall_count) separates 3 mutually
    incompatible solver regimes (each solves its third in 2.5s while the other two time out at 10s).
    Neither OSS nor Rule3 can separate them, so VBS-realistic beats both by >> 15% CPU and >> 3% proved -> GO.
    """
    goals: list[GoalRecord] = []
    for p_idx in range(6):
        proj = f"proj_{p_idx}"
        for i in range(100):
            bucket = i % 3
            if bucket == 0:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"ae_hard_{i}",
                        ae=("Valid", 2.5),
                        z3=("Timeout", 10.0),
                        cvc5=("Timeout", 10.0),
                        forall_count=0,
                    )
                )
            elif bucket == 1:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"z3_hard_{i}",
                        ae=("Timeout", 10.0),
                        z3=("Valid", 2.5),
                        cvc5=("Timeout", 10.0),
                        forall_count=5,
                    )
                )
            else:
                goals.append(
                    _make_goal(
                        project=proj,
                        goal_id=f"cvc5_hard_{i}",
                        ae=("Timeout", 10.0),
                        z3=("Timeout", 10.0),
                        cvc5=("Valid", 2.5),
                        forall_count=12,
                    )
                )
    return Dataset.from_records(goals, provers=_PROVERS, require_uniform_provers=True)


@pytest.mark.unit
def test_step0_gate_stop() -> None:
    ds = _build_stop_dataset()
    report = run_lopo_evaluation(ds, budgets=DEFAULT_BUDGETS, gate_budget_s=10.0)
    assert report.gate.decision == GateDecision.STOP
    assert report.gate.meets_corpus_minimums is True
    assert report.gate.n_projects == 6
    assert report.gate.n_contested_goals == 600
    assert report.gate.max_prover_solvable_share > 0.95
    assert report.gate.vbs_vs_sbs_cpu_gain < 0.10
    assert report.gate.vbs_vs_sbs_proved_gain < 0.02
    assert set(report.by_budget.keys()) == {2.0, 5.0, 10.0}


@pytest.mark.unit
def test_step0_gate_pivot_via_oss() -> None:
    ds = _build_pivot_oss_dataset()
    report = run_lopo_evaluation(ds, budgets=DEFAULT_BUDGETS, gate_budget_s=10.0)
    assert report.gate.decision == GateDecision.PIVOT
    assert report.gate.meets_corpus_minimums is True
    assert report.gate.oss_sbs_gap_closed is not None
    assert report.gate.oss_sbs_gap_closed >= 0.70
    # Verify OSS solves all 600 contested VCs cleanly via early-Unknown rollover.
    c10 = report.by_budget[10.0].contested_metrics
    assert c10["oss"].proved_count == 600
    assert c10["sbs"].proved_count == 300


@pytest.mark.unit
def test_step0_gate_pivot_via_rule3() -> None:
    ds = _build_pivot_rule3_dataset()
    report = run_lopo_evaluation(ds, budgets=DEFAULT_BUDGETS, gate_budget_s=10.0)
    assert report.gate.decision == GateDecision.PIVOT
    assert report.gate.meets_corpus_minimums is True
    assert report.gate.rule3_sbs_gap_closed is not None
    assert report.gate.rule3_sbs_gap_closed >= 0.70
    c10 = report.by_budget[10.0].contested_metrics
    assert c10["rule3"].proved_count == 600
    assert c10["rule3"].total_cpu_s < c10["oss"].total_cpu_s


@pytest.mark.unit
def test_step0_gate_go_and_pareto_reporting() -> None:
    ds = _build_go_dataset()
    report = run_lopo_evaluation(ds, budgets=DEFAULT_BUDGETS, gate_budget_s=10.0)
    assert report.gate.decision == GateDecision.GO
    assert report.gate.meets_corpus_minimums is True
    assert report.gate.n_projects == 6
    assert report.gate.n_contested_goals == 600
    assert report.gate.vbs_vs_oss_cpu_gain >= 0.15
    assert report.gate.vbs_vs_rule3_cpu_gain >= 0.15

    # Verify full-dataset OSS & Rule3 policy export and Markdown + JSON serialization.
    oss_full = fit_oss(ds.goals, ds.provers, budget_s=10.0)
    rule3_full = fit_rule3(ds.goals, ds.provers, budget_s=10.0)
    assert isinstance(oss_full, Policy)
    assert isinstance(rule3_full, Policy)

    md = format_pareto_markdown(report.by_budget[10.0], contested_only=True)
    for pol_name in POLICY_NAMES:
        assert f"`{pol_name}`" in md

    serialized = json.dumps(report.to_dict())
    assert '"decision": "GO"' in serialized

    # Verify corpus minimum warning flags trigger when thresholds require more projects/VCs.
    strict_report = run_lopo_evaluation(
        ds,
        budgets=(10.0,),
        gate_budget_s=10.0,
        thresholds=GateThresholds(min_projects=8, min_contested_vcs=1000),
    )
    assert strict_report.gate.meets_corpus_minimums is False
    assert len(strict_report.gate.corpus_warnings) == 2


@pytest.mark.unit
def test_prover_result_effective_helpers() -> None:
    r_valid = ProverResult(prover=_AE, verdict=Verdict.VALID, wall_s=3.5, prover_time_s=3.0, steps=100)
    assert r_valid.effective_verdict(5.0) == Verdict.VALID
    assert r_valid.effective_wall_s(5.0) == pytest.approx(3.5)
    assert r_valid.effective_verdict(2.0) == Verdict.TIMEOUT
    assert r_valid.effective_wall_s(2.0) == pytest.approx(2.0)

    r_unk = ProverResult(prover=_CVC5, verdict=Verdict.UNKNOWN, wall_s=0.4, prover_time_s=0.0, steps=0)
    assert r_unk.effective_verdict(2.0) == Verdict.UNKNOWN
    assert r_unk.effective_wall_s(2.0) == pytest.approx(0.4)
    assert r_unk.effective_verdict(0.2) == Verdict.TIMEOUT
    assert r_unk.effective_wall_s(0.2) == pytest.approx(0.2)
