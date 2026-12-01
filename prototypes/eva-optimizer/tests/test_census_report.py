"""Deterministic unit tests for eva_optimizer.census_report."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from eva_optimizer.census_report import (
    REQUIRED_REDUNDANT_ALARM_FLAG,
    analyze_target,
    build_census_report,
    evaluate_section32_gate,
    load_target_artifacts,
    main,
    render_census_markdown,
)


def _key(fn: str, idx: int) -> str:
    return f"src/target.c#{100 + idx}#{fn}#mem_access#prop_{idx}"


def _make_trial(
    target: str,
    trial_id: str,
    *,
    unknown_keys: list[str],
    cpu_time_s: float,
    wall_time_s: float | None = None,
    status: str = "ok",
    exit_code: int = 0,
    has_analysis_summary: bool = True,
    statements_reached: int = 500,
    reached_stmts_by_fn: dict[str, int] | None = None,
    non_terminating_functions: list[str] | None = None,
    invalid_keys: list[str] | None = None,
    cli_flags: list[str] | None = None,
) -> dict[str, Any]:
    flags = list(cli_flags) if cli_flags is not None else ["-eva-precision", "1", REQUIRED_REDUNDANT_ALARM_FLAG]
    inv = list(invalid_keys or [])
    return {
        "schema_version": 1,
        "target": target,
        "trial_id": trial_id,
        "config": {"schema_version": 1, "global": {"precision": 1}, "boost": {}, "throttle": {}},
        "cli_flags": flags,
        "status": status,
        "exit_code": exit_code,
        "cpu_time_s": cpu_time_s,
        "wall_time_s": wall_time_s if wall_time_s is not None else cpu_time_s + 0.05,
        "peak_rss_mb": 256.0,
        "degenerated": False,
        "has_analysis_summary": has_analysis_summary,
        "metrics": {
            "functions_analyzed": 12,
            "functions_total": 20,
            "statements_reached": statements_reached,
            "statements_total": 600,
            "coverage_estimate_pct": round(100.0 * statements_reached / 600.0, 2),
            "reached_stmts_by_fn": dict(reached_stmts_by_fn or {"main": 50, "hot_a": 250, "hot_b": 200}),
            "non_terminating_functions": list(non_terminating_functions or []),
        },
        "obligations": {
            "target_unknown_count": len(unknown_keys),
            "invalid_count": len(inv),
            "partial_red_count": 0,
            "frama_c_share_skipped": 0,
            "unknown_keys": list(unknown_keys),
            "invalid_keys": inv,
            "partial_red_keys": [],
        },
    }


def _write_synthetic_target(
    root: Path,
    slug: str,
    *,
    p0_unk: int = 120,
    p1_unk: int = 100,
    p1_cpu: float = 20.0,
    p2_unk: int = 80,
    p2_cpu: float = 50.0,
    ruleh_unk: int = 80,
    ruleh_cpu: float = 48.0,
    probe_union_unk: int = 80,
    probe_union_cpu: float = 46.0,
    indiv_probe_unk: int = 80,
    indiv_probe_cpu: float = 47.0,
    top20_alarm_share: float = 0.80,
    top20_time_share: float = 0.75,
    high_concentration: bool = True,
    missing_rem_on_p0: bool = False,
    add_rejected_nonterm_p6: bool = False,
    tamper_stored_audit: bool = False,
) -> Path:
    tdir = root / slug
    tdir.mkdir(parents=True, exist_ok=True)

    p1_keys = [_key("hot_a", i) for i in range(p1_unk)]
    p0_keys = p1_keys + [_key("hot_b", i) for i in range(max(0, p0_unk - p1_unk))]

    def _subset(n: int) -> list[str]:
        return p1_keys[: max(0, min(n, len(p1_keys)))]

    p0_flags = ["-eva-precision", "0"] if missing_rem_on_p0 else ["-eva-precision", "0", REQUIRED_REDUNDANT_ALARM_FLAG]
    trials: list[dict[str, Any]] = [
        _make_trial(slug, "step0_p0", unknown_keys=p0_keys, cpu_time_s=10.0, cli_flags=p0_flags),
        _make_trial(slug, "step0_p1", unknown_keys=p1_keys, cpu_time_s=p1_cpu),
        _make_trial(slug, "step0_p2", unknown_keys=_subset(p2_unk), cpu_time_s=p2_cpu),
        _make_trial(
            slug,
            "step0_p3",
            unknown_keys=[],
            cpu_time_s=120.0,
            status="timeout",
            exit_code=124,
            has_analysis_summary=False,
            statements_reached=0,
            reached_stmts_by_fn={},
        ),
        _make_trial(slug, "step0_global_p2_octagon", unknown_keys=_subset(p2_unk), cpu_time_s=p2_cpu + 5.0),
        _make_trial(slug, "step0_ladder_unroll", unknown_keys=_subset(p2_unk), cpu_time_s=p2_cpu + 2.0),
        _make_trial(slug, "step0_ruleh_boost", unknown_keys=_subset(ruleh_unk), cpu_time_s=ruleh_cpu),
        _make_trial(
            slug, "step0_probe_slevel500_hot_a", unknown_keys=_subset(indiv_probe_unk), cpu_time_s=indiv_probe_cpu
        ),
        _make_trial(slug, "step0_probe_union", unknown_keys=_subset(probe_union_unk), cpu_time_s=probe_union_cpu),
    ]

    groups: dict[str, list[str]] = {
        "global_precision": ["step0_p0", "step0_p1", "step0_p2", "step0_p3"],
        "single_global_knob": ["step0_global_p2_octagon"],
        "ladder": ["step0_ladder_unroll"],
        "profile": [],
        "ruleh": ["step0_ruleh_boost"],
        "probes": ["step0_probe_slevel500_hot_a"],
        "probe_union": ["step0_probe_union"],
    }

    if add_rejected_nonterm_p6:
        # Simulates miniz P6: new non-terminating function masks 14 alarms in hot_a (stmts drop in hot_a).
        trials.append(
            _make_trial(
                slug,
                "step0_p6",
                unknown_keys=_subset(max(0, p1_unk - 20)),
                cpu_time_s=4.0,
                statements_reached=480,
                reached_stmts_by_fn={"main": 50, "hot_a": 230, "hot_b": 200},
                non_terminating_functions=["mz_deflate"],
            )
        )
        groups["global_precision"].append("step0_p6")

    if high_concentration:
        alarm_counts = {"hot_a": max(1, int(round(p1_unk * 0.8))), "hot_b": max(1, p1_unk - int(round(p1_unk * 0.8)))}
        self_shares = {"hot_a": 0.50, "zero_helper": 0.30, "hot_b": 0.20}
        incl_shares = {"main": 1.0, "zero_wrapper": 0.65, "zero_helper": 0.30, "hot_a": 0.50}
        reached_map = {f"fn_{i}": 10 for i in range(10)}
        reached_map.update({"main": 50, "hot_a": 250, "hot_b": 200})
    else:
        # Spread uniformly across 20 functions so top 25% (5 fns) holds only 25% of alarms and 25% of time.
        alarm_counts = {f"fn_{i}": 5 for i in range(20)}
        self_shares = {f"fn_{i}": 0.05 for i in range(20)}
        incl_shares = {f"fn_{i}": 0.05 for i in range(20)}
        reached_map = {f"fn_{i}": 25 for i in range(20)}
        top20_alarm_share = 0.20
        top20_time_share = 0.20

    # Ensure P1 trial carries reached_stmts_by_fn consistent with concentration setting.
    trials[1]["metrics"]["reached_stmts_by_fn"] = reached_map

    hotspot: dict[str, Any] = {
        "schema_version": 1,
        "target": slug,
        "p1_trial_id": "step0_p1",
        "p_hi_precision": 2,
        "p_hi_trial_id": "step0_p2",
        "ast_defined_functions": sorted(set(reached_map) | {"zero_helper", "zero_wrapper"}),
        "alarm_counts_by_fn": alarm_counts,
        "self_time_share_by_fn": self_shares,
        "inclusive_time_share_by_fn": incl_shares,
        "dive_status": "ok",
        "dive_roots": [
            {"function": "root_1hop", "hop_distance": 1, "alarm_sources": ["hot_a"], "wide_lvals": 3},
            {"function": "root_2hop", "hop_distance": 2, "alarm_sources": ["hot_a"], "wide_lvals": 12},
        ],
        "boost_candidates": ["hot_a", "root_2hop"],
        "throttle_candidates": ["zero_helper"],
        "concentration": {
            "top5_alarm_share": top20_alarm_share,
            "top20pct_alarm_share": top20_alarm_share,
            "zero_alarm_self_time_share": 0.30 if high_concentration else 0.0,
            "top20pct_time_share": top20_time_share,
            "dive_multihop_root_count": 1,
        },
    }

    stored_audits: dict[str, Any] = {}
    if tamper_stored_audit:
        stored_audits["step0_p2"] = {
            "accepted": True,
            "reasons": [],
            "discharged_reached": 999,
            "pruned_dead_branch": 0,
            "masked_by_invalid": 0,
            "effective_unknown_alarms": 0,
            "pruned_branch_ratio": 0.0,
            "invalid_induced_stop": False,
            "entry_reached": True,
        }

    summary: dict[str, Any] = {
        "schema_version": 1,
        "target": slug,
        "role": "benchmark",
        "oscs_dir": slug,
        "entry_fn": "main",
        "frama_c_version": "34.0~beta (Selenium)",
        "status": "ok",
        "preparse": {"sav_path": f"/tmp/{slug}/parsed.sav", "wall_time_s": 1.0, "ast_defined_functions_count": 20},
        "p1_trial_id": "step0_p1",
        "p_hi_precision": 2,
        "p_hi_trial_id": "step0_p2",
        "stopped_at_precision": 3,
        "total_trials": len(trials),
        "trial_groups": groups,
        "audits": stored_audits,
    }

    with (tdir / "trial_result.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for rec in trials:
            handle.write(json.dumps(rec) + "\n")
    (tdir / "hotspot_profile.json").write_text(json.dumps(hotspot, indent=2) + "\n", encoding="utf-8", newline="\n")
    (tdir / "step0_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    return tdir


def test_redundant_alarm_flag_audit_and_anti_collapse_rejection(tmp_path: Path) -> None:
    tdir = _write_synthetic_target(
        tmp_path,
        "miniz_like",
        missing_rem_on_p0=True,
        add_rejected_nonterm_p6=True,
        tamper_stored_audit=True,
    )
    analyzed = analyze_target(load_target_artifacts(tdir))
    audit_sum = analyzed["audit_summary"]

    assert audit_sum["missing_remove_redundant_alarms_count"] == 1
    assert audit_sum["missing_remove_redundant_alarms_trials"] == ["step0_p0"]
    assert audit_sum["p0_redundant_alarm_confound_count"] == 1
    assert audit_sum["audit_mismatch_count"] == 1
    assert audit_sum["audit_mismatch_trials"] == ["step0_p2"]

    # Non-terminating P6 trial is rejected with masked_by_invalid == 20 and excluded from global frontier.
    assert audit_sum["rejected_ok_count"] == 1
    rej = audit_sum["rejected_ok_trials"][0]
    assert rej["trial_id"] == "step0_p6"
    assert rej["masked_by_invalid"] == 20
    assert rej["effective_unknown_alarms"] == 100
    assert any("new_non_terminating_functions:mz_deflate" in r for r in rej["reasons"])
    assert "step0_p6" not in {p["trial_id"] for p in analyzed["frontiers"]["global"]}

    # Concentration includes zero-alarm non-root inclusive time and Dive multi-hop roots.
    conc = analyzed["concentration"]
    assert math.isclose(conc["zero_alarm_nonroot_inclusive_max_share"], 0.65, rel_tol=1e-5)
    assert conc["dive_root_count"] == 2
    assert conc["dive_multihop_root_count"] == 1


def test_gate_verdict_stop_insufficient_targets_and_dominance_fail(tmp_path: Path) -> None:
    # 5 targets (< 6 minimum) -> STOP even if all 5 dominate global.
    for i in range(5):
        _write_synthetic_target(
            tmp_path,
            f"t{i}",
            p2_unk=80,
            p2_cpu=60.0,
            ruleh_unk=80,
            ruleh_cpu=30.0,
            probe_union_unk=80,
            probe_union_cpu=20.0,
        )
    rep5 = build_census_report(tmp_path)
    assert rep5["gate"]["section_3_2_exact"]["verdict"] == "STOP"
    assert any("insufficient_targets:5<6" in r for r in rep5["gate"]["section_3_2_exact"]["reasons"])

    # 6 targets with only 2 dominating global -> STOP.
    dir6 = tmp_path / "six_stop"
    for i in range(6):
        _write_synthetic_target(
            dir6,
            f"t{i}",
            p2_unk=80,
            p2_cpu=50.0,
            ruleh_unk=80,
            ruleh_cpu=30.0 if i < 2 else 45.0,
            probe_union_unk=80,
            probe_union_cpu=30.0 if i < 2 else 42.0,
            indiv_probe_unk=80,
            # Target t2 beats global by >= 30% ONLY on individual probe, not Probe-Union.
            indiv_probe_cpu=34.0 if i == 2 else 46.0,
        )
    rep6 = build_census_report(dir6)
    strict = rep6["gate"]["section_3_2_exact"]
    assert strict["verdict"] == "STOP"
    assert strict["counts"]["dominates_global"] == 2
    assert strict["passing_dominance_targets"] == ["t0", "t1"]

    # Sensitivity matrix transparently distinguishes Probe-Union (2/6 STOP) vs all_probes (3/6 PIVOT/GO).
    sens_by_name = {r["variant"]: r for r in rep6["gate"]["sensitivity_matrix"]}
    assert sens_by_name["exact_section_3_2_probe_union"]["verdict"] == "STOP"
    assert sens_by_name["expanded_all_probes_no_ladder"]["counts"]["dominates_global"] == 3
    assert sens_by_name["expanded_all_probes_no_ladder"]["passing_dominance_targets"] == ["t0", "t1", "t2"]


def test_gate_verdict_stop_when_concentration_fails(tmp_path: Path) -> None:
    for i in range(6):
        _write_synthetic_target(
            tmp_path,
            f"conc_{i}",
            p2_unk=80,
            p2_cpu=60.0,
            ruleh_unk=80,
            ruleh_cpu=30.0,
            probe_union_unk=80,
            probe_union_cpu=30.0,
            high_concentration=(i < 2),  # Only 2/6 pass concentration -> STOP
        )
    rep = build_census_report(tmp_path)
    gate = rep["gate"]["section_3_2_exact"]
    assert gate["verdict"] == "STOP"
    assert gate["counts"]["concentration_ok"] == 2
    assert any("hotspot_concentration_failed" in r for r in gate["reasons"])


def test_gate_verdict_pivot_when_ruleh_captures_headroom(tmp_path: Path) -> None:
    for i in range(6):
        dominates = i < 4
        _write_synthetic_target(
            tmp_path,
            f"piv_{i}",
            p2_unk=80,
            p2_cpu=60.0,
            ruleh_unk=80,
            ruleh_cpu=30.0 if dominates else 55.0,  # -50% CPU via RuleH
            probe_union_unk=80,
            probe_union_cpu=28.5 if dominates else 54.0,  # only 5% extra over RuleH (< 15%)
            indiv_probe_unk=80,
            indiv_probe_cpu=29.0 if dominates else 54.0,
        )
    rep = build_census_report(tmp_path)
    gate = rep["gate"]["section_3_2_exact"]
    assert gate["verdict"] == "PIVOT"
    assert gate["counts"]["dominates_global"] == 4
    assert gate["counts"]["search_headroom"] == 0
    assert rep["gate"]["pareto_module_cross_check"]["probe_union_with_ladder"]["verdict"] == "PIVOT"

    md = render_census_markdown(rep)
    assert "Step 0 Three-Way Gate Verdict:** **PIVOT**" in md
    assert "Decision Barrier Next Steps (`PIVOT`)" in md


def test_gate_verdict_go_when_probe_union_has_search_headroom(tmp_path: Path) -> None:
    for i in range(6):
        has_headroom = i < 3
        _write_synthetic_target(
            tmp_path,
            f"go_{i}",
            p2_unk=80,
            p2_cpu=60.0,
            ruleh_unk=80,
            ruleh_cpu=38.0 if has_headroom else 55.0,  # -36.7% vs global
            probe_union_unk=80,
            probe_union_cpu=28.0 if has_headroom else 54.0,  # -26.3% extra over RuleH (>= 15%)
            indiv_probe_unk=80,
            indiv_probe_cpu=35.0 if has_headroom else 54.0,
        )
    rep = build_census_report(tmp_path)
    gate = rep["gate"]["section_3_2_exact"]
    assert gate["verdict"] == "GO"
    assert gate["counts"]["dominates_global"] == 3
    assert gate["counts"]["search_headroom"] == 3
    assert rep["gate"]["pareto_module_cross_check"]["probe_union_with_ladder"]["verdict"] == "GO"

    md = render_census_markdown(rep)
    assert "Step 0 Three-Way Gate Verdict:** **GO**" in md
    assert "Decision Barrier Next Steps (`GO`)" in md


def test_cli_writes_deterministic_lf_markdown_and_json(tmp_path: Path) -> None:
    step0_dir = tmp_path / "step0"
    for i in range(6):
        _write_synthetic_target(step0_dir, f"tgt_{i}")

    out_md_1 = tmp_path / "out1" / "report.md"
    out_json_1 = tmp_path / "out1" / "report.json"
    out_md_2 = tmp_path / "out2" / "report.md"
    out_json_2 = tmp_path / "out2" / "report.json"

    rc1 = main(["--step0-dir", str(step0_dir), "--out-md", str(out_md_1), "--out-json", str(out_json_1)])
    rc2 = main(["--step0-dir", str(step0_dir), "--out-md", str(out_md_2), "--out-json", str(out_json_2)])
    assert rc1 == 0
    assert rc2 == 0

    md_bytes_1 = out_md_1.read_bytes()
    json_bytes_1 = out_json_1.read_bytes()
    assert b"\r\n" not in md_bytes_1
    assert b"\r\n" not in json_bytes_1
    assert md_bytes_1 == out_md_2.read_bytes()
    assert json_bytes_1 == out_json_2.read_bytes()

    parsed = json.loads(json_bytes_1.decode("utf-8"))
    assert parsed["integrity"]["missing_remove_redundant_alarms_count"] == 0
    assert parsed["integrity"]["p0_redundant_alarm_confound_count"] == 0
    assert parsed["target_count"] == 6


def test_alarm_gain_denominator_sensitivity_modes(tmp_path: Path) -> None:
    # Target has P0=100, P1=28, P2=2 (26 discharged), RuleH=1 (27 discharged -> +3.85% of discharged, +3.57% of P1, +50% of remaining 2).
    tdir = _write_synthetic_target(
        tmp_path,
        "miniz_denom",
        p0_unk=100,
        p1_unk=28,
        p1_cpu=1.0,
        p2_unk=2,
        p2_cpu=3.0,
        ruleh_unk=1,
        ruleh_cpu=3.2,
        probe_union_unk=1,
        probe_union_cpu=3.5,
        indiv_probe_unk=1,
        indiv_probe_cpu=4.0,
    )
    analyzed = [analyze_target(load_target_artifacts(tdir))]

    g_disch = evaluate_section32_gate(analyzed, alarm_gain_mode="p1_discharged")
    g_total = evaluate_section32_gate(analyzed, alarm_gain_mode="p1_total")
    g_p0 = evaluate_section32_gate(analyzed, alarm_gain_mode="p0_discharged")
    g_rem = evaluate_section32_gate(analyzed, alarm_gain_mode="remaining_ref")

    assert g_disch["per_target"][0]["alarm_dominates_global"] is False
    assert math.isclose(g_disch["per_target"][0]["alarm_gain"], 1.0 / 26.0, rel_tol=1e-4)
    assert g_total["per_target"][0]["alarm_dominates_global"] is False
    assert math.isclose(g_total["per_target"][0]["alarm_gain"], 1.0 / 28.0, rel_tol=1e-4)
    assert g_p0["per_target"][0]["alarm_dominates_global"] is False
    assert math.isclose(g_p0["per_target"][0]["alarm_gain"], 1.0 / 98.0, rel_tol=1e-4)
    assert g_rem["per_target"][0]["alarm_dominates_global"] is True
    assert math.isclose(g_rem["per_target"][0]["alarm_gain"], 0.5, rel_tol=1e-4)
