"""Deterministic unit tests for eva_optimizer.hotspots, eva_optimizer.pareto, and eva_optimizer.cli."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import pytest
from eva_optimizer.cli import build_parser
from eva_optimizer.cli import main as cli_main
from eva_optimizer.hotspots import (
    build_hotspot_profile,
    fold_flamegraph_stream,
    parse_dive_json,
    parse_show_perf,
)
from eva_optimizer.pareto import (
    audit_trial_transition,
    compute_hypervolume,
    compute_pareto_frontier,
    evaluate_step0_gate,
    generate_ladder_configs,
    generate_ruleh_configs,
    generate_single_global_knob_configs,
)


def _make_trial(
    trial_id: str,
    *,
    status: str = "ok",
    exit_code: int = 0,
    cpu_time_s: float = 10.0,
    degenerated: bool = False,
    has_analysis_summary: bool = True,
    functions_analyzed: int = 10,
    statements_reached: int = 500,
    coverage_estimate_pct: float = 80.0,
    reached_stmts_by_fn: dict[str, int] | None = None,
    non_terminating_functions: list[str] | None = None,
    unknown_keys: list[str] | None = None,
    target_unknown_count: int | None = None,
    invalid_keys: list[str] | None = None,
    invalid_count: int | None = None,
    partial_red_keys: list[str] | None = None,
) -> dict[str, Any]:
    u_keys = list(unknown_keys) if unknown_keys is not None else []
    inv_keys = list(invalid_keys) if invalid_keys is not None else []
    red_keys = list(partial_red_keys) if partial_red_keys is not None else []
    return {
        "schema_version": 1,
        "target": "demo",
        "trial_id": trial_id,
        "config": {"schema_version": 1, "global": {"precision": 1}, "boost": {}, "throttle": {}},
        "cli_flags": ["-eva-precision", "1", "-eva-remove-redundant-alarms"],
        "status": status,
        "exit_code": exit_code,
        "cpu_time_s": cpu_time_s,
        "wall_time_s": cpu_time_s + 0.1,
        "peak_rss_mb": 128.0,
        "degenerated": degenerated,
        "has_analysis_summary": has_analysis_summary,
        "metrics": {
            "functions_analyzed": functions_analyzed,
            "functions_total": 12,
            "statements_reached": statements_reached,
            "statements_total": 625,
            "coverage_estimate_pct": coverage_estimate_pct,
            "reached_stmts_by_fn": dict(reached_stmts_by_fn or {}),
            "non_terminating_functions": list(non_terminating_functions or []),
        },
        "obligations": {
            "target_unknown_count": len(u_keys) if target_unknown_count is None else target_unknown_count,
            "invalid_count": len(inv_keys) if invalid_count is None else invalid_count,
            "partial_red_count": len(red_keys),
            "frama_c_share_skipped": 0,
            "unknown_keys": u_keys,
            "invalid_keys": inv_keys,
            "partial_red_keys": red_keys,
        },
    }


def _make_unknown_key(fn: str, idx: int, kind: str = "mem_access") -> str:
    return f"src/demo.c#{100 + idx}#{fn}#{kind}#prop_{idx}"


# ---------------------------------------------------------------------------
# hotspots.py: flamegraph folding & -eva-show-perf parsing
# ---------------------------------------------------------------------------


def test_fold_flamegraph_stream_normalizes_and_deduplicates_recursion() -> None:
    lines = [
        "main;parse;crc32 40.0",
        "main;parse;rec;rec;rec 30.0",
        "main;parse 20.0",
        "main 10.0",
        "bad_line_no_weight",
        "main;neg -5.0",
        "main;nan nan",
        "",
    ]
    self_shares, incl_shares = fold_flamegraph_stream(lines)

    assert math.isclose(self_shares["crc32"], 0.40, rel_tol=1e-5)
    assert math.isclose(self_shares["rec"], 0.30, rel_tol=1e-5)
    assert math.isclose(self_shares["parse"], 0.20, rel_tol=1e-5)
    assert math.isclose(self_shares["main"], 0.10, rel_tol=1e-5)

    # Recursive frames are counted once per sample, never exceeding 1.0.
    assert math.isclose(incl_shares["rec"], 0.30, rel_tol=1e-5)
    assert math.isclose(incl_shares["parse"], 0.90, rel_tol=1e-5)
    assert math.isclose(incl_shares["main"], 1.00, rel_tol=1e-5)
    assert all(0.0 <= v <= 1.0 for v in incl_shares.values())

    # AST filter preserves normalization against full run time.
    ast_self, ast_incl = fold_flamegraph_stream(lines, ast_defined_functions=["crc32", "rec"])
    assert set(ast_self) == {"crc32", "rec"}
    assert math.isclose(ast_self["crc32"], 0.40, rel_tol=1e-5)
    assert math.isclose(ast_incl["rec"], 0.30, rel_tol=1e-5)


def test_parse_show_perf_real_framac34_format_and_callstack_stop() -> None:
    perf_log = "\n".join(
        [
            "[eva] ######## Eva execution feedback ########",
            "  Long running functions:",
            "  ================================================================",
            "  * eva_main: executed: 1x total: 10.000s",
            "    | decode 1x 5.000s (50.0%) | crc32_update 1x 4.000s (40.0%) | self: 1.000s (10.0%)",
            "  * decode: executed: 1x total: 5.000s",
            "    | helper 1x 2.000s (40.0%) | self: 3.000s (60.0%)",
            "  * crc32_update: executed: 1x total: 4.000s",
            "    | self: 4.000s (100.0%)",
            "  * helper: executed: 1x total: 2.000s",
            "    | self: 2.000s (100.0%)",
            "",
            "  Execution time per callstack:",
            "  ================================================================",
            "  * eva_main: executed: 1x total: 10.000s",
            "  | * decode: executed: 1x total: 5.000s",
            "  | | * helper: executed: 1x total: 2.000s",
            "  | * crc32_update: executed: 1x total: 4.000s",
        ]
    )
    self_shares, incl_shares = parse_show_perf(perf_log)

    assert math.isclose(self_shares["crc32_update"], 0.40, rel_tol=1e-5)
    assert math.isclose(self_shares["decode"], 0.30, rel_tol=1e-5)
    assert math.isclose(self_shares["helper"], 0.20, rel_tol=1e-5)
    assert math.isclose(self_shares["eva_main"], 0.10, rel_tol=1e-5)
    assert math.isclose(incl_shares["eva_main"], 1.00, rel_tol=1e-5)
    assert math.isclose(incl_shares["decode"], 0.50, rel_tol=1e-5)
    assert math.isclose(incl_shares["crc32_update"], 0.40, rel_tol=1e-5)


# ---------------------------------------------------------------------------
# hotspots.py: Dive JSON parsing (native 34 + alt schema) & fallback
# ---------------------------------------------------------------------------


def test_parse_dive_json_native_framac34_multihop() -> None:
    dive_data = {
        "nodes": [
            {
                "id": 15,
                "nkind": "alarm",
                "range": "empty",
                "is_root": True,
                "locality": {"file": "/tmp/t.c", "callstack": [{"fun": "decode_frame", "instr": "global"}]},
                "label": "division_by_zero",
            },
            {
                "id": 3,
                "nkind": "scalar",
                "range": "wide",
                "is_root": False,
                "locality": {"file": "/tmp/t.c", "callstack": [{"fun": "decode_frame", "instr": 10}]},
                "label": "z",
            },
            {
                "id": 5,
                "nkind": "scalar",
                "range": "wide",
                "is_root": False,
                "locality": {
                    "file": "/tmp/t.c",
                    "callstack": [{"fun": "parse_hdr", "instr": 8}, {"fun": "decode_frame", "instr": 10}],
                },
                "label": "__retres",
            },
            {
                "id": 9,
                "nkind": "scalar",
                "range": "wide",
                "is_root": False,
                "locality": {
                    "file": "/tmp/t.c",
                    "callstack": [{"fun": "read_chunks", "instr": 4}, {"fun": "parse_hdr", "instr": 8}],
                },
                "label": "raw_len",
            },
            {
                "id": 11,
                "nkind": "scalar",
                "range": "wide",
                "is_root": False,
                "locality": {
                    "file": "/tmp/t.c",
                    "callstack": [{"fun": "read_chunks", "instr": 2}, {"fun": "parse_hdr", "instr": 8}],
                },
                "label": "buf",
            },
            {
                "id": 13,
                "nkind": "scalar",
                "range": "singleton",
                "is_root": False,
                "locality": {"file": "/tmp/t.c", "callstack": [{"fun": "const_helper", "instr": 1}]},
                "label": "k",
            },
            {
                "id": 14,
                "nkind": "scalar",
                "range": "wide",
                "is_root": False,
                "locality": {"file": "/tmp/t.c", "callstack": [{"fun": "main", "instr": "global"}]},
                "label": "argc",
            },
        ],
        "deps": [
            {"id": 1, "src": 14, "dst": 11, "dkind": "data"},
            {"id": 2, "src": 13, "dst": 9, "dkind": "data"},
            {"id": 3, "src": 11, "dst": 9, "dkind": "data"},
            {"id": 4, "src": 9, "dst": 5, "dkind": "data"},
            {"id": 5, "src": 5, "dst": 3, "dkind": "data"},
            {"id": 6, "src": 3, "dst": 15, "dkind": "data"},
        ],
    }

    roots = parse_dive_json(
        dive_data,
        alarm_fns=["decode_frame"],
        ast_defined_functions=["main", "decode_frame", "parse_hdr", "read_chunks", "const_helper"],
        entry_fn="main",
    )

    by_fn = {r["function"]: r for r in roots}
    assert "main" not in by_fn
    assert "const_helper" not in by_fn  # singleton range only
    assert "decode_frame" not in by_fn  # alarm source itself (hop 0)
    assert by_fn["read_chunks"]["hop_distance"] == 2
    assert by_fn["read_chunks"]["wide_lvals"] == 2
    assert by_fn["read_chunks"]["alarm_sources"] == ["decode_frame"]
    assert by_fn["parse_hdr"]["hop_distance"] == 1
    assert by_fn["parse_hdr"]["wide_lvals"] == 1
    # Ranked by wide_lvals descending: read_chunks before parse_hdr.
    assert roots[0]["function"] == "read_chunks"


def test_parse_dive_json_alt_schema_with_global_bridge() -> None:
    dive_data = {
        "nodes": [
            {"id": "a1", "kind": "alarm", "function": "consumer"},
            {"id": "g1", "kind": "scalar", "locality": {"file": "g.c", "callstack": []}, "taint": "direct"},
            {"id": "p1", "kind": "scalar", "function": "producer", "taint": "direct"},
            {"id": "l1", "kind": "scalar", "function": "Frama_C_interval", "taint": "direct"},
        ],
        "edges": [
            {"from": "l1", "to": "p1"},
            {"from": "p1", "to": "g1"},
            {"from": "g1", "to": "a1"},
        ],
    }
    roots = parse_dive_json(dive_data, alarm_fns=["consumer"], ast_defined_functions=["consumer", "producer"])
    assert len(roots) == 1
    assert roots[0] == {
        "function": "producer",
        "hop_distance": 1,
        "alarm_sources": ["consumer"],
        "wide_lvals": 1,
    }


def test_build_hotspot_profile_excludes_main_from_throttle_and_respects_dive_fallback() -> None:
    ast_fns = [
        "eva_main",
        "main",
        "spng_decode_image",
        "inflate_block",
        "read_chunks",
        "crc32_update",
        "adler32_update",
        "helper_cg",
        "tiny_fn",
        "other_fn",
    ]
    u_keys = [_make_unknown_key("spng_decode_image", i) for i in range(6)] + [
        _make_unknown_key("inflate_block", i) for i in range(4)
    ]
    p1_trial = _make_trial(
        "step0_p1",
        functions_analyzed=10,
        reached_stmts_by_fn={fn: 50 for fn in ast_fns},
        unknown_keys=u_keys,
    )
    p_hi_trial = _make_trial(
        "step0_p4",
        functions_analyzed=10,
        reached_stmts_by_fn={fn: 50 for fn in ast_fns},
        unknown_keys=u_keys[:5],
    )
    self_shares = {
        "eva_main": 0.20,
        "main": 0.15,
        "crc32_update": 0.35,
        "adler32_update": 0.12,
        "inflate_block": 0.10,
        "read_chunks": 0.08,
    }
    incl_shares = {
        "eva_main": 1.00,
        "main": 0.90,
        "spng_decode_image": 0.50,
        "crc32_update": 0.35,
        "adler32_update": 0.18,
        "read_chunks": 0.25,
    }
    dive_json = {
        "nodes": [
            {"id": 1, "nkind": "alarm", "locality": {"callstack": [{"fun": "spng_decode_image"}]}},
            {"id": 2, "nkind": "scalar", "range": "wide", "locality": {"callstack": [{"fun": "inflate_block"}]}},
            {"id": 3, "nkind": "scalar", "range": "wide", "locality": {"callstack": [{"fun": "read_chunks"}]}},
        ],
        "deps": [{"src": 3, "dst": 2}, {"src": 2, "dst": 1}],
    }
    call_graph = {"spng_decode_image": ["inflate_block", "helper_cg"]}

    # With Dive OK, call_graph fallback must NOT add helper_cg.
    profile = build_hotspot_profile(
        target="libspng",
        p1_trial=p1_trial,
        p_hi_trial=p_hi_trial,
        p_hi_precision=4,
        ast_defined_functions=ast_fns,
        entry_fn="eva_main",
        self_time_share_by_fn=self_shares,
        inclusive_time_share_by_fn=incl_shares,
        dive_json=dive_json,
        dive_status="ok",
        call_graph=call_graph,
    )

    assert profile["schema_version"] == 1
    assert profile["boost_candidates"] == ["spng_decode_image", "inflate_block", "read_chunks"]
    assert "helper_cg" not in profile["boost_candidates"]
    assert "eva_main" not in profile["throttle_candidates"]
    assert "main" not in profile["throttle_candidates"]
    assert "read_chunks" not in profile["throttle_candidates"]
    assert "inflate_block" not in profile["throttle_candidates"]
    assert profile["throttle_candidates"] == ["crc32_update", "adler32_update"]

    conc = profile["concentration"]
    assert math.isclose(conc["top5_alarm_share"], 1.0, rel_tol=1e-5)
    assert math.isclose(conc["top20pct_alarm_share"], 1.0, rel_tol=1e-5)
    assert math.isclose(conc["zero_alarm_self_time_share"], 0.90, rel_tol=1e-5)
    assert conc["dive_multihop_root_count"] == 1  # read_chunks at hop 2

    # When Dive times out, call_graph fallback adds helper_cg.
    fallback_profile = build_hotspot_profile(
        target="libspng",
        p1_trial=p1_trial,
        p_hi_trial=p_hi_trial,
        p_hi_precision=4,
        ast_defined_functions=ast_fns,
        entry_fn="eva_main",
        self_time_share_by_fn=self_shares,
        inclusive_time_share_by_fn=incl_shares,
        dive_json=None,
        dive_status="timeout",
        call_graph=call_graph,
    )
    assert "helper_cg" in fallback_profile["boost_candidates"]
    assert fallback_profile["dive_roots"] == []


# ---------------------------------------------------------------------------
# pareto.py: Anti-collapse guards
# ---------------------------------------------------------------------------


def test_audit_rejects_parf_1828_to_1_coverage_collapse() -> None:
    base_keys = [_make_unknown_key("inflate", i) for i in range(1828)]
    baseline = _make_trial(
        "p1",
        functions_analyzed=40,
        statements_reached=2000,
        reached_stmts_by_fn={"main": 50, "inflate": 1950},
        unknown_keys=base_keys,
    )
    collapsed = _make_trial(
        "parf_collapsed",
        functions_analyzed=3,
        statements_reached=120,
        reached_stmts_by_fn={"main": 50, "inflate": 70},
        unknown_keys=base_keys[:1],
    )

    audit = audit_trial_transition(baseline, collapsed, entry_fn="main")
    assert audit["accepted"] is False
    assert audit["pruned_branch_ratio"] > 0.20
    assert any("statements_reached_drop_gt_20pct" in r for r in audit["reasons"])

    # Rejected collapse must NEVER enter Pareto frontier.
    frontier = compute_pareto_frontier([baseline, collapsed], baseline_trial=baseline, entry_fn="main")
    assert [t["trial_id"] for t in frontier] == ["p1"]


def test_audit_catches_masked_by_invalid_and_invalid_induced_stop() -> None:
    base_keys = [
        _make_unknown_key("parser", 1),
        _make_unknown_key("downstream", 2),
        _make_unknown_key("downstream", 3),
        _make_unknown_key("other", 4),
    ]
    baseline = _make_trial(
        "p1",
        statements_reached=1000,
        reached_stmts_by_fn={"main": 50, "parser": 300, "downstream": 100, "other": 550},
        unknown_keys=base_keys,
    )
    # Candidate promotes parser#1 to Invalid, causing downstream to become non-terminating & lose stmts
    # (total stmts drop is 10%, <= 20%, yet downstream#2 and downstream#3 are masked by Invalid!).
    candidate = _make_trial(
        "cand_invalid",
        statements_reached=900,
        reached_stmts_by_fn={"main": 50, "parser": 300, "downstream": 0, "other": 550},
        non_terminating_functions=["downstream"],
        unknown_keys=[base_keys[3]],
        invalid_keys=[base_keys[0]],
    )

    audit = audit_trial_transition(baseline, candidate, entry_fn="main")
    assert audit["invalid_induced_stop"] is True
    assert audit["discharged_reached"] == 1  # parser#1 promoted to Invalid
    assert audit["masked_by_invalid"] == 2  # downstream#2 and downstream#3 masked
    assert audit["effective_unknown_alarms"] == 3  # 1 remaining + 2 masked added back


def test_audit_rejects_unconfirmed_new_non_termination_and_bad_completion() -> None:
    base_keys = [_make_unknown_key("worker", i) for i in range(5)]
    baseline = _make_trial(
        "p1",
        statements_reached=500,
        reached_stmts_by_fn={"main": 50, "worker": 450},
        unknown_keys=base_keys,
    )

    # New non-terminating function without any new Invalid alarm must be rejected.
    nonterm_cand = _make_trial(
        "cand_nonterm",
        statements_reached=480,
        reached_stmts_by_fn={"main": 50, "worker": 430},
        non_terminating_functions=["worker"],
        unknown_keys=base_keys[:2],
    )
    audit_nt = audit_trial_transition(baseline, nonterm_cand, entry_fn="main")
    assert audit_nt["accepted"] is False
    assert any("new_non_terminating_functions" in r for r in audit_nt["reasons"])

    # Degenerated / timeout / OOM / missing summary must be rejected and never report 0 effective alarms.
    for bad in (
        _make_trial("t_degen", degenerated=True, unknown_keys=[]),
        _make_trial("t_timeout", status="timeout", exit_code=124, unknown_keys=[]),
        _make_trial("t_oom", status="oom", exit_code=137, unknown_keys=[]),
        _make_trial("t_nosum", has_analysis_summary=False, unknown_keys=[]),
    ):
        aud = audit_trial_transition(baseline, bad, entry_fn="main")
        assert aud["accepted"] is False
        assert aud["effective_unknown_alarms"] >= 5


def test_audit_accepts_valid_dead_branch_reached_functions_drop() -> None:
    base_keys = [
        _make_unknown_key("decode", 1),
        _make_unknown_key("decode", 2),
        _make_unknown_key("spurious_dead_callee", 3),
    ]
    baseline = _make_trial(
        "p1",
        functions_analyzed=42,
        statements_reached=1000,
        reached_stmts_by_fn={"main": 50, "decode": 900, "spurious_dead_callee": 50},
        unknown_keys=base_keys,
    )
    # Stronger precision proves spurious_dead_callee unreachable (5% stmt drop <= 20%, no new Invalid)
    # and discharges decode#1 while decode keeps full reachability.
    candidate = _make_trial(
        "p_pruned",
        functions_analyzed=39,
        statements_reached=950,
        reached_stmts_by_fn={"main": 50, "decode": 900},
        unknown_keys=[base_keys[1]],
    )

    audit = audit_trial_transition(baseline, candidate, entry_fn="main")
    assert audit["accepted"] is True
    assert audit["discharged_reached"] == 1
    assert audit["pruned_dead_branch"] == 1
    assert audit["masked_by_invalid"] == 0
    assert audit["effective_unknown_alarms"] == 1
    assert math.isclose(audit["pruned_branch_ratio"], 0.05, rel_tol=1e-5)


# ---------------------------------------------------------------------------
# pareto.py: Frontier & Hypervolume
# ---------------------------------------------------------------------------


def test_pareto_frontier_and_hypervolume_exact() -> None:
    trials = [
        _make_trial("a", cpu_time_s=8.0, target_unknown_count=2),
        _make_trial("b", cpu_time_s=3.0, target_unknown_count=6),
        _make_trial("dominated", cpu_time_s=9.0, target_unknown_count=5),
        _make_trial("failed", status="timeout", exit_code=124, cpu_time_s=1.0, target_unknown_count=0),
    ]
    frontier = compute_pareto_frontier(trials)
    assert [t["trial_id"] for t in frontier] == ["a", "b"]

    # Exact 2D hypervolume wrt (10, 10): (10-2)*(10-8) + (10-6)*(8-3) = 16 + 20 = 36.
    hv = compute_hypervolume(frontier, (10.0, 10.0))
    assert math.isclose(hv, 36.0, rel_tol=1e-6)
    assert compute_hypervolume([], (10.0, 10.0)) == 0.0


# ---------------------------------------------------------------------------
# pareto.py: RuleH, single-global-knob, and ladder config generation
# ---------------------------------------------------------------------------


def test_generate_ruleh_single_knob_and_ladder_configs() -> None:
    profile = {
        "schema_version": 1,
        "target": "libspng",
        "ast_defined_functions": ["main", "f1", "f2", "f3", "callee_a", "hot_crc", "hot_adler"],
        "alarm_counts_by_fn": {"f1": 40, "f2": 20, "f3": 5},
        "boost_candidates": ["f1", "f2", "f3"],
        "throttle_candidates": ["hot_crc", "hot_adler"],
        "p_hi_precision": 4,
    }
    call_graph = {"f1": ["callee_a"]}

    # Fast P2 -> RuleH-Boost uses P2; callee_a gets split_return=auto & slevel>=50.
    ruleh = generate_ruleh_configs(profile, p_hi_precision=4, p2_cpu_time_s=12.0, call_graph=call_graph)
    assert set(ruleh) == {"RuleH-Boost", "RuleH-Throttle", "RuleH-Both"}
    boost_cfg = ruleh["RuleH-Boost"]
    assert boost_cfg["global"]["precision"] == 2
    assert boost_cfg["allow_experimental"] is False
    assert boost_cfg["boost"]["f1"]["slevel"] == 200
    assert boost_cfg["boost"]["f1"]["auto_partition_path"] == 2
    assert boost_cfg["boost"]["f1"]["domain_bundle"] == "octagon_subtree"
    assert boost_cfg["boost"]["callee_a"]["split_return"] == "auto"
    assert boost_cfg["boost"]["callee_a"]["slevel"] >= 50

    throttle_cfg = ruleh["RuleH-Throttle"]
    assert throttle_cfg["global"]["precision"] == 4
    assert throttle_cfg["throttle"] == {"hot_crc": "full_throttle", "hot_adler": "full_throttle"}

    both_cfg = ruleh["RuleH-Both"]
    assert set(both_cfg["boost"]).isdisjoint(set(both_cfg["throttle"]))
    assert "hot_crc" in both_cfg["throttle"]
    assert "f1" in both_cfg["boost"]

    # Slow P2 (> 30s) -> RuleH-Boost drops to P1; p_hi_precision=0 falls back to P5.
    ruleh_slow = generate_ruleh_configs(profile, p_hi_precision=0, p2_cpu_time_s=45.0)
    assert ruleh_slow["RuleH-Boost"]["global"]["precision"] == 1
    assert ruleh_slow["RuleH-Throttle"]["global"]["precision"] == 5

    # Single global knob configs.
    single = generate_single_global_knob_configs()
    assert set(single) == {"P2+octagon", "P2+split_return_auto", "P2+value_tier_high"}
    assert single["P2+octagon"]["global"]["extra_domains"] == ["octagon"]
    assert single["P2+split_return_auto"]["global"]["split_return"] == "auto"
    assert single["P2+value_tier_high"]["global"]["value_tier"] == "high"

    # Ladder configs.
    ladder = generate_ladder_configs(profile, top_k_perfn=2)
    assert set(ladder) == {
        "ladder_slevel",
        "ladder_unroll",
        "ladder_history",
        "ladder_values",
        "ladder_relational",
        "ladder_returns",
        "ladder_perfn",
    }
    assert list(ladder["ladder_perfn"]["boost"].keys()) == ["f1", "f2"]
    assert ladder["ladder_perfn"]["boost"]["f1"]["slevel"] == 1000


# ---------------------------------------------------------------------------
# pareto.py: Step 0 Three-Way Gate (STOP, PIVOT, GO)
# ---------------------------------------------------------------------------


def _make_gate_target(
    slug: str,
    *,
    baseline_cpu_s: float = 30.0,
    cpu_red: float = 0.0,
    alarm_gain: float = 0.0,
    probe_cpu: float = 0.0,
    probe_alarm: float = 0.0,
    alarm_conc: float = 0.75,
    time_conc: float = 0.70,
) -> dict[str, Any]:
    return {
        "target": slug,
        "baseline_cpu_time_s": baseline_cpu_s,
        "perfn_beats_global_cpu_reduction": cpu_red,
        "perfn_beats_global_alarm_gain": alarm_gain,
        "probe_beats_ruleh_and_global_cpu_reduction": probe_cpu,
        "probe_beats_ruleh_and_global_alarm_gain": probe_alarm,
        "concentration": {
            "top20pct_alarm_share": alarm_conc,
            "top20pct_time_share": time_conc,
        },
    }


def test_step0_gate_stop_pivot_and_go_verdicts() -> None:
    # 1. STOP: fewer than 3 of 6 dominate (note t3 has 40% CPU reduction on <15s target -> does NOT count).
    stop_targets = [
        _make_gate_target("t1", baseline_cpu_s=40.0, cpu_red=0.35),
        _make_gate_target("t2", baseline_cpu_s=20.0, alarm_gain=0.15),
        _make_gate_target("t3", baseline_cpu_s=5.0, cpu_red=0.40, alarm_gain=0.05),
        _make_gate_target("t4", baseline_cpu_s=25.0, cpu_red=0.10, alarm_gain=0.02),
        _make_gate_target("t5", baseline_cpu_s=30.0, cpu_red=0.05, alarm_gain=0.00),
        _make_gate_target("t6", baseline_cpu_s=20.0, cpu_red=0.00, alarm_gain=0.00),
    ]
    res_stop = evaluate_step0_gate(stop_targets)
    assert res_stop["verdict"] == "STOP"
    assert res_stop["counts"]["dominates_global"] == 2

    # 2. STOP: concentration fails (<50% alarms AND <50% time in <=25% functions).
    flat_targets = [
        _make_gate_target(f"flat_{i}", baseline_cpu_s=40.0, cpu_red=0.45, alarm_conc=0.30, time_conc=0.35)
        for i in range(6)
    ]
    res_flat = evaluate_step0_gate(flat_targets)
    assert res_flat["verdict"] == "STOP"
    assert res_flat["counts"]["concentration_ok"] == 0

    # 3. PIVOT: 4 of 6 dominate global, but RuleH already captures headroom (only 1 has probe headroom).
    pivot_targets = [
        _make_gate_target("t1", baseline_cpu_s=40.0, cpu_red=0.40, probe_cpu=0.05, probe_alarm=0.02),
        _make_gate_target("t2", baseline_cpu_s=30.0, alarm_gain=0.20, probe_cpu=0.04, probe_alarm=0.03),
        _make_gate_target("t3", baseline_cpu_s=50.0, cpu_red=0.35, probe_cpu=0.08, probe_alarm=0.05),
        _make_gate_target("t4", baseline_cpu_s=25.0, alarm_gain=0.18, probe_cpu=0.20, probe_alarm=0.00),
        _make_gate_target("t5", baseline_cpu_s=20.0, cpu_red=0.05),
        _make_gate_target("t6", baseline_cpu_s=20.0, alarm_gain=0.01),
    ]
    res_pivot = evaluate_step0_gate(pivot_targets)
    assert res_pivot["verdict"] == "PIVOT"
    assert res_pivot["counts"]["dominates_global"] == 4
    assert res_pivot["counts"]["search_headroom"] == 1

    # 4. GO: >= 3 dominate global AND >= 3 show >= 15% CPU OR >= 10% alarm headroom beyond RuleH + global.
    go_targets = [
        _make_gate_target("t1", baseline_cpu_s=40.0, cpu_red=0.45, probe_cpu=0.20),
        _make_gate_target("t2", baseline_cpu_s=30.0, alarm_gain=0.25, probe_alarm=0.12),
        _make_gate_target("t3", baseline_cpu_s=50.0, cpu_red=0.35, probe_cpu=0.16),
        _make_gate_target("t4", baseline_cpu_s=25.0, alarm_gain=0.15, probe_cpu=0.05),
        _make_gate_target("t5", baseline_cpu_s=20.0, cpu_red=0.05),
        _make_gate_target("t6", baseline_cpu_s=20.0, alarm_gain=0.01),
    ]
    res_go = evaluate_step0_gate(go_targets)
    assert res_go["verdict"] == "GO"
    assert res_go["counts"]["dominates_global"] == 4
    assert res_go["counts"]["search_headroom"] == 3


def test_step0_gate_accepts_raw_trial_lists() -> None:
    def _build_trial_summary(slug: str, probe_cpu_s: float) -> dict[str, Any]:
        p1 = _make_trial("p1", cpu_time_s=2.0, target_unknown_count=100, statements_reached=500)
        p4 = _make_trial("p4", cpu_time_s=40.0, target_unknown_count=40, statements_reached=500)
        ruleh = _make_trial("ruleh", cpu_time_s=24.0, target_unknown_count=40, statements_reached=500)
        probe = _make_trial("probe", cpu_time_s=probe_cpu_s, target_unknown_count=38, statements_reached=500)
        return {
            "target": slug,
            "baseline_trial": p1,
            "global_trials": [p1, p4],
            "ruleh_trials": [ruleh],
            "probe_trials": [probe],
            "concentration": {"top20pct_alarm_share": 0.80, "top20pct_time_share": 0.70},
        }

    # Probe cuts CPU from 24s (RuleH) down to 16s (33% > 15%) and from 40s (P4) down to 16s (60% > 30%).
    summaries = [_build_trial_summary(f"tgt_{i}", probe_cpu_s=16.0) for i in range(6)]
    res = evaluate_step0_gate(summaries)
    assert res["verdict"] == "GO"
    assert res["counts"]["dominates_global"] == 6
    assert res["counts"]["search_headroom"] == 6


# ---------------------------------------------------------------------------
# cli.py: Subcommands & lazy import behavior
# ---------------------------------------------------------------------------


def test_cli_profile_ruleh_and_lazy_wave_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    assert parser is not None

    p1_path = tmp_path / "p1.json"
    perf_path = tmp_path / "perf.txt"
    profile_path = tmp_path / "hotspot_profile.json"
    ruleh_path = tmp_path / "ruleh.json"

    p1 = _make_trial(
        "step0_p1",
        functions_analyzed=4,
        reached_stmts_by_fn={"main": 20, "hot_alarm": 80, "hot_crc": 40, "other": 10},
        unknown_keys=[_make_unknown_key("hot_alarm", i) for i in range(5)],
    )
    p1_path.write_text(json.dumps(p1), encoding="utf-8", newline="\n")
    perf_path.write_text(
        "\n".join(
            [
                "Long running functions:",
                "* main: executed: 1x total: 10.000s",
                "  | hot_crc 1x 5.000s (50.0%) | hot_alarm 1x 4.000s (40.0%) | self: 1.000s (10.0%)",
                "* hot_crc: executed: 1x total: 5.000s",
                "  | self: 5.000s (100.0%)",
                "* hot_alarm: executed: 1x total: 4.000s",
                "  | self: 4.000s (100.0%)",
            ]
        ),
        encoding="utf-8",
        newline="\n",
    )

    rc = cli_main(
        [
            "profile",
            "--target",
            "demo",
            "--entry-fn",
            "main",
            "--p1-trial",
            str(p1_path),
            "--show-perf",
            str(perf_path),
            "--out",
            str(profile_path),
        ]
    )
    assert rc == 0
    prof = json.loads(profile_path.read_text(encoding="utf-8"))
    assert prof["boost_candidates"] == ["hot_alarm"]
    assert prof["throttle_candidates"] == ["hot_crc"]

    rc_ruleh = cli_main(
        [
            "ruleh",
            "--profile",
            str(profile_path),
            "--include-single-knob",
            "--include-ladder",
            "--out",
            str(ruleh_path),
        ]
    )
    assert rc_ruleh == 0
    cfgs = json.loads(ruleh_path.read_text(encoding="utf-8"))
    assert "RuleH-Boost" in cfgs
    assert "P2+octagon" in cfgs
    assert "ladder_perfn" in cfgs

    # Missing Wave 1/2 modules fail cleanly at invocation time (exit code 2).
    for cmd in (["optimize", "--backend", "bandit"], ["optimize", "--backend", "optuna"], ["ablate"], ["replay"]):
        rc_missing = cli_main(cmd)
        assert rc_missing == 2
        captured = capsys.readouterr()
        assert "not available yet" in captured.err
