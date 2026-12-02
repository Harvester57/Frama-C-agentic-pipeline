"""Deterministic unit tests for prototypes/wp-scheduler/src/wp_scheduler/bench_live.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_PROTO_ROOT = Path(__file__).resolve().parents[1]
_PROTO_SRC = _PROTO_ROOT / "src"
if str(_PROTO_SRC) not in sys.path:
    sys.path.insert(0, str(_PROTO_SRC))

from wp_scheduler.collect import CorpusProject, CorpusUnit, load_manifest  # noqa: E402
from wp_scheduler.schedules import LeafNode, Policy, ScheduleStep, SplitNode  # noqa: E402

from wp_scheduler import bench_live  # noqa: E402

_MANIFEST_PATH = _PROTO_ROOT / "corpus" / "manifest.json"


def _sample_features(*, has_bitvec: int = 0, has_float: int = 0, has_nonlinear: int = 0) -> dict[str, int | float]:
    return {
        "hyp_steps": 10,
        "ast_nodes": 120,
        "max_depth": 7,
        "branch_steps": 1,
        "let_eq_count": 5,
        "forall_count": 1,
        "exists_count": 0,
        "max_quant_depth": 1,
        "quant_in_goal": 0,
        "lin_arith_ops": 8,
        "nonlin_arith_ops": 1 if has_nonlinear else 0,
        "float_ops": 1 if has_float else 0,
        "bitvec_ops": 2 if has_bitvec else 0,
        "mem_ops": 4,
        "array_ops": 2,
        "havoc_count": 0,
        "has_bitvec": has_bitvec,
        "has_float": has_float,
        "has_nonlinear": has_nonlinear,
        "goal_kind_id": 7,
        "qed_time_ms": 1.2,
    }


def _sample_project(host_dir: Path) -> CorpusProject:
    return CorpusProject(
        project="demo",
        category="real_c_slice",
        host_dir=str(host_dir),
        container_mount="/corpus/demo",
        wp_flags=("-wp", "-wp-rte", "-wp-split", "-wp-prover", "alt-ergo", "-wp-timeout", "2", "-wp-cache", "update"),
        units=(CorpusUnit(unit_id="u1", files=("a.c",), cppflags=("-I/corpus/demo",), wp_fct=("fn1", "fn2")),),
    )


def test_real_manifest_presets_cover_six_projects_and_both_categories() -> None:
    projects = load_manifest(_MANIFEST_PATH)
    balanced = bench_live.select_benchmark_units(projects, preset="wave2_balanced")
    proj_slugs = {p.project for p, _u in balanced}
    cats = {p.category for p, _u in balanced}
    assert len(proj_slugs) >= 6
    assert cats == {"proved_suite", "real_c_slice"}
    assert "acsl-by-example" in proj_slugs
    assert "minmea" in proj_slugs
    assert "frama-c-wp-tests" in proj_slugs
    assert "upstream-smoke" not in proj_slugs

    warm = bench_live.select_benchmark_units(projects, preset="warm_subset")
    assert len(warm) >= 5
    smoke = bench_live.select_benchmark_units(projects, preset="smoke")
    assert all(p.project == "upstream-smoke" for p, _u in smoke)


def test_build_live_docker_command_stock_and_probe(tmp_path: Path) -> None:
    proj = _sample_project(tmp_path)
    unit = proj.units[0]
    out_dir = tmp_path / "out"
    cache_dir = tmp_path / "cache"
    cmxs = tmp_path / "probe" / "wp_sched_probe.cmxs"
    pol = tmp_path / "policies" / "oss_3step.json"

    # Stock parallel cold command at par=4.
    cmd_par = bench_live.build_live_docker_command(
        policy_key="stock_parallel",
        project=proj,
        unit=unit,
        host_dir=tmp_path,
        unit_out_dir=out_dir,
        par=4,
        timeout_s=10.0,
        memlimit=1000,
        image="framac-analysis:34.0-beta-stock",
        cpuset_cpus="0,2,4,6",
        cache_mode="none",
    )
    assert "--network=none" in cmd_par
    assert cmd_par[cmd_par.index("--cpuset-cpus") + 1] == "0,2,4,6"
    assert cmd_par[cmd_par.index("--entrypoint") + 1] == "/usr/bin/python3"
    assert cmd_par[cmd_par.index("-wp-prover") + 1] == "alt-ergo,z3,cvc5"
    assert cmd_par[cmd_par.index("-wp-timeout") + 1] == "10"
    assert cmd_par[cmd_par.index("-wp-par") + 1] == "4"
    assert cmd_par[cmd_par.index("-wp-memlimit") + 1] == "1000"
    assert cmd_par[cmd_par.index("-wp-cache") + 1] == "none"
    assert cmd_par[cmd_par.index("-wp-report-json") + 1] == "/wp-sched-out/u1.report.json"
    assert cmd_par[cmd_par.index("-wp-fct") + 1] == "fn1,fn2"
    assert "-cpp-extra-args=-I/corpus/demo" in cmd_par
    # Conflicting flags from project.wp_flags must be stripped.
    assert "alt-ergo" not in cmd_par
    assert "update" not in cmd_par
    # Normalized Windows slashes in -v mounts.
    mounts = [cmd_par[i + 1] for i, tok in enumerate(cmd_par) if tok == "-v"]
    assert all("\\" not in m for m in mounts)

    # Probe warm command at par=1.
    cmd_probe = bench_live.build_live_docker_command(
        policy_key="oss_3step",
        project=proj,
        unit=unit,
        host_dir=tmp_path,
        unit_out_dir=out_dir,
        par=1,
        timeout_s=10.0,
        memlimit=1000,
        image="framac-analysis:34.0-beta-stock",
        cpuset_cpus="0",
        cache_mode="update",
        cache_dir=cache_dir,
        cmxs_path=cmxs,
        policy_path=pol,
    )
    assert cmd_probe[cmd_probe.index("--cpuset-cpus") + 1] == "0"
    assert "WP_SCHED_MODE=run" in cmd_probe
    assert "WP_SCHED_PROCS=1" in cmd_probe
    assert "WP_SCHED_TIMEOUT=10.0" in cmd_probe
    assert "WP_SCHED_POLICY=/wp-sched-policy/oss_3step.json" in cmd_probe
    assert "WP_SCHED_OUT=/wp-sched-out/u1.jsonl" in cmd_probe
    assert cmd_probe[cmd_probe.index("-wp-prover") + 1] == "none"
    assert cmd_probe[cmd_probe.index("-wp-cache") + 1] == "update"
    assert cmd_probe[cmd_probe.index("-wp-cache-dir") + 1] == "/wp-sched-cache"
    assert "-wp-report-json" not in cmd_probe


def test_parse_cgroup_cpu_stat() -> None:
    sample = "usage_usec 1255349\nuser_usec 1026537\nsystem_usec 228812\nnr_periods 0\n"
    stat = bench_live.parse_cgroup_cpu_stat(sample)
    assert stat.usage_usec == 1255349
    assert stat.user_usec == 1026537
    assert stat.system_usec == 228812
    assert stat.usage_s == pytest.approx(1.255349)

    with pytest.raises(ValueError, match="usage_usec"):
        bench_live.parse_cgroup_cpu_stat("user_usec 100\n")


def test_parse_framac_stdout_stock_and_probe() -> None:
    stock_out = """
[kernel] Parsing /src/bsearch.c (with preprocessing)
[wp] Running WP plugin...
[wp] 29 goals scheduled
[wp] [Cache] found:14, updated:4
[wp] Proved goals:   30 / 31
  Terminating:       1
  Unreachable:       1
  Qed:              11 (6ms-6ms-12ms)
  Alt-Ergo 2.4.3:   15 (5ms-17ms-39ms)
  Z3 4.13.3:         2 (10ms-20ms-30ms)
[wp:pedantic-assigns] Warning: something
"""
    st = bench_live.parse_framac_stdout(stock_out)
    assert st.scheduled_goals == 29
    assert st.proved_goals == 30
    assert st.total_goals == 31
    assert st.qed_goals == 11
    assert st.terminating_goals == 1
    assert st.unreachable_goals == 1
    assert st.prover_proved_counts == {"Alt-Ergo 2.4.3": 15, "Z3 4.13.3": 2}
    assert st.cache_found == 14
    assert st.cache_updated == 4
    assert st.cache_missed == 0
    assert not st.cache_not_used

    probe_out = (
        "[wp] [wp-sched] mode=run policy=oss_step0_full_T10s procs=4 budget=10.00s goals=42 proved=38 wall=3.456s\n"
    )
    pst = bench_live.parse_framac_stdout(probe_out)
    assert pst.probe_goals == 42
    assert pst.probe_proved == 38
    assert pst.probe_wall_s == pytest.approx(3.456)


def test_parse_wp_report_json_and_probe_parity(tmp_path: Path) -> None:
    report = [
        {
            "goal": "g_qed",
            "passed": True,
            "verdict": "valid",
            "provers": [{"prover": "qed", "time": 0.0, "success": 1}],
        },
        {
            "goal": "g_ae",
            "passed": True,
            "verdict": "valid",
            "cached": 1,
            "provers": [
                {"prover": "qed", "time": 0.002, "success": 0},
                {"prover": "Alt-Ergo:2.4.3", "time": 0.03, "success": 1},
            ],
        },
        {
            "goal": "g_to",
            "passed": False,
            "verdict": "timeout",
            "provers": [
                {"prover": "qed", "time": 0.005, "success": 0},
                {"prover": "Alt-Ergo:2.4.3", "time": 10.0, "success": 0},
            ],
        },
    ]
    rpath = tmp_path / "u1.report.json"
    rpath.write_text(json.dumps(report) + "\n", encoding="utf-8", newline="\n")
    parsed = bench_live.parse_wp_report_json(rpath)
    assert len(parsed) == 3
    assert parsed[0].is_qed and parsed[0].passed
    assert not parsed[1].is_qed and parsed[1].passed and parsed[1].cached == 1
    assert not parsed[2].is_qed and not parsed[2].passed

    pol = Policy(
        schema_version=1,
        policy_name="test_tree",
        budget_s=10.0,
        rollover_early_unknown=True,
        schedules={
            "s_bv": (ScheduleStep("Z3:4.13.3", 0.3), ScheduleStep("Alt-Ergo:2.4.3", 9.7)),
            "s_def": (ScheduleStep("Alt-Ergo:2.4.3", 0.3), ScheduleStep("Z3:4.13.3", 9.7)),
        },
        tree=SplitNode(
            feature="has_bitvec",
            threshold=0.5,
            le=LeafNode("s_def"),
            gt=LeafNode("s_bv"),
        ),
    )
    jpath = tmp_path / "u1.jsonl"
    lines = [
        {
            "goal_id": "g_ae",
            "unit": "a.c",
            "proved": True,
            "schedule_id": "s_bv",
            "goal_wall_s": 0.12,
            "feature_extract_ms": 0.02,
            "features": _sample_features(has_bitvec=1),
            "attempts": [
                {
                    "prover": "Z3:4.13.3",
                    "slice_timeout_s": 0.3,
                    "verdict": "Valid",
                    "wall_s": 0.12,
                    "prover_time_s": 0.02,
                    "steps": 100,
                }
            ],
        },
        {
            "goal_id": "g_mismatch",
            "unit": "a.c",
            "proved": False,
            "schedule_id": "s_bv",  # wrong: has_bitvec=0 should select s_def
            "goal_wall_s": 10.0,
            "feature_extract_ms": 0.03,
            "features": _sample_features(has_bitvec=0),
            "attempts": [],
        },
    ]
    jpath.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8", newline="\n")
    runs = bench_live.parse_probe_run_jsonl(jpath, pol)
    assert runs[0].parity_ok is True
    assert runs[1].parity_ok is False
    assert runs[1].expected_schedule_id == "s_def"


def test_warm_cache_metrics_detects_rollover_timeout_recheck() -> None:
    pop_recs = [
        {
            "project": "p1",
            "unit_id": "u1",
            "wall_s": 12.0,
            "cpu_s": 10.0,
            "probe_goals": [
                {
                    "goal_id": "g_unp",
                    "attempts": [
                        {"prover": "Alt-Ergo:2.4.3", "slice_timeout_s": 0.3, "verdict": "Unknown", "wall_s": 0.12},
                        {"prover": "Z3:4.13.3", "slice_timeout_s": 2.68, "verdict": "Timeout", "wall_s": 2.68},
                    ],
                },
                {
                    "goal_id": "g_ok",
                    "attempts": [
                        {"prover": "Alt-Ergo:2.4.3", "slice_timeout_s": 0.3, "verdict": "Valid", "wall_s": 0.15},
                    ],
                },
            ],
        }
    ]
    warm_recs = [
        {
            "project": "p1",
            "unit_id": "u1",
            "wall_s": 3.5,
            "cpu_s": 2.9,
            "probe_goals": [
                {
                    "goal_id": "g_unp",
                    "attempts": [
                        # Step 1 hit cache fast (0.01s), inflating carry -> Step 2 slice grew from 2.68 to 2.79 -> Cache.ml miss!
                        {"prover": "Alt-Ergo:2.4.3", "slice_timeout_s": 0.3, "verdict": "Unknown", "wall_s": 0.01},
                        {"prover": "Z3:4.13.3", "slice_timeout_s": 2.79, "verdict": "Timeout", "wall_s": 2.79},
                    ],
                },
                {
                    "goal_id": "g_ok",
                    "attempts": [
                        {"prover": "Alt-Ergo:2.4.3", "slice_timeout_s": 0.3, "verdict": "Valid", "wall_s": 0.02},
                    ],
                },
            ],
        }
    ]
    cache_before = {
        "h1.json": {"mtime_ns": 1000, "verdict": "unknown"},
        "h2.json": {"mtime_ns": 1000, "verdict": "timeout"},
        "h3.json": {"mtime_ns": 1000, "verdict": "valid"},
    }
    cache_after = {
        "h1.json": {"mtime_ns": 1000, "verdict": "unknown"},
        "h2.json": {"mtime_ns": 2000, "verdict": "timeout"},  # overwritten due to rollover timeout recheck!
        "h3.json": {"mtime_ns": 1000, "verdict": "valid"},
    }
    m = bench_live.compute_warm_cache_metrics(
        policy_key="oss_3step",
        populate_records=pop_recs,
        warm_records=warm_recs,
        cache_before=cache_before,
        cache_after=cache_after,
    )
    assert m["warm_total_lookups"] == 3
    assert m["warm_cache_hits"] == 2
    assert m["warm_cache_misses"] == 1
    assert m["cache_hit_rate"] == pytest.approx(2 / 3, abs=1e-3)
    assert m["rollover_slice_increases"] == 1
    assert m["rollover_timeout_recheck_misses"] == 1
    assert m["static_timeout_recheck_misses"] == 0
    assert m["cache_updated_timeout_files"] == 1
    assert m["wall_speedup"] > 3.0


def test_aggregate_cold_and_section9_evaluation() -> None:
    def _mk_stock(par: int, pol: str, wall: float, cpu: float, g1_ok: bool, g2_ok: bool) -> dict[str, Any]:
        return {
            "par": par,
            "policy": pol,
            "project": "p1",
            "unit_id": "u1",
            "wall_s": wall,
            "cpu_s": cpu,
            "rusage_cpu_s": cpu,
            "qed_goals": 5,
            "terminating_goals": 1,
            "unreachable_goals": 0,
            "non_qed_goals": 2,
            "non_qed_proved": int(g1_ok) + int(g2_ok),
            "total_goals": 8,
            "stock_goals": [
                {"goal_id": "q1", "passed": True, "verdict": "valid", "is_qed": True, "cached": 0, "provers": ["qed"]},
                {
                    "goal_id": "g1",
                    "passed": g1_ok,
                    "verdict": "valid" if g1_ok else "timeout",
                    "is_qed": False,
                    "cached": 0,
                    "provers": ["Alt-Ergo:2.4.3"],
                },
                {
                    "goal_id": "g2",
                    "passed": g2_ok,
                    "verdict": "valid" if g2_ok else "timeout",
                    "is_qed": False,
                    "cached": 0,
                    "provers": ["Alt-Ergo:2.4.3"],
                },
            ],
        }

    def _mk_probe(
        par: int, pol: str, wall: float, cpu: float, g1_ok: bool, g2_ok: bool, parity_ok: bool = True
    ) -> dict[str, Any]:
        return {
            "par": par,
            "policy": pol,
            "project": "p1",
            "unit_id": "u1",
            "wall_s": wall,
            "cpu_s": cpu,
            "rusage_cpu_s": cpu,
            "non_qed_goals": 2,
            "non_qed_proved": int(g1_ok) + int(g2_ok),
            "probe_goals": [
                {"goal_id": "g1", "proved": g1_ok, "feature_extract_ms": 0.02, "parity_ok": parity_ok},
                {"goal_id": "g2", "proved": g2_ok, "feature_extract_ms": 0.04, "parity_ok": True},
            ],
        }

    records = [
        _mk_stock(1, "stock_sbs", 10.5, 10.2, True, False),
        _mk_stock(1, "stock_parallel", 20.0, 19.5, True, True),
        _mk_probe(1, "oss_3step", 5.0, 4.8, True, True),
        _mk_probe(1, "rule3", 6.0, 5.8, False, True, parity_ok=False),
        _mk_stock(4, "stock_sbs", 3.5, 10.2, True, False),
        _mk_stock(4, "stock_parallel", 6.5, 19.5, True, True),
        _mk_probe(4, "oss_3step", 2.0, 4.8, True, True),
        _mk_probe(4, "rule3", 2.5, 5.8, False, True, parity_ok=True),
    ]
    cold = bench_live.aggregate_cold_results(
        records,
        par_levels=(1, 4),
        policies=("stock_sbs", "stock_parallel", "oss_3step", "rule3"),
    )
    v_oss = bench_live.evaluate_section9_criteria(cold, candidate_policy="oss_3step")
    assert v_oss["all_criteria_pass"] is True
    assert v_oss["by_par"]["1"]["cpu_reduction_vs_parallel_pct"] > 70.0
    assert v_oss["by_par"]["4"]["min_project_net_proved_vs_sbs"] == 1

    # rule3 regressed g1 (1/1 = 100% SBS-unique regression), had parity_ok=False at par=1, and +20% wall vs oss_3step.
    v_r3 = bench_live.evaluate_section9_criteria(cold, candidate_policy="rule3")
    assert v_r3["criterion_3_sbs_unique_reg_le_1pct"] is False
    assert v_r3["criterion_3_worst_wall_vs_oss_le_5pct"] is False
    assert v_r3["criterion_4_parity_100pct"] is False
    assert v_r3["all_criteria_pass"] is False


def test_run_benchmark_dry_run_and_mocked_end_to_end(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    manifest_file = tmp_path / "manifest.json"
    manifest_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "projects": [
                    {
                        "project": "upstream-smoke",
                        "category": "smoke_only",
                        "host_dir": str(src_dir),
                        "container_mount": "/corpus/smoke",
                        "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
                        "units": [
                            {"unit_id": "bsearch", "files": ["bsearch.c"], "cppflags": [], "wp_fct": []},
                        ],
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
        newline="\n",
    )

    calls: list[list[str]] = []

    def spy_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    dry_summary = bench_live.run_benchmark(
        manifest_path=manifest_file,
        out_dir=tmp_path / "dry_out",
        preset="full",
        requested_projects=("upstream-smoke",),
        par_levels=(1,),
        policies=("stock_sbs", "oss_3step"),
        cache_mode="cold",
        dry_run=True,
        repo_root=tmp_path,
        runner=spy_runner,
    )
    assert calls == []
    assert dry_summary["dry_run"] is True
    assert (tmp_path / "dry_out" / "summary.json").is_file()

    # Now run a mocked live cold+warm pass and verify resume skips re-execution.
    cmxs = tmp_path / "wp_sched_probe.cmxs"
    cmxs.write_bytes(b"fake-cmxs")
    run_calls: list[list[str]] = []

    def mock_runner(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        run_calls.append(cmd)
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, stdout='sha256:abc|["framac-analysis@sha256:abc"]\n', stderr="")
        if "-wp-list-provers" in cmd:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="[wp] Prover Alt-Ergo 2.4.3 [Alt-Ergo:2.4.3]\n", stderr=""
            )
        if cmd[0] == "git":
            return subprocess.CompletedProcess(cmd, 0, stdout="deadbeef\n", stderr="")

        host_out = ""
        host_cache = ""
        for idx, tok in enumerate(cmd):
            if tok == "-v" and cmd[idx + 1].endswith(":/wp-sched-out:rw"):
                host_out = cmd[idx + 1][: -len(":/wp-sched-out:rw")]
            if tok == "-v" and cmd[idx + 1].endswith(":/wp-sched-cache:rw"):
                host_cache = cmd[idx + 1][: -len(":/wp-sched-cache:rw")]
        assert host_out
        out_p = Path(host_out)
        (out_p / "bsearch.timing.json").write_text(
            json.dumps(
                {
                    "returncode": 0,
                    "wall_s": 1.2,
                    "cgroup_usage_s": 0.9,
                    "cgroup_user_s": 0.8,
                    "cgroup_system_s": 0.1,
                    "rusage_total_s": 0.89,
                    "cgroup_available": True,
                }
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        if host_cache:
            cfile = Path(host_cache) / "aaa.json"
            if not cfile.exists():
                cfile.write_text(
                    '{"prover":"Alt-Ergo:2.4.3","verdict":"valid","time":0.02,"steps":50}\n', encoding="utf-8"
                )

        if any(tok.startswith("WP_SCHED_MODE=run") for tok in cmd):
            rec = {
                "schema_version": 1,
                "project": "upstream-smoke",
                "unit": "bsearch.c",
                "goal_id": "g1",
                "goal_kind": "ensures",
                "qed_time_s": 0.001,
                "feature_extract_ms": 0.02,
                "features": _sample_features(),
                "results": {"Alt-Ergo:2.4.3": {"verdict": "Valid", "wall_s": 0.1, "prover_time_s": 0.02, "steps": 50}},
                "policy_name": "oss_step0_full_T10s",
                "schedule_id": "s_oss",
                "proved": True,
                "goal_wall_s": 0.1,
                "attempts": [
                    {
                        "prover": "Alt-Ergo:2.4.3",
                        "slice_timeout_s": 0.3,
                        "verdict": "Valid",
                        "wall_s": 0.1,
                        "prover_time_s": 0.02,
                        "steps": 50,
                    }
                ],
            }
            (out_p / "bsearch.jsonl").write_text(json.dumps(rec) + "\n", encoding="utf-8", newline="\n")
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="[wp] [wp-sched] mode=run policy=oss_step0_full_T10s procs=1 budget=10.00s goals=1 proved=1 wall=0.100s\n",
                stderr="",
            )

        (out_p / "bsearch.report.json").write_text(
            json.dumps(
                [
                    {
                        "goal": "q1",
                        "passed": True,
                        "verdict": "valid",
                        "provers": [{"prover": "qed", "time": 0, "success": 1}],
                    },
                    {
                        "goal": "g1",
                        "passed": True,
                        "verdict": "valid",
                        "provers": [
                            {"prover": "qed", "time": 0.001, "success": 0},
                            {"prover": "Alt-Ergo:2.4.3", "time": 0.02, "success": 1},
                        ],
                    },
                ]
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
        cache_line = "[wp] [Cache] found:1\n" if host_cache else ""
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=f"[wp] 2 goals scheduled\n{cache_line}[wp] Proved goals: 2 / 2\n  Qed: 1\n  Alt-Ergo 2.4.3: 1\n",
            stderr="",
        )

    out_live = tmp_path / "live_out"
    summary = bench_live.run_benchmark(
        manifest_path=manifest_file,
        out_dir=out_live,
        preset="full",
        warm_preset="full",
        requested_projects=("upstream-smoke",),
        par_levels=(1,),
        warm_par_levels=(1,),
        policies=("stock_sbs", "stock_parallel", "oss_3step"),
        cache_mode="both",
        cmxs_path=cmxs,
        repo_root=tmp_path,
        runner=mock_runner,
    )
    assert summary["cold"]["1"]["policies"]["oss_3step"]["non_qed_proved"] == 1
    assert summary["cold"]["1"]["policies"]["oss_3step"]["parity_pct"] == 100.0
    assert summary["warm"]["1"]["stock_sbs"]["warm_cache_hits"] == 1
    assert summary["warm"]["1"]["oss_3step"]["cache_hit_rate"] == 1.0

    # Resume should make zero additional unit Docker runs (only metadata calls).
    prev_len = len(run_calls)
    bench_live.run_benchmark(
        manifest_path=manifest_file,
        out_dir=out_live,
        preset="full",
        warm_preset="full",
        requested_projects=("upstream-smoke",),
        par_levels=(1,),
        warm_par_levels=(1,),
        policies=("stock_sbs", "stock_parallel", "oss_3step"),
        cache_mode="cold",
        cmxs_path=cmxs,
        repo_root=tmp_path,
        resume=True,
        runner=mock_runner,
    )
    new_calls = run_calls[prev_len:]
    assert not any("--cpuset-cpus" in c for c in new_calls)
