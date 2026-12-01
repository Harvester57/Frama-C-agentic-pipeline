"""Unit tests for ``eva_optimizer.collect_step0`` and Contract D manifest."""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pytest
from eva_optimizer import collect_step0 as cs

MANIFEST_PATH = Path(__file__).resolve().parents[1] / "corpus" / "manifest.json"


def _make_stub_trial(
    target: str,
    trial_id: str,
    config: dict[str, Any],
    cli_flags: list[str],
    *,
    status: str = "ok",
    cpu_time_s: float = 5.0,
    unknown_keys: list[str] | None = None,
    invalid_keys: list[str] | None = None,
    statements_reached: int = 500,
    reached_stmts_by_fn: dict[str, int] | None = None,
    non_terminating_functions: list[str] | None = None,
    artifacts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    u_keys = list(unknown_keys) if unknown_keys is not None else []
    i_keys = list(invalid_keys) if invalid_keys is not None else []
    return {
        "schema_version": 1,
        "target": target,
        "trial_id": trial_id,
        "config": config,
        "cli_flags": cli_flags,
        "status": status,
        "exit_code": 0 if status == "ok" else (124 if status == "timeout" else 1),
        "cpu_time_s": cpu_time_s,
        "wall_time_s": cpu_time_s + 0.1,
        "peak_rss_mb": 128.0,
        "degenerated": False,
        "has_analysis_summary": status == "ok",
        "metrics": {
            "functions_analyzed": 10 if status == "ok" else 0,
            "functions_total": 12,
            "statements_reached": statements_reached if status == "ok" else 0,
            "statements_total": 600,
            "coverage_estimate_pct": round(100.0 * statements_reached / 600.0, 1) if status == "ok" else 0.0,
            "reached_stmts_by_fn": (
                dict(reached_stmts_by_fn)
                if reached_stmts_by_fn is not None
                else {"parse_frame": 200, "read_header": 150, "crc32_update": 150}
            ),
            "non_terminating_functions": list(non_terminating_functions or []),
        },
        "obligations": {
            "target_unknown_count": len(u_keys),
            "invalid_count": len(i_keys),
            "partial_red_count": 0,
            "frama_c_share_skipped": 2,
            "unknown_keys": u_keys,
            "invalid_keys": i_keys,
            "partial_red_keys": [],
        },
        "artifacts": artifacts or {},
    }


def _make_mock_deps(
    *,
    timeout_precisions: set[int] | None = None,
    parse_fail: bool = False,
    collapse_probe_id: str | None = None,
    container_tracker: list[dict[str, Any]] | None = None,
    trial_log: list[dict[str, Any]] | None = None,
) -> cs.Step0Deps:
    timeouts = set(timeout_precisions or set())
    containers = container_tracker if container_tracker is not None else []
    recorded_calls = trial_log if trial_log is not None else []

    base_unknowns = [f"src/target.c#{100 + i}#parse_frame#mem_access#\\valid_read(p + {i})" for i in range(12)] + [
        f"src/target.c#{200 + i}#read_header#signed_overflow#x + {i}" for i in range(8)
    ]

    class StubRunner:
        def __init__(
            self,
            *,
            image: str = cs.DEFAULT_IMAGE,
            cpuset_cpus: str = cs.DEFAULT_CPUSET,
            memory: str = cs.DEFAULT_MEMORY,
            host_src_dir: Path | str | None = None,
            container_src_dir: str = cs.DEFAULT_CONTAINER_SRC_DIR,
            container_work_dir: str = cs.DEFAULT_CONTAINER_WORK_DIR,
        ) -> None:
            self.state: dict[str, Any] = {
                "image": image,
                "cpuset_cpus": cpuset_cpus,
                "memory": memory,
                "host_src_dir": str(host_src_dir),
                "entered": False,
                "exited": False,
                "preparse_calls": [],
            }
            containers.append(self.state)

        def __enter__(self) -> StubRunner:
            self.state["entered"] = True
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
            self.state["exited"] = True

        def preparse(
            self,
            target_slug: str,
            entry_fn: str,
            ordered_files: list[str],
            cppflags: list[str] | None = None,
            extra_parse_flags: list[str] | None = None,
            timeout_s: int = 180,
        ) -> dict[str, Any]:
            self.state["preparse_calls"].append(
                {
                    "target_slug": target_slug,
                    "entry_fn": entry_fn,
                    "ordered_files": list(ordered_files),
                    "cppflags": list(cppflags or []),
                    "extra_parse_flags": list(extra_parse_flags or []),
                }
            )
            if parse_fail:
                return {
                    "sav_path": "",
                    "ast_defined_functions": [],
                    "exit_code": 1,
                    "wall_time_s": 0.5,
                    "frama_c_version": "34.0~beta (Selenium)",
                    "stdout": "",
                    "stderr": "parse failed",
                }
            return {
                "sav_path": f"/tmp/eva_opt_work/{target_slug}/parsed.sav",
                "ast_defined_functions": [entry_fn, "parse_frame", "read_header", "crc32_update"],
                "exit_code": 0,
                "wall_time_s": 1.2,
                "frama_c_version": "34.0~beta (Selenium)",
                "stdout": "",
                "stderr": "",
            }

        def run_trial(
            self,
            target_slug: str,
            trial_id: str,
            sav_path: str,
            config: dict[str, Any],
            cli_flags: list[str],
            *,
            harness_files: list[str] | None = None,
            timeout_s: int = 120,
            profile_perf: bool = False,
            flamegraph: bool = False,
            dive_from_fns: list[str] | None = None,
            dive_depth_limit: int = 6,
        ) -> dict[str, Any]:
            recorded_calls.append(
                {
                    "target_slug": target_slug,
                    "trial_id": trial_id,
                    "sav_path": sav_path,
                    "cli_flags": list(cli_flags),
                    "timeout_s": timeout_s,
                    "profile_perf": profile_perf,
                    "flamegraph": flamegraph,
                    "dive_from_fns": dive_from_fns,
                }
            )
            precision = int((config.get("global") or {}).get("precision", 1))
            if trial_id.startswith("step0_p") and trial_id[7:].isdigit() and precision in timeouts:
                return _make_stub_trial(
                    target_slug,
                    trial_id,
                    config,
                    cli_flags,
                    status="timeout",
                    cpu_time_s=float(timeout_s),
                )

            if collapse_probe_id is not None and trial_id == collapse_probe_id:
                return _make_stub_trial(
                    target_slug,
                    trial_id,
                    config,
                    cli_flags,
                    status="ok",
                    cpu_time_s=2.0,
                    unknown_keys=base_unknowns[:1],
                    invalid_keys=["src/target.c#50#parse_frame#mem_access#\\valid(q)"],
                    statements_reached=120,
                )

            drop = min(precision * 2, 8)
            cpu = 4.0 + precision * 6.0
            boost = config.get("boost") or {}
            throttle = config.get("throttle") or {}
            if "parse_frame" in boost and boost["parse_frame"].get("domain_bundle") == "octagon_subtree":
                drop += 5
                cpu += 1.5
            if "read_header" in boost and boost["read_header"].get("split_return") == "auto":
                drop += 3
                cpu += 1.0
            if "crc32_update" in throttle:
                cpu *= 0.65

            artifacts: dict[str, Any] = {}
            if flamegraph:
                artifacts["flamegraph_folded"] = "\n".join(
                    [
                        "main;crc32_update 55",
                        "main;parse_frame 30",
                        "main;parse_frame;read_header 15",
                    ]
                )
            if profile_perf:
                artifacts["show_perf_text"] = "crc32_update 55%\nparse_frame 30%\nread_header 15%\n"
            if dive_from_fns:
                artifacts["dive_status"] = "ok"
                artifacts["dive_json"] = {
                    "nodes": [{"id": 1, "function": "read_header", "range": "wide"}],
                    "deps": [],
                }

            return _make_stub_trial(
                target_slug,
                trial_id,
                config,
                cli_flags,
                status="ok",
                cpu_time_s=round(cpu, 2),
                unknown_keys=base_unknowns[drop:],
                artifacts=artifacts,
            )

    def stub_validate(
        config: dict[str, Any],
        ast_defined_functions: Iterable[str] | None = None,
        *,
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        assert not config.get("allow_experimental", False)
        return dict(config)

    def stub_serialize(
        config: dict[str, Any],
        ast_defined_functions: Iterable[str] | None = None,
        *,
        call_graph: dict[str, list[str]] | None = None,
        entry_fn: str | None = None,
    ) -> list[str]:
        g = config.get("global") or {}
        flags = ["-eva-remove-redundant-alarms"]
        if g.get("precision") is not None:
            flags.extend(["-eva-precision", str(g["precision"])])
        for fn, mode in (config.get("throttle") or {}).items():
            if mode in {"slevel_0", "full_throttle"}:
                flags.extend(["-eva-slevel-function", f"{fn}:0", "-eva-split-return-function", f"{fn}:"])
        return flags

    def stub_append_jsonl(path: Path, record: dict[str, Any]) -> None:
        clean = {k: v for k, v in record.items() if k != "artifacts"}
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(clean) + "\n")

    def stub_fold_fg(
        lines: Iterable[str],
        ast_defined_functions: Iterable[str] | None = None,
    ) -> tuple[dict[str, float], dict[str, float]]:
        return (
            {"crc32_update": 0.55, "parse_frame": 0.30, "read_header": 0.15},
            {"crc32_update": 0.55, "parse_frame": 0.45, "read_header": 0.15},
        )

    def stub_parse_perf(
        text: str,
        ast_defined_functions: Iterable[str] | None = None,
    ) -> tuple[dict[str, float], dict[str, float]]:
        return stub_fold_fg([], ast_defined_functions)

    def stub_build_hotspot(
        *,
        target: str,
        p1_trial: dict[str, Any],
        p_hi_trial: dict[str, Any],
        p_hi_precision: int,
        ast_defined_functions: list[str],
        entry_fn: str,
        self_time_share_by_fn: dict[str, float],
        inclusive_time_share_by_fn: dict[str, float],
        dive_json: dict[str, Any] | None = None,
        dive_status: str = "ok",
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "target": target,
            "p1_trial_id": p1_trial["trial_id"],
            "p_hi_precision": p_hi_precision,
            "p_hi_trial_id": p_hi_trial["trial_id"],
            "ast_defined_functions": ast_defined_functions,
            "alarm_counts_by_fn": {"parse_frame": 12, "read_header": 8},
            "self_time_share_by_fn": self_time_share_by_fn,
            "inclusive_time_share_by_fn": inclusive_time_share_by_fn,
            "dive_status": dive_status,
            "dive_roots": [
                {
                    "function": "read_header",
                    "hop_distance": 2,
                    "alarm_sources": ["parse_frame"],
                    "wide_lvals": 4,
                }
            ],
            "boost_candidates": ["parse_frame", "read_header"],
            "throttle_candidates": ["crc32_update"],
            "concentration": {
                "top5_alarm_share": 1.0,
                "top20pct_alarm_share": 0.6,
                "zero_alarm_self_time_share": 0.55,
                "top20pct_time_share": 0.55,
                "dive_multihop_root_count": 1,
            },
        }

    def stub_audit(
        baseline_trial: dict[str, Any],
        candidate_trial: dict[str, Any],
        *,
        entry_fn: str | None = None,
    ) -> dict[str, Any]:
        if candidate_trial.get("status") != "ok":
            return {
                "accepted": False,
                "reasons": [f"status={candidate_trial.get('status')}"],
                "discharged_reached": 0,
                "pruned_dead_branch": 0,
                "masked_by_invalid": 0,
                "effective_unknown_alarms": 10**9,
                "pruned_branch_ratio": 0.0,
                "invalid_induced_stop": False,
                "entry_reached": False,
            }
        base_unk = int(baseline_trial["obligations"]["target_unknown_count"])
        cand_unk = int(candidate_trial["obligations"]["target_unknown_count"])
        base_inv = int(baseline_trial["obligations"]["invalid_count"])
        cand_inv = int(candidate_trial["obligations"]["invalid_count"])
        base_stmts = int(baseline_trial["metrics"]["statements_reached"])
        cand_stmts = int(candidate_trial["metrics"]["statements_reached"])
        if cand_inv > base_inv and cand_stmts < base_stmts:
            return {
                "accepted": False,
                "reasons": ["masked_by_invalid"],
                "discharged_reached": 0,
                "pruned_dead_branch": 0,
                "masked_by_invalid": max(0, base_unk - cand_unk),
                "effective_unknown_alarms": base_unk,
                "pruned_branch_ratio": round((base_stmts - cand_stmts) / max(1, base_stmts), 3),
                "invalid_induced_stop": True,
                "entry_reached": True,
            }
        return {
            "accepted": True,
            "reasons": [],
            "discharged_reached": max(0, base_unk - cand_unk),
            "pruned_dead_branch": 0,
            "masked_by_invalid": 0,
            "effective_unknown_alarms": cand_unk,
            "pruned_branch_ratio": 0.0,
            "invalid_induced_stop": False,
            "entry_reached": True,
        }

    def stub_pareto(
        trials: list[dict[str, Any]],
        baseline_trial: dict[str, Any] | None = None,
        *,
        entry_fn: str | None = None,
    ) -> list[dict[str, Any]]:
        accepted = []
        for t in trials:
            if t.get("status") != "ok":
                continue
            if baseline_trial is not None:
                a = stub_audit(baseline_trial, t, entry_fn=entry_fn)
                if not a["accepted"]:
                    continue
                eff = int(a["effective_unknown_alarms"])
            else:
                eff = int(t["obligations"]["target_unknown_count"])
            accepted.append((eff, float(t["cpu_time_s"]), t))
        accepted.sort(key=lambda x: (x[0], x[1]))
        frontier: list[dict[str, Any]] = []
        best_cpu = float("inf")
        for _eff, cpu, trial in accepted:
            if cpu < best_cpu:
                frontier.append(trial)
                best_cpu = cpu
        return frontier

    def stub_ruleh(
        hotspot_profile: dict[str, Any],
        *,
        p_hi_precision: int = 4,
        p2_cpu_time_s: float = 0.0,
        call_graph: dict[str, list[str]] | None = None,
    ) -> dict[str, dict[str, Any]]:
        boost_fn = hotspot_profile["boost_candidates"][0]
        throttle_fn = hotspot_profile["throttle_candidates"][0]
        base_p = 1 if p2_cpu_time_s > 30.0 else 2
        return {
            "RuleH-Boost": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {"precision": base_p, "value_tier": "inherit", "octagon_through_calls": False},
                "boost": {
                    boost_fn: cs._build_boost_entry(slevel=200, auto_partition_path=2, domain_bundle="octagon_subtree")
                },
                "throttle": {},
            },
            "RuleH-Throttle": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {"precision": p_hi_precision, "value_tier": "inherit", "octagon_through_calls": False},
                "boost": {},
                "throttle": {throttle_fn: "full_throttle"},
            },
            "RuleH-Both": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {"precision": p_hi_precision, "value_tier": "inherit", "octagon_through_calls": False},
                "boost": {
                    boost_fn: cs._build_boost_entry(slevel=200, auto_partition_path=2, domain_bundle="octagon_subtree")
                },
                "throttle": {throttle_fn: "full_throttle"},
            },
        }

    def stub_single_global() -> dict[str, dict[str, Any]]:
        return {
            "P2+octagon": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {
                    "precision": 2,
                    "value_tier": "inherit",
                    "octagon_through_calls": False,
                    "extra_domains": ["octagon"],
                },
                "boost": {},
                "throttle": {},
            },
            "P2+split_return_auto": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {
                    "precision": 2,
                    "value_tier": "inherit",
                    "octagon_through_calls": False,
                    "split_return": "auto",
                },
                "boost": {},
                "throttle": {},
            },
            "P2+value_tier_high": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {
                    "precision": 2,
                    "value_tier": "high",
                    "octagon_through_calls": False,
                },
                "boost": {},
                "throttle": {},
            },
        }

    def stub_ladder(
        hotspot_profile: dict[str, Any],
        *,
        top_k_perfn: int = 8,
    ) -> dict[str, dict[str, Any]]:
        return {
            "ladder_slevel": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {"precision": 1, "slevel": 1000, "value_tier": "inherit", "octagon_through_calls": False},
                "boost": {},
                "throttle": {},
            },
            "ladder_perfn": {
                "schema_version": 1,
                "allow_experimental": False,
                "global": {"precision": 1, "value_tier": "inherit", "octagon_through_calls": False},
                "boost": {
                    fn: cs._build_boost_entry(slevel=1000) for fn in hotspot_profile["boost_candidates"][:top_k_perfn]
                },
                "throttle": {},
            },
        }

    return cs.Step0Deps(
        runner_cls=StubRunner,
        validate_config=stub_validate,
        serialize_config=stub_serialize,
        append_trial_jsonl=stub_append_jsonl,
        fold_flamegraph_stream=stub_fold_fg,
        parse_show_perf=stub_parse_perf,
        build_hotspot_profile=stub_build_hotspot,
        audit_trial_transition=stub_audit,
        compute_pareto_frontier=stub_pareto,
        generate_ruleh_configs=stub_ruleh,
        generate_single_global_knob_configs=stub_single_global,
        generate_ladder_configs=stub_ladder,
    )


@pytest.mark.unit
def test_manifest_schema_and_benchmark_floor() -> None:
    manifest = cs.load_manifest(MANIFEST_PATH)
    assert manifest["schema_version"] == 1
    assert len(manifest["oscs_sha"]) == 40

    benchmarks = [t for t in manifest["targets"] if t["role"] == "benchmark"]
    smoke_only = [t for t in manifest["targets"] if t["role"] == "smoke_only"]

    assert len(benchmarks) >= 6
    assert len(smoke_only) >= 1
    assert any(t["slug"] in {"qlz", "mini-gmp"} for t in smoke_only)

    for target in benchmarks:
        assert target["expected_p1_unknowns_min"] >= 15
        assert "-rte" not in target["extra_parse_flags"]
        assert "-no-warn-signed-overflow" not in target["extra_parse_flags"]


@pytest.mark.unit
def test_shard_partitioning_covers_benchmarks_disjointly_and_excludes_smoke() -> None:
    manifest = cs.load_manifest(MANIFEST_PATH)
    expected_benchmarks = [t["slug"] for t in manifest["targets"] if t["role"] == "benchmark"]
    smoke_slugs = {t["slug"] for t in manifest["targets"] if t["role"] == "smoke_only"}

    for num_shards in (1, 2, 3, 4):
        seen: list[str] = []
        for k in range(1, num_shards + 1):
            shard_targets = cs.select_targets(manifest, shard=f"{k}/{num_shards}")
            slugs = [t["slug"] for t in shard_targets]
            assert smoke_slugs.isdisjoint(slugs)
            seen.extend(slugs)
        assert len(seen) == len(set(seen))
        assert set(seen) == set(expected_benchmarks)

    # --include-smoke includes smoke_only fixtures in pool
    all_with_smoke = cs.select_targets(manifest, include_smoke=True)
    assert smoke_slugs.issubset({t["slug"] for t in all_with_smoke})

    # Explicit --target can select a smoke_only fixture
    first_smoke = next(iter(smoke_slugs))
    selected = cs.select_targets(manifest, target_slug=first_smoke)
    assert [t["slug"] for t in selected] == [first_smoke]


@pytest.mark.unit
def test_select_targets_and_shard_validation_errors() -> None:
    manifest = cs.load_manifest(MANIFEST_PATH)
    with pytest.raises(ValueError, match="Cannot specify both"):
        cs.select_targets(manifest, target_slug="hiredis", shard="1/2")
    with pytest.raises(ValueError, match="Unknown target slug"):
        cs.select_targets(manifest, target_slug="does-not-exist")
    for bad in ("0/3", "4/3", "1/0", "abc", "1/"):
        with pytest.raises(ValueError, match="Invalid shard spec"):
            cs.parse_shard_spec(bad)


@pytest.mark.unit
def test_resolve_target_parse_args_handles_share_and_relative_paths() -> None:
    target = {
        "ordered_files": [
            "libmodbus/src/modbus.c",
            "$FRAMAC_SHARE/libc/string.c",
            "/abs/extra.c",
        ],
        "cppflags": [
            "-Ilibmodbus/.frama-c",
            "-include__fc_libc_fixes.h",
            "-include$FRAMAC_SHARE/libc/string.h",
            "-I$FRAMAC_SHARE/libc",
            "-DFOO=1",
        ],
        "extra_parse_flags": ["-machdep", "gcc_x86_64"],
    }
    files, cpp, extra = cs.resolve_target_parse_args(
        target,
        container_src_dir="/work/src",
        frama_c_share="/opt/fc/share",
    )
    assert files == [
        "/work/src/libmodbus/src/modbus.c",
        "/opt/fc/share/libc/string.c",
        "/abs/extra.c",
    ]
    assert cpp == [
        "-I/work/src/libmodbus/.frama-c",
        "-include__fc_libc_fixes.h",
        "-include/opt/fc/share/libc/string.h",
        "-I/opt/fc/share/libc",
        "-DFOO=1",
    ]
    assert extra == ["-add-symbolic-path=/work/src:.", "-machdep", "gcc_x86_64"]


@pytest.mark.unit
def test_sweep_stops_after_two_consecutive_timeouts_not_single_timeout(tmp_path: Path) -> None:
    # Single timeout at P3 followed by OK at P4, then consecutive timeouts at P5 and P6 -> stop at P6
    trial_calls: list[dict[str, Any]] = []
    deps = _make_mock_deps(timeout_precisions={3, 5, 6}, trial_log=trial_calls)
    summaries = cs.run_step0_collection(
        manifest_path=MANIFEST_PATH,
        oscs_dir=tmp_path / "oscs",
        out_dir=tmp_path / "out",
        target_slug="hiredis",
        deps=deps,
        frama_c_share="/opt/fc/share",
    )
    assert len(summaries) == 1
    summary = summaries[0]
    assert summary["status"] == "ok"
    assert summary["stopped_at_precision"] == 6
    assert summary["trial_groups"]["global_precision"] == [
        "step0_p0",
        "step0_p1",
        "step0_p2",
        "step0_p3",
        "step0_p4",
        "step0_p5",
        "step0_p6",
    ]
    assert "step0_p7" not in summary["trial_groups"]["global_precision"]
    # P4 succeeded with cpu_time_s = 28.0 <= 30s -> P_hi = 4, and P_hi < 7 triggers 30s-capped slow profile at P5
    assert summary["p_hi_precision"] == 4
    assert summary["first_slow_profile_trial_id"] == "step0_profile_slow_p5"
    slow_call = next(c for c in trial_calls if c["trial_id"] == "step0_profile_slow_p5")
    assert slow_call["timeout_s"] == cs.DEFAULT_PROFILE_TIMEOUT_S
    assert slow_call["profile_perf"] is True
    assert slow_call["flamegraph"] is True


@pytest.mark.unit
def test_end_to_end_mocked_shard_flow_and_anti_collapse_probe_union(tmp_path: Path) -> None:
    containers: list[dict[str, Any]] = []
    trial_calls: list[dict[str, Any]] = []
    # Force one probe (slevel500 on parse_frame) to trigger masked_by_invalid collapse
    deps = _make_mock_deps(
        timeout_precisions={6, 7},
        collapse_probe_id="step0_probe_slevel500_parse_frame",
        container_tracker=containers,
        trial_log=trial_calls,
    )
    out_dir = tmp_path / "step0_out"
    summaries = cs.run_step0_collection(
        manifest_path=MANIFEST_PATH,
        oscs_dir=tmp_path / "oscs",
        out_dir=out_dir,
        shard="1/3",
        cpuset_cpus="2",
        memory="4g",
        deps=deps,
        frama_c_share="/opt/fc/share",
    )

    # Exactly ONE persistent container opened and cleanly closed for the entire shard
    assert len(containers) == 1
    assert containers[0]["entered"] is True
    assert containers[0]["exited"] is True
    assert containers[0]["cpuset_cpus"] == "2"
    assert containers[0]["memory"] == "4g"
    assert len(containers[0]["preparse_calls"]) == len(summaries)
    assert len(summaries) >= 2

    for summary in summaries:
        slug = summary["target"]
        assert summary["status"] == "ok"
        assert summary["trial_groups"]["single_global_knob"]
        assert summary["trial_groups"]["ladder"]
        assert set(summary["trial_groups"]["ruleh"]) == {
            "step0_ruleh_boost",
            "step0_ruleh_throttle",
            "step0_ruleh_both",
        }
        # Collapsing probe must be rejected and excluded from winning_probe_trial_ids
        assert summary["audits"]["step0_probe_slevel500_parse_frame"]["accepted"] is False
        assert "step0_probe_slevel500_parse_frame" not in summary["winning_probe_trial_ids"]
        # Winning non-collapsing boost (octagon, coupled split) + throttle probes must build Probe-Union
        assert "step0_probe_octagon_parse_frame" in summary["winning_probe_trial_ids"]
        assert "step0_probe_throttle_slevel0_crc32_update" in summary["winning_probe_trial_ids"]
        assert "step0_probe_union" in summary["trial_groups"]["probe_union"]

        target_dir = out_dir / slug
        jsonl_path = target_dir / "trial_result.jsonl"
        hotspot_path = target_dir / "hotspot_profile.json"
        summary_path = target_dir / "step0_summary.json"
        assert jsonl_path.exists()
        assert hotspot_path.exists()
        assert summary_path.exists()

        # Verify LF line endings and valid JSONL without heavy artifacts
        raw_jsonl = jsonl_path.read_bytes()
        assert b"\r\n" not in raw_jsonl
        rows = [json.loads(line) for line in raw_jsonl.decode("utf-8").splitlines() if line.strip()]
        assert len(rows) == summary["total_trials"]
        assert all("artifacts" not in r for r in rows)

        hotspot = json.loads(hotspot_path.read_text(encoding="utf-8"))
        assert hotspot["schema_version"] == 1
        assert hotspot["target"] == slug
        assert hotspot["boost_candidates"]
        assert hotspot["throttle_candidates"]


@pytest.mark.unit
def test_parse_failure_writes_parse_error_summary(tmp_path: Path) -> None:
    deps = _make_mock_deps(parse_fail=True)
    out_dir = tmp_path / "out_fail"
    summaries = cs.run_step0_collection(
        manifest_path=MANIFEST_PATH,
        oscs_dir=tmp_path / "oscs",
        out_dir=out_dir,
        target_slug="hiredis",
        deps=deps,
        frama_c_share="/opt/fc/share",
    )
    assert len(summaries) == 1
    assert summaries[0]["status"] == "parse_error"
    summary_file = out_dir / "hiredis" / "step0_summary.json"
    assert summary_file.exists()
    assert json.loads(summary_file.read_text(encoding="utf-8"))["status"] == "parse_error"


@pytest.mark.unit
def test_cli_arg_parser_defaults_and_mutual_exclusion(tmp_path: Path) -> None:
    parser = cs.build_arg_parser()
    args = parser.parse_args(
        [
            "--oscs-dir",
            str(tmp_path / "oscs"),
            "--out",
            str(tmp_path / "out"),
            "--shard",
            "2/3",
            "--cpuset-cpus",
            "4",
        ]
    )
    assert args.shard == "2/3"
    assert args.target is None
    assert args.include_smoke is False
    assert args.cpuset_cpus == "4"
    assert args.memory == "4g"
    assert args.image == "framac-analysis:latest"
    assert args.timeout == 120

    with pytest.raises(SystemExit):
        parser.parse_args(
            [
                "--oscs-dir",
                str(tmp_path / "oscs"),
                "--out",
                str(tmp_path / "out"),
                "--target",
                "hiredis",
                "--shard",
                "1/3",
            ]
        )
