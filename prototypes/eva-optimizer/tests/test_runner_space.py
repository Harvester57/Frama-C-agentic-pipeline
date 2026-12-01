"""Unit and live framac-analysis:latest smoke tests for space.py and runner.py."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from eva_optimizer.runner import (
    PersistentDockerRunner,
    _classify_status,
    append_trial_jsonl,
    extract_show_perf_section,
    parse_defined_functions_from_metrics,
    parse_eva_log_and_metrics,
    parse_red_statuses_csv,
    parse_report_csv,
    parse_time_v,
)
from eva_optimizer.space import (
    ALLOWED_DOMAIN_BUNDLES,
    ALLOWED_THROTTLE_MODES,
    ALLOWED_VALUE_TIERS,
    FORBIDDEN_FLAGS,
    precision_global_domains,
    serialize_config,
    validate_cli_flags,
    validate_config,
)

# ---------------------------------------------------------------------------
# Contract A: space.py unit tests
# ---------------------------------------------------------------------------


def test_constants_and_precision_global_domains() -> None:
    assert "none" in ALLOWED_DOMAIN_BUNDLES
    assert "octagon_subtree" in ALLOWED_DOMAIN_BUNDLES
    assert "all_rel_subtree" in ALLOWED_DOMAIN_BUNDLES
    assert all(
        "multidim" not in k and all("multidim" not in v for v in vals) for k, vals in ALLOWED_DOMAIN_BUNDLES.items()
    )
    assert ALLOWED_THROTTLE_MODES == ("none", "merge_loop", "slevel_0", "drop_rel_subtree", "full_throttle")
    assert set(ALLOWED_VALUE_TIERS.keys()) == {"inherit", "low", "med", "high"}
    assert "-eva-context-depth" in FORBIDDEN_FLAGS
    assert "-eva-partition-history" in FORBIDDEN_FLAGS
    assert "-no-warn-signed-overflow" in FORBIDDEN_FLAGS

    assert precision_global_domains(0) == {"cvalue"}
    assert precision_global_domains(1) == {"cvalue", "symbolic-locations"}
    assert precision_global_domains(2) == {"cvalue", "symbolic-locations", "equality"}
    assert precision_global_domains(3) == {"cvalue", "symbolic-locations", "equality", "gauges"}
    assert precision_global_domains(4) == {"cvalue", "symbolic-locations", "equality", "gauges"}
    for prec in range(5, 12):
        assert precision_global_domains(prec) == {
            "cvalue",
            "symbolic-locations",
            "equality",
            "gauges",
            "octagon",
        }

    for bad in (-1, 12, True, False):
        with pytest.raises(ValueError):
            precision_global_domains(bad)  # type: ignore[arg-type]


def test_validate_config_normalizes_and_rejects_invalid() -> None:
    raw: dict[str, Any] = {
        "schema_version": 1,
        "global": {"precision": 2, "auto_loop_unroll": 32, "value_tier": "low"},
        "boost": {"parse_frame": {"slevel": 200, "domain_bundle": "octagon_subtree"}},
        "throttle": {"crc32_update": "full_throttle"},
    }
    snap = copy.deepcopy(raw)
    norm = validate_config(raw, ast_defined_functions=["parse_frame", "crc32_update", "main"])
    assert raw == snap  # never mutates caller dict
    assert norm["allow_experimental"] is False
    assert norm["global"]["octagon_through_calls"] is False
    assert norm["boost"]["parse_frame"]["split_return"] == "inherit"
    assert norm["boost"]["parse_frame"]["equality_through_calls"] == "none"

    # Missing AST function rejected
    with pytest.raises(ValueError, match="ast_defined_functions"):
        validate_config(raw, ast_defined_functions=["parse_frame"])

    # Overlapping boost and throttle rejected
    overlap = {
        "schema_version": 1,
        "global": {"precision": 2},
        "boost": {"f": {"slevel": 50}},
        "throttle": {"f": "slevel_0"},
    }
    with pytest.raises(ValueError, match="both boosted and throttled"):
        validate_config(overlap)

    # f:none / split_return="none" rejected in both boost and global
    with pytest.raises(ValueError, match="none"):
        validate_config({"global": {"precision": 1}, "boost": {"f": {"split_return": "none"}}})
    with pytest.raises(ValueError, match="none"):
        validate_config({"global": {"precision": 1, "split_return": "none"}})

    # Experimental multidim rejected unless allow_experimental=True
    with pytest.raises(ValueError, match="multidim"):
        validate_config({"global": {"precision": 2, "extra_domains": ["multidim"]}})
    with pytest.raises(ValueError, match="multidim"):
        validate_config({"global": {"precision": 2}, "boost": {"f": {"domain_bundle": "multidim_local"}}})

    allowed_exp = validate_config(
        {
            "allow_experimental": True,
            "global": {"precision": 2, "extra_domains": ["multidim"]},
            "boost": {"f": {"domain_bundle": "multidim_local"}},
        }
    )
    assert allowed_exp["allow_experimental"] is True

    # Forbidden correctness / deprecated global keys rejected
    for forbidden_key in (
        "context_depth",
        "context_width",
        "alloc_returns_null",
        "use_spec",
        "builtin",
        "initialized_locals",
        "partition_history",
        "warn_signed_overflow",
    ):
        with pytest.raises(ValueError):
            validate_config({"global": {"precision": 1, forbidden_key: 1}})


def test_serialize_pins_redundant_alarms_and_forbids_global_domains_with_precision() -> None:
    p0_flags = serialize_config({"schema_version": 1, "global": {"precision": 0}, "boost": {}, "throttle": {}})
    assert p0_flags == ["-eva-precision", "0", "-eva-remove-redundant-alarms"]

    # global.extra_domains with precision requires entry_fn and emits -eva-domains-function, NEVER -eva-domains
    cfg_extra: dict[str, Any] = {
        "schema_version": 1,
        "global": {"precision": 2, "extra_domains": ["octagon"]},
        "boost": {},
        "throttle": {},
    }
    with pytest.raises(ValueError, match="entry_fn"):
        serialize_config(cfg_extra)

    flags_extra = serialize_config(cfg_extra, entry_fn="eva_main")
    assert "-eva-precision" in flags_extra
    assert "-eva-domains" not in flags_extra
    assert "-eva-remove-redundant-alarms" in flags_extra
    assert ["-eva-domains-function", "octagon:eva_main+"] == flags_extra[
        flags_extra.index("-eva-domains-function") : flags_extra.index("-eva-domains-function") + 2
    ]

    # Domain already enabled by precision 2 needs no extra -eva-domains-function or entry_fn
    flags_already = serialize_config({"global": {"precision": 2, "extra_domains": ["equality"]}})
    assert "-eva-domains-function" not in flags_already
    assert "-eva-domains" not in flags_already


def test_serialize_coupling_invariants() -> None:
    # 1. split_return auto/full auto-floors slevel >= 20 on callee AND active boost direct callers
    cfg_sr: dict[str, Any] = {
        "schema_version": 1,
        "global": {"precision": 0},
        "boost": {
            "caller_hi": {"slevel": 200},
            "caller_lo": {"slevel": "inherit"},
            "callee": {"slevel": 5, "split_return": "auto"},
        },
        "throttle": {},
    }
    cg = {"caller_hi": ["callee"], "caller_lo": ["callee"], "outside_caller": ["callee"]}
    flags_sr = serialize_config(cfg_sr, call_graph=cg)
    pairs = list(zip(flags_sr, flags_sr[1:], strict=False))
    assert ("-eva-slevel-function", "callee:20") in pairs
    assert ("-eva-slevel-function", "caller_lo:20") in pairs
    assert ("-eva-slevel-function", "caller_hi:200") in pairs
    assert all("outside_caller" not in tok for tok in flags_sr)
    assert ("-eva-split-return-function", "callee:auto") in pairs

    # 2. equality-through-calls-function emitted ONLY when equality is active on f
    cfg_eq_p1_no_eq: dict[str, Any] = {
        "global": {"precision": 1},
        "boost": {"f": {"equality_through_calls": "formals"}},
    }
    assert "-eva-equality-through-calls-function" not in serialize_config(cfg_eq_p1_no_eq)

    cfg_eq_p2: dict[str, Any] = {
        "global": {"precision": 2},
        "boost": {"f": {"equality_through_calls": "formals"}},
    }
    flags_eq_p2 = serialize_config(cfg_eq_p2)
    assert ("-eva-equality-through-calls-function", "f:formals") in list(
        zip(flags_eq_p2, flags_eq_p2[1:], strict=False)
    )

    cfg_eq_ancestor: dict[str, Any] = {
        "global": {"precision": 1},
        "boost": {
            "parent": {"domain_bundle": "eq_sym_subtree"},
            "child": {"equality_through_calls": "all"},
        },
    }
    flags_eq_anc = serialize_config(cfg_eq_ancestor, call_graph={"parent": ["child"]})
    assert ("-eva-equality-through-calls-function", "child:all") in list(
        zip(flags_eq_anc, flags_eq_anc[1:], strict=False)
    )

    # 3. -eva-octagon-through-calls emitted ONLY when octagon is active globally or on a boost fn
    flags_no_oct = serialize_config({"global": {"precision": 2, "octagon_through_calls": True}})
    assert "-eva-octagon-through-calls" not in flags_no_oct

    flags_oct_boost = serialize_config(
        {
            "global": {"precision": 2, "octagon_through_calls": True},
            "boost": {"f": {"domain_bundle": "octagon_local"}},
        }
    )
    assert "-eva-octagon-through-calls" in flags_oct_boost

    flags_oct_p5 = serialize_config({"global": {"precision": 5, "octagon_through_calls": True}})
    assert "-eva-octagon-through-calls" in flags_oct_p5

    # 4. Throttle slevel_0 / full_throttle uses empty tail `f:` (never f:none)
    #    and drop_rel_subtree only drops domains active globally or via ancestor `d:caller+`
    flags_th_p0 = serialize_config({"global": {"precision": 0}, "throttle": {"slow": "full_throttle"}})
    pairs_p0 = list(zip(flags_th_p0, flags_th_p0[1:], strict=False))
    assert ("-eva-slevel-merge-after-loop", "slow") in pairs_p0
    assert ("-eva-slevel-function", "slow:0") in pairs_p0
    assert ("-eva-split-return-function", "slow:") in pairs_p0
    assert "-eva-domains-function" not in flags_th_p0  # P0 only has cvalue, nothing droppable

    flags_th_anc = serialize_config(
        {
            "global": {"precision": 1},
            "boost": {"top": {"domain_bundle": "octagon_subtree"}},
            "throttle": {"slow": "drop_rel_subtree"},
        },
        call_graph={"top": ["mid"], "mid": ["slow"]},
    )
    pairs_anc = list(zip(flags_th_anc, flags_th_anc[1:], strict=False))
    assert ("-eva-domains-function", "octagon:slow-") in pairs_anc
    assert ("-eva-domains-function", "symbolic-locations:slow-") in pairs_anc
    assert ("-eva-domains-function", "equality:slow-") not in pairs_anc
    assert ("-eva-domains-function", "cvalue:slow-") not in pairs_anc


def test_validate_cli_flags_allowlist_and_rejections() -> None:
    valid = [
        "-eva-precision",
        "2",
        "-eva-remove-redundant-alarms",
        "-eva-slevel-function",
        "foo:100",
        "-eva-split-return-function",
        "bar:",
        "-eva-split-return-function",
        "foo:auto",
        "-eva-domains-function",
        "octagon:foo+",
        "-eva-domains-function",
        "equality:bar-",
        "-eva-slevel-merge-after-loop",
        "bar",
    ]
    assert validate_cli_flags(valid) == valid

    # f:none explicitly rejected
    with pytest.raises(ValueError, match="f:none"):
        validate_cli_flags(["-eva-split-return-function", "bar:none"])

    # -eva-domains alongside -eva-precision rejected
    with pytest.raises(ValueError, match="-eva-domains"):
        validate_cli_flags(["-eva-precision", "2", "-eva-domains", "+octagon"])

    # multidim rejected by default, allowed with allow_experimental=True
    with pytest.raises(ValueError, match="multidim"):
        validate_cli_flags(["-eva-domains-function", "multidim:foo+"])
    assert validate_cli_flags(["-eva-domains-function", "multidim:foo+"], allow_experimental=True) == [
        "-eva-domains-function",
        "multidim:foo+",
    ]

    # Forbidden correctness flags and deprecated Frama-C < 34 names rejected
    for bad_flags in (
        ["-eva-context-depth", "3"],
        ["-eva-context-width", "4"],
        ["-eva-alloc-returns-null"],
        ["-eva-no-alloc-returns-null"],
        ["-eva-use-spec", "foo"],
        ["-eva-builtin", "malloc:Frama_C_malloc_fresh"],
        ["-eva-initialized-locals"],
        ["-no-warn-signed-overflow"],
        ["-eva-partition-history", "2"],
        ["-eva-partition-history-function", "foo:2"],
        ["-eva-interprocedural-history"],
        ["-eva-no-remove-redundant-alarms"],
        ["-unknown-sneaky-flag", "1"],
    ):
        with pytest.raises(ValueError):
            validate_cli_flags(bad_flags)


# ---------------------------------------------------------------------------
# Contract B: runner.py pure parser unit tests
# ---------------------------------------------------------------------------


def test_parse_time_v() -> None:
    stderr = """
\tCommand being timed: "frama-c -eva"
\tUser time (seconds): 12.34
\tSystem time (seconds): 1.56
\tPercent of CPU this job got: 99%
\tElapsed (wall clock) time (h:mm:ss or m:ss): 0:14.05
\tMaximum resident set size (kbytes): 422400
\tExit status: 0
"""
    parsed = parse_time_v(stderr)
    assert parsed["user_s"] == pytest.approx(12.34)
    assert parsed["sys_s"] == pytest.approx(1.56)
    assert parsed["cpu_time_s"] == pytest.approx(13.90)
    assert parsed["wall_time_s"] == pytest.approx(14.05)
    assert parsed["peak_rss_mb"] == pytest.approx(412.5)

    long_wall = "Elapsed (wall clock) time (h:mm:ss or m:ss): 1:02:03.50\n"
    assert parse_time_v(long_wall)["wall_time_s"] == pytest.approx(3723.5)
    assert parse_time_v("") == {"user_s": 0.0, "sys_s": 0.0, "cpu_time_s": 0.0, "wall_time_s": 0.0, "peak_rss_mb": 0.0}


def test_parse_report_and_red_statuses_csv() -> None:
    report_tsv = (
        "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty\n"
        "src\tspng.c\t1240\tspng_decode_image\tmem_access\tUnknown\t\\valid_read(p)\n"
        "src\tspng.c\t890\tinflate_block\tsigned_overflow\tUnknown\tx + y <= 2147483647\n"
        "src\tspng.c\t910\tinflate_block\tdivision_by_zero\tInvalid or unreachable\ty != 0\n"
        "src\tspng.c\t920\tinflate_block\tindex_bound\tInvalid\ti < 4\n"
        "src\tspng.c\t930\tinflate_block\tsigned_overflow\tValid\ta >= 0\n"
        "FRAMAC_SHARE/libc\tstring.h\t164\tmemset\tprecondition\tUnknown\tvalid_s\n"
        "FRAMAC_SHARE/libc\tstring.h\t165\tmemset\tassigns clause\tConsidered valid\tassigns *s\n"
        "tests\tharness_stub.c\t12\teva_main\tmem_access\tUnknown\t\\valid(q)\n"
    )
    rep = parse_report_csv(report_tsv, harness_files=["harness_stub.c"])
    assert rep["target_unknown_count"] == 2
    assert rep["invalid_count"] == 2
    assert rep["frama_c_share_skipped"] == 1
    assert rep["unknown_keys"] == [
        "src/spng.c#1240#spng_decode_image#mem_access#\\valid_read(p)",
        "src/spng.c#890#inflate_block#signed_overflow#x + y <= 2147483647",
    ]
    assert rep["invalid_keys"] == [
        "src/spng.c#910#inflate_block#division_by_zero#y != 0",
        "src/spng.c#920#inflate_block#index_bound#i < 4",
    ]

    red_tsv = (
        "directory\tfile\tline\tfunction\tkind\tname\t#contexts\tstatus\tproperty\n"
        "src\tspng.c\t890\tinflate_block\tAlarm\tsigned_overflow\t1\tUnknown\tx + y <= 2147483647\n"
        "src\tspng.c\t910\tinflate_block\tAlarm\tdivision_by_zero\t1\tInvalid or unreachable\ty != 0\n"
        "src\tspng.c\t920\tinflate_block\tAlarm\tindex_bound\t1\tInvalid\ti < 4\n"
        "tests\tharness_stub.c\t12\teva_main\tAlarm\tmem_access\t1\tUnknown\t\\valid(q)\n"
    )
    partial_red = parse_red_statuses_csv(
        red_tsv,
        harness_files=["harness_stub.c"],
        unknown_keys=set(rep["unknown_keys"]),
    )
    assert partial_red == ["src/spng.c#890#inflate_block#signed_overflow#x + y <= 2147483647"]
    # Strictly disjoint from invalid_keys
    assert set(partial_red).isdisjoint(set(rep["invalid_keys"]))


def test_parse_eva_log_singular_plural_degeneration_and_non_terminating() -> None:
    singular_log = """
[eva:final-states] Values at end of function main:
  NON TERMINATING FUNCTION
[eva:summary] ====== ANALYSIS SUMMARY ======
  1 function analyzed (out of 1): 100% coverage.
  In this function, 1 statement reached (out of 1): 100% coverage.
[metrics:eva:coverage]
  Coverage estimation = 100.0%
[metrics:eva:reached-stmts]
  Statements analyzed by Eva
  --------------------------
  main: 1 stmt out of 1 (100.0%)
[report] Dumping properties
"""
    m1 = parse_eva_log_and_metrics(singular_log)
    assert m1["functions_analyzed"] == 1
    assert m1["functions_total"] == 1
    assert m1["statements_reached"] == 1
    assert m1["statements_total"] == 1
    assert m1["coverage_estimate_pct"] == pytest.approx(100.0)
    assert m1["reached_stmts_by_fn"] == {"main": 1}
    assert m1["non_terminating_functions"] == ["main"]
    assert m1["degenerated"] is False
    assert m1["has_analysis_summary"] is True

    plural_degen_log = """
[eva] Degeneration occurred:
  results are not correct for lines of code that can be reached from the degeneration point.
[eva:summary] ====== ANALYSIS SUMMARY ======
  42 functions analyzed (out of 68): 61% coverage.
  In these functions, 2310 statements reached (out of 3890): 59% coverage.
[metrics:eva:coverage]
  Coverage estimation = 59.4%
[metrics:eva:reached-stmts]
  spng_decode_image: 412 stmts out of 500 (82.4%)
  inflate_block: 298 stmts out of 320 (93.1%)
"""
    m2 = parse_eva_log_and_metrics(plural_degen_log)
    assert m2["functions_analyzed"] == 42
    assert m2["functions_total"] == 68
    assert m2["statements_reached"] == 2310
    assert m2["statements_total"] == 3890
    assert m2["coverage_estimate_pct"] == pytest.approx(59.4)
    assert m2["reached_stmts_by_fn"] == {"spng_decode_image": 412, "inflate_block": 298}
    assert m2["degenerated"] is True
    assert m2["has_analysis_summary"] is True


def test_parse_defined_functions_show_perf_status_and_jsonl(tmp_path: Path) -> None:
    metrics_log = """
[metrics] Defined functions (4)
  =====================
   helper (1 call); main (0 call);
   risky (2 calls); Frama_C_internal (0 call);

  Specified-only functions (1)
  ============================
   memset (1 call);
"""
    assert parse_defined_functions_from_metrics(metrics_log) == ["helper", "main", "risky"]

    perf_log = """
[eva] ######## Eva execution feedback ########
  Long running functions:
  * main: executed: 1x total: 0.010s
[eva:summary] ====== ANALYSIS SUMMARY ======
"""
    extracted = extract_show_perf_section(perf_log)
    assert "Eva execution feedback" in extracted
    assert "ANALYSIS SUMMARY" not in extracted

    # Status classification: timeout, oom (rc=137), degenerated, parse_error, analysis_error
    assert (
        _classify_status(
            exit_code=124,
            timed_out=False,
            wall_time_s=120.0,
            timeout_s=120,
            degenerated=False,
            has_analysis_summary=False,
            combined_log="",
        )
        == "timeout"
    )
    assert (
        _classify_status(
            exit_code=137,
            timed_out=False,
            wall_time_s=5.0,
            timeout_s=120,
            degenerated=False,
            has_analysis_summary=False,
            combined_log="",
        )
        == "oom"
    )
    assert (
        _classify_status(
            exit_code=0,
            timed_out=False,
            wall_time_s=1.0,
            timeout_s=120,
            degenerated=True,
            has_analysis_summary=True,
            combined_log="",
        )
        == "degenerated"
    )

    # append_trial_jsonl strips heavy artifacts and writes LF endings
    jsonl_path = tmp_path / "trial_result.jsonl"
    record = {
        "schema_version": 1,
        "target": "demo",
        "trial_id": "t1",
        "status": "ok",
        "artifacts": {"stdout": "HUGE", "dive_json": {"nodes": []}},
    }
    append_trial_jsonl(jsonl_path, record)
    raw_bytes = jsonl_path.read_bytes()
    assert b"\r\n" not in raw_bytes
    loaded = json.loads(raw_bytes.decode("utf-8").strip())
    assert "artifacts" not in loaded
    assert loaded["trial_id"] == "t1"
    assert "artifacts" in record  # caller dict unchanged


def test_preparse_rejects_rte_flag() -> None:
    runner = PersistentDockerRunner()
    runner.container_id = "fake_cid"
    with pytest.raises(ValueError, match="-rte"):
        runner.preparse("demo", "main", ["a.c"], extra_parse_flags=["-rte"])


# ---------------------------------------------------------------------------
# Live framac-analysis:latest container smoke tests
# ---------------------------------------------------------------------------


def _docker_framac_available() -> bool:
    if shutil.which("docker") is None:
        return False
    probe = subprocess.run(["docker", "image", "inspect", "framac-analysis:latest"], capture_output=True)
    return probe.returncode == 0


@pytest.fixture(scope="module")
def live_runner(tmp_path_factory: pytest.TempPathFactory) -> Iterator[tuple[PersistentDockerRunner, Path]]:
    if not _docker_framac_available():
        pytest.skip("framac-analysis:latest image or Docker daemon unavailable")

    src_dir = tmp_path_factory.mktemp("eva_opt_smoke_src")
    (src_dir / "octagon.c").write_text(
        "int main(int a) {\n  if (a < 0 || a > 100) return 0;\n  int b = a;\n  return 100 / ((a - b) + 1);\n}\n",
        encoding="utf-8",
        newline="\n",
    )
    (src_dir / "dive_smoke.c").write_text(
        "int helper(int a) {\n"
        "  return 100 / a;\n"
        "}\n"
        "int partial(int x) {\n"
        "  return 50 / x;\n"
        "}\n"
        "int risky(int x, int y) {\n"
        "  int r = 0;\n"
        "  if (y == 0) {\n"
        "    r += 10 / y;\n"
        "  }\n"
        "  if (x) {\n"
        "    r += partial(0);\n"
        "  } else {\n"
        "    r += partial(1);\n"
        "  }\n"
        "  return r + helper(x);\n"
        "}\n"
        "int main(int x, int y) {\n"
        "  return risky(x, y);\n"
        "}\n",
        encoding="utf-8",
        newline="\n",
    )

    with PersistentDockerRunner(host_src_dir=src_dir, cpuset_cpus="0", memory="2g") as runner:
        yield runner, src_dir


def test_live_split_return_empty_tail_vs_f_none(live_runner: tuple[PersistentDockerRunner, Path]) -> None:
    runner, _ = live_runner
    prep = runner.preparse("smoke_sr", "main", ["dive_smoke.c"], cppflags=["-DSMOKE_UNUSED=0", "-I."])
    assert prep["exit_code"] == 0
    assert set(prep["ast_defined_functions"]) == {"helper", "main", "partial", "risky"}

    # (a) Valid empty-tail f: via throttle slevel_0 succeeds cleanly
    cfg_ok: dict[str, Any] = {
        "schema_version": 1,
        "global": {"precision": 1},
        "boost": {},
        "throttle": {"helper": "slevel_0"},
    }
    flags_ok = serialize_config(cfg_ok, ast_defined_functions=prep["ast_defined_functions"])
    assert ("-eva-split-return-function", "helper:") in list(zip(flags_ok, flags_ok[1:], strict=False))
    res = runner.run_trial("smoke_sr", "sr_ok", prep["sav_path"], cfg_ok, flags_ok, timeout_s=30)
    assert res["status"] == "ok"
    assert res["exit_code"] == 0

    # (a) Direct Frama-C check: f:none fails with non-zero exit code
    bad_proc = runner._exec(
        [
            "frama-c",
            "-no-unicode",
            "-load",
            prep["sav_path"],
            "-eva",
            "-eva-precision",
            "1",
            "-eva-remove-redundant-alarms",
            "-eva-split-return-function",
            "helper:none",
        ],
        timeout_s=30,
    )
    assert bad_proc.returncode != 0
    assert "unknown split strategy none" in bad_proc.stdout.decode("utf-8", errors="replace")


def test_live_preparse_without_rte_preserves_octagon_and_p0_pins_redundant_alarms(
    live_runner: tuple[PersistentDockerRunner, Path],
) -> None:
    runner, _ = live_runner
    prep = runner.preparse("smoke_oct", "main", ["octagon.c"])
    assert prep["exit_code"] == 0
    assert prep["ast_defined_functions"] == ["main"]
    assert "34." in prep["frama_c_version"]

    # (c) P0 pins -eva-remove-redundant-alarms (and leaves 1 division_by_zero alarm without octagon)
    cfg_p0: dict[str, Any] = {"schema_version": 1, "global": {"precision": 0}, "boost": {}, "throttle": {}}
    flags_p0 = serialize_config(cfg_p0, ast_defined_functions=prep["ast_defined_functions"])
    assert "-eva-remove-redundant-alarms" in flags_p0
    res_p0 = runner.run_trial("smoke_oct", "oct_p0", prep["sav_path"], cfg_p0, flags_p0, timeout_s=30)
    assert res_p0["status"] == "ok"
    assert "option -eva-remove-redundant-alarms already set to true" in res_p0["artifacts"]["stdout"]
    assert res_p0["obligations"]["target_unknown_count"] == 1

    # (b) parsed.sav built without -rte preserves octagon discharge -> 0 unknown alarms!
    cfg_oct: dict[str, Any] = {
        "schema_version": 1,
        "global": {"precision": 0},
        "boost": {"main": {"domain_bundle": "octagon_local"}},
        "throttle": {},
    }
    flags_oct = serialize_config(cfg_oct, ast_defined_functions=prep["ast_defined_functions"])
    res_oct = runner.run_trial("smoke_oct", "oct_p0_dom", prep["sav_path"], cfg_oct, flags_oct, timeout_s=30)
    assert res_oct["status"] == "ok"
    assert res_oct["obligations"]["target_unknown_count"] == 0

    # Cold trial matches -load parsed.sav obligation count exactly
    cold = runner.run_cold_trial(
        "smoke_oct",
        "oct_cold",
        "main",
        ["octagon.c"],
        None,
        None,
        cfg_oct,
        flags_oct,
        timeout_s=30,
    )
    assert cold["status"] == "ok"
    assert cold["obligations"]["target_unknown_count"] == 0


def test_live_metrics_eva_cover_profiling_red_statuses_and_dive_json(
    live_runner: tuple[PersistentDockerRunner, Path],
) -> None:
    runner, _ = live_runner
    prep = runner.preparse("smoke_dive", "main", ["dive_smoke.c"])
    assert prep["exit_code"] == 0

    cfg: dict[str, Any] = {"schema_version": 1, "global": {"precision": 2}, "boost": {}, "throttle": {}}
    flags = serialize_config(cfg, ast_defined_functions=prep["ast_defined_functions"])
    res = runner.run_trial(
        "smoke_dive",
        "dive_p2",
        prep["sav_path"],
        cfg,
        flags,
        timeout_s=45,
        profile_perf=True,
        flamegraph=True,
        dive_from_fns=["helper", "risky"],
        dive_depth_limit=6,
    )
    assert res["status"] == "ok"
    assert res["cpu_time_s"] >= 0.0
    assert res["peak_rss_mb"] > 0.0
    assert res["metrics"]["functions_analyzed"] == 4
    assert res["metrics"]["statements_reached"] > 0
    assert res["metrics"]["coverage_estimate_pct"] > 0.0
    assert "risky" in res["metrics"]["reached_stmts_by_fn"]
    # Invalid (y != 0) and partial_red (partial: x != 0) are tracked separately without double-counting
    assert res["obligations"]["invalid_count"] >= 1
    assert res["obligations"]["partial_red_count"] >= 1
    assert set(res["obligations"]["partial_red_keys"]).isdisjoint(set(res["obligations"]["invalid_keys"]))
    # Profiling & Dive artifacts populated cleanly
    assert "Eva execution feedback" in res["artifacts"]["show_perf_text"]
    assert "main;risky" in res["artifacts"]["flamegraph_folded"]
    assert res["artifacts"]["dive_status"] == "ok"
    assert isinstance(res["artifacts"]["dive_json"], dict)
    assert len(res["artifacts"]["dive_json"].get("nodes", [])) > 0
