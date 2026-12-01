"""Unit and container integration tests for wp_sched_probe.ml and ocaml_build.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_PROTO_PKG_DIR = Path(__file__).resolve().parents[1] / "src" / "wp_scheduler"
if str(_PROTO_PKG_DIR) not in sys.path:
    sys.path.insert(0, str(_PROTO_PKG_DIR))

import ocaml_build  # type: ignore[import-not-found]  # noqa: E402


def _make_valid_features(**overrides: int | float) -> dict[str, int | float]:
    base: dict[str, int | float] = {
        "hyp_steps": 14,
        "ast_nodes": 182,
        "max_depth": 9,
        "branch_steps": 2,
        "let_eq_count": 11,
        "forall_count": 1,
        "exists_count": 0,
        "max_quant_depth": 1,
        "quant_in_goal": 0,
        "lin_arith_ops": 18,
        "nonlin_arith_ops": 0,
        "float_ops": 0,
        "bitvec_ops": 3,
        "mem_ops": 12,
        "array_ops": 6,
        "havoc_count": 1,
        "has_bitvec": 1,
        "has_float": 0,
        "has_nonlinear": 0,
        "goal_kind_id": 7,
        "qed_time_ms": 2.1,
    }
    base.update(overrides)
    return base


def _make_valid_record(*, results: dict[str, Any] | None = None, **overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "schema_version": 1,
        "project": "libmnl",
        "unit": "attr.c",
        "goal_id": "typed_mnl_attr_next_ensures",
        "goal_kind": "ensures",
        "qed_time_s": 0.0021,
        "feature_extract_ms": 0.18,
        "features": _make_valid_features(),
        "results": results if results is not None else {},
    }
    rec.update(overrides)
    return rec


@pytest.mark.unit
def test_contract_b_pinned_constants() -> None:
    expected_features = (
        "hyp_steps",
        "ast_nodes",
        "max_depth",
        "branch_steps",
        "let_eq_count",
        "forall_count",
        "exists_count",
        "max_quant_depth",
        "quant_in_goal",
        "lin_arith_ops",
        "nonlin_arith_ops",
        "float_ops",
        "bitvec_ops",
        "mem_ops",
        "array_ops",
        "havoc_count",
        "has_bitvec",
        "has_float",
        "has_nonlinear",
        "goal_kind_id",
        "qed_time_ms",
    )
    assert ocaml_build.CONTRACT_B_FEATURES == expected_features
    assert len(ocaml_build.CONTRACT_B_FEATURES) == 21
    assert ocaml_build.GOAL_KIND_TO_ID == {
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
    assert ocaml_build.VALID_VERDICTS == frozenset(
        {"Valid", "Invalid", "Unknown", "Timeout", "Stepout", "Failed", "NoResult"}
    )


@pytest.mark.unit
def test_validate_contract_b_valid_records() -> None:
    feat_rec = _make_valid_record(results={})
    assert ocaml_build.validate_contract_b_record(feat_rec, require_results=False) == []
    assert ocaml_build.validate_contract_b_record(feat_rec, require_results=True) != []

    collect_rec = _make_valid_record(
        results={
            "Alt-Ergo:2.4.3": {
                "verdict": "Valid",
                "wall_s": 0.031,
                "prover_time_s": 0.019,
                "steps": 131,
            },
            "CVC5:1.1.2": {
                "verdict": "Unknown",
                "wall_s": 0.472,
                "prover_time_s": 0.0,
                "steps": 0,
            },
        }
    )
    assert ocaml_build.validate_contract_b_record(collect_rec, require_results=True) == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "leak_key",
    ["path", "file_path", "function_name", "symbol", "goal_hash", "line_no"],
)
def test_validate_contract_b_rejects_leakage_keys(leak_key: str) -> None:
    rec = _make_valid_record()
    rec["features"][leak_key] = 1
    errs = ocaml_build.validate_contract_b_record(rec)
    assert any("disallowed/leakage" in e for e in errs)


@pytest.mark.unit
def test_validate_contract_b_rejects_bad_types_and_verdicts() -> None:
    bad_kind = _make_valid_record(goal_kind="ensures")
    bad_kind["features"]["goal_kind_id"] = 1
    assert any("goal_kind_id" in e for e in ocaml_build.validate_contract_b_record(bad_kind))

    bad_bool = _make_valid_record()
    bad_bool["features"]["has_bitvec"] = True
    assert any("numeric" in e for e in ocaml_build.validate_contract_b_record(bad_bool))

    bad_verdict = _make_valid_record(
        results={
            "Z3:4.13.3": {
                "verdict": "BogusVerdict",
                "wall_s": 0.1,
                "prover_time_s": 0.05,
                "steps": 10,
            }
        }
    )
    assert any("VALID_VERDICTS" in e for e in ocaml_build.validate_contract_b_record(bad_verdict, require_results=True))


@pytest.mark.unit
def test_validate_contract_c_policy_and_tree_eval() -> None:
    pol = ocaml_build.sample_contract_c_policy(budget_s=10.0)
    assert ocaml_build.validate_contract_c_policy(pol) == []

    # Exact threshold boundary: <= 0.5 -> le ("s_cvc5_first"), > 0.5 -> gt ("s_z3_first")
    assert ocaml_build.evaluate_policy_tree(pol["tree"], _make_valid_features(has_bitvec=0)) == "s_cvc5_first"
    assert ocaml_build.evaluate_policy_tree(pol["tree"], _make_valid_features(has_bitvec=0.5)) == "s_cvc5_first"
    assert ocaml_build.evaluate_policy_tree(pol["tree"], _make_valid_features(has_bitvec=1)) == "s_z3_first"

    # Single-leaf OSS policy
    oss: dict[str, Any] = {
        "schema_version": 1,
        "policy_name": "oss_v1",
        "budget_s": 10.0,
        "rollover_early_unknown": True,
        "schedules": {"s_oss": [["Alt-Ergo:2.4.3", 1.0], ["Z3:4.13.3", 9.0]]},
        "tree": {"schedule": "s_oss"},
    }
    assert ocaml_build.validate_contract_c_policy(oss) == []
    assert ocaml_build.evaluate_policy_tree(oss["tree"], _make_valid_features()) == "s_oss"

    # Reject unknown feature and unknown schedule
    bad_feat = json.loads(json.dumps(pol))
    bad_feat["tree"]["feature"] = "function_name"
    assert any("CONTRACT_B_FEATURES" in e for e in ocaml_build.validate_contract_c_policy(bad_feat))

    bad_sched = json.loads(json.dumps(pol))
    bad_sched["tree"]["le"]["schedule"] = "missing_sched"
    assert any("not found in schedules" in e for e in ocaml_build.validate_contract_c_policy(bad_sched))


@pytest.mark.unit
def test_contract_c_rollover_exact_semantics() -> None:
    steps = [
        ("Alt-Ergo:2.4.3", 1.0),
        ("Z3:4.13.3", 2.0),
        ("CVC5:1.1.2", 3.0),
    ]
    # Step 1 returns Unknown in 0.2s -> carry = 0.8s, remaining = 5.8s
    # Step 2 eff_t = min(2.0 + 0.8, 5.8) = 2.8s, returns Timeout in 2.8s -> carry = 0.0, remaining = 3.0s
    # Step 3 eff_t = min(3.0 + 0.0, 3.0) = 3.0s, returns Valid in 1.1s -> proved!
    proved, total_wall, trace = ocaml_build.simulate_contract_c_rollover(
        steps,
        [("Unknown", 0.2), ("Timeout", 2.8), ("Valid", 1.1)],
        budget_s=6.0,
        rollover_early_unknown=True,
    )
    assert proved is True
    assert total_wall == pytest.approx(4.1)
    assert [t["slice_timeout_s"] for t in trace] == pytest.approx([1.0, 2.8, 3.0])

    # Early Valid stops immediately
    proved2, total_wall2, trace2 = ocaml_build.simulate_contract_c_rollover(
        steps,
        [("Valid", 0.05), ("Valid", 0.1), ("Valid", 0.1)],
        budget_s=6.0,
        rollover_early_unknown=True,
    )
    assert proved2 is True
    assert total_wall2 == pytest.approx(0.05)
    assert len(trace2) == 1

    # rollover_early_unknown=False does not carry unused time
    proved3, _, trace3 = ocaml_build.simulate_contract_c_rollover(
        steps,
        [("Unknown", 0.2), ("Failed", 0.1), ("Unknown", 0.3)],
        budget_s=6.0,
        rollover_early_unknown=False,
    )
    assert proved3 is False
    assert [t["slice_timeout_s"] for t in trace3] == pytest.approx([1.0, 2.0, 3.0])

    # Chained rollover: Unknown (0.2s of 1.0s -> carry 0.8) then Failed (0.3s of 2.8s -> carry 2.5)
    # Step 3 eff_t = min(3.0 + 2.5, remaining=5.5) = 5.5s
    proved4, _, trace4 = ocaml_build.simulate_contract_c_rollover(
        steps,
        [("Unknown", 0.2), ("Failed", 0.3), ("Timeout", 5.5)],
        budget_s=6.0,
        rollover_early_unknown=True,
    )
    assert proved4 is False
    assert [t["slice_timeout_s"] for t in trace4] == pytest.approx([1.0, 2.8, 5.5])


@pytest.mark.unit
def test_docker_command_builders(tmp_path: Path) -> None:
    cmd = ocaml_build.build_compile_docker_cmd(tmp_path)
    assert "--network=none" in cmd
    assert "framac-analysis:latest" in cmd
    inner = cmd[-1]
    assert "ocamlfind ocamlopt -shared -alert -deprecated -w -a" in inner
    assert "frama-c.kernel,frama-c-wp.core,why3,unix" in inner

    run_cmd = ocaml_build.build_probe_run_docker_cmd(
        mounts=[(tmp_path, "/work", False)],
        cmxs_container_path="/work/wp_sched_probe.cmxs",
        env_vars={"WP_SCHED_MODE": "features", "WP_SCHED_PROJECT": "demo"},
        framac_args=["-wp-rte", "/work/a.c"],
        cpuset_cpus="0",
    )
    assert "--network=none" in run_cmd
    assert "--cpuset-cpus" in run_cmd
    assert "WP_SCHED_MODE=features" in run_cmd
    assert "-wp-cache none -wp-prover none" in run_cmd[-1]


@pytest.mark.integration
def test_ocaml_probe_container_selftest() -> None:
    avail, reason = ocaml_build.docker_available()
    if not avail:
        pytest.skip(reason)

    summary = ocaml_build.smoke_test(timeout_s=5.0)
    assert summary["ok"], f"selftest failed: {summary}"
    assert summary["features_goals"] >= 10
    assert summary["median_extract_ms"] < ocaml_build.MEDIAN_EXTRACT_MS_LIMIT
    assert summary["unknown_count"] >= 1
    assert summary["unknown_min_wall_s"] > 0.0
    assert summary["tree_parity_ok"] is True
    assert summary["rollover_observed"] is True


@pytest.mark.integration
def test_ocaml_probe_non_mainstream_provers(tmp_path: Path) -> None:
    avail, reason = ocaml_build.docker_available()
    if not avail:
        pytest.skip(reason)

    comp = ocaml_build.compile_probe(tmp_path)
    assert comp.ok and comp.cmxs_path is not None, comp.error

    # Trigger a non-Qed goal with bitwise XOR so Why3Env.provers() resolves Z3:4.13.3:noBV
    bv_c = tmp_path / "bv.c"
    bv_c.write_text(
        "/*@ ensures \\result == a; */\n"
        "unsigned int xor_rt(unsigned int a, unsigned int b) { unsigned int t = a ^ b; return t ^ b; }\n",
        encoding="utf-8",
        newline="\n",
    )
    out_jsonl = tmp_path / "alt_provers.jsonl"
    cmd = ocaml_build.build_probe_run_docker_cmd(
        mounts=[(tmp_path, "/work", False)],
        cmxs_container_path="/work/wp_sched_probe.cmxs",
        env_vars={
            "WP_SCHED_MODE": "collect",
            "WP_SCHED_PROJECT": "alt_probe",
            "WP_SCHED_TIMEOUT": "3.0",
            "WP_SCHED_PROVERS": "Alt-Ergo:2.4.3:FPA,Z3:4.13.3:noBV",
            "WP_SCHED_OUT": "/work/alt_provers.jsonl",
        },
        framac_args=["/work/bv.c"],
    )
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    records = ocaml_build.load_jsonl(out_jsonl)
    assert len(records) >= 1
    for rec in records:
        assert ocaml_build.validate_contract_b_record(rec, require_results=True) == []
        assert set(rec["results"].keys()) == {"Alt-Ergo:2.4.3:FPA", "Z3:4.13.3:noBV"}
