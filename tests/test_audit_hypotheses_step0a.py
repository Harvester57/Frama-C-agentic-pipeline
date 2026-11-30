"""Regression tests for Step 0A audit-hypotheses soundness fixes.

Covers:
- Pure-Python transitive `#include` / `-include` SHA-256 collection and logical key normalization
  across different `-I` roots (`cache.collect_header_digests`).
- Recording `machdep`, `header_digests`, and non-trivial `limits.requires_clauses` in WP and Eva
  reports (`wp_function_diagnostics.apply_verdict_limits`, `run_eva_slice.run_eva_on_slice`).
- Cross-session WP drift checks (`wp_model` base `bytes` vs `typed`, `machdep`, overlapping header
  digests) including transitive propagation, refusal to discharge `valid_under_hyp`, and on-disk
  fallback for legacy ledgers without `bookkeeping.wp_audit`.
- Reverse-DAG and indirect-call `caller_requires_unverified` tracking (internal callers, external
  entry boundaries, open indirect exposure, caller/callee drift, and automatic clearing).
- Eva `-eva-use-spec` callee contract auditing and stale-assumption clearing after WP discharge.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import cache
import ledger
import run_eva_slice
import validate_artifacts
import wp_function_diagnostics


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8", newline="\n")
    return path


def _wp_report(
    file: str,
    function: str,
    *,
    wp_model: str = "Typed",
    machdep: str = "gcc_x86_64",
    header_digests: dict[str, str] | None = None,
    requires_clauses: list[str] | None = None,
    proven_count: int = 3,
    proven_under_hyp_count: int = 0,
) -> dict:
    limits: dict[str, object] = {
        "vacuity": {"status": "consistent", "doomed": []},
        "missing_spec_callees": [],
        "trivial_layer_clauses": [],
        "unchecked_layer_clauses": [],
        "classes_without_real_clause": [],
    }
    if requires_clauses is not None:
        limits["requires_clauses"] = requires_clauses
    report: dict[str, object] = {
        "status": "all_proven",
        "function": function,
        "file": file,
        "machdep": machdep,
        "wp_model": wp_model,
        "total_goals": proven_count + proven_under_hyp_count,
        "proven_count": proven_count,
        "proven_under_hyp_count": proven_under_hyp_count,
        "unproven_count": 0,
        "dead_count": 0,
        "assigns_vcs_proven": True,
        "soundness": {
            "ok": True,
            "tier_a_aborts": [],
            "tier_b_unsound": [],
            "tier_c_warnings": [],
            "reduced_checks": [],
        },
        "by_obligation_class": {
            "rte": {
                "proven": proven_count,
                "proven_under_hyp": proven_under_hyp_count,
                "unproven": 0,
            }
        },
        "unproven_goals": [],
        "proven_under_hyp_goals": [
            {
                "file": file,
                "line": 10,
                "kind": "rte",
                "status": "Valid under hypotheses",
                "annotation": "callee postcondition",
            }
        ]
        if proven_under_hyp_count
        else [],
        "limits": limits,
    }
    if header_digests:
        report["header_digests"] = header_digests
    return report


def _eva_report(
    module: str,
    sources: list[str],
    functions: list[str],
    *,
    machdep: str = "gcc_x86_64",
    header_digests: dict[str, str] | None = None,
    use_spec: list[str] | None = None,
) -> dict:
    eva_options: dict[str, object] = {}
    if use_spec:
        eva_options["use-spec"] = use_spec
    report: dict[str, object] = {
        "status": "ok",
        "module": module,
        "sources": sources,
        "machdep": machdep,
        "eva_options": eva_options,
        "unknown_obligations_by_function": {},
        "invalid_alarms": [],
        "dead_alarms": [],
        "assumed_properties": [],
        "other_properties": [],
        "functions_with_properties": list(functions),
        "reduced_checks": [],
    }
    if header_digests:
        report["header_digests"] = header_digests
    return report


def _seed_ledger(tmp_path: Path, dag: dict, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    dag_path = _write_json(tmp_path / "workspace/reports/callgraph_dag.json", dag)
    ledger.cmd_seed(dag_path, [], "frama_c")
    return dag_path


def _assert_ledger_valid(tmp_path: Path) -> dict[str, dict]:
    ledger_path = tmp_path / ledger.LEDGER
    items = json.loads(ledger_path.read_text(encoding="utf-8"))
    errors = validate_artifacts.validate_ledger(items, tmp_path)
    assert errors == [], f"ledger validation failed: {errors}"
    return {u["coverage_id"]: u for u in items}


@pytest.mark.unit
def test_collect_header_digests_transitive_and_drifted_include_roots(tmp_path: Path) -> None:
    work = tmp_path / "workspace/work"
    base_inc = work / "base"
    drifted_inc = work / "drifted"
    src_a = work / "src/a"
    src_b = work / "src/b"
    for d in (base_inc, drifted_inc, src_a, src_b):
        d.mkdir(parents=True)

    (base_inc / "sub.h").write_text("#define SUB_V 1\n", encoding="utf-8", newline="\n")
    (base_inc / "mod_a.h").write_text('#include "sub.h"\nint callee(int x);\n', encoding="utf-8", newline="\n")
    (drifted_inc / "mod_a.h").write_text("int callee(int x, int y);\n", encoding="utf-8", newline="\n")
    forced = work / "forced_defs.h"
    forced.write_text("#define FORCED_FLAG 1\n", encoding="utf-8", newline="\n")

    (src_a / "local.h").write_text("#define LOCAL_A 1\n", encoding="utf-8", newline="\n")
    (src_b / "local.h").write_text("#define LOCAL_B 2\n", encoding="utf-8", newline="\n")
    c_a = src_a / "a.c"
    c_b = src_b / "b.c"
    c_a.write_text('#include "local.h"\n#include "mod_a.h"\nint a(void) { return 0; }\n', encoding="utf-8")
    c_b.write_text('#include "local.h"\n#include <mod_a.h>\nint b(void) { return 0; }\n', encoding="utf-8")

    dig_a = cache.collect_header_digests(
        [c_a, tmp_path / "does_not_exist.c"],
        f'-I "{base_inc}" -include "{forced}"',
        cwd=tmp_path,
    )
    dig_b = cache.collect_header_digests([c_b], f'-I "{drifted_inc}"', cwd=tmp_path)

    # Both `-I` roots inside `workspace/work/` map to the same logical key `mod_a.h` with different hashes.
    assert "mod_a.h" in dig_a and "mod_a.h" in dig_b
    assert dig_a["mod_a.h"] == cache.file_digest(base_inc / "mod_a.h")
    assert dig_b["mod_a.h"] == cache.file_digest(drifted_inc / "mod_a.h")
    assert dig_a["mod_a.h"] != dig_b["mod_a.h"]
    # Transitive `#include "sub.h"` and `-include` forced header are captured.
    assert dig_a["sub.h"] == cache.file_digest(base_inc / "sub.h")
    assert dig_a["forced_defs.h"] == cache.file_digest(forced)
    # Distinct local sibling headers outside `-I` do not collide on bare basename.
    assert "src/a/local.h" in dig_a and "src/a/local.h" not in dig_b
    assert "src/b/local.h" in dig_b and "src/b/local.h" not in dig_a


@pytest.mark.unit
def test_apply_verdict_limits_records_requires_machdep_and_headers(tmp_path: Path) -> None:
    inc = tmp_path / "inc"
    src = tmp_path / "src"
    inc.mkdir()
    src.mkdir()
    hdr = inc / "mod_a.h"
    hdr.write_text(
        "/*@ requires \\valid_read(p);\n"
        "    requires \\true;\n"
        "    assigns \\nothing;\n"
        "*/\n"
        "int helper(const int *p, int n);\n",
        encoding="utf-8",
        newline="\n",
    )
    c_file = src / "mod_a.c"
    c_file.write_text(
        '#include "mod_a.h"\n'
        "/*@ requires n > 0;\n"
        "    ensures \\result >= 0;\n"
        "*/\n"
        "int helper(const int *p, int n) { return *p + n; }\n",
        encoding="utf-8",
        newline="\n",
    )

    res: dict[str, object] = {
        "status": "all_proven",
        "function": "helper",
        "soundness": {"ok": True, "tier_b_unsound": []},
        "layer_goals": [],
    }
    wp_function_diagnostics.apply_verdict_limits(
        res,
        c_file,
        vacuity={"status": "consistent", "doomed": []},
        cppflags=f"-I{inc.as_posix()}",
        machdep="gcc_x86_32",
        semantic=False,
    )

    assert res["machdep"] == "gcc_x86_32"
    header_digests = res["header_digests"]
    assert isinstance(header_digests, dict)
    assert header_digests["mod_a.h"] == cache.file_digest(hdr)
    limits = res["limits"]
    assert isinstance(limits, dict)
    reqs = limits["requires_clauses"]
    assert isinstance(reqs, list)
    assert any("\\valid_read(p)" in clause for clause in reqs)
    assert any("n > 0" in clause for clause in reqs)
    assert all(clause.strip() != "\\true" for clause in reqs)


@pytest.mark.unit
def test_run_eva_on_slice_records_machdep_header_digests_and_use_spec(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    inc = tmp_path / "inc"
    src = tmp_path / "src"
    inc.mkdir()
    src.mkdir()
    hdr = inc / "mod_a.h"
    hdr.write_text("int callee_a(int x);\n", encoding="utf-8", newline="\n")
    c_file = src / "mod_b.c"
    c_file.write_text('#include "mod_a.h"\nint caller_b(int x) { return callee_a(x); }\n', encoding="utf-8")

    monkeypatch.setattr(run_eva_slice, "_input_digest", lambda *a, **k: "deadbeef")

    def fake_execute_eva(*args: object, **kwargs: object) -> dict:
        return {
            "status": "ok",
            "module": "mod_b",
            "alarms": [],
            "properties": [],
            "reduced_checks": [],
        }

    monkeypatch.setattr(run_eva_slice, "_execute_eva", fake_execute_eva)
    monkeypatch.setattr(
        run_eva_slice.subprocess,
        "run",
        lambda *a, **k: subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    )

    res = run_eva_slice.run_eva_on_slice(
        [str(c_file)],
        "caller_b",
        tmp_path / "out",
        machdep="gcc_x86_32",
        cppflags=f"-I{inc.as_posix()}",
        eva_options={"use-spec": ["callee_a"]},
        use_cache=False,
        module="mod_b",
    )

    assert res["machdep"] == "gcc_x86_32"
    assert res["header_digests"]["mod_a.h"] == cache.file_digest(hdr)
    assert res["eva_options"]["use-spec"] == ["callee_a"]


@pytest.mark.unit
def test_audit_wp_model_mismatch_bytes_vs_typed_flags_propagates_and_clears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dag = {
        "modules": {"m": {"files": ["src/buf.c"], "functions": ["grandparent", "top", "is_value", "is_null_or_empty"]}},
        "functions": {
            "grandparent": {
                "file": "src/buf.c",
                "name": "grandparent",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["top"],
            },
            "top": {
                "file": "src/buf.c",
                "name": "top",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["is_value"],
            },
            "is_value": {
                "file": "src/buf.c",
                "name": "is_value",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["is_null_or_empty"],
            },
            "is_null_or_empty": {
                "file": "src/buf.c",
                "name": "is_null_or_empty",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    # Reproduces QCBOR/run-2: Bytes caller calling Typed callee with 0 WP-emitted under-hyp goals.
    r_leaf = _write_json(tmp_path / "workspace/reports/wp/leaf.json", _wp_report("src/buf.c", "is_null_or_empty"))
    r_mid = _write_json(
        tmp_path / "workspace/reports/wp/mid.json",
        _wp_report("src/buf.c", "is_value", wp_model="Bytes"),
    )
    r_top = _write_json(tmp_path / "workspace/reports/wp/top.json", _wp_report("src/buf.c", "top"))
    r_gp = _write_json(tmp_path / "workspace/reports/wp/gp.json", _wp_report("src/buf.c", "grandparent"))
    ledger.cmd_ingest_wp([r_leaf, r_mid, r_top, r_gp])

    res = ledger.cmd_audit_hypotheses(dag_path)
    assert res["discharged"] == 0
    assert res["conditional"] == 3
    # Both `is_value` (Bytes -> Typed) and `top` (Typed -> Bytes) have direct model mismatches;
    # `grandparent` (Typed -> Typed) has no direct mismatch and is kept conditional transitively.
    assert res["cross_session_mismatches"] == 2
    assert res["warnings"] == []

    by_id = _assert_ledger_valid(tmp_path)
    mid_u = by_id["src/buf.c#is_value::rte"]
    top_u = by_id["src/buf.c#top::rte"]
    gp_u = by_id["src/buf.c#grandparent::rte"]
    leaf_u = by_id["src/buf.c#is_null_or_empty::rte"]

    assert leaf_u["assumptions"] == []
    assert any(
        a["kind"] == "callee_contract_hypothesis"
        and "wp_model differs (bytes vs typed)" in a["description"]
        and a["related_units"] == ["src/buf.c#is_null_or_empty::rte"]
        for a in mid_u["assumptions"]
    )
    assert any(
        a["kind"] == "callee_contract_hypothesis"
        and "wp_model differs (typed vs bytes)" in a["description"]
        and a["related_units"] == ["src/buf.c#is_value::rte"]
        for a in top_u["assumptions"]
    )
    # Transitive propagation keeps `grandparent` conditional while `top` is open.
    assert any(
        a["kind"] == "callee_contract_hypothesis"
        and "Cross-session WP verification mismatch" not in a["description"]
        and a["related_units"] == ["src/buf.c#top::rte"]
        for a in gp_u["assumptions"]
    )

    # Re-proving `is_value` under a compatible Typed variant (`Typed+ref+int`) discharges all three.
    r_mid_fixed = _write_json(
        tmp_path / "workspace/reports/wp/mid_fixed.json",
        _wp_report("src/buf.c", "is_value", wp_model="Typed+ref+int"),
    )
    ledger.cmd_ingest_wp([r_mid_fixed])

    res2 = ledger.cmd_audit_hypotheses(dag_path)
    assert res2 == {"discharged": 3, "conditional": 0, "warnings": []}

    by_id2 = _assert_ledger_valid(tmp_path)
    for cid in ("src/buf.c#is_value::rte", "src/buf.c#top::rte", "src/buf.c#grandparent::rte"):
        assert not any(
            a["kind"] in ("valid_under_hyp", "callee_contract_hypothesis") for a in by_id2[cid]["assumptions"]
        )
    assert any(
        e["phase"] == "audit" and e["result"] == "hypotheses_discharged"
        for e in by_id2["src/buf.c#is_value::rte"]["evidence"]
    )


@pytest.mark.unit
def test_audit_machdep_and_header_drift_refuse_discharge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dag = {
        "modules": {"m": {"files": ["src/a.c", "src/b.c"], "functions": ["caller_fn", "callee_fn"]}},
        "functions": {
            "caller_fn": {
                "file": "src/b.c",
                "name": "caller_fn",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["callee_fn"],
            },
            "callee_fn": {
                "file": "src/a.c",
                "name": "callee_fn",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    r_caller = _write_json(
        tmp_path / "workspace/reports/wp/caller.json",
        _wp_report(
            "src/b.c",
            "caller_fn",
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "a" * 64},
            proven_under_hyp_count=1,
        ),
    )
    r_callee_drifted = _write_json(
        tmp_path / "workspace/reports/wp/callee_drifted.json",
        _wp_report(
            "src/a.c",
            "callee_fn",
            machdep="gcc_x86_32",
            header_digests={"mod_a.h": "b" * 64},
        ),
    )
    ledger.cmd_ingest_wp([r_caller, r_callee_drifted])

    res = ledger.cmd_audit_hypotheses(dag_path)
    assert res["discharged"] == 0
    assert res["conditional"] == 1
    assert res["cross_session_mismatches"] == 1

    by_id = _assert_ledger_valid(tmp_path)
    caller_u = by_id["src/b.c#caller_fn::rte"]
    assert not any(e["phase"] == "audit" and e["result"] == "hypotheses_discharged" for e in caller_u["evidence"])
    hyp = [a for a in caller_u["assumptions"] if a["kind"] == "callee_contract_hypothesis"]
    assert len(hyp) == 1
    assert "machdep differs (gcc_x86_64 vs gcc_x86_32)" in hyp[0]["description"]
    assert "header 'mod_a.h' digest differs" in hyp[0]["description"]
    assert hyp[0]["related_units"] == ["src/a.c#callee_fn::rte"]

    # Matching machdep and header digest allows discharge.
    r_callee_match = _write_json(
        tmp_path / "workspace/reports/wp/callee_match.json",
        _wp_report(
            "src/a.c",
            "callee_fn",
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "a" * 64},
        ),
    )
    ledger.cmd_ingest_wp([r_callee_match])

    res2 = ledger.cmd_audit_hypotheses(dag_path)
    assert res2 == {"discharged": 1, "conditional": 0, "warnings": []}
    by_id2 = _assert_ledger_valid(tmp_path)
    assert by_id2["src/b.c#caller_fn::rte"]["assumptions"] == []


@pytest.mark.unit
def test_audit_legacy_ledger_fallback_reads_on_disk_wp_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    dag = {
        "modules": {"m": {"files": ["src/buf.c"], "functions": ["caller", "callee"]}},
        "functions": {
            "caller": {
                "file": "src/buf.c",
                "name": "caller",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["callee"],
            },
            "callee": {
                "file": "src/buf.c",
                "name": "callee",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    r_caller = _write_json(
        tmp_path / "workspace/reports/wp/caller.json",
        _wp_report("src/buf.c", "caller", wp_model="Bytes"),
    )
    r_callee = _write_json(
        tmp_path / "workspace/reports/wp/callee.json",
        _wp_report("src/buf.c", "callee", wp_model="Typed"),
    )
    ledger.cmd_ingest_wp([r_caller, r_callee])

    # Strip `bookkeeping.wp_audit` to simulate a ledger written before this fix.
    ledger_path = tmp_path / ledger.LEDGER
    items = json.loads(ledger_path.read_text(encoding="utf-8"))
    for u in items:
        if isinstance(u.get("bookkeeping"), dict):
            u["bookkeeping"].pop("wp_audit", None)
    _write_json(ledger_path, items)

    res = ledger.cmd_audit_hypotheses(dag_path)
    assert res["conditional"] == 1
    assert res["cross_session_mismatches"] == 1
    by_id = _assert_ledger_valid(tmp_path)
    assert any(
        a["kind"] == "callee_contract_hypothesis" and "wp_model differs (bytes vs typed)" in a["description"]
        for a in by_id["src/buf.c#caller::rte"]["assumptions"]
    )


@pytest.mark.unit
def test_audit_caller_requires_unverified_internal_indirect_drift_and_clear(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dag = {
        "modules": {
            "m": {
                "files": ["src/pb.c"],
                "functions": ["decode_field", "dispatch", "safe_read_bool", "no_req_helper"],
            }
        },
        "functions": {
            "decode_field": {
                "file": "src/pb.c",
                "name": "decode_field",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["safe_read_bool", "no_req_helper"],
            },
            "dispatch": {
                "file": "src/pb.c",
                "name": "dispatch",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
                "indirect_callees": ["safe_read_bool"],
            },
            "safe_read_bool": {
                "file": "src/pb.c",
                "name": "safe_read_bool",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
            "no_req_helper": {
                "file": "src/pb.c",
                "name": "no_req_helper",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    # Prove both callees: `safe_read_bool` has a non-trivial requires; `no_req_helper` only has trivial `\true`.
    r_safe = _write_json(
        tmp_path / "workspace/reports/wp/safe_read_bool.json",
        _wp_report("src/pb.c", "safe_read_bool", requires_clauses=["\\valid(dest)", "\\true"]),
    )
    r_noreq = _write_json(
        tmp_path / "workspace/reports/wp/no_req_helper.json",
        _wp_report("src/pb.c", "no_req_helper", requires_clauses=["\\true"]),
    )
    # Eva-only coverage on `decode_field` does NOT discharge `safe_read_bool`'s WP requires.
    r_eva = _write_json(
        tmp_path / "workspace/reports/eva/m.json",
        _eva_report("m", ["src/pb.c"], ["decode_field"]),
    )
    ledger.cmd_ingest_eva([r_eva])
    ledger.cmd_ingest_wp([r_safe, r_noreq])

    res1 = ledger.cmd_audit_hypotheses(dag_path)
    assert res1["unverified_preconditions"] == 1
    by_id1 = _assert_ledger_valid(tmp_path)
    assert by_id1["src/pb.c#no_req_helper::rte"]["assumptions"] == []
    req_hyps = [
        a for a in by_id1["src/pb.c#safe_read_bool::rte"]["assumptions"] if a["kind"] == "caller_requires_unverified"
    ]
    assert len(req_hyps) == 1
    assert req_hyps[0]["related_units"] == ["src/pb.c#decode_field::rte", "src/pb.c#dispatch::rte"]

    # Proving `decode_field` by WP leaves only indirect caller `dispatch` unverified.
    r_dec = _write_json(
        tmp_path / "workspace/reports/wp/decode_field.json",
        _wp_report("src/pb.c", "decode_field", requires_clauses=[]),
    )
    ledger.cmd_ingest_wp([r_dec])
    res2 = ledger.cmd_audit_hypotheses(dag_path)
    assert res2["unverified_preconditions"] == 1
    by_id2 = _assert_ledger_valid(tmp_path)
    req_hyps2 = [
        a for a in by_id2["src/pb.c#safe_read_bool::rte"]["assumptions"] if a["kind"] == "caller_requires_unverified"
    ]
    assert req_hyps2[0]["related_units"] == ["src/pb.c#dispatch::rte"]

    # Proving `dispatch` under a drifted machdep/model still keeps `safe_read_bool` conditional.
    r_disp_drift = _write_json(
        tmp_path / "workspace/reports/wp/dispatch_drift.json",
        _wp_report("src/pb.c", "dispatch", wp_model="Bytes", machdep="gcc_x86_32", requires_clauses=[]),
    )
    ledger.cmd_ingest_wp([r_disp_drift])
    res3 = ledger.cmd_audit_hypotheses(dag_path)
    assert res3["unverified_preconditions"] == 1
    assert res3["cross_session_mismatches"] >= 1
    by_id3 = _assert_ledger_valid(tmp_path)
    req_hyps3 = [
        a for a in by_id3["src/pb.c#safe_read_bool::rte"]["assumptions"] if a["kind"] == "caller_requires_unverified"
    ]
    assert "caller/callee drift" in req_hyps3[0]["description"]
    assert req_hyps3[0]["related_units"] == ["src/pb.c#dispatch::rte"]

    # Re-proving `dispatch` with matching machdep and Typed model clears `caller_requires_unverified`.
    r_disp_ok = _write_json(
        tmp_path / "workspace/reports/wp/dispatch_ok.json",
        _wp_report("src/pb.c", "dispatch", wp_model="Typed", machdep="gcc_x86_64", requires_clauses=[]),
    )
    ledger.cmd_ingest_wp([r_disp_ok])
    res4 = ledger.cmd_audit_hypotheses(dag_path)
    assert "unverified_preconditions" not in res4
    assert "cross_session_mismatches" not in res4
    by_id4 = _assert_ledger_valid(tmp_path)
    assert by_id4["src/pb.c#safe_read_bool::rte"]["assumptions"] == []


@pytest.mark.unit
def test_audit_caller_requires_unverified_entry_and_open_indirect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dag = {
        "modules": {
            "m": {
                "files": ["src/api.c"],
                "functions": ["public_api", "internal_caller", "cb_target", "open_host"],
                "candidate_entry_points": ["public_api"],
            }
        },
        "global_variables": {
            "vtable": {"init_functions": ["cb_target"]},
        },
        "functions": {
            "public_api": {
                "file": "src/api.c",
                "name": "public_api",
                "module": "m",
                "risk_tier": "high",
                "trust": {"input_role": "entry"},
                "internal_callees": [],
            },
            "internal_caller": {
                "file": "src/api.c",
                "name": "internal_caller",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": ["public_api", "cb_target"],
            },
            "cb_target": {
                "file": "src/api.c",
                "name": "cb_target",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
            },
            "open_host": {
                "file": "src/api.c",
                "name": "open_host",
                "module": "m",
                "risk_tier": "high",
                "internal_callees": [],
                "open_indirect_calls": [{"expr": "fn_ptr", "line": 42}],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    reports = [
        _write_json(
            tmp_path / "workspace/reports/wp/public_api.json",
            _wp_report("src/api.c", "public_api", requires_clauses=["\\valid(buf + (0 .. len - 1))"]),
        ),
        _write_json(
            tmp_path / "workspace/reports/wp/cb_target.json",
            _wp_report("src/api.c", "cb_target", requires_clauses=["ctx != \\null"]),
        ),
        _write_json(
            tmp_path / "workspace/reports/wp/internal_caller.json",
            _wp_report("src/api.c", "internal_caller", requires_clauses=[]),
        ),
    ]
    ledger.cmd_ingest_wp(reports)

    res = ledger.cmd_audit_hypotheses(dag_path)
    assert res["unverified_preconditions"] == 2
    by_id = _assert_ledger_valid(tmp_path)

    pub_hyps = [
        a for a in by_id["src/api.c#public_api::rte"]["assumptions"] if a["kind"] == "caller_requires_unverified"
    ]
    assert len(pub_hyps) == 1
    assert "external/entry boundary" in pub_hyps[0]["description"]
    assert pub_hyps[0]["related_units"] == []

    cb_hyps = [a for a in by_id["src/api.c#cb_target::rte"]["assumptions"] if a["kind"] == "caller_requires_unverified"]
    assert len(cb_hyps) == 1
    assert "open indirect call site" in cb_hyps[0]["description"]
    assert cb_hyps[0]["related_units"] == []


@pytest.mark.unit
def test_audit_eva_use_spec_flags_unproven_or_drifted_and_clears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dag = {
        "modules": {
            "mod_b": {"files": ["src/b.c"], "functions": ["top_b", "mid_b", "unrelated_b"]},
            "mod_a": {"files": ["src/a.c"], "functions": ["helper_a"]},
        },
        "functions": {
            "top_b": {
                "file": "src/b.c",
                "name": "top_b",
                "module": "mod_b",
                "risk_tier": "high",
                "internal_callees": ["mid_b"],
            },
            "mid_b": {
                "file": "src/b.c",
                "name": "mid_b",
                "module": "mod_b",
                "risk_tier": "high",
                "internal_callees": ["helper_a"],
            },
            "unrelated_b": {
                "file": "src/b.c",
                "name": "unrelated_b",
                "module": "mod_b",
                "risk_tier": "high",
                "internal_callees": [],
            },
            "helper_a": {
                "file": "src/a.c",
                "name": "helper_a",
                "module": "mod_a",
                "risk_tier": "high",
                "internal_callees": [],
            },
        },
    }
    dag_path = _seed_ledger(tmp_path, dag, monkeypatch)

    r_eva = _write_json(
        tmp_path / "workspace/reports/eva/mod_b.json",
        _eva_report(
            "mod_b",
            ["src/b.c"],
            ["top_b", "mid_b", "unrelated_b"],
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "1" * 64},
            use_spec=["helper_a"],
        ),
    )
    ledger.cmd_ingest_eva([r_eva])

    # 1. `helper_a` is still planned: both `top_b` (transitive) and `mid_b` (direct) are flagged; `unrelated_b` is clean.
    res1 = ledger.cmd_audit_hypotheses(dag_path)
    assert res1["eva_use_spec_conditional"] == 2
    by_id1 = _assert_ledger_valid(tmp_path)
    assert not any(a["kind"] == "callee_contract_hypothesis" for a in by_id1["src/b.c#unrelated_b::rte"]["assumptions"])
    for cid in ("src/b.c#top_b::rte", "src/b.c#mid_b::rte"):
        hyps = [a for a in by_id1[cid]["assumptions"] if a["kind"] == "callee_contract_hypothesis"]
        assert len(hyps) == 1
        assert "-eva-use-spec" in hyps[0]["description"]
        assert hyps[0]["related_units"] == ["src/a.c#helper_a::rte"]

    # 2. `helper_a` WP-proven on drifted header `2*64`: Eva callers remain flagged with Cross-session drift.
    r_helper_drift = _write_json(
        tmp_path / "workspace/reports/wp/helper_drift.json",
        _wp_report(
            "src/a.c",
            "helper_a",
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "2" * 64},
        ),
    )
    ledger.cmd_ingest_wp([r_helper_drift])
    res2 = ledger.cmd_audit_hypotheses(dag_path)
    assert res2["eva_use_spec_conditional"] == 2
    assert res2["cross_session_mismatches"] == 2
    by_id2 = _assert_ledger_valid(tmp_path)
    for cid in ("src/b.c#top_b::rte", "src/b.c#mid_b::rte"):
        hyps = [a for a in by_id2[cid]["assumptions"] if a["kind"] == "callee_contract_hypothesis"]
        assert "Cross-session drift" in hyps[0]["description"]
        assert "header 'mod_a.h' digest differs" in hyps[0]["description"]

    # 3. `mid_b` itself is later WP-proven at header `2*64` matching `helper_a`: stale Phase 2 Eva audit does not stick.
    r_mid_wp = _write_json(
        tmp_path / "workspace/reports/wp/mid_wp.json",
        _wp_report(
            "src/b.c",
            "mid_b",
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "2" * 64},
        ),
    )
    ledger.cmd_ingest_wp([r_mid_wp])
    res3 = ledger.cmd_audit_hypotheses(dag_path)
    assert res3["eva_use_spec_conditional"] == 1  # only `top_b` (still Eva-only)
    by_id3 = _assert_ledger_valid(tmp_path)
    assert not any(a["kind"] == "callee_contract_hypothesis" for a in by_id3["src/b.c#mid_b::rte"]["assumptions"])

    # 4. Re-proving `helper_a` at header `1*64` matching `top_b`'s Eva run clears `top_b`'s Eva use-spec assumption.
    r_helper_match = _write_json(
        tmp_path / "workspace/reports/wp/helper_match.json",
        _wp_report(
            "src/a.c",
            "helper_a",
            machdep="gcc_x86_64",
            header_digests={"mod_a.h": "1" * 64},
        ),
    )
    ledger.cmd_ingest_wp([r_helper_match])
    res4 = ledger.cmd_audit_hypotheses(dag_path)
    assert "eva_use_spec_conditional" not in res4
    by_id4 = _assert_ledger_valid(tmp_path)
    assert not any(a["kind"] == "callee_contract_hypothesis" for a in by_id4["src/b.c#top_b::rte"]["assumptions"])
