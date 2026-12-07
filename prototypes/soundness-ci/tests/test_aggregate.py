"""Unit tests for the cross-tool / cross-shard Soundness CI report aggregator."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci import aggregate  # noqa: E402


def _write_json(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return path


@pytest.mark.unit
def test_aggregate_all_five_tools_and_deduplicate_shards(tmp_path: Path) -> None:
    root = tmp_path / "artifacts"

    # 1. transfer_function_smt (2 shards hitting the same bug)
    _write_json(
        root / "soundness-smt-shard-1" / "report.json",
        {
            "tool": "transfer_function_smt",
            "schema_version": 1,
            "frama_c_version": "34.0~beta",
            "solver": "z3",
            "wall_s": 12.5,
            "totals": {
                "total": 1000,
                "sound": 995,
                "trivial_sound": 100,
                "unsound": 2,
                "unsound_allowlisted": 1,
                "unknown": 1,
                "timeout": 1,
                "error": 0,
            },
            "by_op": {
                "ival_add": {"unsound": 2, "unsound_allowlisted": 0},
                "fval_cast": {"unsound": 0, "unsound_allowlisted": 1},
            },
            "counterexamples": [
                {
                    "id": "s1_ival_add_1",
                    "domain": "ival_arith",
                    "op": "ival_add",
                    "logic": "QF_NIA",
                    "pretty": "ival_add([0..1], [0..1])",
                    "witness": "((x 1) (y 1))",
                    "smt2_path": "counterexamples/s1_ival_add_1.smt2",
                    "allowlisted": False,
                },
                {
                    "id": "s1_fval_cast_1",
                    "domain": "fval_cast",
                    "op": "fval_cast",
                    "logic": "QF_FP",
                    "pretty": "fval_cast(...)",
                    "allowlisted": True,
                },
            ],
            "stale_allowlist": ["old_fixed_op"],
        },
    )
    _write_json(
        root / "soundness-smt-shard-2" / "report.json",
        {
            "tool": "transfer_function_smt",
            "schema_version": 1,
            "frama_c_version": "34.0~beta",
            "solver": "z3",
            "wall_s": 15.0,
            "totals": {
                "total": 1500,
                "sound": 1496,
                "trivial_sound": 50,
                "unsound": 3,
                "unsound_allowlisted": 0,
                "unknown": 0,
                "timeout": 1,
                "error": 0,
            },
            "by_op": {"ival_add": {"unsound": 3, "unsound_allowlisted": 0}},
            "counterexamples": [
                {
                    "id": "s2_ival_add_9",
                    "domain": "ival_arith",
                    "op": "ival_add",
                    "logic": "QF_NIA",
                    "pretty": "ival_add([2..3], [4..5])",
                    "allowlisted": False,
                }
            ],
            "stale_allowlist": [],
        },
    )

    # 2. domain_api_probe
    _write_json(
        root / "soundness-api-probe" / "report.json",
        {
            "tool": "domain_api_probe",
            "frama_c_version": "34.0~beta",
            "wall_s": 3.2,
            "totals": {
                "total": 250,
                "ok": 247,
                "unexpected_violations": 1,
                "unexpected_crashes": 0,
                "allowlisted": 2,
                "timeout": 0,
                "error": 0,
            },
            "findings": [
                {
                    "id": "api_1",
                    "group": "cvalue_lattice",
                    "op": "Ival.narrow",
                    "check": "narrow_inclusion",
                    "status": "violation",
                    "detail": "narrow({0}, {-0.0}) violated inclusion",
                    "allowlisted": False,
                },
                {
                    "id": "api_2",
                    "group": "offsetmap_model",
                    "op": "V_Offsetmap.paste_slice",
                    "check": "bottom_offset",
                    "status": "crash",
                    "detail": "Assert_failure",
                    "allowlisted": True,
                },
            ],
            "stale_allowlist": ["offsetmap_model:old_op"],
        },
    )

    # 3. share_libc_audit
    _write_json(
        root / "soundness-libc-audit" / "report.json",
        {
            "tool": "share_libc_audit",
            "frama_c_version": "34.0~beta",
            "wall_s": 21.4,
            "headers_scanned": 40,
            "headers_ok": 39,
            "headers_skipped": 1,
            "headers_error": 0,
            "wp_wrappers_total": 120,
            "eva_cases_total": 80,
            "unexpected_errors": 1,
            "allowlisted_errors": 1,
            "advisory_findings": 5,
            "headers": [
                {"header": "string.h", "wp_status": "ok", "eva_status": "timeout"},
                {"header": "stdlib.h", "wp_status": "ok", "eva_status": "ok"},
            ],
            "findings": [
                {
                    "kind": "eva_builtin_dead_post_call",
                    "severity": "error",
                    "header": "string.h",
                    "symbol": "memchr",
                    "machdep": "gcc_x86_32",
                    "loc": "FRAMAC_SHARE/libc/string.h:42",
                    "detail": "builtin marked reachable post-call dead",
                    "allowlisted": False,
                },
                {
                    "kind": "wp_post_unsat",
                    "severity": "error",
                    "header": "stdlib.h",
                    "symbol": "strtol",
                    "loc": "FRAMAC_SHARE/libc/stdlib.h:10",
                    "detail": "known allowlisted vacuity",
                    "allowlisted": True,
                },
                {
                    "kind": "unbounded_range_in_spec",
                    "severity": "advisory",
                    "header": "string.h",
                    "symbol": "strlen",
                    "loc": "FRAMAC_SHARE/libc/string.h:15",
                    "detail": "advisory",
                    "allowlisted": False,
                },
            ],
            "stale_allowlist": ["wp_pre_unsat:math.h:sin"],
        },
    )

    # 4. diff_fuzz (2 shards hitting the same family/submode disagreement)
    for shard_idx in (1, 2):
        _write_json(
            root / f"soundness-diff-shard-{shard_idx}" / "report.json",
            {
                "tool": "diff_fuzz",
                "frama_c_version": "34.0~beta",
                "wall_s": 30.0,
                "cases_generated": 100,
                "cases_checked": 90,
                "unexpected_disagreements": 1,
                "allowlisted_disagreements": 0,
                "oracle_errors": 0,
                "by_oracle": {
                    "eva": {"checked": 90, "ok": 88, "disagreement": 1, "timeout": 1, "error": 0},
                    "wp": {"checked": 50, "ok": 48, "disagreement": 0, "timeout": 2, "error": 0},
                },
                "findings": [
                    {
                        "case_id": f"gen_d_s{shard_idx}_001",
                        "generator": "gen_d",
                        "family": "oct_self_update",
                        "oracle": "eva",
                        "submode": "octagon",
                        "kind": "wrong_verdict",
                        "detail": "Eva octagon proved false assertion valid",
                        "allowlisted": False,
                        "reproducer_path": f"reproducers/gen_d_s{shard_idx}_001.c",
                    }
                ],
                "stale_allowlist": ["eva:old_bug:*"] if shard_idx == 1 else [],
            },
        )

    # 5. repro_gate
    _write_json(
        root / "soundness-repro-gate" / "report.json",
        {
            "tool": "repro_gate",
            "frama_c_version": "34.0~beta",
            "scope": "all",
            "wall_s": 8.0,
            "totals": {
                "total": 4,
                "passed": 1,
                "regressed": 1,
                "sentinel_still_repro": 1,
                "sentinel_fixed_upstream": 1,
                "timeout": 0,
                "error": 0,
            },
            "cases": [
                {"package_id": "89", "script": "89-ival-bwd.sh", "status": "passed", "detail": "ok"},
                {
                    "package_id": "91",
                    "script": "91-fval-bwd.sh",
                    "status": "regressed",
                    "detail": "patch 91 regressed",
                },
                {
                    "package_id": "140",
                    "script": "140-open.sh",
                    "status": "sentinel_still_repro",
                    "detail": "still reproduces",
                },
                {
                    "package_id": "145",
                    "script": "145-fixed.sh",
                    "status": "sentinel_fixed_upstream",
                    "detail": "fixed upstream",
                },
            ],
            "stale_allowlist": [],
        },
    )

    out_dir = tmp_path / "agg_out"
    rc = aggregate.main(["--inputs", str(root), "--out", str(out_dir), "--title", "Nightly Soundness Summary"])
    assert rc == 0

    agg_json = out_dir / "aggregate_report.json"
    summary_md = out_dir / "summary.md"
    assert agg_json.exists()
    assert summary_md.exists()
    assert b"\r\n" not in agg_json.read_bytes()
    assert b"\r\n" not in summary_md.read_bytes()

    data = json.loads(agg_json.read_text(encoding="utf-8"))
    assert data["verdict"] == "FAIL"
    assert data["totals"]["reports_found"] == 7
    assert data["totals"]["tools_present"] == [
        "repro_gate",
        "domain_api_probe",
        "transfer_function_smt",
        "share_libc_audit",
        "diff_fuzz",
    ]
    # Checks: 1000+1500 (smt) + 250 (api) + (40+120+80) (libc) + 90+90 (diff) + 4 (repro) = 3174
    assert data["totals"]["checks"] == 3174
    # Unexpected: (2+3) + 1 + 1 + (1+1) + 1 = 10
    assert data["totals"]["unexpected_findings"] == 10
    # Allowlisted: 1 + 2 + 1 + 0 + 1 = 5
    assert data["totals"]["allowlisted_findings"] == 5
    # Timeouts: (1+1) + 0 + 1 + (3+3) + 0 = 9
    assert data["totals"]["timeouts"] == 9
    # Stale allowlist: 1 (smt) + 1 (api) + 1 (libc) + 1 (diff) = 4
    assert data["totals"]["stale_allowlist"] == 4
    assert data["totals"]["sentinel_fixed_upstream"] == 1

    # Deduplication across shards:
    # - transfer_function_smt ival_add merged across shard-1 (2) + shard-2 (3) -> occurrences=5, 2 shards
    smt_findings = [f for f in data["findings"] if f["tool"] == "transfer_function_smt" and not f["allowlisted"]]
    assert len(smt_findings) == 1
    assert smt_findings[0]["occurrences"] == 5
    assert smt_findings[0]["shards"] == ["soundness-smt-shard-1", "soundness-smt-shard-2"]

    # - diff_fuzz oct_self_update merged across shard-1 + shard-2 -> occurrences=2, 2 shards
    diff_findings = [f for f in data["findings"] if f["tool"] == "diff_fuzz" and not f["allowlisted"]]
    assert len(diff_findings) == 1
    assert diff_findings[0]["occurrences"] == 2
    assert diff_findings[0]["shards"] == ["soundness-diff-shard-1", "soundness-diff-shard-2"]

    md_text = summary_md.read_text(encoding="utf-8")
    assert "# Nightly Soundness Summary (FAIL)" in md_text
    assert "## Summary by Tool" in md_text
    assert "## Deduplicated Unexpected Findings" in md_text
    assert "## Upstream Sentinels Fixed" in md_text
    assert "## Stale Allowlist Entries (0 Hits)" in md_text
    assert "145-fixed.sh" in md_text


@pytest.mark.unit
def test_aggregate_legacy_detection_malformed_and_empty_inputs(tmp_path: Path) -> None:
    d1 = tmp_path / "dir_a"
    d2 = tmp_path / "dir_b"
    missing = tmp_path / "does_not_exist"

    # Legacy transfer_function_smt report without "tool" field
    _write_json(
        d1 / "legacy_smt" / "report.json",
        {
            "schema_version": 1,
            "solver": "z3",
            "wall_s": 2.0,
            "totals": {"total": 50, "sound": 50, "unsound": 0, "unsound_allowlisted": 0, "timeout": 0, "error": 0},
            "counterexamples": [],
        },
    )
    # Malformed report.json should be recorded in skipped_files without crashing
    (d2 / "bad_shard").mkdir(parents=True, exist_ok=True)
    (d2 / "bad_shard" / "report.json").write_text("{not valid json", encoding="utf-8")
    # Unrecognized JSON object should also be recorded in skipped_files
    _write_json(d2 / "unknown_tool" / "report.json", {"foo": "bar"})

    out_dir = tmp_path / "out"
    rc = aggregate.main(["--inputs", str(d1), str(d2), str(missing), "--out", str(out_dir)])
    assert rc == 0

    data = json.loads((out_dir / "aggregate_report.json").read_text(encoding="utf-8"))
    assert data["verdict"] == "PASS"
    assert data["totals"]["reports_found"] == 1
    assert data["totals"]["tools_present"] == ["transfer_function_smt"]
    assert len(data["skipped_files"]) == 2
    assert "Skipped / Malformed Report Files" in (out_dir / "summary.md").read_text(encoding="utf-8")

    # Completely empty input dir exits 0 cleanly
    empty_in = tmp_path / "empty_in"
    empty_in.mkdir()
    empty_out = tmp_path / "empty_out"
    rc_empty = aggregate.main(["--inputs", str(empty_in), "--out", str(empty_out)])
    assert rc_empty == 0
    empty_data = json.loads((empty_out / "aggregate_report.json").read_text(encoding="utf-8"))
    assert empty_data["verdict"] == "PASS"
    assert empty_data["totals"]["reports_found"] == 0
    assert "No `report.json` artifacts" in (empty_out / "summary.md").read_text(encoding="utf-8")


@pytest.mark.unit
def test_aggregate_repro_gate_applied_vs_sentinel_semantics(tmp_path: Path) -> None:
    # 1. Sentinel-only error and timeout on --scope all must remain PASS and allowlisted=True.
    sentinel_dir = tmp_path / "sentinel_only"
    _write_json(
        sentinel_dir / "soundness-repro-gate" / "report.json",
        {
            "tool": "repro_gate",
            "scope": "all",
            "wall_s": 5.0,
            "totals": {
                "total": 3,
                "applied_total": 1,
                "sentinel_total": 2,
                "passed": 1,
                "regressed": 0,
                "sentinel_still_repro": 0,
                "sentinel_fixed_upstream": 0,
                "skipped": 0,
                "timeout": 1,
                "error": 1,
                "applied_timeout": 0,
                "applied_error": 0,
                "sentinel_timeout": 1,
                "sentinel_error": 1,
            },
            "cases": [
                {"pkg_id": "89", "scope": "applied", "status": "passed", "script": "89.sh"},
                {"pkg_id": "140", "scope": "sentinel", "status": "timeout", "script": "140.sh"},
                {"pkg_id": "141", "scope": "sentinel", "status": "error", "script": "141.sh"},
            ],
        },
    )
    rep_sentinel = aggregate.aggregate_reports([sentinel_dir]).to_dict()
    assert rep_sentinel["verdict"] == "PASS"
    assert rep_sentinel["by_tool"]["repro_gate"]["status"] == "PASS"
    assert rep_sentinel["totals"]["unexpected_findings"] == 0
    assert rep_sentinel["totals"]["errors"] == 0
    assert rep_sentinel["totals"]["allowlisted_findings"] == 2
    assert rep_sentinel["totals"]["timeouts"] == 1
    assert all(f["allowlisted"] for f in rep_sentinel["findings"])
    assert {f["kind"] for f in rep_sentinel["findings"]} == {"sentinel_timeout", "sentinel_error"}

    # 2. Applied timeout with regressed == 0 must FAIL and emit allowlisted=False.
    applied_to_dir = tmp_path / "applied_timeout"
    _write_json(
        applied_to_dir / "soundness-repro-gate" / "report.json",
        {
            "tool": "repro_gate",
            "scope": "applied",
            "wall_s": 60.0,
            "totals": {
                "total": 2,
                "applied_total": 2,
                "sentinel_total": 0,
                "passed": 1,
                "regressed": 0,
                "sentinel_still_repro": 0,
                "sentinel_fixed_upstream": 0,
                "skipped": 0,
                "timeout": 1,
                "error": 0,
                "applied_timeout": 1,
                "applied_error": 0,
                "sentinel_timeout": 0,
                "sentinel_error": 0,
            },
            "cases": [
                {"pkg_id": "89", "scope": "applied", "status": "passed", "script": "89.sh"},
                {"pkg_id": "91", "scope": "applied", "status": "timeout", "script": "91.sh"},
            ],
        },
    )
    rep_applied_to = aggregate.aggregate_reports([applied_to_dir]).to_dict()
    assert rep_applied_to["verdict"] == "FAIL"
    assert rep_applied_to["by_tool"]["repro_gate"]["status"] == "FAIL"
    assert rep_applied_to["totals"]["unexpected_findings"] == 1
    assert rep_applied_to["totals"]["errors"] == 0
    assert len(rep_applied_to["findings"]) == 1
    assert rep_applied_to["findings"][0]["allowlisted"] is False
    assert rep_applied_to["findings"][0]["kind"] == "timeout"
