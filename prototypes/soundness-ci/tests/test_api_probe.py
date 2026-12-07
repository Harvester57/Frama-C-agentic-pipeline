"""Unit tests for Prototype 1b (`soundness_ci.api_probe`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci import aggregate, api_probe  # noqa: E402


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    lines = [json.dumps(r) for r in rows]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")


def _sample_record(
    *,
    record_id: str = "cvalue_lattice_ival_narrow_000001",
    group: str = "cvalue_lattice",
    op: str = "ival_narrow",
    check: str = "zero_vs_neg_zero",
    status: str = "ok",
    detail: str = "ok",
    witness: str = "a={0}, b={-0.}",
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "id": record_id,
        "group": group,
        "op": op,
        "check": check,
        "status": status,
        "detail": detail,
        "witness": witness,
    }


def test_parse_and_load_probe_records_valid(tmp_path: Path) -> None:
    jsonl = tmp_path / "probe.jsonl"
    rows = [
        _sample_record(record_id="r1", status="ok"),
        _sample_record(record_id="r2", op="ival_narrow", status="violation", detail="incl_a=false"),
        _sample_record(record_id="r3", op="ival_widen", status="crash", detail="Assert_failure"),
    ]
    jsonl.write_text(
        json.dumps(rows[0]) + "\n\n" + json.dumps(rows[1]) + "\n" + json.dumps(rows[2]) + "\n",
        encoding="utf-8",
    )

    loaded = api_probe.load_probe_records(jsonl)
    assert len(loaded) == 3
    assert [r.status for r in loaded] == ["ok", "violation", "crash"]
    assert loaded[1].key == "cvalue_lattice:ival_narrow:zero_vs_neg_zero:violation"
    assert loaded[2].record_id == "r3"


def test_load_probe_records_rejects_invalid_inputs(tmp_path: Path) -> None:
    bad_status = tmp_path / "bad_status.jsonl"
    _write_jsonl(bad_status, [_sample_record(status="unknown")])
    with pytest.raises(ValueError, match="Invalid probe record status"):
        api_probe.load_probe_records(bad_status)

    missing_field = tmp_path / "missing.jsonl"
    _write_jsonl(missing_field, [{"id": "r1", "group": "g", "op": "", "check": "c", "status": "ok"}])
    with pytest.raises(ValueError, match="Missing required field"):
        api_probe.load_probe_records(missing_field)

    malformed = tmp_path / "malformed.jsonl"
    malformed.write_text("{not valid json\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed JSONL"):
        api_probe.load_probe_records(malformed)

    non_obj = tmp_path / "non_obj.jsonl"
    non_obj.write_text("[1, 2, 3]\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected JSON object"):
        api_probe.load_probe_records(non_obj)


def test_resolve_seed() -> None:
    assert api_probe.resolve_seed(None) == 42
    assert api_probe.resolve_seed("") == 42
    assert api_probe.resolve_seed("123") == 123
    auto_seed = api_probe.resolve_seed("auto")
    assert 0 <= auto_seed <= 0x7FFFFFFF


def test_allowlist_loading_and_repo_allowlist_valid(tmp_path: Path) -> None:
    assert api_probe.load_allowlist(None) == api_probe.AllowlistConfig()

    al_list = tmp_path / "list.json"
    al_list.write_text(json.dumps(["ival_narrow", "alarmset_combine"]), encoding="utf-8")
    cfg_list = api_probe.load_allowlist(al_list)
    assert cfg_list.allowlisted_ops == frozenset({"ival_narrow", "alarmset_combine"})
    assert cfg_list.allowlisted_crash_ops == frozenset()

    al_bad = tmp_path / "bad.json"
    al_bad.write_text('"not-a-dict-or-list"', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid allowlist JSON"):
        api_probe.load_allowlist(al_bad)

    repo_allowlist = api_probe.PROTOTYPE_ROOT / "api_probe_allowlist.json"
    assert repo_allowlist.is_file()
    raw = json.loads(repo_allowlist.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1
    cfg = api_probe.load_allowlist(repo_allowlist)
    assert "ival_narrow" in cfg.allowlisted_ops
    assert "ival_widen" in cfg.allowlisted_crash_ops
    assert "v_offsetmap_paste_slice" in cfg.allowlisted_ops
    assert "v_offsetmap_paste_slice" in cfg.allowlisted_crash_ops


def test_allowlist_matching_distinguishes_violation_vs_crash() -> None:
    records = [
        api_probe.parse_probe_record(_sample_record(record_id="v1", op="ival_narrow", status="violation")),
        api_probe.parse_probe_record(_sample_record(record_id="c1", op="ival_narrow", status="crash")),
        api_probe.parse_probe_record(_sample_record(record_id="c2", op="ival_widen", status="crash")),
        api_probe.parse_probe_record(_sample_record(record_id="v2", op="ival_widen", status="violation")),
        api_probe.parse_probe_record(
            _sample_record(record_id="v3", op="lmap_add_binding", check="two_bases", status="violation")
        ),
    ]
    allowlist = api_probe.AllowlistConfig(
        allowlisted_ops=frozenset({"ival_narrow", "lmap_add_binding:two_bases"}),
        allowlisted_crash_ops=frozenset({"ival_widen"}),
    )

    report, all_non_ok = api_probe.evaluate_records(
        records,
        allowlist=allowlist,
        frama_c_version="34.0~beta",
        profile="quick",
        groups_requested="all",
        seed=42,
        probe_ml="domain_api_probe.ml",
        compute_stale=True,
    )

    assert len(all_non_ok) == 5
    by_id = {r.record_id: r for r in all_non_ok}
    # allowlisted_ops suppresses violation on ival_narrow, NOT crash on ival_narrow.
    assert by_id["v1"].allowlisted is True
    assert by_id["c1"].allowlisted is False
    # allowlisted_crash_ops suppresses crash on ival_widen, NOT violation on ival_widen.
    assert by_id["c2"].allowlisted is True
    assert by_id["v2"].allowlisted is False
    # op:check specific allowlist entry works.
    assert by_id["v3"].allowlisted is True

    assert report.totals.allowlisted_violations == 2
    assert report.totals.allowlisted_crashes == 1
    assert report.totals.unexpected_violations == 1
    assert report.totals.unexpected_crashes == 1
    assert report.totals.unexpected == 2
    assert report.stale_allowlist == []
    assert api_probe.compute_exit_code(report, fail_on_stale_allowlist=True) == 1


def test_stale_allowlist_detection_and_exit_codes() -> None:
    records = [
        api_probe.parse_probe_record(
            _sample_record(record_id="ok1", group="cvalue_lattice", op="ival_narrow", status="ok")
        ),
        api_probe.parse_probe_record(
            _sample_record(record_id="hit1", group="cvalue_lattice", op="cvalue_assume_pointer", status="violation")
        ),
    ]
    allowlist = api_probe.AllowlistConfig(
        allowlisted_ops=frozenset({"ival_narrow", "cvalue_assume_pointer", "lmap_merge_into_top"}),
        allowlisted_crash_ops=frozenset({"ival_widen"}),
    )

    # Full group deterministic run flags all 3 unhit entries.
    report_all, _ = api_probe.evaluate_records(
        records,
        allowlist=allowlist,
        frama_c_version="34.0~beta",
        profile="quick",
        groups_requested="all",
        seed=42,
        probe_ml="domain_api_probe.ml",
        compute_stale=True,
    )
    assert report_all.totals.unexpected == 0
    assert report_all.stale_allowlist == ["ival_narrow", "lmap_merge_into_top", "crash:ival_widen"]
    assert api_probe.compute_exit_code(report_all, fail_on_stale_allowlist=False) == 0
    assert api_probe.compute_exit_code(report_all, fail_on_stale_allowlist=True) == 1

    # Subset --groups only checks stale entries for ops that executed.
    report_subset, _ = api_probe.evaluate_records(
        records,
        allowlist=allowlist,
        frama_c_version="34.0~beta",
        profile="quick",
        groups_requested="cvalue_lattice",
        seed=42,
        probe_ml="domain_api_probe.ml",
        compute_stale=True,
    )
    assert report_subset.stale_allowlist == ["ival_narrow"]

    # Non-deterministic fuzz profile does not report or fail on stale allowlist.
    report_fuzz, _ = api_probe.evaluate_records(
        records,
        allowlist=allowlist,
        frama_c_version="34.0~beta",
        profile="fuzz",
        groups_requested="all",
        seed=99,
        probe_ml="domain_api_probe.ml",
        compute_stale=True,
    )
    assert report_fuzz.stale_allowlist == []
    assert api_probe.compute_exit_code(report_fuzz, fail_on_stale_allowlist=True) == 0


def test_main_local_input_jsonl_artifacts_and_aggregate_compat(tmp_path: Path) -> None:
    jsonl = tmp_path / "probe.jsonl"
    _write_jsonl(
        jsonl,
        [
            _sample_record(record_id="ok1", group="cvalue_lattice", op="ival_narrow", check="int_ok", status="ok"),
            _sample_record(
                record_id="v1",
                group="cvalue_lattice",
                op="ival_narrow",
                check="zero_vs_neg_zero",
                status="violation",
                detail="narrow={-0.} incl_a=false",
                witness="a={0}, b={-0.}",
            ),
            _sample_record(
                record_id="c1",
                group="eva_domains_api",
                op="offsm_bnot_float",
                check="float32_1_5",
                status="crash",
                detail="Assert_failure",
                witness="float32_1_5",
            ),
        ],
    )
    allow_file = tmp_path / "allow.json"
    allow_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "allowlisted_ops": ["ival_narrow"],
                "allowlisted_crash_ops": ["offsm_bnot_float"],
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"

    rc = api_probe.main(
        [
            "--mode",
            "local",
            "--input-jsonl",
            str(jsonl),
            "--allowlist",
            str(allow_file),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0

    report_path = out_dir / "report.json"
    summary_path = out_dir / "summary.md"
    findings_path = out_dir / "findings.jsonl"
    assert report_path.is_file()
    assert summary_path.is_file()
    assert findings_path.is_file()

    report_data = json.loads(report_path.read_text(encoding="utf-8"))
    assert report_data["tool"] == "domain_api_probe"
    assert report_data["schema_version"] == 1
    assert report_data["stale_allowlist"] == []
    assert report_data["totals"]["total"] == 3
    assert report_data["totals"]["ok"] == 1
    assert report_data["totals"]["allowlisted"] == 2
    assert report_data["totals"]["unexpected"] == 0

    finding_lines = [
        json.loads(line) for line in findings_path.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    assert len(finding_lines) == 2
    assert all(f["allowlisted"] is True for f in finding_lines)

    summary_bytes = summary_path.read_bytes()
    assert b"\r\n" not in summary_bytes
    summary_text = summary_bytes.decode("utf-8")
    assert "(PASS)" in summary_text
    assert "`cvalue_lattice`" in summary_text
    assert "`eva_domains_api`" in summary_text

    # Verify aggregate.py detects and normalizes our report schema accurately.
    assert aggregate.detect_tool(report_data) == "domain_api_probe"
    agg_out = tmp_path / "agg"
    agg_rc = aggregate.main(["--inputs", str(out_dir), "--out", str(agg_out)])
    assert agg_rc == 0
    agg_data = json.loads((agg_out / "aggregate_report.json").read_text(encoding="utf-8"))
    assert agg_data["totals"]["checks"] == 3
    assert agg_data["totals"]["passed"] == 1
    assert agg_data["totals"]["unexpected_findings"] == 0
    assert agg_data["totals"]["allowlisted_findings"] == 2


def test_main_exit_code_1_on_unexpected_finding(tmp_path: Path) -> None:
    jsonl = tmp_path / "probe.jsonl"
    _write_jsonl(
        jsonl,
        [_sample_record(record_id="v1", op="lmap_merge_into_top", status="violation", detail="got empty_map")],
    )
    out_dir = tmp_path / "out_fail"

    rc = api_probe.main(["--mode", "local", "--input-jsonl", str(jsonl), "--out", str(out_dir)])
    assert rc == 1
    summary_text = (out_dir / "summary.md").read_text(encoding="utf-8")
    assert "(FAIL)" in summary_text
    assert "`lmap_merge_into_top`" in summary_text


def test_main_exit_code_2_on_compile_or_harness_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    out_dir = tmp_path / "out_err"

    # Case 1: compile failure
    monkeypatch.setattr(api_probe, "_frama_c_version_local", lambda: "34.0~beta")

    def _boom(_probe_ml: Path, _build_dir: Path) -> tuple[Path, float]:
        raise RuntimeError("ocamlopt syntax error")

    monkeypatch.setattr(api_probe, "compile_ocaml_probe_local", _boom)

    rc = api_probe.main(["--mode", "local", "--out", str(out_dir)])
    assert rc == 2
    report_data = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert report_data["totals"]["error"] == 1
    assert "ocamlopt syntax error" in report_data["error_message"]
    assert "(FAIL)" in (out_dir / "summary.md").read_text(encoding="utf-8")

    # Case 2: malformed JSONL input
    bad_jsonl = tmp_path / "bad.jsonl"
    bad_jsonl.write_text("not json\n", encoding="utf-8")
    out_dir2 = tmp_path / "out_err2"
    rc2 = api_probe.main(["--mode", "local", "--input-jsonl", str(bad_jsonl), "--out", str(out_dir2)])
    assert rc2 == 2

    # Case 3: missing allowlist file
    ok_jsonl = tmp_path / "ok.jsonl"
    _write_jsonl(ok_jsonl, [_sample_record(status="ok")])
    out_dir3 = tmp_path / "out_err3"
    rc3 = api_probe.main(
        [
            "--mode",
            "local",
            "--input-jsonl",
            str(ok_jsonl),
            "--allowlist",
            str(tmp_path / "does_not_exist.json"),
            "--out",
            str(out_dir3),
        ]
    )
    assert rc3 == 2


def test_dry_run_container_and_local(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    out_dir = tmp_path / "out_dry"
    allow_file = tmp_path / "allow.json"
    allow_file.write_text('{"schema_version": 1, "allowlisted_ops": []}', encoding="utf-8")

    rc_c = api_probe.main(
        [
            "--mode",
            "container",
            "--image",
            "framac-analysis:latest",
            "--profile",
            "full",
            "--groups",
            "cvalue_lattice,eva_domains_api",
            "--seed",
            "auto",
            "--allowlist",
            str(allow_file),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_dir),
            "--dry-run",
        ]
    )
    assert rc_c == 0
    captured = capsys.readouterr().out
    assert "docker run --rm --network=none" in captured
    assert "soundness_ci.api_probe" in captured
    assert "--profile full" in captured
    assert "--groups cvalue_lattice,eva_domains_api" in captured
    assert "--seed auto" in captured
    assert "--allowlist /allowlist.json" in captured
    assert "--fail-on-stale-allowlist" in captured
    assert "/soundness-ci/ocaml/domain_api_probe.ml" in captured

    rc_l = api_probe.main(
        [
            "--mode",
            "local",
            "--profile",
            "quick",
            "--groups",
            "all",
            "--seed",
            "42",
            "--out",
            str(out_dir),
            "--dry-run",
        ]
    )
    assert rc_l == 0
    captured_l = capsys.readouterr().out
    assert "[dry-run local]" in captured_l
    assert "profile=quick" in captured_l


def test_summary_renders_stale_allowlist_section() -> None:
    report = api_probe.ApiProbeReport(
        frama_c_version="34.0~beta",
        profile="quick",
        groups_requested="all",
        seed=42,
        probe_ml="domain_api_probe.ml",
        totals=api_probe.BucketStats(total=10, ok=10),
        stale_allowlist=["ival_narrow", "crash:ival_widen"],
    )
    md_pass = api_probe.render_summary_markdown(report, fail_on_stale_allowlist=False)
    assert "(PASS)" in md_pass
    assert "## Stale Allowlist Entries (2)" in md_pass
    assert "- `ival_narrow`" in md_pass
    assert "- `crash:ival_widen`" in md_pass

    md_fail = api_probe.render_summary_markdown(report, fail_on_stale_allowlist=True)
    assert "(FAIL)" in md_fail
