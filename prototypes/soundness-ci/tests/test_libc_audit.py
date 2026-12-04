"""Unit tests for Prototype 2: share/libc vacuity and contract-consistency scanner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci import libc_audit  # noqa: E402
from soundness_ci.libc_audit import (  # noqa: E402
    HeaderResult,
    LibcFinding,
    finalize_report,
    is_allowlisted,
    load_allowlist,
    parse_eva_feasibility_output,
    parse_wp_vacuity_report,
    render_summary_markdown,
    write_report_artifacts,
)


@pytest.mark.unit
def test_parse_wp_vacuity_distinguishes_pre_and_post_unsat() -> None:
    wrapper_map = {
        "__fc_audit_call_pclose": {"func": "pclose", "behavior": "default", "loc": "stdio.h:634"},
        "__fc_audit_call_impossible": {"func": "impossible", "behavior": "default", "loc": "foo.h:10"},
        "__fc_audit_call_ok": {"func": "ok_fn", "behavior": "default", "loc": "foo.h:20"},
    }
    wp_json: list[dict[str, Any]] = [
        # pclose: pre is unknown (satisfiable), post is valid (contradictory!)
        {
            "function": "__fc_audit_call_pclose",
            "property": "fc_audit_call_pclose_check_pre_unsat",
            "verdict": "unknown",
            "provers": [{"prover": "qed", "success": 0}],
        },
        {
            "function": "__fc_audit_call_pclose",
            "property": "fc_audit_call_pclose_check_post_unsat",
            "verdict": "valid",
            "provers": [{"prover": "qed", "success": 1}],
        },
        # impossible: pre itself is valid (unsatisfiable requires)
        {
            "function": "__fc_audit_call_impossible",
            "property": "fc_audit_call_impossible_check_pre_unsat",
            "verdict": "valid",
            "provers": [{"prover": "Alt-Ergo:2.4.3", "success": 1}],
        },
        {
            "function": "__fc_audit_call_impossible",
            "property": "fc_audit_call_impossible_check_post_unsat",
            "verdict": "valid",
            "provers": [{"prover": "qed", "success": 1}],
        },
        # ok_fn: both unknown
        {
            "function": "__fc_audit_call_ok",
            "property": "fc_audit_call_ok_check_pre_unsat",
            "verdict": "unknown",
            "provers": [],
        },
        {
            "function": "__fc_audit_call_ok",
            "property": "fc_audit_call_ok_check_post_unsat",
            "verdict": "unknown",
            "provers": [],
        },
    ]
    findings = parse_wp_vacuity_report(header="stdio.h", wp_json_data=wp_json, wrapper_map=wrapper_map)
    by_sym = {f.symbol: f for f in findings}
    assert set(by_sym.keys()) == {"pclose", "impossible"}
    assert by_sym["pclose"].kind == "wp_post_unsat"
    assert by_sym["pclose"].prover == "qed"
    assert by_sym["impossible"].kind == "wp_pre_unsat"
    assert by_sym["impossible"].prover == "Alt-Ergo:2.4.3"


@pytest.mark.unit
def test_parse_eva_feasibility_catches_ensures_false_dead_call_and_reentrant_outptr() -> None:
    eva_c = """void main(int __sel) {
  switch (__sel) {
  case 0: {
    (void)sigaction(1, &__a_1[0], &__a_2[0]);
    Frama_C_show_each_reached_0(1);
    break;
  }
  case 1: {
    (void)getpwnam_r("abc", &pwd[0], buf, 64, &out);
    Frama_C_show_each_reached_1(1);
    if (out == &pwd[0]) { Frama_C_show_each_outptr_match_1(1); }
    break;
  }
  case 2: {
    (void)strict_fn(1);
    Frama_C_show_each_reached_2(1);
    break;
  }
  case 3: {
    (void)dead_silent(1);
    Frama_C_show_each_reached_3(1);
    break;
  }
  default: break;
  }
}
"""
    eva_cases = [
        {
            "case_id": 0,
            "func": "sigaction",
            "variant": "nonnull_fnptr",
            "has_outptr_match": False,
            "loc": "signal.h:256",
        },
        {"case_id": 1, "func": "getpwnam_r", "variant": "zero_init", "has_outptr_match": True, "loc": "pwd.h:68"},
        {"case_id": 2, "func": "strict_fn", "variant": "zero_init", "has_outptr_match": False, "loc": "foo.h:10"},
        {"case_id": 3, "func": "dead_silent", "variant": "zero_init", "has_outptr_match": False, "loc": "foo.h:20"},
    ]
    eva_out = "\n".join(
        [
            "[eva:ensures-false] eva.c:4: Warning: function sigaction: this postcondition evaluates to false.",
            "[eva:show] eva.c:10: Frama_C_show_each_reached_1: {1}",
            "[eva:alarm] eva.c:15: Warning: function strict_fn: precondition got status invalid.",
        ]
    )
    findings = parse_eva_feasibility_output(header="mixed.h", eva_output=eva_out, eva_c_text=eva_c, eva_cases=eva_cases)
    kinds = {(f.kind, f.symbol) for f in findings}
    assert ("eva_ensures_false", "sigaction") in kinds
    assert ("eva_outptr_never_matches_buf", "getpwnam_r") in kinds
    assert ("eva_post_call_dead", "dead_silent") in kinds
    # strict_fn had an invalid precondition alarm on synthetic input -> must NOT false-positive!
    assert all(f.symbol != "strict_fn" for f in findings)


@pytest.mark.unit
def test_allowlist_matching_and_report_artifacts(tmp_path: Path) -> None:
    allow_file = tmp_path / "allow.json"
    allow_file.write_text(
        json.dumps({"allowlisted": ["wp_post_unsat:stdio.h:pclose", "eva_ensures_false:sigaction"]}),
        encoding="utf-8",
    )
    allow = load_allowlist(allow_file)

    f1 = LibcFinding("wp_post_unsat", "error", "stdio.h", "pclose", "stdio.h:634", "contradiction")
    f2 = LibcFinding("eva_ensures_false", "error", "signal.h", "sigaction", "signal.h:256", "ensures false")
    f3 = LibcFinding("wp_post_unsat", "error", "string.h", "new_bug", "string.h:10", "new contradiction")
    f4 = LibcFinding("unbounded_range_in_spec", "advisory", "stdio.h", "popen", "stdio.h:626", "range")

    assert is_allowlisted(f1, allow)
    assert is_allowlisted(f2, allow)
    assert not is_allowlisted(f3, allow)

    hr = HeaderResult(
        header="stdio.h",
        status="ok",
        functions_total=10,
        functions_specified=8,
        wp_wrappers=12,
        eva_cases=6,
        wp_status="ok",
        eva_status="ok",
        findings=[f1, f2, f3, f4],
    )
    rep = finalize_report(
        [hr],
        frama_c_version="34.0~beta",
        checks=["static", "wp", "eva"],
        wp_provers="qed,alt-ergo",
        wp_timeout_s=2,
        wall_s=1.5,
        allowlist=allow,
    )
    assert rep.unexpected_errors == 1
    assert rep.allowlisted_errors == 2
    assert rep.advisory_findings == 1

    out_dir = tmp_path / "out"
    write_report_artifacts(rep, out_dir)
    assert (out_dir / "report.json").exists()
    assert (out_dir / "findings.jsonl").exists()
    md = render_summary_markdown(rep)
    assert "FAIL" in md
    assert "new_bug" in md


@pytest.mark.unit
def test_build_docker_command_and_run_local_exit_codes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"allowlisted": ["wp_post_unsat:stdio.h:pclose"]}), encoding="utf-8")
    parser = libc_audit.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--out",
            str(tmp_path / "out"),
            "--headers",
            "stdio.h,signal.h",
            "--checks",
            "static,wp",
            "--allowlist",
            str(allow),
            "--save-harnesses",
            "--strict-advisory",
        ]
    )
    cmd = libc_audit.build_docker_command(args)
    assert cmd[:4] == ["docker", "run", "--rm", "--network=none"]
    inner = cmd[-1]
    assert "--headers stdio.h,signal.h" in inner
    assert "--checks static,wp" in inner
    assert "--allowlist /libc_allowlist.json" in inner
    assert "--save-harnesses" in inner
    assert "--strict-advisory" in inner

    # Test run_local exit codes via monkeypatch
    monkeypatch.setattr(libc_audit, "_frama_c_version_local", lambda: "34.0~beta (mock)")
    monkeypatch.setattr(libc_audit, "compile_libc_probe_local", lambda _ml, tmp: tmp / "libc_probe.cmxs")
    monkeypatch.setattr(
        libc_audit,
        "audit_single_header",
        lambda **_kw: HeaderResult(
            header="stdio.h",
            status="ok",
            findings=[LibcFinding("wp_post_unsat", "error", "stdio.h", "pclose", "stdio.h:634", "bad")],
        ),
    )
    assert libc_audit.main(["--mode", "local", "--headers", "stdio.h", "--out", str(tmp_path / "r1")]) == 1
    assert (
        libc_audit.main(
            ["--mode", "local", "--headers", "stdio.h", "--allowlist", str(allow), "--out", str(tmp_path / "r2")]
        )
        == 0
    )


@pytest.mark.unit
def test_checked_in_libc_allowlist_is_valid() -> None:
    allow_path = Path(__file__).resolve().parents[1] / "libc_allowlist.json"
    entries = load_allowlist(allow_path)
    # Fixed libc defects in the local opam queue (packages 93-97, 101-102) must stay pruned
    # so regressions fail CI immediately.
    for fixed_key in (
        "wp_post_unsat:stdlib.h:realpath",
        "wp_pre_unsat:stdlib.h:aligned_alloc",
        "wp_pre_unsat:string.h:memrchr",
        "assigns_from_fc_global_addr:stdio.h:freopen",
        "eva_spec_error:iconv.h:iconv.h:21",
        "eva_spec_error:iconv.h:iconv.h:25",
        "eva_spec_error:iconv.h:iconv.h:30",
        "missing_reads_on_axiomatic_pred:stdio.h:format_length",
        "missing_reads_on_axiomatic_pred:wchar.h:wformat_length",
    ):
        assert fixed_key not in entries
