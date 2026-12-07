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
    build_audit_plan,
    finalize_report,
    is_allowlisted,
    load_allowlist,
    parse_checks,
    parse_eva_builtins_comparison,
    parse_eva_feasibility_output,
    parse_machdeps,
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


@pytest.mark.unit
def test_parse_eva_builtins_comparison_clean_match() -> None:
    eva_c = """void main(int __sel) {
  switch (__sel) {
  case 0: {
    (void)memcpy(dst, src, 4);
    Frama_C_show_each_reached_0(1);
    break;
  }
  case 1: {
    (void)free(ptr);
    Frama_C_show_each_reached_1(1);
    break;
  }
  default: break;
  }
}
"""
    eva_cases = [
        {"case_id": 0, "func": "memcpy", "variant": "zero_init", "has_outptr_match": False, "loc": "string.h:42"},
        {"case_id": 1, "func": "free", "variant": "zero_init", "has_outptr_match": False, "loc": "stdlib.h:90"},
    ]
    shared_out = "\n".join(
        [
            "[eva:show] eva.c:5: Frama_C_show_each_reached_0: {1}",
            "[eva:alarm] eva.c:9: Warning: function free: precondition 'freeable' got status invalid.",
        ]
    )
    findings = parse_eva_builtins_comparison(
        header="string.h",
        no_builtins_rc=0,
        no_builtins_output=shared_out,
        with_builtins_rc=0,
        with_builtins_output=shared_out,
        eva_c_text=eva_c,
        eva_cases=eva_cases,
    )
    assert findings == []


@pytest.mark.unit
def test_parse_eva_builtins_comparison_crash_and_user_error() -> None:
    eva_c = """void main(int __sel) {
  switch (__sel) {
  case 0: {
    (void)memmove(dst, src, 4);
    Frama_C_show_each_reached_0(1);
    break;
  }
  default: break;
  }
}
"""
    eva_cases = [
        {"case_id": 0, "func": "memmove", "variant": "zero_init", "has_outptr_match": False, "loc": "string.h:55"},
    ]
    no_b_out = "[eva:show] eva.c:5: Frama_C_show_each_reached_0: {1}\n"

    # 1. Crash with Fatal error banner and non-zero rc
    crash_findings = parse_eva_builtins_comparison(
        header="string.h",
        no_builtins_rc=0,
        no_builtins_output=no_b_out,
        with_builtins_rc=125,
        with_builtins_output='[kernel] Unexpected error (Invalid_argument("index out of bounds")).\n',
        eva_c_text=eva_c,
        eva_cases=eva_cases,
        machdep="gcc_x86_32",
    )
    assert len(crash_findings) == 1
    assert crash_findings[0].kind == "eva_builtin_crash"
    assert crash_findings[0].machdep == "gcc_x86_32"
    assert crash_findings[0].key == "eva_builtin_crash:string.h:string.h@gcc_x86_32"

    # 2. User Error introduced only by -eva-builtins-auto
    err_findings = parse_eva_builtins_comparison(
        header="string.h",
        no_builtins_rc=0,
        no_builtins_output=no_b_out,
        with_builtins_rc=1,
        with_builtins_output="[eva:builtins] eva.c:4: User Error: builtin Frama_C_memmove rejected signature.\n",
        eva_c_text=eva_c,
        eva_cases=eva_cases,
    )
    assert len(err_findings) == 1
    assert err_findings[0].kind == "eva_builtin_error"
    assert err_findings[0].symbol == "memmove"
    assert err_findings[0].key == "eva_builtin_error:string.h:memmove"


@pytest.mark.unit
def test_parse_eva_builtins_comparison_dead_post_call_and_invalid_assertion() -> None:
    eva_c = """void main(int __sel) {
  switch (__sel) {
  case 0: {
    (void)strlen(s);
    Frama_C_show_each_reached_0(1);
    break;
  }
  case 1: {
    (void)strchr(s, 65);
    /*@ assert 1 == 1; */
    Frama_C_show_each_reached_1(1);
    break;
  }
  default: break;
  }
}
"""
    eva_cases = [
        {"case_id": 0, "func": "strlen", "variant": "zero_init", "has_outptr_match": False, "loc": "string.h:100"},
        {"case_id": 1, "func": "strchr", "variant": "zero_init", "has_outptr_match": False, "loc": "string.h:120"},
    ]
    no_b_out = "\n".join(
        [
            "[eva:show] eva.c:5: Frama_C_show_each_reached_0: {1}",
            "[eva:show] eva.c:11: Frama_C_show_each_reached_1: {1}",
        ]
    )
    # Builtins drops case 0 post-call silently and proves assertion in case 1 Invalid (wrapped 2-line format)
    with_b_out = "\n".join(
        [
            "[eva:alarm] eva.c:10: Warning:",
            "  assertion got status invalid (stopping propagation).",
        ]
    )
    findings = parse_eva_builtins_comparison(
        header="string.h",
        no_builtins_rc=0,
        no_builtins_output=no_b_out,
        with_builtins_rc=0,
        with_builtins_output=with_b_out,
        eva_c_text=eva_c,
        eva_cases=eva_cases,
        machdep="ppc_32",
    )
    by_sym = {f.symbol: f for f in findings}
    assert set(by_sym.keys()) == {"strlen", "strchr"}
    assert by_sym["strlen"].kind == "eva_builtin_dead_post_call"
    assert by_sym["strlen"].machdep == "ppc_32"
    assert by_sym["strlen"].key == "eva_builtin_dead_post_call:string.h:strlen@ppc_32"
    assert by_sym["strchr"].kind == "eva_builtin_invalid_assertion"
    assert by_sym["strchr"].machdep == "ppc_32"


@pytest.mark.unit
def test_multi_machdep_planning_and_attribution(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_checks("static,wp,eva,builtins,eva") == ["static", "wp", "eva", "builtins"]
    with pytest.raises(ValueError, match="Unknown check"):
        parse_checks("static,bogus")

    machdeps = parse_machdeps("gcc_x86_64, gcc_x86_32, ppc_32, gcc_x86_32")
    assert machdeps == ["gcc_x86_64", "gcc_x86_32", "ppc_32"]

    plan = build_audit_plan(["string.h", "stdlib.h"], machdeps)
    assert plan == [
        ("gcc_x86_64", "string.h"),
        ("gcc_x86_64", "stdlib.h"),
        ("gcc_x86_32", "string.h"),
        ("gcc_x86_32", "stdlib.h"),
        ("ppc_32", "string.h"),
        ("ppc_32", "stdlib.h"),
    ]

    seen_calls: list[tuple[str, str]] = []
    monkeypatch.setattr(libc_audit, "_frama_c_version_local", lambda: "34.0~beta (mock)")
    monkeypatch.setattr(libc_audit, "compile_libc_probe_local", lambda _ml, tmp: tmp / "libc_probe.cmxs")

    def fake_audit(**kw: Any) -> HeaderResult:
        hdr = str(kw["header"])
        md = str(kw["machdep"])
        seen_calls.append((md, hdr))
        findings: list[LibcFinding] = []
        if md == "gcc_x86_32" and hdr == "stdlib.h":
            findings.append(
                LibcFinding(
                    "eva_builtin_dead_post_call",
                    "error",
                    hdr,
                    "calloc",
                    "stdlib.h:300",
                    "32-bit SIZE_MAX regression",
                    machdep=md,
                )
            )
        return HeaderResult(header=hdr, machdep=md, status="ok", findings=findings)

    monkeypatch.setattr(libc_audit, "audit_single_header", fake_audit)
    out_dir = tmp_path / "multi_md"
    rc = libc_audit.main(
        [
            "--mode",
            "local",
            "--headers",
            "string.h,stdlib.h",
            "--checks",
            "static,builtins",
            "--machdeps",
            "gcc_x86_64,gcc_x86_32,ppc_32",
            "--workers",
            "1",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 1
    assert seen_calls == plan

    rep_data = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert rep_data["tool"] == "share_libc_audit"
    assert rep_data["machdeps"] == ["gcc_x86_64", "gcc_x86_32", "ppc_32"]
    assert rep_data["headers_scanned"] == 6
    assert rep_data["findings"][0]["machdep"] == "gcc_x86_32"
    assert rep_data["findings"][0]["key"] == "eva_builtin_dead_post_call:stdlib.h:calloc@gcc_x86_32"

    summary = (out_dir / "summary.md").read_text(encoding="utf-8")
    assert "| Kind | Machdep | Header |" in summary
    assert "`gcc_x86_32`" in summary


@pytest.mark.unit
def test_fail_on_stale_allowlist_and_report_metadata(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allow_file = tmp_path / "allow.json"
    allow_file.write_text(
        json.dumps(
            {
                "allowlisted": [
                    "wp_post_unsat:stdio.h:pclose",
                    "wp_pre_unsat:stdlib.h:fixed_fn",
                ]
            }
        ),
        encoding="utf-8",
    )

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

    out_warn = tmp_path / "stale_warn"
    rc_warn = libc_audit.main(
        [
            "--mode",
            "local",
            "--headers",
            "stdio.h",
            "--allowlist",
            str(allow_file),
            "--out",
            str(out_warn),
        ]
    )
    assert rc_warn == 0
    rep_warn = json.loads((out_warn / "report.json").read_text(encoding="utf-8"))
    assert rep_warn["tool"] == "share_libc_audit"
    assert rep_warn["stale_allowlist"] == ["wp_pre_unsat:stdlib.h:fixed_fn"]

    out_fail = tmp_path / "stale_fail"
    rc_fail = libc_audit.main(
        [
            "--mode",
            "local",
            "--headers",
            "stdio.h",
            "--allowlist",
            str(allow_file),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_fail),
        ]
    )
    assert rc_fail == 1
    summary_fail = (out_fail / "summary.md").read_text(encoding="utf-8")
    assert "(FAIL)" in summary_fail
    assert "## Stale Allowlist Entries" in summary_fail
    assert "`wp_pre_unsat:stdlib.h:fixed_fn`" in summary_fail

    # When every allowlist entry hits, --fail-on-stale-allowlist exits 0
    exact_allow = tmp_path / "exact_allow.json"
    exact_allow.write_text(json.dumps({"allowlisted": ["wp_post_unsat:stdio.h:pclose"]}), encoding="utf-8")
    out_ok = tmp_path / "stale_ok"
    rc_ok = libc_audit.main(
        [
            "--mode",
            "local",
            "--headers",
            "stdio.h",
            "--allowlist",
            str(exact_allow),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_ok),
        ]
    )
    assert rc_ok == 0
    rep_ok = json.loads((out_ok / "report.json").read_text(encoding="utf-8"))
    assert rep_ok["stale_allowlist"] == []


@pytest.mark.unit
def test_container_delegation_and_dry_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"allowlisted": []}), encoding="utf-8")

    # Container mode --dry-run propagates --machdeps, --checks builtins, and --fail-on-stale-allowlist
    rc_c = libc_audit.main(
        [
            "--mode",
            "container",
            "--headers",
            "string.h,stdlib.h,wchar.h",
            "--checks",
            "static,wp,eva,builtins",
            "--machdeps",
            "gcc_x86_64,gcc_x86_32,ppc_32",
            "--allowlist",
            str(allow),
            "--fail-on-stale-allowlist",
            "--out",
            str(tmp_path / "dry_c"),
            "--dry-run",
        ]
    )
    assert rc_c == 0
    out_c = capsys.readouterr().out
    assert "docker run --rm --network=none" in out_c
    assert "--checks static,wp,eva,builtins" in out_c
    assert "--machdeps gcc_x86_64,gcc_x86_32,ppc_32" in out_c
    assert "--fail-on-stale-allowlist" in out_c

    # Local mode --dry-run prints planned configuration without executing Frama-C
    rc_l = libc_audit.main(
        [
            "--mode",
            "local",
            "--headers",
            "string.h",
            "--checks",
            "builtins",
            "--machdeps",
            "gcc_x86_64,ppc_32",
            "--fail-on-stale-allowlist",
            "--out",
            str(tmp_path / "dry_l"),
            "--dry-run",
        ]
    )
    assert rc_l == 0
    out_l = capsys.readouterr().out
    assert "[dry-run local]" in out_l
    assert "checks=builtins" in out_l
    assert "machdeps=gcc_x86_64,ppc_32" in out_l
    assert "fail_on_stale_allowlist=True" in out_l

    # Invalid check exits with argparse error (SystemExit 2)
    with pytest.raises(SystemExit) as exc_info:
        libc_audit.main(["--mode", "local", "--checks", "static,invalid_check", "--out", str(tmp_path / "bad")])
    assert exc_info.value.code == 2
