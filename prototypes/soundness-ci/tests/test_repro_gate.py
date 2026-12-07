"""Unit tests for Prototype 4: upstream reproducer & patch-queue regression gate."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

_TEST_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_TEST_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_TEST_SRC_DIR))

from soundness_ci import repro_gate  # noqa: E402
from soundness_ci.repro_gate import (  # noqa: E402
    CaseResult,
    GateTotals,
    ManifestData,
    PatchEntry,
    ReproCase,
    build_docker_command,
    canonical_pkg_id,
    classify_verdict,
    compute_exit_code,
    discover_reproducers,
    extract_result_line,
    finalize_report,
    is_self_judging_script,
    load_manifest,
    main,
    parse_only_filter,
    pkg_sort_key,
    plan_cases,
    render_summary_markdown,
    run_single_case,
    trim_output_tail,
    write_report_artifacts,
)


def _write_lf(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    return path


def _make_sample_fixture(tmp_path: Path) -> tuple[Path, Path]:
    manifest_path = tmp_path / "patches-manifest.json"
    manifest_obj = {
        "schema_version": 1,
        "frama_c_version": "34.0~beta",
        "metacsl_version": "0.12~beta",
        "digest": "deadbeef",
        "frama_c": [
            {
                "filename": "04-eacsl-unbounded-range.patch",
                "issue": "pub/frama-c#2798",
                "mr": "pub/frama-c!29",
                "summary": "e-acsl: unbounded range",
                "files": ["plugins/e-acsl/src/a.ml"],
            },
            {
                "filename": "04b-libc-getsockopt.patch",
                "issue": "pub/frama-c#2799",
                "mr": "pub/frama-c!30",
                "summary": "libc: getsockopt range",
                "files": ["share/libc/sys/socket.h"],
            },
            {
                "filename": "89-kernel-ival-backward-mult.patch",
                "issue": "pub/frama-c#2832",
                "mr": "pub/frama-c!60",
                "summary": "kernel: ival backward mult",
                "files": ["src/kernel/services/abstract_interp/ival.ml"],
            },
            {
                "filename": "99-no-repro-script.patch",
                "issue": "unfiled-99",
                "mr": None,
                "summary": "patch without repro script",
                "files": ["src/foo.ml"],
            },
        ],
        "metacsl": [
            {
                "filename": "45-metacsl-result-in-postcond.patch",
                "issue": "unfiled-45",
                "mr": None,
                "summary": "metacsl: result in postcond",
                "files": ["meta_parse.ml"],
            }
        ],
    }
    _write_lf(manifest_path, json.dumps(manifest_obj, indent=2) + "\n")

    repro_dir = tmp_path / "repro"
    repro_dir.mkdir()
    _write_lf(repro_dir / "README.md", "# Reproducers\n")

    # 04: non-self-judging legacy diagnostic script + companion
    _write_lf(
        repro_dir / "04-eacsl-unbounded-range.sh",
        '#!/bin/sh\n# comment mentioning RESULT: fixed\ncd "$T" || exit 1\necho "run: exit $status"\n',
    )
    _write_lf(repro_dir / "04-eacsl-unbounded-range.c", "int main(void) { return 0; }\n")
    _write_lf(repro_dir / "04-eacsl-unbounded-range-extra.c", "int helper(void) { return 1; }\n")

    # 04b: self-judging alphanumeric ID script + companion (must not mix with 04-*)
    _write_lf(
        repro_dir / "04b-libc-getsockopt.sh",
        '#!/bin/sh\nif true; then echo "RESULT: fixed"; exit 0; else echo "RESULT: bug present"; exit 1; fi\n',
    )
    _write_lf(repro_dir / "04b-libc-getsockopt.c", "int f(void) { return 0; }\n")

    # 45: metacsl applied self-judging script
    _write_lf(
        repro_dir / "45-metacsl-result-in-postcond.sh",
        '#!/bin/sh\necho "RESULT: fixed"\nexit 0\n',
    )
    _write_lf(repro_dir / "45-metacsl-result-in-postcond.c", "int g(void) { return 0; }\n")

    # 89: applied self-judging script
    _write_lf(
        repro_dir / "89-kernel-ival-backward-mult.sh",
        '#!/bin/sh\necho "RESULT: fixed"\nexit 0\n',
    )
    _write_lf(repro_dir / "89-kernel-ival-backward-mult.ml", "let () = ()\n")

    # 105: sentinel self-judging script using exit "$failed"
    _write_lf(
        repro_dir / "105-eacsl-old-term.sh",
        '#!/bin/sh\nfailed=3\nexit "$failed"\n',
    )
    _write_lf(repro_dir / "105-eacsl-old-term.c", "int h(void) { return 0; }\n")

    # 106: sentinel self-judging script with RESULT
    _write_lf(
        repro_dir / "106-kernel-offsetmap-crash.sh",
        '#!/bin/sh\necho "RESULT: bug present"\nexit 1\n',
    )
    _write_lf(repro_dir / "106-kernel-offsetmap-crash.ml", "let () = ()\n")

    # 09: sentinel non-self-judging script
    _write_lf(
        repro_dir / "09-eacsl-assert-print-data.sh",
        '#!/bin/sh\necho "table output only"\n',
    )
    _write_lf(repro_dir / "09-eacsl-assert-print-data.c", "int main(void) { return 0; }\n")

    return manifest_path, repro_dir


@pytest.mark.unit
def test_canonical_pkg_id_and_natural_sort() -> None:
    assert canonical_pkg_id("1") == "01"
    assert canonical_pkg_id("01") == "01"
    assert canonical_pkg_id("4b") == "04b"
    assert canonical_pkg_id("04B") == "04b"
    assert canonical_pkg_id("89") == "89"
    assert canonical_pkg_id("101") == "101"

    ids = ["101", "12", "04b", "04", "01", "89"]
    assert sorted(ids, key=pkg_sort_key) == ["01", "04", "04b", "12", "89", "101"]

    with pytest.raises(ValueError, match="Invalid package ID"):
        canonical_pkg_id("abc")


@pytest.mark.unit
def test_parse_only_filter() -> None:
    assert parse_only_filter(None) is None
    assert parse_only_filter("   ") is None
    assert parse_only_filter("98, 4b, 89, 04B, 91") == ("04b", "89", "91", "98")
    with pytest.raises(ValueError):
        parse_only_filter("89,not-a-pkg")


@pytest.mark.unit
def test_is_self_judging_script_distinguishes_verdict_and_table_scripts() -> None:
    assert is_self_judging_script('#!/bin/sh\necho "RESULT: fixed"\nexit 0\n')
    assert is_self_judging_script('#!/bin/sh\nif [ "$bad" = 0 ]; then exit 0; else exit 1; fi\n')
    assert is_self_judging_script('#!/bin/sh\nfailed=2\nexit "$failed"\n')
    # Comments and `cd ... || exit 1` / `echo "exit $status"` are NOT self-judging verdicts.
    assert not is_self_judging_script(
        '#!/bin/sh\n# RESULT: fixed in comment only\ncd "$T" || exit 1\necho "run: exit $status"\nrm -rf "$T"\n'
    )
    assert not is_self_judging_script('#!/bin/sh\nframa-c "$src" || { cat log; exit 2; }\necho "done"\n')


@pytest.mark.unit
def test_manifest_parsing_and_reproducer_discovery_including_04b(tmp_path: Path) -> None:
    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    manifest = load_manifest(manifest_path)

    assert manifest.frama_c_version == "34.0~beta"
    assert manifest.metacsl_version == "0.12~beta"
    assert manifest.digest == "deadbeef"
    assert set(manifest.patches.keys()) == {"04", "04b", "45", "89", "99"}
    assert manifest.patches["45"].section == "metacsl"
    assert manifest.patches["04b"].section == "frama_c"

    reproducers = discover_reproducers(repro_dir)
    assert list(reproducers.keys()) == ["04", "04b", "09", "45", "89", "105", "106"]

    # Companion separation between 04 and 04b must be exact.
    assert {p.name for p in reproducers["04"].companion_files} == {
        "04-eacsl-unbounded-range.c",
        "04-eacsl-unbounded-range-extra.c",
    }
    assert {p.name for p in reproducers["04b"].companion_files} == {"04b-libc-getsockopt.c"}
    assert reproducers["04"].self_judging is False
    assert reproducers["04b"].self_judging is True
    assert reproducers["09"].self_judging is False
    assert reproducers["105"].self_judging is True


@pytest.mark.unit
def test_manifest_validation_errors(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_manifest(tmp_path / "missing.json")

    bad_list = _write_lf(tmp_path / "bad.json", "[]\n")
    with pytest.raises(ValueError, match="Invalid manifest JSON"):
        load_manifest(bad_list)

    bad_fname = _write_lf(
        tmp_path / "bad_fname.json",
        json.dumps({"frama_c": [{"filename": "not-a-patch.txt"}]}),
    )
    with pytest.raises(ValueError, match="Unexpected patch filename"):
        load_manifest(bad_fname)


@pytest.mark.unit
def test_scope_filtering_and_only_matching(tmp_path: Path) -> None:
    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    manifest = load_manifest(manifest_path)
    reproducers = discover_reproducers(repro_dir)

    applied_cases, unmatched = plan_cases(manifest=manifest, reproducers=reproducers, scope="applied")
    assert [c.pkg_id for c in applied_cases] == ["04", "04b", "45", "89", "99"]
    assert all(c.scope == "applied" for c in applied_cases)
    assert applied_cases[-1].script_path is None
    assert unmatched == []

    sentinel_cases, unmatched = plan_cases(manifest=manifest, reproducers=reproducers, scope="sentinel")
    assert [c.pkg_id for c in sentinel_cases] == ["09", "105", "106"]
    assert all(c.scope == "sentinel" for c in sentinel_cases)
    assert unmatched == []

    all_cases, _ = plan_cases(manifest=manifest, reproducers=reproducers, scope="all")
    assert [c.pkg_id for c in all_cases] == ["04", "04b", "09", "45", "89", "99", "105", "106"]

    only_cases, unmatched_only = plan_cases(
        manifest=manifest,
        reproducers=reproducers,
        scope="applied",
        only=parse_only_filter("89,4b,106"),
    )
    assert [c.pkg_id for c in only_cases] == ["04b", "89"]
    assert unmatched_only == ["106"]


@pytest.mark.unit
def test_classify_verdict_applied_and_sentinel() -> None:
    assert classify_verdict(scope="applied", returncode=0, output="ok\nRESULT: fixed\n") == ("passed", "RESULT: fixed")
    assert classify_verdict(scope="applied", returncode=1, output="RESULT: bug present (2 of 4)\n") == (
        "regressed",
        "RESULT: bug present (2 of 4)",
    )
    assert classify_verdict(scope="applied", returncode=5, output="5 failed\n")[0] == "regressed"
    assert classify_verdict(scope="applied", returncode=2, output="frama-c is not in PATH\n")[0] == "error"
    assert classify_verdict(scope="applied", returncode=127, output="bash: not found\n")[0] == "error"
    assert classify_verdict(scope="applied", returncode=-9, output="killed\n")[0] == "error"

    assert classify_verdict(scope="sentinel", returncode=0, output="RESULT: fixed\n") == (
        "sentinel_fixed_upstream",
        "RESULT: fixed",
    )
    assert classify_verdict(scope="sentinel", returncode=1, output="RESULT: bug present\n") == (
        "sentinel_still_repro",
        "RESULT: bug present",
    )
    assert classify_verdict(scope="sentinel", returncode=7, output="7 cases failed\n")[0] == "sentinel_still_repro"
    assert classify_verdict(scope="sentinel", returncode=2, output="ocamlopt build failed\n")[0] == "error"

    assert extract_result_line("a\nRESULT: first\nRESULT: second\n") == "RESULT: second"
    assert extract_result_line("no result line") is None
    assert trim_output_tail("\n".join(f"line {i}" for i in range(50)), max_lines=3) == "line 47\nline 48\nline 49"
    assert trim_output_tail("x" * 500, max_chars=20).startswith("...\n")


@pytest.mark.unit
def test_run_single_case_staging_and_outcomes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "89-demo.sh"
    # Intentionally write CRLF and prlimit --core=0 to test staging normalization.
    script.write_bytes(b"#!/bin/sh\r\nprlimit --core=0 ./bin\r\necho 'RESULT: fixed'\r\nexit 0\r\n")
    comp = _write_lf(tmp_path / "89-demo.c", "int main(void) { return 0; }\n")

    patch = PatchEntry(pkg_id="89", section="frama_c", filename="89-demo.patch", slug="demo", summary="fix demo")
    case = ReproCase(
        pkg_id="89",
        slug="demo",
        scope="applied",
        script_path=script,
        companion_files=(comp,),
        self_judging=True,
        patch=patch,
    )

    seen_calls: dict[str, Any] = {}

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        cwd = Path(kwargs["cwd"])
        staged = (cwd / script.name).read_bytes()
        seen_calls["cmd"] = cmd
        seen_calls["has_crlf"] = b"\r\n" in staged
        seen_calls["has_prlimit_1_1"] = b"prlimit --core=1:1" in staged
        seen_calls["has_companion"] = (cwd / comp.name).is_file()
        seen_calls["tmpdir_isolated"] = Path(kwargs["env"]["TMPDIR"]).parent == cwd
        return subprocess.CompletedProcess(cmd, 0, stdout="34.0~beta\nRESULT: fixed\n", stderr="")

    monkeypatch.setattr(subprocess, "run", fake_run)
    res = run_single_case(case, timeout_s=30)
    assert res.status == "passed"
    assert res.returncode == 0
    assert res.result_line == "RESULT: fixed"
    assert res.output_tail == ""
    assert seen_calls == {
        "cmd": ["bash", "89-demo.sh"],
        "has_crlf": False,
        "has_prlimit_1_1": True,
        "has_companion": True,
        "tmpdir_isolated": True,
    }

    # Timeout case
    def fake_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=5, output=b"step 1\nhung here\n", stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_timeout)
    t_res = run_single_case(case, timeout_s=5)
    assert t_res.status == "timeout"
    assert t_res.returncode is None
    assert "hung here" in t_res.output_tail

    # OSError launch failure
    def fake_oserror(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("bash not found")

    monkeypatch.setattr(subprocess, "run", fake_oserror)
    e_res = run_single_case(case, timeout_s=5)
    assert e_res.status == "error"
    assert "bash not found" in e_res.detail

    # Skipped cases (missing script and non-self-judging script)
    missing_case = ReproCase(
        pkg_id="99", slug="missing", scope="applied", script_path=None, companion_files=(), self_judging=False
    )
    assert run_single_case(missing_case, timeout_s=5).status == "skipped"

    non_sj_case = ReproCase(
        pkg_id="04", slug="table", scope="applied", script_path=script, companion_files=(), self_judging=False
    )
    assert run_single_case(non_sj_case, timeout_s=5).status == "skipped"


@pytest.mark.unit
def test_compute_exit_code_matrix() -> None:
    # Clean pass + sentinel outcomes of any kind -> exit 0
    assert (
        compute_exit_code(
            GateTotals(
                total=6,
                applied_total=2,
                sentinel_total=4,
                passed=1,
                skipped=1,
                sentinel_still_repro=1,
                sentinel_fixed_upstream=1,
                timeout=1,
                sentinel_timeout=1,
                error=1,
                sentinel_error=1,
            )
        )
        == 0
    )
    # Applied regression -> exit 1
    assert compute_exit_code(GateTotals(total=1, applied_total=1, regressed=1)) == 1
    # Applied timeout -> exit 1
    assert compute_exit_code(GateTotals(total=1, applied_total=1, timeout=1, applied_timeout=1)) == 1
    # Applied error -> exit 2 (takes precedence over regression)
    assert compute_exit_code(GateTotals(total=2, applied_total=2, regressed=1, error=1, applied_error=1)) == 2


@pytest.mark.unit
def test_dry_run_container_and_local_modes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    out_dir = tmp_path / "dry-out"

    called = False

    def fail_if_called(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("subprocess.run must not be called in --dry-run")

    monkeypatch.setattr(subprocess, "run", fail_if_called)

    rc = main(
        [
            "--mode",
            "container",
            "--image",
            "framac-analysis:test",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "all",
            "--only",
            "04,4b,89,106",
            "--workers",
            "2",
            "--timeout",
            "45",
            "--out",
            str(out_dir),
            "--dry-run",
        ]
    )
    assert rc == 0
    assert not called
    assert not out_dir.exists()

    stdout = capsys.readouterr().out
    assert "[dry-run container] scope=all planned=4 runnable=3 skipped=1" in stdout
    assert "04b-libc-getsockopt.sh" in stdout
    assert "docker run --rm --network=none" in stdout
    assert "framac-analysis:test" in stdout
    assert "--mode local" in stdout
    assert "--scope all" in stdout
    assert "--only 04,4b,89,106" in stdout

    rc_local = main(
        [
            "--mode",
            "local",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "sentinel",
            "--out",
            str(out_dir),
            "--dry-run",
        ]
    )
    assert rc_local == 0
    stdout_local = capsys.readouterr().out
    assert "[dry-run local] scope=sentinel planned=3 runnable=2 skipped=1" in stdout_local
    assert "Container command:" not in stdout_local


@pytest.mark.unit
def test_build_docker_command_mounts_and_flags(tmp_path: Path) -> None:
    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    out_dir = tmp_path / "container-out"
    parser = repro_gate.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--image",
            "framac-analysis:latest",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "applied",
            "--workers",
            "6",
            "--timeout",
            "90",
            "--only",
            "89,91,98",
            "--out",
            str(out_dir),
        ]
    )
    cmd = build_docker_command(args)
    assert out_dir.is_dir()
    assert cmd[:4] == ["docker", "run", "--rm", "--network=none"]
    joined = " ".join(cmd)
    assert ":/soundness-ci:ro" in joined
    assert ":/manifest.json:ro" in joined
    assert ":/repro:ro" in joined
    assert ":/out" in joined
    assert cmd[-2] == "framac-analysis:latest"
    inner = cmd[-1]
    assert "PYTHONPATH=/soundness-ci/src python3 -m soundness_ci.repro_gate" in inner
    assert "--mode local" in inner
    assert "--workers 6" in inner
    assert "--timeout 90" in inner
    assert "--only 89,91,98" in inner


@pytest.mark.unit
def test_end_to_end_local_run_and_report_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    out_dir = tmp_path / "out"

    # Simulate: 04b passes, 45 regresses, 89 passes, 105 still repro, 106 fixed upstream.
    outcomes = {
        "04b-libc-getsockopt.sh": (0, "34.0~beta\nRESULT: fixed\n", ""),
        "45-metacsl-result-in-postcond.sh": (1, "case 1 FAIL\nRESULT: bug present\n", ""),
        "89-kernel-ival-backward-mult.sh": (0, "RESULT: fixed\n", ""),
        "105-eacsl-old-term.sh": (3, "3 cases failed\n", ""),
        "106-kernel-offsetmap-crash.sh": (0, "RESULT: fixed\n", ""),
    }

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if cmd == ["frama-c", "-version"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="34.0~beta\n", stderr="")
        script_name = cmd[1]
        rc, out, err = outcomes[script_name]
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr=err)

    monkeypatch.setattr(subprocess, "run", fake_run)

    exit_code = main(
        [
            "--mode",
            "local",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "all",
            "--workers",
            "2",
            "--timeout",
            "30",
            "--out",
            str(out_dir),
        ]
    )
    assert exit_code == 1

    report_path = out_dir / "report.json"
    summary_path = out_dir / "summary.md"
    assert report_path.is_file()
    assert summary_path.is_file()

    # Verify LF line endings
    assert b"\r\n" not in report_path.read_bytes()
    assert b"\r\n" not in summary_path.read_bytes()

    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["tool"] == "repro_gate"
    assert data["schema_version"] == 1
    assert data["verdict"] == "FAIL"
    assert data["frama_c_version"] == "34.0~beta"
    assert data["totals"] == {
        "total": 8,
        "applied_total": 5,
        "sentinel_total": 3,
        "passed": 2,
        "regressed": 1,
        "sentinel_still_repro": 1,
        "sentinel_fixed_upstream": 1,
        "skipped": 3,
        "timeout": 0,
        "error": 0,
        "applied_timeout": 0,
        "applied_error": 0,
        "sentinel_timeout": 0,
        "sentinel_error": 0,
    }

    summary = summary_path.read_text(encoding="utf-8")
    assert "(FAIL)" in summary
    assert "## Applied Patch Regressions and Errors" in summary
    assert "Failure tail: <code>45</code> (regressed)" in summary
    assert "## Sentinel Upstream Fixes Detected (Informational)" in summary
    assert "106-kernel-offsetmap-crash.sh" in summary
    assert "## Applied Patches Passed (2)" in summary
    assert "## Applied Patches Skipped (2)" in summary

    # Now re-run sentinel-only scope: must exit 0 even if a sentinel hits exit 2 error.
    outcomes["105-eacsl-old-term.sh"] = (2, "", "ocamlfind error\n")
    sentinel_out = tmp_path / "out-sentinel"
    rc_sen = main(
        [
            "--mode",
            "local",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "sentinel",
            "--workers",
            "1",
            "--out",
            str(sentinel_out),
        ]
    )
    assert rc_sen == 0
    sen_data = json.loads((sentinel_out / "report.json").read_text(encoding="utf-8"))
    assert sen_data["verdict"] == "PASS"
    assert sen_data["totals"]["sentinel_error"] == 1
    assert sen_data["totals"]["applied_error"] == 0

    # Applied error exits 2.
    outcomes["89-kernel-ival-backward-mult.sh"] = (2, "", "frama-c is not in PATH\n")
    err_out = tmp_path / "out-err"
    rc_err = main(
        [
            "--mode",
            "local",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--scope",
            "applied",
            "--only",
            "89",
            "--out",
            str(err_out),
        ]
    )
    assert rc_err == 2
    assert json.loads((err_out / "report.json").read_text(encoding="utf-8"))["verdict"] == "ERROR"
    _ = capsys.readouterr()


@pytest.mark.unit
def test_main_invalid_inputs_return_exit_2(tmp_path: Path) -> None:
    rc_missing = main(
        [
            "--mode",
            "local",
            "--manifest",
            str(tmp_path / "missing.json"),
            "--repro-dir",
            str(tmp_path),
            "--out",
            str(tmp_path / "o"),
        ]
    )
    assert rc_missing == 2

    manifest_path, repro_dir = _make_sample_fixture(tmp_path)
    rc_bad_only = main(
        [
            "--mode",
            "container",
            "--manifest",
            str(manifest_path),
            "--repro-dir",
            str(repro_dir),
            "--only",
            "not_valid",
            "--out",
            str(tmp_path / "o2"),
        ]
    )
    assert rc_bad_only == 2


@pytest.mark.unit
def test_summary_markdown_handles_unmatched_only_and_clean_pass(tmp_path: Path) -> None:
    manifest = ManifestData(
        schema_version=1,
        frama_c_version="34.0~beta",
        metacsl_version="0.12~beta",
        digest="abc",
        patches={},
    )
    results = [
        CaseResult(
            pkg_id="89",
            slug="ival",
            script="89-ival.sh",
            scope="applied",
            status="passed",
            self_judging=True,
            returncode=0,
            elapsed_s=1.25,
            result_line="RESULT: fixed",
            detail="RESULT: fixed",
            section="frama_c",
        )
    ]
    report = finalize_report(
        results,
        frama_c_version="34.0~beta",
        manifest=manifest,
        scope="applied",
        only=("89", "999"),
        unmatched_only=["999"],
        workers=4,
        timeout_s=60,
        wall_s=1.5,
    )
    md = render_summary_markdown(report)
    assert "(PASS)" in md
    assert "not present in scope `applied`: `999`" in md
    write_report_artifacts(report, tmp_path / "artifacts")
    assert (tmp_path / "artifacts" / "report.json").is_file()
    assert (tmp_path / "artifacts" / "summary.md").is_file()


@pytest.mark.unit
def test_resolve_roots_handles_shallow_container_mount_paths() -> None:
    container_mod = Path("/soundness-ci/src/soundness_ci/repro_gate.py")
    assert repro_gate._resolve_prototype_root(container_mod) == Path("/soundness-ci")
    assert repro_gate._resolve_repo_root(container_mod) == Path("/soundness-ci")

    shallow_mod = Path("/repro_gate.py")
    assert repro_gate._resolve_prototype_root(shallow_mod) == Path("/")
    assert repro_gate._resolve_repo_root(shallow_mod) == Path("/")

    repo_mod = Path("/work/repo/prototypes/soundness-ci/src/soundness_ci/repro_gate.py")
    assert repro_gate._resolve_prototype_root(repo_mod) == Path("/work/repo/prototypes/soundness-ci")
    assert repro_gate._resolve_repo_root(repo_mod) == Path("/work/repo")


@pytest.mark.unit
def test_real_repo_manifest_and_repro_dir_discovery() -> None:
    manifest_path = repro_gate.REPO_ROOT / repro_gate.DEFAULT_MANIFEST
    repro_dir = repro_gate.REPO_ROOT / repro_gate.DEFAULT_REPRO_DIR
    if not (manifest_path.is_file() and repro_dir.is_dir()):
        pytest.skip("Real repository manifest or repro-dir not present")

    manifest = load_manifest(manifest_path)
    reproducers = discover_reproducers(repro_dir)
    assert "04b" in manifest.patches
    assert "04b" in reproducers
    assert "89" in manifest.patches
    assert "89" in reproducers
    assert reproducers["89"].self_judging is True
    assert reproducers["04b"].self_judging is False

    applied, unmatched = plan_cases(manifest=manifest, reproducers=reproducers, scope="applied")
    sentinel, _ = plan_cases(manifest=manifest, reproducers=reproducers, scope="sentinel")
    assert unmatched == []
    assert len(applied) == len(manifest.patches)
    assert len(sentinel) > 0
    assert {c.pkg_id for c in applied}.isdisjoint({c.pkg_id for c in sentinel})
