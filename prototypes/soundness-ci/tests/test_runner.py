"""Unit tests for the Prototype 1 CLI runner, report writer, and allowlist handling."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci import runner  # noqa: E402
from soundness_ci.schema import CheckResult, EncodedQuery, VerdictStatus, parse_probe_record  # noqa: E402


def _sample_jsonl(path: Path) -> None:
    rows = [
        {
            "schema_version": 1,
            "id": "ival_add_000001",
            "domain": "ival_arith",
            "op": "ival_add",
            "params": {},
            "inputs": {
                "a": {"kind": "int_set", "values": ["1"]},
                "b": {"kind": "int_set", "values": ["2"]},
            },
            "output": {"kind": "int_set", "values": ["3"]},
            "pretty": "ival_add({1}, {2}) -> {3}",
        },
        {
            "schema_version": 1,
            "id": "ival_backward_mult_int_left_000002",
            "domain": "ival_bwd",
            "op": "ival_backward_mult_int_left",
            "params": {},
            "inputs": {
                "right": {"kind": "int_interval", "min": "-10", "max": "10", "rem": "0", "modu": "1"},
                "result": {"kind": "int_interval", "min": "1", "max": "10", "rem": "0", "modu": "1"},
            },
            "output": {"kind": "int_interval", "min": "0", "max": "10", "rem": "0", "modu": "1"},
            "pretty": "backward_mult_int_left(right=[-10..10], result=[1..10]) -> Some [0..10]",
        },
    ]
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


@pytest.mark.unit
def test_parse_probe_record_validation() -> None:
    good = {
        "schema_version": 1,
        "id": "r1",
        "domain": "ival_arith",
        "op": "ival_add",
        "params": {},
        "inputs": {"a": {"kind": "bottom"}},
        "output": {"kind": "bottom"},
        "pretty": "p",
    }
    rec = parse_probe_record(good)
    assert rec.record_id == "r1"

    bad_mod = dict(good, inputs={"a": {"kind": "int_interval", "min": "0", "max": "1", "rem": "0", "modu": "0"}})
    with pytest.raises(ValueError, match="modulus"):
        parse_probe_record(bad_mod)


@pytest.mark.unit
def test_build_docker_command_mounts_and_flags(tmp_path: Path) -> None:
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"allowlisted_ops": ["ival_backward_mult_int_left"]}), encoding="utf-8")
    parser = runner.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--image",
            "framac-analysis:latest",
            "--out",
            str(tmp_path / "out"),
            "--profile",
            "full",
            "--domains",
            "ival_bwd,fval_bwd",
            "--extra-random",
            "15",
            "--allowlist",
            str(allow),
            "--fail-on-unknown",
        ]
    )
    cmd = runner.build_docker_command(args)
    assert cmd[:4] == ["docker", "run", "--rm", "--network=none"]
    assert "framac-analysis:latest" in cmd
    inner = cmd[-1]
    assert "--profile full" in inner
    assert "--domains ival_bwd,fval_bwd" in inner
    assert "--extra-random 15" in inner
    assert "--allowlist /allowlist.json" in inner
    assert "--fail-on-unknown" in inner


@pytest.mark.unit
def test_run_local_exit_codes_and_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jsonl = tmp_path / "probe.jsonl"
    _sample_jsonl(jsonl)

    def fake_verify(items, **_kwargs):
        out: list[tuple[CheckResult, EncodedQuery]] = []
        for rec, q in items:
            if rec.op == "ival_backward_mult_int_left":
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="unsound",
                    pretty=rec.pretty,
                    elapsed_ms=2.5,
                    logic=q.logic,
                    witness="((x (- 5)) (y (- 2)))",
                    cross_check="cvc5:unsound",
                )
            else:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="sound",
                    pretty=rec.pretty,
                    elapsed_ms=0.5,
                    logic=q.logic,
                )
            out.append((res, q))
        return out

    monkeypatch.setattr(runner, "verify_queries", fake_verify)

    # Without allowlist: exit 1 and writes standalone .smt2 + counterexamples.jsonl
    out1 = tmp_path / "run_strict"
    rc1 = runner.main(["--mode", "local", "--input-jsonl", str(jsonl), "--out", str(out1)])
    assert rc1 == 1
    rep1 = json.loads((out1 / "report.json").read_text(encoding="utf-8"))
    assert rep1["totals"]["sound"] == 1
    assert rep1["totals"]["unsound"] == 1
    assert rep1["totals"]["unsound_allowlisted"] == 0
    smt2_file = out1 / "counterexamples" / "ival_backward_mult_int_left_000002.smt2"
    assert smt2_file.exists()
    assert b"\r\n" not in smt2_file.read_bytes()
    assert (out1 / "counterexamples.jsonl").exists()
    assert "FAIL" in (out1 / "summary.md").read_text(encoding="utf-8")

    # With allowlist covering known bug 89: exit 0
    allow = tmp_path / "allow.json"
    allow.write_text(json.dumps({"allowlisted_ops": ["ival_backward_mult_int_left"]}), encoding="utf-8")
    out2 = tmp_path / "run_allowlisted"
    rc2 = runner.main(["--mode", "local", "--input-jsonl", str(jsonl), "--out", str(out2), "--allowlist", str(allow)])
    assert rc2 == 0
    rep2 = json.loads((out2 / "report.json").read_text(encoding="utf-8"))
    assert rep2["totals"]["unsound"] == 0
    assert rep2["totals"]["unsound_allowlisted"] == 1
    assert "PASS" in (out2 / "summary.md").read_text(encoding="utf-8")


@pytest.mark.unit
def test_checked_in_allowlist_is_valid() -> None:
    allowlist_path = Path(__file__).resolve().parents[1] / "allowlist.json"
    ops = runner.load_allowlist(allowlist_path)
    crash_ops = runner.load_allowlist_crashes(allowlist_path)
    # Fixed bugs in the local opam queue (packages 89, 91, 92, 98, 99) must stay pruned
    # so regressions or new defects in those ops fail CI immediately.
    for fixed_op in (
        "ival_backward_mult_int_left",
        "fval_backward_cast",
        "ival_complement_int_under",
        "ival_c_rem",
        "fval_backward_add",
        "fval_backward_sub",
    ):
        assert fixed_op not in ops
        assert fixed_op not in crash_ops
    assert ops.isdisjoint(crash_ops)


@pytest.mark.unit
def test_crash_record_handling_and_crash_only_allowlist(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jsonl = tmp_path / "crash_probe.jsonl"
    fv = {
        "kind": "fval",
        "prec": "double",
        "min_hex": "0x3ff0000000000000",
        "max_hex": "0x4000000000000000",
        "nan": False,
    }
    rows = [
        {
            "schema_version": 1,
            "id": "fval_backward_add_000001",
            "domain": "fval_bwd",
            "op": "fval_backward_add",
            "params": {"prec": "double"},
            "inputs": {"left": fv, "right": fv, "result": fv},
            "output": {"kind": "crash", "message": "AbortFatal: Invalid bounds for float interval: -nan .. inf"},
            "pretty": "fval_backward_add[double](...) -> CRASH(AbortFatal: Invalid bounds for float interval: -nan .. inf)",
        },
        {
            "schema_version": 1,
            "id": "fval_backward_add_000002",
            "domain": "fval_bwd",
            "op": "fval_backward_add",
            "params": {"prec": "double"},
            "inputs": {"left": fv, "right": fv, "result": fv},
            "output": {"kind": "pair", "left": fv, "right": fv},
            "pretty": "fval_backward_add[double](...) -> ([1..2], [1..2])",
        },
    ]
    jsonl.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    # 1. Crash-only allowlist allows the CRASH record when the SMT record is sound.
    def fake_verify_sound_smt(items, **_kwargs):
        out: list[tuple[CheckResult, EncodedQuery]] = []
        for rec, q in items:
            if q.precheck_failure is not None:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="unsound",
                    pretty=rec.pretty,
                    elapsed_ms=0.0,
                    logic=q.logic,
                    detail=q.precheck_failure,
                )
            else:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="sound",
                    pretty=rec.pretty,
                    elapsed_ms=0.5,
                    logic=q.logic,
                )
            out.append((res, q))
        return out

    monkeypatch.setattr(runner, "verify_queries", fake_verify_sound_smt)
    allow = tmp_path / "allow.json"
    allow.write_text(
        json.dumps({"allowlisted_ops": [], "allowlisted_crash_ops": ["fval_backward_add"]}), encoding="utf-8"
    )

    out_ok = tmp_path / "crash_allowlisted"
    rc_ok = runner.main(
        ["--mode", "local", "--input-jsonl", str(jsonl), "--allowlist", str(allow), "--out", str(out_ok)]
    )
    assert rc_ok == 0
    rep_ok = json.loads((out_ok / "report.json").read_text(encoding="utf-8"))
    assert rep_ok["totals"]["unsound"] == 0
    assert rep_ok["totals"]["unsound_allowlisted"] == 1
    assert "CRASH" in (out_ok / "summary.md").read_text(encoding="utf-8")

    # Without allowlist, crash fails with rc=1 and does not emit an empty SMT-LIB2 reproducer block.
    out_strict = tmp_path / "crash_strict"
    rc_strict = runner.main(["--mode", "local", "--input-jsonl", str(jsonl), "--out", str(out_strict)])
    assert rc_strict == 1
    assert "Standalone SMT-LIB2 Reproducers" not in (out_strict / "summary.md").read_text(encoding="utf-8")

    # 2. Crash-only allowlist MUST NOT swallow a real SMT soundness bug for the same op.
    def fake_verify_smt_bug(items, **_kwargs):
        out: list[tuple[CheckResult, EncodedQuery]] = []
        for rec, q in items:
            if q.precheck_failure is not None:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="unsound",
                    pretty=rec.pretty,
                    elapsed_ms=0.0,
                    logic=q.logic,
                    detail=q.precheck_failure,
                )
            else:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="unsound",
                    pretty=rec.pretty,
                    elapsed_ms=1.0,
                    logic=q.logic,
                    witness="((x 1.0) (y 2.0))",
                    cross_check="cvc5:unsound",
                )
            out.append((res, q))
        return out

    monkeypatch.setattr(runner, "verify_queries", fake_verify_smt_bug)
    out_mixed = tmp_path / "crash_and_smt_bug"
    rc_mixed = runner.main(
        ["--mode", "local", "--input-jsonl", str(jsonl), "--allowlist", str(allow), "--out", str(out_mixed)]
    )
    assert rc_mixed == 1
    rep_mixed = json.loads((out_mixed / "report.json").read_text(encoding="utf-8"))
    assert rep_mixed["totals"]["unsound"] == 1
    assert rep_mixed["totals"]["unsound_allowlisted"] == 1
    assert (out_mixed / "counterexamples" / "fval_backward_add_000002.smt2").exists()
    assert not (out_mixed / "counterexamples" / "fval_backward_add_000001.smt2").exists()


@pytest.mark.unit
def test_workflow_preserves_summary_on_nonzero_exit() -> None:
    wf = Path(__file__).resolve().parents[3] / ".github" / "workflows" / "soundness-ci.yml"
    text = wf.read_text(encoding="utf-8")
    assert "set +e\n          PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.runner" in text
    assert "set +e\n          PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.libc_audit" in text
    assert "set +e\n          PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.repro_gate" in text
    assert "set +e\n          PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.api_probe" in text
    assert "set +e\n          PYTHONPATH=prototypes/soundness-ci/src python -m soundness_ci.diff_fuzz" in text
    assert "scope=framac-analysis" not in text
    assert "prepare-image:" in text
    assert "aggregate-report:" in text
    assert "actions/upload-artifact@" in text
    assert "actions/download-artifact@" in text
    assert "tools/check_generated_text.py" in text


@pytest.mark.unit
def test_seed_resolution_and_wave_seed_derivation() -> None:
    assert runner.resolve_seed(None, default_auto=False) == 42
    assert runner.resolve_seed("12345", default_auto=True) == 12345
    auto_a = runner.resolve_seed("auto", default_auto=False)
    auto_b = runner.resolve_seed(None, default_auto=True)
    assert 0 <= auto_a <= 0x7FFFFFFF
    assert 0 <= auto_b <= 0x7FFFFFFF
    wave_seeds = [runner.derive_wave_seed(42, w) for w in range(1, 6)]
    assert len(set(wave_seeds)) == 5


@pytest.mark.unit
def test_build_docker_command_forwards_fuzz_flags(tmp_path: Path) -> None:
    parser = runner.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--out",
            str(tmp_path / "out"),
            "--seed",
            "auto",
            "--budget-seconds",
            "300",
            "--fuzz-only",
            "--wave-size",
            "40",
            "--stop-on-new-bug",
        ]
    )
    cmd = runner.build_docker_command(args)
    inner = cmd[-1]
    assert "--seed auto" in inner
    assert "--budget-seconds 300.0" in inner
    assert "--fuzz-only" in inner
    assert "--wave-size 40" in inner
    assert "--stop-on-new-bug" in inner


@pytest.mark.unit
def test_budgeted_fuzz_wave_loop_compiles_once_and_emits_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compile_calls = 0
    executed_waves: list[tuple[int, int, str]] = []

    def fake_compile(probe_ml: Path, build_dir: Path) -> tuple[Path, float]:
        nonlocal compile_calls
        del probe_ml
        compile_calls += 1
        cmxs = build_dir / "transfer_probe.cmxs"
        cmxs.write_bytes(b"fake")
        return cmxs, 0.01

    def fake_exec(
        *,
        cmxs: Path,
        out_jsonl: Path,
        profile: str,
        seed: int,
        wave: int,
        wave_size: int,
        domains: str,
        extra_random: int | None,
    ) -> float:
        del cmxs, wave_size, domains, extra_random
        executed_waves.append((wave, seed, profile))
        row = {
            "schema_version": 1,
            "id": f"w{wave:03d}_ival_add_000001",
            "wave": wave,
            "seed": seed,
            "domain": "ival_arith",
            "op": "ival_add",
            "params": {},
            "inputs": {
                "a": {"kind": "int_set", "values": ["1"]},
                "b": {"kind": "int_set", "values": ["2"]},
            },
            "output": {"kind": "int_set", "values": ["3"]},
            "pretty": f"wave {wave} add",
        }
        out_jsonl.write_text(json.dumps(row) + "\n", encoding="utf-8")
        return 0.01

    def fake_verify(items, **_kwargs):
        out: list[tuple[CheckResult, EncodedQuery]] = []
        for rec, q in items:
            # Wave 2 triggers a new bug; --stop-on-new-bug should stop cleanly right after wave 2.
            status: VerdictStatus = "unsound" if rec.wave == 2 else "sound"
            out.append(
                (
                    CheckResult(
                        record_id=rec.record_id,
                        domain=rec.domain,
                        op=rec.op,
                        status=status,
                        pretty=rec.pretty,
                        elapsed_ms=1.0,
                        logic=q.logic,
                        witness="((x 1) (y 2))" if status == "unsound" else None,
                        wave=rec.wave,
                        seed=rec.seed,
                    ),
                    q,
                )
            )
        return out

    monkeypatch.setattr(runner, "_frama_c_version_local", lambda: "34.0~beta (mock)")
    monkeypatch.setattr(runner, "compile_ocaml_probe_local", fake_compile)
    monkeypatch.setattr(runner, "execute_ocaml_probe_local", fake_exec)
    monkeypatch.setattr(runner, "verify_queries", fake_verify)

    out_dir = tmp_path / "fuzz_run"
    rc = runner.main(
        [
            "--mode",
            "local",
            "--out",
            str(out_dir),
            "--fuzz-only",
            "--seed",
            "100",
            "--budget-seconds",
            "60",
            "--wave-size",
            "10",
            "--stop-on-new-bug",
        ]
    )
    assert rc == 1
    assert compile_calls == 1
    assert [w for w, _, _ in executed_waves] == [1, 2]
    assert all(prof == "fuzz" for _, _, prof in executed_waves)
    assert executed_waves[0][1] != executed_waves[1][1]

    rep = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    assert rep["tool"] == "transfer_function_smt"
    assert rep["stale_allowlist"] == []
    assert rep["waves_completed"] == 2
    assert rep["totals"]["unsound"] == 1
    summary = (out_dir / "summary.md").read_text(encoding="utf-8")
    assert "Replay Command for First New Fuzz Counterexample" in summary
    assert f"--seed {executed_waves[1][1]}" in summary


@pytest.mark.unit
def test_build_docker_command_forwards_fail_on_stale_allowlist(tmp_path: Path) -> None:
    parser = runner.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--out",
            str(tmp_path / "out"),
            "--fail-on-stale-allowlist",
        ]
    )
    cmd = runner.build_docker_command(args)
    assert "--fail-on-stale-allowlist" in cmd[-1]


@pytest.mark.unit
def test_stale_allowlist_detection_and_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    jsonl = tmp_path / "probe.jsonl"
    _sample_jsonl(jsonl)

    def fake_verify(items, **_kwargs):
        out: list[tuple[CheckResult, EncodedQuery]] = []
        for rec, q in items:
            if rec.op == "ival_backward_mult_int_left":
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="unsound",
                    pretty=rec.pretty,
                    elapsed_ms=1.0,
                    logic=q.logic,
                    witness="((x 1) (y 2))",
                )
            else:
                res = CheckResult(
                    record_id=rec.record_id,
                    domain=rec.domain,
                    op=rec.op,
                    status="sound",
                    pretty=rec.pretty,
                    elapsed_ms=0.5,
                    logic=q.logic,
                )
            out.append((res, q))
        return out

    monkeypatch.setattr(runner, "verify_queries", fake_verify)

    allow = tmp_path / "allow.json"
    allow.write_text(
        json.dumps(
            {
                "allowlisted_ops": ["ival_backward_mult_int_left", "stale_op_fixed"],
                "allowlisted_crash_ops": ["stale_crash_fixed"],
            }
        ),
        encoding="utf-8",
    )

    # Without --fail-on-stale-allowlist: exits 0, still records stale entries in report.json and summary.md.
    out_warn = tmp_path / "stale_warn"
    rc_warn = runner.main(
        ["--mode", "local", "--input-jsonl", str(jsonl), "--allowlist", str(allow), "--out", str(out_warn)]
    )
    assert rc_warn == 0
    rep_warn = json.loads((out_warn / "report.json").read_text(encoding="utf-8"))
    assert rep_warn["tool"] == "transfer_function_smt"
    assert rep_warn["stale_allowlist"] == ["stale_op_fixed", "crash:stale_crash_fixed"]
    sum_warn = (out_warn / "summary.md").read_text(encoding="utf-8")
    assert "PASS" in sum_warn
    assert "stale_op_fixed" in sum_warn
    assert "crash:stale_crash_fixed" in sum_warn

    # With --fail-on-stale-allowlist on deterministic run: exits 1 and marks summary FAIL.
    out_fail = tmp_path / "stale_fail"
    rc_fail = runner.main(
        [
            "--mode",
            "local",
            "--input-jsonl",
            str(jsonl),
            "--allowlist",
            str(allow),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_fail),
        ]
    )
    assert rc_fail == 1
    rep_fail = json.loads((out_fail / "report.json").read_text(encoding="utf-8"))
    assert rep_fail["stale_allowlist"] == ["stale_op_fixed", "crash:stale_crash_fixed"]
    assert "FAIL" in (out_fail / "summary.md").read_text(encoding="utf-8")

    # When all allowlisted entries hit: exits 0 even with --fail-on-stale-allowlist.
    tight_allow = tmp_path / "tight_allow.json"
    tight_allow.write_text(
        json.dumps({"allowlisted_ops": ["ival_backward_mult_int_left"], "allowlisted_crash_ops": []}),
        encoding="utf-8",
    )
    out_clean = tmp_path / "stale_clean"
    rc_clean = runner.main(
        [
            "--mode",
            "local",
            "--input-jsonl",
            str(jsonl),
            "--allowlist",
            str(tight_allow),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_clean),
        ]
    )
    assert rc_clean == 0
    rep_clean = json.loads((out_clean / "report.json").read_text(encoding="utf-8"))
    assert rep_clean["stale_allowlist"] == []

    # On --fuzz-only runs, stale allowlist tracking is disabled so --fail-on-stale-allowlist does not fail.
    out_fuzz = tmp_path / "stale_fuzz_only"
    rc_fuzz = runner.main(
        [
            "--mode",
            "local",
            "--input-jsonl",
            str(jsonl),
            "--fuzz-only",
            "--allowlist",
            str(allow),
            "--fail-on-stale-allowlist",
            "--out",
            str(out_fuzz),
        ]
    )
    assert rc_fuzz == 0
    rep_fuzz = json.loads((out_fuzz / "report.json").read_text(encoding="utf-8"))
    assert rep_fuzz["stale_allowlist"] == []
