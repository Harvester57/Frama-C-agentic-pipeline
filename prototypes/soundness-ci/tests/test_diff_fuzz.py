"""Unit tests for Prototype 3: Targeted Cross-Oracle Differential Fuzzer."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci import diff_fuzz, diff_minimize, diff_oracles  # noqa: E402
from soundness_ci.diff_generators import generate_fuzz_wave, generate_grid  # noqa: E402
from soundness_ci.diff_oracles import (  # noqa: E402
    CaseEvaluation,
    NativeResult,
    OracleConfig,
    build_eva_command,
    build_native_compile_cmd,
    build_sanitizer_env,
    parse_eacsl_result,
    parse_eva_report,
    parse_wp_report,
    run_eacsl_oracles,
    run_eva_oracles,
    run_native_oracle,
    run_wp_oracles,
)
from soundness_ci.diff_schema import (  # noqa: E402
    ALL_EVA_CONFIGS,
    ALL_GENERATORS,
    EVA_CONFIG_PRESETS,
    DiffFinding,
    GeneratedCase,
    OracleVerdict,
    is_diff_allowlisted,
    load_diff_allowlist,
    resolve_eva_configs,
)


def _sample_case(
    *,
    case_id: str = "sample_case",
    generator: str = "gen_a",
    family: str = "float_cast",
    expected_truth: bool | None = False,
    c_truth_encoded: bool = True,
    oracle_hints: tuple[str, ...] = (),
) -> GeneratedCase:
    return GeneratedCase(
        case_id=case_id,
        generator=generator,  # type: ignore[arg-type]
        family=family,
        source="int main(void) {\n  int x = 1;\n  //@ check diff_prop: x == 2;\n  //@ check reach_end: 1 == 1;\n  return 0;\n}\n",
        expected_truth=expected_truth,
        c_truth_encoded=c_truth_encoded,
        oracle_hints=oracle_hints,
    )


@pytest.mark.unit
def test_generators_determinism_and_family_coverage() -> None:
    q1 = generate_grid("quick", set(ALL_GENERATORS), seed=42)
    q2 = generate_grid("quick", set(ALL_GENERATORS), seed=42)
    assert [c.case_id for c in q1] == [c.case_id for c in q2]
    assert [c.source for c in q1] == [c.source for c in q2]
    assert len({c.case_id for c in q1}) == len(q1)
    assert {c.generator for c in q1} == set(ALL_GENERATORS)

    families = {c.family for c in q1}
    expected_families = {
        "enum_typing",
        "float_cast",
        "bool_cast",
        "string_escape_sizeof",
        "hex_dec_float_literals",
        "constfold_expr",
        "sizeof_alignof_types",
        "guarded_quantifiers",
        "logic_connectives_let",
        "guarded_at_old_deref",
        "floor_ceil_truncate",
        "empty_range_assigns",
        "arith_signed_unsigned",
        "bitwise_shift_kernel",
        "struct_array_pointer",
        "float_kernel",
        "float_special",
        "indirect_update_ptrdiff",
        "narrow_ptr_cast_loop",
        "addrof_index_mutation",
        "multidim_union_struct",
        "bitwise_byte_punning",
        "volatile_nonlinear_subdivide",
        "recursive_memexec_alias",
        "logic_bitnot_bool_float_cast",
        "negative_polarity_reduction",
        "set_valid_block_length",
        "contract_unknown_assumes",
        "mem_builtins_imprecise",
        "string_builtins_symbolic",
        "malloc_realloc_vla_free",
        "taint_domain_patterns",
    }
    assert expected_families.issubset(families)

    full = generate_grid("full", set(ALL_GENERATORS), seed=42)
    assert len(full) > len(q1)

    w1 = generate_fuzz_wave(1, 999, 6, set(ALL_GENERATORS))
    w1_again = generate_fuzz_wave(1, 999, 6, set(ALL_GENERATORS))
    w2 = generate_fuzz_wave(2, 999, 6, set(ALL_GENERATORS))
    assert len(w1) == 6 * len(ALL_GENERATORS)
    assert [c.source for c in w1] == [c.source for c in w1_again]
    assert [c.case_id for c in w1] != [c.case_id for c in w2]

    # Verify gen_d/gen_e/gen_f cases with volatile/malloc/taint mark skip hints cleanly
    by_family = {c.family: c for c in q1}
    assert "skip_wp" in by_family["volatile_nonlinear_subdivide"].oracle_hints
    assert "skip_eacsl" in by_family["volatile_nonlinear_subdivide"].oracle_hints
    assert "skip_wp" in by_family["malloc_realloc_vla_free"].oracle_hints
    assert "skip_eacsl" in by_family["taint_domain_patterns"].oracle_hints


@pytest.mark.unit
def test_parse_eva_report_variants() -> None:
    case_false = _sample_case(expected_truth=False)
    case_true = _sample_case(expected_truth=True)

    # Clean run on false case (diff_prop Invalid, reach_end Valid, no other red alarms)
    clean_out = "\n".join(
        [
            "[  Alarm  ] Check 'diff_prop' (\"case.c\", line 3)",
            "[  Valid  ] Check 'reach_end' (\"case.c\", line 4)",
        ]
    )
    clean_csv = "\n".join(
        [
            "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty",
            "/tmp\tcase.c\t3\tmain\tuser check\tInvalid or unreachable\tx == 2",
            "/tmp\tcase.c\t4\tmain\tuser check\tValid\t1 == 1",
        ]
    )
    assert parse_eva_report(stdout=clean_out, csv_text=clean_csv, returncode=0, case=case_false).status == "ok"

    # Orange Unknown is ok
    unk_csv = "\n".join(
        [
            "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty",
            "/tmp\tcase.c\t3\tmain\tsigned_overflow\tUnknown\tx + 1",
        ]
    )
    assert parse_eva_report(stdout="", csv_text=unk_csv, returncode=0, case=case_true).status == "ok"

    # Dead reach_end -> eva_dead_reached
    dead_out = "[  Dead   ] Check 'reach_end' (\"case.c\", line 4)"
    v_dead = parse_eva_report(stdout=dead_out, csv_text="", returncode=0, case=case_true)
    assert v_dead.status == "disagreement" and v_dead.kind == "eva_dead_reached"

    # NON TERMINATING FUNCTION -> eva_dead_reached
    v_nonterm = parse_eva_report(
        stdout="[eva] main: NON TERMINATING FUNCTION", csv_text="", returncode=0, case=case_true
    )
    assert v_nonterm.status == "disagreement" and v_nonterm.kind == "eva_dead_reached"

    # Red RTE alarm on UB-free code -> eva_red_alarm
    red_csv = "\n".join(
        [
            "directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty",
            "/tmp\tcase.c\t2\tmain\tsigned_overflow\tInvalid\tx + 1 <= 2147483647",
        ]
    )
    v_red = parse_eva_report(stdout="", csv_text=red_csv, returncode=0, case=case_true)
    assert v_red.status == "disagreement" and v_red.kind == "eva_red_alarm"

    # Runtime-false diff_prop proved Valid -> eva_unsound_valid
    unsound_out = (
        "[  Valid  ] Check 'diff_prop' (\"case.c\", line 3)\n[  Valid  ] Check 'reach_end' (\"case.c\", line 4)"
    )
    v_unsound = parse_eva_report(stdout=unsound_out, csv_text="", returncode=0, case=case_false)
    assert v_unsound.status == "disagreement" and v_unsound.kind == "eva_unsound_valid"

    # Runtime-true diff_prop marked Invalid -> eva_false_invalid_assert
    inv_out = "[  Alarm  ] Check 'diff_prop' (\"case.c\", line 3)\n[  Valid  ] Check 'reach_end' (\"case.c\", line 4)"
    v_inv = parse_eva_report(stdout=inv_out, csv_text="", returncode=0, case=case_true)
    assert v_inv.status == "disagreement" and v_inv.kind == "eva_false_invalid_assert"

    # Crash -> eva_crash
    v_crash = parse_eva_report(
        stdout="Fatal error: exception Assert_failure", csv_text="", returncode=2, case=case_true
    )
    assert v_crash.status == "disagreement" and v_crash.kind == "eva_crash"

    # Explicit unsupported feature (e.g. multidim on recursion) -> skipped
    v_unsup = parse_eva_report(
        stdout="[eva] User Error: The multidim domain relies on the cell memory model, which does not support recursive calls yet.",
        csv_text="",
        returncode=1,
        case=case_true,
        submode="multidim",
    )
    assert v_unsup.status == "skipped" and v_unsup.kind == "eva_unsupported"

    # False ensures in helper -> NON TERMINATING FUNCTION is expected, not eva_dead_reached
    case_ens = _sample_case(expected_truth=False, oracle_hints=("has_false_ensures",))
    v_ens = parse_eva_report(
        stdout="[eva] sym_empty: NON TERMINATING FUNCTION\n[  Alarm  ] Post-condition 'diff_prop' (\"case.c\", line 3)",
        csv_text="directory\tfile\tline\tfunction\tproperty kind\tstatus\tproperty\n/tmp\tcase.c\t3\tsym_empty\tpost-condition\tInvalid\t5 \\in ...",
        returncode=0,
        case=case_ens,
    )
    assert v_ens.status == "ok"


@pytest.mark.unit
def test_parse_wp_report_variants() -> None:
    case_fp = _sample_case(expected_truth=False, oracle_hints=("fp_rounding_sensitive",))
    case_logic = _sample_case(expected_truth=False, family="floor_ceil_truncate", oracle_hints=())

    wp_valid_json: list[dict[str, Any]] = [
        {
            "goal": "typed_main_check_diff_prop",
            "property": "main_check_diff_prop",
            "verdict": "valid",
            "provers": [{"prover": "qed", "success": 1}],
        }
    ]
    # Typed proves false diff_prop Valid -> wp_unsound_valid
    v1 = parse_wp_report(stdout="", wp_json_data=wp_valid_json, returncode=0, model="Typed", case=case_fp)
    assert v1.status == "disagreement" and v1.kind == "wp_unsound_valid"

    # Typed+real skips rounding-soundness check on fp_rounding_sensitive cases
    v2 = parse_wp_report(stdout="", wp_json_data=wp_valid_json, returncode=0, model="Typed+real", case=case_fp)
    assert v2.status == "ok"

    # Typed+real STILL catches false Valid on non-rounding logic cases
    v3 = parse_wp_report(stdout="", wp_json_data=wp_valid_json, returncode=0, model="Typed+real", case=case_logic)
    assert v3.status == "disagreement" and v3.kind == "wp_unsound_valid"

    # Bytes User Error -> skipped
    v4 = parse_wp_report(
        stdout="[wp] User Error: not yet implemented in Bytes",
        wp_json_data=None,
        returncode=1,
        model="Bytes",
        case=case_logic,
    )
    assert v4.status == "skipped"

    # Crash -> wp_crash
    v5 = parse_wp_report(
        stdout="[kernel] Unexpected error (Assert_failure)",
        wp_json_data=None,
        returncode=125,
        model="Typed",
        case=case_logic,
    )
    assert v5.status == "disagreement" and v5.kind == "wp_crash"

    # Unimplemented feature in Typed -> skipped
    v6 = parse_wp_report(
        stdout="[kernel] Plug-in wp aborted: unimplemented feature. '[Plug-in wp] 128-bits floats'.",
        wp_json_data=None,
        returncode=1,
        model="Typed",
        case=case_logic,
    )
    assert v6.status == "skipped"


@pytest.mark.unit
def test_parse_eacsl_result_variants() -> None:
    case_true = _sample_case(expected_truth=True)
    case_false = _sample_case(expected_truth=False)

    # Compile failure after + gcc
    v_comp = parse_eacsl_result(
        build_rc=1,
        build_log="+ gcc -o bin eacsl.frama.c\neacsl.frama.c:5: error: undeclared",
        run_rc=None,
        run_log="",
        native_rc=1,
        gmp_only=False,
        case=case_true,
        inst_c_exists=True,
    )
    assert v_comp.status == "disagreement" and v_comp.kind == "eacsl_compile_fail"

    # False abort on true prop
    v_fabort = parse_eacsl_result(
        build_rc=0,
        build_log="",
        run_rc=134,
        run_log="Assertion failed:\nThe failing predicate is:",
        native_rc=1,
        gmp_only=False,
        case=case_true,
    )
    assert v_fabort.status == "disagreement" and v_fabort.kind == "eacsl_false_abort"

    # Missed violation on false prop
    v_miss = parse_eacsl_result(
        build_rc=0,
        build_log="",
        run_rc=0,
        run_log="",
        native_rc=0,
        gmp_only=True,
        case=case_false,
    )
    assert v_miss.status == "disagreement" and v_miss.kind == "eacsl_missed_violation"

    # Ignored annotation on false prop -> skipped
    v_ign = parse_eacsl_result(
        build_rc=0,
        build_log="[e-acsl] Warning: E-ACSL construct is not yet supported. Ignoring annotation.",
        run_rc=0,
        run_log="",
        native_rc=0,
        gmp_only=False,
        case=case_false,
    )
    assert v_ign.status == "skipped"

    # Normal abort on false prop -> ok
    v_ok = parse_eacsl_result(
        build_rc=0,
        build_log="",
        run_rc=134,
        run_log="Assertion failed:\nThe failing predicate is:",
        native_rc=0,
        gmp_only=False,
        case=case_false,
    )
    assert v_ok.status == "ok"

    # Non-blocking `//@ check` fails with Assertion failed + rc=0 -> ok on false prop, eacsl_false_abort on true prop
    v_nb_ok = parse_eacsl_result(
        build_rc=0,
        build_log="",
        run_rc=0,
        run_log="case.c:5: Error: Assertion failed:\n\tThe failing predicate is:",
        native_rc=0,
        gmp_only=False,
        case=case_false,
    )
    assert v_nb_ok.status == "ok"
    v_nb_false = parse_eacsl_result(
        build_rc=0,
        build_log="",
        run_rc=1,
        run_log="case.c:5: Error: Assertion failed:\n\tThe failing predicate is:",
        native_rc=1,
        gmp_only=False,
        case=case_true,
    )
    assert v_nb_false.status == "disagreement" and v_nb_false.kind == "eacsl_false_abort"

    # Unimplemented feature in E-ACSL -> skipped
    v_unimpl = parse_eacsl_result(
        build_rc=1,
        build_log="[kernel] Plug-in e-acsl aborted: unimplemented feature. '[Plug-in e-acsl] ACSL String literals'.",
        run_rc=None,
        run_log="",
        native_rc=1,
        gmp_only=False,
        case=case_false,
        inst_c_exists=False,
    )
    assert v_unimpl.status == "skipped"


@pytest.mark.unit
def test_allowlist_and_report_artifacts(tmp_path: Path) -> None:
    allow_file = tmp_path / "diff_allow.json"
    allow_file.write_text(
        json.dumps({"allowlisted": ["wp:wp_unsound_valid:float_cast", "eacsl:eacsl_crash:*"]}),
        encoding="utf-8",
    )
    allow = load_diff_allowlist(allow_file)

    f_al = DiffFinding("c1", "gen_a", "float_cast", "wp", "Typed", "wp_unsound_valid", "bad", 0, 42)
    f_wc = DiffFinding("c2", "gen_a", "hex_dec_float_literals", "eacsl", "default", "eacsl_crash", "crash", 0, 42)
    f_new = DiffFinding("c3", "gen_b", "floor_ceil_truncate", "wp", "Typed", "wp_unsound_valid", "new bug", 0, 42)
    assert is_diff_allowlisted(f_al, allow)
    assert is_diff_allowlisted(f_wc, allow)
    assert not is_diff_allowlisted(f_new, allow)

    cfg = OracleConfig(require_both_compilers=False)
    acc = diff_fuzz.DiffReportAccumulator(
        out_dir=tmp_path / "out",
        frama_c_version="34.0~beta",
        gcc_version="gcc 14",
        clang_version="clang 19",
        profile="quick",
        seed=42,
        generators_requested="gen_a,gen_b",
        oracles_requested="native,wp",
        budget_seconds=0.0,
        fuzz_only=False,
        wave_size=12,
        allowlist=allow,
        cfg=cfg,
    )
    c1 = _sample_case(case_id="c1", family="float_cast")
    c3 = _sample_case(case_id="c3", generator="gen_b", family="floor_ceil_truncate")
    new_bugs = acc.ingest_wave(
        [
            CaseEvaluation(
                c1,
                NativeResult(0, "", True, True),
                [OracleVerdict("wp", "Typed", "disagreement", "wp_unsound_valid", "bad", 5.0)],
            ),
            CaseEvaluation(
                c3,
                NativeResult(0, "", True, True),
                [OracleVerdict("wp", "Typed", "disagreement", "wp_unsound_valid", "new bug", 5.0)],
            ),
        ]
    )
    assert len(new_bugs) == 1
    assert acc.report.unexpected_disagreements == 1
    assert acc.report.allowlisted_disagreements == 1
    diff_fuzz.write_report_artifacts(acc.report, tmp_path / "out")
    assert (tmp_path / "out" / "report.json").exists()
    assert (tmp_path / "out" / "summary.md").exists()
    assert (tmp_path / "out" / "reproducers").exists()
    md = diff_fuzz.render_summary_markdown(acc.report)
    assert "FAIL" in md
    assert "floor_ceil_truncate" in md


@pytest.mark.unit
def test_minimize_and_cli_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case = _sample_case(c_truth_encoded=False, oracle_hints=("preserve_target_line",))
    finding = DiffFinding(case.case_id, case.generator, case.family, "wp", "Typed", "wp_unsound_valid", "bad", 0, 42)
    cfg = OracleConfig()
    script = diff_minimize.build_interestingness_script(case=case, finding=finding, cfg=cfg, src_root=SRC_DIR)
    assert (
        "PRESERVED_LINE = '//@ check diff_prop: x == 2;'" in script
        or 'PRESERVED_LINE = "//@ check diff_prop: x == 2;"' in script
    )
    assert "TARGET_ORACLE = 'wp'" in script or 'TARGET_ORACLE = "wp"' in script

    case_none = _sample_case(c_truth_encoded=True, oracle_hints=())
    finding_print = DiffFinding(
        case_none.case_id,
        case_none.generator,
        case_none.family,
        "print",
        "-print",
        "print_runtime_mismatch",
        "bad",
        0,
        42,
    )
    script_none = diff_minimize.build_interestingness_script(
        case=case_none, finding=finding_print, cfg=cfg, src_root=SRC_DIR
    )
    assert "PRESERVED_LINE = None" in script_none

    monkeypatch.setattr(diff_minimize.shutil, "which", lambda name: "/usr/bin/cvise" if name == "cvise" else None)

    def _fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if "cvise" in str(cmd[0]):
            assert cmd[-1] == "repro.c"
            (Path(kw["cwd"]) / cmd[-1]).write_text(
                "int main(void){//@ check diff_prop: x == 2;\nreturn 0;}\n", encoding="utf-8"
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(diff_minimize.subprocess, "run", _fake_run)
    min_src, did_min = diff_minimize.minimize_reproducer(case=case, finding=finding, cfg=cfg)
    assert did_min is True
    assert len(min_src) < len(case.source)

    parser = diff_fuzz.build_arg_parser()
    allow = tmp_path / "a.json"
    allow.write_text(json.dumps({"allowlisted": ["wp:wp_unsound_valid:float_cast"]}), encoding="utf-8")
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--out",
            str(tmp_path / "c_out"),
            "--generators",
            "gen_a,gen_b",
            "--oracles",
            "native,wp",
            "--minimize",
            "--allowlist",
            str(allow),
        ]
    )
    cmd = diff_fuzz.build_docker_command(args)
    assert cmd[:4] == ["docker", "run", "--rm", "--network=none"]
    assert "--minimize" in cmd[-1]
    assert "--allowlist /diff_allowlist.json" in cmd[-1]

    # Mocked run_local exit codes: 1 unexpected, 0 allowlisted, 2 oracle error
    monkeypatch.setattr(diff_fuzz, "_tool_version", lambda _cmd: "mock-1.0")
    monkeypatch.setattr(
        diff_fuzz, "generate_grid", lambda _p, _g, _s: [_sample_case(case_id="c1", family="float_cast")]
    )
    monkeypatch.setattr(
        diff_fuzz,
        "evaluate_case",
        lambda c, _cfg: CaseEvaluation(
            c,
            NativeResult(0, "", True, True),
            [OracleVerdict("wp", "Typed", "disagreement", "wp_unsound_valid", "bad", 1.0)],
        ),
    )
    assert diff_fuzz.main(["--mode", "local", "--out", str(tmp_path / "r1")]) == 1
    assert diff_fuzz.main(["--mode", "local", "--allowlist", str(allow), "--out", str(tmp_path / "r2")]) == 0

    monkeypatch.setattr(
        diff_fuzz,
        "evaluate_case",
        lambda c, _cfg: CaseEvaluation(
            c,
            NativeResult(0, "", True, True),
            [OracleVerdict("wp", "Typed", "error", "wp_failed", "boom", 1.0)],
        ),
    )
    assert diff_fuzz.main(["--mode", "local", "--out", str(tmp_path / "r3")]) == 2


@pytest.mark.unit
def test_checked_in_diff_allowlist_is_valid() -> None:
    allow_path = Path(__file__).resolve().parents[1] / "diff_allowlist.json"
    entries = load_diff_allowlist(allow_path)
    assert "print:print_runtime_mismatch:enum_typing" in entries
    assert "eacsl:eacsl_crash:hex_dec_float_literals" in entries
    assert "eacsl:eacsl_false_abort:guarded_at_old_deref" in entries
    assert "eacsl:eacsl_runtime_crash:float_special" in entries


@pytest.mark.unit
def test_eva_config_presets_and_command_builder(tmp_path: Path) -> None:
    assert resolve_eva_configs("pr-matrix") == EVA_CONFIG_PRESETS["pr-matrix"]
    assert resolve_eva_configs("full-matrix") == ALL_EVA_CONFIGS
    assert resolve_eva_configs("all") == ALL_EVA_CONFIGS
    assert resolve_eva_configs("octagon,default,octagon") == ("default", "octagon")
    with pytest.raises(ValueError, match="Unknown Eva configs"):
        resolve_eva_configs("default,not-a-domain")

    case = _sample_case()
    src = tmp_path / "case.c"
    csv_out = tmp_path / "eva.csv"

    for cfg_name in ALL_EVA_CONFIGS:
        cmd = build_eva_command(src, csv_out, case, config_name=cfg_name, machdep="gcc_x86_64")
        assert cmd[0] == "frama-c"
        assert "-eva" in cmd
        assert "-report-csv" in cmd

    cmd_oct = build_eva_command(src, csv_out, case, config_name="octagon", machdep="gcc_x86_64")
    assert "-eva-domains" in cmd_oct and "octagon" in cmd_oct

    cmd_mem = build_eva_command(src, csv_out, case, config_name="memexec-off", machdep="gcc_x86_64")
    assert "-eva-no-memexec" in cmd_mem

    cmd_rt = build_eva_command(src, csv_out, case, config_name="then-roundtrip", machdep="gcc_x86_64")
    rt_str = " ".join(cmd_rt)
    assert "-then -eva-slevel 40 -then -eva-slevel 0 -then -report" in rt_str

    cmd_ppc = build_eva_command(src, csv_out, case, config_name="bitwise", machdep="ppc_32")
    assert "-machdep" in cmd_ppc and "ppc_32" in cmd_ppc


@pytest.mark.unit
def test_multi_config_and_multi_machdep_eva_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "case.c"
    src.write_text("int main(void){return 0;}\n", encoding="utf-8")
    case_neutral = _sample_case(expected_truth=True, oracle_hints=("endian_neutral",))
    case_endian = _sample_case(expected_truth=True, oracle_hints=("endian_sensitive",))

    def _fake_run_cmd(cmd: list[str], **_kw: Any) -> tuple[int, str, str, bool]:
        if "octagon" in cmd and "gcc_x86_64" in cmd:
            return (
                0,
                "[  Alarm  ] Check 'diff_prop' (\"case.c\", line 3)\n[  Valid  ] Check 'reach_end' (\"case.c\", line 4)",
                "",
                False,
            )
        if "ppc_32" in cmd and "bitwise" in cmd:
            return (
                0,
                "[  Alarm  ] Check 'diff_prop' (\"case.c\", line 3)\n[  Valid  ] Check 'reach_end' (\"case.c\", line 4)",
                "",
                False,
            )
        return (
            0,
            "[  Valid  ] Check 'diff_prop' (\"case.c\", line 3)\n[  Valid  ] Check 'reach_end' (\"case.c\", line 4)",
            "",
            False,
        )

    monkeypatch.setattr(diff_oracles, "_run_cmd", _fake_run_cmd)
    cfg = OracleConfig(
        machdeps=("gcc_x86_64", "ppc_32"),
        eva_configs=("default", "octagon", "bitwise"),
    )

    verdicts = run_eva_oracles(src, tmp_path, case_neutral, cfg)
    assert [v.submode for v in verdicts] == [
        "default",
        "octagon",
        "bitwise",
        "default@ppc_32",
        "octagon@ppc_32",
        "bitwise@ppc_32",
    ]
    by_sub = {v.submode: v for v in verdicts}
    assert by_sub["default"].status == "ok"
    assert by_sub["octagon"].status == "disagreement"
    assert by_sub["octagon"].kind == "eva_false_invalid_assert"
    assert by_sub["bitwise@ppc_32"].status == "disagreement"

    # Endian-sensitive case on secondary machdep ppc_32 runs in crash_only mode (ignores target alarm)
    verdicts_endian = run_eva_oracles(src, tmp_path, case_endian, cfg)
    by_sub_e = {v.submode: v for v in verdicts_endian}
    assert by_sub_e["bitwise@ppc_32"].status == "ok"

    # Hint skipping for WP & E-ACSL does not invoke subprocess
    case_skip = _sample_case(oracle_hints=("skip_wp", "skip_eacsl"))
    wp_v = run_wp_oracles(src, tmp_path, case_skip, cfg)
    ea_v = run_eacsl_oracles(src, tmp_path, case_skip, NativeResult(0, "", True, True), cfg)
    assert len(wp_v) == 1 and wp_v[0].status == "skipped"
    assert len(ea_v) == 1 and ea_v[0].status == "skipped"


@pytest.mark.unit
def test_native_asan_command_fallback_and_opt_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = tmp_path / "case.c"
    src.write_text("int main(void){return 0;}\n", encoding="utf-8")
    exe = tmp_path / "a.out"
    case = _sample_case(expected_truth=False, c_truth_encoded=True)

    cmd_asan = build_native_compile_cmd("gcc", src, exe, case, use_asan=True)
    cmd_ubsan = build_native_compile_cmd("gcc", src, exe, case, use_asan=False)
    assert "-fsanitize=address,undefined" in cmd_asan
    assert "-fsanitize=undefined" in cmd_ubsan
    env_asan = build_sanitizer_env(use_asan=True)
    assert env_asan["ASAN_OPTIONS"] == "detect_leaks=0:halt_on_error=1"

    monkeypatch.setattr(diff_oracles.shutil, "which", lambda name: f"/usr/bin/{name}")

    # 1. ASan init failure (ptrace/LeakSanitizer) falls back cleanly to UBSan-only
    calls: list[list[str]] = []

    def _fake_fallback(cmd: list[str], **kw: Any) -> tuple[int, str, str, bool]:
        calls.append(cmd)
        if cmd[0].endswith(("gcc", "clang")):
            return 0, "", "", False
        if "_asan" in Path(cmd[0]).name:
            assert kw.get("env", {}).get("ASAN_OPTIONS") == "detect_leaks=0:halt_on_error=1"
            return 1, "", "==1==LeakSanitizer has encountered a fatal error (ptrace denied)", False
        return 0, "", "", False

    monkeypatch.setattr(diff_oracles, "_run_cmd", _fake_fallback)
    nat, verdict, skip = run_native_oracle(src, tmp_path, case, OracleConfig(native_asan=True))
    assert nat is not None and skip is None and verdict.status == "ok"
    assert any("-fsanitize=address,undefined" in c for c in calls)
    assert any("-fsanitize=undefined" in c for c in calls)

    # 2. Real ASan heap-buffer-overflow does NOT fall back; marks case skipped UB
    def _fake_real_asan_bug(cmd: list[str], **_kw: Any) -> tuple[int, str, str, bool]:
        if cmd[0].endswith(("gcc", "clang")):
            return 0, "", "", False
        return 1, "", "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1234", False

    monkeypatch.setattr(diff_oracles, "_run_cmd", _fake_real_asan_bug)
    nat2, verdict2, skip2 = run_native_oracle(src, tmp_path, case, OracleConfig(native_asan=True))
    assert nat2 is None and skip2 == "ub_or_compile" and verdict2.status == "skipped"

    # 3. native_opt_check catches -O0 vs -O2 disagreement
    def _fake_o2_diff(cmd: list[str], **_kw: Any) -> tuple[int, str, str, bool]:
        if cmd[0].endswith(("gcc", "clang")):
            return 0, "", "", False
        if "_o2" in cmd[0]:
            return 2, "", "", False
        return 0, "", "", False

    monkeypatch.setattr(diff_oracles, "_run_cmd", _fake_o2_diff)
    nat3, verdict3, skip3 = run_native_oracle(
        src, tmp_path, case, OracleConfig(native_asan=False, native_opt_check=True)
    )
    assert nat3 is None and skip3 == "compiler_disagreement" and verdict3.submode == "gcc-O0-vs-O2"


@pytest.mark.unit
def test_stale_allowlist_and_docker_flag_propagation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    allow = tmp_path / "allow.json"
    allow.write_text(
        json.dumps(
            {
                "allowlisted": [
                    "wp:wp_unsound_valid:float_cast",
                    "eva:eva_dead_reached:stale_family",
                ]
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(diff_fuzz, "_tool_version", lambda _cmd: "mock-1.0")
    monkeypatch.setattr(
        diff_fuzz, "generate_grid", lambda _p, _g, _s: [_sample_case(case_id="c1", family="float_cast")]
    )
    monkeypatch.setattr(
        diff_fuzz,
        "generate_fuzz_wave",
        lambda _w, _s, _sz, _g: [_sample_case(case_id="c_f1", family="float_cast")],
    )
    monkeypatch.setattr(
        diff_fuzz,
        "evaluate_case",
        lambda c, _cfg: CaseEvaluation(
            c,
            NativeResult(0, "", True, True),
            [OracleVerdict("wp", "Typed", "disagreement", "wp_unsound_valid", "bad", 1.0)],
        ),
    )

    # Without --fail-on-stale-allowlist: exits 0, records stale_allowlist and tool="diff_fuzz"
    out_ok = tmp_path / "stale_ok"
    rc_ok = diff_fuzz.main(["--mode", "local", "--allowlist", str(allow), "--out", str(out_ok)])
    assert rc_ok == 0
    rep = json.loads((out_ok / "report.json").read_text(encoding="utf-8"))
    assert rep["tool"] == "diff_fuzz"
    assert rep["stale_allowlist"] == ["eva:eva_dead_reached:stale_family"]

    # With --fail-on-stale-allowlist: exits 1 on deterministic run
    out_fail = tmp_path / "stale_fail"
    rc_fail = diff_fuzz.main(
        ["--mode", "local", "--allowlist", str(allow), "--fail-on-stale-allowlist", "--out", str(out_fail)]
    )
    assert rc_fail == 1
    assert "FAIL" in (out_fail / "summary.md").read_text(encoding="utf-8")
    assert "eva:eva_dead_reached:stale_family" in (out_fail / "summary.md").read_text(encoding="utf-8")

    # On --fuzz-only: stale_allowlist is NOT populated and --fail-on-stale-allowlist exits 0
    out_fuzz = tmp_path / "stale_fuzz"
    rc_fuzz = diff_fuzz.main(
        [
            "--mode",
            "local",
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

    # Container mode flag propagation
    parser = diff_fuzz.build_arg_parser()
    args = parser.parse_args(
        [
            "--mode",
            "container",
            "--out",
            str(tmp_path / "c_out"),
            "--eva-configs",
            "pr-matrix",
            "--machdeps",
            "gcc_x86_64,ppc_32",
            "--no-native-asan",
            "--native-opt-check",
            "--fail-on-stale-allowlist",
        ]
    )
    cmd = diff_fuzz.build_docker_command(args)
    inner = cmd[-1]
    assert "--eva-configs pr-matrix" in inner
    assert "--machdeps gcc_x86_64,ppc_32" in inner
    assert "--no-native-asan" in inner
    assert "--native-opt-check" in inner
    assert "--fail-on-stale-allowlist" in inner
