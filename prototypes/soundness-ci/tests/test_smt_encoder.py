"""Unit tests for the SMT-LIB2 soundness-negation encoder."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from soundness_ci.schema import (  # noqa: E402
    BottomValue,
    CrashValue,
    FvalValue,
    IntIntervalValue,
    IntSetValue,
    NoReductionValue,
    PairValue,
    ProbeRecord,
    TruthValue,
)
from soundness_ci.smt_encoder import (  # noqa: E402
    bv_signed_mem,
    encode_record,
    fp_mem,
    fp_total_le,
    int_mem,
    pick_bv_width,
    smt_int,
)


def _rec(
    op: str,
    inputs: dict,
    output: object,
    *,
    domain: str = "test",
    params: dict | None = None,
) -> ProbeRecord:
    return ProbeRecord(
        schema_version=1,
        record_id=f"{op}_000001",
        domain=domain,
        op=op,
        params=params or {},
        inputs=inputs,
        output=output,  # type: ignore[arg-type]
        pretty=f"{op}(...)",
    )


@pytest.mark.unit
def test_smt_int_and_membership_helpers() -> None:
    assert smt_int(0) == "0"
    assert smt_int(42) == "42"
    assert smt_int(-5) == "(- 5)"

    assert int_mem("x", BottomValue()) == "false"
    assert int_mem("x", NoReductionValue()) == "true"
    assert int_mem("x", IntSetValue((-3, 7))) == "(or (= x (- 3)) (= x 7))"
    assert int_mem("x", IntIntervalValue(None, None, 0, 1)) == "true"
    assert int_mem("x", IntIntervalValue(-10, 10, 1, 2)) == "(and (>= x (- 10)) (<= x 10) (= (mod x 2) 1))"


@pytest.mark.unit
def test_bv_signed_mem_handles_congruence_and_bounds() -> None:
    iv = IntIntervalValue(-15, 17, 1, 4)
    width = pick_bv_width(iv, min_width=128)
    assert width == 128
    expr = bv_signed_mem("x", width, iv)
    assert "bvsge x" in expr
    assert "bvsle x" in expr
    assert "bvsrem x (_ bv4 128)" in expr
    assert "bvslt" in expr  # Euclidean adjustment for negative bvsrem

    # Interval strictly outside signed 128-bit range is empty in 128-bit BV
    huge = IntIntervalValue(1 << 130, 1 << 131, 0, 1)
    assert bv_signed_mem("x", 128, huge) == "false"
    assert pick_bv_width(huge, min_width=128) >= 192


@pytest.mark.unit
def test_fp_mem_distinguishes_signed_zeros_and_nan() -> None:
    le_expr = fp_total_le("a", "b")
    assert "fp.isPositive a" in le_expr
    assert "fp.isNegative b" in le_expr

    nan_only = FvalValue(prec="single", min_hex=None, max_hex=None, nan=True)
    assert fp_mem("x", nan_only) == "(fp.isNaN x)"

    neg_zero_only = FvalValue(prec="single", min_hex="0x80000000", max_hex="0x80000000", nan=False)
    expr = fp_mem("x", neg_zero_only)
    assert "((_ to_fp 8 24) #x80000000)" in expr
    assert "(not (fp.isNaN x))" in expr

    with_nan = FvalValue(prec="double", min_hex="0x0000000000000000", max_hex="0x3ff0000000000000", nan=True)
    expr_nan = fp_mem("x", with_nan)
    assert expr_nan.startswith("(or (fp.isNaN x) ")
    assert "((_ to_fp 11 53) #x3ff0000000000000)" in expr_nan


@pytest.mark.unit
def test_encode_issue89_backward_mult_int_left() -> None:
    rec = _rec(
        "ival_backward_mult_int_left",
        inputs={
            "right": IntIntervalValue(-10, 10, 0, 1),
            "result": IntIntervalValue(1, 10, 0, 1),
        },
        output=IntIntervalValue(0, 10, 0, 1),
        domain="ival_bwd",
    )
    q = encode_record(rec)
    assert not q.trivial_sound
    assert q.logic == "QF_NIA"
    smt2 = q.to_standalone_smt2()
    assert "(set-logic QF_NIA)" in smt2
    assert "(* x y)" in smt2
    assert "(assert (not (and (>= x 0) (<= x 10))))" in smt2
    assert "(get-value (x y))" in smt2


@pytest.mark.unit
def test_encode_trivial_shortcuts_and_precheck_failure() -> None:
    # Unconstrained Top output -> trivial_sound
    top = IntIntervalValue(None, None, 0, 1)
    q_top = encode_record(_rec("ival_add", {"a": IntSetValue((1,)), "b": IntSetValue((2,))}, top))
    assert q_top.trivial_sound

    # NoReduction -> trivial_sound
    q_nr = encode_record(
        _rec("ival_backward_mult_int_left", {"right": top, "result": IntSetValue((1,))}, NoReductionValue())
    )
    assert q_nr.trivial_sound

    # Unknown truth -> trivial_sound
    q_unk = encode_record(
        _rec(
            "ival_forward_comp_int",
            {"a": IntSetValue((1,)), "b": IntSetValue((2,))},
            TruthValue("unknown"),
            params={"rel": "lt"},
        )
    )
    assert q_unk.trivial_sound

    # Non-representable float32 bound triggers immediate precheck failure
    bad_fv = FvalValue(
        prec="single",
        min_hex="0x3f800000",
        max_hex="0x3f800001",
        nan=False,
        bounds_exact=False,
        min_hex64="0x3ff0000000000001",
        max_hex64="0x3ff0000000000002",
    )
    q_bad = encode_record(
        _rec(
            "fval_add",
            {
                "a": FvalValue("single", "0x3f800000", "0x3f800000", False),
                "b": FvalValue("single", "0x3f800000", "0x3f800000", False),
            },
            bad_fv,
            params={"prec": "single"},
        )
    )
    assert q_bad.precheck_failure is not None
    assert "non-representable float32" in q_bad.precheck_failure

    # Kernel crash record becomes immediate CRASH precheck failure without needing SMT
    q_crash = encode_record(
        _rec(
            "fval_backward_add",
            {
                "left": FvalValue("double", "0xfff0000000000000", "0xfff0000000000000", False),
                "right": FvalValue("double", "0x3ff0000000000000", "0x4000000000000000", False),
                "result": FvalValue("double", "0xffefffffffffffff", "0x3ff0000000000000", False),
            },
            CrashValue("AbortFatal: Invalid bounds for float interval: -nan .. inf"),
            domain="fval_bwd",
            params={"prec": "double"},
        )
    )
    assert not q_crash.trivial_sound
    assert q_crash.logic == "CRASH"
    assert q_crash.precheck_failure is not None
    assert "Invalid bounds for float interval" in q_crash.precheck_failure


@pytest.mark.unit
def test_encode_all_major_op_families() -> None:
    iv_a = IntIntervalValue(-10, 10, 0, 1)
    iv_b = IntIntervalValue(-3, 5, 0, 1)
    iv_out = IntIntervalValue(-50, 50, 0, 1)
    fv_s = FvalValue("single", "0xbf800000", "0x3f800000", False)
    fv_d = FvalValue("double", "0xbff0000000000000", "0x3ff0000000000000", False)

    cases = [
        _rec("ival_div", {"a": iv_a, "b": iv_b}, iv_out),
        _rec("ival_c_rem", {"a": iv_a, "b": iv_b}, iv_out),
        _rec("ival_scale_div", {"a": iv_a}, iv_out, params={"f": "3", "pos": True}),
        _rec("ival_scale_rem", {"a": iv_a}, iv_out, params={"f": "-2", "pos": False}),
        _rec("ival_bitwise_and", {"a": iv_a, "b": iv_b}, iv_out),
        _rec("ival_shift_left", {"a": iv_a, "b": IntIntervalValue(0, 4, 0, 1)}, iv_out),
        _rec("ival_shift_right", {"a": iv_a, "b": IntIntervalValue(0, 4, 0, 1)}, iv_out),
        _rec("ival_extract_bits", {"a": iv_a}, iv_out, params={"start": 0, "stop": 7, "size": 32}),
        _rec("ival_cast_int_to_int", {"a": iv_a}, iv_out, params={"size": 8, "signed": True}),
        _rec(
            "ival_complement_int_under",
            {"a": iv_a},
            IntIntervalValue(11, 127, 0, 1),
            params={"size": 8, "signed": True},
        ),
        _rec(
            "ival_forward_comp_int",
            {"a": IntSetValue((1,)), "b": IntSetValue((2,))},
            TruthValue("true"),
            params={"rel": "lt"},
        ),
        _rec("ival_backward_comp_int_left", {"left": iv_a, "right": iv_b}, iv_out, params={"rel": "le"}),
        _rec("fval_mul", {"a": fv_s, "b": fv_s}, fv_s, params={"prec": "single"}),
        _rec("fval_round", {"a": fv_d}, fv_d, params={"prec": "double"}),
        _rec("fval_forward_comp", {"a": fv_s, "b": fv_s}, TruthValue("false"), params={"prec": "single", "rel": "ne"}),
        _rec(
            "fval_backward_add",
            {"left": fv_s, "right": fv_s, "result": fv_s},
            PairValue(fv_s, fv_s),
            params={"prec": "single"},
        ),
        _rec(
            "fval_backward_sub", {"left": fv_s, "right": fv_s, "result": fv_s}, BottomValue(), params={"prec": "single"}
        ),
        _rec(
            "fval_backward_comp_left_true", {"left": fv_s, "right": fv_s}, fv_s, params={"prec": "single", "rel": "lt"}
        ),
        _rec(
            "fval_backward_comp_left_false", {"left": fv_s, "right": fv_s}, fv_s, params={"prec": "single", "rel": "eq"}
        ),
        _rec("fval_backward_is_finite", {"a": fv_s}, fv_s, params={"prec": "single", "positive": True}),
        _rec("fval_forward_cast", {"a": fv_s}, fv_d, params={"src": "single", "dst": "double"}),
        _rec("fval_backward_cast", {"a": fv_s}, fv_d, params={"src": "double", "dst": "single"}),
        _rec("ival_cast_int_to_float", {"a": iv_a}, fv_s, params={"prec": "single"}),
        _rec("ival_cast_float_to_int", {"a": fv_s}, iv_out, params={"prec": "single", "size": 32, "signed": True}),
        _rec("ival_cast_float_to_int_inverse", {"a": iv_a}, fv_s, params={"prec": "single"}),
        _rec("ival_cast_int_to_float_inverse", {"a": fv_s}, iv_out, params={"prec": "single"}),
        _rec(
            "ival_reinterpret_float_as_int", {"a": fv_s}, iv_out, params={"prec": "single", "size": 32, "signed": False}
        ),
        _rec("ival_reinterpret_int_as_float", {"a": iv_a}, fv_s, params={"prec": "single", "size": 32}),
    ]
    for rec in cases:
        q = encode_record(rec)
        assert not q.trivial_sound, f"Expected non-trivial query for {rec.op}"
        smt2 = q.to_standalone_smt2()
        assert "(check-sat)" in smt2
        assert "(exit)" in smt2
