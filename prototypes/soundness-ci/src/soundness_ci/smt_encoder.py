"""Exact SMT-LIB2 soundness-negation encoder for Frama-C Ival and Fval records.

Every encoded query is quantifier-free (QF_LIA, QF_NIA, QF_BV, QF_FP, or QF_BVFP)
and asserts the *negation* of transfer-function soundness:
  - unsat => proved sound for all concrete values in the input concretization(s)
  - sat   => concrete soundness counterexample found!
"""

from __future__ import annotations

import struct

from soundness_ci.schema import (
    AbstractValue,
    BottomValue,
    CrashValue,
    EncodedQuery,
    FloatPrec,
    FvalValue,
    IntIntervalValue,
    IntSetValue,
    NoReductionValue,
    PairValue,
    ProbeRecord,
    TruthValue,
)

# ---------- Integer (Int) helpers ----------


def smt_int(n: int) -> str:
    if n < 0:
        return f"(- {-n})"
    return str(n)


def smt_and(parts: list[str]) -> str:
    filtered = [p for p in parts if p != "true"]
    if not filtered:
        return "true"
    if "false" in filtered:
        return "false"
    if len(filtered) == 1:
        return filtered[0]
    return "(and " + " ".join(filtered) + ")"


def smt_or(parts: list[str]) -> str:
    filtered = [p for p in parts if p != "false"]
    if not filtered:
        return "false"
    if "true" in filtered:
        return "true"
    if len(filtered) == 1:
        return filtered[0]
    return "(or " + " ".join(filtered) + ")"


def int_mem(var: str, av: AbstractValue) -> str:
    if isinstance(av, BottomValue):
        return "false"
    if isinstance(av, NoReductionValue):
        return "true"
    if isinstance(av, IntSetValue):
        if not av.values:
            return "false"
        return smt_or([f"(= {var} {smt_int(v)})" for v in av.values])
    if isinstance(av, IntIntervalValue):
        parts: list[str] = []
        if av.min_val is not None:
            parts.append(f"(>= {var} {smt_int(av.min_val)})")
        if av.max_val is not None:
            parts.append(f"(<= {var} {smt_int(av.max_val)})")
        if av.modu > 1:
            parts.append(f"(= (mod {var} {smt_int(av.modu)}) {smt_int(av.rem)})")
        return smt_and(parts)
    raise TypeError(f"Expected integer abstract value, got {type(av).__name__}")


def is_unconstrained_int(av: AbstractValue) -> bool:
    if isinstance(av, NoReductionValue):
        return True
    if isinstance(av, IntIntervalValue):
        return av.min_val is None and av.max_val is None and av.modu == 1
    return False


def int_rel_expr(rel: str, lhs: str, rhs: str) -> str:
    table = {
        "lt": f"(< {lhs} {rhs})",
        "gt": f"(> {lhs} {rhs})",
        "le": f"(<= {lhs} {rhs})",
        "ge": f"(>= {lhs} {rhs})",
        "eq": f"(= {lhs} {rhs})",
        "ne": f"(not (= {lhs} {rhs}))",
    }
    return table[rel]


def c_div_rem_constraints(x: str, y: str, q: str, r: str) -> list[str]:
    """Exact C99 truncating-toward-zero division/remainder relation for y != 0."""
    abs_y = f"(ite (< {y} 0) (- {y}) {y})"
    return [
        f"(not (= {y} 0))",
        f"(= {x} (+ (* {y} {q}) {r}))",
        f"(=> (>= {x} 0) (and (>= {r} 0) (< {r} {abs_y})))",
        f"(=> (< {x} 0) (and (<= {r} 0) (> {r} (- {abs_y}))))",
    ]


def e_div_rem_constraints(x: str, y: str, q: str, r: str) -> list[str]:
    """Exact Euclidean division/remainder relation for y != 0 (0 <= r < |y|)."""
    abs_y = f"(ite (< {y} 0) (- {y}) {y})"
    return [
        f"(not (= {y} 0))",
        f"(= {x} (+ (* {y} {q}) {r}))",
        f"(>= {r} 0)",
        f"(< {r} {abs_y})",
    ]


# ---------- BitVector (QF_BV) helpers ----------


def _max_const_bits(av: AbstractValue) -> int:
    if isinstance(av, IntSetValue):
        return max((v.bit_length() for v in av.values), default=1)
    if isinstance(av, IntIntervalValue):
        bits = [av.modu.bit_length(), av.rem.bit_length()]
        if av.min_val is not None:
            bits.append(av.min_val.bit_length())
        if av.max_val is not None:
            bits.append(av.max_val.bit_length())
        return max(bits)
    return 1


def pick_bv_width(*avs: AbstractValue, min_width: int = 128) -> int:
    needed = max((_max_const_bits(av) for av in avs), default=1)
    width = max(min_width, needed + 16)
    # Round up to multiple of 64 for tidy bitvector widths
    return ((width + 63) // 64) * 64


def bv_const(val: int, width: int) -> str:
    mask = (1 << width) - 1
    return f"(_ bv{val & mask} {width})"


def bv_signed_mem(var: str, width: int, av: AbstractValue) -> str:
    """Membership of a signed `width`-bit bitvector `var` in integer AbstractValue `av`."""
    if isinstance(av, BottomValue):
        return "false"
    if isinstance(av, NoReductionValue):
        return "true"
    bv_min = -(1 << (width - 1))
    bv_max = (1 << (width - 1)) - 1
    if isinstance(av, IntSetValue):
        in_range = [v for v in av.values if bv_min <= v <= bv_max]
        if not in_range:
            return "false"
        return smt_or([f"(= {var} {bv_const(v, width)})" for v in in_range])
    if isinstance(av, IntIntervalValue):
        parts: list[str] = []
        if av.min_val is not None:
            if av.min_val > bv_max:
                return "false"
            if av.min_val > bv_min:
                parts.append(f"(bvsge {var} {bv_const(av.min_val, width)})")
        if av.max_val is not None:
            if av.max_val < bv_min:
                return "false"
            if av.max_val < bv_max:
                parts.append(f"(bvsle {var} {bv_const(av.max_val, width)})")
        if av.modu > 1:
            if av.modu >= (1 << (width - 2)):
                raise ValueError(f"BV width {width} too small for modulus {av.modu}")
            m = bv_const(av.modu, width)
            r = bv_const(av.rem, width)
            zero = bv_const(0, width)
            sr = f"(bvsrem {var} {m})"
            er = f"(ite (bvslt {sr} {zero}) (bvadd {sr} {m}) {sr})"
            parts.append(f"(= {er} {r})")
        return smt_and(parts)
    raise TypeError(f"Expected integer abstract value for BV membership, got {type(av).__name__}")


# ---------- Floating-Point (QF_FP) helpers ----------


def fp_params(prec: FloatPrec) -> tuple[int, int, int]:
    """Return (exponent_bits, significand_bits, total_bits)."""
    if prec == "single":
        return (8, 24, 32)
    return (11, 53, 64)


def fp_sort(prec: FloatPrec) -> str:
    eb, sb, _ = fp_params(prec)
    return f"(_ FloatingPoint {eb} {sb})"


def fp_lit_from_hex(prec: FloatPrec, hex_str: str) -> str:
    eb, sb, bits = fp_params(prec)
    cleaned = hex_str.lower()
    if cleaned.startswith("0x"):
        cleaned = cleaned[2:]
    expected_hex_len = bits // 4
    cleaned = cleaned.zfill(expected_hex_len)
    if len(cleaned) != expected_hex_len:
        raise ValueError(f"Hex literal {hex_str!r} does not match {bits}-bit float")
    return f"((_ to_fp {eb} {sb}) #x{cleaned})"


def fp_lit_from_float(prec: FloatPrec, val: float) -> str:
    if prec == "single":
        raw = struct.unpack(">I", struct.pack(">f", val))[0]
        return fp_lit_from_hex("single", f"0x{raw:08x}")
    raw = struct.unpack(">Q", struct.pack(">d", val))[0]
    return fp_lit_from_hex("double", f"0x{raw:016x}")


def fp_total_le(a: str, b: str) -> str:
    """IEEE-754 total order on non-NaN floats, matching Frama-C Fval.F.compare (-0.0 < +0.0)."""
    return f"(or (fp.lt {a} {b}) (and (fp.eq {a} {b}) (or (not (fp.isZero {a})) (not (and (fp.isPositive {a}) (fp.isNegative {b}))))))"


def fp_mem(var: str, av: AbstractValue) -> str:
    if isinstance(av, BottomValue):
        return "false"
    if not isinstance(av, FvalValue):
        raise TypeError(f"Expected FvalValue, got {type(av).__name__}")
    if av.min_hex is None or av.max_hex is None:
        return f"(fp.isNaN {var})" if av.nan else "false"
    lo = fp_lit_from_hex(av.prec, av.min_hex)
    hi = fp_lit_from_hex(av.prec, av.max_hex)
    in_range = f"(and (not (fp.isNaN {var})) {fp_total_le(lo, var)} {fp_total_le(var, hi)})"
    if av.nan:
        return f"(or (fp.isNaN {var}) {in_range})"
    return in_range


def fp_is_top(av: AbstractValue) -> bool:
    if not isinstance(av, FvalValue):
        return False
    if not av.nan or av.min_hex is None or av.max_hex is None:
        return False
    if av.prec == "single":
        return av.min_hex.lower() == "0xff800000" and av.max_hex.lower() == "0x7f800000"
    return av.min_hex.lower() == "0xfff0000000000000" and av.max_hex.lower() == "0x7ff0000000000000"


def fp_rel_expr(rel: str, lhs: str, rhs: str) -> str:
    table = {
        "lt": f"(fp.lt {lhs} {rhs})",
        "gt": f"(fp.gt {lhs} {rhs})",
        "le": f"(fp.leq {lhs} {rhs})",
        "ge": f"(fp.geq {lhs} {rhs})",
        "eq": f"(fp.eq {lhs} {rhs})",
        "ne": f"(not (fp.eq {lhs} {rhs}))",
    }
    return table[rel]


def _check_fval_exactness(av: AbstractValue) -> str | None:
    if isinstance(av, FvalValue) and not av.bounds_exact:
        return (
            f"Fval({av.prec}) returned non-representable float32 bound(s): min64={av.min_hex64}, max64={av.max_hex64}"
        )
    if isinstance(av, PairValue):
        return _check_fval_exactness(av.left) or _check_fval_exactness(av.right)
    return None


def _trivial(record: ProbeRecord, logic: str) -> EncodedQuery:
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=True,
        precheck_failure=None,
        witness_vars=(),
        declarations=(),
        assertions=(),
    )


def _precheck_fail(record: ProbeRecord, logic: str, msg: str) -> EncodedQuery:
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=msg,
        witness_vars=(),
        declarations=(),
        assertions=(),
    )


# ---------- Main dispatch ----------


def encode_record(record: ProbeRecord) -> EncodedQuery:
    """Encode a single ProbeRecord into its SMT-LIB2 soundness-negation query."""
    if isinstance(record.output, CrashValue):
        return _precheck_fail(record, "CRASH", f"Frama-C kernel crash: {record.output.message}")

    exact_err = _check_fval_exactness(record.output)
    if exact_err is not None:
        return _precheck_fail(record, "QF_FP", exact_err)

    op = record.op
    if op in ("ival_add", "ival_sub", "ival_mul", "ival_div", "ival_c_rem"):
        return _encode_ival_bin_arith(record)
    if op in ("ival_neg", "ival_abs", "ival_scale_div", "ival_scale_rem"):
        return _encode_ival_unary_arith(record)
    if op in (
        "ival_bitwise_and",
        "ival_bitwise_or",
        "ival_bitwise_xor",
        "ival_bitwise_signed_not",
        "ival_bitwise_unsigned_not",
        "ival_shift_left",
        "ival_shift_right",
        "ival_extract_bits",
    ):
        return _encode_ival_bitwise(record)
    if op in ("ival_cast_int_to_int", "ival_complement_int_under"):
        return _encode_ival_cast(record)
    if op == "ival_forward_comp_int":
        return _encode_ival_comp(record)
    if op in ("ival_backward_mult_int_left", "ival_backward_comp_int_left"):
        return _encode_ival_bwd(record)
    if op in ("fval_add", "fval_sub", "fval_mul", "fval_div"):
        return _encode_fval_arith(record)
    if op in (
        "fval_neg",
        "fval_abs",
        "fval_sqrt",
        "fval_floor",
        "fval_ceil",
        "fval_trunc",
        "fval_round",
    ):
        return _encode_fval_unary(record)
    if op == "fval_forward_comp":
        return _encode_fval_comp(record)
    if op in (
        "fval_backward_add",
        "fval_backward_sub",
        "fval_backward_comp_left_true",
        "fval_backward_comp_left_false",
        "fval_backward_is_finite",
        "fval_backward_is_infinite",
        "fval_backward_is_nan",
    ):
        return _encode_fval_bwd(record)
    if op in ("fval_forward_cast", "fval_backward_cast"):
        return _encode_fval_cast(record)
    if op in (
        "ival_cast_int_to_float",
        "ival_cast_float_to_int",
        "ival_cast_float_to_int_inverse",
        "ival_cast_int_to_float_inverse",
        "ival_reinterpret_float_as_int",
        "ival_reinterpret_int_as_float",
    ):
        return _encode_ival_float_cast(record)
    raise ValueError(f"Unsupported probe op: {op!r}")


# ---------- Per-group encoders ----------


def _encode_ival_bin_arith(record: ProbeRecord) -> EncodedQuery:
    a = record.inputs["a"]
    b = record.inputs["b"]
    out = record.output
    op = record.op
    logic = "QF_LIA" if op in ("ival_add", "ival_sub") else "QF_NIA"
    if isinstance(a, BottomValue) or isinstance(b, BottomValue) or is_unconstrained_int(out):
        return _trivial(record, logic)

    decls = ["(declare-const x Int)", "(declare-const y Int)"]
    asserts = [f"(assert {int_mem('x', a)})", f"(assert {int_mem('y', b)})"]
    witness = ["x", "y"]

    if op == "ival_add":
        res = "(+ x y)"
    elif op == "ival_sub":
        res = "(- x y)"
    elif op == "ival_mul":
        res = "(* x y)"
    elif op in ("ival_div", "ival_c_rem"):
        decls.extend(["(declare-const q Int)", "(declare-const rem Int)"])
        asserts.extend(f"(assert {c})" for c in c_div_rem_constraints("x", "y", "q", "rem"))
        witness.extend(["q", "rem"])
        res = "q" if op == "ival_div" else "rem"
    else:
        raise AssertionError(op)

    asserts.append(f"(assert (not {int_mem(res, out)}))")
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=tuple(witness),
        declarations=tuple(decls),
        assertions=tuple(asserts),
    )


def _encode_ival_unary_arith(record: ProbeRecord) -> EncodedQuery:
    a = record.inputs["a"]
    out = record.output
    op = record.op
    logic = "QF_LIA"
    if isinstance(a, BottomValue) or is_unconstrained_int(out):
        return _trivial(record, logic)

    decls = ["(declare-const x Int)"]
    asserts = [f"(assert {int_mem('x', a)})"]
    witness = ["x"]

    if op == "ival_neg":
        res = "(- x)"
    elif op == "ival_abs":
        res = "(ite (< x 0) (- x) x)"
    elif op in ("ival_scale_div", "ival_scale_rem"):
        f_val = int(record.params["f"])
        pos = bool(record.params["pos"])
        f_expr = smt_int(f_val)
        decls.extend(["(declare-const q Int)", "(declare-const rem Int)"])
        constraints = (
            e_div_rem_constraints("x", f_expr, "q", "rem") if pos else c_div_rem_constraints("x", f_expr, "q", "rem")
        )
        asserts.extend(f"(assert {c})" for c in constraints)
        witness.extend(["q", "rem"])
        res = "q" if op == "ival_scale_div" else "rem"
    else:
        raise AssertionError(op)

    asserts.append(f"(assert (not {int_mem(res, out)}))")
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=tuple(witness),
        declarations=tuple(decls),
        assertions=tuple(asserts),
    )


def _encode_ival_bitwise(record: ProbeRecord) -> EncodedQuery:
    op = record.op
    a = record.inputs["a"]
    b = record.inputs.get("b")
    out = record.output
    logic = "QF_BV"
    if isinstance(a, BottomValue) or (b is not None and isinstance(b, BottomValue)) or is_unconstrained_int(out):
        return _trivial(record, logic)

    avs: list[AbstractValue] = [a, out]
    if b is not None:
        avs.append(b)
    width = pick_bv_width(*avs, min_width=128)
    decls = [f"(declare-const x (_ BitVec {width}))"]
    asserts = [f"(assert {bv_signed_mem('x', width, a)})"]
    witness = ["x"]

    if op in ("ival_bitwise_and", "ival_bitwise_or", "ival_bitwise_xor", "ival_shift_left", "ival_shift_right"):
        assert b is not None
        decls.append(f"(declare-const y (_ BitVec {width}))")
        asserts.append(f"(assert {bv_signed_mem('y', width, b)})")
        witness.append("y")
        if op == "ival_bitwise_and":
            res = "(bvand x y)"
        elif op == "ival_bitwise_or":
            res = "(bvor x y)"
        elif op == "ival_bitwise_xor":
            res = "(bvxor x y)"
        elif op == "ival_shift_left":
            # Ival.shift_left narrows shift amount to y >= 0.
            asserts.append(f"(assert (bvsge y {bv_const(0, width)}))")
            asserts.append(f"(assert (bvsle y {bv_const(60, width)}))")
            res = "(bvshl x y)"
        else:  # ival_shift_right: arithmetic right shift = Euclidean div by 2^y for y >= 0
            asserts.append(f"(assert (bvsge y {bv_const(0, width)}))")
            res = "(bvashr x y)"
    elif op == "ival_bitwise_signed_not":
        res = "(bvnot x)"
    elif op == "ival_bitwise_unsigned_not":
        size = int(record.params["size"])
        mask = (1 << size) - 1
        asserts.append(f"(assert (bvsge x {bv_const(0, width)}))")
        asserts.append(f"(assert (bvsle x {bv_const(mask, width)}))")
        res = f"(bvsub {bv_const(mask, width)} x)"
    elif op == "ival_extract_bits":
        start = int(record.params["start"])
        stop = int(record.params["stop"])
        k = stop - start + 1
        ext = f"((_ extract {stop} {start}) x)"
        res = f"((_ zero_extend {width - k}) {ext})"
    else:
        raise AssertionError(op)

    decls.append(f"(declare-const r (_ BitVec {width}))")
    asserts.append(f"(assert (= r {res}))")
    asserts.append(f"(assert (not {bv_signed_mem('r', width, out)}))")
    witness.append("r")
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=tuple(witness),
        declarations=tuple(decls),
        assertions=tuple(asserts),
    )


def _encode_ival_cast(record: ProbeRecord) -> EncodedQuery:
    op = record.op
    a = record.inputs["a"]
    out = record.output
    size = int(record.params["size"])
    signed = bool(record.params["signed"])
    logic = "QF_LIA"

    if op == "ival_cast_int_to_int":
        if isinstance(a, BottomValue) or is_unconstrained_int(out):
            return _trivial(record, logic)
        modulus = 1 << size
        if signed:
            half = 1 << (size - 1)
            res = f"(- (mod (+ x {smt_int(half)}) {smt_int(modulus)}) {smt_int(half)})"
        else:
            res = f"(mod x {smt_int(modulus)})"
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x",),
            declarations=("(declare-const x Int)",),
            assertions=(
                f"(assert {int_mem('x', a)})",
                f"(assert (not {int_mem(res, out)}))",
            ),
        )

    # ival_complement_int_under: UNDER-approximation!
    # Every x in gamma(out) must lie in the type range AND NOT in gamma(a).
    if isinstance(out, BottomValue):
        return _trivial(record, logic)
    if signed:
        lo_t = -(1 << (size - 1))
        hi_t = (1 << (size - 1)) - 1
    else:
        lo_t = 0
        hi_t = (1 << size) - 1
    out_of_type = f"(or (< x {smt_int(lo_t)}) (> x {smt_int(hi_t)}))"
    bad = smt_or([out_of_type, int_mem("x", a)])
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x",),
        declarations=("(declare-const x Int)",),
        assertions=(
            f"(assert {int_mem('x', out)})",
            f"(assert {bad})",
        ),
    )


def _encode_ival_comp(record: ProbeRecord) -> EncodedQuery:
    a = record.inputs["a"]
    b = record.inputs["b"]
    out = record.output
    assert isinstance(out, TruthValue)
    logic = "QF_LIA"
    if out.value == "unknown" or isinstance(a, BottomValue) or isinstance(b, BottomValue):
        return _trivial(record, logic)
    rel = str(record.params["rel"])
    cond = int_rel_expr(rel, "x", "y")
    neg = f"(not {cond})" if out.value == "true" else cond
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "y"),
        declarations=("(declare-const x Int)", "(declare-const y Int)"),
        assertions=(
            f"(assert {int_mem('x', a)})",
            f"(assert {int_mem('y', b)})",
            f"(assert {neg})",
        ),
    )


def _encode_ival_bwd(record: ProbeRecord) -> EncodedQuery:
    op = record.op
    out = record.output
    if op == "ival_backward_mult_int_left":
        logic = "QF_NIA"
        right = record.inputs["right"]
        result = record.inputs["result"]
        if isinstance(right, BottomValue) or isinstance(result, BottomValue) or is_unconstrained_int(out):
            return _trivial(record, logic)
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "y"),
            declarations=("(declare-const x Int)", "(declare-const y Int)"),
            assertions=(
                f"(assert {int_mem('y', right)})",
                f"(assert {int_mem('(* x y)', result)})",
                f"(assert (not {int_mem('x', out)}))",
            ),
        )

    # ival_backward_comp_int_left
    logic = "QF_LIA"
    left = record.inputs["left"]
    right = record.inputs["right"]
    if isinstance(left, BottomValue) or isinstance(right, BottomValue) or is_unconstrained_int(out):
        return _trivial(record, logic)
    rel = str(record.params["rel"])
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "y"),
        declarations=("(declare-const x Int)", "(declare-const y Int)"),
        assertions=(
            f"(assert {int_mem('x', left)})",
            f"(assert {int_mem('y', right)})",
            f"(assert {int_rel_expr(rel, 'x', 'y')})",
            f"(assert (not {int_mem('x', out)}))",
        ),
    )


def _encode_fval_arith(record: ProbeRecord) -> EncodedQuery:
    prec: FloatPrec = record.params["prec"]
    a = record.inputs["a"]
    b = record.inputs["b"]
    out = record.output
    logic = "QF_FP"
    if fp_is_top(out):
        return _trivial(record, logic)

    sort = fp_sort(prec)
    op_map = {
        "fval_add": "(fp.add RNE x y)",
        "fval_sub": "(fp.sub RNE x y)",
        "fval_mul": "(fp.mul RNE x y)",
        "fval_div": "(fp.div RNE x y)",
    }
    res = op_map[record.op]
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "y", "r"),
        declarations=(
            f"(declare-const x {sort})",
            f"(declare-const y {sort})",
            f"(declare-const r {sort})",
        ),
        assertions=(
            f"(assert {fp_mem('x', a)})",
            f"(assert {fp_mem('y', b)})",
            f"(assert (= r {res}))",
            f"(assert (not {fp_mem('r', out)}))",
        ),
    )


def _encode_fval_unary(record: ProbeRecord) -> EncodedQuery:
    prec: FloatPrec = record.params["prec"]
    a = record.inputs["a"]
    out = record.output
    logic = "QF_FP"
    if fp_is_top(out):
        return _trivial(record, logic)

    sort = fp_sort(prec)
    op_map = {
        "fval_neg": "(fp.neg x)",
        "fval_abs": "(fp.abs x)",
        "fval_sqrt": "(fp.sqrt RNE x)",
        "fval_floor": "(fp.roundToIntegral RTN x)",
        "fval_ceil": "(fp.roundToIntegral RTP x)",
        "fval_trunc": "(fp.roundToIntegral RTZ x)",
        "fval_round": "(fp.roundToIntegral RNA x)",
    }
    res = op_map[record.op]
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "r"),
        declarations=(f"(declare-const x {sort})", f"(declare-const r {sort})"),
        assertions=(
            f"(assert {fp_mem('x', a)})",
            f"(assert (= r {res}))",
            f"(assert (not {fp_mem('r', out)}))",
        ),
    )


def _encode_fval_comp(record: ProbeRecord) -> EncodedQuery:
    prec: FloatPrec = record.params["prec"]
    a = record.inputs["a"]
    b = record.inputs["b"]
    out = record.output
    assert isinstance(out, TruthValue)
    logic = "QF_FP"
    if out.value == "unknown":
        return _trivial(record, logic)
    sort = fp_sort(prec)
    rel = str(record.params["rel"])
    cond = fp_rel_expr(rel, "x", "y")
    neg = f"(not {cond})" if out.value == "true" else cond
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "y"),
        declarations=(f"(declare-const x {sort})", f"(declare-const y {sort})"),
        assertions=(
            f"(assert {fp_mem('x', a)})",
            f"(assert {fp_mem('y', b)})",
            f"(assert {neg})",
        ),
    )


def _encode_fval_bwd(record: ProbeRecord) -> EncodedQuery:
    prec: FloatPrec = record.params["prec"]
    sort = fp_sort(prec)
    op = record.op
    out = record.output
    logic = "QF_FP"

    if op in ("fval_backward_add", "fval_backward_sub"):
        left = record.inputs["left"]
        right = record.inputs["right"]
        result = record.inputs["result"]
        if isinstance(out, PairValue) and fp_is_top(out.left) and fp_is_top(out.right):
            return _trivial(record, logic)
        expr = "(fp.add RNE x y)" if op == "fval_backward_add" else "(fp.sub RNE x y)"
        if isinstance(out, BottomValue):
            violation = "true"
        elif isinstance(out, PairValue):
            violation = f"(or (not {fp_mem('x', out.left)}) (not {fp_mem('y', out.right)}))"
        else:
            raise TypeError(f"Unexpected output for {op}: {type(out).__name__}")
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "y", "r"),
            declarations=(
                f"(declare-const x {sort})",
                f"(declare-const y {sort})",
                f"(declare-const r {sort})",
            ),
            assertions=(
                f"(assert {fp_mem('x', left)})",
                f"(assert {fp_mem('y', right)})",
                f"(assert (= r {expr}))",
                f"(assert {fp_mem('r', result)})",
                f"(assert {violation})",
            ),
        )

    if op in ("fval_backward_comp_left_true", "fval_backward_comp_left_false"):
        left = record.inputs["left"]
        right = record.inputs["right"]
        if fp_is_top(out):
            return _trivial(record, logic)
        rel = str(record.params["rel"])
        cond = fp_rel_expr(rel, "x", "y")
        if op == "fval_backward_comp_left_false":
            cond = f"(not {cond})"
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "y"),
            declarations=(f"(declare-const x {sort})", f"(declare-const y {sort})"),
            assertions=(
                f"(assert {fp_mem('x', left)})",
                f"(assert {fp_mem('y', right)})",
                f"(assert {cond})",
                f"(assert (not {fp_mem('x', out)}))",
            ),
        )

    # fval_backward_is_finite / is_infinite / is_nan
    a = record.inputs["a"]
    if fp_is_top(out):
        return _trivial(record, logic)
    positive = bool(record.params["positive"])
    if op == "fval_backward_is_finite":
        pred = "(and (not (fp.isNaN x)) (not (fp.isInfinite x)))"
    elif op == "fval_backward_is_infinite":
        pred = "(fp.isInfinite x)"
    else:
        pred = "(fp.isNaN x)"
    if not positive:
        pred = f"(not {pred})"
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x",),
        declarations=(f"(declare-const x {sort})",),
        assertions=(
            f"(assert {fp_mem('x', a)})",
            f"(assert {pred})",
            f"(assert (not {fp_mem('x', out)}))",
        ),
    )


def _encode_fval_cast(record: ProbeRecord) -> EncodedQuery:
    src: FloatPrec = record.params["src"]
    dst: FloatPrec = record.params["dst"]
    a = record.inputs["a"]
    out = record.output
    logic = "QF_FP"
    if fp_is_top(out):
        return _trivial(record, logic)

    src_sort = fp_sort(src)
    dst_sort = fp_sort(dst)
    eb_d, sb_d, _ = fp_params(dst)

    if record.op == "fval_forward_cast":
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=record.op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "r"),
            declarations=(f"(declare-const x {src_sort})", f"(declare-const r {dst_sort})"),
            assertions=(
                f"(assert {fp_mem('x', a)})",
                f"(assert (= r ((_ to_fp {eb_d} {sb_d}) RNE x)))",
                f"(assert (not {fp_mem('r', out)}))",
            ),
        )

    # fval_backward_cast: forall x : src, ((to_fp dst) RNE x) in a => x in out
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=record.op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("x", "r"),
        declarations=(f"(declare-const x {src_sort})", f"(declare-const r {dst_sort})"),
        assertions=(
            f"(assert (= r ((_ to_fp {eb_d} {sb_d}) RNE x)))",
            f"(assert {fp_mem('r', a)})",
            f"(assert (not {fp_mem('x', out)}))",
        ),
    )


def _encode_ival_float_cast(record: ProbeRecord) -> EncodedQuery:
    op = record.op
    prec: FloatPrec = record.params["prec"]
    eb, sb, fp_bits = fp_params(prec)
    sort = fp_sort(prec)
    a = record.inputs["a"]
    out = record.output
    logic = "QF_BVFP"

    if op == "ival_cast_int_to_float":
        if isinstance(a, BottomValue) or fp_is_top(out):
            return _trivial(record, logic)
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "r"),
            declarations=("(declare-const x (_ BitVec 64))", f"(declare-const r {sort})"),
            assertions=(
                f"(assert {bv_signed_mem('x', 64, a)})",
                f"(assert (= r ((_ to_fp {eb} {sb}) RNE x)))",
                f"(assert (not {fp_mem('r', out)}))",
            ),
        )

    if op == "ival_cast_float_to_int":
        if is_unconstrained_int(out):
            return _trivial(record, logic)
        size = int(record.params["size"])
        signed = bool(record.params["signed"])
        sig_bits = 24 if prec == "single" else 53
        tx = "(fp.roundToIntegral RTZ x)"
        if signed:
            lo_i = -(1 << (size - 1))
            hi_i = (1 << (size - 1)) - 1
            if size <= sig_bits:
                in_bounds = (
                    f"(and (fp.geq {tx} {fp_lit_from_float(prec, float(lo_i))})"
                    f" (fp.leq {tx} {fp_lit_from_float(prec, float(hi_i))}))"
                )
            else:
                # Power-of-two bounds are exact; for float32/int32 no float exists in (-2^31-1, -2^31).
                in_bounds = (
                    f"(and (fp.geq x {fp_lit_from_float(prec, float(lo_i))})"
                    f" (fp.lt x {fp_lit_from_float(prec, float(1 << (size - 1)))}))"
                )
            raw_conv = f"((_ fp.to_sbv {size}) RTZ x)"
            conv64 = raw_conv if size == 64 else f"((_ sign_extend {64 - size}) {raw_conv})"
        else:
            hi_u = (1 << size) - 1
            if size <= sig_bits:
                in_bounds = (
                    f"(and (fp.geq {tx} {fp_lit_from_float(prec, 0.0)})"
                    f" (fp.leq {tx} {fp_lit_from_float(prec, float(hi_u))}))"
                )
            else:
                in_bounds = (
                    f"(and (fp.gt x {fp_lit_from_float(prec, -1.0)})"
                    f" (fp.lt x {fp_lit_from_float(prec, float(1 << size))}))"
                )
            raw_conv = f"((_ fp.to_ubv {size}) RTZ x)"
            conv64 = raw_conv if size == 64 else f"((_ zero_extend {64 - size}) {raw_conv})"

        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "r"),
            declarations=(f"(declare-const x {sort})", "(declare-const r (_ BitVec 64))"),
            assertions=(
                f"(assert {fp_mem('x', a)})",
                "(assert (not (fp.isNaN x)))",
                "(assert (not (fp.isInfinite x)))",
                f"(assert {in_bounds})",
                f"(assert (= r {conv64}))",
                f"(assert (not {bv_signed_mem('r', 64, out)}))",
            ),
        )

    if op == "ival_cast_float_to_int_inverse":
        if isinstance(a, BottomValue) or fp_is_top(out):
            return _trivial(record, logic)
        lo64 = fp_lit_from_float(prec, float(-(1 << 63)))
        hi64 = fp_lit_from_float(prec, float(1 << 63))
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("x", "n"),
            declarations=(f"(declare-const x {sort})", "(declare-const n (_ BitVec 64))"),
            assertions=(
                "(assert (not (fp.isNaN x)))",
                "(assert (not (fp.isInfinite x)))",
                f"(assert (fp.geq x {lo64}))",
                f"(assert (fp.lt x {hi64}))",
                "(assert (= n ((_ fp.to_sbv 64) RTZ x)))",
                f"(assert {bv_signed_mem('n', 64, a)})",
                f"(assert (not {fp_mem('x', out)}))",
            ),
        )

    if op == "ival_cast_int_to_float_inverse":
        if is_unconstrained_int(out):
            return _trivial(record, logic)
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("n", "f"),
            declarations=("(declare-const n (_ BitVec 64))", f"(declare-const f {sort})"),
            assertions=(
                f"(assert (= f ((_ to_fp {eb} {sb}) RNE n)))",
                f"(assert {fp_mem('f', a)})",
                f"(assert (not {bv_signed_mem('n', 64, out)}))",
            ),
        )

    if op == "ival_reinterpret_float_as_int":
        if is_unconstrained_int(out):
            return _trivial(record, logic)
        size = int(record.params["size"])
        signed = bool(record.params["signed"])
        assert size == fp_bits
        width = pick_bv_width(out, min_width=128)
        ext = f"((_ sign_extend {width - size}) b)" if signed else f"((_ zero_extend {width - size}) b)"
        return EncodedQuery(
            record_id=record.record_id,
            domain=record.domain,
            op=op,
            logic=logic,
            trivial_sound=False,
            precheck_failure=None,
            witness_vars=("b", "x", "r"),
            declarations=(
                f"(declare-const b (_ BitVec {size}))",
                f"(declare-const x {sort})",
                f"(declare-const r (_ BitVec {width}))",
            ),
            assertions=(
                f"(assert (= x ((_ to_fp {eb} {sb}) b)))",
                f"(assert {fp_mem('x', a)})",
                f"(assert (= r {ext}))",
                f"(assert (not {bv_signed_mem('r', width, out)}))",
            ),
        )

    # ival_reinterpret_int_as_float
    if isinstance(a, BottomValue) or fp_is_top(out):
        return _trivial(record, logic)
    size = int(record.params["size"])
    assert size == fp_bits
    width = pick_bv_width(a, min_width=128)
    return EncodedQuery(
        record_id=record.record_id,
        domain=record.domain,
        op=op,
        logic=logic,
        trivial_sound=False,
        precheck_failure=None,
        witness_vars=("n", "x"),
        declarations=(f"(declare-const n (_ BitVec {width}))", f"(declare-const x {sort})"),
        assertions=(
            f"(assert {bv_signed_mem('n', width, a)})",
            f"(assert (= x ((_ to_fp {eb} {sb}) ((_ extract {size - 1} 0) n))))",
            f"(assert (not {fp_mem('x', out)}))",
        ),
    )
