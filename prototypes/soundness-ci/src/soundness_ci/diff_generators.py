"""Guaranteed-UB-free C11 + ACSL micro-program generators for Prototype 3.

Six modular generators target the semantic seams where Frama-C's Kernel,
Eva (default and non-default domains), WP, and E-ACSL most often diverge
from C11/IEEE-754/ACSL semantics:
  - gen_a: Literals, Types, Casts & Constant Folding
  - gen_b: ACSL Logic & Guarded Terms
  - gen_c: Small Arithmetic, Bitwise & Pointer/Struct Kernels (10-30 lines)
  - gen_d: Non-default Eva Domains, Aliasing, Recursion & MemExec
  - gen_e: Eva ACSL Evaluation, Reduction & Contract Transfer (LogicEval_core)
  - gen_f: Cvalue Memory/String/Malloc Builtins & Taint Patterns
"""

from __future__ import annotations

import math
import random
import struct
from fractions import Fraction
from typing import Literal

from soundness_ci.diff_schema import ALL_GENERATORS, GeneratedCase, GeneratorName

ProfileName = Literal["quick", "full"]


def _f32_round(val: float) -> float:
    return float(struct.unpack("!f", struct.pack("!f", val))[0])


def _f64_hex(val: float) -> str:
    return val.hex()


def _f32_hex(val: float) -> str:
    return _f32_round(val).hex() + "f"


def _c_int32(val: int) -> int:
    masked = val & 0xFFFFFFFF
    return masked - 0x100000000 if (masked & 0x80000000) else masked


def _c_uint32(val: int) -> int:
    return val & 0xFFFFFFFF


def _c_trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return -q if ((a < 0) ^ (b < 0)) else q


def _c_trunc_rem(a: int, b: int) -> int:
    return a - _c_trunc_div(a, b) * b


def _wrap_main_program(
    *,
    defines: tuple[str, ...] = (),
    includes: tuple[str, ...] = ("<stdint.h>",),
    preamble: str = "",
    body: str,
    digest_expr: str = "0u",
    c_truth_expr: str | None = None,
    acsl_stmt: str,
    include_reach_end: bool = True,
) -> str:
    header_lines = [f"#define {d}" for d in defines] + [f"#include {h}" for h in includes]
    inc_lines = "\n".join(header_lines)
    parts = [inc_lines] if inc_lines else []
    if preamble.strip():
        parts.append(preamble.strip())
    ret_line = (
        f"  return (int)((((uint64_t)({digest_expr}) % 62u) * 2u) + (uint64_t)(({c_truth_expr}) != 0));"
        if c_truth_expr is not None
        else f"  return (int)((uint64_t)({digest_expr}) % 125u);"
    )
    reach_line = "  //@ check reach_end: 1 == 1;\n" if include_reach_end else ""
    main_fn = f"int main(void) {{\n{body}\n  {acsl_stmt}\n{reach_line}{ret_line}\n}}"
    parts.append(main_fn)
    return "\n\n".join(parts) + "\n"


def _prop_stmt(expected_truth: bool, pred: str, label: str = "diff_prop") -> str:
    kw = "assert" if expected_truth else "check"
    return f"//@ {kw} {label}: {pred};"


# ---------------------------------------------------------------------------
# Generator A: Literals, Types, Casts & Constant Folding
# ---------------------------------------------------------------------------


def _gen_a_enum_typing(
    case_id: str, wave: int, seed: int, *, expected_truth: bool, n_val: int, neg_val: int
) -> GeneratedCase:
    c_truth = 1 if (neg_val < n_val) else 0
    acsl_ok = c_truth if expected_truth else (1 - c_truth)
    src = _wrap_main_program(
        preamble=f"enum AnonLimit {{ LIM = {n_val} }};\nenum SmallUnsigned {{ SU_ZERO = 0, SU_ONE = 1 }};",
        body=(
            f"  int i = {neg_val};\n"
            "  int c_signed = (i < LIM);\n"
            "  enum SmallUnsigned su = (enum SmallUnsigned)-1;\n"
            "  int c_unsigned = (su < SU_ONE);\n"
            "  int sum = (c_signed * 10) + c_unsigned;"
        ),
        digest_expr="(uint64_t)(sum + 100)",
        c_truth_expr="(c_signed == 1) && (c_unsigned == 0)",
        acsl_stmt=_prop_stmt(
            expected_truth,
            f"c_signed == {1 if expected_truth else 0} && c_unsigned == {0 if expected_truth else 1}",
        ),
    )
    # Note: if expected_truth is False, acsl_ok differs; ensure c_truth_encoded remains True for (c_signed == 1)
    if not expected_truth:
        src = _wrap_main_program(
            preamble=f"enum AnonLimit {{ LIM = {n_val} }};\nenum SmallUnsigned {{ SU_ZERO = 0, SU_ONE = 1 }};",
            body=(
                f"  int i = {neg_val};\n"
                "  int c_signed = (i < LIM);\n"
                "  enum SmallUnsigned su = (enum SmallUnsigned)-1;\n"
                "  int c_unsigned = (su < SU_ONE);\n"
                "  int ok = (c_signed == 1) && (c_unsigned == 0);"
            ),
            digest_expr="(uint64_t)(c_signed + 2 * c_unsigned)",
            c_truth_expr="!ok",
            acsl_stmt=_prop_stmt(False, f"(i < LIM) == {1 - c_truth} && (su < SU_ONE) == {acsl_ok}"),
        )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="enum_typing",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_a_float_cast(case_id: str, wave: int, seed: int, *, expected_truth: bool, raw_int: int) -> GeneratedCase:
    f32 = _f32_round(float(raw_int))
    f32_int = int(f32)
    f64_lit = f"{raw_int}.0"
    f32_lit = f"{f32_int}.0"
    # When expected_truth is False, test the classic dropped-(float)-cast bug: (float)raw == raw
    rhs = f32_lit if expected_truth else f64_lit
    c_truth_expr = f"((float){f64_lit} == {rhs})"
    src = _wrap_main_program(
        body=(f"  double d = {f64_lit};\n  float f = (float)d;\n  int eq = ((double)f == {rhs});"),
        digest_expr="(uint64_t)eq",
        c_truth_expr=c_truth_expr,
        acsl_stmt=_prop_stmt(expected_truth, f"(float){f64_lit} == {rhs}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="float_cast",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        wave=wave,
        seed=seed,
    )


def _gen_a_bool_cast(case_id: str, wave: int, seed: int, *, expected_truth: bool, val: int) -> GeneratedCase:
    b_expected = 1 if val != 0 else 0
    rhs = b_expected if expected_truth else (val if val not in (0, 1) else 2)
    src = _wrap_main_program(
        preamble=f"enum BoolProbe {{ BP_VAL = {val} }};",
        body=(
            f"  int x = {val};\n"
            "  _Bool bx = (_Bool)x;\n"
            "  _Bool bc = (_Bool)BP_VAL;\n"
            f"  int ok = ((int)bx == {rhs}) && ((int)bc == {rhs});"
        ),
        digest_expr="(uint64_t)((int)bx + 3 * (int)bc)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"(_Bool){val} == {rhs} && (_Bool)x == {rhs}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="bool_cast",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_a_string_escape_sizeof(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    c_literal: str,
    expected_size: int,
    char_expr: str,
    expected_char: int,
) -> GeneratedCase:
    rhs_size = expected_size if expected_truth else expected_size + 1
    rhs_char = expected_char if expected_truth else expected_char + 1
    src = _wrap_main_program(
        body=(
            f"  unsigned long sz = (unsigned long)sizeof({c_literal});\n"
            f"  int ch = (int)({char_expr});\n"
            f"  int ok = (sz == {rhs_size}UL) && (ch == {rhs_char});"
        ),
        digest_expr="(uint64_t)(sz + (unsigned long)(ch & 255))",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"sizeof({c_literal}) == {rhs_size} && ({char_expr}) == {rhs_char}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="string_escape_sizeof",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_a_hex_dec_float_literals(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["hex_gt", "dec_real", "ld_exact", "ext_f32", "f32_double_round"],
    mantissa: int = 1,
) -> GeneratedCase:
    if variant == "hex_gt":
        # 0x1.00000000000000001p0 is > 1 in exact real semantics (E-ACSL),
        # while as double it rounds to 1.0 unless compared via exact real literal.
        # Note: in C11, 0x1.0000000000001p0 is strictly > 1.0 even as IEEE double!
        lit = f"0x1.{mantissa:013x}p0"
        c_pred = f"({lit} > 1.0)" if expected_truth else f"({lit} == 1.0)"
        acsl_pred = f"{lit} > 1" if expected_truth else f"{lit} == 1"
        src = _wrap_main_program(
            body=f"  double d = {lit};\n  int ok = {c_pred};",
            digest_expr="(uint64_t)(d > 0.0)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_a",
            family="hex_dec_float_literals",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("eacsl_gmp_relevant",),
            wave=wave,
            seed=seed,
        )

    if variant == "dec_real":
        # Pure ACSL real-constant comparison (matches issue #43: 1e-1 == 0.1 vs 1e-1 != 0.1)
        acsl_pred = "1e-1 == 0.1" if expected_truth else "1e-1 != 0.1"
        c_ok = "1" if expected_truth else "0"
        src = _wrap_main_program(
            body=f"  double x = 0.5;\n  int ok = {c_ok};",
            digest_expr="(uint64_t)(x > 0.0)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_a",
            family="hex_dec_float_literals",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("eacsl_gmp_relevant", "preserve_target_line"),
            wave=wave,
            seed=seed,
        )

    if variant == "ld_exact":
        # Tests long double real literal 0.1L (> 0.05 vs == 0)
        acsl_pred = "0.1L > 0.05" if expected_truth else "0.1L == 0"
        c_pred = "(0.1L > 0.05L)" if expected_truth else "(0.1L == 0.0L)"
        src = _wrap_main_program(
            body=f"  long double ld = 0.1L;\n  int ok = {c_pred};",
            digest_expr="(uint64_t)(ld > 0.0L)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_a",
            family="hex_dec_float_literals",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("eacsl_gmp_relevant", "preserve_target_line"),
            wave=wave,
            seed=seed,
        )

    if variant == "ext_f32":
        # _Float32 and _Float64 literals (requires -std=gnu11 for gcc/clang)
        c_pred = "(f32 == 1.5f32) && (f64 > 0.3f64)" if expected_truth else "(f32 == 2.0f32)"
        acsl_pred = "f32 == 1.5f32 && f64 > 0.3f64" if expected_truth else "f32 == 2.0f32"
        src = _wrap_main_program(
            body=f"  _Float32 f32 = 1.5f32;\n  _Float64 f64 = 1.0f64 / 3.0f64;\n  int ok = {c_pred};",
            digest_expr="(uint64_t)((f32 > 1.0f32) + 2 * (f64 < 1.0f64))",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_a",
            family="hex_dec_float_literals",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("fp_rounding_sensitive", "gcc_only_native"),
            extra_c_flags=("-std=gnu11",),
            wave=wave,
            seed=seed,
        )

    # f32_double_round: 1.000000059604644775390625f is exact 1 + 2^-24? No, 1 + 2^-23 = 1.00000011920928955078125f.
    # Classic double-rounding bug #67: 0x1.00000100000008p0f rounds to 1 + 2^-23 = 0x1.000002p0f in double, wait:
    # Actually 0x1.0000010000001p0 -> double rounds UP to 0x1.000001p0? Wait: halfway for float32 is 0x1.000001p0!
    # 0x1.0000010000001p0 as float32 rounds UP to 0x1.000002p0f, whereas 0x1.000001p0f rounds to even 0x1.0p0f!
    # Wait: 0x1.000000ffffffffp0f is < halfway so single-rounded to 0x1.0p0f, while double-rounding rounds to 0x1.000001p0 -> 0x1.000002p0f!
    c_rhs = "1.0f" if expected_truth else "0x1.000002p0f"
    src = _wrap_main_program(
        body=(f"  float f = 0x1.000000ffffffffp0f;\n  int ok = (f == {c_rhs});"),
        digest_expr="(uint64_t)(f >= 1.0f)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"f == {c_rhs}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="hex_dec_float_literals",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        wave=wave,
        seed=seed,
    )


def _gen_a_constfold_expr(
    case_id: str, wave: int, seed: int, *, expected_truth: bool, num: float, den: float, use_float: bool = False
) -> GeneratedCase:
    if use_float:
        ty = "float"
        n_lit = _f32_hex(num)
        d_lit = _f32_hex(den)
        helper = "static float ref_divf(float a, float b) { return a / b; }"
        call = f"ref_divf({n_lit}, {d_lit})"
    else:
        ty = "double"
        n_lit = _f64_hex(num)
        d_lit = _f64_hex(den)
        helper = "static double ref_div(double a, double b) { return a / b; }"
        call = f"ref_div({n_lit}, {d_lit})"

    pred = "folded == runtime" if expected_truth else "folded != runtime"
    src = _wrap_main_program(
        preamble=helper,
        body=(f"  {ty} folded = {n_lit} / {d_lit};\n  {ty} runtime = {call};\n  int ok = ({pred});"),
        digest_expr="(uint64_t)(folded == runtime)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="constfold_expr",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        wave=wave,
        seed=seed,
    )


def _gen_a_sizeof_alignof(
    case_id: str, wave: int, seed: int, *, expected_truth: bool, align_bytes: int
) -> GeneratedCase:
    preamble = f"struct AlignedBox {{\n  _Alignas({align_bytes}) int x;\n  char tag;\n}};"
    acsl_expr = (
        f"sizeof(struct AlignedBox) >= {align_bytes}"
        if expected_truth
        else f"sizeof(struct AlignedBox) < {align_bytes}"
    )
    c_ok = (
        f"(sizeof(struct AlignedBox) >= {align_bytes})"
        if expected_truth
        else f"(sizeof(struct AlignedBox) < {align_bytes})"
    )
    ok_expr = f"{c_ok} && (al >= {align_bytes}UL)" if expected_truth else c_ok
    src = _wrap_main_program(
        preamble=preamble,
        body=(
            "  struct AlignedBox box = { 7, 'k' };\n"
            "  unsigned long sz = (unsigned long)sizeof(struct AlignedBox);\n"
            "  unsigned long al = (unsigned long)_Alignof(struct AlignedBox);\n"
            f"  int ok = {ok_expr};"
        ),
        digest_expr="(uint64_t)(sz + al + (unsigned long)box.x)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, acsl_expr),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_a",
        family="sizeof_alignof_types",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Generator B: ACSL Logic & Guarded Terms
# ---------------------------------------------------------------------------


def _gen_b_guarded_quantifier(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["exists_multi", "exists_paren", "forall_nested_imp", "array_bound"],
    size: int = 5,
    vals: tuple[int, ...] = (2, 4, 6, 8, 10),
    thresh: int = 5,
) -> GeneratedCase:
    if variant == "exists_multi":
        # Catches #2793: \exists n; 0 <= n < size && n == 1000 && n >= 0 (false!)
        acsl_pred = (
            f"\\exists integer n; 0 <= n < {size} && n == 1000 && n >= 0"
            if not expected_truth
            else f"\\exists integer n; 0 <= n < {size} && n == {size - 1} && n >= 0"
        )
        c_ok = "1" if expected_truth else "0"
        src = _wrap_main_program(
            body=f"  int size = {size};\n  int ok = {c_ok};",
            digest_expr="(uint64_t)size",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
    elif variant == "exists_paren":
        acsl_pred = (
            f"\\exists integer n; 0 <= n < {size} && (n == 1000 && n >= 0)"
            if not expected_truth
            else f"\\exists integer n; 0 <= n < {size} && (n == 1 && n >= 0)"
        )
        c_ok = "1" if expected_truth else "0"
        src = _wrap_main_program(
            body=f"  int size = {size};\n  int ok = {c_ok};",
            digest_expr="(uint64_t)size",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
    elif variant == "forall_nested_imp":
        # False for i == size, j == 0: (0 <= i < size ==> 0 <= j < size) holds vacuously on antecedent, i < size fails!
        acsl_pred = (
            f"\\forall integer i, j; (0 <= i < {size} ==> 0 <= j < {size}) ==> i < {size}"
            if not expected_truth
            else f"\\forall integer i, j; 0 <= i < {size} && 0 <= j < {size} ==> i + j < {2 * size}"
        )
        c_ok = "1" if expected_truth else "0"
        src = _wrap_main_program(
            body=f"  int size = {size};\n  int ok = {c_ok};",
            digest_expr="(uint64_t)size",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
    else:
        adj_vals = list(vals)
        if expected_truth:
            adj_thresh = min(adj_vals) - 1
        else:
            adj_thresh = min(adj_vals)
        arr_init = ", ".join(str(v) for v in adj_vals)
        n = len(adj_vals)
        acsl_pred = f"\\forall integer k; 0 <= k < {n} ==> arr[k] > {adj_thresh}"
        src = _wrap_main_program(
            body=(
                f"  int arr[{n}] = {{ {arr_init} }};\n"
                "  int all_gt = 1;\n"
                f"  for (int i = 0; i < {n}; i++) {{ if (!(arr[i] > {adj_thresh})) all_gt = 0; }}\n"
                f"  int ok = (all_gt == {1 if expected_truth else 0});"
            ),
            digest_expr="(uint64_t)(arr[0] + all_gt)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
        )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_b",
        family="guarded_quantifiers",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant", "preserve_target_line"),
        wave=wave,
        seed=seed,
    )


def _gen_b_logic_connectives_let(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    a: int,
    b: int,
    c: int,
) -> GeneratedCase:
    t1 = a + b
    t2 = t1 * 2 - c
    actual = (t1 > 0) == (t2 >= a)
    # Craft formula whose exact truth matches expected_truth
    rhs_cmp = f"t2 >= {a}" if ((t1 > 0) == (t2 >= a)) == expected_truth else f"t2 < {a}"
    _ = actual
    acsl_pred = (
        f"\\let t1 = x + y; \\let t2 = t1 * 2 - z; ((t1 > 0) <==> ({rhs_cmp})) && (z != 0 ==> (t1 + z) == ({t1 + c}))"
    )
    src = _wrap_main_program(
        body=(
            f"  int x = {a};\n"
            f"  int y = {b};\n"
            f"  int z = {c};\n"
            "  int t1 = x + y;\n"
            "  int t2 = t1 * 2 - z;\n"
            f"  int lhs = (t1 > 0);\n"
            f"  int rhs = ({'t2 >= x' if ((t1 > 0) == (t2 >= a)) == expected_truth else 't2 < x'});\n"
            f"  int ok = (lhs == rhs) && (z == 0 || (t1 + z) == {t1 + c});"
        ),
        digest_expr="(uint64_t)(t1 + 1000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_b",
        family="logic_connectives_let",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant", "preserve_target_line"),
        wave=wave,
        seed=seed,
    )


def _gen_b_guarded_at_old(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    init_val: int,
    delta: int,
    pass_null: bool,
) -> GeneratedCase:
    # Tests \old(*p), \at(x, Pre), and <==> over labelled terms behind p != \null guard
    after_val = init_val + delta
    ensures_cond = (
        f"(p != \\null ==> (*p == \\old(*p) + {delta} && (\\old(*p) == {init_val} <==> \\result == {after_val})))"
        if expected_truth
        else f"(p != \\null ==> (*p == \\old(*p) + {delta + 1})) && (p == \\null ==> \\result == {delta + 1})"
    )
    # Wait: if pass_null=True and expected_truth=True, then p == \null ==> *p is guarded and never evaluated!
    # If pass_null=True and expected_truth=False, make sure p == \null clause is actually false!
    preamble = (
        f"/*@ requires p == \\null || (\\valid(p) && *p == {init_val});\n"
        f"    ensures diff_prop: {ensures_cond};\n"
        "    behavior is_null:\n"
        "      assumes p == \\null;\n"
        "      assigns \\nothing;\n"
        "    behavior non_null:\n"
        "      assumes p != \\null;\n"
        "      assigns *p;\n"
        "    complete behaviors;\n"
        "    disjoint behaviors;\n"
        "*/\n"
        "static int bump_guarded(int *p, int d) {\n"
        "  if (p != (int *)0) {\n"
        "    *p = *p + d;\n"
        "    return *p;\n"
        "  }\n"
        "  return d;\n"
        "}"
    )
    if pass_null:
        body = f"  int r = bump_guarded((int *)0, {delta});\n  int ok = (r == {delta});"
        digest_expr = "(uint64_t)(r + 100)"
    else:
        body = f"  int v = {init_val};\n  int r = bump_guarded(&v, {delta});\n  int ok = (v == {after_val}) && (r == {after_val});"
        digest_expr = "(uint64_t)(v + r + 100)"
    src = _wrap_main_program(
        preamble=preamble,
        body=body,
        digest_expr=digest_expr,
        c_truth_expr="ok" if expected_truth else "!ok",
        acsl_stmt="//@ check helper_called: 1 == 1;",
    )
    hints = (
        ("eacsl_gmp_relevant", "preserve_target_line")
        if expected_truth
        else ("eacsl_gmp_relevant", "preserve_target_line", "has_false_ensures")
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_b",
        family="guarded_at_old_deref",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        target_prop="diff_prop",
        oracle_hints=hints,
        wave=wave,
        seed=seed,
    )


def _gen_b_floor_ceil_truncate(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    mode: Literal["acsl_floor", "acsl_ceil", "acsl_trunc", "c_ll_cast", "c_ull_cast"],
    k: int = 0,
) -> GeneratedCase:
    if mode in ("acsl_floor", "acsl_ceil", "acsl_trunc"):
        if mode == "acsl_floor":
            # k + 0.99999999999999999999 -> floor is k (not k+1!)
            lit = f"{k}.99999999999999999999"
            exact = k
            op = "\\floor"
            wrong = k + 1
        elif mode == "acsl_ceil":
            lit = f"{k}.00000000000000000001"
            exact = k + 1
            op = "\\ceil"
            wrong = k
        else:
            lit = f"-{k}.99999999999999999999"
            exact = -k
            op = "\\truncate"
            wrong = -(k + 1)
        rhs = exact if expected_truth else wrong
        src = _wrap_main_program(
            body=f"  int tag = {abs(k) % 50};",
            digest_expr="(uint64_t)tag",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, f"{op}({lit}) == {rhs}"),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_b",
            family="floor_ceil_truncate",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=False,
            oracle_hints=("preserve_target_line",),
            wave=wave,
            seed=seed,
        )

    if mode == "c_ll_cast":
        # Exact double 5e18 -> (long long)5e18 == 5000000000000000000LL (catches #65 modular wrap bug)
        d_lit = "5e18"
        exact_ll = 5000000000000000000
        wrong_ll = -4223372036854775808
        rhs = exact_ll if expected_truth else wrong_ll
        src = _wrap_main_program(
            body=(f"  double d = {d_lit};\n  long long r = (long long)d;\n  int ok = (r == {rhs}LL);"),
            digest_expr="(uint64_t)(r > 0)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"r == {rhs}"),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_b",
            family="floor_ceil_truncate",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("fp_rounding_sensitive",),
            wave=wave,
            seed=seed,
        )

    # c_ull_cast: 4611686018427387904.0f -> unsigned long long (exact 2^62)
    f_lit = "4611686018427387904.0f"
    exact_ull = 4611686018427387904
    wrong_ull = 13835058055282163712
    rhs_u = exact_ull if expected_truth else wrong_ull
    src = _wrap_main_program(
        body=(f"  float f = {f_lit};\n  unsigned long long r = (unsigned long long)f;\n  int ok = (r == {rhs_u}ULL);"),
        digest_expr="(uint64_t)(r > 0ULL)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"r == {rhs_u}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_b",
        family="floor_ceil_truncate",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        wave=wave,
        seed=seed,
    )


def _gen_b_empty_range(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    mode: Literal["subset_empty", "sym_in", "assigns_empty"],
    hi: int = 10,
) -> GeneratedCase:
    if mode == "subset_empty":
        pred = f"\\subset((5..3) + (0..{hi}), \\empty)" if expected_truth else f"8 \\in ((5..3) + (0..{hi}))"
        src = _wrap_main_program(
            body="  int x = 1;",
            digest_expr="(uint64_t)x",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_b",
            family="empty_range_assigns",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=False,
            oracle_hints=("wp_contract_only", "preserve_target_line"),
            wave=wave,
            seed=seed,
        )

    if mode == "sym_in":
        if expected_truth:
            preamble = (
                "/*@ requires n == 0;\n"
                f"    ensures diff_prop: \\subset((0 .. n - 1) + (0 .. {hi}), \\empty);\n"
                "*/\n"
                "static int sym_empty(int n) { return n; }"
            )
        else:
            preamble = (
                "/*@ requires n == 0;\n"
                f"    ensures diff_prop: 5 \\in ((0 .. n - 1) + (0 .. {hi}));\n"
                "*/\n"
                "static int sym_empty(int n) { return n; }"
            )
        src = _wrap_main_program(
            preamble=preamble,
            body="  int r = sym_empty(0);",
            digest_expr="(uint64_t)(r + 1)",
            c_truth_expr=None,
            acsl_stmt="//@ check helper_called: r == 0;",
        )
        sym_hints = (
            ("wp_contract_only", "preserve_target_line")
            if expected_truth
            else ("wp_contract_only", "preserve_target_line", "has_false_ensures")
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_b",
            family="empty_range_assigns",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=False,
            target_prop="diff_prop",
            oracle_hints=sym_hints,
            wave=wave,
            seed=seed,
        )

    # assigns_empty: if expected_truth is False, assigns *(p + (0..n-1) + (0..1)) with n==0 writes *p=1 (UNSOUND if proved Valid!)
    if expected_truth:
        preamble = (
            "/*@ requires n == 2 && \\valid(p + (0 .. 1));\n"
            "    assigns *(p + (0 .. n - 1) + (0 .. 1));\n"
            "*/\n"
            "static void w_range(int *p, int n) { *p = 1; }"
        )
        call_stmt = "  int arr[4] = {0, 0, 0, 0};\n  w_range(arr, 2);"
        digest_expr = "(uint64_t)arr[0]"
    else:
        preamble = (
            "/*@ requires n == 0 && \\valid(p);\n"
            "    assigns *(p + (0 .. n - 1) + (0 .. 1));\n"
            "*/\n"
            "static void w_range(int *p, int n) { *p = 1; }"
        )
        call_stmt = "  int x = 0;\n  w_range(&x, 0);"
        digest_expr = "(uint64_t)x"
    src = _wrap_main_program(
        preamble=preamble,
        body=call_stmt,
        digest_expr=digest_expr,
        c_truth_expr=None,
        acsl_stmt="//@ check helper_called: 1 == 1;",
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_b",
        family="empty_range_assigns",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=False,
        target_prop="w_range_assigns",
        oracle_hints=("wp_contract_only", "preserve_target_line"),
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Generator C: Small Arithmetic, Bitwise & Pointer/Struct Kernels (10-30 lines)
# ---------------------------------------------------------------------------


def _gen_c_arith_kernel(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    a: int,
    b: int,
    div_val: int,
) -> GeneratedCase:
    # Compute exact C99 int32_t / uint32_t result in Python, strictly avoiding overflow/UB.
    a32 = max(-1_000_000_000, min(1_000_000_000, a))
    b32 = max(-1_000_000_000, min(1_000_000_000, b))
    d32 = div_val if div_val != 0 else -3
    if a32 == -2147483648 and d32 == -1:
        d32 = -3
    q = _c_trunc_div(a32, d32)
    r = _c_trunc_rem(a32, d32)
    s_sum = _c_int32(a32 + b32)
    ua = _c_uint32(a32)
    ub = _c_uint32(b32)
    u_diff = _c_uint32(ua - ub)
    expected_out = _c_uint32(_c_uint32(s_sum) ^ _c_uint32(q) ^ _c_uint32(r) ^ u_diff)
    cmp_out = expected_out if expected_truth else (expected_out ^ 1)

    preamble = (
        "static uint32_t arith_kernel(int32_t a, int32_t b, int32_t d) {\n"
        "  int32_t q = a / d;\n"
        "  int32_t r = a % d;\n"
        "  int32_t s = a + b;\n"
        "  uint32_t ua = (uint32_t)a;\n"
        "  uint32_t ub = (uint32_t)b;\n"
        "  uint32_t ud = ua - ub;\n"
        "  return ((uint32_t)s) ^ ((uint32_t)q) ^ ((uint32_t)r) ^ ud;\n"
        "}"
    )
    src = _wrap_main_program(
        preamble=preamble,
        body=(
            f"  int32_t a = {a32};\n"
            f"  int32_t b = {b32};\n"
            f"  int32_t d = {d32};\n"
            "  uint32_t res = arith_kernel(a, b, d);\n"
            f"  int ok = (res == {cmp_out}U);"
        ),
        digest_expr="(uint64_t)res",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_out}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_c",
        family="arith_signed_unsigned",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_c_bitwise_kernel(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    x: int,
    shift: int,
    mask: int,
) -> GeneratedCase:
    ux = _c_uint32(x)
    s = shift & 15  # 0..15, safe for both uint32_t and non-negative int32_t
    m = _c_uint32(mask)
    rot = _c_uint32(((ux << s) | (ux >> (32 - s))) if s > 0 else ux)
    hi = _c_uint32((rot ^ m) & 0xFFFF)
    lo = _c_uint32((~ux) & 0xFFFF)
    pos = (ux & 0x7FFF) << (s & 7)
    out = _c_uint32(rot ^ hi ^ lo ^ pos)
    cmp_out = out if expected_truth else (out ^ 0x10)

    preamble = (
        "static uint32_t bit_kernel(uint32_t x, uint32_t s, uint32_t m) {\n"
        "  uint32_t sh = s & 15u;\n"
        "  uint32_t rot = (sh > 0u) ? ((x << sh) | (x >> (32u - sh))) : x;\n"
        "  uint32_t hi = (rot ^ m) & 0xFFFFu;\n"
        "  uint32_t lo = (~x) & 0xFFFFu;\n"
        "  int32_t pos = (int32_t)(x & 0x7FFFu) << (int32_t)(sh & 7u);\n"
        "  return rot ^ hi ^ lo ^ (uint32_t)pos;\n"
        "}"
    )
    src = _wrap_main_program(
        preamble=preamble,
        body=(f"  uint32_t res = bit_kernel({ux}U, {s}U, {m}U);\n  int ok = (res == {cmp_out}U);"),
        digest_expr="(uint64_t)res",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_out}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_c",
        family="bitwise_shift_kernel",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_c_struct_array_kernel(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    arr_vals: tuple[int, int, int, int, int, int],
    bias: int,
) -> GeneratedCase:
    clamped = tuple(max(-5000, min(5000, v)) for v in arr_vals)
    b = max(-1000, min(1000, bias))
    acc = sum((v + b) * (idx + 1) for idx, v in enumerate(clamped))
    p_diff = len(clamped) - 1
    expected_sum = acc + p_diff
    cmp_sum = expected_sum if expected_truth else (expected_sum + 7)

    arr_lit = ", ".join(str(v) for v in clamped)
    preamble = (
        "struct PairBox {\n"
        "  int32_t bias;\n"
        "  int32_t count;\n"
        "};\n\n"
        "static int32_t eval_box(const int32_t *base, struct PairBox box) {\n"
        "  const int32_t *end = base + (box.count - 1);\n"
        "  int32_t total = (int32_t)(end - base);\n"
        "  for (int32_t i = 0; i < box.count; i++) {\n"
        "    total += (base[i] + box.bias) * (i + 1);\n"
        "  }\n"
        "  return total;\n"
        "}"
    )
    src = _wrap_main_program(
        preamble=preamble,
        body=(
            f"  int32_t data[6] = {{ {arr_lit} }};\n"
            f"  struct PairBox box = {{ {b}, 6 }};\n"
            "  int32_t res = eval_box(data, box);\n"
            f"  int ok = (res == {cmp_sum});"
        ),
        digest_expr="(uint64_t)(res + 1000000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(
            expected_truth, f"res == {cmp_sum} && \\forall integer k; 0 <= k < 6 ==> data[k] >= -5000"
        ),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_c",
        family="struct_array_pointer",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("eacsl_gmp_relevant",),
        wave=wave,
        seed=seed,
    )


def _gen_c_float_kernel(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    x_num: int,
    x_den: int,
) -> GeneratedCase:
    # Pure finite IEEE-754 double -> float -> double kernel
    d_val = x_num / x_den
    f_val = _f32_round(d_val)
    d_back = float(f_val)
    # Use a small bounded range so integer cast is strictly UB-free
    scaled = int(math.trunc(d_back * 100.0))
    cmp_scaled = scaled if expected_truth else (scaled + 13)
    d_hex = _f64_hex(d_val)
    preamble = (
        "static double narrow_roundtrip(double x) {\n"
        "  float f = (float)x;\n"
        "  double b = (double)f;\n"
        "  return b * 100.0;\n"
        "}"
    )
    src = _wrap_main_program(
        preamble=preamble,
        body=(
            f"  double x = {d_hex};\n"
            "  double scaled = narrow_roundtrip(x);\n"
            "  int32_t trunc_v = (int32_t)scaled;\n"
            f"  int ok = (trunc_v == {cmp_scaled});"
        ),
        digest_expr="(uint64_t)(trunc_v + 100000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"trunc_v == {cmp_scaled}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_c",
        family="float_kernel",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        wave=wave,
        seed=seed,
    )


def _gen_c_float_special(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    neg_inf: bool,
) -> GeneratedCase:
    # Targets backward_cast +/-inf soundness in Eva (-warn-special-float none) without C UB.
    sign = "-" if neg_inf else ""
    inf_expr = f"{sign}__builtin_inf()"
    c_cond = "(d < -1.0e300)" if neg_inf else "(d > 1.0e300)"
    if expected_truth:
        c_ok = f"(f == (float)({inf_expr})) && {c_cond}"
        acsl_pred = "d < -1.0e300" if neg_inf else "d > 1.0e300"
    else:
        c_ok = "0"
        acsl_pred = "d >= -1.7976931348623157e308" if neg_inf else "d <= 1.7976931348623157e308"

    preamble = (
        "static double mk_inf(int selector) {\n  double a = __builtin_inf();\n  return (selector != 0) ? -a : a;\n}"
    )
    src = _wrap_main_program(
        preamble=preamble,
        body=(
            f"  double d = mk_inf({1 if neg_inf else 0});\n"
            "  float f = (float)d;\n"
            "  int reached_inf = 0;\n"
            f"  if (f == (float)({inf_expr})) {{\n"
            "    reached_inf = 1;\n"
            f"    {_prop_stmt(expected_truth, acsl_pred)}\n"
            "  }\n"
            f"  int ok = reached_inf && {c_ok if expected_truth else '0'};"
        ),
        digest_expr="(uint64_t)(reached_inf + 7)",
        c_truth_expr="ok",
        acsl_stmt="//@ check post_branch: 1 == 1;",
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_c",
        family="float_special",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive",),
        extra_fc_flags=("-warn-special-float", "none"),
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Generator D: Non-default Eva Domains, Aliasing, Recursion & MemExec
# ---------------------------------------------------------------------------


def _gen_d_indirect_update_ptrdiff(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    idx: int,
    vals: tuple[int, int, int],
) -> GeneratedCase:
    idx_c = max(0, min(3, idx))
    arr = [idx_c, vals[0], vals[1], vals[2]]
    arr[arr[0]] = arr[arr[0]] + 1
    p_diff = 3 - idx_c
    exact = arr[idx_c] + p_diff
    cmp_val = exact if expected_truth else exact + 1
    src = _wrap_main_program(
        includes=("<stdint.h>", "<stddef.h>"),
        body=(
            f"  int a[4] = {{ {idx_c}, {vals[0]}, {vals[1]}, {vals[2]} }};\n"
            "  a[a[0]] = a[a[0]] + 1;\n"
            "  int *p = &a[3];\n"
            f"  int *q = &a[{idx_c}];\n"
            "  ptrdiff_t diff = p - q;\n"
            f"  int res = a[{idx_c}] + (int)diff;\n"
            f"  int ok = (res == {cmp_val});"
        ),
        digest_expr="(uint64_t)(res + 1000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="indirect_update_ptrdiff",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("endian_neutral",),
        wave=wave,
        seed=seed,
    )


def _gen_d_narrow_ptr_cast_loop(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    base_val: int,
) -> GeneratedCase:
    b0 = base_val & 0x3F
    buf_vals = [(b0 + i * 3) & 0xFF for i in range(8)]
    exact = sum(buf_vals[i] + i for i in range(8))
    cmp_val = exact if expected_truth else exact + 5
    buf_lit = ", ".join(str(v) for v in buf_vals)
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        body=(
            f"  uint8_t buf[8] = {{ {buf_lit} }};\n"
            "  uint32_t acc = 0u;\n"
            "  unsigned char low0 = (unsigned char)(uintptr_t)&buf[0];\n"
            "  for (int i = 0; i < 8; i++) {\n"
            "    uint8_t *p = &buf[i];\n"
            "    unsigned char low = (unsigned char)(uintptr_t)p;\n"
            "    unsigned char delta = (unsigned char)(low - low0);\n"
            "    acc += (uint32_t)buf[i] + (uint32_t)delta;\n"
            "  }\n"
            f"  int ok = (acc == {cmp_val}u);"
        ),
        digest_expr="(uint64_t)acc",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"acc == {cmp_val}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="narrow_ptr_cast_loop",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_d_addrof_index_mutation(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    idx: int,
    delta: int,
) -> GeneratedCase:
    idx_c = max(0, min(3, idx))
    d_c = max(-20, min(20, delta))
    init_arr = [10, 20, 30, 40, 50]
    exact = (init_arr[idx_c] + d_c) * 10 + init_arr[idx_c + 1]
    cmp_val = exact if expected_truth else exact + 3
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        body=(
            "  int a[5] = { 10, 20, 30, 40, 50 };\n"
            f"  int i = {idx_c};\n"
            "  int *p = &a[i];\n"
            "  i++;\n"
            f"  *p = *p + {d_c};\n"
            f"  int res = a[{idx_c}] * 10 + a[i];\n"
            f"  int ok = (res == {cmp_val});"
        ),
        digest_expr="(uint64_t)(res + 1000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="addrof_index_mutation",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("endian_neutral",),
        wave=wave,
        seed=seed,
    )


def _gen_d_multidim_union_struct(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["union_pad", "unsigned_2d"],
    v1: int,
    v2: int,
) -> GeneratedCase:
    if variant == "union_pad":
        bval = v1 & 0x7F
        sval = v2 & 0x3FF
        exact = bval + sval + 7
        cmp_val = exact if expected_truth else exact + 2
        preamble = (
            "union PadU {\n"
            "  uint32_t u;\n"
            "  struct {\n"
            "    uint8_t b;\n"
            "    uint16_t s;\n"
            "  } st;\n"
            "};\n\n"
            "struct BoundWrap {\n"
            "  uint32_t tag;\n"
            "  uint32_t val;\n"
            "};"
        )
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            preamble=preamble,
            body=(
                "  union PadU x;\n"
                f"  x.st.b = (uint8_t){bval}u;\n"
                f"  x.st.s = (uint16_t){sval}u;\n"
                "  uint32_t bound = (uint32_t)x.st.b + (uint32_t)x.st.s;\n"
                "  struct BoundWrap w1 = { 7u, bound };\n"
                "  struct BoundWrap w2 = w1;\n"
                "  uint32_t res = w2.tag + w2.val;\n"
                f"  int ok = (res == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)res",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
        )
    else:
        col = v1 & 3
        delta = (v2 % 15) + 1
        grid = [[1, 2, 3, 4], [5, 6, 7, 8], [9, 10, 11, 12]]
        exact = sum(grid[r][col] + delta for r in range(3))
        cmp_val = exact if expected_truth else exact + 4
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(
                "  int grid[3][4] = { {1, 2, 3, 4}, {5, 6, 7, 8}, {9, 10, 11, 12} };\n"
                "  for (unsigned int r = 0u; r < 3u; r++) {\n"
                "    int *row = grid[r];\n"
                f"    row[{col}u] += {delta};\n"
                "  }\n"
                f"  int res = grid[0][{col}] + grid[1][{col}] + grid[2][{col}];\n"
                f"  int ok = (res == {cmp_val});"
            ),
            digest_expr="(uint64_t)(res + 100)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
        )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="multidim_union_struct",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("endian_neutral",),
        wave=wave,
        seed=seed,
    )


def _gen_d_bitwise_byte_punning(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["partial_byte_merge", "float_memcpy"],
    b0: int,
    b1: int,
) -> GeneratedCase:
    if variant == "partial_byte_merge":
        v0 = b0 & 0xFF
        v1 = b1 & 0xFF
        v2 = (v0 ^ 0x5A) & 0xFF
        v3 = (v1 ^ 0x3C) & 0xFF
        merged = v0 | (v1 << 8) | (v2 << 16) | (v3 << 24)
        s_slice = (merged & 0x7F) - 64
        exact = (merged & 0xFFFF) + (s_slice + 64)
        cmp_val = exact if expected_truth else exact ^ 1
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(
                "  uint8_t bytes[6];\n"
                f"  bytes[0] = (uint8_t){v0}u;\n"
                f"  bytes[1] = (uint8_t){v1}u;\n"
                f"  bytes[2] = (uint8_t){v2}u;\n"
                f"  bytes[3] = (uint8_t){v3}u;\n"
                "  uint32_t merged = ((uint32_t)bytes[0]) | ((uint32_t)bytes[1] << 8)\n"
                "                  | ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);\n"
                "  int8_t s_slice = (int8_t)((int32_t)(merged & 0x7Fu) - 64);\n"
                "  uint32_t res = (merged & 0xFFFFu) + (uint32_t)((int32_t)s_slice + 64);\n"
                f"  int ok = (res == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)res",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
        )
        hints: tuple[str, ...] = ("endian_neutral",)
    else:
        f_val = _f32_round(float((b0 % 31) + 1) / 4.0)
        raw_bits = int(struct.unpack("<I", struct.pack("<f", f_val))[0])
        exp_bits = (raw_bits >> 23) & 0xFF
        low_byte = raw_bits & 0xFF
        exact = exp_bits + low_byte
        cmp_val = exact if expected_truth else exact + 1
        f_hex = _f32_hex(f_val)
        src = _wrap_main_program(
            includes=("<stdint.h>", "<string.h>"),
            body=(
                f"  float f = {f_hex};\n"
                "  uint32_t bits = 0u;\n"
                "  memcpy(&bits, &f, sizeof(bits));\n"
                "  uint8_t raw[4];\n"
                "  memcpy(raw, &f, sizeof(raw));\n"
                "  uint32_t exp_b = (bits >> 23) & 0xFFu;\n"
                "  uint32_t res = exp_b + (uint32_t)raw[0];\n"
                f"  int ok = (res == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)res",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
        )
        hints = ("skip_wp", "skip_eacsl", "endian_sensitive")
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="bitwise_byte_punning",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=hints,
        wave=wave,
        seed=seed,
    )


def _gen_d_volatile_nonlinear_subdivide(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    val: int,
) -> GeneratedCase:
    v_c = (abs(val) % 14) + 1
    nl = v_c * v_c - v_c
    # For expected_truth=True: assertion holds for EVERY volatile read in 0..15.
    # For expected_truth=False: impossible for any read in 0..15 (since max (x*x - x) is 210, unsigned wrap >= 0xFFFFFFF0).
    acsl_pred = "det == t * t - t && x <= 15 && nl != 999" if expected_truth else "det == 999"
    c_ok = "(det == t * t - t) && (x <= 15u) && (nl != 999u)" if expected_truth else "(det == 999u)"
    _ = nl
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        body=(
            f"  volatile uint32_t v = {v_c}u;\n"
            "  uint32_t x = v & 15u;\n"
            "  uint32_t t = x;\n"
            "  uint32_t det = t * t - t;\n"
            "  uint32_t nl = (v & 15u) * (v & 15u) - (v & 15u);\n"
            f"  int ok = {c_ok};"
        ),
        digest_expr="(uint64_t)(det + (nl & 255u))",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="volatile_nonlinear_subdivide",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_d_recursive_memexec_alias(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    init_val: int,
    depth: int,
    step_in: int,
) -> GeneratedCase:
    iv = max(-50, min(50, init_val))
    dep = max(1, min(4, depth))
    si = max(-20, min(20, step_in))
    acc_after = iv + (dep * (dep + 1)) // 2
    dst_val = (si + 3) * 2
    c_val = dst_val + si
    exact = 2 * acc_after + 2 * c_val + 2 * dst_val
    cmp_val = exact if expected_truth else exact + 11
    preamble = (
        "/*@ assigns *acc \\from *acc, n;\n"
        "    assigns \\result \\from *acc, n;\n"
        "*/\n"
        "static int rec_bump(int *acc, int n) {\n"
        "  if (n <= 0) return *acc;\n"
        "  *acc = *acc + n;\n"
        "  return rec_bump(acc, n - 1);\n"
        "}\n\n"
        "/*@ assigns *dst \\from x;\n"
        "    assigns \\result \\from x;\n"
        "*/\n"
        "static int cached_step(int x, int *dst) {\n"
        "  int t = x + 3;\n"
        "  *dst = t * 2;\n"
        "  return *dst + x;\n"
        "}"
    )
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        preamble=preamble,
        body=(
            f"  int local_acc = {iv};\n"
            f"  int r1 = rec_bump(&local_acc, {dep});\n"
            "  int out1 = 0;\n"
            "  int out2 = 0;\n"
            f"  int c1 = cached_step({si}, &out1);\n"
            f"  int c2 = cached_step({si}, &out2);\n"
            "  int res = r1 + local_acc + c1 + c2 + out1 + out2;\n"
            f"  int ok = (res == {cmp_val});"
        ),
        digest_expr="(uint64_t)(res + 10000)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_d",
        family="recursive_memexec_alias",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Generator E: Eva ACSL Evaluation, Reduction & Contract Transfer
# ---------------------------------------------------------------------------


def _gen_e_logic_bitnot_bool_float_cast(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["bitnot_unsigned", "bool_narrow_unsigned", "float_to_int_logic_cast"],
    val: int,
) -> GeneratedCase:
    if variant == "bitnot_unsigned":
        uval = (abs(val) % 200) + 1
        # In ACSL mathematical integers, ~uval == -(uval + 1) < 0.
        pred = f"~x == -{uval + 1}" if expected_truth else "~x >= 0"
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=f"  uint32_t x = {uval}u;",
            digest_expr="(uint64_t)x",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_e",
            family="logic_bitnot_bool_float_cast",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=False,
            oracle_hints=("preserve_target_line", "endian_neutral"),
            wave=wave,
            seed=seed,
        )

    if variant == "bool_narrow_unsigned":
        u8 = (abs(val) % 200) + 2
        rhs = 1 if expected_truth else u8
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(f"  uint8_t u = (uint8_t){u8}u;\n  _Bool bu = (_Bool)u;\n  int ok = ((int)bu == {rhs});"),
            digest_expr="(uint64_t)u",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"(_Bool)u == {rhs}"),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_e",
            family="logic_bitnot_bool_float_cast",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("eacsl_gmp_relevant", "endian_neutral"),
            wave=wave,
            seed=seed,
        )

    # float_to_int_logic_cast
    base = (abs(val) % 15) + 2
    neg = val < 0
    f_num = -(base + 0.75) if neg else (base + 0.75)
    exact_i = -base if neg else base
    wrong_i = -(base + 1) if neg else (base + 1)
    rhs_i = exact_i if expected_truth else wrong_i
    f_hex = _f32_hex(f_num)
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        body=(f"  float f = {f_hex};\n  int ci = (int)f;\n  int ok = (ci == {rhs_i});"),
        digest_expr="(uint64_t)(ci + 100)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"(int)f == {rhs_i}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_e",
        family="logic_bitnot_bool_float_cast",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("fp_rounding_sensitive", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_e_negative_polarity_reduction(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["not_exists", "not_aligned", "not_initialized_struct"],
    val: int,
) -> GeneratedCase:
    if variant == "not_exists":
        v = (abs(val) % 20) + 1
        arr = [v, v + 2, v + 4, v + 6]
        target = v + 3 if expected_truth else v + 2
        arr_lit = ", ".join(str(x) for x in arr)
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(
                f"  int arr[4] = {{ {arr_lit} }};\n"
                "  int found = 0;\n"
                f"  for (int i = 0; i < 4; i++) {{ if (arr[i] == {target}) found = 1; }}\n"
                "  int ok = !found;"
            ),
            digest_expr="(uint64_t)(arr[0] + found)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"!(\\exists integer k; 0 <= k < 4 && arr[k] == {target})"),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_e",
            family="negative_polarity_reduction",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=True,
            oracle_hints=("preserve_target_line", "endian_neutral"),
            wave=wave,
            seed=seed,
        )

    if variant == "not_aligned":
        off = 1 if expected_truth else 0
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=("  _Alignas(8) uint8_t buf[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };\n  uint8_t v = buf[0];"),
            digest_expr="(uint64_t)v",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, f"!\\aligned(&buf[{off}], 4)"),
        )
        return GeneratedCase(
            case_id=case_id,
            generator="gen_e",
            family="negative_polarity_reduction",
            source=src,
            expected_truth=expected_truth,
            c_truth_encoded=False,
            oracle_hints=("skip_wp", "skip_eacsl", "preserve_target_line", "endian_neutral"),
            wave=wave,
            seed=seed,
        )

    # not_initialized_struct
    v = (abs(val) % 50) + 1
    pred = "!\\initialized(&s.b) && \\initialized(&s.a)" if expected_truth else "!\\initialized(&s.a)"
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        preamble="struct PartInit { int a; int b; };",
        body=(f"  struct PartInit s;\n  s.a = {v};\n  int out = s.a;"),
        digest_expr="(uint64_t)out",
        c_truth_expr=None,
        acsl_stmt=_prop_stmt(expected_truth, pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_e",
        family="negative_polarity_reduction",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=False,
        oracle_hints=("skip_wp", "skip_eacsl", "preserve_target_line", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_e_set_valid_block_length(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal[
        "subset_maybe_empty",
        "valid_const_empty",
        "valid_labels",
        "block_length_arith",
        "set_comp_separated",
    ],
    n_val: int,
) -> GeneratedCase:
    if variant == "subset_maybe_empty":
        n = 0 if (n_val % 2 == 0) else 2
        pred = "\\subset((0 .. n - 1), (0 .. 3))" if expected_truth else "\\subset((0 .. 3), (0 .. n - 1))"
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=f"  int n = {n};",
            digest_expr="(uint64_t)(n + 1)",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        hints: tuple[str, ...] = ("skip_eacsl", "preserve_target_line", "endian_neutral")
    elif variant == "valid_const_empty":
        pred = "\\valid(p + (1 .. 0))" if expected_truth else "\\valid(p)"
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body="  const int arr[4] = { 1, 2, 3, 4 };\n  const int *p = arr;",
            digest_expr="(uint64_t)p[0]",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        hints = ("skip_eacsl", "preserve_target_line", "endian_neutral")
    elif variant == "valid_labels":
        pred = (
            "\\valid{L0}(&arr[0]) && \\valid_read{L0}(&arr[3])"
            if expected_truth
            else "\\valid{L0}(&arr[0]) && !\\valid_read{L0}(&arr[3])"
        )
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(f"  int arr[4] = {{ {n_val & 15}, 2, 3, 4 }};\nL0:\n  arr[0] += 1;"),
            digest_expr="(uint64_t)arr[0]",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        hints = ("skip_eacsl", "preserve_target_line", "endian_neutral")
    elif variant == "block_length_arith":
        pred = (
            "\\block_length(&arr[0]) + 4 == sizeof(arr) + 4"
            if expected_truth
            else "\\block_length(&arr[0]) == sizeof(arr) + 4"
        )
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body="  int32_t arr[4] = { 1, 2, 3, 4 };",
            digest_expr="(uint64_t)arr[0]",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        hints = ("skip_wp", "skip_eacsl", "preserve_target_line", "endian_neutral")
    else:
        # set_comp_separated
        pred = (
            "\\separated({ &a[k] | integer k; 0 <= k < 4 }, { &b[j] | integer j; 0 <= j < 4 })"
            if expected_truth
            else "\\separated({ &a[k] | integer k; 0 <= k < 4 }, { &a[j] | integer j; 0 <= j < 4 })"
        )
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=("  int a[4] = { 0, 1, 2, 3 };\n  int b[4] = { 4, 5, 6, 7 };\n  int s = a[0] + b[0];"),
            digest_expr="(uint64_t)s",
            c_truth_expr=None,
            acsl_stmt=_prop_stmt(expected_truth, pred),
        )
        hints = ("skip_wp", "skip_eacsl", "preserve_target_line", "endian_neutral")
    return GeneratedCase(
        case_id=case_id,
        generator="gen_e",
        family="set_valid_block_length",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=False,
        oracle_hints=hints,
        wave=wave,
        seed=seed,
    )


def _gen_e_contract_unknown_assumes(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    v_even: int,
    v_odd: int,
) -> GeneratedCase:
    ev = ((abs(v_even) % 40) + 2) * 2
    od = ((abs(v_odd) % 40) + 2) * 2 + 1
    lo = min(ev, od) - 1
    pred = f"r >= {lo}" if expected_truth else f"r < {lo - 10}"
    c_ok = f"(r >= {lo})" if expected_truth else f"(r < {lo - 10})"
    preamble = (
        "/*@ behavior b_even:\n"
        "      assumes (x % 2) == 0;\n"
        "      ensures \\result >= x;\n"
        "    behavior b_odd:\n"
        "      assumes (x % 2) != 0;\n"
        "      ensures \\result >= x - 1;\n"
        "    assigns \\nothing;\n"
        "*/\n"
        "static int step_contract(int x) {\n"
        "  return ((x % 2) == 0) ? (x + 2) : (x + 1);\n"
        "}"
    )
    src = _wrap_main_program(
        includes=("<stdint.h>",),
        preamble=preamble,
        body=(
            "  volatile int sel = 0;\n"
            f"  int x = (sel != 0) ? {ev} : {od};\n"
            "  int r = step_contract(x);\n"
            f"  int ok = {c_ok};"
        ),
        digest_expr="(uint64_t)(r + 100)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_e",
        family="contract_unknown_assumes",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Generator F: Cvalue Memory/String/Malloc Builtins & Taint Patterns
# ---------------------------------------------------------------------------


def _gen_f_mem_builtins_imprecise(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    fill_byte: int,
    off_init: int,
) -> GeneratedCase:
    fb = (fill_byte & 0x7F) | 1
    off_c = off_init & 3
    cmp_byte = fb if expected_truth else (fb ^ 1)
    src = _wrap_main_program(
        includes=("<stdint.h>", "<stddef.h>", "<string.h>"),
        body=(
            "  uint8_t src[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };\n"
            "  uint8_t dst[16];\n"
            f"  memset(dst, {fb}, sizeof(dst));\n"
            f"  volatile unsigned int v = {off_c}u;\n"
            "  size_t off = (size_t)(v & 3u);\n"
            "  memcpy(dst + off, src, 8u);\n"
            "  memmove(dst + 2u, dst + off, 6u);\n"
            f"  int ok = (dst[15] == (uint8_t){cmp_byte}u);"
        ),
        digest_expr="(uint64_t)(dst[2] + dst[15])",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, f"dst[15] == {cmp_byte}"),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_f",
        family="mem_builtins_imprecise",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_f_string_builtins_symbolic(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    off_init: int,
) -> GeneratedCase:
    off_c = off_init & 3
    acsl_pred = (
        "sl >= 8 && sl <= 11 && sn == 5 && p1 != \\null && p2 != \\null" if expected_truth else "sl < 5 || sn != 5"
    )
    c_ok = (
        "(sl >= 8u && sl <= 11u && sn == 5u && p1 != (const char *)0 && p2 != (const void *)0)"
        if expected_truth
        else "(sl < 5u || sn != 5u)"
    )
    src = _wrap_main_program(
        defines=("_GNU_SOURCE",),
        includes=("<stdint.h>", "<stddef.h>", "<string.h>"),
        body=(
            '  const char buf[12] = "hello_world";\n'
            f"  volatile unsigned int v = {off_c}u;\n"
            "  size_t off = (size_t)(v & 3u);\n"
            "  size_t sl = strlen(buf + off);\n"
            "  size_t sn = strnlen(buf + off, 5u);\n"
            "  const char *p1 = strchr(buf + off, 'w');\n"
            "  const void *p2 = memchr(buf + off, 'o', 8u);\n"
            f"  int ok = {c_ok};"
        ),
        digest_expr="(uint64_t)(sl + sn)",
        c_truth_expr="ok",
        acsl_stmt=_prop_stmt(expected_truth, acsl_pred),
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_f",
        family="string_builtins_symbolic",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


def _gen_f_malloc_realloc_vla_free(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["calloc_reallocarray", "realloc_preserve", "vla_loop", "free_symbolic_lval"],
    v0: int,
    v1: int,
) -> GeneratedCase:
    a0 = (abs(v0) % 100) + 1
    a1 = (abs(v1) % 100) + 1
    if variant == "calloc_reallocarray":
        exact = a0 + a1
        cmp_val = exact if expected_truth else exact + 1
        src = _wrap_main_program(
            defines=("_GNU_SOURCE",),
            includes=("<stdint.h>", "<stdlib.h>"),
            body=(
                "  uint32_t *p = (uint32_t *)calloc(4u, sizeof(uint32_t));\n"
                f"  uint32_t sum = {exact}u;\n"
                "  if (p != (uint32_t *)0) {\n"
                f"    p[0] = {a0}u;\n"
                f"    p[1] = {a1}u;\n"
                "    uint32_t *q = (uint32_t *)reallocarray(p, 8u, sizeof(uint32_t));\n"
                "    if (q != (uint32_t *)0) {\n"
                "      sum = q[0] + q[1] + q[2] + q[3];\n"
                "      free(q);\n"
                "    } else {\n"
                "      free(p);\n"
                "    }\n"
                "  }\n"
                f"  int ok = (sum == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)sum",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"sum == {cmp_val}"),
        )
    elif variant == "realloc_preserve":
        exact = a0 * 2 + a1
        cmp_val = exact if expected_truth else exact + 3
        src = _wrap_main_program(
            includes=("<stdint.h>", "<stdlib.h>"),
            body=(
                "  uint32_t *p = (uint32_t *)malloc(2u * sizeof(uint32_t));\n"
                f"  uint32_t res = {exact}u;\n"
                "  if (p != (uint32_t *)0) {\n"
                f"    p[0] = {a0}u;\n"
                f"    p[1] = {a1}u;\n"
                "    uint32_t *q = (uint32_t *)realloc(p, 6u * sizeof(uint32_t));\n"
                "    if (q != (uint32_t *)0) {\n"
                "      q[2] = q[0];\n"
                "      uint32_t *r = (uint32_t *)realloc(q, 3u * sizeof(uint32_t));\n"
                "      if (r != (uint32_t *)0) {\n"
                "        res = r[0] + r[1] + r[2];\n"
                "        free(r);\n"
                "      } else {\n"
                "        free(q);\n"
                "      }\n"
                "    } else {\n"
                "      free(p);\n"
                "    }\n"
                "  }\n"
                f"  int ok = (res == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)res",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"res == {cmp_val}"),
        )
    elif variant == "vla_loop":
        # Loop k = 1..4, vla of length k + 1 filled with (a0 + j), sum first and last element each iter.
        exact = sum(a0 + (a0 + k) for k in range(1, 5))
        cmp_val = exact if expected_truth else exact + 7
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(
                "  uint32_t acc = 0u;\n"
                "  for (int k = 1; k <= 4; k++) {\n"
                "    uint32_t vla[k + 1];\n"
                "    for (int j = 0; j <= k; j++) {\n"
                f"      vla[j] = (uint32_t)({a0} + j);\n"
                "    }\n"
                "    acc += vla[0] + vla[k];\n"
                "  }\n"
                f"  int ok = (acc == {cmp_val}u);"
            ),
            digest_expr="(uint64_t)acc",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"acc == {cmp_val}"),
        )
    else:
        # free_symbolic_lval
        idx_c = a0 % 3
        live_vals = [a0, a1, a0 + 5, a1 + 7]
        exact = live_vals[idx_c] + 1
        cmp_val = exact if expected_truth else exact + 2
        src = _wrap_main_program(
            includes=("<stdint.h>", "<stdlib.h>"),
            body=(
                "  int *tmp = (int *)malloc(2u * sizeof(int));\n"
                "  if (tmp != (int *)0) {\n"
                f"    tmp[0] = {a0};\n"
                "  }\n"
                f"  int live[4] = {{ {live_vals[0]}, {live_vals[1]}, {live_vals[2]}, {live_vals[3]} }};\n"
                f"  int idx = {idx_c};\n"
                "  int before = live[idx];\n"
                "  free(tmp);\n"
                "  live[idx] = before + 1;\n"
                "  int after = live[idx];\n"
                f"  int ok = (after == {cmp_val});"
            ),
            digest_expr="(uint64_t)(after + 100)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"after == {cmp_val}"),
        )
    mem_hints: tuple[str, ...] = (
        ("skip_print", "skip_wp", "skip_eacsl", "endian_neutral")
        if variant in ("calloc_reallocarray", "vla_loop")
        else ("skip_wp", "skip_eacsl", "endian_neutral")
    )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_f",
        family="malloc_realloc_vla_free",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=mem_hints,
        wave=wave,
        seed=seed,
    )


def _gen_f_taint_domain_patterns(
    case_id: str,
    wave: int,
    seed: int,
    *,
    expected_truth: bool,
    variant: Literal["taint_direct_branch", "taint_fn_ptr", "taint_assigns_from"],
    val: int,
) -> GeneratedCase:
    v_c = max(-30, min(30, val))
    if variant == "taint_direct_branch":
        exact = (v_c + 10) if v_c > 0 else (10 - v_c)
        cmp_val = exact if expected_truth else exact + 1
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            body=(
                f"  int x = {v_c};\n"
                "  /*@ taint x; */\n"
                "  int out = 0;\n"
                "  if (x > 0) {\n"
                "    out = x + 10;\n"
                "  } else {\n"
                "    out = 10 - x;\n"
                "  }\n"
                f"  int ok = (out == {cmp_val});"
            ),
            digest_expr="(uint64_t)(out + 100)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"out == {cmp_val}"),
        )
    elif variant == "taint_fn_ptr":
        sel = abs(v_c) % 2
        arg = (abs(v_c) % 20) + 1
        exact = (arg + 3) if sel == 0 else (arg + 7)
        cmp_val = exact if expected_truth else exact + 2
        preamble = "static int fn_a(int x) { return x + 3; }\nstatic int fn_b(int x) { return x + 7; }"
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            preamble=preamble,
            body=(
                f"  int sel = {sel};\n"
                "  int (*fp)(int) = (int (*)(int))0;\n"
                "  /*@ taint sel; */\n"
                "  fp = (sel == 0) ? fn_a : fn_b;\n"
                f"  int r = fp({arg});\n"
                f"  int ok = (r == {cmp_val});"
            ),
            digest_expr="(uint64_t)(r + 100)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"r == {cmp_val}"),
        )
    else:
        exact = v_c + 1
        cmp_val = exact if expected_truth else exact + 4
        preamble = (
            "/*@ assigns \\result \\from a;\n"
            "    ensures \\result == a + 1;\n"
            "*/\n"
            "static int taint_hop(int a, int b) {\n"
            "  (void)b;\n"
            "  return a + 1;\n"
            "}"
        )
        src = _wrap_main_program(
            includes=("<stdint.h>",),
            preamble=preamble,
            body=(
                f"  int a = {v_c};\n"
                "  int b = 42;\n"
                "  /*@ taint a; */\n"
                "  int r = taint_hop(a, b);\n"
                f"  int ok = (r == {cmp_val});"
            ),
            digest_expr="(uint64_t)(r + 100)",
            c_truth_expr="ok",
            acsl_stmt=_prop_stmt(expected_truth, f"r == {cmp_val}"),
        )
    return GeneratedCase(
        case_id=case_id,
        generator="gen_f",
        family="taint_domain_patterns",
        source=src,
        expected_truth=expected_truth,
        c_truth_encoded=True,
        oracle_hints=("skip_wp", "skip_eacsl", "endian_neutral"),
        wave=wave,
        seed=seed,
    )


# ---------------------------------------------------------------------------
# Curated Grid & Randomized Fuzz Wave Entry Points
# ---------------------------------------------------------------------------


def _build_quick_cases(generators: set[str], seed: int) -> list[GeneratedCase]:
    cases: list[GeneratedCase] = []
    if "gen_a" in generators:
        cases.extend(
            [
                _gen_a_enum_typing("gen_a_enum_true", 0, seed, expected_truth=True, n_val=4, neg_val=-1),
                _gen_a_enum_typing("gen_a_enum_false", 0, seed, expected_truth=False, n_val=4, neg_val=-1),
                _gen_a_float_cast("gen_a_fcast_true", 0, seed, expected_truth=True, raw_int=16777217),
                _gen_a_float_cast("gen_a_fcast_false", 0, seed, expected_truth=False, raw_int=16777217),
                _gen_a_bool_cast("gen_a_bcast_true", 0, seed, expected_truth=True, val=2),
                _gen_a_bool_cast("gen_a_bcast_false", 0, seed, expected_truth=False, val=2),
                _gen_a_string_escape_sizeof(
                    "gen_a_str_esc_true",
                    0,
                    seed,
                    expected_truth=True,
                    c_literal=r'"\x41\101\n"',
                    expected_size=4,
                    char_expr=r'"\x41\101\n"[0]',
                    expected_char=65,
                ),
                _gen_a_string_escape_sizeof(
                    "gen_a_str_esc_false",
                    0,
                    seed,
                    expected_truth=False,
                    c_literal=r'"a\0b"',
                    expected_size=4,
                    char_expr=r"'\101'",
                    expected_char=65,
                ),
                _gen_a_string_escape_sizeof(
                    "gen_a_wstr_true",
                    0,
                    seed,
                    expected_truth=True,
                    c_literal=r'L"\101"',
                    expected_size=8,
                    char_expr=r"L'\x1234'",
                    expected_char=0x1234,
                ),
                _gen_a_hex_dec_float_literals(
                    "gen_a_hex_flt_true", 0, seed, expected_truth=True, variant="hex_gt", mantissa=1
                ),
                _gen_a_hex_dec_float_literals("gen_a_dec_real_true", 0, seed, expected_truth=True, variant="dec_real"),
                _gen_a_hex_dec_float_literals(
                    "gen_a_dec_real_false", 0, seed, expected_truth=False, variant="dec_real"
                ),
                _gen_a_hex_dec_float_literals("gen_a_ld_real_false", 0, seed, expected_truth=False, variant="ld_exact"),
                _gen_a_hex_dec_float_literals("gen_a_f32_ext_true", 0, seed, expected_truth=True, variant="ext_f32"),
                _gen_a_hex_dec_float_literals(
                    "gen_a_f32_dround_false", 0, seed, expected_truth=False, variant="f32_double_round"
                ),
                _gen_a_constfold_expr("gen_a_constfold_div_true", 0, seed, expected_truth=True, num=1.0, den=3.0),
                _gen_a_constfold_expr(
                    "gen_a_constfold_divf_true", 0, seed, expected_truth=True, num=1.0, den=7.0, use_float=True
                ),
                _gen_a_sizeof_alignof("gen_a_alignof_true", 0, seed, expected_truth=True, align_bytes=16),
                _gen_a_sizeof_alignof("gen_a_alignof_false", 0, seed, expected_truth=False, align_bytes=16),
            ]
        )

    if "gen_b" in generators:
        cases.extend(
            [
                _gen_b_guarded_quantifier(
                    "gen_b_q_exists_false", 0, seed, expected_truth=False, variant="exists_multi", size=5
                ),
                _gen_b_guarded_quantifier(
                    "gen_b_q_exists_true", 0, seed, expected_truth=True, variant="exists_multi", size=5
                ),
                _gen_b_guarded_quantifier(
                    "gen_b_q_paren_false", 0, seed, expected_truth=False, variant="exists_paren", size=5
                ),
                _gen_b_guarded_quantifier(
                    "gen_b_q_nested_imp_false", 0, seed, expected_truth=False, variant="forall_nested_imp", size=5
                ),
                _gen_b_guarded_quantifier(
                    "gen_b_q_arr_true",
                    0,
                    seed,
                    expected_truth=True,
                    variant="array_bound",
                    vals=(6, 7, 8, 9, 10),
                    thresh=5,
                ),
                _gen_b_logic_connectives_let("gen_b_let_true", 0, seed, expected_truth=True, a=3, b=4, c=5),
                _gen_b_logic_connectives_let("gen_b_let_false", 0, seed, expected_truth=False, a=3, b=4, c=5),
                _gen_b_guarded_at_old(
                    "gen_b_old_valid_true", 0, seed, expected_truth=True, init_val=1, delta=1, pass_null=False
                ),
                _gen_b_guarded_at_old(
                    "gen_b_old_null_true", 0, seed, expected_truth=True, init_val=1, delta=2, pass_null=True
                ),
                _gen_b_guarded_at_old(
                    "gen_b_old_valid_false", 0, seed, expected_truth=False, init_val=1, delta=1, pass_null=False
                ),
                _gen_b_floor_ceil_truncate("gen_b_floor_true", 0, seed, expected_truth=True, mode="acsl_floor", k=0),
                _gen_b_floor_ceil_truncate("gen_b_floor_false", 0, seed, expected_truth=False, mode="acsl_floor", k=0),
                _gen_b_floor_ceil_truncate("gen_b_ceil_false", 0, seed, expected_truth=False, mode="acsl_ceil", k=0),
                _gen_b_floor_ceil_truncate("gen_b_trunc_false", 0, seed, expected_truth=False, mode="acsl_trunc", k=0),
                _gen_b_floor_ceil_truncate("gen_b_ll_cast_false", 0, seed, expected_truth=False, mode="c_ll_cast"),
                _gen_b_floor_ceil_truncate("gen_b_ull_cast_true", 0, seed, expected_truth=True, mode="c_ull_cast"),
                _gen_b_empty_range("gen_b_empty_subset_true", 0, seed, expected_truth=True, mode="subset_empty", hi=10),
                _gen_b_empty_range("gen_b_empty_in_false", 0, seed, expected_truth=False, mode="subset_empty", hi=10),
                _gen_b_empty_range("gen_b_empty_sym_false", 0, seed, expected_truth=False, mode="sym_in", hi=10),
                _gen_b_empty_range("gen_b_empty_assigns_false", 0, seed, expected_truth=False, mode="assigns_empty"),
            ]
        )

    if "gen_c" in generators:
        cases.extend(
            [
                _gen_c_arith_kernel("gen_c_arith_true", 0, seed, expected_truth=True, a=-123456, b=7890, div_val=-7),
                _gen_c_arith_kernel("gen_c_arith_false", 0, seed, expected_truth=False, a=999999, b=-4444, div_val=13),
                _gen_c_bitwise_kernel(
                    "gen_c_bit_true", 0, seed, expected_truth=True, x=0xDEADBEEF, shift=5, mask=0x13572468
                ),
                _gen_c_bitwise_kernel(
                    "gen_c_bit_false", 0, seed, expected_truth=False, x=0x00FF00FF, shift=0, mask=0xAAAAAAAA
                ),
                _gen_c_struct_array_kernel(
                    "gen_c_struct_true", 0, seed, expected_truth=True, arr_vals=(1, -2, 3, -4, 5, -6), bias=10
                ),
                _gen_c_struct_array_kernel(
                    "gen_c_struct_false", 0, seed, expected_truth=False, arr_vals=(10, 20, 30, 40, 50, 60), bias=-5
                ),
                _gen_c_float_kernel("gen_c_float_true", 0, seed, expected_truth=True, x_num=1, x_den=3),
                _gen_c_float_kernel("gen_c_float_false", 0, seed, expected_truth=False, x_num=7, x_den=11),
                _gen_c_float_special("gen_c_fspec_ninf_true", 0, seed, expected_truth=True, neg_inf=True),
                _gen_c_float_special("gen_c_fspec_ninf_false", 0, seed, expected_truth=False, neg_inf=True),
                _gen_c_float_special("gen_c_fspec_pinf_true", 0, seed, expected_truth=True, neg_inf=False),
            ]
        )

    if "gen_d" in generators:
        cases.extend(
            [
                _gen_d_indirect_update_ptrdiff(
                    "gen_d_indirect_true", 0, seed, expected_truth=True, idx=1, vals=(5, 9, 13)
                ),
                _gen_d_indirect_update_ptrdiff(
                    "gen_d_indirect_false", 0, seed, expected_truth=False, idx=2, vals=(4, 8, 12)
                ),
                _gen_d_narrow_ptr_cast_loop("gen_d_narrow_ptr_true", 0, seed, expected_truth=True, base_val=7),
                _gen_d_narrow_ptr_cast_loop("gen_d_narrow_ptr_false", 0, seed, expected_truth=False, base_val=11),
                _gen_d_addrof_index_mutation("gen_d_addrof_mut_true", 0, seed, expected_truth=True, idx=1, delta=5),
                _gen_d_addrof_index_mutation("gen_d_addrof_mut_false", 0, seed, expected_truth=False, idx=2, delta=-3),
                _gen_d_multidim_union_struct(
                    "gen_d_union_pad_true", 0, seed, expected_truth=True, variant="union_pad", v1=19, v2=300
                ),
                _gen_d_multidim_union_struct(
                    "gen_d_unsigned_2d_true", 0, seed, expected_truth=True, variant="unsigned_2d", v1=2, v2=5
                ),
                _gen_d_multidim_union_struct(
                    "gen_d_unsigned_2d_false", 0, seed, expected_truth=False, variant="unsigned_2d", v1=1, v2=4
                ),
                _gen_d_bitwise_byte_punning(
                    "gen_d_byte_merge_true",
                    0,
                    seed,
                    expected_truth=True,
                    variant="partial_byte_merge",
                    b0=0x41,
                    b1=0x23,
                ),
                _gen_d_bitwise_byte_punning(
                    "gen_d_float_pun_true", 0, seed, expected_truth=True, variant="float_memcpy", b0=7, b1=0
                ),
                _gen_d_bitwise_byte_punning(
                    "gen_d_float_pun_false", 0, seed, expected_truth=False, variant="float_memcpy", b0=11, b1=0
                ),
                _gen_d_volatile_nonlinear_subdivide("gen_d_volatile_nl_true", 0, seed, expected_truth=True, val=5),
                _gen_d_volatile_nonlinear_subdivide("gen_d_volatile_nl_false", 0, seed, expected_truth=False, val=6),
                _gen_d_recursive_memexec_alias(
                    "gen_d_rec_memexec_true", 0, seed, expected_truth=True, init_val=3, depth=3, step_in=4
                ),
                _gen_d_recursive_memexec_alias(
                    "gen_d_rec_memexec_false", 0, seed, expected_truth=False, init_val=5, depth=2, step_in=-2
                ),
            ]
        )

    if "gen_e" in generators:
        cases.extend(
            [
                _gen_e_logic_bitnot_bool_float_cast(
                    "gen_e_bitnot_u_true", 0, seed, expected_truth=True, variant="bitnot_unsigned", val=5
                ),
                _gen_e_logic_bitnot_bool_float_cast(
                    "gen_e_bitnot_u_false", 0, seed, expected_truth=False, variant="bitnot_unsigned", val=5
                ),
                _gen_e_logic_bitnot_bool_float_cast(
                    "gen_e_bool_narrow_true", 0, seed, expected_truth=True, variant="bool_narrow_unsigned", val=4
                ),
                _gen_e_logic_bitnot_bool_float_cast(
                    "gen_e_flt_int_cast_true", 0, seed, expected_truth=True, variant="float_to_int_logic_cast", val=-5
                ),
                _gen_e_logic_bitnot_bool_float_cast(
                    "gen_e_flt_int_cast_false", 0, seed, expected_truth=False, variant="float_to_int_logic_cast", val=5
                ),
                _gen_e_negative_polarity_reduction(
                    "gen_e_not_exists_true", 0, seed, expected_truth=True, variant="not_exists", val=3
                ),
                _gen_e_negative_polarity_reduction(
                    "gen_e_not_exists_false", 0, seed, expected_truth=False, variant="not_exists", val=3
                ),
                _gen_e_negative_polarity_reduction(
                    "gen_e_not_aligned_true", 0, seed, expected_truth=True, variant="not_aligned", val=1
                ),
                _gen_e_negative_polarity_reduction(
                    "gen_e_not_init_true", 0, seed, expected_truth=True, variant="not_initialized_struct", val=9
                ),
                _gen_e_negative_polarity_reduction(
                    "gen_e_not_init_false", 0, seed, expected_truth=False, variant="not_initialized_struct", val=9
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_subset_empty_true", 0, seed, expected_truth=True, variant="subset_maybe_empty", n_val=0
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_valid_const_true", 0, seed, expected_truth=True, variant="valid_const_empty", n_val=0
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_valid_labels_true", 0, seed, expected_truth=True, variant="valid_labels", n_val=3
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_block_len_true", 0, seed, expected_truth=True, variant="block_length_arith", n_val=0
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_set_sep_true", 0, seed, expected_truth=True, variant="set_comp_separated", n_val=0
                ),
                _gen_e_set_valid_block_length(
                    "gen_e_set_sep_false", 0, seed, expected_truth=False, variant="set_comp_separated", n_val=0
                ),
                _gen_e_contract_unknown_assumes(
                    "gen_e_contract_unk_true", 0, seed, expected_truth=True, v_even=4, v_odd=5
                ),
                _gen_e_contract_unknown_assumes(
                    "gen_e_contract_unk_false", 0, seed, expected_truth=False, v_even=4, v_odd=5
                ),
            ]
        )

    if "gen_f" in generators:
        cases.extend(
            [
                _gen_f_mem_builtins_imprecise(
                    "gen_f_mem_imp_true", 0, seed, expected_truth=True, fill_byte=0x55, off_init=1
                ),
                _gen_f_mem_builtins_imprecise(
                    "gen_f_mem_imp_false", 0, seed, expected_truth=False, fill_byte=0x55, off_init=2
                ),
                _gen_f_string_builtins_symbolic("gen_f_str_sym_true", 0, seed, expected_truth=True, off_init=1),
                _gen_f_string_builtins_symbolic("gen_f_str_sym_false", 0, seed, expected_truth=False, off_init=2),
                _gen_f_malloc_realloc_vla_free(
                    "gen_f_calloc_ra_true", 0, seed, expected_truth=True, variant="calloc_reallocarray", v0=11, v1=22
                ),
                _gen_f_malloc_realloc_vla_free(
                    "gen_f_realloc_true", 0, seed, expected_truth=True, variant="realloc_preserve", v0=7, v1=9
                ),
                _gen_f_malloc_realloc_vla_free(
                    "gen_f_vla_loop_true", 0, seed, expected_truth=True, variant="vla_loop", v0=5, v1=0
                ),
                _gen_f_malloc_realloc_vla_free(
                    "gen_f_free_sym_true", 0, seed, expected_truth=True, variant="free_symbolic_lval", v0=4, v1=8
                ),
                _gen_f_malloc_realloc_vla_free(
                    "gen_f_free_sym_false", 0, seed, expected_truth=False, variant="free_symbolic_lval", v0=4, v1=8
                ),
                _gen_f_taint_domain_patterns(
                    "gen_f_taint_br_true", 0, seed, expected_truth=True, variant="taint_direct_branch", val=6
                ),
                _gen_f_taint_domain_patterns(
                    "gen_f_taint_fnptr_true", 0, seed, expected_truth=True, variant="taint_fn_ptr", val=1
                ),
                _gen_f_taint_domain_patterns(
                    "gen_f_taint_from_true", 0, seed, expected_truth=True, variant="taint_assigns_from", val=12
                ),
                _gen_f_taint_domain_patterns(
                    "gen_f_taint_from_false", 0, seed, expected_truth=False, variant="taint_assigns_from", val=12
                ),
            ]
        )

    return cases


def _random_case_for_generator(
    gen: GeneratorName,
    idx: int,
    wave: int,
    seed: int,
    rng: random.Random,
) -> GeneratedCase:
    expected_truth = rng.choice([True, False])
    cid = f"{gen}_w{wave:04d}_s{seed}_{idx:03d}"

    if gen == "gen_a":
        choice = idx % 6
        if choice == 0:
            return _gen_a_enum_typing(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                n_val=rng.randint(2, 200),
                neg_val=rng.randint(-100, -1),
            )
        if choice == 1:
            base = rng.randint(16_777_217, 2_000_000_000)
            if base % 2 == 0:
                base += 1
            return _gen_a_float_cast(cid, wave, seed, expected_truth=expected_truth, raw_int=base)
        if choice == 2:
            val = rng.choice([-999, -2, 2, 3, 255, 256, 65537])
            return _gen_a_bool_cast(cid, wave, seed, expected_truth=expected_truth, val=val)
        if choice == 3:
            esc_pool = [
                (r'"\x41\x42\n"', 4, r'"\x41\x42\n"[1]', 66),
                (r'"\101\102\0c"', 5, r'"\101\102\0c"[0]', 65),
                (r'"ab" "cd"', 5, r'"ab" "cd"[2]', 99),
                (r'L"\x41\x42"', 12, r"L'\101'", 65),
            ]
            lit, sz, ce, ec = rng.choice(esc_pool)
            return _gen_a_string_escape_sizeof(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                c_literal=lit,
                expected_size=sz,
                char_expr=ce,
                expected_char=ec,
            )
        if choice == 4:
            variant = rng.choice(["hex_gt", "dec_real", "ld_exact", "ext_f32", "f32_double_round"])
            mant = rng.randint(1, 0xFFFFFFFFFFFFF)
            return _gen_a_hex_dec_float_literals(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant,  # type: ignore[arg-type]
                mantissa=mant,
            )
        num = float(rng.randint(1, 97))
        den = float(rng.choice([3, 5, 7, 9, 11, 13, 17, 255]))
        return _gen_a_constfold_expr(
            cid, wave, seed, expected_truth=expected_truth, num=num, den=den, use_float=rng.choice([False, True])
        )

    if gen == "gen_b":
        choice = idx % 5
        if choice == 0:
            variant = rng.choice(["exists_multi", "exists_paren", "forall_nested_imp", "array_bound"])
            vals = tuple(rng.randint(-10, 25) for _ in range(5))
            return _gen_b_guarded_quantifier(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant,  # type: ignore[arg-type]
                size=rng.randint(3, 8),
                vals=vals,
                thresh=rng.randint(-5, 10),
            )
        if choice == 1:
            return _gen_b_logic_connectives_let(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                a=rng.randint(-50, 50),
                b=rng.randint(-50, 50),
                c=rng.choice([-7, -1, 0, 1, 9, 23]),
            )
        if choice == 2:
            return _gen_b_guarded_at_old(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                init_val=rng.randint(-20, 20),
                delta=rng.randint(1, 15),
                pass_null=rng.choice([False, True]),
            )
        if choice == 3:
            mode = rng.choice(["acsl_floor", "acsl_ceil", "acsl_trunc", "c_ll_cast", "c_ull_cast"])
            return _gen_b_floor_ceil_truncate(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                mode=mode,  # type: ignore[arg-type]
                k=rng.randint(0, 50),
            )
        mode_e = rng.choice(["subset_empty", "sym_in", "assigns_empty"])
        return _gen_b_empty_range(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            mode=mode_e,  # type: ignore[arg-type]
            hi=rng.randint(2, 20),
        )

    if gen == "gen_c":
        choice = idx % 5
        if choice == 0:
            return _gen_c_arith_kernel(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                a=rng.randint(-1_000_000_000, 1_000_000_000),
                b=rng.randint(-1_000_000_000, 1_000_000_000),
                div_val=rng.choice([-17, -7, -3, 3, 7, 19, 101]),
            )
        if choice == 1:
            return _gen_c_bitwise_kernel(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                x=rng.randint(0, 0xFFFFFFFF),
                shift=rng.randint(0, 31),
                mask=rng.randint(0, 0xFFFFFFFF),
            )
        if choice == 2:
            arr = (
                rng.randint(-200, 200),
                rng.randint(-200, 200),
                rng.randint(-200, 200),
                rng.randint(-200, 200),
                rng.randint(-200, 200),
                rng.randint(-200, 200),
            )
            return _gen_c_struct_array_kernel(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                arr_vals=arr,
                bias=rng.randint(-50, 50),
            )
        if choice == 3:
            frac = Fraction(rng.randint(-500, 500), rng.choice([3, 7, 9, 11, 13, 19, 255]))
            return _gen_c_float_kernel(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                x_num=frac.numerator,
                x_den=frac.denominator,
            )
        return _gen_c_float_special(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            neg_inf=rng.choice([True, False]),
        )

    if gen == "gen_d":
        choice = idx % 7
        if choice == 0:
            return _gen_d_indirect_update_ptrdiff(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                idx=rng.randint(0, 3),
                vals=(rng.randint(-50, 50), rng.randint(-50, 50), rng.randint(-50, 50)),
            )
        if choice == 1:
            return _gen_d_narrow_ptr_cast_loop(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                base_val=rng.randint(0, 63),
            )
        if choice == 2:
            return _gen_d_addrof_index_mutation(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                idx=rng.randint(0, 3),
                delta=rng.randint(-15, 15),
            )
        if choice == 3:
            variant_m = rng.choice(["union_pad", "unsigned_2d"])
            return _gen_d_multidim_union_struct(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant_m,  # type: ignore[arg-type]
                v1=rng.randint(0, 120),
                v2=rng.randint(1, 500),
            )
        if choice == 4:
            variant_b = rng.choice(["partial_byte_merge", "float_memcpy"])
            return _gen_d_bitwise_byte_punning(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant_b,  # type: ignore[arg-type]
                b0=rng.randint(0, 255),
                b1=rng.randint(0, 255),
            )
        if choice == 5:
            return _gen_d_volatile_nonlinear_subdivide(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                val=rng.randint(1, 14),
            )
        return _gen_d_recursive_memexec_alias(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            init_val=rng.randint(-30, 30),
            depth=rng.randint(1, 4),
            step_in=rng.randint(-15, 15),
        )

    if gen == "gen_e":
        choice = idx % 4
        if choice == 0:
            variant_e0 = rng.choice(["bitnot_unsigned", "bool_narrow_unsigned", "float_to_int_logic_cast"])
            return _gen_e_logic_bitnot_bool_float_cast(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant_e0,  # type: ignore[arg-type]
                val=rng.randint(-40, 40),
            )
        if choice == 1:
            variant_e1 = rng.choice(["not_exists", "not_aligned", "not_initialized_struct"])
            return _gen_e_negative_polarity_reduction(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant_e1,  # type: ignore[arg-type]
                val=rng.randint(1, 40),
            )
        if choice == 2:
            variant_e2 = rng.choice(
                [
                    "subset_maybe_empty",
                    "valid_const_empty",
                    "valid_labels",
                    "block_length_arith",
                    "set_comp_separated",
                ]
            )
            return _gen_e_set_valid_block_length(
                cid,
                wave,
                seed,
                expected_truth=expected_truth,
                variant=variant_e2,  # type: ignore[arg-type]
                n_val=rng.randint(0, 5),
            )
        return _gen_e_contract_unknown_assumes(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            v_even=rng.randint(1, 30),
            v_odd=rng.randint(1, 30),
        )

    # gen_f
    choice = idx % 4
    if choice == 0:
        return _gen_f_mem_builtins_imprecise(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            fill_byte=rng.randint(1, 127),
            off_init=rng.randint(0, 3),
        )
    if choice == 1:
        return _gen_f_string_builtins_symbolic(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            off_init=rng.randint(0, 3),
        )
    if choice == 2:
        variant_f2 = rng.choice(["calloc_reallocarray", "realloc_preserve", "vla_loop", "free_symbolic_lval"])
        return _gen_f_malloc_realloc_vla_free(
            cid,
            wave,
            seed,
            expected_truth=expected_truth,
            variant=variant_f2,  # type: ignore[arg-type]
            v0=rng.randint(1, 90),
            v1=rng.randint(1, 90),
        )
    variant_f3 = rng.choice(["taint_direct_branch", "taint_fn_ptr", "taint_assigns_from"])
    return _gen_f_taint_domain_patterns(
        cid,
        wave,
        seed,
        expected_truth=expected_truth,
        variant=variant_f3,  # type: ignore[arg-type]
        val=rng.randint(-25, 25),
    )


def generate_grid(profile: ProfileName, generators: set[str], seed: int) -> list[GeneratedCase]:
    """Generate the deterministic curated baseline grid (`quick` or `full`)."""
    cases = _build_quick_cases(generators, seed)
    if profile == "full":
        rng = random.Random(seed)
        per_gen = 24
        for gen in ALL_GENERATORS:
            if gen not in generators:
                continue
            for idx in range(per_gen):
                cases.append(_random_case_for_generator(gen, idx, 0, seed, rng))
    return cases


def generate_fuzz_wave(wave: int, seed: int, wave_size: int, generators: set[str]) -> list[GeneratedCase]:
    """Generate one deterministic randomized fuzz wave across enabled generators."""
    rng = random.Random(seed ^ (wave * 0x9E3779B1))
    cases: list[GeneratedCase] = []
    for gen in ALL_GENERATORS:
        if gen not in generators:
            continue
        for idx in range(max(1, wave_size)):
            cases.append(_random_case_for_generator(gen, idx, wave, seed, rng))
    return cases
