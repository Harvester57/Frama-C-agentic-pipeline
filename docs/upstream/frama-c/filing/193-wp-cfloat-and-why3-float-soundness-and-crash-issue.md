# [WP] Floating-point soundness bugs in Cfloat and cfloat.mlw, and Why3 type error on float boolean conditions

<!-- Everything below this line is the issue description. -->

### Summary

Six related defects in WP's floating-point model (`plugins/wp/src/Cfloat.ml`, `plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, and `plugins/wp/src/CodeSemantics.ml`) allow WP to prove false floating-point postconditions and `\false`, or fail Why3 typing on valid C boolean conditions over floating-point values:

1. Signed zero collapse in literals and constant folding: `Wp.Cfloat` and `Qed.Term.e_float` store floating-point constants as unsigned Zarith rationals, collapsing negative zero to positive zero and proving that dividing 1.0f by -0.0f or by (-1.0f) * 0.0f yields positive infinity instead of negative infinity.
2. Unconditional round-trip simplification in `Cfloat.round`: `to_f32(of_f32 b)` (and the `f64` equivalent) rewrites structurally to `b` without checking finiteness or using IEEE equality, allowing Qed alone to prove that converting a NaN through `real` stays NaN and that converting -0.0f and +0.0f through `real` produces floats of opposite sign.
3. Inconsistent overflow and width-conversion axioms in `cfloat.mlw`: `to_f32_plus_infinity` / `to_f32_minus_infinity` (and `f64`) trigger immediately above `max_real` instead of at the round-to-nearest-even overflow threshold `max_real + 1/2 ulp`, while `f32_to_f64` and `f64_to_f32` apply unconditionally with structural equality. Together these derive `\false` on values in the overflow gap, derive `\false` when widening -0.0f and +0.0f to `double`, and prove that widening NaN to `double` is not NaN.
4. Inconsistent two-constructor `sign` axioms on NaN in `cfloat.mlw`: the `sign` algebraic type has only `Positive` and `Negative`, while `positive_f32_sign` and `negative_f32_sign` (and `f64`) equate them via bi-implications to `is_positive` and `is_negative`. Because NaN is neither positive nor negative, any function with a NaN precondition and `\sign` in scope proves `\false`.
5. Directed rounding overflow in `cfloat.mlw`: `round_float` and `round_double` pass the unbounded Why3 real result of `round m r` into `to_f32` / `to_f64`, causing overflow to positive or negative infinity under `\ToZero`, `\Down`, and `\Up` instead of clamping to finite `FLT_MAX` or `DBL_MAX`.
6. Ill-typed Why3 comparison for C boolean float expressions in `CodeSemantics`: `if (x)`, `!x`, and `x && y` on floating-point values compare the `f32`/`f64` term against `F.e_zero_real` via generic equality/inequality. Qed's affine normalizer drops real zero and rewrites the comparison against integer 0, causing every Why3 prover to fail with a type mismatch between `ieee_float.Float32.t` and `int`.

### Steps to reproduce the issue

1. Signed zero collapsed to positive zero in literals and constant folding — `neg_zero.c`:

```c
/*@ assigns \nothing;
    ensures \is_plus_infinity(\result);
*/
float div_neg_zero(void) {
  return 1.0f / (-0.0f);
}

/*@ assigns \nothing;
    ensures \is_plus_infinity(\result);
*/
float mul_neg_zero(void) {
  return 1.0f / ((-1.0f) * 0.0f);
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3 neg_zero.c
```

2. Unconditional `to_f32(of_f32 b)` simplification in `Cfloat.round` — `round_of_real.c`:

```c
/*@ lemma nan_through_real:
      \forall float x; \is_NaN(x) ==> \is_NaN((float)((real)x));
*/
/*@ lemma neg_zero_through_real:
      \forall float x, y;
        x == 0.0f && \sign(x) == \Negative &&
        y == 0.0f && \sign(y) == \Positive ==>
        \sign((float)((real)x)) != \sign((float)((real)y));
*/
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed round_of_real.c
```

3. Overflow gap, signed zero, and NaN inconsistency in `cfloat.mlw` — `cfloat_conv.c`:

```c
/*@ requires 340282346638528859811704183484516925440.0 < (real)d;
    requires (real)d < 340282356779733661637539395458142568448.0;
    assigns \nothing;
    ensures \false;
*/
float overflow_gap_false(double d) {
  float r = (float)d;
  /*@ assert \is_finite(r); */
  /*@ assert \is_plus_infinity(r); */
  return r;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    requires y == 0.0f && \sign(y) == \Positive;
    assigns \nothing;
    ensures \false;
*/
void neg_zero_cast_false(float x, float y) {
  double dx = (double)x;
  double dy = (double)y;
  /*@ assert (real)x == (real)y; */
  /*@ assert \sign(dx) == \Negative && \sign(dy) == \Positive; */
}

/*@ requires \is_NaN(x);
    assigns \nothing;
    ensures !\is_NaN(\result);
*/
double nan_cast_not_nan(float x) {
  return (double)x;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 cfloat_conv.c
```

4. Two-constructor `sign` axioms deriving `\false` on NaN — `sign_nan.c`:

```c
/*@ requires \is_NaN(x);
    assigns \nothing;
    ensures \false;
*/
void f(float x) {
  /*@ assert \sign(x) == \Positive || \sign(x) == \Negative; */
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 sign_nan.c
```

5. Directed rounding overflow to infinity in `round_float` and `round_double` — `round_directed.c`:

```c
/*@ lemma bad_rtz_f32: \is_plus_infinity(\round_float(\ToZero, 1e39)); */
/*@ lemma bad_rtn_f32: \is_plus_infinity(\round_float(\Down, 1e39)); */
/*@ lemma bad_rtp_f32: \is_minus_infinity(\round_float(\Up, -1e39)); */
/*@ lemma bad_rtz_f64: \is_plus_infinity(\round_double(\ToZero, 1e309)); */
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 round_directed.c
```

6. Ill-typed Why3 goal on C boolean expressions over floats — `bool_float.c`:

```c
/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 0;
*/
int cond_if(float x) {
  if (x) return 1;
  return 0;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 1;
*/
int unop_lnot(float x) {
  int b = !x;
  return b;
}

/*@ requires x == 0.0f && \sign(x) == \Negative;
    assigns \nothing;
    ensures \result == 0;
*/
int binop_land(float x, float y) {
  return x && y;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3 bool_float.c
```

### Expected behaviour

1. `neg_zero.c`: under IEEE 754 and ISO C99 (confirmed by both gcc 14.2.0 and clang 19.1.7, where both expressions evaluate to -inf), neither `div_neg_zero` nor `mul_neg_zero` returns positive infinity. Neither postcondition must be proved valid.
2. `round_of_real.c`: neither lemma must be proved valid by Qed. Converting a real to `float` never produces NaN, and equal real arguments (both 0.0) cannot map to two floats with distinct signs.
3. `cfloat_conv.c`: none of the three false postconditions must be proved valid. In IEEE 754 (confirmed by gcc 14.2.0 and clang 19.1.7), narrowing `0x1.fffffe8p127` to `float` rounds to finite `0x1.fffffep+127` (`FLT_MAX`), widening -0.0f and +0.0f is consistent and does not imply `\false`, and widening NaN to `double` remains NaN.
4. `sign_nan.c`: `ensures \false` must not be proved valid from `\is_NaN(x)`.
5. `round_directed.c`: none of the four lemmas must be proved valid. Under IEEE 754 directed rounding (confirmed by gcc 14.2.0 and clang 19.1.7 with `FE_TOWARDZERO`), rounding 1e39 to binary32 toward zero or toward minus infinity clamps to finite `FLT_MAX`, rounding -1e39 toward plus infinity clamps to finite `-FLT_MAX`, and rounding 1e309 to binary64 toward zero clamps to finite `DBL_MAX`.
6. `bool_float.c`: WP must emit well-typed Why3 goals using IEEE floating-point equality/inequality against zero, with no Why3 type mismatch errors, and prove all three postconditions valid (in C99, -0.0f is falsy, so `if (-0.0f)` takes the false branch, `!(-0.0f)` is 1, and `(-0.0f) && y` is 0; confirmed by gcc 14.2.0 and clang 19.1.7).

### Actual behaviour

All six reproducers fail on `master` (`438c6df4c2`):

1. `neg_zero.c` (exit code 0; both false postconditions are proved valid):

```text
[kernel] Parsing neg_zero.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 4 goals scheduled
[wp] Proved goals:    8 / 8
  Terminating:     2
  Unreachable:     2
  Qed:             2 (0.26ms)
  Z3 4.13.3:       2 (3ms-4ms)
```

2. `round_of_real.c` (exit code 0; Qed alone proves both false lemmas valid):

```text
[kernel] Parsing round_of_real.c (with preprocessing)
[wp] Running WP plugin...
[wp] 2 goals scheduled
[wp] Proved goals:    2 / 2
  Qed:             2
```

3. `cfloat_conv.c` (exit code 0; WP proves `\false` on the overflow gap and signed-zero widening, and proves `!\is_NaN((double)NaN)`):

```text
[kernel] Parsing cfloat_conv.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 10 goals scheduled
[wp] Proved goals:   16 / 16
  Terminating:       3
  Unreachable:       3
  Qed:               5 (0.51ms-0.40ms-1ms)
  Alt-Ergo 2.6.4:    2 (53ms-122ms)
  CVC5 1.1.2:        2 (2ms-168ms)
  Z3 4.13.3:         1 (335ms)
```

4. `sign_nan.c` (exit code 0; WP proves `\false` from `\is_NaN(x)`):

```text
[kernel] Parsing sign_nan.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 3 goals scheduled
[wp] Proved goals:    5 / 5
  Terminating:       1
  Unreachable:       1
  Qed:               1
  Alt-Ergo 2.6.4:    1 (30ms)
  CVC5 1.1.2:        1 (44ms)
```

5. `round_directed.c` (exit code 0; WP proves all four directed-rounding overflow lemmas valid):

```text
[kernel] Parsing round_directed.c (with preprocessing)
[wp] Running WP plugin...
[wp] 4 goals scheduled
[wp] Proved goals:    4 / 4
  Qed:               0
  Alt-Ergo 2.6.4:    3 (99ms-112ms)
  Z3 4.13.3:         1 (2ms)
```

6. `bool_float.c` (exit code 0; all three postconditions fail with Why3 type mismatch errors on both Alt-Ergo and Z3):

```text
[kernel] Parsing bool_float.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 9 goals scheduled
[wp] Warning: Goal Property:
    running prover Z3:4.13.3 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] Warning: Goal Property:
    running prover Alt-Ergo:2.6.4 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] Warning: Goal Property:
    running prover Z3:4.13.3 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] Warning: Goal Property:
    running prover Alt-Ergo:2.6.4 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] Warning: Goal Property:
    running prover Z3:4.13.3 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] Warning: Goal Property:
    running prover Alt-Ergo:2.6.4 failed ([Why3 Error] Type mismatch between ieee_float.Float32.t and int)
[wp] [Failure] typed_binop_land_ensures (Qed 4ms) (Alt-Ergo)
[wp] [Failure] typed_unop_lnot_ensures (Qed 1ms) (Alt-Ergo)
[wp] [Failure] typed_cond_if_ensures (Qed 3ms) (Alt-Ergo)
[wp] Proved goals:   12 / 15
  Terminating:     3
  Unreachable:     3
  Qed:             6 (1ms-0.87ms-4ms)
  Failed:          3
```

### Contextual information

- Frama-C installation mode: from source (`master`) in Docker image (`framac-dropin-src:local`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: WP (Why3 1.8.2, Alt-Ergo 2.6.4, Z3 4.13.3, CVC5 1.1.2)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** All six defects are on `master` at `438c6df4c2`:

1. **Signed zero collapse** (`src/lib/qed/term.ml`, line 824; `plugins/wp/src/Cfloat.ml`, lines 127 to 131, 181 to 184, 242 to 264, 322 to 332): `Term.e_float r` maps any OCaml float via `Q.of_float r` into `Kreal`, which cannot distinguish -0.0 from +0.0 (`Q.of_float (-0.0)` equals `Q.zero`). `Cfloat.code_lit`, `fmake`, `qmake`, and `compute_float` (`NEG`, `ADD`, `SUB`, `MUL`, `DIV`) all fold constants in `Q.t` and emit `to_fq32 (Kreal q)` / `to_fq64 (Kreal q)`, while `const_float` determines sign from `Q.sign q < 0`. Consequently `-0.0f` and `(-1.0f) * 0.0f` both become positive `0x0.0p+0`.
2. **Unconditional `Cfloat.round` rewrite** (`plugins/wp/src/Cfloat.ml`, lines 312 to 320): when `round ulp e` sees `Fun (f, [b])` where `find f` is `(REAL, ulp2)` with `ulp2 = ulp`, it returns `b` unconditionally. This contradicts `cfloat.mlw` lines 57 and 63 (`to_float_is_finite_32` / `to_float_is_finite_64`), which require `is_finite` and yield IEEE equality (`F32.eq` / `F64.eq`) rather than structural equality.
3. **`cfloat.mlw` overflow and conversion axioms** (`plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, lines 58 to 67 and 90 to 93): `to_f32_plus_infinity` and `to_f32_minus_infinity` (and `f64` counterparts) fire for `x >. F32.max_real` and `x <. -. F32.max_real` rather than the IEEE 754 RNE overflow threshold (`max_real + 1/2 ulp`, i.e., `not (F32.no_overflow Rounding.RNE x)`). At the same time, `f32_to_f64` and `f64_to_f32` equate `to_f64 (of_f32 f) = Cnv.to_float64 Rounding.RNE f` and `to_f32 (of_f64 f) = Cnv.to_float32 Rounding.RNE f` unconditionally using structural `=`, without guarding on `is_finite`. For any `double` in `(FLT_MAX, FLT_MAX + 2^103)`, `Cnv.to_float32 RNE` is finite while `to_f32_plus_infinity` says it is `+inf`; for `-0.0f` and `+0.0f`, equal real 0 forces structurally equal `double` results with opposite signs; for `NaN`, `to_f64` axioms force finite or infinite output.
4. **`cfloat.mlw` two-constructor `sign` axioms** (`plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, lines 28 and 170 to 183): `type sign = Positive | Negative` has only two constructors, yet `positive_f32_sign` (`F32.is_positive f <-> sign_f32 f = Positive`) and `negative_f32_sign` (`F32.is_negative f <-> sign_f32 f = Negative`) (and `f64`) are unguarded bi-implications. On NaN, both `F32.is_positive` and `F32.is_negative` are false, immediately contradicting exhaustiveness of `sign`.
5. **`cfloat.mlw` directed rounding overflow** (`plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, lines 76 to 80): `round_float m r` is defined as `to_f32 (F32.round m r)` (and similarly `round_double`). Why3's `F32.round m r` rounds `r` on an unbounded exponent range, so for `r = 1e39` under `RTZ` or `RTN`, `F32.round m r` remains strictly larger than `F32.max_real`; applying `to_f32` then overflows to `+inf` instead of clamping to finite `F32.max_real` as IEEE 754 requires.
6. **Ill-typed float boolean conditions** (`plugins/wp/src/CodeSemantics.ml`, lines 158, 195, and 382; also `plugins/wp/src/Cvalues.ml`, line 339): `exp_unop` (`LNot`), `bool_of_exp`, and `cond_node` compare a `Float32.t`/`Float64.t` value against `F.e_zero_real` via `Cvalues.bool_eq`, `Cvalues.bool_neq`, or `F.p_neq`. In `src/lib/qed/term.ml` (lines 1381 to 1392 and 1423), `unfold_affine1` drops `Kreal Q.zero` and `is_affine_int` sees no `Sreal` term (the float variable has sort `Sdata`), so Qed normalizes the comparison to `x != 0` / `x = 0` against integer 0. Even if a float zero were used, structural equality would wrongly treat -0.0f as truthy instead of falsy.

**Fix.** Each defect has a direct fix in WP's float implementation and Why3 theory:

1. Preserve the sign of zero when creating and folding float constants (for example, emit `Cfloat.fopp ft (fmake ft 0.0)` or skip Qed `Q.t` constant folding whenever the exact IEEE 754 result is -0.0, letting Why3's `ieee_float` handle signed zero).
2. Remove the unconditional `REAL, ulp2 when ulp2 = ulp -> b` shortcut in `Cfloat.round`, or restrict it to cases proven both finite and non-negative-zero (or under IEEE equality contexts only).
3. In `cfloat.mlw`, guard `to_f32_plus_infinity` / `to_f32_minus_infinity` (and `f64`) on `not (F32.no_overflow Rounding.RNE x)` (exact threshold `max_real + 1/2 ulp`) alongside `x >. 0.0` / `x <. 0.0`, and guard `f32_to_f64` / `f64_to_f32` on `is_finite` and non-negative-zero (or relate them via `F64.eq` / `F32.eq` on finite inputs and preserve `Cnv.to_float64` / `Cnv.to_float32` directly in WP's C float-to-float cast translation instead of routing through `of_f32` / `to_f64`).
4. In `cfloat.mlw`, guard `positive_f32_sign` / `negative_f32_sign` (and `f64`) with `not (is_NaN_f32 f)` (or make `sign` an abstract type or add a constructor for NaN).
5. In `cfloat.mlw`, define or axiomatize `round_float` / `round_double` directly from Why3's `F32.no_overflow m r` and `F32.overflow_value m r` (clamping to finite `+/-max_real` when `overflow_value` is finite under `RTZ`/`RTN`/`RTP`) instead of delegating to `to_f32 (F32.round m r)`.
6. In `CodeSemantics.ml` (lines 158, 195, 382), evaluate C float boolean conditions using IEEE comparison (`Cfloat.feq` / `Cfloat.fneq`) against float zero (`Cfloat.code_lit f 0.0 None`), and similarly use IEEE zero comparison in `Cvalues.ml` line 339.

**Related issues.** Distinct from `#2831` / `!59` (hexadecimal float literals in `Cfloat.parse_literal`), `!74` (`\floor`/`\ceil`/`\truncate` in `Cmath.ml`), `!76` (double rounding in `Cfloat.qmake`), and `!77` (non-finite float constants in `Cfloat.fmake`/`code_lit`).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
