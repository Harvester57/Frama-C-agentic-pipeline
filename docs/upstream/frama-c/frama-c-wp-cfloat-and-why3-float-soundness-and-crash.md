# WP Cfloat, cfloat.mlw, and CodeSemantics: Floating-Point Soundness Bugs and Why3 Type Error

- **Package:** `193`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Five soundness bugs (including inconsistent Why3 axioms deriving `\false`) and one Why3 type-mismatch failure in WP's floating-point support
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:** `plugins/wp/src/Cfloat.ml` (`fmake`, `qmake`, lines 127–131; `code_lit`, lines 181–184; `const_float`, lines 242–264; `round`, lines 312–320; `compute_float`, lines 322–332), `plugins/wp/src/Cfloat.mli`, `src/kernel/services/ast_queries/logic_utils.ml` (`mk_cast`, lines 235–237), `src/lib/qed/term.ml` (`e_float`, line 824; `is_affine_int`, `affine_eq`, `affine_neq`, `unfold_affine1`, lines 1381–1392, 1423), `plugins/wp/share/why3/frama_c_wp/cfloat.mlw` (`sign`, line 28; `to_f32_*` / `to_f64_*`, lines 57–67; `round_float` / `round_double`, lines 76–80; `f32_to_f64` / `f64_to_f32`, lines 90–93; `sign_f32` / `sign_f64`, lines 170–183), `plugins/wp/src/CodeSemantics.ml` (`exp_unop`, line 158; `bool_of_exp`, line 195; `cast`, lines 242–245; `cond_node`, line 382), `plugins/wp/src/LogicSemantics.ml` (`term_cast_to_ctype`, lines 504–506), and `plugins/wp/src/Cvalues.ml` (`NULL.is_float`, line 339)
- **Filing text:** [`./filing/193-wp-cfloat-and-why3-float-soundness-and-crash-issue.md`](./filing/193-wp-cfloat-and-why3-float-soundness-and-crash-issue.md) | MR: [`./filing/193-wp-cfloat-and-why3-float-soundness-and-crash-mr.md`](./filing/193-wp-cfloat-and-why3-float-soundness-and-crash-mr.md)
- **Reproducer:** [`./repro/193-wp-cfloat-and-why3-float-soundness-and-crash.sh`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash.sh) ([`neg-zero`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-neg-zero.c), [`round-of-real`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-round-of-real.c), [`cfloat-conv`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-cfloat-conv.c), [`sign-nan`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-sign-nan.c), [`round-directed`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-round-directed.c), [`bool-float`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash-bool-float.c))
- **Patch:** [`./patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch`](./patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch) (single commit on `master` `438c6df4c2`, 12 files)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#162`, `#163`, `#164`, `#165`, `#166`, `#167`

## Diagnosis

All six defects arise in WP's IEEE 754 floating-point encoding across `Cfloat.ml`, `cfloat.mlw`, and `CodeSemantics.ml`:

1. **Signed zero collapsed to `+0.0` in literals and constant folding (`#162`, soundness):**
   - `Qed.Term.e_float` (`src/lib/qed/term.ml:824`) converts OCaml `float` values to `Kreal (Q.of_float r)`, which maps `-0.0` to unsigned `Q.zero`.
   - `Cfloat.fmake`, `qmake`, `code_lit`, `const_float`, and `compute_float` (`plugins/wp/src/Cfloat.ml:127–131, 181–184, 242–264, 322–332`) encode exact float constants as `to_fq32 (Kreal q)` / `to_fq64 (Kreal q)` and fold constant `NEG`, `ADD`, `SUB`, `MUL`, and `DIV` in `Q.t`. Because `Q.neg Q.zero = Q.zero` and `Q.mul (-1) Q.zero = Q.zero` and `const_float` checks `Q.sign q < 0`, both `-0.0f` and `(-1.0f) * 0.0f` become `+0.0f`.
   - WP + Z3 prove `ensures \is_plus_infinity(\result)` Valid for both `1.0f / (-0.0f)` and `1.0f / ((-1.0f) * 0.0f)`, whereas IEEE 754 and `gcc 14.2.0` / `clang 19.1.7` evaluate both to `-inf`.

2. **Unconditional `to_f32(of_f32 b) -> b` rewrite in `Cfloat.round` (`#163`, soundness):**
   - `Cfloat.round` (`plugins/wp/src/Cfloat.ml:312–320`) matches `Fun (f, [b])` where `find f` is `(REAL, ulp2)` with `ulp2 = ulp` and unconditionally returns `b`.
   - This contradicts `cfloat.mlw:57, 63` (`to_float_is_finite_32` / `to_float_is_finite_64`), which guard on `is_finite` and give IEEE equality (`F32.eq` / `F64.eq`), not structural equality.
   - Qed alone (`-wp-prover qed`, with no SMT solver) proves both `\forall float x; \is_NaN(x) ==> \is_NaN((float)((real)x))` (even though `to_f32` never returns `NaN`) and `\forall float x, y; x == 0.0f && \sign(x) == \Negative && y == 0.0f && \sign(y) == \Positive ==> \sign((float)((real)x)) != \sign((float)((real)y))` (even though `(real)x == (real)y == 0.0` forces identical function outputs).

3. **Inconsistent overflow and conversion axioms in `cfloat.mlw` (`#164`, soundness):**
   - `to_f32_minus_infinity` / `to_f32_plus_infinity` and `to_f64_*` (`plugins/wp/share/why3/frama_c_wp/cfloat.mlw:60–61, 66–67`) trigger on `x >. F32.max_real` / `x <. -. F32.max_real` instead of the IEEE 754 RNE overflow threshold `max_real + 1/2 ulp` (`not (F32.no_overflow Rounding.RNE x)`).
   - `f32_to_f64` and `f64_to_f32` (`cfloat.mlw:90–93`) unconditionally equate `to_f64 (of_f32 f) = Cnv.to_float64 Rounding.RNE f` and `to_f32 (of_f64 f) = Cnv.to_float32 Rounding.RNE f` using structural `=` with no `is_finite` guard.
   - As a result, WP proves `ensures \false` on a `double` in `(FLT_MAX, FLT_MAX + 2^103)` (e.g., `0x1.fffffe8p127`, which `gcc`/`clang` round to finite `FLT_MAX`), proves `ensures \false` when widening `-0.0f` and `+0.0f` to `double`, and proves `ensures !\is_NaN((double)x)` when `\is_NaN(x)`.

4. **Two-constructor `sign` axioms deriving `\false` on `NaN` (`#165`, soundness):**
   - `cfloat.mlw:28, 170–183` defines `type sign = Positive | Negative` and asserts `F32.is_positive f <-> sign_f32 f = Positive` and `F32.is_negative f <-> sign_f32 f = Negative` (and `f64` counterparts) without excluding `NaN`.
   - Because `NaN` is neither positive nor negative in Why3's `ieee_float`, exhausting the two constructors of `sign_f32 x` derives `false`, so WP proves `ensures \false` from `requires \is_NaN(x)`.

5. **Directed rounding overflow in `round_float` / `round_double` (`#166`, soundness):**
   - `cfloat.mlw:76–80` defines `round_float m r = to_f32 (F32.round m r)` and `round_double m r = to_f64 (F64.round m r)`.
   - In Why3's `ieee_float`, `F32.round m r` rounds `r` on the unbounded exponent range without clamping at `max_real`. Passing the result to `to_f32` triggers `to_f32_plus_infinity` / `to_f32_minus_infinity`, so WP proves `\is_plus_infinity(\round_float(\ToZero, 1e39))`, `\is_plus_infinity(\round_float(\Down, 1e39))`, `\is_minus_infinity(\round_float(\Up, -1e39))`, and `\is_plus_infinity(\round_double(\ToZero, 1e309))` Valid, whereas IEEE 754 (confirmed by `gcc`/`clang` under `FE_TOWARDZERO`) clamps directed rounding to finite `+/-FLT_MAX` / `+/-DBL_MAX`.

6. **Ill-typed Why3 float-to-int comparison for C boolean float expressions (`#167`, Why3 type error):**
   - `CodeSemantics.ml:158` (`exp_unop` `LNot`), `195` (`bool_of_exp`), and `382` (`cond_node`) (and `Cvalues.ml:339` `NULL.is_float`) compare a `Float32.t`/`Float64.t` term against `F.e_zero_real` via generic `F.p_neq` / `Cvalues.bool_eq` / `Cvalues.bool_neq`.
   - In `src/lib/qed/term.ml:1381–1392, 1423`, `unfold_affine1` drops `Kreal Q.zero` and `is_affine_int` sees no `Sreal` term (the float variable has sort `Sdata`), rewriting the comparison to `x != 0` / `x = 0` against integer `0`.
   - Every Why3 prover fails on `if (x)`, `!x`, and `x && y` with `[Why3 Error] Type mismatch between ieee_float.Float32.t and int`. Even with a float zero, structural equality would misclassify `-0.0f` as truthy; C99 requires IEEE equality/inequality (`Cfloat.feq` / `Cfloat.fneq`).

## Formal Witness Reference

Each defect is formally refuted against its IEEE 754 / Flocq specification in `wp-qed-verified/rocq/NegativeWitnesses.v` (`refute_buggy_cfloat_neg_zero_fold`, `refute_buggy_cfloat_round_of_real_uncond`, `refute_buggy_cfloat_mlw_conv_overflow_inconsistent`, `refute_buggy_cfloat_mlw_sign_nan_false`, `refute_buggy_cfloat_mlw_round_rtz_overflow`, `refute_buggy_cfloat_bool_struct_neg_zero`).

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and live `pub/frama-c` issues and merge requests via read-only `glab api` (`cfloat`, `to_f32`, `round_float`, `sign_f32`, `Float32`, `negative zero`, `CodeSemantics`, `float`, `why3`): **0 duplicates**.

Distinct neighboring WP float packages and MRs:
- `#2831` / `!59` (hexadecimal float literals in `Cfloat.parse_literal`; note `cfloat-conv.c` and `round-directed.c` use decimal ACSL literals so they reproduce cleanly on stock `master` without `#2831`)
- Package `65` ([`./frama-c-wp-floor-ceil-truncate-float-cast.md`](./frama-c-wp-floor-ceil-truncate-float-cast.md), `!74`): `\floor`, `\ceil`, `\truncate` in `Cmath.ml`
- Package `67` ([`./frama-c-wp-float-constant-double-rounding.md`](./frama-c-wp-float-constant-double-rounding.md), `!76`): double rounding in `Cfloat.qmake`
- Package `68` ([`./frama-c-wp-non-finite-float-constant.md`](./frama-c-wp-non-finite-float-constant.md), `!77`): non-finite float constants in `Cfloat.fmake`/`parse_literal`/`code_lit`

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Why3 1.8.2, Alt-Ergo 2.6.4, Z3 4.13.3, CVC5 1.1.2, gcc 14.2.0, clang 19.1.7):

- [`./repro/193-wp-cfloat-and-why3-float-soundness-and-crash.sh`](./repro/193-wp-cfloat-and-why3-float-soundness-and-crash.sh) exits `1` before the patch (`RESULT: bug present (neg_zero=0, round_of_real=0, cfloat_conv=0, sign_nan=0, round_directed=0, bool_float=0)`) and exits `0` after installing [`./patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch`](./patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch) via `git am --keep-non-patch` (`RESULT: fixed`).
- Positive IEEE-754 soundness suite (59 goals across Qed, Alt-Ergo 2.6.4, Z3 4.13.3, CVC5 1.1.2) proves 59/59 valid after the patch.
- `why3 prove -L plugins/wp/share/why3 --type-only plugins/wp/share/why3/frama_c_wp/cfloat.mlw` passes with zero warnings.
- Regression test `plugins/wp/tests/wp_acsl/float_ieee.i` fails on unpatched `master` (`438c6df4c2`) and passes with the patch; full default `./dev/test.sh -p plugins/wp/tests tests/spec` passes (3 existing WP print oracles updated for direct `f32_to_f64`/`f64_to_f32` casts, and Alt-Ergo proves 100% of `float_compare.i`, `float_const.i`, `float_sign.i`, `classify_float.c`, and `unit_float.i`); `./dev/check-files.sh -p HEAD~1` passes on all 12 files.
- Native C99 oracle compiled with both `gcc -O0` (14.2.0) and `clang -O0` (19.1.7) confirms: `1.0f / (-0.0f) = -inf`, `1.0f / ((-1.0f) * 0.0f) = -inf`, `(float)0x1.fffffe8p127 = 0x1.fffffep+127` (finite), `(double)NaN` is `NaN`, `RTZ (float)1e39 = 0x1.fffffep+127` (finite), `if (-0.0f)` is 0, `!(-0.0f)` is 1, and `if (NaN)` is 1.
