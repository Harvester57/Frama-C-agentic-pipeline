# [wp] fix IEEE-754 soundness bugs in Cfloat, cfloat.mlw, and CodeSemantics

- Source branch: `fix/wp-cfloat-why3-float-soundness` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch`](../patches/193-wp-cfloat-and-why3-float-soundness-and-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Six related defects in WP floating-point modeling and Why3 theories allowed WP to prove false floating-point postconditions and contradictions, or caused Why3 type errors on valid C boolean conditions over floating-point values:

1. Signed zero literals and constant folding in `plugins/wp/src/Cfloat.ml` stored constants as unsigned Zarith rationals, collapsing negative zero to positive zero and proving that dividing 1.0f by -0.0f or by (-1.0f) * 0.0f yields positive infinity.
2. Round-tripping a floating-point value through mathematical real was unconditionally simplified away both in `src/kernel/services/ast_queries/logic_utils.ml` (which unrolled real coercions on C float terms) and in `Cfloat.round`, letting Qed prove false properties about NaN and signed zero.
3. In `plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, the real-to-float overflow axioms triggered immediately above the maximum finite value instead of at the IEEE-754 round-to-nearest-even overflow threshold, while the float width-conversion axioms equated real-mediated conversions to IEEE conversions unconditionally with structural equality. Together these derived contradictions on values in the overflow gap and on widening signed zeros, and proved that widening NaN yields a non-NaN double.
4. The sign axioms in `cfloat.mlw` linked the two-constructor sign type to IEEE positivity and negativity without excluding NaN, deriving false whenever NaN was assumed.
5. Directed rounding functions in `cfloat.mlw` delegated to round-to-nearest conversion of the unbounded real rounding result, causing directed modes to overflow to infinity instead of clamping to the maximum finite value as required by IEEE-754.
6. C boolean float expressions in `plugins/wp/src/CodeSemantics.ml` (and `Cvalues.NULL.is_float`) compared floating-point terms against real zero via generic equality or inequality, and logical negation dispatched on the integer result type instead of the operand type. Qed normalized the comparison against integer 0, causing Why3 to reject valid goals with a type mismatch between float and int.

## Change

- In `plugins/wp/src/Cfloat.ml` and `Cfloat.mli`, emit negated positive zero for negative zero float literals, stop folding rational negation of zero or multiplication with negative zero (as well as non-finite results and negative underflows to zero) into unsigned exact constants, remove the unconditional round-trip rewrite in `Cfloat.round`, and add direct float-to-float conversion helpers (`float_of_float`).
- In `src/kernel/services/ast_queries/logic_utils.ml`, stop unrolling real coercions inside casts to C float types when the coerced term is itself a C float.
- In `plugins/wp/share/why3/frama_c_wp/cfloat.mlw`, define the exact binary32 and binary64 RNE overflow thresholds, axiomatize `round_float` and `round_double` directly across all rounding modes so directed modes clamp to finite bounds when required, update the `to_f32` and `to_f64` overflow axioms to use the exact thresholds, add direct `f32_to_f64` and `f64_to_f32` conversion functions, guard the real-bridge conversion axioms on finiteness using IEEE equality, and guard the sign axioms on non-NaN values.
- In `plugins/wp/src/CodeSemantics.ml`, `LogicSemantics.ml`, and `Cvalues.ml`, route C and ACSL float-to-float casts through `Cfloat.float_of_float`, dispatch logical negation on the operand type, and evaluate C boolean float conditions and null float checks with IEEE zero comparisons (`Cfloat.feq` and `Cfloat.fneq`).
- Add regression test `plugins/wp/tests/wp_acsl/float_ieee.i` with its Why3-checked oracle, and update the three existing WP print oracles affected by direct float-to-float casts (`float_compare`, `float_const`, and `float_format`).

## Testing

All on Debian 13 (OCaml 5.5.2, Why3 1.8.2, Alt-Ergo 2.6.4, Z3 4.13.3, CVC5 1.1.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` across all six cases (proving false postconditions and contradictions in cases 1 to 5, and failing with Why3 float-vs-int type mismatch in case 6, exit 1); passes after installing the patch via `git am` (none of the false goals are proved and all 15 goals in the boolean float test pass with zero Why3 errors, exit 0). Positive IEEE-754 checks for all six fixes also prove 59/59 valid across Qed, Alt-Ergo, Z3, and CVC5.
- **Why3 typing:** `why3 prove -L plugins/wp/share/why3 --type-only plugins/wp/share/why3/frama_c_wp/cfloat.mlw` passes with zero warnings.
- **ptests:** `./dev/test.sh -p plugins/wp/tests/wp_acsl/float_ieee.i` fails on unpatched `master` and passes with the patch. Full default `./dev/test.sh -p plugins/wp/tests tests/spec` passes with zero unexpected diffs. Direct Alt-Ergo verification (`-wp-cache none -wp-prover qed,alt-ergo`) on `float_compare.i` (27/27), `float_const.i` (12/12), `float_sign.i` (6/6), `classify_float.c` (3/3), and `unit_float.i` (8/8) proves all goals valid.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes on all 12 files.
- **Not run:** test suites outside `plugins/wp/tests` and `tests/spec`, and offline-cached `-c qualif` runs.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
