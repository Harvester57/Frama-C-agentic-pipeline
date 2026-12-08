# [wp] fix Cmath.builtin_pow and Cint simplifier soundness and Z.Overflow crash

- Source branch: `fix/wp-cint-cmath-simplifiers` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch`](../patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Five defects in WP's Qed simplifiers in `plugins/wp/src/Cmath.ml` and `plugins/wp/src/Cint.ml` allow Qed to prove false or under-specified goals, break congruence on `bit_test`, and crash WP on large shift counts:

- `Cmath.builtin_pow` simplified power-by-0 and power-by-1 unconditionally without requiring a strictly positive base, contradicting the `x > 0.0` domain guard in `cmath.mlw`.
- `Cint.smp_cmp_with_lsl` checked the maybe-positive flag together with non-zero to decide strict positivity, which also holds for `Sign_val.non_zero` and caused Qed to prove false shift inequalities on expressions such as `1 | x`.
- `Cint.smp_bitk_positive` rewrote `bit_test` terms without verifying that the bit index is non-negative, breaking equality congruence on negative indices.
- `Cint.smp_eq_with_lsl_cst` rejected only strictly negative shift counts rather than requiring a proved non-negative shift count, allowing Qed to prove shifted inequalities for unconstrained shift variables.
- `Cint.smp_shift` (and sibling shift sites in `Cint.ml`) called `Z.shift_left_z` and `Z.shift_right_z` without catching `Z.Overflow` or bounding huge left-shift exponents, crashing WP with exit code 125 on large constant shifts.

## Change

- Guard both rules in `Cmath.builtin_pow` with `domain_log`, matching `builtin_exp`, `builtin_log`, and `cmath.mlw`.
- Check `Sign_val.gt_zero` instead of the maybe-positive field in `Cint.smp_cmp_with_lsl` for ordering comparisons.
- Require a proved non-negative bit index at the entry of `Cint.smp_bitk_positive`, and require a proved non-negative shift count in `Cint.smp_eq_with_lsl_cst`.
- Add bounds- and overflow-safe `shift_left_z` and `shift_right_z` helpers in `plugins/wp/src/Cint.ml` (reusing `Z.two_power_of_int` for exponents above 1024 to respect `-pow-limit` and raising `Not_found` on `Z.Overflow`), and route `smp_shift`, `smp_bitk_positive`, `smp_eq_with_lsl_cst`, `smp_eq_with_lsr`, and `Masks` through them.
- Add regression test `plugins/wp/tests/wp/cint_cmath_simplifiers.i` (with companion OCaml module and oracle).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all 5 checks fail, including `Z.Overflow` exit 125 on `shift-overflow.c`); passes after installing the patch (all 5 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/wp/tests/wp/cint_cmath_simplifiers.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/wp/tests/wp plugins/wp/tests/wp_acsl plugins/wp/tests/wp_bts plugins/wp/tests/wp_plugin plugins/wp/tests/wp_typed` passes with zero diffs on existing oracles, both standalone and stacked with the companion `Qed.Term` patch.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** `qualif` prover suites and test suites outside `plugins/wp/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
