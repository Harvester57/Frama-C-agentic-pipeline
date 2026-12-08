# [rte] fix float_to_int for typedefs, enums, and rounded float expressions

- Source branch: `fix/rte-float-to-int-typedef-enum` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch`](../patches/185-rte-float-to-int-typedef-enum-and-real-sum.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Three soundness defects prevented effective floating-point-to-integer range checks in RTE and kernel alarm generation:

1. In `plugins/rte/src/rte.ml`, `float_to_int_assertion` matched the destination type node directly without unrolling typedefs, so casts or implicit conversions to any typedef'd integer type (including standard fixed-width integer types) emitted no range assertions.
2. Both the cast dispatch in `plugins/rte/src/visit.ml` and `float_to_int_assertion` in `plugins/rte/src/rte.ml` handled only plain integer types and skipped enumerated types, omitting range assertions on float-to-enum conversions despite enumerated types being integer types in C99.
3. In `src/kernel/services/ast_data/alarms.ml`, `create_predicate` built `Float_to_int` assertions with `overflowed_expr_to_term`, which translates floating-point binary and unary operations into exact real arithmetic rather than IEEE-754 rounded builtins. When rounding pushes a compound expression across an integer bound, WP's Qed could prove the range assertions valid even though the conversion overflows at run time. In addition, `Logic_utils.expr_to_term` coerced the operand of floating-point unary builtins to real instead of keeping its C floating-point type, which produced ill-typed negation terms once `Float_to_int` switched to `expr_to_term`.

## Change

- Unroll the destination type in `Rte.float_to_int_assertion` via `Ast_types.C.unroll_node` while keeping the original type for bitfield size lookup.
- Accept enumerated destination types alongside plain integer types in both `Visit` and `Rte.float_to_int_assertion`, using the enum's underlying integer kind.
- Replace `overflowed_expr_to_term` with ``Logic_utils.expr_to_term ~coerce:`Always`` for `Float_to_int` in `Alarms.create_predicate`, and remove the erroneous real coercion on the operand of floating-point unary builtins in `Logic_utils.expr_to_term` so printed negation alarms remain well-typed and re-parse cleanly.
- Add regression test `plugins/rte/tests/basic/float_to_int_typedef_enum.c` and its oracle.
- Update existing test oracles whose `float_to_int` predicates now preserve IEEE-754 rounding (`plugins/rte/tests/basic/oracle/float_to_int.0.res.oracle`, `plugins/rte/tests/manual/oracle/float.0.res.oracle`, `plugins/eva/tests/value/oracle/overflow_cast_float_int.0.res.oracle`, `plugins/eva/tests/idct/oracle/ieee_1180_1990.0.res.oracle`, `plugins/eva/tests/idct/oracle_multidim/ieee_1180_1990.0.res.oracle`, `tests/libc/oracle/float_gcc_builtins.{3,4}.res.oracle`, and `plugins/e-acsl/tests/arith/oracle/{neg_rte_int.0.res.oracle,gen_neg_rte_int.0.c}`). Note that in `neg_rte_int.c`, E-ACSL now ignores the `float_to_int` assertions on the compound double sum for the same reason it already ignored the adjacent finiteness assertion (unsupported floating-point builtin application).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (only 2 assertions emitted for typedefs, 2 for enums, and WP Qed proves all 4 overflowing `float_to_int` assertions); passes after installing the patch (8 typedef assertions, 4 enum assertions, rounded float addition builtins emitted, 0 overflowing assertions proved by Qed, exit 0).
- **ptests:** `./dev/test.sh -p plugins/rte/tests/basic/float_to_int_typedef_enum.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/rte/tests`, `plugins/wp/tests/wp_plugin`, `plugins/wp/tests/wp_bts`, `plugins/eva/tests/float`, `plugins/eva/tests/value/overflow_cast_float_int.i`, `plugins/eva/tests/idct` (default and `multidim`), `plugins/e-acsl/tests/arith`, `tests/libc/float_gcc_builtins.c`, `tests/spec`, `tests/syntax`, `tests/misc`, and `tests/pretty_printing` all pass. Roundtrip parsing (`-check -print -ocode` followed by `-check`) also passes on `float_to_int.c`.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** full test suites outside the directories listed above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
