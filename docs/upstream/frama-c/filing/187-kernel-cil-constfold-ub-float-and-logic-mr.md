# [kernel] constfold: guard UB, single-round int-to-float, normalize logic ops

- Source branch: `fix/kernel-cil-constfold-ub-float-logic` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/187-kernel-cil-constfold-ub-float-and-logic.patch`](../patches/187-kernel-cil-constfold-ub-float-and-logic.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Four soundness bugs in constant folding and integer-to-float conversion silently alter C99 semantics or erase undefined-behavior alarms before downstream analyses run:

- In `src/kernel/services/ast_queries/cil.ml`, `constFold` and `constFoldBinOp` pass signed negation, addition, subtraction, multiplication, division, remainder, and left shifts straight to `kinteger64`, wrapping signed overflows, `INT_MIN / -1`, `INT_MIN % -1`, `-INT_MIN`, and invalid signed left shifts instead of preserving them for analyzers.
- Absorbing rules in `constFoldBinOp` (`0 * e`, `0 & e`, `0 << e`, `0 >> e`, `e && 0`, `e || 1`) discard arbitrary non-constant operands that may trigger undefined behavior, erasing alarms under `-constfold` and accepting the invalid enumerator `0 * (1 / 0)` even without `-constfold`.
- Converting a 64-bit integer to single-precision float in `Cil.constFold` and `Fc_float.of_integer` goes through `Z.to_float` (binary64) and then rounds a second time to binary32, producing wrong constants on integers with more than 53 significant bits near a binary32 midpoint.
- Under `-keep-logical-operators -constfold`, `LAnd` and `LOr` folding returns the non-zero operand unnormalized instead of 0 or 1.

## Change

- Add `Floating_point.single_of_integer` in `src/lib/floating_point/floating_point.mli` and `src/lib/floating_point/floating_point.ml` to round an arbitrary-precision integer directly to IEEE 754 binary32 in one step under any rounding mode, and use it in both `Cil.constFold` and `Fc_float.of_integer` (`src/kernel/services/abstract_interp/fc_float.ml`).
- In `src/kernel/services/ast_queries/cil.ml`, guard signed unary negation, binary arithmetic, division, remainder, and left shift folding against signed overflow and negative left-shift operands so undefined expressions remain unfolded.
- Remove unsound absorbing simplifications that drop unevaluated or UB-bearing operands for multiplication, bitwise AND, and shifts, and restrict signed `e << 0` simplification to unsigned types.
- Restrict `LAnd` and `LOr` folding in `constFoldBinOp` to C99 short-circuiting on the left operand and two-constant evaluation, always returning 0 or 1.
- Add regression tests `tests/syntax/constfold_enum_divzero.i` and `tests/misc/constfold_soundness.c` with their oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (`ub=0, absorb=0, absorb_enum=0, i2f=0, logic=0`, exit 1); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** `./dev/test.sh -p tests/syntax/constfold_enum_divzero.i` and `tests/misc/constfold_soundness.c` fail on unpatched `master` and pass with the patch; `./dev/test.sh -p tests/syntax`, `tests/misc`, `tests/cil`, `plugins/constant_propagation/tests`, and `plugins/eva/tests/float` pass with zero diffs on existing oracles (standalone and stacked with companion kernel/CIL patches).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `tests/syntax`, `tests/misc`, `tests/cil`, `plugins/constant_propagation/tests`, and `plugins/eva/tests/float`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
