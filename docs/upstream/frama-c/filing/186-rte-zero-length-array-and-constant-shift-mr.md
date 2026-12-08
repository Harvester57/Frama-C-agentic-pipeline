# [rte] fix zero-length array variable guards and constant shift overflow

- Source branch: `fix/rte-zla-var-and-const-shift` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/186-rte-zero-length-array-and-constant-shift.patch`](../patches/186-rte-zero-length-array-and-constant-shift.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Three defects in `plugins/rte/src/rte.ml` affected GNU zero-length array accesses and constant left-shift overflow checks:

1. Because `valid_index` suppresses the upper-bound check on GNU zero-length arrays and `lval_assertion` starts `check_array_access` with the memory-access fallback disabled for variable hosts, indexing a local zero-length array or a zero-length array field of a struct variable emitted only the lower-bound assertion, leaving guaranteed out-of-bounds accesses unchecked.
2. In `shift_overflow_assertion`, constant left shifts were compared against the maximum representable result using a non-strict inequality rather than a strict inequality, falsely flagging valid shifts whose exact result equals the maximum value (such as shifting `INT_MAX` or `UINT_MAX` by 0) as guaranteed runtime errors.
3. In `shift_overflow_assertion`, passing a constant shift count of at least 2^62 directly to `Z.shift_left_z` raised an uncaught `Z.Overflow` exception via `Z.to_int`, crashing Frama-C with exit code 125.

## Change

- Enable the memory-access validity fallback in `check_array_access` whenever a traversed array has size 0, matching the existing handling of flexible array members while preserving existing pointer-based zero-length array behavior.
- In `shift_overflow_assertion`, guard the constant left-shift check by requiring a positive left operand and non-negative shift count, short-circuiting counts at least as large as the result bit-width as overflowing before calling `Z.shift_left_z`, and comparing against the maximum representable value with strict greater-than.
- Add regression tests `plugins/rte/tests/basic/gnu_zero_length_var.c` and `plugins/rte/tests/basic/shift_const_overflow.c` with their oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (only 1 memory-access assertion across zero-length array tests, 2 false guaranteed RTE alarms on maximum-value shifts by 0, and uncaught `Z.Overflow` exit 125 on huge constant shift counts); passes after installing the patch (4 memory-access assertions, 0 false alarms, 4 guaranteed RTE shift alarms without crashing, exit 0).
- **ptests:** both new tests fail on unpatched `master` (`gnu_zero_length_var.c` misses all 3 variable validity assertions; `shift_const_overflow.c` crashes with exit 125) and pass with the patch; `./dev/test.sh -p plugins/rte/tests` passes with zero diffs on existing oracles, including when stacked with the companion `float_to_int` patch.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/rte/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
