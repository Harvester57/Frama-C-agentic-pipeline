# [eva] Fix float condition negation, const_fold, builder, and eval_typ defects

- Source branch: `fix/eva-ast-and-eval-typ` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/196-eva-ast-and-eval-typ-soundness-crashes.patch`](../patches/196-eva-ast-and-eval-typ-soundness-crashes.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Five defects in Eva's internal AST and scalar-type helpers cause unsound branch elimination, missed pointer alarms, incorrect constant folding, and analyzer crashes:

1. In `plugins/eva/src/ast/eva_ast_builder.ml`, `normalize_condition` unconditionally inverted relational operators when negating a condition. For floating-point operands under IEEE 754, negating an order comparison is not equivalent to the inverted order operator in the presence of NaN, which caused backward evaluation under `-warn-special-float none` to drop NaN and silently eliminate reachable branches.
2. In `plugins/eva/src/utils/eval_typ.ml`, `need_cast` treated integer and pointer types of equal width and signedness as identical and ignored pointed-type alignment. Under copy mode (`-eva-warn-copy-indeterminate=-main`), `Transfer_stmt.find_lval` stripped the cast and bypassed unaligned-pointer and invalid-pointer alarms.
3. In `plugins/eva/src/utils/eval_typ.ml`, `bitfield_size_attributes` accepted zero or negative `FRAMA_C_BITFIELD_SIZE` attributes and `range_lower_bound` / `range_upper_bound` did not guard non-positive widths, crashing Eva in `Z.shift_left`.
4. In `plugins/eva/src/ast/eva_ast_utils.ml`, `const_fold_binop` returned the unnormalized operand verbatim for logical conjunction and disjunction with a constant integer operand, changing both value and result type, while `const_fold_cast` rounded integers to single-precision floats through binary64, introducing 1-ULP double rounding.
5. `Build.field` in `eva_ast_builder.ml` inspected struct types without unrolling typedefs; `Build.lval` kept top-level qualifiers unlike `mk_exp`; and `Eval_typ.refine_fun_ptr` hit an internal assertion when passed a non-function type from `compatible_functions`.

## Change

- In `plugins/eva/src/ast/eva_ast_builder.ml`: stop inverting floating-point order operators in `normalize_condition` (falling back to comparing the relation expression against 0), unroll struct types in `Build.field`, and strip top-level qualifiers in `Build.lval`.
- In `plugins/eva/src/ast/eva_ast_utils.ml`: handle logical operators in `apply_binop_to_integers`, normalize remaining logical operands to 0/1 of type `int` in `const_fold_binop`, and round integers directly from `Z.t` to 24-bit single-precision floats in `const_fold_cast` to avoid double rounding.
- In `plugins/eva/src/utils/eval_typ.ml`: require positive fits-in-int sizes in `bitfield_size_attributes` (and share it in `sizeof_lval_typ`), guard non-positive bit widths in `range_lower_bound` and `range_upper_bound`, return non-function types unchanged in `refine_fun_ptr`, and preserve pointer-alignment and integer-pointer casts in `need_cast` when `-warn-unaligned-pointer` or `-warn-invalid-pointer` is active.
- Update `plugins/eva/tests/float/oracle/special_floats.0.res.oracle`, where the float negation fix resolves three existing NaN over-approximations (`comp1`, `comp2`, and `Frama_C_show_each_pos_infinity`), and add regression tests `plugins/eva/tests/float/nan_neg_cond.c`, `plugins/eva/tests/value/cast_elision_and_bf0.c`, and `plugins/eva/tests/utils/ast-and-eval-typ.t`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (all 5 checks fail, including exit 125 on `bf0.c`); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** the three new regression tests (`nan_neg_cond.c`, `cast_elision_and_bf0.c`, and `ast-and-eval-typ.t`) fail on unpatched `master` and pass with the patch; `./dev/test.sh -p` passes on `plugins/eva/tests/float`, `plugins/eva/tests/value`, `plugins/eva/tests/builtins`, and `plugins/eva/tests/utils` (with only the expected NaN precision improvement in `special_floats.0.res.oracle`).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
