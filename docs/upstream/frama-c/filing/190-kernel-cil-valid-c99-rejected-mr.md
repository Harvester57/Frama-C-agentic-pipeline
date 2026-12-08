# [kernel] accept C99 union multi-designators, VLA sizeof calls, and ! in const &&/||

- Source branch: `fix/kernel-cil-valid-c99-rejected` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/190-kernel-cil-valid-c99-rejected.patch`](../patches/190-kernel-cil-valid-c99-rejected.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Three strictly conforming ISO C99 constructs are rejected during CABS-to-CIL elaboration in `src/kernel/internals/typing/cabs2cil.ml`:

- Initializing a union with more than one field designator aborts in `collectInitializer` with `Can initialize only one field for union`, because `setOneInit` leaves earlier union member slots populated instead of letting the latest designator override them per C99 6.7.8p17-19.
- `sizeof` on a VLA type whose length expression contains a function call (such as `sizeof(int[f()])`) aborts with `Call to f in constant.`, because `doOnlyType` elaborates array lengths through `doPureExp` with `CConst` instead of collecting runtime side effects per C99 6.5.3.4p2.
- Logical negation on the left of `&&` or `||` in an integer constant expression (such as `!1 || 0` or `!0 && 1`) is not folded before `simplify_binop`, causing `doCondExp` to emit a temporary variable and abort in `getIntConstExp`.

## Change

- In `setOneInit`, when writing a union field designator into a `CompoundPre`, clear all other union field slots and update `pMaxIdx` to the active field index so only the last designated member remains initialized (while preserving sibling subfields of the same member).
- Thread an optional `vla_effects` accumulator from `Cabs.TYPE_SIZEOF` (when `asconst = CNoConst`) through `doOnlyType` and `doType` so runtime VLA `sizeof` evaluates side-effecting array lengths once, while non-VLA types such as pointers to VLAs drop collected side effects per C99 6.5.3.4p2 and constant-expression contexts still reject non-constant lengths.
- In `doCondExp`'s `simplify_binop`, constant-fold non-literal left operands when `asconst <> CNoConst` so `!` and compound constant subexpressions short-circuit cleanly without altering non-logical AST printing.
- Add regression test `tests/misc/c99_union_vla_lnot.c` and its oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (`union=0, vla=0, lnot=0`, exit 1); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** `./dev/test.sh -p tests/misc/c99_union_vla_lnot.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax`, `tests/misc`, and `tests/cil` pass with zero diffs on existing oracles (standalone and stacked with companion kernel/CIL patches).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `tests/syntax`, `tests/misc`, and `tests/cil`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
