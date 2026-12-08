# [kernel] substitute_const_globals: preserve const volatile and unmatched array reads

- Source branch: `fix/kernel-cil-substitute-const-globals` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/188-kernel-cil-substitute-const-globals.patch`](../patches/188-kernel-cil-substitute-const-globals.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Under `-constfold`, `Substitute_const_globals` in `src/kernel/internals/typing/substitute_const_globals.ml` has two soundness bugs:

- In `vglob`, every `const` arithmetic global is registered for substitution without checking for `volatile`, causing reads of `const volatile` globals (such as memory-mapped registers) to be replaced by their initializers.
- In `vexpr`, the `CInit` branch calls `find_replace` with `replace_by_zero e` as its fallback accumulator, and the uninitialized `None` branch unconditionally calls `replace_by_zero e`. Any non-constant or out-of-bounds read of a `const` global array is therefore replaced by 0, yielding wrong values and erasing out-of-bounds alarms.

## Change

- Reject `volatile` types in `vglob` using `Ast_types.C.is_volatile`, covering both scalars and `const volatile` arrays.
- Pass `Cil.DoChildren` as the fallback accumulator to `find_replace` for `CInit`, leaving non-constant and out-of-bounds reads intact while still substituting all matched explicit and implicit zero-initialized in-bounds elements.
- Guard the implicit-zero `None` branch with a constant in-bounds array offset check (allowing index 0 on incomplete tentative definitions such as `const float G[];`) so out-of-bounds and dynamic reads of uninitialized `const` arrays are preserved.
- Add regression test `tests/misc/substitute_const_globals.c` and its oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (`index=0, volatile=0`, exit 1); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** `./dev/test.sh -p tests/misc/substitute_const_globals.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax`, `tests/misc`, `tests/cil`, and `plugins/constant_propagation/tests` (including `const_globals.c`) pass with zero diffs on existing oracles (standalone and stacked with companion kernel/CIL patches).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `tests/syntax`, `tests/misc`, `tests/cil`, and `plugins/constant_propagation/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
