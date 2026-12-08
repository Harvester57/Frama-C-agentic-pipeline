# [kernel] fix packed bit-field layout and designated brace re-initialization

- Source branch: `fix/kernel-cil-packed-bitfields-desig-init` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/189-kernel-cil-packed-bitfields-and-designated-init.patch`](../patches/189-kernel-cil-packed-bitfields-and-designated-init.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2836.

## Problem

Two default-mode soundness bugs in struct layout and initializer elaboration diverge from C99, GCC, and Clang:

- In `src/kernel/services/ast_queries/cil.ml`, `offsetOfFieldAcc_GCC` derives bit-field alignment from `bytesAlignOfField`, which returns 1 byte for packed structs and packed fields. Zero-width bit-fields therefore pad only to 1 byte instead of the natural alignment of their declared type, and nonzero packed bit-fields trigger the alignment-boundary spanning check instead of packing at the next free bit.
- In `src/kernel/internals/typing/cabs2cil.ml`, when `doInit` elaborates a non-empty brace or string-literal initializer for a subobject that already has earlier element initializers (such as `.b[1] = 5, .b = { 7 }`), it merges onto the existing `preinit` instead of resetting the subobject first, retaining stale values that C99/C11 6.7.9p19 zero-initializes.

## Change

- In `Cil.offsetOfFieldAcc_GCC`, detect packed fields without an explicit `aligned` attribute; pad zero-width bit-fields to the natural alignment of `fi.ftype`, and skip the spanning guard for nonzero packed bit-fields so they start at `oaFirstFree`.
- In `Cabs2cil.doInit`, reset the target subobject to `NoInitPre` before recursing into non-empty compound or string-literal initializers for arrays and structs, keeping `empty_preinit ()` exclusively for GCC/MSVC empty brace initializers.
- Add regression test `tests/misc/packed_bitfields_and_desig_init.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on `master` `438c6df4` (`packed=0, desig=0`, exit 1); passes after installing the patch (`RESULT: fixed`, exit 0).
- **ptests:** `./dev/test.sh -p tests/misc/packed_bitfields_and_desig_init.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax`, `tests/misc`, and `tests/cil` pass with zero diffs on existing oracles (standalone and stacked with companion kernel/CIL patches).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `tests/syntax`, `tests/misc`, and `tests/cil`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
