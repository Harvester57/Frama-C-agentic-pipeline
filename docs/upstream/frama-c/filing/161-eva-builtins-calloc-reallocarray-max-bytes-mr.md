# [eva] builtins_malloc: fix SIZE_MAX upper bound in calloc and reallocarray

- Source branch: `fix/eva-builtins-calloc-reallocarray-max-bytes` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/161-eva-builtins-calloc-reallocarray-max-bytes.patch`](../patches/161-eva-builtins-calloc-reallocarray-max-bytes.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, `zero_to_max_bytes` used `Bit_utils.max_byte_size ()` (`SIZE_MAX + 1`) instead of `Bit_utils.max_byte_address ()` (`SIZE_MAX`). For products equal to `SIZE_MAX + 1` (such as `SIZE_MAX / 2 + 1` elements of size 2), `alloc_size_ok` returned `True` with no out-of-bounds warning: on 64-bit, `Cil.kinteger64` crashed with `Cil.Not_representable`, while on 32-bit or under `-eva-alloc-builtin imprecise` both `calloc` and `reallocarray` unsoundly returned non-NULL and `reallocarray` freed the old block. Furthermore, `calloc_builtin` passed the un-narrowed `size` to `alloc_base` when `size_ok` was `Unknown`, unlike `reallocarray_builtin`.

## Change

- In `zero_to_max_bytes`, replace `Bit_utils.max_byte_size ()` with `Bit_utils.max_byte_address ()`.
- In `calloc_builtin`, narrow `size` to `zero_to_max_bytes ()` before passing it to `alloc_base`, matching `reallocarray_builtin`.
- Add regression test `plugins/eva/tests/builtins/calloc_overflow.c` and its oracles covering 64-bit, 32-bit, and 64-bit imprecise configurations.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (exit 125 `Cil.Not_representable` on `x86_64`, `is_null` equal to 0 and `orig` escaping on `x86_32` and imprecise, exit 1); passes after installing the patch (out-of-bounds warnings emitted, `p` equal to 0, `is_null` non-zero, and `orig` unfreed across all three configurations, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/calloc_overflow.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins`, all 7 domain configs on `calloc_overflow.c`, and `plugins/eva/tests/value/automalloc.i` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value/automalloc.i`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
