# [eva] builtins_malloc: preserve existing contents in imprecise realloc

- Source branch: `fix/eva-builtins-realloc-imprecise-loses-data` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/160-eva-builtins-realloc-imprecise-loses-data.patch`](../patches/160-eva-builtins-realloc-imprecise-loses-data.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, `realloc_imprecise_weakest` ignored its `bases` and `size` arguments and only joined `UNINITIALIZED` into the weakest malloc base before `realloc_builtin_aux` freed the old bases. When reallocating a block from another base (for example, a strong `malloc` base reallocated under `//@ eva_allocate imprecise;`), all previously stored bytes were lost, causing post-`realloc` reads to collapse to `UNINITIALIZED` and dead code.

## Change

- In `realloc_imprecise_weakest`, copy each base in `bases` (other than `new_base`, whose existing contents are already preserved by `add_uninitialized`) into `new_base` using `realloc_copy_one` up to `size_max`.
- Add regression test `plugins/eva/tests/builtins/realloc_imprecise_copy.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`res` stays 0, `reached` stays 0, 14/17 statements reached, exit 1); passes after installing the patch (`res ∈ {0; 42}`, `reached ∈ {0; 1}`, 17/17 statements reached, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/realloc_imprecise_copy.c` fails on unpatched `master` and passes with the patch; `realloc_imprecise.c`, `./dev/test.sh -p plugins/eva/tests/builtins`, all 7 domain configs on `realloc_imprecise_copy.c`, and `plugins/eva/tests/value/automalloc.i` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value/automalloc.i`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
