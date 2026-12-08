# [eva] builtins: join NULL instead of overwriting Base.null in return_pointer

- Source branch: `fix/eva-builtins-string-return-pointer-null` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/157-eva-builtins-string-return-pointer-null.patch`](../patches/157-eva-builtins-string-return-pointer-null.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_string.ml`, `return_pointer` added the NULL pointer using `Cvalue.V.add Base.null Ival.zero cvalue`. Because `add` replaces the existing binding for a base rather than joining with it, whenever `-absolute-valid-range` allowed valid objects on `Base.null`, `strchr`, `memchr`, `wcschr`, and `wmemchr` discarded every matched absolute address and unsoundly returned `{0}`.

## Change

- In `plugins/eva/src/domains/cvalue/builtins_string.ml`, replace `Cvalue.V.add Base.null Ival.zero cvalue` with `Cvalue.V.join Cvalue.V.singleton_zero cvalue` in `return_pointer`.
- Add regression test `plugins/eva/tests/builtins/string_null_base.c` and its oracle covering `strchr`, `memchr`, `wcschr`, and `wmemchr` under `-absolute-valid-range`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`res_strchr`, `res_memchr`, `res_wcschr`, `res_wmemchr`, and `__retres` all collapse to `{0}` with 0 alarms, exit 1); passes after installing the patch (`{0; 256}` for `char *` searches, `{0; 512}` for `wchar_t *` searches, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/string_null_base.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins` and `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles (with the companion `builtins_memory.ml` and `builtins_string.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
