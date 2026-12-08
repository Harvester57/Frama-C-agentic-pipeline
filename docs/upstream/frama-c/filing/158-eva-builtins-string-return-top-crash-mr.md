# [eva] builtins: handle Error_Top in Builtins_string.return_top

- Source branch: `fix/eva-builtins-string-return-top-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/158-eva-builtins-string-return-top-crash.patch`](../patches/158-eva-builtins-string-return-top-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_string.ml`, `do_search` catches `Abstract_interp.Error_Top` and `Cvalue.V.Not_based_on_null` by calling `return_top ~length str`. When `length` is false, `return_top` calls `Cvalue.V.fold_bases` on `str`, which re-raises an uncaught `Abstract_interp.Error_Top` whenever `str` is `Cvalue.V.top` (`Base.SetLattice.Top`).

## Change

- In `plugins/eva/src/domains/cvalue/builtins_string.ml`, wrap `Cvalue.V.fold_bases` in `return_top` with `try ... with Abstract_interp.Error_Top -> Cvalue.V.top` (and use `Cvalue.V.singleton_zero` for the initial accumulator).
- Add regression test `plugins/eva/tests/builtins/string_return_top.i` (`string_return_top.ml` and its oracle) exercising `frama_c_strchr_wrapper`, `frama_c_wcschr_wrapper`, `frama_c_strlen_wrapper`, and `frama_c_memchr_off_wrapper` on `Cvalue.V.top`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`strchr_v_top` and `wcschr_v_top` raise `Abstract_interp.Error_Top`, exit 1); passes after installing the patch (all 4 cases return sound top values with `alarm=true`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/string_return_top.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins` and `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles (with the companion `builtins_memory.ml` and `builtins_string.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
