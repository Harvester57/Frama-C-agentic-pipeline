# [eva] builtins_malloc: avoid strong free on weak VLA bases

- Source branch: `fix/eva-builtins-vla-free-weak-base` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/159-eva-builtins-vla-free-weak-base.patch`](../patches/159-eva-builtins-vla-free-weak-base.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, `frama_c_vla_free` ignored the cardinality returned by `resolve_bases_to_free` and unconditionally passed a strong free flag to `free_aux`. When VLAs share a weak base (such as under `-eva-alloc-builtin imprecise`), freeing a callee's VLA strongly invalidated live caller VLAs sharing that base, producing false invalid dangling-pointer alarms and marking reachable post-call code dead.

## Change

- In `frama_c_vla_free`, determine the `strong` flag from `card_to_remove <= 1`, matching `frama_c_free`, and update the function comment accordingly.
- Add regression test `plugins/eva/tests/builtins/vla_imprecise.c` and its default, `equality`, and `symblocs` oracles.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (invalid `dangling_pointer` alarm, `NON TERMINATING FUNCTION`, 21/24 statements reached, exit 1); passes after installing the patch (`outer_val ∈ {84; 141; 198}`, `__retres` equal to 0, 24/24 statements reached, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/vla_imprecise.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins`, all 7 domain configs (`apron`, `bitwise`, `equality`, `gauges`, `multidim`, `octagon`, `symblocs`) on `vla_imprecise.c`, and `plugins/eva/tests/value/automalloc.i` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value/automalloc.i`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
