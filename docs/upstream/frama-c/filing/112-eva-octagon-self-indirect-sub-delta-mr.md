# [eva] octagon: remove self-indirect lvalues before sub_delta in assign_variable

- Source branch: `fix/eva-octagon-self-indirect-sub-delta` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/112-eva-octagon-self-indirect-sub-delta.patch`](../patches/112-eva-octagon-self-indirect-sub-delta.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/octagons.ml`, `Domain.assign_variable` ran `State.sub_delta` and
`assign_interval` before testing whether `lvalue_deps.data` intersects `lvalue_deps.indirect`.
When an assignment modifies the index or pointer addressing the assigned lvalue itself (such as
`a[a[0]] = a[a[0]] + 1`), the post-assignment lvalue denotes a different memory cell from the
pre-assignment lvalue. Shifting existing octagonal relations by the written delta is unsound and
caused Eva with `-eva-domains octagon` to prove false assertions Valid with zero alarms on valid
ISO C99 code.

## Change

- In `plugins/eva/src/domains/octagons.ml`, guard `State.sub_delta` and `assign_interval` in
  `Domain.assign_variable` behind the existing self-indirect check, returning
  `State.remove state variable` whenever the written data zone overlaps its indirect dependencies.
- Add regression test `plugins/eva/tests/value/octagon_self_indirect.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (proves the
  false assertion Valid with 0 alarms, exit 1); passes after installing the patch (assertion
  unknown, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/octagon_self_indirect.c` and all existing
  octagon tests (`octagons.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`,
  `octagons-pointers.c`) pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
