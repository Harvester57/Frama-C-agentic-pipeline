# [eva] equality: preserve partition in Set.union and skip empty classes in Set.choose

- Source branch: `fix/eva-equality-set-union-choose` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/131-eva-equality-set-union-choose.patch`](../patches/131-eva-equality-set-union-choose.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/equality/equality.ml`, `Equality.Set.union` (via `transitive_closure`)
only bound a single key in `both` and only updated keys from the incoming equality in `join.add`,
leaving stale smaller classes in `missing_equalities` and corrupting the partition invariant. In
addition, `Equality.Set.choose` returned the equality at `min_binding map`, which can be
`Equality.empty` for a dependency-only lvalue (such as `a` in `b = a + 1`), causing
`Set.mem (Set.choose s) s` to raise `Not_found`.

## Change

- In `plugins/eva/src/domains/equality/equality.ml`, add `bind_all` in `transitive_closure` so
  both `both` and `join` bind every element of each merged equivalence class to that class.
- In `Equality.Set.choose`, iterate past empty equalities and raise `Not_found` if no non-empty
  class exists.
- Add regression test `plugins/eva/tests/value/equality_set_union_choose.i`, its module
  `equality_set_union_choose.ml`, and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (4 of 5 checks
  fail, exit 1); passes after installing the patch (5 of 5 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/equality_set_union_choose.i` fails on
  unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/equality.c`,
  `-c equality plugins/eva/tests/value/equality.c`, and `plugins/eva/tests/value/unit_tests.i`
  pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
