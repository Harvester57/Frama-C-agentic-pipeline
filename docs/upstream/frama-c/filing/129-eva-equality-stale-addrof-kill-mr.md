# [eva] equality: track and rewrite lvalues inside AddrOf and StartOf

- Source branch: `fix/eva-equality-stale-addrof-kill` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/129-eva-equality-stale-addrof-kill.patch`](../patches/129-eva-equality-stale-addrof-kill.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/hcexprs.ml`, `syntactic_lvalues` recorded `AddrOf` and `StartOf`
lvalues only in the address-dependency set without traversing `Mem` host expressions or `Index`
offset expressions. Because `Equality.Set.remove` only invalidates address dependencies on
`Deleted` kills, modifying an array index or base pointer left equalities involving `&a[i]`,
`&ptr->y`, or `StartOf m[i]` stale. Eva with `-eva-domains equality` could therefore prove valid
checks invalid or derive bottom without alarms on clean ISO C99 code.

## Change

- In `plugins/eva/src/domains/hcexprs.ml`, recurse into `Mem` hosts and `Index` offsets in
  `syntactic_lvalues` so lvalues read to compute an address are tracked in `lvalues.read`, while
  keeping simple `&x` addresses tracked only in `lvalues.addr`.
- In `Hcexprs.E.replace`, rewrite subexpressions inside `AddrOf` and `StartOf` via
  `default.rewrite_exp` unless the lvalue itself is being deleted.
- Add regression test `plugins/eva/tests/value/equality_addrof_kill.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (2 valid checks
  proved invalid and `test_addr_field` marked non-terminating with 0 alarms, exit 1); passes after
  installing the patch (1 valid, 2 unknown, 0 invalid, 100% statement coverage, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/equality_addrof_kill.c` fails on unpatched
  `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/equality.c` and
  `-c equality plugins/eva/tests/value/equality.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
