# [eva] octagon: respect pointer element size in PlusPI/MinusPI and MinusPP

- Source branch: `fix/eva-octagon-minuspp-unscaled` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/113-eva-octagon-minuspp-unscaled.patch`](../patches/113-eva-octagon-minuspp-unscaled.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/octagons.ml`, pointer variables are tracked in bytes, but two paths in
`Rewriting` omitted the pointed element size:

1. `Rewriting.rewrite` (`right_linearized`, lines 375 to 382) did not check whether `typ` is a
   pointer type with element size different from 1 byte, turning `(int *)0 + i` into the unsound
   octagon `p - i == 0` instead of `p == 4 * i`.
2. `Rewriting.make_octagons` (lines 446 to 449) grouped `MinusPP` with `MinusA` and passed the
   element-count interval directly without scaling by `bytesSizeOf (direct_pointed e1.typ)`.

Under `frama-c -eva -eva-domains octagon` with zero alarms, Eva marked a reachable branch dead and
proved a false assertion Valid.

## Change

- In `Rewriting.rewrite`, skip `right_linearized` for pointer arithmetic whenever the pointed
  element size is not 1 byte (or cannot be computed).
- In `Rewriting.make_octagons`, handle `MinusPP` in its own branch by scaling `ival` by the
  pointed type's byte size before building octagonal constraints.
- Add regression test `plugins/eva/tests/value/octagon_minuspp_scale.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (marks
  `reached = 1` dead and proves `reached == 0` Valid with 0 alarms, exit 1); passes after
  installing the patch (`reached ∈ {0; 1}`, assertion unknown, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/octagon_minuspp_scale.c` and all existing
  octagon tests (`octagons.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`,
  `octagons-pointers.c`) pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
