# [eva] taint: include assume_stmts and tainted_call in is_included

- Source branch: `fix/eva-taint-is-included-assume-stmts` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/147-eva-taint-is-included-assume-stmts.patch`](../patches/147-eva-taint-is-included-assume-stmts.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/taint_domain.ml`, `LatticeSingleTaint.is_included` compared only `locs_data` and `locs_control`, ignoring `assume_stmts` and `tainted_call`. Loop fixpoint stabilization could therefore terminate prematurely when a subsequent iteration entered a tainted control scope while memory zones had already stabilized, dropping control taint on assignments after a tainted `break` and proving `!\tainted(...)` valid.

## Change

- In `LatticeSingleTaint.is_included`, also check `Stmt.Set.subset t1.assume_stmts t2.assume_stmts` and `(not t1.tainted_call || t2.tainted_call)` so inclusion matches the pointwise lattice order.
- Add regression test `plugins/eva/tests/value/taint_is_included.c` and its oracle.
- Update `plugins/eva/tests/secure_flow/oracle/loop3.0.res.oracle` and `oracle_gauges/loop3.0.res.oracle`, where loop inclusion now continues propagating `assume_stmts` under `-eva-slevel 5`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (check proved valid, exit 1); passes after installing the patch (check reported unknown, exit 0).
- **ptests:** `./dev/test.sh plugins/eva/tests/value/taint_is_included.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh plugins/eva/tests/value` and `./dev/test.sh plugins/eva/tests/secure_flow` (plus `-a` on `secure_flow/loop3.c`, `value/taint.c`, and `value/multi_taint.c`) pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
