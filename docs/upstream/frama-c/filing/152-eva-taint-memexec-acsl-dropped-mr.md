# [eva] taint: preserve ACSL-tainted bases across MemExec cache

- Source branch: `fix/eva-taint-memexec-acsl-dropped` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/152-eva-taint-memexec-acsl-dropped.patch`](../patches/152-eva-taint-memexec-acsl-dropped.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Mem_exec.store_computed_call` calls `Domain.filter all_output_bases` using Inout's C output and
input bases. Because Inout does not track Eva's ACSL taint extensions (`/*@ taint g; */`),
`Taint_domain.filter` stripped newly tainted globals outside C outputs from cached call results,
causing subsequent MemExec cache hits to lose that taint.

## Change

- Track bases tainted by ACSL annotations during the current call in `LatticeMultiTaint` without
  changing the printed output of `pretty`.
- Record target bases in `TaintLogic.interpret_taint_extension` and positive taint-predicate
  reductions in `TaintLogic.reduce_by_taint_predicate`.
- Reset the tracked set on `TransferMultiTaint.start_call` so MemExec input-key filtering stays
  unchanged, join caller and callee sets (reverting recursive copy bases) on `finalize_call` so
  nested cached calls preserve inner ACSL taints, prune leaving bases in `Domain.remove_bases`,
  and retain those bases in `Domain.filter`.
- Add regression test `plugins/eva/tests/value/taint_memexec_acsl.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`c1` unknown,
  `c2` falsely valid, exit 1); passes after installing the patch (both `c1` and `c2` unknown,
  exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/taint_memexec_acsl.c` fails on unpatched
  `master` and passes with the patch; full `plugins/eva/tests/value` and
  `plugins/eva/tests/secure_flow` suites pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
