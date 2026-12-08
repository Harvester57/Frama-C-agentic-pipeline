# [eva] multidim: preserve bound referers across copy, scope, and memexec

- Source branch: `fix/eva-multidim-stale-referers` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/134-eva-multidim-stale-referers.patch`](../patches/134-eva-multidim-stale-referers.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/multidim/cell_memory.ml`, three operations left symbolic array bounds
out of sync with the referer table:

- Copying a structure (`replace`) copied symbolic bounds from the source into the destination
  without registering the destination base as a referer of the bound variables.
- Restricting tracking via `eva_domain_scope` (`set_tracking`) dropped the map entries and referer
  sets of bound variables already referenced by tracked arrays.
- Memexec caching (`relate` returning empty and `overwrite` replacing bases without invalidating
  referers) replayed cached calls that modified a bound variable without updating or invalidating
  caller array bounds depending on it.

In all three cases, subsequent writes to the bound variable left stale symbolic bounds that
disagreed with cvalue, causing Eva with `-eva-domains multidim` to evaluate reachable array reads
to bottom without alarms on clean ISO C99 code.

## Change

- In `plugins/eva/src/domains/multidim/cell_memory.ml`:
  - Collect referees of source bases in `replace` and pass them as extra dependencies to `write'`
    so destination bases are registered as referers and tracked consistently.
  - Extend `set_tracking` to retain referees referenced by tracked bases and prune dropped bases
    from remaining referer sets.
  - Implement `Model.relate` (wired to `Make_Generic_Domain.relate`) to report both referers and
    referees of queried bases, and update `Model.overwrite` to invalidate stale bounds in kept
    referers when a bound variable is overwritten outside their set.
- Add regression test `plugins/eva/tests/value/multidim_stale_referers.c` and its oracle covering
  all three triggers.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (all three
  array reads evaluate to bottom without alarms, 0 of 3 checks reached, exit 1); passes after
  installing the patch (0 bottoms, all 3 checks proved valid, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/multidim_stale_referers.c` fails on
  unpatched `master` and passes with the patch (with memexec still reusing `inc`);
  `plugins/eva/tests/value/multidim.c` and `plugins/eva/tests/value/multidim-relations.c` pass in
  both default and `-c multidim` configurations with zero oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
