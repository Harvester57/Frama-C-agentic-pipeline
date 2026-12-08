# [eva] offsm: fall back to kill on Top location size in store

- Source branch: `fix/eva-offsm-domain-store-top-size-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/146-eva-offsm-domain-store-top-size-crash.patch`](../patches/146-eva-offsm-domain-store-top-size-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/offsm_domain.ml`, `Offsm_domain.D.store` calls `kill loc state` for `Top` values and single-interval offsetmaps, but executes `assert false` at line 117 when storing a multi-slice `O o` at a location whose size is `Top`.

## Change

- In `plugins/eva/src/domains/offsm_domain.ml`, match `(v, loc.Locations.size)` in `D.store` and fall back to `kill loc state` whenever `loc.Locations.size` is `Top`.
- Add regression test `plugins/eva/tests/value/offsm_domain_store_top_size.i`, its module `offsm_domain_store_top_size.ml`, and its oracle verifying that `assign` with a multi-slice offsetmap at a `Top`-size location (or `Main_locations.PLoc.top`) does not crash and soundly kills prior bindings in the state.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (2 of 4 checks fail, exit 1); passes after installing the patch (4 of 4 checks pass, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/offsm_domain_store_top_size.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value` (default config) and `./dev/test.sh -p -c bitwise` on `bitwise.i` and `bitwise_reduction.i` pass with zero diffs on existing oracles (with the companion `offsm_value.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
