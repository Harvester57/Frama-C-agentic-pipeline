# [eva] gauges: do not skip range check for pointers under -warn-unsigned-overflow

- Source branch: `fix/eva-gauges-absolute-pointer-wrap` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/128-eva-gauges-absolute-pointer-wrap.patch`](../patches/128-eva-gauges-absolute-pointer-wrap.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/gauges/gauges_domain.ml`, `fits_in_type` matched `TSInt` and `TSPtr`
together when checking `Kernel.UnsignedOverflow`. Because pointer types have an unsigned
`integer_range`, enabling `-warn-unsigned-overflow` skipped the `Base.null` range check for
pointer arithmetic even though Eva raises no unsigned-overflow alarm on pointer operations and
wraps absolute addresses modulo 2^bits in the cvalue domain. Stepping an absolute pointer below
address 0 then produced a negative gauge whose intersection with the wrapped cvalue was empty,
marking reachable code after the loop dead (`NON TERMINATING FUNCTION`) with zero alarms.

## Change

- In `plugins/eva/src/domains/gauges/gauges_domain.ml`, restrict the `SignedOverflow` /
  `UnsignedOverflow` shortcut in `fits_in_type` to `TSInt`, keeping the `Base.null` range check
  active for `TSPtr`.
- Add regression test `plugins/eva/tests/value/gauges_absolute_pointer_wrap.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta
  (`NON TERMINATING FUNCTION` with 0 alarms, exit 1); passes after installing the patch
  (`__retres ∈ {0; 1}`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/gauges_absolute_pointer_wrap.c` fails on
  unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/gauges.c`
  and `-c gauges plugins/eva/tests/value/gauges.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
