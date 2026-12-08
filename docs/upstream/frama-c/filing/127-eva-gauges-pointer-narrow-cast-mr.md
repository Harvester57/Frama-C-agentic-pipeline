# [eva] gauges: reject pointer casts to narrower integer types in fits_in_type

- Source branch: `fix/eva-gauges-pointer-narrow-cast` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/127-eva-gauges-pointer-narrow-cast.patch`](../patches/127-eva-gauges-pointer-narrow-cast.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/gauges/gauges_domain.ml`, `fits_in_type` returned any non-null pointer
gauge unchanged regardless of the destination type. Casting a tracked pointer to an integer type
narrower than a pointer (such as `unsigned char`) therefore kept the full pointer gauge on the
narrow variable. A subsequent widening conversion yielded the original pointer address again,
causing Eva with `-eva-domains gauges` to prove a false check valid and mark the reachable `else`
branch dead with zero alarms on valid ISO C99 code.

## Change

- In `plugins/eva/src/domains/gauges/gauges_domain.ml`, check `ir.i_bits >= (pointer_range ()).i_bits`
  in the non-null base branch of `fits_in_type`, raising `Untranslatable` when the destination type
  is narrower than a pointer.
- Add regression test `plugins/eva/tests/value/gauges_pointer_narrow_cast.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (proves the
  false check valid and marks the `else` branch dead with 0 alarms, exit 1); passes after
  installing the patch (check unknown, `__retres ∈ {0; 1}`, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/gauges_pointer_narrow_cast.c` fails on
  unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/value/gauges.c`
  and `-c gauges plugins/eva/tests/value/gauges.c` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
