# [kernel] fix Int_interval.c_rem returning Bottom when max divisor is zero

- Source branch: `fix/kernel-ival-c-rem-max-zero` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/98-kernel-ival-c-rem-max-zero.patch`](../patches/98-kernel-ival-c-rem-max-zero.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Int_interval.c_rem` (`src/kernel/services/abstract_interp/int_interval.ml:637-660`), exposed via
`Int_val.c_rem` and `Ival.c_rem`, checked only whether the divisor's upper bound was zero before
returning bottom. Whenever a bounded interval divisor had a negative lower bound and an upper bound
of zero (such as `[-10..0]` or `[-1000000..0]`), `Int_interval.c_rem` and `Ival.c_rem` unsoundly
returned bottom instead of accounting for all negative divisors.

In E-ACSL, this caused a soundness bug on division-by-zero-free quantifiers such as
`-1000000 <= y < 0`: the extended loop bound `[-1000000..0]` caused `Ival.c_rem` to return bottom,
which `Interval_utils.ikind_of_ival` mapped to 32-bit `int`, eliding 64-bit/GMP promotion and
silently passing a mathematically false assertion via 32-bit wraparound.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
int main(void) {
  int x = 1000000000;
  /*@ assert \exists integer y; -1000000 <= y < 0 && (x % y) * 3000000 < 0; */
  return 0;
}
```

```sh
e-acsl-gcc -q -c -o gen.c -O bin repro.c && ./bin.e-acsl
e-acsl-gcc -q -c -F -e-acsl-gmp-only -o gen_gmp.c -O bin_gmp repro.c && ./bin_gmp.e-acsl
```

- **Before:** default `e-acsl-gcc` emits wrapping 32-bit multiplication and exits 0 (silently passing a false assertion because `1000000000 % (-999999) * 3000000` wraps negative), while `-e-acsl-gmp-only` aborts (exit 134).
- **Expected / after:** default `e-acsl-gcc` promotes to 64-bit `long` and aborts with `Assertion failed` (exit 134), matching `-e-acsl-gmp-only`.

## Change

- In `src/kernel/services/abstract_interp/int_interval.ml`, check that both `min2` and `max2` are
  zero before returning bottom in `c_rem`. The existing remainder bound computation already handles
  negative divisor endpoints via `max(|min2|, |max2|)`.
- Add regression test `tests/misc/ival_c_rem.i`, `tests/misc/ival_c_rem.ml`, and
  `tests/misc/oracle/ival_c_rem.0.res.oracle` covering `Ival.c_rem` and `Int_interval.c_rem` on
  non-positive, zero, positive, straddling, and unbounded intervals, plus exhaustive small-domain
  soundness checks. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), verified on upstream `master` at `28dbd8c23b` (originally drafted on `382121def1`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p tests/misc` passes cleanly with zero diffs on existing oracles. Stacks cleanly via `git am --3way` with the sibling `int_interval.ml` fix (`fix/kernel-ival-complement-under-clamp`).

- **Standalone E-ACSL reproducer (`-1000000 <= y < 0 && (x % y) * 3000000 < 0`):**
  - Before (`master` `382121def1` and 34.0~beta): default `e-acsl-gcc` emits wrapping 32-bit
    arithmetic and exits 0 (silently passing the false assertion), whereas `-e-acsl-gmp-only` aborts
    with exit 134 (`RESULT: bug present`, exit 1).
  - After (installed patched `master`): default `e-acsl-gcc` promotes the product to 64-bit `long`
    and aborts with `Assertion failed` (exit 134), matching `-e-acsl-gmp-only` (`RESULT: fixed`,
    exit 0).
- **New test on unpatched `master`:** `tests/misc/ival_c_rem.i` fails (all 9 targeted non-positive
  divisor cases return bottom; 749/11449 unsound for `Int_interval.c_rem`, 42/484 unsound for
  `Ival.c_rem`); passes with the patch (0/11449 and 0/484 unsound).
- **ptests, default configuration:** `./dev/test.sh -p tests/misc -- -j 2`,
  `./dev/test.sh -p plugins/e-acsl/tests -- -j 2`, and
  `./dev/test.sh -p plugins/eva/tests/value/modulo.i` pass with zero diffs on any existing oracle.
- **Not run:** `./dev/check-files.sh -p HEAD~1` could not run in this container image because
  `ocp-indent` and `headache` are not installed; touched OCaml files were checked manually for
  UTF-8, LF endings, header preservation, and `ocp-indent` normal style. Test suites outside
  `tests/misc`, `plugins/e-acsl/tests`, and `plugins/eva/tests/value/modulo.i` were not run.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
