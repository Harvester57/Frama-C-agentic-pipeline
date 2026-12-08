# [e-acsl] read real constants with an exponent or in hexadecimal

- Source branch: `fix/eacsl-real-constants` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/43-eacsl-real-constant-notation.patch`](../patches/43-eacsl-real-constant-notation.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

When an ACSL real constant is not exactly representable as a double, E-ACSL passes its text to GMP as a fraction through `Gmp.Q.normalize_str` (`plugins/e-acsl/src/code_generator/gmp.ml`), which only converts plain decimal expansions. Two defects follow:

- With an exponent or in hexadecimal notation (such as 1e-9 or 0x1.00000000000000001p0), `decimal_to_fractional` raises `Not_a_decimal`. Because the handler in `normalize_str` has caught `Invalid_argument` since commit 11b9381ab0 (2019), the exception escapes and aborts Frama-C with an unexpected error.
- With a floating-point suffix (in practice a long double constant such as 0.1L), the text is passed unchanged to `__gmpq_set_str`, which rejects it and leaves the rational equal to 0 without any diagnostic. At run time, true assertions such as 0.1L > 0.05 abort and false assertions such as 0.1L == 0 pass silently.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* exp.c */
int main(void) {
  double x = 0.5;
  /*@ assert x - 0.5 <= 1e-9; */
  return 0;
}
```

```c
/* ld.c */
int main(void) {
  /*@ assert 0.1L == 0; */
  return 0;
}
```

```sh
frama-c -e-acsl exp.c -then-last -print
e-acsl-gcc -c ld.c -O ld && ./ld.e-acsl
```

- **Before:** exp.c aborts Frama-C with `Unexpected error (E_ACSL__Gmp.Q.Not_a_decimal("1e-9"))`. ld.c builds with no warning and exits 0 (passing `"0.1L"` to GMP), while 0.1L > 0.05 aborts at run time.
- **Expected / after:** exp.c translates 1e-9 to `"1/1000000000"` and holds at run time (while a false assertion like 1e-1 != 0.1 aborts). ld.c warns that suffixed non-double constants are not yet supported and ignores the annotation instead of silently producing 0.

## Change

- In `plugins/e-acsl/src/code_generator/gmp.ml` (and `gmp.mli`): inspect the suffix with `Floating_point.extract_suffix`. Keep the existing decimal conversion for plain decimals, fall back to Zarith's `Q.of_string` for unsuffixed exponent and hexadecimal notation, report suffixed non-double constants as not yet supported, and remove the unreachable suffix branches of `decimal_to_fractional`.
- Added regression test `plugins/e-acsl/tests/arith/real_constants.c` (plus 2 oracles) covering decimal exponents, hexadecimal notation, and long double constants. No existing oracle changes.

Note: unary minus on a rational (-1e-2) remains a separate not-yet-supported limitation, and very large exponents (1e2000) produce long fraction strings just as long decimal expansions already do.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on b80fcac74f):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/e-acsl/tests/arith/real_constants.c` passes cleanly.
- **New test on unpatched master:** fails in both default and dev configurations (unexpected error); passes in both with the patch.
- **ptests suites:** full `plugins/e-acsl` default suite and `plugins/e-acsl/tests/arith` in dev pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (5 files).
- **Not run:** suites outside E-ACSL (change is local to `Gmp.Q.normalize_str`).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
