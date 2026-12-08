# [kernel] avoid double rounding when parsing hexadecimal float constants

- Source branch: `fix/kernel-hex-float-double-rounding` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/80-kernel-hex-float-double-rounding.patch`](../patches/80-kernel-hex-float-double-rounding.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Typed_float.parse_hexadecimal` (`src/lib/floating_point/typed_float.ml`) parsed hexadecimal floating-point literals by calling `float_of_string_opt` (rounding to double first) and then narrowing to the target format. For single-precision literals with more than 53 significand bits (such as 0x1.0000010000000001p0f, 0x1.0000000000000001p-150f, or 0x1.fffffeffffffffffffp127f), this caused double rounding in violation of ISO C11 6.4.4.2p3 and IEC 60559, producing the wrong float constant in the AST.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* hex_double_round.c */
void main(void) {
  float f_up = 0x1.0000010000000001p0f;
  float f_neg = -0x1.0000010000000001p0f;
  float f_sub = 0x1.0000000000000001p-150f;
  float f_tie_even = 0x1.000001p0f;
  float f_tie_odd = 0x1.000003p0f;
  /*@ check f_up == 0x1.000002p0f; */
  /*@ check f_neg == -0x1.000002p0f; */
  /*@ check f_sub == 0x1p-149f; */
  /*@ check f_tie_even == 0x1.000000p0f; */
  /*@ check f_tie_odd == 0x1.000004p0f; */
}
```

```sh
frama-c -eva hex_double_round.c
```

- **Before:** Eva computes f_up as 1.0, f_neg as -1.0, and f_sub as 0, marking 3 of the 5 checks invalid.
- **Expected / after:** single IEEE 754 rounding matches gcc (0x1.000002p0f, -0x1.000002p0f, 0x1p-149f), and Eva proves all 5 checks valid.

## Change

- Replaced `parse_hexadecimal` in `src/lib/floating_point/typed_float.ml` with exact arbitrary-precision `normalize_hexadecimal` parsing via Zarith, computing lower, nearest, and upper bounds directly in the target format in one rounding step (handling normals, subnormals, ties-to-even, overflow, underflow, signed literals, and zero).
- Added regression test `tests/misc/hex_float_rounding.c` (plus 2 oracles). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), refreshed and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/misc/hex_float_rounding.c` passes cleanly (oracle refreshed for commit e2fd4d38).
- **New test on unpatched master:** fails; passes with the patch (12/12 assertions valid).
- **ptests suites:** `tests/misc` passes with zero diffs on existing oracles.
- **Standalone reproducer (5 checks):** flips from 2 valid / 3 invalid to 5 valid / 0 invalid.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passed on 189053d4a2 (4 files; only oracle lines changed on refresh).
- **Not run:** suites outside `tests/misc`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
