# [kernel] fix division-by-zero crash in Logic_utils.constFoldBinOpToInt

- Source branch: `fix/kernel-logic-constfold-div-zero` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/84-kernel-logic-constfold-div-zero.patch`](../patches/84-kernel-logic-constfold-div-zero.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/ast_queries/logic_utils.ml`, `constFoldBinOpToInt` guarded `Div` with:

```ocaml
| Div ->
  if Z.(equal zero i2) && Z.(is_zero (erem i1 i2)) then None
  else Some (Z.ediv i1 i2)
```

Whenever `i2` is 0 (for instance in an ACSL `loop unroll 1 / 0;` or `loop unfold 0 / 0;` annotation), the conjunction immediately evaluates `Z.erem i1 i2` with a zero divisor and crashes Frama-C with an uncaught `Division_by_zero` exception (exit 125).

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* unroll_div_zero.i */
void main(void) {
  int s = 0;
  /*@ loop unroll 1 / 0; */
  for (int i = 0; i < 3; i++) {
    s += i;
  }
  /*@ loop unfold 0 / 0; */
  for (int j = 0; j < 2; j++) {
    s += j;
  }
}
```

```sh
frama-c -eva unroll_div_zero.i
frama-c -ulevel-force -print unroll_div_zero.i
```

- **Before:** both commands crash with exit 125 (`Unexpected error (Division_by_zero)` raised from `Z.erem` in `Logic_utils.constFoldBinOpToInt`).
- **Expected / after:** `constFoldBinOpToInt` returns None for zero divisors, emitting clean warnings and exiting 0 without crashing.

## Change

- In `src/kernel/services/ast_queries/logic_utils.ml` (`constFoldBinOpToInt`): simplify the division zero-divisor check to return None whenever `i2` is 0, matching the modulo branch on the next line and preserving behavior for all non-zero divisors.
- Added regression test `tests/misc/unroll_div_zero.i` (plus 4 oracles covering `-eva` and `-ulevel-force -print`). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/misc/unroll_div_zero.i` passes cleanly.
- **New test on unpatched master:** crashes with exit 125; passes with the patch.
- **ptests suites:** `tests/misc` passes with zero diffs on existing oracles.
- **Standalone reproducer (2 cases):** flips from 2 of 2 crashing with exit 125 to 2 of 2 exiting 0 with clean warnings.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (6 files).
- **Not run:** suites outside `tests/misc`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
