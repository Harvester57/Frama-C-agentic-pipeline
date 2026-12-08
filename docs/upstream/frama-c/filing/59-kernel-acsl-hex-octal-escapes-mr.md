# [kernel] decode ACSL hex/octal character and string escapes without byte splitting or Char.chr crash

- Source branch: `fix/kernel-acsl-hex-octal-escapes` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/59-kernel-acsl-hex-octal-escapes.patch`](../patches/59-kernel-acsl-hex-octal-escapes.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/internals/parsing/logic_lexer.mll`, `Logic_lexer.chr` decoded escapes for ACSL character constants, wide character constants, and narrow strings into an 8-bit `Buffer`. This caused three related defects:

- Hexadecimal escapes were split into byte pairs (`'\x041'` became 1025 instead of 65, `L'\x20AC'` became 137438953644 instead of 8364, and `"\x041"` became two bytes).
- Octal escapes above `\377` passed values up to 511 directly to `Char.chr`, crashing Frama-C with `Invalid_argument("Char.chr")` on valid ISO C `L'\777'` as well as invalid narrow literals.
- `Logic_typing.parseInt` in `logic_typing.ml` did not truncate wide character constants to `Machine.wchar_kind ()`, so `L'ab'` evaluated to 416611827810 instead of 98.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* acsl_hex_oct.c */
#include <stddef.h>
#include <string.h>
int main(void) {
  char c = '\x041';
  wchar_t w = L'\x20AC';
  wchar_t w2 = L'ab';
  //@ check c_hex: '\x041' == 'A' && c == '\x041';
  //@ check w_hex: L'\x20AC' == 0x20AC && w == L'\x20AC';
  //@ check w_multi: w2 == L'ab';
  //@ check s_hex: strlen("\x041") == 1;
  return 0;
}
```

```c
/* acsl_oct_wchar.c */
#include <stddef.h>
int main(void) {
  wchar_t w = L'\777';
  //@ check o1: w == L'\777';
  return 0;
}
```

```sh
frama-c -eva acsl_hex_oct.c
frama-c acsl_oct_wchar.c
```

- **Before:** Eva marks all 4 checks in acsl_hex_oct.c invalid (`-print` shows 1025, 137438953644, 416611827810, and `"\004\001"`). acsl_oct_wchar.c crashes with exit 4 (`Unknown error (Invalid_argument("Char.chr"))`), and narrow `"\777"` crashes with exit 125.
- **Expected / after:** all 4 checks in acsl_hex_oct.c and o1 in acsl_oct_wchar.c are valid in Eva, and out-of-range narrow escapes report clean annotation errors (exit 1).

## Change

- In `src/kernel/internals/parsing/logic_lexer.{mli,mll}`: keep raw character and wide-character literal text in `INT_CONSTANT`. Decode full hex and octal escapes in `chr` (raising a lex error above 255), and add `chr_codes` to match `clexer.mll`.
- In `src/kernel/services/ast_queries/logic_typing.ml`: decode character and wide-character literals in `parseInt` via `Logic_lexer.chr_codes` with narrow range checking and wide truncation, reporting lexer errors via `C.error`.
- Added regression tests `tests/spec/char_hex_oct_escapes.c` (2 oracles) and `tests/spec/char_hex_oct_escapes_err.c` (3 oracles). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/spec/char_hex_oct_escapes.c tests/spec/char_hex_oct_escapes_err.c` passes cleanly.
- **New tests on unpatched master:** both tests fail; both pass with the patch.
- **ptests suites:** the spec, syntax, and cil test suites pass with zero diffs on existing oracles.
- **Standalone reproducer (4 checks):** flips from 4 of 4 failing to passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (10 files).
- **Not run:** suites outside spec, syntax, and cil.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
