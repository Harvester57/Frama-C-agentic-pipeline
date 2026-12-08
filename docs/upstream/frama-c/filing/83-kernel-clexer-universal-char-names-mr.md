# [kernel] support universal character names in C character and string literals

- Source branch: `fix/kernel-clexer-universal-char-names` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/83-kernel-clexer-universal-char-names.patch`](../patches/83-kernel-clexer-universal-char-names.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

Frama-C's C lexer (`src/kernel/internals/parsing/clexer.mll`) did not recognize ISO C99/C11 universal character names (`\uXXXX` and `\UXXXXXXXX`, ISO C11 6.4.3) inside C character and string literals. Valid literals such as `L"\u20AC"` or `"\u20AC"` were rejected with a user error (`Unrecognized escape sequence: \u`), even though the ACSL lexer already accepts universal character names.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* ucn.c */
#include <stddef.h>

const wchar_t *ws1 = L"\u20AC";
const wchar_t *ws2 = L"\U0001F600";
wchar_t wc = L'\u20AC';
const char *s = "\u20AC";

void main(void) {
  /*@ check ws1[0] == 0x20AC && ws1[1] == 0; */
  /*@ check ws2[0] == 0x1F600 && ws2[1] == 0; */
  /*@ check wc == 0x20AC; */
  /*@ check (unsigned char)s[0] == 0xE2 && (unsigned char)s[1] == 0x82 && (unsigned char)s[2] == 0xAC && s[3] == 0; */
}
```

```sh
frama-c -eva ucn.c
```

- **Before:** aborts on line 4 with exit 1 (`User Error: Unrecognized escape sequence: \u`).
- **Expected / after:** decodes wide UCNs to Unicode scalar values and narrow UCNs to UTF-8 bytes (matching `gcc -std=c11`), proves all 4 Eva checks valid, and rejects invalid UCNs (surrogates, out-of-range, disallowed low code points, and incomplete sequences).

## Change

- In `src/kernel/internals/parsing/clexer.mll`: add 4-digit, 8-digit, and malformed UCN regexps with `scan_ucn ~wide`, enforcing ISO C11 6.4.3p2 code-point constraints and threading wide-literal status through string and character lexing (UTF-8 encoding narrow literals via `Buffer.add_utf_8_uchar`). UCNs in C identifiers are out of scope.
- Added regression test `tests/syntax/ucn_literals.c` (plus 10 oracles covering valid wide/narrow UCNs and 4 invalid UCN classes). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/syntax/ucn_literals.c` passes cleanly.
- **New test on unpatched master:** fails with `Unrecognized escape sequence`; passes with the patch (5/5 Eva assertions valid and all invalid cases rejected).
- **ptests suites:** `tests/syntax` passes with zero diffs on existing oracles.
- **Standalone reproducer (4 cases):** flips from 4 of 4 failing to 4 of 4 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (12 files).
- **Not run:** suites outside `tests/syntax`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
