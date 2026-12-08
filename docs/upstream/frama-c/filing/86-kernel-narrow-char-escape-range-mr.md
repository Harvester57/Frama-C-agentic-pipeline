# [kernel] reject out-of-range escapes in narrow character constants

- Source branch: `fix/kernel-narrow-char-escape-range` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/86-kernel-narrow-char-escape-range.patch`](../patches/86-kernel-narrow-char-escape-range.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/internals/parsing/cparser.mly`, `string_constant` validates that every element of a narrow string literal lies in 0..255 via `int64_to_char`, rejecting out-of-range octal and hexadecimal escapes with a parse error. The `CST_CHAR` rule skipped that check, so narrow character constants with out-of-range escapes (`'\777'`, `'\x1ff'`, `'a\x100'`) were silently accepted as 511 or 25088 in violation of ISO C11 6.4.4.4p9.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* char_oob.c */
int bad_oct = '\777';
int bad_hex = '\x1ff';
int bad_multi = 'a\x100';
```

```sh
frama-c -no-autoload-plugins -print char_oob.c
```

- **Before:** silently exits 0 and prints `bad_oct = 511`, `bad_hex = 511`, and `bad_multi = 25088` with zero diagnostics.
- **Expected / after:** rejects out-of-range escapes in narrow character constants with exit 1 (`User Error: integral literal 0x... too big`), matching narrow string literals, while keeping valid narrow escapes and wide character constants (`L'\777'`, `L'\x1ff'`) accepted.

## Change

- In `src/kernel/internals/parsing/cparser.mly` (`CST_CHAR` production): validate every element with `int64_to_char ~loc`, leaving `CST_WCHAR` untouched.
- Added regression test `tests/syntax/char_escape_range.c` (plus 8 oracles covering valid narrow/wide constants and the 3 rejected out-of-range cases). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/syntax/char_escape_range.c` passes cleanly.
- **New test on unpatched master:** fails (invalid cases exit 0 instead of 1); passes with the patch.
- **ptests suites:** `tests/syntax` passes with zero diffs on existing oracles.
- **Standalone reproducer (4 cases):** flips from 3 of 4 failing to 4 of 4 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (10 files).
- **Not run:** suites outside `tests/syntax`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
