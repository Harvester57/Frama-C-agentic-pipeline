# [kernel] preserve escape boundaries when concatenating ACSL string literals

- Source branch: `fix/kernel-acsl-adjacent-string-concat` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/81-kernel-acsl-adjacent-string-concat.patch`](../patches/81-kernel-acsl-adjacent-string-concat.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/internals/parsing/logic_parser.mly`, the `string` rule concatenated adjacent ACSL string literals as raw escaped text before `Logic_typing` unescaped them. A trailing hexadecimal escape or 1-/2-digit octal escape in the first literal therefore absorbed leading digits from the next literal: `"\x4" "1"` became `"A"` instead of a two-byte string, and `"\01" "2"` became a newline, violating ISO C11 5.1.1.2p1 phase 6 and disagreeing with Frama-C's C parser.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* acsl_concat.c */
void main(void) {
  const char *a = "\x4" "1";
  const char *b = "\01" "2";
  /*@ check c1: ("\x4" "1")[0] == 4; */
  /*@ check c2: ("\01" "2")[0] == 1; */
  /*@ check c3: ("\\" "n")[0] == '\\'; */
  /*@ check c4: (L"\x4" "1")[0] == 4; */
  /*@ check c5: (L"\01" "2")[0] == 1; */
}
```

```sh
frama-c -no-autoload-plugins -print acsl_concat.c
```

- **Before:** C declarations print `"\0041"` and `"\0012"`, while the ACSL checks collapse the same narrow and wide literals into single-character strings (`"A"` and `"\n"`).
- **Expected / after:** adjacent ACSL string literals decode escapes within each token before concatenation, preserving the escape boundaries for both narrow and wide strings.

## Change

- Added `concat_string_literal` in `src/kernel/internals/parsing/logic_parser.mly` and called it when concatenating adjacent string tokens: when the prefix ends with a trailing hex escape (value <= 0xff) followed by a hex digit, or a 1-/2-digit octal escape followed by a digit, normalize the trailing escape to a 3-digit octal escape before concatenation.
- Added regression test `tests/spec/string_concat_escape.c` (plus 2 oracles) covering narrow and wide hex/octal boundaries, escaped backslashes, and 3-part concatenation. No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/spec/string_concat_escape.c` passes cleanly.
- **New test on unpatched master:** fails; passes with the patch.
- **ptests suites:** `tests/spec` passes with zero diffs on existing oracles.
- **Standalone reproducer (5 cases):** flips from 4 of 5 failing to 5 of 5 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** suites outside `tests/spec`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
