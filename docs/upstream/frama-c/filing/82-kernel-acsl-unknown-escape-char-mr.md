# [kernel] handle \e/\E and reject unknown escapes in ACSL lexer

- Source branch: `fix/kernel-acsl-unknown-escape-char` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/82-kernel-acsl-unknown-escape-char.patch`](../patches/82-kernel-acsl-unknown-escape-char.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/internals/parsing/logic_lexer.mll`, the escape regexp and `chr` rule omitted the GCC `\e`/`\E` escape sequence supported by `clexer.mll`, and fell through to a catch-all arm that silently copied any unrecognized backslash escape as two raw characters. Consequently, `'\e'` in ACSL evaluated to 23653 instead of 27 (disagreeing with C), and invalid escapes such as `'\z'` or `"\z"` were accepted without any diagnostic.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* acsl_esc.c */
void main(void) {
  int c_e = '\e';
  int c_E = '\E';
  /*@ check c_e == '\e'; */
  /*@ check c_E == '\E'; */
  /*@ check '\e' == 27 && '\E' == 27; */
}
```

```c
/* acsl_unknown.c */
void main(void) {
  /*@ check '\z' == 0; */
}
```

```sh
frama-c -eva acsl_esc.c
frama-c -no-autoload-plugins -print acsl_unknown.c
```

- **Before:** Eva marks all 3 checks in acsl_esc.c invalid (C evaluates `'\e'` to 27 while ACSL evaluates it to 23653). acsl_unknown.c exits 0 silently and prints `check 23674 == 0;`.
- **Expected / after:** Eva proves all 3 checks in acsl_esc.c valid, and acsl_unknown.c (as well as `"\z"`) is rejected with a clean lexical error (`unrecognized escape sequence: \z`).

## Change

- In `src/kernel/internals/parsing/logic_lexer.mll`: map `\e`/`\E` to 27 and reject unrecognized backslash escapes via `lex_error` in `chr`. Validate narrow string literals through `chr` during lexing so errors are reported cleanly as annotation errors.
- Added regression test `tests/spec/acsl_escape_char.c` (plus 6 oracles). No existing oracle changes.

Interaction with sibling `fix/kernel-acsl-hex-octal-escapes` in `logic_lexer.mll`: applies and builds cleanly via `git am --3way` in both orders. If the hex/octal escapes MR lands first, its new `chr_codes` rule should receive the same `\e`/`\E` and unknown-escape arms, and out-of-range narrow string escapes are reported at lexing time rather than typing time (same error message and exit code 1).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), refreshed and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/spec/acsl_escape_char.c` passes cleanly (oracle refreshed for commit 4dcac4ea).
- **New test on unpatched master:** fails; passes with the patch.
- **ptests suites:** `tests/spec` passes with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** flips from 3 of 3 failing to 3 of 3 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passed on 189053d4a2 (8 files; only oracle lines changed on refresh).
- **Not run:** suites outside `tests/spec`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
