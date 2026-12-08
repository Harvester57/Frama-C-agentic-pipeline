# [kernel] restrict ACSL wide-string octal escapes to 0-7 and support \v

- Source branch: `fix/kernel-acsl-wstring-octal-escapes` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/60-kernel-acsl-wstring-octal-escapes.patch`](../patches/60-kernel-acsl-wstring-octal-escapes.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Logic_typing.wcharlist_of_string` (`src/kernel/services/ast_queries/logic_typing.ml`) matched digits 0 through 9 instead of 0 through 7 when parsing octal escapes in ACSL wide string literals, turning `L"\18"` into a single character with value 16 instead of 1 followed by `'8'`. It also omitted the standard C vertical-tab escape `\v` (11), emitting a warning and storing `'v'` (118) instead.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* wstring_escapes.c */
int main(void) {
  //@ check oct_18: L"\18"[0] == 1 && L"\18"[1] == '8';
  //@ check oct_79: L"\79"[0] == 7 && L"\79"[1] == '9';
  //@ check oct_123: L"\123"[0] == 83;
  //@ check esc_v: L"\v"[0] == 11;
  return 0;
}
```

```sh
frama-c -print wstring_escapes.c
```

- **Before:** warns `Ill-formed escape sequence in wide string` and parses the three literals as 16, 65 (`"A"`), and 118 (`"v"`).
- **Expected / after:** decodes the octal escapes using digits 0-7 only (`[1, '8']` and `[7, '9']`) and recognizes `\v` as 11 with no warnings, matching ISO C11 6.4.4.4.

## Change

- In `src/kernel/services/ast_queries/logic_typing.ml` (`wcharlist_of_string`): restrict the two octal-digit range checks to 0..7 and add the `\v` escape arm yielding 11.
- Added regression test `tests/spec/wstring_escapes.c` (plus oracle). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), refreshed and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/spec/wstring_escapes.c` passes cleanly (oracle refreshed for commit 4dcac4ea).
- **New test on unpatched master:** fails; passes with the patch.
- **ptests suites:** the spec, syntax, and cil test suites pass with zero diffs on existing oracles.
- **Standalone reproducer (3 checks):** flips from 3 of 3 failing to passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passed on 189053d4a2 (3 files; only oracle lines changed on refresh).
- **Not run:** suites outside spec, syntax, and cil.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
