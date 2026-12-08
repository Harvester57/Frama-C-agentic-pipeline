# [kernel] avoid double-escaping ACSL wide strings and handle empty L""

- Source branch: `fix/kernel-acsl-wstring-double-escape` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/78-kernel-acsl-wstring-double-escape.patch`](../patches/78-kernel-acsl-wstring-double-escape.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `Cil_printer.logic_constant` (`src/kernel/services/ast_printing/cil_printer.ml`), the `LWStr` branch had two defects:

- For wide characters in 0..255, it formatted the already-escaped result of `Escape.escape_char` with OCaml's `%S`, escaping every backslash and quote a second time (`L"\n\t"` became double-escaped) and turning valid assertions invalid on re-parse.
- For an empty wide string, `List.iter` emitted nothing after L, printing invalid `sizeof(L)` that failed re-parsing with `unbound logic variable L`.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* acsl_wstr.c */
#include <stddef.h>
int main(void) {
  //@ check s1: sizeof(L"\n\t") == 3 * sizeof(wchar_t);
  //@ check s2: sizeof(L"a\"b") == 4 * sizeof(wchar_t);
  return 0;
}
```

```c
/* acsl_wstr_empty.c */
#include <stddef.h>
int main(void) {
  //@ check e1: sizeof(L"") == 1 * sizeof(wchar_t);
  return 0;
}
```

```sh
frama-c acsl_wstr.c -print -ocode out.c && frama-c -eva out.c
frama-c acsl_wstr_empty.c -print -ocode empty_out.c && frama-c empty_out.c
```

- **Before:** out.c contains double-escaped literals so Eva marks both checks invalid (where the original file had 0 invalid). empty_out.c prints `sizeof(L)` and fails re-parse with exit 1 (`unbound logic variable L`).
- **Expected / after:** out.c keeps single-escaped literals with all checks valid under Eva and WP, and empty_out.c prints `L""` and re-parses cleanly.

## Change

- In `src/kernel/services/ast_printing/cil_printer.ml` (`logic_constant`): add a dedicated empty-list arm emitting `L""`. Format escaped elements inside literal quotes instead of `%S`, matching narrow string literals.
- Added regression test `tests/pretty_printing/acsl_wstring.c` (plus oracle). No existing oracle changes.

Disjoint from !43 (#2812) and sibling `cil_printer.ml` fixes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/pretty_printing/acsl_wstring.c` passes cleanly.
- **New test on unpatched master:** fails with exit 1 (`unbound logic variable L`); passes with the patch and re-parses idempotently.
- **ptests suites:** the pretty_printing, spec, and e-acsl suites pass with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** flips from 3 of 3 failing to 3 of 3 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (3 files).
- **Not run:** 32-bit targets and suites outside those listed above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
