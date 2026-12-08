# [kernel] print wide-string escapes with \x and preserve trigraph state

- Source branch: `fix/kernel-wstring-escape-trigraph` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/77-kernel-wstring-escape-trigraph.patch`](../patches/77-kernel-wstring-escape-trigraph.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Escape.escape_wchar` and `Escape.escape_wstring` (`src/lib/utils/escape.ml`) had five defects when pretty-printing C wide string literals:

- Code points in 0o1000..0xFFFF were emitted as `\uXXXX`, which Frama-C's C lexer rejects on re-parse and which GCC/Clang reject for UTF-16 surrogates (0xD800..0xDFFF).
- Code points in 0x10000..0xFFFFFFFF were emitted with lowercase `\u` and 5-8 hex digits instead of `\UXXXXXXXX`, causing GCC and Clang to consume only 4 hex digits and silently corrupt the string.
- Code points >= 2^32 (such as `L"\x100000000"`) crashed Frama-C with `Invalid_argument("Cprint.escape_string_intlist")` (exit 125).
- `limit` converted an `Int64` subtraction to float, mishandling negative values.
- `escape_wchar` allocated a fresh trigraph ref per character instead of threading trigraph state across the string, turning `L"a?\?!b"` into an unescaped trigraph that `-std=c99` (including `e-acsl-gcc`) silently rewrites.

## Reproducer

Host headers on Debian 13 (glibc 2.41, gcc 14.2.0); reproduces on master (438c6df4) and 34.0~beta:

```c
/* wstr.c */
#include <stddef.h>
#include <stdio.h>
wchar_t b[] = L"\x1F600";
wchar_t d[] = L"\xD800";
wchar_t t[] = L"a?\?!b";
int main(void) {
  printf("b=%x/%zu t=%zu:%x,%x,%x,%x,%x\n",
         (unsigned)b[0], sizeof(b), sizeof(t) / sizeof(t[0]),
         (unsigned)t[0], (unsigned)t[1], (unsigned)t[2], (unsigned)t[3], (unsigned)t[4]);
  return 0;
}
```

```c
/* huge.c */
#include <stddef.h>
wchar_t huge[] = L"\x100000000";
```

```sh
frama-c -machdep gcc_x86_64 -no-frama-c-stdlib wstr.c -print -ocode wstr_out.c
gcc -std=c99 wstr_out.c -o wstr_out && ./wstr_out
frama-c huge.c -print
```

- **Before:** wstr_out.c emits invalid `\u` escapes (rejected by GCC on surrogates) and an unescaped trigraph (corrupted under `-std=c99`). Running `frama-c huge.c -print` crashes with exit 125 (`Invalid_argument("Cprint.escape_string_intlist")`).
- **Expected / after:** wstr_out.c compiles cleanly under GCC/Clang `-std=c99`, re-parses in Frama-C, and preserves all code points and trigraphs; huge.c prints cleanly with exit 0.

## Change

- In `src/lib/utils/escape.ml`: add `escape_wchar_internal` to thread trigraph state across `escape_wstring` (matching `escape_string`). Emit octal escapes below 0o1000 and `\x` hex escapes for larger or negative code points, splitting adjacent wide string literals when a hex digit follows.
- Updated the single affected line in `tests/spec/oracle/string.0.res.oracle` (`\u` to `\x`) and added regression test `tests/pretty_printing/wstring_escape.c` (plus oracle).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0, clang 19.1.7), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/pretty_printing/wstring_escape.c tests/spec/string.c` passes cleanly.
- **New test on unpatched master:** crashes with exit 125; passes with the patch and re-parses idempotently.
- **ptests suites:** the pretty_printing, spec, syntax, and e-acsl suites pass with only the single expected oracle line update above.
- **Standalone reproducer (6 cases):** flips from 6 of 6 failing to 6 of 6 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** 32-bit targets and suites outside those listed above.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
