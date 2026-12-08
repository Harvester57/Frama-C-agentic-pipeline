# [libc] __fc_define_file.h: declare __fc_stdin/__fc_stdout for <wchar.h>

- Source branch: `fix/libc-wchar-stdio-streams` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/76-libc-wchar-stdio-streams.patch`](../patches/76-libc-wchar-stdio-streams.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

ISO C11 7.29.2.10-11 declares `wprintf` and `wscanf` in `<wchar.h>` without requiring `<stdio.h>`. Frama-C's Variadic plug-in classifies both as standard I/O and looks up the internal globals `__fc_stdout` and `__fc_stdin`, which were declared only in `share/libc/stdio.h`. Including `<wchar.h>` alone therefore emits warnings that those globals cannot be located and drops the stream assigns and from clauses on the underlying file data.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* repro.c */
#include <wchar.h>

int main(void) {
  int x = 0;
  wprintf(L"%d\n", x);
  wscanf(L"%d", &x);
  return x;
}
```

```sh
frama-c repro.c -print
```

- **Before:** emits two missing-global warnings (`Unable to locate global __fc_stdout` and `__fc_stdin`) and generates `wprintf_va_1` and `wscanf_va_1` without stream assigns or dataflow clauses.
- **Expected / after:** emits zero warnings and generates the stream assigns and from clauses on `__fc_stdout->__fc_FILE_data` and `__fc_stdin->__fc_FILE_data`, without exposing the stdio stdin/stdout/stderr macros in `<wchar.h>`.

## Change

- Moved the three internal extern stream declarations (reserved under ISO C11 7.1.3) from `share/libc/stdio.h` into `share/libc/__fc_define_file.h` (included only by stdio.h and wchar.h), keeping the standard stream macros exclusively in `stdio.h`.
- Added regression test `tests/libc/wchar_stdio_streams.c` (plus oracle) checking `<wchar.h>` alone with `-print`. No existing oracle changes.

Stacks cleanly via `git am --3way` with sibling `stdio.h` fixes (!68, !70, !79).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/libc/wchar_stdio_streams.c` passes cleanly.
- **New test on unpatched master:** fails with the missing-global warnings; passes with the patch.
- **ptests suites:** full `tests/libc` (including fc_libc, wchar_h, and stdio_h) and `tests/variadic` pass with zero diffs on existing oracles.
- **Standalone reproducer (2 checks):** flips from 2 of 2 failing on both master and 34.0~beta to passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean.
- **Not run:** suites outside libc and variadic.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
