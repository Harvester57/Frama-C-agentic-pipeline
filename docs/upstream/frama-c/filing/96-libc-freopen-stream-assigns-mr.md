# [libc] freopen and fdopen: avoid garbled mix from &__fc_fopen and fix freopen result

- Source branch: `fix/libc-freopen-fdopen-assigns` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/96-libc-freopen-stream-assigns.patch`](../patches/96-libc-freopen-stream-assigns.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/stdio.h`, the contracts of `fdopen` and `freopen` assigned non-pointer `FILE`
structs (`__fc_fopen[fd]` and `*stream`) from the address `&__fc_fopen`, causing Eva to emit
`[eva:garbled-mix:assigns]` and taint `__fc_fopen` and downstream `getc` results with a garbled mix
of `&__fc_fopen`. In addition, `freopen` specified its return value as NULL or an element of
`&__fc_fopen` rather than its `stream` argument, contradicting ISO C11 7.21.5.4p4 and POSIX: in
Eva, checking `f == stdin` after redirecting `stdin` evaluated to invalid and turned the success
branch into dead code, and WP could not prove that `freopen` returns NULL or `stream`.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <stdio.h>

int test_freopen_stdin(void) {
  FILE *f = freopen("/dev/null", "r", stdin);
  if (f != NULL) {
    //@ check eq_stdin: f == stdin;
    if (f == stdin) {
      //@ check branch_reached: \true;
      return getc(f);
    }
  }
  return 1;
}

int test_fdopen(void) {
  FILE *f = fdopen(3, "r");
  if (!f) return 1;
  int c = getc(f);
  fclose(f);
  return c;
}
```

```sh
frama-c -eva -main test_freopen_stdin repro.c
frama-c -eva -main test_fdopen repro.c
```

- **Before:** both `freopen` and `fdopen` emit `[eva:garbled-mix:assigns]` from `&__fc_fopen`, and `eq_stdin` gets status invalid so `if (f == stdin)` becomes unreachable dead code.
- **Expected / after:** zero garbled-mix warnings, and `eq_stdin` and `branch_reached` are both reached and valid.

## Change

- **`share/libc/stdio.h`:**
  - Split `fdopen`'s `assigns` clause into separate clauses for the returned pointer (keeping the
    dependency on `&__fc_fopen`) and the `FILE` slot `__fc_fopen[fd]` (keeping only its indirect
    dependencies), matching `popen`.
  - Updated `freopen` to derive its return pointer from `stream` with postcondition
    `result_null_or_stream` (NULL or `stream`, matching `fgets`), assign `*stream` indirectly from
    `filename`, `mode`, `*stream`, and `stream`, and remove the `stream_opened` postcondition.
  - Preserved the header's line count (net delta 0 lines) to avoid unrelated line-number shifts in
    existing variadic and E-ACSL oracles.
- **Tests and oracles:**
  - Added `tests/libc/freopen_fdopen.c` and its two oracles (default and with `stdio.c`, both under
    `-eva-warn-key garbled-mix=active`), covering `freopen` on an `fopen` stream, `freopen` on
    `stdin`, and `fdopen`.
  - Updated `tests/libc/oracle/stdio_h.0.res.oracle`, where `redirected` from
    `freopen(..., stdout)` now accurately points to `stdout` or NULL instead of `&__fc_fopen`.

## Testing

Validated on a fresh build of master `28dbd8c23b` (originally drafted on `382121def1`; Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41):

- **ptests on `master` `28dbd8c23b`:** `tests/libc` passes cleanly with zero unintended oracle diffs. Stacks cleanly via `git am --3way` with the sibling `stdio.h` fixes (`fix/libc-format-length-reads` and `fix/libc-pclose-pipe-status-soundness`).

- **Reproducer (`96-libc-freopen-stream-assigns.sh`):** fails before on both `382121def1` and
  `34.0~beta` (`RESULT: bug present (3 of 3 checks fail)`, exit 1); passes after installing the
  patch (`RESULT: fixed`, exit 0).
- **New test on unpatched master:** `tests/libc/freopen_fdopen.c` fails in both configurations on
  unpatched master and passes with the patch.
- **ptests, default configuration:** `tests/libc`, `tests/variadic`, and `plugins/e-acsl/tests/libc`
  pass with zero unintended oracle diffs.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 5 file(s)`, exit 0).
- **Not run:** unrelated plugin test suites outside `tests/libc`, `tests/variadic`, and
  `plugins/e-acsl/tests/libc`.

The analysis and fix were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and
ran the reproducer and tests described above.
