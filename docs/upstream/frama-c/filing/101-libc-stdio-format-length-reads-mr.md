# [libc] stdio.h/wchar.h: add reads clauses to format_length and wformat_length

- Source branch: `fix/libc-format-length-reads` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/101-102-libc-format-length-reads.patch`](../patches/101-102-libc-format-length-reads.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/stdio.h` (line 228) and `share/libc/wchar.h` (line 246), the state-dependent
abstract logic functions `format_length{L}(char *format)` and `wformat_length{L}(wchar_t *format)`
carry a memory label `{L}` but have neither a definition nor a `reads` clause. WP therefore warns
that each is interpreted as reading nothing and omits its memory parameter, treating
`format_length(fmt)` and `wformat_length(fmt)` as invariant across arbitrary writes to `fmt`.

As a result, WP unsoundly proves the Variadic buffer-safety precondition for `snprintf` and
`swprintf` even after `fmt` is overwritten in-place with a longer string that overflows the
destination buffer (confirmed with GCC AddressSanitizer as a concrete stack-buffer-overflow).

Note on the broader WP behaviour: across the entire `share/libc` tree, `format_length`,
`wformat_length`, and `is_open_pipe` (handled separately in `fix/libc-pclose-pipe-status-soundness`)
were the only three `{L}`-labelled axiomatic symbols lacking a `reads` clause. More generally,
WP silently falling back to `reads \nothing` for unbodied `{L}`-labelled axiomatic functions or
predicates (`LBnone`) remains a latent soundness trap for user-written specifications; rejecting
such declarations or over-approximating their footprint in WP would close the class more broadly.

## Reproducer

Narrow (`stdio.h`, `format_length`) and wide (`wchar.h`, `wformat_length`) both reproduce
identically on `master` `28dbd8c23b` and `34.0~beta`:

```c
#include <stdio.h>

/*@ requires \valid(fmt); */
void mutate_format(char *fmt) {
  fmt[0] = 'x';
  //@ check unchanged: format_length(fmt) == \at(format_length(fmt), Pre);
}

void snprintf_after_mutate(void) {
  char buf[4];
  char fmt[16] = "ab";
  snprintf(buf, 16, fmt);
  fmt[0] = 'a'; fmt[1] = 'b'; fmt[2] = 'c'; fmt[3] = 'd'; fmt[4] = 'e'; fmt[5] = '\0';
  snprintf(buf, 16, fmt);
}
```

```c
#include <wchar.h>

/*@
  requires \valid(buf + (0 .. 3));
  requires \valid(fmt + (0 .. 7));
  requires \separated(buf + (0 .. 3), fmt + (0 .. 7));
  requires \valid(buf + (0 .. wformat_length(fmt) - 1));
*/
int f(wchar_t *buf, wchar_t *fmt) {
  fmt[0] = L'a'; fmt[1] = L'b'; fmt[2] = L'c'; fmt[3] = L'd';
  fmt[4] = L'e'; fmt[5] = L'f'; fmt[6] = L'g'; fmt[7] = L'\0';
  //@ check fmt_unchanged: wformat_length(fmt) == \at(wformat_length(fmt), Pre);
  return swprintf(buf, 8, fmt);
}
```

```sh
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print repro.c
```

- **Before:** WP emits `No definition for 'format_length' interpreted as reads nothing` (and
  similarly for `wformat_length`), and Qed proves `unchanged`, `fmt_unchanged`, and the
  overflowing `snprintf` / `swprintf` buffer-safety preconditions (`Prove: true.`).
- **Expected / after:** no reads-nothing warning is emitted, and neither the invariance checks nor
  the post-mutation buffer-safety preconditions simplify to `Prove: true.` (and remain unproved
  under Alt-Ergo).

## Change

- **`share/libc/stdio.h`:** added `reads format[0..strlen(format)];` to `format_length` (matching
  `strcmp`, `strchr`, and `str_to_integer` in `__fc_string_axiomatic.h`), preserving the header's
  line count (net 0 line delta).
- **`share/libc/wchar.h`:** added `reads format[0..];` to `wformat_length` (matching `wcslen` in
  `__fc_string_axiomatic.h` and Variadic's generated dependency), preserving the header's line
  count (net 0 line delta).
- **Tests and oracles:** added `tests/libc/format_length_wp.c`, `tests/libc/wformat_length_wp.c`,
  and their WP oracles verifying that the warnings are gone and that mutating `fmt` prevents Qed
  from proving either invariance or the post-mutation buffer-safety preconditions.

## Testing

Validated on a fresh build of `master` `28dbd8c23b` (Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41):

- **Reproducers (`101` and `102`):** both fail on unpatched `master` and `34.0~beta` (exit 1);
  both pass with the patch installed (exit 0).
- **New tests on unpatched `master`:** both `tests/libc/format_length_wp.c` and
  `tests/libc/wformat_length_wp.c` fail on unpatched `master` and pass with the patch.
- **ptests, default configuration on `28dbd8c23b`:** `tests/libc`, `tests/variadic`, and
  `plugins/e-acsl/tests/libc` pass cleanly with zero unintended oracle diffs. Stacks cleanly via
  `git am --3way` with the sibling `stdio.h` fixes (`fix/libc-freopen-fdopen-assigns` and
  `fix/libc-pclose-pipe-status-soundness`).
- **Not run:** unrelated plugin test suites outside `tests/libc`, `tests/variadic`, and
  `plugins/e-acsl/tests/libc`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducers
and tests described above.
