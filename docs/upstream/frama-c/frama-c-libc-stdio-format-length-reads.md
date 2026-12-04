# Frama-C libc: `format_length` in `share/libc/stdio.h` lacks a `reads` clause (draft 101)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/101-libc-stdio-format-length-reads-issue.md`](./filing/101-libc-stdio-format-length-reads-issue.md)
- **MR text:** [`./filing/101-libc-stdio-format-length-reads-mr.md`](./filing/101-libc-stdio-format-length-reads-mr.md)
- **Patch:** [`./patches/101-libc-stdio-format-length-reads.patch`](./patches/101-libc-stdio-format-length-reads.patch)
- **Reproducer:** [`./repro/101-libc-stdio-format-length-reads.sh`](./repro/101-libc-stdio-format-length-reads.sh) ([`./repro/101-libc-stdio-format-length-reads.c`](./repro/101-libc-stdio-format-length-reads.c))

**Status:** full filing package validated on `master` `382121def1` and `34.0~beta`; **not filed**
(filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)).

## Summary

In `share/libc/stdio.h:226-229` (identical on `master` `382121def1` and `34.0~beta`), the
state-dependent abstract logic function `format_length` is declared inside `axiomatic format_length`
with a memory label `{L}` but no definition and no `reads` clause (`LBnone`):

```c
/*@
  // Axiomatic used by the Variadic module to generate specifications
  // for some functions, e.g. snprintf().
  axiomatic format_length {
    //TODO: this logic function will be extended to handle variadic formats
    logic integer format_length{L}(char *format);
  }
*/
```

Because `format_length` has `l_labels = [L]` and `l_body = LBnone` with an empty `ax_reads` set
(`plugins/wp/src/LogicCompiler.ml:729-737`), WP emits:

```text
[wp] Warning: No definition for 'format_length' interpreted as reads nothing
```

and compiles `L_format_length` without any heap parameter (`addr -> Int`). WP therefore treats
`format_length(fmt)` as invariant across arbitrary writes to `fmt`. In particular:

1. Writing `fmt[0] = 'x'` still allows Qed to prove
   `format_length(fmt) == \at(format_length(fmt), Pre)` (`Prove: true.`).
2. Variadic (`src/kernel/services/ast_transformations/variadic/standard.ml:568-586`) uses
   `format_length(format)` in the buffer-safety precondition of `snprintf`-like specializations:
   `\valid(s + (0 .. n - 1)) || \valid(s + (0 .. format_length(format) - 1))`. If a program calls
   `snprintf(buf, 16, fmt)` on a 4-byte `buf` with `fmt = "ab"`, overwrites `fmt` in-place to
   `"abcde"` (which requires 6 bytes including NUL and causes a concrete 2-byte stack-buffer-overflow
   verified under GCC AddressSanitizer), and calls `snprintf(buf, 16, fmt)` again, WP unsoundly
   proves the second `snprintf` call's buffer-safety precondition by Qed alone (`Prove: true.`).

This defect was surfaced by Prototype 2 (`soundness_ci.libc_audit`) as
`missing_reads_on_axiomatic_pred:stdio.h:format_length`.

## Choice of `reads` clause

We add `reads format[0..strlen(format)];` to `format_length`:

```c
/*@
  // Axiomatic used by the Variadic module to generate specifications
  // for some functions, e.g. snprintf().
  axiomatic format_length {
    //TODO: this logic function will be extended to handle variadic formats
    logic integer format_length{L}(char *format)
      reads format[0..strlen(format)];
  } */
```

Rationale:

- **Idiomatic in `share/libc/`:** every string-reading abstract logic function in Frama-C's libc
  other than `strlen`/`wcslen` themselves uses `reads s[0..strlen(s)];` (see `strcmp` in
  `share/libc/__fc_string_axiomatic.h:138`, `strchr` in `share/libc/__fc_string_axiomatic.h:162`,
  and `str_to_integer` in `share/libc/__fc_strto_axiomatic.h:23`). `share/libc/stdio.h` already
  includes `"__fc_string_axiomatic.h"` at line 14 and uses `strlen(...)` throughout.
- **Exact finite footprint without unbounded ranges:** a valid NUL-terminated format string occupies
  `format[0..strlen(format)]` (up to and including the terminating `'\0'`). Using the bounded slice
  avoids introducing a new unbounded range `format[0..]` (cf. `#2798`), while `strlen` itself has
  `reads s[0..];` so WP still records the `Mchar` heap chunk (`(Array addr Int) -> addr -> Int`).
- **Net 0 line delta:** folding `} */` onto line 230 keeps the exact line count of
  `share/libc/stdio.h` unchanged, preventing unrelated line-number shifts across `tests/variadic`,
  `tests/libc`, and `plugins/e-acsl/tests` oracles.

Note: `share/libc/wchar.h:244-247` has the wide-character twin `wformat_length{L}(wchar_t *format)`
with the same missing `reads` clause (tracked separately in package 102).

## Fix and validation

[`./patches/101-libc-stdio-format-length-reads.patch`](./patches/101-libc-stdio-format-length-reads.patch)
is one commit (`2585fd49`) on `master` `382121def1`:

- Adds `reads format[0..strlen(format)];` to `format_length` in `share/libc/stdio.h` (net 0 line
  delta).
- Adds `tests/libc/format_length_wp.c` (`-wp -wp-par 1 -wp-prover none -wp-print`) and its oracle
  `tests/libc/oracle/format_length_wp.0.res.oracle`, exercising both direct `format_length`
  invariance after `fmt[0] = 'x'` and in-place mutation of `fmt` between two `snprintf` calls.

Validated in `framac-eva-audit-trial:382121d` (`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`,
Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41) and `framac-analysis:latest` /
`framac-analysis:34.0-beta-stock` (`34.0~beta`):

- **GCC ASan check:** compiling `snprintf_after_mutate` with `gcc -O0 -g -fsanitize=address` reports
  `AddressSanitizer: stack-buffer-overflow` (`WRITE of size 6` overflowing 4-byte `buf`) at the
  second `snprintf` call.
- **Standalone reproducer (`101-libc-stdio-format-length-reads.sh`):** fails before on `master`
  `382121def1`, stock `34.0~beta`, and `framac-analysis:latest`
  (`RESULT: bug present (2 of 2 checks fail)`, `exit=1`); passes after installing the patch on
  `master` `382121def1` and after applying the `stdio.h` hunk with `patch -p1 --fuzz=0` on
  `framac-analysis:latest` (`34.0~beta`) (`RESULT: fixed`, `exit=0`).
- **New test on unpatched `master`:** `tests/libc/format_length_wp.c` fails as expected (emits the
  `interpreted as reads nothing` warning and collapses both goals to `Prove: true.`).
- **Full touched test suites:** `./dev/test.sh -p tests/libc tests/variadic plugins/eva/tests/idct plugins/rte/tests/basic plugins/e-acsl/tests/libc`
  passes with zero unintended oracle diffs.
- **WP + Alt-Ergo / `Typed+ref` / Eva / E-ACSL spot checks:** under Alt-Ergo, both `mutate_format`
  and `snprintf_after_mutate` goals fail to prove as expected; `Typed+ref`, Eva, and E-ACSL show no
  regressions or new warnings.
- **Lint and headers:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 3 file(s)`, `exit=0`, after
  installing `ocp-indent` and `headache` in the ephemeral container).
- **Patch hygiene and stacking:** `git am --keep-non-patch` applies cleanly with zero mode changes;
  4-way stacking with [`72-libc-pclose-pipe-status-soundness.patch`](./patches/72-libc-pclose-pipe-status-soundness.patch),
  [`76-libc-wchar-stdio-streams.patch`](./patches/76-libc-wchar-stdio-streams.patch), and
  [`96-libc-freopen-stream-assigns.patch`](./patches/96-libc-freopen-stream-assigns.patch) succeeds
  in both orders (`72+76+96+101` and `101+96+76+72`).

## Duplicate check

Live read-only GitLab API search against `pub/frama-c` (project 780, issues and merge requests, all
states, queries `format_length`, `reads nothing`, `snprintf`), plus
[`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv),
[`./README.md`](./README.md), and [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md): zero
duplicates.
