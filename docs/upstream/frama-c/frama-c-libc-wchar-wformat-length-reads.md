# Frama-C libc: `wformat_length` in `wchar.h` misses a `reads` clause (WP soundness bug) (draft 102)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/102-libc-wchar-wformat-length-reads-issue.md`](./filing/102-libc-wchar-wformat-length-reads-issue.md)
- **MR text:** [`./filing/102-libc-wchar-wformat-length-reads-mr.md`](./filing/102-libc-wchar-wformat-length-reads-mr.md)
- **Patch:** [`./patches/102-libc-wchar-wformat-length-reads.patch`](./patches/102-libc-wchar-wformat-length-reads.patch)
- **Reproducer:** [`./repro/102-libc-wchar-wformat-length-reads.sh`](./repro/102-libc-wchar-wformat-length-reads.sh) ([`./repro/102-libc-wchar-wformat-length-reads.c`](./repro/102-libc-wchar-wformat-length-reads.c))

**Status:** full filing package validated on `master` `382121def1` and `34.0~beta`; **not filed**
(filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)).

## Summary

In `share/libc/wchar.h:244-247` (on both `master` `382121def1` and `34.0~beta`), the abstract
state-dependent logic function `wformat_length` inside `axiomatic wformat_length` declares a memory
label `{L}` but has neither a definition nor a `reads` clause (`LBnone`):

```c
/*@
  // Axiomatic used by the Variadic module to generate specifications
  // for some functions, e.g. swprintf().
  axiomatic wformat_length {
    //TODO: this logic function will be extended to handle variadic formats
    logic integer wformat_length{L}(wchar_t *format);
  }
*/
```

The Variadic AST transformation (`src/kernel/services/ast_transformations/variadic/standard.ml:451-452`,
`568-586`) uses `wformat_length(format)` to generate the buffer-validity precondition of
`swprintf_va_*`:

```c
requires \valid(ws + (0 .. n - 1)) || \valid(ws + (0 .. wformat_length(format) - 1));
```

When WP compiles `wformat_length` (`plugins/wp/src/LogicCompiler.ml:729-737`), it sees `LBnone`
with `l_labels <> []` and an empty `ax_reads` set, emits:

```text
[wp] Warning: No definition for 'wformat_length' interpreted as reads nothing
```

and compiles `L_wformat_length(fmt)` with no memory heap parameter. Consequently, WP treats
`wformat_length(fmt)` as invariant across arbitrary in-place writes to `fmt`. If a caller satisfies
`\valid(buf + (0 .. wformat_length(fmt) - 1))` on entry (for example with `buf` of 4 `wchar_t` and
`fmt` initially `L"a"`), overwrites `fmt` in-place with `L"abcdefg"` (8 wide characters including
NUL), and calls `swprintf(buf, 8, fmt)`, Qed unsoundly proves both
`wformat_length(fmt) == \at(wformat_length(fmt), Pre)` and `swprintf_va_1`'s buffer-safety
precondition even though the call overflows `buf` by 4 `wchar_t` elements.

This defect was detected by Prototype 2 (`soundness_ci.libc_audit` / `libc_probe.ml`) as
`missing_reads_on_axiomatic_pred:wchar.h:wformat_length`.

## Design choice: `reads format[0..]` vs `reads format[0..wcslen(format)]`

Both `reads format[0..];` and `reads format[0..wcslen(format)];` were tested on `master`
`382121def1` with WP (`-wp-prover none -wp-print`, default Alt-Ergo, and `-wp-out` Why3 `.psmt2`
comparison), Eva, and E-ACSL:

- WP generates byte-for-byte identical `.psmt2` proof obligations for both forms (both bind
  `L_wformat_length` to the `Mint` heap chunk).
- `reads format[0..];` is chosen because:
  1. It remains sound even if `format` is not NUL-terminated (when `wcslen(format) < 0`, the ACSL
     range `0..wcslen(format)` is empty, whereas `format[0..]` is always non-empty).
  2. It matches `wcslen` (`share/libc/__fc_string_axiomatic.h:188`, `reads s[0..];`), `strlen`
     (`share/libc/__fc_string_axiomatic.h:62`, `reads s[0..];`), and Variadic's own generated
     `assigns` dependency on `*(format + (0 ..))` (`standard.ml:518`).
  3. It fits cleanly on line 246 (71 columns, net 0 line delta in `share/libc/wchar.h`), avoiding
     unrelated line-number shifts in `tests/variadic` oracles (where `wchar.h:805..816` appear).

## Sibling defect

`share/libc/stdio.h:228` has the exact narrow-character sibling defect (`logic integer
format_length{L}(char *format);` inside `axiomatic format_length`, tracked separately as package
101).

## Fix and validation

[`./patches/102-libc-wchar-wformat-length-reads.patch`](./patches/102-libc-wchar-wformat-length-reads.patch)
is one commit (`0a619a62`) on `master` `382121def1`:

- Adds `reads format[0..]` to `wformat_length` in `share/libc/wchar.h:246` (net 0 line delta).
- Adds `tests/libc/wformat_length_wp.c` and its oracle
  `tests/libc/oracle/wformat_length_wp.0.res.oracle` (`-wp -wp-par 1 -wp-prover none -wp-print`),
  verifying that the `reads nothing` warning is absent, `L_wformat_length` depends on the updated
  heap after overwriting `fmt`, and neither `fmt_unchanged` nor the overflowing `swprintf`
  precondition simplifies to `Prove: true.`.

Validated in a fresh `framac-eva-audit-trial:382121d` container (`master`
`382121def1e508b3c80c6a126d18a0e9cb7f21af`, Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41) and
`framac-analysis:latest` (`34.0~beta`):

- **Standalone reproducer (`102-libc-wchar-wformat-length-reads.sh`):** fails before on both
  `master` `382121def1` and `34.0~beta` (`RESULT: bug present (2 of 2 checks fail)`, `exit=1`);
  passes after installing the patch on `master` `382121def1` and after applying the `wchar.h` hunk
  with `patch -p1 --fuzz=0` on `34.0~beta` (`RESULT: fixed`, `exit=0`).
- **Default WP (Qed + Alt-Ergo):** drops from `5 / 5` proved (`Qed: 4`, `Alt-Ergo: 1`, with
  `reads nothing` warning) to `3 / 5` proved (`Qed: 2`, `Alt-Ergo: 1`, `Unknown: 2` for
  `typed_f_check_fmt_unchanged` and `typed_f_call_swprintf_va_1_requires_2`, zero `reads nothing`
  warning) on both `master` `382121def1` and `34.0~beta`.
- **New test on unpatched `master`:** `tests/libc/wformat_length_wp.c` fails (`exit=1`) when
  `share/libc/wchar.h` is reverted to `HEAD~1`, showing the `reads nothing` warning and `Prove:
  true.` on both soundness goals; passes with the patch.
- **Full touched test suites:** `./dev/test.sh -p tests/libc tests/variadic plugins/e-acsl/tests/libc`
  passes with zero unintended oracle diffs.
- **Prototype 2 `libc_probe.ml` check:** `missing_reads_on_axiomatic_pred` on `wchar.h:246`
  (`wformat_length`) is reported before and cleared (`0` findings) after applying the `wchar.h`
  hunk.
- **Lint and headers:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 3 file(s)`, `exit=0`, after
  installing `ocp-indent` and `headache` in the ephemeral container).
- **Patch hygiene:** `git am --keep-non-patch` applies cleanly on `master` `382121def1` with zero
  file-mode changes; the `share/libc/wchar.h` hunk applies cleanly with `patch -p1 --fuzz=0` on
  `34.0~beta` (and does not overlap patch 76, which touches only `__fc_define_file.h` and
  `stdio.h`).

## Duplicate check

Searched [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv),
[`./README.md`](./README.md), and [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md) for
`wformat_length`, `format_length`, `reads nothing`, and `wchar.h`: zero duplicates.
