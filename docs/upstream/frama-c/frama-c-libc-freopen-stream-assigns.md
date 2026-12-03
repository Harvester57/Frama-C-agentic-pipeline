# Frama-C libc: `freopen` and `fdopen` assign `FILE` structs from `&__fc_fopen`, and `freopen` return contract contradicts ISO C (draft 96)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/96-libc-freopen-stream-assigns-issue.md`](./filing/96-libc-freopen-stream-assigns-issue.md)
- **MR text:** [`./filing/96-libc-freopen-stream-assigns-mr.md`](./filing/96-libc-freopen-stream-assigns-mr.md)
- **Patch:** [`./patches/96-libc-freopen-stream-assigns.patch`](./patches/96-libc-freopen-stream-assigns.patch)
- **Reproducer:** [`./repro/96-libc-freopen-stream-assigns.sh`](./repro/96-libc-freopen-stream-assigns.sh) ([`./repro/96-libc-freopen-stream-assigns.c`](./repro/96-libc-freopen-stream-assigns.c))

**Status:** full filing package validated on `master` `382121def1` and `34.0~beta`; **not filed**
(filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)).

## Summary

In `share/libc/stdio.h` (lines 189-209 on `master` `382121def1` and `34.0~beta`), the contracts of
`fdopen` and `freopen` have three coupled defects:

1. **`freopen` (`share/libc/stdio.h:203-204`) assigns `*stream` from `&__fc_fopen`** (the address of
   the `FILE` array, not integer stream state). Because `FILE` (`share/libc/__fc_define_file.h:19-23`)
   consists solely of two `unsigned int` fields, Eva emits `[eva:garbled-mix:assigns]` whenever
   `stream` points into `__fc_fopen` (for example after `fopen`), overwrites `__fc_fopen[0..15]`
   with a garbled mix of `&__fc_fopen`, and propagates that garbled mix into downstream calls such
   as `getc(g)` (which assigns `\result` directly from `*stream`).
2. **`freopen` (`share/libc/stdio.h:201-208`) mis-specifies its return value and `*stream`
   postcondition.** ISO C11 7.21.5.4p4 and POSIX require `freopen` to return `stream` on success
   and NULL on failure, yet the contract assigns `\result` from `&__fc_fopen` (with
   `indirect:stream`) and ensures `\result` is NULL or in `&__fc_fopen[0 .. __FC_FOPEN_MAX-1]`.
   Because `stdin`, `stdout`, and `stderr` point to separate globals (`__fc_initial_stdin`,
   `__fc_initial_stdout`, `__fc_initial_stderr` in `share/libc/__fc_file.c:21-30`, or `S___fc_*`
   without `stdio.c`), checking `f == stdin` after `freopen(..., stdin)` evaluates to `invalid` in
   Eva and `if (f == stdin)` becomes unreachable dead code. WP also cannot prove
   `\result == \null || \result == stream`. Meanwhile, `ensures stream_opened: *stream \in __fc_fopen[0 .. __FC_FOPEN_MAX-1]`
   is meaningless for `stdin`/`stdout`/`stderr` (forcing `__fc_initial_stdin` to `{0}` when
   `stdio.c` is included, or propagating garbled mix from `__fc_fopen` into `__fc_initial_stdin`).
3. **`fdopen` (`share/libc/stdio.h:189-191`) combines `\result` and `__fc_fopen[fd]` in one
   `assigns` clause with `&__fc_fopen`.** While `\result` (a `FILE *`) legitimately depends on
   `&__fc_fopen`, `__fc_fopen[fd]` is a `FILE` struct of two `unsigned int` fields. Eva emits
   `[eva:garbled-mix:assigns]` on `__fc_fopen[fd]`, taints `__fc_fopen` with a garbled mix of
   `&__fc_fopen`, and propagates it into `getc(f)`.

## Sibling audit across `share/libc/`

An exhaustive scan of every `assigns` clause in `share/libc/**/*.h` whose `\from` list contains `&`
and whose left-hand side is not `\result` returned only:

- `share/libc/dirent.h:68`: `indirect:&__fc_opendir` into `errno` (benign because `indirect:`).
- `share/libc/signal.h:247`: `sigaction` (already covered by package
  [`73`](./frama-c-libc-sigaction-oldact-contract.md)).
- `share/libc/pwd.h:68,85` and `share/libc/utmp.h:124,131,139`: `getpw*_r` / `getut*_r` (already
  covered by package [`74`](./frama-c-libc-reentrant-result-pointer-assigns.md)).
- `share/libc/stdio.h:189` (`fdopen`) and `share/libc/stdio.h:203` (`freopen`): fixed by this
  package.

Note: `setbuf` (`stdio.h:214`) and `setvbuf` (`stdio.h:218`) assign `*stream \from buf` directly
(where `buf` is a caller `char *`, which also creates a garbled mix of `&buf` in `*stream`), but
that reflects buffering semantics where a real `FILE` retains a pointer to `buf` and is left
untouched as a separate modelling choice. Likewise, C99/POSIX `freopen(NULL, mode, stream)` is
currently rejected by `requires valid_filename: valid_read_string(filename)` and is left out of
scope for this fix.

## Fix and validation

[`./patches/96-libc-freopen-stream-assigns.patch`](./patches/96-libc-freopen-stream-assigns.patch)
is one commit (`2660217b`) on `master` `382121def1`:

- Splits `fdopen`'s `assigns` into separate clauses for `\result` (keeping `&__fc_fopen`) and
  `__fc_fopen[fd]` (removing `&__fc_fopen`).
- Changes `freopen` to assign `\result` from `indirect:filename[..], indirect:mode[..], stream`,
  assign `*stream` from `indirect:filename[..], indirect:mode[..], indirect:*stream, indirect:stream`,
  ensure `result_null_or_stream: \result == \null || \result == stream`, and drop `stream_opened`.
- Preserves the exact line count of `share/libc/stdio.h` (net delta 0 lines), avoiding unrelated
  line-number churn in `tests/variadic` and `plugins/e-acsl/tests` oracles.
- Adds `tests/libc/freopen_fdopen.c` with two oracles (default and `-DWITH_STDIO_C`, both with
  `-eva-warn-key garbled-mix=active`), exercising `freopen` on an `fopen` stream, `freopen` on
  `stdin`, and `fdopen`.
- Updates `tests/libc/oracle/stdio_h.0.res.oracle` (1-line precision fix: `redirected` changes from
  `{{ NULL ; &__fc_fopen + [0..120],0%8 }}` to `{{ NULL ; &S___fc_stdout[0] }}`).

Validated in `framac-eva-audit-trial:382121d` (`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`,
Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41) and `framac-analysis:34.0-beta-stock` /
`framac-analysis:latest` (`34.0~beta`):

- **GCC C semantics check:** compiled and ran a small C test verifying `freopen("/dev/null", "r", stdin) == stdin`
  and `freopen("/dev/null", "r", g) == g` (`exit=0`).
- **Standalone reproducer (`96-libc-freopen-stream-assigns.sh`):** fails before on `master`
  `382121def1`, stock `34.0~beta`, and `framac-analysis:latest`
  (`RESULT: bug present (3 of 3 checks fail)`, `exit=1`); passes after installing the patch on
  `master` `382121def1` (`RESULT: fixed`, `exit=0`).
- **New test on unpatched `master`:** `tests/libc/freopen_fdopen.c` fails in both configurations
  (showing `[eva:garbled-mix:assigns]` at `freopen` and `fdopen`, and `check 'eq_stdin' got status
  invalid`).
- **Full touched test suites:** `./dev/test.sh -p tests/libc tests/variadic plugins/e-acsl/tests/libc`
  passes with zero unintended oracle diffs.
- **WP spot check:** a wrapper returning `freopen(path, mode, s)` with
  `ensures \result == \null || \result == s` moves from 5/6 goals (failing the postcondition) to
  6/6 goals proved by Qed with zero memory-model separation warnings.
- **E-ACSL spot check:** `frama-c -e-acsl` drops the two unsupported-construct warnings previously
  emitted on `freopen`'s postconditions (`stdio.h:206,208`) and translates `result_null_or_stream`.
- **Lint and headers:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 5 file(s)`, `exit=0`, after
  installing `ocp-indent` and `headache` in the ephemeral container).
- **Patch hygiene and stacking:** `git am --keep-non-patch` applies cleanly with zero mode changes;
  3-way stacking with [`72-libc-pclose-pipe-status-soundness.patch`](./patches/72-libc-pclose-pipe-status-soundness.patch)
  and [`76-libc-wchar-stdio-streams.patch`](./patches/76-libc-wchar-stdio-streams.patch) succeeds in
  both orders (`72+76+96` and `96+72+76`).

## Duplicate check

Live read-only GitLab API search against `pub/frama-c` (issues and merge requests, all states,
queries `freopen`, `__fc_fopen`, `fdopen`) and check of [`./README.md`](./README.md) and
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md): zero duplicates (the only match for
`fdopen` is `#2809`, our unrelated `e-acsl-gcc` `-D_DEFAULT_SOURCE` report).
