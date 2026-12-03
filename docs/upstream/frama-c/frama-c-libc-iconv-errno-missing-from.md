# Frama-C libc: `iconv.h` bare `assigns errno;` and broken `iconv` assigns (draft 97)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/97-libc-iconv-errno-missing-from-issue.md`](./filing/97-libc-iconv-errno-missing-from-issue.md)
- **MR text:** [`./filing/97-libc-iconv-errno-missing-from-mr.md`](./filing/97-libc-iconv-errno-missing-from-mr.md)
- **Patch:** [`./patches/97-libc-iconv-errno-missing-from.patch`](./patches/97-libc-iconv-errno-missing-from.patch)
- **Reproducer:** [`./repro/97-libc-iconv-errno-missing-from.sh`](./repro/97-libc-iconv-errno-missing-from.sh) ([`./repro/97-libc-iconv-errno-missing-from.c`](./repro/97-libc-iconv-errno-missing-from.c))

**Status:** full filing package validated on `master` `382121def1` and `34.0~beta`; **not filed**
(filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)).

## Summary

In `share/libc/iconv.h` (lines 20-31 on `382121def1`), all three functions (`iconv`, `iconv_close`,
and `iconv_open`) declare bare `assigns errno;` without a `\from` clause, aborting `frama-c -eva`
with deferred `[eva:assigns:missing]` user errors (exit 1). In addition, `iconv` and `iconv_close`
omit `assigns \result \from ...` (`[eva:assigns:missing-result]`), and `iconv` has two further
assigns defects:

1. `*outbuf[0 .. *outbytesleft-1]` and `*inbuf[0 .. *inbytesleft-1]` lack parentheses, so `[]` binds
   tighter than `*` and Frama-C parses them as `*(*(outbuf + (0 .. *outbytesleft - 1)))` and
   `*(*(inbuf + (0 .. *inbytesleft - 1)))`, leaving `dst[1..7]` uninitialized in Eva.
2. None of the four updated in-out arguments (`*inbuf`, `*inbytesleft`, `*outbuf`, `*outbytesleft`)
   are assigned, so Eva and WP treat them as unchanged across `iconv()` (computing `written == {0}`
   and marking the success return path `0` unreachable on a program that exits `0` natively).

## Versions

| Environment | Result |
| :--- | :--- |
| `34.0~beta (Selenium)`, opam (`framac-analysis:latest`, Debian 13, gcc 14.2.0, glibc 2.41) | **Bug present**: exit 1, 3 `[eva:assigns:missing]` errors, 2 `[eva:assigns:missing-result]` warnings, `dst[1..7]` uninitialized, `written == {0}`, `__retres == {1}` (`RESULT: bug present (3 of 3 checks fail)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41) | **Bug present**: identical output (`RESULT: bug present (3 of 3 checks fail)`) |
| `master` `382121def1` + [`./patches/97-libc-iconv-errno-missing-from.patch`](./patches/97-libc-iconv-errno-missing-from.patch) | **Fixed**: exit 0, 0 errors, 0 warnings, 0 alarms, `dst[0..7]` assigned, `written ∈ [0..8]`, `__retres ∈ {0; 1}` (`RESULT: fixed`) |

## Diagnosis

1. **Bare `assigns errno;` (`share/libc/iconv.h:21,25,30`):** Commit `e9d572a4` renamed
   `__fc_errno` to `errno` in `iconv.h` without adding `\from` clauses. Because Eva's
   `assigns:missing` warning category defaults to `error`, any analysis reaching `iconv_open`,
   `iconv`, or `iconv_close` aborts with exit status 1.
2. **Whole-libc AST audit:** Compiling a Frama-C kernel visitor over `tests/libc/fc_libc.c`
   (`-DHEADERS_ONLY -keep-unused-functions all`) across every function and behavior in
   `share/libc/` confirmed that `iconv`, `iconv_close`, and `iconv_open` are the **only three
   functions in the entire Frama-C libc** with a `FromAny` assigns clause. Upstream's
   `tests/libc/check_assigns.ml` missed them because it only checks `default.b_assigns = WritesAny`.
3. **Missing `\result` assigns (`share/libc/iconv.h:22,27`):** Both `iconv` and `iconv_close` omit
   `assigns \result \from ...`, triggering `[eva:assigns:missing-result]` warnings (`iconv_close`
   also leaves its `iconv_t` parameter unnamed).
4. **Precedence and missing in-out assigns in `iconv` (`share/libc/iconv.h:20-23`):** Verified with
   `frama-c -print -print-libc`: line 20 parses as
   `assigns *(*(outbuf + (0 .. *outbytesleft - 1))) \from *(*(inbuf + (0 .. *inbytesleft - 1)));`,
   indexing `outbuf` as an array of `char *` instead of dereferencing `*outbuf` first. Together
   with omitting `*inbuf`, `*inbytesleft`, `*outbuf`, and `*outbytesleft`, Eva only writes `dst[0]`
   and keeps `in`, `out`, `inleft`, and `outleft` constant.

## Fix and validation

[`./patches/97-libc-iconv-errno-missing-from.patch`](./patches/97-libc-iconv-errno-missing-from.patch)
is one commit (`4872692a55`) on `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af` (3 files:
`share/libc/iconv.h`, new `tests/libc/iconv_h.c`, and `tests/libc/oracle/iconv_h.0.res.oracle`,
all mode `100644`):

- **`iconv_open`:** `assigns \result, errno \from indirect:tocode[0..], indirect:fromcode[0..];`
  (matching `mqueue.h` and `dlfcn.h`, and replacing `[..]` with `[0..]`).
- **`iconv_close`:** names parameter `iconv_t cd` and adds
  `assigns \result, errno \from indirect:cd;`, preserving `ensures result_zero_or_neg`.
- **`iconv`:** parenthesizes `(*outbuf)[0 .. *outbytesleft-1]` and `(*inbuf)[0 .. *inbytesleft-1]`,
  adds `\from` clauses for all updated locations (`*inbuf`, `*inbytesleft`, `*outbuf`,
  `*outbytesleft`, `\result`, `errno`), and specifies the three complete, disjoint POSIX behaviors
  (`convert`, `flush_shift`, `reset_shift`) with pointer/count bounds and written-prefix
  initialization postconditions so Eva produces no garbled mixes or spurious invalid-location
  messages on null shift-reset/flush calls and WP remains consistent.

Validation receipts:

- **Patch hygiene:** `git apply --check` and `git am --keep-non-patch` apply cleanly on stock
  `382121def1` with zero mode changes.
- **Fail-before / pass-after:** `tests/libc/iconv_h.c` fails on unpatched `master` (exit 1,
  `assigns:missing` errors) and passes with the patch; compiles and runs cleanly with
  `gcc -Wall -Wextra -Werror`.
- **Full `tests/libc` suite:** `./dev/test.sh -p tests/libc` passes completely (including `fc_libc`,
  `check_libc_naming_conventions`, `check_const`, `check_assigns`,
  `check_parsing_individual_headers`, `check_libc_anonymous_tags`, `check_full_libc.sh`, and
  `check_header_guards.sh`) with zero diffs on existing oracles.
- **Whole-libc AST audit (patched):** 0 `FromAny` clauses across all functions and behaviors in
  `share/libc/`.
- **Lint & headers:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 3 file(s)` and header checks
  clean, after installing `ocp-indent` and `headache` in the throwaway container).
- **Standalone reproducer:** flips `RESULT: bug present (3 of 3 checks fail)` (exit 1 on both
  `34.0~beta` and `master` `382121def1`) to `RESULT: fixed` (exit 0 on patched `master`).
- **WP verification (`framac-analysis:latest` with patched `iconv.h`):** `-wp -wp-rte
  -wp-smoke-tests` proves 26/26 goals (15 Qed, 11 Alt-Ergo 2.6.4, 8/8 smoke tests) on the
  reproducer and passes 15/15 smoke tests on `tests/libc/iconv_h.c`.

## Duplicate check

- Read-only `pub/frama-c` GitLab API searches (`issues?search=iconv`, `merge_requests?search=iconv`,
  `issues?search=iconv.h`, `issues?search=iconv_open`, `state=all`): 0 matches.
- Local index and catalog check ([`./README.md`](./README.md),
  [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and existing `filing/` files):
  0 matches.
