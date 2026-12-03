# Frama-C libc: `aligned_alloc` misspells `__STDC_VERSION__`, breaking the C11/C17 contract split (draft 94)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/94-libc-aligned-alloc-stdc-version-typo-issue.md`](./filing/94-libc-aligned-alloc-stdc-version-typo-issue.md)
- **MR text:** [`./filing/94-libc-aligned-alloc-stdc-version-typo-mr.md`](./filing/94-libc-aligned-alloc-stdc-version-typo-mr.md)
- **Patch:** [`./patches/94-libc-aligned-alloc-stdc-version-typo.patch`](./patches/94-libc-aligned-alloc-stdc-version-typo.patch)
- **Reproducer:** [`./repro/94-libc-aligned-alloc-stdc-version-typo.sh`](./repro/94-libc-aligned-alloc-stdc-version-typo.sh) ([`./repro/94-libc-aligned-alloc-stdc-version-typo.c`](./repro/94-libc-aligned-alloc-stdc-version-typo.c))

**Status:** full filing package validated on `master` `382121def1` (`35.0~~dev`) and `34.0~beta`;
**not filed** (filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832); zero upstream network writes).

## Summary

In `share/libc/stdlib.h:537-578`, the `aligned_alloc` contract intends to switch between the ISO
C11 specification (where invalid alignment and non-multiple size are preconditions) and the ISO
C17/DR 460 specification (where invalid alignment is handled by returning null with `EINVAL`).
Line 538 correctly tests `#if __STDC_VERSION__ == 201112L`, but the four subsequent `#if`
directives inside the contract misspell the standard macro:

- Line 546: `#if __STDC__VERSION == 201112L` (doubled underscore before `VERSION`, no trailing `__`)
- Line 550: `#if __STDC__VERSION != 201112L` (same typo)
- Line 560: `#if __STDC_VERSION != 201112L` (missing trailing `__`)
- Line 567: `#if __STDC_VERSION != 201112L` (missing trailing `__`)

Because both undefined identifiers expand to `0` in `#if` directives (ISO C 6.10.1), line 546 is
always false and lines 550, 560, and 567 are always true, even under Frama-C's default `-std=c11`
(`__STDC_VERSION__ == 201112L`). Under default C11 mode, Frama-C therefore parses a contradictory
hybrid contract containing both C11's `requires valid_alignment: is_valid_alignment(alignment);`
and C17's `behavior no_allocation_invalid_align: assumes !is_valid_alignment(alignment);` (plus
redundant `assumes valid_alignment` clauses in `allocation` and `no_allocation`). WP flags
`no_allocation_invalid_align` as `Doomed` under `-wp-smoke-tests` and Qed vacuously proves
`null_result` and `errno_set` even for a body returning `(void *)1`, while E-ACSL generates
unreachable 3-behavior instrumentation (`__e_acsl_contract_init(3UL)` in
`plugins/e-acsl/tests/memory/oracle/gen_memalign.0.c`).

## Diagnosis

1. **Upstream origin:** `share/libc/stdlib.h` originally added `aligned_alloc` in commit
   `60c14037` (2025-10-29) using two separate `#if __STDC_VERSION__ == 201112L` / `#else` /
   `#endif` contracts outside the ACSL comment. Follow-up commits `aec9e0cb` and `99de6e36`
   (2025-10-29, "you can actually use `#if` _in_ ACSL annotations") merged the two contracts into a
   single `/*@ ... */` block, introducing the `__STDC__VERSION` / `__STDC_VERSION` typos on lines
   546, 550, 560, and 567 and leaving the dead C11 `assumes valid_alignment` block on lines
   546-548 behind when adding lines 550-552. Commit `99de6e36` also baked the broken hybrid
   3-behavior contract into `plugins/e-acsl/tests/memory/oracle/gen_memalign.0.c`.
2. **Sibling audit across the entire repository:** grepping `share/`, `src/`, `plugins/`, and
   `tests/` on `master` `382121def1` for `STDC_+VERSION` and `__STDC[A-Za-z0-9_]*` confirms no
   other misspelled `__STDC_VERSION__` directive exists anywhere in the tree (`stdalign.h:12`,
   `stdbool.h:15`, `math.h:20`, `string.h:27`, and `make_machdep_common.h:9,16` all spell
   `__STDC_VERSION__` correctly).
3. **Why `#if` is moved outside `/*@ ... */` instead of fixed in place:** fixing the typos in
   place inside `/*@ ... */` causes C11 mode to skip the 8-line `#if __STDC_VERSION__ != 201112L`
   block around `behavior no_allocation_invalid_align`. When `gcc -E` skips 8 or more consecutive
   lines during `logic_preprocess.mll`, it emits a single `# 572 ".../stdlib.h"` line directive
   instead of 8 blank lines. `logic_preprocess.mll` (`output_result`) pastes that line directive
   verbatim inside `/*@ ... */` without restoring `# <end_line>` after `*/`; because `clexer`
   counts raw newlines inside comments and ignores `#line` inside comments, every subsequent line
   number in `share/libc/stdlib.h` (over 600 lines covering `calloc`, `malloc`, `free`, `exit`,
   `getenv`, `posix_memalign`, `realpath`, etc.) drifts by `-7` lines from its real file location.
   Moving `#if __STDC_VERSION__ == 201112L` / `#else` / `#endif` outside `/*@ ... */` (matching
   original commit `60c14037` while retaining C17's `assumes valid_alignment` in `no_allocation`
   for disjointness) keeps every line number in `stdlib.h` exact under `-std=c11`, `-std=c17`,
   `-std=c23`, and `-std=c2y`.

## Fix and validation

[`./patches/94-libc-aligned-alloc-stdc-version-typo.patch`](./patches/94-libc-aligned-alloc-stdc-version-typo.patch)
is a single commit (`80d7ef2510`) on `master` `382121def1` (`36 files changed, 359 insertions(+),
255 deletions(-)`, zero mode changes, LF-only):

- **`share/libc/stdlib.h`:** replaces the misspelled in-comment `#if` directives with an outer
  `#if __STDC_VERSION__ == 201112L` / `#else` / `#endif` split. Under C11, `aligned_alloc` keeps
  its two C11 preconditions and two behaviors (`allocation`, `no_allocation`). Under C17/C23/C2y,
  it has no preconditions and three complete, disjoint behaviors (`allocation`, `no_allocation`,
  `no_allocation_invalid_align`).
- **New regression test `tests/libc/aligned_alloc.c` (4 oracles):**
  - `OPT 0` (`-std=c11 -wp -wp-par 1 -wp-prover qed -wp-smoke-tests -wp-fct aligned_alloc`): fails
    on unpatched `master` (`17 goals scheduled`, `[Failed] (Doomed)
    typed_aligned_alloc_wp_smoke_no_allocation_invalid_align_assumes (Qed)`, `Smoke Tests: 3 / 4`),
    passes after (`13 goals scheduled`, `Smoke Tests: 3 / 3`, both `complete` and `disjoint`
    behaviors proved by Qed).
  - `OPT 1` (`-std=c17 -wp ... -wp-smoke-tests`): verifies C17 retains all three behaviors with
    `Smoke Tests: 3 / 3` (and Alt-Ergo proves `complete behaviors` in 13ms).
  - `OPT 2` (`-std=c11 -eva -eva-use-spec aligned_alloc`): verifies invalid `alignment_modulo` on
    `aligned_alloc(8, 12)` and invalid `valid_alignment` on `aligned_alloc(3, 16)`.
  - `OPT 3` (`-std=c17 -eva -eva-use-spec aligned_alloc`): verifies zero invalid preconditions and
    proves `p3 == \null` and `errno == EINVAL` on `aligned_alloc(3, 16)`.
- **Downstream oracle updates:**
  - `plugins/e-acsl/tests/memory/oracle/{gen_memalign.0.c,memalign.0.res.oracle}`: restores the
    clean 2-behavior C11 contract (`__e_acsl_contract_init(2UL)`, removing the contradictory
    `no_allocation_invalid_align` behavior and redundant `assumes valid_alignment`) and updates
    `stdlib.h` line numbers by `+12`.
  - Pure `+12` `stdlib.h` line-number shifts in `plugins/eva/tests/builtins/oracle/linked_list.{0,1,2}.res.oracle`,
    `plugins/wp/tests/wp_acsl/oracle{,_qualif}/terminates_call_options.{0,1}.res.oracle`, and 11
    other `plugins/e-acsl/tests/{builtin,concurrency,format,memory,temporal}` tests.
- **Validation on `framac-eva-audit-trial:382121d` (`382121def1`) and `framac-analysis:latest`
  (`34.0~beta`):**
  - Standalone reproducer (`94-libc-aligned-alloc-stdc-version-typo.sh`): exits `1` (`RESULT: bug
    present (2 of 4 checks fail)`) on both unpatched `34.0~beta` and unpatched `master`
    `382121def1`; exits `0` (`RESULT: fixed`) on patched `master`.
  - `git apply --check` and `git am --keep-non-patch` apply cleanly on stock `382121def1`.
  - `tests/libc/aligned_alloc.c` fails on unpatched `master` and passes after the patch.
  - All tested suites pass with zero diffs: `tests/libc`, `plugins/eva/tests/builtins`,
    `plugins/wp/tests/wp_acsl` (default + `terminates_call_options` `qualif`), `plugins/e-acsl/tests`
    (all default tests), `plugins/instantiate/tests/stdlib`, `plugins/rte/tests/basic`,
    `tests/syntax`, `tests/spec`, `tests/pretty_printing`, and `tests/variadic`.
  - `./dev/check-files.sh -p HEAD~1` could not execute in `framac-eva-audit-trial:382121d` because
    `ocp-indent.dynlink` and `headache` are absent from the image; all `.gitattributes` properties
    (`eol=lf`, EOF newline, valid UTF-8, clean `git diff --check` on `share/libc/stdlib.h` and
    `tests/libc/aligned_alloc.c`, unchanged `CEA_LGPL` header) were checked directly.

## Duplicate check

Read-only GitLab API searches on `pub/frama-c` (issues and merge requests, all states) for
`aligned_alloc`, `STDC__VERSION`, `STDC_VERSION`, and `is_valid_alignment`, plus local checks of
[`./README.md`](./README.md) and [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md): zero
duplicates (only unrelated closed issues `#528` and `#582`).
