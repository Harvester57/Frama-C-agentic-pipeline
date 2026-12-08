# [libc] aligned_alloc: fix __STDC_VERSION__ macro typos and C11/C17 split

- Source branch: `fix/libc-aligned-alloc-stdc-version-typo` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/94-libc-aligned-alloc-stdc-version-typo.patch`](../patches/94-libc-aligned-alloc-stdc-version-typo.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/stdlib.h:537-578`, the `aligned_alloc` specification correctly tests
`__STDC_VERSION__ == 201112L` for its C11 preconditions, but misspells the macro as
`__STDC__VERSION` (lines 546, 550) and `__STDC_VERSION` (lines 560, 567). Because undefined
identifiers evaluate to 0 in `#if` directives, the C17-only clauses remain active under default
C11 mode, creating a contradictory hybrid contract where the invalid-alignment behavior directly
contradicts the C11 valid-alignment precondition and fails WP smoke tests as doomed.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <stdlib.h>

void *aligned_alloc(size_t alignment, size_t size) {
  return (void *)1;
}
```

```sh
frama-c -no-unicode -print -print-libc repro.c
frama-c -no-unicode -wp -wp-par 1 -wp-prover qed -wp-smoke-tests -wp-fct aligned_alloc repro.c
```

- **Before:** under default C11 mode, `aligned_alloc` keeps both the C11 preconditions (`is_valid_alignment(alignment)`) and C17's `behavior no_allocation_invalid_align` (`assumes !is_valid_alignment(alignment)`). WP `-wp-smoke-tests` flags `no_allocation_invalid_align` as doomed and Qed vacuously proves its postconditions (`\result == \null` and `errno == EINVAL`) even though the body returns `(void *)1`.
- **Expected / after:** C11 mode keeps only the two C11 preconditions and two behaviors (`allocation`, `no_allocation`) with zero doomed behaviors; `-std=c17` keeps all three C17 behaviors without the C11 preconditions.

## Change

**`share/libc/stdlib.h`:**

- Replaces the four misspelled in-comment `#if` directives (and removes the leftover dead C11
  duplicate assumption on lines 546-548) with a clean `#if __STDC_VERSION__ == 201112L` / `#else` /
  `#endif` split outside the ACSL comment.
- Under C11, `aligned_alloc` has its two C11 preconditions and two complete, disjoint behaviors
  (allocation and no-allocation). Under C17 and later standards, it has no preconditions and three
  complete, disjoint behaviors (allocation, no-allocation, and invalid-alignment).
- Moving `#if` / `#else` / `#endif` outside the comment avoids a 7-line location drift in
  `logic_preprocess.mll` for the rest of `stdlib.h` when `gcc -E` collapses the skipped 8-line
  invalid-alignment behavior into a single `#line` directive inside an ACSL comment.

**New test `tests/libc/aligned_alloc.c` (with 4 oracles):**

- Checks `aligned_alloc` under both `-std=c11` and `-std=c17` with WP Qed smoke tests (confirming
  zero doomed behaviors and the expected C11 vs C17 behavior split) and Eva (confirming C11 flags
  non-multiple size and invalid alignment as invalid preconditions, whereas C17 accepts them and
  proves null return with `EINVAL` for invalid alignment).

**Updated existing oracles:**

- `plugins/e-acsl/tests/memory/oracle/gen_memalign.0.c` and `memalign.0.res.oracle`: restores the
  clean two-behavior C11 contract for `aligned_alloc` (removing the contradictory invalid-alignment
  behavior introduced by commit `99de6e36`) and updates `stdlib.h` line numbers by +12.
- Pure +12 line-number shifts in `stdlib.h` below `aligned_alloc` in
  `plugins/eva/tests/builtins/oracle/linked_list.{0,1,2}.res.oracle`,
  `plugins/wp/tests/wp_acsl/oracle{,_qualif}/terminates_call_options.{0,1}.res.oracle`, and 11
  other `plugins/e-acsl/tests` oracle pairs (`builtin`, `concurrency`, `format`, `memory`, and
  `temporal`).

## Testing

Validated on upstream `master` at `28dbd8c23b` (rebased from `382121def1` with refreshed E-ACSL oracles, 34 files total; Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41):

- **ptests on `master` `28dbd8c23b`:** full `tests/libc`, `plugins/eva/tests/builtins`, `plugins/wp/tests/wp_acsl`, and `plugins/e-acsl/tests` pass cleanly with zero diffs. Stacks cleanly in `share/libc/stdlib.h` with the sibling `realpath` fix (`fix/libc-realpath-overlapping-behaviors`); whichever lands second regenerates the two shared E-ACSL oracles (`hidden_malloc` and `t_fun_lib`).

- **Standalone reproducer (`94-libc-aligned-alloc-stdc-version-typo.sh`):** fails before on both
  `master` `382121def1` and `34.0~beta` (2 of 4 checks fail, exit 1); passes after installing the
  patch (4 of 4 ok, exit 0).
- **New test on unpatched `master`:** `tests/libc/aligned_alloc.c` fails on unpatched `master`
  (reports the doomed invalid-alignment behavior and 3 / 4 smoke tests under C11) and passes with
  the patch.
- **ptests (default configuration):** `tests/libc`, `plugins/eva/tests/builtins`,
  `plugins/wp/tests/wp_acsl` (plus `terminates_call_options.c` under `qualif`),
  `plugins/e-acsl/tests`, `plugins/instantiate/tests/stdlib`, `plugins/rte/tests/basic`,
  `tests/syntax`, `tests/spec`, `tests/pretty_printing`, and `tests/variadic` all pass with zero
  diffs.
- **Patch hygiene:** `git apply --check` and `git am --keep-non-patch` apply cleanly on stock
  `382121def1` with zero mode changes; all 36 changed files use LF line endings, trailing newline,
  and valid UTF-8, and `git diff --check` is clean on `share/libc/stdlib.h` and
  `tests/libc/aligned_alloc.c`.
- **Not run:** `./dev/check-files.sh -p HEAD~1` (`ocp-indent.dynlink` and `headache` are not
  installed in the container image; `CEA_LGPL` header on `share/libc/stdlib.h` is untouched and
  all new/oracle files match `header_spec: .ignore`), and unrelated test suites that do not
  reference `stdlib.h` line numbers.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
