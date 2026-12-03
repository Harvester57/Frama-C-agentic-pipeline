# [Libc] `aligned_alloc` contract misspells `__STDC_VERSION__`, leaving C17 behaviors active and contradictory under C11

<!-- Everything below this line is the issue description. -->

### Summary

In Frama-C's libc header `share/libc/stdlib.h`, the `aligned_alloc` contract guards its C11
preconditions with `#if __STDC_VERSION__ == 201112L`, but misspells the macro in four subsequent
directives as `__STDC__VERSION` and `__STDC_VERSION`. Because undefined identifiers evaluate to 0
in `#if` directives, the C17-only clauses remain active even under Frama-C's default C11 mode. This
produces a contradictory hybrid contract containing both C11's valid-alignment precondition and
C17's invalid-alignment behavior, so WP flags that behavior as doomed and Qed proves its
postconditions vacuously.

### Steps to reproduce the issue

`repro.c`:

```c
#include <stdlib.h>

void *aligned_alloc(size_t alignment, size_t size) {
  return (void *)1;
}
```

```sh
frama-c -no-unicode -print -print-libc repro.c
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct aligned_alloc -wp-bhv no_allocation_invalid_align repro.c
frama-c -no-unicode -wp -wp-par 1 -wp-prover qed -wp-smoke-tests \
  -wp-fct aligned_alloc repro.c
```

### Expected behaviour

Under default C11 mode (`-std=c11`), the `aligned_alloc` contract includes the two C11
preconditions and only the allocation and no-allocation behaviors (without the C17 invalid-alignment
behavior or redundant alignment assumptions). WP `-wp-smoke-tests` reports no doomed behavior.
Under `-std=c17` (and later standards), the C11 preconditions are omitted and all three behaviors
(allocation, no-allocation, and invalid-alignment) are active and consistent.

### Actual behaviour

Excerpt of `frama-c -no-unicode -print -print-libc repro.c` under default C11 mode (both C11
preconditions and C17 behaviors are present simultaneously):

```text
/*@ requires valid_alignment: is_valid_alignment(alignment);
    requires alignment_modulo: size % alignment == 0;
    assigns __fc_heap_status, \result, __fc_errno;
    assigns __fc_heap_status \from size, __fc_heap_status;
    assigns \result \from (indirect: size), (indirect: __fc_heap_status);
    assigns __fc_errno \from (indirect: size), (indirect: __fc_heap_status);
    allocates \result;
    
    behavior allocation:
      assumes can_allocate: is_allocable(size);
      assumes valid_alignment: is_valid_alignment(alignment);
      ensures allocation: \fresh{Old, Here}(\result,\old(size));
      ensures alignment: \aligned(\result,\old(alignment));
      ensures errno_same: __fc_errno == \old(__fc_errno);
      assigns __fc_heap_status, \result;
      assigns __fc_heap_status \from size, __fc_heap_status;
      assigns \result \from (indirect: size), (indirect: __fc_heap_status);
    
    behavior no_allocation:
      assumes cannot_allocate: !is_allocable(size);
      assumes valid_alignment: is_valid_alignment(alignment);
      ensures null_result: \result == \null;
      ensures errno_set: __fc_errno == 12;
      assigns \result;
      assigns \result \from \nothing;
      allocates \nothing;
    
    behavior no_allocation_invalid_align:
      assumes cannot_allocate: !is_valid_alignment(alignment);
      ensures null_result: \result == \null;
      ensures errno_set: __fc_errno == 22;
      assigns \result;
      assigns \result \from \nothing;
      allocates \nothing;
    
    complete behaviors no_allocation_invalid_align, no_allocation, allocation;
    disjoint behaviors no_allocation_invalid_align, no_allocation, allocation;
 */
void *aligned_alloc(size_t alignment, size_t size)
```

WP Qed vacuously proves both postconditions of `no_allocation_invalid_align` despite the body
returning `(void *)1` without touching `errno`:

```text
[kernel] Parsing repro.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] repro.c:3: Warning: Unsupported frees/allocates clause (skipped)

Goal Post-condition for 'no_allocation_invalid_align' 'null_result' in 'aligned_alloc':
Prove: true.

------------------------------------------------------------

Goal Post-condition for 'no_allocation_invalid_align' 'errno_set' in 'aligned_alloc':
Prove: true.

------------------------------------------------------------

Goal Assigns for 'no_allocation_invalid_align' nothing in 'aligned_alloc':
Effect at line 4
Prove: true.

------------------------------------------------------------
[wp] repro.c:3: Warning: 
  Memory model hypotheses for function 'aligned_alloc':
  /*@ behavior wp_typed:
        ensures \separated(\result, &__fc_errno); */
  void *aligned_alloc(size_t alignment, size_t size);
```

With `-wp -wp-par 1 -wp-prover qed -wp-smoke-tests -wp-fct aligned_alloc`:

```text
[kernel] Parsing repro.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] FRAMAC_SHARE/libc/stdlib.h:542: Warning: 
  Unsupported frees/allocates clause (skipped)
[wp] FRAMAC_SHARE/libc/stdlib.h:556: Warning: \aligned not yet implemented
[wp] FRAMAC_SHARE/libc/stdlib.h:555: Warning: 
  Allocation not yet implemented
  (allocation: \fresh{Old, Here}(\at(\result,wp:post),\at(size,wp:pre)))
[wp] repro.c:3: Warning: Unsupported frees/allocates clause (skipped)
[wp] 17 goals scheduled
[wp] [Unknown] typed_aligned_alloc_allocation_ensures_allocation (Qed) (Degenerated)
[wp] [Unknown] typed_aligned_alloc_allocation_ensures_alignment (Qed) (Degenerated)
[wp] [Unknown] typed_aligned_alloc_no_allocation_ensures_null_result (Qed)
[wp] [Unknown] typed_aligned_alloc_no_allocation_ensures_errno_set (Qed)
[wp] [Failed] (Doomed) typed_aligned_alloc_wp_smoke_no_allocation_invalid_align_assumes (Qed)
[wp] repro.c:3: Warning: Failed smoke-test
[wp] [Cache] not used
[wp] Proved goals:   14 / 19
  Terminating:     1
  Unreachable:     1
  Qed:            12
  Failed:          1
  Unknown:         4
  Smoke Tests:     3 / 4
[wp] repro.c:3: Warning: 
  Memory model hypotheses for function 'aligned_alloc':
  /*@ behavior wp_typed:
        ensures \separated(\result, &__fc_errno); */
  void *aligned_alloc(size_t alignment, size_t size);
```

Exit status: 0 for all three commands. The same contract, vacuous proofs, and failed smoke test
reproduce on `34.0~beta (Selenium)`.

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium)
- Plug-in used: kernel (Frama-C libc), WP
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `share/libc/stdlib.h:537-578` (on `382121def1`), line 538 correctly tests
`__STDC_VERSION__ == 201112L`, whereas the four preprocessor guards inside the contract misspell
the macro name:

```c
/*@
#if __STDC_VERSION__ == 201112L
    requires valid_alignment: is_valid_alignment(alignment);
    requires alignment_modulo: size % alignment == 0;
  #endif
    ...
    behavior allocation:
      #if __STDC__VERSION == 201112L
      assumes valid_alignment: is_valid_alignment(alignment);
      #endif
      assumes can_allocate: is_allocable(size);
      #if __STDC__VERSION != 201112L
      assumes valid_alignment: is_valid_alignment(alignment);
      #endif
    ...
    behavior no_allocation:
      assumes cannot_allocate: !is_allocable(size);
      #if __STDC_VERSION != 201112L
      assumes valid_alignment: is_valid_alignment(alignment);
      #endif
    ...
    #if __STDC_VERSION != 201112L
    behavior no_allocation_invalid_align:
      assumes cannot_allocate: !is_valid_alignment(alignment);
    ...
    #endif
*/
```

Lines 546 and 550 write `__STDC__VERSION`, and lines 560 and 567 write `__STDC_VERSION`. In `#if`
directives, undefined identifiers expand to 0, so line 546 is always false (which also hid the
leftover C11 duplicate of the valid-alignment assumption from lines 546-548) and lines 550, 560,
and 567 are always true regardless of `-std`. A search across the entire repository confirms no
other `__STDC_VERSION__` typo exists in `share/libc/` or elsewhere.

Note that this defect also leaked into `plugins/e-acsl/tests/memory/oracle/gen_memalign.0.c` when
the directives were moved inside the ACSL comment in commit `99de6e36`: E-ACSL generates 3-behavior
instrumentation for `aligned_alloc` under default C11 mode.

**Fix.** Split the C11 and non-C11 contracts with `#if __STDC_VERSION__ == 201112L` / `#else` /
`#endif` outside the `/*@ ... */` comment (giving C11 the two-behavior contract with C11
preconditions, and C17+ the three-behavior contract with the invalid-alignment behavior).

Keeping `#if __STDC_VERSION__ != 201112L` inside `/*@ ... */` around the 8-line invalid-alignment
behavior triggers a separate line-counting interaction in `logic_preprocess.mll`: when `gcc -E`
skips 8 consecutive lines inside an annotation comment, it emits a single `#line` directive instead
of 8 blank lines, which shifts reported line numbers for the rest of `stdlib.h` by 7 lines in C11
mode. Placing `#if` / `#else` / `#endif` outside the comment avoids that line drift and keeps all
reported locations in `stdlib.h` exact under both C11 and C17+. A merge request with a regression
test and updated oracles follows.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
