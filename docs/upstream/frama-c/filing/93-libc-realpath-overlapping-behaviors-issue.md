# [Libc] `realpath` contract proves `\false` in WP and dead-ends in Eva due to overlapping `filesystem_error` behavior

<!-- Everything below this line is the issue description. -->

### Summary

In Frama-C's libc header `share/libc/stdlib.h`, the contract for `realpath` defines a `filesystem_error` behavior whose sole assumption is `valid_read_string(file_name)`. Because ACSL behaviors whose assumptions hold are conjoined rather than exclusive, this behavior is active simultaneously with `resolved_name_buffer`, `allocate_resolved_name`, and `not_enough_memory` on every call with a valid `file_name`. As a result, WP (Qed alone) proves `\false` after calls with a caller buffer or under allocation failure, proves that calls with a NULL output buffer always return NULL, and flags calls as doomed under `-wp-smoke-tests`; Eva (when using the specification directly) emits an `ensures-false` warning and marks the caller non-terminating. In addition, the default `assigns` clause omits `\result` itself (writing `\result[0 .. PATH_MAX-1]` instead) and `not_enough_memory` omits `errno` from its `assigns` clause.

### Steps to reproduce the issue

`repro.c`:

```c
#include <errno.h>
#include <limits.h>
#include <stdlib.h>

/*@
  requires valid_read_string(path);
  requires \valid(buf + (0 .. PATH_MAX - 1));
*/
void with_buffer(const char *path, char *buf) {
  char *r = realpath(path, buf);
  (void)r;
  //@ check unreachable_buf: \false;
}

/*@
  requires valid_read_string(path);
  requires !is_allocable(PATH_MAX);
*/
void with_null_nomem(const char *path) {
  errno = 0;
  char *r = realpath(path, NULL);
  (void)r;
  //@ check unreachable_nomem: \false;
}

/*@ requires valid_read_string(path); */
void with_null_any(const char *path) {
  char *r = realpath(path, NULL);
  //@ check always_null: r == \null;
}

int main(void) {
  char buf[PATH_MAX];
  char *r = realpath("/bin/ls", buf);
  if (r != NULL) {
    //@ check ok_ptr: r == &buf[0];
  }
  //@ check unreachable_main: \false;
  return 0;
}
```

```sh
frama-c -no-unicode repro.c -wp -wp-par 1 -wp-prover none -wp-print -wp-prop unreachable_buf,unreachable_nomem,always_null
frama-c -no-unicode repro.c -wp -wp-par 1 -wp-prover qed -wp-smoke-tests -wp-fct with_buffer,with_null_nomem
frama-c -no-unicode repro.c -eva -main main
```

### Expected behaviour

- Under WP, none of `unreachable_buf`, `unreachable_nomem`, or `always_null` should be provable, and `-wp-smoke-tests` should report no doomed calls to `realpath`. Both success and failure outcomes should remain reachable when calling `realpath` with either a caller-provided buffer or a NULL output buffer.
- Under Eva (without `stdlib.c`), `main` should terminate normally with `r` in `{NULL, &buf[0]}`, prove `ok_ptr` valid, reach `unreachable_main` (reporting it invalid), and emit no `assigns:missing-result`, `ensures-false`, or `inout` interpretation warnings.

### Actual behaviour

WP (`-wp -wp-prover none -wp-print`) proves all three checks by Qed alone and emits a pedantic-assigns warning on `realpath`:

```text
[kernel] Parsing repro.c (with preprocessing)
[wp] Running WP plugin...
[kernel:annot:missing-spec] FRAMAC_SHARE/libc/stdlib.h:1140: Warning: 
  Neither code nor explicit exits and terminates for function realpath,
  generating default clauses. See -generated-spec-* options for more info.
[wp] Warning: Missing RTE guards
[wp] FRAMAC_SHARE/libc/stdlib.h:1110: Warning: 
  Allocation not yet implemented
  (allocation: \fresh{Old, Here}(\at(\result,wp:post),4096))
------------------------------------------------------------
  Function with_buffer
------------------------------------------------------------

Goal Check 'unreachable_buf' ("repro.c", line 12):
FRAMAC_SHARE/libc/stdlib.h:1110: warning from wp:
 - Warning: Ignored Hypothesis
   Reason: Allocation not yet implemented
(allocation: \fresh{Old, Here}(\at(\result,wp:post),4096))
Prove: true.

------------------------------------------------------------
------------------------------------------------------------
  Function with_null_any
------------------------------------------------------------

Goal Check 'always_null' ("repro.c", line 29):
FRAMAC_SHARE/libc/stdlib.h:1110: warning from wp:
 - Warning: Ignored Hypothesis
   Reason: Allocation not yet implemented
(allocation: \fresh{Old, Here}(\at(\result,wp:post),4096))
Prove: true.

------------------------------------------------------------
------------------------------------------------------------
  Function with_null_nomem
------------------------------------------------------------

Goal Check 'unreachable_nomem' ("repro.c", line 23):
FRAMAC_SHARE/libc/stdlib.h:1110: warning from wp:
 - Warning: Ignored Hypothesis
   Reason: Allocation not yet implemented
(allocation: \fresh{Old, Here}(\at(\result,wp:post),4096))
Prove: true.

------------------------------------------------------------
[wp:pedantic-assigns] FRAMAC_SHARE/libc/stdlib.h:1140: Warning: 
  No 'assigns \result \from ...' specification for function 'realpath'returning pointer type.
  Callers assumptions might be imprecise.
```

With `-wp -wp-prover qed -wp-smoke-tests`:

```text
[wp] 14 goals scheduled
[wp] [Failed] (Doomed) typed_realpath_wp_smoke_dead_call_s1 (Qed) (Stronger)
[wp] repro.c:10: Warning: Failed smoke-test
[wp] [Failed] (Doomed) typed_realpath_wp_smoke_dead_call_s8 (Qed) (Stronger)
[wp] repro.c:21: Warning: Failed smoke-test
[wp] [Cache] not used
[wp] Proved goals:   12 / 14
  Qed:            12
  Failed:          2
  Smoke Tests:     2 / 4
```

With `-eva -main main`:

```text
[kernel] Parsing repro.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] using specification for function realpath
[eva:libc:unsupported-spec] repro.c:34: Warning: 
  The specification of function 'realpath' is currently not supported by Eva.
  Consider adding 'FRAMAC_SHARE/libc/stdlib.c' to the analyzed source files.
[eva:assigns:missing-result] FRAMAC_SHARE/libc/stdlib.h:1140: Warning: 
  no 'assigns \result \from ...' clause specified for function realpath
[eva] repro.c:34: Warning: ignoring unsupported allocates clause
[eva:ensures-false] FRAMAC_SHARE/libc/stdlib.h:1136: Warning: 
  function realpath, behavior filesystem_error: this postcondition evaluates to
  false in this context. If it is valid, either a precondition was not verified
  for this call, or some assigns/from clauses are incomplete (or incorrect).
[inout] repro.c:34: Warning: 
  failed to interpret assigns clause '*(\result + (0 .. 4096 - 1))'
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  NON TERMINATING FUNCTION
```

All three commands exit with status 0 and reproduce identically on `34.0~beta (Selenium)` (differing only in WP's wording for the ignored `\fresh` hypothesis).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium)
- Plug-in used: WP, Eva, kernel (Frama-C libc)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `share/libc/stdlib.h` (lines 1088-1141 on `382121def1`), the contract of `realpath` has three coupled defects:

1. **Overlapping contradictory behaviors (lines 1104-1138):** the `filesystem_error` behavior assumes only `valid_read_string(file_name)`, with no predicate separating error cases from normal execution. Whenever `file_name` is a valid string, it is conjoined with whichever of the other three behaviors applies:
   - Against `resolved_name_buffer`, it conjoins `\result == resolved_name` with `\result == \null`, contradicting the validity precondition on `resolved_name` (this same `eva:ensures-false` warning also appears today in `plugins/e-acsl/tests/temporal/oracle/t_fun_lib.0.res.oracle`).
   - Against `not_enough_memory`, it conjoins `errno == ENOMEM` with `errno` belonging to `{EACCES, EIO, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR}`.
   - Against `allocate_resolved_name`, it conjoins `\fresh(\result, PATH_MAX)` with `\result == \null`, and even where WP ignores `\fresh`, it forces the return value to be NULL unconditionally.
2. **Missing `\result` in default `assigns` (lines 1094-1095):** the default behavior assigns `\result[0 .. PATH_MAX-1]` and `resolved_name[0 .. PATH_MAX-1]`, omitting `\result` itself. This triggers `eva:assigns:missing-result`, `wp:pedantic-assigns`, and `inout` failures (also visible in `plugins/e-acsl/tests/memory/oracle/hidden_malloc.0.res.oracle` and `t_fun_lib.0.res.oracle`).
3. **Missing `errno` in `not_enough_memory` `assigns` (lines 1116-1118):** the behavior assigns only `\result` while ensuring `errno` is set.

**Fix.** Remove the overlapping `filesystem_error` behavior and fold its error postconditions into the three non-null `file_name` behaviors via `\result`-guarded implications (matching the pattern used by `getaddrinfo` in `share/libc/netdb.h` and consistent with the stub in `share/libc/stdlib.c`), dispatch behaviors on nullness and `is_allocable(PATH_MAX)` so `complete behaviors` and `disjoint behaviors` hold, replace `\result[0 .. PATH_MAX-1]` with `\result` in the default `assigns`, and add `errno` to `not_enough_memory` (allowing either ENOMEM or a filesystem error, as in `stdlib.c`). Keeping the default `allocates` clause omitted avoids causing WP to discard all postconditions with an unsupported `allocates` warning. A merge request with a regression test (`tests/libc/realpath.c`) and updated E-ACSL oracles follows.

**Workaround.** For Eva, include `FRAMAC_SHARE/libc/stdlib.c` so the C stub is analyzed instead of the header specification (this does not help WP when using the `stdlib.h` contract).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
