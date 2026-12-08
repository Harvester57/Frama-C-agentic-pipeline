# [libc] realpath: merge filesystem_error into disjoint behaviors and fix assigns

- Source branch: `fix/libc-realpath-overlapping-behaviors` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/93-libc-realpath-overlapping-behaviors.patch`](../patches/93-libc-realpath-overlapping-behaviors.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/stdlib.h` (lines 1088-1141), `realpath` defines a `filesystem_error` behavior that assumes only `valid_read_string(file_name)`. Because active ACSL behaviors are conjoined, it overlaps with `resolved_name_buffer`, `allocate_resolved_name`, and `not_enough_memory` on every call with a valid path. WP (Qed alone) therefore proves `\false` after buffer-based calls and out-of-memory calls, proves that calls with a NULL output buffer always return NULL, and flags calls as doomed under `-wp-smoke-tests`; Eva (without `stdlib.c`) emits `eva:ensures-false` and marks callers non-terminating. In addition, the default `assigns` clause writes `\result[0 .. PATH_MAX-1]` instead of assigning `\result` itself (causing `eva:assigns:missing-result`, `wp:pedantic-assigns`, and `inout` warnings), and `not_enough_memory` omits `errno` from its `assigns` clause.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <errno.h>
#include <limits.h>
#include <stdlib.h>

/*@ requires valid_read_string(path); requires \valid(buf + (0 .. PATH_MAX - 1)); */
void with_buffer(const char *path, char *buf) {
  char *r = realpath(path, buf);
  (void)r;
  //@ check unreachable_buf: \false;
}

/*@ requires valid_read_string(path); */
void with_null_any(const char *path) {
  char *r = realpath(path, NULL);
  //@ check always_null: r == \null;
}

int main(void) {
  char buf[PATH_MAX];
  char *r = realpath("/bin/ls", buf);
  if (r != NULL) { /*@ check ok_ptr: r == &buf[0]; */ }
  //@ check unreachable_main: \false;
  return 0;
}
```

```sh
frama-c -no-unicode repro.c -wp -wp-par 1 -wp-prover none -wp-print -wp-prop unreachable_buf,always_null
frama-c -no-unicode repro.c -eva -main main
```

- **Before:** WP Qed proves both `unreachable_buf` (`\false`) and `always_null` (`r == \null`), and Eva emits `eva:ensures-false` and marks `main` non-terminating.
- **Expected / after:** neither WP check is proved, and Eva terminates normally with `r` in `{NULL, &buf[0]}`, proving `ok_ptr` and reaching `unreachable_main`.

## Change

**`share/libc/stdlib.h`:**

- Removes the overlapping `filesystem_error` behavior and folds its error postconditions into the three non-null `file_name` behaviors using `\result`-guarded implications (matching `getaddrinfo` in `share/libc/netdb.h` and consistent with the stub in `share/libc/stdlib.c`).
- Dispatches the four behaviors on nullness of `file_name` and `resolved_name` plus `is_allocable(PATH_MAX)` (as `getaddrinfo` does, since the preconditions already enforce string and buffer validity) and adds `complete behaviors` and `disjoint behaviors`.
- Replaces `\result[0 .. PATH_MAX-1]` with `\result` in the default `assigns` clause, adds `allocates \nothing` to `null_file_name`, and adds `errno` (and filesystem error codes alongside ENOMEM, matching `stdlib.c`) to `not_enough_memory`.
- Leaves the default behavior without a top-level `allocates \result` clause (matching the original header), because adding one causes WP to emit an unsupported-allocates warning and drop the call postconditions.

**New test `tests/libc/realpath.c` (with WP and Eva oracles):**

- Verifies under WP (`-wp -wp-par 1 -wp-prover none -wp-print`) that `\false` after buffer and out-of-memory calls and unconditional NULL return on allocating calls are no longer proved by Qed, with no pedantic-assigns warning on `realpath`.
- Verifies under Eva (`-eva -main main`, without `stdlib.c`) that `main` terminates normally with `r` in `{NULL, &buf[0]}`, proves the non-null pointer equality check, reaches the trailing check, and emits no `missing-result`, `ensures-false`, or `inout` warnings.

**Updated E-ACSL oracles (`plugins/e-acsl/tests/memory/oracle/*hidden_malloc*`, `plugins/e-acsl/tests/temporal/oracle/*t_fun_lib*`):**

- Reflects the updated `realpath` contract in the generated wrappers and eliminates the pre-existing `eva:assigns:missing-result`, `eva:ensures-false`, and `inout` warnings from those oracles.

## Testing

Validated on a build of `master` `28dbd8c23b` (originally drafted on `382121def1`, Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41):

- **ptests on `master` `28dbd8c23b`:** `tests/libc`, `plugins/e-acsl/tests/memory`, and `plugins/e-acsl/tests/temporal` pass cleanly with zero unintended diffs. Stacks cleanly in `share/libc/stdlib.h` with the sibling `aligned_alloc` fix (`fix/libc-aligned-alloc-stdc-version-typo`); whichever lands second regenerates the two shared E-ACSL oracles (`hidden_malloc` and `t_fun_lib`).

- **Standalone reproducer (`93-libc-realpath-overlapping-behaviors.sh`):** fails all 5 checks before on both `382121def1` and `34.0~beta` (exit 1); passes all 5 checks after installing the patch on `382121def1` (exit 0).
- **Non-vacuity and functional WP checks (Alt-Ergo + Z3):** 10/10 positive postcondition checks proved across buffer, NULL-buffer, out-of-memory, and NULL-filename calls; 0/10 `\false` checks proved across all success and error branches; `-wp-smoke-tests` reports 0 doomed `realpath` calls.
- **New test on unpatched `master`:** `tests/libc/realpath.c` fails on unpatched `382121def1` (both WP and Eva oracles fail) and passes with the patch.
- **ptests:** full `tests/libc` (default configuration, zero existing oracle diffs), full `plugins/e-acsl/tests` (default configuration, with the two expected oracle updates above), and `dev` configuration (compile + run) on `hidden_malloc.c` and `t_fun_lib.c` all pass.
- **Hygiene:** `git apply --check` and `git am --keep-non-patch` succeed cleanly on `382121def1` with zero mode changes (`create mode 100644`); `git diff --check` on non-oracle files and `.gitattributes` UTF-8/LF/EOF checks are clean.
- **Not run:** `./dev/check-files.sh -p HEAD~1` (the container image used for this build lacks `ocp-indent.dynlink` and `headache`) and unrelated plugin test suites outside `tests/libc` and `plugins/e-acsl/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
