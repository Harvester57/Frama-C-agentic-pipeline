# Frama-C libc: `realpath` overlapping `filesystem_error` behavior proves `\false` in WP and dead-ends in Eva (draft 93)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/93-libc-realpath-overlapping-behaviors-issue.md`](./filing/93-libc-realpath-overlapping-behaviors-issue.md)
- **MR text:** [`./filing/93-libc-realpath-overlapping-behaviors-mr.md`](./filing/93-libc-realpath-overlapping-behaviors-mr.md)
- **Patch:** [`./patches/93-libc-realpath-overlapping-behaviors.patch`](./patches/93-libc-realpath-overlapping-behaviors.patch)
- **Reproducer:** [`./repro/93-libc-realpath-overlapping-behaviors.sh`](./repro/93-libc-realpath-overlapping-behaviors.sh) ([`./repro/93-libc-realpath-overlapping-behaviors.c`](./repro/93-libc-realpath-overlapping-behaviors.c))

**Status:** full filing package validated on `master` `382121def1` (`35.0~~dev`) and `34.0~beta` (`Selenium`); **not filed** (filing remains paused pending maintainer response in [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)). High-severity WP and Eva soundness/completeness defect in `share/libc/stdlib.h`.

## Summary

In `share/libc/stdlib.h:1088-1141` (identical on `34.0~beta` and `master` `382121def1`), `realpath` declares `behavior filesystem_error` with `assumes valid_file_name: valid_read_string(file_name);` and no disjointness guard. Because ACSL behaviors whose `assumes` clauses hold are conjoined, `filesystem_error` activates simultaneously with `resolved_name_buffer`, `allocate_resolved_name`, and `not_enough_memory` on every call passing a valid path. This causes WP (Qed alone) to prove `\false` after buffer or out-of-memory calls and to prove `\result == \null` unconditionally on allocating calls, and causes Eva (using the header spec without `stdlib.c`) to emit `[eva:ensures-false]` and mark callers `NON TERMINATING FUNCTION`.

## Diagnosis

Inspecting `share/libc/stdlib.h:1088-1141` on `382121def1` reveals three coupled defects:

1. **Overlapping contradictory `filesystem_error` behavior (`stdlib.h:1104-1138`):**
   - With `resolved_name_buffer` (`\valid(resolved_name + (0 .. PATH_MAX-1))`): conjoins `\result == resolved_name` (`stdlib.h:1130`) and `\result == \null` (`stdlib.h:1136`), contradicting buffer validity.
     - **WP:** Qed proves `check \false` immediately and `-wp-smoke-tests` flags the call `(Doomed)`.
     - **Eva (without `stdlib.c`):** emits `[eva:ensures-false] FRAMAC_SHARE/libc/stdlib.h:1136`, marks the caller `NON TERMINATING FUNCTION`, and silently drops every statement after `realpath` (previously visible in upstream's own `plugins/e-acsl/tests/temporal/oracle/t_fun_lib.0.res.oracle:76-79`).
   - With `not_enough_memory` (`resolved_name == \null && !is_allocable(PATH_MAX)`): conjoins `errno == ENOMEM` (`stdlib.h:1118`) and `errno \in {EACCES, EIO, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR}` (`stdlib.h:1138`), an immediate arithmetic contradiction (`12` vs `{2, 5, 13, 20, 36, 40}`). WP (Qed) proves `check \false` and `-wp-smoke-tests` flags the call `(Doomed)`.
   - With `allocate_resolved_name` (`resolved_name == \null && is_allocable(PATH_MAX)`): conjoins `\fresh(\result, PATH_MAX)` (`stdlib.h:1110`) and `\result == \null` (`stdlib.h:1136`). Even though WP currently ignores `\fresh` hypotheses, `filesystem_error` forces WP (Qed) to prove `\result == \null` unconditionally, making any `if (r != NULL)` success branch dead.
2. **Default `assigns` omits `\result` (`stdlib.h:1094-1095`):**
   - `assigns \result[0 .. PATH_MAX-1], resolved_name[0 .. PATH_MAX-1]` assigns the pointed-to array rather than `\result` itself (the only specification in `share/libc/` writing `assigns \result[...]`).
   - Triggers `[eva:assigns:missing-result]`, `[wp:pedantic-assigns]`, and `[inout] failed to interpret assigns clause '*(\result + (0 .. 4096 - 1))'` (also present in `plugins/e-acsl/tests/memory/oracle/hidden_malloc.0.res.oracle` and `t_fun_lib.0.res.oracle`).
3. **Missing `errno` in `not_enough_memory` `assigns` (`stdlib.h:1116-1118`):**
   - Writes `assigns \result \from \nothing;` while ensuring `errno == ENOMEM;`.

## Design choices

Two idioms exist in `share/libc/` for nondeterministic OS failures:

- **`Frama_C_entropy_source` behavior guards** (used in `unistd.h:read` and `termios.h:tcgetattr`): rejected here because adding `Frama_C_entropy_source` to `assumes`/`assigns` pollutes WP callers with extra `volatile` frame obligations and breaks E-ACSL linking in programs that do not link `__fc_builtin.c` (including `hidden_malloc.c` and `t_fun_lib.c`).
- **Disjoint input-partitioned behaviors with `\result`-guarded postconditions** (matching `netdb.h:getaddrinfo` and consistent with `share/libc/stdlib.c:191-220`): chosen.
  - Partitions inputs via `file_name == \null` vs `file_name != \null`, `resolved_name == \null` vs `resolved_name != \null`, and `is_allocable(PATH_MAX)` vs `!is_allocable(PATH_MAX)`, enabling `complete behaviors;` and `disjoint behaviors;`.
  - Uses `\result != \null ==> \fresh(\result, PATH_MAX)` in a dedicated `allocation:` clause so WP's ignoring of `\fresh` does not discard `valid_string(\result)` or `errno \in {...}`.
  - Keeps no top-level `allocates \result;` on the default behavior: empirical testing showed that adding `allocates \result;` causes WP to emit `Unsupported allocates/frees clause` and discard all call postconditions.
  - Allows `{ENOMEM, EACCES, EIO, ELOOP, ENAMETOOLONG, ENOENT, ENOTDIR}` in `not_enough_memory` because filesystem errors may occur before allocation (matching POSIX and `share/libc/stdlib.c:200-216`).

## Fix and validation

[`./patches/93-libc-realpath-overlapping-behaviors.patch`](./patches/93-libc-realpath-overlapping-behaviors.patch) is one commit (`4650929dba`) on `master` `382121def1`:

- Updates `realpath` in `share/libc/stdlib.h`.
- Adds `tests/libc/realpath.c` with WP (`realpath.0.res.oracle`) and Eva (`realpath.1.res.oracle`) configurations.
- Updates the only two affected existing E-ACSL test oracles (`plugins/e-acsl/tests/memory/oracle/*hidden_malloc*` and `plugins/e-acsl/tests/temporal/oracle/*t_fun_lib*`), clearing their pre-existing `eva:assigns:missing-result`, `eva:ensures-false`, and `inout` warnings.
- **Standalone reproducer (`93-libc-realpath-overlapping-behaviors.sh`):**
  - Unpatched `master` `382121def1` (`framac-eva-audit-trial:382121d`): `RESULT: bug present (5 of 5 checks fail)`, exit `1`.
  - Unpatched `34.0~beta` (`framac-analysis:latest`): `RESULT: bug present (5 of 5 checks fail)`, exit `1`.
  - Patched `master` `382121def1` (`git am --keep-non-patch` + `dune build @install` + `dune install`): `RESULT: fixed`, exit `0`.
- **Non-vacuity and functional WP checks (Alt-Ergo + Z3 on patched `382121def1`):**
  - 10/10 positive functional checks proved (`buf_result_or_null`, `buf_ok_str`, `buf_err_errno`, `local_result_or_null`, `null_ok_str`, `null_err_errno`, `nomem_null`, `nomem_errno`, `null_fn_res`, `main_ok`: 2 Qed, 8 Z3 in 4-21ms).
  - 0/10 `\false` checks proved across all branches (`buf`, local `buf`, `NULL` resolved, `!is_allocable`, `NULL` filename, `main`: 10/10 Timeout under Alt-Ergo + Z3).
  - `-wp-smoke-tests` (Alt-Ergo + Z3): 0 doomed `realpath` calls.
- **Upstream test suites:**
  - `tests/libc/realpath.c` fails on unpatched `382121def1` (both WP and Eva oracles fail) and passes with the patch.
  - Full `./dev/test.sh -p tests/libc`: passes (0 existing oracle diffs, including `fc_libc`, `stdlib_c`, `stdlib_h`).
  - Full `./dev/test.sh -p plugins/e-acsl/tests` (default): passes.
  - `./dev/test.sh -c dev -p plugins/e-acsl/tests/memory/hidden_malloc.c plugins/e-acsl/tests/temporal/t_fun_lib.c` (compile + execute): passes.
- **Patch & lint hygiene:**
  - `git apply --check` and `git am --keep-non-patch` succeed cleanly on pristine `382121def1`; zero file-mode changes (`create mode 100644` for all new files); no other patch in [`./patches/`](./patches/README.md) modifies `share/libc/stdlib.h`.
  - `./dev/check-files.sh -p HEAD~1` could not run inside `framac-eva-audit-trial:382121d` because `ocp-indent.dynlink` and `headache` are not installed in that image; verified `.gitattributes` (`eol: lf`, `check-eoleof`, `check-utf8`, `header_spec`), `git diff --check` on non-oracle files, UTF-8/LF/EOF/trailing-whitespace checks directly (all clean).

## Duplicate check

- Local search across [`./README.md`](./README.md), [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and all existing drafts under `docs/upstream/frama-c/`: zero matches for `realpath`.
- Live read-only GitLab API search on `pub/frama-c` (2026-12-02):
  - `GET /api/v4/projects/pub%2Fframa-c/issues?search=realpath&state=all&per_page=20` -> HTTP 200, `X-Total: 0`, `[]`.
  - `GET /api/v4/projects/pub%2Fframa-c/merge_requests?search=realpath&state=all&per_page=20` -> HTTP 200, `X-Total: 0`, `[]`.
