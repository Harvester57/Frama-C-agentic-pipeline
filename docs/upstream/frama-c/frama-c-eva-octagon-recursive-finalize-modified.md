# Eva Octagons: `Domain.finalize_call` Ignores Recursion When Killing `post.modified`

- **Package:** `139`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (C-level false bottom / dead code with zero alarms on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/octagons.ml` (`Domain.finalize_call`, lines 1828–1833), interacting with `plugins/eva/src/engine/recursion.ml` (`revert`, lines 123–129) and `plugins/eva/src/engine/transfer_stmt.ml` (`do_one_call`, lines 419–422)
- **Filing text:** [`./filing/139-eva-octagon-recursive-finalize-modified-issue.md`](./filing/139-eva-octagon-recursive-finalize-modified-issue.md)
- **MR text:** [`./filing/139-eva-octagon-recursive-finalize-modified-mr.md`](./filing/139-eva-octagon-recursive-finalize-modified-mr.md)
- **Reproducer:** [`./repro/139-eva-octagon-recursive-finalize-modified.sh`](./repro/139-eva-octagon-recursive-finalize-modified.sh) ([`139-eva-octagon-recursive-finalize-modified.c`](./repro/139-eva-octagon-recursive-finalize-modified.c))
- **Patch:** [`./patches/139-eva-octagon-recursive-finalize-modified.patch`](./patches/139-eva-octagon-recursive-finalize-modified.patch)

## Diagnosis

In `plugins/eva/src/engine/transfer_stmt.ml` (lines 419–422), after a recursive call returns and `Domain.leave_scope` runs, the engine reverts the recursion substitution via `Option.map Recursion.revert recursion` and passes `recursion` to `Domain.finalize_call ~pos call recursion ~pre ~post`.

In `plugins/eva/src/domains/octagons.ml` (lines 1828–1833), `Domain.finalize_call` ignores `_recursion` and directly calls `kill post.modified pre` (in default intraprocedural mode). During a recursive call such as `rec(n - 1, &x)`, the engine substitutes the caller's address-taken local `x` with its copy variable `\copy<x>[1]`, so `*p = ...` inside the callee records `\copy<x>[1]` in `post.modified` rather than `x`. Because `finalize_call` never reverts `\copy<x>[1]` back to `x`, `kill post.modified pre` leaves the pre-call octagonal relation `x - y == -1` intact in `pre`. On return, `x` holds `{10; 20}` and `y` holds `{2; 3}`, so evaluating `x - y` narrows `[8..18]` / `[7..17]` against `-1` and collapses to `<BOTTOM>` without alarms (`NON TERMINATING FUNCTION`).

When compiled with `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address`, the C program compiles cleanly with zero warnings and exits with status 0.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `finalize_call` and `octagon` recursion; zero matching issues found (package `130` fixes a distinct `leave_scope` bug in `Equality_domain.Make.kill` on `modified_zone`).

## Fix & Validation

In `plugins/eva/src/domains/octagons.ml`, add `revert_modified recursion zone` to substitute each `(copy_vi, orig_vi)` pair from the already-reverted `recursion.substitution` inside `post.modified` (moving any `Memory_zone` binding for `Base.of_varinfo copy_vi` to `Base.of_varinfo orig_vi`) before calling `kill modified pre` (and before `Memory_zone.join modified pre.modified` in interprocedural mode).

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`: `led to bottom without alarms`, `NON TERMINATING FUNCTION`, 83% statement coverage) to exit 0 (after: `reached ∈ {0; 1}`, 23/23 statements reached, 100% coverage).
- Regression test `plugins/eva/tests/value/octagon_recursive_modified.c` (both default and `-eva-octagon-through-calls` configs) fails on unpatched `master` and passes with the patch.
- Existing tests `plugins/eva/tests/value/octagons.c`, `octagons-pointers.c`, `octagons-pointers-simple.c`, `octagons-pointers-intermediate.c`, and `recursion.c` pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
