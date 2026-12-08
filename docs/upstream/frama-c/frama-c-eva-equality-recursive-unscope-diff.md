# Eva Equality: Recursive `leave_scope` Subtracts Written Local Zones from `modified_zone`

- **Package:** `130`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, derives bottom without alarms and marks `main` non-terminating on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/equality/equality_domain.ml` (`Make.kill`, lines 261–265; `Make.unscope`, lines 282–288; `Make.finalize_call`, lines 501–515)
- **Filing text:** [`./filing/130-eva-equality-recursive-unscope-diff-issue.md`](./filing/130-eva-equality-recursive-unscope-diff-issue.md)
- **MR text:** [`./filing/130-eva-equality-recursive-unscope-diff-mr.md`](./filing/130-eva-equality-recursive-unscope-diff-mr.md)
- **Reproducer:** [`./repro/130-eva-equality-recursive-unscope-diff.sh`](./repro/130-eva-equality-recursive-unscope-diff.sh) ([`130-eva-equality-recursive-unscope-diff.c`](./repro/130-eva-equality-recursive-unscope-diff.c))
- **Patch:** [`./patches/130-eva-equality-recursive-unscope-diff.patch`](./patches/130-eva-equality-recursive-unscope-diff.patch)

## Diagnosis

In `plugins/eva/src/domains/equality/equality_domain.ml`, `Make.kill` updates the third component
`modified_zone` (the zone of memory locations written during the current call, used by
`finalize_call` under `-eva-equality-through-calls formals` and `none`) as follows (lines 261–265):

- `Hcexprs.Modified -> Memory_zone.join modified_zone zone`
- `Hcexprs.Deleted -> Memory_zone.diff modified_zone zone`

When a recursive function `f` holds an equality `x == y` on its local variables and passes `&x` to
a recursive call `f(n - 1, &x)`, the inner call writes `*p = 99` (adding `x`'s zone to
`modified_zone`). When the inner call returns, `leave_scope` calls `unscope` on `f`'s locals (`x`,
`y`), which calls `kill Hcexprs.Deleted` and subtracts `x`'s zone from `modified_zone` because the
recursive call shares the same `varinfo`. `finalize_call` (lines 510–514) then uses `modif` to
invalidate `pre`, fails to remove `x == y`, and merges the stale equality back into the caller.
Evaluating `x - y` then leads to bottom without alarms and marks `main` as
`NON TERMINATING FUNCTION`.

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address`
compile without warnings and exit with status 0 (`out_diff` is 97 or 98).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv);
zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/equality/equality_domain.ml` (line 264), keep `modified_zone` unchanged
on `Hcexprs.Deleted` instead of subtracting `zone`. For non-recursive calls, the callee's local
variables are absent from the caller's `Deps`, so keeping them in `modified_zone` does not
invalidate any caller equality.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/equality_recursive_unscope.c` fails on unpatched
  `master` and passes with the patch.
- Existing equality tests (`plugins/eva/tests/value/equality.c` in default and `-c equality`
  configs) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
