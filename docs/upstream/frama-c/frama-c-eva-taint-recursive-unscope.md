# Eva Taint: Recursive Call Unscoping Erases Caller Local Taint

- **Package:** `151`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (taint lost across recursive calls; proves `!\tainted(out)` valid when `out` depends on tainted `secret`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/taint_domain.ml` (`TransferSingleTaint.start_call`, lines 476–488; `TransferSingleTaint.finalize_call`, lines 544–548)
- **Filing text:** [`./filing/151-eva-taint-recursive-unscope-issue.md`](./filing/151-eva-taint-recursive-unscope-issue.md)
- **MR text:** [`./filing/151-eva-taint-recursive-unscope-mr.md`](./filing/151-eva-taint-recursive-unscope-mr.md)
- **Reproducer:** [`./repro/151-eva-taint-recursive-unscope.sh`](./repro/151-eva-taint-recursive-unscope.sh) ([`151-eva-taint-recursive-unscope.c`](./repro/151-eva-taint-recursive-unscope.c))
- **Patch:** [`./patches/151-eva-taint-recursive-unscope.patch`](./patches/151-eva-taint-recursive-unscope.patch)

## Diagnosis

In `plugins/eva/src/domains/taint_domain.ml`, `TransferSingleTaint.start_call` (lines 476–488)
and `TransferSingleTaint.finalize_call` (lines 544–548) both ignore the `recursion` parameter
(`_recursion`), while `Domain.leave_scope` (lines 773–775) unconditionally removes all formals
and locals of the called function via `remove_bases`.

When `rec(1)` stores `secret` in local `loc` and calls `rec(n - 1)` under
`-eva-unroll-recursive-calls 2`:

1. `Transfer_stmt.do_one_call` runs `Domain.leave_scope` on the inner call's `formals @ locals`
   before `Domain.finalize_call`.
2. Because `Taint_domain` never withdrew or substituted caller locals in `start_call` and does
   not restore `recursion.base_withdrawal` or revert `recursion.substitution` in `finalize_call`,
   `leave_scope` deletes `loc` from `locs_data` and `locs_control` (and any pointer write to a
   `\copy<loc>[depth]` base is left on the copy base rather than translated back to `loc`).
3. On return to `rec(1)`, `loc` appears untainted, so `out = loc` leaves `out` untainted and
   `/*@ check !\tainted(out); */` is unsoundly proved `Valid` with zero alarms.

Similarly, if a recursive call passes a tainted withdrawn formal/local (`rec_arg(n - 1, x)`),
or passes `&loc` into a recursive call and writes `*p = secret` or `*p = 0`, `start_call` and
`finalize_call` must translate `recursion.substitution` and evaluate arguments before removing
`recursion.base_withdrawal`.

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests (read-only
`glab api` query for `taint`, all states, 2026-12-06); zero matching issues or MRs found.

## Fix & Validation

In `plugins/eva/src/domains/taint_domain.ml`:

- Add `replace_bases_zone` and `revert_lval_visitor` helpers.
- In `TransferSingleTaint.start_call`, when `recursion = Some r`, apply `r.substitution` to
  `locs_data` and `locs_control` to obtain `eval_state`, withdraw `r.base_withdrawal` to obtain
  `init_state`, revert copy varinfos when querying the pre-substitution `valuation` (translating
  the result back with `Precise_locs.replace_base r.base_substitution`), evaluate all actual
  arguments against `eval_state`, and update only each formal's zone in `init_state`.
- In `TransferSingleTaint.finalize_call`, when `recursion = Some r`, revert `r.substitution` on
  `post.locs_data` / `post.locs_control` and restore `r.base_withdrawal` taint from `pre`.

Verified offline in `framac-master-audit:438c6df4` (and before-repro on `34.0~beta`):

- `gcc -std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address` compiles and exits 0 on the
  reproducer.
- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/taint_recursive_unscope.c` fails on unpatched `master`
  and passes with the patch.
- Full `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow` suites pass with zero
  diffs on existing oracles, both standalone and stacked with package `152` via
  `git am --3way --keep-non-patch`.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
