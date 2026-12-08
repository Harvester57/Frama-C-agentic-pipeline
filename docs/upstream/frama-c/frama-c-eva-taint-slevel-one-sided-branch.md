# Eva Taint: Trace Partitioning (`-eva-slevel >= 2`) Drops Control Taint Across One-Sided Tainted Branches

- **Package:** `153`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (false `Valid` on `!\tainted(x)` under `-eva-slevel >= 2` when a one-sided tainted branch modifies a pointer or flag only on the taken trace)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/taint_domain.ml` (`filter_active_tainted_assumes`, lines 358–365; `assign`, lines 451–459; `assume`, lines 460–474) and `plugins/eva/src/partitioning/trace_partitioning.ml`
- **Filing text:** [`./filing/153-eva-taint-slevel-one-sided-branch-issue.md`](./filing/153-eva-taint-slevel-one-sided-branch-issue.md)
- **Reproducer:** [`./repro/153-eva-taint-slevel-one-sided-branch.sh`](./repro/153-eva-taint-slevel-one-sided-branch.sh) ([`153-eva-taint-slevel-one-sided-branch.c`](./repro/153-eva-taint-slevel-one-sided-branch.c), [`153-eva-taint-slevel-one-sided-branch-flag.c`](./repro/153-eva-taint-slevel-one-sided-branch-flag.c))
- **Patch:** none (issue-only; requires an architectural choice in Eva trace partitioning / `Taint_domain` synchronization across sibling traces)

## Diagnosis

Non-interference (`\tainted`) is a two-trace relational property: `x` is control-tainted at a
program point if two executions agreeing on untainted inputs can produce different values in `x`.

In `plugins/eva/src/domains/taint_domain.ml`, `Taint_domain` relies on Eva joining control-flow
branches at post-dominators so that a variable written in one branch (`p = &y` or `flag = 1`) is
marked control-tainted in the merged state before post-dominator `assume_stmts` entries are popped
by `filter_active_tainted_assumes` (lines 358–365).

Under `-eva-slevel 2` (or other trace-partitioning options such as `/*@ split */`), Eva evaluates
the `secret != 0` and `secret == 0` traces separately past the post-dominator:

1. **Pointer witness (`153-eva-taint-slevel-one-sided-branch.c`):**
   - On the `secret != 0` trace, `p = &y` marks `p` control-tainted; `*p = 42` pops `if (secret)`
     from `assume_stmts` and writes `y = 42` (tainting `y`), leaving `x = 0` untainted.
   - On the `secret == 0` trace, `p` remains `&x` (untainted in this trace!); `*p = 42` pops
     `if (secret)` from `assume_stmts` and writes `x = 42` with `p` untainted and `assume_stmts`
     empty, leaving `x` untainted.
   - Neither trace taints `x`, so `/*@ check c_x: !\tainted(x); */` is proved `Valid`, even though
     `x` equals 42 when `secret == 0` and 0 when `secret != 0`.
   - Without `-eva-slevel 2`, Eva joins the traces before `*p = 42`, sees `p` control-tainted, and
     reports both `c_x` and `c_y` as `unknown`.

2. **Pointer-free flag witness (`153-eva-taint-slevel-one-sided-branch-flag.c`):**
   - `int flag = 0; if (secret) { flag = 1; } if (flag == 0) { x = 42; }`
   - On the `secret != 0` trace, `flag` becomes 1 (tainted) and `if (flag == 0)` is infeasible.
   - On the `secret == 0` trace, `flag` stays 0 (untainted in this trace), `if (flag == 0)` is
     taken with `flag` untainted, and `x = 42` leaves `x` untainted.
   - Again both traces report `x` untainted and `c_x` is proved `Valid` under `-eva-slevel 2`,
     while default `slevel` (0) reports `unknown`.

## Why This Package Is Issue-Only

No local change confined to `taint_domain.ml` solves this cleanly without breaking precision or
missing general cases:

1. **Disabling post-dominator popping** in `filter_active_tainted_assumes` breaks precision on
   nearly all existing taint tests (`plugins/eva/tests/value/taint.c`, `multi_taint.c`,
   `plugins/eva/tests/secure_flow/branch1.c`, etc.), because every subsequent assignment in a
   function after `if (secret) ...` becomes control-tainted.
2. **`Taint_domain` has no visibility into sibling traces** inside `Trace_partitioning`: on the
   `secret == 0` trace, `Taint_domain` never sees that `p` or `flag` was modified on the
   `secret != 0` trace, and a naive syntactic scan of the `if` body would miss indirect writes
   (`*q = 1`), function calls, and loop bodies (`while (secret) { flag = 1; break; }`).

Three architectural design options are presented in the issue text for the Eva maintainers:

1. Join `Taint_domain` states across sibling partitions (or join partitions) at the post-dominator
   of any tainted branch, preserving `Cvalue` partitioning while synchronizing taint.
2. Maintain `Taint_domain` joined per statement rather than per trace partition.
3. Taint the over-approximated write zone (`Inout` / `Inout_access`) of both branches of a tainted
   conditional across all traces exiting the conditional.

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests (read-only
`glab api` query for `taint`, all states, 2026-12-06); zero matching issues or MRs found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4`
(`master` `438c6df4`):

- `gcc -std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address` compiles and exits 0 on both
  reproducer C files.
- `153-eva-taint-slevel-one-sided-branch.sh` exits 1 on both `34.0~beta` and `master` `438c6df4`,
  with both the pointer witness and the pointer-free flag witness proving `c_x` `Valid` under
  `-eva-slevel 2` (while both report `unknown` without `-eva-slevel 2`).
