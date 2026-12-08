# Eva Taint: `LatticeSingleTaint.is_included` Ignores `assume_stmts` and `tainted_call`

- **Package:** `147`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (loop fixpoint terminates prematurely and proves `!\tainted(out)` valid with zero alarms when `out` depends on a tainted `break`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/taint_domain.ml` (`LatticeSingleTaint.is_included`, lines 232–235)
- **Filing text:** [`./filing/147-eva-taint-is-included-assume-stmts-issue.md`](./filing/147-eva-taint-is-included-assume-stmts-issue.md)
- **MR text:** [`./filing/147-eva-taint-is-included-assume-stmts-mr.md`](./filing/147-eva-taint-is-included-assume-stmts-mr.md)
- **Reproducer:** [`./repro/147-eva-taint-is-included-assume-stmts.sh`](./repro/147-eva-taint-is-included-assume-stmts.sh) ([`147-eva-taint-is-included-assume-stmts.c`](./repro/147-eva-taint-is-included-assume-stmts.c))
- **Patch:** [`./patches/147-eva-taint-is-included-assume-stmts.patch`](./patches/147-eva-taint-is-included-assume-stmts.patch)

## Diagnosis

In `plugins/eva/src/domains/taint_domain.ml` (lines 232–235), `LatticeSingleTaint.is_included` compares only `locs_data` and `locs_control`, ignoring `assume_stmts` and `tainted_call`.

In a `while` loop containing a tainted `break` condition (`if (secret) break;`), iteration 1 can enter the continuation (`!(secret)`) with `assume_stmts` containing the `if (secret)` statement while `locs_data` and `locs_control` match the loop entry state. Because `is_included` ignores `assume_stmts`, Eva concludes that the second iteration's taint state is already included in the first iteration's state and stops iterating. On the joined exit state, `assume_stmts` no longer retains the tainted `if (secret)` branch across the loop, so `out` is left untainted and `/*@ check !\tainted(out); */` is proved valid.

Verified by formal proof in `taint-verified` (`NegativeWitnesses.v`, defect `#43`, `bug_taint_is_included_ignores_assume_stmts`).

## Duplicate Search

Checked [`./README.md`](./README.md) and open/closed upstream issues; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/taint_domain.ml` (`LatticeSingleTaint.is_included`), include `Stmt.Set.subset t1.assume_stmts t2.assume_stmts` and `(not t1.tainted_call || t2.tainted_call)` so inclusion matches the pointwise product order of `join`, `narrow`, `compare`, and `equal`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/taint_is_included.c` fails on unpatched `master` and passes with the patch.
- Existing `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow` suites pass (with `secure_flow/loop3.0.res.oracle` and `oracle_gauges/loop3.0.res.oracle` updated where loop inclusion now continues propagating `assume_stmts` under `-eva-slevel 5`).
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
