# Eva Taint: `TransferSingleTaint.start_call` Ignores Tainted Indirect Callee Function Pointers

- **Package:** `148`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (proves `!\tainted(...)` valid on side effects and return values of calls dispatched through a tainted function pointer)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/taint_domain.ml` (`TransferSingleTaint.start_call`, lines 476–488)
- **Filing text:** [`./filing/148-eva-taint-start-call-fnptr-issue.md`](./filing/148-eva-taint-start-call-fnptr-issue.md)
- **MR text:** [`./filing/148-eva-taint-start-call-fnptr-mr.md`](./filing/148-eva-taint-start-call-fnptr-mr.md)
- **Reproducer:** [`./repro/148-eva-taint-start-call-fnptr.sh`](./repro/148-eva-taint-start-call-fnptr.sh) ([`148-eva-taint-start-call-fnptr.c`](./repro/148-eva-taint-start-call-fnptr.c))
- **Patch:** [`./patches/148-eva-taint-start-call-fnptr.patch`](./patches/148-eva-taint-start-call-fnptr.patch)

## Diagnosis

In `plugins/eva/src/domains/taint_domain.ml` (lines 476–488), `TransferSingleTaint.start_call` sets `tainted_call` solely from `is_in_tainted_scope state`, without inspecting the callee expression of the call statement (`stmt = Position.Local.stmt pos`).

When calling through a tainted function pointer (`fp = secret ? f1 : f2; fp();` or a tainted table index `tbl[idx]()`), `stmt.skind` is `Instr (Call (_, Mem callee_exp, _, _))` and `is_in_tainted_scope state` is `false` at the call site. Consequently `tainted_call` stays `false` inside `f1` and `f2`, so both side effects (`out1 = 1` / `2`) and return values (`return 1` / `2`) remain untainted and `/*@ check !\tainted(...); */` is proved valid. The pre-existing `plugins/eva/tests/secure_flow/funcall12.c` test had even hit this bug and previously failed its assertion (`invalid (stopping propagation)`) with `NON TERMINATING FUNCTION`.

Verified by formal proof in `taint-verified` (`NegativeWitnesses.v`, defect `#44`, `bug_taint_start_call_ignores_callee_fnptr`).

## Duplicate Search

Checked [`./README.md`](./README.md) and open/closed upstream issues; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/taint_domain.ml` (`TransferSingleTaint.start_call`), match `stmt.skind` for `Instr (Call (_, Mem callee_exp, _, _))`, translate `callee_exp` with `Eva_ast.translate_exp`, compute its dependency zone via `Eva_ast.PreciseDepsOf.zone_of_exp (loc_of_lval valuation)`, and set `tainted_call = is_in_tainted_scope state || callee_tainted`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/taint_call_fnptr.c` fails on unpatched `master` and passes with the patch.
- Existing `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow` suites pass (updating `secure_flow/oracle/funcall12.0.res.oracle`, which now propagates taint across the indirect call `ptr(arg)` to `result` and `global_x` instead of failing with `invalid (stopping propagation)` and `NON TERMINATING FUNCTION`).
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
