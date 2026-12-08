# Eva Subdivided Evaluation: Volatile Lvalues Subdivided in Non-Linear Expressions

- **Package:** `140`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (false `Valid` proof, dropped signed-overflow and `\is_finite` alarms, and unsound interval narrowing on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/engine/subdivided_evaluation.ml` (`Make.make_info_list`, lines 704–707)
- **Filing text:** [`./filing/140-eva-subdivided-eval-volatile-lval-issue.md`](./filing/140-eva-subdivided-eval-volatile-lval-issue.md)
- **MR text:** [`./filing/140-eva-subdivided-eval-volatile-lval-mr.md`](./filing/140-eva-subdivided-eval-volatile-lval-mr.md)
- **Reproducer:** [`./repro/140-eva-subdivided-eval-volatile-lval.sh`](./repro/140-eva-subdivided-eval-volatile-lval.sh) ([`140-eva-subdivided-eval-volatile-lval.c`](./repro/140-eva-subdivided-eval-volatile-lval.c))
- **Patch:** [`./patches/140-eva-subdivided-eval-volatile-lval.patch`](./patches/140-eva-subdivided-eval-volatile-lval.patch)

## Diagnosis

In `plugins/eva/src/engine/subdivided_evaluation.ml`, `Make.gather_non_linear` (lines 76–103) collects arithmetic lvalues that appear multiple times in an expression, and `Make.make_info_list` (lines 704–707) filters the resulting `lval_info` records using only `can_be_subdivided (get_cval info.lv_value)`. Unlike `get_influential_vars` (line 835) and `Evaluation.reduce_by_enumeration` (`evaluation.ml`, line 1715), `make_info_list` never checks `info.lv_record.volatile_expr`.

When `-eva-subdivide-non-linear N` (`N > 0`) is enabled and a `volatile` lvalue appears more than once in an expression (for example `v_uc - v_uc`, `v_int - v_int`, `v_int * (1 - v_int)`, or `v_dbl - v_dbl`), `subdivide_lvals` (`subdivided_evaluation.ml`, lines 632–687) splits the lvalue's value into subintervals and writes each subinterval into `cleared_valuation` via `update_variables`. That forces every occurrence of the volatile lvalue within the expression to read the same subinterval rather than independent values in `[--..--]`. As a result, Eva:

1. Falsely proves `/*@ check r0 == 0; */` `Valid` on `volatile unsigned char v_uc; int r0 = v_uc - v_uc;` (true C99 range `[-255..255]`).
2. Drops both signed-overflow alarms on `v_int - v_int`, drops the upper signed-overflow alarm on `v_int * (1 - v_int)`, and drops the `\is_finite(\sub_double(v_dbl, v_dbl))` alarm on `v_dbl - v_dbl`.
3. Unsoundly narrows `r0` to `{0}`, `r1` to `[-8388607..8388607]`, `r3` to `[-2147441940..0]`, and `d1` to `[-8.98846567431e+307 .. 8.98846567431e+307]`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `subdivide` and `subdivided_evaluation`; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/engine/subdivided_evaluation.ml` (`Make.make_info_list`, lines 704–708), filter out lvalues whose `info.lv_record.volatile_expr` is true (`not info.lv_record.volatile_expr && can_be_subdivided (get_cval info.lv_value)`). Because `Evaluation.eval_lval` sets `volatile_expr = record.volatile_lval || record.volatile_loc`, this excludes both volatile-qualified lvalues/fields and non-volatile-typed dereferences or indexing expressions that access a volatile location or depend on a volatile subexpression, while continuing to subdivide non-volatile lvalues in the same function or expression.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`: `r0 ∈ {0}`, check `Valid`, only 3 of 7 alarms) to exit 0 (after: `r0 ∈ [-255..255]`, check `unknown`, all 7 alarms preserved, matching `-eva-subdivide-non-linear 0`).
- Regression test `plugins/eva/tests/value/subdiv_volatile.c` fails on unpatched `master` and passes with the patch.
- All 419 default tests in `plugins/eva/tests/value` (including `nonlin.c`, `volatile.c`, `volatile2.i`, `volatilestruct.c`) pass with zero unintended oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
