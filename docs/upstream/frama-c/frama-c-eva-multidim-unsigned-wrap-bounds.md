# Eva Multidim: Unsound Unsigned Wraparound in Symbolic Bounds

- **Package:** `132`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (zero alarms, reduces valid array reads to bottom and marks reachable functions `NON TERMINATING FUNCTION` on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/multidim/segmentation.ml` (`Bound.linearity`, lines 137-160; `Bound.of_exp`, lines 166-184; `Bound.to_int_val`, lines 199-202; `Bound.incr`, lines 224-240; `Bound.cmp`, lines 253-271)
  - `plugins/eva/src/domains/multidim/cell_memory.ml` (`Model.update_var_references`, lines 232-249)
  - `plugins/eva/src/domains/multidim/typed_memory.ml` (`Bound.of_exp` call sites, lines 428, 478, 526)
- **Filing text:** [`./filing/132-eva-multidim-unsigned-wrap-bounds-issue.md`](./filing/132-eva-multidim-unsigned-wrap-bounds-issue.md)
- **MR text:** [`./filing/132-eva-multidim-unsigned-wrap-bounds-mr.md`](./filing/132-eva-multidim-unsigned-wrap-bounds-mr.md)
- **Reproducer:** [`./repro/132-eva-multidim-unsigned-wrap-bounds.sh`](./repro/132-eva-multidim-unsigned-wrap-bounds.sh) ([`132-eva-multidim-unsigned-wrap-bounds.c`](./repro/132-eva-multidim-unsigned-wrap-bounds.c))
- **Patch:** [`./patches/132-eva-multidim-unsigned-wrap-bounds.patch`](./patches/132-eva-multidim-unsigned-wrap-bounds.patch)

## Diagnosis

The Eva multidim domain represents array segmentation bounds as `Exp (e, c)`, which `Bound.to_int_val`, `Bound.to_integer`, and `Bound.cmp` evaluate as the unbounded mathematical sum `oracle(e) + c`. Three places convert or rewrite wrapping C integer arithmetic into this mathematical representation without checking whether the C operation can wrap modulo 2^N:

1. **Bound construction (`Bound.of_exp`, `segmentation.ml:166-184`).** `of_exp` normalizes `x + c`, `c + x`, and `x - c` into `Exp (x, c)` or `Exp (x, -c)` regardless of type or range. On `unsigned i = 1; a[i + 4294967295u] = 7;`, C99 unsigned arithmetic wraps `1u + 4294967295u` to 0 and writes `a[0] = 7`. `Bound.of_exp` produces `Exp (i, 4294967295)`, so `Bound.to_int_val` evaluates the written index to 4294967296 instead of 0. Multidim keeps `a[0]` at 0 while cvalue records `a[0] == 7`; the reduced product of `a[0]` is empty (bottom) with zero alarms, marking `test_bound_wrap` as `NON TERMINATING FUNCTION`.
2. **Bound increment (`Model.update_var_references`, `cell_memory.ml:232-249`, and `Bound.incr`, `segmentation.ml:224-240`).** On an assignment `dst = dst + c` or `dst = dst - c`, `update_var_references` extracts the constant `c` and passes `Some c` to `BaseModel.incr_bound`, which rewrites every bound `Exp (dst, j)` into `Exp (dst, j - c)` in unbounded integers. On `unsigned i = 0; a[i] = 7; i--;`, `i` wraps from 0 to 4294967295 rather than -1, so the rewritten bound `Exp (i, 1)` evaluates to 4294967296 instead of 0. Again, multidim disagrees with cvalue on `a[0]` and reduces the read to bottom with zero alarms, marking `test_incr_wrap` as `NON TERMINATING FUNCTION`.
3. **Linearity check (`Bound.linearity`, `segmentation.ml:137-160`).** `linearity` treats `Neg`, `PlusA`, and `MinusA` as mathematically linear in the target variable even when the integer type can wrap without an alarm, which allows `Bound.incr` to shift wrapping subexpressions linearly when a referenced variable is incremented.

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile the combined reproducer without warnings and exit with status 0.

## Duplicate Search

Searched [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) and [`./README.md`](./README.md) for multidim segmentation/wraparound issues; zero matching issues or merge requests found.

## Fix & Validation

- Add `Bound.may_overflow` (respecting `-warn-unsigned-overflow` and `-warn-signed-overflow`) and pass `~oracle` to `Bound.of_exp`, only normalizing `x + c`, `c + x`, and `x - c` when the mathematical result fits in the operation's integer range.
- Reject wrapping integer operators (`Neg`, `PlusA`, `MinusA`) in `Bound.linearity` when the subexpression depends on the target variable.
- Guard bound rewriting in `Cell_memory.Model.update_var_references` with `Bound.may_overflow` on both the operation type and `dst.vtype`, falling back to `incr = None` (which constantifies singleton bounds using the pre-assignment oracle and drops non-singleton dependencies) when wraparound is possible.

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/multidim_unsigned_wrap.c` fails on unpatched `master` and passes with the patch.
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and `plugins/eva/tests/value/multidim-relations.c`, default and `-c multidim` configs) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
