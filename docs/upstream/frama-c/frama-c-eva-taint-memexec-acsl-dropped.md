# Eva Taint: `Mem_exec` Cache Reuse Drops ACSL `/*@ taint */` Annotations

- **Package:** `152`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (ACSL `/*@ taint g; */` lost on `Mem_exec` cache hit; proves `!\tainted(g)` valid)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/taint_domain.ml` (`LatticeMultiTaint`, `TransferMultiTaint`, `Domain.remove_bases`, `Domain.filter`, `TaintLogic`) and `plugins/eva/src/engine/mem_exec.ml` (`store_computed_call`, line 183)
- **Filing text:** [`./filing/152-eva-taint-memexec-acsl-dropped-issue.md`](./filing/152-eva-taint-memexec-acsl-dropped-issue.md)
- **MR text:** [`./filing/152-eva-taint-memexec-acsl-dropped-mr.md`](./filing/152-eva-taint-memexec-acsl-dropped-mr.md)
- **Reproducer:** [`./repro/152-eva-taint-memexec-acsl-dropped.sh`](./repro/152-eva-taint-memexec-acsl-dropped.sh) ([`152-eva-taint-memexec-acsl-dropped.c`](./repro/152-eva-taint-memexec-acsl-dropped.c))
- **Patch:** [`./patches/152-eva-taint-memexec-acsl-dropped.patch`](./patches/152-eva-taint-memexec-acsl-dropped.patch)

## Diagnosis

When caching a function call, `Mem_exec.store_computed_call` (`plugins/eva/src/engine/mem_exec.ml`,
line 183) computes `all_output_bases` from `Inout`'s `over_outputs_if_termination` (joined with
`input_bases` and the return varinfo) and calls `Domain.filter all_output_bases state` on each
final state before storing it.

Because `Inout` only tracks C memory writes and `assigns` clauses (and `transfer_annotations` in
`plugins/inout/src/operational_inputs.ml` ignores `AExtended` taint annotations), a global `g`
tainted solely via `/*@ taint g; */` inside a callee `f()` is absent from `all_output_bases`.
`Taint_domain.filter` (`plugins/eva/src/domains/taint_domain.ml`, lines 787–796) strips `g`
from the cached output state. On the first call to `f()`, `g` is tainted (`check c1` unknown); on
the second call to `f()`, `Mem_exec.reuse_previous_call` hits the cache and `Taint_domain.reuse`
applies the filtered output, leaving `g` untainted and proving `/*@ check c2: !\tainted(g); */`
`Valid` with zero alarms.

Note that adding `g` to `Mem_exec`'s shared `all_output_bases` across all domains would be unsound
for `Cvalue` (if `g`'s C value changed between calls while `/*@ taint g; */` left `g`'s value
unchanged), so the preservation belongs inside `Taint_domain`.

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests (read-only
`glab api` query for `taint`, all states, 2026-12-06); zero matching issues or MRs found.

## Fix & Validation

In `plugins/eva/src/domains/taint_domain.ml`:

- Track `acsl_bases : Base.SetLattice.t` in `LatticeMultiTaint.MultiTaint` alongside the
  namespace map (keeping printed output unchanged).
- Record target bases in `TaintLogic.interpret_taint_extension` (`/*@ taint ...; */`) and
  positive `TaintLogic.reduce_by_taint_predicate` (`/*@ assert \tainted(...); */`).
- Reset `acsl_bases` to empty in `TransferMultiTaint.start_call` (so input cache-key filtering in
  `Mem_exec` is unaffected by caller annotations) and join `pre.acsl_bases` with
  recursion-reverted `post.acsl_bases` in `TransferMultiTaint.finalize_call` (so nested cached
  calls preserve inner ACSL taint).
- Prune leaving bases in `Domain.remove_bases`, and keep `bases U acsl_bases` in `Domain.filter`.

Verified offline in `framac-master-audit:438c6df4` (and before-repro on `34.0~beta`):

- `gcc -std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address` compiles and exits 0 on the
  reproducer.
- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master`
  `438c6df4`) to exit 0 (after).
- Regression test `plugins/eva/tests/value/taint_memexec_acsl.c` fails on unpatched `master` and
  passes with the patch.
- Full `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow` suites pass with zero diffs
  on existing oracles, both standalone and stacked after package `151` via
  `git am --3way --keep-non-patch`.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
