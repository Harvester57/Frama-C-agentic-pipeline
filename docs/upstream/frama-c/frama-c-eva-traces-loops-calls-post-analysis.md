# Eva Traces Domain: Loop Unification Divergence, Recursive Formal Shadowing, Empty-Exit Crash, Top/Base Loop Guards, and Post-Analysis Abort

- **Package:** `171`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Non-termination (`-eva-traces-unify-loop` on recursive functions), soundness/project-generation corruption (shadowed uninitialized recursive formals yielding invalid `\initialized(&n)` alarm), and crashes (`Not_found`, `Assert_failure`, and `Self.failure` exit 4)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/traces_domain.ml` (`Traces.copy_edges`, lines 646–672; `Traces.add_loop`, lines 710–724; `Traces.widen`, lines 757–768; `stmts_of_cfg`, lines 951–965; `D.start_call`, lines 1140–1154; `D.enter_loop`/`D.incr_loop_counter`/`D.leave_loop`, lines 1210–1255; `D.post_analysis`, lines 1280–1300)
- **Filing text:** [`./filing/171-eva-traces-loops-calls-post-analysis-issue.md`](./filing/171-eva-traces-loops-calls-post-analysis-issue.md)
- **Reproducer:** [`./repro/171-eva-traces-loops-calls-post-analysis.sh`](./repro/171-eva-traces-loops-calls-post-analysis.sh) ([`171-eva-traces-loops-calls-post-analysis-unify.c`](./repro/171-eva-traces-loops-calls-post-analysis-unify.c), [`171-eva-traces-loops-calls-post-analysis-rec-scope.c`](./repro/171-eva-traces-loops-calls-post-analysis-rec-scope.c), [`171-eva-traces-loops-calls-post-analysis-bottom.c`](./repro/171-eva-traces-loops-calls-post-analysis-bottom.c), [`171-eva-traces-loops-calls-post-analysis-top.c`](./repro/171-eva-traces-loops-calls-post-analysis-top.c), [`171-eva-traces-loops-calls-post-analysis-api.c`](./repro/171-eva-traces-loops-calls-post-analysis-api.c), [`171-eva-traces-loops-calls-post-analysis.ml`](./repro/171-eva-traces-loops-calls-post-analysis.ml))
- **Patch:** none (issue-only; bundles five closely related loop, call, and post-analysis lifecycle defects in `plugins/eva/src/domains/traces_domain.ml`)

## Diagnosis

Five defects share the loop, recursive-call, and post-analysis lifecycle in `plugins/eva/src/domains/traces_domain.ml` (identical on `34.0~beta` and `master` `438c6df4`):

1. **`-eva-traces-unify-loop` diverges on recursive functions containing a loop (lines 710–724, 757–768, 1223–1229, 1243–1249).**
   - Under `-eva-traces-unify-loop`, `add_loop` memoizes `(s, last)` in `state.all_loop_start` keyed only by `stmt`, and both `incr_loop_counter` (lines 1223–1229) and `leave_loop` (lines 1243–1249) join `last` into the shared table entry `all_loop_start[stmt]`.
   - When a loop calls the enclosing recursive function `rec`, the inner call enters and leaves the same `stmt`, embedding a `Loop (stmt, s, last)` transition into the outer iteration's graph, which then gets joined back into `all_loop_start[stmt]` as a strictly deeper nested `Loop` edge on each fixpoint step without widening `last`.
   - On `171-eva-traces-loops-calls-post-analysis-unify.c`, `frama-c -eva -eva-domains traces -eva-unroll-recursive-calls 2 -eva-traces-unify-loop -eva-widening-delay 1` superposes 100, 200, 300+ states and times out under `timeout 10` (exit 124), whereas removing `-eva-traces-unify-loop` terminates immediately with exit 0.

2. **`D.start_call` emits `EnterScope` before formal `Assign` (and ignores recursive depth-limit spec fallback), shadowing recursive formals (lines 951–965, 1140–1154).**
   - `start_call` (lines 1140–1154) emits `EnterScope (kf, formals)` at line 1147 *before* emitting the formal parameter assignments `Assign (_, formal, typ, concrete)` at lines 1148–1153. It also ignores the `_recursion` argument entirely when a recursive call exceeds `-eva-unroll-recursive-calls` and falls back to its specification.
   - When `-eva-traces-project` regenerates C code via `stmts_of_cfg` (lines 951–964), `EnterScope` calls `fresh_varinfo` on `n` and binds `n -> n_fresh` in `var_map` *before* translating the following `Assign (n, n - 1)`. Both the LHS and RHS of `n = n - 1` therefore refer to the newly declared uninitialized `n_fresh`, generating `{ int n; n --; ... }`.
   - Re-analyzing the regenerated `Eva.Traces_domain` project on `fact(5)` (`171-eva-traces-loops-calls-post-analysis-rec-scope.c`) raises an invalid alarm `assert \initialized(&n);` and reports `NON TERMINATING FUNCTION`, whereas the original program computes `g_res IN {120}` with zero alarms.

3. **`Traces.copy_edges` raises uncaught `Not_found` on empty `OpenLoop` exit (lines 646–672, 1253).**
   - `copy_edges s old_current_node g state` creates an empty `cache` hash table (line 647) without binding `s` to the current node of `state`.
   - It populates `cache` only when traversing outgoing edges from `s` in `g`. When `leave_loop` exits an `OpenLoop` whose current-iteration graph `g` is empty (so `old_current_node = s`), `aux s state` visits zero edges and line 671 (`Node.Hashtbl.find cache old_current_node`) raises uncaught `Not_found`.

4. **`enter_loop`, `incr_loop_counter`, `leave_loop`, and `widen` omit `Top`, `Base`, and loop-statement guards (lines 757–768, 1210–1255).**
   - `D.enter_loop stmt D.top` (lines 1210–1215) calls `Traces.add_trans D.top (Msg "enter_loop")` (which preserves `D.top`), then unconditionally wraps `state.current` in `UnrollLoop (stmt, Base (-1, empty))`. The resulting state is no longer physically equal to `Traces.top` (`== top` is false), silently corrupting `Top`.
   - `D.incr_loop_counter` (line 1219) and `D.leave_loop` (line 1238) execute `assert false` on `Base _`, crashing on `D.top` (whose `current` is `Base (Node.dumb, Graph.empty)`).
   - `Traces.widen` (lines 760–768) executes `assert false` on `Base _` (line 761, crashing on both `D.top` and any `Base` state) and `assert (Stmt.equal stmt' stmt)` (lines 763, 766, crashing on a mismatched loop statement).

5. **`D.post_analysis` aborts with `Self.failure` (exit 4) when `-eva-traces-dot` or `-eva-traces-project` sees `Bottom` or `Top` (lines 1288–1299).**
   - When `main` does not terminate (`Bottom`, e.g. `void main(void) { while (1) {} }`) or when the traces domain is restricted away from `main` via `-eva-domains-function traces:f` (`Top`), `post_analysis` calls `Self.failure "The trace is Bottom can't generate code"` (line 1292) or `Self.failure "The trace is TOP can't generate code"` (line 1294).
   - Because `Self.failure` triggers a deferred internal error ("Plug-in eva aborted: internal error ... Please report as 'crash'"), Frama-C aborts with exit status 4 instead of emitting a warning/feedback message and skipping DOT/project export.

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and live `pub/frama-c` issues and merge requests (read-only `glab api` query for `traces_domain`, `eva-domains traces`, and `traces`, all states, 2026-12-07); zero matching issues or MRs found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- `171-eva-traces-loops-calls-post-analysis.sh` exits 1 on both `master` `438c6df4` and `34.0~beta`, reproducing all five defects (`unify_ok=0, rec_scope_ok=0, empty_exit_ok=0, top_ops_ok=0/6, post_bot_ok=0, post_top_ok=0`).
- Verbatim `OCAMLRUNPARAM=b` / `-debug 1` backtraces captured for `Not_found` (`traces_domain.ml:671`), `Assert_failure` (`traces_domain.ml:761, 766, 1219, 1238`), and `Self.failure` (`Bottom` and `Top` in `post_analysis`, exit 4).
