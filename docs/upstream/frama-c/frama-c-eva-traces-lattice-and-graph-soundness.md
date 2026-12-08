# Eva Traces Domain: Lattice Inclusion, Join, Origin Identity, and Backward Epsilon-Path Defects

- **Package:** `170`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (dropped concrete branch trace, `is_included` rejecting `top`, corrupted `UnrollLoop`/`OpenLoop` join, rejected backward epsilon edges) and crash (`Assert_failure`, exit 125, under `-eva-domains-function traces:f`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/traces_domain.ml` (`Graph.epsilon_path`, lines 278–290; `Loops.is_included`, lines 352–378; `join_loops`, lines 490–509; `Traces.empty`/`Traces.top`, lines 541–542; `Traces.add_trans`, lines 639–644; `Traces.copy_edges`, lines 646–672; `Traces.is_included`, lines 674–681; `Traces.not_same_origin`/`Traces.join`, lines 683–708; `D.enter_scope`, lines 1257–1266)
- **Filing text:** [`./filing/170-eva-traces-lattice-and-graph-soundness-issue.md`](./filing/170-eva-traces-lattice-and-graph-soundness-issue.md)
- **Reproducer:** [`./repro/170-eva-traces-lattice-and-graph-soundness.sh`](./repro/170-eva-traces-lattice-and-graph-soundness.sh) ([`170-eva-traces-lattice-and-graph-soundness-base-join.c`](./repro/170-eva-traces-lattice-and-graph-soundness-base-join.c), [`170-eva-traces-lattice-and-graph-soundness-origin.c`](./repro/170-eva-traces-lattice-and-graph-soundness-origin.c), [`170-eva-traces-lattice-and-graph-soundness-epsilon.c`](./repro/170-eva-traces-lattice-and-graph-soundness-epsilon.c), [`170-eva-traces-lattice-and-graph-soundness-api.c`](./repro/170-eva-traces-lattice-and-graph-soundness-api.c), [`170-eva-traces-lattice-and-graph-soundness.ml`](./repro/170-eva-traces-lattice-and-graph-soundness.ml))
- **Patch:** none (issue-only; bundles five closely related lattice and graph core defects in `plugins/eva/src/domains/traces_domain.ml`)

## Diagnosis

Five defects share the lattice and graph core of `plugins/eva/src/domains/traces_domain.ml` (identical on `34.0~beta` and `master` `438c6df4`):

1. **`Loops.is_included` on `Base` ignores `g1 <= g2`, causing `Traces.join` to drop reachable branches (lines 357–358, 700–701).**
   - `Loops.is_included` matches `| Base (c1, _), Base (c2, g2) -> Graph.epsilon_path c1 c2 g2` and discards `g1` completely.
   - `Traces.join c1 c2` short-circuits to `c2` when `is_included c1 c2` is true (line 700). Whenever two states share an epsilon-connected exit node `c1 ->* c2` (for instance, after `leave_loop` with `-eva-no-traces-unroll-loop` and `/*@ split k; */`) while carrying different branch graphs `g1` and `g2`, `join` silently drops `g1`.
   - On `170-eva-traces-lattice-and-graph-soundness-base-join.c`, original Eva computes `g_x IN {0; 1; 2; 3}`, while the trace graph omits `Assign: x = 3` and the regenerated `Eva.Traces_domain` project narrows `g_x` to `{0; 1; 2}`. The control run without `-eva-no-traces-unroll-loop` preserves `Assign: x = 3`.

2. **`Traces.is_included` ignores the `Traces.top` sentinel (lines 352–358, 542, 674–681).**
   - `Traces.top` is represented as `{ (new_empty ()) with current = Base (Node.dumb, Graph.empty) }` where `Node.dumb = -1`.
   - `Traces.is_included c1 c2` checks `c1.start = c2.start && Loops.is_included c1.current c2.current` without checking `c2 == top` first (unlike `Traces.join`, which guards `c1 == top || c2 == top`).
   - Because `Node.compare c1 (-1) <= 0` is false for every non-negative node `c1 >= 0`, `Graph.epsilon_path c1 (-1) Graph.empty` returns `false`. Consequently `D.is_included (D.empty ()) D.top` and `D.is_included s1 D.top` both return `false`, violating the lattice top axiom.

3. **`Loops.is_included` and `join_loops` on `(UnrollLoop, OpenLoop)` ignore loop-body state and corrupt traces (lines 376–377, 504–509).**
   - `Loops.is_included` handles `| UnrollLoop (_, l1), OpenLoop (_, _, _, _, _, l2) -> is_included l1 l2`, ignoring `(last, c, g)`. Thus `u_ent` (an `UnrollLoop` that never executed `v2`) is falsely reported as included in `o_body` (an `OpenLoop` whose current iteration executed `v2`).
   - `join_loops` handles `(OpenLoop (stmt, s, last, c, g, l1), UnrollLoop (_, l2))` by joining only `l1` and `l2` and keeping `(s, last, c, g)` intact. Joining `u_b2` (which executed `v3` and never `v2`) with `o_body` (which executed `v2`) and then calling `leave_loop` forces `u_b2`'s path through `copy_edges` of `o_body`'s current iteration (`EnterScope: v2`), dropping the concrete trace that executes `v3` without `v2`.

4. **`Traces.join` crashes with `Assert_failure` via `not_same_origin` under `-eva-domains-function traces:f` (lines 541, 643, 683–687, 703, 1257–1266).**
   - `Traces.empty` is a module-level singleton value (line 541), and `Traces.add_trans` allocates a fresh `all_edges_ever_created` ref lazily only when `c == empty` (line 643).
   - Under `-eva-domains-function traces:f`, Eva restricts the traces domain to `f`, initializing `f` from `D.empty ()`. When `f` branches immediately (before any shared transition triggers `new_empty ()`), the two branches independently call `add_trans` on `empty`, allocating two distinct `all_edges_ever_created` refs.
   - At the merge point, `Traces.join` checks `not_same_origin c1 c2` (comparing physical equality `c1.all_edges_ever_created != c2.all_edges_ever_created`, line 687) and executes `assert false` at line 703 (exit code 125). The same crash reproduces directly via `D.join` on two states derived from `D.empty ()`.

5. **`copy_edges` emits backward-numbered `Msg "join"` edges that `Graph.epsilon_path` rejects (lines 278–290, 646–672).**
   - `Graph.epsilon_path current stop g` (line 281) gates traversal on `Node.compare current stop <= 0`, assuming every `Msg _` edge strictly increases node IDs.
   - However, `copy_edges` performs a depth-first traversal allocating fresh `Node.next ()` IDs in DFS visit order. When the first branch visits a merge node (allocating e.g. node 80) and a second branch later reaches that cached merge node from a higher-numbered node (e.g. node 83), `copy_edges` emits `83 -> join -> 80` (`Node.compare 83 80 > 0`), which `Graph.epsilon_path` refuses to traverse.

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and live `pub/frama-c` issues and merge requests (read-only `glab api` query for `traces_domain`, `eva-domains traces`, and `traces`, all states, 2026-12-07); zero matching issues or MRs found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- `170-eva-traces-lattice-and-graph-soundness.sh` exits 1 on both `master` `438c6df4` and `34.0~beta`, reproducing all five defects (`base_join_ok=0, top_inc_ok=0, unroll_open_ok=0, origin_cli_ok=0, origin_api_ok=0, backward_eps_ok=0`).
- Verbatim `OCAMLRUNPARAM=b` backtrace captured for the `traces_domain.ml:703` `Assert_failure` crash.
