# Eva Partitioning: Stale `store_index` Under `-eva-hierarchical-convergence` (Soundness) and Two Non-Termination Bugs in `partitioning_parameters.ml`

- **Package:** `168`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (dead code, corrupted `Inout`/`Mem_exec` summary, and false `Valid` assertion under `-eva-hierarchical-convergence`) plus two non-termination bugs in `plugins/eva/src/partitioning/`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4c2ad8f2de022cf866ed56a30e685117a`)
- **Affected files:**
  - `plugins/eva/src/partitioning/trace_partitioning.ml` (`store` record lines 28–37, `reset_store` lines 168–170, `join` lines 240–274, `widen` lines 315–325)
  - `plugins/eva/src/engine/iterator.ml` (`reset_component` lines 466–478, `iterate_element` lines 489–491, `merge_results` lines 573–611)
  - `plugins/eva/src/partitioning/partitioning_parameters.ml` (`find_next_branches` lines 153–159, `flow_actions_v` lines 221–241)
- **Filing text:** [`./filing/168-eva-partitioning-store-and-flow-bugs-issue.md`](./filing/168-eva-partitioning-store-and-flow-bugs-issue.md)
- **Reproducer:** [`./repro/168-eva-partitioning-store-and-flow-bugs.sh`](./repro/168-eva-partitioning-store-and-flow-bugs.sh) ([`168-eva-partitioning-store-and-flow-bugs-hc.c`](./repro/168-eva-partitioning-store-and-flow-bugs-hc.c), [`168-eva-partitioning-store-and-flow-bugs-skip-head.c`](./repro/168-eva-partitioning-store-and-flow-bugs-skip-head.c), [`168-eva-partitioning-store-and-flow-bugs-split-cases.c`](./repro/168-eva-partitioning-store-and-flow-bugs-split-cases.c))
- **Patch:** none (draft issue package)

## Diagnosis

This package combines three defects located in `plugins/eva/src/partitioning/`:

### 1. Stale `store_index` after `Trace_partitioning.reset_store` under `-eva-hierarchical-convergence` (Soundness)

In `plugins/eva/src/partitioning/trace_partitioning.ml`:

- `store` (lines 28–37) maintains both `mutable store_partition : state partition` and `store_index : Index.t` (an immutable record field initialized to `Index.empty ()` at line 66 whose underlying structure is mutated by `Index.add`).
- `reset_store` (lines 168–170) filters `s.store_partition` to keep only entries whose key satisfies `not (Key.exceed_rationing key)`, but never clears or rebuilds `s.store_index`:
  ```ocaml
  let reset_store (s : store) : unit =
    let is_eternal key _state = not (Key.exceed_rationing key) in
    s.store_partition <- Partition.filter is_eternal s.store_partition
  ```
- Under `-eva-hierarchical-convergence`, `Iterator.iterate_element` (`plugins/eva/src/engine/iterator.ml`, lines 489–490) calls `reset_component` (lines 466–478), which calls `Partitioning.reset_store s` (line 474) on every vertex of an inner WTO component whenever the enclosing outer loop starts a new iteration.
- On outer iteration 2, when an inner branch such as `if (i == 0)` narrows back to a state `s` that was already recorded in `store_index` during outer iteration 1:
  - `Partition.find key dest.store_partition` (`trace_partitioning.ml:251`) raises `Not_found` because `reset_store` deleted the `exceed_rationing` entry.
  - `add_state key` (line 266) stores `s` in `dest.store_partition`, but `Index.add s dest.store_index` (line 268) returns `false` because `s` is still in `store_index`, suppressing propagation to successor statements.
  - The successor statement `g = 42;` never receives any state in its `store_partition`, so `merge_results` (`iterator.ml:573–611`) records `Bottom` (dead code), `Inout` omits the write to `g`, `Mem_exec` caches and replays the corrupted summary of `f()` on the second call, and `/*@ assert g == 99; */` is unsoundly proved `Valid` while executing the C99 program compiled with `gcc -std=c99 -O0` returns `42`.
- Control (`frama-c -no-unicode -eva` without `-eva-hierarchical-convergence`) reaches all 20/20 statements, computes `g IN {0; 42; 99}` at the end of `f`, and reports `assertion got status unknown`.

### 2. Disabled rationing on `Skip` statements carrying `//@ merge` or `//@ split` at a WTO loop head (Non-termination)

In `plugins/eva/src/partitioning/partitioning_parameters.ml`:

- `flow_actions_v` (lines 221–241) disables rationing (`store_results = false` and `Ration (Partition.new_rationing ~limit:max_int ~merge:false)`) on any `Skip` statement that carries a flow annotation (`Cil.is_skip stmt.skind && flow_actions <> []`, lines 229 and 234–236).
- When a `goto` loop has that annotated `Skip` as its WTO component head (for example, `L: //@ merge x; x++; if (nd) goto L;`):
  - `Trace_partitioning.join` (`trace_partitioning.ml:240–242`) sees `not dest.rationing`, skips `Domain.is_included` and `store_index` checks, and forwards the entire flow unconditionally.
  - Because `Ration` uses `limit:max_int`, each iteration receives a fresh finite ration stamp `Some (k, 0)` so `Key.exceed_rationing key` remains `false`.
  - `Trace_partitioning.widen` (`trace_partitioning.ml:315`) only initializes a widening state when `Key.exceed_rationing key` is `true`, so widening never triggers even at default `-eva-slevel 0`.
- Eva diverges, printing `Trace partitioning superposing up to 5400 states` within 10 seconds before `timeout 10` terminates it with exit code `124`. Removing `//@ merge x;` makes Eva terminate immediately with exit code `0`.

### 3. Missing visited set in `Partitioning_parameters.find_next_branches` (Non-termination)

In `plugins/eva/src/partitioning/partitioning_parameters.ml`:

- `translate_flow_annotation` handles `FlowSplit (ConditionalCases, _)` (`//@ split \cases;`) with a local helper `find_next_branches` (lines 153–159):
  ```ocaml
  let rec find_next_branches vertex =
    match Eva_automata.G.succ_e automaton.graph vertex with
    | [] -> [] (* No successor, should probably emit a warning? *)
    | [_, _, v] -> find_next_branches v (* only one successor *)
    | l -> List.map do_branch l
  in
  find_next_branches vertex
  ```
- When `//@ split \cases;` precedes a single-successor cycle such as `while (1);`, `find_next_branches` recurses indefinitely without tracking visited vertices, hanging at 100% CPU during automaton setup before any iteration begins (`timeout 10` exits `124`).
- Removing `//@ split \cases;` makes Eva terminate immediately with exit code `0` (`NON TERMINATING FUNCTION`).

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests (read-only `glab api` queries for `hierarchical-convergence`, `partitioning`, and `split cases`, all states, 2026-12-07); zero matching issues or merge requests found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev (Bromine)`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta (Selenium)`):

- `gcc -std=c99 -Wall -Wextra -Werror -O0` compiles all three reproducers cleanly; running `168-eva-partitioning-store-and-flow-bugs-hc.c` exits with status `42` (`g == 42`).
- `168-eva-partitioning-store-and-flow-bugs.sh` exits `1` on both `34.0~beta` and `master` `438c6df4` (`hc_fixed=0, skip_head_fixed=0, split_cases_fixed=0`), while the corresponding controls without `-eva-hierarchical-convergence`, `//@ merge x;`, and `//@ split \cases;` all produce expected sound/terminating results.
