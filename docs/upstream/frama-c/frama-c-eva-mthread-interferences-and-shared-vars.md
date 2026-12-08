# Eva Mthread: Soundness Defects in Interference Tracking, Shared-Variable Discovery, and Non-Cvalue Unlock Injection

- **Package:** `176`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (false `Valid` assertions and missed concurrent interferences in `-eva -mthread` across five interference and shared-variable tracking defects)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/engine/concurrency/interferences.ml` (`Interference.is_included`, lines 39–43; `ByPosition.add_and_widen`, lines 124–150; `add_last_analysis`, lines 215–240; `applicable`, lines 306–319; `inject`, lines 325–340; `inject_after_change`, lines 356–381)
  - `plugins/eva/src/mthread/mt_shared_vars.ml` (`keep_base`, lines 45–50; `filter_inout_access`, lines 66–79; `concurrent_accesses_all_threads`, lines 557–595)
  - `plugins/eva/src/mthread/mt_mutexes.ml` (`classify_access`, line 105)
  - `plugins/eva/src/mthread/mt_analysis_fixpoint.ml` (`compute_shared_vars`, lines 161–184)
  - `plugins/eva/src/mthread/mt_interferences.ml` (`concurrent_writes`, lines 9–24)
  - `plugins/eva/src/mthread/mt_analysis_hooks.ml` (`sync_values`, lines 233–263; `update_initial_state`, line 425; `aux_mutex`, line 692)
  - `plugins/eva/src/mthread/mt_memory.ml` (`clear_non_globals`, lines 215–216)
  - `plugins/eva/src/engine/transfer_stmt.ml` (`assign`, line 255; `assume`, line 274; `process_call`, line 288)
- **Filing text:** [`./filing/176-eva-mthread-interferences-and-shared-vars-issue.md`](./filing/176-eva-mthread-interferences-and-shared-vars-issue.md)
- **Reproducer:** [`./repro/176-eva-mthread-interferences-and-shared-vars.sh`](./repro/176-eva-mthread-interferences-and-shared-vars.sh) ([`replicated`](./repro/176-eva-mthread-interferences-and-shared-vars-replicated.c), [`access`](./repro/176-eva-mthread-interferences-and-shared-vars-access.c), [`writeonly`](./repro/176-eva-mthread-interferences-and-shared-vars-writeonly.c), [`local`](./repro/176-eva-mthread-interferences-and-shared-vars-local.c), [`unlock`](./repro/176-eva-mthread-interferences-and-shared-vars-unlock.c))
- **Patch:** none (issue-only; requires coordinated soundness updates across `Interferences`, `Mt_shared_vars`, `Mt_interferences`, and `Mt_analysis_hooks`)

## Diagnosis

Five soundness defects in Eva's Mthread interference engine and shared-variable discovery cause
`-eva -mthread` to omit concurrent writes from abstract states and prove false assertions `Valid`:

1. **Self-replicated threads sharing a `Thread.t` identity never interfere (`interferences.ml:306-319`, `mt_shared_vars.ml:557-568`, `mt_mutexes.ml:105`, `mt_analysis_hooks.ml:260`):**
   - When multiple thread instances are spawned from the same creation site (e.g. inside a loop),
     Mthread represents all of them with one abstract `Thread.t`.
   - `Interferences.applicable` excludes `thread` whenever `Thread.equal thread current_thread`,
     `Mt_shared_vars.concurrent_accesses_all_threads` only checks distinct pairs `(th, th')` in
     an upper-triangular loop, `Mt_mutexes.classify_access` skips `Thread.equal th_read th_write`,
     and `Mt_analysis_hooks.sync_values` skips `ThreadState.equal analysis.curr_thread th`.
   - Consequently, concurrent accesses between two instances of the same abstract thread produce
     `Shared memory: \nothing`, zero data races, and false `Valid` assertions (`r == 0` while
     another instance writes `g = 42`).

2. **`Interference.is_included` ignores the `access` footprint (`interferences.ml:39-43,131-132,228-237`):**
   - `Interference.is_included l r` only compares `l.state` against `r.state` under the false
     assumption that state inclusion implies access inclusion.
   - However, `add_last_analysis` (`interferences.ml:228-237`) filters `access` to the current
     iteration's `shared_bases`. When a statement `*p = 1` writes `{&g1, &g2}`, iteration 2 records
     `state` (already containing `g1, g2 IN {0; 1}`) with `access.write = {g1}` because only `g1`
     is shared so far. When `g2` is discovered as shared in iteration 3, the newly computed
     interference has the same `state` but a strictly larger `access.write = {g1, g2}`.
   - `ByPosition.add_and_widen` (`interferences.ml:131-132`) sees `Interference.is_included`
     return `true` and keeps `previous`, permanently dropping `g2` from `access.write`.
     `Interferences.inject` (`interferences.ml:330-334`) then never overwrites `g2`, so `w2` proves
     `/*@ assert b == 0; */` `Valid` even while `[eva:data-races]` itself reports the unprotected
     race on `g2`.

3. **Default `-mt-write-races=false` excludes write-only globals from shared-base discovery (`mt_shared_vars.ml:587-591`, `mt_analysis_fixpoint.ml:164-183`):**
   - When two threads write a global `g` and `g` is only read inside an ACSL assertion
     (`/*@ assert g == 1; */`), `concurrent_accesses_all_threads` sees `read_access = false, write_access = true`
     and drops `g` unless `-mt-write-races` is enabled.
   - Because `Mt_analysis_fixpoint.compute_shared_vars` derives `analysis.concurrent_accesses`
     (and thus `Mt_interferences.shared_bases`) from `ww_accesses @ rw_accesses`, no interference
     is injected for `g` and `/*@ assert g == 1; */` is proved `Valid`. Enabling `-mt-write-races`
     causes Eva to report `assertion got status unknown` as expected.

4. **Escaped stack-local variables passed by pointer are filtered out (`mt_shared_vars.ml:46,77`, `mt_interferences.ml:18`, `interferences.ml:358`, `mt_analysis_hooks.ml:425`):**
   - Every layer of Mthread's shared-variable and interference pipeline discards non-global bases
     (`Base.is_any_formal_or_local`, `Base.is_global`, `Inout_access.keep_globals_only`, and
     `Mt_memory.clear_non_globals`).
   - Passing `&local_x` from `main` to `worker` via `Frama_C_thread_create` lets `worker` write
     `*p = 42` while `main` reads `local_x`, yet Mthread reports `Shared memory: \nothing` and
     proves `/*@ assert r == 0; */` `Valid`.

5. **Mutex unlock syncs only `Cvalue` and skips `Interferences.inject` on non-Cvalue domains (`mt_analysis_hooks.ml:692`, `interferences.ml:356-381`, `transfer_stmt.ml:255,274,288`):**
   - `aux_mutex` calls `sync_values`, which only updates `Cvalue.Model.t`.
   - `Interferences.inject_after_change` is invoked after assignments, assumptions, and before
     calls, and only when the statement's access footprint intersects `shared_bases`. Unlocking a
     mutex changes `Mt_domain` locksets so previously mutex-protected interferences become
     applicable immediately after `Frama_C_mutex_unlock(m1)`, without any interference injection
     into non-Cvalue Eva domains.
   - Under `-eva-domains symbolic-locations`, `*p = 0` inside the critical section binds `*p -> 0`.
     After `Frama_C_mutex_unlock(m1)`, `Cvalue` updates `g1` and `g2` to `{0; 42}`, but
     `symbolic-locations` keeps its stale binding `*p -> 0`. Evaluating `int r = *p` queries
     `symbolic-locations` before `inject_after_change` runs, narrowing `r` to `{0}` and proving
     `/*@ assert r == 0; */` `Valid` (whereas plain Cvalue without `symbolic-locations` soundly
     reports `unknown`).

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv),
and live `pub/frama-c` issues and merge requests (read-only `glab api` query for `mthread`, all
states, 2026-12-07). Existing open Mthread issues `#2727` and `#2728` are unrelated; zero
duplicates found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master`
at `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- [`./repro/176-eva-mthread-interferences-and-shared-vars.sh`](./repro/176-eva-mthread-interferences-and-shared-vars.sh)
  exits 1 on both `master` `438c6df4` and `34.0~beta`, with all five witnesses reproducing
  (`repl_ok=0, acc_ok=0, wo_ok=0, loc_ok=0, unl_ok=0`).
- Control runs verified on both versions: adding `-mt-write-races` to the write-only witness and
  dropping `-eva-domains symbolic-locations` on the unlock witness both restore the expected
  `unknown` status.
