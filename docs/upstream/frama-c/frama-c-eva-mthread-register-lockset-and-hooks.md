# Eva Mthread: Soundness Defects in Lockset Register, Unlock Error Fallback, CFG Call Context, and Imprecise Thread Hooks

- **Package:** `175`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (false `Valid` assertions and missed data races in `-eva -mthread` under imprecise mutex/thread arguments, unlock errors, and callee-acquired mutexes)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/mthread/mt_register.ml` (`Make.update`, lines 83–98; `Thread.change_running`/`start`/`suspend`/`cancel`, lines 194–203; `MutexKey.of_value`, lines 212–222; `Mutex.lock`/`unlock`, lines 256–257)
  - `plugins/eva/src/domains/mthread/mt_domain.ml` (`Transfer.finalize_call`, lines 259–272)
  - `plugins/eva/src/mthread/mt_cfg.ml` (`update_cfg_contexts`, lines 832–848)
  - `plugins/eva/src/mthread/mt_analysis_hooks.ml` (`hook_thread_creation`, lines 379–418; `hook_thread_start_suspend`, lines 441–460; `aux_mutex`, lines 676–696)
  - `plugins/eva/src/mthread/mt_memory.ml` (`extract_fun`, lines 147–152; `extract_int`, lines 171–174)
- **Filing text:** [`./filing/175-eva-mthread-register-lockset-and-hooks-issue.md`](./filing/175-eva-mthread-register-lockset-and-hooks-issue.md)
- **Reproducer:** [`./repro/175-eva-mthread-register-lockset-and-hooks.sh`](./repro/175-eva-mthread-register-lockset-and-hooks.sh) ([`lock`](./repro/175-eva-mthread-register-lockset-and-hooks-lock.c), [`unlock`](./repro/175-eva-mthread-register-lockset-and-hooks-unlock.c), [`cfg`](./repro/175-eva-mthread-register-lockset-and-hooks-cfg.c), [`start`](./repro/175-eva-mthread-register-lockset-and-hooks-start.c), [`create`](./repro/175-eva-mthread-register-lockset-and-hooks-create.c))
- **Patch:** none (issue-only; requires coordinated soundness updates across `Mt_register`, `Mt_domain`, `Mt_cfg`, and `Mt_analysis_hooks`)

## Diagnosis

Four soundness defects in Eva's Mthread lockset register, CFG protection context, and concurrency
builtin hooks cause Eva to drop interferences, suppress data races, or prove false assertions
`Valid` under `-eva -mthread`:

1. **Strong update on imprecise mutex/thread sets (`Mt_register.Make.update`, lines 83–98):**
   - `Make.update` calls `Key.of_value keys_value` to obtain a list of candidate keys, then folds
     `update_one` over every key, performing `add key (new_status status) register` (strong update)
     instead of joining `status` with `new_status status` (weak update) when the key set has
     cardinality greater than 1.
   - Because `Mt_register.Mutex` is a must-lock map (`Locked` means the mutex is definitely held,
     `Unlocked` is top for lock status), calling `Frama_C_mutex_lock(cond ? m1 : m2)` marks both
     `m1` and `m2` as `Locked`. `Interferences.applicable` then treats `m1` as held by `main` and
     discards `worker`'s write `g = 42` protected by `m1`, so `/*@ assert r == 0; */` is proved
     `Valid` even though `cond == 0` locks `m2` and leaves `g` unprotected. Notice that the legacy
     Cvalue hook in `aux_mutex` warns and ignores `{1; 2}`, so `[eva:data-races]` even reports the
     unprotected race on `g` while `Mt_domain` simultaneously suppresses the interference and
     proves `r == 0` valid.
   - Symmetrically, `Mt_register.Thread.suspend` (`mt_register.ml:194-202`) strongly marks every
     candidate thread in an imprecise thread-id set as `running = False`.

2. **Stale `Locked` mutex retained on error/imprecise unlock (`Mt_domain.finalize_call`, lines 269–270; `Mt_analysis_hooks.aux_mutex`, lines 676–696):**
   - When `Frama_C_mutex_unlock(cond ? m1 : 99)` runs while `m1` is locked, `MutexKey.of_value`
     fails on invalid id 99 (`Result.error "Not a valid mutex id '99'."`).
   - `Mt_domain.Transfer.finalize_call` handles errors via `let error = (post, Value.top) in Result.log ~error`,
     returning `post` unchanged so `m1` remains `Locked`.
   - In parallel, `aux_mutex` in `mt_analysis_hooks.ml` rejects `{1; 99}` via
     `Mt_memory.extract_int_possibly_zero` and returns `state` unchanged.
   - Both domains therefore retain `m1` as definitely locked after an unlock that actually releases
     `m1` whenever `cond != 0`, reporting `g protected by m1`, `Possible read/write data races: none`,
     and proving `/*@ assert r == 0; */` `Valid`.

3. **CFG protection context computed from `state_after` (`Mt_cfg.update_cfg_contexts`, lines 832–848):**
   - `update_cfg_contexts` sets `node.cfgn_context <- compute_context state_after` whenever
     `state_after` is reachable, falling back to `state_before` only if `state_after` is bottom.
   - For a function call statement `int r = take_and_lock(g);` where `take_and_lock` locks `m1`,
     the argument `g` is evaluated before the call enters `take_and_lock`, when `m1` is unlocked.
     Because `m1` is locked in `state_after`, `Mt_cfg` records `m1` as protecting the statement,
     reporting `g protected by m1`, `g: Read by <main>, Write by w: protected by m1`, and
     `Possible read/write data races: none`.

4. **Imprecise `Frama_C_thread_create` / `Frama_C_thread_start` silently ignored (`Mt_analysis_hooks`, lines 383 and 445):**
   - `hook_thread_creation` calls `Mt_memory.extract_fun f` (`Addresses.Bytes.find_lonely_key`,
     `mt_memory.ml:147-152`) and `hook_thread_start_suspend` calls `Mt_memory.extract_int offset`
     (`Ival.project_int`, `mt_memory.ml:171-174`).
   - Any multi-target function pointer (`cond ? w1 : w2`) or non-singleton thread id (`cond ? t1 : t2`)
     triggers `catch_conversion`, prints a warning ending in `Ignoring.`, and skips spawning or
     starting all candidate threads. Eva finishes in 0 fixpoint iterations with 33% function coverage
     and proves `/*@ assert r == 0; */` `Valid` even though `w1` writes `g = 42`.

## Duplicate Search

Checked [`./README.md`](./README.md), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv),
and live `pub/frama-c` issues and merge requests (read-only `glab api` query for `mthread`, all
states, 2026-12-07). Existing open Mthread issues `#2727` (header type conflict with `signal.h`)
and `#2728` (false-positive data race on surely protected accesses) are unrelated; zero duplicates
found.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master`
at `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- [`./repro/175-eva-mthread-register-lockset-and-hooks.sh`](./repro/175-eva-mthread-register-lockset-and-hooks.sh)
  exits 1 on both `master` `438c6df4` and `34.0~beta`, with all five witnesses reproducing
  (`lock_ok=0, unlock_ok=0, cfg_ok=0, start_ok=0, create_ok=0`).
