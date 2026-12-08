# Frama-C WP Feature Request: Opt-In `-wp-prover-schedule` Staged Multi-Prover Scheduling (Package 100)

- **Upstream Directory Index:** [`./README.md`](./README.md)
- **Benchmark Evaluation Report:** [`../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md`](../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md)
- **Prior Wave 2 Prototype A/B Report:** [`../../runs/2026-12-01-adaptive-wp-prover-scheduler-ab.md`](../../runs/2026-12-01-adaptive-wp-prover-scheduler-ab.md)
- **Prior Step 0 Census Report:** [`../../runs/2026-12-01-adaptive-wp-prover-scheduler-step0.md`](../../runs/2026-12-01-adaptive-wp-prover-scheduler-step0.md)
- **Filing Issue Text:** [`./filing/100-wp-prover-schedule-issue.md`](./filing/100-wp-prover-schedule-issue.md)
- **Filing MR Text:** [`./filing/100-wp-prover-schedule-mr.md`](./filing/100-wp-prover-schedule-mr.md)
- **Patch (`git format-patch` on `382121def1`):** [`./patches/100-wp-prover-schedule.patch`](./patches/100-wp-prover-schedule.patch)
- **Standalone Reproducer:** [`./repro/100-wp-prover-schedule.sh`](./repro/100-wp-prover-schedule.sh) + [`./repro/100-wp-prover-schedule.c`](./repro/100-wp-prover-schedule.c)

---

## 1. Summary & Motivation

When multiple automated provers are enabled in Frama-C/WP (for example `-wp-prover alt-ergo,z3,cvc5`), `ProverTask.spawn` (`plugins/wp/src/ProverTask.ml`) and `spawn_wp_proofs` (`plugins/wp/src/register.ml`) enqueue every enabled prover concurrently on every non-Qed proof obligation, each with the full `-wp-timeout` (`T`).

In batch, CI, and vulnerability-audit workloads — where many goals are active simultaneously and a non-trivial fraction of VCs are either unprovable or solver-complementary — this parallel race incurs two avoidable costs:

1. **Up to `k * T` CPU burn per unprovable goal (`30s` at `T = 10s` with 3 provers):** Even when one solver (`CVC5`) returns `Unknown` quickly (often under `0.2s`), sibling solvers continue running until `T`.
2. **Canonical-order serialization penalty at `-wp-par 1`:** `Prover.ml` orders provers canonically (`Alt-Ergo`, `CVC5`, `Z3`) regardless of `-wp-prover` CLI ordering. Under `-wp-par 1`, every SMT-solvable goal that `Alt-Ergo` cannot discharge burns a full `T = 10s` `Alt-Ergo` timeout before `CVC5` or `Z3` is ever scheduled.

Across our Step 0 census (8 projects, `1,703` non-Qed VCs), Wave 2 prototype A/B, and `Alt-Ergo 2.6.4` drift check, a zero-ML static 4-stage schedule (`CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50%`) proved strictly dominant over both stock parallel racing and AST/theory-branching heuristics: it keeps `100%` completeness parity with stock parallel racing while cutting total CPU by `68%`–`73%` and wall-clock time by `65%`–`73%`.

---

## 2. Duplicate Search (`pub/frama-c`, 2026-12-02)

A live read-only `glab api` search across `pub/frama-c` (project `780`, issues and merge requests, `state=all`) using queries `prover-schedule`, `prover+schedule`, `staged`, `portfolio`, `ProverTask`, `schedule`, and `wp-prover` returned `67` unique issues and `2` unique MRs — **0 duplicates**.

- Closest complementary neighbour: `#2829` (`[WP] -wp-report-json keeps only the best prover per goal; per-prover verdicts and times are lost`), which concerns report visibility rather than solver scheduling.
- Filing status: **drafted and validated only**; upstream filing remains paused pending maintainer guidance on `#2832`.

---

## 3. Native Upstream Design (`feat/wp-prover-schedule` on `382121def1`)

The patch modifies `5` files under `plugins/wp/src/` (`+165 / -8` lines) and adds `3` test files plus `20` oracles under `plugins/wp/tests/wp_plugin/`:

- `plugins/wp/src/wp_parameters.mli` / `plugins/wp/src/wp_parameters.ml`: adds opt-in string parameter `-wp-prover-schedule <spec>` (default `""`):
  - `""` or `"parallel"`: disabled, stock parallel race unchanged.
  - `"staged"`: `CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50%`.
  - `"fast"`: `Alt-Ergo 5% -> Z3 30% -> CVC5 65%`.
  - `"<prover>:<val>,..."`: explicit ordered stages where `<val>` is a fraction in `(0, 1]` of the goal's timeout or explicit seconds (`2.5s`).
- `plugins/wp/src/ProverTask.mli` / `plugins/wp/src/ProverTask.ml`:
  - Extracts `run_prover_result` returning `VCS.result Task.task` so staged execution can inspect `VCS.Unknown` without duplicating result/progress accounting.
  - Adds `resolve_schedule` (resolving presets against enabled non-Qed provers and appending any other enabled external provers at fraction `1.0`, or parsing custom specs and aborting via `Wp_parameters.abort` on invalid input).
  - Adds `stage_timeouts` computing deterministic nominal slice budgets from `VCS.get_timeout ?kf ~smoke config` (honouring per-function and smoke-test timeouts while eliminating wall-clock drift under `-wp-cache update`).
  - Adds `spawn_staged`, running Qed simplification first, then stepping through stages sequentially per goal, skipping later stages for any prover that already returned `VCS.Unknown` on that goal, and terminating on the first `VCS.is_valid` verdict.
- `plugins/wp/src/register.ml`: resolves the schedule once in `spawn_wp_proofs`, falls back to stock parallel dispatch when `-wp-run-all-provers` is enabled or when the schedule is empty/`parallel`, and otherwise dispatches via `ProverTask.spawn_staged`.

---

## 4. Hard Validation & Benchmark Evidence Summary

All results below are from [`../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md`](../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md) on `35.0~~dev (Bromine)` (`master` `382121def1`), `Alt-Ergo 2.6.4`, `CVC5 1.1.2`, `Z3 4.13.3` (`217` strictly serialized, CPU-pinned containers, `0` parse/container errors):

1. **Full `plugins/wp` non-regression suite:**
   - Unpatched `382121def1`: `./dev/test.sh -p plugins/wp -- -j 8` passes (`369` test files, `31s`).
   - Patched `feat/wp-prover-schedule`: `./dev/test.sh -p plugins/wp -- -j 8` passes (`371` test files, `33s`, `0` oracle regressions), `dune runtest -j 4 plugins/wp/src` passes, and `./dev/test.sh -p -c qualif plugins/wp/tests/wp_plugin/prover_schedule.i plugins/wp/tests/wp_plugin/prover_schedule_cache.i -- -j 4` passes (`30s`).
   - Clean `git am --keep-non-patch` verified on pristine `382121def1` (`28` files, `0` mode changes, `0` executable files, LF endings).
   - Standalone reproducer (`100-wp-prover-schedule.sh`): exits `1` on `34.0~beta` and unpatched `382121def1`; exits `0` on patched `master` (`11 / 13` proved, `5.18s` wall / `6.43s` CPU vs `13.58s` wall / `21.06s` CPU for stock parallel, `[wp] [Cache] found:10` on warm rerun).
2. **Wave 2 cold-cache (`wave2_balanced`, 6 projects, 16 units, 591 non-Qed / 2,213 total VCs, `T = 10s`):**
   - `-wp-par 1`: `staged` proves `439 / 591` (`0` regressions vs `stock_parallel`), `-73.34%` CPU (`994.97s` vs `3,732.44s`), `-72.51%` wall (`1,083.70s` vs `3,942.06s`). `fast` proves `438 / 591` (`-1` slow Alt-Ergo-unique goal), `-76.68%` CPU, `-75.85%` wall.
   - `-wp-par 4`: `staged` proves `439 / 591` (`0` regressions), `-68.85%` CPU (`985.73s` vs `3,163.96s`), `-65.47%` wall (`323.15s` vs `935.99s`). `fast` proves `438 / 591`, `-72.81%` CPU, `-68.89%` wall.
3. **Wave 2 warm-cache (`warm_subset`, 7 units, 164 non-Qed VCs, `-wp-par 4`, `-wp-cache update`):**
   - `staged`: `243 / 244` (`99.59%` hit rate; `0` timeout-recheck misses; lone update is an uncacheable `Z3:4.13.3` `failed` memlimit entry), `12.52s` warm CPU (`17.53x` vs populate; `5.32x` less than warm `stock_parallel` at `66.61s`) and `17.28s` warm wall (`3.79x` faster than warm `stock_parallel` at `65.49s`).
   - `fast`: `214 / 215` (`99.53%` hit rate; `0` timeout-recheck misses), `12.10s` warm CPU, `16.36s` warm wall.
4. **Out-of-distribution OSCS generalization (6 unseen OSCS targets, 279 non-Qed / 587 total VCs, `-wp-par 4`, `T = 10s`):**
   - Both `staged` and `fast` match `stock_parallel` `39 / 279` (`347 / 587`) with `0` per-goal regressions across `tutorials/2018_06_parser/parser_full.c`, `hiredis`, `libspng`, `monocypher`, `mini-gmp`, and `miniz`: `staged` cuts CPU `-71.36%` (`1,367.03s` vs `4,772.65s`) and wall `-69.77%` (`375.43s` vs `1,241.84s`); `fast` cuts CPU `-77.25%` and wall `-75.87%`.
5. **Interactive small-goal boundary check (`-wp-par 4`, `T = 10s`):**
   - On 1-goal under-subscribed Stage-3 Z3 obligations (`wp_acsl/inductive.i` `test_multilabel`, `acsl-by-example/insertion_sort.c` `Rotate_Shift`), `staged` increases wall latency `+236%`–`+277%` (`2.94s`–`3.06s` vs `0.78s`–`0.91s`), directly motivating keeping `-wp-prover-schedule` opt-in (`default = ""`).
