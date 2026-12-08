# [wp] add opt-in -wp-prover-schedule option for staged prover scheduling

- Source branch: `feat/wp-prover-schedule` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `382121def1`. Patch: [`../patches/100-wp-prover-schedule.patch`](../patches/100-wp-prover-schedule.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Motivation

When WP runs multiple external provers (such as `-wp-prover alt-ergo,z3,cvc5`), `ProverTask.spawn` enqueues every prover concurrently for every non-Qed obligation with the full timeout. On multi-goal batch and CI runs containing unprovable or solver-complementary obligations, this wastes up to 3x CPU per unprovable goal and (under `-wp-par 1`) serializes provers in canonical order before reaching faster SMT solvers.

## Summary of changes

- **`plugins/wp/src/wp_parameters.mli` and `plugins/wp/src/wp_parameters.ml`:** add the opt-in string option `-wp-prover-schedule <spec>` (default empty, preserving stock parallel racing). Supported values are `""` / `parallel`, the `staged` preset (CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50%), the `fast` preset (Alt-Ergo 5% -> Z3 30% -> CVC5 65%), and explicit `<prover>:<budget>,...` lists where each budget is a fraction of `-wp-timeout` in (0, 1] or seconds (e.g. `2.5s`).
- **`plugins/wp/src/ProverTask.mli` and `plugins/wp/src/ProverTask.ml`:**
  - Factor out `run_prover_result` returning the prover's `VCS.result` so staged execution can inspect `Unknown` verdicts while keeping result/progress callbacks unchanged.
  - Add `resolve_schedule` to resolve presets against enabled external provers (appending any other enabled external provers not listed by the preset at fraction 1.0) or parse explicit schedules with validation and clean `Wp_parameters.abort` diagnostics.
  - Add `stage_timeouts` to derive deterministic nominal timeout slices from `VCS.get_timeout ?kf ~smoke config`, honouring per-function and smoke-test timeouts and avoiding wall-clock drift that would cause `Cache.ml` timeout-recheck misses on warm reruns.
  - Add `spawn_staged` to simplify with Qed once, run stages sequentially per goal, skip later stages for any prover that already returned `Unknown` on that goal, and stop on the first valid verdict.
- **`plugins/wp/src/register.ml`:** resolve the schedule once in `spawn_wp_proofs`, fall back to stock `ProverTask.spawn` when the schedule is empty/parallel or `-wp-run-all-provers` is set, and otherwise dispatch via `ProverTask.spawn_staged`.
- **Tests (`plugins/wp/tests/wp_plugin/`):** add `prover_schedule.i` (11 default runs covering presets and invalid-spec aborts, plus 8 `qualif` runs covering `parallel`, `staged`, `fast`, explicit schedules, smoke tests, and `-wp-run-all-provers`), `prover_schedule_cache.i` and `prover_schedule_cache.sh` (verifying custom Z3-first ordering via `-wp-report-json`, smoke tests, and zero warm-cache misses under `-wp-cache update`), and their 20 oracles.

## Benchmark summary and trade-offs

Measured in strictly serialized, CPU-pinned Docker containers on `master` `382121def1` with Alt-Ergo 2.6.4, CVC5 1.1.2, and Z3 4.13.3 (`T = 10s`, `-wp-memlimit 1000`):

- **Six-project corpus (16 units, 591 non-Qed / 2,213 total VCs, cold cache):** `staged` matches stock parallel completeness (439 / 591, zero regressions) while cutting CPU by 73.3% and wall time by 72.5% at `-wp-par 1` (994.97s vs 3,732.44s CPU), and cutting CPU by 68.9% and wall time by 65.5% at `-wp-par 4` (985.73s vs 3,163.96s CPU). `fast` cuts CPU by 76.7% / 72.8% with 1 missed slow Alt-Ergo-unique goal (438 / 591).
- **Warm cache (`-wp-cache update`, 7 units, 164 non-Qed VCs, `-wp-par 4`):** zero timeout-recheck misses for both `staged` (243 / 244 = 99.59% hits; lone rerun is an uncacheable Z3 memlimit failure) and `fast` (214 / 215 = 99.53% hits). Warm `staged` uses 5.32x less CPU (12.52s vs 66.61s) and 3.79x less wall time (17.28s vs 65.49s) than warm stock parallel.
- **Six unseen `open-source-case-studies` targets (279 non-Qed / 587 total VCs, `-wp-par 4`):** both `staged` (-71.4% CPU, -69.8% wall) and `fast` (-77.2% CPU, -75.9% wall) match stock parallel (39 / 279) with zero per-goal regressions.
- **Opt-in rationale:** on single-goal under-subscribed runs at `-wp-par 4` where only Z3 proves the goal, `staged` adds wall latency (2.94s-3.06s vs 0.78s-0.91s) because earlier stages run sequentially instead of racing on idle cores. Keeping the option opt-in preserves stock interactive latency by default.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0, Alt-Ergo 2.6.4, CVC5 1.1.2, Z3 4.13.3), upstream `master` at `382121def1`:

- **Full `plugins/wp` default test suite (`./dev/test.sh -p plugins/wp -- -j 8`):** passes on both unpatched base (369 test files) and patched branch (371 test files) with zero regressions and zero diffs on existing oracles.
- **New `qualif` tests (`./dev/test.sh -p -c qualif plugins/wp/tests/wp_plugin/prover_schedule.i plugins/wp/tests/wp_plugin/prover_schedule_cache.i -- -j 4`):** all 9 runs pass (including custom Z3-first JSON report verification, smoke tests, and zero-miss `-wp-cache update` warm rerun).
- **WP source tests (`dune runtest -j 4 plugins/wp/src`):** passes.
- **Patch hygiene:** `git am --keep-non-patch` applies cleanly on pristine `382121def1` with zero mode changes and LF line endings.
- **Not run:** `./dev/check-files.sh` (the scratch image did not have `ocp-indent.dynlink` installed), the full WP `qualif` suite beyond the new tests, WP manual LaTeX build, and test suites outside `plugins/wp`.

The analysis, implementation, and benchmark evaluation were prepared with LLM assistance; I reviewed them and ran the tests and benchmarks described above.
