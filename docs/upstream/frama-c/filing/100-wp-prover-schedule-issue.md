# [WP] Feature request: opt-in `-wp-prover-schedule` for staged multi-prover scheduling

<!-- Everything below this line is the issue description. -->

### Summary

When multiple automated provers are enabled in WP (such as `-wp-prover alt-ergo,z3,cvc5`), `ProverTask.spawn` enqueues every enabled prover simultaneously on every non-Qed proof obligation, each with the full `-wp-timeout`. On multi-goal batch, CI, and audit runs that contain unprovable or solver-complementary obligations, this parallel race burns up to 3x the timeout per unprovable goal and (under `-wp-par 1`) serializes solvers in canonical order (`Alt-Ergo`, `CVC5`, `Z3`), forcing `Alt-Ergo` to time out before faster SMT solvers run.

This feature request proposes an opt-in `-wp-prover-schedule <spec>` option (default empty, keeping stock parallel racing unchanged) that schedules provers sequentially per goal in deterministic timeout slices (`staged`, `fast`, or an explicit `<prover>:<budget>,...` list). Across 6 benchmark projects (591 non-Qed VCs) and 6 unseen open-source case studies (279 non-Qed VCs), the `staged` preset matches stock parallel proved-goal completeness with zero regressions while cutting total CPU by 68.9% to 73.3% and wall-clock time by 65.5% to 72.5%, with zero timeout-recheck misses under `-wp-cache update`.

### Steps to reproduce the issue

`100-wp-prover-schedule.c`:

```c
/* Minimal self-contained C/ACSL demo for -wp-prover-schedule. */

/*@ axiomatic Hard {
      logic integer f(integer x);
      axiom ax_add:
        \forall integer x, y; f(x + y) == f(x) + f(y) + x * y;
    }
*/

/*@ requires 0 <= a <= 100 && 0 <= b <= 100;
    ensures \result == a * a + 2 * a * b + b * b;
*/
int provable_quad(int a, int b) {
  int s = a + b;
  return s * s;
}

/*@ ensures x >= 0 && y < 0 ==> (x / y) <= 0;
    ensures x <= 0 && y < 0 ==> (x / y) >= 0;
*/
void provable_div_sign(int x, int y) {
  (void)x;
  (void)y;
}

/*@ requires x >= 0;
    ensures \result == 42;
*/
int unprovable_const(int x) {
  return x;
}

/*@ requires x > 0 && y > 0;
    ensures f(x * y) == f(x) * f(y);
*/
int hard_axiom_timeout(int x, int y) {
  return x + y;
}
```

Run stock multi-prover WP with Alt-Ergo, Z3, and CVC5 at a 4-second timeout and 2 workers:

```sh
time -p frama-c -wp -wp-split -wp-par 2 -wp-cache none \
  -wp-prover alt-ergo,z3,cvc5 -wp-timeout 4 \
  100-wp-prover-schedule.c
```

Then attempt staged scheduling on stock Frama-C:

```sh
frama-c -wp -wp-split -wp-par 2 -wp-cache none \
  -wp-prover alt-ergo,z3,cvc5 -wp-prover-schedule staged -wp-timeout 4 \
  100-wp-prover-schedule.c
```

### Expected behaviour

WP offers an opt-in `-wp-prover-schedule` parameter supporting built-in presets (`staged` and `fast`) as well as custom `<prover>:<budget>,...` specifications, while preserving stock parallel racing by default (`""` or `parallel`) and when `-wp-run-all-provers` is active. On `100-wp-prover-schedule.c`, `-wp-prover-schedule staged` proves the same 11 / 13 goals in roughly a third of the CPU time and less than half the wall-clock time, and warm reruns under `-wp-cache update` hit all cached entries without timeout-recheck churn:

```text
[kernel] Parsing 100-wp-prover-schedule.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 5 goals scheduled
[wp] [Timeout] typed_unprovable_const_ensures (Alt-Ergo)
[wp] [Timeout] typed_hard_axiom_timeout_ensures (Qed 1ms) (Alt-Ergo)
[wp] Proved goals:   11 / 13
  Terminating:     4
  Unreachable:     4
  Qed:             0 (0.55ms-0.80ms-2ms)
  CVC5 1.1.2:      3 (3ms-10ms-16ms)
  Timeout:         2
[wp:pedantic-assigns] 100-wp-prover-schedule.c:13: Warning: 
  No 'assigns' specification for function 'provable_quad'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:21: Warning: 
  No 'assigns' specification for function 'provable_div_sign'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:29: Warning: 
  No 'assigns' specification for function 'unprovable_const'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:36: Warning: 
  No 'assigns' specification for function 'hard_axiom_timeout'.
  Callers assumptions might be imprecise.
real 5.18
user 6.12
sys 0.31
```

### Actual behaviour

Stock Frama-C has no staged scheduling option (`option '-wp-prover-schedule' is unknown`, exit 1 on both 35.0~~dev `382121def1` and 34.0~beta), and the parallel race spends 13.58s wall and 21.06s CPU on the same 5 non-Qed goals:

```text
[kernel] Parsing 100-wp-prover-schedule.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 5 goals scheduled
[wp] [Timeout] typed_unprovable_const_ensures (Qed 0.54ms) (Alt-Ergo)
[wp] [Timeout] typed_hard_axiom_timeout_ensures (Qed 1ms) (Alt-Ergo)
[wp] Proved goals:   11 / 13
  Terminating:       4
  Unreachable:       4
  Qed:               0 (0.54ms-1ms-2ms)
  Alt-Ergo 2.6.4:    1 (15ms)
  CVC5 1.1.2:        2 (17ms-21ms)
  Timeout:           2
[wp:pedantic-assigns] 100-wp-prover-schedule.c:13: Warning: 
  No 'assigns' specification for function 'provable_quad'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:21: Warning: 
  No 'assigns' specification for function 'provable_div_sign'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:29: Warning: 
  No 'assigns' specification for function 'unprovable_const'.
  Callers assumptions might be imprecise.
[wp:pedantic-assigns] 100-wp-prover-schedule.c:36: Warning: 
  No 'assigns' specification for function 'hard_axiom_timeout'.
  Callers assumptions might be imprecise.
real 13.58
user 20.32
sys 0.74
```

Passing `-wp-prover-schedule staged` aborts:

```text
[kernel] User Error: option `-wp-prover-schedule' is unknown.
  use `frama-c -help' for more information.
[kernel] Frama-C aborted: invalid user input.
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium), identical behaviour
- Plug-in used: WP (`-wp`), tested with Alt-Ergo 2.6.4, CVC5 1.1.2, and Z3 4.13.3
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

#### Proposed CLI and implementation

The accompanying merge request adds an opt-in `-wp-prover-schedule <spec>` parameter in `wp_parameters.ml`, staged scheduling helpers in `ProverTask.ml` (`resolve_schedule`, `stage_timeouts`, `spawn_staged`), and dispatch in `register.ml` (165 insertions, 8 deletions across 5 OCaml files, zero external dependencies):

- Empty string or `parallel`: stock parallel race (default, zero behaviour change).
- `staged`: CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50% of the goal's timeout. Putting CVC5 first clears easy SMT goals and detects fast `Unknown` verdicts; placing CVC5 last avoids re-running Alt-Ergo on unprovable goals while still giving Alt-Ergo 20% for harder lemmas.
- `fast`: Alt-Ergo 5% -> Z3 30% -> CVC5 65%, trading occasional slow Alt-Ergo-unique lemmas for minimum CPU.
- `<prover>:<val>,...`: explicit ordered stages where `<val>` is either a fraction in (0, 1] of the goal's configured timeout or explicit seconds (such as `z3:1s,alt-ergo:1s`).

Key design choices:

- **Deterministic nominal slice budgets for WP cache compatibility.** Stage timeouts are derived purely from `VCS.get_timeout ?kf ~smoke config` rather than live wall-clock elapsed time, so warm reruns under `-wp-cache update` request the exact same timeout slice per stage and avoid `Cache.ml` timeout-recheck misses.
- **Per-goal `Unknown` pruning.** Within a goal, if a prover returns `Unknown` in an earlier stage (for example CVC5 in stage 1 of `staged`), later stages naming that same prover are skipped automatically.
- **Unlisted enabled provers and `-wp-run-all-provers`.** Presets append any additional enabled external provers not named in the preset at fraction 1.0, and `-wp-run-all-provers` disables staged scheduling and falls back to stock dispatch.

#### Benchmark evidence

All timings below were measured inside strictly serialized, CPU-pinned Docker containers (`--network=none`, `-wp-memlimit 1000`, `T = 10s`, Alt-Ergo 2.6.4, CVC5 1.1.2, Z3 4.13.3; physical core 0 for `-wp-par 1`, disjoint physical cores 0, 2, 4, 6 for `-wp-par 4`), recording both wall-clock seconds and cgroup v2 `cpu.stat` total CPU-seconds across `frama-c`, `why3server`, and all solver processes (matching `getrusage` within 0.02%).

**1. Six-project cold-cache benchmark (16 full units, 591 non-Qed / 2,213 total VCs: `acsl-by-example`, `frama-c-wp-tests`, `verker`, `x509-parser`, `libmnl`, `minmea`; `-wp-cache none`):**

| Configuration | `-wp-par` | Wall (s) | Wall vs Parallel | CPU (s) | CPU vs Parallel | Non-Qed Proved | Total Proved | Regressions vs Parallel |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `alt-ergo` (stock) | 1 | 2,311.18 | -41.37% | 2,154.70 | -42.27% | 381 / 591 | 2,003 / 2,213 | 58 |
| `alt-ergo,z3,cvc5` (stock) | 1 | 3,942.06 | 0.00% | 3,732.44 | 0.00% | 439 / 591 | 2,061 / 2,213 | 0 |
| `-wp-prover-schedule staged` | 1 | 1,083.70 | -72.51% | 994.97 | -73.34% | 439 / 591 | 2,061 / 2,213 | 0 |
| `-wp-prover-schedule fast` | 1 | 952.05 | -75.85% | 870.48 | -76.68% | 438 / 591 | 2,060 / 2,213 | 1 |
| `alt-ergo` (stock) | 4 | 648.35 | -30.73% | 2,152.89 | -31.96% | 381 / 591 | 2,003 / 2,213 | 58 |
| `alt-ergo,z3,cvc5` (stock) | 4 | 935.99 | 0.00% | 3,163.96 | 0.00% | 439 / 591 | 2,061 / 2,213 | 0 |
| `-wp-prover-schedule staged` | 4 | 323.15 | -65.47% | 985.73 | -68.85% | 439 / 591 | 2,061 / 2,213 | 0 |
| `-wp-prover-schedule fast` | 4 | 291.21 | -68.89% | 860.33 | -72.81% | 438 / 591 | 2,060 / 2,213 | 1 |

At both parallelism levels, `staged` matches stock parallel on every single one of the 591 non-Qed goals while using less than half the CPU of single-prover Alt-Ergo (despite proving 58 more goals). The single goal missed by `fast` is a 0.72s Alt-Ergo-unique assertion in `acsl-by-example/insertion_sort`, which exceeds `fast`'s 0.50s Alt-Ergo slice.

**2. Warm-cache verification (7-unit subset, 164 non-Qed VCs, `-wp-par 4`, `-wp-cache update`):**

| Configuration | Populate Wall / CPU (s) | Warm Wall / CPU (s) | Wall / CPU Speedup | Warm Lookups (Found / Updated) | Hit Rate | Timeout-Recheck Misses |
| :--- | :---: | :---: | :---: | :---: | ---: | ---: |
| `alt-ergo` (stock) | 127.39 / 321.82 | 26.72 / 8.92 | 4.77x / 36.08x | 153 (153 / 0) | 100.00% | 0 |
| `alt-ergo,z3,cvc5` (stock) | 218.86 / 645.55 | 65.49 / 66.61 | 3.34x / 9.69x | 312 (290 / 22) | 92.95% | 0 |
| `-wp-prover-schedule staged` | 82.31 / 219.58 | 17.28 / 12.52 | 4.76x / 17.53x | 244 (243 / 1) | 99.59% | 0 |
| `-wp-prover-schedule fast` | 70.98 / 185.55 | 16.36 / 12.10 | 4.34x / 15.34x | 215 (214 / 1) | 99.53% | 0 |

The single updated entry on warm rerun for `staged` and `fast` is an uncacheable Z3 memlimit `failed` entry in `acsl_float_const` (`Cache.ml` never caches `Failed`); all cacheable verdicts (`Valid`, `Unknown`, `Timeout`) hit at 100.00% with zero timeout-recheck misses. Stock parallel incurs 22 warm misses (4 Z3 `failed` entries plus 18 sibling provers cancelled mid-race on populate), making warm `staged` 5.32x cheaper in CPU and 3.79x faster in wall time than warm stock parallel.

**3. Out-of-distribution `open-source-case-studies` generalization (6 unseen C targets, 279 non-Qed / 587 total VCs, `-wp-par 4`, `T = 10s`):**

| Target | Non-Qed VCs | Stock Parallel Proved (Wall / CPU) | `staged` Proved (Wall / CPU) | `fast` Proved (Wall / CPU) | Per-Goal Regressions |
| :--- | ---: | :---: | :---: | :---: | ---: |
| `tutorials/2018_06_parser/parser_full.c` | 44 | 25 (117.09s / 429.12s) | 25 (39.50s / 132.63s) | 25 (32.17s / 113.18s) | 0 |
| `hiredis` (`read.c`, 5 functions) | 53 | 9 (170.62s / 650.35s) | 9 (48.56s / 170.60s) | 9 (32.52s / 112.99s) | 0 |
| `libspng` (`spng.c`, 8 functions) | 83 | 3 (384.82s / 1,494.80s) | 3 (103.67s / 381.87s) | 3 (74.80s / 270.92s) | 0 |
| `monocypher` (`monocypher.c`, 11 functions) | 31 | 0 (166.50s / 645.46s) | 0 (54.94s / 201.42s) | 0 (47.56s / 177.18s) | 0 |
| `mini-gmp` (`mini-gmp.c`, 7 functions) | 49 | 2 (279.20s / 1,089.21s) | 2 (89.44s / 332.46s) | 2 (76.88s / 281.16s) | 0 |
| `miniz` (`miniz.c`, `mz_adler32`, `mz_crc32`) | 19 | 0 (123.60s / 463.72s) | 0 (39.33s / 148.05s) | 0 (35.73s / 130.48s) | 0 |
| Aggregate (6 targets) | 279 | 39 (1,241.84s / 4,772.65s) | 39 (375.43s / 1,367.03s) | 39 (299.67s / 1,085.90s) | 0 |

Across all 6 unseen codebases, `staged` cuts CPU by 71.36% and wall time by 69.77% (and `fast` by 77.25% CPU / 75.87% wall) with zero per-goal regressions.

#### Trade-offs and why this option should remain opt-in

Staged scheduling is not strictly better in every scenario, which is why the proposal leaves stock parallel racing as the default:

- **Under-subscribed interactive latency.** When proving 1 or 2 goals on a multi-core machine (`-wp-par 4`), stock parallel racing uses idle cores to run all provers concurrently. On a single Z3-solved goal (`wp_acsl/inductive.i` `test_multilabel` and `acsl-by-example/insertion_sort.c` `Rotate_Shift`), stock parallel finishes in 0.78s and 0.91s wall time, whereas `staged` waits through CVC5 (0.5s) and Alt-Ergo (2.0s) before launching Z3, taking 2.94s (+277%) and 3.06s (+236%). Once a unit includes even one unprovable goal (for example the full 3-goal `inductive.i`), `staged` already improves both wall time (5.85s vs 10.92s) and CPU (8.87s vs 22.14s).
- **Single-prover proofs between a stage slice and `-wp-timeout`.** Because each stage gets a fraction of `-wp-timeout` (20% for Alt-Ergo and 25% for Z3 in `staged`, 5% for Alt-Ergo in `fast`), a hard goal that only Alt-Ergo or Z3 can prove in, say, 4s to 9s at `-wp-timeout 10` will time out under `staged` unless `-wp-timeout` is raised or an explicit custom schedule is given. None of the 870 non-Qed goals across our 12 benchmark projects hit this boundary under `staged` at `T = 10s`, whereas 1 goal hit it under `fast`.
- **Related issue.** Issue #2829 (per-prover results in `-wp-report-json`) is complementary and independent.

A merge request with the implementation and test suite is ready.

The analysis, implementation, and benchmark evaluation were prepared with LLM assistance; I reviewed them and ran the reproducer, test suite, and benchmarks described above.
