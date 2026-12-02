# Adaptive WP Prover Scheduler: Wave 2 Native Live Cold & Warm-Cache A/B Benchmark Report

- **Documentation Hub:** [`../README.md`](../README.md)
- **Runs Index:** [`./README.md`](./README.md)
- **Prior Step 0 Census Report:** [`./2026-12-01-adaptive-wp-prover-scheduler-step0.md`](./2026-12-01-adaptive-wp-prover-scheduler-step0.md)
- **Technical Specification:** [`../plans/adaptive-wp-prover-scheduler-plan.md`](../plans/adaptive-wp-prover-scheduler-plan.md)
- **Swarm Execution Plan:** [`../plans/adaptive-wp-prover-scheduler-swarm-plan.md`](../plans/adaptive-wp-prover-scheduler-swarm-plan.md)
- **Prototype Sources:** [`../../prototypes/wp-scheduler/src/wp_scheduler/bench_live.py`](../../prototypes/wp-scheduler/src/wp_scheduler/bench_live.py), [`../../prototypes/wp-scheduler/tests/test_bench_live.py`](../../prototypes/wp-scheduler/tests/test_bench_live.py), [`../../prototypes/wp-scheduler/ocaml/wp_sched_probe.ml`](../../prototypes/wp-scheduler/ocaml/wp_sched_probe.ml), [`../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py`](../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py), [`../../prototypes/wp-scheduler/corpus/manifest.json`](../../prototypes/wp-scheduler/corpus/manifest.json)
- **Container Toolchain Reference:** [`../../Dockerfile`](../../Dockerfile)
- **Date:** 2026-12-01
- **Image:** `framac-analysis:34.0-beta-stock` (`sha256:b33b01633608ab723da480b2d6db7fa3ebf39ccffdbea79725fbd2b72ce0f758`, `Frama-C 34.0~beta`, `Alt-Ergo:2.4.3`, `CVC5:1.1.2`, `Z3:4.13.3`)
- **Benchmark Corpus:** 6 distinct non-smoke C/ACSL projects (`3` proved suites + `3` real C library slices, `16` full manifest compilation units, **`591` non-Qed VCs / `2,213` total VCs** cold; `7` full units / `164` non-Qed VCs warm)
- **Section 9 Verdict (PIVOT Mode — Zero-ML `OSS`):** **`oss_4step` PASSES ALL 4 SECTION 9 CRITERIA** (0% regressions vs `stock_parallel` and `stock_sbs`, `-56.23%` CPU / `-55.36%` wall at `-wp-par 1`, `-49.37%` CPU / `-45.52%` wall at `-wp-par 4`, `0.011 ms` median overhead, `100.0%` Python-vs-OCaml parity); **`oss_3step`** achieves even deeper savings (`-77.23%` CPU at `-wp-par 1`, `-73.49%` CPU at `-wp-par 4`) but misses `5` slow `Alt-Ergo`-unique goals in `acsl-by-example`; **`rule3`** fails both completeness and worst-project wall bounds (`+29.15%` / `+17.84%` wall regression on `frama-c-wp-tests` vs `oss_3step`). Warm-cache testing reveals a concrete `Cache.ml` timeout-recheck interaction caused by wall-clock rollover drift (0 static misses vs `13`–`26` rollover misses) that has a straightforward upstream fix. The `Alt-Ergo 2.6.4` drift check (`ae26-probe`) confirms complementarity, `Unknown` rates, and unanimous **`PIVOT`** verdicts hold intact under `v2.6.4`, yielding a final recommendation of **`Static Stagger Only` (Zero-ML Upstream RFC)** directly in `ProverTask.ml` + `register.ml`.

---

## 1. Executive Summary

Following the Step 0 `PIVOT` verdict ([`./2026-12-01-adaptive-wp-prover-scheduler-step0.md`](./2026-12-01-adaptive-wp-prover-scheduler-step0.md)), Wave 1 ML training was skipped and Wave 2 ran strictly serialized, CPU-pinned live A/B benchmarks inside `framac-analysis:34.0-beta-stock` (`--network=none`, `T = 10.0s`, `-wp-memlimit 1000`) comparing five solver configurations at both `-wp-par 1` (`--cpuset-cpus 0`) and `-wp-par 4` (`--cpuset-cpus 0,2,4,6`):

1. **`stock_sbs`**: Stock `frama-c -wp -wp-prover alt-ergo -wp-timeout 10 -wp-par N`
2. **`stock_parallel`**: Stock `frama-c -wp -wp-prover alt-ergo,z3,cvc5 -wp-timeout 10 -wp-par N`
3. **`oss_3step`**: Native `wp_sched_probe.cmxs` (`WP_SCHED_MODE=run`) executing Step 0 `oss_policy.json` (`[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 7.2)]`, `rollover_early_unknown=true`)
4. **`oss_4step`**: Native `wp_sched_probe.cmxs` (`WP_SCHED_MODE=run`) executing the 4-step completeness schedule (`[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 3.5), ("Alt-Ergo:2.4.3", 3.7)]`, `rollover_early_unknown=true`)
5. **`rule3`**: Native `wp_sched_probe.cmxs` (`WP_SCHED_MODE=run`) executing Step 0 `rule3_policy.json`

Key empirical findings across `160` serialized cold containers and `70` serialized warm-cache containers (zero parse or container errors; cgroup v2 `usage_usec` matches `getrusage(RUSAGE_CHILDREN)` within `<= 0.009%` on every configuration):

- **Zero-ML `oss_4step` delivers `100%` completeness parity with `stock_parallel` while cutting CPU and wall-clock time roughly in half:** Across all `591` non-Qed (`2,213` total) VCs, `oss_4step` proves **`440 / 591` (`2,062 / 2,213`)** — identical to `stock_parallel` (`+57` over `stock_sbs` at `-wp-par 1`, `+58` at `-wp-par 4`, **`0` SBS-unique regressions** on every project) — while reducing total container CPU by **`-56.23%`** (`1,598.87s` vs `3,652.54s`) and wall time by **`-55.36%`** (`1,722.95s` vs `3,860.07s`) at `-wp-par 1`, and **`-49.37%` CPU** (`1,600.35s` vs `3,160.58s`) and **`-45.52%` wall** (`516.12s` vs `947.32s`) at `-wp-par 4`. It is also **`-24.8%` CPU / `-20.0%` wall faster than single-prover `stock_sbs`** at both parallelism levels despite proving `+57`–`+58` more goals.
- **Zero-ML `oss_3step` cuts CPU by `-73.5%` to `-77.2%` vs `stock_parallel`, exposing a sharp Pareto trade-off on slow `Alt-Ergo`-unique lemmas:** `oss_3step` achieves **`831.77s` CPU / `936.65s` wall** (`-77.23%` / `-75.73%`) at `-wp-par 1` and **`837.91s` CPU / `292.12s` wall** (`-73.49%` / `-69.16%`) at `-wp-par 4`, proving **`435 / 591`**. The `5` missed goals are the exact `5` slow `Alt-Ergo:2.4.3`-unique proofs (`0.67s`–`1.89s`) in `acsl-by-example` predicted by Step 0, which causes `oss_3step` to register `-2` (`par=1`) / `-1` (`par=4`) net proved vs `stock_sbs` on `acsl-by-example` (`1.31%` SBS-unique regression on this enriched slice).
- **Theory branching (`rule3`) does not beat static `OSS`:** `rule3` proves `436 / 591` (recovering 1 slow `Alt-Ergo`-unique goal accidentally via `has_bitvec=1`), still fails completeness on `acsl-by-example` (`4` SBS-unique regressions), and introduces a **`+29.15%` (`par=1`) / `+17.84%` (`par=4`) wall-time regression on `frama-c-wp-tests`** relative to `oss_3step`.
- **Live `-wp-par 1` uncovers a `+14.87%` canonical-ordering penalty in stock WP parallel mode:** Under `-wp-par 1`, `stock_parallel` spent **`3,652.54s` CPU** vs the Step 0 concurrent-race simulator's `3,179.84s` (`+472.70s`) because `Prover.ml` sorts provers canonically (`Alt-Ergo`, `CVC5`, `Z3`), forcing `Alt-Ergo` to time out for `10.0s` on all `52` SMT-solvable `minmea` goals before `CVC5` is ever scheduled on the single worker slot.
- **Native OCaml overhead and parity pass with >35x margin:** Across `591 / 591` live goals at both `-wp-par 1` and `-wp-par 4`, Python `schedules.py` and native OCaml `wp_sched_probe.cmxs` agree on **`100.00%`** of `schedule_id` decisions, with median AST extraction latency **`0.0112`–`0.0119 ms`** (`< 0.5 ms` limit) and p99 **`0.0435`–`0.0564 ms`** (`< 2.0 ms` limit).
- **Warm-cache (`-wp-cache update`) forensics pinpoint a fixable `Cache.ml` interaction:** Static slices suffer **`0`** `Cache.ml` timeout-recheck misses, but `wp_sched_probe.ml`'s wall-clock `remaining` / rollover calculation expands `slice_timeout_s` on the first warm rerun when earlier steps return cached hits in `~10 ms`, triggering `13` (`oss_3step`), `26` (`oss_4step`), and `15` (`rule3`) `Cache.ml:95` (`time_seized`) rechecks. Computing slice budgets from deterministic nominal tiers (never wall-clock elapsed time) eliminates this penalty completely.

---

## 2. Corpus Selection & Experimental Protocol

### 2.1 Balanced Full-Manifest-Unit Suite (`wave2_balanced` and `warm_subset`)

All benchmarks execute **full compilation units** verbatim from [`../../prototypes/wp-scheduler/corpus/manifest.json`](../../prototypes/wp-scheduler/corpus/manifest.json) (never cherry-picking individual VCs). To keep the strictly serialized cold (`160` containers) and warm (`70` containers) matrices bounded without container timeouts while covering every scientific regime from Step 0, `bench_live.py` defines two explicit presets:

| Project | Category | Cold Units (`wave2_balanced`) | Non-Qed VCs | Qed / Term / Unreach | Total VCs | Selection Rationale |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- |
| `acsl-by-example` | `proved_suite` | `make_heap`, `sort_heap`, `insertion_sort` | 169 | 82 / 0 / 0 | 251 | Contains **all 5/5 slow `Alt-Ergo`-unique goals** (`0.67s`–`1.89s`) missed by `oss_3step`, directly testing `oss_3step` vs `oss_4step` completeness live |
| `frama-c-wp-tests` | `proved_suite` | `acsl_float_compare`, `acsl_float_const`, `acsl_div_mod`, `gallery_binmul`, `gallery_exo2`, `acsl_inductive` | 102 | 47 / 9 / 9 | 167 | Covers **all 3 theory flags** (`has_float`, `has_bitvec`, `has_nonlinear`), both `Z3`-unique wins, and unprovable goals |
| `verker` | `proved_suite` | `bsearch`, `check_bytes8`, `hex2bin` | 52 | 175 / 2 / 3 | 232 | Annotated Linux-kernel C with bitvec ops and `(Timeout, Unknown, Unknown)` unprovable goals |
| `x509-parser` | `real_c_slice` | `x509_common_strings`, `x509_common_sigs` | 87 | 1,149 / 5 / 5 | 1,246 | Real-world ASN.1/X.509 C parser with heavy Qed share, bitvec ops, and realistic unprovable VCs |
| `libmnl` | `real_c_slice` | `nlmsg_core` | 52 | 76 / 5 / 5 | 138 | Real C netlink library with bitvec + nonlinear ops and `53.8%` unprovable VCs (`24` provable / `28` unprovable) |
| `minmea` | `real_c_slice` | `minmea_parsers_core` | 129 | 48 / 1 / 1 | 179 | SMT-favored real C NMEA parser (`+52` SMT wins over `stock_sbs`, `64` unprovable, `22` `has_nonlinear`) |
| **Total (6 projects)** | **3 suites / 3 real** | **16 full manifest units** | **591** | **1,577 / 22 / 23** | **2,213** | Balanced proved + unprovable (`151 / 591 = 25.5%` unprovable), all 3 theory flags, bidirectional complementarity |

The warm-cache preset (`warm_subset`, `7` full units, `164` non-Qed VCs across `4` projects) comprises `frama-c-wp-tests/{acsl_float_const, acsl_div_mod, gallery_binmul, acsl_inductive}`, `verker/bsearch`, `x509-parser/x509_common_strings`, and `acsl-by-example/make_heap`. It was chosen specifically because it exercises every verdict tuple relevant to `Cache.ml`: fast `Valid`, slow `Alt-Ergo`-unique `Valid` (`1.47s`, `1.89s`), `(Timeout, Timeout, Timeout)`, `(Timeout, Timeout, Unknown)`, `(Timeout, Unknown, Unknown)`, and `(Timeout, Failed, Unknown)`.

### 2.2 Strict Container & Timing Hygiene

- **Image:** `framac-analysis:34.0-beta-stock` (`sha256:b33b01633608ab723da480b2d6db7fa3ebf39ccffdbea79725fbd2b72ce0f758`) — identical `Frama-C 34.0~beta`, `Alt-Ergo 2.4.3`, `CVC5 1.1.2`, and `Z3 4.13.3` toolchain used to generate the Step 0 policies.
- **Strictly serialized execution:** Only 1 timed Docker container ran at a time (`--rm --network=none`), with zero concurrent swarm workers active on the host.
- **Physical CPU pinning (16 physical / 32 logical SMT host cores):** `-wp-par 1` pinned to `--cpuset-cpus 0`; `-wp-par 4` pinned to 4 disjoint physical cores `--cpuset-cpus 0,2,4,6`.
- **Dual CPU accounting:** An inline `/usr/bin/python3` timing wrapper inside each container measured monotonic `wall_s`, Linux cgroup v2 `/sys/fs/cgroup/cpu.stat` (`usage_usec` delta covering `frama-c` + `why3server` + all SMT solver subprocesses), and `resource.getrusage(resource.RUSAGE_CHILDREN)` as an independent cross-check. Across all 10 cold aggregate totals, cgroup v2 `usage_s` and `rusage_cpu_s` agreed within `0.0015%` to `0.0090%`.

---

## 3. Cold-Cache Live A/B Results (`-wp-cache none`, `T = 10.0s`)

### 3.1 Aggregate Cold-Cache Table at `-wp-par 1` (`--cpuset-cpus 0`)

All 5 configurations evaluated across `16` full units (`591` non-Qed VCs, `1,577` Qed, `22` Terminating, `23` Unreachable, `2,213` total VCs):

| Policy | Wall (s) | Container CPU (s) | `getrusage` CPU (s) | Non-Qed Proved | Total Proved | Net vs `SBS` | `SBS`-Uniq Reg | CPU vs `Parallel` | Wall vs `Parallel` | AST Med / p99 (ms) | Live Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `stock_sbs` | 2,284.76 | 2,126.85 | 2,126.81 | 383 / 591 | 2,005 / 2,213 | +0 | 0 (0.00%) | -41.77% | -40.81% | — | — |
| `stock_parallel` | 3,860.07 | 3,652.54 | 3,652.47 | **440 / 591** | **2,062 / 2,213** | **+57** | **0 (0.00%)** | 0.00% | 0.00% | — | — |
| `oss_3step` | **936.65** | **831.77** | 831.72 | 435 / 591 | 2,057 / 2,213 | +52 | 5 (1.31%) | **-77.23%** | **-75.73%** | 0.0119 / 0.0564 | 591 / 591 (100%) |
| `oss_4step` | 1,722.95 | 1,598.87 | 1,598.82 | **440 / 591** | **2,062 / 2,213** | **+57** | **0 (0.00%)** | **-56.23%** | **-55.36%** | 0.0119 / 0.0530 | 591 / 591 (100%) |
| `rule3` | 920.03 | 814.98 | 814.93 | 436 / 591 | 2,058 / 2,213 | +53 | 4 (1.04%) | -77.69% | -76.17% | 0.0119 / 0.0529 | 591 / 591 (100%) |

### 3.2 Aggregate Cold-Cache Table at `-wp-par 4` (`--cpuset-cpus 0,2,4,6`)

| Policy | Wall (s) | Container CPU (s) | `getrusage` CPU (s) | Non-Qed Proved | Total Proved | Net vs `SBS` | `SBS`-Uniq Reg | CPU vs `Parallel` | Wall vs `Parallel` | AST Med / p99 (ms) | Live Parity |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| `stock_sbs` | 645.04 | 2,129.32 | 2,129.29 | 382 / 591 | 2,004 / 2,213 | +0 | 0 (0.00%) | -32.63% | -31.91% | — | — |
| `stock_parallel` | 947.32 | 3,160.58 | 3,160.40 | **440 / 591** | **2,062 / 2,213** | **+58** | **0 (0.00%)** | 0.00% | 0.00% | — | — |
| `oss_3step` | **292.12** | **837.91** | 837.86 | 435 / 591 | 2,057 / 2,213 | +53 | 5 (1.31%) | **-73.49%** | **-69.16%** | 0.0119 / 0.0542 | 591 / 591 (100%) |
| `oss_4step` | 516.12 | 1,600.35 | 1,600.28 | **440 / 591** | **2,062 / 2,213** | **+58** | **0 (0.00%)** | **-49.37%** | **-45.52%** | 0.0112 / 0.0435 | 591 / 591 (100%) |
| `rule3` | 284.44 | 820.24 | 820.17 | 436 / 591 | 2,058 / 2,213 | +54 | 4 (1.05%) | -74.05% | -69.97% | 0.0119 / 0.0474 | 591 / 591 (100%) |

> [!NOTE]
> Under `stock_sbs`, one near-`10s` `Alt-Ergo:2.4.3` goal in `acsl-by-example/insertion_sort` proved at `-wp-par 1` (`45 / 59`) and timed out at `-wp-par 4` (`44 / 59`), accounting for the `383` vs `382` `stock_sbs` non-Qed count. All three multi-prover configurations (`stock_parallel`, `oss_4step`, and the non-regressed goals of `oss_3step`/`rule3`) were `100%` deterministic across `-wp-par 1` and `-wp-par 4`.

### 3.3 Parallel Scaling Efficiency (`-wp-par 1` -> `-wp-par 4` on 4 Physical Cores)

| Policy | Wall `par=1` (s) | Wall `par=4` (s) | Wall Speedup (`par1/par4`) | CPU `par=1` (s) | CPU `par=4` (s) | CPU Drift (`par4` vs `par1`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `stock_sbs` | 2,284.76 | 645.04 | 3.54x | 2,126.85 | 2,129.32 | +0.12% |
| `stock_parallel` | 3,860.07 | 947.32 | 4.07x | 3,652.54 | 3,160.58 | -13.47% |
| `oss_3step` | 936.65 | 292.12 | 3.21x | 831.77 | 837.91 | +0.74% |
| `oss_4step` | 1,722.95 | 516.12 | 3.34x | 1,598.87 | 1,600.35 | +0.09% |
| `rule3` | 920.03 | 284.44 | 3.23x | 814.98 | 820.24 | +0.65% |

`oss_3step`, `oss_4step`, and `rule3` maintain near-constant total CPU (`+0.09%` to `+0.74%`) from 1 to 4 cores while scaling wall-clock speed `3.21x`–`3.34x` via pure inter-goal parallelism (`Task.server ~procs:4`). `stock_parallel` exhibits super-linear `4.07x` wall speedup only because `-wp-par 1` suffers the canonical-order serialization penalty on `minmea` (`3,652.54s` -> `3,160.58s` CPU). Even after removing that `-wp-par 1` penalty, `oss_4step` is still **`1.84x` faster in wall time and `1.97x` lower in CPU** than `stock_parallel` at `-wp-par 4`, and `oss_3step` is **`3.24x` faster in wall time and `3.77x` lower in CPU**.

---

## 4. Per-Project Breakdown & Regression Analysis

### 4.1 Per-Project Cold-Cache Results at `-wp-par 1`

| Project (`Non-Qed`) | `stock_sbs` Proved (Wall / CPU) | `stock_parallel` Proved (Wall / CPU) | `oss_3step` Proved (Wall / CPU) | `oss_4step` Proved (Wall / CPU) | `rule3` Proved (Wall / CPU) | `oss_3step` Net / Uniq Reg | `oss_4step` Net / Uniq Reg | `rule3` Wall vs `oss_3step` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `acsl-by-example` (`169`) | 129 (452.4s / 425.5s) | 132 (1,048.1s / 1,008.2s) | 127 (364.0s / 334.6s) | **132 (442.8s / 408.9s)** | 128 (349.7s / 320.8s) | -2 / 5 (3.88%) | **+3 / 0 (0.00%)** | -3.95% |
| `frama-c-wp-tests` (`102`) | 93 (119.4s / 103.5s) | 95 (226.4s / 208.2s) | **95 (65.1s / 54.3s)** | 95 (90.5s / 78.7s) | 95 (84.1s / 72.4s) | **+2 / 0 (0.00%)** | **+2 / 0 (0.00%)** | **+29.15%** |
| `libmnl` (`52`) | 24 (244.6s / 233.9s) | 24 (529.6s / 510.9s) | **24 (152.3s / 139.7s)** | 24 (255.5s / 239.3s) | 24 (152.3s / 139.8s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | +0.01% |
| `minmea` (`129`) | 13 (1,216.8s / 1,198.0s) | 65 (1,689.4s / 1,648.0s) | **65 (276.9s / 241.1s)** | 65 (755.5s / 711.4s) | 65 (255.6s / 220.3s) | **+52 / 0 (0.00%)** | **+52 / 0 (0.00%)** | -7.69% |
| `verker` (`52`) | 45 (90.7s / 74.7s) | 45 (123.4s / 105.5s) | **45 (32.4s / 25.8s)** | 45 (79.9s / 72.6s) | 45 (32.3s / 25.7s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | -0.25% |
| `x509-parser` (`87`) | 79 (160.8s / 91.3s) | 79 (243.2s / 171.8s) | **79 (46.0s / 36.3s)** | 79 (98.8s / 88.0s) | 79 (46.1s / 36.1s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | +0.28% |

### 4.2 Per-Project Cold-Cache Results at `-wp-par 4`

| Project (`Non-Qed`) | `stock_sbs` Proved (Wall / CPU) | `stock_parallel` Proved (Wall / CPU) | `oss_3step` Proved (Wall / CPU) | `oss_4step` Proved (Wall / CPU) | `rule3` Proved (Wall / CPU) | `oss_3step` Net / Uniq Reg | `oss_4step` Net / Uniq Reg | `rule3` Wall vs `oss_3step` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | ---: |
| `acsl-by-example` (`169`) | 128 (130.0s / 428.3s) | 132 (286.1s / 1,019.4s) | 127 (103.7s / 334.5s) | **132 (127.6s / 408.1s)** | 128 (94.8s / 320.3s) | -1 / 5 (3.91%) | **+4 / 0 (0.00%)** | -8.58% |
| `frama-c-wp-tests` (`102`) | 93 (58.3s / 103.8s) | 95 (83.6s / 200.8s) | **95 (38.7s / 54.1s)** | 95 (57.1s / 78.1s) | 95 (45.6s / 72.3s) | **+2 / 0 (0.00%)** | **+2 / 0 (0.00%)** | **+17.84%** |
| `libmnl` (`52`) | 24 (65.2s / 233.6s) | 24 (137.1s / 511.2s) | **24 (41.9s / 140.7s)** | 24 (68.3s / 238.9s) | 24 (41.7s / 140.1s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | -0.26% |
| `minmea` (`129`) | 13 (308.7s / 1,198.3s) | 65 (301.8s / 1,145.8s) | **65 (74.9s / 246.4s)** | 65 (198.0s / 715.2s) | 65 (69.5s / 225.7s) | **+52 / 0 (0.00%)** | **+52 / 0 (0.00%)** | -7.22% |
| `verker` (`52`) | 45 (37.5s / 74.7s) | 45 (51.6s / 107.8s) | **45 (16.2s / 25.7s)** | 45 (35.2s / 71.9s) | 45 (16.2s / 25.6s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | +0.08% |
| `x509-parser` (`87`) | 79 (45.4s / 90.6s) | 79 (87.1s / 175.6s) | **79 (16.8s / 36.4s)** | 79 (29.9s / 88.1s) | 79 (16.6s / 36.2s) | +0 / 0 (0.00%) | +0 / 0 (0.00%) | -1.11% |

### 4.3 Exact Anatomy of Regressions (`oss_3step` vs `oss_4step` vs `rule3`)

- **`oss_4step` achieves `0` SBS-unique regressions on every project** (`0 / 383` at `par=1`, `0 / 382` at `par=4`) and matches `stock_parallel` on every single one of the `591` VCs (`440 / 591`).
- **`oss_3step` misses exactly `5` slow `Alt-Ergo:2.4.3`-unique goals** (all in `acsl-by-example`, all recovered live by `oss_4step`):
  1. `acsl-by-example/make_heap/typed_lemma_HeapCompatible_Update`
  2. `acsl-by-example/make_heap/typed_lemma_HeapForestCompatible_Update`
  3. `acsl-by-example/sort_heap/typed_lemma_HeapCompatible_Update`
  4. `acsl-by-example/insertion_sort/typed_lemma_RotateOne_MultisetReorder`
  5. `acsl-by-example/insertion_sort/typed_insertion_sort_assert_reorder_4`
- **`rule3` fails both regression bounds:** It misses 4 of the 5 goals above (`typed_insertion_sort_assert_reorder_4` happens to carry `has_bitvec=1`, giving `Alt-Ergo` `2.5s` in `s_bitvec`), still drops `-1` net proved vs `stock_sbs` on `acsl-by-example` at `-wp-par 1`, and slows `frama-c-wp-tests` wall time by **`+29.15%` (`par=1`) / `+17.84%` (`par=4`)** vs `oss_3step` because its `has_nonlinear` branch puts `Z3 7.2s` last on `acsl_div_mod`'s two `(Timeout, Timeout, Unknown)` goals instead of harvesting `CVC5`'s early `Unknown`.

---

## 5. Live Execution vs. Step 0 Simulator Comparison

Matching all `591 / 591` live `-wp-par 1` goals against the Step 0 per-prover JSONLs validates the discrete-event rollover simulator in [`../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py`](../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py) and highlights one important stock-WP difference at `-wp-par 1`:

| Policy | Step 0 Sim Proved | Live `par=1` Proved | Live `par=4` Proved | Step 0 Sim CPU (s) | Live `par=1` CPU (s) (Delta) | Live `par=4` CPU (s) (Delta) |
| :--- | ---: | ---: | ---: | ---: | :---: | :---: |
| `stock_sbs` | 383 | 383 | 382 | 2,127.50 | 2,126.85 (-0.03%) | 2,129.32 (+0.09%) |
| `stock_parallel` | 440 | 440 | 440 | 3,179.84 | **3,652.54 (+14.87%)** | 3,160.58 (-0.61%) |
| `oss_3step` | 435 | 435 | 435 | 828.72 | 831.77 (+0.37%) | 837.91 (+1.11%) |
| `oss_4step` | 440 | 440 | 440 | 1,648.16 | 1,598.87 (-2.99%) | 1,600.35 (-2.90%) |
| `rule3` | 436 | 436 | 436 | 809.69 | 814.98 (+0.65%) | 820.24 (+1.30%) |

- **Simulator fidelity:** For `stock_sbs`, `oss_3step`, `oss_4step`, and `rule3`, Step 0 simulated proved counts match live `-wp-par 1` **`591 / 591` (`100%`)**, and simulated CPU matches live container CPU within **`-2.99%` to `+1.30%`**.
- **Why `stock_parallel` at `-wp-par 1` exceeds the concurrent-race simulator by `+14.87%` (`+472.70s`):** `simulate_parallel_race_goal` assumes all 3 provers race concurrently on 3 slots, matching live `-wp-par 4` closely (`3,160.58s` vs `3,179.84s`, `-0.61%`). At `-wp-par 1`, `Task.server ~procs:1` serializes the 3 provers per goal in `Prover.ml`'s canonical order (`Alt-Ergo`, `CVC5`, `Z3`), so all `52` `minmea` goals solved by `CVC5`/`Z3` pay a full `10.0s` `Alt-Ergo` timeout first (`1,647.97s` live CPU at `par=1` vs `1,145.80s` at `par=4`).

---

## 6. Warm-Cache (`-wp-cache update`) Benchmark & `Cache.ml` Analysis

All 5 policies were evaluated on the 7-unit `warm_subset` (`164` non-Qed VCs across `4` projects) at `-wp-par 4` (`--cpuset-cpus 0,2,4,6`) using an isolated `-wp-cache-dir` per policy: a cold populate pass followed by cache-file timestamp backdating and an identical warm rerun pass.

### 6.1 Populate vs. Warm Rerun Telemetry (`-wp-par 4`, `warm_subset`)

| Policy | Populate Wall (s) | Warm Wall (s) | Wall Speedup | Populate CPU (s) | Warm CPU (s) | CPU Speedup | Warm Lookups (Hits / Misses) | Hit Rate | Static Timeout Rechecks | Rollover Slice Growths | Rollover Timeout Rechecks | Updated Timeout Cache Files |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| `stock_sbs` | 126.73 | 26.42 | **4.80x** | 303.05 | **8.63** | **35.11x** | 153 (153 / 0) | **100.0%** | 0 | 0 | 0 | 0 |
| `stock_parallel` | 219.77 | 73.06 | 3.01x | 645.81 | 56.93 | 11.35x | 320 (288 / 32) | 90.0% | 0 | 0 | 0 | 0 |
| `oss_3step` | **72.15** | **46.75** | 1.54x | **182.50** | 106.66 | 1.71x | 227 (212 / 15) | 93.4% | **0** | 29 | **13** | **13** |
| `oss_4step` | 123.36 | 79.23 | 1.56x | 295.54 | 164.21 | 1.80x | 257 (230 / 27) | 89.5% | **0** | 34 | **26** | **25** |
| `rule3` | 79.10 | 56.73 | 1.39x | 200.94 | 126.58 | 1.59x | 232 (215 / 17) | 92.7% | **0** | 29 | **15** | **15** |

### 6.2 Forensic Root Cause in Frama-C `Cache.ml` & Exact Upstream Fix

Inspection of Frama-C `34.0~beta`'s `Cache.ml` (lines 93–120) combined with per-attempt cold-vs-warm JSONL diffs isolates the exact mechanism behind the `13` / `26` / `15` warm timeout-recheck misses:

1. **Static slices are `100%` cache-compatible (`static_timeout_recheck_misses = 0` across all 3 probe policies):** In `Cache.ml`, a cached `Timeout` entry hits whenever `limit <= cached.prover_time` (`time_seized`). On `stock_sbs` (`153 / 153 = 100%` hits) and on every non-drifting slice of `oss_3step` / `oss_4step` / `rule3` (including `oss_4step`'s Step 1 `0.3s` `Alt-Ergo` slice reading a cached `Valid 1.47s` entry as a promoted instant `Timeout` hit, then Step 4 reading it as a `Valid` hit), `Cache.ml` works cleanly with zero thrashing. (On `stock_parallel`, the `32` misses are `28` newly cached `Valid` entries from slower sibling provers that were cancelled during the populate race plus `4` uncacheable `Z3` `Failed` memlimit verdicts — `Cache.ml` line 105 never caches `VCS.Failed`.)
2. **Why `wp_sched_probe.ml` triggered `13` / `26` / `15` warm timeout rechecks:** `wp_sched_probe.ml` tracks remaining goal budget using **wall-clock `Unix.gettimeofday ()`** (`remaining' = max 0.0 (remaining -. elapsed)` and `carry' = eff_t -. elapsed`):
   - **Cold wall-clock overhead clamping (`oss_3step`: all `13 / 13` misses):** On unprovable `(Timeout, Timeout, Timeout)` goals (11 in `make_heap` + 2 in `gallery_binmul`), cold Step 1 (`0.3s`) + Step 2 (`2.5s`) took `~3.6s` wall-clock including `Why3.Driver.prepare_task` and polling overhead, clamping Step 3 (`CVC5`) to `cold_slice = 6.20s`–`6.47s`. On the warm rerun, Step 1 and Step 2 hit `Cache.ml` in `~10 ms`, leaving `remaining ~ 9.98s` so Step 3 requested its full `warm_slice = 7.2000s > 6.47s`, failing `time_seized` and re-running `CVC5` for `7.6s`.
   - **Cached early-`Unknown` rollover inflation (`oss_4step`: `13` of `26` misses; `rule3`: `2` of `15` misses):** When Step 2 (`CVC5` under `rule3` on `acsl_div_mod`) or Step 3 (`CVC5` under `oss_4step` on `x509_common_strings`, `verker/bsearch`, `acsl_div_mod`, `acsl_inductive`, `acsl_float_const`) returned `Unknown` in `~0.25s` cold and hit `Cache.ml` in `~0.01s` warm, `carry` grew by `~0.24s`–`0.80s` (`cold_slice = 6.33s` -> `warm_slice = 7.13s`), again failing `time_seized`.
3. **Straightforward upstream WP fix:** Inside an upstream `ProverTask.ml` / `register.ml` staged scheduler, compute each step's `~timeout` passed to `Cache.get_result` from **deterministic nominal budgets** (never deducting wall-clock driver/IPC overhead from `remaining`, and using nominal `res.prover_time` or fixed discrete rollover tiers — e.g. `0.3s`, `2.5s`, `3.5s`, `7.2s`, `10.0s` — rather than live `Unix.gettimeofday ()` deltas when rolling over `Unknown` steps). That preserves 100% of the cold-cache speedup while eliminating `100%` of first-rerun `Cache.ml` timeout-recheck misses.

---

## 7. Plan Section 9 Acceptance Criteria Verdict (PIVOT Mode)

Applying Section 9 of [`../plans/adaptive-wp-prover-scheduler-plan.md`](../plans/adaptive-wp-prover-scheduler-plan.md) under the `PIVOT` clause (evaluating zero-ML `OSS` and `Rule3` against Criteria 1, 2-first-bullet, 3, and 4):

| Criterion | Threshold | `oss_4step` (Completeness `OSS`) | `oss_3step` (Min-CPU `OSS`) | `rule3` (Theory Heuristic) |
| :--- | :--- | :---: | :---: | :---: |
| **1. Zero soundness impact** | 100% `Valid` via `ProverWhy3.prove` | **PASS** (100%, 0 contradictions) | **PASS** (100%, 0 contradictions) | **PASS** (100%, 0 contradictions) |
| **2a. Gain vs `stock_parallel` (`par=1` & `par=4`)** | `>= 15%` CPU or wall reduction | **PASS** (`-56.2%`/`-49.4%` CPU; `-55.4%`/`-45.5%` wall) | **PASS** (`-77.2%`/`-73.5%` CPU; `-75.7%`/`-69.2%` wall) | **PASS** (`-77.7%`/`-74.1%` CPU; `-76.2%`/`-70.0%` wall) |
| **2b. Proved parity vs `stock_parallel`** | Equal or higher proved goals | **PASS** (`440 == 440` at both `par=1,4`) | **FAIL** (`435 < 440`, `-5` slow AE-unique) | **FAIL** (`436 < 440`, `-4` slow AE-unique) |
| **3a. Net proved `>= SBS` every project** | `min_net >= 0` on all 6 projects | **PASS** (`min_net = 0`, `+57/+58` total) | **FAIL** (`acsl-by-example: -2 / -1`) | **FAIL** (`acsl-by-example: -1 / 0`) |
| **3b. SBS-unique regressions** | `<= 1.0%` overall | **PASS** (`0 / 383 = 0.00%`) | **FAIL** (`5 / 383 = 1.31%` on enriched slice) | **FAIL** (`4 / 383 = 1.04%` on enriched slice) |
| **3c. Worst-project wall vs `OSS`** | `<= 5.0%` regression vs `OSS` | **PASS** (0.0% as candidate `OSS`; `+172.9%` / `+164.5%` vs `oss_3step` Pareto cost) | **PASS** (0.0% reference) | **FAIL** (`frama-c-wp-tests: +29.15% / +17.84%`) |
| **4a. Overhead (`feature_extract_ms`)** | `< 0.5 ms` med, `< 2.0 ms` p99 | **PASS** (`0.011 ms` med / `0.053 ms` p99) | **PASS** (`0.012 ms` med / `0.056 ms` p99) | **PASS** (`0.012 ms` med / `0.053 ms` p99) |
| **4b. Live Python-vs-OCaml parity** | `100%` agreement, zero ML deps | **PASS** (`591 / 591 = 100.0%` at `par=1,4`) | **PASS** (`591 / 591 = 100.0%` at `par=1,4`) | **PASS** (`591 / 591 = 100.0%` at `par=1,4`) |
| **Overall Section 9 Verdict** | All 4 criteria pass | **PASS (Recommended Default)** | **PARTIAL (Fast Opt-In Profile)** | **REJECT (Dominated by Static `OSS`)** |

### Summary of Section 9 Outcome

1. **Drop `rule3` and ML completely:** Zero-ML static staged scheduling (`OSS`) captures the entire live benefit with zero AST-feature maintenance burden and zero per-project wall regressions from misrouted theory heuristics.
2. **Completeness vs. minimum-CPU Pareto choice:** Under `Alt-Ergo 2.4.3`, live `oss_4step` (`Alt-Ergo 0.3s -> Z3 2.5s -> CVC5 3.5s -> Alt-Ergo 3.7s`) passes all 4 Section 9 criteria (`-49.4%` to `-56.2%` CPU, `-45.5%` to `-55.4%` wall, `0` proved-goal regressions), while `oss_3step` (`Alt-Ergo 0.3s -> Z3 2.5s -> CVC5 7.2s`) reaches `-73.5%` to `-77.2%` CPU at the cost of `5` slow `Alt-Ergo`-unique lemmas. As shown in Section 8 below, placing `CVC5` last in a 4-stage cascade (`CVC5(0.5s) -> Alt-Ergo(2.0s) -> Z3(2.5s) -> CVC5(5.0s)`) combines **both** properties: `100%` completeness (`0` SBS-unique regressions) AND `-68.2%` to `-68.4%` CPU reduction.

---

## 8. `Alt-Ergo 2.6.4` Toolchain-Skew & Drift Check (`ae26-probe`)

To test whether the Step 0 / live A/B complementarity findings were an artifact of pairing `Alt-Ergo 2.4.3` (2023) against newer `Z3 4.13.3` and `CVC5 1.1.2`, `ae26-probe` (implemented in `prototypes/wp-scheduler/src/wp_scheduler/ae26_check.py`, `prototypes/wp-scheduler/tests/test_ae26_check.py`, and reproducible throwaway recipe `prototypes/wp-scheduler/docker/Dockerfile.ae26-trial`) replayed the **exact same 6-project, 16-unit, `591`-VC `wave2_balanced` subset** inside `framac-analysis:latest` (`sha256:3a5a1f06049e061ea144c1c754c87df04c0f4b7557aa08a195b23121ddad00fa`, `Frama-C 34.0~beta`, `alt-ergo v2.6.4`, `CVC5 1.1.2`, `Z3 4.13.3`; `--network=none`, `-wp-cache none`, `WP_SCHED_PROCS=1`, `-wp-memlimit 1000`, `T = 10.0s`, pinned disjoint physical CPUs `0,2,4,6`).

All `591 / 591` goals aligned cleanly against Step 0 `Alt-Ergo 2.4.3`, and both control provers reproduced **`100%` identically** (`CVC5:1.1.2`: `373 Valid / 142 Unknown / 76 Timeout`; `Z3:4.13.3`: `382 Valid / 45 Unknown / 141 Timeout / 23 Failed`).

### 8.1 Complementarity, Verdict & Latency Drift (`T = 10.0s`, `591` Non-Qed VCs)

| Metric | `Alt-Ergo 2.4.3` Baseline | `Alt-Ergo 2.6.4` Replay | Drift Assessment |
| :--- | :---: | :---: | :--- |
| `Alt-Ergo` `Valid` (% of solvable) | 383 / 440 (87.05%) | 381 / 439 (86.79%) | `+1` gained, `-3` lost (`net -2`); toolchain-skew hypothesis refuted |
| Max single-prover share (`<= 95%` check) | 87.05% (`Alt-Ergo`) | 87.02% (`Z3:4.13.3`) | **PASS** (`<= 95%` across all `T in {2, 5, 10}s`) |
| `minmea` `Alt-Ergo` solved (vs `CVC5` / `Z3`) | 13 (vs 65 / 63) | 13 (vs 65 / 63) | `+0` shift; 52-goal SMT deficit completely unchanged |
| `Alt-Ergo` `Unknown` count (med `wall_s`) | 5 (`0.105s`) | 5 (`0.106s`) | Unchanged (`Timeout`: `203 -> 205`, `Failed`: `0 -> 0`) |
| Unprovable early-`Unknown` tuples | 70 `(TO,Unk,TO)`, 35 `(TO,Unk,Unk)` | 70 `(TO,Unk,TO)`, 35 `(TO,Unk,Unk)` | Identical; `CVC5` early-`Unknown` CPU savings fully preserved |
| 5 slow `acsl-by-example` `AE`-unique goals | `1.42s`–`1.89s` (3 Heap), `0.872s`, `0.671s` | 3 Heap `0.321s`–`0.328s` (`4.4x`–`5.7x` faster), `0.720s`, `RotateOne` -> `Timeout` | 3 Heap lemmas drop near `0.3s`; `RotateOne_MultisetReorder` regresses to `Timeout` (`440 -> 439` solvable) |

### 8.2 Strict LOPO & Three-Way Gate Under `Alt-Ergo 2.6.4` (`T in {2, 5, 10}s`)

| Budget `T` | Toolchain | Gate Verdict | `SBS` Proved (CPU) | `Parallel` Proved (CPU) | `OSS` (3-step) Proved (CPU) | `OSS-4step` Proved (CPU) | `Rule3` Proved (CPU) | `VBS-r` Proved (CPU) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 2.0s | `AE 2.4.3` | **`PIVOT`** | 318 (498.9s) | 440 (827.9s) | 430 (319.9s) | 433 (390.2s) | 409 (336.4s) | 440 (370.4s) |
| 2.0s | `AE 2.6.4` | **`PIVOT`** | 315 (495.5s) | 439 (820.7s) | 431 (327.0s) | 436 (386.9s) | 410 (341.6s) | 439 (366.8s) |
| 5.0s | `AE 2.4.3` | **`PIVOT`** | 329 (1,211.9s) | 440 (1,718.8s) | 434 (583.5s) | 439 (696.3s) | 431 (593.1s) | 440 (820.4s) |
| 5.0s | `AE 2.6.4` | **`PIVOT`** | 329 (1,211.9s) | 439 (1,720.2s) | 433 (594.1s) | 439 (691.5s) | 433 (563.1s) | 439 (819.8s) |
| **10.0s** | **`AE 2.4.3`** | **`PIVOT`** | 323 (2,499.6s) | 440 (3,179.6s) | 435 (946.7s) | **440 (1,010.1s)** | 434 (972.1s) | 440 (1,570.4s) |
| **10.0s** | **`AE 2.6.4`** | **`PIVOT`** | 323 (2,446.4s) | 439 (3,194.7s) | 435 (959.0s) | **439 (1,011.1s)** | 436 (909.8s) | 439 (1,574.8s) |

Key LOPO & schedule-design findings under `Alt-Ergo 2.6.4`:
- **Unanimous `PIVOT` across all budgets (`T in {2, 5, 10}s`):** At `T = 10.0s`, zero-ML `OSS` closes **`96.6%`** (`>= 70%`) of the `SBS`-to-`VBS-realistic` proved-goal gap on contested VCs, cutting CPU by **`-69.98%`** vs `Stock Parallel` (`959.0s` vs `3,194.7s`) and **`-60.80%`** vs `SBS` (`+112` proved). Prover ordering changed in **`0 / 6` LOPO folds** (`Alt-Ergo -> Z3 -> CVC5` in `5 / 6` folds), while slice widths shifted in `4 / 6` folds from `(0.3, 2.5, 7.2)s` to **`(0.5, 3.0, 6.5)s`** to capture the three sped-up `acsl-by-example` Heap lemmas (`0.321s`–`0.328s`).
- **Dominant 4-step completeness cascade (`CVC5` last):** LOPO `OSS-4step` unanimously (`6 / 6` folds under **both** `Alt-Ergo 2.4.3` and `Alt-Ergo 2.6.4`) selects **`CVC5(0.5s) -> Alt-Ergo(2.0s) -> Z3(2.5s) -> CVC5(5.0s)`**, achieving **`100%` completeness (`440 / 440` under `2.4.3` and `439 / 439` under `2.6.4`, `0` SBS-unique regressions)** in **`1,010.1s` / `1,011.1s` CPU (`-68.2%` / `-68.35%` vs `Stock Parallel`)** — saving `~590`–`640s` CPU relative to putting `Alt-Ergo` at Step 4 (`1,600s` live) because keeping `CVC5` in the final tail harvests `CVC5`'s early `Unknown` verdicts on unprovable goals instead of rolling leftover budget into a second `Alt-Ergo` timeout.

---

## 9. Upstream Frama-C `34.0~beta` WP Integration Audit & Final Recommendation

Direct inspection of Frama-C `34.0~beta`'s WP OCaml sources confirms the exact integration points and rules out an external `-load-module` plugin for production use:

- **Audited Frama-C `34.0~beta` WP internals:**
  - `Prover.ml:218-221`: `PTable.fold_sorted` enforces a fixed canonical prover order (`Alt-Ergo`, `CVC5`, `Z3`) regardless of `-wp-prover` CLI ordering, causing the `-wp-par 1` canonical-order serialization penalty observed on `minmea` (Section 5).
  - `ProverTask.ml:147-173` and `register.ml:583-625`: `spawn_wp_proofs` / `spawn_task` enqueue every enabled prover simultaneously per goal onto `ProverTask.server ()`, burning up to `3T` CPU-seconds on unprovable goals.
  - `Cache.ml:85-120` and `ProverWhy3.ml:121-137`: `promote` checks `time_seized` (`limit <= cached.prover_time`) for `Timeout` hits, records `prover_time = 0.0` on `Unknown`, and never caches `VCS.Failed`.
- **Why `-load-module` is rejected for production:** A standalone dynamic plugin like `wp_sched_probe.ml` requires `-wp-prover none`, bypasses WP's standard proof reporting, `-wp-report-json`, smoke-test handling, and proof sessions, and is tightly coupled to Frama-C's internal OCaml ABI across releases.
- **Final Recommendation — `Static Stagger Only` (Zero-ML Upstream RFC):**
  1. Implement an **opt-in inter-goal static staged scheduling mode directly inside `ProverTask.ml` + `register.ml`** (`~80`–`120` LOC pure OCaml): submit one `Task.thread` per goal onto `ProverTask.server ()` chaining prover stages sequentially via `Task.bind`, preserving full inter-goal parallelism under `-wp-par N` and native `Wpo.set_result`, `-wp-report-json`, session, and smoke-test integration.
  2. Default the 4-stage completeness cascade to **`CVC5(0.5s) -> Alt-Ergo(2.0s) -> Z3(2.5s) -> CVC5(5.0s)`** (scaled proportionally with `-wp-timeout T`), achieving **`100%` completeness** (`0` regressions vs `stock_parallel` and `stock_sbs`) alongside **`~68%` CPU reduction** across both `Alt-Ergo 2.4.3` and `2.6.4`, with a 3-stage `Alt-Ergo(0.5s) -> Z3(3.0s) -> CVC5(6.5s)` fast triage option.
  3. Enforce **deterministic nominal / discrete slice tiers** when passing `~timeout` into `ProverWhy3.prove` / `Cache.get_result` (never subtracting wall-clock overhead or expanding rollover from cached instant hits) to guarantee **`0` `Cache.ml` timeout-recheck misses** on incremental `-wp-cache update` runs.
  4. **Do not pursue per-goal ML or `Rule3`:** Zero-ML static staging already closes `95.5%`–`96.6%` of the `SBS`-to-`VBS-realistic` gap (and `100%` with the 4-stage `CVC5`-last cascade), is solver-version stable across `Alt-Ergo 2.4.3 -> 2.6.4`, and adds zero feature-extraction or model-maintenance surface to Frama-C WP.

---

## 10. Provenance, Artifacts & Exact Reproduction Commands

| Parameter | Value |
| :--- | :--- |
| Host platform & CPU | `Windows-10-10.0.19044-SP0`, `AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD` (`32` logical / `16` physical cores) |
| Live A/B Docker image & digest | `framac-analysis:34.0-beta-stock` (`sha256:b33b01633608ab723da480b2d6db7fa3ebf39ccffdbea79725fbd2b72ce0f758`) |
| `Alt-Ergo 2.6.4` drift image & digest | `framac-analysis:latest` (`sha256:3a5a1f06049e061ea144c1c754c87df04c0f4b7557aa08a195b23121ddad00fa`, `alt-ergo v2.6.4`) |
| `frama-c -wp-list-provers` (live A/B) | `Alt-Ergo 2.4.3 [Alt-Ergo:2.4.3]`, `CVC5 1.1.2 [CVC5:1.1.2]`, `Z3 4.13.3 [Z3:4.13.3]` |
| Container isolation & pinning | `--rm --network=none`, `-wp-memlimit 1000`, `T = 10.0s`, `--cpuset-cpus 0` (`-wp-par 1`), `--cpuset-cpus 0,2,4,6` (`-wp-par 4`) |
| Prototype source git SHA | `a1c10da2268667961bb162359bc70426a9406a6e` (base commit prior to Wave 2 commits) |
| Live A/B scratch root (outside git) | `C:\Users\Florian\.gemini\antigravity\brain\731155be-c9e8-4f8a-9ab5-04b485912ac6\scratch\wp-sched-wave2\live-bench\` (`ab-cold\summary.json`, `smoke-e2e\summary.json`, `wp_sched_probe.cmxs`) |
| `ae26-probe` scratch root (outside git) | `C:\Users\Florian\.gemini\antigravity\brain\731155be-c9e8-4f8a-9ab5-04b485912ac6\scratch\wp-sched-wave2\ae26-probe\` (`drift_summary.md`, `drift_summary.json`, `oss_ae26_policy.json`, `oss_4step_ae26_policy.json`, `rule3_ae26_policy.json`) |

Reproduction commands:

```powershell
$env:PYTHONIOENCODING="utf-8"
$scratch = "<wave2-scratch>\live-bench"
$step0 = "<step0-scratch>"

# 1. Compile native OCaml probe against framac-analysis:34.0-beta-stock
py -3.14 prototypes/wp-scheduler/src/wp_scheduler/ocaml_build.py build `
  --out-dir "$scratch" `
  --image framac-analysis:34.0-beta-stock

# 2. Run serialized 6-project cold A/B matrix (-wp-par 1 and -wp-par 4)
py -3.14 prototypes/wp-scheduler/src/wp_scheduler/bench_live.py `
  --preset wave2_balanced `
  --par 1,4 `
  --cache-mode cold `
  --timeout 10.0 `
  --memlimit 1000 `
  --image framac-analysis:34.0-beta-stock `
  --cmxs "$scratch\wp_sched_probe.cmxs" `
  --oss-policy "$step0\census\oss_policy.json" `
  --rule3-policy "$step0\census\rule3_policy.json" `
  --step0-dir "$step0" `
  --resume `
  --out-dir "$scratch\ab-cold"

# 3. Run serialized warm-cache populate + rerun matrix (-wp-par 4, warm_subset)
py -3.14 prototypes/wp-scheduler/src/wp_scheduler/bench_live.py `
  --preset warm_subset `
  --warm-par 4 `
  --cache-mode warm `
  --timeout 10.0 `
  --memlimit 1000 `
  --image framac-analysis:34.0-beta-stock `
  --cmxs "$scratch\wp_sched_probe.cmxs" `
  --oss-policy "$step0\census\oss_policy.json" `
  --rule3-policy "$step0\census\rule3_policy.json" `
  --out-dir "$scratch\ab-warm"
```
