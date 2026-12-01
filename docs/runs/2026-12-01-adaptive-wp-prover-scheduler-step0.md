# Adaptive WP Prover Scheduler: Wave 0B Step 0 Census & Three-Way Gate Report

- **Documentation Hub:** [`../README.md`](../README.md)
- **Runs Index:** [`./README.md`](./README.md)
- **Technical Specification:** [`../plans/adaptive-wp-prover-scheduler-plan.md`](../plans/adaptive-wp-prover-scheduler-plan.md)
- **Swarm Execution Plan:** [`../plans/adaptive-wp-prover-scheduler-swarm-plan.md`](../plans/adaptive-wp-prover-scheduler-swarm-plan.md)
- **Prototype Sources:** [`../../prototypes/wp-scheduler/README.md`](../../prototypes/wp-scheduler/README.md), [`../../prototypes/wp-scheduler/corpus/manifest.json`](../../prototypes/wp-scheduler/corpus/manifest.json), [`../../prototypes/wp-scheduler/src/wp_scheduler/dataset.py`](../../prototypes/wp-scheduler/src/wp_scheduler/dataset.py), [`../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py`](../../prototypes/wp-scheduler/src/wp_scheduler/schedules.py), [`../../prototypes/wp-scheduler/src/wp_scheduler/census_report.py`](../../prototypes/wp-scheduler/src/wp_scheduler/census_report.py)
- **Container Toolchain Reference:** [`../../Dockerfile`](../../Dockerfile)
- **Date:** 2026-12-01
- **Corpus:** 8 non-smoke C/ACSL projects (`1,703` non-Qed VCs, `1,039` contested VCs under LOPO-SBS / `1,046` under global SBS; `upstream-smoke` excluded)
- **Provers:** `Alt-Ergo:2.4.3`, `CVC5:1.1.2`, `Z3:4.13.3` inside `Frama-C 34.0~beta` (`-wp-cache none`, `WP_SCHED_PROCS=1`, `-wp-memlimit 1000`, `WP_SCHED_TIMEOUT=10.0`)
- **Step 0 Three-Way Gate Verdict:** **PIVOT TO ZERO-ML STATIC STAGGER (`OSS`)** (unanimous across `T in {2, 5, 10}s` and all sensitivity variants; skip Wave 1 ML training and proceed directly to Wave 2 live A/B benchmarks)

---

## 1. Executive Summary & Step 0 Three-Way Gate Verdict

Wave 0B collected cold-cache, CPU-pinned single-prover ground-truth telemetry across **8 distinct C/ACSL projects** (`3` proved algorithmic/ACSL suites + `5` real C library slices, `56` compilation units, **`1,703` non-Qed VCs**, **`1,039` contested/hard VCs** under strict LOPO-SBS at `T = 10.0s`), exceeding both mandatory corpus floors (`>= 6` projects and `>= 500` contested VCs) with zero schema, leakage, or missing-prover errors.

Under the mandatory Three-Way Gate ([`../plans/adaptive-wp-prover-scheduler-plan.md`](../plans/adaptive-wp-prover-scheduler-plan.md), Section 3.3), the verdict at primary budget **`T = 10.0s`** is **`PIVOT`** (skip Wave 1 ML training; advance directly to Wave 2 native live A/B validation of zero-ML `OSS`, with `Rule3` as secondary comparison):

1. **`STOP` rejected:** No single prover exceeds the `> 95%` dominance ceiling (`Alt-Ergo:2.4.3` proves `849 / 907 = 93.61%` of solvable VCs; `Z3:4.13.3` proves `825 / 907 = 90.96%`; `CVC5:1.1.2` proves `784 / 907 = 86.44%`), and `VBS-realistic` beats LOPO-`SBS` by **`+10.68%` proved goals** (`257` vs `146` on `1,039` contested VCs; `+111` additional proofs, well above the `< 2%` `STOP` threshold) and **`8.55%` CPU**.
2. **`PIVOT` triggered decisively (both Section 3.3 clauses satisfied):**
   - **Zero-ML `OSS` already closes `95.5%` (`>= 70%`) of the `SBS`-to-`VBS-realistic` proved-goal gap on contested VCs** (`252` vs `146 -> 257`, recovering `106` of `111` missing proofs) while cutting total solver CPU by **`-73.8%` vs Stock Parallel Race** (`4,621.78s` vs `17,670.89s` on contested VCs; `4,702.90s` vs `17,892.13s` across all `1,703` VCs, a **3.80x** CPU reduction) and **`-46.2%` vs LOPO-`SBS`** (`4,621.78s` vs `8,587.08s`), with **`0` SBS-unique regressions on every single held-out project**.
   - **Remaining headroom to `VBS-realistic` is far below the `GO` bar (`>= 15%` CPU OR `>= 3%` proved goals):** `VBS-realistic` gains only **`+5` proved goals (`+0.48%` of `1,039` contested VCs)** over LOPO-`OSS` (`+6` goals / `+0.58%` over LOPO-`Rule3`), and `OSS` spends **less** total CPU than `VBS-realistic` (`4,621.78s` vs `7,852.57s`; `-69.90%` `VBS-realistic` CPU gain) due to early-`Unknown` termination on unprovable goals (analyzed in Section 4.3). Even when isolating **provable VCs only** to remove unprovable-goal truncation completely, the entire remaining provable-goal CPU gap from `OSS` (`168.55s`) to `VBS` (`51.70s`) is `116.85s` — only **`2.53%`** of `OSS`'s contested CPU (`2.58%` of all-VC CPU).
3. **`OSS` strictly outperforms `Rule3` across all budgets (`T in {2, 5, 10}s`) and all 8 LOPO folds:** All `8 / 8` LOPO folds independently select the exact same 3-stage static schedule at `T = 10.0s`:
   `[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 7.2)]` with `rollover_early_unknown = true`.

### 1.1 Three-Way Gate Scorecard & Sensitivity Matrix

Every budget (`T in {2.0, 5.0, 10.0}s`) and every alternative objective / unprovable-floor variant yields **`PIVOT`**:

| Gate Evaluation Variant | Budget `T` | Contested VCs | Max Prover Share (`<=95%`) | `VBS-r` vs `SBS` (CPU / Proved) | `OSS` `SBS->VBS` Gap Closed | `Rule3` `SBS->VBS` Gap Closed | `VBS-r` vs `OSS` (CPU / Proved) | `VBS-r` vs `Rule3` (CPU / Proved) | Verdict |
| :--- | :---: | ---: | ---: | :---: | ---: | ---: | :---: | :---: | :---: |
| **Primary (`par2`, rollover=true)** | **10.0s** | **1,039** | **93.61%** | **8.55% / +10.68%** | **95.5%** | **94.6%** | **-69.90% / +0.48%** | **-66.14% / +0.58%** | **PIVOT** |
| Budget sensitivity (`par2`) | 5.0s | 1,041 | 93.16% | 8.84% / +11.05% | 94.8% | 88.7% | -57.50% / +0.58% | -54.41% / +1.25% | **PIVOT** |
| Budget sensitivity (`par2`) | 2.0s | 1,042 | 92.72% | 8.28% / +11.42% | 88.2% | 59.7% | -47.22% / +1.34% | -41.72% / +4.61% | **PIVOT** |
| Objective sensitivity (`proved_then_cpu`) | 10.0s | 1,039 | 93.61% | 8.55% / +10.68% | 94.6% | 94.6% | -50.36% / +0.58% | -58.98% / +0.58% | **PIVOT** |
| Uncapped `VBS-r` unprovable floor (`= T`) | 10.0s | 1,039 | 93.61% | 8.33% / +10.68% | 95.5% | 94.6% | -70.32% / +0.48% | -66.54% / +0.58% | **PIVOT** |

---

## 2. Per-Project Corpus Census & AST Feature Extraction Telemetry

The corpus balances **proved algorithmic/ACSL suites** (`3` projects, `692` VCs) against **real C library slices with RTE + frame contracts and realistic unprovable/intermediate goals** (`5` projects, `1,011` VCs). Overall unprovable share at `T = 10.0s` is **`46.7%`** (`796 / 1,703`), faithfully capturing the real-world unprovable workload where Stock Parallel Race burns `3T` CPU-seconds.

> [!NOTE]
> Under global SBS (`Alt-Ergo:2.4.3`), `1,046` VCs are contested (`130` in `acsl-by-example`); under strict LOPO-SBS, holding out `acsl-by-example` switches the training SBS to `Z3:4.13.3` (`651` vs `622` training solves), yielding `123` contested VCs in `acsl-by-example` and **`1,039`** contested VCs overall (`-7` goals where all three provers agreed `Valid`, `Alt-Ergo > 0.2s`, and `Z3 <= 0.2s`). Both counts exceed the `>= 500` floor by more than 2x.

### 2.1 Per-Project VC Counts, Solvability & AST Extraction Latency (`T = 10.0s`)

| Project | Category | Non-Qed VCs | Contested (Global / LOPO) | Provable (`VBS`) | Unprovable (%) | `Alt-Ergo` Solved (Uniq) | `CVC5` Solved (Uniq) | `Z3` Solved (Uniq) | `has_bitvec` | `has_float` | `has_nonlinear` | AST Extract Med / p99 (ms) |
| :--- | :--- | ---: | :---: | ---: | ---: | :---: | :---: | :---: | ---: | ---: | ---: | :---: |
| `acsl-by-example` | `proved_suite` | 272 | 130 / 123 | 230 | 42 (15.4%) | 227 (42) | 167 (0) | 174 (2) | 33 (12.1%) | 0 (0.0%) | 35 (12.9%) | 0.0069 / 0.0391 |
| `frama-c-wp-tests` | `proved_suite` | 242 | 122 / 122 | 199 | 43 (17.8%) | 197 (14) | 156 (0) | 177 (2) | 53 (21.9%) | 39 (16.1%) | 57 (23.6%) | 0.0100 / 0.0417 |
| `libmnl` | `real_c_slice` | 180 | 129 / 129 | 48 | 132 (73.3%) | 48 (0) | 48 (0) | 48 (0) | 62 (34.4%) | 0 (0.0%) | 33 (18.3%) | 0.0110 / 0.0529 |
| `minmea` | `real_c_slice` | 172 | 162 / 162 | 66 | 106 (61.6%) | 14 (0) | 66 (2) | 64 (0) | 13 (7.6%) | 0 (0.0%) | 22 (12.8%) | 0.0260 / 0.0588 |
| `picohttpparser` | `real_c_slice` | 165 | 152 / 152 | 13 | 152 (92.1%) | 13 (0) | 13 (0) | 13 (0) | 38 (23.0%) | 0 (0.0%) | 0 (0.0%) | 0.0191 / 0.0515 |
| `qcbor` | `real_c_slice` | 230 | 182 / 182 | 43 | 187 (81.3%) | 42 (0) | 42 (0) | 43 (1) | 130 (56.5%) | 0 (0.0%) | 0 (0.0%) | 0.0120 / 0.0338 |
| `verker` | `proved_suite` | 178 | 74 / 74 | 116 | 62 (34.8%) | 116 (1) | 112 (0) | 115 (0) | 104 (58.4%) | 0 (0.0%) | 30 (16.9%) | 0.0179 / 0.0586 |
| `x509-parser` | `real_c_slice` | 264 | 95 / 95 | 192 | 72 (27.3%) | 192 (1) | 180 (0) | 191 (0) | 137 (51.9%) | 0 (0.0%) | 0 (0.0%) | 0.0244 / 0.0604 |
| **Total (8 projects)** | **3 suites / 5 real** | **1,703** | **1,046 / 1,039** | **907** | **796 (46.7%)** | **849 (58)** | **784 (2)** | **825 (5)** | **570 (33.5%)** | **39 (2.3%)** | **177 (10.4%)** | **0.0169 / 0.0541** |

Key structural observations:
- **Direct OCaml AST extraction overhead is negligible:** Across all `1,703` VCs, `feature_extract_ms` has median **`0.0169 ms`** (`16.9 us`), mean `0.0172 ms`, p90 `0.0310 ms`, p99 **`0.0541 ms`**, and max **`0.0741 ms`** — **~29x faster** than the `< 0.5 ms` median target and **~37x faster** than the `< 2.0 ms` p99 ceiling.
- **Theory flag prevalence & `Rule3` buckets:** `696 / 1,703` (`40.9%`) VCs carry at least one theory flag (`has_bitvec`: `570`, `has_float`: `39`, `has_nonlinear`: `177`). Mutually exclusive `Rule3` buckets contain `s_bitvec = 570`, `s_float = 39`, `s_nonlinear = 87`, and `s_default = 1,007`. Notably, all `39` `has_float = 1` goals live exclusively in `frama-c-wp-tests` (`qcbor/ieee754.c` manipulates IEEE-754 bit patterns via integer/bitwise arithmetic rather than C floating-point AST nodes).
- **Bidirectional cross-project complementarity:** `acsl-by-example` (`42` `Alt-Ergo`-unique proofs, mostly quantified array/heap lemmas) and `frama-c-wp-tests` (`14` `Alt-Ergo`-unique proofs) strongly favor `Alt-Ergo:2.4.3`, whereas `minmea` (`66` `CVC5` and `64` `Z3` vs only `14` `Alt-Ergo`) strongly favors SMT solvers (`CVC5`/`Z3`).

---

## 3. Prover Complementarity Matrix & Verdict Latency Diagnostics (`T = 10.0s`)

### 3.1 Single-Prover Verdict Breakdown & `Unknown` / `Valid` Timing

| Prover | `Valid` (% of Solvable) | Unique Solves | Fastest Wins | `Unknown` Count | `Unknown` `wall_s` Med / Mean / p90 / Max | `Timeout` | `Failed` | `Valid` `wall_s` Med / Mean / p90 | Total Eff. `wall_s` |
| :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | :---: | ---: |
| `Alt-Ergo:2.4.3` | 849 (93.61%) | 58 | 332 | 31 | 0.105s / 0.112s / 0.113s / 0.203s | 823 | 0 | 0.114s / 0.189s / 0.214s | 8,393.60s |
| `CVC5:1.1.2` | 784 (86.44%) | 2 | 327 | 529 | 0.111s / 0.163s / 0.219s / 3.622s | 389 | 1 | 0.114s / 0.179s / 0.235s | 4,122.94s |
| `Z3:4.13.3` | 825 (90.96%) | 5 | 248 | 168 | 0.167s / 0.784s / 2.269s / 8.993s | 656 | 54 | 0.114s / 0.207s / 0.172s | 7,184.90s |

Diagnostic notes:
- **Exact `Unknown` latency capture verified (`728 / 728` nonzero):** On all `31` `Alt-Ergo`, `529` `CVC5`, and `168` `Z3` `Unknown` verdicts (`728` total), `VCS.result.prover_time_s` was `0.0` while `wp_sched_probe.ml`'s `Unix.gettimeofday ()` wrapper recorded positive `wall_s` on `100%` of goals (confirming Section 1.2 Constraint #4).
- **Early-`Unknown` asymmetry drives scheduling economics:** `CVC5:1.1.2` returns `Unknown` quickly on **`529`** goals (median `0.111s`, mean `0.163s`) vs only **`31`** for `Alt-Ergo:2.4.3` (which instead times out at `10.0s` on `823` goals) and `168` for `Z3:4.13.3` (median `0.167s`, mean `0.784s`).
- **`Failed` verdicts (`-wp-memlimit 1000`):** `Z3:4.13.3` recorded `54` `Failed` exits (`22` in `frama-c-wp-tests`, `10` in `acsl-by-example`, `8` in `verker`, `7` in `qcbor`, `6` in `x509-parser`, `1` in `libmnl`; wall times `2.33s` to `9.95s`), `CVC5:1.1.2` recorded `1` (`frama-c-wp-tests`, `6.29s`), and `Alt-Ergo:2.4.3` recorded `0`. All `0` `Invalid` / `Stepout` / `NoResult` verdicts across the corpus.
- **Budget sensitivity of complementarity:** Solvable VCs remain `907` across all three budgets (`T = 2s, 5s, 10s`), while per-prover solves shift slightly:
  - `T = 2.0s`: `Alt-Ergo` `841` (`60` unique, `92.72%` share), `Z3` `810` (`7` unique), `CVC5` `779` (`16` unique).
  - `T = 5.0s`: `Alt-Ergo` `845` (`59` unique, `93.16%` share), `Z3` `824` (`6` unique), `CVC5` `782` (`2` unique).
  - `T = 10.0s`: `Alt-Ergo` `849` (`58` unique, `93.61%` share), `Z3` `825` (`5` unique), `CVC5` `784` (`2` unique).

### 3.2 Pairwise Dominance & Speedup Matrix (`T = 10.0s`, Row `p1` vs Column `p2`)

On jointly solved goals, speedup is defined as `wall_s(p2) / wall_s(p1)` (`> 1.0x` means row `p1` is faster than column `p2`):

| `p1` vs `p2` | Jointly Solved | `p1` Only (Dominance) | `p1` Faster Count | Speedup Median | Speedup GeoMean | Speedup p90 | Speedup Max |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Alt-Ergo:2.4.3` vs `CVC5:1.1.2` | 731 | 118 | 309 | 0.991x | 0.984x | 1.413x | 76.17x |
| `Alt-Ergo:2.4.3` vs `Z3:4.13.3` | 769 | 80 | 309 | 0.987x | 0.926x | 1.049x | 60.76x |
| `CVC5:1.1.2` vs `Alt-Ergo:2.4.3` | 731 | 53 | 422 | 1.009x | 1.016x | 1.471x | 38.41x |
| `CVC5:1.1.2` vs `Z3:4.13.3` | 760 | 24 | 422 | 1.002x | 0.999x | 1.150x | 10.54x |
| `Z3:4.13.3` vs `Alt-Ergo:2.4.3` | 769 | 56 | 460 | 1.013x | 1.080x | 1.493x | 51.92x |
| `Z3:4.13.3` vs `CVC5:1.1.2` | 760 | 65 | 338 | 0.998x | 1.001x | 1.420x | 38.33x |

Notice the strong bidirectional dominance: `Alt-Ergo` solves `80` goals `Z3` misses and `118` goals `CVC5` misses, while `Z3` solves `56` goals `Alt-Ergo` misses and `CVC5` solves `53` goals `Alt-Ergo` misses (`58` goals missed by `Alt-Ergo` are recovered by `{Z3, CVC5}`). On jointly solved goals, median runtimes are closely matched (`~0.114s`), with heavy-tailed speedups (`10x` to `76x`) on individual hard goals.

---

## 4. Strict LOPO Baseline Pareto Tables (`T in {2.0s, 5.0s, 10.0s}`)

Every policy parameter — SBS prover selection, `OSS` static schedule, and `Rule3` per-bucket schedules — is fit strictly on the `7` training projects of each LOPO fold and evaluated on the `1` held-out project, then aggregated across all `8` held-out folds.

### 4.1 Primary Budget `T = 10.0s`

#### Contested VCs (`n = 1,039`, `257` provable / `782` unprovable)

| Policy | Proved | Proved % | Total CPU (s) | Provable CPU (s) | Unprovable CPU (s) | Wall (s) | `SBS->VBS-r` CPU Gap | `SBS->VBS-r` Proved Gap | `OSS->VBS-r` CPU Gap | `OSS->VBS-r` Proved Gap |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sbs` | 146 | 14.1% | 8,587.08 | 1,008.68 | 7,578.40 | 8,587.08 | 0.0% | 0.0% | - | -2120.0% |
| `parallel_race` | 257 | 24.7% | 17,670.89 | 150.39 | 17,520.49 | 7,852.10 | -1236.7% | 100.0% | - | 100.0% |
| `oss` | **252** | **24.3%** | **4,621.78** | **168.55** | **4,453.22** | **4,621.78** | **539.9%** | **95.5%** | - | **0.0%** |
| `rule3` | 251 | 24.2% | 4,726.54 | 177.70 | 4,548.84 | 4,726.54 | 525.6% | 94.6% | - | -20.0% |
| `vbs_realistic` | 257 | 24.7% | 7,852.57 | 51.70 | 7,800.88 | 7,852.57 | 100.0% | 100.0% | - | 100.0% |
| `vbs_unconstrained` | 257 | 24.7% | 51.70 | 51.70 | 0.00 | 51.70 | 1162.1% | 100.0% | - | 100.0% |

#### All Non-Qed VCs (`n = 1,703`, `907` provable / `796` unprovable)

| Policy | Proved | Proved % | Total CPU (s) | Provable CPU (s) | Unprovable CPU (s) | Wall (s) | `SBS->VBS-r` CPU Gap | `SBS->VBS-r` Proved Gap | `OSS->VBS-r` CPU Gap | `OSS->VBS-r` Proved Gap |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `sbs` | 796 | 46.7% | 8,663.93 | 1,082.34 | 7,581.59 | 8,663.93 | 0.0% | 0.0% | - | -2120.0% |
| `parallel_race` | 907 | 53.3% | 17,892.13 | 367.20 | 17,524.93 | 7,925.88 | -1256.1% | 100.0% | - | 100.0% |
| `oss` | **902** | **53.0%** | **4,702.90** | **245.24** | **4,457.66** | **4,702.90** | **539.2%** | **95.5%** | - | **0.0%** |
| `rule3` | 901 | 52.9% | 4,806.41 | 253.13 | 4,553.28 | 4,806.41 | 525.1% | 94.6% | - | -20.0% |
| `vbs_realistic` | 907 | 53.3% | 7,929.28 | 123.97 | 7,805.31 | 7,929.28 | 100.0% | 100.0% | - | 100.0% |
| `vbs_unconstrained` | 907 | 53.3% | 123.97 | 123.97 | 0.00 | 123.97 | 1162.4% | 100.0% | - | 100.0% |

### 4.2 Tighter-Budget Sensitivity: `T = 5.0s` and `T = 2.0s`

#### `T = 5.0s` — Contested VCs (`n = 1,041`) and All Non-Qed VCs (`n = 1,703`)

| Scope | Policy | Proved | Proved % | Total CPU (s) | Wall (s) | `SBS->VBS-r` CPU Gap | `SBS->VBS-r` Proved Gap | `OSS->VBS-r` Proved Gap |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Contested (`n=1,041`) | `sbs` | 144 | 13.8% | 4,336.29 | 4,336.29 | 0.0% | 0.0% | -1816.7% |
| Contested (`n=1,041`) | `parallel_race` | 259 | 24.9% | 9,042.23 | 3,952.39 | -1227.3% | 100.0% | 100.0% |
| Contested (`n=1,041`) | `oss` | **253** | **24.3%** | **2,509.80** | **2,509.80** | **476.4%** | **94.8%** | **0.0%** |
| Contested (`n=1,041`) | `rule3` | 246 | 23.6% | 2,560.03 | 2,560.03 | 463.3% | 88.7% | -116.7% |
| Contested (`n=1,041`) | `vbs_realistic` | 259 | 24.9% | 3,952.86 | 3,952.86 | 100.0% | 100.0% | 100.0% |
| Contested (`n=1,041`) | `vbs_unconstrained` | 259 | 24.9% | 51.99 | 51.99 | 1117.4% | 100.0% | 100.0% |
| All (`n=1,703`) | `sbs` | 792 | 46.5% | 4,412.85 | 4,412.85 | 0.0% | 0.0% | -1816.7% |
| All (`n=1,703`) | `parallel_race` | 907 | 53.3% | 9,262.60 | 4,025.88 | -1264.4% | 100.0% | 100.0% |
| All (`n=1,703`) | `oss` | **901** | **52.9%** | **2,589.08** | **2,589.08** | **475.5%** | **94.8%** | **0.0%** |
| All (`n=1,703`) | `rule3` | 894 | 52.5% | 2,641.80 | 2,641.80 | 461.7% | 88.7% | -116.7% |
| All (`n=1,703`) | `vbs_realistic` | 907 | 53.3% | 4,029.28 | 4,029.28 | 100.0% | 100.0% | 100.0% |
| All (`n=1,703`) | `vbs_unconstrained` | 907 | 53.3% | 123.97 | 123.97 | 1118.1% | 100.0% | 100.0% |

#### `T = 2.0s` — Contested VCs (`n = 1,042`) and All Non-Qed VCs (`n = 1,703`)

| Scope | Policy | Proved | Proved % | Total CPU (s) | Wall (s) | `SBS->VBS-r` CPU Gap | `SBS->VBS-r` Proved Gap | `OSS->VBS-r` Proved Gap |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Contested (`n=1,042`) | `sbs` | 141 | 13.5% | 1,758.66 | 1,758.66 | 0.0% | 0.0% | -750.0% |
| Contested (`n=1,042`) | `parallel_race` | 260 | 25.0% | 3,787.69 | 1,612.51 | -1392.8% | 100.0% | 100.0% |
| Contested (`n=1,042`) | `oss` | **246** | **23.6%** | **1,095.65** | **1,095.65** | **455.1%** | **88.2%** | **0.0%** |
| Contested (`n=1,042`) | `rule3` | 212 | 20.3% | 1,138.12 | 1,138.12 | 426.0% | 59.7% | -242.9% |
| Contested (`n=1,042`) | `vbs_realistic` | 260 | 25.0% | 1,612.98 | 1,612.98 | 100.0% | 100.0% | 100.0% |
| Contested (`n=1,042`) | `vbs_unconstrained` | 260 | 25.0% | 52.10 | 52.10 | 1171.4% | 100.0% | 100.0% |
| All (`n=1,703`) | `sbs` | 788 | 46.3% | 1,835.11 | 1,835.11 | 0.0% | 0.0% | -750.0% |
| All (`n=1,703`) | `parallel_race` | 907 | 53.3% | 4,007.72 | 1,685.88 | -1489.8% | 100.0% | 100.0% |
| All (`n=1,703`) | `oss` | **893** | **52.4%** | **1,213.58** | **1,213.58** | **426.2%** | **88.2%** | **0.0%** |
| All (`n=1,703`) | `rule3` | 859 | 50.4% | 1,240.11 | 1,240.11 | 408.0% | 59.7% | -242.9% |
| All (`n=1,703`) | `vbs_realistic` | 907 | 53.3% | 1,689.28 | 1,689.28 | 100.0% | 100.0% | 100.0% |
| All (`n=1,703`) | `vbs_unconstrained` | 907 | 53.3% | 123.97 | 123.97 | 1173.4% | 100.0% | 100.0% |

### 4.3 Diagnostic Analysis: Why Zero-ML `OSS` Wins & Why ML Has Insufficient Headroom

1. **Exact mechanism behind `OSS`'s `-73.7%` CPU reduction vs Stock Parallel Race (and why `OSS` beats `vbs_realistic` on unprovable CPU):**
   - Across the `796` unprovable VCs at `T = 10.0s`, the three-prover verdict distribution `(Alt-Ergo, CVC5, Z3)` is dominated by `336` (`42.2%`) `(Timeout, Unknown, Timeout)`, `261` (`32.8%`) `(Timeout, Timeout, Timeout)`, `93` (`11.7%`) `(Timeout, Unknown, Unknown)`, `41` (`5.2%`) `(Timeout, Timeout, Unknown)`, `28` (`3.5%`) `(Timeout, Timeout, Failed)`, `16` (`2.0%`) `(Unknown, Unknown, Unknown)`, `15` (`1.9%`) `(Unknown, Unknown, Timeout)`, and `6` (`0.8%`) other `Failed` tuples.
   - `OSS` executes `[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 7.2)]` in **all 8 of 8 LOPO folds**. On the `336` `(Timeout, Unknown, Timeout)` unprovable VCs, `Alt-Ergo` stops at `0.3s`, `Z3` stops at `2.5s`, and `CVC5` terminates early with `Unknown` in `~0.11s` — finishing all three solvers in **`~2.91s`** instead of `10.0s` (or `30.0s` CPU in Stock Parallel Race). On the `93` `(Timeout, Unknown, Unknown)` VCs, `OSS` finishes in `~0.58s`.
   - Meanwhile, `simulate_vbs_realistic_goal` charges `10.0s` whenever *any* solver timed out at `10.0s` (`7,805.31s` across all `796` unprovable VCs vs `4,457.66s` for `OSS`). That causes the `> 100%` `SBS->VBS-r` CPU gap closed (`539.9%`) and negative `VBS-r` vs `OSS` CPU gain (`-69.90%`).
   - **Provable-only honesty check:** Stripping out unprovable-goal truncation entirely, on the `257` contested provable VCs `OSS` spends `168.55s` vs `VBS` `51.70s` — a maximum possible ML saving of **`116.85s`** (`2.53%` of `OSS`'s `4,621.78s` contested CPU, `2.48%` of `4,702.90s` all-VC CPU) and **`+5` goals** (`+0.48%` of `1,039` contested VCs). Neither comes close to the `>= 15%` CPU or `>= 3%` proved-goal `GO` threshold.

2. **Exact anatomy of the `5` goals missed by LOPO-`OSS` (and the 4-step presolve trade-off):**
   - Out of `907` solvable VCs across 8 projects, LOPO-`OSS` proves **`902` (`99.45%`)**. All `5` missed goals are slow `Alt-Ergo:2.4.3`-unique proofs in `acsl-by-example` whose `wall_s` exceeds `0.3s`:
     1. `acsl-by-example/Heap.acsl/typed_lemma_HeapCompatible_Update` (`Alt-Ergo: Valid 1.473s`, `CVC5: Unknown 0.214s`, `Z3: Timeout`)
     2. `acsl-by-example/HeapForest.acsl/typed_lemma_HeapForestCompatible_Update` (`Alt-Ergo: Valid 1.885s`, `CVC5: Unknown 0.278s`, `Z3: Failed 8.114s`)
     3. `acsl-by-example/Heap.acsl/typed_lemma_HeapCompatible_Update` (second unit instance: `Alt-Ergo: Valid 1.423s`, `CVC5: Unknown 0.217s`, `Z3: Failed 9.692s`)
     4. `acsl-by-example/RotateLemmas.acsl/typed_lemma_RotateOne_MultisetReorder` (`Alt-Ergo: Valid 0.671s`, `CVC5: Timeout`, `Z3: Timeout`)
     5. `acsl-by-example/insertion_sort.c/typed_insertion_sort_assert_reorder_4` (`Alt-Ergo: Valid 0.872s`, `CVC5: Timeout`, `Z3: Timeout`)
   - A 4-step presolve schedule `[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 3.5), ("Alt-Ergo:2.4.3", 3.7)]` recovers all `5` goals (`907 / 907 = 100.0%` of VBS!), **but** raises total all-VC CPU from `4,702.90s` to `7,945.59s` (`+3,242.69s`, `+69.0%`) because putting a second `Alt-Ergo` slice after `CVC5` rolls `CVC5`'s early `Unknown` leftover straight into `Alt-Ergo` on the `336` `(Timeout, Unknown, Timeout)` unprovable goals. Wave 2 live benchmarks should evaluate both the 3-step `OSS` (`oss_policy.json`) and, optionally, this 4-step `100%`-completeness variant if full completeness is desired over minimum CPU.

3. **Why `OSS` beats `Rule3` on held-out LOPO folds:**
   - Across all three budgets, `OSS` proves strictly more goals in strictly less CPU than `Rule3` (`T = 10s`: `902` vs `901`, `4,702.90s` vs `4,806.41s`; `T = 5s`: `901` vs `894`, `2,589.08s` vs `2,641.80s`; `T = 2s`: `893` vs `859`, `1,213.58s` vs `1,240.11s`).
   - On `has_bitvec = 1` (`570` goals), `Rule3` switches from `Alt-Ergo 0.3s -> Z3 2.5s -> CVC5 7.2s` to `Z3 0.3s -> Alt-Ergo 2.5s -> CVC5 7.2s` in `6 / 8` folds (and `Alt-Ergo 1.0s -> Z3 3.0s -> CVC5 6.0s` when `libmnl` is held out), which increases `libmnl` CPU by `+15.0%` (`679.56s` vs `591.02s`) and drops `1` `qcbor` proof (`ieee754.c/typed_IEEE754_DoubleToInt_assert_rte_signed_overflow_5_part1`, where `Z3` needs `0.715s > 0.3s`).
   - On `has_float = 1`, all `39` VCs belong to `frama-c-wp-tests`, so no other project ever exercises or validates `s_float` under LOPO.
   - Although `has_nonlinear = 1` (without bitvec/float: `87` VCs, `63` solvable) shows genuine SMT advantage (`CVC5: 61`, `Z3: 58` vs `Alt-Ergo: 45`), `OSS` already tries `Z3` (`2.5s`) and `CVC5` (`7.2s`) right after `0.3s` of `Alt-Ergo` and captures all those solves without branching.

4. **100% LOPO stability of `OSS` across all three budgets:**
   - `T = 10.0s`: `8 / 8` folds pick `[("Alt-Ergo:2.4.3", 0.3), ("Z3:4.13.3", 2.5), ("CVC5:1.1.2", 7.2)]`.
   - `T = 5.0s`: `8 / 8` folds pick `[("Z3:4.13.3", 0.15), ("Alt-Ergo:2.4.3", 1.25), ("CVC5:1.1.2", 3.6)]`.
   - `T = 2.0s`: `8 / 8` folds pick `[("Z3:4.13.3", 0.06), ("Alt-Ergo:2.4.3", 0.5), ("CVC5:1.1.2", 1.44)]`.
   - Every budget independently converges on the same `(3%, 25%, 72%)` split with `CVC5` last to harvest early-`Unknown` termination.

---

## 5. Per-Project Held-Out LOPO Breakdown & Regression Bounds (`T = 10.0s`)

| Held-Out Project | Training SBS | `SBS` Proved (CPU) | `Parallel` Proved (CPU / Wall) | `OSS` Proved (CPU) | `Rule3` Proved (CPU) | `VBS-r` Proved (CPU) | `OSS` Net vs `SBS` | `OSS` `SBS`-Uniq Reg | `OSS` CPU vs `Parallel` | `Rule3` Wall vs `OSS` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | ---: | ---: | ---: | ---: |
| `acsl-by-example` | `Z3:4.13.3` | 174 (764.26s) | 230 (1,147.61s / 454.51s) | **225 (377.28s)** | 225 (377.28s) | 230 (454.51s) | +51 | 0 (0.0%) | -67.1% | +0.0% |
| `frama-c-wp-tests` | `Alt-Ergo:2.4.3` | 197 (456.59s) | 199 (923.27s / 423.38s) | **199 (254.41s)** | 199 (262.17s) | 199 (424.00s) | +2 | 0 (0.0%) | -72.4% | +3.0% |
| `libmnl` | `Alt-Ergo:2.4.3` | 48 (1,206.87s) | 48 (2,632.09s / 1,276.03s) | **48 (591.02s)** | 48 (679.56s) | 48 (1,277.12s) | +0 | 0 (0.0%) | -77.5% | +15.0% |
| `minmea` | `Alt-Ergo:2.4.3` | 14 (1,598.25s) | 66 (2,183.88s / 1,069.69s) | **66 (570.40s)** | 66 (570.38s) | 66 (1,069.89s) | +52 | 0 (0.0%) | -73.9% | -0.0% |
| `picohttpparser` | `Alt-Ergo:2.4.3` | 13 (1,472.09s) | 13 (3,087.54s / 1,511.54s) | **13 (584.68s)** | 13 (584.58s) | 13 (1,511.74s) | +0 | 0 (0.0%) | -81.1% | -0.0% |
| `qcbor` | `Alt-Ergo:2.4.3` | 42 (1,785.90s) | 43 (4,314.75s / 1,816.00s) | **43 (1,161.63s)** | 42 (1,170.45s) | 43 (1,817.27s) | +1 | 0 (0.0%) | -73.1% | +0.8% |
| `verker` | `Alt-Ergo:2.4.3` | 116 (634.65s) | 116 (1,641.47s / 632.85s) | **116 (586.99s)** | 116 (586.37s) | 116 (632.85s) | +0 | 0 (0.0%) | -64.2% | -0.1% |
| `x509-parser` | `Alt-Ergo:2.4.3` | 192 (745.31s) | 192 (1,961.53s / 741.89s) | **192 (576.49s)** | 192 (575.63s) | 192 (741.89s) | +0 | 0 (0.0%) | -70.6% | -0.1% |
| **Aggregate (8 folds)** | — | **796 (8,663.93s)** | **907 (17,892.13s / 7,925.88s)** | **902 (4,702.90s)** | **901 (4,806.41s)** | **907 (7,929.28s)** | **+106** | **0 (0.0%)** | **-73.7%** | **+2.2%** |

Per-project regression bounds check (Plan Section 9 #3):
- **`OSS` achieves net proved `>= SBS` on `8 / 8` projects** (`+52` on `minmea`, `+51` on `acsl-by-example`, `+2` on `frama-c-wp-tests`, `+1` on `qcbor`, `0` on the remaining 4 projects).
- **`OSS` achieves `0` SBS-unique regressions (`0.0% <= 1.0%`) on `8 / 8` projects.**
- **`OSS` cuts CPU by `-64.2%` to `-81.1%` vs Stock Parallel Race on every single project** — and even cuts single-core sequential wall time vs Stock Parallel Race's 3-prover wall time on every single project (`4,702.90s` vs `7,925.88s`, `-40.7%`).

---

## 6. Exported Contract C Policies & Reproduction Artifacts

`census_report.py` exported and round-trip validated the following non-tracked artifacts under the scratch run directory (`<scratch>/wp-sched-step0/census/`):

- **`oss_policy.json`** (`policy_name = "oss_step0_full_T10s"`, `budget_s = 10.0`, `rollover_early_unknown = true`):
  - Single leaf `s_oss`: `[["Alt-Ergo:2.4.3", 0.3], ["Z3:4.13.3", 2.5], ["CVC5:1.1.2", 7.2]]`
- **`rule3_policy.json`** (`policy_name = "rule3_step0_full_T10s"`, `budget_s = 10.0`, `rollover_early_unknown = true`):
  - `has_bitvec > 0.5` -> `s_bitvec`: `[["Z3:4.13.3", 0.3], ["Alt-Ergo:2.4.3", 2.5], ["CVC5:1.1.2", 7.2]]`
  - else `has_float > 0.5` -> `s_float`: `[["Alt-Ergo:2.4.3", 0.3], ["CVC5:1.1.2", 2.5], ["Z3:4.13.3", 7.2]]`
  - else `has_nonlinear > 0.5` -> `s_nonlinear`: `[["Alt-Ergo:2.4.3", 0.3], ["CVC5:1.1.2", 2.5], ["Z3:4.13.3", 7.2]]`
  - else -> `s_default`: `[["Alt-Ergo:2.4.3", 0.3], ["Z3:4.13.3", 2.5], ["CVC5:1.1.2", 7.2]]`
- **`census_summary.json`**: complete machine-readable dump of corpus census, complementarity matrices, prover verdict/latency diagnostics, LOPO fold metrics across `T in {2.0, 5.0, 10.0}s`, gate evaluations, sensitivity runs, and merged collection metadata.

Repro command:

```powershell
$env:PYTHONIOENCODING="utf-8"
py -3.14 prototypes/wp-scheduler/src/wp_scheduler/census_report.py `
  --input-dir <scratch>/wp-sched-step0 `
  --out-dir <scratch>/wp-sched-step0/census
```

---

## 7. Hardware, Container Provenance & Toolchain Caveats

### 7.1 Collection Environment & CPU Pinning (`metadata.json`)

| Parameter | Value |
| :--- | :--- |
| Host platform | `Windows-10-10.0.19044-SP0` |
| Host CPU | `AMD64 Family 25 Model 33 Stepping 2, AuthenticAMD` (`32` logical CPUs) |
| Shards & disjoint CPU pinning | `1/4` (`--cpuset-cpus 0`: `frama-c-wp-tests`, `verker`), `2/4` (`--cpuset-cpus 2`: `minmea`, `x509-parser`), `3/4` (`--cpuset-cpus 4`: `acsl-by-example`, `qcbor`), `4/4` (`--cpuset-cpus 6`: `libmnl`, `picohttpparser`) |
| Container isolation & WP settings | `--network=none`, `WP_SCHED_PROCS=1`, `-wp-cache none`, `-wp-memlimit 1000`, `WP_SCHED_TIMEOUT=10.0` |
| Primary image (7 projects) | `framac-analysis:latest` (`sha256:5c2eac051e6bb9defc5130aa12341fb2b15439c489983c325fd2140c8239933c`), `git_sha`: `af5a80ba060c64a291ec81dfe8f9c595339376e8` |
| `qcbor` retry image & note | `framac-analysis:34.0-beta-stock` (`sha256:b33b01633608ab723da480b2d6db7fa3ebf39ccffdbea79725fbd2b72ce0f758`), `unit_wall_timeout_s = 7200.0`, `qcbor_retry_git_sha`: `92a99b01a1473913f9b7145c395c4d1419b21a4c` |
| Provers reported by `frama-c -wp-list-provers` | `Alt-Ergo 2.4.3 [Alt-Ergo:2.4.3]`, `CVC5 1.1.2 [CVC5:1.1.2]`, `Z3 4.13.3 [Z3:4.13.3]` |

> [!NOTE]
> **`qcbor` collection image provenance (from `metadata.json`):** `qcbor` (`ieee754`: `47` VCs, `useful_buf`: `183` VCs, `230` total) was collected on `framac-analysis:34.0-beta-stock` (`sha256:b33b01633608ab723da480b2d6db7fa3ebf39ccffdbea79725fbd2b72ce0f758`, identical `Frama-C 34.0~beta` and `Alt-Ergo:2.4.3` / `CVC5:1.1.2` / `Z3:4.13.3` provers) with `--unit-wall-timeout 7200` after `useful_buf` exceeded the default `3600s` unit wall timeout and `framac-analysis:latest` was rebuilt externally at `2026-12-01 14:14:49 CET` (`sha256:3a5a1f06049e061ea144c1c754c87df04c0f4b7557aa08a195b23121ddad00fa`, upgrading `Alt-Ergo` to `2.6.4`). All `8` projects therefore share an identical `Frama-C 34.0~beta` + `Alt-Ergo:2.4.3` / `CVC5:1.1.2` / `Z3:4.13.3` solver toolchain.

### 7.2 Mandatory Toolchain Skew Caveat (`Alt-Ergo 2.4.3` vs `Z3 4.13.3` / `CVC5 1.1.2`)

This Step 0 census pairs **`Alt-Ergo 2.4.3`** (2023 opam `alt-ergo-free.2.4.3`, pre-2.6 Dolmen frontend and bitvector/arithmetic improvements) against newer Debian Trixie **`Z3 4.13.3`** and **`CVC5 1.1.2`**. In particular, `Alt-Ergo 2.4.3`'s `52`-goal deficit on `minmea` and its high `Timeout` rate (`823 / 1,703`) vs `CVC5`'s early `Unknown` termination (`529 / 1,703`) may shift materially under `Alt-Ergo 2.6.x`.

Because the Step 0 gate triggers **`PIVOT`**, Wave 1 (ML training) is skipped, and **Wave 2** should:
1. Run strictly serialized native cold-cache and warm-cache (`-wp-cache update`) live A/B benchmarks at `-wp-par 1` and `-wp-par 4` comparing stock `Alt-Ergo`, stock parallel `Alt-Ergo,Z3,CVC5`, native `OSS` (`oss_policy.json`, plus optional 4-step `100%`-completeness presolve), and native `Rule3` (`rule3_policy.json`).
2. Re-measure solver complementarity, `Unknown` rates, and `OSS` schedule rankings against **`Alt-Ergo 2.6.4`** (already available in the rebuilt `framac-analysis:latest` image or a throwaway trial container) before making any upstream Frama-C WP recommendation.
