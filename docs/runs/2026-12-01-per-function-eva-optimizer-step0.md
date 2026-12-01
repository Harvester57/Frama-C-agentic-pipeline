# Per-Function Eva Precision Optimizer: Wave 0B Step 0 Census & Three-Way Gate Report

- **Documentation Hub:** [`../README.md`](../README.md)
- **Runs Index:** [`./README.md`](./README.md)
- **Technical Proposal:** [`../plans/per-function-eva-optimizer-plan.md`](../plans/per-function-eva-optimizer-plan.md)
- **Swarm Execution Plan:** [`../plans/per-function-eva-optimizer-swarm-plan.md`](../plans/per-function-eva-optimizer-swarm-plan.md)
- **Prototype Sources:** [`../../prototypes/eva-optimizer/README.md`](../../prototypes/eva-optimizer/README.md), [`../../prototypes/eva-optimizer/src/eva_optimizer/census_report.py`](../../prototypes/eva-optimizer/src/eva_optimizer/census_report.py), [`../../prototypes/eva-optimizer/src/eva_optimizer/pareto.py`](../../prototypes/eva-optimizer/src/eva_optimizer/pareto.py)
- **Date:** 2026-12-01
- **Environment:** `framac-analysis:latest` (Frama-C `34.0~beta (Selenium)`), persistent CPU-pinned Docker workers (`--cpuset-cpus`, `--memory=4g`, `--network=none`), `parsed.sav` built without `-rte`, pinned `-eva-remove-redundant-alarms`
- **Corpus:** 7 OSCS benchmark targets (`hiredis`, `libmodbus`, `libspng`, `libyaml`, `miniz`, `semver`, `x509-parser`) — zero `smoke_only` fixtures counted
- **Step 0 Three-Way Gate Verdict:** **STOP** (`1/7` targets pass strict Section 3.2 global dominance [`x509-parser`]; `2/7` pass even when expanding to best individual probe [`hiredis`, `x509-parser`]; required `>= 3/7`)

---

## 1. Executive Summary & Three-Way Gate Verdict

Wave 0B collected **254** bounded Eva trials across **7** non-trivial OSCS C targets (`195` completed `ok`, `59` timed out cleanly at budget cap, `185` accepted by Section 4.2 anti-collapse guards, `10` completed trials rejected by the non-termination guard, `0` parse failures). Live re-auditing of every trial against its target's `step0_p1` baseline via `eva_optimizer.pareto.audit_trial_transition` matched stored shard audits with **`0` mismatches** and confirmed **`0` missing `-eva-remove-redundant-alarms` flags** (**`0` `P0` redundant-alarm confounds**).

Under the mandatory Three-Way Gate ([`../plans/per-function-eva-optimizer-plan.md`](../plans/per-function-eva-optimizer-plan.md), Section 3.2), the verdict is **STOP**:

- **Hotspot concentration (`>= 50%` alarms or time in `<= 25%` reached functions):** **7/7 PASS** (even at the stricter top-20% cutoff, all 7/7 targets exceed 50%).
- **Global Pareto dominance (`RuleH` or `Probe-Union` beats `P0..11` + single-global-knob by `>= 30%` CPU on `>= 15s` baseline OR `>= 10%` more genuinely discharged `Unknown` alarms in `30s`/`60s`/`120s`):** **1/7 PASS** (`x509-parser`) — **fails the `>= 3` bar (`1 < 3`)**.
- **Expanded probe scope (also crediting best individual per-function probe alongside `RuleH` and `Probe-Union`):** **2/7 PASS** (`hiredis`, `x509-parser`) — **still fails the `>= 3` bar (`2 < 3`)**.
- **Cross-check with `eva_optimizer.pareto.evaluate_step0_gate`:** `STOP` (`1/7` with `Probe-Union` + `Ladder`), `STOP` (`2/7` with all probes + `Ladder`), and `STOP` (`2/7` with all probes, no `Ladder`).

### 1.1 Per-Target Three-Way Gate Scorecard (Strict Section 3.2 vs. Best Individual Probe)

| Target | `P1` Base (unk / CPU) | Conc. `<=25%` | Best Global Frontier Point | `RuleH` + `Probe-Union` vs Global (CPU / Alarm Gain) | Best Indiv. Probe vs Global (CPU / Alarm Gain) | Strict 3.2 Pass | All-Probes Pass |
| :--- | ---: | :---: | :--- | :--- | :--- | :---: | :---: |
| `hiredis` | 113 / 45.33s | PASS | `step0_global_p2_split_return_auto` (112 unk / 53.48s) | 25.7% CPU / 0.0% disch | 31.2% CPU / 0.0% disch | FAIL | PASS |
| `libmodbus` | 36 / 29.67s | PASS | `step0_global_p2_split_return_auto` (33 unk / 47.79s) | 24.7% CPU / 0.0% disch | 21.1% CPU / 0.0% disch | FAIL | FAIL |
| `libspng` | 224 / 13.77s | PASS | `step0_p4` (192 unk / 108.00s) | 16.7% CPU / 0.0% disch | 15.3% CPU / 0.0% disch | FAIL | FAIL |
| `libyaml` | 68 / 14.06s | PASS | `step0_p1` (68 unk / 14.06s) | 0.0% CPU / 1.5% disch | 0.0% CPU / 1.5% disch | FAIL | FAIL |
| `miniz` | 28 / 1.01s | PASS | `step0_p5` (2 unk / 2.85s) | 0.0% CPU / 3.8% disch | 0.0% CPU / 3.8% disch | FAIL | FAIL |
| `semver` | 50 / 11.61s | PASS | `step0_global_p2_split_return_auto` (49 unk / 34.70s) | 0.0% CPU / 0.0% disch | 0.0% CPU / 0.0% disch | FAIL | FAIL |
| `x509-parser` | 718 / 23.54s | PASS | `step0_global_p2_octagon` (711 unk / 82.39s) | 44.8% CPU / 266.7% disch | 31.0% CPU / 0.0% disch | PASS | PASS |

### 1.2 Gate Sensitivity Breakdown (All Formula & Scope Variants)

Every defensible reading of Plan Section 3.2 yields **`STOP`**:

| Gate Variant | Probe Scope | Ladder in `RuleH` | Alarm-Gain Denominator | Min Ref CPU | Conc. Pass | Dom. Global Pass | Search Headroom | Verdict | Passing Targets |
| :--- | :--- | :---: | :--- | ---: | :---: | :---: | :---: | :---: | :--- |
| `exact_section_3_2_probe_union` | `probe_union` | no | `p1_discharged` | 15s | 7/7 | 1/7 | 0/7 | **STOP** | `x509-parser` |
| `pareto_py_probe_union_with_ladder` | `probe_union` | yes | `p1_discharged` | 15s | 7/7 | 1/7 | 1/7 | **STOP** | `x509-parser` |
| `expanded_all_probes_no_ladder` | `all_probes` | no | `p1_discharged` | 15s | 7/7 | 2/7 | 1/7 | **STOP** | `hiredis`, `x509-parser` |
| `expanded_all_probes_with_ladder` | `all_probes` | yes | `p1_discharged` | 15s | 7/7 | 2/7 | 2/7 | **STOP** | `hiredis`, `x509-parser` |
| `alarm_gain_vs_p1_total_probe_union` | `probe_union` | no | `p1_total` | 15s | 7/7 | 1/7 | 0/7 | **STOP** | `x509-parser` |
| `alarm_gain_vs_p1_total_all_probes` | `all_probes` | no | `p1_total` | 15s | 7/7 | 2/7 | 1/7 | **STOP** | `hiredis`, `x509-parser` |
| `alarm_gain_vs_p0_discharged_all_probes` | `all_probes` | no | `p0_discharged` | 15s | 7/7 | 2/7 | 2/7 | **STOP** | `hiredis`, `x509-parser` |
| `relaxed_cpu_floor_0s_all_probes` | `all_probes` | no | `p1_discharged` | 0s | 7/7 | 2/7 | 1/7 | **STOP** | `hiredis`, `x509-parser` |
| `nonstandard_remaining_ref_denom_probe_union` | `probe_union` | no | `remaining_ref` | 15s | 7/7 | 2/7 | 0/7 | **STOP** | `miniz`, `x509-parser` |

> [!NOTE]
> **Gate-formula subtleties surfaced by the audit:**
> 1. **`pareto.evaluate_step0_gate` intermediate-point artifact on `x509-parser`:** When `ladder_trials` are appended to `ruleh_trials`, `step0_ladder_perfn` (`715 unk / 43.43s`) sits between `step0_ruleh_boost` (`707 unk / 45.46s`) and `step0_ruleh_throttle` (`718 unk / 22.21s`), so `step0_probe_union` (`715 unk / 28.39s`) records a `-34.6%` CPU reduction against `step0_ladder_perfn` and marks `has_search_headroom=True`. Without `ladder_trials` in `ruleh_trials`, `step0_ruleh_boost` dominates `P2`, leaving `0.0%` CPU reduction for `Probe-Union` (and `4.9%` for the best individual probe `slevel500` at `718 unk / 21.12s`). Neither variant changes the overall `STOP` verdict.
> 2. **`miniz` `2 -> 1` unknown denominator sensitivity:** On `miniz`, `P5` reaches `2` unknowns (`2.85s`, `26` discharged from `P1`'s `28`), while `RuleH-Throttle` (`3.26s`) and `Probe-Union` (`3.57s`) reach `1` unknown (`27` discharged). Relative to genuinely discharged unknowns (`27 vs 26` = `+3.85%`) or baseline `P1` unknowns (`1/28 = +3.57%`), this is well below `10%`. Only a non-standard *remaining-unknowns* denominator (`1/2 = 50%`) flags `miniz` — and even then, pure global `step0_ladder_returns` (`P2 + split-return:auto + slevel=500`) already achieves `1` unknown faster (`1.98s`), and strict `RuleH + Probe-Union` still reaches only `2/7` (`STOP`).

---

## 2. Hotspot Concentration, Zero-Alarm Cost & `Dive` Multi-Hop Roots

| Target | Reached Fns | `P_hi` | Top-5 Alarm Share | Top-20% Alarm Share | Top-25% Alarm Share | Zero-Alarm Self Time | Max Non-Root Zero-Alarm Incl. Time | Top-20% Time Share | Top-25% Time Share | `Dive` Roots (Multi-Hop `>=2`) |
| :--- | ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `hiredis` | 27 | `P0` | 69.0% | 76.1% | 82.3% | 3.1% | 99.8% (`test_format_commands`) | 39.5% | 41.8% | 15 (2) |
| `libmodbus` | 37 | `P1` | 82.1% | 96.4% | 100.0% | 32.6% | 15.8% (`modbus_write_registers`) | 72.1% | 73.9% | 1 (0) |
| `libspng` | 45 | `P2` | 71.4% | 85.7% | 91.5% | 3.6% | 67.3% (`get_ancillary`) | 73.4% | 75.3% | 17 (3) |
| `libyaml` | 16 | `P1` | 100.0% | 100.0% | 100.0% | 15.2% | 29.8% (`check_long_utf8`) | 79.0% | 79.0% | 0 (0) |
| `miniz` | 19 | `P11` | 100.0% | 96.4% | 100.0% | 0.7% | 99.2% (`mz_compress`) | 98.7% | 98.8% | 0 (0) |
| `semver` | 60 | `P2` | 78.0% | 100.0% | 100.0% | 8.9% | 80.5% (`suite_runner`) | 60.4% | 61.1% | 8 (6) |
| `x509-parser` | 98 | `P1` | 22.4% | 59.3% | 67.5% | 0.6% | 0.4% (`check_record_ext_unknown`) | 84.6% | 88.0% | 14 (4) |

Key Stage 1 structural findings:
- **Zero-alarm self time vs. alarm concentration:** Although `7/7` targets pass the `>= 50%` concentration check, **5 of 7** targets have `< 10%` zero-alarm *self* time (`hiredis` 3.1%, `libspng` 3.6%, `miniz` 0.7%, `semver` 8.9%, `x509-parser` 0.6%); only **2** exceed `10%` (`libmodbus` 32.6%, `libyaml` 15.2%).
- **High non-root zero-alarm *inclusive* time reflects thin wrappers around alarm-bearing cores:** Subtree throttling (`d:f-`) on wrapper functions strips relational domains from their alarm-bearing callees, explaining why lossless throttling speedups rarely reach `30%`.
- **`Dive` multi-hop backward imprecision roots (`hop_distance >= 2`):** Found on **4 of 7** targets (`hiredis`: 2, `libspng`: 3, `semver`: 6, `x509-parser`: 4; `15` multi-hop roots across `55` total `Dive` roots).

---

## 3. Head-to-Head Comparison: Global Frontier vs. Ladder vs. `RuleH` vs. Probes & `Probe-Union`

| Target | Global Frontier (`P0..11` + Single-Knob) | Best Ladder Rung | Best `RuleH` | `Probe-Union` | Best Individual Probe |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `hiredis` | `step0_global_p2_split_return_auto` (112 unk / 53.48s), `step0_p1` (113 unk / 45.33s), `step0_p0` (192 unk / 40.27s) | `step0_ladder_unroll` (112 unk / 55.00s) | none (all timed out / rejected) | `step0_probe_union` (112 unk / 39.76s) | `step0_probe_slevel500_redisvformatcommand` (112 unk / 36.78s) |
| `libmodbus` | `step0_global_p2_split_return_auto` (33 unk / 47.79s), `step0_p1` (36 unk / 29.67s), `step0_p0` (72 unk / 12.96s) | `step0_ladder_values` (36 unk / 78.84s) | `step0_ruleh_throttle` (36 unk / 22.33s) | `step0_probe_union` (36 unk / 46.01s) | `step0_probe_octagon_modbus_receive_msg` (36 unk / 23.40s) |
| `libspng` | `step0_p4` (192 unk / 108.00s), `step0_global_p2_split_return_auto` (204 unk / 31.41s), `step0_p2` (219 unk / 27.99s), `step0_p1` (224 unk / 13.77s), `step0_p0` (229 unk / 3.42s) | `step0_ladder_unroll` (219 unk / 24.69s) | `step0_ruleh_throttle` (220 unk / 20.64s) | `step0_probe_union` (219 unk / 23.31s) | `step0_probe_eq_calls_read_chunks_before_idat` (219 unk / 23.72s) |
| `libyaml` | `step0_p1` (68 unk / 14.06s), `step0_p0` (82 unk / 6.33s) | `step0_ladder_unroll` (68 unk / 55.56s) | `step0_ruleh_throttle` (77 unk / 10.22s) | `step0_probe_union` (67 unk / 73.89s) | `step0_probe_coupled_split_yaml_parser_update_buffer_yaml_parser_update_raw_buffer` (67 unk / 91.54s) |
| `miniz` | `step0_p5` (2 unk / 2.85s), `step0_p4` (4 unk / 1.56s), `step0_p1` (28 unk / 1.01s) | `step0_ladder_returns` (1 unk / 1.98s) | `step0_ruleh_throttle` (1 unk / 3.26s) | `step0_probe_union_throttle_base` (1 unk / 3.57s) | `step0_probe_throttle_slevel0_mz_compress2` (1 unk / 9.23s) |
| `semver` | `step0_global_p2_split_return_auto` (49 unk / 34.70s), `step0_p1` (50 unk / 11.61s), `step0_p0` (55 unk / 7.32s) | `step0_ladder_unroll` (49 unk / 28.79s) | `step0_ruleh_throttle` (50 unk / 16.65s) | `step0_probe_union` (50 unk / 17.11s) | `step0_probe_throttle_droprel_test_compare_full` (50 unk / 15.22s) |
| `x509-parser` | `step0_global_p2_octagon` (711 unk / 82.39s), `step0_p2` (715 unk / 46.58s), `step0_p1` (718 unk / 23.54s), `step0_p0` (744 unk / 5.16s) | `step0_ladder_unroll` (714 unk / 64.97s) | `step0_ruleh_boost` (707 unk / 45.46s) | `step0_probe_union` (715 unk / 28.39s) | `step0_probe_octagon_parse_x509_tbscertificate` (715 unk / 32.14s) |

### 3.1 Diagnostic Synthesis

1. **Global `P2 + split-return:auto` is a strong single-knob baseline:** It landed directly on the global Pareto frontier on **4 of 7** targets (`hiredis`, `libmodbus`, `libspng`, `semver`), capturing most of the cheap return-splitting alarm gains without per-function tuning.
2. **`RuleH-Boost` (`slevel:200, auto_partition_path:2, octagon_subtree` on top-5 boost targets) timed out on 4 of 7 targets** (`hiredis`, `libspng`, `libyaml`, `semver`).
3. **`hiredis` `RuleH-Throttle` precision-fallback interaction (`p_hi=P0 -> P5`):** Because `hiredis` took `40.27s > 30s` at `P0`, `_select_p_hi_precision` selected `p_hi=0`, and `generate_ruleh_configs` fell back to `P5`, causing `RuleH-Throttle` to time out at `120s`. Even so, `hiredis` has only `3.1%` zero-alarm self time, and `Probe-Union` (`112 unk / 39.76s`) only achieved `-25.7%` CPU vs. `P2+split-return:auto` (`53.48s`); only the individual probe `step0_probe_slevel500_redisvformatcommand` (`36.78s`) crossed `-30%` (`-31.2%`).
4. **`x509-parser` is the lone decisive per-function winner:** `step0_ruleh_boost` achieved `707` unknowns in `45.46s` (`-44.8%` CPU vs. `step0_global_p2_octagon`'s `82.39s` and `4` fewer unknowns; `+266.7%` more discharged unknowns vs. `P2` within `60s`), while `step0_probe_union` achieved `715` unknowns in `28.39s` (`-39.1%` CPU vs. `P2`'s `46.58s`).

---

## 4. Per-Target Detailed Tables (Global `P0..11`, Single-Knob, Ladder, `RuleH`, Probes & `Probe-Union`)

### 4.1 `hiredis` (`entry=eva_main`, `P_hi=P0`, stopped after 2 consecutive timeouts at `P4`)

- **Boost candidates (`<=6`):** `redisvFormatCommand`, `sdsavail_3`, `sdsMakeRoomFor`, `sdslen_0`, `sdslen_3`, `sdsfree`
- **Throttle candidates (`<=3`):** `redisFormatCommand`
- **Overall Pareto frontier:** `step0_probe_slevel500_redisvformatcommand` (112 unk / 36.78s), `step0_probe_slevel500_sdsmakeroomfor` (113 unk / 34.74s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 192 | 192 | 0 | 0 | 0 | 40.27 | 40.35 | 347.3 | - |
| global | `step0_p1` | `ok` | yes | 113 | 113 | 0 | 0 | 0 | 45.33 | 45.34 | 343.8 | - |
| global | `step0_p2` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 63.32 | 63.33 | 344.5 | - |
| global | `step0_p3` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.01 | 120.03 | 351.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p4` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.00 | 120.02 | 329.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.01 | 120.02 | 351.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 53.48 | 53.49 | 351.8 | - |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 74.09 | 74.11 | 346.9 | - |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.00 | 120.02 | 326.2 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 55.00 | 55.01 | 345.1 | - |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 119.93 | 120.02 | 336.8 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 74.02 | 74.10 | 347.9 | - |
| ladder | `step0_ladder_relational` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.01 | 120.03 | 380.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.01 | 120.03 | 327.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 65.76 | 65.78 | 345.5 | - |
| ruleh | `step0_ruleh_boost` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.00 | 120.03 | 308.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_throttle` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 120.00 | 120.02 | 386.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_both` | `timeout` | no | 0 | 113 | 0 | 113 | 0 | 119.99 | 120.02 | 308.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| probe-union | `step0_probe_union` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 39.76 | 39.77 | 336.2 | - |
| probe | `step0_probe_slevel500_redisvformatcommand` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 36.78 | 36.86 | 341.6 | - |
| probe | `step0_probe_slevel500_sdsmakeroomfor` | `ok` | yes | 113 | 113 | 0 | 0 | 0 | 34.74 | 34.76 | 344.0 | - |
| probe | `step0_probe_coupled_split_redisvformatcommand_sdsmakeroomfor` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 39.11 | 39.11 | 336.0 | - |
| probe | `step0_probe_throttle_slevel0_redisformatcommand` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 62.15 | 62.17 | 344.2 | - |
| probe | `step0_probe_throttle_droprel_redisformatcommand` | `ok` | yes | 112 | 112 | 1 | 0 | 0 | 62.31 | 62.32 | 346.5 | - |
| probe | *(+8 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.2 `libmodbus` (`entry=main`, `P_hi=P1`, stopped after 2 consecutive timeouts at `P4`)

- **Boost candidates (`<=6`):** `_modbus_receive_msg`, `check_confirmation`, `modbus_write_bits`, `compute_data_length_after_meta`, `modbus_write_and_read_registers`, `read_registers`
- **Throttle candidates (`<=3`):** `modbus_write_registers`
- **Overall Pareto frontier:** `step0_global_p2_split_return_auto` (33 unk / 47.79s), `step0_ruleh_throttle` (36 unk / 22.33s), `step0_p0` (72 unk / 12.96s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 72 | 72 | 0 | 0 | 0 | 12.96 | 12.97 | 271.9 | - |
| global | `step0_p1` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 29.67 | 29.68 | 284.0 | - |
| global | `step0_p2` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 61.07 | 61.08 | 343.7 | - |
| global | `step0_p3` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.02 | 120.03 | 438.1 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p4` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.03 | 120.03 | 383.1 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 98.20 | 98.20 | 432.6 | - |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 33 | 33 | 3 | 0 | 0 | 47.79 | 47.80 | 326.8 | - |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 92.57 | 92.58 | 355.4 | - |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.03 | 120.03 | 369.4 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.02 | 120.03 | 447.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.03 | 120.03 | 355.1 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 78.84 | 78.85 | 355.9 | - |
| ladder | `step0_ladder_relational` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.03 | 120.04 | 420.1 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.01 | 120.02 | 346.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `timeout` | no | 0 | 36 | 0 | 36 | 0 | 120.02 | 120.02 | 338.4 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_boost` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 77.63 | 77.64 | 341.2 | - |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 22.33 | 22.33 | 295.6 | - |
| ruleh | `step0_ruleh_both` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 81.57 | 81.58 | 351.5 | - |
| probe-union | `step0_probe_union` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 46.01 | 46.02 | 341.9 | - |
| probe | `step0_probe_octagon_modbus_receive_msg` | `ok` | yes | 36 | 36 | 0 | 0 | 0 | 23.40 | 23.40 | 294.6 | - |
| probe | *(+12 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.3 `libspng` (`entry=main`, `P_hi=P2`, stopped after 2 consecutive timeouts at `P6`)

- **Boost candidates (`<=6`):** `read_chunks_before_idat`, `spng_ctx_free`, `check_png_keyword`, `check_sbit`, `spng__free`, `read_u32`
- **Throttle candidates (`<=3`):** `get_ancillary`
- **Overall Pareto frontier:** `step0_p4` (192 unk / 108.00s), `step0_global_p2_split_return_auto` (204 unk / 31.41s), `step0_probe_union` (219 unk / 23.31s), `step0_probe_throttle_droprel_get_ancillary` (220 unk / 19.91s), `step0_p1` (224 unk / 13.77s), `step0_p0` (229 unk / 3.42s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 229 | 229 | 4 | 0 | 0 | 3.42 | 3.43 | 197.8 | invalid=1 |
| global | `step0_p1` | `ok` | yes | 224 | 224 | 0 | 0 | 0 | 13.77 | 13.78 | 231.5 | invalid=1 |
| global | `step0_p2` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 27.99 | 28.00 | 250.8 | invalid=1 |
| global | `step0_p3` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 40.02 | 40.03 | 260.4 | invalid=1 |
| global | `step0_p4` | `ok` | yes | 192 | 192 | 22 | 10 | 0 | 108.00 | 108.12 | 288.4 | - |
| global | `step0_p5` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.74 | 120.02 | 323.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p6` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.94 | 120.02 | 363.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 33.70 | 33.71 | 260.8 | invalid=1 |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 204 | 204 | 17 | 3 | 0 | 31.41 | 31.42 | 242.7 | invalid=1 |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 30.96 | 30.98 | 250.2 | invalid=1 |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 120.00 | 120.03 | 511.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 24.69 | 24.71 | 245.5 | invalid=1 |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.99 | 120.02 | 391.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 31.53 | 31.55 | 246.7 | invalid=1 |
| ladder | `step0_ladder_relational` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.99 | 120.02 | 320.4 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.98 | 120.02 | 339.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 119.99 | 120.03 | 463.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_boost` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 120.01 | 120.04 | 469.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 220 | 220 | 4 | 3 | 0 | 20.64 | 20.65 | 248.6 | invalid=1 |
| ruleh | `step0_ruleh_both` | `timeout` | no | 0 | 224 | 0 | 224 | 0 | 120.01 | 120.02 | 454.4 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| probe-union | `step0_probe_union` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 23.31 | 23.31 | 249.6 | invalid=1 |
| probe | `step0_probe_octagon_read_chunks_before_idat` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 26.55 | 26.57 | 254.4 | invalid=1 |
| probe | `step0_probe_eq_calls_read_chunks_before_idat` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 23.72 | 23.73 | 249.7 | invalid=1 |
| probe | `step0_probe_slevel500_spng_ctx_free` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 24.99 | 25.00 | 250.4 | invalid=1 |
| probe | `step0_probe_octagon_spng_ctx_free` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 24.10 | 24.11 | 248.0 | invalid=1 |
| probe | `step0_probe_eq_calls_spng_ctx_free` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 23.91 | 23.93 | 249.6 | invalid=1 |
| probe | `step0_probe_slevel500_check_png_keyword` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 32.51 | 32.52 | 244.8 | invalid=1 |
| probe | `step0_probe_octagon_check_png_keyword` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 24.13 | 24.14 | 249.9 | invalid=1 |
| probe | `step0_probe_eq_calls_check_png_keyword` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 24.40 | 24.41 | 253.6 | invalid=1 |
| probe | `step0_probe_coupled_split_spng_ctx_free_read_chunks_before_idat` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 44.87 | 44.88 | 285.7 | invalid=1 |
| probe | `step0_probe_coupled_split_read_chunks_before_idat_spng_ctx_free` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 48.92 | 48.93 | 286.9 | invalid=1 |
| probe | `step0_probe_throttle_slevel0_get_ancillary` | `ok` | yes | 219 | 219 | 2 | 3 | 0 | 23.97 | 23.98 | 251.7 | invalid=1 |
| probe | `step0_probe_throttle_droprel_get_ancillary` | `ok` | yes | 220 | 220 | 4 | 3 | 0 | 19.91 | 19.92 | 248.4 | invalid=1 |
| probe | *(+1 other probe)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.4 `libyaml` (`entry=main`, `P_hi=P1`, stopped after 2 consecutive timeouts at `P5`)

- **Boost candidates (`<=6`):** `yaml_parser_update_buffer`, `yaml_parser_update_raw_buffer`, `yaml_parser_determine_encoding`, `yaml_token_delete`
- **Throttle candidates (`<=3`):** `check_long_utf8`, `check_long_utf16`, `check_utf8_sequences`
- **Overall Pareto frontier:** `step0_probe_union` (67 unk / 73.89s), `step0_probe_slevel500_yaml_parser_update_raw_buffer` (68 unk / 13.06s), `step0_ruleh_throttle` (77 unk / 10.22s), `step0_p0` (82 unk / 6.33s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 82 | 82 | 0 | 0 | 0 | 6.33 | 6.33 | 298.6 | invalid=2 |
| global | `step0_p1` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 14.06 | 14.07 | 316.5 | invalid=2 |
| global | `step0_p2` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 44.12 | 44.13 | 339.4 | invalid=2 |
| global | `step0_p3` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 106.32 | 106.33 | 352.9 | invalid=2 |
| global | `step0_p4` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.02 | 120.02 | 350.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p5` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.03 | 120.04 | 408.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 44.40 | 44.41 | 349.2 | invalid=2 |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 40.86 | 40.88 | 338.6 | invalid=2 |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 69 | 69 | 0 | 0 | 0 | 53.28 | 53.28 | 349.9 | invalid=2 |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.02 | 120.03 | 560.2 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 55.56 | 55.57 | 339.8 | invalid=2 |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.01 | 120.04 | 501.8 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 69 | 69 | 0 | 0 | 0 | 61.65 | 61.69 | 349.7 | invalid=2 |
| ladder | `step0_ladder_relational` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 56.72 | 56.73 | 359.5 | invalid=2 |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.03 | 120.03 | 549.7 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.02 | 120.04 | 666.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_boost` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.02 | 120.02 | 411.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 77 | 77 | 0 | 0 | 0 | 10.22 | 10.22 | 308.9 | invalid=2 |
| ruleh | `step0_ruleh_both` | `timeout` | no | 0 | 68 | 0 | 68 | 0 | 120.02 | 120.03 | 434.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| probe-union | `step0_probe_union` | `ok` | yes | 67 | 67 | 1 | 0 | 0 | 73.89 | 73.90 | 385.6 | invalid=2 |
| probe-union | `step0_probe_union_throttle_base` | `ok` | yes | 67 | 67 | 1 | 0 | 0 | 113.38 | 113.39 | 430.4 | invalid=2 |
| probe | `step0_probe_slevel500_yaml_parser_update_raw_buffer` | `ok` | yes | 68 | 68 | 0 | 0 | 0 | 13.06 | 13.07 | 315.7 | invalid=2 |
| probe | `step0_probe_coupled_split_yaml_parser_update_buffer_yaml_parser_update_raw_buffer` | `ok` | yes | 67 | 67 | 1 | 0 | 0 | 91.54 | 91.54 | 383.2 | invalid=2 |
| probe | *(+13 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.5 `miniz` (`entry=eva_main`, `P_hi=P11`, completed `P0..P11`)

- **Boost candidates (`<=6`):** `tdefl_compress_normal`, `tdefl_record_literal`, `tdefl_compress`, `tdefl_find_match`, `mz_deflate`
- **Throttle candidates (`<=3`):** `mz_compress`, `mz_compress2`
- **Overall Pareto frontier:** `step0_ladder_returns` (1 unk / 1.98s), `step0_p4` (4 unk / 1.56s), `step0_p1` (28 unk / 1.01s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 1826 | 1826 | 0 | 0 | 0 | 35.89 | 70.89 | 251.6 | - |
| global | `step0_p1` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.01 | 2.04 | 167.0 | - |
| global | `step0_p2` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.12 | 2.26 | 170.2 | - |
| global | `step0_p3` | `ok` | yes | 27 | 27 | 1 | 0 | 0 | 2.00 | 3.94 | 179.3 | - |
| global | `step0_p4` | `ok` | yes | 4 | 4 | 24 | 0 | 0 | 1.56 | 3.13 | 190.6 | - |
| global | `step0_p5` | `ok` | yes | 2 | 2 | 13 | 13 | 0 | 2.85 | 5.59 | 193.2 | - |
| global | `step0_p6` | `ok` | no | 2 | 16 | 12 | 0 | 14 | 4.17 | 8.35 | 208.2 | new_non_terminating_functions:mz_deflate |
| global | `step0_p7` | `ok` | no | 2 | 16 | 12 | 0 | 14 | 5.98 | 11.84 | 231.6 | new_non_terminating_functions:mz_deflate |
| global | `step0_p8` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 6.06 | 11.99 | 235.2 | new_non_terminating_functions:mz_deflate |
| global | `step0_p9` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 8.16 | 16.22 | 241.5 | new_non_terminating_functions:mz_deflate |
| global | `step0_p10` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 8.45 | 16.64 | 241.4 | new_non_terminating_functions:mz_deflate |
| global | `step0_p11` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 10.06 | 19.92 | 241.8 | new_non_terminating_functions:mz_deflate |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.80 | 3.64 | 170.9 | - |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 5 | 5 | 23 | 0 | 0 | 1.80 | 3.62 | 169.4 | - |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.89 | 3.64 | 172.1 | - |
| ladder | `step0_ladder_slevel` | `ok` | yes | 19 | 19 | 1 | 8 | 0 | 2.04 | 3.95 | 194.4 | - |
| ladder | `step0_ladder_unroll` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.09 | 2.19 | 170.0 | - |
| ladder | `step0_ladder_history` | `ok` | yes | 1 | 1 | 14 | 13 | 0 | 3.07 | 6.16 | 194.8 | - |
| ladder | `step0_ladder_values` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.24 | 2.50 | 172.7 | - |
| ladder | `step0_ladder_relational` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.73 | 3.48 | 172.3 | - |
| ladder | `step0_ladder_returns` | `ok` | yes | 1 | 1 | 14 | 13 | 0 | 1.98 | 3.85 | 194.4 | - |
| ladder | `step0_ladder_perfn` | `ok` | yes | 19 | 19 | 1 | 8 | 0 | 3.29 | 6.60 | 194.9 | - |
| ruleh | `step0_ruleh_boost` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 2.98 | 4.79 | 195.6 | - |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 1 | 1 | 14 | 13 | 0 | 3.26 | 6.53 | 199.1 | - |
| ruleh | `step0_ruleh_both` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.95 | 3.79 | 194.9 | - |
| probe-union | `step0_probe_union` | `ok` | yes | 19 | 19 | 1 | 8 | 0 | 3.39 | 6.80 | 194.7 | - |
| probe-union | `step0_probe_union_throttle_base` | `ok` | yes | 1 | 1 | 14 | 13 | 0 | 3.57 | 7.01 | 198.8 | - |
| probe | `step0_probe_slevel500_tdefl_compress_normal` | `ok` | yes | 19 | 19 | 1 | 8 | 0 | 2.11 | 4.22 | 194.8 | - |
| probe | `step0_probe_octagon_tdefl_compress_normal` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.08 | 2.17 | 169.9 | - |
| probe | `step0_probe_eq_calls_tdefl_compress_normal` | `ok` | yes | 28 | 28 | 0 | 0 | 0 | 1.08 | 2.09 | 170.0 | - |
| probe | `step0_probe_throttle_slevel0_mz_compress` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 6.25 | 12.37 | 241.6 | new_non_terminating_functions:mz_deflate |
| probe | `step0_probe_throttle_droprel_mz_compress` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 2.13 | 4.29 | 198.9 | new_non_terminating_functions:mz_deflate |
| probe | `step0_probe_throttle_slevel0_mz_compress2` | `ok` | yes | 1 | 1 | 14 | 13 | 0 | 9.23 | 18.23 | 241.3 | - |
| probe | `step0_probe_throttle_droprel_mz_compress2` | `ok` | no | 1 | 15 | 13 | 0 | 14 | 3.70 | 7.34 | 198.2 | new_non_terminating_functions:mz_deflate |
| probe | *(+8 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.6 `semver` (`entry=main`, `P_hi=P2`, stopped after 2 consecutive timeouts at `P5`)

- **Boost candidates (`<=6`):** `compare_prerelease`, `semver_parse_version`, `parse_slice`, `concat_char`, `semver_free`, `compare_helper`
- **Throttle candidates (`<=3`):** `suite_runner`, `test_compare_full`
- **Overall Pareto frontier:** `step0_ladder_unroll` (49 unk / 28.79s), `step0_p1` (50 unk / 11.61s), `step0_p0` (55 unk / 7.32s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 55 | 55 | 0 | 0 | 0 | 7.32 | 14.42 | 173.3 | - |
| global | `step0_p1` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 11.61 | 22.95 | 185.8 | - |
| global | `step0_p2` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 23.20 | 45.86 | 191.7 | - |
| global | `step0_p3` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 33.22 | 65.72 | 199.7 | - |
| global | `step0_p4` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.70 | 120.03 | 178.4 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p5` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.78 | 120.03 | 183.8 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 22.98 | 45.44 | 202.5 | - |
| single-knob | `step0_global_p2_split_return_auto` | `ok` | yes | 49 | 49 | 1 | 0 | 0 | 34.70 | 68.65 | 196.5 | - |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 19.03 | 37.65 | 191.8 | - |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.69 | 120.03 | 179.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `ok` | yes | 49 | 49 | 1 | 0 | 0 | 28.79 | 56.93 | 195.7 | - |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.90 | 120.04 | 184.2 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 18.09 | 35.81 | 191.8 | - |
| ladder | `step0_ladder_relational` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 30.75 | 60.86 | 212.9 | - |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.61 | 120.04 | 177.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.71 | 120.04 | 180.0 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_boost` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 60.64 | 120.04 | 184.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 16.65 | 32.93 | 191.6 | - |
| ruleh | `step0_ruleh_both` | `timeout` | no | 0 | 50 | 0 | 50 | 0 | 63.72 | 120.02 | 181.2 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| probe-union | `step0_probe_union` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 17.11 | 17.20 | 193.6 | - |
| probe | `step0_probe_throttle_droprel_test_compare_full` | `ok` | yes | 50 | 50 | 0 | 0 | 0 | 15.22 | 16.47 | 194.5 | - |
| probe | *(+14 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

### 4.7 `x509-parser` (`entry=main`, `P_hi=P1`, stopped after 2 consecutive timeouts at `P4`)

- **Boost candidates (`<=6`):** `parse_x509_Extension`, `parse_x509_tbsCertificate`, `parse_AttributeTypeAndValue`, `parse_generalizedTime`, `get_length`, `parse_id_len`
- **Throttle candidates (`<=3`):** none
- **Overall Pareto frontier:** `step0_ruleh_boost` (707 unk / 45.46s), `step0_probe_union` (715 unk / 28.39s), `step0_probe_slevel500_parse_x509_extension` (718 unk / 21.12s), `step0_p0` (744 unk / 5.16s)

| Group | Trial ID | Status | Accepted | Raw Unk | Eff. Unk | `dR` | `pDB` | `mI` | CPU (s) | Wall (s) | RSS (MB) | Notes / Audit Reasons |
| :--- | :--- | :---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| global | `step0_p0` | `ok` | yes | 744 | 744 | 0 | 0 | 0 | 5.16 | 5.16 | 197.4 | - |
| global | `step0_p1` | `ok` | yes | 718 | 718 | 0 | 0 | 0 | 23.54 | 23.54 | 242.9 | - |
| global | `step0_p2` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 46.58 | 46.59 | 271.5 | - |
| global | `step0_p3` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.01 | 283.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| global | `step0_p4` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.01 | 234.3 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_octagon` | `ok` | yes | 711 | 711 | 7 | 0 | 0 | 82.39 | 82.39 | 294.7 | - |
| single-knob | `step0_global_p2_split_return_auto` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.02 | 270.8 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| single-knob | `step0_global_p2_value_tier_high` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 60.59 | 60.59 | 271.3 | - |
| ladder | `step0_ladder_slevel` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.01 | 249.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_unroll` | `ok` | yes | 714 | 714 | 4 | 0 | 0 | 64.97 | 64.97 | 286.7 | - |
| ladder | `step0_ladder_history` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.00 | 120.01 | 233.5 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_values` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 55.50 | 55.50 | 271.2 | - |
| ladder | `step0_ladder_relational` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.02 | 235.9 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_returns` | `timeout` | no | 0 | 718 | 0 | 718 | 0 | 120.01 | 120.01 | 225.6 | status=timeout, exit_code=124, missing_analysis_summary, entry_not_reached, statements_reached_drop_gt_20pct:1.0000 |
| ladder | `step0_ladder_perfn` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 43.43 | 43.44 | 269.2 | - |
| ruleh | `step0_ruleh_boost` | `ok` | yes | 707 | 707 | 11 | 0 | 0 | 45.46 | 45.47 | 282.8 | - |
| ruleh | `step0_ruleh_throttle` | `ok` | yes | 718 | 718 | 0 | 0 | 0 | 22.21 | 22.21 | 243.4 | - |
| ruleh | `step0_ruleh_both` | `ok` | yes | 707 | 707 | 11 | 0 | 0 | 59.51 | 59.52 | 283.4 | - |
| probe-union | `step0_probe_union` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 28.39 | 28.40 | 265.2 | - |
| probe | `step0_probe_slevel500_parse_x509_extension` | `ok` | yes | 718 | 718 | 0 | 0 | 0 | 21.12 | 21.13 | 244.6 | - |
| probe | `step0_probe_octagon_parse_x509_extension` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 35.35 | 35.35 | 265.4 | - |
| probe | `step0_probe_octagon_parse_x509_tbscertificate` | `ok` | yes | 715 | 715 | 3 | 0 | 0 | 32.14 | 32.15 | 266.2 | - |
| probe | *(+8 other probes)* | - | - | - | - | - | - | - | - | - | - | Dominated or unchanged vs `P1`; all audited with 0 confounds |

---

## 5. Anti-Collapse & Soundness Integrity Audit

Every trial in every target's `trial_result.jsonl` was re-audited live against its target's `step0_p1` baseline using `eva_optimizer.pareto.audit_trial_transition`, and every `cli_flags` vector was checked for `-eva-remove-redundant-alarms`.

| Target | Total Trials | `ok` | `timeout` | Accepted | Rejected `ok` | Missing `-eva-remove-redundant-alarms` | `P0` Confounds | Audit Mismatches | Max `dR` (Acc.) | Max `pDB` (Acc.) | `mI` (Acc. / Rej. `ok`) | Max Pruned Ratio (Acc.) | Median CPU/Wall | Max RSS (MB) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `hiredis` | 34 | 23 | 11 | 23 | 0 | 0 | 0 | 0 | 1 | 0 | 0 / 0 | 0.8% | 1.00 | 444.4 |
| `libmodbus` | 34 | 25 | 9 | 25 | 0 | 0 | 0 | 0 | 3 | 0 | 0 / 0 | 3.3% | 1.00 | 447.9 |
| `libspng` | 36 | 25 | 11 | 25 | 0 | 0 | 0 | 0 | 22 | 10 | 0 / 0 | 2.6% | 1.00 | 562.0 |
| `libyaml` | 38 | 28 | 10 | 28 | 0 | 0 | 0 | 0 | 1 | 0 | 0 / 0 | 0.0% | 1.00 | 666.5 |
| `miniz` | 43 | 43 | 0 | 33 | 10 | 0 | 0 | 0 | 24 | 13 | 0 / 140 | 1.3% | 0.50 | 293.6 |
| `semver` | 37 | 27 | 10 | 27 | 0 | 0 | 0 | 0 | 1 | 0 | 0 / 0 | 0.4% | 0.51 | 212.9 |
| `x509-parser` | 32 | 24 | 8 | 24 | 0 | 0 | 0 | 0 | 11 | 0 | 0 / 0 | 0.0% | 1.00 | 294.7 |

Audit highlights:
- **Redundant-alarm flag pinning:** `254/254` trials explicitly passed `-eva-remove-redundant-alarms` (`0` missing; `0` `P0` confounds).
- **Accepted-trial anti-collapse check:** Across all `185` accepted trials, total `masked_by_invalid = 0` and maximum `pruned_branch_ratio = 3.3%` (guard ceiling: `20.0%`).
- **Rejected completed (`ok`) trials:** `10` total (`miniz` (10 rejected `ok` trials)). Live re-audit matched stored shard audits with `0` mismatches.
- **`miniz` non-termination guard verification:** Raising precision to `P6..P11` (and 3 throttle probes) caused `mz_deflate` to become newly `NON TERMINATING FUNCTION` with `0` new `Invalid` alarms, masking `14` downstream alarms (`effective_unknown_alarms` penalized to `15–16` and rejected). Throttling `mz_compress2` (`slevel:0` or `RuleH-Throttle` at `P11`) eliminated `mz_deflate`'s non-termination, cleanly restoring acceptance (`1` effective unknown, `14` `dR`, `13` `pDB`, `0` `mI`).
- **CPU-time insulation from host SMT contention:** `miniz` (0.50), `semver` (0.51) showed `< 0.85` median `cpu_time_s / wall_time_s` ratio. Ranking Pareto frontiers on `/usr/bin/time -v` `user + sys` CPU time kept non-timeout comparisons noise-resistant.

---

## 6. Methodology & Reproducible Commands

1. **Step 0 collection (4 CPU-pinned shards over `prototypes/eva-optimizer/corpus/manifest.json`):**

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/eva-optimizer/src"
py -3.14 -m eva_optimizer.collect_step0 --oscs-dir <oscs-checkout> --shard 1/4 --cpuset-cpus 0 --memory 4g --out <step0-dir>
```

2. **Deterministic census aggregation, live anti-collapse re-audit, and Markdown/JSON generation:**

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/eva-optimizer/src"
py -3.14 -m eva_optimizer.census_report --step0-dir "<scratch>/eva-opt-step0" --out-md docs/runs/2026-12-01-per-function-eva-optimizer-step0.md --out-json <step0-dir>/census_report.json
```

3. **Decision Barrier Next Steps (`STOP`):**
   - Do **not** proceed to Wave 1 (`search_bandit.py`, `search_optuna.py`) or Wave 2 (`ablate.py`).
   - If per-function tuning is revisited in the future, restrict scope to deep recursive parsers with `Dive` multi-hop roots where global `P2 + octagon` is expensive (`> 60s`), and fix the `p_hi = 0 -> P5` fallback in `generate_ruleh_configs`.
