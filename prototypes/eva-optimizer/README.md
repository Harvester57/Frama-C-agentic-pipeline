# Per-Function Eva Precision Optimizer Prototype

- **Technical Specification:** [`../../docs/plans/per-function-eva-optimizer-plan.md`](../../docs/plans/per-function-eva-optimizer-plan.md)
- **Swarm Execution Plan:** [`../../docs/plans/per-function-eva-optimizer-swarm-plan.md`](../../docs/plans/per-function-eva-optimizer-swarm-plan.md)
- **Container Toolchain:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`, Frama-C `34.0~beta (Selenium)`)
- **Corpus Manifest:** [`./corpus/manifest.json`](./corpus/manifest.json)

Standalone, offline, non-LLM prototype evaluating automated multi-objective **per-function** precision tuning for Frama-C/Eva (`34.0~beta`). Kept strictly isolated under `prototypes/eva-optimizer/` with zero modifications to production `scripts/`, `skills/`, `schemas/`, or [`../../Dockerfile`](../../Dockerfile).

---

## Directory Layout

```text
prototypes/eva-optimizer/
  README.md                             # This file (Contracts A-D, OSCS setup, repro commands)
  corpus/
    manifest.json                       # Contract D pinned OSCS corpus (7 benchmarks + 2 smoke_only)
  src/eva_optimizer/
    __init__.py                         # Package exports
    space.py                            # Contract A strict add_precision_dep allowlist & CLI serializer
    runner.py                           # Contract B persistent CPU-pinned Docker runner & parsers
    hotspots.py                         # Contract C flamegraph/show-perf folding, Dive parser, selector
    pareto.py                           # Anti-collapse guards, 2D Pareto/hypervolume, RuleH, ladder, gate
    collect_step0.py                    # Step 0 corpus sweep, profiling, RuleH & coupled sensitivity probes
    cli.py                              # Unified CLI dispatcher
  tests/
    test_runner_space.py                # Contract A/B unit + container smoke tests
    test_hotspots_pareto.py             # Contract C, anti-collapse, RuleH, Pareto & gate tests
    test_collect_step0.py               # Contract D manifest, sharding & mocked Step 0 sweep tests
```

---

## Frozen Contracts (A-D)

### Contract A: `eva_config.json` and Frama-C `34.0~beta` CLI Serialization

Implemented by [`./src/eva_optimizer/space.py`](./src/eva_optimizer/space.py):

- **Always pinned:** `-eva-remove-redundant-alarms` is emitted on every invocation to eliminate the `P0` vs. `P1..11` alarm deduplication confound.
- **No `-eva-domains` alongside `-eva-precision`:** Per-function domain changes use `-eva-domains-function d:f`, `d:f+`, or `d:f-` exclusively so `-eva-precision`'s global domains are never suppressed.
- **Disable split-return syntax:** `-eva-split-return-function f:` (empty tail). `f:none` is explicitly rejected.
- **Soundness boundary:** Only non-experimental `add_precision_dep` parameters are allowed. `multidim` is forbidden unless `allow_experimental: true` (never enabled in benchmarks). All correctness and alarm-suppression flags (`-eva-context-depth`, `-eva-context-width`, `-eva-alloc-returns-null`, `-eva-no-alloc-returns-null`, `-eva-use-spec`, `-eva-builtin`, `-eva-initialized-locals`, `-no-warn-signed-overflow`, etc.) and deprecated Frama-C `< 34` flags (`-eva-partition-history*`) are rejected.
- **Coupling invariants:**
  - Setting `boost[f].split_return` to `auto` or `full` floors `slevel >= 20` on `f` and active boost callers.
  - `-eva-equality-through-calls-function` is emitted only when `equality` is active on `f`.
  - `-eva-octagon-through-calls` is emitted only when `octagon` is active globally or on at least one boost function.
  - `-eva-domains-function d:f-` is emitted only for domains `d` active globally or via an ancestor `d:caller+`.

### Contract B: `trial_result.jsonl`

Implemented by [`./src/eva_optimizer/runner.py`](./src/eva_optimizer/runner.py):

- Pre-parse runs **once** per target via `frama-c -no-unicode -save parsed.sav -main <entry_fn> ...` (**never `-rte`**, which degrades `octagon` precision).
- Each trial runs inside a persistent CPU-pinned (`--cpuset-cpus`), network-isolated (`--network=none`), memory-capped (`--memory=4g`) container via `/usr/bin/time -v frama-c -no-unicode -load parsed.sav -eva -eva-remove-redundant-alarms ... -metrics-eva-cover -report-csv ... -eva-report-red-statuses ...`.
- One JSON line per trial (heavy raw `artifacts` stripped by `append_trial_jsonl`), recording `status` (`ok`, `timeout`, `oom`, `parse_error`, `analysis_error`, `degenerated`), `cpu_time_s` (`user + sys`), `wall_time_s`, `peak_rss_mb`, `metrics` (`functions_analyzed`, `statements_reached`, `reached_stmts_by_fn`, `non_terminating_functions`), and `obligations` (`target_unknown_count`, `invalid_count`, `partial_red_count`, `frama_c_share_skipped`, `unknown_keys`, `invalid_keys`, `partial_red_keys`, with `FRAMAC_SHARE` and `harness_files` excluded from target counts and `partial_red_keys` kept distinct from `invalid_keys`).

### Contract C: `hotspot_profile.json`

Implemented by [`./src/eva_optimizer/hotspots.py`](./src/eva_optimizer/hotspots.py):

- Captures `p1_trial_id`, `p_hi_precision`, `p_hi_trial_id`, `ast_defined_functions`, `alarm_counts_by_fn`, `self_time_share_by_fn`, `inclusive_time_share_by_fn`, `dive_status`, `dive_roots`, disjoint `boost_candidates` (`<= 6`) and `throttle_candidates` (`<= 3`, zero `Unknown` alarms, excluding entry function and `dive_roots`), and `concentration` ratios (`top5_alarm_share`, `top20pct_alarm_share`, `zero_alarm_self_time_share`, `top20pct_time_share`, `dive_multihop_root_count`).

### Contract D: `corpus/manifest.json` and Replay Export Format

Pinned in [`./corpus/manifest.json`](./corpus/manifest.json) at OSCS SHA `4a852abb5661b35ea69d328fcdd50ba8764c6990`:

- **7 verified `benchmark` targets** (all parsed cleanly without `-rte` and verified `>= 15` non-`FRAMAC_SHARE`/non-harness target `Unknown` alarms at `P1` in `framac-analysis:latest`, zero alarm-suppression flags):

| Slug | Role | OSCS Make Target | Entry | Parse Flags Rationale | P1 Target Unknowns | P1 Wall (s) |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: |
| `hiredis` | `benchmark` | `hiredis-format.eva` | `eva_main` | `-machdep x86_32`, `-warn-special-float none` (OSCS GNUmakefile) | 113 | 36.5 |
| `miniz` | `benchmark` | `miniz-example1.eva` | `eva_main` | `-machdep x86_64` | 28 | 1.0 |
| `x509-parser` | `benchmark` | `x509-parser.eva` | `main` | `-machdep x86_64`, `-CC`, OSCS strict `-warn-*` checks | 718 | 20.9 |
| `libmodbus` | `benchmark` | `libmodbus-random-client.eva` | `main` | `-machdep gcc_x86_64`, `__fc_libc_fixes.h` | 36 | 25.7 |
| `libspng` | `benchmark` | `libspng-example.eva` | `main` | `-machdep x86_32` | 227 | 15.5 |
| `semver` | `benchmark` | `semver.eva` | `main` | `-machdep x86_32` | 50 | 10.1 |
| `libyaml` | `benchmark` | `test-reader.eva` | `main` | `-machdep x86_64`, `-DHAVE_CONFIG_H`, `-DYAML_DECLARE_STATIC` | 68 | 14.4 |
| `qlz` | `smoke_only` | `qlz-compress.eva` | `eva_main` | `-machdep x86_32` (sub-second smoke fixture only) | 15 | 0.6 |
| `mini-gmp` | `smoke_only` | `mini-gmp.eva` | `testmain` | `-machdep gcc_x86_32`, `-std=c11` (smoke fixture only) | 59 | 6.3 |

- **Excluded OSCS candidates (documented):**
  - `gzip124`: parses cleanly without `-rte`, but already times out at `P1` (`> 120s` per-trial cap).
  - `chrony-ntp-core`: fails parse (`rc=1`) under standard `frama-c` invocation in `framac-analysis:latest` without OSCS's custom `-cpp-command` / `fc_configure.sh`.
  - `monocypher`: OSCS GNUmakefile relies on `-no-warn-signed-overflow` (excluded by the soundness invariant).
- **Replay export artifacts (Wave 2):**
  - `eva_tuned.json`: `{schema_version: 1, target, frama_c_version, entry_fn, ordered_files, config, cli_flags, cold_replay_verdict, ablation_trace}`
  - `eva_tuned.flags`: one flag token per line (LF), consumed without shell word-splitting
  - `replay.sh`: bash script reading `eva_tuned.flags` via `mapfile -t EVA_FLAGS < eva_tuned.flags` and invoking plain `frama-c -no-unicode ... -eva "${EVA_FLAGS[@]}"`

---

## OSCS Checkout Setup (Non-Tracked Scratch Directory)

Extract the pinned OSCS checkout (`4a852abb5661b35ea69d328fcdd50ba8764c6990`) into a non-tracked scratch directory outside the git repository. On Windows, clone with `core.symlinks=false` (zero `.c`/`.h` source files in OSCS are symlinks):

```powershell
# Offline extraction from local framac-eva-audit-trial:382121d image
$scratch = "<path-to-scratch>"
docker run --rm --network=none -v "${scratch}:/out" --entrypoint sh framac-eva-audit-trial:382121d `
  -c "git clone -c core.symlinks=false /home/opam/oscs /out/oscs && git -C /out/oscs rev-parse HEAD"
```

Or clone directly from upstream OSCS and check out the pinned SHA:

```bash
git clone -c core.symlinks=false https://git.frama-c.com/pub/open-source-case-studies.git /path/to/scratch/oscs
git -C /path/to/scratch/oscs checkout 4a852abb5661b35ea69d328fcdd50ba8764c6990
```

---

## Running Step 0 Collection and Tests

### Unit Tests, Linting, Type Checking, and Hygiene

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/eva-optimizer/src"
python -m pytest prototypes/eva-optimizer/tests -n auto
ruff check prototypes/eva-optimizer
ruff format --check prototypes/eva-optimizer
mypy prototypes/eva-optimizer/src prototypes/eva-optimizer/tests
python tools/check_generated_text.py prototypes/eva-optimizer/corpus/manifest.json prototypes/eva-optimizer/src/eva_optimizer/collect_step0.py prototypes/eva-optimizer/tests/test_collect_step0.py prototypes/eva-optimizer/README.md
```

### Step 0 Sharded Collection (CPU-Pinned Persistent Containers)

Run disjoint shards across physical cores (never exceeding `min(4, physical_cores // 2)` concurrent containers):

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/eva-optimizer/src"

# Single target (including smoke_only fixtures such as qlz)
python -m eva_optimizer.collect_step0 `
  --manifest prototypes/eva-optimizer/corpus/manifest.json `
  --oscs-dir "<scratch>/oscs" `
  --target qlz `
  --cpuset-cpus 0 --memory 4g `
  --out "<scratch>/eva-opt-step0"

# Disjoint 3-way benchmark shards (excludes smoke_only automatically)
python -m eva_optimizer.collect_step0 --oscs-dir "<scratch>/oscs" --shard 1/3 --cpuset-cpus 0 --memory 4g --out "<scratch>/eva-opt-step0"
python -m eva_optimizer.collect_step0 --oscs-dir "<scratch>/oscs" --shard 2/3 --cpuset-cpus 2 --memory 4g --out "<scratch>/eva-opt-step0"
python -m eva_optimizer.collect_step0 --oscs-dir "<scratch>/oscs" --shard 3/3 --cpuset-cpus 4 --memory 4g --out "<scratch>/eva-opt-step0"
```

Each target writes three outputs under `<out>/<slug>/`:
- `trial_result.jsonl` (Contract B records for `P0..11`, single-global-knob, ladder, Stage 1 profiling, `RuleH`, sensitivity probes, and `Probe-Union`)
- `hotspot_profile.json` (Contract C profile with `Dive` roots, boost/throttle candidates, and concentration metrics)
- `step0_summary.json` (audit outcomes, winning probes, and global vs. overall Pareto frontier IDs)
