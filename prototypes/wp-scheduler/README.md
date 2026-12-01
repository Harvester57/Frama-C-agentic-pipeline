# Adaptive WP Prover Scheduler Prototype

- **Technical Plan:** [`../../docs/plans/adaptive-wp-prover-scheduler-plan.md`](../../docs/plans/adaptive-wp-prover-scheduler-plan.md)
- **Swarm Execution Plan:** [`../../docs/plans/adaptive-wp-prover-scheduler-swarm-plan.md`](../../docs/plans/adaptive-wp-prover-scheduler-swarm-plan.md)
- **Corpus Manifest:** [`./corpus/manifest.json`](./corpus/manifest.json)
- **Step 0 Collector:** [`./src/wp_scheduler/collect.py`](./src/wp_scheduler/collect.py)
- **Collector Unit Tests:** [`./tests/test_collect.py`](./tests/test_collect.py)
- **Pinned Toolchain:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`, Frama-C `34.0~beta`, Why3 `1.8.2`, `Alt-Ergo:2.4.3`, `Z3:4.13.3`, `CVC5:1.1.2`)

This isolated prototype evaluates whether Frama-C WP benefits from staged multi-prover scheduling (`OSS`, `Rule3`, and optionally a shallow learned decision tree) over stock single-prover (`Alt-Ergo`) and stock parallel portfolio (`Alt-Ergo,Z3,CVC5`) modes. It does not modify production pipeline code under [`../../scripts/`](../../scripts/), [`../../skills/`](../../skills/), [`../../schemas/`](../../schemas/), or [`../../Dockerfile`](../../Dockerfile).

---

## Frozen Contracts (A-D)

### Contract A: `wp_sched_probe.ml` Environment-Variable Interface

Invoked inside `framac-analysis:latest` (`--network=none`) as:

```bash
frama-c -load-module <path>/wp_sched_probe.cmxs \
  -wp -wp-cache none -wp-prover none -wp-memlimit 1000 \
  <target_flags_and_files...>
```

| Environment Variable | Values / Format | Purpose |
| :--- | :--- | :--- |
| `WP_SCHED_MODE` | `collect` \| `run` \| `features` | `collect`: extract AST features and run each listed prover sequentially (`procs = 1`); `run`: execute `WP_SCHED_POLICY` live; `features`: dump AST features only (`"results": {}`) |
| `WP_SCHED_OUT` | Absolute path inside container | Output JSONL path (1 JSON object per non-Qed goal, flushed line-by-line) |
| `WP_SCHED_PROVERS` | Comma-separated Why3 WP idents (default `Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2`) | Prover set for `collect` (resolved via `Why3Env.provers ()`) |
| `WP_SCHED_TIMEOUT` | Positive float seconds (default `10.0`) | Per-prover timeout in `collect`, or total per-goal budget cap `T` in `run` |
| `WP_SCHED_PROCS` | Positive integer (default `1`) | `Task.server ~procs:N` concurrency (`1` for `collect`; `1` or `4` for `run`) |
| `WP_SCHED_POLICY` | Absolute path to `policy.json` inside container | Required when `WP_SCHED_MODE=run` |
| `WP_SCHED_PROJECT` | Project slug string (metadata only, excluded from ML features) | Stored in `project` field for LOPO grouping |

### Contract B: `goal_telemetry.jsonl` Schema

One UTF-8 LF JSON object per non-Qed verification condition:

```json
{
  "schema_version": 1,
  "project": "libmnl",
  "unit": "attr.c",
  "goal_id": "typed_mnl_attr_next_ensures",
  "goal_kind": "ensures",
  "qed_time_s": 0.0021,
  "feature_extract_ms": 0.18,
  "features": {
    "hyp_steps": 14,
    "ast_nodes": 182,
    "max_depth": 9,
    "branch_steps": 2,
    "let_eq_count": 11,
    "forall_count": 1,
    "exists_count": 0,
    "max_quant_depth": 1,
    "quant_in_goal": 0,
    "lin_arith_ops": 18,
    "nonlin_arith_ops": 0,
    "float_ops": 0,
    "bitvec_ops": 3,
    "mem_ops": 12,
    "array_ops": 6,
    "havoc_count": 1,
    "has_bitvec": 1,
    "has_float": 0,
    "has_nonlinear": 0,
    "goal_kind_id": 7,
    "qed_time_ms": 2.1
  },
  "results": {
    "Alt-Ergo:2.4.3": {"verdict": "Valid", "wall_s": 0.031, "prover_time_s": 0.019, "steps": 131},
    "Z3:4.13.3": {"verdict": "Valid", "wall_s": 0.025, "prover_time_s": 0.013, "steps": 42636},
    "CVC5:1.1.2": {"verdict": "Unknown", "wall_s": 0.472, "prover_time_s": 0.0, "steps": 0}
  }
}
```

Pinned Contract B invariants:
- **Exact 21 numeric feature keys** (`int` or `float`, never `bool`, string, path, function name, line number, or hash): `hyp_steps`, `ast_nodes`, `max_depth`, `branch_steps`, `let_eq_count`, `forall_count`, `exists_count`, `max_quant_depth`, `quant_in_goal`, `lin_arith_ops`, `nonlin_arith_ops`, `float_ops`, `bitvec_ops`, `mem_ops`, `array_ops`, `havoc_count`, `has_bitvec`, `has_float`, `has_nonlinear`, `goal_kind_id`, `qed_time_ms`.
- **Pinned `goal_kind` -> `goal_kind_id` mapping:** `other`: `0`, `rte_overflow`: `1`, `rte_mem_access`: `2`, `rte_shift`: `3`, `loop_inv_est`: `4`, `loop_inv_pres`: `5`, `loop_variant`: `6`, `ensures`: `7`, `assigns`: `8`, `assert`: `9`, `call_requires`: `10`, `lemma`: `11`.
- **Pinned verdict enum:** `Valid`, `Invalid`, `Unknown`, `Timeout`, `Stepout`, `Failed`, `NoResult`.
- `wall_s` is measured in OCaml via `Unix.gettimeofday ()` around each single-prover task so `Unknown` latency and `Why3.Driver.prepare_task` overhead are captured.

### Contract C: `policy.json` Schema

Unified frozen policy representation shared by `OSS` (single leaf), `Rule3` (depth-2/3 AST theory tree), and `Model B` (depth-bounded learned tree):

```json
{
  "schema_version": 1,
  "policy_name": "rule3_v1",
  "budget_s": 10.0,
  "rollover_early_unknown": true,
  "schedules": {
    "s_ae_first": [["Alt-Ergo:2.4.3", 0.3], ["Z3:4.13.3", 2.5], ["CVC5:1.1.2", 3.5], ["Alt-Ergo:2.4.3", 3.7]],
    "s_z3_first": [["Z3:4.13.3", 3.0], ["CVC5:1.1.2", 4.0], ["Alt-Ergo:2.4.3", 3.0]]
  },
  "tree": {
    "feature": "has_bitvec",
    "threshold": 0.5,
    "le": {"schedule": "s_ae_first"},
    "gt": {"schedule": "s_z3_first"}
  }
}
```

Pinned Contract C semantics:
- Internal node evaluates `features[feature] <= threshold` -> `le`, else `gt`; leaf node selects `schedules[schedule]`.
- Early-`Unknown` rollover rule (identical in `wp_sched_probe.ml` and `schedules.py`): initialize `remaining = budget_s`, `carry = 0.0`. For each step `(prover, t_i)`: stop if `remaining <= 0.0`; set `eff_t = min(t_i + carry, remaining)` when `rollover_early_unknown` is `true` (else `min(t_i, remaining)`). Run `prover` with timeout `eff_t` and observe elapsed wall time `elapsed`. If verdict is `Valid`, stop (proved). Update `remaining = max(0.0, remaining - elapsed)`. If `rollover_early_unknown` is `true` and verdict is neither `Valid` nor `Timeout` and `elapsed < eff_t`, set `carry = eff_t - elapsed`, else `carry = 0.0`.

### Contract D: `corpus/manifest.json` Schema

```json
{
  "schema_version": 1,
  "projects": [
    {
      "project": "<slug>",
      "category": "proved_suite | real_c_slice | smoke_only",
      "host_dir": "<absolute or repo-relative host path>",
      "container_mount": "/corpus/<slug>",
      "wp_flags": ["-wp", "-wp-rte", "-wp-split"],
      "expected_non_qed_vcs": 250,
      "units": [
        {
          "unit_id": "<unique_unit_id>",
          "files": ["relative/path/to/unit.c"],
          "cppflags": ["-I/corpus/<slug>/include"],
          "wp_fct": []
        }
      ]
    }
  ]
}
```

---

## Pinned Step 0 Corpus Summary

[`./corpus/manifest.json`](./corpus/manifest.json) pins **8 distinct C/ACSL projects** (3 `proved_suite` + 5 `real_c_slice`, excluding `upstream-smoke` which is strictly `smoke_only`) verified inside `framac-analysis:latest` against `wp_sched_probe.cmxs` (`WP_SCHED_MODE=features`, true post-Qed non-trivial goals after `Wpo.compute`):

| Project | Category | Units | Verified Post-Qed Non-Qed VCs | Theories & Workload Profile |
| :--- | :--- | :---: | :---: | :--- |
| `frama-c-wp-tests` | `proved_suite` | 22 | 242 | Bitvectors, IEEE floats/reals, nonlinear/div_mod, pointers/assigns, inductive/gallery proofs |
| `acsl-by-example` | `proved_suite` | 11 | 272 | Quantified array/loop/heap/sorting invariants and lemmas (v33.0.1) |
| `verker` | `proved_suite` | 10 | 178 | Linux kernel C string/memory/bitop/nonlinear (`int_sqrt`, `_parse_integer`) proofs |
| `x509-parser` | `real_c_slice` | 4 | 264 | ANSSI X.509 ASN.1 DER bit/length/string/signature parser with ACSL contracts + RTEs |
| `libmnl` | `real_c_slice` | 4 | 180 | Netlink library slices with real ACSL contracts and residual intermediate VCs |
| `qcbor` | `real_c_slice` | 2 | 230 | IEEE-754 half/single/double bit conversions (`ieee754.c`) + `UsefulBuf.c` bounds/RTEs |
| `minmea` | `real_c_slice` | 2 | 172 | NMEA GPS sentence/time parsing with strong CVC5/Z3/Alt-Ergo complementarity + RTEs |
| `picohttpparser` | `real_c_slice` | 1 | 165 | HTTP/1.x parser loops, hex decoding, pointer bounds + realistic unprovable RTEs |
| **Non-smoke total** | **8 projects** | **56** | **1,703** | Balanced across proved suites (`692`) and real C slices (`1,011`) |
| `upstream-smoke` | `smoke_only` | 3 | 56 | [`../../docs/upstream/sources/`](../../docs/upstream/sources/README.md) (`bsearch.c`, `euclid.c`, `find.i`), skipped by default |

### Reproducing Cached Upstream Corpus Checkouts

Three upstream ACSL repositories are pinned outside git in `C:/Users/Florian/.cache/wp-scheduler-corpus/`:

```powershell
$cacheDir = "$HOME\.cache\wp-scheduler-corpus"
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

function Clone-Pinned($name, $url, $sha) {
    $dst = Join-Path $cacheDir $name
    if (-not (Test-Path $dst)) {
        git init $dst
        git -C $dst remote add origin $url
        git -C $dst fetch --depth 1 origin $sha
        git -C $dst checkout FETCH_HEAD
    }
}

Clone-Pinned "acsl-by-example" "https://github.com/fraunhoferfokus/acsl-by-example.git" "3e8cd9adf79955d9b722185f9beb4518c66d57f2"
Clone-Pinned "verker"          "https://github.com/evdenis/verker.git"                  "8d2757738390fd5ab66b6d39335cc71466bb9d16"
Clone-Pinned "x509-parser"     "https://github.com/ANSSI-FR/x509-parser.git"            "6f3bae3c52989180df6af46da1acb0329315b82a"
```

---

## Reproducible Commands

### 1. Run Unit Tests & Hygiene Checks (PowerShell)

```powershell
$env:PYTHONIOENCODING="utf-8"
python -m pytest prototypes/wp-scheduler/tests/test_collect.py -n auto
python -m ruff check prototypes/wp-scheduler/src/wp_scheduler/collect.py prototypes/wp-scheduler/tests/test_collect.py
python -m ruff format --check prototypes/wp-scheduler/src/wp_scheduler/collect.py prototypes/wp-scheduler/tests/test_collect.py
python -m mypy prototypes/wp-scheduler/src/wp_scheduler/collect.py prototypes/wp-scheduler/tests/test_collect.py
python tools/check_generated_text.py prototypes/wp-scheduler/src/wp_scheduler/collect.py prototypes/wp-scheduler/tests/test_collect.py prototypes/wp-scheduler/README.md
```

### 2. Dry-Run Manifest & Shard Inspection

```powershell
$env:PYTHONIOENCODING="utf-8"
python prototypes/wp-scheduler/src/wp_scheduler/collect.py `
  --manifest prototypes/wp-scheduler/corpus/manifest.json `
  --out C:/tmp/wp-sched-dryrun `
  --shard 1/4 `
  --dry-run
```

### 3. Sharded CPU-Pinned Step 0 Collection (Wave 0B)

Pin each `WP_SCHED_PROCS=1` container to a disjoint physical CPU core (`--cpuset-cpus`) and write outside git:

```powershell
$env:PYTHONIOENCODING="utf-8"
# Shard 1/4 (core 0)
python prototypes/wp-scheduler/src/wp_scheduler/collect.py `
  --manifest prototypes/wp-scheduler/corpus/manifest.json `
  --cmxs prototypes/wp-scheduler/ocaml/wp_sched_probe.cmxs `
  --out C:/tmp/wp-sched-step0 `
  --shard 1/4 --cpuset-cpus 0 --timeout 10.0 `
  --provers "Alt-Ergo:2.4.3,Z3:4.13.3,CVC5:1.1.2" --memlimit 1000

# Shards 2/4 (core 2), 3/4 (core 4), 4/4 (core 6) run concurrently on disjoint cores
```

### 4. Smoke-Only Verification Run

```powershell
$env:PYTHONIOENCODING="utf-8"
python prototypes/wp-scheduler/src/wp_scheduler/collect.py `
  --manifest prototypes/wp-scheduler/corpus/manifest.json `
  --cmxs prototypes/wp-scheduler/ocaml/wp_sched_probe.cmxs `
  --out C:/tmp/wp-sched-smoke `
  --project upstream-smoke --timeout 5.0
```
