# Eva Sharding

Eva is single-threaded. When a module's `eva_main` harness dispatches across many API cases, a single Eva process analyses every case sequentially, so module wall time is the sum of all cases and slow modules can time out or exceed the tuning ladder's ceiling. Eva sharding splits a module's harness into *k* independent Eva jobs — each covering a disjoint subset of dispatch cases — runs them in parallel under the resource broker, and merges their results soundly into the standard module report.

- **Planner and merger:** [`../../scripts/eva_shards.py`](../../scripts/eva_shards.py)
- **Make integration and CLI overrides:** [`../../scripts/pipeline_make.py`](../../scripts/pipeline_make.py), [`../../templates/pipeline.mk`](../../templates/pipeline.mk)
- **Per-case harness guards:** [`../../scripts/generate_harness.py`](../../scripts/generate_harness.py)
- **Shard memory leasing:** [`../../scripts/resources.py`](../../scripts/resources.py), [`../../scripts/resources_sizing.py`](../../scripts/resources_sizing.py) (see also [`./resources-and-caching.md`](./resources-and-caching.md))

---

## 1. When Sharding Activates and How to Control It

By default, sharding activates automatically during `pipeline_make.py gen` when a module's last unsharded Eva run either:

- timed out (`status == "analysis_timeout"` or completed via `timeout_fallback`), or
- was too slow for the tuning ladder to run (`eva_options.tuning_skip_reason`).

Modules that are fast enough to tune stay unsharded, because the tuning ladder does not yet run per shard and sharding them would trade tuning precision for wall time.

### Manual overrides

Control sharding per module with `pipeline_make.py params set`:

```bash
# Force a specific shard count (2..16, capped at the harness case count)
python3 scripts/pipeline_make.py params set --module <mod> --eva-shards 4

# Disable sharding and force a single unsharded Eva run
python3 scripts/pipeline_make.py params set --module <mod> --eva-shards 1

# Return to automatic sharding
python3 scripts/pipeline_make.py params set --module <mod> --eva-shards 0
```

### Prerequisites

A module can be sharded only if its harness:

1. has at least 2 dispatch cases recorded in its sidecar (`dispatch_cases`), and
2. contains the per-case preprocessor guards (`defined(FRAMAC_EVA_SHARD_CASE_0)`). Harnesses generated before sharding existed have no guards and must be regenerated before they can be sharded.

---

## 2. How Dispatch-Case Shards Work

A shard runs the same Eva analysis (sources, flags, options, slevel, checks, and the prefix of `eva_main` before the `switch`) with only its assigned dispatch cases compiled into the `switch`.

Cases must be excluded at **preprocessing time**, not via a runtime skip mask like the fuzz build's `FRAMAC_FUZZ_SKIP_CASES`. Because `harness_selector` is an unknown input value to Eva, a runtime guard evaluates to `{0, 1}` and Eva still explores both branches and enters every case.

Instead, [`../../scripts/generate_harness.py`](../../scripts/generate_harness.py) wraps each `case k:` in an inclusion guard:

```c
#if !defined(FRAMAC_EVA_SHARD) || defined(FRAMAC_EVA_SHARD_CASE_0)
case 0:
    /* ... */
    break;
#endif
```

- **Unsharded Eva and fuzz builds** omit `-DFRAMAC_EVA_SHARD`, so every case is included.
- **Shard builds** pass `-DFRAMAC_EVA_SHARD` together with `-DFRAMAC_EVA_SHARD_CASE_<k>` for each case assigned to that shard. All other selector values fall through to `default: break;` and call nothing.
- **Stable source locations:** Preprocessor exclusion preserves line numbers, so obligations keep their `(file, line)` keys (`eva_tuning.obligation_key`) across shards. (Frama-C's kernel may number same-named local variables in harness code differently when fewer cases are present, such as `fuzz_off_0`, but each case occupies distinct lines in exactly one shard and harness code has no ledger units.)

---

## 3. Planning and Cost Estimation

When `pipeline_make.py gen` decides to shard a module, [`../../scripts/eva_shards.py`](../../scripts/eva_shards.py) computes a deterministic plan and writes it to `workspace/reports/eva-shards/<mod>/plan.json`.

The plan is kept across runs and recomputed only when the module's `settings_digest`, dispatch case count, or forced `eva_shards` parameter changes. In keeping with the pipeline's hardware-independence rule ([`./resources-and-caching.md`](./resources-and-caching.md)), the shard count *k* never depends on host CPU or memory size: a smaller machine runs the same shards in fewer concurrent waves.

### Per-case cost model

Case costs are derived from the slow single run's `flamegraph.txt`:

- The inclusive time of each depth-1 callee of `eva_main` is split across the dispatch cases that call it in proportion to their static call multiplicity.
- `eva_main`'s own self-time and any calls outside the `switch` are distributed evenly across all cases.
- When no usable flamegraph profile exists, every case is assigned equal cost.

### Packing and choosing *k*

1. **Packing:** Cases are packed into *k* shards using longest-processing-time-first (LPT), with ties broken by case index so identical profiles always produce identical shards.
2. **Choosing *k*:** Without a forced count, `choose_shard_count` picks the smallest *k* whose slowest shard is predicted to finish under the planning limit (`eva_timeout / TUNING_SKIP_MARGIN`, or 5,760 s when `eva_timeout` is unset). It increases *k* further only while each additional shard reduces the predicted makespan by at least 10% (`SHARD_GAIN = 0.10`), stopping at `MAX_SHARDS` (16) or one shard per case.

### Handling timed-out (censored) basis runs

When the single run used to plan shards timed out (`basis.censored: true`), both its wall time and its flamegraph are truncated, so every predicted shard duration is a **lower bound**:

- **Flooring observed time:** The run's total time is floored to what it is recorded to have taken (`timeout_s` and `elapsed_s` in the timed-out run's `cost_profile`, or `elapsed_s` on a timed-out report when no fallback tier completed). It is *not* floored to the module's current `eva_timeout` at `gen` time, so raising `eva_timeout` produces a fresh plan against the higher limit rather than inflating the prediction. (Only legacy fallback reports that lack `cost_profile` timing fall back to the module limit.)
- **Imputing unreached cases:** When the flamegraph comes from a timed-out run rather than a completed fallback tier, any case with zero samples across its own direct callees was never reached before the timeout. Rather than treating its cost as ~0 (which would pack all unreached cases into one shard), each unreached case is assigned the mean sampled case cost (`basis.imputed_case_s`), added on top of observed time so reached cases keep their predicted durations. These cases are listed in `basis.imputed_cases` and named in the `gen` warning. Zero-cost cases in a completed run are real and are never imputed.

### Responding to over-limit planning warnings

If the slowest shard is still predicted at or above the planning limit even at `MAX_SHARDS` (or when a single case alone exceeds the limit), `plan.json` records `basis.predicted_over_limit: true` and `pipeline_make.py gen` emits a warning naming the slowest shard and its cases. Because any failed shard fails the merged module report, resolve an over-limit warning before running `eva-<mod>` by:

1. **Making the expensive case cheaper** (simplifying the harness case or splitting it into smaller cases),
2. **Raising the module timeout** so a new plan is computed under the higher limit:
   ```bash
   python3 scripts/pipeline_make.py params set --module <mod> --eva-timeout <s>
   ```
3. **Collecting an uncensored profile** by running unsharded once with a longer timeout, then re-enabling automatic sharding:
   ```bash
   python3 scripts/pipeline_make.py params set --module <mod> --eva-shards 1 --eva-timeout <s>
   ```

---

## 4. Execution, Make Targets, and Artifacts

For a sharded module `<mod>` with *k* shards (`0` through `k - 1`), [`../../templates/pipeline.mk`](../../templates/pipeline.mk) wires the following targets:

| Target | Role |
| :--- | :--- |
| `evashard-<mod>--<i>` | Runs `run_eva_slice.py` for shard *i* under `--class eva --key <mod>:shard<i>`, writing `workspace/reports/eva-shards/<mod>/shard<i>.json`. |
| `eva-<mod>` / `evabase-<mod>` / `evatune-<mod>` | Depends on all `evashard-<mod>--<i>` targets and runs `eva_shards.py merge` to produce the module's merged report. |

### Artifacts produced

| Path | Contents |
| :--- | :--- |
| `workspace/reports/eva-shards/<mod>/plan.json` | Active shard plan: case assignments, `settings_digest`, basis metadata, and predicted shard times. |
| `workspace/reports/eva-shards/<mod>/shard<i>.json` | Individual Eva report for shard *i*. |
| `workspace/reports/eva/<mod>.json` | Merged module report (identical top-level contract to an unsharded report, plus an `eva_shards` metadata block). |
| `workspace/eva/<mod>/alarms.csv` | Merged obligation rows (one winning shard per obligation key). |
| `workspace/eva/<mod>/flamegraph.txt` | Concatenation of all shards' flamegraphs, so future re-planning sees the whole module's work. |
| `workspace/eva/<mod>/flows.json` | Union of per-function read/write flow sets across shards (spilled externally when large). |

### Timeouts and failures

- **Timeout fallback per shard:** If a shard hits its timeout and the module's settings allow fallback tiers, `run_eva_slice.py` retries the cheaper tiers. When a fallback tier succeeds, the shard is merged at that reduced precision and its index is recorded in `timeout_fallback_shards`.
- **Failed shard:** If any shard fails without a completed fallback tier (or fails for any other reason), `eva_shards.py merge` marks the module report as failed (`status != "ok"`), naming the failing shard in `reason` and `error_summary`. Partial shard results are never published as a valid module report.

---

## 5. Sound Status Merging and Identity Checks

`eva_shards.py merge` combines the per-shard obligation CSVs into a single sound verdict per obligation key.

### Reachability (*not here*)

A shard has no say on an obligation — treated as **not here** — when the obligation's function is absent from that shard's `[metrics:eva:reached-stmts]` set **and** every row the shard emitted for that obligation has status `Never tried`.

This distinction is critical: an unreached function's `Never tried` rows must neither downgrade another shard's `Valid` to `Unknown` nor be mistaken for a proof on their own.

### Merge precedence

Among all shards where an obligation is **not** *not here*, the merged CSV keeps the rows from the shard with the worst status in this order:

| Shard statuses (excluding *not here*) | Merged status |
| :--- | :--- |
| Any `Invalid` | `Invalid` (red) |
| No `Invalid`, any other non-standard status | That status |
| Any `Unknown` (or `Never tried` in a reached function) | `Unknown` |
| Any `Assumed` (and no `Invalid`/`Unknown`) | `Assumed` |
| All `Valid`, or mix of `Valid` and `Dead` | `Valid` |
| All `Dead` | `Dead` |
| *Not here* in every shard | First shard's `Never tried` rows (reported as `Unknown`, matching an unsharded run) |

### Why this merge is sound

Every concrete execution of `eva_main` reads a single `harness_selector` value and therefore executes at most one dispatch case — belonging to at most one shard *i*. Every shard shares the exact same prefix before the `switch`, and selector values outside shard *i* go to `default: break;` and call nothing.

Because each shard is a sound Eva analysis of its own executions, any concrete execution that violates an obligation has a *first* violated property along its trace, which shard *i* must reach and report as not `Valid` (Eva manual, Sections 5.7 and 8.1.2). Since shard *i* reaches that statement, the obligation is not *not here* in shard *i*, so the merge cannot report it `Valid`. By induction on execution length, no merged-`Valid` obligation can be violated by any execution of the full harness.

### Identity checks

Before merging, `eva_shards.py merge` verifies that all shards belong to the same analysis and form an exact partition of the harness's dispatch cases (every case covered once, no overlaps or gaps):

- Shards must agree on `main_fn`, source list, assumption options, `harness_digest`, and `reduced_checks`. (Shards from an older harness and a repaired harness, or stamped beside unstamped shards, are refused.)
- **Recursion fallback exemption:** One reduced check is exempt from exact equality: `-eva-warn-key assigns:missing=warning (recursive calls use kernel-inferred assigns)` (`eva_shards.RECURSION_REDUCED_CHECK`). `run_eva_slice.py` adds this downgrade only when a run aborts on `assigns:missing` and retries, so only shards reaching that recursion carry it. Because a shard that finished without it never triggered `assigns:missing`, every shard is sound under the downgrade. The merged report unions `reduced_checks`, records the retried shard indices in `auto_recursion_fallback_shards`, and sums their lost first-attempt time in `auto_recursion_fallback_first_attempt_s`.
- Because each shard's `-D` flags change the preprocessed harness, `input_digest` differs per shard by construction; the merged report records a digest of the shards' digests.

### Auxiliary outputs

- **`flows`**, **`nonterm`**, **`repair_hints`**, and **`undeclared_functions`** are unioned across shards.
- **`flamegraph.txt`** is concatenated across shards so a subsequent re-plan observes the full module.
- **Coverage ledger:** [`../../scripts/ledger.py`](../../scripts/ledger.py) reads only the merged report and requires no shard-specific handling.

---

## 6. Memory Leasing and Concurrency

Each shard runs as an `eva` job under its own resource-history key (`<mod>:shard<i>`), stamped by [`../../scripts/resources.py`](../../scripts/resources.py) and [`../../scripts/resources_sizing.py`](../../scripts/resources_sizing.py) with both `harness_digest` and `shard_plan_digest`.

### Three-tier memory estimation

Before granting a container sub-lease for `<mod>:shard<i>`, `history_estimate` resolves the shard's memory footprint in order:

1. **Own history:** Past measurements for `<mod>:shard<i>` under the current `shard_plan_digest`.
2. **Peer shards:** Completed or OOM-killed peer shards of the same `shard_plan_digest` whose predicted time share is within 2x of this shard's share (preventing skewed outlier shards from cross-contaminating estimates).
3. **Scaled unsharded fallback:** The module's unsharded `eva` estimate scaled by `max(EVA_SHARD_MEM_FLOOR_SHARE, share)` (with a `0.6` floor to cover the fixed whole-program parse, AST, and domain overhead without inheriting the full unsharded peak).

While shards run, waiting container sub-leases refresh history as peers finish and release their leases, and `plan_grant` also gates additional concurrent sub-leases against live cgroup working-set memory (`memory.current - inactive_file`).

### Concurrency warnings and trade-offs

At `pipeline_make.py gen`, `eva_shards.memory_concurrency_note` simulates FIFO admission of the planned shards against the `phase-static` pool and warns if memory limits will force shards into sequential waves (without altering *k*).

Keep two performance trade-offs in mind when evaluating shard counts:

- **Shared callees vs. state joining:** Shards re-analyse shared callees independently instead of reusing Eva's memexec/callstack cache across cases, which can raise total CPU time. Conversely, fewer cases per shard mean fewer abstract states joined together, which can reduce both peak memory and total Eva time — and occasionally improve precision by turning unsharded `Unknown`s into `Valid`.
- **Per-shard post-Eva overhead:** Post-Eva steps (`collect_flows`, metrics, SARIF generation) run once per shard.

---

## 7. Current Limitations

- **No per-shard tuning ladder yet:** Sharded modules run only the base Eva configuration (`tuning.mode: "skipped"`). Running the tuning ladder per shard and storing per-shard tuning decisions in `params.json` is not yet implemented.
- **Single-case bottleneck:** Sharding partitions only at the dispatch-case boundary. If a single dispatch case alone exceeds the planning limit, adding more shards cannot reduce makespan below that case's runtime; the case itself must be simplified or split in the harness.
