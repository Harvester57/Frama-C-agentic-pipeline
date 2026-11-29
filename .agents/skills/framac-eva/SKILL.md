---
name: framac-eva
description: >-
  Phase 2 of the Frama-C verification pipeline. Runs whole-slice Abstract
  Interpretation (Frama-C Eva + RTE) from each module's eva_main() harness
  inside the hardened analysis container. Automatically discharges
  most RTE obligations via value/octagon/symbolic-location domains,
  separates Invalid (red), Unknown (orange), dead, and assumed statuses, emits
  per-slice SARIF, and records results in the coverage ledger, including the
  queue of surviving Unknown functions for Phase 3 (/framac-wp).
argument-hint: "<target-dir> --run-dir <dir> [--module <name>] [--slevel <N> (params set --eva-slevel)]"
---

# /framac-eva

Module-level Abstract Interpretation stage that discharges RTE proof obligations with **zero loop invariants** required from the user or LLM.

## Step 1 — Select Module Slices

Read `workspace/reports/callgraph_dag.json` and `workspace/harnesses/`. If Phase 0 has not run yet, execute `/framac-slice <target-dir>` first.

Two module concepts meet here:
- **Link units** (`module_kind: "link_unit"`, e.g. `libqcbor_a`): the DAG's modules and the ledger's `module` key.
- **Harness modules**: one `workspace/harnesses/harness_<mod>.c` and sidecar `harness_<mod>.json` each (a whole unit, path module, or split cluster, scoped by `scope_files` else `sources`; `unit` names its link unit).

Make targets (`eva-<mod>`), Eva reports (`workspace/reports/eva/<mod>.json`), and `--module` below use harness module names. Ingest maps reports to link units via `ModuleMap.unit_of`; never compare the two names directly.

---

## Step 2 — Run Eva on Every Module with Make (no subagents)

Eva is single-threaded and deterministic, so Make runs modules in parallel, admitting each by learned peak memory (`docs/guides/resources-and-caching.md`).

1. If `/framac-fuzz` has not generated the Makefile yet: `python3 /opt/framac-pipeline/scripts/pipeline_make.py gen`.
2. Run every module in the foreground after Phase 1 finishes (so standalone `eva` gets a writable `rw` `/framac-cache` mount): `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eva`. Status-`ok` results are cached by content. Use this exact full-path command so the shared cross-run cache is populated (`docs/guides/resources-and-caching.md`, Section 5).
3. Tune modules with surviving Unknowns before ingesting: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eva-tune` (Step 2a). Skip under `--profile quick`.

For a single module in guidance mode, check the Phase 0 reach gate first, then run `run_eva_slice.py`:

```text
python3 /opt/framac-pipeline/scripts/phase0_gates.py check --module <mod> --need reach
python3 /opt/framac-pipeline/scripts/run_eva_slice.py --module <mod> --sources <sidecar sources> workspace/harnesses/harness_<mod>.c --main eva_main --out-dir workspace/eva/<mod> --slevel <slevel_or_100> --no-warn-unsigned-downcast --cppflags='<sidecar cppflags> -I/opt/framac-pipeline/templates/acsl' --out-json workspace/reports/eva/<mod>.json
```

- `phase0_gates.py check` and `run_eva_slice.py --module <mod>` refuse modules with a failed or stale reach gate (`status: "gate_failed"`, exit 1) whenever `workspace/reports/phase0_gates.json` exists. Repair the harness and re-run `harness_reach.py check` (`/framac-slice` Step 4b).
- Frama-C errors produce `status: "analysis_error"` (exit 1), never zero alarms.
- Every report records `harness_digest`. After a harness repair, re-run `eva-<mod>` (part of `module-<mod>`) so `wp_scheduler.py refresh --module <mod>` sees the updated digest.
- **Timeouts & fallback:** exceeding `--timeout` (`params set --eva-timeout` or the broker's fixed Eva limit) yields `status: "analysis_timeout"`. When the limit is `>= 120s` and default precision/domains are active, `run_eva_slice.py` retries once with cheaper settings (reporting `ok` with `timeout_fallback` if it finishes, or keeping the timed-out run's report, `timeout_fallback_tried`, and `eva.timed_out.log` if all retries fail). Tuning rungs and loop trials never retry (`--no-timeout-fallback`).
- When `--flamegraph` was enabled for the run, a timed-out report carries `cost_profile` (top 5 `self` and `inclusive` functions from `flamegraph.txt`) to guide tuning or stubbing.

### MetAcsl security properties under Eva

When `workspace/reports/security_props.json` includes `eva` in `meta_engines` (`security_props.py run --meta-engines eva`, `docs/guides/security-properties.md`), `gen` passes `--security-props=<file>` to every Eva run (plain, base, tuning rungs, shards, loop trials). Manual runs accept `--security-props PATH`, `$FRAMAC_SECURITY_PROPS`, or `--security-props none`.

- **Loaded properties:** one meta file per module (`workspace/reports/security_meta/<digest>/security_meta_<mod>.c`) run with `-meta -meta-checks` before `-rte`.
- **Report fields:** `security_props` lists loaded properties, per-instance counts (`valid`, `unknown`, `invalid`, `dead`), and `open_rows` (`<property>: meta: <predicate>`). These are separate from RTE status buckets.
- `outside_instances` are checks in harness code (an Invalid there is harness-induced, not a finding; fix the harness call order). `unplanned_instances` are target checks absent from `security_props.json` (report the model/MetAcsl mismatch).
- `security_props.error` means MetAcsl aborted and the report falls back to a run without properties (`eva.meta_failed.log`); `skipped` names properties omitted due to missing global-defining files. Units wait for WP.
- If a later Eva report leaves a check Unknown or Invalid on a unit WP covered via `wp_meta_simplified`, `ingest-eva` withdraws that credit (`eva_no_goal_credit_withdrawn`) and returns the unit to `planned`.

`run_eva_slice.py` runs `-rte -then -eva` deliberately so RTE supplies the complete obligation list for `covered` and `Dead` buckets. Never drop `-rte` and never add `-rte-initialized` (Eva already checks uninitialized reads).

---

## Step 2a — Tune Eva with Make (no judgment, no subagents)

`run eva-tune` deterministically searches for better module precision (cached by content; do not tune by hand first):

1. Runs the module's **base run**; stops if zero Unknowns remain.
2. **Skip / Sharding:** if the cheapest rung (`1.25x` base time) would exceed the rung limit (`8x` base, clamped to `600s..7200s` or `--eva-timeout`), the ladder is skipped (`tuning.mode: "skipped"`). If the harness has shard guards (`#if !defined(FRAMAC_EVA_SHARD) || defined(FRAMAC_EVA_SHARD_CASE_<k>)`), the next `gen` packs cases into up to 16 shards (using `flamegraph.txt` case costs when available, else equal shares) in `workspace/reports/eva-shards/<mod>/plan.json`. `eva-<mod>`, `evabase-<mod>`, and `evatune-<mod>` run `evashard-<mod>--<i>` in parallel and merge via `eva_shards.py merge` (requiring matching `harness_digest` and compatible `reduced_checks`; unioning recursion-fallback caveats). Control manually via `params set --module <mod> --eva-shards <k>` (`1` disables sharding, `0` returns to automatic) or raise `--eva-timeout`. Design: `docs/guides/eva-sharding.md`.
3. **Ladder:** runs independent rungs side by side (`slevel`, `unroll`, `history`, `values`, `relational`, `returns`, `precision`, `perfn`), each leasing memory under `<mod>:<rung>`.
4. **Admissibility guard:** rejects any run that fails, turns an obligation `Dead`, produces inconsistent status, loses reachability/entry/termination, degenerates, or analyzes different inputs.
5. **Selection:** fewest functions with Unknowns, then fewest Unknowns, then ladder order.
6. **Per-loop unrolling:** tests one loop nest at a time on a scratch mirror (never in `workspace/work/`), keeping an annotation only if Unknowns drop with no obligation turning `Dead`.
7. **Combination:** an obligation proved by any admissible run counts as proved (`docs/guides/resources-and-caching.md`, Section 6); `Invalid` always surfaces; `Dead` never proves.

The winning decision is saved in `workspace/build/params.json` and replayed by subsequent `eva-<mod>` / `module-<mod>` runs (`tuning.mode: "replay"`) while settings and inputs match. Force a fresh search with `pipeline_make.py params set --module <mod> --eva-retune`.

### Tuning Eva by Hand

Record target-specific overrides in `workspace/build/params.json`, then re-run `eva-<mod>` (or `module-<mod>`):
- **Allowlisted Eva options (`scripts/eva_options.py`):** `pipeline_make.py params set --module <mod> --eva-option <key>=<val>` (repeatable; `name=` clears). Includes `min-loop-unroll`, `auto-loop-unroll`, `widening-delay`, `widening-period`, `partition-path` (Frama-C 34; `partition-history` refused), `auto-partition-path`, `partition-value`, `slevel`, `ilevel`, `plevel`, `subdivide-non-linear`, `unroll-recursive-calls`, `split-return`, `remove-redundant-alarms`, `octagon-through-calls`, `equality-through-calls`, `context-depth` (`>= 2`), `context-width`, `precision`, `default-loop-unroll`, `interprocedural-partition-path`, `interprocedural-splits`, `reduce-on-logic-alarms`, `hierarchical-convergence`, `descending-iteration`, `join-results`, `alloc-returns-null`, `all-rounding-modes-constants`, `domains=multidim`, per-function overrides (`slevel-function=f:1000`, `partition-path-function`, `domains-function=octagon:f+`, etc.), and `builtin`/`use-spec`.
- **Dynamic allocation (`Tier 2` heap/tree parsers):** unroll allocation sites per callstack with `params set --module <mod> --eva-mlevel 4` (`--mlevel <K>`) to avoid `__malloc_w_*` weak-base aliasing.
- **Recursive call cycles without `assigns`:** `run_eva_slice.py` automatically retries once with `-eva-warn-key assigns:missing=warning` when every missing-assigns error is a recursive call (`auto_recursion_fallback: true`, propagated to tuning rungs). Override manually with `params set --module <mod> --eva-recursion-fallback`. Note: a stub `assigns` clause lacking `\from` is never downgraded (`reason: "stub_assigns_without_from"`); fix the stub in `workspace/stubs/...` and rerun.
- **Taint:** when Phase 0 ran `security_props.py run --eva-taint`, Eva checks generated `/*@ taint ...; */` and `/*@ assert L6_no_leak_<secret>: eva_taint: !\tainted(...); */` comments into the `l6_no_leak` unit (never edit them). Enable manually with `params set --module <mod> --eva-taint`.
- **Manual loop unroll:** write `//@ loop unroll N;` in `workspace/work/` (never `loop pragma UNROLL`, which Frama-C rejects).
- **Manual references:** grep `docs/references/` (Eva manual §§3.2–3.3, 6.4–6.5, 6.7, 10) and `docs/upstream/sources/` (`loopinv.c`, `partitioning-annots.c`, `use_spec.i`, `taint.c`).

### Observability and repair hints

- **Flamegraphs (opt-in):** `-eva-flamegraph` is **off by default** in `run_eva_slice.py` (avoids ~7% overhead and multi-GB stack dumps). Pass `--flamegraph` to `run_eva_slice.py` when profiling a slow or sharded run; it folds `flamegraph.txt` automatically and records `flamegraph_file` and `cost_profile` in the report. Render an existing `workspace/eva/<mod>/flamegraph.txt` with `python3 /opt/framac-pipeline/scripts/pipeline_make.py run flamegraph-<mod>` (or `scripts/eva_flamegraph.py --dir workspace/eva/<mod>`). `flamegraph-<mod>` never runs Eva and fails if `flamegraph.txt` does not exist yet.
- Every Eva run writes `nonterm.log` (`-nonterm`), recorded as `nonterm_log_file` and `nonterm` in the report.
- `repair_hints` surfaces `recursive_call` and `missing_spec` diagnostics pointing to the defining file or stub overlay (`workspace/stubs/<lib>.h`, `/framac-slice` Step 3).

---

## Step 3 — Status Buckets

`workspace/reports/eva/<mod>.json` partitions every property:

1. **`Valid` (green):** proven for all contexts reachable from `eva_main` (recorded with harness-context assumption).
2. **`Invalid` (red; Frama-C 34 `Invalid`, 33 `Invalid or unreachable`):** runtime error if reached. Without a concrete witness, becomes a `needs_validation` candidate sharing the same fingerprint as an E-ACSL crash on the same property.
3. **`Unknown` (orange):** surviving obligations queued for Phase 3 WP.
4. **`Dead` (`Dead`, `Invalid_but_dead`, `Valid_but_dead`, `Unknown_but_dead`):** unreachable from `eva_main`; indicates a harness gap, never a bug or proof.
5. **`Assumed` (`Considered valid`):** libc/stub specs; recorded as assumptions, never counted as proven.

## Step 4 — Ingest and Queue WP Work

After `fuzz`, `eva`, and `eva-tune` finish:

```text
python3 /opt/framac-pipeline/scripts/pipeline_make.py run ingest
python3 /opt/framac-pipeline/scripts/pipeline_make.py run replay wp-queue
```

`wp-queue` runs `facts` first (kernel AST + Eva read/write flows into `workspace/reports/facts/<mod>.json`, cached by content). Briefs load only current-schema facts, so re-run `facts` on resume. Run `python3 /opt/framac-pipeline/scripts/pipeline_make.py run facts` standalone after `eva` to populate the shared cross-run cache.

- **`ingest`:** ingests fuzz then Eva reports, records any missing module reports, and validates the run directory.
  - Per-module `rte` verdicts are stored in `bookkeeping.eva_verdicts` (`valid`, `invalid`, `unknown`, `other`, `dead`, `none`). A unit becomes `covered` when at least one module gives `valid` and none gives `invalid`/`unknown`/`other` (carrying harness-context and tuning-combination assumptions). A later open report withdraws Eva-only coverage (`eva_cover_withdrawn`).
  - Each `Invalid` alarm becomes a fingerprinted `candidate`.
  - With MetAcsl enabled for Eva, `l4_*`/`l5_*`/`l6_*` units get verdicts identically (`eva_meta_valid` -> `covered`, `eva_meta_invalid` -> `candidate`, open/dead/no-instance -> `planned`), unless already violated or with an open taint check.
  - `deferred` units receive no verdict, except `Invalid` alarms still open candidates and newly reached header functions become `planned`.
- **`replay`:** replays unverified candidate reproducers into `workspace/reports/replay/`.
- **`wp-replay`:** runs as a prerequisite of `wp-queue` after the Phase 3 gate. Re-applies contracts published by an earlier run's `wp-sweep` (`proofs` cache) to functions with planned units and re-proves each through parent merge + guardrail + WP; only passing re-proofs credit units (`carried_forward_reproven`). Summary: `workspace/reports/proof-carry/summary.json`.
- **`wp-queue`:** runs `wp_scheduler.py init`, building the Phase 3 task graph and `workspace/reports/wp_queue.json`, and records `phase_done = 2`.
