---
name: framac-wp
description: >-
  Phase 3 of the Frama-C verification pipeline. Synthesizes and proves ACSL
  contracts (assigns, loop invariant, loop variant, requires, ensures, and
  Layers 1-6 security properties) per C function using Frama-C WP + RTE
  (Alt-Ergo, Z3, CVC5) with a swarm of prover subagents. A deterministic
  scheduler (wp_scheduler.py) dispatches each function as soon as its callees
  are merged, sizes concurrency from the measured machine, and keeps all
  bookkeeping. Isolates each subagent in a scratch overlay, enforces mechanical
  pure-ACSL and function-scope checks before splicing, re-verifies merges in
  parallel, runs the Dual-Oracle Guardrail, spawns non-blocking Adversarial
  Breakers on stalled proofs, and verifies all crash/hypothesis candidates
  through independent Crash Verifier subagents.
argument-hint: "<target-dir> --run-dir <dir> [--module <name>] [--max-agents N]"
---

# /framac-wp

Modular deductive verification stage built from:
- **LLM subagents for judgment:** architects, provers, breakers, crash verifiers, negotiators.
- **Deterministic scheduler (`wp_scheduler.py`)** managing dependencies, concurrency, and bookkeeping.
- **Per-agent scratch overlays (`workspace_overlay.py`)**.
- **Dual-Oracle Guardrail** (`E-ACSL` + `WP`).
- **Crash Verification Gate** (`crash_verifier_brief.md`).

Resources and caching reference: [resources-and-caching.md](../../docs/guides/resources-and-caching.md).

## Architecture Overview

1. **Continuous reactive sliding-window loop.** A function's prover starts as soon as:
   - its callees have an initial contract in `workspace/work/` (speculative contract-first dispatch; callers do not wait for callee body proofs);
   - internal static callees without a contract are proven first;
   - a callee left without a visible contract gets a scheduler-filed request (`origin: scheduler`) opening `negotiate:<callee>`; if negotiation is impossible (crash candidate, out of scope, failed negotiation), the caller dispatches after ready tasks with `callees_without_contract` and a "Calls Without a Contract" brief section;
   - leaf/internal statics run concurrently with module architects (`arch:<module>`, one per harness header);
   - a module's open verify tasks gate provers of that module (or of the sub-module's call-cone scope in split units) without blocking other modules.
   Tasks rank by caller height, then Eva unknown count, then function name.
2. **Crash Verification Gate.** Every `unverified` candidate becomes a `verify` task for a fresh Crash Verifier (`toolchain_startup_error`, `quarantined_by_smoke`, and `superseded_by_repair` candidates are excluded):
   - `confirmed`: marks the function's units `candidate` (excluded from WP).
   - `rejected` / `harness_induced`: opens `repair:<mod>` for the parent (up to 2 attempts per module).
   - **Verifier Circuit Breaker (`scripts/crash_triage.py`):** modules with `<= 3` unverified candidates dispatch immediately. Modules with `> 3` candidates are clustered by `(module, dispatch_case_or_entry, failure_family)` and run a small high-signal probe batch first. Once completed verdicts hit `>= 2` `harness_induced` **and** `>= 2/3` `harness_induced` ratio, the breaker trips (`state["breaker_tripped"][<mod>]`), moving remaining `pending` `verify:*` tasks to `paused_by_breaker` and opening `repair:<mod>` immediately (waiting only on currently `running` verifiers).
   - **Root-cause siblings:** candidates in one module sharing `fingerprint.root_cause_sibling_key` (same property kind and predicate hash across functions) dispatch one first; once it finishes, the rest release together with the verified sibling listed under "Verified Siblings" so duplicates resolve cleanly.
   - `rejected` / `toolchain_artifact`: creates no repair task; record the tool defect in `docs/troubleshooting/` (and upstream if Frama-C).
   - **Sink conflicts:** opposite verdicts at one sink (`conflicts_with`, returned in `sink_conflicts`) are re-verified or recorded as `contradicted` by the scheduler. Never pick a side or dispatch an off-schedule verifier.
3. **Speculative Interface Architects & Tolerant Header Splice.** One architect per harness header ([header_architect_brief.md](./header_architect_brief.md)) writes baseline contracts in its scratch overlay; `splice_architect_header` merges non-overlapping declarations concurrently with provers.
4. **Function Provers & Sliding-Window Dispatch.** Multiple functions in the same `.c`/`.h` run concurrently in isolated scratch overlays; the parent splices only each function's spans and merges eagerly or via `merge-pending`, re-running the E-ACSL guardrail (when harness sources exist) and parallel WP re-checks.
   - Deleting an existing `assigns` clause or losing a frame (`frame_summary.assigns_clause` `absent`/`behaviors_only`) is refused. Removed `ensures`/behaviors or skipped guardrails are recorded in `merge_notes` and surfaced in `REPORT.md`.
   - Concurrency scales up to 32 agents on >= 32 CPUs and 64 on >= 64 CPUs, while per-process limits stay fixed (`WP_MEMLIMIT_MB=1000`, `FUZZ_RSS_LIMIT_MB=2048`).
5. **Adversarial Breakers.** Provers iterate up to `K` rounds (2 under `quick` or `shell_unverifiable_wp`, 4 under `standard`, 6 under `deep`). Unproven provers spawn a non-blocking breaker ([breaker_brief.md](./breaker_brief.md)) using up to a quarter of slots (at least 1). Breaker seeds, fault hypotheses, and `other_function_crashes` enter the Crash Verification Gate as unverified candidates (never added directly to the corpus).
6. **Contract Negotiation.** Strengthening requests (from provers or the scheduler) open `negotiate:<callee>` (capped per caller/callee pair and at 3 dispatches per callee), waiting on the callee's prove task (or its module gate, architects, and uncontracted callees if Eva closed it). Resolving requeues the caller; contract changes re-check already-merged callers.
7. **Security layers via MetAcsl.** Layers 3–6 are the meta-properties in `workspace/reports/security_props.json` (generated in Phase 0 from the threat model, [security-properties.md](../../docs/guides/security-properties.md)). `run_wp_function.py` runs MetAcsl with the properties that instrument the function under proof (`--security-props`, default that file), names the generated goals `<property>: meta:`, and counts them in classes `l3_frame`, `l3_isolation` (asset writers and readers, `L3_writers_*` and `L3_readers_*`), `l4_auth_state`, `l4_auth_required`, `l4_invariant` (`L4_invariant_*`), `l4_call_rule` (`L4_call_*`), `l5_sanitized`, `l6_wiped`, `l6_no_leak`; `ledger.py ingest-wp` credits the matching units. A unit MetAcsl left no goal for (it decided every instance statically) is credited as `wp_meta_simplified`, unless the ledger refuses that credit and the unit stays uncovered: `wp_meta_simplified_eva_open` (a Phase 2 module left a check of its properties Unknown, Invalid or unclassified under Eva, `bookkeeping.eva_verdicts`; an Eva report that does so after the credit withdraws it, `eva_no_goal_credit_withdrawn`), `wp_meta_unchecked` (`security_props.json` says the property is not checked in this function: the unit is blocked whatever the run proved), `wp_meta_check_not_reported` (in-code checks were written into the function and the run reported none of them), `wp_meta_initializers_unknown` (the Phase 0 model does not say which calls are initializers: rebuild the model and re-run `security_props.py run`). Two run results give no credit either: a run that ends `analysis_error` with reason `metacsl_set_assigns` (a callee's `assigns` holds a set, `metacsl_failure.callees` names the callee: write one `assigns` term per location, a re-run does not help), and check rows the report's `security_props` lists under `code_checks_unnamed`, which are credited to no property. Each prover brief lists the properties of its function and what to discharge. Never edit or move generated in-code checks (`L6_wiped_*`, `L4_auth_state_*_on_failure`, `L5_sanitized_*`, `L6_no_leak_*` Eva taint asserts): `security-props` rewrites them.

## Ownership & Isolation Rules

- **Single writer & locks:** only the parent writes shared state (`coverage-ledger.json`, `candidates.json`, `findings.json`, `workspace/work/`, `workspace/corpus/`, `workspace/crashes/`), guarded by run-wide locks and journaled merges ([resources-and-caching.md](../../docs/guides/resources-and-caching.md), Section 8).
- **Preparation (`next --prepare` / `step --prepare`):** snapshots `workspace/work/` into `agents/<agent-id>/scratch/work/`, compare-and-set moves planned units to `in_progress`, and renders `agents/<agent-id>/brief.md` with host wrapper paths ([run_commands.md](./run_commands.md)), `{references_dir}`, deterministic AST/Eva facts (`pipeline_make.py run facts`), reading slices, and for looped functions Step B `loop_seeds.py` Houdini invariant hints (`complete` saves reports to `workspace/reports/loop_seeds/<module>/<function>.json`; [agentic-swarm.md](../../docs/guides/agentic-swarm.md)). `FRAMAC_PROVER_CONTEXT=off` disables deterministic context rendering for A/B comparison.
- **Agent outputs:** subagents write only under `agents/<agent-id>/scratch/`, save their JSON to `agents/<agent-id>/scratch/result.json`, and return one JSON object.
- **Pure ACSL, in scope:** `merge-agent` and `merge-batch` mechanically reject C token edits, scope violations, `admit`/`axiom`, and `\aligned(` in `requires` (put alignment in `boundary_assumptions`). Header functions declared twice (prototype + `static inline`) should carry one contract, preferably on the definition.
- **WP memory model:** `run_wp_function.py` proves under `Typed` and retries once under `Bytes` when blocked only by union warnings or byte-wise `memcpy`/cast goals (`--no-retry-bytes` disables; explicit `--wp-model` never retries). Only `Typed` and `Bytes` (with `nocast`, `raw`, `ref`, `int`, `float`) are accepted; `Hoare`, `Region`, `+cast`, `+nat`, `+real` are rejected as `unsound_proof`.
- **Scheduler-only merges:** never invoke `merge-agent` or `merge-batch` by hand during the loop, and never merge held-back results.

---

## Step-by-Step Orchestration Instructions

All commands run through the wrapper with `-TargetDir <target-dir> -RunDir <run-dir>` (`--target` / `--run-dir` on POSIX) using full `/opt/framac-pipeline/scripts/<script>.py` paths. The wrapper sizes containers automatically.

### Step 1 — Build the task graph

`pipeline_make.py run ingest replay wp-queue` already runs `init`. Run manually only to resume:

```text
python3 /opt/framac-pipeline/scripts/wp_scheduler.py init --reconcile
```

`init` enforces `workspace/reports/phase0_gates.json` (exits 1 if any gate failed or is stale). `--reconcile` returns orphaned `in_progress` units to `planned` and flags briefs needing re-rendering.

### Step 2 — Reactive continuous loop (sliding window)

Repeat until `python3 /opt/framac-pipeline/scripts/wp_scheduler.py status` reports `"done": true`:

1. **Atomic step (recommended):**
   ```text
   python3 /opt/framac-pipeline/scripts/wp_scheduler.py step --complete <id1> <id2>... --slots auto --prepare
   ```
   - Omit `--complete` on the first iteration. Let the wrapper infer class `verify` (never pass `-Class light`; exit 1 with `merge_deferred` means rerun with `-Class verify`).
   - Always read `state/last_prepared_briefs.json` (`briefs_file`) whole rather than relying on truncated stdout, spawn one subagent per entry in `tasks[]`, and verify `spawned count == count`.
   - `next.parent_tasks[]` are parent `repair:<mod>` tasks (taking no agent slot):
     1. `python3 /opt/framac-pipeline/scripts/generate_harness.py --record-repair workspace/harnesses/harness_<mod>.json --reason "<reason>"`
     2. Fix `workspace/harnesses/harness_<mod>.c` (or regenerate with `--auto-args` / `--entry-style auto_prototype`).
     3. Run the task's listed `actions` in order: `pipeline_make.py run reach-gate` first, then when no Eva report exists yet the fast fuzz-only targets (`build-<mod>`, `smoke-<mod>`, `fuzz-<mod>`, `judge-<mod>`), or `pipeline_make.py run module-<mod>` once an Eva report exists.
     4. Run `python3 /opt/framac-pipeline/scripts/wp_scheduler.py refresh --module <mod>`. Closes `repair:<mod>` only when existing fuzz/Eva reports carry the repaired `harness_digest` (otherwise exits 1 with `repair: "stale_evidence"` and remaining `targets`/`actions`). After a circuit-breaker trip on a fresh digest, `refresh` transitions stale `paused_by_breaker` verify tasks and matching unverified candidates to `superseded_by_repair` and clears `breaker_tripped[<mod>]` without touching `confirmed` findings. Run any listed stale `facts-<h>` targets before the next `step`.

2. **Spawn each task** from its rendered `brief_file`. `--prepare` embeds negotiation `requests[]` (including `[INCOMPLETE: ...]` frame-skeleton write hints) and breaker `wp_report` unproven goals automatically (without `--prepare`, pass `--request-id` or `--wp-report` to `workspace_overlay.py prepare-agent`).

3. **Granular subcommands (alternative to `step`):**
   ```text
   python3 /opt/framac-pipeline/scripts/wp_scheduler.py complete --agent-id <id>
   python3 /opt/framac-pipeline/scripts/wp_scheduler.py merge-pending
   python3 /opt/framac-pipeline/scripts/wp_scheduler.py next --slots auto --prepare
   ```
   Invalid results are discarded (`requeued_invalid_result`) and retried once with `Previous Attempt: Result Rejected` in the fresh brief.

4. Run `python3 /opt/framac-pipeline/scripts/validate_artifacts.py run-dir .` after any manual write.

**Recovery:**
- Lost/hung agent: `wp_scheduler.py requeue --stale-minutes <N>` (or `--agent-id <id>`).
- Unspawned prepared briefs (`dispatch_lost`, past 600s grace): spawn `brief_file` or `requeue --agent-id <id>` (refunds `dispatches`).
- `"stuck": true` in `status`: check `gates` for a pending repair/verify task or hung agent.

### Step 3 — Final Record Re-Verification & Diff Export

1. Confirm `python3 /opt/framac-pipeline/scripts/workspace_overlay.py check-acsl-only` passes.
2. Under `standard`/`deep`, re-verify any finding in `findings.json` whose root cause, severity, or verdict was upgraded during Phase 3 with a fresh `crash_verifier_brief.md` subagent.
3. Run the trusted final sweep (exact full path): `python3 /opt/framac-pipeline/scripts/pipeline_make.py run wp-sweep`. Runs WP with `--cache-dir off`, blocks any regressed unit (`ledger.py ingest-wp --sweep`), and runs `ledger.py audit-hypotheses --dag workspace/reports/callgraph_dag.json` to resolve transitive `callee_contract_hypothesis` / `valid_under_hyp` assumptions. Investigate any `regressions` in `workspace/reports/wp-sweep/summary.json` before marking complete.
4. Export diff and contracts: `python3 /opt/framac-pipeline/scripts/workspace_overlay.py export-diff` (writes `workspace/reports/verified_acsl.patch`, `workspace/contracts/*.h`, and `workspace/contracts/MANIFEST.json`).
