---
name: framac-verify
description: >-
  End-to-end autonomous Frama-C verification and bug-hunting orchestrator for
  large C codebases. Chains Phase 0 (/framac-slice: shadow overlay, call-graph
  DAG, risk-tier slicing, dual harnesses, coverage ledger), Phase 1
  (/framac-fuzz: zero-ACSL RTE + E-ACSL + LibFuzzer dynamic triage), Phase 2
  (/framac-eva: module-level abstract interpretation), the Pre-WP Crash
  Verification Gate, and Phase 3 (/framac-wp: isolated parallel ACSL synthesis
  for AoRTE + Layers 1-6, dispatched by a dependency-driven scheduler). Sizes
  every invocation from the measured machine, runs deterministic per-module
  work through Make, and caches builds, Eva results and proofs. Runs every tool in hardened
  containers (the build image for the target's build and tests, the analysis
  image for everything else) with the target mounted read-only and a run
  directory outside the target; classifies results into a validated coverage
  ledger and verdict records (confirmed / needs_validation / rejected); emits
  REPORT.md, FINDINGS-DETAIL.md, NEEDS-VALIDATION.md, and report.sarif.
argument-hint: "<target-dir> [--module <name>] [--profile quick|standard|deep] [--scope <path>] [--max-agents N] [--fuzz-time SEC] [--run-dir <dir>]"
---

# /framac-verify

Umbrella orchestrator taking a C codebase through the 4-phase hybrid static/dynamic pipeline. Design reference: `docs/guides/v2-design.md`.

Upstream WP, Eva, RTE, ACSL and E-ACSL manuals live as greppable Markdown in `docs/references/` (mounted at `/opt/framac-pipeline/docs/references`). Consult them only when a skill, brief, and `docs/troubleshooting/README.md` do not answer the question: grep `INDEX.md`, then read only the matching line range. `wp_scheduler.py next --prepare` populates `{references_dir}` in rendered briefs automatically.

## Operating modes

- **Full mode** (this workflow): only when the user explicitly asks to verify/audit a codebase with the pipeline or requests report artifacts.
- **Guidance mode**: for focused requests ("help me prove this function", "why does WP fail here"), use the relevant phase skill or brief directly on a scratch copy without creating a run directory, ledger, or report.
- If ambiguous, ask one focused question before creating anything.

## Core Principles

1. **Hardened container only.** Every Frama-C, E-ACSL, Clang/LibFuzzer, and helper-script invocation runs through `wrappers/framac-docker.ps1` (Windows) or `wrappers/framac-docker.sh` (POSIX). Images: `framac-analysis:latest` (default), `-BuildImage` (target build/tests), `-CodeQL` (only when enabled). No network, default seccomp/AppArmor, target mounted read-only at `/target`, run directory at `/framac-run`. Target-controlled binaries run through `scripts/sandbox_exec.py` (rlimits, env allowlist, timeout) inside the container only.
2. **Run directory outside the target.** Default `~/framac-pipeline/<repo>/run-<N>/` (`-NewRun`). Inside the target only when explicitly requested and git-ignored.
3. **Parent is the sole writer of shared state** (`run-metadata.json`, `coverage-ledger.json`, `candidates.json`, `findings.json`, `workspace/work/`, `workspace/corpus/`, `workspace/crashes/`). Subagents work in `agents/<agent-id>/scratch/`, write `agents/<agent-id>/scratch/result.json` (validated by `wp_scheduler.py complete` against `schemas/agent-result.schema.json`), and return one JSON object. Discard malformed or prose-wrapped results; never repair them.
4. **Pure-ACSL & Function-Scope Isolation.** After stripping ACSL comments (`/*@ ... */`, `//@ ...`), `workspace/work/` must match `workspace/baseline/` token-for-token (`workspace_overlay.py check-acsl-only`). Prover patches are structurally spliced per function (`workspace_overlay.py merge-agent`) and re-verified by the parent.
5. **Never prove broken code.** Run Phase 1, Phase 2, and the Crash Verification Gate before Phase 3. Functions with `confirmed` or `needs_validation` defects have active units marked `candidate` and are excluded from WP.
6. **Candidates are not findings.** Tool hits go to `candidates.json`. Each unverified candidate is verified by a fresh Crash Verifier subagent (`skills/framac-wp/crash_verifier_brief.md`) and ingested via `ledger.py ingest-verifier` (which replays `confirmed` reproducers in the sandbox).
7. **Validate after every shared write**: `python3 /opt/framac-pipeline/scripts/validate_artifacts.py run-dir .`.
8. **Two terminal states only**: `complete` (all phases done, every candidate has a verdict, validators pass) or `incomplete` with an exact reason. Never stop mid-phase silently.
9. **Generated artifacts change only through their owning scripts.** Never hand-edit `workspace/reports/`, `harness_<mod>.json`, `workspace/build/params.json`, `state/wp_schedule.json`, `coverage-ledger.json`, `candidates.json`, or `findings.json`: `validate_artifacts.py` and gate digests check them against each other. If a tool output looks wrong, record it under `docs/troubleshooting/` and leave the artifact intact.
10. **Phase 3 merges and verdicts go through `wp_scheduler.py`.** Never run `merge-agent`, `merge-batch`, or `ingest-verifier` by hand during the scheduler loop, never dispatch off-schedule subagents, and never merge held-back results (`unsound_proof`, refused merge). Opposite verdicts at one sink are handled by the scheduler (`sink_conflicts`).
11. **The pipeline repository is read-only during a run.** Never edit `scripts/`, `templates/`, `schemas/`, `skills/`, or `wrappers/` while a run is active; the wrapper mounts them live into the container. Record pipeline defects in `docs/troubleshooting/` and fix them after the run with a regression test.

---

## Arguments

- `<target-dir>` (required): Path to the target C repository.
- `--module <name>`: Verify only a specific module slice (repeatable). Seed with `--scope` set to the module's `required_sources` and run per-module targets (`build-<mod>`, `fuzz-<mod>`, `eva-<mod>`, or `module-<mod>`).
- `--profile quick|standard|deep`: Run profile (default `standard`; `docs/guides/v2-design.md` Section 9). Profiles change breadth, never the evidence bar.
- `--scope <path>`: Restrict to repository-relative paths (repeatable). Everything else is seeded `out_of_scope`.
- `--max-agents <N>`: Cap on concurrent LLM subagents (`wp_scheduler.py step --max-agents <N>`). Default: `resources.py recommend` `max_agents` (capped at 16, or 32 on 32+ CPUs, 64 on 64+ CPUs; `FRAMAC_MAX_AGENTS` overrides).
- `--fuzz-time <SEC>`: Wall-clock override per module (`pipeline_make.py params set --module <mod> --fuzz-max-time <SEC>`). Default: sublinear CPU-second budget per harness case (quick 60, standard 600, deep 3600 per case with sqrt unit cap on base 480 / 7200 / 43200), divided by the clamped worker count.
- `--run-dir <dir>`: Resume an existing run directory.

## Resources

The pipeline sizes itself from the measured pool (cgroups, Slurm, container engine, `FRAMAC_POOL_*` caps); do not pass CPU, memory, or agent counts to the wrapper. `-wp-memlimit` and `-rss_limit_mb` stay fixed across machines. Run wrapper commands in the foreground (or non-detaching background only if supported). Details: `docs/guides/resources-and-caching.md`.

---

## Invocation pattern

All commands run inside the container from `/framac-run`:

```powershell
# Windows (PowerShell)
$env:PYTHONIOENCODING="utf-8"
& ".\wrappers\framac-docker.ps1" -TargetDir "<target-dir>" -RunDir "<run-dir>" "<command>"
```

```bash
# Linux / macOS (POSIX)
./wrappers/framac-docker.sh --target "<target-dir>" --run-dir "<run-dir>" -- "<command>"
```

Create the run directory once with `-NewRun` and pass `-RunDir` afterwards. Always use explicit `/opt/framac-pipeline/scripts/<script>.py` paths so host PowerShell never expands `$S`. On Windows, put any command containing backslashes (ACSL `\valid`, `\result`, regexes) or multiple commands into a file and run via `-ScriptFile <file>`, `pwsh -File <file>`, or `python3 <file>`.

---

## Execution Pipeline

### Setup

1. **Resume** (`-RunDir <existing>`): run `python3 /opt/framac-pipeline/scripts/checkpoint.py load state`.
   - `phase_done >= 0`: resume after that phase, skipping step 2 (`run_metadata.py init` refuses initialized runs). For Phase 3, run `wp_scheduler.py init --reconcile`. On any resume after Phase 2, re-run `python3 /opt/framac-pipeline/scripts/pipeline_make.py run facts` (or `facts-<mod>`) before Phase 3 so prover briefs load current-schema facts.
   - `phase_done` unset (`-1` or missing): resume Phase 0 at the first missing output, and always re-run `pipeline_make.py gen` and `pipeline_make.py build-check` (`build-check` records `phase_done = 0`).
   - `status == needs_build_recipe`: show `diagnostics` from `workspace/reports/build_capture.json`, record the corrected recipe with `run_metadata.py set-build`, and resume at `/framac-slice` Step 1b.
   - `status == unsupported_architecture`: show `diagnostics.instructions` and `architecture.unsupported` from `build_capture.json` and resume once the user provides a native x86_64 Linux recipe.
   - Re-initializing the overlay on a changed target fails by design; start a new run.
2. **New run** (`-NewRun`): `python3 /opt/framac-pipeline/scripts/run_metadata.py init --repo <repo> --profile <profile> [--scope <path>]...`
3. Check measured resources and warnings: `python3 /opt/framac-pipeline/scripts/resources.py recommend`.

### Phase 0 — Slicing, DAG, ledger seeding (`/framac-slice`)

Execute `skills/framac-slice/SKILL.md`:
- Captures the target build from a user-confirmed recipe (`build_capture.py`, build image) and exports headers/libraries to `workspace/snapshot/`. Stops with `needs_build_recipe` on build failure or `unsupported_architecture` on non-x86_64 Linux.
- Parses every link unit with Frama-C into `workspace/reports/phase0_model.json` (`phase0_model.py`); unparseable units get GCC call-graph fallback (report to user).
- Records test-driven API seeds (`seed_harvest.py record`, build image), imports shipped fuzz targets (`tf_<id>`) and corpora (`fuzz_assets.py`), marks trust boundaries from build + `THREAT_MODEL.md` (missing threat model recorded as `no_threat_model`), and builds the call-graph DAG with risk tiers (Tier 3 deferred under `quick`).
- Generates MetAcsl security properties (`security_props.py run`) and dual-use harnesses (`generate_harness.py` -> `harness_<mod>.c` + `harness_<mod>.json`).
- Enforces the reachability gate (`harness_reach.py check`), seeds the ledger (`ledger.py seed` across `rte`, `l2_termination`, `l3_frame`, `l3_isolation`, `l4_auth_state`, `l4_auth_required`, `l4_invariant`, `l4_call_rule`, `l5_sanitized`, `l6_wiped`, `l6_no_leak`), generates the Makefile (`pipeline_make.py gen`), and runs `pipeline_make.py build-check` (verifying E-ACSL builds for all non-sanitizer-only fuzzed modules).
- Both gates write `workspace/reports/phase0_gates.json` with harness and DAG digests; downstream Make targets, `wp-queue`, `wp_scheduler.py init`, and guidance-mode runners enforce them.
- `build-check` records `phase_done = 0` when all gates pass. Never save the Phase 0 checkpoint by hand.

### Phases 1 and 2 — Fuzzing and abstract interpretation (Make, no subagents)

Deterministic Make flow (`skills/framac-fuzz/SKILL.md`, `skills/framac-eva/SKILL.md`):

`build -> smoke -> fuzz -> judge/coverage -> reach-dynamic/eacsl-fuzz -> eva -> eva-tune -> ingest -> replay wp-queue -> wp-sweep -> report`

**No Fuzz/Eva overlap:** Run Fuzz stages (`build`, `smoke`, `fuzz`, `judge`, `coverage`, `reach-dynamic`, `eacsl-fuzz`) and Eva stages (`eva`, `eva-tune`) in strictly separate sequential stages so they never contend for leases and standalone `eva`/`eva-tune` get a writable `rw` `/framac-cache` mount.

1. Regenerate the Makefile if harnesses changed: `python3 /opt/framac-pipeline/scripts/pipeline_make.py gen`.
2. Compile every module: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run build`.
3. Run the standalone harness smoke gate: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run smoke` (`harness_smoke.py run` + `phase0_gates.py record-smoke`; quarantines unambiguous harness setup faults and blocks `fuzz`/`eva` on startup errors).
4. Run Phase 1 fuzzing, judgement, coverage, and dynamic reachability in the foreground:
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run fuzz`
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run judge coverage`
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run reach-dynamic` (and under `--profile deep`, `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eacsl-fuzz`)
   A dynamic gap holds the module's planned units out of WP (`ledger.py gate-reach`), while a static reach failure stops module targets and `wp-queue`. Repair and re-run `pipeline_make.py run reach-gate` (or `harness_reach.py exempt`), then re-run `module-<mod>` and `coverage-<mod> reach-dynamic-<mod>`. Unmeasured modules exit non-zero without recording a gap (`skills/framac-fuzz/SKILL.md`, Step 3).
5. Run Phase 2 abstract interpretation in the foreground after Phase 1 finishes:
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eva`
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eva-tune` (skip under `--profile quick`).
   Keep the exact `/opt/framac-pipeline/scripts/pipeline_make.py` command forms for `build`, `ingest`, standalone `eva`, `eva-tune`, and `wp-sweep` so shared cross-run caching activates (`docs/guides/resources-and-caching.md`, Section 5).
6. Ingest reports (and publish evolved fuzz corpora) and prepare Phase 3:
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run ingest`
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run replay wp-queue`
   - Optional (for large crash reproducers): `python3 /opt/framac-pipeline/scripts/pipeline_make.py run minimize` (writes `.min` siblings replayed first by verifiers).

Ingestion keeps fuzz-then-Eva order: crashes -> fingerprinted candidates; all-Valid RTE -> `covered` (with harness-context assumption); Eva `Invalid` -> `needs_validation` candidate; `Invalid_but_dead` -> dead-code evidence only. Tune modules with `pipeline_make.py params set` when needed. `run wp-queue` records `phase_done = 2`.

### Crash Verification Gate and Phase 3 (`/framac-wp`)

Execute `skills/framac-wp/SKILL.md`. Its scheduler loop handles both:
- **Gate:** Fresh Crash Verifier subagents (`skills/framac-wp/crash_verifier_brief.md`) for every `unverified` candidate:
  - `confirmed`: function units become `candidate` (excluded from WP); optional `remediation.fix_patch` promoted to `agents/<id>/artifacts/`.
  - `rejected` / `harness_induced`: opens `repair:<mod>` while `repair_attempts < 2`. Modules with `> 3` candidates run a probe batch first and trip the circuit breaker on `>= 2` and `>= 2/3` `harness_induced` verdicts to pause remaining verifiers and open `repair:<mod>` immediately. Root-cause siblings (same predicate in different functions of one module) are verified one first and the rest with its verdict. Record repairs with `generate_harness.py --record-repair`, fix `harness_<mod>.c`, run the task's `actions` (`reach-gate`, then `module-<mod>` or fast fuzz-only targets when no Eva report exists yet), then `wp_scheduler.py refresh --module <mod>` (which requires fresh `harness_digest` on existing reports and supersedes stale `paused_by_breaker` candidates without touching `confirmed` findings). After 2 failed attempts, linked units become `blocked` (`harness_repair_exhausted`).
  - `rejected` / `toolchain_artifact`: no repair task; record the tool defect in `docs/troubleshooting/` (and upstream if Frama-C).
  - Opposite verdicts at one sink (`sink_conflicts`) are re-verified or recorded by the scheduler; never pick a side manually.
- **Phase 3:** Architects, provers, breakers, and negotiations dispatch continuously as dependencies resolve. Under `--profile quick`, the scheduler proves only Tier 1A entry chains and closes other planned units (`quick_profile_wp_not_scheduled`). Use `ledger.py close-remaining --reason "quick_profile_wp_not_scheduled: Phase 3 WP not run in quick profile"` only when the user explicitly skips Phase 3 altogether.

Once `wp_scheduler.py status` reports `"done": true`:
`python3 /opt/framac-pipeline/scripts/checkpoint.py save-phase state --phase 3 --from-file state/wp_schedule.json`.

### Phase 4 — Export, status, and reports

1. Verify pure-ACSL invariant: `python3 /opt/framac-pipeline/scripts/workspace_overlay.py check-acsl-only`.
2. Re-prove merged functions on the final tree and populate the proof cache: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run wp-sweep`.
3. Set terminal status:
   - `python3 /opt/framac-pipeline/scripts/run_metadata.py set-status --status complete` (only if zero unverified candidates and zero `planned`/`in_progress` units);
   - otherwise `python3 /opt/framac-pipeline/scripts/run_metadata.py set-status --status incomplete --reason <exact reason>`.
4. Export diff, audit hypotheses, validate, and generate reports: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run report`. `REPORT.md` includes `### Harness Smoke Gate`, `### Phase 1 Explore / Judge Breakdown`, and `### Verifier Circuit Breaker` when their artifacts exist.
5. Complete checkpoint: `python3 /opt/framac-pipeline/scripts/checkpoint.py complete state`.
6. Optional host-side in-place apply after user review: `python <pipeline>\scripts\workspace_overlay.py apply-in-place --overlay <run-dir>\workspace --target <target-dir>`.

### Operational kill switches (troubleshooting)

- `FRAMAC_CACHE=off`: disable all caches.
- `FRAMAC_BROKER=off` (or `-NoBroker`): disable the resource broker and use static sizing.

## Recording pipeline bugs

When a run hits a bug, gap, or workaround in the pipeline itself, add or update a `### Symptom:` entry in the matching guide under `docs/troubleshooting/` in the same session (exact error, target/run, root cause, workaround, fixed or `**Open pipeline bug:**`). Follow `docs/troubleshooting/AGENTS.md` and Core Principle 11. Subagents include the entry in their result; the parent records it before the run ends.

## Anti-patterns

Reporting a harness-induced crash as a bug; proving a function under a `requires` that excludes attacker-controlled values at the trust boundary; counting `Valid_under_hyp` as unconditional proof; treating `Invalid_but_dead` as a bug; treating a WP stall as a finding; agents editing shared headers, the shared corpus, or ledgers; executable C changes in the ACSL work tree; running target-controlled binaries outside `sandbox_exec.py`; writing report prose by hand; claiming complete coverage from a profile, tier, or budget cut.
