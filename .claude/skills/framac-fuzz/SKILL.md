---
name: framac-fuzz
description: >-
  Phase 1 of the Frama-C verification pipeline. Runs zero-ACSL dynamic bug
  hunting per module slice by generating RTE assertions (-rte -rte-initialized),
  compiling them with E-ACSL into runtime shadow-memory and arithmetic checks,
  and fuzzing the resulting binary with Clang LibFuzzer inside the hardened
  analysis container under sandbox_exec.py (rlimits, env allowlist,
  timeout), starting from seeds recorded from the target's own tests and from
  the fuzz corpora the target ships. Catches
  intra-struct sub-object overflows, use-after-free, uninitialized reads,
  signed overflows, and ACSL contract violations. Measures per-function
  coverage, and records the API entry points no input executed as a dynamic gap: that holds the module's planned units out of WP, not its fuzzing.
  Crashes become fingerprinted candidates, not findings, until independently
  verified.
argument-hint: "<target-dir> --run-dir <dir> [--module <name>] [--time <seconds> (params set --fuzz-max-time)] [--dict <file> (params set --fuzz-dict)]"
---

# /framac-fuzz

Dynamic bug-hunting stage pairing **Clang LibFuzzer + ASan/UBSan** (fast exploration) with **Frama-C RTE + E-ACSL** (sub-object bounds, per-byte initialization, and ACSL contract judgement) across module slices before static proof effort is spent.

- `-rte -rte-initialized @all` checks `\valid`/`\valid_read`, `initialization`, `signed_overflow`, `division_by_zero`, and shifts (plus `--warn-unsigned-downcast`; unsigned overflow and signed downcasts are checked statically by Eva/WP).
- E-ACSL checks exact intra-struct sub-object bounds and per-byte initialization, and compiles ACSL predicates into C branches that LibFuzzer coverage guides.

---

## Step 1 — Load Module Slices & Verify Toolchain

Read `workspace/reports/callgraph_dag.json` and `workspace/harnesses/` (run `/framac-slice` first if absent). Campaigns run per **harness module** (`unit` in `harness_<mod>.json`) whose tier has `run_eacsl_fuzz: true` (under `quick`, Tier 3 is excluded). Everything runs in the default analysis image using `workspace/snapshot/` headers/libraries; never pass `-TargetPackages`.

The `selftest` Make target (prerequisite of `fuzz`) verifies the E-ACSL toolchain via `templates/eacsl_canary/canary.c` -> `workspace/reports/eacsl_selftest.json`. One-off check:

```text
python3 /opt/framac-pipeline/scripts/run_eacsl_fuzz.py selftest
```

If `selftest` fails (`compiled`, `no_gmp_only`, `instrumented_binary`, `benign_input_clean`, `detects_overflow`, `detects_uninitialized`), `campaign --engine auto` falls back to sanitizers (`eacsl_selftest_failed`). Inspect `checks` and `compile_log` before touching harnesses.

---

## Step 2 — Run Phase 1 with Make (no subagents)

Run all Fuzz stages sequentially before `/framac-eva` (**no Fuzz/Eva overlap**, so leases and `/framac-cache` never contend):

1. Generate the Makefile once: `python3 /opt/framac-pipeline/scripts/pipeline_make.py gen`.
2. Compile and cache every module (exact full path fills the shared cross-run cache, `docs/guides/resources-and-caching.md` Section 5):
   `python3 /opt/framac-pipeline/scripts/pipeline_make.py run build`
   Under `--engine auto`, `build` compiles both `<out-bin>.e-acsl` and `<out-bin>.san` and records them in `workspace/build/<mod>.build.json` (`binaries`, `sanitizer_compile`).
3. Run the standalone harness smoke gate before fuzzing and Eva:
   `python3 /opt/framac-pipeline/scripts/pipeline_make.py run smoke`
   Runs `harness_smoke.py run` (`empty`, `zero64`, `exact_slots`, and seed probes on `.san` and `.e-acsl`) and records results via `phase0_gates.py record-smoke`. Unambiguous `harness_setup_fault` / pure-harness crashes are quarantined (`quarantined_cases`, passed to `fuzz`/`eacsl-fuzz` via `FRAMAC_FUZZ_SKIP_CASES`).
4. Run fast sanitizer exploration: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run fuzz`.
5. Run E-ACSL judgement and source coverage in parallel, then dynamic reachability (and under `--profile deep`, E-ACSL fuzzing):
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run judge coverage`
   - `python3 /opt/framac-pipeline/scripts/pipeline_make.py run reach-dynamic`
   - Under `--profile deep` only: `python3 /opt/framac-pipeline/scripts/pipeline_make.py run eacsl-fuzz`
6. Tune per module only where needed (`--fuzz-dict`, `--fuzz-budget`, `--fuzz-max-time`, `--fuzz-engine`), then re-run:
   ```text
   python3 /opt/framac-pipeline/scripts/pipeline_make.py params set --module <mod> --fuzz-dict <file> --fuzz-budget <cpu-seconds>
   ```
   When no `--fuzz-dict` is set (and `--no-auto-dict` is not passed), `scripts/fuzz_dictionary.py` extracts string literals, project object-like macros (`cc -E -dD`), and integer boundaries into `workspace/dicts/<mod>.dict`. Note: setting `--fuzz-engine eacsl` disables the fast sanitizer explorer and warns (use `--fuzz-engine auto` to restore dual-engine mode).

### Budgets & Explore / Judge Split

- **Sublinear fuzz budgets:** per-case budgets are `60 / 600 / 3600` CPU-seconds (`quick / standard / deep`) with a link-unit cap `min(3 * base_cap, round(base_cap * sqrt(max(1, cases / 12))))` where `base_cap` is `480 / 7200 / 43200`, floor 30 s. Effective workers clamp to `max(1, min(lease_workers, budget // 30))`. `-rss_limit_mb` is fixed at 2048 everywhere.
- **Explore (`fuzz` / `fuzz-%`):** runs `run_eacsl_fuzz.py campaign --build-json workspace/build/<mod>.build.json --profile <profile>` on `.san` (`discovering_step: "explore"`), spending 100% of budget in `quick`/`standard` and 4/5 in `deep`. Charges pure LibFuzzer execution time (`fuzz_s`). Multi-worker shared runs stop early on execution-counted plateaus (`min_execs_per_worker`: 1M/3M/10M; 0 new `cov` and `< 0.5%` `ft` over window `W`: 1.5M/4M/8M), recording `stopped_reason` (`budget | plateau | crash`) and `cpu_saved_s`.
- **Judge (`judge` / `judge-%`):** runs `run_eacsl_fuzz.py judge` on `.e-acsl` (`workspace/reports/judge/<mod>.json`). Replays seeds, imported corpora, explorer crashes, and grown corpus inputs in O(N) batches. Identifies the minimized coverage frontier via read-only `.san` `-merge=1` (Tier 1 caps 2,048 / 8,192 / 16,384) and fills Tier 2 overflow with case-stratified samples scaled to replay budgets (30 s / 120 s / 300 s, hard-capped at 16,384), recording `frontier_total`, `frontier_judged`, and `not_judged_by_case`. Every batch culprit is re-verified in a fresh process: batch-only failures go to `batch_state_only` (not candidates), while confirmed witnesses carry `discovering_step: "judge"`.
- **Deep E-ACSL fuzzing (`eacsl-fuzz`):** `--profile deep` only; spends remaining 1/5 budget on `.e-acsl` (`workspace/reports/eacsl-fuzz/<mod>.json`), skipping smoke-quarantined and judge-blinded cases (exiting `unspent_blinded` if all active cases are blinded).
- **Per-case blinding (`K_case = 16`):** a dispatch case hitting 16 consecutive 0-pass crashes is blinded (`partial_blinded` / `blinded`, `blinded_remedies`) so one broken case cannot starve the module. Non-dispatch fork mode stops early at 64 crashing jobs with `corp == 0`.

### Seeds, Imported Corpora & Keep-Going

- **Test seeds (`seed_harvest.py write --module <mod>`):** turns Phase 0 `workspace/seed_records/calls.jsonl` and opened data files into `workspace/seeds/<mod>/seed-*` matching `harness_<mod>.c` case layout (`workspace/reports/seeds/<mod>.json`).
- **Shipped corpora (`fuzz_assets.py write --module <mod>`):** writes mapped target corpora into `workspace/imported_corpus/<mod>/imp-*` (up to 20,000 inputs within `max_input_size`; `tf_<id>` modules keep native format, other modules prepend selector bytes). Shipped dictionaries append to `workspace/dicts/<mod>.extra.dict`.
- Check `seeds.status` (`ok | skipped | failed`) in the campaign report before tuning a module with an empty corpus.
- **Lifecycle cases:** `--api` harnesses include `kind: lifecycle` cases (constructor -> up to 8 byte-selected method calls -> destructor) to reach UAF, double-free, and call-after-error.
- **Dispatch selector & rounds:** harnesses with `<= 256` cases use 1 selector byte (`identity`); `257..4095` cases use 2 little-endian bytes (`identity16`); out-of-range selectors return `-1` (rejected by LibFuzzer). Dispatch campaigns run in CPU-second rounds, skipping crashing cases via `FRAMAC_FUZZ_SKIP_CASES` (or rebuild fallback) until `no_new_case`, `every_case_skipped`, or budget exhaustion. Non-dispatch harnesses use LibFuzzer `-fork` with `-ignore_crashes=1`. Modules interposing `system`/`popen` or failing multi-process startup fall back to single-process (`single_process_reason`). `--stop-on-first-crash` disables keep-going.

For a single module in guidance mode, check the Phase 0 gates first:

```text
python3 /opt/framac-pipeline/scripts/phase0_gates.py check --module <mod> --need reach,build_check
python3 /opt/framac-pipeline/scripts/seed_harvest.py write --module <mod>
python3 /opt/framac-pipeline/scripts/fuzz_assets.py write --module <mod>
python3 /opt/framac-pipeline/scripts/run_eacsl_fuzz.py campaign --module <mod> --sources <sidecar sources> workspace/harnesses/harness_<mod>.c --out-bin workspace/harnesses/fuzz_<mod> --corpus-dir workspace/corpus/<mod> --artifacts-dir workspace/crashes/<mod> --extra-corpus workspace/seeds/<mod> workspace/imported_corpus/<mod> --workers auto --fuzz-budget <cpu-seconds> --engine auto --cppflags='<sidecar cppflags> -I/opt/framac-pipeline/templates/acsl' --out-json workspace/reports/fuzz/<mod>.json
```

### E-ACSL Build & Runtime Notes

- **Two-stage build (`e-acsl-gcc -n` then `-C`):** automatically handles `fc_stubs`, `fc_compat_types.h`, `-D__FRAMAC_EACSL__`, `math.h` shim, `-Dregister=`, printer rewrites (`_Alignas`, forward array sizes/tags, misplaced fallthroughs, `static const union` workaround), `-e-acsl-full-mtracking`, `fuzz_init.c` (`.preinit_array` runtime init — harnesses must not define `LLVMFuzzerInitialize`), position-dependent link (`-fno-pie`), formal-parameter init, `--libc-replacements` + `--validate-format-strings` (with patched format runtime), variadic fallbacks, and the `errno`/libc-effects shim (`EACSL_LIBC_EFFECTS`).
- **Per-module opt-outs (recorded in `reduced_checks`):** `--no-fuzz-rte-initialized` (turns off `-rte-initialized` if uninstrumented external memory causes false alarms; Eva still checks statically) and `--no-fuzz-libc-checks` (turns off libc/format checks if untracked library pointers false-alarm).
- **Link repair:** automatically adds defining sources from the DAG/`build_only_functions` on undefined references, or generates aborting stubs in `link_stubs.c` on ambiguous/clashing definers (a `link_stub_aborts` hit is never a finding).
- **Crash attribution & heap limit:** unlocated E-ACSL crashes replay on `.san` (`failure_source: sanitizer_replay`, disable with `--no-attribution-replay`). E-ACSL's tracked heap zone is fixed at `1024 MiB` (`EACSL_HEAP_ZONE_MB`): hits exceeding it replay on `.san` and otherwise record `fuzz_eacsl_resource_limit` (a gap, not a pass).
- **Sanitizer-only modules:** GCC-fallback or `setjmp`/`longjmp` units use sanitizers only (`fuzz_engine_reason`). Phase 3 `guardrail` mode always uses E-ACSL. Never combine `-fsanitize=address` with E-ACSL in one binary.
- All fuzzer runs and replays execute inside the container through `sandbox_exec.py` (`sandbox_unavailable` means stop and rerun via the wrapper). References: `docs/references/e-acsl-quickref.md` and `e-acsl-gcc -h`.

### MetAcsl Security Properties in E-ACSL

When `workspace/reports/security_props.json` includes `eacsl` in `meta_engines` (`security_props.py run --meta-engines eacsl`, `docs/guides/security-properties.md`), `build`/`campaign`/`replay` compile module properties into `<out-bin>.security_meta.c` + `<out-bin>.security_meta.json` (`--security-props none` disables).
- Check `security_props` and `security_props_warnings`: `status: loaded` (active), `dropped`/`error` (rebuilt without properties -> `fuzz_meta_not_checked` evidence), `rejected` (untyped property skipped), `left_out` (`\precond` on harness-called function left to WP), `unplanned_instances` (report model/MetAcsl mismatch), `libc_contracts` / `libc_unchecked` (calls without E-ACSL libc contracts rely on WP/Eva).
- Violations carry `meta_property`, `obligation_class`, `line: 0`, `meta_location`, and location-independent fingerprint `<file>#<function>::meta_<property>::<hash>`; replays with `--binary` look for the sidecar next to the binary first.
- Failed preconditions (`kind: precondition`) with `harness_induced: true` go to `security_props_harness_induced` (not a finding); failed guards (`meta_guard`) file as ordinary `rte` alarms.

---

## Step 3 — Read Outcomes, Dynamic Reachability, and Ingest

`workspace/reports/fuzz/<mod>.json` statuses:

| Status | Meaning |
| :--- | :--- |
| `crash_found` | At least one reproducible/replayed `crash-*` artifact (`failure`: file, line, function, kind, alarm_kind, predicate). LSan leaks (`lsan_direct_leak`/`lsan_indirect_leak`, `memory_leak`, CWE-401) become candidates linking no ledger unit. |
| `timeout_found` / `oom_found` | Per-input timeout or RSS limit hit (termination/DoS lead). |
| `clean` | No failure within budget (or execution-counted plateau stop). Corpus becomes `/framac-wp`'s guardrail corpus. Functions with `executions: 0` get `fuzz_not_executed` instead of `fuzz_clean`. E-ACSL `fuzz_clean` is granted for executed functions when `judge/<mod>.json` finishes without `timeout`/`error`/`blinded`/`judged == 0` and has no `cap` gap, judged 100% of the frontier (`frontier_judged == frontier_total`), or has zero `not_judged_by_case` gap on every reaching case (otherwise `fuzz_not_judged`, `judge_partial_blinded`, or `judge_batch_state_only`). |
| `partial_blinded` / `blinded` / `unspent_blinded` | One or more dispatch cases hit `K_case = 16` consecutive 0-pass crashes (`partial_blinded`), all active cases blinded (`blinded`), or `eacsl-fuzz` skipped due to judge blinding (`unspent_blinded`). Never read as clean; inspect `blinded_remedies` and `smoke_skipped_cases`. |
| `fuzzer_error` / `compile_error` / `sandbox_unavailable` | Campaign incomplete; never read as clean. `toolchain_startup_error` and smoke-quarantined artifacts record `fuzz_startup_error` / `harness_smoke_quarantined` instead of candidates. |
| `engine_errors` (any status) | One engine failed in a merged report; records `fuzz_fuzzer_error` alongside the other engine's results. |
| `insufficient_memory` | Memory lease below LibFuzzer's requirement at fixed `-rss_limit_mb`; nothing ran. |
| `not_run` | Missing report for an expected module (recorded by `ingest`). |

### Coverage & Dynamic Reach Gate

`workspace/reports/coverage/<mod>.json` (`run_eacsl_fuzz.py coverage`, plain Clang source coverage) records per-function `executions`, `regions`, and `uncovered_lines`. Statuses: `ok`, `partial` (`inputs.not_replayed > 0` treated as unmeasured so gaps are not reopened), or `no_inputs`/`compile_error`/`coverage_error`/`sandbox_unavailable` (unmeasured).

- `reach-dynamic-<mod>` checks whether the corpus executed every DAG entry point (recording gaps in `phase0_gates.json` and `workspace/reports/harness_reach_dynamic.json`). A dynamic gap does not stop fuzz/Eva, but `ledger.py gate-reach` blocks the module's planned units out of WP (`dynamic_reach_gap: <entry points>`) until closed.
- A reproducible crash on the current harness (`harness_digest` + `dispatch_case_count`) counts as execution when its replay proves the entry point ran. Unmeasured modules exit 2 without reopening the gate (e.g. every input crashes on a real bug — do not exempt for that).
- Public header `static inline` functions (`header_api`) are reported informatively (`header_api_unexecuted`) without gating. When trust metadata or `api_auto_exempt` is present, `check_dynamic` emits `threat_model_coverage` (rendered in `REPORT.md` when gaps exist).
- **Fixing vs exempting gaps:** try recorded seeds, imported corpora, dictionaries, higher budget, and direct dispatch cases before exempting. Exempt only entry points that genuinely cannot be driven from bytes (live kernel socket/FD, unsafe process global, platform-only callback) via `harness_reach.py exempt --module <mod> --function <fn> --reason <why>` (which re-checks the gate). Never add constant-argument dummy cases. After any harness edit, run `pipeline_make.py run reach-gate` before re-running module targets.

### Ingest (parent only, after Fuzz and Eva finish)

```text
python3 /opt/framac-pipeline/scripts/pipeline_make.py run ingest
```

Ingests unseen fuzz, judge (`ledger.py ingest-judge`), deep `eacsl-fuzz`, and then Eva reports by content digest, writes `not_run` for missing modules, and runs `validate_artifacts.py run-dir .`:
- Identical failing sites across sanitizers, E-ACSL, and Eva collapse into one fingerprinted candidate in `candidates.json` (`observations` lists all detections; `replay-candidates --cross-engine` + `ledger.py link-related` link cross-engine hits). Matching units (including reached Tier 3 helpers) become `candidate`.
- Pure-harness faults (`failure_identity.is_pure_harness_crash`, zero target frames) are tagged `harness_self_fault: true` and auto-rejected by `ledger.py` as `harness_induced` (`pure_harness_stack_frame`) with zero LLM verifier dispatches.
- MetAcsl E-ACSL violations link `file#function::<class>` (preconditions link the `caller` unit); `harness_induced: true` makes no candidate; `unplanned_instances` link no unit; `meta_guard` files as `rte`.

Scaffold a schema-valid verifier result for a candidate:

```text
python3 /opt/framac-pipeline/scripts/ledger.py scaffold-verifier --fingerprint <fp> --decision confirmed --agent-id verifier-1 --out agents/verifier-1/scratch/result.json
```

If Phase 3 WP is explicitly skipped in a `quick` run, close remaining `planned` units before marking `complete`:

```text
python3 /opt/framac-pipeline/scripts/ledger.py close-remaining --reason "quick_profile_wp_not_scheduled: Phase 3 WP not run in quick profile"
```
