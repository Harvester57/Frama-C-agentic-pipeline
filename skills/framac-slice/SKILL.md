---
name: framac-slice
description: >-
  Phase 0 of the Frama-C verification pipeline. Initializes the run's
  workspace/ shadow overlay from the read-only target, captures the target's
  own build from a user-confirmed recipe (stops and asks when it does not
  build), parses every link unit with Frama-C into the Phase 0 model
  (functions, direct and indirect call edges, API entry points, GCC fallback
  for units Frama-C cannot parse), records seed inputs from the target's tests,
  imports the fuzz targets and corpora the target ships,
  marks the trust boundary from the build and the structured threat model,
  writes the call-graph DAG (link units as modules, bottom-up waves, risk tiers
  from trust, unit split), generates the MetAcsl security properties (Layers
  3-6), generates per-module dual-use harnesses (Eva + E-ACSL LibFuzzer), gates
  them on reachability and on a working E-ACSL build, and seeds the coverage
  ledger.
argument-hint: "<target-dir> [--run-dir <dir>]"
---

# /framac-slice

Turns a C codebase into link-unit modules, dual-use harnesses, topological waves, and a seeded coverage ledger inside the run directory.

All commands run through the wrapper with `/framac-run` as working directory and `/target` mounted read-only:

```powershell
# Windows (PowerShell)
$env:PYTHONIOENCODING="utf-8"
& ".\wrappers\framac-docker.ps1" -TargetDir "<target-dir>" -RunDir "<run-dir>" -BuildIfMissing "<command>"
```

```bash
# Linux / macOS (POSIX)
./wrappers/framac-docker.sh --target "<target-dir>" --run-dir "<run-dir>" --build-if-missing -- "<command>"
```

Use full `/opt/framac-pipeline/scripts/<script>.py` paths. Default image: `framac-analysis:latest` (no target packages). Use `-BuildImage` (`--build-image`) for target build/tests and `-CodeQL` (`--codeql`) only when CodeQL is enabled.

---

## Step 1 — Initialize the Shadow Overlay Workspace

```text
python3 /opt/framac-pipeline/scripts/workspace_overlay.py init --target /target --overlay workspace
```

- Target is never modified. If the target changed since capture, `init` fails: start a new run directory.
- `overlay_meta.json` reports `skipped_pipeline_output` (old run directories inside the target; ask user to move them) and `crlf_scripts` (Windows CRLF checkout scripts that fail in Linux containers; show `warnings` to user before build capture).

### Step 1b — Build Recipe and Build Capture

Phase 0 requires a working target build; there is no fallback inventory.

1. **Recipe:** Check `run_metadata.py show`. If `build` is missing, run `python3 /opt/framac-pipeline/scripts/build_capture.py propose` and ask the user to confirm or correct the build command, working directory, Debian packages, env/flags, and test command. Never record an unconfirmed recipe:
   ```text
   python3 /opt/framac-pipeline/scripts/run_metadata.py set-build --command "<cmd>" [--workdir <dir>] [--package <pkg>]... [--env KEY=VALUE]... [--test-command "<cmd>"] [--install-command "<cmd>"] [--snapshot-extra <abs path>]... [--origin user|agent_confirmed]
   ```
2. **Capture:** Run in the build image on the scratch volume (`phase-dynamic`), passing recipe packages via `-TargetPackages` / `--target-packages` (never pass `-TargetPackages` to analysis-image steps):
   ```powershell
   & ".\wrappers\framac-docker.ps1" -TargetDir "<target-dir>" -RunDir "<run-dir>" -BuildImage -Scratch [-TargetPackages "<pkg1> <pkg2>"] "python3 /opt/framac-pipeline/scripts/build_capture.py run"
   ```
   ```bash
   ./wrappers/framac-docker.sh --target "<target-dir>" --run-dir "<run-dir>" --build-image --scratch --class phase-dynamic [--target-packages "<pkg1> <pkg2>"] -- "python3 /opt/framac-pipeline/scripts/build_capture.py run"
   ```
   Produces `workspace/reports/build_capture.json` (`units` with `unit_visibility` in `executable|plugin_so|public_lib|internal_convenience`, `exported_data_symbols`, `external_libs`, `compiles` with `includes_setjmp_h`/`defined_functions`/`probe_errors`, and `snapshot`) and exports headers, libraries, generated C sources (installed into `workspace/baseline/` and `workspace/work/`), and `framac_libc_gaps` to `workspace/snapshot/`.
3. **Stop on build failure (`exit 3`, `status: needs_build_recipe`):** show `diagnostics` (`first_error`, `missing_headers`, `candidate_packages`, `packages_not_installed`, `crlf_scripts`), ask the user for a corrected recipe, record with `set-build`, and re-run capture.
4. **Stop on unsupported architecture (`exit 5`, `status: unsupported_architecture`):** x86_64 Linux is the only supported platform. Show `diagnostics.instructions` and `architecture.host` / `architecture.unsupported` (e.g., `-m32` or cross-compiler flags) and ask for a native x86_64 recipe (never drop flags unilaterally). Non-x86_64-only targets are out of scope.

### Step 1c — Frama-C Model

Parse every non-test link unit in the analysis image on the scratch volume:

```powershell
& ".\wrappers\framac-docker.ps1" -TargetDir "<target-dir>" -RunDir "<run-dir>" -Scratch -Class phase-static "python3 /opt/framac-pipeline/scripts/phase0_model.py run"
```

```bash
./wrappers/framac-docker.sh --target "<target-dir>" --run-dir "<run-dir>" --scratch --class phase-static -- "python3 /opt/framac-pipeline/scripts/phase0_model.py run"
```

Produces `workspace/reports/phase0_model.json` (validated against `schemas/phase0_model.schema.json`): `functions` (keyed `file#name`, with `param_sizes`, `header_api`), `edges` (direct, type-matched indirect, threads, callbacks), `macro_aliases`, `thread_entries`, `concurrent`, `global_variables`, `unit_visibility`, `exported_data_symbols`, and `trust` (including `input_role`/`attacker_params`). Leave `--alias` off unless explicitly requested.

Check `units.<name>.parse.status`:
- `ok`: parsed by Frama-C.
- `gcc_fallback`: Frama-C failed (`parse.error`); falls back to GCC `-fcallgraph-info`. Harnesses use sanitizers only; Eva and WP are blocked (`deferred` with `callgraph_fallback:`). Report every fallback unit to the user.
- If no unit parses (`exit 4`, `status: no_unit_parsed`): stop Phase 0 and report each unit's `parse.error`. Run `phase0_model.py selftest` if the dump module fails to load.

### Step 1d — Trust Boundary

`phase0_model.py` runs `scripts/trust.py` to assign per-function `trust` (`value`: `untrusted|trusted`, `source`, `boundary`):
- **Library API:** marks `public_lib` exports and `plugin_so` vtable callbacks as untrusted (`default`, boundary); warns if `public_lib` exports or input-reader roots are absent from `THREAT_MODEL.md`.
- **Input path:** input-reader callers (`read`, `recv`, `fread`, `fgets`, `getenv`, ...), `main` with argv, and threat-model `input_sources` (plus everything they reach in the call graph) are untrusted (`call_graph`), propagating `input_role` (`entry`/`reader`) and `attacker_params`.
- **Threat model:** `trusted_callers` overrides to `trusted` (recording `overridden`). Everything else is `trusted` (`default`).

Validate `THREAT_MODEL.md` (fenced `framac-threat-model` JSON block, read from `workspace/THREAT_MODEL.md` else target root; override via `--threat-model PATH`) before modeling:

```text
python3 /opt/framac-pipeline/scripts/trust.py check-threat-model [PATH]
```

- `exit 0`: valid. `exit 1`: missing (`no_threat_model` recorded; report to user — Step 3 generates Layer 3 only). `exit 2`: invalid (fix errors).
- `phase0_model.py` pins the threat model's path and sha256; after editing it, re-run `phase0_model.py` (or `trust.py run --threat-model PATH`), then rebuild the DAG and security properties.
- **CodeQL (optional, open-source only):** ask the user to confirm open-source status before enabling:
  ```text
  python3 /opt/framac-pipeline/scripts/run_metadata.py set-codeql --enable --open-source --declared-by user
  # then in -Scratch -CodeQL -TargetPackages "<pkgs>":
  python3 /opt/framac-pipeline/scripts/codeql_trust.py run && python3 /opt/framac-pipeline/scripts/trust.py run
  ```

### Step 1e — Seeds From the Tests

Run in the build image on the scratch volume after Step 1c:

```powershell
& ".\wrappers\framac-docker.ps1" -TargetDir "<target-dir>" -RunDir "<run-dir>" -BuildImage -Scratch [-TargetPackages "<pkg1> <pkg2>"] "python3 /opt/framac-pipeline/scripts/seed_harvest.py record"
```

Relinks executables with `-Wl,--wrap` API recorders, runs the test command (or non-test executables once with no args if no test command exists) in the sandbox under `strace`, and writes `workspace/seed_records/calls.jsonl`, `workspace/seed_records/traces.jsonl` (per-context segments for `--api` sequence cases), up to 64 opened data files, and `workspace/reports/seed_harvest.json`. A failing test suite is a warning, not an error.

Once capture, model, optional CodeQL, and seed recording finish, remove the scratch volume with `-RemoveScratch` (`--remove-scratch`) and no command.

### Step 1f — Shipped Fuzz Targets and Corpora

In the analysis image:

```text
python3 /opt/framac-pipeline/scripts/fuzz_assets.py discover
python3 /opt/framac-pipeline/scripts/fuzz_assets.py map --corpus <id> --fuzzer <id>              # or:
python3 /opt/framac-pipeline/scripts/fuzz_assets.py map --corpus <id> --function <fn> [<fn>...]
python3 /opt/framac-pipeline/scripts/fuzz_assets.py map --corpus <id> --ignore --reason '<why>'
python3 /opt/framac-pipeline/scripts/fuzz_assets.py import
```

`discover` finds shipped `LLVMFuzzerTestOneInput` files, `*_seed_corpus.zip`/corpus directories, `.dict`/`.options`, and external corpora in `<run-dir>/inputs/corpora/<name>/` (`workspace/reports/fuzz_assets.json`). OSS-Fuzz names pair automatically; map remaining corpora manually to a fuzzer, API functions, or `--ignore` with a reason. `import` copies mapped corpora content-addressed into `workspace/fuzz_assets/corpora/<id>/` (caps: 1 MiB/input, 20,000 inputs, 256 MiB/corpus).

---

## Step 2 — Build the Call-Graph DAG, Waves & Risk Tiers

```text
python3 /opt/framac-pipeline/scripts/build_callgraph_dag.py --target workspace/work --out workspace/reports/callgraph_dag.json
```

Builds one `link_unit` module per non-test library/executable (`required_sources`, `cppflags`, `force_includes`, `ldflags`, `candidate_entry_points`, `unit_visibility`, `threat_model_entries`, `deferred_non_attacker_entries`, `concurrent`) plus directory sub-modules:
- **Visibility-scoped `candidate_entry_points`:** `executable` (`main` + `THREAT_MODEL.md` entries; internal helpers deferred), `plugin_so` (vtable callbacks from `exported_data_symbols` + threat-model entries), `internal_convenience` (static `.a` covered through consumers; no standalone harness required), `public_lib` (public exports aligned with `THREAT_MODEL.md`).
- **Sanitizer-only units:** GCC-fallback units (`eva_wp_blocked`) and units using `<setjmp.h>`/`setjmp`/`longjmp` receive `fuzz_engine: sanitizers` (`fuzz_engine_reason`).
- **Report to user:** `model.gcc_fallback_units`, `build_only_functions` (compiled by build, unseen by Frama-C), `model_only_functions`, and DAG `warnings`.
- **Unit split (`scripts/unit_split.py`):** link units reaching `> 400` functions or `> 15,000` lines split into cluster sub-modules (`submodules.<unit>__<stem>`). Under `reach: address_flow` (default when dump-schema-6 facts exist with no GCC fallback), clusters record exact `build_sources`, `globals`, and `link_stubs` (aborting stubs in `link_stubs.c` so `FRAMAC_LINK_STUB_CALLED` classifies as a pipeline reach defect, never a target finding; [`docs/plans/unit-split-address-flow.md`](../../docs/plans/unit-split-address-flow.md)). Adjust limits with `--split-max-functions` / `--split-max-lines`; inspect with `unit_split.py show`.

Check tiers with `python3 /opt/framac-pipeline/scripts/tiers.py summary`:

| Risk Tier (checked in order) | Function rule (`tiers.py`) | Verification Route |
| :--- | :--- | :--- |
| **Tier 3** | No untrusted path; or internal scalar helper (not boundary, no loop, no pointer param/return/cast, no indirect call, not variadic, complexity `<= 2`) | Phase 2 (`Eva`) + Phase 3 WP on `rte` only (`L2–L6` deferred). **Deferred under `quick`** (excluded from Make; all units seeded `deferred`). |
| **Tier 2** | On an untrusted path, and heap-allocates or is recursive | Phase 1 (`E-ACSL + Fuzz` with dict) + Phase 2 (`Eva`) + Phase 3 WP |
| **Tier 1B** | On an untrusted path, writes/formats bounded output buffer without reading it | Phase 1 (`E-ACSL + Fuzz`) -> Phase 2 (`Eva`) -> Phase 3 (`WP` + Layer 5) |
| **Tier 1A** | Any other function on an untrusted path (parsers, validators, trust boundary) | Phase 1 (`E-ACSL + Fuzz`) -> Phase 2 (`Eva`) -> Phase 3 (`WP` + Layers 1–6) |

A module inherits its most demanding function's tier.

---

## Step 3 — Stub External Libraries & Generate Security Properties

- **In-repo callees:** compile sibling `required_sources` together rather than stubbing them.
- **External library stubs (`workspace/stubs/`):** never give an external function a dummy C body `{ return 0; }` under `__FRAMAC__`. Run `python3 /opt/framac-pipeline/scripts/pipeline_make.py run stubs` (`stub_gen.py run` -> `workspace/reports/stubs.json`). Report any `undeclared` glibc functions/macros to the user (they belong in `templates/fc_stubs/fc_compat_types.h`). For each header with `draft`/`incomplete` functions called by Tier 1A/1B/2 modules, spawn a stub author subagent using `python3 /opt/framac-pipeline/scripts/stub_gen.py brief --header workspace/stubs/<name>` ([stub_author_brief.md](./stub_author_brief.md)), then run `pipeline_make.py run stubs stub-check` (`stub_check.py run` -> `workspace/reports/stub_check.json`). A failed ABI check or `violated` dynamic contract blocks calling modules until fixed (`inconclusive` on fabricated/untracked library memory is a warning only).
- **Network/IPC boundary stubs for fuzzing:** put `extern` declarations in a `.h` and definitions in one `.c`, injecting `fuzz_buf` on every call (never gate on a one-shot `static int calls` counter).

Generate Layer 3–6 security properties once per run before seeding ([security-properties.md](../../docs/guides/security-properties.md)):

```text
python3 /opt/framac-pipeline/scripts/security_props.py run
```

Writes `workspace/reports/security_props.json` covering `l3_frame`, `l3_isolation` (`assets`), `l4_auth_state` / `l4_auth_required` (`auth_gates`), `l4_invariant` (`invariants`), `l4_call_rule` (`call_rules`), `l5_sanitized` (`output_sinks`, including format-string `L5_sanitized_format_*`), and `l6_wiped` / `l6_no_leak` (`secrets`; `--eva-taint` adds Eva taint checks). Without a threat model, only `l3_frame` is generated. Inspect `warnings`, `unchecked`, and `declared_callees.no_assigns` (fill stub `assigns` and re-run `security_props.py run` to close missing assigns). Stops with exit 2 on invalid threat model or exit 1 if the threat model changed since Step 1c.

---

## Step 4 — Generate Dual-Use Module Harnesses

For each Tier 1A/1B/2 module (whole link unit, directory sub-module, cluster sub-module, or `--scope-file` sub-module):

```text
python3 /opt/framac-pipeline/scripts/generate_harness.py --module <mod> [--unit <unit>] --sources <required_sources...> --header <mod.h> --entry-fn <entry_fn> --entry-style <buffer_len|c_string|global_buffer|struct_arg|void_call|auto_prototype|custom|argv|stdin|dispatch> [--auto-args] [--dispatch-case '<stmts>']... [--ldflags='<-lfoo ...>'] --max-size 1500 --out-dir workspace/harnesses
```

`harness_<mod>.json` is the single source of truth for `sources`, `scope_files`, `cppflags`, `ldflags`, `include_source`, and `reachability` (`schemas/harness_sidecar.schema.json`). The generator applies unit `ldflags`, `force_includes`, and quoted string `-D` macros automatically; flags outside the build allowlist (`-fplugin`, `-B`, `-fuse-ld`, `-Wl,`) exclude the module from Make.

### Supported `--entry-style` Modes

- `buffer_len` (default), `c_string`, `global_buffer` (`--global-buf`/`--global-len`), `struct_arg` (`--struct-type`), `void_call`, `auto_prototype` (`--auto-args`), `custom` (`--call-expr` / `--eva-expr` / `--fuzz-expr`, `--null-terminate`, `--extra-include`).
- `argv` (default for `--entry-fn main`): renames `main` via `-Dmain=__framac_target_main`, models `argc`/`argv` in Eva, passes NUL-terminated `argv[1]` in LibFuzzer.
- `stdin` (explicit): feeds each LibFuzzer input via a clean pipe (`< 64 KiB`) and Frama-C stdin model in Eva.
- `dispatch`: repeatable `--dispatch-case '<stmts>'` (1 selector byte `identity` for `<= 256` cases; 2-byte LE `identity16` for `257..4095` cases; split with `--scope-file` above 4096). Keep unrelated calls in separate cases; never `return` from a case; use `FRAMAC_FUZZ_REJECT()` for input-length rejections.
- `--api` (recommended starting point for multi-entry libraries; no `--sources`/`--entry-fn`/`--entry-style`): generates a whole-API `dispatch` harness via `scripts/api_harness.py` using the Phase 0 model, clang AST layouts, Step 1e traces, and `scripts/variadic_calls.py`:
  - Auto-binds scalars, `{ptr, len}` slices, `_Alignas(16)` buffers, struct initializers/destructors, opaque handles (with backend-matched constructors and lifecycle cases), variadic literal call sites, recorded call sequences, and stateful opener/closer prefixes; skips path-taking and refcount-only helpers into `api_skipped`; initializes BSD `TAILQ_HEAD`/`STAILQ_HEAD` lists.
  - **Threat-model & schema binding:** auto-exempts non-attacker functions and `trusted_callers` (`api_auto_exempt`); binds trusted pointers/structs via `const` global schema instances (up to 4 per type), widened by-value/schema-taking builders, or fixed `_Alignas(16)` caller-storage scratch arrays (auto-exempting trusted parameters with no instance); binds trusted `char *` labels to recorded literals or `"a"`; retains module-local context configurators in recorded sequences when sharing a context with an entry point.
  - Use `FRAMAC_FUZZ_COPY(fuzz_buf, fuzz_off)` for copied scalars/structs in `custom` cases. Append custom cases for `api_skipped` functions via `--api --dispatch-case '<one line of C>'`.
- **Target fuzz harnesses (`tf_<id>`):** for each `usable` C fuzzer in `fuzz_assets.json`:
  ```text
  python3 /opt/framac-pipeline/scripts/generate_harness.py --module tf_<id> --unit <unit> --target-fuzzer <work_path> --target-fuzzer-id <id> --sources <unit required_sources...> --header none --cppflags='<unit cppflags>' --out-dir workspace/harnesses
  ```
  Passing `tf_*` modules receive first-class static and dynamic reach credit for their link unit (`covered_by_target_fuzzers`), are fuzzed and coverage-measured (never run in Eva), and fail the reach gate if they reach zero DAG functions (`target_fuzzer_reaches_nothing`). Skip fuzzers requiring external C++/network code and note why.

### Harness Rules & Auto-Prelude

- **Auto-prelude (on by default; `--no-auto-prelude` disables):** runs `clang -fsyntax-only` up to 3 rounds to prepend missing prerequisite headers and extracts target `feature_macros`. Unresolved symbols fail the reach gate (`harness_prelude_unresolved`) until resolved via `-I` or manual `--header`/`--extra-include`.
- Use `--include-source` if `entry_fn` is `static`; use `--stubbed-callee <fn>` for `#ifndef __FRAMAC__` linker stubs.
- Never pass raw LibFuzzer `data` (use `fuzz_buf`), never define `LLVMFuzzerInitialize` (conflicts with `fuzz_init.c`), never redefine target symbols, and always respect callee contracts. Verify clean Frama-C parsing (`frama-c -machdep gcc_x86_64 ... -kernel-warn-key annot-error=abort`).

### Step 4b — Harness Reachability Gate

```text
python3 /opt/framac-pipeline/scripts/harness_reach.py check
```

Writes `workspace/reports/harness_reach.json` and records harness/DAG digests in `workspace/reports/phase0_gates.json`. Checks that harnesses directly call every `candidate_entry_points` function (or via `static inline` wrappers; `argv`/`stdin` count transitive calls from `main`). `internal_convenience` archives covered by consumers, passing `tf_*` modules (`covered_by_target_fuzzers`), and `api_auto_exempt` entries are accepted automatically.

On exit 1 (`gaps` or `reached_only_through`):
1. Regenerate with `--api` (plus `--dispatch-case` for `api_skipped` functions) or add dispatch cases respecting callee contracts, then re-run `harness_reach.py check`.
2. Exempt only entry points that genuinely cannot be driven from bytes (live socket/FD, unsafe process global, platform callback):
   ```text
   python3 /opt/framac-pipeline/scripts/harness_reach.py exempt --module <mod> --function <fn> [--function <fn2> ...] --reason '<why>'
   ```
   (Omit `--function` to exempt a whole non-target module such as an example program.) Proceed only when `check` exits 0. Re-run `check` after any harness edit or DAG rebuild.

---

## Step 5 — Seed the Coverage Ledger, Build-Check, Smoke Gate, and Checkpoint

```text
python3 /opt/framac-pipeline/scripts/ledger.py seed --dag workspace/reports/callgraph_dag.json [--profile <quick|standard|deep>] [--scope <repo-relative path>]... [--security-props workspace/reports/security_props.json]
python3 /opt/framac-pipeline/scripts/validate_artifacts.py run-dir .
python3 /opt/framac-pipeline/scripts/checkpoint.py init state --target /target
python3 /opt/framac-pipeline/scripts/pipeline_make.py gen
python3 /opt/framac-pipeline/scripts/pipeline_make.py build-check
```

- `pipeline_make.py run seed` runs `reach-gate`, `security-props`, `ledger.py seed`, `validate_artifacts.py`, and `checkpoint.py init`.
- `ledger.py seed` creates one unit per function x obligation class (`callgraph_fallback` and `header_unreached` seeded `deferred`; test-only functions omitted).
- `pipeline_make.py build-check` compiles every fuzzed module (cached for Phase 1) and exits 1 unless each non-sanitizer-only module built with E-ACSL (`workspace/reports/build_check.json`). Fix host-header parse errors via minimal stubs in `workspace/harnesses/include/` on `-I`, or if E-ACSL cannot support the module (e.g. `eacsl_gmp_symbol_unregistered`, `eacsl_static_const_union`, `eacsl_build_timeout`), record `pipeline_make.py params set --module <mod> --fuzz-engine sanitizers` (if `rewrite_missed: true`, also log in `docs/troubleshooting/harnesses-and-seeds.md`).
- When `build-check` passes with all reach gates current, it records `phase_done = 0` (`phase0_checkpoint: saved`). Never save the Phase 0 checkpoint by hand.

**Harness Smoke Gate (run after `build` and before `fuzz`/`eva`):**

```text
python3 /opt/framac-pipeline/scripts/pipeline_make.py run smoke
```

Runs `harness_smoke.py run` + `phase0_gates.py record-smoke` per module (`workspace/reports/smoke/<mod>.json`):
- `ok`: startup and all cases passed.
- `degraded`: unambiguous harness setup faults (`harness_setup_fault`) quarantined into `quarantined_cases` / `skip_cases_env` for Phase 1; genuine target crashes remain active as `candidate_warning`.
- `startup_error` / `failed` / stale digest: blocks `fuzz-<mod>`, `eacsl-fuzz-<mod>`, and `eva*` until fixed and re-run.
