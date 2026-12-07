# Soundness CI Prototypes (Prototypes 1, 2, 3 & 4)

- **Prototype 1 (Kernel Transfer-Function SMT Verifier & Domain API Probe):** [`./ocaml/transfer_probe.ml`](./ocaml/transfer_probe.ml), [`./src/soundness_ci/runner.py`](./src/soundness_ci/runner.py), [`./allowlist.json`](./allowlist.json), [`./ocaml/domain_api_probe.ml`](./ocaml/domain_api_probe.ml), [`./src/soundness_ci/api_probe.py`](./src/soundness_ci/api_probe.py), [`./api_probe_allowlist.json`](./api_probe_allowlist.json)
- **Prototype 2 (`share/libc` Vacuity, Builtin & Contract-Consistency Scanner):** [`./ocaml/libc_probe.ml`](./ocaml/libc_probe.ml), [`./src/soundness_ci/libc_audit.py`](./src/soundness_ci/libc_audit.py), [`./libc_allowlist.json`](./libc_allowlist.json)
- **Prototype 3 (Targeted Cross-Oracle Differential Fuzzer):** [`./src/soundness_ci/diff_fuzz.py`](./src/soundness_ci/diff_fuzz.py), [`./src/soundness_ci/diff_schema.py`](./src/soundness_ci/diff_schema.py), [`./src/soundness_ci/diff_generators.py`](./src/soundness_ci/diff_generators.py), [`./src/soundness_ci/diff_oracles.py`](./src/soundness_ci/diff_oracles.py), [`./src/soundness_ci/diff_minimize.py`](./src/soundness_ci/diff_minimize.py), [`./diff_allowlist.json`](./diff_allowlist.json)
- **Prototype 4 (Upstream Reproducer & Patch-Queue Regression Gate):** [`./src/soundness_ci/repro_gate.py`](./src/soundness_ci/repro_gate.py), [`../../opam/patches-manifest.json`](../../opam/patches-manifest.json), [`../../docs/upstream/frama-c/repro/`](../../docs/upstream/frama-c/repro/)
- **Cross-Shard Report Aggregator:** [`./src/soundness_ci/aggregate.py`](./src/soundness_ci/aggregate.py)
- **Unit Tests:** [`./tests/test_smt_encoder.py`](./tests/test_smt_encoder.py), [`./tests/test_runner.py`](./tests/test_runner.py), [`./tests/test_api_probe.py`](./tests/test_api_probe.py), [`./tests/test_libc_audit.py`](./tests/test_libc_audit.py), [`./tests/test_diff_fuzz.py`](./tests/test_diff_fuzz.py), [`./tests/test_repro_gate.py`](./tests/test_repro_gate.py), [`./tests/test_aggregate.py`](./tests/test_aggregate.py)
- **CI Workflow:** [`../../.github/workflows/soundness-ci.yml`](../../.github/workflows/soundness-ci.yml)
- **Pinned Toolchain:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`: Frama-C `34.0~beta`, OCaml `5.5`, `Z3 4.13.3`, `CVC5 1.1.2`)

This isolated prototype suite implements automated soundness, contract-consistency, differential-oracle, and patch-queue regression checks against Frama-C without modifying Frama-C or the production pipeline.

---

## CI Workflow Architecture ([`soundness-ci.yml`](../../.github/workflows/soundness-ci.yml))

The upgraded GitHub Actions workflow runs all four prototypes with shared image caching, stale-allowlist enforcement, artifact retention, and unified cross-shard reporting:

1. **`unit-tests`:** Runs `pytest`, `ruff check`, `ruff format --check`, `mypy`, `python tools/check_generated_text.py` over `prototypes/soundness-ci/**`, and validates all JSON allowlists.
2. **`prepare-image` (`needs: unit-tests`):** Builds `framac-analysis:latest` once with aligned GitHub Actions BuildKit caching (`cache-from: type=gha`, `cache-to: type=gha,mode=max`, matching `ci.yml`/`cd-container.yml`) so downstream analysis jobs reuse warmed layers instead of running concurrent cold builds.
3. **Parallel analysis jobs (`needs: [unit-tests, prepare-image]`):**
   - `reproducer-regression` (Prototype 4): Runs `--scope applied` on PR/push and `--scope all` on schedule/`workflow_dispatch` (togglable via `run_repro_gate`).
   - `domain-api-probe` (Prototype 1 OCaml API probe): Runs `--profile quick --fail-on-stale-allowlist` on PR/push and `--profile full --seed auto` on schedule (togglable via `run_api_probe`).
   - `transfer-function-smt` (Prototype 1 SMT verifier): Sharded matrix supporting `--domains` targeting and `--fail-on-stale-allowlist` on deterministic PR/push runs.
   - `share-libc-audit` (Prototype 2): Runs `--checks static,wp,eva,builtins`, using `--machdeps gcc_x86_64` with `--fail-on-stale-allowlist` on PR/push and `--machdeps gcc_x86_64,gcc_x86_32,ppc_32 --wp-provers qed,z3,alt-ergo --wp-timeout 3` on schedule.
   - `diff-fuzz` (Prototype 3): Sharded matrix supporting `--generators`, `--eva-configs` (`pr-matrix` on PR/push, `full-matrix` on schedule), `--native-asan`, and `--fail-on-stale-allowlist` on deterministic PR/push runs.
   - Every analysis job uploads its output directory (`report.json`, `summary.md`, `findings.jsonl`, `counterexamples/`, `reproducers/`) via `actions/upload-artifact` with `if: always()`.
4. **`aggregate-report` (`if: always()`):** Downloads all job and shard artifacts, runs [`./src/soundness_ci/aggregate.py`](./src/soundness_ci/aggregate.py) across all five tool report schemas (`transfer_function_smt`, `domain_api_probe`, `share_libc_audit`, `diff_fuzz`, `repro_gate`) to deduplicate findings and sum counts/timeouts/stale-allowlist items, publishes the unified Markdown summary to `$GITHUB_STEP_SUMMARY`, and uploads `aggregate_report.json` + `summary.md`.
5. **Targeted `workflow_dispatch` inputs:** Supports `domains`, `generators`, `eva_configs`, `run_repro_gate`, and `run_api_probe` for fast focused runs.

---

## Prototype 1: Kernel Transfer-Function SMT Verifier & Domain API Probe

### Part A: Transfer-Function SMT Verifier ([`transfer_probe.ml`](./ocaml/transfer_probe.ml) + [`runner.py`](./src/soundness_ci/runner.py))

1. **OCaml Transfer Probe ([`./ocaml/transfer_probe.ml`](./ocaml/transfer_probe.ml)):**
   Compiled on the fly with `ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel` and executed via `frama-c -no-autoload-plugins -load-module`. Sweeps 11 abstract-domain groups across curated boundary grids and optional seeded random samples, emitting exact JSONL records (preserving `int_set`, `int_interval` with congruence `rem`/`modu`, exact IEEE-754 hex bounds for `Single`/`Double` floats, `NaN`, `-0.0`/`+0.0`, and `truth` / `or_bottom` results):
   - `ival_arith`: `add_int`, `sub_int`, `mul`, `div`, `c_rem`, `neg_int`, `abs_int`, `scale_div` (C & Euclidean), `scale_rem` (C & Euclidean)
   - `ival_bitwise`: `bitwise_and`, `bitwise_or`, `bitwise_xor`, `bitwise_signed_not`, `bitwise_unsigned_not`, `shift_left`, `shift_right`, `extract_bits`
   - `ival_cast`: `cast_int_to_int` (8/16/32/64 signed & unsigned), `complement_int_under` (under-approximation)
   - `ival_comp`: `forward_comp_int` (`<`, `>`, `<=`, `>=`, `==`, `!=`)
   - `ival_bwd`: `backward_mult_int_left`, `backward_comp_int_left`
   - `fval_arith`: `add`, `sub`, `mul`, `div` (`Single` & `Double`, RNE)
   - `fval_unary`: `neg`, `abs`, `sqrt`, `floor`, `ceil`, `trunc`, `round` (`Single` & `Double`)
   - `fval_comp`: `forward_comp` (`Single` & `Double`)
   - `fval_bwd`: `backward_add`, `backward_sub`, `backward_comp_left_true`, `backward_comp_left_false`, `backward_is_finite`, `backward_is_infinite`, `backward_is_nan`
   - `fval_cast`: `forward_cast`, `backward_cast` (`Single <-> Double`)
   - `ival_float_cast`: `cast_int_to_float`, `cast_float_to_int`, `cast_float_to_int_inverse`, `cast_int_to_float_inverse`, `reinterpret_as_int`, `reinterpret_as_float`

2. **SMT-LIB2 Soundness-Negation Encoder ([`./src/soundness_ci/smt_encoder.py`](./src/soundness_ci/smt_encoder.py)):**
   Encodes each record as a quantifier-free SMT-LIB2 formula (`QF_LIA`, `QF_NIA`, `QF_BV`, or `QF_FP`) asserting the *negation* of soundness:
   - `unsat`: mathematically sound for every concrete input in the concretization.
   - `sat`: concrete counterexample witness proving an unsound transfer function.
   - Checks float32 bound exactness upfront and models Frama-C's `Fval.F.compare` total order (`-0.0 < +0.0`).

3. **Persistent Incremental Solver + Cross-Checker ([`./src/soundness_ci/solver.py`](./src/soundness_ci/solver.py)):**
   Streams queries per logic into parallel persistent `z3` (or `cvc5`) sessions using `(push 1)` / `(pop 1)` with sentinel framing and watchdog timeouts. Every `sat` counterexample is independently cross-checked in a fresh standalone subprocess of the secondary solver (`cvc5` by default) and saved as a standalone `.smt2` reproducer under `<out>/counterexamples/`.

4. **Allowlist, Stale-Entry Tracking & CI Exit Codes ([`./src/soundness_ci/runner.py`](./src/soundness_ci/runner.py)):**
   - Records `"tool": "transfer_function_smt"` and `stale_allowlist` in `report.json` and `summary.md`.
   - Exit `0`: all checks sound (or only allowlisted known upstream bugs via `--allowlist`).
   - Exit `1`: at least one unexpected soundness counterexample, `unknown`/`timeout` when `--fail-on-unknown` is passed, or unused allowlist entries on deterministic runs when `--fail-on-stale-allowlist` is passed.
   - Exit `2`: harness or solver error.

### Part B: Fast OCaml Kernel & Eva Domain API Probe ([`domain_api_probe.ml`](./ocaml/domain_api_probe.ml) + [`api_probe.py`](./src/soundness_ci/api_probe.py))

Directly tests OCaml lattice laws, abstract-memory invariants, and exception/crash freedom across Frama-C kernel and Eva modules without SMT overhead, writing JSONL records (`{id, group, op, check, status, detail, witness}`) and `report.json` (`"tool": "domain_api_probe"`):

- **`cvalue_lattice`:** `Ival.narrow` inclusion soundness (including `{0}` vs `{-0.0}`), `Ival.widen` soundness and mixed Int/Float crash freedom, `Ival.cast_int_to_float_inverse` on `Ival.Set`, `Cvalue.V` / `Cvalue_forward` / `Cvalue_backward` crash freedom on type-punned `Ival.Float`, and `Cvalue_forward.assume_pointer` on non-zero floats.
- **`offsetmap_model`:** `V_Or_Uninitialized.widen` lattice law, `V_Offsetmap.paste_slice` / `update_under`, `Locations.overlaps ~partial:true`, `Lmap` / `Cvalue.Model` bindings and merges, `Lmap_bitwise`, `Base.offset_for_validity`, `Memory_zone.of_bases`, and `Alarmset.combine` canonicality.
- **`eva_domains_api`:** `Eva__Equality.Set.union` / `Set.choose` partition invariants and `Offsm_value` checks (`merge_list`, `read_bit`, `bnot`).
- Supports `--profile {quick,full,fuzz}`, `--groups`, `--seed` (`42` or `auto`), `--allowlist` ([`./api_probe_allowlist.json`](./api_probe_allowlist.json)), `--fail-on-stale-allowlist`, and `--dry-run`.

### Prototype 1 Reproducible Commands

#### 1. Run Host Unit Tests & Hygiene Checks (PowerShell)

```powershell
$env:PYTHONIOENCODING="utf-8"
py -m pytest prototypes/soundness-ci/tests -n auto
py -m ruff check prototypes/soundness-ci/src prototypes/soundness-ci/tests
py -m ruff format --check prototypes/soundness-ci/src prototypes/soundness-ci/tests
py -m mypy prototypes/soundness-ci/src prototypes/soundness-ci/tests
py tools/check_generated_text.py (Get-ChildItem -Recurse -File prototypes/soundness-ci -Include *.py,*.md,*.sh,*.c,*.h).FullName
```

#### 2. Run Transfer-Function SMT Verifier Against `framac-analysis:latest` (Deterministic PR Grid)

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.runner `
  --mode container `
  --image framac-analysis:latest `
  --profile quick `
  --workers 4 `
  --timeout-ms 2000 `
  --allowlist prototypes/soundness-ci/allowlist.json `
  --fail-on-stale-allowlist `
  --out C:/tmp/soundness-ci-out
```

#### 3. Run Time-Budgeted Randomized Fuzzing (Fresh Seed per Run)

Compiles `transfer_probe.ml` once, runs the baseline grid (omit `--fuzz-only` to keep it, or pass `--fuzz-only` to jump straight into randomized waves), and loops fresh all-domain randomized waves until `--budget-seconds` expires:

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.runner `
  --mode container `
  --image framac-analysis:latest `
  --fuzz-only `
  --seed auto `
  --budget-seconds 120 `
  --wave-size 10 `
  --workers 4 `
  --timeout-ms 2000 `
  --allowlist prototypes/soundness-ci/allowlist.json `
  --out C:/tmp/soundness-ci-fuzz
```

#### 4. Run Domain API Probe (`api_probe.py`)

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.api_probe `
  --mode container `
  --image framac-analysis:latest `
  --profile quick `
  --groups all `
  --allowlist prototypes/soundness-ci/api_probe_allowlist.json `
  --fail-on-stale-allowlist `
  --out C:/tmp/soundness-ci-api-probe
```

#### 5. Run Directly Inside `framac-analysis:latest` (CI / Local Mode)

```bash
PYTHONPATH=/soundness-ci/src python3 -m soundness_ci.runner \
  --mode local \
  --probe-ml /soundness-ci/ocaml/transfer_probe.ml \
  --profile quick \
  --workers 4 \
  --timeout-ms 2000 \
  --allowlist /soundness-ci/allowlist.json \
  --fail-on-stale-allowlist \
  --out /tmp/soundness-ci-out
```

### Prototype 1 Calibration Results (`framac-analysis:latest`, `34.0~beta`)

Measured with `--profile quick --seed 42 --workers 4 --timeout-ms 2000` (`z3` primary, `cvc5` cross-check and fallback):

- **Wall time:** `86.48s` (probe `0.40s`, SMT verification `86.08s`)
- **Totals:** `8,851` checked -- `8,798` sound (`1,459` trivial), `45` allowlisted unsound/crash (`39` SMT counterexamples independently confirmed `cvc5:unsound` + `6` captured kernel `AbortFatal` crashes), `0` unexpected unsound, `0` unknown, `8` timeout (`3` `fval_div` + `5` `fval_sqrt`), `0` error.
- **Confirmed kernel bugs surfaced in `--profile quick` (all tracked in [`./allowlist.json`](./allowlist.json)):**
  1. `ival_backward_mult_int_left` (`20` cases): re-confirms known upstream bug `89` (`src/kernel/services/abstract_interp/ival.ml` passing `Z.one` instead of `Z.minus_one` when `right` straddles `0`).
  2. `fval_backward_cast` (`4` cases, **newly discovered**): `Float_interval.backward_cast ~src:Double ~dst:Single` (`float_interval.ml:1100-1101`) applies `F.next_float Double (-inf) -> -DBL_MAX` and `F.prev_float Double (+inf) -> +DBL_MAX`, dropping `+/-inf`. Reproduces end-to-end in `frama-c -eva -warn-special-float none`, where Eva proves `assert d != -INFINITY;` `Valid` and eliminates a reachable NULL-pointer dereference as dead code.
  3. `ival_complement_int_under` (`3` cases, **newly discovered**): `Int_interval.complement_under` (`int_interval.ml:398-402`) computes `inject_range (Z.succ e) max` without clamping `Z.succ e` to `>= min` (or `Z.pred b` to `<= max`), returning out-of-type values such as `[-1..255]` for `u8` on `{-2}`.
  4. `ival_c_rem` (`12` cases, **newly discovered by CI fuzzing**): `Int_interval.c_rem` (`int_interval.ml:641`) checks `if Z.is_zero max2 then Bottom` instead of checking both bounds are zero, returning `Bottom` for any bounded `Int_interval` divisor with `min2 < 0` and `max2 = 0` (such as `[-10..0]`). Reproduces end-to-end in E-ACSL (`e-acsl-gcc`), causing silent 32-bit overflow miscompilation of valid quantifiers (`-1000000 <= y < 0`).
  5. `fval_backward_add` / `fval_backward_sub` (`2` + `4` crash cases, **newly discovered by CI fuzzing**, crash-only allowlist): `Float_interval.backward_add_one` (`float_interval.ml:798-805`) computes `(-inf) - (-inf) = -nan` when `result` has lower bound `-DBL_MAX`/`-FLT_MAX` and `other` is `{-inf}` (or `{-inf;NaN}`); `Cmp.le (-nan) (+inf)` is true under `float_compare_total`, triggering `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"`. Only `CRASH` verdicts are allowlisted; any non-crash SMT soundness counterexample still fails CI.

---

## Prototype 2: `share/libc` Vacuity, Builtin & Contract-Consistency Scanner

Audits every public C/POSIX header under `$(frama-c -print-share-path)/libc/` (`112/114` parseable headers, `1,158` specified functions) across one or more target machdeps (`--machdeps`, default `gcc_x86_64`, e.g. `gcc_x86_64,gcc_x86_32,ppc_32`) using four complementary checks:

1. **Static typed-AST checks ([`./ocaml/libc_probe.ml`](./ocaml/libc_probe.ml)):**
   - `missing_reads_on_axiomatic_pred`: state-dependent abstract predicates/functions (`l_labels <> []`) with `LBnone`.
   - `assigns_from_fc_global_addr`: `assigns *formal_ptr \from ... &__fc_*`.
   - Advisory hygiene: `unbounded_range_in_spec` (`(0..)` / `(..)`) and `missing_assigns_on_spec`.
2. **WP contract vacuity & contradiction checks (`frama-c -wp -wp-prop pre_unsat,post_unsat`):**
   - Generates per-function and per-behavior wrappers with `/*@ check pre_unsat: \false; */` before the call and `/*@ check post_unsat: \false; */` after.
   - `wp_pre_unsat`: precondition/behavior `assumes` is itself unsatisfiable.
   - `wp_post_unsat`: preconditions are consistent, yet `requires + assigns + ensures` proves `\false`.
   - `wp_spec_error`: WP aborts directly on a `FRAMAC_SHARE/libc` contract (`Invalid infinite range`, etc.).
3. **Eva call-feasibility & postcondition checks (`frama-c -eva`):**
   - Generates a batched `switch (__sel)` harness per header with initialized synthetic buffers, non-null handler struct variants, and reentrant `*_r` output-pointer checks.
   - Detects `eva_ensures_false`, `eva_post_call_dead` (zero red preconditions), `eva_outptr_never_matches_buf` (`*_r`), and `eva_spec_error` (`FRAMAC_SHARE/libc` User Errors).
4. **Eva builtin consistency checks (`--checks builtins`):**
   - Targets builtin-backed headers (`string.h`, `stdlib.h`, `wchar.h`) and compares `frama-c -eva -eva-builtins-auto` against spec-only `frama-c -eva -eva-no-builtins-auto` on the generated Eva harness.
   - Flags `eva_builtin_crash` (internal/fatal crash), `eva_builtin_error` (new User Error under builtins), `eva_builtin_dead_post_call` (reachable post-call point becomes dead when builtins are enabled), and `eva_builtin_invalid_assertion` (assertion proved `Invalid` under builtins that spec-only keeps reachable).
5. **Multi-machdep attribution & stale-allowlist enforcement:**
   - `--machdeps gcc_x86_64,gcc_x86_32,ppc_32` iterates checks per machdep (keeping `gcc_x86_64` keys backwards-compatible and tagging non-default findings with `@<machdep>` and a `Machdep` table column in `summary.md` to pinpoint 32-bit `SIZE_MAX`, alignment, and big-endian defects).
   - Records `"tool": "share_libc_audit"` and `stale_allowlist` in `report.json` and `summary.md`, exiting `1` when `--fail-on-stale-allowlist` is passed and any allowlist entry has 0 hits.

### Prototype 2 Commands

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.libc_audit `
  --mode container `
  --image framac-analysis:latest `
  --headers all `
  --checks static,wp,eva,builtins `
  --machdeps gcc_x86_64 `
  --wp-provers qed,z3 `
  --wp-timeout 1 `
  --workers 4 `
  --allowlist prototypes/soundness-ci/libc_allowlist.json `
  --fail-on-stale-allowlist `
  --out C:/tmp/soundness-ci-libc
```

Multi-machdep schedule sweep (64-bit, 32-bit, big-endian PowerPC):

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.libc_audit `
  --mode container `
  --image framac-analysis:latest `
  --headers all `
  --checks static,wp,eva,builtins `
  --machdeps gcc_x86_64,gcc_x86_32,ppc_32 `
  --wp-provers qed,z3,alt-ergo `
  --wp-timeout 3 `
  --workers 4 `
  --allowlist prototypes/soundness-ci/libc_allowlist.json `
  --out C:/tmp/soundness-ci-libc-multi
```

### Prototype 2 Calibration Results

- **Stock unpatched `34.0~beta` (5 known-bug headers):** Caught `pclose` (`wp_post_unsat` + `missing_reads_on_axiomatic_pred`), `getsockopt` (`wp_spec_error` + `eva_post_call_dead`), all 5 reentrant `getpwnam_r`/`getpwuid_r`/`getut*_r` (`eva_outptr_never_matches_buf` + `assigns_from_fc_global_addr`), `sigaction` (`assigns_from_fc_global_addr`), and `freopen` (`assigns_from_fc_global_addr`).
- **Patched `framac-analysis:latest` (all `112/114` public headers, `1,158` specified functions, `0` harness parse errors):** Surfaced **5 newly discovered upstream `share/libc` / WP issues** (subsequently fixed in the local opam queue and pruned from [`./libc_allowlist.json`](./libc_allowlist.json)):
  1. `stdlib.h:1111-1139` (`realpath`): `behavior filesystem_error` overlaps `resolved_name_buffer` and `not_enough_memory`, causing WP (`qed`) to prove `\false`.
  2. `stdlib.h:546,550,560,567` (`aligned_alloc`): `#if __STDC__VERSION` typo (for `__STDC_VERSION__`) activates `behavior no_allocation_invalid_align` alongside C11 `requires is_valid_alignment`, causing WP (`qed`) to prove `\false`.
  3. `string.h:23-25` (`non_escaping` / `memrchr`): WP translates unimplemented `\dangling` inside `predicate non_escaping(s, n)` into `forall i. 0 <= i => !(i < n)` (equivalent to `n <= 0`), causing Z3 to prove `\false` in 28ms on `memrchr` (`found`) and any caller assuming `non_escaping(s, n)` with `n > 0`.
  4. `stdio.h:204` (`freopen`): `assigns *stream \from ..., &__fc_fopen` assigns an array address into a `FILE` struct value.
  5. `iconv.h:21,25,30` (`iconv`, `iconv_close`, `iconv_open`): bare `assigns __fc_errno;` without `\from` triggers Eva User Errors.

---

## Prototype 3: Targeted Cross-Oracle Differential Fuzzer

Cross-checks five independent compilation and verification oracles inside `framac-analysis:latest` on small, guaranteed-UB-free C11 + ACSL micro-programs, emitting `report.json` (`"tool": "diff_fuzz"`) with `stale_allowlist` tracking:

1. **Six modular UB-free generators ([`./src/soundness_ci/diff_generators.py`](./src/soundness_ci/diff_generators.py)):**
   - **Generator A (`gen_a` -- Literals, Types, Casts & Constant Folding):** `enum` typing, `(float)` / `(double)` and `(_Bool)` casts, escaped narrow/wide string and char literal `sizeof` / values, decimal/scientific/hex/`_Float32`/`_Float64` float literals, opaque-helper `-constfold -print` expression folding, and `_Alignas` / `sizeof` / `_Alignof`.
   - **Generator B (`gen_b` -- ACSL Logic & Guarded Terms):** bounded `\forall` / `\exists` quantifiers, nested `==>` / `<==>` / `\let` terms, guarded `\old(*p)` / `\at(..., Pre)` behind `p != \null`, `\floor` / `\ceil` / `\truncate` / float-to-int casts, and empty ranges `(a..b)` in `assigns` / `\subset` / `\in`.
   - **Generator C (`gen_c` -- Arithmetic, Bitwise & Pointer/Struct Kernels):** 10-30 line UB-free functions with signed/unsigned boundaries, masked shifts/rotates, struct/array/pointer loops, finite float rounding, and explicit `+/-INFINITY` special values.
   - **Generator D (`gen_d` -- Non-Default Eva Domains, Aliasing, Recursion & MemExec):** indirect array self-update and pointer subtraction (`octagon`), narrow pointer casts in counted loops (`gauges`), `AddrOf`/`StartOf` mutation (`equality` & `multidim`), union padding / struct copy / 2D array inner-pointer writes (`multidim`), partial-init byte merges and float bit-punning (`bitwise`), `volatile` non-linear expressions (`-eva-subdivide-non-linear`), and recursive pointer mutations / MemExec cache replay.
   - **Generator E (`gen_e` -- Eva ACSL Evaluation, Reduction & Contract Transfer):** unsigned bitwise negation `~x`, `(_Bool)` and float-to-int logic casts, negative-polarity reductions (`!\exists`, `!\aligned`, `!\initialized`), `\subset` / `\valid` on empty ranges, labeled `\valid{L}`/`\valid_read{L}`, `\block_length`, set comprehensions + `\separated`, and contract behaviors with unknown `assumes`.
   - **Generator F (`gen_f` -- Memory/String/Malloc Builtins & Taint):** imprecise `memset`/`memcpy`/`memmove`, `strlen`/`strnlen`/`strchr`/`memchr` with symbolic offsets, `calloc`/`reallocarray`/`realloc` boundary and data-preservation patterns, VLA in loops, `free()` + symbolic lvalue, and UB-free taint propagation (`/*@ taint x; */`, tainted function-pointer calls, `assigns \from`, branch taint under `-eva-slevel`).

2. **Five cross-checked oracles ([`./src/soundness_ci/diff_oracles.py`](./src/soundness_ci/diff_oracles.py)):**
   - **Oracle 1 (Native ground truth):** `gcc -O0 -ffp-contract=off` and `clang -O0 -ffp-contract=off` with `--native-asan` enabled by default (`-fsanitize=address,undefined` with `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1`, falling back cleanly to `-fsanitize=undefined` if container ptrace/leak-detector limits prevent ASan initialization) plus optional `--native-opt-check` (`-O0` vs `-O2`).
   - **Oracle 2 (Kernel printer & constfold):** `frama-c -print` and `frama-c -constfold -print` recompiled with `gcc` and compared against Oracle 1.
   - **Oracle 3 (Multi-domain Eva):** `frama-c -eva` across configurable `--eva-configs` (`default`, `octagon`, `gauges`, `equality`, `multidim`, `bitwise`, `symbolic-locations`, `taint`, `memexec-off`, `subdivide`, `unroll`, `slevel`, `builtins`, `combined`, `then-roundtrip`, plus presets `pr-matrix` and `full-matrix`) and `--machdeps` (default `gcc_x86_64`, optional `ppc_32`), reporting per-config verdicts so disagreements pinpoint the exact domain or option.
   - **Oracle 4 (WP):** `frama-c -wp -wp-rte` across `Typed`, `-wp-model +real` (crash-checked on rounding-sensitive cases), and `-wp-model Bytes` (`qed,z3,alt-ergo`), checking zero crashes and zero `Valid` proofs of runtime-false properties.
   - **Oracle 5 (E-ACSL):** `e-acsl-gcc` (default and `-g` gmp-only) checking clean compilation, zero false aborts on runtime-true properties, and detection of runtime-false properties.

3. **Auto-minimization ([`./src/soundness_ci/diff_minimize.py`](./src/soundness_ci/diff_minimize.py)):**
   - Uses `cvise` to shrink unexpected disagreements to minimal standalone `.c` reproducers under `<out>/reproducers/` while preserving UB-freedom and target ACSL lines.

### Prototype 3 Commands

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.diff_fuzz `
  --mode container `
  --image framac-analysis:latest `
  --profile quick `
  --generators all `
  --eva-configs pr-matrix `
  --native-asan `
  --seed 42 `
  --workers 4 `
  --allowlist prototypes/soundness-ci/diff_allowlist.json `
  --fail-on-stale-allowlist `
  --out C:/tmp/soundness-ci-diff
```

Time-budgeted randomized fuzzing with `full-matrix` Eva domains and `cvise` auto-minimization:

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.diff_fuzz `
  --mode container `
  --image framac-analysis:latest `
  --profile fuzz `
  --generators gen_d,gen_e,gen_f `
  --eva-configs full-matrix `
  --native-asan `
  --seed auto `
  --budget-seconds 120 `
  --workers 4 `
  --minimize `
  --allowlist prototypes/soundness-ci/diff_allowlist.json `
  --out C:/tmp/soundness-ci-diff-fuzz
```

### Prototype 3 Calibration & Live Hunt Results

- **Recall calibration on unpatched `framac-analysis:34.0-beta-stock` (`--profile quick --seed 42 --minimize --max-minimize 3`):** `49/49` cases checked (`0` skipped UB, `0` compiler disagreement, `0` oracle errors) in `269.88s`, surfacing `67` disagreements across known defects (`N1` enum typing, `H4`/`56` dropped `(float)` cast, `N8`/`57` dropped `(_Bool)` cast, `20` `_Alignas` printing, `43` E-ACSL reals, `51` `-constfold -print` float printing, `58`/`59` escaped strings, `#2793` guarded quantifiers, `65` WP `\floor`/`\ceil`/`\truncate` and float-to-int casts, `66` empty-range `assigns`, and a `gen_b_let_true` E-ACSL segfault), with `cvise` shrinking reproducers (e.g. `506 -> 128B` on `_Alignas`).
- **Live baseline & randomized fuzz hunt on patched `framac-analysis:latest` (`--profile quick --seed 42 --allowlist prototypes/soundness-ci/diff_allowlist.json`):** `49/49` cases checked (`0` skipped UB, `0` compiler disagreement, `0` oracle errors, `0` false positives) in `139.78s`, exiting `0` and surfacing **4 open upstream bugs** (tracked in [`./diff_allowlist.json`](./diff_allowlist.json)):
  1. `enum_typing` (`N1` / repro `63`): Frama-C kernel types anonymous enum constants and enum expressions as `unsigned int` instead of `int`, causing `-print`, `-constfold -print`, `-eva`, and `e-acsl` to disagree with GCC/Clang.
  2. `eacsl:eacsl_crash:hex_dec_float_literals`: `e-acsl-gcc` crashes internally with `Unregistered("__e_acsl_assert_register__Float32")` on `_Float32`.
  3. `eacsl:eacsl_false_abort:guarded_at_old_deref`: E-ACSL hoists `\old(*p)` unconditionally to function entry before evaluating `p != \null ==>`, triggering a false `\valid_read(p)` abort on valid `NULL` calls.
  4. `eacsl:eacsl_runtime_crash:float_special`: E-ACSL promotes `d > 1.0e300` via `__gmpq_set_d`, raising `SIGFPE` (`rc=-8`) inside GMP when `d` is `+INFINITY`.

---

## Prototype 4: Upstream Reproducer & Patch-Queue Regression Gate

Executes packaged shell reproducers from [`../../docs/upstream/frama-c/repro/`](../../docs/upstream/frama-c/repro/) against `framac-analysis:latest`, cross-referenced with [`../../opam/patches-manifest.json`](../../opam/patches-manifest.json), using [`./src/soundness_ci/repro_gate.py`](./src/soundness_ci/repro_gate.py):

- **`--scope applied` (PR/push gate):** Runs every reproducer whose package ID is listed as applied in [`../../opam/patches-manifest.json`](../../opam/patches-manifest.json). Any regression exits `1` so dropped or broken patches fail CI immediately.
- **`--scope sentinel` (upstream upgrade audit):** Runs packaged reproducers not yet applied in the manifest in informational mode, distinguishing `sentinel_still_repro` from `sentinel_fixed_upstream` without failing exit codes.
- **`--scope all` (schedule/dispatch):** Runs both `applied` and `sentinel` reproducers in isolated per-package temp working directories across `--workers` parallel workers.
- Emits `report.json` (`"tool": "repro_gate"`) and `summary.md` with per-package verdicts (`passed`, `regressed`, `sentinel_still_repro`, `sentinel_fixed_upstream`, `skipped`, `timeout`, `error`), timings, and concise failure tails.

### Prototype 4 Commands

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.repro_gate `
  --mode container `
  --image framac-analysis:latest `
  --scope applied `
  --workers 4 `
  --timeout 60 `
  --out C:/tmp/soundness-ci-repro-gate
```

Targeted smoke test for specific package IDs:

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.repro_gate `
  --mode container `
  --image framac-analysis:latest `
  --only 89,91,98 `
  --out C:/tmp/soundness-ci-repro-only
```

---

## Cross-Shard Report Aggregation ([`aggregate.py`](./src/soundness_ci/aggregate.py))

Discovers all `report.json` files recursively across job and shard output directories, normalizes all five tool schemas (`transfer_function_smt`, `domain_api_probe`, `share_libc_audit`, `diff_fuzz`, `repro_gate`), deduplicates findings across shards, sums check counts/timeouts/stale-allowlist items, and writes `aggregate_report.json` + `summary.md`:

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.aggregate `
  --inputs C:/tmp/soundness-ci-out C:/tmp/soundness-ci-api-probe C:/tmp/soundness-ci-libc C:/tmp/soundness-ci-diff C:/tmp/soundness-ci-repro-gate `
  --title "Frama-C Soundness CI Summary" `
  --out C:/tmp/soundness-ci-aggregate
```
