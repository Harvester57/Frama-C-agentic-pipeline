# Soundness CI Prototypes (Prototype 1 & Prototype 2)

- **Prototype 1 (Kernel Transfer-Function SMT Verifier & Fuzzer):** [`./ocaml/transfer_probe.ml`](./ocaml/transfer_probe.ml), [`./src/soundness_ci/runner.py`](./src/soundness_ci/runner.py), [`./allowlist.json`](./allowlist.json)
- **Prototype 2 (`share/libc` Vacuity & Contract-Consistency Scanner):** [`./ocaml/libc_probe.ml`](./ocaml/libc_probe.ml), [`./src/soundness_ci/libc_audit.py`](./src/soundness_ci/libc_audit.py), [`./libc_allowlist.json`](./libc_allowlist.json)
- **Unit Tests:** [`./tests/test_smt_encoder.py`](./tests/test_smt_encoder.py), [`./tests/test_runner.py`](./tests/test_runner.py), [`./tests/test_libc_audit.py`](./tests/test_libc_audit.py)
- **CI Workflow:** [`../../.github/workflows/soundness-ci.yml`](../../.github/workflows/soundness-ci.yml)
- **Pinned Toolchain:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`: Frama-C `34.0~beta`, OCaml `5.5`, `Z3 4.13.3`, `CVC5 1.1.2`)

This isolated prototype suite implements Step 1 of the Frama-C soundness CI roadmap with zero modifications to Frama-C or the production pipeline.

---

## Architecture

1. **OCaml Transfer Probe (`ocaml/transfer_probe.ml`):**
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

2. **SMT-LIB2 Soundness-Negation Encoder (`src/soundness_ci/smt_encoder.py`):**
   Encodes each record as a quantifier-free SMT-LIB2 formula (`QF_LIA`, `QF_NIA`, `QF_BV`, or `QF_FP`) asserting the *negation* of soundness:
   - `unsat`: mathematically sound for every concrete input in the concretization.
   - `sat`: concrete counterexample witness proving an unsound transfer function.
   - Checks float32 bound exactness upfront and models Frama-C's `Fval.F.compare` total order (`-0.0 < +0.0`).

3. **Persistent Incremental Solver + Cross-Checker (`src/soundness_ci/solver.py`):**
   Streams queries per logic into parallel persistent `z3` (or `cvc5`) sessions using `(push 1)` / `(pop 1)` with sentinel framing and watchdog timeouts. Every `sat` counterexample is independently cross-checked in a fresh standalone subprocess of the secondary solver (`cvc5` by default) and saved as a standalone `.smt2` reproducer under `<out>/counterexamples/`.

4. **Allowlist & CI Exit Codes (`src/soundness_ci/runner.py`):**
   - Exit `0`: all checks sound (or only allowlisted known upstream bugs via `--allowlist`).
   - Exit `1`: at least one unexpected soundness counterexample (or `unknown`/`timeout` when `--fail-on-unknown` is passed).
   - Exit `2`: harness or solver error.

---

## Reproducible Commands

### 1. Run Host Unit Tests & Hygiene Checks (PowerShell)

```powershell
$env:PYTHONIOENCODING="utf-8"
py -m pytest prototypes/soundness-ci/tests -n auto
py -m ruff check prototypes/soundness-ci/src prototypes/soundness-ci/tests
py -m ruff format --check prototypes/soundness-ci/src prototypes/soundness-ci/tests
py -m mypy prototypes/soundness-ci/src prototypes/soundness-ci/tests
py tools/check_generated_text.py prototypes/soundness-ci/ocaml/transfer_probe.ml prototypes/soundness-ci/src/soundness_ci/schema.py prototypes/soundness-ci/src/soundness_ci/smt_encoder.py prototypes/soundness-ci/src/soundness_ci/solver.py prototypes/soundness-ci/src/soundness_ci/runner.py prototypes/soundness-ci/tests/test_smt_encoder.py prototypes/soundness-ci/tests/test_runner.py prototypes/soundness-ci/README.md
```

### 2. Run Live Against `framac-analysis:latest` (Deterministic PR Grid)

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
  --out C:/tmp/soundness-ci-out
```

### 3. Run Time-Budgeted Randomized Fuzzing (Fresh Seed per Run)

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

### 4. Run Directly Inside `framac-analysis:latest` (CI / Local Mode)

```bash
PYTHONPATH=/soundness-ci/src python3 -m soundness_ci.runner \
  --mode local \
  --probe-ml /soundness-ci/ocaml/transfer_probe.ml \
  --profile quick \
  --workers 4 \
  --timeout-ms 2000 \
  --allowlist /soundness-ci/allowlist.json \
  --out /tmp/soundness-ci-out
```

---

## Initial Calibration Results (`framac-analysis:latest`, `34.0~beta`)

Measured with `--profile quick --seed 42 --workers 4 --timeout-ms 2000` (`z3` primary, `cvc5` cross-check and fallback):

- **Wall time:** `86.48s` (probe `0.40s`, SMT verification `86.08s`)
- **Totals:** `8,851` checked — `8,798` sound (`1,459` trivial), `45` allowlisted unsound/crash (`39` SMT counterexamples independently confirmed `cvc5:unsound` + `6` captured kernel `AbortFatal` crashes), `0` unexpected unsound, `0` unknown, `8` timeout (`3` `fval_div` + `5` `fval_sqrt`), `0` error.
- **Confirmed kernel bugs surfaced in `--profile quick` (all tracked in [`./allowlist.json`](./allowlist.json)):**
  1. `ival_backward_mult_int_left` (`20` cases): re-confirms known upstream bug `89` (`src/kernel/services/abstract_interp/ival.ml` passing `Z.one` instead of `Z.minus_one` when `right` straddles `0`).
  2. `fval_backward_cast` (`4` cases, **newly discovered**): `Float_interval.backward_cast ~src:Double ~dst:Single` (`float_interval.ml:1100-1101`) applies `F.next_float Double (-inf) -> -DBL_MAX` and `F.prev_float Double (+inf) -> +DBL_MAX`, dropping `±inf`. Reproduces end-to-end in `frama-c -eva -warn-special-float none`, where Eva proves `assert d != -INFINITY;` `Valid` and eliminates a reachable NULL-pointer dereference as dead code.
  3. `ival_complement_int_under` (`3` cases, **newly discovered**): `Int_interval.complement_under` (`int_interval.ml:398-402`) computes `inject_range (Z.succ e) max` without clamping `Z.succ e` to `>= min` (or `Z.pred b` to `<= max`), returning out-of-type values such as `[-1..255]` for `u8` on `{-2}`.
  4. `ival_c_rem` (`12` cases, **newly discovered by CI fuzzing**): `Int_interval.c_rem` (`int_interval.ml:641`) checks `if Z.is_zero max2 then Bottom` instead of checking both bounds are zero, returning `Bottom` for any bounded `Int_interval` divisor with `min2 < 0` and `max2 = 0` (such as `[-10..0]`). Reproduces end-to-end in E-ACSL (`e-acsl-gcc`), causing silent 32-bit overflow miscompilation of valid quantifiers (`-1000000 <= y < 0`).
  5. `fval_backward_add` / `fval_backward_sub` (`2` + `4` crash cases, **newly discovered by CI fuzzing**, crash-only allowlist): `Float_interval.backward_add_one` (`float_interval.ml:798-805`) computes `(-inf) - (-inf) = -nan` when `result` has lower bound `-DBL_MAX`/`-FLT_MAX` and `other` is `{-inf}` (or `{-inf;NaN}`); `Cmp.le (-nan) (+inf)` is true under `float_compare_total`, triggering `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"`. Only `CRASH` verdicts are allowlisted; any non-crash SMT soundness counterexample still fails CI.

---

## Prototype 2: `share/libc` Vacuity & Contract-Consistency Scanner

Audits every public C/POSIX header under `$(frama-c -print-share-path)/libc/` (`112/114` parseable headers, `1,158` specified functions) using three complementary checks:

1. **Static typed-AST checks (`ocaml/libc_probe.ml`):**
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

### Prototype 2 Commands

```powershell
$env:PYTHONIOENCODING="utf-8"
$env:PYTHONPATH="prototypes/soundness-ci/src"
py -m soundness_ci.libc_audit `
  --mode container `
  --image framac-analysis:latest `
  --headers all `
  --checks static,wp,eva `
  --wp-provers qed,z3 `
  --wp-timeout 1 `
  --workers 4 `
  --allowlist prototypes/soundness-ci/libc_allowlist.json `
  --out C:/tmp/soundness-ci-libc
```

### Prototype 2 Calibration Results

- **Stock unpatched `34.0~beta` (5 known-bug headers):** Caught `pclose` (`wp_post_unsat` + `missing_reads_on_axiomatic_pred`), `getsockopt` (`wp_spec_error` + `eva_post_call_dead`), all 5 reentrant `getpwnam_r`/`getpwuid_r`/`getut*_r` (`eva_outptr_never_matches_buf` + `assigns_from_fc_global_addr`), `sigaction` (`assigns_from_fc_global_addr`), and `freopen` (`assigns_from_fc_global_addr`).
- **Patched `framac-analysis:latest` (all `112/114` public headers, `1,158` specified functions, `0` harness parse errors):** Surfaced **5 newly discovered upstream `share/libc` / WP issues** (tracked in [`./libc_allowlist.json`](./libc_allowlist.json)):
  1. `stdlib.h:1111-1139` (`realpath`): `behavior filesystem_error` overlaps `resolved_name_buffer` and `not_enough_memory`, causing WP (`qed`) to prove `\false`.
  2. `stdlib.h:546,550,560,567` (`aligned_alloc`): `#if __STDC__VERSION` typo (for `__STDC_VERSION__`) activates `behavior no_allocation_invalid_align` alongside C11 `requires is_valid_alignment`, causing WP (`qed`) to prove `\false`.
  3. `string.h:23-25` (`non_escaping` / `memrchr`): WP translates unimplemented `\dangling` inside `predicate non_escaping(s, n)` into `forall i. 0 <= i => !(i < n)` (equivalent to `n <= 0`), causing Z3 to prove `\false` in 28ms on `memrchr` (`found`) and any caller assuming `non_escaping(s, n)` with `n > 0`.
  4. `stdio.h:204` (`freopen`): `assigns *stream \from ..., &__fc_fopen` assigns an array address into a `FILE` struct value.
  5. `iconv.h:21,25,30` (`iconv`, `iconv_close`, `iconv_open`): bare `assigns __fc_errno;` without `\from` triggers Eva User Errors.


