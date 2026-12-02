# Prototype 1: Automated SMT Transfer-Function Soundness Verifier

- **OCaml Probe:** [`./ocaml/transfer_probe.ml`](./ocaml/transfer_probe.ml)
- **Python Package:** [`./src/soundness_ci/`](./src/soundness_ci/__init__.py)
- **Unit Tests:** [`./tests/`](./tests/test_smt_encoder.py)
- **Baseline Allowlist:** [`./allowlist.json`](./allowlist.json)
- **CI Workflow:** [`../../.github/workflows/soundness-ci.yml`](../../.github/workflows/soundness-ci.yml)
- **Pinned Toolchain:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`: Frama-C `34.0~beta`, OCaml `5.5`, `Z3 4.13.3`, `CVC5 1.1.2`)

This isolated prototype implements Step 1 of the Frama-C soundness CI roadmap: automated SMT verification of Frama-C's core abstract-interpretation transfer functions (`Ival` and `Fval`) with zero modifications to Frama-C or the production pipeline.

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

- **Wall time:** `84.92s` (probe `0.34s`, SMT verification `84.58s`)
- **Totals:** `8,548` checked — `8,513` sound (`1,372` trivial), `28` unsound (all `28` independently confirmed `cvc5:unsound`), `0` unknown, `7` timeout (2 `double` `fval_div` + 5 `double` `fval_sqrt`), `0` error.
- **Confirmed kernel bugs surfaced on first run (all 3 tracked in [`./allowlist.json`](./allowlist.json)):**
  1. `ival_backward_mult_int_left` (`21` cases): re-confirms known upstream bug `89` (`src/kernel/services/abstract_interp/ival.ml` passing `Z.one` instead of `Z.minus_one` when `right` straddles `0`).
  2. `fval_backward_cast` (`4` cases, **newly discovered**): `Float_interval.backward_cast ~src:Double ~dst:Single` (`float_interval.ml:1100-1101`) applies `F.next_float Double (-inf) -> -DBL_MAX` and `F.prev_float Double (+inf) -> +DBL_MAX`, dropping `±inf`. Reproduces end-to-end in `frama-c -eva -warn-special-float none`, where Eva proves `assert d != -INFINITY;` `Valid` and eliminates a reachable NULL-pointer dereference as dead code.
  3. `ival_complement_int_under` (`3` cases, **newly discovered**): `Int_interval.complement_under` (`int_interval.ml:398-402`) computes `inject_range (Z.succ e) max` without clamping `Z.succ e` to `>= min` (or `Z.pred b` to `<= max`), returning out-of-type values such as `[-1..255]` for `u8` on `{-2}`.

