# Formally Verified `Ival_core` Prototype (Cameleer vs. Rocq + CompCert Bridge + C99 Oracle)

Isolated dual-track formal verification prototype implementing and proving the full Frama-C integer congruence-interval abstract domain (`Int_interval` + core `Ival` backward, bitwise, shift, and bit-extraction transfer functions — **32 exported operations** across Milestone 1 and Milestone 2) with zero modifications to Frama-C itself.

- **Track A (Cameleer + GOSPEL + Why3):** [`./docker/Dockerfile.cameleer`](./docker/Dockerfile.cameleer), [`./cameleer/z_spec.mli`](./cameleer/z_spec.mli), [`./cameleer/ival_core.ml`](./cameleer/ival_core.ml), [`./cameleer/verify.sh`](./cameleer/verify.sh), [`./cameleer/cameleer_report.json`](./cameleer/cameleer_report.json)
- **Track B (Rocq 9.3 + CompCert 3.17 Bridge + Zarith Extraction):** [`./docker/Dockerfile.rocq`](./docker/Dockerfile.rocq), [`./rocq/IvalSpec.v`](./rocq/IvalSpec.v), [`./rocq/IvalLattice.v`](./rocq/IvalLattice.v), [`./rocq/IvalArith.v`](./rocq/IvalArith.v), [`./rocq/IvalBackward.v`](./rocq/IvalBackward.v), [`./rocq/IvalBitwise.v`](./rocq/IvalBitwise.v), [`./rocq/NegativeWitnesses.v`](./rocq/NegativeWitnesses.v), [`./rocq/CompCertIntegersSpec.v`](./rocq/CompCertIntegersSpec.v), [`./rocq/IvalCompCertBridge.v`](./rocq/IvalCompCertBridge.v), [`./rocq/Extract.v`](./rocq/Extract.v), [`./rocq/zarith_shim.ml`](./rocq/zarith_shim.ml), [`./rocq/extracted/ival_core_rocq.ml`](./rocq/extracted/ival_core_rocq.ml), [`./rocq/verify.sh`](./rocq/verify.sh), [`./rocq/rocq_report.json`](./rocq/rocq_report.json)
- **Differential Harness & Real C99 Oracle:** [`./diff/diff_probe.ml`](./diff/diff_probe.ml), [`./diff/c99_oracle.c`](./diff/c99_oracle.c), [`./diff/run_diff.sh`](./diff/run_diff.sh), [`./diff/diff_report.json`](./diff/diff_report.json)
- **Host & Docker Test Suite:** [`./tests/test_ival_verified.py`](./tests/test_ival_verified.py)
- **Detailed Head-to-Head Comparison & TCB Audit:** [`./COMPARISON.md`](./COMPARISON.md)
- **Reference Frama-C Container:** [`../../Dockerfile`](../../Dockerfile) (`framac-analysis:latest`, Frama-C `34.0~beta`, OCaml `5.5.2`, Zarith `1.14`, GCC `14.2.0`, Clang `19.1.7`)

---

## Scope (32 Exported `IVAL_CORE` Operations)

Both tracks export the exact same pure OCaml + Zarith `IVAL_CORE` signature (zero physical equality `==`, zero mutable state):

- **Milestone 1 — Constructors & Predicates (6):** `top`, `inject_singleton`, `inject_range`, `make`, `mem`, `is_included`
- **Milestone 1 — Lattice Operators (3):** `join`, `narrow`, `widen`
- **Milestone 1 — Forward Arithmetic & Casts (12):** `neg`, `abs`, `add_singleton_int`, `add`, `sub`, `scale`, `mul`, `div` (C99 truncating toward zero), `ediv` (Euclidean, non-negative remainder for all nonzero divisors), `c_rem` (C99 remainder), `complement_under` (under-approximation), `cast` (signed/unsigned two's-complement truncation for `size >= 1`)
- **Milestone 1 — Comparisons & Backward Operators (3):** `forward_comp`, `backward_comp_left`, `backward_mult_int_left`
- **Milestone 2 — Bitwise, Shift & Bit-Extraction Operators (8):** `bitwise_signed_not` (`-x - 1`), `bitwise_unsigned_not` (`cast size false (-x - 1)`), `bitwise_and`, `bitwise_or`, `bitwise_xor`, `shift_left` (filters negative shifts, OOM-safe cap), `shift_right` (arithmetic shift right `floor(x / 2^y)`), `extract_bits` (`(x >> start) mod 2^(stop - start + 1)`)

---

## Summary of Verified Results

| Verification Layer | Result | Key Metric |
| :--- | :--- | :--- |
| **Track A (Cameleer + GOSPEL + Why3)** | PASS | `245/245` goals, `1,643/1,643` split VCs proved (`Alt-Ergo`: 1,146, `CVC5`: 497); `3/3` negative witnesses rejected across Alt-Ergo, CVC5, and Z3; `ocamlopt` clean on OCaml 4.14.5 & 5.5.2 |
| **Track B (Rocq 9.3 + CompCert Bridge)** | PASS | `284` proved statements (`124` Theorems + `160` Lemmas), `0` `Admitted`, **`124/124` `Print Assumptions` `Closed under the global context`** (`zero_axioms: true`); `3/3` formal refutations; `56` CompCert 3.17 bridge theorems across 8/16/32/64 bits (arithmetic + casts + bitwise + shifts) |
| **Differential Probe vs. Live Frama-C 34.0~beta** | PASS | `32` ops, `20,641` cases (`0.490s`): `0` wf/soundness/crash failures on Track A & Track B; `100%` Track A/B parity across all 24 Milestone 1 ops + `bitwise_signed_not`/`bitwise_unsigned_not`/`extract_bits`; Frama-C 34.0~beta fails on `243` cases exclusively across the 3 known upstream bugs |
| **Real C99 `gcc`/`clang` Ground-Truth Oracle** | PASS | `44,679` concrete C99 executions across `int8_t`..`uint64_t` (arithmetic, casts, comparisons, `&`, `|`, `^`, `~`, `<<`, `>>`, bit extraction); `gcc 14.2.0` (`-O2`/`-O0`) and `clang 19.1.7` (`-O2`/`-O0`) agree bit-for-bit; `110,746` singleton + enclosing-interval checks per track, **`0` failures** on Track A and Track B |

### Three Frama-C 34.0~beta Soundness Bugs Caught & Fixed

1. **`Int_interval.complement_under`** (unclamped bounds): On `complement_under 0 255 {-2}`, Frama-C 34.0~beta returns `[-1..255]` (out-of-range `-1 < 0`). Track A rejects `bug_complement_under.ml`, Track B formally proves `~ sound_complement_under buggy_complement_under`, and both verified implementations return `[0..255]`.
2. **`Int_interval.c_rem`** (checks only `max2 = 0`): On `c_rem [1..10] [-10..0]`, Frama-C 34.0~beta returns `Bottom` despite `1 % (-3) = 1`. Track A rejects `bug_c_rem.ml`, Track B formally proves `~ sound_c_rem buggy_c_rem`, and both verified implementations return `[0..9]`.
3. **`Ival.backward_mult_int_left`** (passes `+1` instead of `-1` when `right` straddles `0`): On `backward_mult_int_left right=[-10..10] result=[1..10]`, Frama-C 34.0~beta returns `Some [0..10]`, dropping `x = -1` (`(-1) * (-1) = 1`). Track A rejects `bug_backward_mult.ml`, Track B formally proves `~ sound_backward_mult_int_left buggy_backward_mult_int_left`, and both verified implementations return `Some [-10..10]`.

---

## Reproducible Commands (Windows PowerShell)

### 1. Build Verification Images (One-Time)

```powershell
docker build -f prototypes/ival-verified/docker/Dockerfile.cameleer -t ival-cameleer:local prototypes/ival-verified
docker build -f prototypes/ival-verified/docker/Dockerfile.rocq -t ival-rocq:local prototypes/ival-verified
```

### 2. Re-Run Track A (Cameleer + GOSPEL + Why3, Offline)

```powershell
docker run --rm --network=none -e WHY3_WORKERS=6 `
  -v "${PWD}/prototypes/ival-verified/cameleer:/work" `
  ival-cameleer:local "bash /work/verify.sh"
```

### 3. Re-Run Track B (Rocq 9.3 + CompCert Bridge + Extraction, Offline)

```powershell
docker run --rm --network=none `
  -v "${PWD}/prototypes/ival-verified/rocq:/work" `
  --entrypoint bash ival-rocq:local -lc "cd /work && bash verify.sh"
```

### 4. Run Combined 32-Op Differential Harness + Real C99 `gcc`/`clang` Oracle Against Live Frama-C

```powershell
docker run --rm --network=none `
  -v "${PWD}/prototypes/ival-verified:/workspace" `
  framac-analysis:latest "bash /workspace/diff/run_diff.sh"
```

### 5. Run Host Unit Tests, Linters, and Docker Integration Tests

```powershell
$env:PYTHONIOENCODING="utf-8"
py -m pytest prototypes/ival-verified/tests -n auto
py -m ruff check prototypes/ival-verified/tests
py -m ruff format --check prototypes/ival-verified/tests
py -m mypy prototypes/ival-verified/tests
py tools/check_generated_text.py prototypes/ival-verified

# Full Docker integration suite (re-runs Cameleer, Rocq, and live Frama-C diff + C99 oracle):
$env:FRAMAC_DOCKER_TESTS="1"
py -m pytest prototypes/ival-verified/tests -n 3
```

See [`./COMPARISON.md`](./COMPARISON.md) for the full side-by-side comparison of Milestone 1 + Milestone 2 proof effort, verification speed, bitwise/shift precision vs. Frama-C 34.0~beta, TCB audit, CompCert C99 bridge coverage, and production recommendation.
