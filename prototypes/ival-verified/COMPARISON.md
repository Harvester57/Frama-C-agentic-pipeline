# Track A (Cameleer) vs. Track B (Rocq 9.3) Head-to-Head Comparison (Milestones 1 & 2)

Independent verification report comparing **Track A** (headless Cameleer + GOSPEL + Why3 SMT) and **Track B** (Rocq 9.3 + mirrored CompCert 3.17 C99 bridge + native OCaml/Zarith extraction) on the identical **32-operation** `IVAL_CORE` abstract domain (24 Milestone 1 arithmetic/lattice/comparison/backward ops + 8 Milestone 2 bitwise/shift/bit-extraction ops) modeled on Frama-C `34.0~beta`.

All metrics below were independently reproduced offline (`--network=none`) from clean container runs on the checked-in artifacts.

---

## 1. Headline Metrics (All 32 Operations)

| Dimension | Track A: Cameleer + GOSPEL + Why3 | Track B: Rocq 9.3 + Zarith Extraction |
| :--- | :--- | :--- |
| **Container image** | `ival-cameleer:local` ([`./docker/Dockerfile.cameleer`](./docker/Dockerfile.cameleer)) | `ival-rocq:local` ([`./docker/Dockerfile.rocq`](./docker/Dockerfile.rocq)) |
| **Toolchain** | OCaml `4.14.5`, Zarith `1.14`, Why3 `1.8.2`, Alt-Ergo `2.6.4`, CVC5 `1.1.2`, Z3 `4.13.3`, headless `gospel` + `cameleer` | Rocq `9.3.0`, `rocq-stdlib 9.2.0`, OCaml `5.5.2`, Zarith `1.14`, `dune`, `ocamlfind` |
| **OCaml 5.5.2 compatibility** | Compiles directly with `ocamlopt -package zarith` (0 warnings) | Extracted OCaml compiles directly with `ocamlopt -package zarith` (0 warnings) |
| **Source / proof LoC** | `3,638` LoC [`./cameleer/ival_core.ml`](./cameleer/ival_core.ml) + `234` LoC [`./cameleer/z_spec.mli`](./cameleer/z_spec.mli) + `324` LoC negative witnesses = **`4,196` LoC** | `7,216` LoC across 9 `.v` files (`5,538` core/bitwise/refutations + `1,678` CompCert bridge) + `121` LoC [`./rocq/zarith_shim.ml`](./rocq/zarith_shim.ml) = **`7,337` LoC** (`1,993` extracted `.ml`/`.mli`) |
| **Proof obligations** | **`245/245` goals, `1,643/1,643` split VCs** (`Alt-Ergo`: 1,146, `CVC5`: 497, `Z3`: 0) | **`284` proved statements** (`124` Theorems + `160` Lemmas; `68` core/bitwise/refutation + `56` CompCert bridge) |
| **Proof holes / axioms** | `0` `assume`/`axiom` in `ival_core.ml`; **`18` mathematical axioms** (`8` `gcd_z` + `2` `pow2_z` + `8` `logand_z`/`logxor_z`) + `3` constant defs in [`./cameleer/z_spec.mli`](./cameleer/z_spec.mli) | **`0` `Admitted`, `0` axioms** (`124/124` `Print Assumptions` verified `Closed under the global context`; all bitwise theorems proved from first principles via `Z.testbit`) |
| **Clean verification wall time** | `638.04s` (`593.57s` positive + `44.08s` negative, `workers=6, timeout=6s`) | **`26.42s`** (`27.76s` checked-in / `26.42s` independent offline re-run; full build + extraction + OCaml compile) |
| **3 Frama-C 34.0~beta negative witnesses** | **3/3 rejected** across all 3 provers (Alt-Ergo, CVC5, Z3) | **3/3 formally refuted** (`~ sound_...` proved with zero axioms in [`./rocq/NegativeWitnesses.v`](./rocq/NegativeWitnesses.v)) |
| **CompCert C99 semantics bridge** | Not formalized in Why3 (validated empirically by C99 oracle) | **56 formal bridge theorems** in [`./rocq/IvalCompCertBridge.v`](./rocq/IvalCompCertBridge.v) against CompCert 3.17 `Integers.Make` across 8/16/32/64 bits (arithmetic, casts, `not`, `and`, `or`, `xor`, `shl`, `shru`, `shr`) |
| **Differential probe (32 ops, 20,641 cases)** | `0` wf, `0` soundness, `0` crash | `0` wf, `0` soundness, `0` crash |
| **Real C99 `gcc`/`clang` oracle (110,746 checks)** | **`0` failures** (`0.136s` combined) | **`0` failures** (`0.136s` combined) |

---

## 2. Differential Verification Against Live Frama-C 34.0~beta (32 Ops)

Measured by [`./diff/run_diff.sh`](./diff/run_diff.sh) running [`./diff/diff_probe.ml`](./diff/diff_probe.ml) inside `framac-analysis:latest` (`Frama-C 34.0~beta (Selenium)`, `OCaml 5.5.2`, `DIFF_SEED=42`, `DIFF_RANDOM_CASES=200`, wall time `0.490s`, saved to [`./diff/diff_report.json`](./diff/diff_report.json)):

### Overall Summary (All 32 Operations)

| Implementation | Total Cases | Well-Formedness Failures | Soundness Failures | Crashes |
| :--- | ---: | ---: | ---: | ---: |
| **Track A (Cameleer)** | 20,641 | 0 | 0 | 0 |
| **Track B (Rocq)** | 20,641 | 0 | 0 | 0 |
| **Frama-C 34.0~beta (live kernel)** | 20,641 | 0 | 243 | 0 |

### Overall Precision Comparison (Sound Outputs Only)

| Pair | Equal | Left Tighter | Right Tighter | Incomparable | Skipped (Frama-C Unsound) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Track A vs. Track B** | 19,803 | 77 | 747 | 14 | 0 |
| **Track A vs. Frama-C 34.0~beta** | 17,872 | 968 | 1,333 | 225 | 243 |
| **Track B vs. Frama-C 34.0~beta** | 18,339 | 1,040 | 893 | 126 | 243 |

### Milestone 1 Precision Notes (24 Ops, 13,744 Cases)

- **Track A vs. Track B:** **13,744 / 13,744 (100.00% identical outputs)** across all 24 Milestone 1 operations.
- **vs. Frama-C 34.0~beta:** Exact equality on 21 of 24 ops; Track A & Track B are tighter on `forward_comp` (`264` cases — Frama-C's `int_val.ml:549` checks `intersects i2 i2` instead of `intersects i1 i2`, preventing `Eq`/`Ne` from returning `False`/`True` on disjoint intervals!) and `backward_comp_left` (`35` cases); Frama-C is tighter on `31` small-set `Int_set` cases (`backward_mult_int_left`: `30`, `backward_comp_left`: `1`) while failing soundness on `243` cases (`complement_under`: `135`, `c_rem`: `31`, `backward_mult_int_left`: `77`).

### Milestone 2 Bitwise & Shift Precision Breakdown (8 Ops, 6,897 Cases)

| Operation | Cases | Track A vs. Track B (`eq / A / B / inc`) | Track A vs. Frama-C (`eq / A / FC / inc`) | Track B vs. Frama-C (`eq / B / FC / inc`) |
| :--- | ---: | :--- | :--- | :--- |
| `bitwise_signed_not` | 230 | `230 / 0 / 0 / 0` | `229 / 1 / 0 / 0` | `229 / 1 / 0 / 0` |
| `bitwise_unsigned_not` | 408 | `408 / 0 / 0 / 0` | `381 / 27 / 0 / 0` | `381 / 27 / 0 / 0` |
| `bitwise_and` | 683 | `531 / 31 / 115 / 6` | `261 / 89 / 248 / 85` | `334 / 101 / 191 / 57` |
| `bitwise_or` | 683 | `527 / 41 / 107 / 8` | `268 / 107 / 213 / 95` | `328 / 110 / 184 / 61` |
| `bitwise_xor` | 683 | `536 / 0 / 147 / 0` | `302 / 94 / 243 / 44` | `369 / 138 / 168 / 8` |
| `shift_left` | 1,520 | `1,288 / 5 / 227 / 0` | `1,103 / 58 / 358 / 1` | `1,288 / 70 / 162 / 0` |
| `shift_right` | 1,520 | `1,369 / 0 / 151 / 0` | `1,233 / 190 / 97 / 0` | `1,315 / 191 / 14 / 0` |
| `extract_bits` | 1,170 | `1,170 / 0 / 0 / 0` | `924 / 103 / 143 / 0` | `924 / 103 / 143 / 0` |

Key precision takeaways on Milestone 2:

- **`bitwise_signed_not`, `bitwise_unsigned_not`, `extract_bits`:** Track A and Track B match 100%, and beat Frama-C on `131` cases (congruence/bound preservation on unsigned NOT and bit extraction).
- **Track B vs. Track A (`747` Track B tighter vs. `77` Track A tighter):** Because Track B proves bitwise properties constructively via `Z.testbit` in Rocq (zero axioms), it proves power-of-2 congruence preservation (`pow2_factor`), tighter bitmask bounds, and a higher OOM-safe shift cap (`1024` vs. `256` in Track A).
- **Track B vs. Frama-C 34.0~beta (`741` Track B tighter vs. `862` Frama-C tighter on bitwise/shifts):** Track B outperforms Frama-C on half-unbounded operands (where Frama-C's `BitwiseOperator` drops both bounds to `None..None`) and on `shift_right` (`191` Track B tighter vs. `14` Frama-C tighter). Frama-C's bit-by-bit `BitwiseOperator` + `Int_set` small-set enumeration is tighter on bounded constant-bit-mask and small-set cases.

### Explicit Reproduction of All 3 Known Frama-C 34.0~beta Bugs

| Bug ID | Concrete Test Case | Frama-C 34.0~beta Output | Track A Output | Track B Output | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `bug_complement_under` | `complement_under 0 255 {-2}` | `[-1..255]` (UNSOUND: `-1 < 0`) | `[0..255]` | `[0..255]` | Reproduced & fixed |
| `bug_c_rem` | `c_rem [1..10] [-10..0]` | `Bottom` (UNSOUND: misses `1 % -10 = 1`) | `[0..9]` | `[0..9]` | Reproduced & fixed |
| `bug_backward_mult_int_left` | `backward_mult_int_left [-10..10] [1..10]` | `Value (Some [0..10])` (UNSOUND: drops `-1`) | `Value (Some [-10..10])` | `Value (Some [-10..10])` | Reproduced & fixed |

---

## 3. Closing Specification Risk: CompCert C99 Bridge & Real `gcc`/`clang` Oracle

1. **Formal Proof Anchor (Track B — CompCert 3.17 Bridge):**
   - `coq-compcert` is unavailable in the pinned Rocq `9.3.0` / OCaml `5.5.2` opam switch (upstream CompCert `3.17` targets up to Rocq `9.1`).
   - [`./rocq/CompCertIntegersSpec.v`](./rocq/CompCertIntegersSpec.v) (`770` LoC, `36` lemmas) faithfully mirrors CompCert `3.17` `lib/Integers.v` `Integers.Make` across `Byte` (8-bit), `Short` (16-bit), `Int` (32-bit), and `Int64` (64-bit), including `add`, `sub`, `mul`, `neg`, `divs`, `divu`, `mods`, `modu`, `cmp`, `cmpu`, `sign_ext`, `zero_ext`, `not`, `and`, `or`, `xor`, `shl`, `shru`, and `shr`.
   - [`./rocq/IvalCompCertBridge.v`](./rocq/IvalCompCertBridge.v) (`908` LoC, **56 bridge theorems**, `0` axioms) proves exact soundness against CompCert's C99 machine-integer semantics with explicit ISO C99 §6.5.5 division UB guards (`y <> 0`, `~(x = min_signed /\ y = -1)`) and ISO C99 §6.5.7 shift UB guards (`0 <= y < w`, non-negative non-overflowing signed `shl`).
2. **Empirical Compiler Ground-Truth Oracle (`gcc 14.2.0` + `clang 19.1.7`):**
   - [`./diff/c99_oracle.c`](./diff/c99_oracle.c) compiles cleanly under `-std=c99 -Wall -Wextra -Werror` with all four compiler configurations (`gcc -O2`, `gcc -O0`, `clang -O2`, `clang -O0`) inside `framac-analysis:latest`.
   - All four compiled binaries agree **bit-for-bit** on **`44,679` concrete C99 executions** across `int8_t`..`uint64_t` (arithmetic, casts, comparisons, `&`, `|`, `^`, `~`, `<<`, `>>`, and bit extraction, strictly excluding C99 UB).
   - [`./diff/diff_probe.ml`](./diff/diff_probe.ml) checks every concrete C99 result against Track A and Track B on singletons AND non-trivial enclosing intervals (bounded ranges, mod-2 congruences, half-unbounded intervals, straddling-zero divisors): **`110,746` checks per track in `0.136s`, `0` failures on Track A, `0` failures on Track B**.

---

## 4. Independent Trusted Computing Base (TCB) Audit

### Track A (`cameleer/z_spec.mli` + `Dockerfile.cameleer` + `cameleer/ival_core.ml`)

- **Division & bitwise semantics (`z_spec.mli`, 234 LoC):**
  - Constructive (0 axioms): `cdiv_z`/`crem_z` (Why3 `ComputerDivision`, C99 truncating), `ediv_z`/`erem_z` (Euclidean across all 4 sign quadrants), `lcm_z`, `lnot_z` (`-x - 1`), `logor_z` (De Morgan `~(~x & ~y)`).
  - Axiomatized (`18` total mathematical axioms + `3` constant definitions):
    - `8` standard `gcd_z` axioms (`gcd_nonneg`, `gcd_pos`, `gcd_zero_r`, `gcd_zero_l`, `gcd_divides_l`, `gcd_divides_r`, `gcd_le_l`, `gcd_le_r`).
    - `2` Peano `pow2_z` equations (`pow2_zero`, `pow2_succ`), proved equal to recursive `pow2_spec` in `ival_core.ml`.
    - `8` two's-complement bitwise axioms (`logand_nonneg_l`, `logand_nonneg_r`, `logand_neg_upper`, `logand_neg_lower`, `logxor_nonneg`, `logxor_nonneg_bound`, `logxor_lnot_l`, `logxor_lnot_r`).
  - **Empirical Zarith 1.14 audit:** All `8` `gcd` axioms + `lcm` + `gcdext` verified across `64` pairs (`ZARITH_GCD_LCM_GCDEXT_OK`); all `8` bitwise axioms + `lnot_z` + `logor_z` verified across `1,024` pairs x `11` bit-widths including `±2^64` (`ZARITH_BITWISE_AXIOMS_OK`).
- **`ival_core.ml` hygiene (`3,638` LoC):** Zero `assume`, zero `axiom`, zero `val`, zero `assert false`, zero `==`, zero `ref` / `:=`, zero `Obj.magic`. All 32 exported GOSPEL contracts inspected and confirmed non-vacuous.
- **TCB caveats:** Includes Cameleer-to-Why3 translator (pinned `d9899b8e` + 3 headless patches in [`./docker/Dockerfile.cameleer`](./docker/Dockerfile.cameleer)), Why3 `1.8.2` VC generator, SMT solvers (`Alt-Ergo 2.6.4`, `CVC5 1.1.2`), the `18` `z_spec.mli` axioms, and runtime execution of `[@ghost]` proof helper calls (pure O(1) Zarith, no side effects).

### Track B (`rocq/zarith_shim.ml` + `rocq/Extract.v` + `rocq/extracted/ival_core_rocq.ml`)

- **Zero-axiom kernel proofs:** All `124` top-level theorems (core, bitwise/shift, 3 formal bug refutations, 56 CompCert bridge theorems) print `Closed under the global context` under Rocq `9.3.0`, with `0` `Admitted`, `0` `Axiom`, `0` `Parameter`, `0` `Conjecture`. Unlike Track A's 8 bitwise axioms, every bitwise/shift property in [`./rocq/IvalBitwise.v`](./rocq/IvalBitwise.v) is proved from first principles using Rocq's `Z.testbit` specification.
- **Extraction shim audit (`zarith_shim.ml`, 121 LoC):** Audited all `29` `Zarith_shim.*` symbols referenced in extracted bodies of [`./rocq/extracted/ival_core_rocq.ml`](./rocq/extracted/ival_core_rocq.ml) (including Milestone 2's `z_land`, `z_lor`, `z_lxor`, `z_lnot`, `z_log2`, `z_shiftr`, `z_shiftl`):
  - `z_land`/`z_lor`/`z_lxor`/`z_lnot`: direct Zarith `Z.logand`/`Z.logor`/`Z.logxor`/`Z.lognot` (infinite two's complement).
  - `z_log2 a`: returns `0` for `a <= 1`, `Z.of_int (Z.log2 a)` for `a >= 2`, matching Rocq `Z.log2`.
  - `z_shiftr a b`: total over all `Z`; for `b > max_int` returns `-1` if `a < 0` else `0` (immune to `Z.Overflow`).
  - `z_shiftl a b`: guarded in `IvalBitwise.v` by `shift_cap = 1024`, preventing OOM on huge shift counts.
  - Zero pruned Stdlib helpers (`Pos`, `Coq_Pos`, `N`, `size_nat`, `iter`, `N.sub`, `compare_cont`) appear in any extracted function body.
- **TCB caveats:** Includes Rocq `9.3.0`'s kernel + OCaml extraction + the 121-line `zarith_shim.ml` (`z_pow` uses `Z.to_int` on `cast` bit-widths, bounded in practice; `CompCertIntegersSpec.v` mirrors upstream CompCert `3.17` `lib/Integers.v`).

---

## 5. Engineering Trade-Offs & Production Recommendation

1. **Scalability gap widened in Milestone 2:** Adding the 8 bitwise/shift operations confirmed the structural difference between the two tracks:
   - **Track B (Rocq 9.3)** proved all 32 ops + 56 CompCert bridge theorems with **0 axioms** (using `Z.testbit` induction/case analysis), achieved higher bitwise/shift precision (`747` cases tighter than Track A; `1,040` cases tighter than Frama-C 34.0~beta), and still verifies cleanly from scratch in **`26.4s`**.
   - **Track A (Cameleer + Why3)** required adding `10` new axioms to `z_spec.mli` (because first-order SMT solvers lack native inductive two's-complement bitvector reasoning over unbounded `Int`), took `638.0s` (**24x slower**) to replay `1,643` split VCs across Alt-Ergo and CVC5, and could not easily encode power-of-2 congruence preservation on arbitrary bitwise ops without further axiomatization.
2. **Production recommendation:**
   - **Primary formal verification engine: Track B (Rocq 9.3 + Zarith extraction + CompCert bridge)** — 24x faster CI (`26.4s`), zero axioms, constructive bug refutations, direct alignment with CompCert C99 semantics, and superior bitwise/shift precision.
   - **Always-on CI guardrail: [`./diff/run_diff.sh`](./diff/run_diff.sh) (`0.49s`)** — compiles both tracks + live Frama-C `34.0~beta` + `gcc`/`clang` C99 oracle (`44,679` executions, `110,746` checks per track) to immediately detect any shim, extraction, or kernel regression.
   - **Secondary reference: Track A (Cameleer)** — valuable where direct in-place GOSPEL verification of human-maintained OCaml arithmetic modules is preferred over extraction.
