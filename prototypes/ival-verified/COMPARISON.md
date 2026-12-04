# Track A (Cameleer) vs. Track B (Rocq 9.3) Head-to-Head Comparison

Independent verification report comparing **Track A** (headless Cameleer + GOSPEL + Why3 SMT) and **Track B** (Rocq 9.3 + mirrored CompCert 3.17 C99 bridge + native OCaml/Zarith extraction) on the identical 24-operation `IVAL_CORE` abstract domain modeled on Frama-C `34.0~beta`.

All metrics below were independently reproduced offline (`--network=none`) from clean container runs on the checked-in artifacts.

---

## 1. Headline Metrics

| Dimension | Track A: Cameleer + GOSPEL + Why3 | Track B: Rocq 9.3 + Zarith Extraction |
| :--- | :--- | :--- |
| **Container image** | `ival-cameleer:local` ([`./docker/Dockerfile.cameleer`](./docker/Dockerfile.cameleer)) | `ival-rocq:local` ([`./docker/Dockerfile.rocq`](./docker/Dockerfile.rocq)) |
| **Toolchain** | OCaml `4.14.5`, Zarith `1.14`, Why3 `1.8.2`, Alt-Ergo `2.6.4`, CVC5 `1.1.2`, Z3 `4.13.3`, headless `gospel` + `cameleer` | Rocq `9.3.0`, `rocq-stdlib 9.2.0`, OCaml `5.5.2`, Zarith `1.14`, `dune`, `ocamlfind` |
| **OCaml 5.5.2 compatibility** | Compiles directly with `ocamlopt -package zarith` (0 warnings) | Extracted OCaml compiles directly with `ocamlopt -package zarith` (0 warnings) |
| **Source / proof LoC** | `2,949` LoC [`./cameleer/ival_core.ml`](./cameleer/ival_core.ml) + `169` LoC [`./cameleer/z_spec.mli`](./cameleer/z_spec.mli) + `324` LoC negative witnesses = **`3,442` LoC** | `4,750` LoC across 8 `.v` files (`3,639` core + `1,111` CompCert bridge) + `93` LoC [`./rocq/zarith_shim.ml`](./rocq/zarith_shim.ml) = **`4,843` LoC** (`1,450` extracted `.ml`/`.mli`) |
| **Proof obligations** | `186/186` goals, **`1,323/1,323` split VCs** (`Alt-Ergo`: 1,061, `CVC5`: 262, `Z3`: 0) | **`195` proved statements** (`92` Theorems + `103` Lemmas; `52` core/refutation + `40` CompCert bridge) |
| **Proof holes / axioms** | `0` `assume`/`axiom` in `ival_core.ml`; `8` standard `gcd_z` axioms + `3` constant definitions in [`./cameleer/z_spec.mli`](./cameleer/z_spec.mli) | **`0` `Admitted`, `0` axioms** (`92/92` `Print Assumptions` verified `Closed under the global context`) |
| **Clean verification wall time** | `636.64s` (`workers=4`, checked-in report) / `520.38s` (`workers=6`, independent offline re-run; `476.08s` positive + `43.98s` negative) | **`20.13s`** (`15.73s` core before CompCert bridge; `20.13s` full build + extraction + OCaml compile) |
| **3 Frama-C 34.0~beta negative witnesses** | **3/3 rejected** across all 3 provers (Alt-Ergo, CVC5, Z3) | **3/3 formally refuted** (`~ sound_...` proved with zero axioms in [`./rocq/NegativeWitnesses.v`](./rocq/NegativeWitnesses.v)) |
| **CompCert C99 semantics bridge** | Not formalized in Why3 (validated empirically by C99 oracle) | **40 formal bridge theorems** in [`./rocq/IvalCompCertBridge.v`](./rocq/IvalCompCertBridge.v) against CompCert 3.17 `Integers.Make` across 8/16/32/64 bits |
| **Differential probe (24 ops, 13,744 cases)** | `0` wf, `0` soundness, `0` crash | `0` wf, `0` soundness, `0` crash |
| **Track A vs. Track B agreement** | **13,744 / 13,744 (100.00% identical outputs)** | **13,744 / 13,744 (100.00% identical outputs)** |
| **Real C99 `gcc`/`clang` oracle (87,808 checks)** | **`0` failures** (`0.072s` combined) | **`0` failures** (`0.072s` combined) |

---

## 2. Differential Verification Against Live Frama-C 34.0~beta

Measured by [`./diff/run_diff.sh`](./diff/run_diff.sh) running [`./diff/diff_probe.ml`](./diff/diff_probe.ml) inside `framac-analysis:latest` (`Frama-C 34.0~beta (Selenium)`, `OCaml 5.5.2`, `DIFF_SEED=42`, `DIFF_RANDOM_CASES=200`, wall time `0.280s`, saved to [`./diff/diff_report.json`](./diff/diff_report.json)):

### Overall Summary

| Implementation | Total Cases | Well-Formedness Failures | Soundness Failures | Crashes |
| :--- | ---: | ---: | ---: | ---: |
| **Track A (Cameleer)** | 13,744 | 0 | 0 | 0 |
| **Track B (Rocq)** | 13,744 | 0 | 0 | 0 |
| **Frama-C 34.0~beta (live kernel)** | 13,744 | 0 | 243 | 0 |

### Precision Comparison (Sound Outputs Only)

| Pair | Equal | Left Tighter | Right Tighter | Incomparable | Skipped (Frama-C Unsound) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Track A vs. Track B** | 13,744 | 0 | 0 | 0 | 0 |
| **Track A vs. Frama-C 34.0~beta** | 13,171 | 299 | 31 | 0 | 243 |
| **Track B vs. Frama-C 34.0~beta** | 13,171 | 299 | 31 | 0 | 243 |

Breakdown of the non-equal precision cases between Track A/B and live Frama-C 34.0~beta:

- **21 of 24 operations:** Exact 100% equality on every sound case (`top`, `inject_singleton`, `inject_range`, `make`, `mem`, `is_included`, `join`, `narrow`, `widen`, `neg`, `abs`, `add_singleton_int`, `add`, `sub`, `scale`, `mul`, `div`, `ediv`, `c_rem`, `complement_under`, `cast`).
- **`forward_comp` (`264` Track A/B tighter, `0` Frama-C tighter):** Track A and Track B check exact congruence intersection via `narrow` on `Eq`/`Ne`, proving `False`/`True` when two intervals overlap in bounds but are disjoint modulo their congruences (e.g., even vs. odd intervals).
- **`backward_comp_left` (`35` Track A/B tighter, `1` Frama-C tighter):** Track A/B tighten congruence bounds via `narrow`; Frama-C's `Ival` uses an explicit `Int_set` small-set representation on 1 case where removing an interior point reduces a small set more tightly than a single congruence interval.
- **`backward_mult_int_left` (`0` Track A/B tighter, `30` Frama-C tighter, `77` Frama-C unsound):** Frama-C's `Ival` gains extra precision on 30 small-set cases (`Int_set`), while failing soundness on 77 straddling-zero cases due to passing `Z.one` instead of `Z.minus_one`.

### Explicit Reproduction of All 3 Known Frama-C 34.0~beta Bugs

| Bug ID | Concrete Test Case | Frama-C 34.0~beta Output | Track A Output | Track B Output | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `bug_complement_under` | `complement_under 0 255 {-2}` | `[-1..255]` (UNSOUND: `-1 < 0`) | `[0..255]` | `[0..255]` | Reproduced & fixed |
| `bug_c_rem` | `c_rem [1..10] [-10..0]` | `Bottom` (UNSOUND: misses `1 % -10 = 1`) | `[0..9]` | `[0..9]` | Reproduced & fixed |
| `bug_backward_mult_int_left` | `backward_mult_int_left [-10..10] [1..10]` | `Value (Some [0..10])` (UNSOUND: drops `-1`) | `Value (Some [-10..10])` | `Value (Some [-10..10])` | Reproduced & fixed |

---

## 3. Closing Specification Risk: CompCert C99 Bridge & Real `gcc`/`clang` Oracle

Proving `gamma`-soundness against a hand-written mathematical spec leaves one potential gap ("Crack #1"): does our mathematical spec match real ISO C99 machine-integer semantics? We closed this gap from both ends:

1. **Formal Proof Anchor (Track B — CompCert 3.17 Bridge):**
   - Checked `coq-compcert` availability in `ival-rocq:local`: unavailable on Rocq `9.3.0` / OCaml `5.5.2` (upstream CompCert `3.17` targets up to Rocq `9.1`).
   - Kept Rocq `9.3.0` intact and mirrored CompCert `3.17` `lib/Integers.v` `Integers.Make` verbatim in [`./rocq/CompCertIntegersSpec.v`](./rocq/CompCertIntegersSpec.v) (`430` LoC, `21` lemmas, instantiated as `Byte` [8-bit], `Short` [16-bit], `Int` [32-bit], `Int64` [64-bit]).
   - Proved **40 bridge theorems** in [`./rocq/IvalCompCertBridge.v`](./rocq/IvalCompCertBridge.v) (`681` LoC, `0` axioms) linking `Ival_core` to CompCert `repr`/`signed`/`unsigned`, `sign_ext`/`zero_ext`, unsigned wrap-around arithmetic, signed wrapping & no-overflow arithmetic, `divu`/`modu` (`unsigned y <> 0`), `divs`/`mods` (`signed y <> 0 /\ ~(signed x = min_signed /\ signed y = -1)` per ISO C99 §6.5.5), forward/backward `cmp`/`cmpu`, and backward multiplication.
2. **Empirical Compiler Ground-Truth Oracle (`gcc 14.2.0` + `clang 19.1.7`):**
   - [`./diff/c99_oracle.c`](./diff/c99_oracle.c) compiles cleanly under `-std=c99 -Wall -Wextra -Werror` with all four compiler configurations (`gcc -O2`, `gcc -O0`, `clang -O2`, `clang -O0`) inside `framac-analysis:latest`.
   - All four compiled binaries agree **bit-for-bit** on **`33,210` concrete C99 executions** across `int8_t`, `uint8_t`, `int16_t`, `uint16_t`, `int32_t`, `uint32_t`, `int64_t`, and `uint64_t` (covering `MIN`, `MIN+1`, `MAX`, `MAX-1`, `0`, `±1`, `±2^k ± 1`, primes, and seeded random values, excluding C99 UB).
   - [`./diff/diff_probe.ml`](./diff/diff_probe.ml) tests every concrete C99 result against both Track A and Track B on singletons AND non-trivial enclosing intervals (bounded ranges, mod-2 congruences, half-unbounded intervals, and straddling-zero divisors): **`87,808` checks per track in `0.072s`, `0` failures on Track A, `0` failures on Track B**.

---

## 4. Independent Trusted Computing Base (TCB) Audit

### Track A (`cameleer/z_spec.mli` + `Dockerfile.cameleer` + `cameleer/ival_core.ml`)

- **Division semantics (`z_spec.mli` lines 21-36):** `cdiv_z` / `crem_z` map directly to Why3 `int.ComputerDivision` (C99 truncating toward zero, matching Zarith `Z.div` / `Z.rem`). `ediv_z` / `erem_z` are defined **constructively** from `ComputerDivision` across all 4 sign quadrants (`b > 0` and `b < 0`), yielding `a = b * ediv_z a b + erem_z a b` and `0 <= erem_z a b < |b|` with **zero division axioms**.
- **`gcd`/`lcm`/`gcdext` (`z_spec.mli` lines 41-62, 158-169):** `lcm_z` is constructive; `gcd_z` has 8 standard quantifier-free mathematical axioms (`gcd_nonneg`, `gcd_pos`, `gcd_zero_r`, `gcd_zero_l`, `gcd_divides_l`, `gcd_divides_r`, `gcd_le_l`, `gcd_le_r`). All 8 axioms plus `Z.lcm` and `Z.gcdext` Bézout identity were empirically verified against Zarith `1.14` across all 64 pairs of `{-12, -6, -1, 0, 1, 4, 6, 15}` (0 mismatches).
- **`ival_core.ml` hygiene:** Zero `assume`, zero `axiom`, zero `val`, zero `assert false`, zero `==`, zero `ref` / `:=`, zero `Obj.magic`. Every one of the 24 exported GOSPEL contracts was inspected and confirmed non-vacuous.
- **Caveats / TCB components:**
  1. The TCB includes the Cameleer-to-Why3 translator (pinned `d9899b8e` + 3 minimal headless patches in [`./docker/Dockerfile.cameleer`](./docker/Dockerfile.cameleer): `.mli` `ocaml_sig` format registration, `Location.none` guard, `True`/`False` constructor renaming), Why3 `1.8.2` VC generator, and SMT solvers (`Alt-Ergo 2.6.4`, `CVC5 1.1.2`).
  2. OCaml's native compiler ignores `[@ghost]` annotations, so `let[@ghost]` proof helper calls embedded inside exported functions execute at runtime as pure O(1) Zarith arithmetic (no loops, no mutation, no effect on outputs).
  3. Negative witnesses are checked via SMT non-validity (`Timeout` across Alt-Ergo, CVC5, and Z3) rather than constructive refutation (`~ P`).

### Track B (`rocq/zarith_shim.ml` + `rocq/Extract.v` + `rocq/extracted/ival_core_rocq.ml`)

- **Zero-axiom kernel proofs:** All 92 top-level theorems (including the 3 formal bug refutations and 40 CompCert bridge theorems) print `Closed under the global context` under Rocq `9.3.0`'s small proof-checking kernel, with `0` `Admitted`, `0` `Axiom`, `0` `Parameter`, `0` `Conjecture`.
- **Extraction shim audit (`zarith_shim.ml`, 93 LoC):** Audited all 25 `Zarith_shim.*` symbols referenced in the extracted bodies of [`./rocq/extracted/ival_core_rocq.ml`](./rocq/extracted/ival_core_rocq.ml). Verified directly against Rocq `9.3.0` (`Compute`) that edge cases match 1-to-1:
  - `z_fdiv` / `z_fmod`: floor division toward `-oo`, total at `b = 0` (`z_fdiv a 0 = 0`, `z_fmod a 0 = a`), matching Rocq `Z.div` / `Z.modulo` even for `b < 0` (`Z.div (-7) (-2) = 3`, `Z.modulo (-7) (-2) = -1`).
  - `z_quot` / `z_rem`: C99 truncating division toward `0`, mapped to Zarith `Z.div` / `Z.rem`, total at `b = 0`.
  - `z_ediv` / `z_erem`: Euclidean division (`0 <= r < |b|` for all `b <> 0`), proved equivalent to `IvalSpec.ediv_eucl` / `erem_eucl` (`- Z.div a (-b)` for `b < 0`) and mapped to Zarith `Z.ediv` / `Z.erem`.
  - `z_gcd` / `z_lcm`: non-negative, total on zero arguments (`gcd 0 0 = 0`, `lcm a 0 = 0`).
  - Pruned unreachable Stdlib helpers in `Extract.v` (`Pos.size_nat`, `Pos.iter`, `N.sub`, `Pos.compare_cont`): verified via static scan of `extracted/ival_core_rocq.ml` that **zero** references to `Pos`, `Coq_Pos`, `N`, or those stubs appear in any exported function body.
- **Caveats / TCB components:**
  1. The TCB includes Rocq `9.3.0`'s kernel + OCaml extraction mechanism + the 93-line `zarith_shim.ml` (plus Zarith `1.14` / GMP and the OCaml compiler).
  2. `z_pow a b` uses `Z.pow a (Z.to_int b)` for `b >= 0`, assuming bit-width `size` in `cast` fits in an OCaml machine `int` (realistic bit-widths are `<= 128`, whereas huge exponents would raise `Z.Overflow` or OOM regardless).
  3. Because `coq-compcert` is not yet released for Rocq `9.3.0`, [`./rocq/CompCertIntegersSpec.v`](./rocq/CompCertIntegersSpec.v) mirrors CompCert `3.17` `lib/Integers.v` rather than importing the upstream opam package directly (auditable line-by-line against upstream CompCert `v3.17`).

---

## 5. Engineering Trade-Offs & Production Recommendation

1. **Verification speed & CI ergonomics:** Track B (Rocq 9.3) rebuilds and re-checks **all 195 proofs, 92 axiom audits, OCaml extraction, and native compilation in `20.1s`** — roughly **30x faster** than Track A's `636.6s` SMT VC replay (`1,323` split VCs across Alt-Ergo and CVC5) and completely immune to SMT solver version drift or timeout flakes.
2. **Trust & specification strength:** Track B achieves a strictly smaller TCB (no SMT solvers in the TCB, zero axioms, constructive formal refutations of all 3 Frama-C bugs, and a 40-theorem formal CompCert C99 bridge). Track A's advantage is direct verification of idiomatic OCaml source code without an extraction boundary (ideal if Frama-C upstream insists on maintaining human-authored OCaml files directly in-tree, though Track A still required `~2,950` LoC of GOSPEL annotations and `let[@lemma]` helpers to tame nonlinear SMT goals).
3. **Recommendation for Milestone 2 (bitwise/shifts & Frama-C integration):**
   - **Primary verification backbone: Track B (Rocq 9.3 + Zarith extraction + CompCert bridge)** for fast (`~20s`), deterministic, zero-axiom CI verification and direct alignment with CompCert's bitvector/integer semantics (including `Integers.and`/`or`/`xor`/`shl`/`shr`/`shru` in Milestone 2).
   - **Complementary safeguard: Keep the differential harness + real C99 `gcc`/`clang` oracle (`diff/run_diff.sh`, `0.28s`)** as an always-on PR gate catching extraction/shim mismatches or Frama-C kernel regressions immediately.
   - **Keep Track A (Cameleer)** as an independent secondary reference and upstream-contribution path for standalone OCaml modules where direct GOSPEL annotations are preferred over Rocq extraction.
