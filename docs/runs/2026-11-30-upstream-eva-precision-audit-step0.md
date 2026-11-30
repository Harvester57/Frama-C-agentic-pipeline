# Upstream Frama-C/Eva Precision Audit & Completeness Pruning — Step 0 Run Report

- **Documentation Hub:** [`../README.md`](../README.md)
- **Runs Index:** [`./README.md`](./README.md)
- **Source Plan:** [`../plans/upstream-eva-precision-audit-plan.md`](../plans/upstream-eva-precision-audit-plan.md)
- **Upstream Filing Status:** [`../upstream/frama-c/README.md`](../upstream/frama-c/README.md)
- **Date:** 2026-11-30
- **Frama-C `master` SHA:** `382121def1e508b3c80c6a126d18a0e9cb7f21af` (`35.0~~dev (Bromine)`)
- **OSCS `master` SHA:** `4a852abb5661b35ea69d328fcdd50ba8764c6990`

---

## 1. Executive Summary & Step 0 Stop/Go Verdict

Wave 0 and Wave 1 (Step 0 measurement) of [`../plans/upstream-eva-precision-audit-plan.md`](../plans/upstream-eva-precision-audit-plan.md) ran inside isolated scratch Docker containers (`framac-eva-audit-trial:382121d`) against clean upstream Frama-C `master`, `open-source-case-studies` (OSCS), Bitwuzla, and Z3. Zero repository pipeline files (`scripts/`, `templates/`, `schemas/`, `wrappers/`) and zero production images (`framac-analysis:latest`) were modified, and zero upstream network writes were performed.

| Track | Step 0 Gate Criterion | Measured Result | Verdict |
| :--- | :--- | :--- | :---: |
| **Track A** (`bitwise`, `Ival`, `2op` precision audit) | >= 2–3 recurring operator or 2-op gaps where `f#_best` is strictly tighter than Eva **and** discharges real Eva `Unknown` alarms on >= 2 OSCS targets | Across 9 OSCS targets (30,466 unique / 1,490,285 weighted calls), prototype patches for all top gaps in `bitwise` (4 prototypes), `Ival` bitwise/shifts/rewrap (4 surgical bugs), and `2op` idioms (5 rules) discharged **0 real Eva `Unknown` alarms** on all tested targets (`Ival` arithmetic had 0 gaps across 13,800 unique calls). | **STOP** |
| **Track B** (Completeness-guided `-eva-subdivide-non-linear` pruning) | Complete-edge subdivisions consume >= 5% of Eva wall time on subdivision-heavy OSCS targets with 0 alarm regressions when skipped | Across 6 OSCS targets (5,949 subdivision attempts), **0** attempts crossed a provably complete same-polarity edge (**0.00%** wall time). The entire `-eva-subdivide-non-linear` phase consumed **0.01%–0.71%** of Eva wall time (0 alarm regressions when skipped). | **STOP** |

**Decision:** Stop at the Step 0 gate. Do **not** proceed to Waves 2–4 of this alarm-reduction campaign. Four small, zero-overhead upstream `Ival` precision defects (`G1`–`G4`, especially `Int_val.significant_bits` off-by-1 on `-2^k` and `Int_val.shift_right` `Z.Overflow` dropping `max_x >> min_y`) and two `offsm_value.ml` hygiene improvements (`to_offsm` narrowing and `Shiftlt` `strengthen_v`) are documented below for optional standalone upstream cleanup once the `#2832` filing pause lifts.

---

## 2. Wave 0 — Reconnaissance, Upstream Deduplication & Trial Setup

### 2.1 Upstream Deduplication & Filing Pause

- **Active upstream filing pause:** Yes, per [`../upstream/frama-c/README.md`](../upstream/frama-c/README.md), upstream filing remains paused pending maintainer response on overview issue `#2832`. Existing local Eva package `#55` (`numerors` float literal parsing) has zero overlap.
- **Read-only `pub/frama-c` GitLab API check** (`https://git.frama-c.com/api/v4/projects/pub%2Fframa-c/{issues,merge_requests}`): **0 open Eva issues or MRs** touching `bitwise`, `Ival`, or `subdivide-non-linear`:
  - `bitwise`: 14 issues (13 closed; 1 open `#865` is ACSL/Alt-Ergo), 1 closed WP MR (`!17`).
  - `Ival`: 4 closed issues (`#1258`, `#2601`, `#1884`, `#1186`), 2 unrelated open E-ACSL MRs (`!29`, `!31`).
  - `subdivide-non-linear`: 0 issues, 0 MRs; `subdivide`: 4 closed Eva crash issues (`#2585`, `#2610`, `#2563`, `#45`), 0 MRs.

### 2.2 Upstream Eva Source Map (`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`)

- **`bitwise` domain (`-eva-domains bitwise`):** `plugins/eva/src/domains/offsm_domain.ml` (registered as `"bitwise"`, priority 6) and `plugins/eva/src/values/offsm_value.ml`. Stores a bit-level `Cvalue.V_Offsetmap.t` (`O of Cvalue.V_Offsetmap.t | Top`), not a simple `(zeros, ones)` bitvector pair. `BAnd`/`BOr`/`BXor`/`BNot` have forward transformers with `strengthen_v`; `Shiftlt`/`Shiftrt` only handle singleton shift amounts and omit `strengthen_v`; `forward_cast` omits `strengthen_v`; `PlusA`/`MinusA`/`Mult`/`Div`/`Mod` return `Top`; all backward transformers return `None`.
- **`cvalue` / `Ival` integer transfer functions:** `src/kernel/services/abstract_interp/{ival,int_val,int_interval,int_set}.ml` and `plugins/eva/src/values/cvalue_{forward,backward}.ml`. `Int_val` already implements bit-by-bit `BitwiseOperator` (`int_val.ml:880-995`). Backward gaps in `cvalue_backward.ml`: `Shiftlt`, `Shiftrt`, `Div`, `BXor`, `BNot` return `None`; `_backward_mult` is commented out.
- **`-eva-subdivide-non-linear`:** `plugins/eva/src/engine/subdivided_evaluation.ml` (wired from `plugins/eva/src/engine/evaluation.ml`). `gather_non_linear` + `reverse_map` already restrict candidates to lvals occurring multiple times in an expression, and `do_subdiv` short-circuits via `compute_sure_bounds` on iteration 1 when extremum singletons already match unsubdivided bounds.
- **Fast incremental build (verified in `framac-eva-audit-trial:382121d`):** `opam exec -- dune build plugins/eva/src/eva.cmxs` (0.61s); for kernel changes, `opam exec -- dune build src/boot/entry_point.exe plugins/eva/src/eva.cmxs`.

### 2.3 Verified OSCS Target Selection & Baselines

`zlib` and `QCBOR` are absent from OSCS (`miniz` [Deflate] and `x509-parser` [ASN.1/DER] stand in); `monocypher`, `chrony-ntp-core`, and `polarssl` exceeded the 150s per-target budget; `mbedtls` failed parse (`rc=2`). Nine targets ran cleanly for Track A, plus `gzip124` (subdiv=16) for Track B:

| Target (`/home/opam/oscs/<name>/.frama-c`) | Make target | Baseline Wall (s) | Baseline Alarms (unk / red) | Explicit `-eva-domains` for Track A (`+bitwise`) | Notes |
| :--- | :--- | ---: | :---: | :--- | :--- |
| `qlz` | `qlz-compress.eva` | 0.41 | 17 (15u / 2r) | `cvalue,bitwise` | Sub-second bit-packed compression |
| `mini-gmp` | `mini-gmp.eva` | 1.59 | 77 (77u / 0r) | `cvalue,bitwise` | Heavy shifts/div/mod/casts |
| `tweetnacl-usable` | `tweetnacl-usable.eva` | 8.74 | 2 (2u / 0r) | `cvalue,bitwise` | Heavy 64-bit shifts/bitwise (`-no-warn-signed-overflow`) |
| `hiredis` | `hiredis-format.eva` | 23.36 | 236 (236u / 0r) | `cvalue,bitwise` | Protocol/string parsing |
| `miniz` | `miniz-example1.eva` | 31.94 | 2,405 (2,405u / 0r) | `cvalue,bitwise` | Deflate; large alarm surface |
| `semver` | `semver.eva` | 36.08 | 18 (18u / 0r) | `cvalue,bitwise` | `-eva-slevel 82` |
| `x509-parser` | `x509-parser.eva` | 51.43 | 145 (145u / 0r) | `cvalue,symbolic-locations,equality,bitwise` | `-eva-precision 2` (`subdiv=4`) |
| `libmodbus` | `libmodbus-random-client.eva` | 55.54 | 33 (33u / 0r) | `cvalue,symbolic-locations,equality,gauges,bitwise` | `-eva-precision 4` |
| `libspng` | `libspng-example.eva` | 106.97 | 135 (135u / 0r) | `cvalue,symbolic-locations,equality,gauges,octagon,bitwise` | `-eva-precision 5` (`subdiv=100`) |
| `gzip124` (Track B) | `gzip124.eva` | 125.55 | 862 (862u / 0r) | N/A (Track B only; `subdiv=16`: 861u, -1 alarm) | Heavy subdivision target |

**CLI caveat discovered in Wave 0:** Passing bare `-eva-domains +bitwise` alongside `-eva-precision N` marks `-eva-domains` as user-set and prevents `-eva-precision` from enabling its relational domains (inflating `libspng` alarms 135 -> 148 and `libmodbus` 33 -> 45). All `-eva-precision` Track A runs passed the explicit full domain list matching `parameters.ml` `domains n` plus `bitwise`, achieving exact baseline alarm counts on all 9 targets.

---

## 3. Wave 1 — Track A: OSCS Profiling, Bitwuzla Oracle & Prototype Alarm Check

### 3.1 OSCS Profiling Corpus (`EVA_AUDIT_LOG`)

A zero-overhead-when-unset logging hook (`plugins/eva/src/utils/eva_audit_log.ml`, hooked into `offsm_value.ml`, `cvalue_forward.ml`, and `evaluation.ml`) collected deduplicated per-target JSONL records across all 9 OSCS targets with **0 parse errors** and **exact baseline alarm matches**:

| Target | Wall (s) | Alarms (red) | Unique (`bitwise` / `ival` / `2op`) | Weighted (`bitwise` / `ival` / `2op`) |
| :--- | ---: | :---: | :--- | :--- |
| `qlz` | 0.43 | 17 (2r) | 225 (74 / 82 / 69) | 372 (124 / 162 / 86) |
| `mini-gmp` | 1.67 | 77 (0r) | 271 (42 / 197 / 32) | 3,708 (313 / 3,015 / 380) |
| `tweetnacl-usable` | 11.82 | 2 (0r) | 12,825 (2,168 / 10,313 / 344) | 99,234 (16,086 / 82,041 / 1,107) |
| `semver` | 35.22 | 18 (0r) | 222 (0 / 208 / 14) | 46,468 (0 / 46,012 / 456) |
| `miniz` | 46.13 | 2,405 (0r) | 3,698 (833 / 2,618 / 247) | 149,987 (47,628 / 95,520 / 6,839) |
| `hiredis` | 34.18 | 236 (0r) | 1,006 (120 / 709 / 177) | 80,183 (27,683 / 41,756 / 10,744) |
| `x509-parser` | 71.16 | 145 (0r) | 1,718 (119 / 1,546 / 53) | 327,265 (59,158 / 234,500 / 33,607) |
| `libmodbus` | 76.70 | 33 (0r) | 6,138 (1,399 / 4,739 / 0) | 189,464 (70,189 / 119,275 / 0) |
| `libspng` | 137.60 | 135 (0r) | 4,363 (168 / 3,344 / 851) | 593,604 (136,853 / 409,834 / 46,917) |
| **Total** | — | **exact match** | **30,466** | **1,490,285** |

### 3.2 Shard 1: `bitwise` Domain (`offsm_value.ml`) — Bitwuzla Census & Prototypes

Across **4,878 cross-target unique / 358,034 weighted** `bitwise` records (0 timeouts, 0 unsound hits):
- Core bitwise ops (`BAnd`, `BOr`, `BXor`, `BNot`) had **0 pure known-bits transfer gaps** across 1,519 unique / 181,139 weighted calls.
- Top ranked gaps:
  1. `PlusA:no_offsm_transfer` (6 targets, 329 unique, 8,588 weighted, 2,494 pure / 7,412 reduced bits gained, `Best>Iv=3`).
  2. `MinusA:no_offsm_transfer` (5 targets, 88 unique, 2,566 weighted, 322 pure / 2,918 reduced bits gained, `Best>Iv=0`).
  3. `Shiftrt:non_singleton_shift_amount` (4 targets, 51 unique, 7,042 weighted, 1,134 pure / 1,343 reduced bits gained, `Best>Iv=0`).
  4. `Mult:no_offsm_transfer` (4 targets, 74 unique, 3,949 weighted, 45 pure / 862 reduced bits gained, `Best>Iv=0`).
  5. `CastE:cvalue_to_offsm_reduction_gap` (4 targets, 4 unique, 563 weighted; stale `O o` not narrowed in `to_offsm`).
  6. `Shiftlt:non_singleton_shift_amount` (3 targets, 67 unique, 10,382 weighted, 140 pure / 1,641 reduced bits gained).
  7. `Shiftlt:missing_strengthen_v` (1 target `libmodbus`, 44 unique, 154 weighted; leading zeros tighten `Ival` upper bound from `4294967264` to `131040`).

**Prototype alarm-discharge benchmarks (`offsm_value.ml`, exact baseline `-eva-domains` + `bitwise`):**

| Prototype | Change in `offsm_value.ml` | Targets Tested | Alarms Discharged | New / Crash | Wall Delta Range |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `proto1_shift` | Non-singleton `Shiftlt`/`Shiftrt` join (`card<=64`) + `strengthen_v` | 6 | **0** | 0 / 0 | -5.85s (`libmodbus`) to +6.54s (`libspng`) |
| `proto2_narrow_cast` | `safe_narrow_offsm` in `to_offsm` + reduced-product `forward_cast` | 7 | **0** | 0 / 0 | -13.00s (`libmodbus`), -10.12s (`x509`) to +0.01s |
| `proto3_plus_minus` | Exact `tnum_add`/`tnum_sub` + `strengthen_v` | 6 | **0** | 0 / 0 | -7.21s (`libmodbus`) to +5.00s (`x509`) |
| `proto4_mult` | Sound `tnum_mul` + `strengthen_v` | 4 | **0** | 0 / 0 | -1.44s (`libmodbus`) to +6.40s (`libspng`) |
| `proto_all` | All 4 combined (with `offsm_size` guard) | 8 | **0** | 0 / 0 | -10.45s (`x509`) to +25.20s (`libspng`) |

Because `cvalue` (`Ival`) already captures exact interval/congruence bounds in >99.9% of calls (`Best>Iv = 3` out of 33,483 weighted arithmetic/shift calls), none of the `bitwise` gaps discharged real `Unknown` alarms.

### 3.3 Shard 2: `Ival` Bitwise, Shifts & `Rewrap` — Bitwuzla Census & Prototypes

Across **9,537 cross-target unique / 543,724 weighted** records (0 timeouts, 0 unsound hits), `Ival` is **99.12% exact** (0 gaps in `Shiftlt` and `BNot`, 0 modular congruence gaps). Four surgical root causes explained 84/84 gaps:

| Rank | Root Cause (`int_val.ml` / `int_interval.ml`) | Ops | Unique / Weighted | Targets | Example Precision Gain |
| :---: | :--- | :--- | ---: | :--- | :--- |
| **G1** | `Int_interval.cast` (`int_interval.ml:735`) falls back to full `[0, 2^w-1]` on wrap with `modu > 1` instead of per-bucket wrapped min/max | `Rewrap` | 10 / 731 | 3 (`libspng`, `hiredis`, `tweetnacl-usable`) | `[10, 7158278820]%10` u32: `[0, 2^32-2]%2` -> `[4, 2^32-6]%2` |
| **G2** | `Int_val.significant_bits` (`int_val.ml:765`) uses `Z.numbits l` instead of `Z.numbits (Z.lognot l)` for `l < 0` (off-by-1 on every `-2^k`) | `BXor`, `BAnd` | 67 / 450 | 1 (`tweetnacl-usable`) | `[-2^63, 2^63-1] ^ [-2^63, 2^63-1]`: `[-2^64, 2^64-1]` -> `[-2^63, 2^63-1]` |
| **G3** | `Int_val.shift_right` (`int_val.ml:499,517`) catches `Z.Overflow` from `Z.two_power (max_int y)` and drops finite `max_x >> min_y`, returning `[0, +oo]` | `Shiftrt` | 5 / 72 | 1 (`miniz`) | `[0, 65535] >> [0, 2^32-8]%8`: `[0, +oo]` -> `[0, 65535]` |
| **G4** | `Int_val.extract_bit` (`int_val.ml:777`) ignores `modu`, missing fixed low bits `< Z.trailing_zeros modu` | `BOr` | 2 / 3 | 1 (`miniz`) | `{2,3,123} | [0,524280]%8`: `[2, 524287]` -> `[2, 524283]` |

**Prototype alarm-discharge benchmarks (baseline OSCS flags):** G1 (`libspng`, `hiredis`, `tweetnacl-usable`), G2 (`tweetnacl-usable`), G3 (`miniz`), G4 (`miniz`), and `ALL (G1–G4)` across all 6 targets compiled cleanly with **0 crashes, 0 new alarms, and 0 real `Unknown` alarms discharged**.

### 3.4 Shard 3: `Ival` Arithmetic & `2op` Repeated-Variable Idioms — Bitwuzla Census & Prototypes

- **`Ival` arithmetic (`PlusA`, `MinusA`, `Mult`, `Div`, `Mod`, `Neg`):** **13,800 cross-target unique / 488,391 weighted** records (13,717 bounded + 83 unbounded). **0 precision gaps (100.00% optimal)** on all 9 OSCS workloads.
- **`2op` idioms (`dom == "2op"`):** **1,786 cross-target unique / 100,136 weighted** records -> **740 verified precision gaps** (22,152 weighted calls) across 8 families:

| Rank | `2op` Family / Idiom | Targets | Unique | Weighted | Avg / Max Bits | Key Gain (`Eva -> f#_best`) |
| :---: | :--- | :--- | ---: | ---: | :---: | :--- |
| 1 | `x - (x % y)` | `libspng` (1) | 723 | 21,980 | 2.73 / 3.91 | `[1, 2^32-1] mod 1` -> `[8, 2^32-8] mod 8` |
| 2 | `x < (x & y)` | `miniz` (1) | 4 | 71 | 1.00 / 1.00 | `{0, 1}` -> `{0}` (for `x >= 0`) |
| 3 | `(x - c1) - c2` (u32 wrap) | `libspng` (1) | 2 | 30 | 25.68 / 25.68 | `[0, 2^32-1]` -> `[2^32-80, 2^32-1]` |
| 4 | `x >= (x & y)` | `miniz` (1) | 3 | 24 | 1.00 / 1.00 | `{0, 1}` -> `{1}` (for `x >= 0`) |
| 5 | `x + (x == 0)` | `mini-gmp` (1) | 1 | 24 | 0.01 / 0.01 | `[0, 256]` -> `[1, 255]` |
| 6 | `x - (x & (2^k-1))` | `miniz` (1) | 3 | 14 | 3.02 / 3.15 | `[1, 71] mod 1` -> `[8, 64] mod 8` |
| 7 | `(x + 1) & x` | `miniz` (1) | 3 | 8 | 1.00 / 1.00 | `mod 1` -> `rem 0, mod 2` |
| 8 | `(x - 1u) >> 8` | `tweetnacl-usable` (1) | 1 | 1 | 23.00 / 23.00 | `[0, 16777215]` -> `{0, 16777215}` |

**Prototype alarm-discharge benchmarks (`evaluation.ml`, `P1`–`P5`):** All 5 rules compiled cleanly, verified active runtime narrow hits (`miniz`: `p1=14, p2=59, p5=8`; `mini-gmp`: `p4=12`), **0 crashes, 0 new alarms, and 0 real `Unknown` alarms discharged** on `mini-gmp`, `miniz`, and `libspng` (`P1`+`P3` saved 3.89s wall time on `libspng` because `-eva-precision 5`'s `subdiv=100` already recovered `x - (x % f)`).

---

## 4. Wave 1 — Track B: Completeness Classification & `-eva-subdivide-non-linear` Telemetry

### 4.1 Bitwuzla Exact Completeness Classification (SimplyTheBest Sec. 4.2)

Verified via exact finite-domain Bitwuzla QF_BV proofs (`unsat` = complete, `sat` = concrete counterexample; 29 operator variants, 28.1s):

| Operator (4-bit exact; 3-bit for unbounded `Mult`/`Shiftlt`) | `bitwise` Fwd | `bitwise` Bwd | `Ival` Fwd | `Ival` Bwd | Eva Notes |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `PlusA` / `MinusA` (wrap u4) | NO | NO | NO | NO | `offsm`: Top; `Ival`: wraps via `cast_int_to_int` |
| `PlusA` / `MinusA` (no-ovf) | N/A | N/A | **YES** | NO | `Ival` Bwd NO due to congruence gaps |
| `Mult` (wrap u4) | NO | NO | NO | NO | `cvalue_backward`: `_backward_mult` commented out |
| `Mult` (no-ovf u3) | N/A | N/A | **YES** | NO | `Ival` theoretical Fwd exact; Bwd NO |
| `Div` / `Mod` (u4, s4) | NO | NO | NO | NO | `cvalue_backward`: `Div` -> None, `Mod` partial |
| `BAnd`, `BOr`, `BXor` (u4) | **YES** | **YES** | NO | NO | `offsm`: Fwd complete, Bwd None; `Ival`: `BXor` Bwd None |
| `Shiftlt` / `Shiftrt` (var shift) | NO | NO | NO | NO | `offsm`: Top for non-singleton shift; `Ival` Bwd None |
| `Shiftlt` (const, wrap u4) / `Shiftrt` (const u4) | **YES** | **YES** | NO | NO | `offsm`: Fwd complete (omits `strengthen_v`) |
| `Shiftlt` (const, no-ovf) | N/A | N/A | **YES** | **YES** | Exact scaling by `2^c` in `Ival` |
| `Shiftrt` (const s4, arithmetic) | **YES** | NO | NO | NO | `bitwise` Bwd NO: sign-bit replication couples upper bits |
| `BNot` (u4, s4) | **YES** | **YES** | **YES** | **YES** | Affine bijection (`-x - 1`); `Ival`/`offsm` Bwd both None |
| `Neg` (wrap u4 / no-ovf s4) | NO / N/A | NO / N/A | NO / **YES** | NO / **YES** | `Ival` Fwd & Bwd both complete without overflow |
| `CastE` narrow (`u4->u2`, `s4->s2`) | **YES** | **YES** | NO | NO | `offsm`: Fwd complete (omits `strengthen_v`) |
| `CastE` widen zext (`u2->u4`) | **YES** | **YES** | **YES** | **YES** | Exact in both domains |
| `CastE` widen sext (`s2->s4`) | **YES** | NO | **YES** | **YES** | `bitwise` Bwd NO: sign-bit replication |
| `CastE` sign-change (`s4<->u4`) | **YES** | **YES** | NO | NO | Bit-pattern identity; splits `Ival` range across 0 |

### 4.2 `-eva-subdivide-non-linear` Telemetry & Skip-Complete A/B

Instrumented `plugins/eva/src/engine/subdivided_evaluation.ml` (`EVA_SUBDIV_TELEMETRY`, `EVA_SUBDIV_SKIP_COMPLETE=1`) across 6 OSCS targets:

| Target (subdiv config) | Clean Base / Skip Wall (s) | Alarms Base / Skip | Subdiv Attempts (Improved) | Subdiv Wall (% Eva) | Complete-Edge Attempts (% Eva) | `reduce_by_enum` Wall (% Eva) | Dominant Subexpr Shapes |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `tweetnacl-usable` (`subdiv=16`) | 8.07 / 7.97 | 2 / 2 | 703 (0) | 0.052s (**0.65%**) | 0 (**0.00%**) | 0.00s (0.00%) | poly/shift/mask (`*`, `>>`, `&`, `%`) |
| `miniz` (`subdiv=16`) | 28.49 / 28.48 | 2,405 / 2,405 | 283 (2) | 0.147s (**0.51%**) | 0 (**0.00%**) | 0.51s (1.77%) | `(V&V)`, shifts/xor, `(V-(V&C))` |
| `x509-parser` (`-eva-precision 2`, `subdiv=4`) | 48.69 / 48.27 | 145 / 145 | 1,480 (0) | 0.307s (**0.65%**) | 0 (**0.00%**) | 1.89s (4.00%) | 100% `((W:V)!=(W:V))` |
| `libmodbus` (`-eva-precision 4`) | 52.97 / 52.64 | 33 / 33 | 22 (0) | 0.004s (**0.01%**) | 0 (**0.00%**) | 0.84s (1.63%) | 100% `((W:V)!=(W:V))` |
| `libspng` (`-eva-precision 5`, `subdiv=100`) | 104.17 / 118.74 | 135 / 135 | 220 (176) | 0.245s (**0.22%**) | 0 (**0.00%**) | 2.55s (2.24%) | 100% `(V-(V%(N:C)))` |
| `gzip124` (`subdiv=16`) | 160.70 / 164.10 | 861 / 861 | 3,241 (186) | 1.053s (**0.71%**) | 0 (**0.00%**) | 6.69s (4.49%) | `x-(x%c)`-like, `<`/`==`/`<=`, `*`, `^` |

Across all 5,949 subdivision attempts, **0** crossed a provably complete same-polarity edge (`0.00%`), and the entire `-eva-subdivide-non-linear` phase is only **0.01%–0.71%** of Eva wall time (far below the `>= 5%` gate), with 0 alarm regressions when skipped.

---

## 5. Key Commands Used

- **Trial image & incremental Eva build (inside `framac-eva-audit-trial:382121d`):**
  ```bash
  opam exec -- dune build plugins/eva/src/eva.cmxs
  opam exec -- dune build src/boot/entry_point.exe plugins/eva/src/eva.cmxs
  ```
- **OSCS parse & profiled Eva invocation (per target in `/home/opam/oscs/<target>/.frama-c`):**
  ```bash
  opam exec -- make <stem>.parse
  EVA_AUDIT_LOG=/tmp/<target>.jsonl opam exec -- frama-c -load <stem>.parse/framac.sav ... -eva -eva-domains <explicit-domain-list>
  ```
- **Track B telemetry & skip-complete A/B:**
  ```bash
  EVA_SUBDIV_TELEMETRY=/tmp/<target>_subdiv.json opam exec -- frama-c -load <stem>.parse/framac.sav ... -eva
  EVA_SUBDIV_SKIP_COMPLETE=1 opam exec -- frama-c -load <stem>.parse/framac.sav ... -eva
  ```
- **Documentation checks (repository root):**
  ```powershell
  $env:PYTHONIOENCODING="utf-8"
  python tools/check_generated_text.py
  python -m pytest tests/test_docs_structure.py tests/test_extract_references.py -n auto
  ```

---

## 6. Follow-up: Backward Transfer Functions Step 0 Audit (`cvalue_backward.ml`)

Because Wave 0 recon revealed that `plugins/eva/src/values/cvalue_backward.ml` returns `None` for `Shiftlt`, `Shiftrt`, `Div`, `BXor`, `BNot`, and commented-out `Mult` (as well as non-identity `backward_cast`), we ran a dedicated Step 0 backward-transfer audit across all 10 OSCS targets (`qlz`, `mini-gmp`, `tweetnacl-usable`, `semver`, `miniz`, `hiredis`, `x509-parser`, `libmodbus`, `libspng`, `gzip124`).

### 6.1 Upstream Dedup & Profiling Corpus (`EVA_BWD_LOG`)

- **Read-only `pub/frama-c` GitLab dedup:** **0 open Eva issues or MRs** on `cvalue_backward`, `backward_mult`, `backward_shift`, `backward_div`, `backward_xor`, or `backward_bnot`.
- **Corpus (`5,790` unique / `347,952` weighted integer calls, 0 parse errors, exact baseline alarms):**
  - Unimplemented (`None`) calls: `Shiftlt` (`24,722` across 4 targets), `Div` (`7,431` across 3 targets), `Shiftrt` (`3,784` across 3 targets), `Cast` `out=null` (`3,024` across 4+ targets), `Mult` (`1,423` across 5 targets), `BXor` (`8`), `BNot` (`4`).

### 6.2 Bitwuzla Backward Oracle Census (`bwd_f#_best`, 0 unsound hits)

| Op | Uniq Recs | Gap Recs | Gap Calls | Gap Targets (distinct) | Key Root Cause |
| :--- | ---: | ---: | ---: | :--- | :--- |
| `Shiftlt` | 47 | 24 | 23,879 | 4 (`gzip124`, `libmodbus`, `libspng`, `miniz`) | Returns `None`; top hit `1 << v2` in `gzip124` (`22,373` calls) misses `v2 <= 30` under `-warn-signed-overflow` |
| `Div` | 541 | 541 | 7,431 | 3 (`gzip124`, `libmodbus`, `libspng`) | Returns `None` (both dividend `v1` and divisor `v2` gaps) |
| `Shiftrt` | 26 | 26 | 3,784 | 3 (`gzip124`, `miniz`, `x509-parser`) | Returns `None` (`100%` of calls lose precision) |
| `Cast` | 3,345 | 16 | 2,987 | 4 (`gzip124`, `libmodbus`, `libspng`, `hiredis`) | Returns `None` on same-width sign flips and narrowing casts (misses `mod 2^dst_w`) |
| `BAnd` | 453 | 24 | 1,778 | 3 (`hiredis`, `gzip124`, `libmodbus`) | Missing low-bit mask congruence `v1 & (2^k - 1) == r => v1 == r (mod 2^k)` |
| `MinusA` / `PlusA` | 1,174 | 18 | 2,220 | 3 (`gzip124`, `libmodbus`, `miniz`) | `backward_add_int` calls `reinterpret` unconditionally before narrowing |
| `Mult` | 53 | 45 | 1,165 | 4 (`gzip124`, `libspng`, `miniz`, `x509-parser`) | `_backward_mult` commented out; **latent soundness bug found** in dormant `src/kernel/services/abstract_interp/ival.ml:640` (`backward_mult_neg_left min Z.one result` passes `Z.one` instead of `Z.minus_one` when `right` straddles `0`) |
| `Mod` / `BNot` / `BOr` / `BXor` / `Neg` | 66 | 5 | 18 | 2 (`libspng`, `miniz`) | `BNot` returns `None` (4 calls); `Mod` 4 trivial trims; `BOr`/`BXor`/`Neg` 0 gaps |

### 6.3 Sound Prototypes & Real OSCS Alarm-Discharge Benchmark

All prototypes were soundness-verified with Bitwuzla (`17,040` arithmetic cases + `1,440` bitwise/shift/cast cases, 0 counterexamples) and benchmarked on OSCS with exact baseline flags (0 crashes, 0 new alarms, 0 red regressions):

- **Bitwise / Shifts / Cast (`P_shiftlt`, `P_shiftrt`, `P_cast`, `P_band`, `P_xor_bnot`, `P_all`):**
  - **`P_shiftlt` discharged 3 real Eva `Unknown` alarms in `gzip124` (`862 -> 859`)**:
    1. `inflate.c:400 [huft_build] (shift) 0 <= j_0 < 32`
    2. `unlzw.c:274 [unlzw] (signed_overflow) n_bits + 1 <= 2147483647`
    3. `unlzw.c:280 [unlzw] (signed_overflow) 1 << n_bits <= 2147483647`
  - On 14 targeted Eva regression tests (`plugins/eva/tests/value/`), **13 were identical and 1 became strictly more precise** (`shift_big.i`: `j in [0..31]` -> `[0..30]`, `{1; 10; 31}` -> `{1; 10}`), with 0 regressions.
  - All other prototypes (`P_shiftrt`, `P_cast`, `P_band`, `P_xor_bnot`) discharged 0 `Unknown` alarms across the 7 tested OSCS targets (`gzip124`, `libspng`, `libmodbus`, `x509-parser`, `miniz`, `hiredis`, `mini-gmp`).
- **Arithmetic (`P_div`, `P_mult`, `P_addsub`, `P_all`):**
  - Discharged **0 real Eva `Unknown` alarms** across all 8 tested OSCS targets (`libspng`, `gzip124`, `libmodbus`, `x509-parser`, `miniz`, `tweetnacl-usable`, `hiredis`, `semver`), though all 3 proved synthetic assertions in `smoke_test.c`.

### 6.4 Backward Transfer Step 0 Verdict

- **Multi-target alarm gate (`>= 2` OSCS targets):** Not met as a broad campaign (`1` OSCS target — `gzip124` — discharged `3` real `Unknown` alarms via `P_shiftlt`).
- **Targeted upstream candidates (worth packaging individually when `#2832` lifts):**
  1. **`backward_shiftlt` (`cvalue_backward.ml`):** Discharges 3 real `Unknown` alarms on `gzip124`, strictly improves upstream's own `shift_big.i`, 0 regressions, neutral wall time.
  2. **`Ival.backward_mult_int_left` latent soundness bug (`src/kernel/services/abstract_interp/ival.ml:640`):** `Z.one` typo instead of `Z.minus_one` in `backward_mult_neg_left` when `right` straddles `0`.
