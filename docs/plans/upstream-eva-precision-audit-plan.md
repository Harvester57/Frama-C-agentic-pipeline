# Upstream Frama-C/Eva Precision Audit & Completeness Pruning Plan

- **Documentation Hub:** [`../README.md`](../README.md)
- **Plans Index:** [`./README.md`](./README.md)
- **Paper Assessment Context:** [`./papers-assessed.md`](./papers-assessed.md#7-simplythebest-a-fistful-of-abstract-values)
- **Upstream Contribution Workflow:** [`../../skills/upstream-bug-report/SKILL.md`](../../skills/upstream-bug-report/SKILL.md)
- **Status:** Stopped at Step 0 Gate (2026-11-30) — Track A: **STOP** (0 real Eva `Unknown` alarms discharged across 9 OSCS targets), Track B: **STOP** (`0.00%` complete-edge wall time; `0.01%`–`0.71%` total subdivide wall time across 6 OSCS targets). Full measurements in [`../runs/2026-11-30-upstream-eva-precision-audit-step0.md`](../runs/2026-11-30-upstream-eva-precision-audit-step0.md).
- **Date:** 2026-11-30

---

## 1. Context & Motivation

This plan adapts two mechanisms from *A Fistful of Abstract Values: Crafting the Transformers Compilers Actually Need* (SimplyTheBest; Kennedy, Peng, Fan, Regehr, D'Antoni, Greenman, POPL 2027, `DOI 10.1145/3871734`) for **upstream Frama-C (`pub/frama-c`)**, specifically Frama-C's Eva plug-in.

- **Why this is an upstream Frama-C plan, not a pipeline change:** As recorded in [`./papers-assessed.md`](./papers-assessed.md#7-simplythebest-a-fistful-of-abstract-values), nothing from SimplyTheBest transfers directly to our verification pipeline because the pipeline invokes Frama-C Eva as a black box ([`../../scripts/run_eva_slice.py`](../../scripts/run_eva_slice.py), `BASE_DOMAINS = ("cvalue", "equality", "symbolic-locations", "octagon", "gauges")`, allowlisted flags in [`../../scripts/eva_options.py`](../../scripts/eva_options.py)).
- **Why it fits upstream Frama-C/Eva:** Upstream Eva owns its abstract domains and transfer functions—including the `bitwise` domain (known-bits: `0`/`1`/`?`, the exact lattice of LLVM's `KnownBits`), `Ival` (`cvalue` intervals + modular congruences), and `-eva-subdivide-non-linear`.
- **Why we do NOT ship lookup tables upstream:** SimplyTheBest's evaluation shows material corpus dependence (Table 2: 5-fold cross-validation on `KnownBits` drops from 93.04% by file to 67.78% by project, and 47.20% on fold 5), and auto-generated multi-thousand-row tables are hard for upstream maintainers to review and maintain. Instead, we use SimplyTheBest's SMT oracle and completeness theory as an **offline discovery and formal-verification engine** to produce small, deterministic, readable, **provably sound** OCaml patches to Eva.

### Two Candidate Tracks

1. **Track A (Primary) — SMT-audited precision improvements to Eva's `bitwise` and `Ival` transfer functions:**
   Use offline Bitwuzla/Z3 queries (`f#_best`, SimplyTheBest Section 3.3.1) against inputs profiled on Frama-C's `open-source-case-studies` (OSCS) to locate high-frequency precision gaps in Eva's single-operator and 2-operator repeated-variable idioms (e.g., `x & (x - 1)`, `x - (x % y)`, shift/mask/modulo/cast patterns), then implement clean closed-form OCaml transfer rules proved sound by SMT.
2. **Track B (Secondary, zero soundness risk) — Completeness-guided pruning for `-eva-subdivide-non-linear`:**
   Use forward- and backward-completeness classification of C/CIL integer operators in `bitwise` and `Ival` (SimplyTheBest Section 4.2, Definition 4.1, Corollary 4.2) to skip subdivision attempts across provably complete edges with no variable reuse. Skipping a subdivision is sound by construction and provably loses no precision, targeting wall-time reduction on subdivision-heavy codebases with zero alarm regressions.

### Key Caveats to Respect

- **CIL three-address form vs. LLVM SSA:** Frama-C's CIL front-end splits compound C expressions into temporaries across statements. Multi-operator pattern recognition must hook into Eva's expression-evaluation / `symbolic-locations` layer (where `-eva-subdivide-non-linear` already reconstructs shared-variable sub-expressions), not just `Ival` in isolation.
- **Sparsity scope (SimplyTheBest Section 8):** Empirical sparsity was measured only on `KnownBits`, `UConstRange`, and `SConstRange`. Eva's `bitwise` domain is a direct match; `Ival` (intervals + congruences + small sets) and relational domains (`octagon`, `gauges`) must be measured in Step 0 rather than assumed.
- **No auto-filing:** Every upstream package must pass [`../../tools/upstream_audit/file_upstream.py`](../../tools/upstream_audit/file_upstream.py) `check`, respect any active filing pause in [`../upstream/frama-c/README.md`](../upstream/frama-c/README.md), and stop for explicit owner go-ahead before any network write.

---

## 2. Detailed Wave-by-Wave Plan

### Wave 0 — Reconnaissance & Environment Setup (Sequential prerequisite)

1. **Locate upstream Eva modules on Frama-C `master`** (in `framac-master-audit:*`):
   - `bitwise` domain transfer functions,
   - `cvalue` / `Ival` integer transfer functions (bitwise, shifts, division/modulo, signed/unsigned casts),
   - `-eva-subdivide-non-linear` expression-selection and subdivision loop.
2. **Upstream deduplication & filing-pause check:**
   - Search `pub/frama-c` issues and MRs (read-only) and [`../upstream/frama-c/README.md`](../upstream/frama-c/README.md) for open work touching `bitwise`, `Ival`, or `subdivide-non-linear`.
   - Record any active upstream filing pause before planning submission.
3. **Prepare isolated trial workspace:**
   - Check out Frama-C `master` and `open-source-case-studies` (OSCS) in a scratch container/worktree.
   - Install `bitwuzla` (and/or `z3`) in the trial container only; never modify the hardened analysis image.

### Wave 1 — Step 0 Measurement & Precision-Gap Census (Stop/Go Gate)

Run Track A and Track B in parallel:

- **Track A1 — OSCS profiling:**
  1. Add a temporary local logging hook in Eva's `bitwise` (and optionally `Ival`) evaluation functions on a throwaway `master` branch to log `(op_or_2op_pattern, bitwidth, signedness, abstract_inputs, eva_output)` and call counts.
  2. Run across a representative OSCS subset (e.g., `zlib`, `chrony`, `libspng`, `monocypher`, `tweetnacl`, `mbedtls`, plus `QCBOR`), deduplicating records per target.
- **Track A2 — Offline SMT oracle (`f#_best`):**
  1. For each unique `(op, inputs, eva_output)`, compute `f#_best(inputs)` offline with Bitwuzla via quantifier-free lattice descent (SimplyTheBest Section 3.3.1: per-bit queries for `bitwise`, binary search on interval endpoints for `Ival`).
  2. Rank precision gaps by `(call frequency, bits/range gained, distinct OSCS targets)`.
  3. Prototype-patch the top 5–10 gaps locally and measure how many real Eva `Unknown` alarms they discharge on OSCS.
- **Track B1 — Completeness classification & subdivision telemetry:**
  1. Classify C/CIL integer operators as forward-complete / backward-complete in `bitwise` and `Ival` (SimplyTheBest Section 4.2), backed by SMT proofs (and concrete counterexamples for incomplete operators).
  2. Instrument `-eva-subdivide-non-linear` on OSCS to count subdivision attempts crossing a provably complete edge (no variable reuse across the cut) and measure their wall-time share.

#### Step 0 Stop/Go Gate (hard barrier)

- **Track A Go:** At least 2–3 recurring operator or 2-op gaps where `f#_best` is strictly tighter than Eva *and* discharges real Eva `Unknown` alarms on >= 2 OSCS targets. Otherwise **stop Track A** and record the result.
- **Track B Go:** Complete-edge subdivisions consume >= 5% of Eva wall time on subdivision-heavy OSCS targets, with 0 alarm regressions when skipped. Otherwise **stop Track B** and record the result.

### Wave 2 — Per-Gap Rule Design, Formal Soundness Proof & OCaml Patch

For each surviving gap `G_1 ... G_k` (independent per operator or 2-op idiom, each in its own isolated git worktree):

1. **Closed-form OCaml rule:** Write a minimal, idiomatic OCaml transfer-function patch (no opaque lookup tables).
2. **Formal soundness verification (mandatory):**
   - Encode the exact C/CIL semantics and the new OCaml transfer function in SMT-LIB2.
   - Prove `forall x in gamma(A): f_C(x) in gamma(f#_new(A))` (`unsat`) across all C widths (`8, 16, 32, 64` bits, signed and unsigned), covering `INT_MIN`, shift-by-width, division/modulo by `0` or `-1`, signed/unsigned wrap, and `bottom`/`top`.
   - Optional: mechanize width-parametric soundness (and Track B's completeness table) in Lean 4 or Rocq.
3. **OCaml-to-SMT transcription check:** Run randomized concrete-vs-abstract property tests (`QCheck` in OCaml and/or Csmith-generated snippets) comparing `f#_new` against concrete execution and `f#_old` to rule out any mismatch between the OCaml code and the SMT model.
4. **Independent proof/transcription audit:** A fresh verifier subagent inspects the gap's worktree to confirm that the SMT-LIB2 encoding faithfully models both the C semantics and the OCaml patch.
5. **Minimal C reproducer & `ptests` oracle test:** Write a 5–20 line synthetic C test under Frama-C's `tests/value/` showing the alarm discharged (or tighter `Frama_C_show_each`) plus corner cases.

### Wave 3 — Full Regression Suite & OSCS A/B Benchmark

For each validated patch `G_i` (on a clean `master` branch):

1. Run Frama-C's full Eva `ptests` suite and confirm 0 unexpected oracle regressions.
2. Run OSCS A/B comparison (baseline `master` vs. `master + G_i`) and record:
   - alarms discharged (grouped by kind: overflow, shift, memory access),
   - wall-time and peak-memory delta (must be negligible or negative),
   - zero new alarms.
3. If two patches modify the same OCaml file, prefer submitting independent single-topic MRs; if stacked, serialize rebase/merge order and re-run `ptests` on the combined stack.

### Wave 4 — Upstream Packaging & Mechanical Verification (No Auto-Filing)

1. For each validated patch, create a standalone package `NN` under [`../upstream/frama-c/`](../upstream/frama-c/README.md) following [`../../skills/upstream-bug-report/SKILL.md`](../../skills/upstream-bug-report/SKILL.md):
   - `frama-c-<slug>.md` (full diagnosis, SMT proof summary, OSCS A/B table),
   - `repro/NN-<slug>.sh` + minimal `.c` (POSIX `sh`, LF endings, exits `1` before fix and `0` after),
   - `patches/NN-<slug>.patch` (`git format-patch` against `master`),
   - `filing/NN-<slug>-issue.md` and `filing/NN-<slug>-mr.md` (self-contained, attaching the SMT verification script and OSCS numbers, with an accurate LLM-assistance disclosure line).
2. Run `python tools/upstream_audit/file_upstream.py check` on every package.
3. **Owner go-ahead gate:** Stop before any network write (`file_upstream.py issue` / `mr` or `git push`) and present the validated packages to the owner.

---

## 3. Subagent Parallelization Map

Waves 1 through 4 parallelize cleanly across OSCS target shards, operator families, and independent upstream packages.

```mermaid
flowchart TD
    W0["Wave 0: Upstream Recon and Trial Container (1-2 agents)"]
    W0 --> A1["Wave 1A: OSCS Profiling Shards (N parallel agents)"]
    W0 --> B1["Wave 1B: Completeness Table and Subdivide Telemetry (1 agent)"]
    A1 --> A2["Wave 1A-SMT: Bitwuzla Gap Oracle Shards (M parallel agents)"]
    A2 --> GATE{"Step 0 Stop/Go Gate (coordinator, sequential)"}
    B1 --> GATE
    GATE -- "Go: gaps G1..Gk" --> W2["Wave 2: Per-Gap Patch, SMT Proof, QCheck, ptest (K parallel agents, isolated worktrees)"]
    W2 --> REV["Wave 2-Verify: Independent Proof and Transcription Audit (K parallel agents)"]
    REV --> W3["Wave 3: Full ptests and OSCS A/B Benchmark (parallel per gap and target shard)"]
    W3 --> W4["Wave 4: Upstream Packaging and file_upstream.py check (parallel per package)"]
    W4 --> STOP["Owner Go-Ahead Gate (no network writes)"]
```

### Parallelization & Isolation Matrix

| Wave | Parallelizable? | Sharding Strategy | Isolation / Conflict Rule |
| :--- | :--- | :--- | :--- |
| **Wave 0** (Recon & setup) | Partially (2 agents) | Agent 1 reads upstream Eva OCaml (`bitwise`, `Ival`, `subdivide-non-linear`); Agent 2 checks GitLab dedup + OSCS/Bitwuzla trial container | Read-only / trial container |
| **Wave 1A** (OSCS profiling) | **Yes (high)** | Shard OSCS targets across `N` workers (4–6 targets each); merge deduplicated JSONL logs | Shared read-only instrumented binary, disjoint output directories |
| **Wave 1A-SMT** (Bitwuzla oracle) | **Yes (high)** | Shard unique `(op, inputs)` by operator family (`and/or/xor`, `shifts`, `div/rem`, `add/sub`, `casts`, `2-op idioms`) | Pure offline CPU, no shared state |
| **Wave 1B** (Track B) | **Yes** (parallel with 1A) | Dedicated subagent for completeness classification + `-eva-subdivide-non-linear` telemetry | Separate trial branch |
| **Step 0 Gate** | **No (barrier)** | Coordinator aggregates gap rankings, alarm counts, and Track B wall-time telemetry to decide Go/Stop | Sequential decision |
| **Wave 2** (Rule + SMT proof + test) | **Yes (high)** | One subagent per surviving gap `G_i` (OCaml patch, SMT-LIB2 soundness proof, `QCheck`/Csmith test, `ptests` oracle) | **Isolated git worktree** per gap cut from `master` |
| **Wave 2-Verify** (Independent audit) | **Yes (high)** | Fresh verifier subagent per gap audits OCaml-to-SMT correspondence and C-semantics corner cases | Read-only on gap's worktree; never the same agent that authored the patch |
| **Wave 3** (`ptests` + OSCS A/B) | **Yes (high)** | Run `ptests` per patch worktree in parallel; shard OSCS A/B targets across workers | Isolated worktrees; serialize only if stacking two patches on the same OCaml file |
| **Wave 4** (Upstream packaging) | **Yes (high)** | One subagent per package `NN` to author `frama-c-<slug>.md`, `repro/`, `patches/`, `filing/` and run `file_upstream.py check` | Disjoint package numbers `NN` |

---

## 4. Verification Commands

Documentation checks for this plan (repository root):

```powershell
$env:PYTHONIOENCODING="utf-8"
python tools/check_generated_text.py docs/plans/upstream-eva-precision-audit-plan.md docs/plans/README.md
python -m pytest tests/test_docs_structure.py tests/test_extract_references.py -n auto
```

Upstream package checks (Wave 4, per package `NN`):

```powershell
$env:PYTHONIOENCODING="utf-8"
python tools/upstream_audit/file_upstream.py check NN
```
