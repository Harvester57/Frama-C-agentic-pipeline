# Assessed Papers Ledger

One row per research paper that has been read for what it could improve in the pipeline, including the papers that yielded nothing. The [`paper-assessment`](../../skills/paper-assessment/SKILL.md) skill reads this file first, so that a paper is not assessed twice and a closed dead end is not proposed again, and adds a row per paper when it finishes.

- **Verdict** is the outcome at the time of the assessment:
  - `yields`: at least one tier was planned from it;
  - `decision`: its only output is a decision left to the user;
  - `watch`: nothing to build, but a named event would change that;
  - `nothing`: no mechanism transfers;
  - `triaged`: read in triage mode only, with at least one mechanism that may transfer. No plan exists and nothing was mapped or challenged, so the next full assessment replaces the row.
- **The current state of a tier is not kept here.** It is in the plan and in [`./backlog.md`](./backlog.md).
- PDFs are in the gitignored `docs/papers/` folder, so papers are cited by file name or arXiv id and never linked.
- Papers that led to no separate plan are assessed in the sections below the table.

| Paper | Source | Assessed | Verdict | Where | Outcome in one line |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Discovering formally verified quantum programs with AI (Shirobokov et al., 2026) | `arXiv:2611.09822v1` | 2026-11-09 | `yields` | [`./archive/formal-discovery-plan.md`](./archive/formal-discovery-plan.md) | Seven tiers: dead-end ledger, seam evidence in negotiate briefs, Rule 3 alignment, trivial-stub mutant, trivial-aware rank, proof carry-forward; the shared lemma library (Tier 7) is deferred. |
| Loop Invariants from Counterexamples (Greitschus, Dietsch, Podelski, SAS 2017) | `978-3-319-66706-5_7.pdf` | 2026-11-10 | `yields` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), Tier 1 | Eva loop-head states as invariant candidates: Step 0 failed and the `-eva-annot` trial (Tier 1b) was closed with a stop, because Eva's ranges are the C type's or the harness's. Loop invariant seeds from loop facts replaced it. |
| Heurix (Mattar, Alberti, Perrelle, Sadou, SAS 2026) | artifact `README.md` only; the paper was not read | 2026-11-10 | `yields` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), Tier 2 | A trial of the pretrained model against the recorded Eva tuning decisions, with no pipeline change; postponed. Reassess when the paper itself is available. |
| Responsibility Analysis by Abstract Interpretation (Deng, Cousot, 2019) | `1907.08251v1.pdf` | 2026-11-10 | `yields` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), Tier 3 | The decision point in the verifier trace, from Definition 1. The static analysis of Appendix B is not pursued: no implementation, and Eva has no backward analysis. |
| Agentic Interpretation (Mitchell, Wang, 2026) | `2605.12694v1.pdf` | 2026-11-10 | `yields` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), Tier 4 | The evidence basis on rejections (`checked`, `located`, `model`). The worklist architecture is not taken: no implementation, no evaluation, termination only. |
| A Lattice of Union-Finds (Lesbre, Lemerre, SAS 2026) | `2026-sas-union-find-lattice-with-appendices.pdf` | 2026-11-10 | `watch` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), "Not pursued" | For authors of abstract domains; the pipeline uses Eva as a black box. Watch for an Eva domain built on labelled union-find. |
| Abstract Interpretation for Generalized Heuristic Search in Model-Based Planning (Tan, Tenenbaum, Mansinghka, 2022) | `2208.02938v1.pdf` | 2026-11-10 | `nothing` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), "Not pursued" | About PDDL planners; nothing maps to the pipeline. |
| Inferring Empirical Sound Resource Bounds (Frontull, Meitinger, Moser, SAS 2026) | `2608.11833v1.pdf` | 2026-11-10 | `nothing` | [`./archive/papers-generalization-plan.md`](./archive/papers-generalization-plan.md), "Not pursued" | Pure functional programs, a custom symbolic executor, bounds valid only on the explored sizes; the pipeline has no cost model to feed. |
| ProofCoder (Afonso, Lynce, Morisio, Ferreira) | `arXiv:2611.14106v1` | 2026-11-16 | `yields` | [`./proof-papers-generalization-plan.md`](./proof-papers-generalization-plan.md), Tier 2 | A census of residual WP goals, then a Rocq trial on a sample with no pipeline change; integration only after a go. |
| VeriGen-C (Wang, Li, Sun, Cai) | `arXiv:2610.30725v1` | 2026-11-16 | `yields` | [`./proof-papers-generalization-plan.md`](./proof-papers-generalization-plan.md), Tier 3 | The contract shape (`functional` or `safety_only`) in the report. Proof anchors and joint code repair change the C code and are excluded by Rule 1. |
| LLM-Assisted Verification in Dafny (Wesselink, Huizing, van de Wetering) | `arXiv:2611.16886v1` | 2026-11-16 | `yields` | [`./proof-papers-generalization-plan.md`](./proof-papers-generalization-plan.md), Tier 1 | Per-goal solver cost and verdict kind. Lemma decomposition and opaque predicates stay with formal-discovery Tier 7. |
| Agentic Verified Optimization (Ye, Ghai, Qin, Song, Kong) | `arXiv:2610.30188v1` | 2026-11-16 | `watch` | [`./proof-papers-generalization-plan.md`](./proof-papers-generalization-plan.md), "Not pursued" | Rewriting and porting to Lean is a different task. A portfolio of provers per function would multiply prover cost; revisit only if the residual-goal census shows many functions stalled on invariant choice. |
| From Formal Methods to Fuzzing and Back (Donaldson) | `arXiv:2611.12338v1` | 2026-11-16 | `decision` | [`./proof-papers-generalization-plan.md`](./proof-papers-generalization-plan.md), Decision D1 | Functional oracles in Phase 1: the recommendation is a one-target trial by hand; the choice is the user's. |
| Partial Contracts Suffice | `arXiv:2607.10291` | 2026-11-17 | `yields` | [`./archive/caller-sufficient-contracts-plan.md`](./archive/caller-sufficient-contracts-plan.md) | Contract refinement probe and caller-sufficient contracts (steps 1-3, implemented and merged to `main`). |
| FM-Agent | `arXiv:2604.11556` | 2026-11-17 | `yields` | [`./archive/caller-sufficient-contracts-plan.md`](./archive/caller-sufficient-contracts-plan.md) | Call sites included in the prover brief (step 4, implemented and merged to `main`). |
| RagVerus | `arXiv:2502.05344` | 2026-11-17 | `yields` | [`./archive/caller-sufficient-contracts-plan.md`](./archive/caller-sufficient-contracts-plan.md) | Same-target proven examples included in the prover brief (step 4, implemented and merged to `main`). |
| Evaluating LLM-Generated ACSL Annotations | `arXiv:2602.13851` | 2026-11-17 | `yields` | [`./archive/caller-sufficient-contracts-plan.md`](./archive/caller-sufficient-contracts-plan.md) | Verdicts by prover in the census (step 5, implemented and merged to `main`); its figures are not used. |
| NL2ACSL | `SSRN 5490609` | 2026-11-17 | `nothing` | [`./archive/caller-sufficient-contracts-plan.md`](./archive/caller-sufficient-contracts-plan.md) | Nothing taken. |
| STAFF: Translating Formal Verification Benchmarks (Sevenhuijsen, ASYDE 2026) | `DOI 10.1145/3843777.3844531` | 2026-11-17 | `nothing` | [Section 1](#1-staff) | Nothing to implement; `mutation_check.py` already mutates both contract and implementation under WP. |
| End-to-end verification of elliptic curve cryptographic primitives (Erokhin, Gorin, Bunina, 2026) | `DOI 10.32362/2500-316X-2026-14-5-9-25` | 2026-11-17 | `nothing` | [Section 2](#2-elliptic-curve-primitives-coq-and-frama-c) | Nothing to implement; prompted the Rocq Step 0 trial. |
| On-the-fly Abstract Debugging for Frama-C/Eva (Massart et al., DEBT/ECOOP 2026) | `HAL cea-05673292` | 2026-11-17 | `watch` | [Section 3](#3-eva-abstract-debugger) | Nothing to implement (interactive editor tool); noted idea of grouping Eva alarms by shared imprecise location before Phase 3 queueing. |
| Domaines formellement vérifiés (Dubois, JFPC 2025) | `HAL hal-05231818` | 2026-11-17 | `nothing` | [Section 4](#4-formally-verified-domains-why3) | Nothing taken; WhyML code written to be proved does not transfer to existing C under Rule 1. |
| On-the-Fly Generation of K-Path Tests for C Functions (Williams, Marre, Mouy, ASE 2004) | `HAL hal-01810203` | 2026-11-17 | `watch` | [Section 5](#5-pathcrawler-k-path-and-abstract-paths) | Nothing to implement today (no concolic generator in image); noted idea of path-directed seed generation for dynamic-reach gaps. |
| Abstract path testing with PathCrawler (Williams, AST 2010) | `HAL hal-01810297` | 2026-11-17 | `watch` | [Section 5](#5-pathcrawler-k-path-and-abstract-paths) | Same as ASE 2004 paper above. |
| AutoSOUP (Amusuo et al.) | `arXiv:2605.10712v1` | 2026-11-18 | `yields` | [`./archive/harness-and-spec-papers-generalization-plan.md`](./archive/harness-and-spec-papers-generalization-plan.md), Tier 1 and Decision D1 | The precondition and its authority on a `harness_induced` rejection: Step 0 (a census of 76 past rejections, 2026-11-18) closed it with a stop, because the rule misses a wrong rejection whose verifier cited the header, no entry was private, and under a third of the preconditions were scalar predicates. Its recreated CVEs remain a possible recall set (D1). Scope widening, loop-bound refinement, always-valid pointer models and CBMC are not pursued. |
| SpecAgent (Ma, Wang, Liu, Wang, Bu) | `arXiv:2610.05132v2` | 2026-11-18 | `yields` | [`./archive/harness-and-spec-papers-generalization-plan.md`](./archive/harness-and-spec-papers-generalization-plan.md), Tier 2 | A measurement of strengthening requests against contract shape; strength feedback is built only on a go. Step 0 (2026-11-18, six runs) stopped because the data cannot answer: the callee's shape is unknown for all 27 prover-filed requests, and 24 of them ask for a first contract (none asks to strengthen a proved one). A reading of the 70 stalled provers of libmodbus run-1 and QCBOR run-6 (the same day) gave no signal either: none was held up by a weak proved contract, in runs where only 8 of 129 dispatched provers had a directly called callee with a proved contract. Callers are dispatched before their callees are proved, by design, so the tier's trigger at merge is in doubt; it stays stopped. The completeness probe, fingerprint retrieval and the planning agent are not pursued: none is isolated by the paper's ablation. |
| SemScan (Xu et al., CCS 2026) | `3830454.3846788.pdf` | 2026-11-18 | `yields` | [`./archive/harness-and-spec-papers-generalization-plan.md`](./archive/harness-and-spec-papers-generalization-plan.md), Tier 3 | An offline check of trace steps against the function they name; a warning is built only if it finds a mismatch. Step 0 (2026-11-18, 432 sites in ten runs) found none and closed the tier with a stop. The evidence-induction loop is for Python taint paths and does not transfer. |
| STITCH: Automatic, Expressive, and Scalable Fuzzing with Stitching (Green, Brown, Le Goues, CCS 2026) | `3830454.3846663.pdf`; the Supplemental Information and the artifact repositories were not read | 2026-11-20 | `yields` | [`./archive/api-sequence-fuzzing-papers-generalization-plan.md`](./archive/api-sequence-fuzzing-papers-generalization-plan.md), Tiers 1 and 2, Decisions D1 and D2 | Nothing to build today. A second level of dynamic reach from the existing coverage report was closed by its Step 0 (2026-11-20, nanopb run-1): thin wrappers have every region covered even when their case is refused. Call sequences on a struct the library initializes are a trial: an offline count, then one hand-written loop case in one target run. Typestate guards (D1) and STITCH itself (D2) carry the recommendation to do nothing now; the engine, the LLM-written blocks, bail on error and the Patch Agent are not pursued. |

---

## Standalone Assessments (No Plan Created)

Claims about each paper below come from the paper itself (the part read is stated). Claims about the pipeline were checked against the scripts on the date given, unless marked "not checked".

### 1. STAFF

Sevenhuijsen, ASYDE 2026. Read in full except the references.

- **Claim.** An LLM translates verified Dafny programs into ACSL-annotated C, repairs them with Frama-C feedback, and five checks together judge the translation.
- **Evidence.** 130 of 162 files verify after three repair rounds, 113 of them at the first attempt; rounds two and three add 5. Only 5 files pass all five checks. Of 157 files with mutants, 74 leave at least one mutant that still verifies; equivalent mutants are not separated out, so 74 is an upper bound on weak contracts. The repair loop over-annotates: assertions go from 6 to 1353, and assertions the model added itself become the main cause of failure after the first round. Programs are small (median 36 lines), one model, no baseline.
- **Transfer.** Low. [`../../scripts/mutation_check.py`](../../scripts/mutation_check.py) already mutates both the contract and the implementation of proven functions and judges them under WP; STAFF mutates the implementation only. The over-annotation finding suggests a brief rule (remove a self-added assertion that fails before adding more); whether the prover brief already says so was not checked.

### 2. Elliptic-curve primitives, Coq and Frama-C

Erokhin, Gorin, Bunina, Russian Technological Journal 14(5), 2026, in Russian. Read in full except the references.

- **Claim.** A Coq to Frama-C pipeline synthesizes Curve25519 field arithmetic with a machine-checked proof, within 7% of hand-written code, and Frama-C then checks overflow, bounds and constant time.
- **Evidence.** The Coq part follows the published Fiat-Crypto design. The proof of the central lemma is elided in the figure and no artifact is linked. The Frama-C part is a toy example whose contract is inconsistent (it ensures a result that overflows under its own precondition), and whose corrected bound still does not prevent the overflow. Range analysis, constant-time checking and the Frama-C integration are listed as later stages that the paper does not present. The 7% figure has no table and no method.
- **Transfer.** Very low. Its one-line `frama-c -wp -wp-prover coq` prompted the Rocq step 0 trial (record `docs/runs/2026-11-17-rocq-step0.md`, on branch `trial/rocq-step0` when this was written), which found that the route works with Coq 8.20.1 and that WP credits cheating scripts unless a guard is added.

### 3. Eva Abstract Debugger

Massart, Alberti, Bühler, Prevosto, DEBT workshop at ECOOP 2026, four pages. Read in full.

- **Claim.** The first debugger that steers an abstract interpreter while it runs: stepping, breakpoints on abstract states, choice of branch order, and ACSL annotations injected at a breakpoint, through the Debug Adapter Protocol with a VS Code client. Eva's iteration order is changed from a weak topological order to a weak partial order to make this possible.
- **Evidence.** A tool description with stepping rules and one session on `cmdparse.c` of chrony: nine buffer-overflow alarms share one cause (a pointer offset with no upper bound), and one loop invariant or `loop unroll` removes all nine. There is no evaluation and no user study. The prototype supports a subset of ACSL and shows intervals only.
- **Transfer.** Low. The tool is interactive and needs an editor; the pipeline runs Eva in batch ([`../../scripts/run_eva_slice.py`](../../scripts/run_eva_slice.py), with slevel and fallback tiers). Whether the debugger ships with the Frama-C 34 of the analysis image was not checked.
  - **Idea noted, not planned:** group Eva alarms by the imprecise location they share before they are queued for Phase 3, so that one annotation is tried for the group. Whether the pipeline already groups alarms this way was not checked.
  - The protocol runs over standard input and output, so an agent could in principle drive it. That is speculation until the tool's availability is known.

### 4. Formally verified domains (Why3)

Dubois, JFPC 2025, in French, four pages. Read in full.

- **Claim.** Sparse sets, and a new sparse-subset variant for set variables, are specified, implemented and proved in Why3 for use as variable domains in a constraint solver, with backtracking restored by reversible integers. OCaml code is extracted.
- **Evidence.** WhyML listings with ghost model fields and type invariants; verification conditions are discharged automatically by Alt-Ergo, CVC4 and Z3 with a few lemmas. No proof times and no comparison. Moving from mathematical to 63-bit integers needed one extra bound in the specification to avoid an overflow.
- **Transfer.** None. This is code written to be proved, in WhyML; the pipeline verifies existing C and may not add file-scope ghost code or global lemmas (Rule 1 of [`../../skills/framac-wp/prover_brief.md`](../../skills/framac-wp/prover_brief.md)).

### 5. PathCrawler: k-path and abstract paths

Williams, Marre, Mouy, ASE 2004 (four pages) and Williams, AST 2010 (eight pages). Both read in full except the references.

- **Claim (2004).** Tests covering all feasible paths of a C function, or all paths with at most k loop iterations, are generated by running instrumented code, turning the executed path into a predicate, and solving for an input outside the paths already covered. An infeasible prefix is detected once and prunes every path that contains it.
- **Claim (2010).** Abstract path trees give precise definitions of weaker coverage criteria (function calls not inlined, multiple conditions not decomposed, loops grouped) and of search strategies that reach them with fewer solver calls.
- **Evidence.** 2004: one program, k = 5, 4536 theoretical paths, 337 tests generated, 317 infeasible prefixes eliminating 4215 paths, 1.6 s; the C implementation was in progress. 2010: definitions and one worked example (11 partial paths explored instead of 18); no implementation result. Functions with pointer casts are not handled.
- **Transfer.** Low today. No concolic or symbolic test generator is in the pipeline or the image (no match for PathCrawler, KLEE or concolic under `scripts/`, `skills/` and the `Dockerfile`, 2026-11-17), and whether PathCrawler can be obtained for Frama-C 34 was not checked.
  - **Idea noted, not planned:** Phase 1 records the API entry points no fuzz input executed as a dynamic gap, which holds their units out of WP. A path-directed generator aimed at exactly those functions would produce seeds where the fuzzer has none, and a proof that a path is infeasible is stronger than the absence of coverage. This would need a tool choice first.
  - The 2004 paper's suggestion to use pre- and postconditions as the test oracle is what E-ACSL already does in Phase 1.
