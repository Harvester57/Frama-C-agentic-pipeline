# Filed upstream packages against their evidence (draft for the owner, 2026-12-12, evidence run 2026-12-13)

This document triages the 87 GitHub issues of `Harvester57/Frama-C-verification` labelled `upstream-filed` and the 35 upstream packages they belong to. It was written as a draft for owner sign-off. The owner approved Batch 1 and Batch 4a on 2026-12-13, and both are applied (next section). Batch 3 and Batch 4b wait for a go-ahead.

## State after the owner's decisions of 2026-12-13

### Applied

- GitLab: !130 closed, with note 316593 pointing to `bc11f96c56`. No other GitLab write.
- GitHub, Batch 1: #3, #4 and #229 closed as completed, each with a comment that cites the upstream commits and the runs on `f796548e0a74`. #376 and #277 relabelled from `upstream-filed` to `upstream-drafted`; #277 has a comment saying that !47 covers the read-only half of the same function (O4).
- GitHub, Batch 4a: the status line of 80 issue bodies now names the merge request and the package, with the corrected links (#202 to !92, #211 to !72). Every body was read back after the edit. `soundness` was removed from the 21 issues of the drop list. No severity label was added.
- Second go-ahead of the same day, applied and read back:
  - GitHub: #376 is `upstream-filed` again, its status line links !84 (package 51). `soundness` removed from #126, #143, #147, #151, #153, #170, #173, #195 and #305; #125 keeps it until its `-eva-use-spec` variant is run. Bodies of #177 (the `ptr` item removed, the address variant described), #178 (the `cast` item dropped from !124) and #211 (the `L'\x100'` entry point from C) edited; #240 has a comment with the WP evidence of case `240-bool`.
  - GitLab: the branch of !124 rebuilt from the revised patch in the audit container (`make_branches.sh`, base `438c6df4c2`, noreply author and committer, 13 files, no mode change, no CR) and pushed with a lease on the old head (`5f52e2a9e1` to `5637d4ec60`). The descriptions of the 12 merge requests of Batch 3 replaced, each read back identical, titles unchanged. One note on #2836 (316609) gives the class breakdown of the 87 issues; no note on #2832.
  - After these: 43 of the 87 issues carry `soundness`, 42 have the class `soundness` (below), and the one more is #125, held.

### Package 194 (O5)

`ptr` and `cast` are dropped from the package. For `ptr`, the patch only restores the incompatible-cast warning: the Typed model keeps the char and int memories apart by design, and the witness writes an int through a char pointer, which C11 6.5p7 makes undefined. For `cast`, the model is `-wp-model Typed+cast`, which the WP manual calls unsound, and `severe:true` only changes the label printed with the warning. The revised patch, reproducer (seven checks), merge-request text, issue text and package page are committed with this document; the merge-request text adds a paragraph that states the falsity of the range and `\object_pointer` items from the ACSL definitions and the facts a program prints (the owner's ruling on argument), and it is the posted description of !124. Gates: `file_upstream.py check 194` passes, `check_generated_text.py` exits 0, and the filing and docs tests pass (32). The stock run exits 1 and shows all seven items; with the patch it exits 0 with `RESULT: fixed`, and the eleven WP suites give 418 logs equal to their 418 oracles.

Stacking: with 191, 194 and 195 applied, `wp_hoare/dispatch_var2.0` gains two `Call Effects` hypotheses. The same difference appears with 191 and 195 alone, so it comes from that pair and not from 194. (A build of 195 alone in the same tree failed on a test `dune` stanza left by the 191 build; that is an artifact of the reused tree. The control run of Track A, in a clean tree, applied 195 alone and passed.)

### Classes computed by rule (O1, O2, O3, O6)

Each item got a driver that the analysis and the compilers read alike, and was run offline on stock `438c6df4c2` in `framac-dropin-src:local` (`sha256:4df42b12398b3aee23387e63b2ebd51b8aaf7188bb4ada45ffddf681e91ecd0c`), under gcc and clang with UBSan and ASan and clang with MSan. For the 21 issues of the table, the class is computed by `tools/ledger/package_runs.py` on `align/phase-3` of `Frama-C-Verification` from its case table `ledger/package_cases.toml`, and recorded in `ledger/package_runs.json` (commit `351a17a`). The rules are the ones the owner set on 2026-12-13, written in that file.

| Issue | Package | Rule | Met | Reach | Class |
| :--- | :--- | :--- | :--- | :--- | :--- |
| #4 | 91 | run-violates | yes | non-default | soundness; fixed upstream after the image's tree |
| #123 | 199 | two-runs | yes | non-default | soundness |
| #125 | 199 | run-violates | no | default | spec-disagreement: Invalid status, no pruned state |
| #126 | 199 | run-violates | no | default | spec-disagreement: Invalid status, no pruned state |
| #127 | 199 | run-violates | yes | default | soundness |
| #129 | 199 | run-violates | yes | default | soundness |
| #140 | 196 | run-violates | yes | non-default | soundness (Annex F, O3) |
| #143 | 196 | missing-alarm | no | non-default | spec-disagreement: the first sanitizer report is the load, where Eva alarms |
| #147 | 197 | run-violates | no | default | api-invariant: only `Frama_C_domain_show_each` prints `BOTTOM` |
| #151 | 198 | missing-alarm | no | non-default | spec-disagreement: no sanitizer reports the dangling read |
| #153 | 198 | missing-alarm | no | default | crash (struct); spec-disagreement (uninit) |
| #192 | 185 | missing-alarm | yes | default | soundness |
| #193 | 185 | missing-alarm | yes | default | soundness |
| #195 | 186 | missing-alarm | no | non-default (`-machdep gcc_x86_64`) | `soundness_outside_iso_c`: GNU zero-length arrays |
| #199 | 187 | missing-alarm | yes | non-default | soundness, all six operations |
| #200 | 187 | missing-alarm | yes | non-default | soundness, five operations; absorb_enum is rejected by both compilers |
| #202 | 80 | run-violates | yes | default | soundness |
| #204 | 188 | access-count | yes | non-default | soundness, observable access only (O6) |
| #211 | 57 | run-violates | yes | default | soundness |
| #376 | 51 | printer-diff | yes | non-default | soundness (CP-2); CP-3's printed program does not compile |
| #439 | 55 | run-violates | yes | non-default | soundness |

O1, 18 issues, rule closed-false, computed by the same tool (commits `d709d20`, `cdb65c4` and `8be4078`, all 54 cases rerun in one container): met for #158, #162, #163, #166, #168, #169, #171, #172, #174 (under `-wp-model Typed+ref`), #175, #176, #177, #179 (under `-machdep gcc_x86_32`), #229 (with a proof script applying `Wp.overflow`) and #240; reach `default` except #162, #174, #179 and #229. Not met for #170 (Why3 type error: crash), #305 (Valid only under `-wp-model +real`, which the WP manual calls "completely unsound": spec-disagreement) or #173 (the owner's ruling below: spec-disagreement). `-machdep` counts as an opt-in option, so #170, #179 and #195 are `non-default`. The record says how each falsity is shown:

- **Second proof:** #158 (WP proves the negated instance at `x = -2`).
- **Run:** #162, #166, #168, #169, #174, #177, #229 and #240; the run executes the function or evaluates the statement and contradicts it, sanitizer-clean in all three configurations.
- **Command:** #179, an i386 build with no libc (the image has none): `f()` returns 0 under gcc and clang, plain and with UBSan in trap mode; ASan and MSan cannot run there.
- **Argument:** #163, #171, #172, #173, #175 and #176. The falsity rests on the ACSL definitions, and the run only prints the facts the argument uses (hypotheses that hold, byte layout, `p == &x`). #173's statement `&x < &y && &y < &x` is false in any strict order, but C leaves `<` between different objects undefined and `memaddr.mlw` constrains it only within one base. Owner's ruling of 2026-12-13: O1 accepts a falsity shown by argument for #163, #171, #172, #175 and #176, and the merge requests say that it follows from the ACSL definitions and the printed facts. #173 is not soundness: `loccmp` is stated in !125 as an ACSL inconsistency on the order of pointers to distinct objects. #195 stays `soundness_outside_iso_c`.

On the witnesses: #177 is shown on a logic-only variant, a statement on addresses with no memory access. WP proves `addr_eq`, with no warning on its line, while the offsets are 5 and 8; the WP manual says heterogeneous casts cannot be translated in the Typed model. The package file's own run stores through `((struct O2 *)&o1)->c`, a struct-cast access no sanitizer checks, so it is not used. #169 runs a variant whose body does not read out of bounds. #229 is shown on the lemma file, not on the program form.

13 of the 39 classified issues have no row in the ledger yet (#4, #166, #168 to #177, #211); the schema migration of Phase 3 has to give them one.

### Corrections proposed after the runs (all applied on 2026-12-13, see "Applied")

#125: its `-eva-use-spec` variant was run afterwards (case `125-usespec`, commit `ce135a4` of `align/phase-3`): under `-eva-use-spec f` the postcondition of the inactive behavior `never` is reported false, the check after the call stays `Valid`, and the program, clean under the three sanitizer configurations, prints `r=0` after the call. No state is pruned, so the class stays spec-disagreement on both cases.

Third go-ahead of the same day, applied and read back: `soundness` removed from #125, so 42 of the 87 issues carry it (29 of them computed by the ledger's cases, 13 graded in the Batch 4 table only); in the evidence paragraph of !129, "the `-eva-use-spec` variant of item 3 was not run" replaced by the result above; !122 retitled "[wp] fix Cint shift-comparison soundness, Cmath.builtin_pow and Cint rewrite guards, and Z.Overflow crash", since its title tied "soundness" to `builtin_pow`, which is under-specified, not false. !123 keeps its title, and !62 keeps "Related to #2832" (it belongs to that batch). Note 316609 on #2836 said the titles were unchanged, which the !122 retitle made stale.

Fourth go-ahead, 2026-12-14, applied and read back: the seven commits of `main` up to this triage's third go-ahead pushed to `origin`; note 316609 edited in place, its sentence on titles now naming the !122 retitle and why (the `builtin_pow` item is an under-specified definition, not a false statement).

Owner's decisions of 2026-12-14, after the fourth go-ahead, recorded and not yet applied: #209 (`__attribute__((packed))`) keeps the class `soundness_outside_iso_c` that the case table computes, as #195 does, since packed structures are a GNU extension and not ISO C; its `soundness` label is removed when Batch 4b or the ledger's labels are applied. !119 is unchanged: it already describes the GNU packed layout.

Earlier open points, before that go-ahead: the titles of !122 and !123, which still use "soundness" (!122 for `builtin_pow`, which is under-specified rather than false), and !62, whose description says "Related to #2832" rather than #2836.

1. **#376 belongs to package 51 (!84), not 261.** On stock, the `-scf` printed program prints `eq = 0` where the source prints `eq = 1` (CP-2) and writes `inf`, which does not compile (CP-3). With package 51's patch applied and rebuilt on the same tree, it writes `0.3333333333333333` and `(1.0 / 0.0)` and both programs print the same. Proposed: label #376 `upstream-filed` again with a status line linking !84. This reverses the Batch 1 relabel, which rested on the mapping to 261.
2. **Second removal of `soundness`** (part of 4b): #126, #143, #147, #151, #153, #170 and #305. Each fails its rule above. #125 fails its rule too, but the package's `-eva-use-spec` variant (the postcondition) was not run, so it is held. #195 waits for item 3.
3. **#195, GNU C.** The missing alarm is shown on a zero-length array, a GNU extension that `gcc -std=c11 -pedantic-errors` rejects. Does the missing-alarm rule accept undefined behaviour inside a GNU extension, or does #195 stay `soundness_outside_iso_c`?
4. **#177 and #178 bodies.** Remove the `ptr` item from #177, and add to #178 that the `cast` item is dropped from !124.
5. **#211 body.** The entry point is the front end's conversion of a constant that has no source text (`L'\x100'` to `_Bool` gives 0), reachable from C with default options, not the `Cil.constFold` call the body names. Package 57's patch, rebuilt and rerun, removes the difference.
6. **#240.** The delegated runs add evidence: WP proves both `(_Bool)x == 1` and `(_Bool)2 == 2` with `x == 2`, and Eva gives `Valid` to `(_Bool)2 == 2` while the compiled program prints 0. A note on the issue if wanted.

## What changed since the 2026-12-12 draft

- Every upstream merge request and issue opened by the reporter was read with all its notes and its posted description (106 merge requests, 42 issues, read 2026-12-13). The column on the word "soundness" now comes from the posted texts, not from the local `filing/` files, several of which are modified in the working tree.
- Every package reproducer was executed three times, offline: on stock Frama-C (upstream `438c6df4c2`), on the same tree with the package's own patch (the control), and on upstream `master` `f796548e0a74`.
- Every package C file that has a `main` was built and run under gcc and clang sanitizers, after known-dirty controls showed that each configuration catches its class of undefined behaviour.
- Three issues were checked with other reproducers: #182 with the witness committed in `Frama-C-Verification` (`eacsl-verified/diff/live/`), #202 with package 80 (!92), and the callers named by #3, #5 and #155 with `git grep` on `438c6df4c2`.
- These runs are records in this document and in the scratch files listed at the end; they are not yet records of the `Frama-C-Verification` ledger (`ledger/reproducer_runs.json`).

## Method

### Images and trees

| Run | Image | Source tree | Date (UTC) |
| :--- | :--- | :--- | :--- |
| Stock | `framac-dropin-src:local`, `sha256:4df42b12398b3aee23387e63b2ebd51b8aaf7188bb4ada45ffddf681e91ecd0c` | upstream `438c6df4c2ad8f2de022cf866ed56a30e685117a`, 0 tracked files modified, as installed in the image | 2026-12-13T14:33:39Z |
| Own patch (control) | same image | `438c6df4c2` plus the package patch, rebuilt and reinstalled in the container | 2026-12-13 |
| Upstream `master` | same image | `f796548e0a74aec2045eb1582a29f2e70ee4aea6` (2026-12-11), fetched from a git bundle, rebuilt and reinstalled | 2026-12-13T14:47:14Z |

Tool versions in all runs: Frama-C `35.0~~dev (Bromine)`, gcc 14.2.0 (Debian 14.2.0-19), clang 19.1.7 (Debian), Alt-Ergo 2.6.4, CVC5 1.1.2, Z3 4.13.3 (the last two as printed by WP), Why3 1.8.2.

### Commands

- Containers: `docker create --network=none`, inputs copied in with `docker cp`, outputs copied back, container removed with `docker rm -f`. No bind mount. Scripts ran as user `opam`.
- Reproducer: the files `repro/NN-*` were copied to a fresh directory and `sh NN-<slug>.sh` was run under `timeout 1800`, with `prlimit --core=0` rewritten to `--core=1:1` as in `tools/upstream_audit/revalidate.sh`. Package 201's files were taken from the branch `feat/upstream-wp-tac-overflow-2835` (`git show`, bytes unchanged). No file had CRLF line endings.
- Own patch: `git am --keep-non-patch --3way patches/NN-<slug>.patch` on branch `master` (`438c6df4c2`) of `/home/opam/frama-c`, then `opam exec -- dune build @install -j 6`, `opam exec -- dune install --release --prefix /home/opam/.opam/5.5`, then the reproducer again. All 35 patches applied and built.
- Upstream `master`: `git fetch` of `refs/remotes/upstream/master` from a bundle of `438c6df4c2..upstream/master` made in `frama-c-verified`, `git checkout -f`, the same build and install, then all 35 reproducers.
- Sanitizers, each C file with a `main`, once per `CASE_*` macro it tests, run with no argument and stdin from `/dev/null`, under a 30 s limit:
  - `gcc -O0 -g -fno-omit-frame-pointer -w -fsanitize=undefined,address,float-cast-overflow -fno-sanitize-recover=all`
  - `clang -O0 -g -fno-omit-frame-pointer -w -fsanitize=undefined,address -fno-sanitize-recover=all` (clang's `undefined` group includes `float-cast-overflow`)
  - `clang -O0 -g -fno-omit-frame-pointer -w -fsanitize=memory -fsanitize-memory-track-origins -fno-sanitize-recover=all`
  - `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:abort_on_error=0`, `UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1`, `MSAN_OPTIONS=halt_on_error=1`. Leak detection was off: a leak is not undefined behaviour.
- Sanitizer controls, run through the identical commands first: signed overflow, float-to-int overflow, stack out-of-bounds read, oversized shift and misaligned load were each caught by both gcc and clang (UBSan or ASan); a read of uninitialized heap memory was caught by MemorySanitizer only; a clean program passed all three.

### What a sanitizer run does not show

- A program with a `volatile` or nondeterministic input runs only the path where that input reads 0. Packages 91, 187 (`ub`, `absorb`) and 196 (`nan`) depend on this.
- UBSan instruments operations executed at run time. It does not see a pointer conversion to a misaligned type (C11 6.3.2.3p7), an indeterminate pointer value, or an expression the compiler folded at compile time.
- Multi-case programs selected by `argc` ran their first case only (24: `two_conjuncts`; 32: case 0).
- "Clean" below therefore means: the recorded run detected no undefined behaviour on the path it took.

### How each issue was graded

- **Control.** The package's own patch, applied to the same tree, turns the reproducer's output into its documented "after" output. In-script controls (24's `swapped` case, 98's `gmp-only` build, #182's `ctrl_float_literal_trunc.c`) are noted where they exist.
- **Evidence tier.** `cli`: a C file and a command line on stock Frama-C; `probe`: an OCaml probe calling the function directly; `proof`: Rocq only. No item of the 35 packages is `proof` only.
- **Step 6 met.** A run recorded on 2026-12-13 shows what the plug-in family of the plan's table requires, on a program that ran clean under the sanitizers or, for the WP Why3 theories, a prover run that derives `\false`.
- **O1.** The only evidence is a closed statement, or a contract with no program to run, that Frama-C reports `Valid` or proved while it is false.
- **O2.** A missing alarm: a witness execution would have undefined behaviour exactly where the alarm is missing.
- **O6.** Step 6 is not met only because the recorded run does not observe the value or the path (a `volatile` that reads 0, no value printed, no `main`, a program that needs a Frama-C builtin). A driver or a print would be evidence written today.
- **Not met.** Probe only, a crash, a false abort, a rejection of valid code, an option documented as unsound, an under-specified statement, or a run that contradicts the claim's premise.

## Upstream state as read (2026-12-13)

- Merge requests by the reporter on `pub/frama-c`: 106; 101 open, 5 closed, 0 merged through GitLab. Closed: !27, !30, !57, !60, !61; for each, the maintainers say the change was integrated in their private repository.
- Issues by the reporter: 42; 40 open, 2 closed (#2796, fixed through !27; #2799, closed by the reporter).
- Notes by a maintainer: !27, !30, !57, !60, !61, !75, !115, !116, !127, !130 (a cross-reference only), #2796, #2832. No other merge request or issue of the 35 packages has a maintainer note. #2835 has one note, by the reporter (316122).

### Maintainer notes on the packages of this table (verbatim)

- !60 (package 89), closed 2026-12-11 by `buhler` (note 316490):
  > Fixed on the internal _master_ branch (it should be pushed to the public repository soon).
- !61 (package 91), closed 2026-12-11 by `buhler` (note 316491):
  > Merged on the internal _master_ branch (it should be pushed to the public repository soon).
  >
  > I simplified the `backward_cast_inf` test, and removed the new unit test in `fval_test.ml` as I don't have the time to review/improve it for now.
  >
  > Thanks for the report!
- !115 (package 185) and !116 (package 186), 2026-12-08, `blanchard` (notes 316130 and 316133, same text):
  > I keep this one for testing, but I will not integrate the changes: I am in the process of rewriting RTE into the kernel, and I use a quite different way of generating them.
- !127 (package 197), 2026-12-08, `perrelle` (note 316137):
  > About `split` annotation, I do not understand how the collision between the encoding of `\cases` into `"\\cases"` and user supplied string literals would be a problem as the user will likely never use string literal in split annotation since splits are only performed on boolean or numerical values. And indeed, this MR implement a check that forbids the use of string literals.
  >
  > I believe it would be enough to check that the type of split terms used in annotations is allowed.

  The reporter answered the same day (note 316171) that the branch now checks the term type at typing time and no longer filters string literals.
- !130 (package 201), 2026-12-08, `blanchard` (note 316142):
  > See also: https://git.frama-c.com/pub/frama-c/-/work_items/2835

### Maintainer notes outside the 35 packages, for context

- !57, closed 2026-12-08 by `blanchard`: "Fixed in upcoming release (fix integrated as is)."
- !27, closed 2026-12-02 by `perrelle`: "Thank you. Your commit have been integrated in the master branch through frama-c/frama-c!6082 without any change." #2796, the same day: "Fixed by !27 / frama-c/frama-c!6082."
- !30, closed 2026-11-30 by `maroneze`: "This was merged internally in our private repository and should be published back to this public copy in a few days."
- !75 (WP), open, 2026-12-08, `blanchard`: "Critical but not high-priority since it is quite uncommon to have such a specification".
- #2832, 2026-11-24, `maroneze` (paraphrased; the note is long): thanks for the reports, a request for the CLA (the reporter replied it was sent on 2026-11-24), commits are copied by hand into the private repository so a merge request may be closed once copied, and an issue alone or a merge request carrying the fix are both acceptable.

### Upstream changes against the filed merge requests

| Package | Merge request | Upstream commit | Code compared | Reproducer on `f796548e0a74` |
| :--- | :--- | :--- | :--- | :--- |
| 201 | !130 (open) | `bc11f96c56` (2026-12-09, `blanchard`, co-authored by the reporter and `nkosmatov`) | `plugins/wp/src/TacOverflow.ml`: the same `r`, `lower_value` and `upper_value` lines and the same two `Conditions.subst` changes; !130 adds a two-line comment. Tests differ: upstream extends `wp_tip/overflow.i`, !130 adds `wp_tip/overflow_lower.i`. | fixed (0 of 2 false lemmas proved, 4 of 4 true lemmas proved) |
| 89 | !60 (closed) | `2e9f73da20` (2026-12-01, `Lemerre`) | `ival.ml`: the same one-line change (`Z.one` to `Z.minus_one`). Its message: "Eva does not call this function (Cvalue_backward._backward_mult is unused); Codex does." On `438c6df4c2` the only in-tree caller is `_backward_mult` in `plugins/eva/src/values/cvalue_backward.ml:177`, which nothing references. The !60 test was not taken. | fixed |
| 91 | !61 (closed) | `a3be6ce18b` (2026-12-02, authored by the reporter) | `float_interval.ml`: the same change. Tests reduced, as the !61 note says. | fixed |

Upstream also changed, after `438c6df4c2`, two E-ACSL files that patches 24 and 238 touch (`bound_variables.ml` and `memory_tracking.ml`, both in `a810fbaa11`, a visitor refactor). Both reproducers still show the defect on `f796548e0a74`; whether the two patches still apply there was not tried. No other source file of the 35 patches changed upstream.

### Public texts that make claims

- #2832, reporter's note of 2026-12-04, calls the 23 merge requests !60 to !82 "soundness bugs".
- #2836 (description of 2026-12-08, updated 2026-12-11) says 87 defects are "covered by existing open or integrated merge requests" and lists 133 "validated" staged patches.
- Both are revisited in Batch 3.

## Links between issues and packages

- From a draft tracking line: 68 issues. The issue body names the merge request: 7 (#1 to #7). Inferred from the same upstream file and function: 12 (#182, #191, #229, #240, #268, #274, #276, #280, #281, #305, #439, #440).
- Corrected by this run: #202 is reproduced by package 80 (!92), not by package 187; #211 is fixed by !72 (package 57), not by package 187; #440 is named by the posted !117 description (`Fc_float.of_integer`), so its link to package 187 holds.
- #277: package 238 was never filed; open !47 (package 29, issue #2818) changes the same function for its read-only half.
- 80 of the 87 issue bodies still carry a status line that says pending or not filed, while the label says filed. The seven that do not are #1 to #7.

## Per package: evidence and batch

Families are those of the plan's table. "Posted" says whether the posted merge request (and issue, where one exists) uses the word "sound" in any form; "labels" are those set upstream. "Stock" is `438c6df4c2`; "own patch" is the control; "upstream" is `f796548e0a74`.

| Package | Upstream, labels | Posted | Family | Stock | Own patch | Upstream | Sanitizers | Step 6 | Batch |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 17 `eacsl-memcmp-overlapping-buffers` | !34, #2803 `e-acsl` | no | E-ACSL | defect shown: the instrumented program aborts "memcpy: overlapping memory areas" (exit 134); uninstrumented exit 0 | fixed (exit 0) | defect shown | clean | no soundness claim (false abort) | 2 |
| 24 `eacsl-guarded-exists-drops-conjunct` | !25, #2793 `e-acsl` | issue only | E-ACSL | defect shown: the 7 other false preconditions pass (exit 0); control `swapped` fails (exit 134) | fixed (rejected at instrumentation or failing) | defect shown | clean (`two_conjuncts`) | met | 2 |
| 27 `eacsl-readonly-scalar-global-address` | !26, #2794 `e-acsl` | no | E-ACSL | defect shown: false aborts (exit 134); kernel failure on a bit-field (build exit 1) | fixed | defect shown | clean | no soundness claim (crash, false aborts) | 2 |
| 32 `eacsl-format-star-width-precision` | !50, #2822 | no | E-ACSL | defect shown: valid `printf` cases 1 to 4 abort (exit 134); clang build fails | fixed: valid cases exit 0, invalid cases still abort | defect shown | clean (case 0) | no soundness claim (false aborts) | 2 |
| 37 `eacsl-bittree-lookup-uninitialized` | !54, #2826 | no | E-ACSL | defect shown under `-m bittree`: segmentation faults (exit 139) and failed checks RO, IN_SCOPE, OUT_OF_SCOPE, FREEABLE | fixed | defect shown | clean | no soundness claim (crash, false checks) | 2 |
| 38 `eacsl-bittree-standard-streams-untracked` | !55, #2827 | no | E-ACSL | defect shown under `-m bittree`: failed checks on the standard streams; RTE abort on `stdout` | fixed | defect shown | clean | no soundness claim (false checks) | 2 |
| 42 `wp-hexadecimal-float-literals` | !59, #2831 | no | WP | defect shown (4 of 4) | fixed | defect shown | no `main` | O1 | 2 |
| 51 `kernel-float-const-printing` | !84 | no | printer | defect shown (11 of 11) | fixed | defect shown | clean; the source prints `0x1.5555555555555p-2 0x1p+0 ...` under gcc and clang (clang rejects the `f32` suffix of `CASE_ext`) | met: under `-constfold` the re-printed program prints `0x1.5555555553de1p-2 0x1.ffffffffff735p-1 ...` | 2 |
| 55 `eva-numerors-float-literal-parsing` | !83 | no | Eva (Numerors, opt-in) | defect shown (5 of 7) | fixed | defect shown | not built: needs `__fc_builtin.h` | O6 | 2 |
| 57 `kernel-bool-cast-dropped-logic` | !72 | no | printer, kernel status, WP | defect shown (3 of 3) | fixed | defect shown | clean (no executable statement checked) | O1 | 2 |
| 89 `kernel-ival-backward-mult-neg-bound` | !60 (closed) `eva` | yes | value domain | defect shown (2 of 2), OCaml probe | fixed | fixed | not applicable (probe) | not met: probe; no live Eva caller | 1 |
| 91 `kernel-fval-backward-cast-inf` | !61 (closed) `eva` | yes | Eva | defect shown: 2 false checks valid under `-warn-special-float none` | fixed | fixed | clean, but `v` reads 0 and the checks are not reached | O6 | 1 |
| 92 `kernel-ival-complement-under-clamp` | !62 `eva` | yes | value domain | defect shown (7 of 7), OCaml probe | fixed | defect shown | not applicable (probe) | not met: probe | 3 |
| 98 `kernel-ival-c-rem-max-zero` | !63 `eva` | yes | value domain, through E-ACSL | defect shown: the default build passes the false assertion (exit 0); control `gmp-only` fails it (exit 134) | fixed | defect shown | clean | met | 2 |
| 107 `kernel-offsetmap-update-under-overlap` | !112 `eva` | no | value domain | defect shown (3 of 3), OCaml probe | fixed | defect shown | not applicable (probe) | not met: probe; `update_under` has no caller on `438c6df4c2` | 2 |
| 108 `kernel-cvalue-v-or-uninit-widen-flags` | !113 `eva` | no | value domain | defect shown (4 of 4), OCaml probe | fixed | defect shown | not applicable (probe) | not met: probe | 2 |
| 109 `kernel-offsetmap-update-itv-isotropic` | !114 `eva` | no | Eva | defect shown: Eva reports both assertions valid; probe 2 of 2 | fixed | defect shown | clean; the program exits 0 only when `v8 == 240` and `v7 == 112`, which both assertions exclude | met | 2 |
| 185 `rte-float-to-int-typedef-enum-and-real-sum` | !115 `suggestion` | yes | RTE | defect shown (typedef, enum, realsum) | fixed | defect shown | no `main` | typedef, enum: O2; realsum: WP reports `Partial`, not `Valid` | 3 |
| 186 `rte-zero-length-array-and-constant-shift` | !116 `suggestion` | no | RTE | defect shown (zla, shiftmax, shiftcrash) | fixed | defect shown | no `main` | zla: O2; shiftmax: precision; shiftcrash: crash | 2 |
| 187 `kernel-cil-constfold-ub-float-and-logic` | !117 | yes | CIL transforms | defect shown (ub, absorb, absorb_enum, i2f, logic) | fixed | defect shown | i2f, logic: clean, exit 0; ub, absorb: clean only because `nd` reads 0, so no undefined operation ran; absorb_enum: rejected by gcc and clang (not an integer constant expression) | i2f, logic: met; ub, absorb: O2; absorb_enum: accepts invalid code | 3 |
| 188 `kernel-cil-substitute-const-globals` | !118 | yes | CIL transforms | defect shown (index, volatile) | fixed | defect shown | index: clean, exit 0; volatile: clean, exit 5 (the initializer) | index: met; volatile: O6 | 3 |
| 189 `kernel-cil-packed-bitfields-and-designated-init` | !119 | yes | CIL transforms | defect shown (packed, desig) | fixed | defect shown | clean, exit 0 | met (packed uses a GNU attribute: the reference is the gcc and clang layout) | 2 |
| 190 `kernel-cil-valid-c99-rejected` | !120 | no | parser | defect shown (union, vla, lnot rejected) | fixed | defect shown | clean, exit 0 | no soundness claim (rejects valid code) | 2 |
| 191 `wp-qed-term-acst-consequence-soundness` | !121 | yes | WP | defect shown (8 of 8), OCaml probe | fixed | defect shown | not applicable (probe) | not met: probe; `Term.consequence` has no caller on `438c6df4c2` | 3 |
| 192 `wp-cint-cmath-simplifier-soundness-and-crash` | !122 `critical` | yes | WP | defect shown (pow, lsl_cmp, bittest, lsl_cst, shift_ovf) | fixed | defect shown | no `main` | lsl_cmp: O1; pow, lsl_cst: argued as under-specified; bittest: probe; shift_ovf: crash | 3 |
| 193 `wp-cfloat-and-why3-float-soundness-and-crash` | !123 | yes | WP, WP Why3 theories | defect shown (6 of 6) | fixed | defect shown | no `main` | cfloat_conv, sign_nan: met (WP reports every goal proved, 16 of 16 and 5 of 5, the `ensures \false` postconditions included; the log does not say which prover closed which goal; the `requires` is argued satisfiable, not executed); neg_zero, round_of_real, round_directed: O1; bool_float: Why3 type error | 3 |
| 194 `wp-memtyped-memloader-memaddr-soundness` | !124 | yes | WP | defect shown (9 of 9) | 7 of 9 fixed; ptr and cast still proved (exit 1) | defect shown | no `main` | O1; cast is under `-wp-model Typed+cast`, documented as unsound | 3 |
| 195 `wp-memvar-and-typed-ref-soundness` | !125 `critical` | yes | WP | defect shown (4 of 4) | fixed | defect shown | no `main` | O1 | 3 |
| 196 `eva-ast-and-eval-typ-soundness-crashes` | !126 `eva` | yes | Eva | defect shown (5 of 5) | fixed | defect shown | nan: reaches the branch Eva reports dead, then divides by zero by design (UBSan); align, invptr: clean, but the misaligned pointer conversion is not instrumented; bf0: exit 1 | nan: O3 and O6; align, invptr: O2; api: probe; bf0: crash | 3 |
| 197 `eva-queries-results-widen-and-annotations` | !127 `eva` | yes | Eva | defect shown (6 of 6) | fixed | defect shown | padded: not built (`__fc_builtin.h`); roundtrip: no exit within 30 s; the others clean | padded: O6; widen, roundtrip, results, red: probe or reporting; cases: maintainer disputes the impact | 3 |
| 198 `eva-builtins-dispatch-scoping-and-assert` | !128 `eva` | yes | Eva builtins | defect shown (5 of 5) | fixed | defect shown | 4 of 5 do not link (functions with a specification only); extra-args clean | clob, uninit: O2; typedef, extra-args, struct: crash or abort | 3 |
| 199 `eva-logic-eval-behaviors-freeable-and-minmax` | !129 `eva` | yes | Eva logic, kernel status | defect shown (7 of 7) | fixed | defect shown | usespec: clean, exit 1 (`g` is 1 after `f`); freeable: clean, exit 1; perbhv: does not link; from, forannot, minmax, subset: clean, exit 0 | usespec: met; from, perbhv, forannot, freeable, subset: O6; minmax: crash | 3 |
| 201 `wp-tac-overflow-lower` (branch only) | !130 `critical`, #2835 `critical` (another reporter) | no (the title of #2835 does) | WP tactics | defect shown (2 of 2 false lemmas proved) | fixed | fixed | no `main` | O1 | 1 |
| 238 `eacsl-runtime-models-and-libc-replacements` | none | not filed | E-ACSL | defect shown (8 items) | fixed | defect shown | clean | not filed | 1 |
| 261 `scf-volatile-ub-malloc-and-zst-soundness-crash` | none | not filed | Semantic constant folding | defect shown (5 of 5) | fixed | defect shown | no `main` | not filed; O6 | 1 |

## Decision batches

Each package is in exactly one of Batches 1 to 3; each of the 87 issues has exactly one row in Batch 4. Every action needs the owner's go-ahead for its batch.

### Batch 1: withdraw, close, clean up (5 packages)

1. **Package 201, !130 (open).** The fix landed upstream as `bc11f96c56` with the same code, and the reproducer passes on `f796548e0a74`. Proposed: close !130 with one line pointing to `bc11f96c56`. #2835 belongs to another reporter: no action on it.
2. **Packages 89 (!60) and 91 (!61), both closed upstream.** No GitLab action. On GitHub, close #3 and #4 as fixed upstream, citing `2e9f73da20` and `a3be6ce18b` and the passing runs on `f796548e0a74`. When the fork's upstream base advances, `ival.ml` and `float_interval.ml` become sections to rebase.
3. **Package 201 on GitHub.** Close #229 as fixed upstream (`bc11f96c56`).
4. **Package 261.** Nothing was filed. On #376, replace `upstream-filed` by `upstream-drafted`.
5. **Package 238.** Nothing was filed as package 238. On #277, replace `upstream-filed` by `upstream-drafted`, or link it to !47 instead (O4).

### Batch 2: keep the upstream text as it is (17 packages)

- The posted text claims soundness and the run of 2026-12-13 meets step 6: 98 (!63), 189 (!119); and 24 (!25, #2793), whose issue uses the word once.
- The posted text does not use the word "soundness", so no severity wording needs to change: 17 (!34), 27 (!26), 32 (!50), 37 (!54), 38 (!55), 42 (!59), 51 (!84), 55 (!83), 57 (!72), 107 (!112), 108 (!113), 109 (!114), 186 (!116), 190 (!120). For these the check was the word only; the rest of their wording was not reviewed against the runs.
- For 24: `a810fbaa11` changed `bound_variables.ml` upstream; check that the patch still applies before any later rebase.

### Batch 3: amend the upstream text (13 packages)

Proposed edits to the merge request descriptions, final after the runs of 2026-12-13, so that each merge request is amended once. Each amendment states the class the run supports, quotes the executed result, and removes the word "soundness" where the owner's rule is not met. The owner skips !115 (185). The list waits for a go-ahead.

| Package | Merge request | Proposed amendment |
| :--- | :--- | :--- |
| 92 | !62 | Restate as an internal invariant of `Int_interval` shown by an OCaml probe; the text already says Eva's soundness is not directly affected. |
| 187 | !117 | Keep "soundness" for i2f and logic with the executed results: gcc and clang exit 0, so `q == 1`, `f == 0x1.000002p+54f` and `a == b == c == 1`, while Eva after folding gives `q = 0`, `f = 0x1p54`, `a = 3`, `b = 80`, `c = 0`. Keep it for ub (six operations) and absorb (five): with `-constfold`, Eva emits no alarm at the operation that UBSan reports first under gcc or clang, and without `-constfold` it emits one there. absorb_enum: Frama-C accepts an enumerator that gcc and clang reject. |
| 188 | !118 | Keep index with its executed result (exit 0, `a == 20 && c == 4`; Eva gives 0 and 0). volatile: the printed program drops a volatile access, which is observable behaviour (C11 5.1.2.3p6); `read_hw` loads `hw` once in the source and 0 times in the program `-constfold -print` writes (gcc and clang, `-O0` and `-O2`), while both print `h = 5`. |
| 191 | !121 | Restate as Qed rewriting invariants shown by OCaml probes; `Term.consequence` has no caller on `438c6df4c2`. |
| 192 | !122 | Keep "soundness" for lsl_cmp: a false closed lemma is proved, and WP proves its negated instance at `x = -2`. pow and lsl_cst: under-specified or uninterpreted, not false statements. bittest: probe. shift_ovf: crash. |
| 193 | !123 | Keep "soundness" for cfloat_conv and sign_nan (`ensures \false` proved under a satisfiable `requires`), round_of_real and round_directed (false closed lemmas), and neg_zero under `-warn-special-float none` (a run returns `-inf`). bool_float: Why3 type error. |
| 194 | !124 | Replace with the revised texts: seven items, `ptr` and `cast` dropped (O5); rank is stated as a Why3 type error. |
| 195 | !125 | Keep "soundness" for 2drange, constlocal and refinit (under `-wp-model Typed+ref`); state loccmp as an ACSL inconsistency on the order of pointers to distinct objects (owner's ruling). Add the stacking note: the `dispatch_var2` difference comes from 191 and 195 together. |
| 196 | !126 | Keep "soundness" for nan: under `-warn-special-float none` the run enters the branch Eva reports dead, with `x` a NaN from `0.0 / 0.0` (Annex F). align, invptr: no sanitizer reports undefined behaviour at the targeted cast, so drop "soundness". api: probes. bf0: crash. |
| 197 | !127 | Restate classes: widen crash and results through OCaml modules, red statuses as reporting, padded as a display defect of `Frama_C_domain_show_each` (every probe of the run gets a value), cases with the maintainer's point and the branch update of 2026-12-08. |
| 198 | !128 | Drop "soundness": clob and uninit have no sanitizer report at the site (reading a dangling pointer value is not instrumented; MSan reports first inside the native stand-in); typedef, extra-args and struct are a crash or an abort. |
| 199 | !129 | Keep "soundness" for usespec (exit 1: `g` changes while the postcondition is completely validated under `-eva-use-spec`), from (two clean runs that differ only in `g` print 0 and 5 while `assigns *p \from \nothing` is Valid, under `-from-verify-assigns`), freeable (the run reaches code Eva reports dead) and subset (the run shows check `p1` false). perbhv, forannot: an Invalid status where no state is pruned. minmax: crash. |

Also proposed for this batch: one follow-up note on #2836 (and, if wanted, on #2832) that replaces "87 defects" and "soundness bugs" by the classes established here.

### Batch 4: GitHub labels and bodies (87 issues)

AGENTS.md Section 1 says no severity is assigned by hand until the defect ledger of Phase 3 is on `main` (see O8). Batch 4 is therefore offered in two parts:

- **4a, now, no severity assigned:** close #3, #4 and #229 (Batch 1); fix the tracking labels of #376 and #277; add the corrected links (#202 to !92, #211 to !72, #277 to !47 if O4 says so); replace the stale status line in the 80 bodies by the merge request and issue numbers; remove `soundness` from the 21 issues marked "drop" below, where step 6 cannot be met (probe only, crash, false abort, rejected valid code, an option documented as unsound, an under-specified statement, or a run that contradicts the premise).
- **4b, once the ledger computes them:** the `evidence:*`, `reach:*` and `impact:*` labels and a generated evidence block per body, from the table below, unless the owner authorises this table as it stands. Labels to create first: `evidence:cli`, `evidence:probe`, `reach:default`, `reach:non-default`, `reach:api-only`, `reach:dead-code`, `impact:soundness`, `impact:crash`, `impact:precision`, `impact:rejects-valid-code`, `impact:api-invariant`, `impact:spec-disagreement`.

"keep", "drop" and "hold" refer to the existing `soundness` label; "hold" waits for the named open point. "(none)" means the issue has no `soundness` label today. `impact` is unset where step 6 is pending or not shown.

| Issue | Package, case | Evidence | Reach | Impact | `soundness` | Other |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| #1 | 92 | probe | api-only | api-invariant | drop | |
| #2 | 98 | cli | default | soundness | keep | |
| #3 | 89 | probe | api-only | api-invariant | drop | close: fixed upstream; only caller is the unused `_backward_mult` |
| #4 | 91 | cli | non-default | unset | hold (O6) | close: fixed upstream |
| #5 | 107 | probe | dead-code | api-invariant | drop | no caller on `438c6df4c2` |
| #6 | 108 | probe | api-only | api-invariant | drop | |
| #7 | 109 | cli | default | soundness | keep | |
| #123 | 199 from | cli | non-default | unset | hold (O6) | needs two runs differing in an input |
| #124 | 199 usespec | cli | non-default | soundness | keep | |
| #125 | 199 perbhv | cli | default | unset | hold (O6) | the program does not link |
| #126 | 199 forannot | cli | default | unset | hold (O6) | |
| #127 | 199 freeable | cli | default | unset | hold (O6) | the run returns from the statement after the call; the log does not show Eva reporting it dead |
| #128 | 199 minmax | cli | default | crash | (none) | |
| #129 | 199 subset | cli | default | unset | hold (O6) | deterministic program, but the run prints no value |
| #140 | 196 nan | cli | non-default | unset | hold (O3, O6) | the clean prefix reaches the branch reported dead |
| #141 | 196 api | probe | api-only | api-invariant | drop | |
| #142 | 196 api | probe | api-only | crash | (none) | |
| #143 | 196 align, invptr | cli | non-default | unset | hold (O2) | |
| #144 | 196 bf0 | cli | default | crash | (none) | |
| #145 | 197 widen | probe | api-only | crash | (none) | run through a loaded OCaml module |
| #146 | 197 cases | cli | default | spec-disagreement | (none) | maintainer note on !127 |
| #147 | 197 padded | cli | default | unset | hold (O6) | needs `Frama_C_interval` |
| #148 | 197 roundtrip | probe | api-only | api-invariant | drop | |
| #149 | 197 results | probe | api-only | api-invariant | drop | also a crash |
| #150 | 197 red | cli | non-default | api-invariant | drop | the status itself stays invalid |
| #151 | 198 clob | cli | non-default | unset | hold (O2) | `-eva-builtin` |
| #152 | 198 typedef, extra-args | cli | default | crash | (none) | typedef needs `-eva-builtin`; extra-args runs under plain `-eva` |
| #153 | 198 struct, uninit | cli | default | crash | hold (O2) | |
| #154 | 191 | probe | api-only | api-invariant | drop | |
| #155 | 191 | probe | dead-code | api-invariant | drop | `Term.consequence` has no caller on `438c6df4c2` |
| #156 | 191 | probe | api-only | api-invariant | drop | |
| #157 | 192 pow | cli | default | spec-disagreement | drop | |
| #158 | 192 lsl_cmp | cli | default | unset | hold (O1) | |
| #159 | 192 bittest | probe | api-only | api-invariant | drop | |
| #160 | 192 lsl_cst | cli | default | spec-disagreement | drop | |
| #161 | 192 shift_ovf | cli | default | crash | (none) | |
| #162 | 193 neg_zero | cli | default | unset | hold (O1) | |
| #163 | 193 round_of_real | cli | default | unset | hold (O1) | |
| #164 | 193 cfloat_conv | cli | default | soundness | keep | |
| #165 | 193 sign_nan | cli | default | soundness | keep | |
| #166 | 193 round_directed | cli | default | unset | hold (O1) | |
| #167 | 193 bool_float | cli | default | crash | (none) | Why3 type error |
| #168 | 194 2drev | cli | default | unset | hold (O1) | |
| #169 | 194 oob | cli | default | unset | hold (O1) | |
| #170 | 194 rank | cli | default | unset | hold (O1) | also a Why3 type error |
| #171 | 194 range | cli | default | unset | hold (O1) | |
| #172 | 195 2drange | cli | default | unset | hold (O1) | |
| #173 | 195 loccmp | cli | default | spec-disagreement | drop (applied) | owner's ruling: distinct-object pointer order |
| #174 | 195 refinit | cli | non-default | unset | hold (O1) | `Typed+ref` |
| #175 | 194 obj | cli | default | unset | hold (O1) | |
| #176 | 195 constlocal | cli | default | unset | hold (O1) | |
| #177 | 194 pad, ptr | cli | default | unset | hold (O1) | the own patch does not fix ptr |
| #178 | 194 cast | cli | non-default | spec-disagreement | drop | `Typed+cast`; the own patch does not fix it |
| #179 | 194 ioa | cli | default | unset | hold (O1) | |
| #182 | `eacsl-verified/diff/live/bug_float_literal_trunc.c` (and package 51) | cli | default | soundness | keep | the false `f != 0.1f` passes (exit 0); control `f != 0.5f` aborts (exit 134); clean under gcc and clang sanitizers |
| #191 | 24 | cli | default | soundness | keep | |
| #192 | 185 typedef | cli | default | unset | hold (O2) | |
| #193 | 185 enum | cli | default | unset | hold (O2) | |
| #194 | 185 realsum | cli | default | unset | drop | WP status `Partial`, not `Valid` |
| #195 | 186 zla | cli | non-default | soundness_outside_iso_c | drop (applied) | owner's ruling: GNU extension |
| #196 | 186 shiftmax | cli | default | precision | (none) | |
| #197 | 186 shiftcrash | cli | default | crash | (none) | |
| #199 | 187 ub | cli | non-default | unset | hold (O2) | |
| #200 | 187 absorb, absorb_enum | cli | non-default | unset | hold (O2) | absorb_enum accepts invalid code |
| #201 | 187 i2f (`q`) | cli | default | soundness | keep | shares one fix with #440 |
| #202 | 80 (!92) | cli | default | unset | hold (O6) | package 80 shows it on stock and upstream, fixed by its patch; its C file has no `main`; relink to !92 |
| #203 | 188 index | cli | non-default | soundness | keep | |
| #204 | 188 volatile | cli | non-default | unset | hold (O6) | a native run may not be able to show it |
| #205 | 189 desig | cli | default | soundness | keep | |
| #206 | 190 union | cli | default | rejects-valid-code | (none) | |
| #207 | 190 vla | cli | default | rejects-valid-code | (none) | |
| #208 | 190 lnot | cli | default | rejects-valid-code | (none) | |
| #209 | 189 packed | cli | default | soundness_outside_iso_c | drop (at 4b) | owner's ruling: GNU extension, as #195 |
| #210 | 187 logic | cli | non-default | soundness | keep | |
| #211 | not run here | none | api-only | unset | hold (O6) | the issue says API level, no C reproducer; relink to !72 |
| #229 | 201 | cli | default | unset | hold (O1) | close: fixed upstream |
| #240 | 57 | cli | default | unset | hold (O1) | |
| #268 | 27 | cli | non-default | crash | drop | also false aborts |
| #274 | 37 | cli | non-default | crash | drop | `-m bittree` |
| #276 | 38 | cli | non-default | rejects-valid-code | drop | `-m bittree` |
| #277 | 238 | cli | non-default | rejects-valid-code | drop | tracking label (Batch 1, O4) |
| #280 | 32 | cli | non-default | rejects-valid-code | drop | the body's claim (errors missed) is not what the run shows |
| #281 | 17 | cli | non-default | rejects-valid-code | (none) | |
| #305 | 42 | cli | default | unset | hold (O1) | the `real` case needs `-wp-model real` |
| #376 | 261 | cli | non-default | unset | hold (O6) | tracking label (Batch 1) |
| #439 | 55 | cli | non-default | unset | hold (O6) | Numerors is opt-in; needs `Frama_C_double_interval` |
| #440 | 187 i2f (`f`) | cli | default | soundness | keep | shares one fix with #201 |

### Packages and issues that report the same code

Plan step 8 deduplicates root causes before any new issue is opened. One upstream code site is one root cause; an overlap below is a candidate, not a finding.

- #201 and #440: two sites (`Cil.constFold`, `Fc_float.of_integer`), one shared fix in !117 and one reproducer (187 i2f). Keep both, cross-link.
- #211 and #240: `Cil.truncateInteger64` and `Cil.fitsInInt` for `_Bool`, both fixed by !72. Keep both, link #211 to !72.
- #161 and #197: both crash with `Z.Overflow` raised at `Z.to_int` (`z.ml` line 221 in both stock traces). The patches change different callers: 192 wraps the shift in `Cint.smp_shift`, 186 changes `Rte.shift_overflow_assertion`. Two sites by the rule; the owner may prefer one root cause if the defect is placed in the shared library call.
- #182 and #376: both report doubles printed with 12 significant digits; whether `-scf` output goes through the same printer function as package 51 was not checked.
- From the 2026-12-12 reviews of the package texts, files and line ranges in common: 67, 68 and 193 in `plugins/wp/src/Cfloat.ml` lines 127 to 131 (`fmake`, `qmake`), and 68 and 193 also lines 181 to 186 and 242 to 264 (!76, !77, !123); 56 and 57 in `logic_utils.ml`, `numeric_coerce` (lines 332 to 333 for 56, 330 to 337 for 57); 29 further pairs name the same file with no common range, among them 107, 108 and 109 (`offsetmap.ml`), 185 and 186 (`rte.ml`), 92 and 98 (`int_interval.ml`), and 191, 193 and 194 (`term.ml`). Packages 56, 67 and 68 are outside this table.

## Open points for the owner

The owner answered O1 to O8 on 2026-12-13; the answers and what followed are in the section "State after the owner's decisions of 2026-12-13". The points are kept below as they were asked.

- **O1, false closed statements proved (18 issues).** WP or the kernel reports `Valid` or proves a false lemma, or a contract with no program to run: #158, #162, #163, #166, #168, #169, #170, #171, #172, #173, #174, #175, #176, #177, #179, #229, #240, #305. The plan's table asks the WP calculus for a concrete execution, which a lemma or a memory-model predicate such as `\valid` cannot have. Count these as soundness evidence or not?
- **O2, missing alarms (8 issues).** The defect is an alarm Frama-C does not emit; a witness execution would have undefined behaviour exactly there, so the table's "UB-free" condition cannot hold by construction: #143, #151, #153, #192, #193, #195, #199, #200. The runs recorded here are clean only on paths that avoid that point. Count a missing alarm on undefined behaviour as soundness evidence, or class it separately (the plan names `soundness_outside_iso_c`)?
- **O3, Annex F.** 196's `nan` computes `0.0 / 0.0`, defined by IEC 60559 (C11 Annex F) and undefined in ISO C without it; `-fsanitize=float-divide-by-zero` was not enabled. Accept Annex F semantics for float witnesses?
- **O4, #277.** Mark it drafted (package 238 was never filed), or link it to open !47 (package 29), which changes the read-only half of the same function?
- **O5, package 194.** Its own patch leaves two of its nine items proved. Amend !124 by removing them, or rework the patch?
- **O6, runs that miss the value or the path (13 issues).** #4, #123, #125, #126, #127, #129, #140, #147, #202, #204, #211, #376, #439. A driver, an input or a printed value would be evidence written today. Write them (and rerun) before Batch 4, or drop `soundness` on these as well?
- **O7, E-ACSL packages 24 and 238.** `a810fbaa11` changed their files upstream; their reproducers still show the defect on `f796548e0a74`; rebasing the patches was not tried.
- **O8, severity by hand.** AGENTS.md Section 1 forbids assigning severity by hand until the Phase 3 ledger is on `main`; the ledger on `align/phase-3` has `impact` null on every row, and about 25 of the 87 issues have no ledger row. Approve 4a now and 4b after the ledger imports these runs, or authorise the Batch 4 table as it stands?

## Counts

After the decisions of 2026-12-13, by class (the computed class for the 39 issues of `ledger/package_runs.json` on `align/phase-3`, the Batch 4 table for the other 48): soundness 42 (27 default, 15 non-default); `soundness_outside_iso_c` 1; crash 12 (one also spec-disagreement); spec-disagreement 10; rejects-valid-code 7; api-invariant 13; precision 1; not shown 1 (#194, `realsum`). This is the breakdown of the note on #2836.

As of the draft, before Batches 1 and 4a were applied.

- Packages: Batch 1: 5; Batch 2: 17; Batch 3: 13.
- Reproducers: 35 of 35 show the defect on stock `438c6df4c2`; 34 of 35 reach their "after" output with their own patch (194 does not, for two items); on upstream `f796548e0a74`, 3 are fixed (89, 91, 201) and 32 still show the defect.
- Sanitizers: 60 programs with a `main`; 69 builds per configuration (51 and 55 are built once per `CASE_*` macro). Clean on the path taken: all that built except 196 `nan` (undefined by design after the dead branch) and 197 `roundtrip` (no exit within 30 s). Not built or not linked: 55 (6 cases), 197 `padded`, 198 (4 files), 199 `perbhv`, 187 `absorb_enum` (rejected by both compilers), 51 `CASE_ext` under clang.
- Issues labelled `soundness`: 73 of 87. Step 6 met by a run of 2026-12-13: 13 (#2, #7, #124, #164, #165, #182, #191, #201, #203, #205, #209, #210, #440). Held for O1: 18. Held for O2: 8. Held for O6 (with O3 for #140): 13. Proposed for removal in 4a: 21.
- Issues without `soundness`: 14 (#128, #142, #144, #145, #146, #152, #161, #167, #196, #197, #206, #207, #208, #281).

## Appendix: result lines

Verbatim `RESULT` lines (stock; own patch; upstream `f796548e0a74`). Scripts 17, 24, 27, 32, 37 and 38 print a table and exit 0; their rows are summarised in the package table, and their upstream output is identical to stock.

| Package | Stock | Own patch | Upstream |
| :--- | :--- | :--- | :--- |
| 42 | bug present (4 of 4 cases fail) | fixed | as stock |
| 51 | bug present (11 of 11 cases fail) | fixed | as stock |
| 55 | bug present (5 of 7 cases fail) | fixed | as stock |
| 57 | bug present (3 of 3 checks fail) | fixed | as stock |
| 80 (for #202) | bug present (3 of 5 checks invalid) | fixed (5 of 5 valid) | as stock |
| 89 | bug present (2 of 2 cases fail) | fixed | fixed |
| 91 | bug present (2 false checks valid, 0 of 2 alarms reported) | fixed | fixed |
| 92 | bug present (7 of 7 cases fail) | fixed | as stock |
| 98 | bug present (default silently passed false assertion, exit 0) | fixed | as stock |
| 107 | bug present (3 of 3 cases fail) | fixed | as stock |
| 108 | bug present (4 of 4 cases fail) | fixed | as stock |
| 109 | bug present (eva_sound_unknown=0, ml_fail=2 of 2) | fixed | as stock |
| 185 | bug present (typedef=0, enum=0, realsum=0) | fixed | as stock |
| 186 | bug present (zla=0, shiftmax=0, shiftcrash=0) | fixed | as stock |
| 187 | bug present (ub=0, absorb=0, absorb_enum=0, i2f=0, logic=0) | fixed | as stock |
| 188 | bug present (index=0, volatile=0) | fixed | as stock |
| 189 | bug present (packed=0, desig=0) | fixed | as stock |
| 190 | bug present (union=0, vla=0, lnot=0) | fixed | as stock |
| 191 | bug present (8 of 8 checks fail) | fixed | as stock |
| 192 | bug present (pow=0, lsl_cmp=0, bittest=0, lsl_cst=0, shift_ovf=0) | fixed | as stock |
| 193 | bug present (neg_zero=0, round_of_real=0, cfloat_conv=0, sign_nan=0, round_directed=0, bool_float=0) | fixed | as stock |
| 194 | bug present (2drev=0, oob=0, rank=0, range=0, obj=0, pad=0, ptr=0, cast=0, ioa=0) | bug present (2drev=1, oob=1, rank=1, range=1, obj=1, pad=1, ptr=0, cast=0, ioa=1) | as stock |
| 195 | bug present (2drange=0, loccmp=0, refinit=0, constlocal=0) | fixed | as stock |
| 196 | bug present (nan=0, align=0, invptr=0, bf0=0, api=0 [5/5 failed]) | fixed | as stock |
| 197 | bug present (widen=0, cases=0, padded=0, roundtrip=0, results=0 [6/6 failed], red=0) | fixed | as stock |
| 198 | bug present (clob=0, typedef=0, xargs=0, uninit=0, struct=0) | fixed | as stock |
| 199 | bug present (from=0, usespec=0, perbhv=0, forannot=0, freeable=0, minmax=0, subset=0) | fixed | as stock |
| 201 | bug present (2 of 2 false lemmas proved, 2 of 4 true lemmas proved) | fixed (0 of 2 false lemmas proved, 4 of 4 true lemmas proved) | fixed (same line) |
| 238 | bug present (1a=0, 1b=0, 2=0, 3=0, 4=0, 5a=0, 5b=0, 6=0) | fixed | as stock |
| 261 | bug present (5 of 5 checks fail) | fixed | as stock |

#182, stock, `e-acsl-gcc -q -c` then the instrumented binary: `bug_float_literal_trunc.c` (`assert f != 0.1f`) exit 0, generated check `(double)f != 0.10000000149`; `bug_float_literal_trunc_pi.c` exit 0; `bug_float_literal_trunc_alarm.c` (`assert f == 0.1f`) exit 134; `ctrl_float_literal_trunc.c` (`assert f != 0.5f`) exit 134.

The raw logs, the harness scripts and the run records sit outside any repository (see the session report); they are not durable.
