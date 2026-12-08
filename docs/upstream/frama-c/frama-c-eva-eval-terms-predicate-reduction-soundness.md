# Eva Eval_terms: Memory-Predicate, Set-Operation, and Predicate-Reduction Soundness Bugs

- **Package:** `173`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Seven soundness bugs (false `Invalid`, false `Valid`, and false `Bottom` / non-terminating states) in `Eval_terms`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/legacy/eval_terms.ml` (`eval_term`, lines 1129–1176, 1350–1357; `reduce_by_predicate_content`, lines 2320–2327, 2331–2347, 2349–2379, 2388–2397; `eval_predicate`, lines 2498–2550, 2663–2698; `eval_known_papp`, lines 2775–2791) and `plugins/eva/src/legacy/eval_op.ml` (`reduce_by_initialized_defined`, lines 70–117)
- **Filing text:** [`./filing/173-eva-eval-terms-predicate-reduction-soundness-issue.md`](./filing/173-eva-eval-terms-predicate-reduction-soundness-issue.md)
- **Reproducer:** [`./repro/173-eva-eval-terms-predicate-reduction-soundness.sh`](./repro/173-eva-eval-terms-predicate-reduction-soundness.sh) ([`nexists`](./repro/173-eva-eval-terms-predicate-reduction-soundness-nexists.c), [`aligned`](./repro/173-eva-eval-terms-predicate-reduction-soundness-aligned.c), [`subset`](./repro/173-eva-eval-terms-predicate-reduction-soundness-subset.c), [`notinit`](./repro/173-eva-eval-terms-predicate-reduction-soundness-notinit.c), [`validconst`](./repro/173-eva-eval-terms-predicate-reduction-soundness-validconst.c), [`validlabel`](./repro/173-eva-eval-terms-predicate-reduction-soundness-validlabel.c), [`comprehension`](./repro/173-eva-eval-terms-predicate-reduction-soundness-comprehension.c))
- **Patch:** none (issue-only draft)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#83`, `#84`, `#85`, `#86`, `#91`, `#92`, `#94`

## Diagnosis

All seven soundness defects reside in predicate evaluation, set evaluation, and backward predicate reduction in `plugins/eva/src/legacy/eval_terms.ml` (plus `eval_op.ml` for `#86`):

1. **Negated `\exists` reduces body with positive polarity (`#83`, soundness):**
   - `reduce_by_predicate_content` (`eval_terms.ml:2388–2397`) merges `true, Pforall (varl, p)` and `false, Pexists (varl, p)` into one branch and calls `reduce_by_predicate ~alarm_mode env true p` (hardcoded `true` at line 2394 instead of `positive`).
   - Reducing by `!(\exists integer i; x == 1)` therefore assumes `x == 1` instead of `x != 1`, keeping `x IN {1}` and dropping `x = 0`, so the true check `x == 0` gets status `invalid`.

2. **Negated `\aligned` ignores polarity (`#84`, soundness):**
   - `reduce_by_predicate_content` (`eval_terms.ml:2331–2347`) matches `_, Paligned (t, n)` with a wildcard for `positive` and unconditionally narrows `t` with `Cvalue_forward.assume_aligned align`.
   - Reducing by `!\aligned(p, 4)` when `p` is `(char *)t` or `(char *)t + 1` keeps only `(char *)t` (the aligned address) and drops `(char *)t + 1`, so `/*@ check c: p == (char *)t + 1; */` gets status `invalid`.

3. **`\subset` misinterprets the `empty` may-be-empty flag (`#85`, soundness):**
   - `Trange` (`eval_terms.ml:1173`) sets `empty = Cvalue.V.is_bottom eunder`, meaning the set *may* be empty (not that it *is* definitely empty).
   - `eval_known_papp` for `"\\subset"` (`eval_terms.ml:2775–2791`) treats `r.empty = true` as if `r` is definitely empty (lines 2778–2781, returning `False` when `l` is non-empty), and in the `else` branch returns `False` when `not (V.intersects l.eover r.eover)` (lines 2785–2787) without checking `not l.empty`.
   - Consequently, both `\subset(0, (0 .. n))` (true when `n = 5`) and `\subset((0 .. m), (10 .. 20))` (true when `m = -1`, making `(0 .. m)` empty) get status `invalid`.

4. **`!\initialized(&s)` on a partially initialized aggregate reduces to `Bottom` (`#86`, soundness):**
   - `reduce_by_predicate_content` (`eval_terms.ml:2349–2379`) guards `Pinitialized`/`Pdangling` negation only by `Addresses.Bits.cardinal_zero_or_one rlocb.eover` (line 2361), which permits single-address multi-field structs.
   - It then calls `Eval_op.reduce_by_initialized_defined (V_Or_Uninitialized.reduce_by_initializedness false)` (`eval_op.ml:70–117`), which folds over every offsetmap binding in `loc` (line 108) and raises `Reduce_to_bottom` (line 86) as soon as *any* field is definitely initialized.
   - In ACSL, `!\initialized(&s)` means *at least one* byte of `s` is uninitialized, not that *every* byte is uninitialized. When `s.a = 1` and `s.b` is conditionally initialized, `/*@ assert a: !\initialized(&s); */` reduces the state to `Bottom` and marks `main` `NON TERMINATING FUNCTION`.

5. **`\valid` on `const *` short-circuits to `False` before checking for empty sets (`#91`, soundness):**
   - `eval_predicate` (`eval_terms.ml:2509–2512`) returns `False` whenever `kind = Write && Ast_types.C.has_qualifier "const" typ_pointed`, *before* evaluating `tsets` and checking `Cvalue.V.is_bottom eover && empty` (lines 2534–2535).
   - In ACSL, `\valid(p + (1 .. 0))` quantifies over an empty location set and is vacuously true even when `p` has type `const int *`, yet Eva reports `check 'c1' got status invalid`.

6. **`\valid{L}` / `\valid_read{L}` / `\object_pointer{L}` ignore label `L` (`#92`, soundness):**
   - `eval_predicate` (`eval_terms.ml:2498–2501`) and `reduce_by_predicate_content` (`eval_terms.ml:2320–2327`) discard the label argument `_` (noted by a `TODO` comment at lines 2321–2322 and 2501) and evaluate validity in the current state `env.e_cur`.
   - For a local variable `y` declared in an inner block after label `L:`, `\valid{L}(&y)` is false (since `y` is not in scope/allocated at `L`), yet Eva proves it `Valid`.

7. **Set comprehension preserves non-empty `eunder`, making `\separated` unsound (`#94`, soundness):**
   - `Tcomprehension` (`eval_terms.ml:1350–1357`) sets `empty = true` when returning `{ r with empty = true; ldeps }`, without clearing `eunder` to `Cvalue.V.bottom`.
   - Because `r.eunder` still claims every value of `term` is guaranteed to belong to the set even when the comprehension predicate can be false, `Pseparated` (`eval_terms.ml:2663–2698`, line 2684) sees intersecting under-approximations and returns `False`.
   - For `/*@ check c: \separated({ &x | integer i; c != 0 }, &x); */` with `c = nondet`, the comprehension is empty when `c == 0` (so `\separated` is true), yet Eva reports `check 'c' got status invalid`.

## Formal Witness Reference

Each defect is formally refuted against its specification in `logic-eval-verified/rocq/NegativeWitnesses.v` (`refute_nexists_positive_reduce`, `refute_not_aligned_reduce`, `refute_subset_maybe_empty`, `refute_not_initialized_aggregate`, `refute_valid_const_empty`, `refute_valid_label_ignored`, `refute_comprehension_under_separated`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); no existing issue or merge request matches any of these seven `Eval_terms` defects.

## Verification

Verified offline (`--network=none`) in both `framac-master-audit:438c6df4` (`35.0~~dev`, `master` `438c6df4`) and `framac-analysis:latest` (`34.0~beta`):

- All seven C reproducers compile cleanly with `gcc -std=c99 -Wall -Wextra -Werror`.
- [`./repro/173-eva-eval-terms-predicate-reduction-soundness.sh`](./repro/173-eva-eval-terms-predicate-reduction-soundness.sh) exits `1` on both `34.0~beta` and `master` `438c6df4` (`RESULT: bug present (nexists=0, aligned=0, subset=0, notinit=0, validconst=0, validlabel=0, comp=0)`).
