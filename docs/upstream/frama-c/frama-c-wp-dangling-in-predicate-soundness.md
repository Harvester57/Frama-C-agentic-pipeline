# WP: unsound compilation of predicate and inductive definitions containing unsupported constructs

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 95 of this folder, drafted on 2026-12-02. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/95-wp-dangling-in-predicate-soundness-issue.md),
[MR text](./filing/95-wp-dangling-in-predicate-soundness-mr.md),
[reproducer](./repro/95-wp-dangling-in-predicate-soundness.sh) with its
[C file](./repro/95-wp-dangling-in-predicate-soundness.c), and
[patch](./patches/95-wp-dangling-in-predicate-soundness.patch) (validated on `master` `382121def1`).

## Summary

`LogicCompiler.compile_lbpred` (`plugins/wp/src/LogicCompiler.ml:650`) and
`LogicCompiler.compile_lbinduction` (`plugins/wp/src/LogicCompiler.ml:685, 720`, via
`compile_lemma` at line 496) compile ACSL `predicate` bodies and `inductive` cases with
`` `Positive `` polarity instead of `` `NoPolarity ``.

Whenever any construct inside a predicate body or inductive case raises `Warning.Error` while
compiling inside a function VC's `Warning.catch` context, `LogicSemantics.pred_protected`
(`plugins/wp/src/LogicSemantics.ml:978-991`) catches the error and substitutes:

- `p_false` at `` `Positive `` polarity (`Target turned to False`);
- `p_true` at `` `Negative `` polarity (`Ignored Hypothesis`).

`LogicCompiler` then emits the corrupted formula as a global equivalence (`Predicate`) or inductive
definition (`Inductive`), which is used in both positive (goal) and negative (hypothesis)
positions:

1. **Standard library impact (`share/libc/string.h:23-25`):**
   `predicate non_escaping{L}(void *s, integer n) = \forall integer i; 0 <= i < n ==> !\dangling((char *)s + i);`
   (used by `memcmp`, `memchr`, `memrchr` in `string.h` and `wmemchr`, `wmemcmp` in `wchar.h`).
   On `34.0~beta`, `\dangling` raises `Allocation, initialization and danglingness not yet implemented`.
   Even on `master` `382121def1` (after commit `92bcce7f`, `[wp] support \dangling`),
   `LogicSemantics.dangling` (`LogicSemantics.ml:802-804`) raises `Unsupported dangling non pointer`
   because `*((char *)s + i)` has type `char`, not a pointer. Under `compile_lbpred`'s `` `Positive ``
   polarity, `!\dangling(...)` sits in a negative sub-position, so `\dangling(...)` becomes `p_true`,
   `!\dangling(...)` becomes `p_false`, and `P_non_escaping(n)` compiles to:
   ```smt2
   (define-fun P_non_escaping ((n Int)) Bool
     (forall ((i Int)) (=> (<= 0 i) (not (< i n)))))
   ```
   which is equivalent to `n <= 0`. Assuming `non_escaping(s, n)` with `n > 0` lets WP prove
   `ensures \false;` as **Valid** (with both Alt-Ergo and Z3).
2. **Positive unsupported predicate (`\allocable`, `\freeable`, `\fresh`, `\aligned`, `\valid_function`,
   or `\initialized` in `-wp-model +zeroalias` / `MemEmpty`):**
   `predicate is_alloc(void *p) = \allocable(p);` compiles to `predicate P_is_alloc = false`.
   Assuming `requires is_alloc(p);` lets WP prove `ensures \false;` as **Valid**.
3. **Negated unsupported predicate in a goal:**
   `predicate not_alloc(void *p) = !\allocable(p);` also compiles to `predicate P_not_alloc = false`.
   WP proves `ensures !not_alloc(p);` (meaning `\allocable(p)`) as **Valid** unconditionally.
4. **Inductive predicate with unsupported premise:**
   `inductive ind_alloc(void *p) { case c_alloc: \forall void *p; \allocable(p) ==> ind_alloc(p); }`
   compiles `c_alloc` to `(assert (forall ((a addr)) (P_ind_alloc a)))`, letting WP prove
   `ensures ind_alloc(p);` as **Valid** unconditionally.
5. **Spurious warning leakage across `axiomatic` siblings:**
   When an `axiomatic` block defines both an unsupported predicate `bad_in_ax` and a valid
   predicate `good_in_ax`, calling `good_in_ax` triggered `define_axiomatic` inside the caller's
   `Warning.catch`, attaching a spurious `severe` warning from `bad_in_ax` to `good_in_ax`'s goals.

## Versions

| Environment | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, stock opam (`framac-analysis:34.0-beta-stock`, Alt-Ergo 2.4.3) | **unsound** (`16 / 16` proved; `RESULT: bug present (4 of 4 unsound postconditions proved)`) |
| `34.0~beta (Selenium)`, pipeline image (`framac-analysis:latest`, Alt-Ergo 2.6.4) | **unsound** (`16 / 16` proved; `RESULT: bug present (4 of 4 unsound postconditions proved)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, Alt-Ergo and Z3 5.4.1) | **unsound** (`16 / 16` proved; `RESULT: bug present (4 of 4 unsound postconditions proved)`) |
| `master` `382121def1` + [`./patches/95-wp-dangling-in-predicate-soundness.patch`](./patches/95-wp-dangling-in-predicate-soundness.patch) | **fixed** (`12 / 16` proved, 0 unsound postconditions proved; `RESULT: fixed`) |

Debian 13 (trixie), OCaml 5.5.2, gcc 14.2.0, glibc 2.41.

## Root cause

In `plugins/wp/src/LogicCompiler.ml` (on `382121def1`):

- `compile_lbpred` (line 650): ``let cc_pred = pred `Positive in``
- `compile_lbinduction` (line 685): ``let cc_pred = pred `Positive in``
- `compile_lbinduction` (line 720) calls `compile_lemma` (line 496): ``let cc_pred = pred `Positive in``

In `plugins/wp/src/LogicSemantics.ml` (lines 978-991):

```ocaml
  let pred_protected polarity env p =
    match polarity with
    | `Positive ->
      Warning.handle
        ~fallback:"Target turned to False"
        ~severe:true ~handler:(fun _ -> p_false)
        (predicate `Positive env) p
    | `Negative ->
      Warning.handle
        ~fallback:"Ignored Hypothesis"
        ~severe:false ~handler:(fun _ -> p_true)
        (predicate `Negative env) p
    | `NoPolarity ->
      predicate `NoPolarity env p
```

`LogicSemantics.ml` already passes `` `NoPolarity `` for every local non-monotone predicate
position (`Piff`, `Pxor`, `Pif` conditions, `Plet` predicate bindings, comprehension filters, and
boolean term comparisons), so `Warning.Error` escapes to the nearest polarised enclosing predicate
or `Warning.catch`. Global `predicate` and `inductive` definitions in `LogicCompiler.ml` are
likewise non-monotone (used in both goals and hypotheses), yet passed `` `Positive ``.

Furthermore, `compile_logic` (`LogicCompiler.ml:727`) installs a temporary recursive signature
`Signature.update l (SIG s_rec)` before compiling the body. Simply letting `Warning.Error` escape
`compile_logic` without caching the failure would leave `SIG s_rec` in `Signature` and keep `l`
locked in `WpContext.Index.memoize` (`wpContext.ml:301-307`), causing a second reference to `l` in
the same function context to emit `F.p_call` for a symbol absent from `Definitions.Symbol` and
crash with `Undefined symbol` (`Definitions.ml:497`).

## Soundness and design notes

- **Why `` `NoPolarity `` + `ERR` caching instead of an abstract uninterpreted symbol:**
  Defining a failing labelled predicate (such as `non_escaping{L}`) as `Logic Prop` without
  knowing its memory footprint would omit memory chunks at label `L`, making `P{Pre}(s)` unsoundly
  imply `P{Here}(s)` across arbitrary memory mutations. Propagating `Warning.Error` to each call
  site matches WP's existing semantics for `Piff`, `Pxor`, `Pif`, and `Plet`: every hypothesis call
  is soundly weakened to `p_true` (`Ignored Hypothesis`) and every goal call is soundly
  strengthened to `p_false` (`Target turned to False`).
- **Scope of `compile_lemma`:**
  `compile_lemma` gains ``?(polarity=`Positive)`` and keeps `` `Positive `` as default
  for standalone lemmas and `check lemma`s (and for top-level `Admit`/`Assert` lemmas, which run
  outside `Warning.collector` so `Warning.error` aborts directly as before), while
  `compile_lbinduction` passes ``~polarity:`NoPolarity``.
- **Note on `term_protected` in `compile_lbterm` / `Tif` (separate, non-unsound issue):**
  Observed while auditing siblings: a `logic` function or predicate containing a `Tif` condition
  with an unsupported predicate (e.g., `logic integer bad_fun(void *p) = \allocable(p) ? 1 : 0;`)
  or an incompatible pointer cast hits `term_protected` -> `term_undefined`, which introduces an
  unbound fresh variable `w` not listed in `d_params` and fails in Why3 with
  `Invalid_argument("missing free variable")`. That fails safe (never proves `Valid`) and is
  distinct from this soundness defect.

## Fix and validation

Patch [`./patches/95-wp-dangling-in-predicate-soundness.patch`](./patches/95-wp-dangling-in-predicate-soundness.patch):
one commit (`653c6ae8`) on upstream `master` `382121def1`, 3 files (`368` insertions, `19`
deletions):

- `plugins/wp/src/LogicCompiler.ml` (`+26/-19`, formatted with `ocp-indent`): adds `ERR of string * string`
  to `signature`, catches `Warning.Error` in `compile_logic`, compiles `compile_lbpred` and both
  passes of `compile_lbinduction` with `` `NoPolarity `` (via ``compile_lemma ?(polarity=`Positive)``),
  and re-raises `Warning.error` on `ERR` in `call_fun` and `call_pred`.
- `plugins/wp/tests/wp_acsl/predicate_unsupported.i` and
  `plugins/wp/tests/wp_acsl/oracle/predicate_unsupported.0.res.oracle` (`DONTRUN` in `qualif`,
  matching `unsupported_builtin.i`, `predicates_functions.i`, and `inductive.i`).

Validated on 2026-12-02 in `framac-eva-audit-trial:382121d` (`master`
`382121def1e508b3c80c6a126d18a0e9cb7f21af`):

- **Patch hygiene:** `git format-patch` produces zero file-mode changes (all new files `100644`);
  `git apply --check` and `git am --keep-non-patch` apply cleanly on stock `382121def1`.
- **`./dev/check-files.sh -p HEAD~1`:** PASSES (`Lint 3 file(s)` with `ocp-indent` 1.9.0 and
  `headache` 1.08 in the throwaway container).
- **New test on unpatched `master`:** `plugins/wp/tests/wp_acsl/predicate_unsupported.i` FAILS
  against the new oracle (keeps `Have: P_non_escaping_like(n).`, `Have: P_is_alloc.`,
  `Prove: !P_not_alloc.`, `Prove: P_ind_alloc(p).`, and emits a spurious warning on `f_good_in_ax`).
- **New test on patched `master`:** PASSES.
- **Full WP default test suite:** `./dev/test.sh -p plugins/wp/tests` PASSES (exit 0) across all
  15 WP test suites with zero diffs on any existing oracle.
- **Standalone reproducer (`95-wp-dangling-in-predicate-soundness.sh`):**
  - Before (`34.0~beta` stock, `framac-analysis:latest`, and `master` `382121def1`):
    `Proved goals: 16 / 16`, `RESULT: bug present (4 of 4 unsound postconditions proved)` (exit 1).
  - After (patched `master` built from `git am`):
    `Proved goals: 12 / 16`, `RESULT: fixed` (exit 0, verified with both Alt-Ergo and Z3 5.4.1).
- **Additional verified cases:**
  - `#include <string.h>` `non_escaping(s, n)` with `ensures \false;`: `4 / 4` Valid before ->
    unproved (`Timeout`) after, with `memrchr` valid preconditions still proved.
  - Recursive predicates, nested predicates (`inner || x == 0`), implication predicates
    (`\allocable(p) ==> x == 0`), multiple uses of the same failing predicate in one function
    (verifying `ERR` caching), and `MemZeroAlias` `\initialized` inside a predicate all stop
    proving `false` after the patch.

Not run: `qualif` configuration (requires upstream's offline prover cache) and test suites outside
`plugins/wp/tests`.

## Duplicates

Live read-only search via `glab api` against `pub/frama-c` (issues and merge requests, all states,
2026-12-02) for `dangling`, `non_escaping`, `LogicCompiler`, `compile_lbpred`, `initialized`,
`allocable`, `danglingness`, `predicate`, `WP unsound`, `WP inconsistency`, `WP degenerate`,
`not yet implemented WP`, `Allocation, initialization`, and `Unsupported dangling`: **0 duplicates**.
Closed issues `#776` (WP ignoring goals with `\initialized` in hypotheses, 2014) and `#2680` (Z3
inconsistency with struct access in predicates) are unrelated.

## For the pipeline

Critical WP soundness defect: any target function whose contract references `share/libc/string.h`'s
`non_escaping` (including `memcmp`, `memchr`, `memrchr`, and `wchar.h`'s `wmemchr`, `wmemcmp`) or
any custom predicate using `\dangling`, `\allocable`, `\freeable`, `\fresh`, `\aligned`, or
`\valid_function` can cause Phase 3 (WP) to discharge arbitrary false postconditions and assertions
as **Valid** via an unsatisfiable precondition. High-priority candidate for syncing into our local
`opam/` patch queue once approved by the owner.
