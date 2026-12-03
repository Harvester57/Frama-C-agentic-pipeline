# [wp] compile predicate and inductive definitions without polarity

- Source branch: `fix/wp-predicate-nopolarity` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `382121def1`. Patch: [`../patches/95-wp-dangling-in-predicate-soundness.patch`](../patches/95-wp-dangling-in-predicate-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`LogicCompiler.compile_lbpred` and `compile_lbinduction` (`plugins/wp/src/LogicCompiler.ml`)
compiled predicate bodies and inductive cases with positive polarity, even though predicate and
inductive definitions are used in both positive (goal) and negative (hypothesis) positions.

Whenever an unsupported construct inside a predicate body or inductive case raised
`Warning.Error` (such as `\dangling` on a non-pointer in `share/libc/string.h`'s `non_escaping`,
or `\allocable`, `\freeable`, `\fresh`, `\aligned`, `\valid_function`, or `\initialized` in memory
models without initialization tracking), `LogicSemantics.pred_protected` replaced the sub-predicate
with `false` or `true` and emitted the corrupted formula as an equivalence or inductive rule. As a
result, `non_escaping(s, n)` collapsed to `n <= 0`, both `\allocable(p)` and `!\allocable(p)`
predicates collapsed to `false`, and inductive cases with unsupported premises became
unconditionally true, allowing WP to prove `ensures \false;` and unprovable goals as Valid.

## Change

- `plugins/wp/src/LogicCompiler.ml`:
  - Add an `ERR of string * string` variant to `signature` and catch `Warning.Error` in
    `compile_logic` so failed definitions store their error instead of leaving the temporary
    recursive signature in place without a `Definitions.Symbol` entry.
  - Compile predicate bodies in `compile_lbpred` and inductive cases in `compile_lbinduction`
    (via an optional polarity parameter on `compile_lemma`) without polarity, matching how
    `LogicSemantics` already handles non-monotone constructs such as `Piff`, `Pxor`, `Pif`, and
    `Plet`.
  - Re-raise the stored error in `call_fun` and `call_pred` via `Warning.error`, so every call
    site is handled soundly according to its own polarity (ignored in hypotheses, degenerated in
    goals) and sibling definitions in the same `axiomatic` block compile cleanly without spurious
    warnings.
- New regression test `plugins/wp/tests/wp_acsl/predicate_unsupported.i` (with default oracle
  `plugins/wp/tests/wp_acsl/oracle/predicate_unsupported.0.res.oracle`, `DONTRUN` in `qualif` as
  in `unsupported_builtin.i`, `predicates_functions.i`, and `inductive.i`): covers non-pointer
  `\dangling` in a `non_escaping`-shaped predicate, positive and negated `\allocable` predicates
  in both preconditions and postconditions, inductive definitions with unsupported premises,
  sibling valid predicates inside the same `axiomatic` block, and supported pointer-to-pointer
  `\dangling` inside a predicate.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), upstream `master` at `382121def1`:

- **Standalone reproducer (`95-wp-dangling-in-predicate-soundness.c`, 4 unsound postconditions):**
  - Before (on `master` `382121def1` with Alt-Ergo and Z3 5.4.1, and on 34.0~beta): 16 / 16 goals
    proved (all 4 unsound postconditions proved Valid, exit 1).
  - After (installed patched `master`): 12 / 16 goals proved (0 of 4 unsound postconditions proved,
    all 4 Unknown or Timeout with both Alt-Ergo and Z3 5.4.1, exit 0).
- **Standard library `non_escaping` check (`#include <string.h>`):**
  - Before (`master` `382121def1` and 34.0~beta): `ensures \false;` proved Valid (4 / 4 goals).
  - After: `ensures \false;` unproved (Timeout), while valid preconditions on `memrchr` still prove.
- **New test on unpatched `master`:** `plugins/wp/tests/wp_acsl/predicate_unsupported.i` fails
  against the new oracle. With the patch, it passes.
- **ptests, default configuration:** full `./dev/test.sh -p plugins/wp/tests` passes with zero
  diffs on all existing oracles across all 15 WP test suites.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 3 file(s)` with `ocp-indent` 1.9.0 and
  `headache` 1.08).
- **Not run:** `qualif` configuration (requires upstream's offline prover cache) and test suites
  outside `plugins/wp/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
