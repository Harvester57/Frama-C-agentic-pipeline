# [WP] Unsound compilation of predicate and inductive definitions containing unsupported constructs

<!-- Everything below this line is the issue description. -->

### Summary

WP compiles ACSL predicate definitions and inductive predicate cases with positive polarity, even
though both are used in positive (goal) and negative (hypothesis) positions. Whenever an
unsupported construct inside a predicate body or inductive case raises `Warning.Error` (for
example `\dangling` on a non-pointer as in Frama-C's own `share/libc/string.h`, or `\allocable`,
`\freeable`, `\fresh`, `\aligned`, `\valid_function`, or `\initialized` in memory models without
initialization tracking), `LogicSemantics.pred_protected` silently replaces it with `false` at
positive polarity or `true` at negative polarity and emits the corrupted formula as a global
equivalence or inductive rule.

As a result, both `predicate is_alloc(void *p) = \allocable(p);` and
`predicate not_alloc(void *p) = !\allocable(p);` compile to `false`, and Frama-C's standard
library predicate `non_escaping(s, n)` in `share/libc/string.h` collapses to `n <= 0`. Assuming
any such predicate in a precondition lets WP prove `ensures \false;` as Valid, and goals such as
`ensures !not_alloc(p);` or `ensures ind_alloc(p);` are proved Valid unconditionally.

### Steps to reproduce the issue

`95-wp-dangling-in-predicate-soundness.c`:

```c
/*@
  predicate non_escaping_like{L}(void *s, integer n) =
    \forall integer i; 0 <= i < n ==> !\dangling((char *)s + i);

  predicate is_alloc(void *p) = \allocable(p);

  predicate not_alloc(void *p) = !\allocable(p);

  inductive ind_alloc(void *p) {
    case c_alloc: \forall void *p; \allocable(p) ==> ind_alloc(p);
  }
*/

/*@
  requires n > 0;
  requires non_escaping_like(s, n);
  assigns \nothing;
  ensures \false;
*/
void f_dangling_req(void *s, int n) {}

/*@
  requires is_alloc(p);
  assigns \nothing;
  ensures \false;
*/
void f_alloc_req(void *p) {}

/*@
  assigns \nothing;
  ensures !not_alloc(p);
*/
void f_not_alloc_ens(void *p) {}

/*@
  assigns \nothing;
  ensures ind_alloc(p);
*/
void f_ind_ens(void *p) {}
```

```sh
frama-c -wp -wp-cache none 95-wp-dangling-in-predicate-soundness.c
```

### Expected behaviour

WP does not emit corrupted equivalence or inductive definitions for predicates whose bodies fail
compilation. Instead, each call site handles the error according to its own polarity: unsupported
hypotheses are ignored (replaced by true) and unsupported goals degenerate to false.

All four unsound postconditions remain unproved (Unknown or Timeout), yielding 12 / 16 proved
goals (the four terminating, four unreachable exit, and four `assigns \nothing` goals only) and
0 proved postconditions.

### Actual behaviour

On upstream `master` (`382121def1`), WP proves all four unsound postconditions Valid (16 / 16
proved goals, with Alt-Ergo and identically with Z3 5.4.1):

```text
[kernel] Parsing 95-wp-dangling-in-predicate-soundness.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 95-wp-dangling-in-predicate-soundness.c:3: Warning: 
  Unsupported dangling non pointer
[wp] 95-wp-dangling-in-predicate-soundness.c:5: Warning: 
  Allocation not yet implemented
  (\allocable{L}(p))
[wp] 95-wp-dangling-in-predicate-soundness.c:7: Warning: 
  Allocation not yet implemented
  (\allocable{L}(p))
[wp] 95-wp-dangling-in-predicate-soundness.c:10: Warning: 
  Allocation not yet implemented
  (\allocable{L}(p))
[wp] 8 goals scheduled
[wp] Proved goals:   16 / 16
  Terminating:     4
  Unreachable:     4
  Qed:             4 (0.07ms)
  Alt-Ergo :       4 (0.50ms-13ms-51ms)
```

Running `-wp-prover why3 -wp-gen -wp-msg-key print-generated` and `-wp-prover z3 -wp-out` shows
the corrupted definitions sent to the provers:

```smt2
;; P_is_alloc and P_not_alloc both collapse to false:
;;   predicate P_is_alloc = false
;;   predicate P_not_alloc = false

;; P_non_escaping_like collapses to n <= 0:
(define-fun P_non_escaping_like ((n Int)) Bool
  (forall ((i Int)) (=> (<= 0 i) (not (< i n)))))

;; P_ind_alloc becomes unconditionally true:
(declare-fun P_ind_alloc (addr) Bool)
(assert (forall ((a addr)) (P_ind_alloc a)))
```

On Frama-C 34.0~beta (Selenium), where `\dangling` is not yet implemented for any pointer type,
the exact same four unsound postconditions are proved Valid (16 / 16 proved goals, Alt-Ergo 2.4.3):

```text
[kernel] Parsing 95-wp-dangling-in-predicate-soundness.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 95-wp-dangling-in-predicate-soundness.c:3: Warning: 
  Allocation, initialization and danglingness not yet implemented
  (\dangling{L}((char *)s + i))
[wp] 95-wp-dangling-in-predicate-soundness.c:5: Warning: 
  Allocation, initialization and danglingness not yet implemented
  (\allocable{L}(p))
[wp] 95-wp-dangling-in-predicate-soundness.c:7: Warning: 
  Allocation, initialization and danglingness not yet implemented
  (\allocable{L}(p))
[wp] 95-wp-dangling-in-predicate-soundness.c:10: Warning: 
  Allocation, initialization and danglingness not yet implemented
  (\allocable{L}(p))
[wp] 8 goals scheduled
[wp] Proved goals:   16 / 16
  Terminating:       4
  Unreachable:       4
  Qed:               4 (0.06ms)
  Alt-Ergo 2.4.3:    4 (3ms-14ms-54ms)
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium)
- Plug-in used: WP (`-wp`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.**

In `plugins/wp/src/LogicCompiler.ml` (on `382121def1`), three sites pass positive polarity when
compiling global predicate and inductive definitions:

- `compile_lbpred` (line 650): ``let cc_pred = pred `Positive in``
- `compile_lbinduction` (line 685): ``let cc_pred = pred `Positive in``
- `compile_lbinduction` (line 720) via `compile_lemma` (line 496): ``let cc_pred = pred `Positive in``

Inside `LogicSemantics.pred_protected` (`plugins/wp/src/LogicSemantics.ml`, lines 978-991),
positive polarity catches `Warning.Error` and returns `p_false`, negative polarity catches
`Warning.Error` and returns `p_true`, and only no-polarity lets `Warning.Error` propagate.
One-sided approximation is sound only for a formula evaluated strictly at a known polarity, never
for a predicate definition (`Predicate`) that denotes a bi-implication or for an inductive
definition (`Inductive`) that defines both introduction axioms and inversion.

Notice that `LogicSemantics.ml` already uses no-polarity for local non-monotone contexts (`Piff`,
`Pxor`, `Pif` conditions, and `Plet` predicate bindings). `LogicCompiler.ml` missed the same
requirement for top-level predicate and inductive definitions.

When a predicate compilation runs inside a function VC's `Warning.catch` context:

1. In `is_alloc`, `\allocable(p)` is at positive polarity, so `pred_protected` substitutes
   `p_false` and defines `P_is_alloc <==> false`. Assuming `is_alloc(p)` proves `false`.
2. In `not_alloc` and `non_escaping_like`, the negation flips polarity to negative, so
   `pred_protected` substitutes `p_true`; negating it yields `false`, turning `not_alloc` into
   `false` and `non_escaping_like(s, n)` into `forall i; 0 <= i ==> !(i < n)` (equivalent to
   `n <= 0`). Assuming `non_escaping_like(s, n)` with `n > 0` proves `false`, and proving
   `!not_alloc(p)` succeeds unconditionally.
3. In `ind_alloc`, `\allocable(p)` sits on the left of `==>` in `c_alloc` (negative polarity), so
   `pred_protected` substitutes `p_true`, turning the introduction rule into
   `forall p; ind_alloc(p)`.
4. The same unsoundness triggers for `\aligned`, `\valid_function`, `\freeable`, `\fresh`, and
   `\initialized` under memory models that do not support initialization (such as `-wp-model
   +zeroalias`).

**Impact on Frama-C's standard library (`share/libc/string.h`).**

Frama-C's own `share/libc/string.h` (lines 23-25) defines `non_escaping` with
`!\dangling((char *)s + i)` and uses it in the contracts of `memcmp`, `memchr`, and `memrchr`
(and `share/libc/wchar.h` uses it in `wmemchr` and `wmemcmp`). Because commit `92bcce7f`
(`[wp] support \dangling`) raises `Unsupported dangling non pointer` when the pointed-to type is
not a pointer (such as `char`), this bug reproduces out of the box on `master` with Frama-C's
standard library:

```c
#include <string.h>

/*@
  requires \valid_read((char *)s + (0 .. n - 1));
  requires n > 0;
  requires non_escaping(s, n);
  assigns \nothing;
  ensures \false;
*/
void f_string_h_non_escaping(const void *s, int n) {}
```

Running `frama-c -wp -wp-cache none` proves `ensures \false;` Valid (4 / 4 goals proved) on both
`master` `382121def1` and 34.0~beta.

**Fix.**

Compile predicate bodies (`compile_lbpred`) and inductive cases (`compile_lbinduction`, passing an
optional polarity parameter to `compile_lemma`) without polarity (`NoPolarity`), and catch
`Warning.Error (source, reason)` in `compile_logic` into a new `ERR of string * string`
constructor on `LogicCompiler.signature`:

- No partial or broken symbol definition is added to `Definitions` (avoiding the `Undefined symbol`
  crash that would otherwise occur if `compile_logic`'s temporary `Signature.update` survived an
  exception).
- Sibling valid definitions in the same `axiomatic` block still compile cleanly without inheriting
  spurious warnings from an unused unsupported predicate.
- Every call site (`call_fun` and `call_pred`) re-raises `Warning.error ~source "%s" reason`, so
  the enclosing `pred_protected` or `Warning.catch` handles it soundly according to the call
  site's own polarity (ignored as true in hypotheses, degenerated to false in goals).

Note on alternatives: turning a failing labelled predicate into an uninterpreted abstract symbol
without knowing its full memory footprint would be unsound across state transitions (a call at
label `Pre` would still hold at label `Here` after memory modifications). Propagating the error to
the call site matches WP's existing handling of `Piff`, `Pxor`, `Pif`, and `Plet`.

A merge request with this fix and a regression test (`plugins/wp/tests/wp_acsl/predicate_unsupported.i`)
is ready.

**Related issues.**

A search of open and closed issues and merge requests on `pub/frama-c` found no duplicate.
Earlier issues `#776` (WP ignoring goals with `\initialized` in hypotheses, fixed in Sodium) and
`#2680` (Z3 inconsistency with struct access in predicates, closed) are unrelated.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
