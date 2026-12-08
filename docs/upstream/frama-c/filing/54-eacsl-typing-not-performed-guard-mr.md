# [e-acsl] type all sibling subterms and quantifier goals after Not_yet

- Source branch: `fix/eacsl-typing-not-performed-guard` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/54-eacsl-typing-not-performed-guard.patch`](../patches/54-eacsl-typing-not-performed-guard.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `plugins/e-acsl/src/analyses/typing.ml`, composite predicates such as conjunctions, relations, and term applications already ensure all sibling children are typed even when an earlier child raises `Error.Not_yet`. That invariant is required because `Labels.preprocess` registers `\at` and `\old` subterms across the whole annotation for pre-translation, and `Loops.mk_nested_loops` translates quantifier goals before their bounds.

Other composite cases in `typing.ml` still short-circuited on the first unsupported or typing error, aborting E-ACSL with an internal error (`typing was not performed`, exit 4):

- Quantifiers and `type_bound_variables` stopped before typing remaining guards and the quantifier goal (triggered by any quantifier with an unsupported bound, and by Frama-C's `stpncpy` contract).
- Binary operations stopped after the first operand before typing the second operand (triggered by `f(a) + f(b)` when f has a reads clause, and by Frama-C's `strlcat` contract).
- Unary operations, casts, conditionals, ranges, lets, predicate applications, separation/alignment predicates, and predicate RTE guard typing shared the same short-circuiting pattern.

This defect is distinct from #2806 (!37): even with !37 applied, all four reproducers still abort with the same internal error.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* quant.c */
/*@ logic integer undef_fn(int x); */
int main(void) {
  int x = 0;
  /*@ assert \forall integer i; undef_fn(x) <= i < 3 ==> i >= 0; */
  return 0;
}
```

```c
/* binop.c */
/*@ logic integer f(char *p) reads *p; */
/*@ ensures \result == f(a) + f(b); */
int g(char *a, char *b);
int main(void) {
  char x = 0;
  g(&x, &x);
  return 0;
}
```

```c
/* stpncpy.c */
#include <string.h>
int main(void) {
  char d[4];
  stpncpy(d, "ab", 4);
  return 0;
}
```

```sh
frama-c quant.c -e-acsl
frama-c binop.c -e-acsl
frama-c stpncpy.c -e-acsl
```

- **Before:** quant.c aborts with exit 4 (`[e-acsl] Failure: typing was not performed on construct 0`), and binop.c, stpncpy.c, and strlcat.c abort with exit 4 (`typing was not performed on construct 1`).
- **Expected / after:** every command exits 0 with the usual not-yet-supported warning for the unsupported clause and finishes translating remaining annotations.

## Change

- Added shared helpers `do_both`, `do_all`, and `with_opt_ctx` in `plugins/e-acsl/src/analyses/typing.ml` to catch unsupported and typing errors, finish typing sibling children without a context when context inference fails, and re-raise the first exception.
- Applied these helpers across the remaining composite cases in `type_term`, `type_bound_variables`, and `type_predicate`, rebased onto commit 0e0cd12f's RTE-guard split and d7907a77's `ctx_relation` tuple.
- Added regression test `plugins/e-acsl/tests/constructs/typing_unsupported_sibling.c` (plus 2 oracles) covering an unsupported quantifier bound, a binary operation with reads functions, `stpncpy`, and `strlcat`. No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), rebased and verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **New test on unpatched master (438c6df4):** `plugins/e-acsl/tests/constructs/typing_unsupported_sibling.c` fails with exit 4; passes cleanly with the patch.
- **ptests on master (438c6df4):** full `./dev/test.sh -p plugins/e-acsl` passes with zero diffs on existing oracles.
- **Standalone reproducer (4 cases):** flips from 4 of 4 aborting with exit 4 (including on top of !37) to 4 of 4 exiting 0 with clean warnings.
- **Not run:** `./dev/check-files.sh -p HEAD~1` on the rebased commit (passed on 189053d4a2; lint tools absent from the rebase container), 32-bit targets, and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
