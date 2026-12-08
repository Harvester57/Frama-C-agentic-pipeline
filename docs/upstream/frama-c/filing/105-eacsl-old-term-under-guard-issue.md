# [E-ACSL] `\old` and `\at` terms are evaluated eagerly at their label even when an enclosing guard makes them unneeded

<!-- Everything below this line is the issue description. -->

### Summary

E-ACSL pretranslates every `\old` and `\at` term eagerly at its target label, emitting blocking RTE assertions and evaluating the term before control reaches the annotation where it is used. When an enclosing lazy operator (`||`, `&&`, `==>`, `?:`) or a behavior `assumes` clause guards the term against a null pointer or zero divisor, E-ACSL still aborts the program with a false `E-ACSL RTE failed` error on valid calls.

According to the E-ACSL reference manual (section "Semantics"), `||`, `&&`, `==>`, and `?:` are lazy and their right-hand operands are evaluated only when required, and the tool must ensure that an undefined term is never evaluated. Frama-C's own libc specification for `recvfrom` in `share/libc/sys/socket.h` uses this pattern (`addrbuf != \null ==> ... \old(*addrbuf_len)`), so valid `recvfrom(..., NULL, NULL)` calls also abort when instrumented with `-L`.

### Steps to reproduce the issue

`repro.c`:

```c
#include <stddef.h>

struct s {
  int pad;
  int debug;
};

/*@ ensures keep: \old(p) == \null || p->debug == \old(p->debug); */
int guard_or(struct s *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ ensures p != \null ==> *p == \old(*p) + 1; */
int guard_implies(int *p)
{
  if (p == NULL)
    return -1;
  *p += 1;
  return 0;
}

/*@ ensures !(\old(p) != \null && *p == \old(*p)); */
int guard_and(int *p)
{
  if (p == NULL)
    return -1;
  *p += 1;
  return 0;
}

/*@ ensures \old(p) == \null ? \result == -1 : *p == \old(*p); */
int guard_cond(int *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ behavior ok:
      assumes p != \null;
      ensures *p == \old(*p);
*/
int guard_behavior(int *p)
{
  if (p == NULL)
    return -1;
  return 0;
}

/*@ ensures quot: \old(d) == 0 || \result == \old(100 / d); */
int guard_div(int d)
{
  if (d == 0)
    return 0;
  return 100 / d;
}

int guard_at(int *q)
{
  int r = 0;
L:
  if (q != NULL)
    r = *q;
  /*@ assert same: q == \null || r == \at(*q, L); */
  return r;
}

int main(int argc, char **argv)
{
  (void)argv;
  switch (argc) {
  case 1: return guard_or(NULL) == -1 ? 0 : 1;
  case 2: return guard_implies(NULL) == -1 ? 0 : 1;
  case 3: return guard_and(NULL) == -1 ? 0 : 1;
  case 4: return guard_cond(NULL) == -1 ? 0 : 1;
  case 5: return guard_behavior(NULL) == -1 ? 0 : 1;
  case 6: return guard_div(0) == 0 ? 0 : 1;
  default: return guard_at(NULL) == 0 ? 0 : 1;
  }
}
```

```sh
e-acsl-gcc -q -c -O prog repro.c
for args in "" "x" "x x" "x x x" "x x x x" "x x x x x" "x x x x x x"; do
  ./prog $args; echo "gcc exit: $?"
  ./prog.e-acsl $args; echo "e-acsl exit: $?"
done
```

### Expected behaviour

All seven contracts and assertions hold for these valid inputs: both the uninstrumented `prog` binary and the instrumented `prog.e-acsl` binary exit with 0 on every invocation.

### Actual behaviour

Every uninstrumented `prog` run exits with 0, whereas every `prog.e-acsl` run aborts with exit status 134 and an `E-ACSL RTE failed` error at the label before reaching the guard:

```text
repro.c: In function 'guard_or'
repro.c:8: Error: E-ACSL RTE failed:
	The failing predicate is:
	memory access:
		\valid_read(&p->debug).
	With values at failure point:
	- "memory access": \valid_read(&p->debug): 0
	- sizeof(int): 4
	- &p->debug: 0x4
e-acsl exit: 134
```

The remaining six invocations abort identically on `35.0~~dev` (`382121def1`) and `34.0~beta`:

- `guard_implies(NULL)` (`repro.c:16`): `E-ACSL RTE failed` on `\valid_read(p)`, exit 134
- `guard_and(NULL)` (`repro.c:25`): `E-ACSL RTE failed` on `\valid_read(p)`, exit 134
- `guard_cond(NULL)` (`repro.c:34`): `E-ACSL RTE failed` on `\valid_read(p)`, exit 134
- `guard_behavior(NULL)` (`repro.c:44`): `E-ACSL RTE failed` on `\valid_read(p)`, exit 134
- `guard_div(0)` (`repro.c:53`): `E-ACSL RTE failed` on `d ≢ 0`, exit 134
- `guard_at(NULL)` (`repro.c:67`): `E-ACSL RTE failed` on `\valid_read(q)`, exit 134

In the generated wrapper `__gen_e_acsl_guard_or`, `\valid_read(&p->debug)` and `p->debug` are emitted at function entry before the postcondition's `||` guard is reached:

```c
    /*@ assert E_ACSL: "memory access": \valid_read(&p->debug); */
    {
      ...
      __e_acsl_assert(__gen_e_acsl_valid_read,& __gen_e_acsl_assert_data_2);
      __e_acsl_assert_clean(& __gen_e_acsl_assert_data_2);
    }
    __gen_e_acsl_at = p->debug;
  }
  __retres = guard_or(p);
  {
    int __gen_e_acsl_or;
    ...
    if (__gen_e_acsl_at_5 == (struct s *)0) __gen_e_acsl_or = 1;
    else {
      ...
      __gen_e_acsl_or = __gen_e_acsl_at_2->debug == __gen_e_acsl_at;
    }
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1e508b3c80c6a126d18a0e9cb7f21af`; also 34.0~beta (Selenium)
- Plug-in used: E-ACSL (`e-acsl-gcc`, default options)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** On `master` `382121def1`:
- `Labels.preprocess` (`plugins/e-acsl/src/analyses/labels.ml:204-317, 554`) assigns each non-local `\at` or `\old` term or predicate to a target statement (such as the first statement of the function for `Pre` and `Old` in postconditions, or the labeled statement for a C label).
- During injection, `Injector.inject_in_stmt` (`plugins/e-acsl/src/code_generator/injector.ml:480`) calls `Translate_ats.for_stmt` (`plugins/e-acsl/src/code_generator/translate_ats.ml:446-500`) before the statement and before `Translate_annots.pre_funspec` (which evaluates `assumes` clauses).
- `pretranslate_to_exp` (`translate_ats.ml:244-272`) translates the inner term or predicate in place (`~inplace:true`), emitting blocking `RTE` checks via `Translate_predicates.rte_guards_to_exp_old` (`translate_predicates.ml:418-451`) or `Interlang_trans.compile_rte_guard` (`interlang_trans.ml:396-422`), and immediately executes the evaluation and stores it into `__gen_e_acsl_at`.
- At the use site, `Translate_ats.to_exp` (`translate_ats.ml:502-528`) merely reads the precomputed variable. Enclosing lazy operators (`||`, `&&`, `==>`, `?:`, and behavior `assumes` guards in `Contract.check_post_conds`) therefore skip only the read of `__gen_e_acsl_at`, not its precomputation or RTE checks.

**Possible design options.** A guard cannot in general be hoisted to the label because it may depend on post-state values (for example `\result == -1`) or C control flow. Deferring RTE checks at the label raises several design choices that affect both code generation and the E-ACSL test suite:
1. Evaluate RTE checks non-blockingly at the label into a validity flag and short-circuit subsequent RTE checks and term evaluation inside `pretranslate_to_exp` (and `pretranslate_to_exp_with_lscope`) when the flag becomes 0, then trigger the RTE failure at `Translate_ats.to_exp` when the use site is reached.
2. Short-circuiting chained dereferences (such as `\old(**pp)` or `\old(p->next->debug)`) requires skipping subsequent RTE guards as well as the top-level assignment, across both the Interlang compiler and the legacy `old` translator.
3. For `mpz_t`/`mpq_t` results allocated at function scope, `__gmpz_init` must still run unconditionally so function-exit cleanup (`__gmpz_clear`) never sees an uninitialized value.
4. Preserving the original RTE message and label-time values without leaking `__e_acsl_assert_data_t` when the term is skipped, and deciding how `/*@ assert E_ACSL: ... */` annotations should be emitted for Eva (36 existing `gen_*.0.c` and `.0.res.oracle` pairs in `plugins/e-acsl/tests` currently contain both `__gen_e_acsl_at` and `E-ACSL RTE`), is a design choice for the maintainers.

**Workaround.** Repeat the guard inside `\old` or `\at` (for instance, `\old(p) == \null || p->debug == \old(p == \null ? 0 : p->debug)`), keeping the outer guard.

**Related issues.** Checked `pub/frama-c` for duplicates; no duplicate found (`#231` and `#2744` concern distinct `\old`/`\at` defects; `#2800` concerns `<==>` over labelled terms).

The analysis and reproducer were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and ran the reproducer and commands described above.
