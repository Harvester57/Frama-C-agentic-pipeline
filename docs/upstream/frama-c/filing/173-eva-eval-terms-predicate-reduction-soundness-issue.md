# [Eva] Soundness bugs in memory predicates, sets, and predicate reduction in Eval_terms

<!-- Everything below this line is the issue description. -->

### Summary

Seven soundness defects in Eva's ACSL predicate and set evaluator (`plugins/eva/src/legacy/eval_terms.ml`) produce false invalid statuses, false valid statuses, or spurious dead code (`NON TERMINATING FUNCTION`):

1. Backward reduction by a negated existential (`!(\exists ...)`) reduces the body with polarity `true` instead of `false`, keeping the states that violate the assertion and dropping the states that satisfy it.
2. Backward reduction by `!\aligned(p, n)` ignores the negative polarity and narrows `p` to aligned addresses only.
3. `\subset` treats the `empty` flag of set results (which means "may be empty") as "definitely empty" on the right operand and ignores it on the left operand, reporting valid inclusions as invalid.
4. Backward reduction by `!\initialized(&s)` on a partially initialized struct requires every offsetmap binding to be uninitialized and reduces the state to bottom as soon as one field is initialized.
5. `\valid` on a pointer to a `const`-qualified type returns `False` before checking whether the location set is empty, reporting `\valid(p + (1 .. 0))` as invalid.
6. `\valid{L}` (and `\valid_read{L}` / `\object_pointer{L}`) ignores label `L` and evaluates validity in the current state, proving `\valid{L}(&y)` valid even when `y` is not in scope at `L`.
7. Set comprehensions (`{ t | ...; P }`) retain the body's non-empty under-approximation `eunder` even when the comprehension condition may be false, causing `\separated` on a possibly empty comprehension to report invalid.

### Steps to reproduce the issue

1. Negated existential reduces positively — `nexists.c`:

```c
volatile int nondet;

int main(void) {
  int x = nondet ? 1 : 0;
  /*@ assert a: !(\exists integer i; x == 1); */
  /*@ check c: x == 0; */
  return x;
}
```

```sh
frama-c -no-unicode -eva nexists.c -then -report
```

2. Negated `\aligned` ignores polarity — `aligned.c`:

```c
volatile int nondet;
int t[2];

int main(void) {
  char *p = nondet ? (char *)t : (char *)t + 1;
  /*@ assert a: !\aligned(p, 4); */
  /*@ check c: p == (char *)t + 1; */
  return (int)(p - (char *)t);
}
```

```sh
frama-c -no-unicode -eva aligned.c -then -report
```

3. `\subset` misinterprets the may-be-empty flag — `subset.c`:

```c
volatile int nondet;

int main(void) {
  int n = nondet ? -1 : 5;
  int m = nondet ? 5 : -1;
  int x = 0;
  /*@ check c1: \subset(x, (0 .. n)); */
  /*@ check c2: \subset((0 .. m), (10 .. 20)); */
  return n + m + x;
}
```

```sh
frama-c -no-unicode -eva subset.c -then -report
```

4. `!\initialized` on a partially initialized struct reduces to bottom — `not_init.c`:

```c
volatile int nondet;
struct S {
  int a;
  int b;
};

int main(void) {
  struct S s;
  int reached = 0;
  s.a = 1;
  if (nondet) s.b = 2;
  /*@ assert a: !\initialized(&s); */
  reached = 1;
  return reached + s.a;
}
```

```sh
frama-c -no-unicode -eva not_init.c -then -report
```

5. `\valid` on `const` pointer with empty range — `valid_const.c`:

```c
int main(void) {
  int x = 0;
  const int *p = &x;
  /*@ check c1: \valid(p + (1 .. 0)); */
  return *p;
}
```

```sh
frama-c -no-unicode -eva valid_const.c -then -report
```

6. `\valid{L}` ignores label `L` — `valid_label.c`:

```c
int main(void) {
  int r = 0;
  int n = 0;
L:
  r = 1;
  if (n++ < 0) goto L;
  {
    int y = 2;
    /*@ check c: \valid{L}(&y); */
    r = y;
  }
  return r;
}
```

```sh
frama-c -no-unicode -eva valid_label.c -then -report
```

7. Set comprehension keeps non-empty under-approximation — `comprehension.c`:

```c
volatile int nondet;
int x;

int main(void) {
  int c = nondet;
  /*@ check c: \separated({ &x | integer i; c != 0 }, &x); */
  return c;
}
```

```sh
frama-c -no-unicode -eva comprehension.c -then -report
```

### Expected behaviour

1. `nexists.c`: assertion `a` holds when `x` is 0, so after reducing by `a`, `x` must be 0 and check `c` must be valid (or unknown, never invalid).
2. `aligned.c`: assertion `a` holds when `p` is `(char *)t + 1`, so check `c` must be unknown or valid, never invalid.
3. `subset.c`: `c1` holds whenever `n` is 5 and `c2` holds whenever `m` is -1 (empty range), so both checks must be unknown, never invalid.
4. `not_init.c`: when `nondet` is 0, `s.b` is uninitialized so `!\initialized(&s)` holds and `reached = 1` is reachable; `main` must not be reported as non-terminating.
5. `valid_const.c`: `p + (1 .. 0)` is the empty set of locations, so `\valid(p + (1 .. 0))` is vacuously true; check `c1` must be valid (never invalid).
6. `valid_label.c`: `y` is not in scope at label `L`, so `\valid{L}(&y)` is false; check `c` must be invalid or unknown, never valid.
7. `comprehension.c`: when `c` is 0, the comprehension is empty and separated from `&x`, so check `c` must be unknown, never invalid.

### Actual behaviour

All seven reproducers fail identically on `master` (`438c6df4`) and 34.0~beta.

1. `nexists.c` (`x` is reduced to 1 and check `c` gets status invalid):

```text
[kernel] Parsing nexists.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva:alarm] nexists.c:5: Warning: assertion 'a' got status unknown.
[eva:alarm] nexists.c:6: Warning: check 'c' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  x IN {1}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 9 statements reached (out of 9): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     1 unknown     1 invalid      2 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[    -    ] Assertion 'a' ("nexists.c", line 5)
            tried with Eva.
[  Alarm  ] Check 'c' ("nexists.c", line 6)
            By Eva, with pending:
             - Unreachable program point ("nexists.c", line 6)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 To be validated
     1 Alarm emitted
     2 Total
--------------------------------------------------------------------------------
```

2. `aligned.c` (`p` is reduced to `(char *)&t` and check `c` gets status invalid):

```text
[kernel] Parsing aligned.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
  t[0..1] IN {0}
[eva:alarm] aligned.c:6: Warning: assertion 'a' got status unknown.
[eva:alarm] aligned.c:7: Warning: check 'c' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  p IN {{ (char *)&t }}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 10 statements reached (out of 10): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     1 unknown     1 invalid      2 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[    -    ] Assertion 'a' ("aligned.c", line 6)
            tried with Eva.
[  Alarm  ] Check 'c' ("aligned.c", line 7)
            By Eva, with pending:
             - Unreachable program point ("aligned.c", line 7)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 To be validated
     1 Alarm emitted
     2 Total
--------------------------------------------------------------------------------
```

3. `subset.c` (both `c1` and `c2` get status invalid):

```text
[kernel] Parsing subset.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva:alarm] subset.c:7: Warning: check 'c1' got status invalid.
[eva:alarm] subset.c:8: Warning: check 'c2' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  n IN {-1; 5}
  m IN {-1; 5}
  x IN {0}
  __retres IN {-2; 4; 10}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 17 statements reached (out of 17): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     2 invalid      2 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Alarm  ] Check 'c1' ("subset.c", line 7)
            By Eva, with pending:
             - Unreachable program point ("subset.c", line 7)
[  Alarm  ] Check 'c2' ("subset.c", line 8)
            By Eva, with pending:
             - Unreachable program point ("subset.c", line 8)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     2 Alarms emitted
     2 Total
--------------------------------------------------------------------------------
```

4. `not_init.c` (`main` becomes `NON TERMINATING FUNCTION` after assertion `a`):

```text
[kernel] Parsing not_init.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva:alarm] not_init.c:12: Warning: assertion 'a' got status unknown.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  NON TERMINATING FUNCTION
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 5 statements reached (out of 8): 62% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     1 unknown     0 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[    -    ] Assertion 'a' ("not_init.c", line 12)
            tried with Eva.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 To be validated
     1 Total
--------------------------------------------------------------------------------
```

5. `valid_const.c` (`c1` gets status invalid on the empty range):

```text
[kernel] Parsing valid_const.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:alarm] valid_const.c:4: Warning: check 'c1' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  x IN {0}
  p IN {{ &x }}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 5 statements reached (out of 5): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Alarm  ] Check 'c1' ("valid_const.c", line 4)
            By Eva, with pending:
             - Unreachable program point ("valid_const.c", line 4)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Alarm emitted
     1 Total
--------------------------------------------------------------------------------
```

6. `valid_label.c` (`c` is proved valid even though `y` is not in scope at `L`):

```text
[kernel] Parsing valid_label.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  r IN {2}
  n IN {1}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 13 statements reached (out of 14): 93% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        1 valid     0 unknown     0 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  100% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Valid  ] Check 'c' ("valid_label.c", line 9)
            by Eva.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Completely validated
     1 Total
--------------------------------------------------------------------------------
```

7. `comprehension.c` (`c` gets status invalid even though the comprehension is empty when `c == 0`):

```text
[kernel] Parsing comprehension.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
  x IN {0}
[eva:alarm] comprehension.c:6: Warning: check 'c' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  c IN [--..--]
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 3 statements reached (out of 3): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Alarm  ] Check 'c' ("comprehension.c", line 6)
            By Eva, with pending:
             - Unreachable program point ("comprehension.c", line 6)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Alarm emitted
     1 Total
--------------------------------------------------------------------------------
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** All seven defects are in `plugins/eva/src/legacy/eval_terms.ml` on `438c6df4`:

1. **Negated existential** (lines 2388 to 2397): the pattern `true, Pforall (varl, p) | false, Pexists (varl, p)` calls `reduce_by_predicate ~alarm_mode env true p` with hardcoded `true` instead of `positive`.
2. **Negated `\aligned`** (lines 2331 to 2347): the pattern `_, Paligned (t, n)` ignores `positive` and always applies `Cvalue_forward.assume_aligned align`.
3. **`\subset` and may-be-empty sets** (lines 1173 and 2775 to 2791): `eval_result.empty` means "the set may be empty", not "the set is empty". `eval_known_papp` for `"\subset"` treats `r.empty` as meaning `r` is definitely empty (lines 2778 to 2781) and, when `r.empty` is false, returns `False` on `not (V.intersects l.eover r.eover)` (lines 2785 to 2787) even when `l.empty` is true.
4. **Negated `\initialized` on aggregates** (lines 2349 to 2379, plus `plugins/eva/src/legacy/eval_op.ml`, lines 70 to 117): checking `Addresses.Bits.cardinal_zero_or_one rlocb.eover` does not exclude multi-field aggregates at a single address. `Eval_op.reduce_by_initialized_defined` folds over every offsetmap binding in the struct and raises `Reduce_to_bottom` if any single field is definitely initialized, turning the existential condition "at least one byte is uninitialized" into the universal condition "all bytes are uninitialized".
5. **`\valid` on `const` pointers** (lines 2509 to 2512 and 2532 to 2535): the `kind = Write && Ast_types.C.has_qualifier "const" typ_pointed` check returns `False` before evaluating `tsets` and checking whether `Cvalue.V.is_bottom eover && empty`.
6. **`\valid{L}` label ignored** (lines 2320 to 2327 and 2498 to 2501): `Pvalid`, `Pvalid_read`, and `Pobject_pointer` ignore the label parameter in both evaluation and reduction (as noted by the existing TODO comment at line 2321).
7. **Set comprehension under-approximation** (lines 1350 to 1357 and 2663 to 2698): `Tcomprehension` returns `{ r with empty = true; ldeps }` without resetting `eunder` to `Cvalue.V.bottom`. `Pseparated` then concludes `False` at line 2684 whenever the stale under-approximations intersect.

**Fix.**

1. Pass `positive` instead of `true` to `reduce_by_predicate` at line 2394.
2. Match `true, Paligned (t, n)` (or return `env` unchanged when `not positive`) in `reduce_by_predicate_content`.
3. In `eval_known_papp` for `"\subset"`: return `True` when `V.is_included l.eover r.eunder` (this also covers `l.eover = bottom`), return `False` only when `not (V.is_included l.eunder r.eover)` (or when `not l.empty && not (V.intersects l.eover r.eover)`), and return `Unknown` otherwise (never concluding `False` from `r.empty` alone unless `V.is_bottom r.eover`).
4. For `not positive` on `Pinitialized` (and `Pdangling`), skip reduction whenever the location covers more than one scalar binding (or only reduce when `V_Offsetmap` has a single binding, or avoid raising `Reduce_to_bottom` unless every binding in the range is definitely initialized).
5. In `Pvalid` / `Pvalid_read` / `Pobject_pointer`, evaluate `tsets` and handle the empty-set case (`Cvalue.V.is_bottom eover && empty -> True`) before rejecting writes to `const`-qualified pointed types (and check `not empty` or `not (V.is_bottom eunder)` before returning `False` on `const` when the set may be empty).
6. For `Pvalid (lbl, tsets)` / `Pvalid_read (lbl, tsets)` / `Pobject_pointer (lbl, tsets)`, check whether bases are valid/in-scope in `env_state env lbl` (or return `Unknown` / skip reduction when `lbl` differs from `env.e_cur` and validity at `lbl` is not tracked).
7. In `Tcomprehension`, set `eunder = Cvalue.V.bottom` whenever `predicate` is not known to hold unconditionally.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
