# [Eva] Soundness bugs and crash in logic evaluation, behavior statuses, \freeable, \max/\min, and under-approximation

<!-- Everything below this line is the issue description. -->

### Summary

Seven defects across Eva's ACSL evaluation and specification-transfer pipeline (`plugins/eva/src/legacy/logic_inout.ml`, `plugins/eva/src/engine/transfer_logic.ml`, `plugins/eva/src/legacy/eval_terms.ml`, `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, and `plugins/eva/src/legacy/eval_op.ml`) produce false valid statuses, false invalid statuses, unreachable-code pruning, or an internal assertion failure:

1. Under `-from-verify-assigns`, `check_from` looks up From dependencies at the under-approximated assigns zone; for an imprecise lvalue whose under-approximation is empty, a false `\from \nothing` clause is validated.
2. Under `-eva-use-spec`, `emit_postcond_status` treats `PostUseSpec` like `PostBody` and emits `ensures` statuses with no hypotheses, so a false postcondition is consolidated as completely validated without analyzing the function body.
3. On the per-behavior specification route (`~per_behavior:true`), `refine_active` treats a behavior whose `assumes` evaluates to unknown as active, causing a never-active behavior to receive a false invalid precondition or postcondition status.
4. For statement-level `for`-behavior assertions and loop invariants, `interp_annot` disables reduction when the behavior's `assumes` is unknown yet still emits the raw status, reporting a vacuously true assertion as invalid.
5. `\freeable` checks only the monotonic `Dynamic_Alloc_Bases` table without consulting whether the block is still live in the memory state, so `!\freeable(\old(p))` after `free(p)` is marked invalid and turns the caller's continuation into dead code.
6. `\max` and `\min` over an exact integer range with a real arithmetic body evaluate the empty sub-range outside the bounds and abort Eva with an `Assertion failed` crash in `Ival.project_float` (`src/kernel/services/abstract_interp/ival.ml`, line 140).
7. `Eval_op.find_offsm_under` (`Tr_offset.Interval` branch) adds bindings to the under-approximation without checking binding end offsets or stride-to-size alignment, allowing `\subset` to prove a false inclusion valid.

### Steps to reproduce the issue

1. False valid `\from` on an imprecise lvalue — `from_under.c`:

```c
volatile int nondet;
int a, b, g;

/*@ assigns *p \from \nothing; */
void f(int *p) {
  *p = g;
}

int main(void) {
  g = nondet;
  int *p = nondet ? &a : &b;
  f(p);
  return 0;
}
```

```sh
frama-c -no-unicode -eva -from-verify-assigns from_under.c -then -report
```

2. False postcondition completely validated under `-eva-use-spec` — `usespec_valid.c`:

```c
int g;

/*@ assigns \nothing;
    ensures g == \old(g); */
void f(void) {
  g++;
}

int main(void) {
  g = 0;
  f();
  return g;
}
```

```sh
frama-c -no-unicode -eva -eva-use-spec f usespec_valid.c -then -report
```

3. Per-behavior route marks a never-active behavior precondition invalid — `pb_req.c`:

```c
volatile int nondet;

/*@ assigns \result \from a, b;
    behavior never:
      assumes a != b;
      requires a == 5;
      ensures \result == 1; */
int f(int a, int b);

int main(void) {
  int a = nondet % 2;
  int b = a;
  return f(a, b);
}
```

```sh
frama-c -no-unicode -eva pb_req.c -then -report
```

4. Statement-level `for`-behavior assertion marked invalid when `assumes` is unknown — `for_assert.c`:

```c
volatile int nondet;

/*@ behavior never:
      assumes a != b;
*/
int f(int a, int b) {
  int r = a - b;
  /*@ for never: assert a == 7; */
  return r;
}

int main(void) {
  int a = nondet % 2;
  int b = a;
  return f(a, b);
}
```

```sh
frama-c -no-unicode -eva for_assert.c -then -report
```

5. `\freeable` ignores `free` and prunes caller continuation — `freeable_after_free.c`:

```c
#include <stdlib.h>

/*@ ensures not_freeable: !\freeable(\old(p)); */
void release(int *p) {
  free(p);
}

int main(void) {
  int *q = malloc(sizeof(int));
  if (!q) return 0;
  release(q);
  return 1;
}
```

```sh
frama-c -no-unicode -eva freeable_after_free.c
```

6. Crash on `\max` over an exact integer range with a real arithmetic body — `ext_max_real_crash.c`:

```c
int main(void) {
  /*@ check n1: \max(0, 19, \lambda integer i; (real)i / 2.0) == 9.5; */
  return 0;
}
```

```sh
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 ext_max_real_crash.c
```

7. False valid `\subset` via `find_offsm_under` on a partially overwritten array — `under_partial.c`:

```c
int ia[16] = {7, 7};

int main(void) {
  ((unsigned char *)ia)[6] = 1;
  /*@ check p1: \subset(ia[0], ia[1 .. 9]); */
  /*@ check p0: \subset(ia[0], ia[0 .. 9]); */
  return 0;
}
```

```sh
frama-c -no-unicode -eva under_partial.c -then -report
```

### Expected behaviour

1. `from_under.c`: `*p` always depends on `g` (From itself computes `a FROM g; p (and SELF)` and `b FROM g; p (and SELF)`). The `\from \nothing` clause is false and must receive status unknown or invalid, never valid.
2. `usespec_valid.c`: `f` increments `g`, so `ensures g == \old(g)` is false (analyzing without `-eva-use-spec f` reports it invalid). When the body is skipped under `-eva-use-spec`, the postcondition must not be emitted as completely validated with empty hypotheses; it should either omit status emission (as for leaf functions) or emit with the unverified `assigns` / `\from` properties as hypotheses.
3. `pb_req.c`: `b` is always equal to `a`, so behavior `never` (`assumes a != b`) is never active and its precondition holds vacuously. Because `a != b` evaluates to unknown in Cvalue, the precondition must be reported unknown, never invalid.
4. `for_assert.c`: behavior `never` is never active, so the assertion holds vacuously. Because `a != b` is unknown, the assertion must receive status unknown, never invalid (matching the equivalent `assert a != b ==> a == 7;`).
5. `freeable_after_free.c`: after `free(p)`, the block is deallocated and no longer freeable, so postcondition `not_freeable` holds and `main` reaches `return 1` (exiting with status 1 under native `gcc`). Eva must not mark `not_freeable` invalid or drop `return 1` as unreachable.
6. `ext_max_real_crash.c`: the maximum of `i / 2.0` over integers 0 to 19 is 9.5. Eva must not crash; check `n1` should evaluate to valid or unknown.
7. `under_partial.c`: on little-endian targets, modifying byte 6 changes `ia[1]` to 0x00010007 (65543), while `ia[2..9]` are 0. Thus 7 is not in `ia[1 .. 9]`, so check `p1` is false and must not be proved valid (with `-eva-ilevel 16`, Eva rightly reports `p1` invalid and `p0` valid).

### Actual behaviour

All seven reproducers fail on `master` (`438c6df4c2`, Frama-C 35.0~~dev).

1. `from_under.c` (exit code 0; `Froms` is reported completely validated despite `a FROM g; p`):

```text
[kernel] Parsing from_under.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
  a IN {0}
  b IN {0}
  g IN {0}
[from] Computing for function f
[from] Done for function f
[eva:alarm] from_under.c:4: Warning: function f: assigns got status unknown.
[from] Computing for function main
[from] Done for function main
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function f:
  a IN [--..--]
  b IN [--..--]
[eva:final-states] Values at end of function main:
  a IN [--..--]
  b IN [--..--]
  g IN [--..--]
  p IN {{ &a ; &b }}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  2 functions analyzed (out of 2): 100% coverage.
  In these functions, 12 statements reached (out of 12): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
[from] ====== DISPLAYING CALLWISE DEPENDENCIES ======
[from] call to f at from_under.c:12 (by main):
  a FROM g; p (and SELF)
  b FROM g; p (and SELF)
[from] entry point:
  a FROM nondet (and SELF)
  b FROM nondet (and SELF)
  g FROM nondet
  \result FROM \nothing
[from] ====== END OF CALLWISE DEPENDENCIES ======
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[    -    ] Assigns ("from_under.c", line 4)
            tried with Eva.
[  Valid  ] Froms ("from_under.c", line 4)
            by Eva.
[    -    ] Default behavior
            tried with Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Completely validated
     2 To be validated
     3 Total
--------------------------------------------------------------------------------
```

2. `usespec_valid.c` (exit code 0; false postcondition is consolidated as completely validated):

```text
[kernel] Parsing usespec_valid.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g IN {0}
[eva] using specification for function f
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  g IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 2): 50% coverage.
  In this function, 3 statements reached (out of 3): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("usespec_valid.c", line 4)
            by Eva.
[    -    ] Default behavior
            tried with Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Completely validated
     1 To be validated
     2 Total
--------------------------------------------------------------------------------
```

3. `pb_req.c` (exit code 0; never-active behavior precondition gets status invalid without any inactive-behavior qualification):

```text
[kernel] Parsing pb_req.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva] using specification for function f
[eva:alarm] pb_req.c:13: Warning: 
  function f, behavior never: precondition got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  a IN {-1; 0; 1}
  b IN {-1; 0; 1}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 4 statements reached (out of 4): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     0 invalid      0 total
    Preconditions     0 valid     0 unknown     1 invalid      1 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Alarm  ] Pre-condition for 'never' ("pb_req.c", line 6)
            By Call Preconditions, with pending:
             - Unreachable call 'f' ("pb_req.c", line 13)
[ Extern  ] Post-condition for 'never' ("pb_req.c", line 7)
            Unverifiable but considered Valid.
[ Extern  ] Assigns nothing
            Unverifiable but considered Valid.
[ Extern  ] Assigns for 'never' nothing
            Unverifiable but considered Valid.
[ Extern  ] Froms ("pb_req.c", line 3)
            Unverifiable but considered Valid.
[ Extern  ] Froms for 'never' ("pb_req.c", line 3)
            Unverifiable but considered Valid.
[  Valid  ] Default behavior
            by Frama-C kernel.
[  Valid  ] Behavior 'never'
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Alarm  ] Instance of 'Pre-condition for 'never' ("pb_req.c", line 6)' at call 'f' ("pb_req.c", line 13)

            By Eva, with pending:
             - Unreachable call 'f' ("pb_req.c", line 13)

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     2 Completely validated
     5 Considered valid
     2 Alarms emitted
     9 Total
--------------------------------------------------------------------------------
```

4. `for_assert.c` (exit code 0; `for never` assertion gets status invalid):

```text
[kernel] Parsing for_assert.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nondet IN [--..--]
[eva:alarm] for_assert.c:8: Warning: assertion got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function f:
  r IN {-2; -1; 0; 1; 2}
[eva:final-states] Values at end of function main:
  a IN {-1; 0; 1}
  b IN {-1; 0; 1}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  2 functions analyzed (out of 2): 100% coverage.
  In these functions, 7 statements reached (out of 7): 100% coverage.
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
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Alarm  ] Assertion for 'never' ("for_assert.c", line 8)
            By Eva, with pending:
             - Unreachable program point ("for_assert.c", line 8)
[  Valid  ] Behavior 'never'
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     1 Completely validated
     1 Alarm emitted
     2 Total
--------------------------------------------------------------------------------
```

5. `freeable_after_free.c` (exit code 0; `not_freeable` gets status invalid and `return 1` becomes unreachable with `__retres IN {0}`):

```text
[kernel] Parsing freeable_after_free.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:malloc:new] freeable_after_free.c:9: allocating variable __malloc_main_l9
[eva:alarm] freeable_after_free.c:3: Warning: 
  function release: postcondition 'not_freeable' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function release:
  p IN ESCAPINGADDR
  q IN ESCAPINGADDR
[eva:final-states] Values at end of function main:
  __fc_heap_status IN [--..--]
  errno IN [--..--]
  q IN {0}
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  2 functions analyzed (out of 2): 100% coverage.
  In these functions, 9 statements reached (out of 10): 90% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     0 invalid      0 total
    Preconditions     1 valid     0 unknown     0 invalid      1 total
  100% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

6. `ext_max_real_crash.c` (exit code 125; internal assertion failure in `Ival.project_float`):

```text
[kernel] Parsing ext_max_real_crash.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[kernel] Unexpected error (File "src/kernel/services/abstract_interp/ival.ml", line 140, characters 24-30: Assertion failed).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace for ext_max_real_crash.c</summary>

```text
[kernel] Parsing ext_max_real_crash.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Frama_c_kernel_base__Ival.project_float in file "src/kernel/services/abstract_interp/ival.ml", line 140, characters 24-36
  Called from Frama_c_kernel_base__Ival.backward_comp_float_left_true in file "src/kernel/services/abstract_interp/ival.ml", line 685, characters 11-27
  Called from Frama_c_kernel_base__Cvalue.V.backward_comp_float_left_true in file "src/kernel/services/abstract_interp/cvalue.ml", line 347, characters 18-69
  Called from Eva__Eval_terms.eval_quantifier_extremum in file "plugins/eva/src/legacy/eval_terms.ml", line 1667, characters 37-70
  Called from Eva__Eval_terms.eval_binop in file "plugins/eva/src/legacy/eval_terms.ml", line 1386, characters 13-41
  Called from Eva__Eval_terms.eval_predicate.do_eval_exn in file "plugins/eva/src/legacy/eval_terms.ml", line 2604, characters 14-52
  Called from Eva__Eval_terms.eval_predicate.do_eval in file "plugins/eva/src/legacy/eval_terms.ml", line 2445, characters 8-25
  Called from Eva__Cvalue_domain.State.evaluate_predicate in file "plugins/eva/src/domains/cvalue/cvalue_domain.ml", line 239, characters 10-49
  Called from Eva__Transfer_logic.Make.interp_annot.aux_interp.eval in file "plugins/eva/src/engine/transfer_logic.ml", line 585, characters 20-57
  Called from Stdlib__List.concat_map in file "list.ml", line 298, characters 32-37
  Called from Stdlib__List.fold_left in file "list.ml", line 125, characters 24-34
  Called from Eva__Iterator.Make_Dataflow.transfer_statement.(fun) in file "plugins/eva/src/engine/iterator.ml", line 310, characters 17-61
  Called from Eva__Partition.MakeFlow.transfer.(fun) in file "plugins/eva/src/partitioning/partition.ml", line 795, characters 47-52
  Called from Stdlib__List.concat_map in file "list.ml", line 298, characters 32-37
  Called from Eva__Iterator.Make_Dataflow.update_vertex in file "plugins/eva/src/engine/iterator.ml", line 407, characters 8-60
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Iterator.Make_Dataflow.iterate_element in file "plugins/eva/src/engine/iterator.ml", line 484, characters 13-31
  Called from Stdlib__List.iter in file "list.ml", line 114, characters 12-15
  Called from Eva__Iterator.Make_Dataflow.iterate_list in file "plugins/eva/src/engine/iterator.ml" (inlined), line 481, characters 4-31
  Called from Eva__Iterator.Make_Dataflow.compute in file "plugins/eva/src/engine/iterator.ml", line 538, characters 6-32
  Called from Eva__Iterator.Make.compute.compute in file "plugins/eva/src/engine/iterator.ml", line 633, characters 20-39
  Called from Eva__Signal.protect in file "plugins/eva/src/engine/signal.ml", line 66, characters 6-10
  Called from Eva__Compute_functions.Make.compute_using_spec_or_body in file "plugins/eva/src/engine/compute_functions.ml", line 119, characters 38-56
  Called from Eva__Compute_functions.Make.compute_and_cache_call in file "plugins/eva/src/engine/compute_functions.ml", line 49, characters 24-47
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Compute_functions.Make.compute_main_call.(fun) in file "plugins/eva/src/engine/compute_functions.ml", line 237, characters 25-58
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Analysis.compute_from.(fun) in file "plugins/eva/src/engine/analysis.ml", lines 263-264, characters 8-46
  Re-raised at Eva__Analysis.compute_from.(fun) in file "plugins/eva/src/engine/analysis.ml", line 273, characters 13-56
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1033, characters 9-13
  Re-raised at Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1041, characters 9-18
  Called from Stdlib__Queue.iter.iter in file "queue.ml", line 130, characters 6-15
  Called from Frama_c_kernel_base__Boot.play_analysis in file "src/kernel/internals/runtime/boot.ml", line 24, characters 4-17
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel_one_shot in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 946, characters 2-9
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 979, characters 18-64
  Called from Frama_c_kernel_base__Cmdline.catch_toplevel_run in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 189, characters 4-8
[kernel] Unexpected error (File "src/kernel/services/abstract_interp/ival.ml", line 140, characters 24-30: Assertion failed).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

</details>

7. `under_partial.c` (exit code 0; false check `p1` is completely validated):

```text
[kernel] Parsing under_partial.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  ia[0..1] IN {7}
    [2..15] IN {0}
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  ia{[0]; [1][bits 0 to 15]#} IN {7} repeated %32, bits 0 to 47 
    [1][bits 16 to 23] IN {1}
    [1][bits 24 to 31]# IN {7}%32, bits 24 to 31 
    [2..15] IN {0}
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
    Assertions        2 valid     0 unknown     0 invalid      2 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  100% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'main'
--------------------------------------------------------------------------------

[  Valid  ] Check 'p1' ("under_partial.c", line 5)
            by Eva.
[  Valid  ] Check 'p0' ("under_partial.c", line 6)
            by Eva.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     2 Completely validated
     2 Total
--------------------------------------------------------------------------------
```

### Contextual information

- Frama-C installation mode: from source (`master`, opam Docker image)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Eva (and From for case 1)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** On `master` (`438c6df4c2`):

1. **Under-approximated assigns zone in `check_from`** (`plugins/eva/src/legacy/logic_inout.ml`, lines 148 to 196 and 246 to 276): `eval_assigns_from` returns only the under-approximation from `Eval_terms.eval_tlval_as_zone_under_over`, which is right for checking `assigns` inclusion against `outputs` (line 250) and for evaluating the stated `\from` dependencies (lines 178 to 180). However, `check_fct_assigns` passes that same under-approximated `assigns_zone` to `check_from` (line 275), where `Assigns.Memory.find_precise found_assigns.memory assigns_zone` (line 170) queries the computed dependencies. When `*p` is imprecise, `assigns_zone` is empty, `found_deps` is bottom, and the inclusion check succeeds vacuously.
2. **Postcondition status under `-eva-use-spec` emitted with empty hypotheses** (`plugins/eva/src/engine/transfer_logic.ml`, lines 54 to 81 and 126 to 137): `emit_postcond_status` returns true for `PostUseSpec`, and `emit_contract_status` calls `emit_status`, which emits `Property_status.True` with `~hyps:[]` (line 81). Because the post-state was constructed solely from the unverified specification `assigns` clauses without analyzing the body, emitting a hypothesis-free valid status causes the kernel to consolidate a false postcondition as completely validated.
3. **Per-behavior route treats unknown `assumes` as active** (`plugins/eva/src/engine/transfer_logic.ml`, lines 398 to 402, 478 to 490, and 529 to 532; `plugins/eva/src/engine/transfer_specification.ml`, lines 418 to 426 and 506 to 513): on the per-behavior route (`~per_behavior:true`), `refine_active` maps `Alarmset.Unknown` to `Some true` (`active = true`), unlike the merged route (`~per_behavior:false`) where `active` is false. Eva then reduces by `assumes` (which cannot enforce relational predicates like `a != b` in Cvalue), evaluates `requires` or `ensures` on states where the behavior is actually inactive, and emits a raw invalid status without any inactive-behavior warning. Because `active` is true on this path, weakening statuses only when `not active` in `emit_contract_status` does not cover it.
4. **Raw status emitted for `for`-behavior code annotations on unknown `assumes`** (`plugins/eva/src/engine/transfer_logic.ml`, lines 161 to 174 and 553 to 590): `interp_annot` computes `in_behavior`, disables reduction when `in_behavior = `Unknown` (line 571), yet unconditionally emits the raw `res` through `emit_code_annot_status` (line 587). A `for b:` assertion or loop invariant evaluated over states where `b` is inactive therefore receives `False_if_reachable` instead of `Dont_know`.
5. **`\freeable` ignores `free`** (`plugins/eva/src/legacy/eval_terms.ml`, lines 2719 to 2721; `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, lines 52 to 61 and 584 to 599): `Pfreeable (BuiltinLabel Here, t)` calls `Builtins_malloc.freeable r.eover` without passing the memory state. `freeable` checks only whether each base belongs to the monotonic `Dynamic_Alloc_Bases` map at offset 0. Because `free` never removes bases from `Dynamic_Alloc_Bases`, a freed pointer still evaluates `\freeable` to true, turning `!\freeable(\old(p))` invalid and making the caller's continuation unreachable.
6. **Empty sub-range crash in `eval_quantifier_extremum`** (`plugins/eva/src/legacy/eval_terms.ml`, lines 1650 to 1669; `src/kernel/services/abstract_interp/ival.ml`, lines 134 to 140 and 684 to 690): when the lower bound `min` equals `b` or the upper bound `max` equals `e`, `Ival.inject_range min (Some (Z.pred b))` or `Ival.inject_range (Some (Z.succ e)) max` is empty (`Ival.bottom`). `eval_quantifier_extremum` still evaluates the body on bottom and invokes `backward_left below.eover r.eover` (line 1667). For real arithmetic bodies such as `(real)i / 2.0`, the result is not a float `Ival`, and `Ival.backward_comp_float_left_true` aborts on the assertion in `Ival.project_float` (`ival.ml`, line 140).
7. **Missing end-offset and stride-alignment checks in `find_offsm_under`** (`plugins/eva/src/legacy/eval_op.ml`, lines 213 to 232; called from `plugins/eva/src/legacy/eval_terms.ml`, line 1101): in the `Tr_offset.Interval (min, max, modu)` branch, `process (start, _stop) (v, v_size, v_offset) acc` ignores `_stop` and checks only `Rel.is_zero v_offset`, `Z.equal v_size size`, and `Z.is_zero (Z.erem (Z.sub start min) modu)`. Because `fold_between ~entire:true` visits bindings starting before `min`, a binding truncated by a later partial write (as in `under_partial.c`) or read at a stride not divisible by `v_size` (for example a 6-byte struct stride reading 4-byte `int` elements) enters `eunder` even though no read in `[min .. max]` produces that value, making `\subset` return a false valid status.

**Fix.** Each defect has a localized fix:

1. Evaluate the assigned lvalue's over-approximated zone (from the second component of `eval_tlval_as_zone_under_over`) and pass that over-approximation to `check_from` for `Assigns.Memory.find_precise`, keeping the under-approximation for the `assigns` inclusion check and stated `\from` dependencies.
2. Either return false for `PostUseSpec` in `emit_postcond_status` (matching `PostLeaf`) or pass the function's `assigns` and `\from` properties as hypotheses to `Property_status.emit`.
3. In `Transfer_logic`, distinguish state reduction from property emission on the per-behavior route: when the behavior's `assumes` status is unknown, do not emit `Alarmset.False` as invalid (weaken to `Alarmset.Unknown`) regardless of `per_behavior`.
4. In `interp_annot`, when `in_behavior = `Unknown` and `res = Alarmset.False`, weaken the emitted status passed to `emit_code_annot_status` to `Alarmset.Unknown`.
5. Pass the memory state at the `Pfreeable` label into `Builtins_malloc.freeable` and check that each base is still allocated (present and live, not deallocated/escaping) in that state before returning true.
6. In `eval_quantifier_extremum`, skip evaluating and reducing `below` when the lower sub-range is empty (and symmetrically `above` when the upper sub-range is empty).
7. In `Eval_op.find_offsm_under`'s `Tr_offset.Interval` branch, verify that at least one aligned read offset `o` in `[min .. max]` with `o = min (mod modu)` satisfies `o >= start`, `o + size - 1 <= stop`, and `(o - start) mod v_size = 0` before calling `add_if_singleton v acc`.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
