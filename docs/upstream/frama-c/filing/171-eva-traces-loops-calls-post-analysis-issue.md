# [Eva] Traces domain loop unification divergence, recursive formal shadowing, empty-exit crash, Top/Base loop crashes, and post-analysis abort

<!-- Everything below this line is the issue description. -->

### Summary

The experimental Eva traces domain (`-eva-domains traces`, `plugins/eva/src/domains/traces_domain.ml`)
exhibits five defects across its loop, recursive-call, and post-analysis lifecycle:

1. `-eva-traces-unify-loop` diverges (unbounded state growth) on a recursive function containing a
   loop, while the same analysis terminates immediately without `-eva-traces-unify-loop`.
2. `D.start_call` emits `EnterScope` before assigning the callee's formal parameters (and ignores
   recursive depth-limit specification fallbacks), causing `-eva-traces-project` to generate
   self-shadowing uninitialized code (`int n; n --;`) that triggers an invalid `\initialized(&n)`
   alarm and makes the regenerated `main` non-terminating.
3. `Traces.copy_edges` raises an uncaught `Not_found` exception when `D.leave_loop` exits an
   `OpenLoop` whose current-iteration graph is empty.
4. `D.enter_loop`, `D.incr_loop_counter`, `D.leave_loop`, and `Traces.widen` omit `Top`, `Base`,
   and loop-statement guards, silently corrupting `D.top` or crashing with `Assert_failure`.
5. `D.post_analysis` calls `Self.failure` (aborting Frama-C as an internal error with exit status 4)
   instead of warning and skipping export when `-eva-traces-dot` or `-eva-traces-project` encounters
   a `Bottom` or `Top` final trace state.

### Steps to reproduce the issue

**1. `-eva-traces-unify-loop` recursion divergence (`unify.c`):**

```c
/*@ assigns \result \from n; */
int rec(int n) {
  int s = 0;
  for (int i = 0; i < n; i++) {
    if (i == 2) s += rec(n - 1);
    else s += i;
  }
  return s;
}
void main(void) { int r = rec(4); (void)r; }
```

```sh
timeout 10 frama-c -no-unicode -eva -eva-domains traces \
  -eva-unroll-recursive-calls 2 -eva-traces-unify-loop -eva-widening-delay 1 unify.c
```

Control (without `-eva-traces-unify-loop`):

```sh
timeout 10 frama-c -no-unicode -eva -eva-domains traces \
  -eva-unroll-recursive-calls 2 -eva-widening-delay 1 unify.c
```

**2. Recursive formal shadowing in `-eva-traces-project` (`rec_scope.c`):**

```c
int fact(int n) {
  if (n <= 1) return 1;
  return n * fact(n - 1);
}
int g_res;
void main(void) { g_res = fact(5); }
```

```sh
frama-c -no-unicode -eva -eva-domains traces -eva-unroll-recursive-calls 6 \
  -eva-traces-project rec_scope.c -then-on Eva.Traces_domain -eva -eva-domains cvalue
```

**3. `post_analysis` internal error on `Bottom` and `Top` (`bottom.c` and `top.c`):**

`bottom.c`:

```c
void main(void) { while (1) {} }
```

```sh
frama-c -no-unicode -debug 1 -eva -eva-domains traces -eva-traces-dot out_bot.dot bottom.c
```

`top.c`:

```c
void f(int x) { int y = x + 1; (void)y; }
void main(int x) { f(x); }
```

```sh
frama-c -no-unicode -debug 1 -eva -eva-domains-function traces:f -eva-traces-dot out_top.dot top.c
```

(The same internal error occurs with `-eva-traces-project` instead of `-eva-traces-dot`.)

**4. `copy_edges` `Not_found` on empty `OpenLoop` exit and `Top`/`Base`/statement guards in loop operations (`api.c` and `repro_loops.ml`):**

`api.c`:

```c
int main(void) {
  int v1 = 0, v2 = 0;
  while (v1 < 1) { v1++; }
  while (v2 < 1) { v2++; }
  return v1 + v2;
}
```

`repro_loops.ml`:

```ocaml
let run () =
  let kf, _ = Globals.entry_point () in
  let fd = Kernel_function.get_definition kf in
  let v1 = List.hd fd.Cil_types.slocals in
  let stmt1, stmt2 =
    match
      List.filter
        (fun s -> match s.Cil_types.skind with Cil_types.Loop _ -> true | _ -> false)
        fd.Cil_types.sallstmts
    with
    | s1 :: s2 :: _ -> (s1, s2)
    | _ -> failwith "need 2 loops"
  in
  let module D = Eva__Traces_domain.D in

  (* Empty OpenLoop exit: copy_edges raises Not_found *)
  Eva__Parameters.TracesUnrollLoop.set false;
  let l0 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] (D.empty ()) in
  (try
     let entered = D.enter_loop stmt1 l0 in
     ignore (D.leave_loop stmt1 entered);
     Format.printf "[empty-exit] OK@."
   with exn ->
     Format.printf "[empty-exit] CRASH %s@.%s@."
       (Printexc.to_string exn) (Printexc.get_backtrace ()));

  (* Loop operations on Top, Base, and mismatched loop statement *)
  Eva__Parameters.TracesUnrollLoop.set true;
  let ent_top = D.enter_loop stmt1 D.top in
  Format.printf "[enter_loop top] == top: %b, equal top: %b@."
    (ent_top == D.top) (D.equal ent_top D.top);
  let run_case label f =
    try
      ignore (f ());
      Format.printf "[%s] OK@." label
    with exn ->
      Format.printf "[%s] CRASH %s@.%s@."
        label (Printexc.to_string exn) (Printexc.get_backtrace ())
  in
  run_case "incr_loop_counter top" (fun () -> D.incr_loop_counter stmt1 D.top);
  run_case "leave_loop top" (fun () -> D.leave_loop stmt1 D.top);
  run_case "widen top top" (fun () -> D.widen kf stmt1 D.top D.top);
  run_case "widen base base" (fun () -> D.widen kf stmt1 l0 l0);
  let u_s1 = D.enter_loop stmt1 l0 in
  run_case "widen stmt2 u_s1 u_s1" (fun () -> D.widen kf stmt2 u_s1 u_s1)

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel \
  repro_loops.ml -o repro_loops.cmxs
OCAMLRUNPARAM=b frama-c -no-unicode -load-module ./repro_loops.cmxs api.c
```

### Expected behaviour

1. On `unify.c`, analysis with `-eva-traces-unify-loop` should terminate cleanly (exit status 0),
   just as it does without `-eva-traces-unify-loop`.
2. On `rec_scope.c`, the regenerated `Eva.Traces_domain` project should preserve the concrete
   execution of `fact(5)`, computing `g_res IN {120}` with zero initialization alarms.
3. On `bottom.c` and `top.c`, `-eva-traces-dot` and `-eva-traces-project` should warn or report
   that no trace graph is available and skip export gracefully (exit status 0), rather than aborting
   as an internal crash.
4. In `repro_loops.ml`, `leave_loop` on an empty `OpenLoop` should succeed without raising
   `Not_found`; `enter_loop`, `incr_loop_counter`, `leave_loop`, and `widen` on `D.top` should
   return `D.top`; and `widen` on `Base` or a mismatched loop statement should degrade soundly to
   `D.top` rather than raising `Assert_failure`.

### Actual behaviour

All five defects reproduce identically on `master` (`438c6df4`) and 34.0~beta (Selenium).

**1. `unify.c` with `-eva-traces-unify-loop` (exit status 124 after `timeout 10`; control exits 0):**

```text
[kernel] Parsing unify.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:partition] unify.c:4: starting to merge loop iterations
[eva:recursion] unify.c:5: detected recursive call of function rec.
[eva] unify.c:5: Warning: 
  Using specification of function rec for recursive calls of depth 2.
  Analysis of function rec is thus incomplete and its soundness
  relies on the written specification.
[eva] using specification for function rec
[eva:alarm] unify.c:5: Warning: 
  signed overflow. assert s + tmp <= 2147483647;
                   (tmp from rec(n - 1))
[eva:alarm] unify.c:5: Warning: 
  signed overflow. assert -2147483648 <= s + tmp;
                   (tmp from rec(n - 1))
[eva:alarm] unify.c:6: Warning: signed overflow. assert s + i <= 2147483647;
[eva:partition] unify.c:4: Trace partitioning superposing up to 100 states
[eva:partition] unify.c:4: Trace partitioning superposing up to 200 states
[eva:partition] unify.c:4: Trace partitioning superposing up to 300 states
```

**2. `rec_scope.c` (regenerated project raises invalid `\initialized(&n)` alarm and becomes non-terminating):**

```text
[kernel] Parsing rec_scope.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g_res IN {0}
[eva:recursion] rec_scope.c:3: detected recursive call of function fact.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function fact:
  __retres IN {1; 2; 6; 24; 120}
[eva:final-states] Values at end of function main:
  g_res IN {120}
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g_res IN {0}
[eva:alarm] <generated by Eva>: Warning: 
  accessing uninitialized left-value. assert \initialized(&n);
[eva] <generated by Eva>: 
  assertion 'Eva,initialization' got final status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  NON TERMINATING FUNCTION
```

Excerpt of the generated `Eva.Traces_domain` C code (`-then-on Eva.Traces_domain -print`):

```c
  {
    int n;
    n = 5;
    {
      int __retres;
      int tmp;
      /*@ assert !(n <= 1);  */
      {
        int n;
        n --;
```

**3. `bottom.c` and `top.c` (exit status 4, deferred internal error):**

For `bottom.c`:

```text
[kernel] Parsing bottom.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  NON TERMINATING FUNCTION
[eva] Failure: The trace is Bottom can't generate code
[eva] Deferred internal error message was emitted during execution:
  The trace is Bottom can't generate code
[kernel] Plug-in eva aborted: internal error (The trace is Bottom can't generate code).
  
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

For `top.c`:

```text
[kernel] Parsing top.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:alarm] top.c:1: Warning: 
  signed overflow. assert x + 1 <= 2147483647;
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function f:
  y IN [-2147483647..2147483647]
[eva:final-states] Values at end of function main:
  
[eva] Failure: The trace is TOP can't generate code
[eva] Deferred internal error message was emitted during execution:
  The trace is TOP can't generate code
[kernel] Plug-in eva aborted: internal error (The trace is TOP can't generate code).
  
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (post_analysis Bottom/Top internal error, exit status 4)</summary>

```text
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Fclib__Log.deferred_raise.finally in file "src/lib/utils/log.ml", line 572, characters 18-27
  Called from Fclib__Log.logwithfinal.(fun) in file "src/lib/utils/log.ml", line 520, characters 9-23
  Re-raised at Fclib__Log.logwithfinal.(fun) in file "src/lib/utils/log.ml", line 523, characters 9-16
  Called from Frama_c_kernel_base__Boot.play_analysis in file "src/kernel/internals/runtime/boot.ml", line 31, characters 4-31
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel_one_shot in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 946, characters 2-9
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 979, characters 18-64
  Called from Frama_c_kernel_base__Cmdline.catch_toplevel_run in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 189, characters 4-8
```

</details>

**4. `repro_loops.ml` on `api.c`:**

```text
[kernel] Parsing api.c (with preprocessing)
[empty-exit] CRASH Not_found
[enter_loop top] == top: false, equal top: false
[incr_loop_counter top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 1219, characters 16-22: Assertion failed
[leave_loop top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 1238, characters 16-22: Assertion failed
[widen top top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed
[widen base base] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed
[widen stmt2 u_s1 u_s1] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 766, characters 8-14: Assertion failed
```

<details>
<summary>Full backtraces (copy_edges Not_found and loop-operation Assert_failure)</summary>

```text
[empty-exit] CRASH Not_found
Raised at Stdlib__Hashtbl.MakeSeeded.find in file "hashtbl.ml", line 405, characters 17-32
Called from Eva__Traces_domain.Traces.copy_edges in file "plugins/eva/src/domains/traces_domain.ml", line 671, characters 12-52
Called from Eva__Traces_domain.D.leave_loop in file "plugins/eva/src/domains/traces_domain.ml", line 1253, characters 18-62
Called from Repro_loops.run in file "repro_loops.ml", line 20, characters 12-40

[incr_loop_counter top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 1219, characters 16-22: Assertion failed
Raised at Eva__Traces_domain.D.incr_loop_counter in file "plugins/eva/src/domains/traces_domain.ml", line 1219, characters 16-28
Called from Repro_loops.run.run_case in file "repro_loops.ml", line 33, characters 16-20

[leave_loop top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 1238, characters 16-22: Assertion failed
Raised at Eva__Traces_domain.D.leave_loop in file "plugins/eva/src/domains/traces_domain.ml", line 1238, characters 16-28
Called from Repro_loops.run.run_case in file "repro_loops.ml", line 33, characters 16-20

[widen top top] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed
Raised at Eva__Traces_domain.Traces.widen in file "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-30
Called from Repro_loops.run.run_case in file "repro_loops.ml", line 33, characters 16-20

[widen base base] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-24: Assertion failed
Raised at Eva__Traces_domain.Traces.widen in file "plugins/eva/src/domains/traces_domain.ml", line 761, characters 18-30
Called from Repro_loops.run.run_case in file "repro_loops.ml", line 33, characters 16-20

[widen stmt2 u_s1 u_s1] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 766, characters 8-14: Assertion failed
Raised at Eva__Traces_domain.Traces.widen in file "plugins/eva/src/domains/traces_domain.ml", line 766, characters 8-38
Called from Repro_loops.run.run_case in file "repro_loops.ml", line 33, characters 16-20
```

</details>

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`-eva-domains traces`, `Traces_domain`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** All five defects reside in `plugins/eva/src/domains/traces_domain.ml` (verified on commit `438c6df4`):

1. **Unbounded loop nesting under `-eva-traces-unify-loop` (lines 710-724, 757-768, 1223-1229,
   1243-1249).** `add_loop` shares a single `all_loop_start[stmt]` entry across recursive calls, and
   `incr_loop_counter`/`leave_loop` join `last` back into that entry. When a loop calls the
   enclosing recursive function, leaving the inner loop emits a `Loop (stmt, s, last)` transition
   inside the outer iteration's graph, which is then merged back into `all_loop_start[stmt]`.
   Because `widen` never bounds loop-nesting depth or widens `last`, the fixpoint loop creates
   increasingly nested `Loop` graphs without converging.
2. **Formal scope ordering and recursion fallback in `start_call` (lines 951-965, 1140-1154).**
   `D.start_call` emits `EnterScope (kf, formals)` (line 1147) before assigning the caller's actual
   arguments to the callee's formals (lines 1148-1153), and ignores `_recursion`. During project
   regeneration, `stmts_of_cfg` (lines 951-964) renames `formals` in `var_map` on `EnterScope`
   before translating the argument expressions, so a recursive call like `fact(n - 1)` evaluates
   `n - 1` using the newly declared uninitialized inner `n` instead of the caller's `n`.
3. **Unbound start node in `Traces.copy_edges` (lines 646-672, 1253).** `copy_edges` initializes
   `cache` as an empty hash table without binding `s` to `fst (get_current state)`. When
   `D.leave_loop` exits an `OpenLoop` with `old_current_node = s` and no outgoing edges from `s` in
   `g`, line 671 (`Node.Hashtbl.find cache old_current_node`) raises `Not_found`.
4. **Missing `Top`/`Base`/statement guards in loop transfers and `widen` (lines 757-768,
   1210-1255).** `enter_loop` does not return `Traces.top` when `state == Traces.top`, instead
   wrapping `Base (Node.dumb, Graph.empty)` inside `UnrollLoop`, which breaks `== top` checks.
   `incr_loop_counter` (line 1219), `leave_loop` (line 1238), and `widen` (lines 761, 763, 766)
   assert non-`Base` loop stacks and matching statements instead of guarding `Traces.top` or
   degrading safely.
5. **Fatal abort in `D.post_analysis` on `Bottom` and `Top` (lines 1288-1299).** `post_analysis`
   calls `Self.failure` for `Bottom` (line 1292) and `Top` (line 1294), raising a deferred internal
   error that exits with code 4 and asks the user to report a crash.

**Fix.**

1. In `Traces.widen` (and `all_loop_start` updates under `-eva-traces-unify-loop`), avoid merging a
   `Loop (stmt, ...)` transition back into `all_loop_start[stmt]` or widen to `Traces.top` once
   loop-nesting depth exceeds a bound.
2. In `D.start_call`, evaluate actual-argument expressions in the caller's scope before entering the
   callee's formal scope (for example, bind temporaries or evaluate RHS expressions before updating
   `var_map` on `EnterScope`), and handle recursive specification fallback via the `recursion`
   parameter as a declared-function call.
3. In `Traces.copy_edges`, initialize `cache` with `Node.Hashtbl.add cache s (fst (get_current state))`
   before calling `aux s state`.
4. Guard `state == Traces.top` at the top of `enter_loop`, `incr_loop_counter`, `leave_loop`, and
   `widen` (returning `Traces.top`), and return `Traces.top` instead of `assert false` on `Base` or
   mismatched loop statements.
5. In `D.post_analysis`, replace `Self.failure` with `Self.warning` (or `Self.feedback`) and skip
   DOT/project generation when the final trace state is `Bottom` or `Top`.

**Workaround.** Omit `-eva-traces-unify-loop` on recursive functions, and avoid `-eva-traces-dot` /
`-eva-traces-project` on non-terminating entry points or `-eva-domains-function` runs where `main`
has trace state `Top`.

The analysis was prepared with LLM assistance; I reviewed it and ran all reproducers described
above.
