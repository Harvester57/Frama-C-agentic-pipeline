# [Eva] Defects in Widen, Eva_annotations, Cvalue_queries, Eva_results, Results, and Red_statuses

<!-- Everything below this line is the issue description. -->

### Summary

Six defects across Eva's query, result, widening, annotation, and red-status infrastructure (`plugins/eva/src/utils/` and `plugins/eva/src/domains/cvalue/cvalue_queries.ml`) cause analyzer crashes, unsound `BOTTOM` or `Valid` results, annotation corruption, and omitted red statuses:

1. **CLI C99 codec collision:** `Eva_annotations.SplitTermAnnotation` encodes `\cases` (`ConditionalCases`) as the string literal `"\\cases"`, colliding with `/*@ split "\\cases"; */` and silently rewriting it into `/*@ \eva::split \cases; */`.
2. **CLI C99 soundness:** `Cvalue_queries.backward_location` evaluates aggregate lvalues with `Cvalue.Model.find` (default `~conflate_bottom:true`) instead of an offsetmap read, collapsing initialized structs that contain uninitialized padding bytes to `BOTTOM`.
3. **CLI C99 + OCaml API soundness:** `Red_statuses.is_red` returns false for invalid global-initializer alarms (stored under `Kglobal`, whereas `Property.get_kinstr` returns `Kstmt first_stmt`) and for invalid assertions mentioning C labels (`\at(x, L)`), which `Eval_annots.mark_green_and_red` evaluates without calling `Red_statuses.add_red_property`, also omitting them from `-eva-report-red-statuses`.
4. **OCaml API crash (exit 125):** `Widen.dynamic_bases_of_lval` calls `Addresses.Bits.fold_bases` without catching `Abstract_interp.Error_Top`, crashing Eva when a dynamic `widen_hints` dereference is reached in a `Top` state (such as `Eva_results.set_initial_state Cvalue.Model.top`).
5. **OCaml API soundness:** `Eva_results.get_results` skips `Property.IPReachable` properties, so a `set_results (get_results ())` round-trip promotes `Valid_but_dead` false assertions and non-terminating postconditions to unconditionally `Valid`.
6. **OCaml API soundness & crash:** `Results.is_empty` returns true on `Top` (under `-eva-no-results`, contradicting `is_reachable` and `results.mli`) and on `in_cvalue_state`; `Response.consolidated` returns `Ok` on `Top` while `filter_callstack (fun _ -> true)` returns `Error Top`; `Results.is_bottom` returns false on `eval_exp (1 / 0)` even when `as_cvalue_result` is `Error Bottom`; `Results.by_callstack (in_cvalue_state s)` fails an internal assertion; and `Results.callee` ignores call arguments and returns rejected incompatible callees.

### Steps to reproduce the issue

1. `Eva_annotations.SplitTermAnnotation` string-literal collision (CLI C99) — `cases.c`:

```c
int main(int c) {
  /*@ split "\\cases"; */
  if (c) return 1;
  return 0;
}
```

```sh
frama-c -no-unicode -eva -print cases.c
```

2. `Cvalue_queries.backward_location` collapsing initialized padded structs to `BOTTOM` (CLI C99) — `padded.c`:

```c
#include <__fc_builtin.h>

struct S { char c; int i; };

int main(void) {
  struct S a[2];
  a[0].c = 1; a[0].i = 2;
  a[1].c = 3; a[1].i = 4;
  int k = Frama_C_interval(0, 1);
  Frama_C_domain_show_each(a[k]);
  return a[k].c + a[k].i;
}
```

```sh
frama-c -no-unicode -eva padded.c
```

3. `Red_statuses` omitting invalid `\at(_, L)` assertions and `Kglobal` initializer alarms (CLI C99 + OCaml API) — `red_at.c`, `red_kglobal.c`, and `red.ml`:

`red_at.c`:

```c
int main(void) {
  int x = 1;
  L: x = 2;
  /*@ assert \at(x, L) == 99; */
  return x;
}
```

`red_kglobal.c`:

```c
int x;
int *p = &x + 10;

int main(void) {
  return p != 0;
}
```

`red.ml`:

```ocaml
open Frama_c_kernel

let run () =
  (try Eva__Analysis.compute () with _ -> ());
  let found_invalid = ref false in
  let missed_red = ref false in
  Property_status.iter (fun ip ->
    match ip with
    | Property.IPCodeAnnot _ ->
      let fb = Property_status.Feedback.get ip in
      if fb = Invalid || fb = Invalid_under_hyp then begin
        found_invalid := true;
        let red = Eva__Red_statuses.is_red ip in
        if not red then missed_red := true;
        Format.printf "invalid_annot: %a is_red=%b (ok: %b)@."
          Property.pretty ip red red
      end
    | _ -> ()
  );
  if not !found_invalid then
    Format.printf "invalid_annot: none found (ok: false)@."

let () = Boot.Main.extend run
```

```sh
frama-c -no-unicode -eva -eva-report-red-statuses red_at.csv red_at.c
cat red_at.csv
ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel red.ml -o red.cmxs
frama-c -no-unicode -load-module ./red.cmxs red_at.c
frama-c -no-unicode -warn-invalid-pointer -load-module ./red.cmxs red_kglobal.c
```

4. `Widen.dynamic_bases_of_lval` uncaught `Error_Top` crash (OCaml API + C) — `widen_top.c` and `widen_top.ml`:

`widen_top.c`:

```c
int *gp;

int main(void) {
  int i = 0;
  /*@ loop widen_hints *gp, 10; */
  while (i < 100) {
    i++;
  }
  return i;
}
```

`widen_top.ml`:

```ocaml
open Frama_c_kernel

let run () =
  Eva__Eva_results.set_initial_state Cvalue.Model.top;
  Eva__Analysis.compute ()

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel widen_top.ml -o widen_top.cmxs
OCAMLRUNPARAM=b frama-c -no-unicode -debug 1 -load-module ./widen_top.cmxs widen_top.c
```

5. `Eva_results.get_results`/`set_results` dropping `Property.IPReachable` (OCaml API + C) — `roundtrip.c` and `roundtrip.ml`:

`roundtrip.c`:

```c
/*@ ensures \result == 42; */
int loop(void) {
  while (1);
}

int main(void) {
  int x = 0;
  if (x != 0) {
    /*@ assert 1 == 0; */
  }
  return loop();
}
```

`roundtrip.ml`:

```ocaml
open Frama_c_kernel

let pp_feedback = function
  | Property_status.Feedback.Valid -> "Valid"
  | Valid_but_dead -> "Valid_but_dead"
  | Invalid -> "Invalid"
  | Invalid_but_dead -> "Invalid_but_dead"
  | Invalid_under_hyp -> "Invalid_under_hyp"
  | Unknown -> "Unknown"
  | Unknown_but_dead -> "Unknown_but_dead"
  | Never_tried -> "Never_tried"
  | Considered_valid -> "Considered_valid"
  | Valid_under_hyp -> "Valid_under_hyp"
  | Inconsistent -> "Inconsistent"

let dump_statuses phase =
  let dead_count = ref 0 in
  let promoted_valid = ref 0 in
  Property_status.iter (fun ip ->
    match ip with
    | Property.IPCodeAnnot _ | Property.IPPredicate _ ->
      let fb = Property_status.Feedback.get ip in
      if fb = Valid_but_dead then incr dead_count;
      if fb = Valid then incr promoted_valid;
      Format.printf "%s: %a -> %s@." phase Property.pretty ip (pp_feedback fb)
    | _ -> ()
  );
  (!dead_count, !promoted_valid)

let run () =
  Eva__Analysis.compute ();
  let dead_before, valid_before = dump_statuses "before" in
  let saved = Eva__Eva_results.get_results () in
  Eva__Eva_results.set_results saved;
  let dead_after, valid_after = dump_statuses "after" in
  let ok = (dead_before = dead_after) && (valid_before = valid_after) in
  Format.printf "roundtrip_preserves_dead: before=(dead=%d,valid=%d) after=(dead=%d,valid=%d) (ok: %b)@."
    dead_before valid_before dead_after valid_after ok

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel roundtrip.ml -o roundtrip.cmxs
frama-c -no-unicode -load-module ./roundtrip.cmxs roundtrip.c
```

6. `Results` query inconsistencies and `by_callstack` crash (OCaml API + C) — `results.c`, `callee.c`, and `results.ml`:

`results.c`:

```c
int main(void) {
  int x = 1;
  return x;
}
```

`callee.c`:

```c
void g(int a, int b) { (void)a; (void)b; }

int main(void) {
  void (*fp)() = (void (*)())&g;
  fp(1);
  return 0;
}
```

`results.ml`:

```ocaml
open Frama_c_kernel
open Cil_types
module Res = Eva__Results

let run () =
  Printexc.record_backtrace true;
  Eva__Analysis.compute ();
  let main_kf = Globals.Functions.find_by_name "main" in
  let ret_stmt = Kernel_function.find_return main_kf in
  if Array.mem "-eva-no-results" Sys.argv then begin
    let is_rch = Res.is_reachable ret_stmt in
    let is_emp = Res.(before ret_stmt |> is_empty) in
    let plain =
      match Res.(before ret_stmt |> get_cvalue_model_result) with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    let filtered =
      match Res.(before ret_stmt |> filter_callstack (fun _ -> true) |> get_cvalue_model_result) with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    Format.printf "no_results_is_empty: is_reachable=%b is_empty=%b (ok: %b)@."
      is_rch is_emp (is_rch && not is_emp);
    Format.printf "no_results_consolidated: plain=%s filtered=%s (ok: %b)@."
      plain filtered (plain = filtered)
  end else if (try ignore (Globals.Functions.find_by_name "g"); true with Not_found -> false) then begin
    let fundec = Kernel_function.get_definition main_kf in
    let found = ref [] in
    List.iter (fun s ->
      match s.skind with
      | Instr (Call _) ->
        found := !found @ List.map Kernel_function.get_name (Res.callee s)
      | _ -> ()
    ) fundec.sallstmts;
    let ok = not (List.mem "g" !found) in
    Format.printf "results_callee: found=[%s] (ok: %b)@."
      (String.concat "; " !found) ok
  end else begin
    let loc = Current_loc.get () in
    let div0 = Cil.new_exp ~loc (BinOp (Div, Cil.one ~loc, Cil.zero ~loc, Cil_const.intType)) in
    let ev = Res.(before ret_stmt |> eval_exp div0) in
    let div0_bot = Res.is_bottom ev in
    let div0_cval =
      match Res.as_cvalue_result ev with
      | Ok _ -> "Ok"
      | Error Top -> "Error Top"
      | Error Bottom -> "Error Bottom"
      | Error DisabledDomain -> "Error DisabledDomain"
    in
    Format.printf "eval_exp_div0_is_bottom: is_bottom=%b as_cvalue_result=%s (ok: %b)@."
      div0_bot div0_cval div0_bot;

    let cv_emp = Res.(in_cvalue_state Cvalue.Model.empty_map |> is_empty) in
    Format.printf "in_cvalue_state_is_empty: is_empty=%b (ok: %b)@."
      cv_emp (not cv_emp);

    (try
       ignore (Res.(in_cvalue_state Cvalue.Model.empty_map |> by_callstack));
       Format.printf "by_callstack_cvalue: no crash (ok: true)@."
     with exn ->
       let bt = Printexc.get_backtrace () in
       Format.printf "by_callstack_cvalue: raised %s (ok: false)@."
         (Printexc.to_string exn);
       Format.printf "BACKTRACE_BY_CALLSTACK_START@.%sBACKTRACE_BY_CALLSTACK_END@." bt)
  end

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -g -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel results.ml -o results.cmxs
OCAMLRUNPARAM=b frama-c -no-unicode -load-module ./results.cmxs results.c
frama-c -no-unicode -eva-no-results -load-module ./results.cmxs results.c
frama-c -no-unicode -load-module ./results.cmxs callee.c
```

### Expected behaviour

1. `cases.c`: the string literal `"\\cases"` in `/*@ split "\\cases"; */` must remain a string-literal term rather than being decoded as `ConditionalCases` (`\eva::split \cases;`).
2. `padded.c`: both `a[0]` and `a[1]` have all fields initialized, so `Frama_C_domain_show_each(a[k])` must not report `a[k] : BOTTOM`.
3. `red_at.c` and `red_kglobal.c`: both properties receive status invalid; `Red_statuses.is_red` must return true for both, and `red_at.csv` must include a data row for `assert \at(x, L) == 99;`.
4. `widen_top.c`: `Widen.dynamic_bases_of_lval` must catch `Abstract_interp.Error_Top` and skip or ignore the imprecise hint rather than crashing Eva with exit code 125.
5. `roundtrip.c`: `set_results (get_results ())` must preserve `Valid_but_dead` for both `assert 1 == 0` and `ensures \result == 42`, never promoting dead properties to unconditionally `Valid`.
6. `results.ml`:
   - `eval_exp (1 / 0)` should satisfy `is_bottom = true` consistently with `as_cvalue_result = Error Bottom`.
   - `is_empty` should return false for reachable `Top` requests (`-eva-no-results`, as documented in `results.mli`) and for reachable `in_cvalue_state` requests.
   - `get_cvalue_model_result` should agree with `filter_callstack (fun _ -> true) |> get_cvalue_model_result` on `Top` (`Error Top`).
   - `by_callstack (in_cvalue_state s)` should return an empty list or document/handle `Cvalue _` cleanly rather than hitting `assert false`.
   - `Results.callee` on `fp(1)` should pass the call argument types and exclude `g`, consistent with the invalid `Eva,function_pointer` alarm.

### Actual behaviour

1. `cases.c` (exit code 0; the string literal is rewritten into `\eva::split \cases;`):

```text
/* Generated by Frama-C */
int main(int c)
{
  int __retres;
  /*@ \eva::split \cases; */ ;
  if (c) {
    __retres = 1;
    goto return_label;
  }
  __retres = 0;
  return_label: return __retres;
}
```

2. `padded.c` (exit code 0; `a[k]` is reported as `BOTTOM` even though all fields of `a[0]` and `a[1]` are initialized):

```text
[kernel] Parsing padded.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] using specification for function Frama_C_interval
[eva:show] padded.c:10: 
  Frama_C_domain_show_each:
  a[k] : BOTTOM
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  Frama_C_entropy_source IN [--..--]
  a[0].c IN {1}
   [0].[bits 8 to 31] IN UNINITIALIZED
   [0].i IN {2}
   [1].c IN {3}
   [1].[bits 8 to 31] IN UNINITIALIZED
   [1].i IN {4}
  k IN {0; 1}
  __retres IN {3; 5; 7}
```

3. `red_at.c` and `red_kglobal.c`:

`red_at.c` CLI (`-eva-report-red-statuses red_at.csv`, exit code 0):

```text
[eva:acsl:unsupported] red_at.c:4: 
  cannot evaluate ACSL term, \at() on a C label is unsupported
[eva:alarm] red_at.c:4: Warning: assertion got status unknown.
[eva] red_at.c:4: assertion got final status invalid.
[eva] Listing red statuses in file red_at.csv
```

Contents of `red_at.csv` (header only, zero data rows):

```text
directory	file	line	function	kind	name	#contexts	status	property
```

`red.ml` on `red_at.c` (exit code 0) and `red_kglobal.c` (exit code 1 due to uncomputable global initializer):

```text
invalid_annot: assert \at(x,L) == 99; is_red=false (ok: false)
```

```text
[eva:alarm] red_kglobal.c:2: Warning: 
  invalid pointer creation.
  assert \null == &x + 10 || \object_pointer(&x + 10);
[eva] red_kglobal.c:2: Warning: evaluation of initializer '& x + 10' failed
[eva] User Error: Eva not started because globals initialization is not computable.
invalid_annot: assert
                 Eva: pointer_value:
                   \null == &x + 10 || \object_pointer(&x + 10); is_red=false (ok: false)
```

4. `widen_top.c` (exit code 125; uncaught `Abstract_interp.Error_Top`):

```text
[kernel] Parsing widen_top.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva] Initial state supplied by user
[eva:initial-state] Values of globals at initialization
  NO INFORMATION
[eva:volatile] widen_top.c:6: Warning: 
  Lvalue *gp with non-volatile-qualified type may refer to an object defined with a volatile-qualified type.
[kernel] Unexpected error (Frama_c_kernel_base.Abstract_interp.Error_Top).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for widen_top.c</summary>

```text
[kernel] Parsing widen_top.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva] Initial state supplied by user
[eva:initial-state] Values of globals at initialization
  NO INFORMATION
[eva:volatile] widen_top.c:6: Warning: 
  Lvalue *gp with non-volatile-qualified type may refer to an object defined with a volatile-qualified type.
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Frama_c_kernel_base__Abstract_interp.Make_Generic_Lattice_Set.fold in file "src/kernel/services/abstract_interp/abstract_interp.ml", line 128, characters 13-28
  Called from Stdlib__List.fold_left in file "list.ml", line 125, characters 24-34
  Called from Eva__Widen.dynamic_widen_hints_hook.(fun) in file "plugins/eva/src/utils/widen.ml", line 499, characters 24-63
  Called from Eva__Widen.dynamic_widen_hints_hook in file "plugins/eva/src/utils/widen.ml", lines 494-525, characters 8-40
  Called from Stdlib__Queue.iter.iter in file "queue.ml", line 130, characters 6-15
  Called from Eva__Iterator.Make_Dataflow.update_vertex in file "plugins/eva/src/engine/iterator.ml", line 405, characters 8-42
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
[kernel] Unexpected error (Frama_c_kernel_base.Abstract_interp.Error_Top).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

</details>

5. `roundtrip.c` (exit code 0; both `Valid_but_dead` properties become unconditionally `Valid`):

```text
before: assert 1 == 0; -> Valid_but_dead
before: ensures
\result == 42 -> Valid_but_dead
after: assert 1 == 0; -> Valid
after: ensures
\result == 42 -> Valid
roundtrip_preserves_dead: before=(dead=2,valid=0) after=(dead=0,valid=2) (ok: false)
```

6. `results.ml` (exit code 0 on all three invocations; all six checks fail):

```text
eval_exp_div0_is_bottom: is_bottom=false as_cvalue_result=Error Bottom (ok: false)
in_cvalue_state_is_empty: is_empty=true (ok: false)
by_callstack_cvalue: raised File "plugins/eva/src/utils/results.ml", line 261, characters 18-24: Assertion failed (ok: false)
```

```text
no_results_is_empty: is_reachable=true is_empty=true (ok: false)
no_results_consolidated: plain=Ok filtered=Error Top (ok: false)
```

```text
[eva:alarm] callee.c:5: Warning: 
  pointer to function with incompatible type.
  assert \valid_function((void (*)(int ))fp);
[eva] callee.c:5: assertion 'Eva,function_pointer' got final status invalid.
results_callee: found=[g] (ok: false)
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for Results.by_callstack</summary>

```text
Raised at Eva__Results.Make.by_callstack in file "plugins/eva/src/utils/results.ml", line 261, characters 18-30
Called from Results.run in file "results.ml", line 63, characters 20-74
```

</details>

### Contextual information

- Frama-C installation mode: from source (`master`) inside Docker image based on `framac/frama-c:dev`
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Eva
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** On `438c6df4c2`:

1. **`Eva_annotations.SplitTermAnnotation` (`plugins/eva/src/utils/eva_annotations.ml`, lines 230 to 239):** `export` encodes `ConditionalCases` as `Ext_terms [Logic_const.tstring "\\cases"]`, which collides with `Term (TConst (LStr "\\cases"))`. `import` then decodes any string literal `"\\cases"` as `ConditionalCases`.
2. **`Cvalue_queries.backward_location` (`plugins/eva/src/domains/cvalue/cvalue_queries.ml`, lines 115 to 150):** Forward evaluation (`extract_lval`, lines 110 to 113) handles non-scalar lvalues via `extract_aggregate_lval` (offsetmap copy + `find_imprecise_everywhere`), whereas `backward_location` calls `Cvalue.Model.find state single_loc` (default `~conflate_bottom:true`, line 120). For any struct with uninitialized padding bytes, `Model.find` returns `Cvalue.V.bottom`, so `Cvalue.V.intersects` fails for every array element and `backward_location` returns bottom.
3. **`Red_statuses` (`plugins/eva/src/utils/red_statuses.ml`, lines 86 to 102; `plugins/eva/src/legacy/eval_annots.ml`, lines 181 to 205 and 229 to 240):** `mark_invalid_initializers` records global-initializer alarms in `RedStatusesTable` under `Kglobal`, whereas `Red_statuses.is_red` looks up `Property.get_kinstr ip` (`Kstmt first_stmt`) and never checks `Kglobal`. Separately, `mark_green_and_red` evaluates `\at(_, L)` assertions post-analysis and emits `False_if_reachable` without calling `Red_statuses.add_red_property`.
4. **`Widen.dynamic_bases_of_lval` (`plugins/eva/src/utils/widen.ml`, lines 422 to 430):** `Addresses.Bits.fold_bases` raises `Abstract_interp.Error_Top` when `location.Locations.addr` is top; the fold does not catch `Error_Top`.
5. **`Eva_results.get_results`/`set_results` (`plugins/eva/src/utils/eva_results.ml`, lines 137 to 138 and 144 to 183):** `get_results` skips `Property.IPReachable _` (marked with a `TODO` comment on line 138). `set_results` clears prior statuses via `Parameters.change_correctness ()` and re-emits `ip -> True` with empty hypotheses and no `IPReachable` status, turning `Valid_but_dead` into `Valid`. Related historical context: `Eva_results` was reintroduced in #2729.
6. **`Results` (`plugins/eva/src/utils/results.ml`, lines 121 to 125, 256 to 266, 494 to 498, 591 to 601, and 751 to 755):** `is_empty rq` tests `E.callstacks rq = []`, which is true for both `Top` (contradicting `results.mli`, line 141) and `Cvalue _`; `Response.consolidated` maps `Top` to `Consolidated top` (`Ok`) while `Response.by_callstack` maps `Top` to `Top` (`Error Top`); `Results.is_bottom` inspects only the outer `Response` layer instead of checking whether the inner evaluation is bottom; `by_callstack` executes `assert false` on `Cvalue _` at line 261; and `callee` discards `_args` on line 594 instead of passing argument types to `eval_callee`.

**Fix.**

1. Encode `ConditionalCases` distinctly from `Term` in `SplitTermAnnotation` (for example with `Ext_id` or `Ext_terms []`).
2. In `Cvalue_queries.backward_location`, handle non-scalar lvalues using `copy_offsetmap` and `find_imprecise_everywhere` (or pass `~conflate_bottom:false` / bail out to the original location when `not (Ast_types.C.is_scalar lval.typ)`).
3. In `Red_statuses.is_red`, also check `Kglobal` when `kinstr` is `Kstmt _` (or store initializer alarms under the property's `kinstr`); in `Eval_annots.mark_green_and_red`, call `Red_statuses.add_red_property (Kstmt stmt) ip` when emitting `False_if_reachable`.
4. Catch `Abstract_interp.Error_Top` in `Widen.dynamic_bases_of_lval` (keeping `acc'` or skipping the top state).
5. Save and restore `Property.IPReachable` statuses in `Eva_results.get_results`/`set_results` (or emit reachability statuses when restoring states).
6. In `Results`: define `is_empty` via `not (E.is_reachable rq)`; return `Response.Top` from `Response.consolidated` on `Top`; check the inner `Evaluation` value in `Results.is_bottom`; handle `Cvalue _` in `by_callstack` without `assert false`; and pass the call argument types from `Call (_, callee_lv, args, _)` when evaluating `callee`.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
