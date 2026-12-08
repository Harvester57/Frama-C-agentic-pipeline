# [Eva] Soundness, dispatch, and crash bugs in Builtins and Frama_C_assert

<!-- Everything below this line is the issue description. -->

### Summary

Three CLI-reproducible defects in Eva's builtin dispatch and `Frama_C_assert` (`plugins/eva/src/domains/cvalue/builtins.ml`, `plugins/eva/src/engine/compute_functions.ml`, and `plugins/eva/src/domains/cvalue/builtins_misc.ml`) cause missed escaping-local alarms, an internal assertion failure, a spurious analysis abort, and unsound or crashing handling of aggregate arguments:

1. **CLI C99 soundness:** `Builtins.process_result` (called from `Compute_functions.compute_builtin`) discards the clobbered-locals set produced by `Spec.compute_using_specification` for `Result` builtins (such as `Frama_C_offset`) and overwrites it with `Locals_scoping.bottom ()`, missing both the `locals-escaping` warning and the `!\dangling(&g)` alarm when a local address escapes through a global.
2. **CLI C99 crash (exit 125) and spurious abort (exit 1):** `Builtins.inconsistent_builtin_typ` matches `(Kernel_function.get_type kf).tnode` without unrolling typedefs, raising an internal `Assert_failure` when a function is declared via a function-type `typedef`. Separately, `Builtins.compute_arguments` appends `call.rest` onto `call.arguments` for non-variadic builtins invoked through a weakly compatible function pointer, causing `apply_builtin` to abort Eva with a user error (`Invalid number of arguments for builtin malloc`) under default `-eva-builtins-auto`.
3. **CLI C99 soundness and fatal crash (exit 4):** `Frama_C_assert` is registered with no expected parameter type and does not guard against non-scalar types or bottom values: passing an uninitialized struct silently prints `Frama_C_assert: true` with zero alarms, and passing a struct containing zero crashes Eva with an internal fatal error (`non-scalar type struct S`).

### Steps to reproduce the issue

1. Dropped `clobbered_set` for `Result` builtins (CLI C99) — `clobbered.c`:

```c
void *g;

/*@ assigns g \from p;
    assigns \result \from p; */
unsigned long my_offset(void *p);

void helper(void) {
  int local = 42;
  (void)my_offset(&local);
}

int main(void) {
  helper();
  void *q = g;
  return q != 0;
}
```

```sh
frama-c -no-unicode -eva -eva-builtin my_offset:Frama_C_offset clobbered.c
```

(Control without `-eva-builtin my_offset:Frama_C_offset` emits the expected `locals-escaping` warning and `!\dangling(&g)` alarm.)

2. `Assert_failure` on a function-type `typedef` (CLI C99) — `typedef.c`:

```c
typedef void free_fn(void *);

/*@ assigns \nothing; */
free_fn my_free;

int main(void) {
  my_free(0);
  return 0;
}
```

```sh
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 -eva-builtin my_free:Frama_C_free typedef.c
```

3. Spurious abort on extra arguments through a function pointer (CLI C99) — `extra_args.c`:

```c
#include <stdlib.h>

void *two_arg(size_t n, int tag) {
  (void)n;
  (void)tag;
  return 0;
}

int main(int c) {
  void *(*fp)(size_t, int) = c ? &two_arg : (void *(*)(size_t, int))&malloc;
  void *p = fp(16, 42);
  return p != 0;
}
```

```sh
frama-c -no-unicode -eva extra_args.c
```

(Control with `-eva-no-builtins-auto` completes cleanly with exit code 0.)

4. `Frama_C_assert` on uninitialized and zero-containing structs (CLI C99) — `uninit.c` and `struct.c`:

`uninit.c`:

```c
struct S { int a; int b; };
void Frama_C_assert(struct S);

int main(void) {
  struct S s1;
  Frama_C_assert(s1);
  return 0;
}
```

`struct.c`:

```c
struct S { int a; int b; };
void Frama_C_assert(struct S);

int main(void) {
  struct S s2 = { 0, 1 };
  Frama_C_assert(s2);
  return 0;
}
```

```sh
frama-c -no-unicode -eva uninit.c
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 struct.c
```

### Expected behaviour

1. `clobbered.c`: using `-eva-builtin my_offset:Frama_C_offset` must preserve the clobbered-locals set computed from `my_offset`'s specification, emitting the `locals-escaping` warning for `local` escaping `helper` through `g` and the `assert !\dangling(&g);` alarm at `clobbered.c:14`.
2. `typedef.c`: `Builtins.inconsistent_builtin_typ` must unroll `Kernel_function.get_type kf` and accept `free_fn my_free` without crashing.
3. `extra_args.c`: when `Eval_typ.compatible_functions` accepts `malloc` as an incompatible-but-accepted callee with an extra argument, Eva should either drop the extra trailing arguments for non-variadic builtins or fall back to the specification of `malloc`, instead of aborting the analysis.
4. `uninit.c` and `struct.c`: `Frama_C_assert` should reject non-scalar parameter types during builtin registration (or warn and fall back without crashing or falsely claiming `Frama_C_assert: true` on an uninitialized struct).

### Actual behaviour

1. `clobbered.c` (exit code 0; zero `locals-escaping` warning and zero `!\dangling(&g)` alarm; `g` and `q` still hold `&{local}` in `main`):

```text
[kernel] Parsing clobbered.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g IN {0}
[eva:builtins:missing-spec] clobbered.c:5: Warning: 
  No Frama-C libc specification found for function my_offset, for which a builtin is used; its soundness relies on the specification provided by the user.
[eva:alarm] clobbered.c:15: Warning: 
  pointer comparison. assert \pointer_comparable(q,(void *)0);
[eva:garbled-mix:summary] 
  Origins of garbled mix generated during analysis:
    clobbered.c:9: assigns clause on addresses
      (read in 2 statements, propagated through 1 statement)
      garbled mix of &{local}
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function helper:
  g IN
   {{ garbled mix of &{local} (origin: Library function {clobbered.c:9}) }}
  local IN {42}
[eva:final-states] Values at end of function main:
  g IN
   {{ garbled mix of &{local} (origin: Library function {clobbered.c:9}) }}
  q IN
   {{ garbled mix of &{local} (origin: Library function {clobbered.c:9}) }}
  __retres IN {0; 1}
```

Without `-eva-builtin my_offset:Frama_C_offset`, Eva emits `locals {local} escaping the scope of helper through g` at `clobbered.c:13` and `accessing left-value that contains escaping addresses. assert !\dangling(&g);` at `clobbered.c:14`.

2. `typedef.c` (exit code 125; internal assertion failure in `builtins.ml`):

```text
[kernel] Parsing typedef.c (with preprocessing)
[kernel] Unexpected error (File "plugins/eva/src/domains/cvalue/builtins.ml", line 164, characters 11-17: Assertion failed).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for typedef.c</summary>

```text
[kernel] Parsing typedef.c (with preprocessing)
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Eva__Builtins.inconsistent_builtin_typ in file "plugins/eva/src/domains/cvalue/builtins.ml", line 164, characters 11-23
  Called from Eva__Builtins.prepare_builtin in file "plugins/eva/src/domains/cvalue/builtins.ml", line 171, characters 5-45
  Called from Stdlib__Map.Make.iter in file "map.ml", line 310, characters 20-25
  Called from Eva__Builtins.prepare_builtins in file "plugins/eva/src/domains/cvalue/builtins.ml", line 203, characters 2-54
  Called from Eva__Analysis.pre_analysis in file "plugins/eva/src/engine/analysis.ml", line 80, characters 2-30
  Called from Eva__Analysis.compute_from.(fun).Engine in file "plugins/eva/src/engine/analysis.ml", line 252, characters 27-42
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1033, characters 9-13
  Re-raised at Fclib__State_builder.apply_once.(fun) in file "src/lib/project/state_builder.ml", line 1041, characters 9-18
  Called from Stdlib__Queue.iter.iter in file "queue.ml", line 130, characters 6-15
  Called from Frama_c_kernel_base__Boot.play_analysis in file "src/kernel/internals/runtime/boot.ml", line 24, characters 4-17
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel_one_shot in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 946, characters 2-9
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 979, characters 18-64
  Called from Frama_c_kernel_base__Cmdline.catch_toplevel_run in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 189, characters 4-8
[kernel] Unexpected error (File "plugins/eva/src/domains/cvalue/builtins.ml", line 164, characters 11-17: Assertion failed).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

</details>

3. `extra_args.c` (exit code 1; aborts Eva under default `-eva-builtins-auto`):

```text
[kernel] Parsing extra_args.c (with preprocessing)
[kernel:typing:incompatible-types-call] extra_args.c:10: Warning: 
  implicit conversion between incompatible function types:
  void *(*)(size_t size)
  and
  void *(*)(size_t , int )
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:alarm] extra_args.c:11: Warning: 
  pointer to function with incompatible type. assert \valid_function(fp);
[eva] extra_args.c:11: User Error: 
  Invalid number of arguments for builtin malloc: 1 expected, 2 found
[eva] Clean up partial results.
[kernel] Plug-in eva aborted: invalid user input.
```

4. `uninit.c` (exit code 0; prints `Frama_C_assert: true` with zero alarms) and `struct.c` (exit code 4; internal fatal error):

```text
[kernel] Parsing uninit.c (with preprocessing)
[kernel:annot:missing-spec] uninit.c:2: Warning: 
  Neither code nor specification for function Frama_C_assert, generating
  default assigns. See -generated-spec-* options for more info.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] uninit.c:6: Warning: Frama_C_assert: true
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In this function, 3 statements reached (out of 3): 100% coverage.
  ----------------------------------------------------------------------------
  Some errors and warnings have been raised during the analysis:
    by the Eva analyzer:      0 errors    1 warning
    by the Frama-C kernel:    0 errors    1 warning
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

```text
[kernel] Parsing struct.c (with preprocessing)
[kernel:annot:missing-spec] struct.c:2: Warning: 
  Neither code nor specification for function Frama_C_assert, generating
  default assigns. See -generated-spec-* options for more info.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] struct.c:6: Failure: non-scalar type struct S
[eva] Clean up partial results.
[kernel] Plug-in eva aborted: internal error (non-scalar type struct S).
  
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (35.0~~dev, master 438c6df4) for struct.c</summary>

```text
[kernel] Parsing struct.c (with preprocessing)
[kernel:annot:missing-spec] struct.c:2: Warning: 
  Neither code nor specification for function Frama_C_assert, generating
  default assigns. See -generated-spec-* options for more info.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] struct.c:6: Failure: non-scalar type struct S
[eva] Clean up partial results.
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Fclib__Log.Register.fatal.finally in file "src/lib/utils/log.ml", line 1159, characters 26-66
  Called from Fclib__Log.logwithfinal.(fun) in file "src/lib/utils/log.ml", line 520, characters 9-23
  Re-raised at Fclib__Log.logwithfinal.(fun) in file "src/lib/utils/log.ml", line 523, characters 9-16
  Called from Eva__Eva_ast_builder.normalize_condition in file "plugins/eva/src/ast/eva_ast_builder.ml", line 260, characters 23-37
  Called from Eva__Evaluation.Make.reduce in file "plugins/eva/src/engine/evaluation.ml", line 1701, characters 15-62
  Called from Eva__Builtins_misc.frama_C_assert in file "plugins/eva/src/domains/cvalue/builtins_misc.ml", line 24, characters 31-73
  Called from Eva__Builtins.apply_builtin in file "plugins/eva/src/domains/cvalue/builtins.ml", line 286, characters 22-43
  Called from Eva__Compute_functions.Make.compute_builtin in file "plugins/eva/src/engine/compute_functions.ml", line 159, characters 8-61
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Transfer_stmt.Make.do_one_call in file "plugins/eva/src/engine/transfer_stmt.ml", line 409, characters 22-77
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Transfer_stmt.Make.call.process_one_function in file "plugins/eva/src/engine/transfer_stmt.ml", line 743, characters 28-60
  Called from Eva__Transfer_stmt.Make.call.process in file "plugins/eva/src/engine/transfer_stmt.ml", line 759, characters 8-41
  Called from Stdlib__List.fold_left in file "list.ml", line 125, characters 24-34
  Called from Eva__Iterator.Make_Dataflow.transfer_call in file "plugins/eva/src/engine/iterator.ml", line 235, characters 17-63
  Called from Eva__Partition.MakeFlow.transfer.(fun) in file "plugins/eva/src/partitioning/partition.ml", line 795, characters 47-52
  Called from Stdlib__List.concat_map in file "list.ml", line 298, characters 32-37
  Called from Eva__Iterator.Make_Dataflow.process_edge in file "plugins/eva/src/engine/iterator.ml", line 369, characters 6-70
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Eva__Iterator.Make_Dataflow.process_vertex.process_source in file "plugins/eva/src/engine/iterator.ml", line 435, characters 18-35
  Called from Stdlib__List.map in file "list.ml", line 85, characters 15-19
  Called from Eva__Iterator.Make_Dataflow.process_vertex in file "plugins/eva/src/engine/iterator.ml", line 437, characters 18-60
  Called from Eva__Iterator.Make_Dataflow.iterate_element in file "plugins/eva/src/engine/iterator.ml", line 484, characters 13-31
  Called from Stdlib__List.iter in file "list.ml", line 114, characters 12-15
  Called from Eva__Iterator.Make_Dataflow.iterate_list in file "plugins/eva/src/engine/iterator.ml" (inlined), line 481, characters 4-31
  Called from Eva__Iterator.Make_Dataflow.compute in file "plugins/eva/src/engine/iterator.ml", line 538, characters 6-32
  Called from Eva__Iterator.Make.compute.compute in file "plugins/eva/src/engine/iterator.ml", line 633, characters 20-39
  Called from Eva__Signal.protect in file "plugins/eva/src/engine/signal.ml", line 66, characters 6-10
  Re-raised at Eva__Signal.protect in file "plugins/eva/src/engine/signal.ml", line 71, characters 4-47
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
[kernel] Plug-in eva aborted: internal error (non-scalar type struct S).
  
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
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

1. **Dropped clobbered set (`plugins/eva/src/domains/cvalue/builtins.ml`, lines 258 to 273; `plugins/eva/src/engine/compute_functions.ml`, lines 155 to 166):** `compute_builtin` runs `Spec.compute_using_specification`, which populates `final_state`'s clobbered set, then extracts only the `Cvalue.Model.t` via `get_cvalue_or_top final_state` (dropping `final_clob`). `Builtins.process_result` initializes a fresh `Locals_scoping.bottom ()`, and `Engine.Dom.set Cvalue_domain.State.key cvalue_state final_state` overwrites the `Cvalue_domain` component (both model and clobbered set) with that empty clobbered set. When `helper` leaves scope, `make_escaping_fundec` does not see `g` in the clobbered set.
2. **Function-type typedef crash and extra-argument abort (`plugins/eva/src/domains/cvalue/builtins.ml`, lines 149 to 164, 248 to 256, and 283 to 300):** `inconsistent_builtin_typ` matches `(Kernel_function.get_type kf).tnode` directly instead of calling `Ast_types.C.unroll_node`, reaching `| _ -> assert false` at line 164 on `TNamed _`. In `compute_arguments`, `list @ rest` appends `call.rest` unconditionally even when `call.kf` is non-variadic and `call.rest` only holds trailing arguments from an incompatible-but-accepted function-pointer call, causing the builtin to raise `Invalid_nb_of_args` and abort Eva at line 298.
3. **`Frama_C_assert` on non-scalar arguments (`plugins/eva/src/domains/cvalue/builtins_misc.ml`, lines 11 to 42):** `Frama_C_assert` is registered without an expected type and checks `V.is_zero arg` then `V.contains_zero arg`, falling through to `Frama_C_assert: true` in the `else` branch. Passing an uninitialized struct transfers via `Copy` with `v = Bottom`, which `compute_arguments` maps to `Cvalue.V.bottom`; both `V.is_zero` and `V.contains_zero` are false on bottom, so `Frama_C_assert` reports true with zero alarms. Passing a struct containing zero enters `contains_zero` and calls `Cvalue_queries.reduce` -> `Eva_ast_builder.zero_typed`, raising `Self.fatal "non-scalar type struct S"` (exit code 4).

**Fix.**

1. Pass `final_clob` (from `Engine.Dom.get Cvalue_domain.State.key final_state`) into `Builtins.apply_builtin` / `process_result`, or merge `final_clob` with the builtin's clobbered set when updating `Cvalue_domain.State.key` in `compute_builtin` (at minimum for `Result` builtins that rely on the specification's `assigns`).
2. Use `Ast_types.C.unroll_node (Kernel_function.get_type kf)` in `inconsistent_builtin_typ`. In `compute_arguments` (or `apply_builtin`), only append `call.rest` when `call.kf` is variadic (or fall back to `compute_using_specification` if `call.rest <> []` for a non-variadic builtin).
3. Register `Frama_C_assert` with an expected scalar type (or check `Ast_types.C.is_scalar arg_exp.typ` in `frama_C_assert`), and guard against `Cvalue.V.is_bottom arg` before entering the `else` branch.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
