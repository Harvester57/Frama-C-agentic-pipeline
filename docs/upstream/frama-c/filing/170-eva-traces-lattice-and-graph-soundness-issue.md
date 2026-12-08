# [Eva] Traces domain lattice inclusion, join, origin identity, and backward epsilon-path defects

<!-- Everything below this line is the issue description. -->

### Summary

The experimental Eva traces domain (`-eva-domains traces`, `plugins/eva/src/domains/traces_domain.ml`)
contains five related soundness and crash defects in its lattice and graph core:

1. `Loops.is_included` on `Base` ignores graph inclusion, causing `Traces.join` to silently drop
   reachable branch traces (the regenerated `Eva.Traces_domain` project narrows `g_x` from
   `{0; 1; 2; 3}` to `{0; 1; 2}`).
2. `Traces.is_included` does not handle the `Traces.top` sentinel, returning false for
   `D.is_included (D.empty ()) D.top` and `D.is_included s D.top`.
3. `Loops.is_included` and `join_loops` on mixed `UnrollLoop`/`OpenLoop` states ignore the open
   loop's current-iteration edges, causing `leave_loop` to force unrolled paths through the open
   loop's body and drop valid traces.
4. `Traces.join` aborts with an `Assert_failure` crash (exit status 125) under
   `-eva-domains-function traces:f` because `add_trans` allocates `all_edges_ever_created` lazily
   per branch on `Traces.empty`, triggering `not_same_origin`.
5. `Traces.copy_edges` emits backward-numbered `Msg "join"` edges (such as `83 -> join -> 80`),
   violating the `Node.compare current stop <= 0` monotonicity assumption in `Graph.epsilon_path`.

### Steps to reproduce the issue

**1. `Loops.is_included` on `Base` drops a concrete branch (`base_join.c`):**

```c
int g_x;
void main(int a, int b, int n) {
  int i = 0, x = 0, k = (a == 0);
  while (i < n) {
    /*@ split k; */
    if (b) { x = 1; } else { if (k == 0) x = 2; else x = 3; }
    if (i == 0) break;
    i++;
  }
  g_x = x;
}
```

```sh
frama-c -no-unicode -eva -eva-domains traces -eva-no-traces-unroll-loop \
  -eva-msg-key d-traces -eva-traces-project base_join.c \
  -then-on Eva.Traces_domain -eva -eva-domains cvalue
```

**2. `Traces.join` `not_same_origin` crash under `-eva-domains-function` (`origin.c`):**

```c
void f(void) {
  if ((unsigned long)&f > 100UL) { int a = 1; (void)a; } else { int b = 2; (void)b; }
}
void main(void) { f(); }
```

```sh
OCAMLRUNPARAM=b frama-c -no-unicode -debug 1 -eva -eva-domains-function traces:f origin.c
```

**3. Backward `Msg "join"` edge violating `Graph.epsilon_path` (`epsilon.c`):**

```c
void main(int a, int b, int n) {
  int i = 0, x = 0;
  while (i < n) {
    if (a) { i++; if (i < 100) continue; x = 1; } else { x = 2; }
    if (b) break;
    i++;
  }
  (void)x;
}
```

```sh
frama-c -no-unicode -eva -eva-domains traces -eva-msg-key d-traces epsilon.c
```

**4. `Traces.is_included` with `top`, `UnrollLoop`/`OpenLoop` inclusion and join, and direct `D.join` crash (`api.c` and `repro_lattice.ml`):**

`api.c`:

```c
int main(void) {
  int v1 = 0, v2 = 0, v3 = 0;
  while (v1 < 1) { v1++; }
  return v1 + v2 + v3;
}
```

`repro_lattice.ml`:

```ocaml
let has_path_with_v3_without_v2 ~v2_id ~v3_id st =
  let module TD = Eva__Traces_domain in
  let start_n = TD.start st in
  let cur_n, g =
    let rec cur = function
      | TD.Base (c, g) -> (c, g)
      | TD.OpenLoop (_, _, _, c, g, _) -> (c, g)
      | TD.UnrollLoop (_, l) -> cur l
    in
    cur (TD.current st)
  in
  let has_var id = function
    | TD.EnterScope (_, vs) -> List.exists (fun v -> v.Cil_types.vid = id) vs
    | _ -> false
  in
  let visited = Hashtbl.create 32 in
  let rec dfs n seen_v3 =
    let key = (TD.Node.hash n, seen_v3) in
    if Hashtbl.mem visited key then false
    else begin
      Hashtbl.add visited key ();
      if TD.Node.equal n cur_n && seen_v3 then true
      else
        let succs = try TD.Graph.find n g with Not_found -> [] in
        List.exists (fun e ->
          if has_var v2_id e.TD.edge_trans then false
          else dfs e.TD.edge_dst (seen_v3 || has_var v3_id e.TD.edge_trans)
        ) succs
    end
  in
  dfs start_n false

let run () =
  let kf, _ = Globals.entry_point () in
  let fd = Kernel_function.get_definition kf in
  let v1, v2, v3 =
    match fd.Cil_types.slocals with
    | a :: b :: c :: _ -> (a, b, c)
    | _ -> failwith "need 3 locals"
  in
  let stmt1 =
    List.find
      (fun s -> match s.Cil_types.skind with Cil_types.Loop _ -> true | _ -> false)
      fd.Cil_types.sallstmts
  in
  let module D = Eva__Traces_domain.D in

  (* Case 2: Traces.is_included ignores Traces.top *)
  let emp = D.empty () in
  let s1 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] emp in
  Format.printf "[top] is_included(empty,top)=%b is_included(s1,top)=%b is_included(top,top)=%b@."
    (D.is_included emp D.top) (D.is_included s1 D.top) (D.is_included D.top D.top);

  (* Case 3: UnrollLoop <= OpenLoop and join_loops *)
  Eva__Parameters.TracesUnrollLoop.set true;
  let u_ent = D.enter_loop stmt1 s1 in
  let o_ent = D.widen kf stmt1 u_ent u_ent in
  let o_body = D.enter_scope (Eva__Abstract_domain.Local kf) [v2] o_ent in
  let u_b2 = D.enter_scope (Eva__Abstract_domain.Local kf) [v3] u_ent in
  let after_leave = D.leave_loop stmt1 (D.join u_b2 o_body) in
  Format.printf "[unroll-open] is_included(u_ent,o_body)=%b preserves_v3_without_v2=%b@."
    (D.is_included u_ent o_body)
    (has_path_with_v3_without_v2 ~v2_id:v2.Cil_types.vid ~v3_id:v3.Cil_types.vid after_leave);

  (* Case 4 (OCaml API): Traces.join not_same_origin crash *)
  (try
     let b1 = D.enter_scope (Eva__Abstract_domain.Local kf) [v1] (D.empty ()) in
     let b2 = D.enter_scope (Eva__Abstract_domain.Local kf) [v2] (D.empty ()) in
     ignore (D.join b1 b2);
     Format.printf "[origin] join succeeded@."
   with exn ->
     Format.printf "[origin] CRASH %s@." (Printexc.to_string exn))

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel \
  repro_lattice.ml -o repro_lattice.cmxs
frama-c -no-unicode -load-module ./repro_lattice.cmxs api.c
```

### Expected behaviour

1. On `base_join.c`, the trace graph must retain `Assign: x = 3` (just as it does when running
   without `-eva-no-traces-unroll-loop`), and re-analyzing the regenerated `Eva.Traces_domain`
   project must compute `g_x IN {0; 1; 2; 3}` rather than dropping 3.
2. On `origin.c`, `frama-c -eva -eva-domains-function traces:f origin.c` should complete normally
   with exit status 0 instead of raising `Assert_failure`.
3. On `epsilon.c`, `Graph.epsilon_path` should work soundly on every `Msg "join"` edge produced by
   `copy_edges` (either by removing the node-order assumption and using a visited set in
   `epsilon_path`, or by preserving monotonic node numbering across `copy_edges`).
4. In `repro_lattice.ml`:
   - `D.is_included emp D.top` and `D.is_included s1 D.top` must both return true.
   - `D.is_included u_ent o_body` must return false (because `o_body` requires `v2`), and
     `leave_loop (join u_b2 o_body)` must preserve a path executing `v3` without executing `v2`.
   - `D.join b1 b2` should join soundly (or widen to `top` when origins differ) without crashing.

### Actual behaviour

All five defects reproduce identically on `master` (`438c6df4`) and 34.0~beta (Selenium).

**1. `base_join.c` (exit status 0, branch `x = 3` silently dropped):**

```text
[kernel] Parsing base_join.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g_x IN {0}
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  g_x IN {0; 1; 2; 3}
  i IN {0}
  x IN {0; 1; 2; 3}
  k IN {0; 1}
[eva:d-traces] Trace domains:
 start: 0; globals = g_x; main_formals = a, b, n;
 {[ 0 -> initialize variable: g_x -> 1
    1 -> initialize formal variable using type
n -> 2
    2 -> initialize formal variable using type
b -> 3
    3 -> initialize formal variable using type
a -> 4
    4 -> EnterScope: i x k -> 5
    5 -> initialize variable: i -> 6
    6 -> Assign: i = 0 -> 7
    7 -> initialize variable: x -> 8
    8 -> Assign: x = 0 -> 9
    9 -> initialize variable: k -> 10
    10 -> Assign: k = a == 0 -> 11
    11 -> enter_loop -> 12
    12 -> Assume: i < n true -> 26; Assume: i < n false -> 38
    26 -> Assume: b true -> 27; Assume: b false -> 31
    27 -> Assign: x = 1 -> 28
    28 -> join -> 29
    29 -> Assume: i == 0 true -> 30
    30 -> leave_loop -> 34
    31 -> Assume: k == 0 true -> 32
    32 -> Assign: x = 2 -> 33
    33 -> join -> 29
    34 -> Assign: g_x = x -> 41
    38 -> leave_loop -> 39
    39 -> Assign: g_x = x -> 40
    40 -> join -> 44
    41 -> join -> 44 ]} at 44
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g_x IN {0}
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  g_x IN {0; 1; 2}
```

(Without `-eva-no-traces-unroll-loop`, the trace graph includes `19 -> Assign: x = 3 -> 20`.)

**2. `origin.c` (exit status 125, `Assert_failure` at `traces_domain.ml:703`):**

```text
[kernel] Parsing origin.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[kernel] Unexpected error (File "plugins/eva/src/domains/traces_domain.ml", line 703, characters 38-44: Assertion failed).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace (origin.c, exit status 125)</summary>

```text
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised at Eva__Traces_domain.Traces.join in file "plugins/eva/src/domains/traces_domain.ml", line 703, characters 38-50
  Called from Eva__Domain_builder.Restrict.make_join.(fun) in file "plugins/eva/src/domains/domain_builder.ml", line 407, characters 44-54
  Called from Eva__Domain_product.Make.join in file "plugins/eva/src/domains/domain_product.ml", line 49, characters 27-51
  Called from Eva__Partition.MakeFlow.join_duplicate_keys.aux in file "plugins/eva/src/partitioning/partition.ml", line 809, characters 27-57
  Called from Eva__Trace_partitioning.Make.join in file "plugins/eva/src/partitioning/trace_partitioning.ml", line 270, characters 17-53
  Called from Eva__Iterator.Make_Dataflow.update_vertex in file "plugins/eva/src/engine/iterator.ml", line 400, characters 15-48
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
```

</details>

**3. `epsilon.c` (exit status 0, emits backward `83 -> join -> 80` edge in the final trace graph):**

```text
[kernel] Parsing epsilon.c (with preprocessing)
[eva:experimental] Warning: The traces domain is experimental.
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva:partition] epsilon.c:3: starting to merge loop iterations
[eva:alarm] epsilon.c:6: Warning: signed overflow. assert i + 1 <= 2147483647;
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  i IN [0..2147483647]
  x IN {0; 1; 2}
[eva:d-traces] Trace domains:
...
    79 -> join -> 80
    80 -> Assume: b true -> 81
    81 -> leave_loop -> 84
    82 -> Assign: x = 2 -> 83
    83 -> join -> 80
    84 -> join -> 88
    86 -> leave_loop -> 87
    87 -> join -> 88
    88 -> initialize variable: tmp -> 89
    89 -> Assign: tmp = x -> 90 ]} at 90
```

**4. `repro_lattice.ml` on `api.c`:**

```text
[kernel] Parsing api.c (with preprocessing)
[top] is_included(empty,top)=false is_included(s1,top)=false is_included(top,top)=true
[unroll-open] is_included(u_ent,o_body)=true preserves_v3_without_v2=false
[origin] CRASH File "plugins/eva/src/domains/traces_domain.ml", line 703, characters 38-44: Assertion failed
```

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`-eva-domains traces`, `Traces_domain`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** All five defects reside in `plugins/eva/src/domains/traces_domain.ml` (verified on commit `438c6df4`):

1. **Missing graph check in `Loops.is_included` (lines 357-358, 700-701).** The `Base` case checks
   only `Graph.epsilon_path c1 c2 g2` and omits `Graph.is_included g1 g2`. When `Traces.join`
   short-circuits on `is_included c1 c2` (lines 700-701), any edges present in `g1` but absent from
   `g2` are discarded.
2. **Missing `top` guard in `Traces.is_included` (lines 352-358, 542, 674-681).** `Traces.top` uses
   the sentinel `Base (Node.dumb, Graph.empty)` with `Node.dumb = -1`, while `Traces.is_included`
   checks neither `c2 == top` nor `c1 == top`, causing `Graph.epsilon_path c1 (-1) empty` to return
   false for every normal node `c1 >= 0`.
3. **Unsound `UnrollLoop`/`OpenLoop` inclusion and join (lines 376-377, 504-509).**
   `Loops.is_included` on `(UnrollLoop (_, l1), OpenLoop (_, _, _, _, _, l2))` ignores `(last, c, g)`.
   Symmetrically, `join_loops` joins only `l1` and `l2` and keeps the `OpenLoop`'s `(s, last, c, g)`
   unchanged, so leaving the loop replays the `OpenLoop` current iteration after the `UnrollLoop`
   branch as well.
4. **Lazy `all_edges_ever_created` allocation on singleton `empty` (lines 541, 643, 683-687, 703).**
   `D.empty ()` returns the single module-level `Traces.empty` value; `add_trans` allocates a fresh
   `all_edges_ever_created` ref via `new_empty ()` only on the first transition. Under
   `-eva-domains-function traces:f`, two branches starting from `empty` each allocate distinct
   refs, failing the physical-equality check `c1.all_edges_ever_created != c2.all_edges_ever_created`
   in `not_same_origin` and hitting `assert false` at line 703.
5. **Non-monotonic `copy_edges` numbering vs. `Graph.epsilon_path` (lines 278-290, 646-672).**
   `copy_edges` allocates target node IDs in DFS visit order, so a second branch merging into an
   already-visited join node emits `u -> Msg "join" -> v` with `u > v` (such as `83 -> join -> 80`).
   `Graph.epsilon_path` guards recursion with `Node.compare current stop <= 0` (line 281) and
   therefore refuses to traverse such backward epsilon edges.

**Fix.**

1. In `Loops.is_included`, check `Graph.is_included g1 g2 && Graph.epsilon_path c1 c2 g2` for the
   `Base` case.
2. In `Traces.is_included`, return true immediately when `c2 == top` and false when `c1 == top`
   (and `c2 != top`).
3. For `(UnrollLoop, OpenLoop)`, require `c` to be epsilon-reachable from `s` (or return false in
   `is_included` when `g` is non-empty), and in `join_loops` either promote the `UnrollLoop` branch
   into an `OpenLoop` with an epsilon path bypassing `g` or return `top` when loop states diverge.
4. Allocate fresh origin state in `D.empty ()` (or initialize `all_edges_ever_created` before
   branching in restricted domains) and fall back to `top` rather than `assert false` when
   `not_same_origin` holds in `Traces.join`.
5. Replace the `Node.compare current stop <= 0` termination guard in `Graph.epsilon_path` with a
   visited `Node.Set` so arbitrary backward `Msg` edges are traversed safely without cycling.

The analysis was prepared with LLM assistance; I reviewed it and ran all reproducers described
above.
