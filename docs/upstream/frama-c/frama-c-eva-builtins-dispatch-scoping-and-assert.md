# Eva Builtins: Dropped Clobbered Set, Function-Typedef Crash, Extra-Arg Abort, and Frama_C_assert Struct Bugs

- **Package:** `198`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Two soundness bugs (CLI C99), two crashes (CLI `Assert_failure` exit 125 and `Self.fatal` exit 4), and one spurious abort (CLI exit 1)
- **Affected version:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins.ml` (`inconsistent_builtin_typ`, lines 149–164; `compute_arguments`, lines 248–256; `process_result`, lines 258–281; `apply_builtin`, lines 283–300), `plugins/eva/src/engine/compute_functions.ml` (`compute_builtin`, lines 145–168), and `plugins/eva/src/domains/cvalue/builtins_misc.ml` (`frama_C_assert`, lines 11–42)
- **Filing text:** [`./filing/198-eva-builtins-dispatch-scoping-and-assert-issue.md`](./filing/198-eva-builtins-dispatch-scoping-and-assert-issue.md)
- **Reproducer:** [`./repro/198-eva-builtins-dispatch-scoping-and-assert.sh`](./repro/198-eva-builtins-dispatch-scoping-and-assert.sh) ([`clobbered.c`](./repro/198-eva-builtins-dispatch-scoping-and-assert-clobbered.c), [`typedef.c`](./repro/198-eva-builtins-dispatch-scoping-and-assert-typedef.c), [`extra-args.c`](./repro/198-eva-builtins-dispatch-scoping-and-assert-extra-args.c), [`uninit.c`](./repro/198-eva-builtins-dispatch-scoping-and-assert-uninit.c), [`struct.c`](./repro/198-eva-builtins-dispatch-scoping-and-assert-struct.c))
- **Patch:** [`./patches/198-eva-builtins-dispatch-scoping-and-assert.patch`](./patches/198-eva-builtins-dispatch-scoping-and-assert.patch) (MR text: [`./filing/198-eva-builtins-dispatch-scoping-and-assert-mr.md`](./filing/198-eva-builtins-dispatch-scoping-and-assert-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#151`, `#152`, `#153`

## Diagnosis

1. **`Builtins.process_result` drops `Locals_scoping.clobbered_set` for `Result` builtins (`#151`, CLI C99 soundness):**
   - `Compute_functions.compute_builtin` (`compute_functions.ml:145-166`) runs `Spec.compute_using_specification` (populating `final_state`'s clobbered set), then extracts only the `Cvalue.Model.t` via `Engine.Dom.get_cvalue_or_top final_state`, discarding `final_clob`.
   - `Builtins.process_result` (`builtins.ml:258-273`) allocates a fresh `Locals_scoping.bottom ()` and returns `(state, clob)`. `compute_builtin` writes that pair back with `Engine.Dom.set Cvalue_domain.State.key cvalue_state final_state`, erasing the specification's clobbered bases.
   - Under `-eva-builtin my_offset:Frama_C_offset`, `local` escapes `helper` into `g` with zero `locals-escaping` warning and zero `assert !\dangling(&g);` alarm (whereas without `-eva-builtin`, both are emitted).

2. **`Builtins.inconsistent_builtin_typ` `Assert_failure` on function-type typedefs and `compute_arguments` extra-args abort (`#152`, CLI C99 crash & abort):**
   - `inconsistent_builtin_typ` (`builtins.ml:153-164`) matches `(Kernel_function.get_type kf).tnode` without calling `Ast_types.C.unroll_node`, hitting `| _ -> assert false` at line 164 (exit code 125) on `typedef void free_fn(void *); free_fn my_free;` with `-eva-builtin my_free:Frama_C_free`.
   - `compute_arguments` (`builtins.ml:248-256`) unconditionally concatenates `list @ rest`, even for non-variadic builtins reached through an incompatible-but-accepted function pointer (`void *(*fp)(size_t, int) = ... (void *(*)(size_t, int))&malloc; fp(16, 42);`). Under default `-eva-builtins-auto`, `apply_builtin` aborts Eva with `Invalid number of arguments for builtin malloc: 1 expected, 2 found` (exit code 1), whereas `-eva-no-builtins-auto` succeeds cleanly.

3. **`Frama_C_assert` false-true on uninitialized structs and `Self.fatal` crash on structs containing zero (`#153`, CLI C99 soundness & crash):**
   - `Frama_C_assert` (`builtins_misc.ml:11-42`) is registered with `~typ:None` and tests `Cvalue.V.is_zero arg` then `Cvalue.V.contains_zero arg`, falling through to `Frama_C_assert: true` in the `else` branch.
   - An uninitialized `struct S s1` transfers via `Copy` with value `Bottom`, mapped by `compute_arguments` (`builtins.ml:251`) to `Cvalue.V.bottom`. Because both `V.is_zero` and `V.contains_zero` return `false` on bottom, `Frama_C_assert(s1)` prints `Frama_C_assert: true` with zero alarms.
   - A struct containing zero (`struct S s2 = { 0, 1 }`) enters `contains_zero` and calls `Cvalue_queries.reduce` -> `Eva_ast_builder.normalize_condition` -> `zero_typed`, aborting with `Self.fatal "non-scalar type struct S"` (exit code 4).

## Formal Witness Reference

Refuted against specifications in `eva-infra-verified/rocq/NegativeWitnesses.v` (`refute_builtins_result_drops_clobbered`, `refute_builtins_typedef_fn_and_extra_args`, `refute_builtins_misc_assert_struct`).

## Duplicate Search

Checked [`./README.md`](./README.md) (including packages `154`–`161` and `165`–`184`; note `167` is a distinct `clobbered_set` defect in `Cvalue_domain.finalize_call` recursion and `frama_c_memset` in `builtins_memory.ml`, whereas `198` is in `Builtins.process_result` / `Compute_functions.compute_builtin`) and searched `pub/frama-c` issues and merge requests (all states, read-only `glab api`, 2026-12-08) for `inconsistent_builtin_typ`, `Frama_C_assert`, `process_result`, `builtins_misc`, and `locals-escaping`. Zero duplicates found.

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- [`./repro/198-eva-builtins-dispatch-scoping-and-assert.sh`](./repro/198-eva-builtins-dispatch-scoping-and-assert.sh) exits `1` before the patch (`RESULT: bug present (clob=0, typedef=0, xargs=0, uninit=0, struct=0)`) and exits `0` after installing [`./patches/198-eva-builtins-dispatch-scoping-and-assert.patch`](./patches/198-eva-builtins-dispatch-scoping-and-assert.patch) (`RESULT: fixed`).
- Regression test `dispatch_scoping_and_assert.c` (5 configurations) fails on unpatched `master` and passes with the patch; `plugins/eva/tests/{builtins,value,float,utils}` pass with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes. Stacks cleanly with packages `196` and `197`.
