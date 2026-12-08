# Upstream Frama-C & E-ACSL Bug Reports

- **Upstream Directory Index:** [`../README.md`](../README.md)
- **Master Issue Catalog & Validation History:** [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md)
- **Dedicated Reporting & Filing Skill:** [`../../../skills/upstream-bug-report/SKILL.md`](../../../skills/upstream-bug-report/SKILL.md) (`/upstream-bug-report`)
- **Upstream Guidelines:** [Frama-C Guidelines for reporting bugs](https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs) (enforced by `python tools/upstream_audit/file_upstream.py check`)

This folder holds everything needed to report the Frama-C bugs the pipeline found to
[`pub/frama-c`](https://git.frama-c.com/pub/frama-c/-/issues) (and MetAcsl bugs to
[`pub/meta`](https://git.frama-c.com/pub/meta/-/issues)): one long analysis draft per bug, and a
**filing package** per bug:

- [`./filing/`](./filing/README.md): paste-ready GitLab issue and merge-request texts (validated against upstream's guidelines by [`../../../tools/upstream_audit/file_upstream.py`](../../../tools/upstream_audit/file_upstream.py) `check`);
- [`./repro/`](./repro/README.md): standalone reproducers;
- [`./patches/`](./patches/README.md): `git format-patch` files.

Invoke `/upstream-bug-report` whenever drafting, reviewing, validating, or filing an upstream Frama-C or MetAcsl bug report.

The former `./pub-frama-c_work_items_2026-11-09.csv` snapshot (202 upstream items open on 2026-11-09) has been pruned to a git-history stub. Always deduplicate against the live `pub/frama-c` tracker instead.

---

## Status update (2026-12-08)

This section is newer than the ones below and wins where they differ.

- **Drafted, validated, and opened 15 Tier 1 self-contained MRs (`185`–`199` -> `!115`–`!129`, linked to [#2836](https://git.frama-c.com/pub/frama-c/-/work_items/2836), no duplicate issues; plus `200` drafted issue-only pending separate `#198` work; consolidating 65 unique live defects from `Rte_core`, `Cil_core`, `WpQed_core`, `EvaInfra_core`, `LogicEvalExt_core`, and `Equality_core` GH `#198`):**
  every defect reproduced offline on upstream `master` `438c6df4c2` (`35.0~~dev (Bromine)`, `framac-dropin-src:local`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7, Alt-Ergo 2.6.4, Z3 4.13.3, CVC5 1.1.2), each with a long analysis draft, standalone POSIX `sh` reproducer (exiting 1 on unpatched `master`, 0 once fixed), and paste-ready GitLab issue text passing `file_upstream.py check` with 0 errors and 0 warnings (verbatim `OCAMLRUNPARAM=b` / `-debug 1` backtraces included for all OCaml crashes). All 15 patches `185`–`199` carry regression tests failing on unpatched `master` and passing with the patch, pass `./dev/check-files.sh -p HEAD~1` with zero file-mode changes, pass their touched upstream test suites, stack cleanly together (`15/15`) via `git am --3way --keep-non-patch` on `438c6df4c2`, and were pushed to `Harvester57/frama-c` and opened as `!115`–`!129` (`Related to #2836.`, verified read-back + commit/file counts + GFM rendering). Live read-only `glab api` deduplication against `pub/frama-c` (2026-12-08) found 0 duplicates for the 65 packaged defects and caught 2 exact duplicates from `Cil_core` that are already covered by open MRs (`GH #202` = package `80`/`!92`, `GH #211` = package `57`/`!72`):
  - **RTE (2 packages, 6 defects: `185`–`186` -> `!115`–`!116`):**
    - **`185` ([`!115`](https://git.frama-c.com/pub/frama-c/-/merge_requests/115), `185-rte-float-to-int-typedef-enum-and-real-sum`, RTE soundness, ISO C99):** [`./frama-c-rte-float-to-int-typedef-enum-and-real-sum.md`](./frama-c-rte-float-to-int-typedef-enum-and-real-sum.md) — consolidates 3 `float_to_int` soundness bugs (`Rte.float_to_int_assertion` and `Visit` omitting alarms on `TNamed` typedefs like `int32_t`/`uint8_t` and `TEnum` targets, and `Alarms.create_predicate` using exact real arithmetic so WP Qed proves overflowing `(int)(a + 64.0f)` casts valid).
    - **`186` ([`!116`](https://git.frama-c.com/pub/frama-c/-/merge_requests/116), `186-rte-zero-length-array-and-constant-shift`, RTE soundness, precision & crash, ISO C99 / GNU):** [`./frama-c-rte-zero-length-array-and-constant-shift.md`](./frama-c-rte-zero-length-array-and-constant-shift.md) — consolidates 3 array/shift bugs (`Rte.lval_assertion`/`valid_index` omitting upper bound and `\valid` fallback on GNU zero-length arrays of `Var` hosts, `Rte.shift_overflow_assertion` flagging `INT_MAX << 0`/`UINT_MAX << 0` as `guaranteed RTE` via `>=` vs `>`, and uncaught `Z.Overflow` exit 125 on constant shift counts >= 2^62).
  - **Kernel / CIL (4 packages, 11 unique defects: `187`–`190` -> `!117`–`!120`; `GH #202` = dup of `80`/`!92`, `GH #211` = dup of `57`/`!72`):**
    - **`187` ([`!117`](https://git.frama-c.com/pub/frama-c/-/merge_requests/117), `187-kernel-cil-constfold-ub-float-and-logic`, Kernel CIL soundness, ISO C99):** [`./frama-c-kernel-cil-constfold-ub-float-and-logic.md`](./frama-c-kernel-cil-constfold-ub-float-and-logic.md) — consolidates 4 `Cil.constFold`/`constFoldBinOp` bugs (`cil.ml`): signed UB overflow/shift wrapping under `-constfold`, absorbing rules dropping UB operands and accepting `enum { E = 0*(1/0) }`, 64-bit int-to-`float` cast double-rounding through `double` in default mode, and `-keep-logical-operators -constfold` folding `&&`/`||` without 0/1 normalization.
    - **`188` ([`!118`](https://git.frama-c.com/pub/frama-c/-/merge_requests/118), `188-kernel-cil-substitute-const-globals`, Kernel CIL soundness, ISO C99):** [`./frama-c-kernel-cil-substitute-const-globals.md`](./frama-c-kernel-cil-substitute-const-globals.md) — consolidates 2 `Substitute_const_globals` bugs under `-constfold` (`substitute_const_globals.ml`): `find_replace` replacing non-constant and out-of-bounds `const` array reads by 0, and `vglob` folding reads of `const volatile` globals to their initializer.
    - **`189` ([`!119`](https://git.frama-c.com/pub/frama-c/-/merge_requests/119), `189-kernel-cil-packed-bitfields-and-designated-init`, Kernel CIL soundness, ISO C99 / GCC ABI):** [`./frama-c-kernel-cil-packed-bitfields-and-designated-init.md`](./frama-c-kernel-cil-packed-bitfields-and-designated-init.md) — consolidates 2 default-mode layout/init bugs: `Cil.offsetOfFieldAcc_GCC` using byte alignment on `packed` struct bit-fields (differing from GCC/Clang), and `Cabs2cil.doInit` retaining stale element values when a designated brace initializer follows an element designator.
    - **`190` ([`!120`](https://git.frama-c.com/pub/frama-c/-/merge_requests/120), `190-kernel-cil-valid-c99-rejected`, Kernel CIL front-end rejection, ISO C99):** [`./frama-c-kernel-cil-valid-c99-rejected.md`](./frama-c-kernel-cil-valid-c99-rejected.md) — consolidates 3 valid ISO C99 rejections in `cabs2cil.ml`: multi-designator union initializers, `sizeof(int[f()])` VLA size containing a call, and `!` as LHS of `&&`/`||` in integer constant expressions.
  - **WP / Qed (5 packages, 26 defects: `191`–`195` -> `!121`–`!125`):**
    - **`191` ([`!121`](https://git.frama-c.com/pub/frama-c/-/merge_requests/121), `191-wp-qed-term-acst-consequence-soundness`, WP Qed OCaml API soundness):** [`./frama-c-wp-qed-term-acst-consequence-soundness.md`](./frama-c-wp-qed-term-acst-consequence-soundness.md) — consolidates 3 `src/lib/qed/term.ml` bugs (`eq_symb`/`neq_symb` rewriting `Aset(m, k, v) = Acst(_, v0)` to `v = v0 /\ m = Acst(_, v0)`, `consequence_aux` calling `consequence_and` on `Or` and returning `e_false` on contradictory `Imply` premise, and `lc_alpha`/`rebuild` omitting recursion into `Acst(t, v)`).
    - **`192` ([`!122`](https://git.frama-c.com/pub/frama-c/-/merge_requests/122), `192-wp-cint-cmath-simplifier-soundness-and-crash`, WP Qed simplifiers soundness & crash):** [`./frama-c-wp-cint-cmath-simplifier-soundness-and-crash.md`](./frama-c-wp-cint-cmath-simplifier-soundness-and-crash.md) — consolidates 5 simplifier bugs in `Cmath.ml` and `Cint.ml` (`Cmath.builtin_pow` omitting `a > 0`, `Cint.smp_cmp_with_lsl` treating `Sign_val.non_zero` as positive, `Cint.smp_bitk_positive` omitting `k >= 0`, `Cint.smp_eq_with_lsl_cst` checking `is_negative` instead of `not is_positive`, and `Cint.smp_shift` raising uncaught `Z.Overflow` exit 125).
    - **`193` ([`!123`](https://git.frama-c.com/pub/frama-c/-/merge_requests/123), `193-wp-cfloat-and-why3-float-soundness-and-crash`, WP floating-point soundness & Why3 type error, IEEE 754 / ISO C99):** [`./frama-c-wp-cfloat-and-why3-float-soundness-and-crash.md`](./frama-c-wp-cfloat-and-why3-float-soundness-and-crash.md) — consolidates 6 WP float defects (`Cfloat`/`Qed.Term.e_float` collapsing `-0.0` to `+0.0`, `Cfloat.round` unconditionally rewriting `to_f32(of_f32 b)` to `b`, `cfloat.mlw` overflow-gap/`f32_to_f64`/`f64_to_f32` and 2-constructor `sign` axioms deriving `\false` plus `round_float`/`round_double` overflowing to infinity under `RTZ`/`RTN`/`RTP`, and `CodeSemantics` emitting ill-typed `Float32.t` vs `int` comparisons on `if (x)`, `!x`, and `x && y`).
    - **`194` ([`!124`](https://git.frama-c.com/pub/frama-c/-/merge_requests/124), `194-wp-memtyped-memloader-memaddr-soundness`, WP memory-model soundness & Why3 type-mismatch, ISO C99):** [`./frama-c-wp-memtyped-memloader-memaddr-soundness.md`](./frama-c-wp-memtyped-memloader-memaddr-soundness.md) — consolidates 8 defects across `term.ml` (`getmatrix` index reversal), `MemLoader.ml` (`set_builtin_get` OOB contradiction with `Array_*_framed`), `MemTyped.ml` (`Chunk.rank` `int128`/`float` collision, `s_valid` `OBJ` dropping length `n`, `Layout.fits` ignoring struct tail padding and conflating `T1**`/`T2**`, `Typed+cast` `Unsafe` severe warning upgrade on C99 `int`/`unsigned int`), and `MemAddr.ml` (`range` offset drop + `Vset` off-by-one, `phi_int_of_addr` missing pointer-width truncation).
    - **`195` ([`!125`](https://git.frama-c.com/pub/frama-c/-/merge_requests/125), `195-wp-memvar-and-typed-ref-soundness`, WP MemVar & Typed+ref soundness, ISO C99):** [`./frama-c-wp-memvar-and-typed-ref-soundness.md`](./frama-c-wp-memvar-and-typed-ref-soundness.md) — consolidates 4 `MemVar.ml` defects (`range_check` multiplying outer array dim into inner bounds, `loc_compare` returning `p_true` on `<` for distinct variables, `Typed+ref` applying `Cvalues.always_initialized` to `CREF` formal pointers, and `valid_base` omitting the `const` check on non-global variables).
  - **Eva Tier 1 Infrastructure, LogicEvalExt & Equality (5 packages, 22 defects: `196`–`199` -> `!126`–`!129`; `200` held):**
    - **`196` ([`!126`](https://git.frama-c.com/pub/frama-c/-/merge_requests/126), `196-eva-ast-and-eval-typ-soundness-crashes`, Eva AST & Scalar Types soundness & crashes, CLI + OCaml API):** [`./frama-c-eva-ast-and-eval-typ-soundness-crashes.md`](./frama-c-eva-ast-and-eval-typ-soundness-crashes.md) — consolidates 5 defects in `eva_ast_builder.ml`, `eva_ast_utils.ml`, and `eval_typ.ml` (`normalize_condition` inverting float order relations and dropping NaN, `need_cast` eliding pointer-alignment and int-to-pointer casts, `ik_attrs_range`/`range_lower_bound` crash on `FRAMA_C_BITFIELD_SIZE(0)`, `const_fold` unnormalized `LAnd`/`LOr` and `int64->float` double rounding, and `Build.field`/`Build.lval`/`refine_fun_ptr` crashes & qualifier mismatch).
    - **`197` ([`!127`](https://git.frama-c.com/pub/frama-c/-/merge_requests/127), `197-eva-queries-results-widen-and-annotations`, Eva Queries, Results, Widen & Annotations soundness & crashes, CLI + OCaml API):** [`./frama-c-eva-queries-results-widen-and-annotations.md`](./frama-c-eva-queries-results-widen-and-annotations.md) — consolidates 6 defects across `widen.ml`, `eva_annotations.ml`, `cvalue_queries.ml`, `eva_results.ml`, `results.ml`, `red_statuses.ml`, and `eval_annots.ml` (`Widen.dynamic_bases_of_lval` uncaught `Error_Top`, `SplitTermAnnotation` `\\cases` vs `\cases` codec collision, `Cvalue_queries.backward_location` collapsing initialized padded structs to `BOTTOM`, `Eva_results.get_results`/`set_results` dropping `Property.IPReachable`, `Results` `is_empty`/`consolidated`/`is_bottom`/`callee` bugs and `by_callstack(in_cvalue_state)` `Assert_failure`, and `Red_statuses.is_red` omitting `Kglobal` initializer alarms and `\at(_, L)` assertions).
    - **`198` ([`!128`](https://git.frama-c.com/pub/frama-c/-/merge_requests/128), `198-eva-builtins-dispatch-scoping-and-assert`, Eva Builtins soundness, dispatch & crashes, CLI C99):** [`./frama-c-eva-builtins-dispatch-scoping-and-assert.md`](./frama-c-eva-builtins-dispatch-scoping-and-assert.md) — consolidates 3 defects in `builtins.ml`, `compute_functions.ml`, and `builtins_misc.ml` (`Builtins.process_result` dropping `Locals_scoping.clobbered_set` for `Result` builtins, `inconsistent_builtin_typ` `Assert_failure` on function-type typedefs and `compute_arguments` aborting on function-pointer extra args, and `Frama_C_assert` reporting true with 0 alarms on uninitialized structs or crashing with `Self.fatal` on structs containing zero).
    - **`199` ([`!129`](https://git.frama-c.com/pub/frama-c/-/merge_requests/129), `199-eva-logic-eval-behaviors-freeable-and-minmax`, Eva LogicEvalExt soundness & crash, ISO C99):** [`./frama-c-eva-logic-eval-behaviors-freeable-and-minmax.md`](./frama-c-eva-logic-eval-behaviors-freeable-and-minmax.md) — consolidates 7 defects across `logic_inout.ml`, `transfer_logic.ml`, `eval_terms.ml`, `builtins_malloc.ml`, and `eval_op.ml` (`check_from` under-approximated assigns zone under `-from-verify-assigns`, `-eva-use-spec` hypothesis-free `ensures`, per-behavior `refine_active` unknown `assumes` distinct from `174`, `interp_annot` `for`-behavior raw `Invalid`, `\freeable` ignoring `free`, `\max`/`\min` real-body empty-subrange `Ival.project_float` crash exit 125, and `Eval_op.find_offsm_under` `\subset` soundness).
    - **`200` (`200-eva-equality-coop-eval-suppresses-dangling-alarms`, Eva Equality soundness, ISO C99, not filed):** [`./frama-c-eva-equality-coop-eval-suppresses-dangling-alarms.md`](./frama-c-eva-equality-coop-eval-suppresses-dangling-alarms.md) — `Equality_domain.coop_eval` (`equality_domain.ml:229-246`) discards oracle alarms and returns `Alarmset.none`, causing `Domain_product.merge` (`domain_product.ml:59-61`) to erase `cvalue`'s `!\dangling` UB alarms after `free()` or `leave_scope` (distinct from `129`–`131` and `184`).

---

## Status update (2026-12-07)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated 18 new Eva issue-only packages (`165`–`182`, consolidating 56 live defects from `InitScoping_core`, `Partitioning_core`, `Traces_core`, `LogicEval_core`, `Mthread_core`, `DomainProduct_core`, `BuiltinsFloat_core`, `EvalTransfer_core`, and `InoutSign_core`, not filed):**
  every defect reproduced identically offline on both `34.0~beta (Selenium)` (`framac-analysis:latest`) and upstream `master` `438c6df4` (`framac-master-audit:438c6df4`), each with a long analysis draft, standalone POSIX `sh` reproducer (exiting 1 on buggy `master` and `34.0~beta`, exiting 0 once fixed), and paste-ready GitLab issue text passing `file_upstream.py check` with 0 errors and 0 warnings (verbatim `OCAMLRUNPARAM=b` / `-debug 1` backtraces included for all crashes/internal errors). Zero duplicates found on the live `pub/frama-c` tracker (read-only search, 2026-12-07):
  - **`165` (`165-eva-init-union-volatile-lib-entry`, Eva Initialization soundness & crash, ISO C99, not filed):** [`./frama-c-eva-init-union-volatile-lib-entry.md`](./frama-c-eva-init-union-volatile-lib-entry.md) — consolidates 3 `initialization.ml` bugs (`initialize_var_zero_or_volatile` skipping volatile non-first union members, `initialize_var_lib_entry` pinning `const` union member over mutable sibling, and `Self.fatal` crash exit 4 on `const fc_mutable` `StrInit`).
  - **`166` (`166-eva-cvalue-init-special-float`, Eva Initialization soundness, ISO C99, not filed):** [`./frama-c-eva-cvalue-init-special-float.md`](./frama-c-eva-cvalue-init-special-float.md) — `Cvalue_init.initialize_var_using_type` (`cvalue_init.ml:108-112`) hardcodes `Fval.top_finite`, ignoring `-warn-special-float none` and `-warn-special-float nan`.
  - **`167` (`167-eva-clobbered-locals-recursion-memset`, Eva Scoping soundness, ISO C99, not filed):** [`./frama-c-eva-clobbered-locals-recursion-memset.md`](./frama-c-eva-clobbered-locals-recursion-memset.md) — consolidates 2 `clobbered_set` bugs (`Cvalue_domain.finalize_call`/`finalize_recursive_call` failing to rename `post_clob` copy bases on recursion, and `frama_c_memset` hardcoding `c_clobbered = bottom` in `builtins_memory.ml:572`).
  - **`168` (`168-eva-partitioning-store-and-flow-bugs`, Eva Partitioning soundness & non-termination, ISO C99, not filed):** [`./frama-c-eva-partitioning-store-and-flow-bugs.md`](./frama-c-eva-partitioning-store-and-flow-bugs.md) — consolidates 3 partitioning bugs (`Trace_partitioning.reset_store` leaving stale `store_index` under `-eva-hierarchical-convergence`, `flow_actions_v` disabling rationing on `Skip` annotations at WTO heads, and `find_next_branches` hanging without a visited set on `//@ split \cases`).
  - **`169` (`169-eva-widen-hints-logic-lval-crash`, Eva Widening crash, not filed):** [`./frama-c-eva-widen-hints-logic-lval-crash.md`](./frama-c-eva-widen-hints-logic-lval-crash.md) — `Widen_hints_ext.widen_hint_terms_of_terms` (`widen_hints_ext.ml:101`) raises uncaught `Logic_to_c.No_conversion` (exit 125) on `widen_hints` lvalues containing logic terms.
  - **`170` (`170-eva-traces-lattice-and-graph-soundness`, Eva Traces soundness & crash, not filed):** [`./frama-c-eva-traces-lattice-and-graph-soundness.md`](./frama-c-eva-traces-lattice-and-graph-soundness.md) — consolidates 5 lattice/graph bugs in `traces_domain.ml` (`Loops.is_included` on `Base` dropping branches, `Traces.is_included` ignoring `Traces.top`, `UnrollLoop`/`OpenLoop` join corruption, `not_same_origin` `Assert_failure` crash under `-eva-domains-function`, and `Graph.epsilon_path` rejecting backward-numbered `Msg "join"` edges).
  - **`171` (`171-eva-traces-loops-calls-post-analysis`, Eva Traces soundness, crash & non-termination, not filed):** [`./frama-c-eva-traces-loops-calls-post-analysis.md`](./frama-c-eva-traces-loops-calls-post-analysis.md) — consolidates 5 lifecycle bugs in `traces_domain.ml` (`-eva-traces-unify-loop` recursion divergence, `start_call` `EnterScope`-before-`Assign` shadowing recursive formals, `copy_edges` `Not_found` crash on empty `OpenLoop` exit, `enter_loop`/`incr_loop_counter`/`leave_loop`/`widen` `Top`/`Base` corruption/crashes, and `post_analysis` exit-4 abort on `Bottom`/`Top`).
  - **`172` (`172-eva-eval-terms-types-casts-crashes`, Eva ACSL soundness & crashes, ISO C99, not filed):** [`./frama-c-eva-eval-terms-types-casts-crashes.md`](./frama-c-eva-eval-terms-types-casts-crashes.md) — consolidates 5 term typing/cast bugs in `eval_terms.ml` (`~` on integer term at stale unsigned `etype`, `(_Bool)e` no-op on narrow unsigned, `\block_length` given `char*` `etype` crashing integer ops, float-to-int logic cast dropping out-of-range values, and integer logic var narrowed by real crashing `Ival`).
  - **`173` (`173-eva-eval-terms-predicate-reduction-soundness`, Eva ACSL soundness, ISO C99, not filed):** [`./frama-c-eva-eval-terms-predicate-reduction-soundness.md`](./frama-c-eva-eval-terms-predicate-reduction-soundness.md) — consolidates 7 predicate/set soundness bugs in `eval_terms.ml` (negated `\exists` positive reduction, `!\aligned` ignoring polarity, `\subset` reading may-be-empty as is-empty, `!\initialized` on half-initialized aggregate producing bottom, `\valid` on `const*` empty set returning false, `\valid{L}`/`\valid_read{L}` ignoring label `L`, and set comprehension non-empty under-approximation breaking `\separated`).
  - **`174` (`174-eva-transfer-logic-unknown-assumes-behavior`, Eva ACSL soundness, ISO C99, not filed):** [`./frama-c-eva-transfer-logic-unknown-assumes-behavior.md`](./frama-c-eva-transfer-logic-unknown-assumes-behavior.md) — `Transfer_logic` (`transfer_logic.ml`) emits raw `Invalid` status for a behavior postcondition whose `assumes` clause is `unknown`.
  - **`175` (`175-eva-mthread-register-lockset-and-hooks`, Eva Mthread soundness, ISO C99, not filed):** [`./frama-c-eva-mthread-register-lockset-and-hooks.md`](./frama-c-eva-mthread-register-lockset-and-hooks.md) — consolidates 4 Mthread register/lockset/CFG/hook bugs (`Mt_register.Make.update` strong update on imprecise sets, `Mt_domain.finalize_call`/`aux_mutex` retaining stale `Locked` on error/imprecise unlock, `Mt_cfg.update_cfg_contexts` reading `state_after` instead of `state_before`, and `Mt_analysis_hooks` dropping imprecise `thread_create`/`thread_start`).
  - **`176` (`176-eva-mthread-interferences-and-shared-vars`, Eva Mthread soundness, ISO C99, not filed):** [`./frama-c-eva-mthread-interferences-and-shared-vars.md`](./frama-c-eva-mthread-interferences-and-shared-vars.md) — consolidates 5 Mthread interference/shared-variable bugs (self-replicated threads never interfering, `Interference.is_included` ignoring access footprint, default `-mt-write-races=false` dropping write-only shared globals, escaped stack-local pointers ignored, and mutex unlock skipping `Interferences.inject` on non-Cvalue domains).
  - **`177` (`177-eva-domain-restrict-taint-and-cvalue-mode`, Eva Domain Restriction soundness & crash, ISO C99, not filed):** [`./frama-c-eva-domain-restrict-taint-and-cvalue-mode.md`](./frama-c-eva-domain-restrict-taint-and-cvalue-mode.md) — consolidates 2 `-eva-domains-function` bugs (`Taint_domain.logic_assign None` keeping stale untainted facts under `Restrict` no-write, and `abstractions.ml` accepting `cvalue` in `-eva-domains-function` causing false dead code on `f+r` or exit-4 abort on `f+w`).
  - **`178` (`178-eva-float-interval-pow-nan-and-builtins-crash`, Eva/Kernel Float Builtins soundness & crashes, ISO C99, not filed):** [`./frama-c-eva-float-interval-pow-nan-and-builtins-crash.md`](./frama-c-eva-float-interval-pow-nan-and-builtins-crash.md) — consolidates 3 float/builtin bugs (`Float_interval.pow` dropping C99 result 1 on `pow(NaN, y)` / `pow(x, NaN)`, `Frama_C_builtin_split` `Z.Overflow` crash at level `>= 2^62`, and `Frama_C_watch_value`/`Frama_C_watch_cardinal` internal fatal exit-4 abort on non-constant size/count).
  - **`179` (`179-eva-numerors-ieee754-rounding-error-soundness`, Eva Numerors soundness, ISO C99, not filed):** [`./frama-c-eva-numerors-ieee754-rounding-error-soundness.md`](./frama-c-eva-numerors-ieee754-rounding-error-soundness.md) — consolidates 2 `IEEE754.ml` rounding-error bugs (`machine_epsilon`/`machine_delta` comparing with `ulp` instead of smallest normal dropping errors below `2^-53`, and `is_linear_exact` checking Sterbenz/zero on real values instead of floating-point values).
  - **`180` (`180-eva-eval-transfer-bitfield-asm-f2u128`, Eva Evaluation & Transfer soundness & crash, ISO C99, not filed):** [`./frama-c-eva-eval-transfer-bitfield-asm-f2u128.md`](./frama-c-eva-eval-transfer-bitfield-asm-f2u128.md) — consolidates 3 evaluation/transfer bugs (`Equality_domain` recording truncating bitfield stores for wrong backward reduction, `written_formals` ignoring `asm` outputs so `gather_reduced_arguments` reduces caller actuals by overwritten formals, and `truncate_float_bound` `Z.Overflow` crash on float to `unsigned __int128`).
  - **`181` (`181-eva-inout-domain-calls-recursion-entry`, Eva Inout domain soundness, ISO C99, not filed):** [`./frama-c-eva-inout-domain-calls-recursion-entry.md`](./frama-c-eva-inout-domain-calls-recursion-entry.md) — consolidates 3 `inout_domain.ml` bugs (`start_call`/`finalize_call` dropping call argument and function-pointer reads, `finalize_call` ignoring recursion substitution and leaking `\copy` bases into sure outputs, and non-constant global initializers becoming entry-point sure outputs/inputs).
  - **`182` (`182-eva-hcexprs-signed-zero-hashcons`, Eva Hcexprs soundness, ISO C99, not filed):** [`./frama-c-eva-hcexprs-signed-zero-hashcons.md`](./frama-c-eva-hcexprs-signed-zero-hashcons.md) — `Hcexprs` (`hcexprs.ml`, `eva_ast_types.ml`) uses OCaml float `=` and hash-conses `a * -0.` and `a * -(-0.)` to one HCE, causing Equality to prove a true assertion invalid.
- **Drafted and validated 2 new Kernel/Eva issue-only packages (`183`–`184`, from live drop-in integration in `Frama-C-verification` GH `#180` and `#181`, not filed):**
  both reproduced offline on both `34.0~beta (Selenium)` (`framac-analysis:latest`) and upstream `master` `438c6df4` (`framac-dropin-src:local`), each with a long analysis draft, standalone POSIX `sh` reproducer, and paste-ready GitLab issue text passing `file_upstream.py check`:
  - **`183` (`183-kernel-translate-lightweight-private-formal-crash`, Kernel crash, not filed):** [`./frama-c-kernel-translate-lightweight-private-formal-crash.md`](./frama-c-kernel-translate-lightweight-private-formal-crash.md) — `__attribute__((private))` or `((public))` on a formal parameter crashes `Translate_lightweight.annotateFunFromDeclspec.annotate_var` (line 94, `Assertion failed`, exit 125) because Eva registers 0-ary logic constants `private`/`public`.
  - **`184` (`184-eva-equality-finalize-call-recursion-substitution`, Eva Equality soundness, ISO C99, not filed):** [`./frama-c-eva-equality-finalize-call-recursion-substitution.md`](./frama-c-eva-equality-finalize-call-recursion-substitution.md) — `Equality_domain.finalize_call` (`equality_domain.ml:501-514`) ignores `_recursion`, so a recursive callee write through `&a` into a renamed caller formal leaves `a = b` alive and proves a true assertion invalid (distinct from `130`).

---

## Status update (2026-12-06)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated 2 new Eva Gauges packages (`127`–`128`, not filed):**
  discovered during formal verification and differential testing of `Gauges_core` against
  Frama-C `-eva -eva-domains gauges` (`gauges-verified/diff/diff_report.json`), reproduced on both
  `34.0~beta (Selenium)` and `master` `438c6df4`, with single-commit patches, regression tests,
  and standalone reproducers verified offline inside `framac-master-audit:438c6df4` (before-repro
  exit 1, after-repro exit 0, new tests fail on unpatched `master` and pass with the patch,
  existing `plugins/eva/tests/value/gauges.c` passes in both default and `-c gauges` configs with
  0 oracle diffs, `./dev/check-files.sh -p HEAD~1` passes, and both patches stack cleanly via
  `git am --3way --keep-non-patch`). No duplicate on the live `pub/frama-c` tracker (read-only
  search, 2026-12-06):
  - **`127` (`127-eva-gauges-pointer-narrow-cast`, Eva soundness, ISO C99, not filed):** [`./frama-c-eva-gauges-pointer-narrow-cast.md`](./frama-c-eva-gauges-pointer-narrow-cast.md) — `Gauges_domain.G.translate_exp` (`fits_in_type`, `gauges_domain.ml:1031-1051`, with `992-993` and `1241-1253`) keeps any non-null pointer gauge unchanged regardless of the destination type; casting a pointer via `uintptr_t` to `unsigned char` and widening back proves a false check Valid and marks the reachable `else` branch dead with 0 alarms while `gcc`/`clang` under UBSan/ASan execute the `else` branch cleanly.
  - **`128` (`128-eva-gauges-absolute-pointer-wrap`, Eva soundness under Eva wrapping semantics, not filed):** [`./frama-c-eva-gauges-absolute-pointer-wrap.md`](./frama-c-eva-gauges-absolute-pointer-wrap.md) — `fits_in_type` (`gauges_domain.ml:1035-1039`) matches `TSInt` and `TSPtr` together under `Kernel.UnsignedOverflow`, skipping the `Base.null` range check for pointer arithmetic under `-warn-unsigned-overflow` even though Eva raises no unsigned-overflow alarm on pointers and wraps absolute addresses modulo `2^bits`, marking reachable post-loop code dead (`NON TERMINATING FUNCTION`) with 0 alarms (stepping below address 0 is UB in ISO C and caught by `-warn-invalid-pointer`).
- **Drafted and validated 9 new Eva Equality and Multidim packages (`129`–`137`, consolidating 14 live defects, not filed):**
  discovered during formal verification and differential testing of `Equality_core` (4 live defects -> packages `129`–`131`) and `Multidim_core` (10 live defects -> packages `132`–`137`) against Frama-C `-eva -eva-domains equality` and `-eva -eva-domains multidim`, reproduced on both `34.0~beta (Selenium)` and `master` `438c6df4`, with single-commit patches, regression tests, and standalone reproducers verified offline inside `framac-master-audit:438c6df4` (before-repro exit 1, after-repro exit 0, new tests fail on unpatched `master` and pass with the patch, existing `equality.c` / `multidim.c` / `multidim-relations.c` tests pass with 0 oracle diffs, `./dev/check-files.sh -p HEAD~1` passes). No duplicate on the live `pub/frama-c` tracker (read-only search, 2026-12-06):
  - **`129` (`129-eva-equality-stale-addrof-kill`, Eva Equality soundness, ISO C99, not filed):** [`./frama-c-eva-equality-stale-addrof-kill.md`](./frama-c-eva-equality-stale-addrof-kill.md) — `Hcexprs.syntactic_lvalues` (`hcexprs.ml`) records `&a[i]`, `&ptr->y`, and `StartOf m[i]` only in `addr` deps without recursing into `Mem` hosts or `Index` offsets, so `Remove Modified` leaves stale address-of equalities alive after `i` or `ptr` is modified, producing bottom without alarms on clean ISO C99.
  - **`130` (`130-eva-equality-recursive-unscope-diff`, Eva Equality soundness, ISO C99, not filed):** [`./frama-c-eva-equality-recursive-unscope-diff.md`](./frama-c-eva-equality-recursive-unscope-diff.md) — `Equality_domain.Make.kill` (`equality_domain.ml`) subtracts deleted locals' zones from `modified_zone` on `Hcexprs.Deleted`, causing `finalize_call` on recursive calls (`-eva-unroll-recursive-calls`) to miss caller-local writes and leave stale equalities alive.
  - **`131` (`131-eva-equality-set-union-choose`, Eva Equality OCaml API soundness & crash, not filed):** [`./frama-c-eva-equality-set-union-choose.md`](./frama-c-eva-equality-set-union-choose.md) — combines two `Eva__Equality.Set` bugs in `equality.ml`: `transitive_closure` in `Set.union` fails to rebind all elements of merged classes (corrupting the partition invariant), and `Set.choose` returns `Equality.empty` on dependency-only lvalues (crashing `Set.mem` with `Not_found`).
  - **`132` (`132-eva-multidim-unsigned-wrap-bounds`, Eva Multidim soundness, ISO C99, not filed):** [`./frama-c-eva-multidim-unsigned-wrap-bounds.md`](./frama-c-eva-multidim-unsigned-wrap-bounds.md) — combines `unsigned_wrap_bound` and `unsigned_wrap_incr`: `Bound.of_exp` (`segmentation.ml`) and `update_var_references` (`cell_memory.ml`) treat wrapping unsigned C arithmetic in symbolic bounds as unbounded mathematical integers, reducing reachable array reads to bottom without alarms.
  - **`133` (`133-eva-multidim-addrof-bounds`, Eva Multidim soundness & crash, ISO C99, not filed):** [`./frama-c-eva-multidim-addrof-bounds.md`](./frama-c-eva-multidim-addrof-bounds.md) — combines `linearity_addrof` and `oracle_addrof_crash`: `Bound.linearity` (`segmentation.ml:137-145`) returns `Z.zero` on `AddrOf`/`StartOf` instead of rejecting them, silently dropping bound variable dependencies on `&b[j] - &b[0]` and crashing the oracle (`exit 4`) on address-valued bounds.
  - **`134` (`134-eva-multidim-stale-referers`, Eva Multidim soundness, ISO C99, not filed):** [`./frama-c-eva-multidim-stale-referers.md`](./frama-c-eva-multidim-stale-referers.md) — combines `copy_loses_referers`, `scope_drops_referers`, and `memexec_stale_bounds` in `cell_memory.ml`: struct copy (`replace`), `eva_domain_scope` (`set_tracking`), and memexec cache replay (`relate`/`overwrite`) drop or miss bound-variable referers, leaving stale symbolic bounds that evaluate reachable array reads to bottom without alarms.
  - **`135` (`135-eva-multidim-union-padding`, Eva Multidim soundness, ISO C99, not filed):** [`./frama-c-eva-multidim-union-padding.md`](./frama-c-eva-multidim-union-padding.md) — `Typed_memory.ProtoMemory.raw` (`typed_memory.ml:228`) drops `u.union_padding` on `Union`, reducing reads of a larger member to bottom without alarms after testing a smaller member.
  - **`136` (`136-eva-multidim-pointer-index-range`, Eva Multidim soundness, ISO C99, not filed):** [`./frama-c-eva-multidim-pointer-index-range.md`](./frama-c-eva-multidim-pointer-index-range.md) — `Abstract_offset.add_index` (`abstract_offset.ml:96-115`) omits the inner-array bounds check when indexing through a pointer walking across a 2D array, writing to the wrong abstract cell and marking reachable code `NON TERMINATING FUNCTION` with 0 alarms.
  - **`137` (`137-eva-multidim-partition-empty-crash`, Eva Multidim crash, ISO C99, not filed):** [`./frama-c-eva-multidim-partition-empty-crash.md`](./frama-c-eva-multidim-partition-empty-crash.md) — `Typed_memory.ProtoMemory.add_segmentation_bounds` (`typed_memory.ml`, `segmentation.ml:515-534`) builds an empty segmentation on `array_partition` with equal bounds and crashes with `Assert_failure` at `segmentation.ml:517` (`exit 125`) on the next update.
- **Drafted and validated 16 new Eva packages (`138`–`153`, consolidating 18 live defects from `Cvalue_core`, `MemExec_core`, `SubdividedEval_core`, `BitwiseOffsm_core`, and `Taint_core`, not filed):**
  reproduced on both `34.0~beta (Selenium)` (`framac-analysis:latest`) and upstream `master` `438c6df4` (`framac-master-audit:438c6df4`), with single-commit patches and MR texts for `138`–`152` (and an issue-only package with 3 maintainer design options for `153`), standalone reproducers (before-repro exit 1, after-repro exit 0 for `138`–`152`), regression tests failing on unpatched `master` and passing with each patch, `./dev/check-files.sh` passing, and clean stacking via `git am --3way --keep-non-patch` across `141`–`146` (Offsm), `147`–`152` (Taint), and `112`–`114` + `139` (Octagons). No duplicate on the live `pub/frama-c` tracker (read-only `glab api` search, 2026-12-06):
  - **`138` (`138-eva-cvalue-assume-pointer-float`, Eva Cvalue OCaml API soundness, not filed):** [`./frama-c-eva-cvalue-assume-pointer-float.md`](./frama-c-eva-cvalue-assume-pointer-float.md) — `Cvalue_forward.assume_pointer` (`cvalue_forward.ml`) treats `Float` values at `Base.null` as possibly zero instead of returning `False`, spuriously collapsing non-zero floats such as `1.0` (`0x3f800000`) to `NULL`.
  - **`139` (`139-eva-octagon-recursive-finalize-modified`, Eva Octagons soundness, ISO C99, not filed):** [`./frama-c-eva-octagon-recursive-finalize-modified.md`](./frama-c-eva-octagon-recursive-finalize-modified.md) — `Octagons.Domain.finalize_call` (`octagons.ml`) ignores `_recursion`, failing to apply `Recursion.revert` to `post.modified` before `kill` under `-eva-unroll-recursive-calls` and collapsing reachable paths to bottom without alarms. Stacks cleanly with `112`–`114`.
  - **`140` (`140-eva-subdivided-eval-volatile-lval`, Eva Subdivided evaluation soundness, ISO C99, not filed):** [`./frama-c-eva-subdivided-eval-volatile-lval.md`](./frama-c-eva-subdivided-eval-volatile-lval.md) — `Subdivided_evaluation.Make.make_info_list` (`subdivided_evaluation.ml`) subdivides `volatile` lvalues under `-eva-subdivide-non-linear`, proving `v - v == 0` Valid and dropping signed-overflow and `\is_finite` alarms.
  - **`141` (`141-eva-offsm-merge-list-negative-rem`, Eva Bitwise Offsm OCaml API soundness, not filed):** [`./frama-c-eva-offsm-merge-list-negative-rem.md`](./frama-c-eva-offsm-merge-list-negative-rem.md) — `Offsm_value.merge_list` (`offsm_value.ml`) shifts slice remainders without reducing modulo `size_v`, emitting negative remainders that violate `Rel.check`, lattice antisymmetry, and `Rel.is_zero` checks.
  - **`142` (`142-eva-offsm-indeterminate-bits-soundness`, Eva Bitwise Offsm OCaml API soundness, not filed):** [`./frama-c-eva-offsm-indeterminate-bits-soundness.md`](./frama-c-eva-offsm-indeterminate-bits-soundness.md) — consolidates two `V_Or_Uninitialized` flag-stripping bugs in `offsm_value.ml`: `read_bit` turns `UNINITIALIZED`/`ESCAPINGADDR` slices into initialized `{0}`, and `sign_bit`/`signed_default` synthesize initialized `BOTVALUE` on signed cast/shift of indeterminate bits.
  - **`143` (`143-eva-offsm-shift-cast-strengthen`, Eva Bitwise Offsm precision, ISO C99, not filed):** [`./frama-c-eva-offsm-shift-cast-strengthen.md`](./frama-c-eva-offsm-shift-cast-strengthen.md) — `Offsm_value`'s reduced product (`offsm_value.ml`) omits `strengthen_v` on `Shiftrt` / non-overflowing `Shiftlt` and does not override `forward_cast` / `rewrap_integer`, leaving assertions on byte-extracted values `unknown`.
  - **`144` (`144-eva-offsm-bnot-float-crash`, Eva Bitwise Offsm OCaml API crash, not filed):** [`./frama-c-eva-offsm-bnot-float-crash.md`](./frama-c-eva-offsm-bnot-float-crash.md) — `Offsm_value.bnot` (`offsm_value.ml`) passes `Float` offsetmap slices directly to `V.bitwise_signed_not`, raising `Assert_failure` at `ival.ml:979`.
  - **`145` (`145-eva-offsm-merge-list-size-mismatch-crash`, Eva Bitwise Offsm OCaml API crash, not filed):** [`./frama-c-eva-offsm-merge-list-size-mismatch-crash.md`](./frama-c-eva-offsm-merge-list-size-mismatch-crash.md) — `Offsm_value.merge_list` (`offsm_value.ml`) raises `Assert_failure` at `offsm_value.ml:160` on mismatched-width offsetmaps instead of guarding size equality and returning `Top`.
  - **`146` (`146-eva-offsm-domain-store-top-size-crash`, Eva Bitwise Offsm OCaml API crash, not filed):** [`./frama-c-eva-offsm-domain-store-top-size-crash.md`](./frama-c-eva-offsm-domain-store-top-size-crash.md) — `Offsm_domain.D.store` (`offsm_domain.ml`) executes `assert false` at `offsm_domain.ml:117` when assigning a non-single offsetmap to a location whose `size` is `` `Top ``.
  - **`147` (`147-eva-taint-is-included-assume-stmts`, Eva Taint soundness, ISO C99, not filed):** [`./frama-c-eva-taint-is-included-assume-stmts.md`](./frama-c-eva-taint-is-included-assume-stmts.md) — `LatticeSingleTaint.is_included` (`taint_domain.ml`) ignores `assume_stmts` and `tainted_call`, allowing loop fixpoint inclusion to drop active control taint.
  - **`148` (`148-eva-taint-start-call-fnptr`, Eva Taint soundness, ISO C99, not filed):** [`./frama-c-eva-taint-start-call-fnptr.md`](./frama-c-eva-taint-start-call-fnptr.md) — `TransferSingleTaint.start_call` (`taint_domain.ml`) ignores whether the indirect callee expression (`Mem callee_exp`) is tainted, leaving callee side effects and return values untainted.
  - **`149` (`149-eva-taint-logic-assign-soundness`, Eva Taint soundness, ISO C99, not filed):** [`./frama-c-eva-taint-logic-assign-soundness.md`](./frama-c-eva-taint-logic-assign-soundness.md) — consolidates two `Domain.logic_assign_per_taint` / `interpret_taint_logic.logic_assign` soundness bugs in `taint_domain.ml`: ignoring active tainted control scope and tainted LHS address dependencies, and placing indirect-only `\from` dependencies into `locs_data` instead of `locs_control`.
  - **`150` (`150-eva-taint-auto-arg-buffer-size`, Eva Taint soundness, ISO C99, not filed):** [`./frama-c-eva-taint-auto-arg-buffer-size.md`](./frama-c-eva-taint-auto-arg-buffer-size.md) — `TransferSingleTaint.arg_to_zone` (`taint_domain.ml`) under `-eva-taint-auto` taints only `Bit_utils.sizeof_pointed` (1 byte for `char *` / `void *` buffers in `fgets`, `fread`, `scanf("%s", ...)`, etc.), leaving `buf[1..N-1]` untainted.
  - **`151` (`151-eva-taint-recursive-unscope`, Eva Taint soundness, ISO C99, not filed):** [`./frama-c-eva-taint-recursive-unscope.md`](./frama-c-eva-taint-recursive-unscope.md) — `Taint_domain` ignores `recursion` in `start_call` and `finalize_call` while `leave_scope` deletes the callee's varinfos, wiping caller locals' taint on recursive return.
  - **`152` (`152-eva-taint-memexec-acsl-dropped`, Eva Taint soundness, not filed):** [`./frama-c-eva-taint-memexec-acsl-dropped.md`](./frama-c-eva-taint-memexec-acsl-dropped.md) — `Mem_exec.store_computed_call` filters cached taint states by `Inout` C output bases, dropping ACSL `/*@ taint g; */` effects outside C outputs on MemExec cache hits (`MultiTaint.acsl_bases` fix retains ACSL-tainted bases across `filter`).
  - **`153` (`153-eva-taint-slevel-one-sided-branch`, Eva Taint soundness, issue-only, ISO C99, not filed):** [`./frama-c-eva-taint-slevel-one-sided-branch.md`](./frama-c-eva-taint-slevel-one-sided-branch.md) — under `-eva-slevel >= 2`, partitioned traces cross the post-dominator of a one-sided tainted branch independently and unsoundly prove `!\tainted(x)` Valid (reproduced on both pointer and pointer-free witnesses); presents three architectural design options for the Eva maintainers.
- **Drafted and validated 11 new Eva Builtins & Symbolic Locations packages (`154`–`164`, consolidating 13 live defects from `BuiltinsMem_core` and `SymbolicLocs_core`, not filed):**
  reproduced on both `34.0~beta (Selenium)` (`framac-analysis:latest`) and upstream `master` `438c6df4` (`framac-master-audit:438c6df4`), each with a single-commit patch, MR text, standalone reproducer (before-repro exit 1, after-repro exit 0), and regression test(s) failing on unpatched `master` and passing with the patch, `./dev/check-files.sh` passing with zero file-mode changes, and clean stacking via `git am --3way --keep-non-patch` across `154`–`161` (`BuiltinsMem`, passing `plugins/eva/tests/builtins` and all 8 installed reproducers) and `162`–`164` (`SymbolicLocs`, passing `plugins/eva/tests/value`, `plugins/eva/tests/builtins`, `-c symblocs`, and all 3 installed reproducers). No duplicate on the live `pub/frama-c` tracker (read-only `glab api` search, 2026-12-06):
  - **`154` (`154-eva-builtins-memset-imprecise-oob`, Eva Builtins soundness, ISO C99, not filed):** [`./frama-c-eva-builtins-memset-imprecise-oob.md`](./frama-c-eva-builtins-memset-imprecise-oob.md) — `frama_c_memset_imprecise` (`builtins_memory.ml:290-296`) omits `if Cvalue.Model.is_reachable new_state then new_state else state` on the optional tail write `[size_min .. size_max - 1]`, discarding valid executions (`n == size_min`) when the tail is out of bounds (`NON TERMINATING FUNCTION`).
  - **`155` (`155-eva-builtins-is-base-aligned-div-zero`, Eva Builtins crash, not filed):** [`./frama-c-eva-builtins-is-base-aligned-div-zero.md`](./frama-c-eva-builtins-is-base-aligned-div-zero.md) — `is_aligned_by` (`builtins_memory.ml:584-585`) calls `Z.erem` without checking `Z.gt alignment Z.zero`, crashing `Frama_C_is_base_aligned` with uncaught `Division_by_zero` (`exit 125`, verbatim backtraces included).
  - **`156` (`156-eva-builtins-string-read-exact-char`, Eva Builtins soundness, ISO C99, not filed):** [`./frama-c-eva-builtins-string-read-exact-char.md`](./frama-c-eva-builtins-string-read-exact-char.md) — `Builtins_string.read_exact_char` (`builtins_string.ml:66-68`) uses `backward_comp_left Rle offset min` instead of rounding up to the smallest matching element `>= max(from)` (`Z.round_up_to_r`), dropping valid lengths and pointers in `strlen`, `strnlen`, `strchr`, `memchr`, and ACSL `\strlen`.
  - **`157` (`157-eva-builtins-string-return-pointer-null`, Eva Builtins soundness, not filed):** [`./frama-c-eva-builtins-string-return-pointer-null.md`](./frama-c-eva-builtins-string-return-pointer-null.md) — `Builtins_string.return_pointer` (`builtins_string.ml:298`) calls `Cvalue.V.add Base.null Ival.zero cvalue` instead of `Cvalue.V.join Cvalue.V.singleton_zero cvalue`, erasing non-zero `-absolute-valid-range` addresses and returning `{0}` only in `strchr`, `memchr`, `wcschr`, and `wmemchr`.
  - **`158` (`158-eva-builtins-string-return-top-crash`, Eva Builtins OCaml API crash, not filed):** [`./frama-c-eva-builtins-string-return-top-crash.md`](./frama-c-eva-builtins-string-return-top-crash.md) — `Builtins_string.return_top` (`builtins_string.ml:302-305`) calls `Cvalue.V.fold_bases` on `Cvalue.V.top` inside `do_search`'s `Error_Top` handler, re-raising uncaught `Abstract_interp.Error_Top` (`exit 125`, verbatim backtraces included).
  - **`159` (`159-eva-builtins-vla-free-weak-base`, Eva Builtins soundness, ISO C99, not filed):** [`./frama-c-eva-builtins-vla-free-weak-base.md`](./frama-c-eva-builtins-vla-free-weak-base.md) — `frama_c_vla_free` (`builtins_malloc.ml:665`) unconditionally passes `~strong:true` to `free_aux` instead of `card_to_remove <= 1`, marking live caller VLAs `ESCAPINGADDR` under `-eva-alloc-builtin imprecise`.
  - **`160` (`160-eva-builtins-realloc-imprecise-loses-data`, Eva Builtins soundness, ISO C99, not filed):** [`./frama-c-eva-builtins-realloc-imprecise-loses-data.md`](./frama-c-eva-builtins-realloc-imprecise-loses-data.md) — `realloc_imprecise_weakest` (`builtins_malloc.ml:806-810`) ignores `bases` and leaves `__alloc_w_main` uninitialized before freeing old bases, turning valid post-`realloc` reads into dead code.
  - **`161` (`161-eva-builtins-calloc-reallocarray-max-bytes`, Eva Builtins crash & soundness, ISO C99 / POSIX, not filed):** [`./frama-c-eva-builtins-calloc-reallocarray-max-bytes.md`](./frama-c-eva-builtins-calloc-reallocarray-max-bytes.md) — `zero_to_max_bytes` (`builtins_malloc.ml:502-503`) uses `Bit_utils.max_byte_size ()` (`SIZE_MAX + 1`) instead of `Bit_utils.max_byte_address ()` (`SIZE_MAX`), crashing with `Cil.Not_representable` (`exit 125`, verbatim backtraces included) on `x86_64` and missing `size_t` overflow / freeing `b` on `x86_32` and `x86_64 -eva-alloc-builtin imprecise`.
  - **`162` (`162-eva-symbolic-locs-memexec-soundness-crash`, Eva Symbolic Locations soundness & crash, ISO C99, not filed):** [`./frama-c-eva-symbolic-locs-memexec-soundness-crash.md`](./frama-c-eva-symbolic-locs-memexec-soundness-crash.md) — consolidates two `Mem_exec` replay bugs in `symbolic_locs.ml` (`Memory.filter` keeping keys whose zone lies outside output bases, and `K2V.merge` `decide = assert false` crashing with `Assertion failed` at `symbolic_locs.ml:62`, `exit 125`, verbatim backtraces included).
  - **`163` (`163-eva-symbolic-locs-free-dangling`, Eva Symbolic Locations soundness, ISO C99, not filed):** [`./frama-c-eva-symbolic-locs-free-dangling.md`](./frama-c-eva-symbolic-locs-free-dangling.md) — `Symbolic_locs` kept keys whose value pointed into freed bases (`v_deps` comment), masking `!\dangling(&t[i])` alarms after `free()` or `realloc()`; fixed in `D.logic_assign` for `Eval.Frees`.
  - **`164` (`164-eva-symbolic-locs-recursion`, Eva Symbolic Locations soundness, ISO C99, not filed):** [`./frama-c-eva-symbolic-locs-recursion.md`](./frama-c-eva-symbolic-locs-recursion.md) — consolidates two recursion bugs in `symbolic_locs.ml` (`start_recursive_call` removing keys by `syntactic_deps` only, and `finalize_call` ignoring `recursion`), clearing recursion base dependencies across zones, `v_deps`, and `syntactic_deps` on both call start and return.

---

## Status update (2026-12-05)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated 11 new Kernel packages (`115`–`122` and `124`–`126`, not filed):**
  found by the `Engine_core` and `Model_core` differential probes of the sibling verification
  repository (`engine-verified/diff/diff_report.json`, `model-verified/diff/diff_report.json`),
  each reproduced with the same output on `34.0~beta (Selenium)` and `master` `438c6df4`, each with
  a single-commit patch and regression test validated by `revalidate.sh package NN` in a fresh
  offline `framac-master-audit:438c6df4` container (reproducer exit 1 before, exit 0 after, new
  test failing on the sources of `master`, `./dev/check-files.sh` passing). The eleven patches
  stack with `git am --3way --keep-non-patch`; the whole default ptests configuration passes with
  zero oracle diffs on the ten patches `116`–`126` together and on `115` alone. No duplicate on
  the live tracker (read-only search, 2026-12-05). Number `123` is unused.
  - **`115` (`115-kernel-stale-status-tuning-revert`, Kernel soundness, end to end, not filed):** [`./frama-c-kernel-stale-status-tuning-revert.md`](./frama-c-kernel-stale-status-tuning-revert.md) — `Emitter_with_properties.hash` (`property_status.ml:65`) hashes the usable emitter structurally, including its mutable `used` and `version` fields; after a tuning parameter is set back to an earlier value (`-eva-slevel 40 -then -eva-slevel 0`), statuses stored under the reused emitter are neither replaced nor cleared, and a reachable, failing assertion is reported `valid` / `Dead` after a change of `-main`. Reproduced from C with `-eva ... -then -report`.
  - **`116`–`122` (Kernel `abstract_interp` API, not filed, none reachable from C with the plug-ins of the tree):**
    - **`116` (`116-kernel-locations-overlaps-partial-sizes`):** [`./frama-c-kernel-locations-overlaps-partial-sizes.md`](./frama-c-kernel-locations-overlaps-partial-sizes.md) — `Locations.overlaps ~partial:true` (`locations.ml:275-279`) answers `false` for two locations of different sizes that start at the same address.
    - **`117` (`117-kernel-lmap-bitwise-is-included-fast-path`):** [`./frama-c-kernel-lmap-bitwise-is-included-fast-path.md`](./frama-c-kernel-lmap-bitwise-is-included-fast-path.md) — `Lmap_bitwise.is_included_map` (`lmap_bitwise.ml:323-331`) uses Hptmap's empty-map shortcut even when `V.default_is_bottom` is `false`.
    - **`118` (`118-kernel-lmap-add-binding-exact-imprecise`):** [`./frama-c-kernel-lmap-add-binding-exact-imprecise.md`](./frama-c-kernel-lmap-add-binding-exact-imprecise.md) — `Lmap.add_binding ~exact:true` (`lmap.ml:131-166`) performs a strong update on a location that spans two bases or two offsets.
    - **`119` (`119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise`):** [`./frama-c-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.md`](./frama-c-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.md) — the same defect in `Lmap_bitwise.add_binding_loc` (`lmap_bitwise.ml:269-277`).
    - **`120` (`120-kernel-lmap-merge-into-top`):** [`./frama-c-kernel-lmap-merge-into-top.md`](./frama-c-kernel-lmap-merge-into-top.md) — `Lmap.merge ~into:Top m` (`lmap.ml:703-706`) returns `m` instead of `Top`.
    - **`121` (`121-kernel-lmap-paste-zero-size-garbled-dst`):** [`./frama-c-kernel-lmap-paste-zero-size-garbled-dst.md`](./frama-c-kernel-lmap-paste-zero-size-garbled-dst.md) — `Lmap.paste_offsetmap` (`lmap.ml:496-506`) of 0 bits to a garbled-mix destination answers bottom.
    - **`122` (`122-kernel-base-valid-offset-unaligned-crash`, crash):** [`./frama-c-kernel-base-valid-offset-unaligned-crash.md`](./frama-c-kernel-base-valid-offset-unaligned-crash.md) — `Ival.inject_interval` (`ival.ml:221-224`) compares its bounds before rounding them to the congruence and fails the assertion of `Int_val.make` (`int_val.ml:77`); `Base.valid_offset ~bitfield:false` reaches it for a validity without any multiple of 8 (`Known (1, 6)`), which needs `Base.register_memory_var`. The issue text holds the verbatim `OCAMLRUNPARAM=b` backtraces of both versions.
  - **`124`–`126` (Kernel precision defects, not filed):**
    - **`124` (`124-kernel-memory-zone-of-bases-extra-bit`):** [`./frama-c-kernel-memory-zone-of-bases-extra-bit.md`](./frama-c-kernel-memory-zone-of-bases-extra-bit.md) — `Memory_zone.of_bases` (`memory_zone.ml:68-74`) binds `[0..size]` instead of `[0..size-1]` for each base.
    - **`125` (`125-kernel-lmap-bitwise-bottom-top-zone`):** [`./frama-c-kernel-lmap-bitwise-bottom-top-zone.md`](./frama-c-kernel-lmap-bitwise-bottom-top-zone.md) — `Lmap_bitwise` `find`, `add_binding` and `add_binding_loc` (`lmap_bitwise.ml:261-300`) answer top for the bottom map and a top zone.
    - **`126` (`126-kernel-lmap-paste-all-invalid-unchanged`):** [`./frama-c-kernel-lmap-paste-all-invalid-unchanged.md`](./frama-c-kernel-lmap-paste-all-invalid-unchanged.md) — `Lmap.paste_offsetmap` (`lmap.ml:474-490`) sets its "some destination was written" flag before looking at the result of `Offsetmap.paste_slice`, so a copy to an entirely invalid destination leaves the state reachable.
  - **Present on `master` but not packaged (judged not worth filing):**
    - **`bug_alarmset_combine_noncanonical`** (`plugins/eva/src/alarmset.ml:112-132`): `Alarmset.combine` can return a closed map that binds an alarm to its default status `True`, which denotes the same statuses as `none` but is not `is_empty`. It reproduces on both versions, but the only witness needs an open map that binds an alarm to `True` (`set a True all`), no analysis was found to depend on it, and `Alarmset` is internal to Eva (no kernel API test can cover it).
    - **`bug_lmap_write_empty_base`** (`lmap.ml:131-166` on a base of validity `Empty`): `Lmap.add_binding` of 8 bits to an `Empty` base leaves the state reachable. It reproduces on both versions, but the result is an over-approximation, Eva was not found to write a non-empty value to such a base, and the cause was not diagnosed (`Lmap.add_binding` only forwards the answer of `Offsetmap.update` for that base, so it is probably below `Lmap`; not confirmed).
- **Drafted and validated 3 new Eva Octagons packages (`112`–`114`, not filed):**
  discovered during formal verification and differential testing of `Octagons_core` against
  Frama-C `-eva -eva-domains octagon`, reproduced on both `34.0~beta (Selenium)` and `master`
  `438c6df4`, with single-commit patches, regression tests, and standalone reproducers verified
  offline inside `framac-master-audit:438c6df4` (before-repro exit 1, after-repro exit 0, all
  existing octagon tests passing with 0 oracle diffs, `./dev/check-files.sh -p HEAD~3` passing,
  and all 3 patches stacking cleanly via `git am --3way --keep-non-patch`):
  - **`112` (`112-eva-octagon-self-indirect-sub-delta`, Eva soundness, not filed):** [`./frama-c-eva-octagon-self-indirect-sub-delta.md`](./frama-c-eva-octagon-self-indirect-sub-delta.md) — `Octagons.Domain.assign_variable` (`octagons.ml:1745-1755`) runs `State.sub_delta` and `assign_interval` before checking `Memory_zone.intersects lvalue_deps.data lvalue_deps.indirect`, proving a false assertion `diff == 1` Valid with 0 alarms on `a[a[0]] = a[a[0]] + 1` where concrete C99 yields `diff == 2`.
  - **`113` (`113-eva-octagon-minuspp-unscaled`, Eva soundness, not filed):** [`./frama-c-eva-octagon-minuspp-unscaled.md`](./frama-c-eva-octagon-minuspp-unscaled.md) — `Octagons.Rewriting` drops pointer element size in `right_linearized` (`octagons.ml:375-382`) and `MinusPP` in `make_octagons` (`octagons.ml:446-449`), marking a reachable branch dead and proving `reached == 0` Valid with 0 alarms while concrete C99 yields `reached == 1`.
  - **`114` (`114-eva-octagon-eval-ne-missing`, Eva precision, not filed):** [`./frama-c-eva-octagon-eval-ne-missing.md`](./frama-c-eva-octagon-eval-ne-missing.md) — `Octagons.Rewriting.evaluate_through_octagons` (`octagons.ml:520-530`) omits `Ne`, leaving `x != y` and `x != z` as `{0; 1}` even when octagons know `x - y == -1` and `x - z == 0`.
- **Drafted and validated 2 new Kernel `Int_val` & `Ival` packages (`110`–`111`, not filed):**
  discovered during formal verification and differential testing of `Cvalue_core` against
  `Frama_c_kernel`, reproduced on both `34.0~beta (Selenium)` and `master` `438c6df4`:
  - **`110` (`110-kernel-int-val-forward-eq-intersects-typo`, not filed):** [`./frama-c-kernel-int-val-forward-eq-intersects-typo.md`](./frama-c-kernel-int-val-forward-eq-intersects-typo.md) — `Int_val.forward_eq_int` (`int_val.ml:549`) checks `intersects i2 i2` instead of `intersects i1 i2`, making `else False` unreachable on disjoint `Req`/`Rneq` comparisons.
  - **`111` (`111-kernel-ival-narrow-zero-neg-zero`, not filed):** [`./frama-c-kernel-ival-narrow-zero-neg-zero.md`](./frama-c-kernel-ival-narrow-zero-neg-zero.md) — `Ival.narrow` (`ival.ml:354`) narrows zero against `Fval.zeros` instead of `Fval.plus_zero`, returning `{-0.}` when narrowing `{0}` with `{-0.}` even though `Ival.is_included {-0.} {0} = false`.
- **Drafted, validated, and opened 4 new Kernel / Eva `Offsetmap` & `V_Or_Uninitialized` MRs
  (`106`–`109` -> `!111`–`!114`, linked to [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832),
  no duplicate issues):** discovered via formal verification and differential testing of
  `Offsetmap` against `Frama_c_kernel`, reproduced on both `34.0~beta (Selenium)` and `master`
  `438c6df4`, verified in `framac-master-audit:438c6df4` (before-repro fail, new test
  fail-before/pass-after, full `tests/misc` and `plugins/eva/tests/value` passing with 0 unintended
  oracle diffs, `./dev/check-files.sh -p HEAD~1` passing, after-repro pass, 1 commit each, 0 mode
  changes, and `106`+`107`+`109` stacking cleanly via `git am --3way`), pushed to
  `Harvester57/frama-c`, opened, verified read-back + GFM rendering (0 mentions, 0 `<del>`), and
  synced to `#2832` (`updated_at=2026-12-05T08:51:23.918Z`, `43,599` chars) with grouped summary
  comment (`note 315929`, `2026-12-05T08:51:27.232Z`):
  - **`106` ([`!111`](https://git.frama-c.com/pub/frama-c/-/merge_requests/111), `106-kernel-offsetmap-paste-slice-bottom-crash`):** `Offsetmap.paste_slice` crashes with
    unhandled `Abstract_interp.Error_Bottom` on `Ival.bottom` (`offsetmap.ml:2023`) and returns
    `` `Value dst `` instead of `` `Bottom `` on `Base.Invalid` with `size = 0` (`offsetmap.ml:2019`).
  - **`107` ([`!112`](https://git.frama-c.com/pub/frama-c/-/merge_requests/112), `107-kernel-offsetmap-update-under-overlap`):** `update_aux_tr_offsets_approximates`
    returns `false` for `Tr_offset.Overlap _` (`offsetmap.ml:1795`), causing `Offsetmap.update_under`
    to topify and overwrite `dst` with `[--..--]` instead of leaving `dst` unchanged.
  - **`108` ([`!113`](https://git.frama-c.com/pub/frama-c/-/merge_requests/113), `108-kernel-cvalue-v-or-uninit-widen-flags`):** `Cvalue.V_Or_Uninitialized.widen` copies
    `get_flags t2` alone (`cvalue.ml:715`), silently dropping `t1`'s `UNINITIALIZED`/`ESCAPINGADDR`
    flags even when `V.is_included (get_v t1) (get_v t2)` holds.
  - **`109` ([`!114`](https://git.frama-c.com/pub/frama-c/-/merge_requests/114), `109-kernel-offsetmap-update-itv-isotropic`, Eva soundness):** `Offsetmap.update_itv_with_rem`
    (`offsetmap.ml:1666, 1683`) skips topification on weak isotropic writes when `size > write_max - new_offset`
    (both off-by-one and unsound for straddling slices narrower than `size`), allowing default
    `frama-c -eva` with zero alarms to prove false assertions `Valid` on 8-bit (`240 = 0xF0`) and
    7-bit (`112 = 0x70`) C bitfields; also passes `Z.one` alongside the topified value in
    `update_aux_tr_offsets` when `period mod size <> 0` exceeds `plevel`.
- **Opened 29 self-contained bug-fix MRs (`!84`–`!110` on `pub/frama-c` and `pub/meta!2`–`!3` on
  `pub/meta`) linked to [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) (no
  duplicate issues):**
  - Audited every bug package in stock without an upstream MR, verified all 27 `pub/frama-c`
    patches on `master` `438c6df4` (`438c6df4c2ad8f2de022cf866ed56a30e685117a`) and both `pub/meta`
    bug patches (`47`, `48`) on `pub/meta` `0549954` (`0549954e0646e5526f9f9a746f5329ed25f9c0f1`,
    both default and `fold` configurations of `tests/meta` and `tests/meta-wp`).
  - Rebased/refreshed and re-exported 6 `pub/frama-c` patches on `438c6df4` (0 mode changes, 1
    commit each): `51` and `80` (float warning oracle format for `e2fd4d38`), `52` (3-way rebase +
    5 refreshed E-ACSL oracles, full `plugins/e-acsl` passes), `54` (rebased `typing.ml` onto
    `0e0cd12f` + `d7907a77`, confirmed fail-before on `438c6df4`, full `plugins/e-acsl` passes),
    and `60` and `82` (refreshed oracles for `4dcac4ea`).
  - Rewrote all 29 MR texts (`filing/NN-*-mr.md`) into self-contained single-MR format (`Problem`,
    inline `Reproducer` + command + before/after, `Change`, `Testing`, `Related to #2832.` /
    `Related to pub/frama-c#2832.`, unticked CONTRIBUTING/CLA checkboxes on `pub/frama-c` and
    omitted on `pub/meta`), forked `pub/meta` to `Harvester57/meta`, built all 29 single-commit
    branches inside Linux Docker (noreply author/committer, exact file counts, 0 mode changes),
    pushed, opened, and verified read-back + GitLab GFM rendering (0 unintended mentions, 0 `<del>`):
    - **Kernel (16):** `51` (`!84`), `59` (`!85`), `60` (`!86`), `61` (`!87`), `62` (`!88`),
      `77` (`!89`), `78` (`!90`), `79` (`!91`), `80` (`!92`), `81` (`!93`), `82` (`!94`),
      `83` (`!95`), `84` (`!96`), `85` (`!97`), `86` (`!98`), `87` (`!99`).
    - **WP (3):** `69` (`!100`), `70` (`!101`), `71` (`!102`).
    - **Libc (1):** `76` (`!103`).
    - **E-ACSL (7):** `43` (`!104`), `50` (`!105`), `52` (`!106`), `53` (`!107`), `54` (`!108`),
      `103` (`!109`), `104` (`!110`).
    - **MetAcsl on `pub/meta` (2):** `47` ([`pub/meta!2`](https://git.frama-c.com/pub/meta/-/merge_requests/2)),
      `48` ([`pub/meta!3`](https://git.frama-c.com/pub/meta/-/merge_requests/3)).
  - **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) synced and
    commented:** updated description from
    [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md) (read back
    identical at `2026-12-05T07:12:04.662Z`, `41,397` chars, 0 unintended mentions/strikethroughs)
    and posted one grouped summary comment (`note 315917`, `2026-12-05T07:12:11.474Z`).
  - **Intentionally kept unfiled:** feature requests / enhancements (`46`, `88`, `90`, `100`, and
    MetAcsl `45`, `49`), issue-only design questions (`63` `N1`, `105` `old-guard`, `#2816` `22`),
    upstream-fixed `58` (`261491d1`), and private draft `H13`.

---

## Status update (2026-12-04)

This section is newer than the ones below and wins where they differ.

- **Upstream `master` moved to `28dbd8c23b` (47 commits ahead of `382121def1`):** upstream merged
  `!27` (`#2796`, variadic fallback printer) and `!30` (`#2799`, `getsockopt` unbounded range), and
  independently fixed unfiled package `58` (`H7`, ACSL `sizeof` of escaped string literals) via
  commit `261491d1` (`[kernel] fix length of ACSL's string literal arrays`, merged `2026-11-30` in
  `5dfd0ad7` / `frama-c/frama-c!6009`; verified `RESULT: fixed`, exit 0 on stock `28dbd8c23b`; kept
  in local `opam/` queue for `34.0~beta`). Commit `9c34e464` (`!5539`, `Better parsing of rational
  numbers`) altered unfiled package `55` (`H14`, Eva `numerors` literal parsing) without closing it:
  `1.5d` no longer crashes, but hex floats (`0x1.8p1`, `0x1.ep0`, `DBL_MAX`, `FLT_MAX`) and
  non-finite constants (`INFINITY`/`NAN`/`HUGE_VAL` under `-warn-special-float none`) now silently
  evaluate to `Real : [0. .. 0.]` (still losing the sure out-of-bounds alarm on `DBL_MAX`). Package
  `55` was rebased and re-validated on `28dbd8c23b` (`26650798fa`, 5 files; preserves `dr.i` via
  `Z.Overflow` handling and `parse.i` via `format_of_fkind`; passes `plugins/eva/tests/numerors`,
  `-c numerors plugins/eva/tests/float`, and 7/7 reproducer cases), pushed to
  `Harvester57/frama-c` (`fix/eva-numerors-float-literal-parsing`, `840c2788`), and opened as
  self-contained MR [!83](https://git.frama-c.com/pub/frama-c/-/merge_requests/83) (`Related to
  #2832.`, referencing commit `9c34e464`). Overview issue
  [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) synced from
  [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md) for `H7` and
  `H14` (`!83`; read back identical at `2026-12-05T06:32:55Z`, `40,242` chars).
- **Opened 23 self-contained soundness MRs (`!60`–`!82`) on `pub/frama-c` (no duplicate issues, per
  André Maroneze's guidance on `#2832`):**
  - Re-verified all 24 soundness packages (`44`, `56`, `57`, `64`–`68`, `72`–`75`, `89`, `91`–`99`,
    `101`+`102`) in `framac-master-audit:28dbd8c`; rebased `56` and `68` (decimal-float warning
    format from `e2fd4d38`) and `94` (34 files, refreshed E-ACSL oracles), and created combined
    single-commit patch
    [`./patches/101-102-libc-format-length-reads.patch`](./patches/101-102-libc-format-length-reads.patch)
    (6 files) covering both `stdio.h` `format_length` and `wchar.h` `wformat_length`.
  - Converted all 23 MR descriptions (`filing/NN-*-mr.md`) to self-contained format (inline
    reproducer, command, before/after behaviour, `Related to #2832.`, unticked CONTRIBUTING/CLA
    checkboxes), built all 23 single-commit branches on `28dbd8c23b` via
    [`../../../tools/upstream_audit/make_branches.sh`](../../../tools/upstream_audit/make_branches.sh)
    (1 commit each, exact file counts, 0 mode changes, noreply author/committer), pushed to
    `Harvester57/frama-c`, and opened via `file_upstream.py mr`:
    - **Kernel / Eva (7):** `89` (`!60`), `91` (`!61`), `92` (`!62`), `98` (`!63`), `99` (`!64`),
      `56` (`!71`), `57` (`!72`).
    - **WP (6):** `95` (`!65`), `64` (`!73`), `65` (`!74`), `66` (`!75`), `67` (`!76`), `68` (`!77`).
    - **Libc (10, covering 11 packages):** `93` (`!66`), `94` (`!67`), `96` (`!68`), `97` (`!69`),
      `101`+`102` (`!70`), `44` (`!78`), `72` (`!79`), `73` (`!80`), `74` (`!81`), `75` (`!82`).
  - **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) updated and
    commented:** synced [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md)
    (added `101`+`102`, linked `!60`–`!82`, marked `!27`/`!30` merged, added systemic note on WP's
    `LBnone` + `{L}` -> `reads \nothing` fallback; read back identical at `39,118` chars) and posted
    one grouped summary comment (`note 315748`).
  - **Deferred:** E-ACSL `52` (while E-ACSL bandwidth is limited), Kernel `63` (design question in
    `#2832`), and MetAcsl `47` (`pub/meta`).

---

## Status update (2026-12-03)

This section is newer than the ones below and wins where they differ.

- **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) updated**
  (2026-12-03, on owner go-ahead, synced from
  [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md) and read back
  identical at `2026-12-03T01:17:01Z`, `37,208` chars): added the 3 December edit note explaining
  where the soundness bugs (`91` to `99`) come from (Prototype 1 SMT-backed Kernel `Ival`/`Fval`
  transfer-function verifier/fuzzer with Z3/CVC5 cross-checking for `91`, `92`, `98`, `99`;
  Prototype 2 automated `share/libc` vacuity and contract-consistency scanner across WP/Eva/E-ACSL
  for `93`, `94`, `95`, `96`, `97`), added wrong-answer summary rows for `91`–`98`, and added annex
  rows for `91`–`100` (including the opt-in `-wp-prover-schedule` feature request `100`). No
  separate issue or merge request was opened.
- **Drafted and validated feature request + MR, not filed: 100 (`100-wp-prover-schedule`, WP feature request)**
  (2026-12-03; see [`../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md`](../../runs/2026-12-03-wp-prover-schedule-upstream-eval.md)).
  Filing remains paused pending `#2832` (zero upstream network writes performed; live read-only
  `pub/frama-c` API search found 0 duplicates; closest complementary issue is `#2829`):
  - **Package `100` (`100-wp-prover-schedule`):** adds opt-in `-wp-prover-schedule <spec>` (default
    `""`, stock parallel race unchanged) supporting `staged` (`CVC5 5% -> Alt-Ergo 20% -> Z3 25% -> CVC5 50%`),
    `fast` (`Alt-Ergo 5% -> Z3 30% -> CVC5 65%`), and explicit `<prover>:<budget>,...` lists across
    5 OCaml files under `plugins/wp/src/` (`+165 / -8` lines) plus `prover_schedule.i`,
    `prover_schedule_cache.i`, `prover_schedule_cache.sh`, and 20 oracles. Validated on `master`
    `382121def1` with `Alt-Ergo 2.6.4`, `CVC5 1.1.2`, and `Z3 4.13.3`: full `./dev/test.sh -p plugins/wp -- -j 8`
    passes on both unpatched base (`369` files, `31s`) and patched branch (`371` files, `33s`, 0
    regressions), `dune runtest -j 4 plugins/wp/src` and new `qualif` tests pass (`30s`), and
    `git am --keep-non-patch` applies cleanly on pristine `382121def1` (28 files, 0 mode changes).
    Across `217` strictly serialized native containers: `staged` matches `stock_parallel` `439 / 591`
    (`0` regressions) with `-73.34%` / `-68.85%` CPU and `-72.51%` / `-65.47%` wall at `-wp-par 1` / `4`,
    achieves `0` warm-cache timeout-recheck misses (`99.59%` hit rate, `17.53x` CPU speedup), matches
    `39 / 279` (`0` regressions) across 6 unseen OSCS codebases (`-71.36%` CPU / `-69.77%` wall), and
    documents the `+236%`–`+277%` single-goal Z3 latency trade-off motivating opt-in default. Files:
    [`./frama-c-wp-prover-schedule.md`](./frama-c-wp-prover-schedule.md),
    [`./filing/100-wp-prover-schedule-issue.md`](./filing/100-wp-prover-schedule-issue.md),
    [`./filing/100-wp-prover-schedule-mr.md`](./filing/100-wp-prover-schedule-mr.md),
    [`./repro/100-wp-prover-schedule.sh`](./repro/100-wp-prover-schedule.sh) +
    [`./repro/100-wp-prover-schedule.c`](./repro/100-wp-prover-schedule.c), and
    [`./patches/100-wp-prover-schedule.patch`](./patches/100-wp-prover-schedule.patch).
- **Drafted and validated from Soundness CI Prototypes 1 & 2, not filed: 91 to 99** (2026-12-03).
  Every finding underwent clean-slate independent investigation, live read-only `pub/frama-c` API
  deduplication (0 duplicates across all 9), reproduction on both stock `34.0~beta` and upstream
  `master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`, minimal single-commit patching on
  `382121def1`, fail-before / pass-after regression testing, touched upstream ptest suites, and
  `file_upstream.py check` (9/9 passed, 0 warnings). Filing remains paused pending `#2832` (zero
  upstream network writes performed):
  - **Package `91` (`91-kernel-fval-backward-cast-inf`, Eva soundness):** `Float_interval.backward_cast`
    (`src/kernel/services/abstract_interp/float_interval.ml:1094-1102`) drops `+/-INFINITY` on
    narrowing casts (`double -> single`), causing Eva under `-warn-special-float none` or `nan` to
    prove false `d != +/-INFINITY` assertions valid and eliminate live NULL dereferences as dead
    code. Fix preserves `Cst.neg_infinity`/`Cst.pos_infinity`, proved sound via Z3 `QF_FPBV` (6
    lemmas `unsat`) and programmatic `fval_test.ml` (`168 -> 0` witness failures). Files:
    [`./frama-c-kernel-fval-backward-cast-inf.md`](./frama-c-kernel-fval-backward-cast-inf.md),
    [`./filing/91-kernel-fval-backward-cast-inf-issue.md`](./filing/91-kernel-fval-backward-cast-inf-issue.md),
    [`./filing/91-kernel-fval-backward-cast-inf-mr.md`](./filing/91-kernel-fval-backward-cast-inf-mr.md),
    [`./repro/91-kernel-fval-backward-cast-inf.sh`](./repro/91-kernel-fval-backward-cast-inf.sh) +
    [`./repro/91-kernel-fval-backward-cast-inf.c`](./repro/91-kernel-fval-backward-cast-inf.c),
    [`./patches/91-kernel-fval-backward-cast-inf.patch`](./patches/91-kernel-fval-backward-cast-inf.patch)
    (commit `d3241259`; `./dev/test.sh -p plugins/eva/tests/float` + `./dev/check-files.sh -p HEAD~1`
    pass). Local `opam/` queue candidate: **YES**.
  - **Package `92` (`92-kernel-ival-complement-under-clamp`, Kernel API soundness):** both
    `Int_interval.complement_under` (`int_interval.ml:387-402`) and `Int_set.complement_under`
    (`int_set.ml:594-615`) return values outside `[min..max]` (and non-bottom when `min > max`),
    violating `Ival.complement_int_under`'s contract. Exhaustive checks drop from `683/2550`
    (`Int_interval`), `3327/4080` (`Int_set`), and `73/168` (`Ival`) unsound cases to `0`. Files:
    [`./frama-c-kernel-ival-complement-under-clamp.md`](./frama-c-kernel-ival-complement-under-clamp.md),
    [`./filing/92-kernel-ival-complement-under-clamp-issue.md`](./filing/92-kernel-ival-complement-under-clamp-issue.md),
    [`./filing/92-kernel-ival-complement-under-clamp-mr.md`](./filing/92-kernel-ival-complement-under-clamp-mr.md),
    [`./repro/92-kernel-ival-complement-under-clamp.sh`](./repro/92-kernel-ival-complement-under-clamp.sh) +
    [`./repro/92-kernel-ival-complement-under-clamp.ml`](./repro/92-kernel-ival-complement-under-clamp.ml),
    [`./patches/92-kernel-ival-complement-under-clamp.patch`](./patches/92-kernel-ival-complement-under-clamp.patch)
    (`tests/misc` and `plugins/eva/tests/value` pass).
  - **Package `93` (`93-libc-realpath-overlapping-behaviors`, Libc soundness):** `realpath`
    (`share/libc/stdlib.h:1088-1141`) has an overlapping `filesystem_error` behavior (causing WP
    Qed to prove `\false` and Eva to emit `[eva:ensures-false]` + `NON TERMINATING FUNCTION`),
    omits `\result` from default `assigns`, and omits `errno` from `not_enough_memory`. Fix folds
    filesystem errors into `\result`-guarded postconditions across complete disjoint behaviors,
    passes `tests/libc` and `plugins/e-acsl/tests` (updating 2 pre-existing E-ACSL oracles), and
    achieves `10/10` positive WP goals with `0/10` `\false` proofs. Files:
    [`./frama-c-libc-realpath-overlapping-behaviors.md`](./frama-c-libc-realpath-overlapping-behaviors.md),
    [`./filing/93-libc-realpath-overlapping-behaviors-issue.md`](./filing/93-libc-realpath-overlapping-behaviors-issue.md),
    [`./filing/93-libc-realpath-overlapping-behaviors-mr.md`](./filing/93-libc-realpath-overlapping-behaviors-mr.md),
    [`./repro/93-libc-realpath-overlapping-behaviors.sh`](./repro/93-libc-realpath-overlapping-behaviors.sh) +
    [`./repro/93-libc-realpath-overlapping-behaviors.c`](./repro/93-libc-realpath-overlapping-behaviors.c),
    [`./patches/93-libc-realpath-overlapping-behaviors.patch`](./patches/93-libc-realpath-overlapping-behaviors.patch)
    (commit `4650929dba`). Local `opam/` queue candidate: **YES**.
  - **Package `94` (`94-libc-aligned-alloc-stdc-version-typo`, Libc vacuity):** `aligned_alloc`
    (`share/libc/stdlib.h:537-578`) misspells `__STDC_VERSION__` as `__STDC__VERSION` (lines 546,
    550) and `__STDC_VERSION` (lines 560, 567), activating C17 `behavior no_allocation_invalid_align`
    alongside C11 `requires is_valid_alignment(alignment)` so WP Qed flags a `Doomed` behavior and
    vacuously proves postconditions under C11. Fix splits `#if __STDC_VERSION__ == 201112L` outside
    `/*@ ... */` (avoiding `logic_preprocess.mll` `-7` line-number drift in `stdlib.h`), passing
    `tests/libc`, `plugins/eva/tests/builtins`, `plugins/wp/tests/wp_acsl`, `plugins/e-acsl/tests`,
    and 6 other suites. Files:
    [`./frama-c-libc-aligned-alloc-stdc-version-typo.md`](./frama-c-libc-aligned-alloc-stdc-version-typo.md),
    [`./filing/94-libc-aligned-alloc-stdc-version-typo-issue.md`](./filing/94-libc-aligned-alloc-stdc-version-typo-issue.md),
    [`./filing/94-libc-aligned-alloc-stdc-version-typo-mr.md`](./filing/94-libc-aligned-alloc-stdc-version-typo-mr.md),
    [`./repro/94-libc-aligned-alloc-stdc-version-typo.sh`](./repro/94-libc-aligned-alloc-stdc-version-typo.sh) +
    [`./repro/94-libc-aligned-alloc-stdc-version-typo.c`](./repro/94-libc-aligned-alloc-stdc-version-typo.c),
    [`./patches/94-libc-aligned-alloc-stdc-version-typo.patch`](./patches/94-libc-aligned-alloc-stdc-version-typo.patch)
    (commit `80d7ef2510`; `stdlib.h` stacks cleanly with `93` in both orders).
  - **Package `95` (`95-wp-dangling-in-predicate-soundness`, WP soundness):** `LogicCompiler.ml`
    compiled `predicate` (`compile_lbpred`) and `inductive` (`compile_lbinduction`, both passes)
    definitions with `` `Positive `` instead of `` `NoPolarity `` polarity, causing any
    `Warning.Error` (`\dangling`, `\allocable`, `\freeable`, `\fresh`, `\aligned`,
    `\valid_function`, and `MemEmpty` `\initialized`) to fold to `false`/`true` inside biconditional
    definitions (collapsing `share/libc/string.h`'s `non_escaping(s, n)` to `n <= 0` and proving
    `ensures \false;` Valid). Fix switches those three sites to `` `NoPolarity `` and records
    `ERR` signatures so calls re-raise the warning soundly; all 15 WP test suites pass with 0
    existing oracle diffs and `./dev/check-files.sh -p HEAD~1` passes. Files:
    [`./frama-c-wp-dangling-in-predicate-soundness.md`](./frama-c-wp-dangling-in-predicate-soundness.md),
    [`./filing/95-wp-dangling-in-predicate-soundness-issue.md`](./filing/95-wp-dangling-in-predicate-soundness-issue.md),
    [`./filing/95-wp-dangling-in-predicate-soundness-mr.md`](./filing/95-wp-dangling-in-predicate-soundness-mr.md),
    [`./repro/95-wp-dangling-in-predicate-soundness.sh`](./repro/95-wp-dangling-in-predicate-soundness.sh) +
    [`./repro/95-wp-dangling-in-predicate-soundness.c`](./repro/95-wp-dangling-in-predicate-soundness.c),
    [`./patches/95-wp-dangling-in-predicate-soundness.patch`](./patches/95-wp-dangling-in-predicate-soundness.patch)
    (commit `653c6ae8`). Local `opam/` queue candidate: **YES**.
  - **Package `96` (`96-libc-freopen-stream-assigns`, Libc Eva soundness & garbled mix):** `freopen`
    (`share/libc/stdio.h:201-208`) assigns `*stream` from `&__fc_fopen` (producing
    `[eva:garbled-mix:assigns]` into `FILE` and `getc`) and ensures `\result \in &__fc_fopen[..]`
    instead of `\result == stream` (making `if (f == stdin)` dead code in Eva); adjacent `fdopen`
    (`stdio.h:189-191`) shares the same `&__fc_fopen` garbled-mix assigns bug. Fix cleans both
    contracts, passes `tests/libc`, `tests/variadic`, `plugins/e-acsl/tests/libc`, and
    `./dev/check-files.sh -p HEAD~1`, and stacks cleanly 3-way with `72` and `76`. Files:
    [`./frama-c-libc-freopen-stream-assigns.md`](./frama-c-libc-freopen-stream-assigns.md),
    [`./filing/96-libc-freopen-stream-assigns-issue.md`](./filing/96-libc-freopen-stream-assigns-issue.md),
    [`./filing/96-libc-freopen-stream-assigns-mr.md`](./filing/96-libc-freopen-stream-assigns-mr.md),
    [`./repro/96-libc-freopen-stream-assigns.sh`](./repro/96-libc-freopen-stream-assigns.sh) +
    [`./repro/96-libc-freopen-stream-assigns.c`](./repro/96-libc-freopen-stream-assigns.c),
    [`./patches/96-libc-freopen-stream-assigns.patch`](./patches/96-libc-freopen-stream-assigns.patch)
    (commit `2660217b`). Local `opam/` queue candidate: **YES**.
  - **Package `97` (`97-libc-iconv-errno-missing-from`, Libc Eva error & soundness):** `share/libc/iconv.h`
    (`iconv`, `iconv_close`, `iconv_open`) holds the only 3 `FromAny` clauses (`assigns errno;`) in
    the entire Frama-C libc (aborting Eva with `[eva:assigns:missing]` User Error), omits
    `assigns \result \from ...` on `iconv`/`iconv_close`, omits parentheses on
    `*outbuf[...]`/`*inbuf[...]`, and omits `*inbuf`/`*inbytesleft`/`*outbuf`/`*outbytesleft` from
    `assigns` (making normal post-conversion code unreachable in Eva). Fix clears all four defects,
    reduces whole-libc `FromAny` count to `0`, passes full `tests/libc`, `./dev/check-files.sh -p HEAD~1`,
    and WP `-wp-rte -wp-smoke-tests`. Files:
    [`./frama-c-libc-iconv-errno-missing-from.md`](./frama-c-libc-iconv-errno-missing-from.md),
    [`./filing/97-libc-iconv-errno-missing-from-issue.md`](./filing/97-libc-iconv-errno-missing-from-issue.md),
    [`./filing/97-libc-iconv-errno-missing-from-mr.md`](./filing/97-libc-iconv-errno-missing-from-mr.md),
    [`./repro/97-libc-iconv-errno-missing-from.sh`](./repro/97-libc-iconv-errno-missing-from.sh) +
    [`./repro/97-libc-iconv-errno-missing-from.c`](./repro/97-libc-iconv-errno-missing-from.c),
    [`./patches/97-libc-iconv-errno-missing-from.patch`](./patches/97-libc-iconv-errno-missing-from.patch)
    (commit `4872692a55`). Local `opam/` queue candidate: **YES**.
  - **Package `98` (`98-kernel-ival-c-rem-max-zero`, Kernel / E-ACSL soundness):**
    `Int_interval.c_rem` (`src/kernel/services/abstract_interp/int_interval.ml:641`) tests
    `Z.is_zero max2` instead of `Z.is_zero min2 && Z.is_zero max2`, returning `` `Bottom `` for any
    bounded interval divisor `[min2..0]` with `min2 < 0`. Reproduces end-to-end in E-ACSL on clean
    division-by-zero-free quantifiers (`-1000000 <= y < 0 && (x % y) * 3000000 < 0`), where E-ACSL
    maps bottom to 32-bit `int` and silently exits `0` on a mathematically false assertion while
    `-e-acsl-gmp-only` aborts (`134`). Fix replaces the check with `Z.is_zero min2 && Z.is_zero max2`
    (exhaustive unsound counts drop `749/11449` and `42/484` to `0`; passes `tests/misc`,
    `plugins/e-acsl/tests`, and `plugins/eva/tests/value/modulo.i`; stacks cleanly with `92`).
    Files: [`./frama-c-kernel-ival-c-rem-max-zero.md`](./frama-c-kernel-ival-c-rem-max-zero.md),
    [`./filing/98-kernel-ival-c-rem-max-zero-issue.md`](./filing/98-kernel-ival-c-rem-max-zero-issue.md),
    [`./filing/98-kernel-ival-c-rem-max-zero-mr.md`](./filing/98-kernel-ival-c-rem-max-zero-mr.md),
    [`./repro/98-kernel-ival-c-rem-max-zero.sh`](./repro/98-kernel-ival-c-rem-max-zero.sh) +
    [`./repro/98-kernel-ival-c-rem-max-zero.c`](./repro/98-kernel-ival-c-rem-max-zero.c),
    [`./patches/98-kernel-ival-c-rem-max-zero.patch`](./patches/98-kernel-ival-c-rem-max-zero.patch)
    (commit `8edbef5154`). Local `opam/` queue candidate: **YES**.
  - **Package `99` (`99-kernel-fval-backward-add-inf-crash`, Kernel / Eva internal error crash):**
    `Float_interval.Make.backward_add_one` (`src/kernel/services/abstract_interp/float_interval.ml:795-806`,
    called by `Fval.backward_add` and `Fval.backward_sub`) aborts with
    `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"` when `result` is finite with
    lower bound `-DBL_MAX`/`-FLT_MAX` and `other` is `{-inf}` or `{-inf; NaN}` (or `right` is
    `{+inf}`/`{+inf; NaN}` in `backward_sub`), because `prev_float_ieee` yields `-inf`,
    `(-inf) - (-inf) = -nan`, and total-order `Cmp.le (-nan) (+inf)` is true. Reachable directly
    from Eva on C code under `-warn-special-float none` or `nan` (exit `4`). Fix narrows `other`
    with `backward_is_finite ~positive:true prec other` inside `reduced_for_finite_values`, proved
    sound via Z3 `QF_FPBV` (3 lemmas `unsat` across `Float16`/`Float32`/`Float64`) and exhaustive
    checks (`36 -> 0` crashes each for `Double` and `Single`; passes `tests/misc` and
    `plugins/eva/tests/float`; stacks cleanly with `91`). Files:
    [`./frama-c-kernel-fval-backward-add-inf-crash.md`](./frama-c-kernel-fval-backward-add-inf-crash.md),
    [`./filing/99-kernel-fval-backward-add-inf-crash-issue.md`](./filing/99-kernel-fval-backward-add-inf-crash-issue.md),
    [`./filing/99-kernel-fval-backward-add-inf-crash-mr.md`](./filing/99-kernel-fval-backward-add-inf-crash-mr.md),
    [`./repro/99-kernel-fval-backward-add-inf-crash.sh`](./repro/99-kernel-fval-backward-add-inf-crash.sh) +
    [`./repro/99-kernel-fval-backward-add-inf-crash.ml`](./repro/99-kernel-fval-backward-add-inf-crash.ml),
    [`./patches/99-kernel-fval-backward-add-inf-crash.patch`](./patches/99-kernel-fval-backward-add-inf-crash.patch)
    (commit `93bf7f33`). Local `opam/` queue candidate: **YES**.
  - **Package `101` (`101-libc-stdio-format-length-reads`, Libc WP soundness):**
    `format_length{L}(char *format)` in `share/libc/stdio.h:228` carries a memory label `{L}`
    with neither a body nor a `reads` clause (`LBnone`), so WP emits
    `No definition for 'format_length' interpreted as reads nothing`, treats `format_length(fmt)`
    as invariant across writes to `fmt`, and unsoundly proves the Variadic `snprintf` buffer-safety
    precondition even when `fmt` is mutated in-place to overflow the output buffer (confirmed by
    GCC ASan `stack-buffer-overflow`). Discovered by Prototype 2 strict audit (run `47008264859`,
    `missing_reads_on_axiomatic_pred:stdio.h:format_length`). Fix adds
    `reads format[0..strlen(format)];` (net 0 line delta, matching `strcmp`/`strchr`/`str_to_integer`
    in `__fc_string_axiomatic.h`), adds `tests/libc/format_length_wp.c` (+ oracle), passes
    `tests/libc`, `tests/variadic`, `plugins/e-acsl/tests/libc`, and `./dev/check-files.sh -p HEAD~1`,
    and stacks cleanly 4-way with `72`, `76`, and `96`. Files:
    [`./frama-c-libc-stdio-format-length-reads.md`](./frama-c-libc-stdio-format-length-reads.md),
    [`./filing/101-libc-stdio-format-length-reads-issue.md`](./filing/101-libc-stdio-format-length-reads-issue.md),
    [`./filing/101-libc-stdio-format-length-reads-mr.md`](./filing/101-libc-stdio-format-length-reads-mr.md),
    [`./repro/101-libc-stdio-format-length-reads.sh`](./repro/101-libc-stdio-format-length-reads.sh) +
    [`./repro/101-libc-stdio-format-length-reads.c`](./repro/101-libc-stdio-format-length-reads.c),
    [`./patches/101-libc-stdio-format-length-reads.patch`](./patches/101-libc-stdio-format-length-reads.patch)
    (commit `2585fd49`). Local `opam/` queue candidate: **YES**.
  - **Package `102` (`102-libc-wchar-wformat-length-reads`, Libc WP soundness):**
    `wformat_length{L}(wchar_t *format)` in `share/libc/wchar.h:246` carries a memory label `{L}`
    with neither a body nor a `reads` clause (`LBnone`), so WP emits
    `No definition for 'wformat_length' interpreted as reads nothing`, treats `wformat_length(fmt)`
    as invariant across writes to `fmt`, and unsoundly proves the Variadic `swprintf` buffer-safety
    precondition after `fmt` is mutated in-place to overflow the destination buffer. Discovered by
    Prototype 2 strict audit (run `47008264859`,
    `missing_reads_on_axiomatic_pred:wchar.h:wformat_length`). Fix adds `reads format[0..];`
    (net 0 line delta, matching `wcslen` in `__fc_string_axiomatic.h` and Variadic's generated
    `*(format + (0 ..))` dependency), adds `tests/libc/wformat_length_wp.c` (+ oracle), and passes
    `tests/libc`, `tests/variadic`, `plugins/e-acsl/tests/libc`, and `./dev/check-files.sh -p HEAD~1`.
    Files:
    [`./frama-c-libc-wchar-wformat-length-reads.md`](./frama-c-libc-wchar-wformat-length-reads.md),
    [`./filing/102-libc-wchar-wformat-length-reads-issue.md`](./filing/102-libc-wchar-wformat-length-reads-issue.md),
    [`./filing/102-libc-wchar-wformat-length-reads-mr.md`](./filing/102-libc-wchar-wformat-length-reads-mr.md),
    [`./repro/102-libc-wchar-wformat-length-reads.sh`](./repro/102-libc-wchar-wformat-length-reads.sh) +
    [`./repro/102-libc-wchar-wformat-length-reads.c`](./repro/102-libc-wchar-wformat-length-reads.c),
    [`./patches/102-libc-wchar-wformat-length-reads.patch`](./patches/102-libc-wchar-wformat-length-reads.patch)
    (commit `0a619a62`). Local `opam/` queue candidate: **YES**.
  - **Synced to local `opam/` patch queue (2026-12-03, on owner go-ahead):** packages `67`, `76`,
    `88`, `89`, `90`, `91`, `92`, `93`, `94`, `95`, `96`, `97`, `98`, `99`, `101`, and `102` were
    synced via [`../../../tools/sync_opam_patches.py`](../../../tools/sync_opam_patches.py) into
    `opam/packages/frama-c/frama-c.34.0~beta/` (68 Frama-C patches + 4 MetAcsl patches; all 68
    apply cleanly with `patch -p1 --fuzz=0` onto stock `frama-c-34.0-beta-Selenium.tar.gz`, build
    cleanly with `dune`, and pass all 16 standalone reproducers).

---

## Status update (2026-11-30)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated from the 2026-11-30 Eva backward-transfer Step 0 audit, not filed: 88, 89, and 90**
  (2026-11-30; see [`../../runs/2026-11-30-upstream-eva-precision-audit-step0.md`](../../runs/2026-11-30-upstream-eva-precision-audit-step0.md)).
  Filing remains paused pending `#2832` (zero upstream network writes performed; live read-only
  `pub/frama-c` API search found 0 duplicates):
  - **Package `88` (`88-eva-backward-shiftlt`):** implements sound `backward_shiftlt` in
    `plugins/eva/src/values/cvalue_backward.ml` (handling both `-warn-signed-overflow` /
    `-warn-unsigned-overflow` and wrapping shifts, plus shift-count reduction). Discharges 3 real
    Eva `Unknown` alarms in OSCS `gzip124` (`862 -> 859`, 0 regressions) and tightens upstream's
    `shift_big.0.res.oracle`. Files:
    [`./frama-c-eva-backward-shiftlt.md`](./frama-c-eva-backward-shiftlt.md),
    [`./filing/88-eva-backward-shiftlt-issue.md`](./filing/88-eva-backward-shiftlt-issue.md),
    [`./filing/88-eva-backward-shiftlt-mr.md`](./filing/88-eva-backward-shiftlt-mr.md),
    [`./repro/88-eva-backward-shiftlt.sh`](./repro/88-eva-backward-shiftlt.sh) +
    [`./repro/88-eva-backward-shiftlt.c`](./repro/88-eva-backward-shiftlt.c), and
    [`./patches/88-eva-backward-shiftlt.patch`](./patches/88-eva-backward-shiftlt.patch) (commit
    `1dc1503b` on `master` `382121def1`). Validated: full `./dev/test.sh -p plugins/eva/tests/value`
    passes, `./dev/check-files.sh -p HEAD~1` passes (`Lint 5 file(s)`), Bitwuzla soundness checks
    (`1,440` cases, 0 counterexamples), standalone reproducer flips exit `1 -> 0` (`34.0~beta` &
    `master` `382121def1`), `file_upstream.py check 88` passes (0 errors, 0 warnings).
  - **Package `89` (`89-kernel-ival-backward-mult-neg-bound`):** fixes a latent soundness bug in
    `Ival.backward_mult_int_left` (`src/kernel/services/abstract_interp/ival.ml:645`), which passed
    `Z.one` instead of `Z.minus_one` to `backward_mult_neg_left` when `right` straddles `0`
    (`180/1,849` unsound pairs before -> `0/1,849` after). Files:
    [`./frama-c-kernel-ival-backward-mult-neg-bound.md`](./frama-c-kernel-ival-backward-mult-neg-bound.md),
    [`./filing/89-kernel-ival-backward-mult-neg-bound-issue.md`](./filing/89-kernel-ival-backward-mult-neg-bound-issue.md),
    [`./filing/89-kernel-ival-backward-mult-neg-bound-mr.md`](./filing/89-kernel-ival-backward-mult-neg-bound-mr.md),
    [`./repro/89-kernel-ival-backward-mult-neg-bound.sh`](./repro/89-kernel-ival-backward-mult-neg-bound.sh) +
    [`./repro/89-kernel-ival-backward-mult-neg-bound.ml`](./repro/89-kernel-ival-backward-mult-neg-bound.ml), and
    [`./patches/89-kernel-ival-backward-mult-neg-bound.patch`](./patches/89-kernel-ival-backward-mult-neg-bound.patch)
    (commit `8639d5f729` on `master` `382121def1`). Validated: new `tests/misc/ival_backward_mult.i`
    fails before and passes after, full `./dev/test.sh -p tests/misc` passes with 0 diffs on
    existing oracles, `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`), standalone
    reproducer flips exit `1 -> 0` (`34.0~beta` & `master` `382121def1`), `file_upstream.py check 89`
    passes (0 errors, 0 warnings).
  - **Package `90` (`90-eva-backward-mult`, depends on `#ISSUE-89`):** replaces the commented-out
    `_backward_mult` in `plugins/eva/src/values/cvalue_backward.ml` with overflow-guarded
    `backward_mult` (`(signed && SignedOverflow) || (not signed && UnsignedOverflow) || fits_in_ikind`,
    plus `Ival.is_int` guard on `res_value` and no unsound wraparound `reinterpret`). Tightens 3
    existing upstream Eva oracles (`modulo.0.res.oracle` -2 alarms, `overflow.0.res.oracle` -2
    alarms, `hierarchical_convergence.0.res.oracle`). Files:
    [`./frama-c-eva-backward-mult.md`](./frama-c-eva-backward-mult.md),
    [`./filing/90-eva-backward-mult-issue.md`](./filing/90-eva-backward-mult-issue.md),
    [`./filing/90-eva-backward-mult-mr.md`](./filing/90-eva-backward-mult-mr.md),
    [`./repro/90-eva-backward-mult.sh`](./repro/90-eva-backward-mult.sh) +
    [`./repro/90-eva-backward-mult.c`](./repro/90-eva-backward-mult.c), and
    [`./patches/90-eva-backward-mult.patch`](./patches/90-eva-backward-mult.patch) (commit
    `67758d76` on `382121def1` + `89`). Validated: Z3 SMT soundness (`688` queries, 0
    counterexamples), new `plugins/eva/tests/value/backward_mult.c` fails before and passes after,
    full `./dev/test.sh -p plugins/eva/tests/value` passes, `./dev/check-files.sh -p HEAD~1` passes
    (`Lint 7 file(s)`), 3-way stacking verified (`89+90`, `88+89+90`, `89+90+88`), standalone
    reproducer flips exit `1 -> 0` (`34.0~beta` & `master` `382121def1`), `file_upstream.py check 90`
    passes (0 errors, 0 warnings).

---

## Status update (2026-11-23)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated from the 2026-11-18 hunt, not filed: 51 to 87 plus private `H13`**
  (2026-11-23). Every unfiled candidate in
  [`./frama-c-hunt-2026-11-18-candidates.md`](./frama-c-hunt-2026-11-18-candidates.md) underwent
  independent Stage 1 vetting (reproduced from scratch on stock `framac-master-audit:189053d`
  `189053d4a2` `35.0~~dev` and stock `framac-analysis:latest` `34.0~beta`, checked against ISO
  C11/C17, IEEE 754, POSIX, ACSL and upstream manuals, and deduplicated via read-only `glab api`
  against `pub/frama-c` issues and MRs in all states — 0 duplicates), Stage 2 packaging, and
  independent Stage 3 validation. Filing remains paused pending `#2832` (no issues, MRs, branches,
  or `#2832` edits were pushed):
  - **37 numbered packages (`51`–`87`):** 36 packages with validated single-commit `git
    format-patch` patches on `189053d4a2bd460c5c557dba8569474ff0419e73` (`51`–`62` and `64`–`87`),
    plus 1 issue-only report (`63` for `N1`, enumeration constants typed unsigned — deliberate
    upstream change `#@1682`). All 37 pass `python tools/upstream_audit/file_upstream.py check`
    with 0 errors and 0 warnings, pass `python tools/check_generated_text.py`, have LF line
    endings and zero file-mode changes, pass fail-before / pass-after regression tests, full
    touched upstream ptest suites, `./dev/check-files.sh -p HEAD~1`, and standalone reproducers
    flipping exit `1` -> `0`.
  - **1 private internal analysis draft only (`H13`):**
    [`./frama-c-kernel-compilation-db-quoting.md`](./frama-c-kernel-compilation-db-quoting.md)
    (compilation-database shell quoting in `json_compilation_database.ml` + `file.ml:430`; no
    `filing/`, no public repro/patch, not added to `#2832`, awaiting owner disclosure-channel
    decision).
  - **Skipped by scope:** `H9` (not a wrong result), `H19` (documented `+real` limit), `L6`
    (cosmetic), and `N21` (read-only notes).
  - **Merged pairs:** `H10`+`N4` (`51`), `H6`+`H18` (`59`), `H3`+`N2` (`66`), `N6`+`utmp.h`
    sibling (`74`), `H12`+`N14` (`77`). `H15` (`53`) is kept separate and complementary to `51`
    because `0.1 < 1e40f` triggers `mpq_set_d(INFINITY)` `SIGFPE` even if the printer emits valid
    C `inf`. `L4` (`54`) was proven distinct from `#2806`/`!37` by building and testing on top of
    patch `16`.
  - **Stacking verified (`git am --3way --keep-non-patch` in both orders):** `42`+`67`+`68`
    (`Cfloat.ml`), `70`+`71` (`wp_parameters.ml`), `72`+`76` (`share/libc/stdio.h`), `43`+`52`
    (`gmp.ml`), `04`+`05`+`16`+`54` (`typing.ml`), `20`+`51`+`78`+`79` (`cil_printer.ml`),
    `56`+`57`+`61`+`62` (`cil.ml`), `58`+`59`+`60` (`logic_typing.ml`), `58`+`81`, and `59`+`82`
    (`logic_lexer.mll`, with two semantic interactions documented in `82`'s MR and draft).
  - **High-value candidates synced to local `opam/` patch queue (2026-11-23, on owner go-ahead):**
    all 17 recommended patches (`51`, `52`, `53`, `54`, `56`, `57`, `58`, `59`, `64`, `65`, `66`,
    `68`, `72`, `73`, `74`, `75`, `80`) added to
    [`../../../tools/sync_opam_patches.py`](../../../tools/sync_opam_patches.py) and synced to
    `opam/` (52 Frama-C + 4 MetAcsl patches, digest `4d7ca78adb...`; all 52 apply cleanly with
    `patch -p1 --fuzz=0` and build cleanly on `34.0-beta`).
  - **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) updated**
    (2026-11-23, on owner go-ahead, synced from
    [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md) and read back
    identical): minimal 23 November edit note reflecting `189053d4a2` re-validation and patch-ready
    status for `46` and all kept hunt items except `N1`, plus factual corrections in annex rows
    `N18`, `L4`, `H15`, `N6`, `N12`, `N5`, `N11`, `H12`, and `N20` (`H13` remains excluded). No
    separate issue or merge request was opened; filing remains paused.

---

## Status update (2026-11-22)

This section is newer than the ones below and wins where they differ.

- **Drafted and validated, not filed: 50** (2026-11-22). With `--validate-format-strings`,
  `Functions.Libc.get_printf_argument_str` (`plugins/e-acsl/src/libraries/functions.ml:156`) falls
  into `assert false` for any `TEnum _` argument to `printf`, `fprintf`, `sprintf`, `snprintf`,
  `dprintf`, or `syslog` (`default_argument_promotion` in `cabs2cil.ml:3847` preserves `TEnum ei`),
  and `get_pkind_str` falls into `Options.fatal` (`unexpected argument type in printf`) for
  `enum E *` pointers (such as `%n` on a signed `enum *`, or mismatched `%p`/`%s`).
  - **Package:** analysis draft
    ([`./frama-c-eacsl-format-enum-argument.md`](./frama-c-eacsl-format-enum-argument.md)), issue
    text ([`./filing/50-eacsl-format-enum-argument-issue.md`](./filing/50-eacsl-format-enum-argument-issue.md)),
    MR text ([`./filing/50-eacsl-format-enum-argument-mr.md`](./filing/50-eacsl-format-enum-argument-mr.md),
    holding `#<issue>`), reproducer
    ([`./repro/50-eacsl-format-enum-argument.sh`](./repro/50-eacsl-format-enum-argument.sh) +
    [`./repro/50-eacsl-format-enum-argument.c`](./repro/50-eacsl-format-enum-argument.c)), and patch
    ([`./patches/50-eacsl-format-enum-argument.patch`](./patches/50-eacsl-format-enum-argument.patch),
    one commit `53ebd5fc4a` on `master` `189053d4a2`, 4 lines added and 2 changed in `functions.ml`
    plus `plugins/e-acsl/tests/format/printf_enum.c` with 14 sub-tests and 3 oracles).
  - **Validated** on upstream `master` `189053d4a2` in `framac-master-audit:189053d` via
    `revalidate.sh package 50`: `git am --keep-non-patch` clean (no mode changes), `printf_enum.c`
    fails on unpatched `master` (default and `dev`) and passes patched (default and `dev`), the
    entire `plugins/e-acsl` default suite and the entire `plugins/e-acsl/tests/format` `dev` suite
    pass with zero diffs on existing oracles, `./dev/check-files.sh -p HEAD~1` passes (`Lint 5
    file(s)`), and the 12-case reproducer goes from `RESULT: bug present (12 of 12 cases fail)` on
    both `master` `189053d4a2` and `34.0~beta` (`framac-analysis:latest`) to `RESULT: fixed`
    (12/12 pass). Stacks cleanly with Issue 30 (`!48`) via `git am --3way --keep-non-patch` in
    either order (`30+50` and `50+30`), passing both `printf_promoted.c` and `printf_enum.c` in
    `dev`.
  - **Duplicates:** live read-only API search of `pub/frama-c` issues and MRs (all states) on
    2026-11-22 found none.
  - **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) updated** (on
    the owner's go-ahead, synced from
    [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md) and read back
    identical): minimal edit adding a 22 November edit note and annex row `50` under E-ACSL. No
    separate issue or merge request was opened; filing remains paused.

---

## Status update (2026-11-20)

This section is newer than the ones below and wins where they differ.

- **Overview issue [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) updated** (on
  the owner's go-ahead, synced from
  [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md)): minimal edit
  adding a 20 November edit note, updating the annex version sentence for MetAcsl (`45`, `47` to
  `49`), adding annex rows for guarded `\old`/`\at` evaluation (E-ACSL, ref `old-guard`),
  `<sched.h>` `cpu_set_t` (Libc, ref `46`; live tracker duplicate check clean on 2026-11-20), and
  MetAcsl `47`, `48`, `49`, and updating `45` to state its patch is ready. Filing remains paused;
  no new issues or merge requests were opened.
- **Un-drafted items from [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md)
  recorded locally only (not in `#2832`):** WP `ioctl` (`__va_ioctl_ptr` infinite range) and WP
  `Typed` `lsl` shift bounds are noted under [Identified, not filed](#identified-not-filed);
  ranged `\initialized` (`labels pre-analysis`, reproduced on `34.0~beta` only so far) and the
  `modbus_strerror` tail-call `assigns` sub-goal (not reproduced on a minimal standalone function)
  are noted under [Seen during the audit, not drafted](#seen-during-the-audit-not-drafted).

---

## Status update (2026-11-19)

This section is newer than the ones below and wins where they differ.

- **Full reassessment and local remediation of filed reports (`#2793` to `#2832`):** All 39 filed
  issues, their merge requests, patches, and reproducers (plus the overview `#2832`) were
  re-audited against upstream `master` (`b80fcac74f`) in `framac-master-audit:b80fcac`. Zero
  reports were questionable; 30 filed bugs plus `#2832` were solid; 9 items (8 filed + 1 local
  unfiled MR draft) needed revision and were remediated locally and re-validated end-to-end with
  [`../../../tools/upstream_audit/revalidate.sh`](../../../tools/upstream_audit/revalidate.sh) on
  `b80fcac74f` (`git am --keep-non-patch`, fail-before / pass-after tests, `plugins/e-acsl` +
  touched suites, `./dev/check-files.sh -p HEAD~1`, and installed reproducers):
  - **27 & 23 (`#2794`, `#2795`, `!26`):** Removed the preserved per-field `TComp` branch in
    `global_observer.ml` (`TArray _` -> `Cil.evar`, `_` -> `Cil.mkAddrOfVi`). Marking a non-first
    field (`&cs.b`) passed `_block_length(&cs.b) == sizeof(cs)` to `mark_readonly_region`, writing
    past the end of any multi-field `const struct` (aborts under `--rt-debug`) and emitting zero
    calls for an empty `const struct {}`. Updated `const_globals.c` (with `run.config_dev`
    `--full-mtracking --rt-debug`), the single affected existing oracle
    (`concurrency/oracle/gen_sequential_threads.0.c`), both reproducers, and the filing/draft texts.
  - **24 (`#2793`, `!25`):** Added `?(in_lhs=false)` to `visit_quantif_relations` in
    `bound_variables.ml`, closing both multi-variable nested implications inside a `\forall`
    hypothesis (`(0 <= i < n ==> 0 <= j < m) ==> i < n`) and a newly spotted sibling soundness bug
    (conjunction outside any implication hypothesis while unguarded variables remain, e.g.
    `0 <= i < n ==> 0 <= j && (j < m ==> i < n)`). Extended `quantif_conjunctions.c`, the
    reproducer, and the filing/draft texts.
  - **39 (`#2828`, `!56`):** Added `assigns errno` on all 9 `epoll_*` and `inotify_*` functions
    (preventing unsound dead-code elimination of `errno == EINTR` loops), replaced
    `#include <signal.h>` with `../__fc_define_sigset_t.h` in `sys/epoll.h`, added
    `initialization:sigmask` and `indirect:*sigmask` to `epoll_pwait`, added
    `indirect:event, indirect:event->events` to `epoll_ctl`, updated `sys_epoll_h.c` (both `x86_32`
    and `x86_64`, `EPOLL_CTL_DEL` with `NULL`, `EINTR` check, host glibc syntax check) and
    `sys_inotify_h.c`, noted intentional omission of `epoll_pwait2`, and synced
    [`../../../templates/fc_stubs/sys/epoll.h`](../../../templates/fc_stubs/sys/epoll.h) and
    [`../../../templates/fc_stubs/sys/inotify.h`](../../../templates/fc_stubs/sys/inotify.h).
  - **05 (`#2805`, `!36`):** Guarded `TSizeOfE` and `TAlignOfE` in `typing.ml` alongside
    `TSizeOf`/`TAlignOf`, tightened comments to cover incomplete arrays and enums, and added
    `TSizeOfE` cases (`sizeof(g)`, `sizeof(a)`) to `incomplete_type.c` and the reproducer.
  - **13 (`#2797`, `!28`):** Initialized `argc_ref` and `argv_ref` in `argv_alloca` in both
    segment (`initialize_static_region`) and bittree (`eacsl_initialize`) observation models so
    `\initialized(&argc)` / `\initialized(&argv)` via pointers no longer abort, squashed the patch
    into 1 clean commit on `b80fcac74f`, and added `main(int argc, char **argv)` to
    `issue-framac-177.c` and the reproducer.
  - **20 (`#2812`, `!43`):** Added `palignas true` to `TBuiltin_va_list` in `cil_printer.ml` so
    `_Alignas` on `__builtin_va_list` and `__builtin_va_list *` is not dropped under
    `-no-variadic-translation`; extended `tests/pretty_printing/alignas.c` and the reproducer.
  - **42 (`#2831`, `!59`):** Added optional leading sign `[-+]?` to `re_hexadecimal` in
    `Cfloat.ml` (for `Logic_const.treal` / `-float-print hex` negative literals) plus an explicit
    empty-digit guard (because Zarith `Z.of_string_base 16` silently returns `0` on `""`/`"-"`/`"+"`);
    extended `wp_acsl/float_literals.i` (non-exact `0.1f32`/`0.1F64` and `eva + reduc -float-print hex`
    run, 6 oracles across default and `qualif`).
  - **36 (`#2825`, `!53`):** Fixed the unclosed Markdown code fence on line 59 of
    [`./filing/36-eacsl-heap-zone-size-overflow-issue.md`](./filing/36-eacsl-heap-zone-size-overflow-issue.md)
    and parenthesized `(E_ACSL_HEAP_SIZE)` / `(E_ACSL_TLS_SIZE)` in
    [`./patches/36-eacsl-heap-zone-size-overflow.patch`](./patches/36-eacsl-heap-zone-size-overflow.patch).
  - **22 (`#2816` local MR draft), 14 (`#2800`), 00 (`#2832`):** Replaced `#ISSUE-22` with `#2816`
    and fixed the cross-TU shadowing example in
    [`./filing/22-eacsl-gmp-symbol-unregistered-mr.md`](./filing/22-eacsl-gmp-symbol-unregistered-mr.md);
    fixed the `Piff` interlang citation in
    [`./filing/14-eacsl-iff-labelled-term-issue.md`](./filing/14-eacsl-iff-labelled-term-issue.md);
    corrected three editorial lines (23, 38, 159) in
    [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md).
- **Synced to GitLab (2026-11-19, on the owner's go-ahead):**
  - All 8 MR branches were built on `b80fcac74f` via
    [`../../../tools/upstream_audit/make_branches.sh`](../../../tools/upstream_audit/make_branches.sh)
    and force-pushed with `--force-with-lease` to `Harvester57/frama-c`: `!36` (`05`, `392ea01113`),
    `!28` (`13`, `74af5e0224`, squashed to 1 commit), `!43` (`20`, `1004c15a56`), `!25` (`24`,
    `add5b2bd60`), `!26` (`27`, `4e596579ef`), `!53` (`36`, `2deb0251ba`), `!56` (`39`,
    `0dc79ec324`), and `!59` (`42`, `5a98c87bac`).
  - All 8 MR descriptions (plus `!26`'s title) and all 9 changed issues (`#2793`, `#2794`, `#2795`,
    `#2797`, `#2800`, `#2805`, `#2812`, `#2825`, `#2832`) were updated via `glab api` and read back
    identical, preserving the live checkbox states (`['x', ' ']` on `!25`, `!26`, `!28`, `!36`,
    `!43`, `!53`, `!56`; `[' ', ' ']` on `!59`), with each MR verified at 1 commit and the exact
    file count of its patch. `#2828` (`39`) and `#2831` (`42`) were unchanged and untouched.

---

## Status update (2026-11-18)

This section is newer than the ones below and wins where they differ.

- **Filed: 28 to 40**, on the owner's go-ahead, from the account Harvester57. Asked which of 28 to
  40 to file first, the owner wrote "prepare doc-only patch for 40, then fill everything"; "fill"
  was read as "file".
  Every package up to 40 now has its issue filed; 22's merge request still waits for the
  maintainers' answer.
  - **Issues:** 28 to 31 as #2817 to #2820, 33 as #2821, 32 as #2822, 34 to 40 as #2823 to #2829
    (33 went before 32 so that 32's text could cite it; 37 before 38). 34 is an issue only.
  - **Merge requests:** 28 to 33 as !46 to !51, 35 to 39 as !52 to !56, and 40's manual fix as !57.
    Each is one commit on `95408044f7`, on its own branch of the fork `Harvester57/frama-c`, with
    the settings of the earlier ones (source branch removed on merge, maintainers may push, no
    squash). The CONTRIBUTING and CLA checkboxes are left for the owner to tick. No label,
    assignee or reviewer was set.
  - **Checks on each item:** the stored title and description were read back and are identical to
    the filing text; each merge request shows one commit and the file count of its patch, and
    GitLab reports all twelve as mergeable, without conflict.
- **Filed: 41** (later on 2026-11-18, from libmodbus `run-1`), as
  [#2830](https://git.frama-c.com/pub/frama-c/-/work_items/2830) with merge request
  [!58](https://git.frama-c.com/pub/frama-c/-/merge_requests/58), on the owner's go-ahead ("File
  issue + MR", chosen over a note on #2828): `<sys/ioctl.h>` defines `TIOCMGET`/`TIOCMSET` but not
  the `TIOCM_*` modem-line bits. The package (issue text, MR text, reproducer, patch) was written
  and checked the same day:
  - **Base:** upstream `master` moved to `b80fcac74f` on 2026-11-17 (one WP merge, nothing under
    `share/libc` or `tests/`). The audit container's tree was moved to it, rebuilt and reinstalled;
    the image itself is still `95408044f7`.
  - **Eleven names, not fourteen:** the patch adds the names glibc's `<sys/ioctl.h>` defines.
    `TIOCM_OUT1`, `TIOCM_OUT2` and `TIOCM_LOOP` exist only in Linux `<asm-generic/termios.h>` (gcc
    with glibc rejects them after `<sys/ioctl.h>`), so they are named in the texts and left out.
  - **Validated** with `revalidate.sh package 41`: the new test fails on `master`'s header and
    passes with the patch; `plugins/e-acsl/tests`, `tests/libc` and `tests/variadic` pass; lint
    passes; the reproducer goes from 11 failures of 11 to `RESULT: fixed`.
  - **Duplicates:** the tracker was searched live (read-only API); none. #2828 has no reply yet.
  - **As filed:** branch `fix/libc-ioctl-modem-lines` on the fork, one commit (`03a454ea4b`) on
    `b80fcac74f`, with the settings of the earlier merge requests and the two checkboxes left for
    the owner. Both stored texts were read back (identical) and rendered (no mention, links to
    #2828, #2830, !45 and !56). GitLab reports !58 as mergeable, one commit, three files.
- **Filed: 42** (2026-11-18), as [#2831](https://git.frama-c.com/pub/frama-c/-/work_items/2831)
  with [!59](https://git.frama-c.com/pub/frama-c/-/merge_requests/59): WP reads only decimal
  floating-point literals.
  - **Three symptoms, one function** (`Cfloat.parse_literal`): a hexadecimal literal without
    suffix, such as `DBL_MAX` from Frama-C's `<float.h>`, is rejected (a hypothesis is lost, a
    lemma stops WP); with `-wp-model +real` a suffixed one (`0x1.8p1f`) is read as 0 and
    `0x1.8p1f == 0.0` is proved; the `f32` and `f64` suffixes are rejected.
  - **Package:** issue text, MR text, a prover-free reproducer and a patch (21 lines added and 4
    removed in `Cfloat.ml`, and a test with four oracles), validated on `master` `b80fcac74f`.
    The checks that ran are in
    [`./frama-c-wp-hexadecimal-float-literals.md`](./frama-c-wp-hexadecimal-float-literals.md).
  - **As filed:** on the owner's go-ahead ("check expf now and then fill the issue and merge
    request"). Branch `fix/wp-hexadecimal-float-literals` on the fork, one commit (`e49fe7c9f2`,
    tree `27772c3d1c`) on `b80fcac74f`, with the settings of the earlier merge requests and the
    two checkboxes left for the owner. Both stored texts were read back (identical) and rendered
    (no mention, no strikethrough). GitLab reports !59 as mergeable, one commit, six files.
  - **Credit:** both texts name the `frama-c-discuss` report (2026-10) that showed the first
    symptom, and link it. The link was not opened from the filing session (the archive sits
    behind an anti-harvesting button).
- **Filed on 2026-11-18: an overview issue** for the maintainers,
  [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832), text
  [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md), title
  "Discussion: priorities for the reports #2793 to #2831, and how to send further findings".
  39 issues and 35 merge requests went up in four days, so it ranks them (first #2793, #2800,
  #2797, #2831 and #2798 with #2799), indexes them by component and asks three questions: whether
  bittree is still supported, how to send further findings, and whether to combine or draft merge
  requests. It also says the CLA is not signed yet: the owner said to post without confirming
  that sentence, so correct it by editing the issue if it is wrong.
  - **Filing is paused** until the maintainers answer on content. The first proposal made to the
    owner on 2026-11-18 kept an exception for a finding where an analysis gives a wrong verdict.
    Later that day the owner asked to discuss in this main issue before proposing any other
    issue or merge request, so the exception is gone: 43 and the candidates of the hunt wait
    too. The owner then asked for another title and said to post it: the go-ahead covered this
    issue only. The tracker was read just before: 39 issues and 35 merge requests, all open.
  - **It now lists the findings that are not filed** (added on 2026-11-18 by the session that
    ran the hunt): the question on enumeration constants (N1, a deliberate upstream change), a
    table of the wrong-answer findings by component, a sentence on the smaller ones, and an
    annex at the end with every unfiled finding in one line (45 lines, by component, with the
    labels of the candidates file so that an answer maps back to it).
    Question 2 asks which of them the maintainers want and in what form. The compilation
    database finding (H13) is left out of that public text: from a reading of the code it may
    allow command execution, which was not demonstrated, so its channel is the owner's call.
  - **Grouping on the tracker:** `git.frama-c.com` runs GitLab 19.4.6 Community Edition. An issue
    can only have tasks as children (no epic, no issue under an issue), and merge requests have
    no hierarchy. The account Harvester57 is not a project member: on its own issues it can edit
    the text and comment, but cannot set labels, link items or add child items. So the grouping
    we can do ourselves is the list of references in the overview text.
  - **Checkboxes as of 2026-11-18:** !25 to !58 have the CONTRIBUTING box ticked and the CLA box
    unticked; !59 has neither.
- **Drafted, not filed, no number yet** (2026-11-18, libmodbus `run-1`):
  [`./frama-c-eacsl-old-term-under-guard.md`](./frama-c-eacsl-old-term-under-guard.md). E-ACSL
  evaluates `\old(p->f)` at function entry even when `\old(p) == \null ||` makes the clause true,
  and aborts a valid call. Reproduced on `34.0~beta` and on `35.0~~dev` (`b80fcac`).
  - **Reassessed the same day: confirmed, and wider.** Default options are enough. The `==>`
    form, the behavior form (`assumes p != \null`), a division and a labelled `\at` in the body
    fail the same way: any `\at` term is evaluated at its label with blocking RTE checks.
  - **It contradicts the reference manual** (lazy `||`, `&&`, `==>`), the user manual lists no
    such limit, and the live tracker has no duplicate.
  - **Cause read:** `Translate_ats.for_stmt`. No patch.
  - **Frama-C's libc has the shape:** with `e-acsl-gcc -L`,
    `recvfrom(fd, buf, n, flags, NULL, NULL)` aborts.
  - **Listed in the annex of #2832** (ref `old-guard`) since 2026-11-20, on the owner's go-ahead.
- **Drafted, not filed: 43** (2026-11-18): E-ACSL and real constants that are not exactly a
  `double`. Found while looking for siblings of 42. The go-ahead of that day covered 42 only.
  - **Two symptoms, one function** (`Gmp.Q.normalize_str`): with an exponent or in hexadecimal
    notation (`1e-9`), Frama-C stops with
    `Unexpected error (E_ACSL__Gmp.Q.Not_a_decimal("1e-9"))`; a `long double` constant (`0.1L`)
    is 0 at run time without any message, so `0.1L == 0` holds and `0.1L > 0.05` aborts. The
    second one is a wrong verdict, which matters for the pause proposed above.
  - **Package:** issue text, MR text, a reproducer and a patch (12 lines added and 20 removed in
    `gmp.ml`, one sentence in `gmp.mli`, and a test with two oracles), validated on `master`
    `b80fcac74f` with `revalidate.sh package 43`. The checks that ran are in
    [`./frama-c-eacsl-real-constant-notation.md`](./frama-c-eacsl-real-constant-notation.md).
  - **Not done:** no branch pushed, no issue, no merge request. The MR text holds `#<issue>`.
- **Drafted, not filed: 44** (2026-11-18): the contract of `strlcat` in `share/libc/string.h`.
  Found by the session that proved reference bodies of the pipeline's own `strlcpy` and
  `strlcat` contracts. Prepared during the pause, without a go-ahead to file.
  - **Two wrong clauses.** `ensures \result == strlen(dest) + strlen(src)` reads the length of
    `dest` after the call, and `assigns dest[strlen(dest)..n]` includes one byte past the `n`
    bytes.
  - **Wrong verdicts from ordinary calls:** Eva gives `{7}` for a call that returns 4, with no
    alarm (two checks of the reproducer are invalid), and loses a structure field that follows
    the buffer. WP proves a postcondition that the compiled program violates.
  - **A weak precondition too:** `separation` covers only the first `strnlen(src, n-1)` bytes
    of `src`, so a call that writes over the NUL of `src` is accepted. The owner said to add
    the stronger form to the patch ("Yes, add it") once it was measured to change no oracle of
    `tests/libc` or of the E-ACSL suite.
  - **Package:** issue text, MR text, a reproducer (9 checks: 9 fail before, 0 after, on
    `master` `b80fcac74f` and on `34.0~beta`) and a patch (four clauses, a `tests/libc` test
    with its oracle, and the `string_h` oracle, which gets more precise), validated with
    `revalidate.sh package 44`. The checks that ran are in
    [`./frama-c-libc-strlcat-contract.md`](./frama-c-libc-strlcat-contract.md).
  - **Side effect:** with the patched header, `frama-c -e-acsl` no longer fails on a `strlcat`
    call (candidate L4 of the hunt). The E-ACSL defect itself is not fixed.
  - **Listed in #2832** since 2026-11-18, 21:56 UTC, on the owner's request ("update the main
    discussion but don't fill a unitary issue for this yet"): a dated note, a Libc row in the
    table of wrong-answer findings, a row `44` in the annex (46 lines now) and one sentence in
    the annex row L4. The stored description was read back and is identical to
    [`./filing/00-reports-overview-issue.md`](./filing/00-reports-overview-issue.md).
  - **Not done:** no branch pushed, no issue of its own, no merge request. The MR text holds
    `#<issue>`.
- **Drafted, not filed: 45** (2026-11-18; patch and MR built and validated on 2026-11-20): MetAcsl
  refuses `\result` in a `\postcond` property (`\result meaningless`). It is a report for the
  MetAcsl tracker, [`pub/meta`](https://git.frama-c.com/pub/meta/-/issues) (project id 869), kept
  in this folder because its drafts follow the same layout. Found by package R of
  [`../../plans/metacsl-exploitation-plan.md`](../../plans/metacsl-exploitation-plan.md).
  - **Package:** analysis draft
    ([`./frama-c-metacsl-result-in-postcond.md`](./frama-c-metacsl-result-in-postcond.md)), issue
    text, MR text (holding `#<issue>`), `git format-patch` file on `pub/meta` `master`
    `4f43801390`, and reproducer (2 cases refused before on `34.0~beta` / 0.12~beta and unpatched
    `master` `4f43801390`; `plain: 3 / 3 proved`, `plain_violated: 2 / 3 proved`,
    `guarded_violated: 2 / 3 proved` after).
  - **Patch and validation:** threads `?(with_result=false)` from `process_property` (true only for
    `Postcond`) to `process_meta_termassoc` in `meta_parse.ml`, calling `Logic_typing.add_result`
    with `Kernel_function.get_return_type kf` (plus `Ast_types.C.add_ghost` for ghost functions,
    guarded on `Ast_types.C.is_fun (Kernel_function.get_type kf)` so `Meta_deduce.dummy_unpack`
    with `Cil_datatype.Kf.dummy` does not fatal in `getReturnType`, and without
    `remove_qualifiers_deep` so `const int *` keeps its pointed-to `const` and passes `-check` and
    `\assert_type`), updates `README.md` and `CHANGELOG.md`, and adds `tests/meta/postcond_result.c`
    (10 oracles across `oracle/` and `oracle_fold/`). Built in a throwaway `framac-analysis:latest`
    container (with only `meta_parse.ml`'s post-34.0~beta `PLpointer_comparable` line removed for
    the container build; not in the patch); `tests/meta` (26 default + 26 fold) and `tests/meta-wp`
    (12 default + 12 fold) pass with 0 diffs against unpatched `master` on all 66 existing runs,
    and `tests/meta-deduce` has 0 diffs. Stacks cleanly with 47, 48 and 49 via
    `git am --keep-non-patch --3way` in either order (`45, 47, 48, 49` or `47, 48, 49, 45`; only
    `CHANGELOG.md`'s `# Version dev` conflicts; stacked build passes 31/31 `tests/meta`, 12/12
    `tests/meta-wp` in both configurations and all four reproducers exit 0).
  - **Listed in #2832** since 2026-11-18, on the owner's request ("Draft upstream report, but
    don't fill it, update main discussion"): a dated note and a row `45` in a new MetAcsl table
    at the end of the annex. Updated in #2832 on 2026-11-20 to note the built patch and `pub/meta`
    `4f43801390` run.
  - **Not done:** no issue on `pub/meta`, no branch, no merge request.
    [`../../../tools/upstream_audit/file_upstream.py`](../../../tools/upstream_audit/file_upstream.py)
    files on `pub/frama-c` only.
- **Drafted, not filed: 46** (2026-11-19; full filing package, reproducer, MR text, and validated
  patch completed on 2026-11-22). The libc's `<sched.h>` has no `cpu_set_t`, no `CPU_*` / `CPU_*_S`
  macros, and no `sched_setaffinity`/`sched_getaffinity`. This stopped nginx-1.31.9 run-1 at Phase 0
  (`no_unit_parsed`).
  - **Package:** issue text
    ([`./filing/46-libc-sched-cpu-set-issue.md`](./filing/46-libc-sched-cpu-set-issue.md), passes
    `file_upstream.py check 46` with 0 errors and 0 warnings), MR text
    ([`./filing/46-libc-sched-cpu-set-mr.md`](./filing/46-libc-sched-cpu-set-mr.md), holding
    `#<issue>`), standalone reproducer
    ([`./repro/46-libc-sched-cpu-set.sh`](./repro/46-libc-sched-cpu-set.sh) and
    [`./repro/46-libc-sched-cpu-set.c`](./repro/46-libc-sched-cpu-set.c)), and validated patch
    ([`./patches/46-libc-sched-cpu-set.patch`](./patches/46-libc-sched-cpu-set.patch) on `master`
    `189053d4a2`). Full analysis in
    [`./frama-c-libc-sched-cpu-set.md`](./frama-c-libc-sched-cpu-set.md).
  - **Validation:** `revalidate.sh before 46` and `package 46` on `framac-master-audit:189053d`
    (all 4 reproducer checks fail before on `34.0~beta` and `189053d4a2`, pass after; `tests/libc`
    including `fc_libc` and `sched_cpu_set` on `x86_32`/`x86_64`, `plugins/e-acsl`, and
    `./dev/check-files.sh -p HEAD~1` all pass with zero existing oracle changes; WP spot check
    proves 81/81 goals on `x86_64` and `x86_32`).
  - **Pipeline workaround:** `templates/fc_stubs/fc_compat_types.h` (`cb78e8b`).
  - **Duplicates:** live tracker re-checked on 2026-11-22 (`cpu_set_t`, `sched_setaffinity`,
    `sched.h`, `CPU_SET`); only `#2832`.
  - **Listed in #2832** (annex ref `46`) since 2026-11-20. **Not done:** no issue filed, no branch
    pushed, no MR opened (filing remains paused).
- **Drafted, not filed: 47, 48 and 49** (2026-11-20), three MetAcsl reports for
  [`pub/meta`](https://git.frama-c.com/pub/meta/-/issues) found while adding MetAcsl properties to
  the E-ACSL build (package C of [`../../plans/metacsl-exploitation-plan.md`](../../plans/metacsl-exploitation-plan.md)). Each has an analysis
  draft, an issue text, an MR text, a `git format-patch` file on `pub/meta` `master`
  `4f43801390`, and a reproducer run in `framac-analysis:latest` (Frama-C 34.0~beta, MetAcsl
  0.12~beta). The patches were built in throwaway containers of that image, on `master` with one
  line of `meta_parse.ml` (`PLpointer_comparable`, absent from 34.0~beta) removed; that removal is
  not in the patches. Both `tests/meta` and `tests/meta-wp` (default and `fold` configurations) were
  run for every patch with zero regressions; lint/header checks and `meta-deduce` deduction checks
  (no SWI-Prolog) were not run. Stacked with `git am --keep-non-patch --3way` (47, 48, 49),
  `meta_annotate.ml` auto-merges cleanly (only the `# Version dev` line of `CHANGELOG.md`
  conflicts), all three reproducers exit 0, and all ten new test oracles match byte-for-byte.
  - **47:** at a call to a function known by its contract, MetAcsl copies the callee's `Old`, `Pre`
    and `Here` labels into the `\written` and `\read` instances placed in the caller. `Old` makes
    the kernel, WP (`LabelError`) and E-ACSL (`invalid label 'Old' within statement annotation`)
    refuse the annotation; `Pre` is accepted but means the caller's pre-state, and `Here` in
    `assumes` or `assigns` means the post-state under an `After` property, so WP proves false
    properties in both cases. The fault is MetAcsl's, not E-ACSL's, contrary to the first
    troubleshooting entry. The patch maps `Old`, `Pre` and `Here` to MetAcsl's `Before` and adds
    `tests/meta/callee_labels.c` (behavior-guarded `assumes` checks marked `\flags(fold:no)` so the
    fold oracles do not encode `-meta-fold`'s pre-existing `assumes` sharing bug). Related, not the
    same: pub/meta#4.
  - **48:** under `-meta-fold`, `create_call` in `meta_annotate.ml` builds the call without
    `~loc`, so every folded instance has no location (`<unknown>:0` at run time under E-ACSL). The
    `post`/`post_fold` wrappers of `external_assigns`/`passthrough_from` drop it too, with or
    without folding. The patch passes the property's location, adds a `CHANGELOG.md` entry and
    regression test `tests/meta/fold_location.c` (exercising `create_call`, `post` and `post_fold`
    under `-report`), and updates `tests/meta-wp/oracle_fold/typing.0.res.oracle`.
  - **49:** feature request. A call to a function without any specification (libc from the host
    headers under `e-acsl-gcc`) gets no `\writing`/`\reading` instance and no warning, unlike a
    behavior without `assigns`. The patch puts all three missing-footprint warnings (no
    specification, `WritesAny` and `\reading`'s `FromAny`) under warning category `no-footprint`
    with call-site locations (`~loc`), and adds `tests/meta/no_footprint.i` covering `\writing` and
    `\reading`. Not patched: MetAcsl's `addr_of_tlval` and `Logic_const.term` calls in
    `meta_annotate.ml` omit `~loc` (defaulting to `Kernel.gen_loc`), so every `\written`, `\read`
    and `\called` term carries `<unknown>:0` — an ordinary out-of-bounds `*p = 1` write as well as
    an overflowing `memcpy` stops in the instance's E-ACSL validity guard at `<unknown>:0` before
    the RTE/libc check; the issue asks the maintainers about fixing term locations and optionally
    validity-guarding instances. The issue cites 47 and 48 as `#ISSUE-47` and `#ISSUE-48`.
  - **Listed in #2832** (annex refs `47`, `48`, `49`) since 2026-11-20. **Not done:** no issue,
    no branch, no merge request.
    [`../../../tools/upstream_audit/file_upstream.py`](../../../tools/upstream_audit/file_upstream.py)
    files on `pub/frama-c` only.
- **Candidates from the hunt of 2026-11-18, not drafted:** more defects of the same families
  (a literal read twice, hand-written text matching, WP's constant folding, the contracts of
  Frama-C's libc), found by the session that drafted 43 and its four subagents, and every one
  re-run on `master` `b80fcac74f`. Six reviewer subagents on another model then gave a second
  opinion on each (25 candidates: 23 confirmed, 2 not bugs to report, no duplicate on the
  tracker) and found 21 more. Several give a wrong proof or a wrong verdict from ordinary
  input; the most serious is that an enumeration constant is typed unsigned (N1). They are
  listed, ranked, with their reproducers, in
  [`./frama-c-hunt-2026-11-18-candidates.md`](./frama-c-hunt-2026-11-18-candidates.md).
- **40 now has a patch:** a manual-only fix of the two sentences about the JSON report
  (`"time"` is in seconds; `"cached"` counts prover results read from the cache, never Qed), in
  [`./patches/40-wp-report-per-prover-results.patch`](./patches/40-wp-report-per-prover-results.patch).
  - Its merge request says "Related to #2829", not "Closes": the feature request stays open.
  - Checked: `git am --keep-non-patch`, `./dev/check-files.sh -p HEAD~1`, and both values on
    `master` (`-wp-msg-key prover` prints `Valid (15ms)` where the report has `"time": 0.0154`).
    The manual was not built: the audit image has no LaTeX.
- **How the branches were made:** `git am --keep-non-patch` of each patch file on `master` inside
  the audit container, with author and committer set to the GitLab noreply address, then one
  `git bundle` fetched into a host clone and pushed with explicit refspecs. The host clone has
  `core.autocrlf=true`, so no patch was applied on the host.
- **Tools kept for the next filing:**
  [`../../../tools/upstream_audit/make_branches.sh`](../../../tools/upstream_audit/make_branches.sh)
  builds, checks and bundles the branches;
  [`../../../tools/upstream_audit/file_upstream.py`](../../../tools/upstream_audit/file_upstream.py)
  creates an issue or a merge request from its filing text, refuses a leftover placeholder or an
  existing title or branch, reads the item back, and records the number in `ledger.json` beside
  it. Neither retries, and both act only when run: filing still needs the owner's go-ahead.
  - **Seen with 41:** `make_branches.sh` builds on the container's `master`, which is
    `95408044f7` in the image, so fast-forward it first when upstream has moved (41's draft has
    the commands). Two defects of `file_upstream.py` were corrected after the filing
    (uncommitted): its "CRLF in the filing text" check could never fire, because `read_text`
    converts line endings (it now reads bytes; the texts of 41 were checked byte by byte, no CR);
    and `mr` read the commit list at once, got 0 commits for !58 and ended with "CHECK FAILED" on
    a correct merge request (it now waits for the commits as for the diff).
- **`closes_issues` is empty for every merge request** of `pub/frama-c`, old and new: the project
  has `autoclose_referenced_issues` off. "Closes #N" still links the two, but merging will not
  close the issue.
- **Text changes made while filing:** 29's merge request cites #2826 and #2827 for the two bittree
  defects of its closing note; 40's issue says a manual-only merge request is sent.
- **Open questions settled by filing as they stood:** the owner did not answer the rows of 28 to
  39 in "Open questions for the owner" one by one, so each package went up with the option that
  row calls "current". The ones that shape what the maintainers see:
  - 33 is filed although upstream tracks the defect privately as e-acsl#118 (its text says so);
  - 30, 31 and 32 are three merge requests, and 33 a fourth that regenerates three oracles;
  - 34 is one issue for the kernel and the libc parts;
  - 28 adds a kernel function (`demote_list`) inside an E-ACSL merge request;
  - 39 keeps the packed attribute on `struct epoll_event`;
  - 35 leaves `#define __restrict__` in `features.h`, and 36 leaves `tls:N` unread.
  Any of these can still change on the merge request if the maintainers or the owner prefer.
- **Rendering checked:** each stored description was rendered through GitLab's markdown endpoint.
  No user mention, no strikethrough (`35.0~~dev` stays literal), every code block closed, and the
  `#N` / `!N` links are the intended ones.
- **Not run:** `make default-tests` as a whole on the new branches (the suites named in each
  merge request were), 32-bit targets, and the manual build for !57.
- **Patch 39** was corrected before filing (four new files were created executable); see the
  2026-11-17 section.

## Status update (2026-11-17)

This section is newer than the one below and wins where they differ.

- **Upstream moved:** `master` is `95408044f7` (2026-11-16, the 34.0 Selenium release merged; 30
  commits after `3dff90fc70`). It changes `plugins/e-acsl/src/analyses/typing.ml`, which patches 04
  (!29), 05 (!36) and 16 (!37) also change. All three, and 28 to 31, still apply
  (`git apply --check`). GitLab reports !36 and !37 as mergeable and has not computed !29. None of
  the three filed patches was rebuilt on the new base.
- **Images:** `framac-master-audit:3dff90f`, its `-p28` to `-p31` variants and `framac-lint:3dff90f`
  no longer exist on the host (gone since the disk-full incident of 2026-11-17), and their recipe
  was never recorded. The recipe is now
  [`../../../tools/upstream_audit/Dockerfile`](../../../tools/upstream_audit/Dockerfile); it built
  `framac-master-audit:9540804` (8.6 GB: `master` `95408044f7`, ocp-indent 1.10.0, headache 1.08,
  clang-format 19.1.7, alt-ergo 2.6.4, why3 1.8.2, Z3 4.13.3, CVC5 1.1.2). One image now serves the
  builds and the lint.
- **28 to 31 re-validated on `95408044f7`** with
  [`../../../tools/upstream_audit/revalidate.sh`](../../../tools/upstream_audit/revalidate.sh), one
  patch per branch from `master`. Every step gave the expected result:
  - `git am --keep-non-patch` applies each patch.
  - The reproducer shows the bug on pristine `master` and the documented output with the patch.
  - Each new test fails on `master`'s sources and passes with the patch: 28 in the default
    configuration (generated code), 29 and 30 in the default and `dev` configurations, 31 in `dev`
    (a runtime fix; its default oracle does not depend on it). 28's test passes in `dev` on
    `master`, as its commit message says: the suite compiles with gcc and `-fno-merge-constants`.
  - The default configuration of the whole E-ACSL suite passes with each patch (198 result logs).
  - `./dev/check-files.sh -p HEAD~1` passes for each. Negative controls on the new image: a
    mis-indented `.ml`, an unformatted `.c` and a `.ml` without its licence header are each rejected.
  - Cases that must still abort do: `%u` with a `signed char`, `%d` with an `unsigned int` and
    `%lu` with an `unsigned char` (30); an unterminated string after a `double`, reported on its own
    directive (31); `\object_pointer` one byte before and two past a `const` array (29).
- **Not-run items of 2026-11-16, now run:** the `format/` `dev` configuration with 28 (`fprintf.c`,
  `printf.c` with its 380 cases, `sprintf.c`) passes; with 30 and 31 together (`git am`, then
  `git am --3way`), the `format/` `dev` configuration (the three upstream tests and the two new
  ones) and the default configuration of the whole E-ACSL suite pass. Each `dev` run took about
  11 s: an abort in a container now takes 6 ms on this host, with the core limit at 0.
- **Still not run for 28 to 31:** 32-bit targets (no 32-bit libc in the image), and `make
  default-tests` outside E-ACSL for 28, which changes the kernel module `Demote_string_literal`
  (the old `demote` keeps its behaviour; E-ACSL is its only caller checked).
- **Fork:** `Harvester57/frama-c` is `internal` since 2026-11-17 (an admin lifted the instance
  restriction), so reviewers can fetch the branches.
- **Triage by the maintainers (2026-11-17), no comment on content yet:** the E-ACSL issues got the
  `e-acsl` label; #2800, #2801 and #2808 are assigned to `jischard`, #2811 to `lcorrenson`; !27 is
  under review by `perrelle`. 15 (#2815) and 22 (#2816) still wait for their design answer.
- **Drafted, not filed (2026-11-17): 32 to 40.** Nine candidates from the pipeline's runs
  and from the earlier audit notes, analysed on `95408044f7`. All nine reproduce on `master`
  and on `34.0~beta` (`framac-analysis:latest`): in the second run the nine scripts printed the
  same output on both, apart from the Alt-Ergo version and the times in 40. Seven have a patch (32, 33, 35, 36, 37, 38, 39); 34 and 40 are issues only.
  - **Second run of every patch**, after the drafting agents' own validation, with `revalidate.sh`
    in fresh containers:
    - `git am --keep-non-patch` applies each on `95408044f7`. No patch changes the mode of an
      existing file or creates an executable one (after the correction of 39 below).
    - Each reproducer prints the documented "before" output on the pristine image and the
      documented "after" output with the patch installed.
    - Each new test fails on `master`'s sources and passes with the patch: 33 in the default and
      `dev` configurations; 35 and 39 in the default one (a syntax error, and
      `fatal error: sys/epoll.h`); 32, 36, 37 and 38 in `dev` (runtime fixes; their default oracles
      do not depend on the fix).
    - The default configuration of the whole E-ACSL suite passes with each patch, and so do
      `tests/syntax` with 35 and `tests/libc` with 39.
    - `./dev/check-files.sh -p HEAD~1` passes for each.
  - **Combinations run:** 30, 31 and 32 as a stack (`format/` in `dev`, and the whole E-ACSL suite
    in the default configuration); 33 alone with `format/` in `dev`; 37 and 38 together
    (`special/` in `dev`, and both reproducers: every line passes, including the `-G clang` line
    that 38 alone leaves failing).
  - **Corrected during the second run:** patch 39 carried two file-mode changes
    (`100644` to `100755`) and was re-exported without them. A read of the seven patches
    (2026-11-18) then found that the same patch still created four new files as executable
    (`share/libc/sys/epoll.h`, `share/libc/sys/inotify.h` and their two test sources), which the
    check of that time did not look for. It was re-exported again (from commit `732f33be36`; `git
    am` gives the same tree), `revalidate.sh` now also reports `create mode 100755`, and the whole
    `package 39` run was repeated on the new file: every step as before.
  - **What the read covered (2026-11-18):** every source hunk of 32, 33, 35, 36, 37, 38 and 39,
    line by line, with 32 and 37 checked against the upstream code around them: nothing else
    found. The new test sources were read; their oracles were checked by running the tests, not
    by reading them. The 8,400 lines of regenerated oracles in 33 were classified mechanically:
    every removed line has an added counterpart that differs only by a string literal replaced
    with its `__fc_lit_string` global or by line wrapping, and the added lines are those globals,
    their `store_block` / `mark_readonly` / `full_init` / `delete_block` calls, the
    `__e_acsl_globals_init` scaffolding, and the tracking of two locals passed to a format
    function (`buf`, `pstr`). The `signal_eval` literals change too because that test helper
    passes its argument to `fprintf("%s")`.
  - **Limits stated in the packages:** 32 leaves POSIX numbered `*` arguments (`%2$*1$d`)
    unchecked. 33 regenerates three existing default oracles (`gen_printf.0.c`, `gen_fprintf.0.c`,
    `gen_sprintf.0.c`), and upstream already tracks the defect privately as e-acsl#118 (named in a
    comment of its test configuration). 36 does not make `--zone-sizes tls:N` work (the value is
    never read). 38 is complete under `-G clang` only with 37.
  - **Not run:** 32-bit targets; 33 together with 30 to 32 (the `gen_*.0.c` oracles of their tests
    then need regenerating); the bittree model on test directories other than `special/` and
    `memory/`; `make default-tests` as a whole (only the suites named above).
  - **Duplicates:** each drafting agent searched the tracker through the read-only API (issues and
    merge requests, all states) and found none. Neighbours named in the texts: #980 (closed),
    #2802 / !33, #2807, #2810 / !41.

## Status (2026-11-15)

- **Filed:** Issue 24 as [#2793](https://git.frama-c.com/pub/frama-c/-/work_items/2793)
  (2026-11-15, account Harvester57), with its fix as merge request
  [!25](https://git.frama-c.com/pub/frama-c/-/merge_requests/25) from the fork `Harvester57/frama-c`
  (private, as GitLab created it), branch `fix/eacsl-guarded-quantifier-goal`, commit `ffccf6f0d7`
  authored with the GitLab noreply address. The CONTRIBUTING and CLA checkboxes of the MR template
  are left for the owner to tick.
- **Filed:** Issue 27 as [#2794](https://git.frama-c.com/pub/frama-c/-/work_items/2794) and Issue 23
  as [#2795](https://git.frama-c.com/pub/frama-c/-/work_items/2795) (2026-11-15). #2794 first went
  up with "reported separately" in place of the link to 23; its description was edited to cite #2795
  once 23 was filed. Their shared fix is merge request
  [!26](https://git.frama-c.com/pub/frama-c/-/merge_requests/26) (branch
  `fix/eacsl-readonly-global-address`, commit `e3e37e8966`, same author and checkboxes as !25),
  which closes both.
- **Filed (batch 1, 2026-11-15):** 03, 13, 04, 04b, 14, 08, 18, 17, 21, 05 and 16, as issues
  #2796–#2806 with merge requests !27–!37, one per issue, in that order (numbers in the table
  below). Same fork, author and checkboxes as !25. After filing, #2797 (13), #2801 (08) and !32 (08)
  were edited to cite each other, and the `#<issue>` placeholders in the filing texts now hold the
  real numbers.
- **Filed (batch 2, 2026-11-15):** 01, 09, 12, 10, 19, 20, 25 and 26, as issues #2807–#2814 with
  merge requests !38–!45, in that order. 10's branch is stacked on 12's, so !41 also shows 12's
  commit, and its description says it depends on !40.
- **Filed:** 15 as [#2815](https://git.frama-c.com/pub/frama-c/-/work_items/2815) (2026-11-15), issue only.
- **Filed:** 22 as [#2816](https://git.frama-c.com/pub/frama-c/-/work_items/2816) (2026-11-15),
  issue only. It lists three possible fixes (the validated patch, a separate table, keeping the RTL
  declaration) and asks the maintainers to choose; the MR text and patch wait for their answer.
- Every package up to 27 is filed. Each further issue or merge request needs the owner's go-ahead.
- **Ready, not filed (2026-11-16):** 28, 29, 30 and 31, found during the c-ares run-1 supervision.
  `master` was still `3dff90fc70` on 2026-11-16 (`git ls-remote`). Each has a full package (issue,
  MR text, reproducer, patch). All four bugs reproduce on `master` and `34.0~beta`.
  - Each patch applies alone on `3dff90fc70` (`git am --keep-non-patch`) and after the 22 earlier
    patches (`git am --3way`). 30 and 31 also apply together in either order. Each was built in
    `framac-master-audit:3dff90f`, and its reproducer was rerun before and after; the patched builds
    are kept as images `framac-master-audit:3dff90f-p28` to `-p31`. The new test of each fails on
    `master` and passes with the patch, and `./dev/check-files.sh -p HEAD~1` passes.
  - **Overlaps with open MRs:** 28 changes `injector.ml` and two concurrency oracles that !28 (13)
    also changes, and 28 changes how !33 (18) registers `"PATH"`; the tests of 30 and 31 include
    `utils/signalled.h`, whose formals !28 instruments. Whichever lands second regenerates those
    oracles; each MR text says so.
  - **Not run:** 28: `format/` `dev` stopped at 1,003 s (no difference so far; master as slow).
    30 and 31: `sprintf.c` in `dev`, `printf.c` in `dev` with both patches together, and 32-bit
    targets (no 32-bit libc in the images).
  - 30's issue asks the maintainers about `int` against `unsigned int` (strict C11 7.21.6.1p9 or
    the 7.16.1.1p2 rule); its MR only accepts promoted unsigned small types, so upstream's
    `printf.c` expectations do not change.
- **Base:** every package was checked against upstream `master` at `3dff90fc70` (2026-11-13), built
  from source in Docker, and against the `34.0~beta (Selenium)` release. All 24 bugs reproduce on
  both.
- **Patches:** 22 of them are validated: each was built and its reproducer run before (bug shows)
  and after (bug gone). The ptests of the touched suites were run. Each MR's "Testing" section lists
  exactly what ran.
- **Applying:** each applies with `git am --keep-non-patch` on its own branch from pristine
  `3dff90fc70`, except 10, which goes on top of 12. All 22 also apply in sequence with `git am --3way`;
  the only overlap is the E-ACSL `Changelog`, which upstream merges with `merge=union`.
- **Regression tests:** every patch adds one, with three exceptions:
  - 10 has none (the E-ACSL suite compiles with gcc);
  - 03's test is the 4 updated `tests/variadic/known` oracles;
  - 16's new test was not confirmed by name to fail on `master` (its reproducer was).
- **ptests not run:**
  - the E-ACSL `dev` configuration of `libc/` for 21, 22, 24 and 27;
  - the `format/` `dev` configuration, which seemed to hang on unpatched `master` too. It does not
    hang: every expected abort paid the WSL2 crash-dump pipe. With `ulimit -c 1` before
    `dune build`, `printf.c` alone finishes in 12-14 minutes (2026-11-16, packages 30 and 31);
  - the WP qualif and counter-example configurations for 19.
- **No patch:** 15 needs a design choice from the maintainers; its issue text lists three options.
  23 has the same root cause as 27, and patch 27 fixes both.
- **Duplicates:** the tracker was searched live on 2026-11-15 (issues and MRs, all states,
  authenticated read-only API) for every bug, and none was found.
  - #2752 and #2787 (WP counter-examples) are related to 19 but distinct; its issue text says why.
  - #197 is a different bug from 22.
  - #177 is the closed issue that 13 shows failing again.

## Coverage

All paths below are relative to this folder.

- **Draft:** the long analysis.
- **Repro:** `repro/<NN>-<slug>.sh` plus its `.c` files.
- **Patch:** `patches/<NN>-<slug>.patch`. "Validated" means built, and the reproducer run before and
  after on `master` `3dff90fc70` (01 to 27), `95408044f7` (28 to 40), `b80fcac74f` (41, 42),
  `189053d4a2` (46), `382121def1` (88, 90, 100), `28dbd8c23b` (44, 55 to 57, 64 to 68, 72 to 75,
  89, 91 to 99, 101 to 102), or `438c6df4` (43, 50 to 54, 59 to 62, 69 to 71, 76 to 87, 103, 104;
  `pub/meta` `0549954` for 47, 48).

| # | Component | Bug | Draft | Issue | MR | Repro | Patch |
| :-- | :-- | :-- | :-- | :-- | :-- | :-- | :-- |
| 01 | e-acsl-gcc | Option arguments read again as options | [draft](./frama-c-eacsl-gcc-option-arguments-reparsed.md) | [issue](./filing/01-eacsl-gcc-option-arguments-reparsed-issue.md), filed [#2807](https://git.frama-c.com/pub/frama-c/-/work_items/2807) | [MR](./filing/01-eacsl-gcc-option-arguments-reparsed-mr.md), opened [!38](https://git.frama-c.com/pub/frama-c/-/merge_requests/38) | [sh](./repro/01-eacsl-gcc-option-arguments-reparsed.sh) | [validated](./patches/01-eacsl-gcc-option-arguments-reparsed.patch) |
| 03 | Kernel (Variadic) | Fallback name printed in local initializers | [draft](./frama-c-variadic-fallback-local-init.md) | [issue](./filing/03-variadic-fallback-local-init-issue.md), filed [#2796](https://git.frama-c.com/pub/frama-c/-/work_items/2796) | [MR](./filing/03-variadic-fallback-local-init-mr.md), opened [!27](https://git.frama-c.com/pub/frama-c/-/merge_requests/27) | [sh](./repro/03-variadic-fallback-local-init.sh) | [validated](./patches/03-variadic-fallback-local-init.patch) |
| 04 | E-ACSL | Unbounded range aborts the instrumentation | [draft](./frama-c-eacsl-unbounded-range-abort.md) | [issue](./filing/04-eacsl-unbounded-range-abort-issue.md), filed [#2798](https://git.frama-c.com/pub/frama-c/-/work_items/2798) | [MR](./filing/04-eacsl-unbounded-range-abort-mr.md), opened [!29](https://git.frama-c.com/pub/frama-c/-/merge_requests/29) | [sh](./repro/04-eacsl-unbounded-range-abort.sh) | [validated](./patches/04-eacsl-unbounded-range-abort.patch) |
| 04b | Libc | `getsockopt` precondition unsatisfiable | [draft](./frama-c-getsockopt-unbounded-range.md) | [issue](./filing/04b-libc-getsockopt-unbounded-range-issue.md), filed [#2799](https://git.frama-c.com/pub/frama-c/-/work_items/2799) | [MR](./filing/04b-libc-getsockopt-unbounded-range-mr.md), opened [!30](https://git.frama-c.com/pub/frama-c/-/merge_requests/30) | [sh](./repro/04b-libc-getsockopt-unbounded-range.sh) | [validated](./patches/04b-libc-getsockopt-unbounded-range.patch) |
| 05 | E-ACSL | `sizeof`/alignof of an incomplete type | [draft](./frama-c-eacsl-incomplete-type-sizeof.md) | [issue](./filing/05-eacsl-incomplete-type-sizeof-issue.md), filed [#2805](https://git.frama-c.com/pub/frama-c/-/work_items/2805) | [MR](./filing/05-eacsl-incomplete-type-sizeof-mr.md), opened [!36](https://git.frama-c.com/pub/frama-c/-/merge_requests/36) | [sh](./repro/05-eacsl-incomplete-type-sizeof.sh) | [validated](./patches/05-eacsl-incomplete-type-sizeof.patch) |
| 08 | E-ACSL | False `\initialized(&\result.f)` | [draft](./frama-c-eacsl-struct-result-initialized.md) | [issue](./filing/08-eacsl-struct-result-initialized-issue.md), filed [#2801](https://git.frama-c.com/pub/frama-c/-/work_items/2801) | [MR](./filing/08-eacsl-struct-result-initialized-mr.md), opened [!32](https://git.frama-c.com/pub/frama-c/-/merge_requests/32) | [sh](./repro/08-eacsl-struct-result-initialized.sh) | [validated](./patches/08-eacsl-struct-result-initialized.patch) |
| 09 | E-ACSL | `-e-acsl-assert-print-data` aliases the wrong option | [draft](./frama-c-eacsl-assert-print-data-alias.md) | [issue](./filing/09-eacsl-assert-print-data-alias-issue.md), filed [#2808](https://git.frama-c.com/pub/frama-c/-/work_items/2808) | [MR](./filing/09-eacsl-assert-print-data-alias-mr.md), opened [!39](https://git.frama-c.com/pub/frama-c/-/merge_requests/39) | [sh](./repro/09-eacsl-assert-print-data-alias.sh) | [validated](./patches/09-eacsl-assert-print-data-alias.patch) |
| 10 | e-acsl-gcc | `-G clang` overwrites CFLAGS | [draft](./frama-c-eacsl-gcc-clang-cflags.md) | [issue](./filing/10-eacsl-gcc-clang-cflags-issue.md), filed [#2810](https://git.frama-c.com/pub/frama-c/-/work_items/2810) | [MR](./filing/10-eacsl-gcc-clang-cflags-mr.md), opened [!41](https://git.frama-c.com/pub/frama-c/-/merge_requests/41) | [sh](./repro/10-eacsl-gcc-clang-cflags.sh) | [validated, on top of 12](./patches/10-eacsl-gcc-clang-cflags.patch) |
| 12 | e-acsl-gcc | Compiles without `-D_DEFAULT_SOURCE` | [draft](./frama-c-eacsl-gcc-default-source.md) | [issue](./filing/12-eacsl-gcc-default-source-issue.md), filed [#2809](https://git.frama-c.com/pub/frama-c/-/work_items/2809) | [MR](./filing/12-eacsl-gcc-default-source-mr.md), opened [!40](https://git.frama-c.com/pub/frama-c/-/merge_requests/40) | [sh](./repro/12-eacsl-gcc-default-source.sh) | [validated](./patches/12-eacsl-gcc-default-source.patch) |
| 13 | E-ACSL | Formals never marked initialized (#177 again) | [draft](./frama-c-eacsl-formal-params-initialized.md) | [issue](./filing/13-eacsl-formal-params-initialized-issue.md), filed [#2797](https://git.frama-c.com/pub/frama-c/-/work_items/2797) | [MR](./filing/13-eacsl-formal-params-initialized-mr.md), opened [!28](https://git.frama-c.com/pub/frama-c/-/merge_requests/28) | [sh](./repro/13-eacsl-formal-params-initialized.sh) | [validated](./patches/13-eacsl-formal-params-initialized.patch) (57 oracles) |
| 14 | E-ACSL | `<==>` over a labelled term aborts | [draft](./frama-c-eacsl-iff-labelled-term.md) | [issue](./filing/14-eacsl-iff-labelled-term-issue.md), filed [#2800](https://git.frama-c.com/pub/frama-c/-/work_items/2800) | [MR](./filing/14-eacsl-iff-labelled-term-mr.md), opened [!31](https://git.frama-c.com/pub/frama-c/-/merge_requests/31) | [sh](./repro/14-eacsl-iff-labelled-term.sh) | [validated](./patches/14-eacsl-iff-labelled-term.patch) |
| 15 | E-ACSL | `--temporal`: function address argument aborts | [draft](./frama-c-eacsl-temporal-function-address-argument.md) | [issue](./filing/15-eacsl-temporal-function-address-argument-issue.md), filed [#2815](https://git.frama-c.com/pub/frama-c/-/work_items/2815) | none | [sh](./repro/15-eacsl-temporal-function-address-argument.sh) | none (design choice) |
| 16 | E-ACSL | `loop variant len(s)` aborts (typing not performed) | [draft](./frama-c-eacsl-loop-variant-logic-function-application.md) | [issue](./filing/16-eacsl-loop-variant-logic-function-application-issue.md), filed [#2806](https://git.frama-c.com/pub/frama-c/-/work_items/2806) | [MR](./filing/16-eacsl-loop-variant-logic-function-application-mr.md), opened [!37](https://git.frama-c.com/pub/frama-c/-/merge_requests/37) | [sh](./repro/16-eacsl-loop-variant-logic-function-application.sh) | [validated](./patches/16-eacsl-loop-variant-logic-function-application.patch) |
| 17 | E-ACSL | `memcmp` replacement rejects overlapping buffers | [draft](./frama-c-eacsl-memcmp-overlapping-buffers.md) | [issue](./filing/17-eacsl-memcmp-overlapping-buffers-issue.md), filed [#2803](https://git.frama-c.com/pub/frama-c/-/work_items/2803) | [MR](./filing/17-eacsl-memcmp-overlapping-buffers-mr.md), opened [!34](https://git.frama-c.com/pub/frama-c/-/merge_requests/34) | [sh](./repro/17-eacsl-memcmp-overlapping-buffers.sh) | [validated](./patches/17-eacsl-memcmp-overlapping-buffers.patch) |
| 18 | E-ACSL | Runtime init empties `environ` | [draft](./frama-c-eacsl-memory-init-clobbers-environ.md) | [issue](./filing/18-eacsl-memory-init-clobbers-environ-issue.md), filed [#2802](https://git.frama-c.com/pub/frama-c/-/work_items/2802) | [MR](./filing/18-eacsl-memory-init-clobbers-environ-mr.md), opened [!33](https://git.frama-c.com/pub/frama-c/-/merge_requests/33) | [sh](./repro/18-eacsl-memory-init-clobbers-environ.sh) | [validated](./patches/18-eacsl-memory-init-clobbers-environ.patch) |
| 19 | WP | A probe drops the frame of the goal | [draft](./frama-c-wp-counter-examples-drops-frame.md) | [issue](./filing/19-wp-counter-examples-drops-frame-issue.md), filed [#2811](https://git.frama-c.com/pub/frama-c/-/work_items/2811) | [MR](./filing/19-wp-counter-examples-drops-frame-mr.md), opened [!42](https://git.frama-c.com/pub/frama-c/-/merge_requests/42) | [sh](./repro/19-wp-counter-examples-drops-frame.sh) | [validated](./patches/19-wp-counter-examples-drops-frame.patch) |
| 20 | Kernel (printer) | `_Alignas` printed inside the declarator | [draft](./frama-c-kernel-alignas-member-printed-after-declarator.md) | [issue](./filing/20-kernel-alignas-member-printed-after-declarator-issue.md), filed [#2812](https://git.frama-c.com/pub/frama-c/-/work_items/2812) | [MR](./filing/20-kernel-alignas-member-printed-after-declarator-mr.md), opened [!43](https://git.frama-c.com/pub/frama-c/-/merge_requests/43) | [sh](./repro/20-kernel-alignas-member-printed-after-declarator.sh) | [validated](./patches/20-kernel-alignas-member-printed-after-declarator.patch) |
| 21 | E-ACSL | `register` local aborts under full tracking | [draft](./frama-c-eacsl-register-local-full-mtracking.md) | [issue](./filing/21-eacsl-register-local-full-mtracking-issue.md), filed [#2804](https://git.frama-c.com/pub/frama-c/-/work_items/2804) | [MR](./filing/21-eacsl-register-local-full-mtracking-mr.md), opened [!35](https://git.frama-c.com/pub/frama-c/-/merge_requests/35) | [sh](./repro/21-eacsl-register-local-full-mtracking.sh) | [validated](./patches/21-eacsl-register-local-full-mtracking.patch) |
| 22 | E-ACSL | `Unregistered("__gmpz_clear")` with `<gmp.h>` | [draft](./frama-c-eacsl-gmp-symbol-unregistered.md) | [issue](./filing/22-eacsl-gmp-symbol-unregistered-issue.md), filed [#2816](https://git.frama-c.com/pub/frama-c/-/work_items/2816) | [MR](./filing/22-eacsl-gmp-symbol-unregistered-mr.md), not opened (awaits the maintainers' choice) | [sh](./repro/22-eacsl-gmp-symbol-unregistered.sh) | [validated](./patches/22-eacsl-gmp-symbol-unregistered.patch) |
| 23 | E-ACSL | `const` union global: implicit cast to `void *` | [draft](./frama-c-eacsl-static-const-union-cast.md) | [issue](./filing/23-eacsl-static-const-union-cast-issue.md), filed [#2795](https://git.frama-c.com/pub/frama-c/-/work_items/2795) | in 27's MR, [!26](https://git.frama-c.com/pub/frama-c/-/merge_requests/26) | [sh](./repro/23-eacsl-static-const-union-cast.sh) | in [27](./patches/27-eacsl-readonly-scalar-global-address.patch) |
| 24 | E-ACSL | Guarded quantifier: conjunct after the guard unchecked (**soundness**) | [draft](./frama-c-eacsl-guarded-exists-drops-conjunct.md) | [issue](./filing/24-eacsl-guarded-exists-drops-conjunct-issue.md), filed [#2793](https://git.frama-c.com/pub/frama-c/-/work_items/2793) | [MR](./filing/24-eacsl-guarded-exists-drops-conjunct-mr.md), opened [!25](https://git.frama-c.com/pub/frama-c/-/merge_requests/25) | [sh](./repro/24-eacsl-guarded-exists-drops-conjunct.sh) | [validated](./patches/24-eacsl-guarded-exists-drops-conjunct.patch) |
| 25 | Kernel | `offsetof(T, m[i])`, non-constant index (feature request) | [draft](./frama-c-kernel-offsetof-non-constant-index.md) | [issue](./filing/25-kernel-offsetof-non-constant-index-issue.md), filed [#2813](https://git.frama-c.com/pub/frama-c/-/work_items/2813) | [MR](./filing/25-kernel-offsetof-non-constant-index-mr.md), opened [!44](https://git.frama-c.com/pub/frama-c/-/merge_requests/44) | [sh](./repro/25-kernel-offsetof-non-constant-index.sh) | [validated](./patches/25-kernel-offsetof-non-constant-index.patch) |
| 26 | Libc | Socket headers: `sin_zero`, `ip_mreq`, `fd_set` | [draft](./frama-c-libc-socket-header-gaps.md) | [issue](./filing/26-libc-socket-header-gaps-issue.md), filed [#2814](https://git.frama-c.com/pub/frama-c/-/work_items/2814) | [MR](./filing/26-libc-socket-header-gaps-mr.md), opened [!45](https://git.frama-c.com/pub/frama-c/-/merge_requests/45) | [sh](./repro/26-libc-socket-header-gaps.sh) | [validated](./patches/26-libc-socket-header-gaps.patch) |
| 27 | E-ACSL | `mark_readonly` gets a `const` global's value, not its address | [draft](./frama-c-eacsl-readonly-scalar-global-address.md) | [issue](./filing/27-eacsl-readonly-scalar-global-address-issue.md), filed [#2794](https://git.frama-c.com/pub/frama-c/-/work_items/2794) | [MR](./filing/27-eacsl-readonly-scalar-global-address-mr.md), opened [!26](https://git.frama-c.com/pub/frama-c/-/merge_requests/26) | [sh](./repro/27-eacsl-readonly-scalar-global-address.sh) | [validated](./patches/27-eacsl-readonly-scalar-global-address.patch) (also fixes 23) |
| 28 | E-ACSL | Full tracking + clang: a literal stored inside a longer one splits its block | [draft](./frama-c-eacsl-full-mtracking-tail-merged-literals.md) | [issue](./filing/28-eacsl-full-mtracking-tail-merged-literals-issue.md), filed [#2817](https://git.frama-c.com/pub/frama-c/-/work_items/2817) | [MR](./filing/28-eacsl-full-mtracking-tail-merged-literals-mr.md), opened [!46](https://git.frama-c.com/pub/frama-c/-/merge_requests/46) | [sh](./repro/28-eacsl-full-mtracking-tail-merged-literals.sh) | [validated](./patches/28-eacsl-full-mtracking-tail-merged-literals.patch) (adds kernel `Demote_string_literal.demote_list`; changes 2 concurrency oracles) |
| 29 | E-ACSL | `\object_pointer` false on read-only data (literals, `const` arrays) | [draft](./frama-c-eacsl-object-pointer-readonly-static.md) | [issue](./filing/29-eacsl-object-pointer-readonly-static-issue.md), filed [#2818](https://git.frama-c.com/pub/frama-c/-/work_items/2818) | [MR](./filing/29-eacsl-object-pointer-readonly-static-mr.md), opened [!47](https://git.frama-c.com/pub/frama-c/-/merge_requests/47) | [sh](./repro/29-eacsl-object-pointer-readonly-static.sh) | [validated](./patches/29-eacsl-object-pointer-readonly-static.patch) |
| 30 | E-ACSL | `--validate-format-strings`: `"%u"` with a promoted `unsigned char` aborts | [draft](./frama-c-eacsl-format-promoted-argument-signedness.md) | [issue](./filing/30-eacsl-format-promoted-argument-signedness-issue.md), filed [#2819](https://git.frama-c.com/pub/frama-c/-/work_items/2819) (partly a question on `int`/`unsigned`) | [MR](./filing/30-eacsl-format-promoted-argument-signedness-mr.md), opened [!48](https://git.frama-c.com/pub/frama-c/-/merge_requests/48) | [sh](./repro/30-eacsl-format-promoted-argument-signedness.sh) | [validated](./patches/30-eacsl-format-promoted-argument-signedness.patch) (static fix; no existing oracle changes) |
| 31 | E-ACSL | `--validate-format-strings`: `%s` after a `double` checks the wrong argument | [draft](./frama-c-eacsl-format-fp-argument-slots.md) | [issue](./filing/31-eacsl-format-fp-argument-slots-issue.md), filed [#2820](https://git.frama-c.com/pub/frama-c/-/work_items/2820) | [MR](./filing/31-eacsl-format-fp-argument-slots-mr.md), opened [!49](https://git.frama-c.com/pub/frama-c/-/merge_requests/49) | [sh](./repro/31-eacsl-format-fp-argument-slots.sh) | [validated](./patches/31-eacsl-format-fp-argument-slots.patch) |
| 32 | E-ACSL | `--validate-format-strings`: a `*` width or precision shifts every later argument check | [draft](./frama-c-eacsl-format-star-width-precision.md) | [issue](./filing/32-eacsl-format-star-width-precision-issue.md), filed [#2822](https://git.frama-c.com/pub/frama-c/-/work_items/2822) | [MR](./filing/32-eacsl-format-star-width-precision-mr.md), opened [!50](https://git.frama-c.com/pub/frama-c/-/merge_requests/50) | [sh](./repro/32-eacsl-format-star-width-precision.sh) | [validated](./patches/32-eacsl-format-star-width-precision.patch) (runtime only; stacks with 30 and 31 in any order; numbered `*` not covered) |
| 33 | E-ACSL | `--validate-format-strings` without `-M`: every call with a literal format aborts | [draft](./frama-c-eacsl-format-literal-without-full-mtracking.md) | [issue](./filing/33-eacsl-format-literal-without-full-mtracking-issue.md), filed [#2821](https://git.frama-c.com/pub/frama-c/-/work_items/2821) (upstream's private e-acsl#118) | [MR](./filing/33-eacsl-format-literal-without-full-mtracking-mr.md), opened [!51](https://git.frama-c.com/pub/frama-c/-/merge_requests/51) | [sh](./repro/33-eacsl-format-literal-without-full-mtracking.sh) | [validated](./patches/33-eacsl-format-literal-without-full-mtracking.patch) (regenerates 3 existing `format/` oracles) |
| 34 | Libc / Kernel | GCC `__builtin_{add,sub,mul}_overflow`: wrong Eva result for mixed operand types, parse error for `char` operands, `_p` forms missing, uncompilable implicit declaration | [draft](./frama-c-kernel-gcc-overflow-builtins.md) | [issue](./filing/34-kernel-gcc-overflow-builtins-issue.md), filed [#2823](https://git.frama-c.com/pub/frama-c/-/work_items/2823) | none | [sh](./repro/34-kernel-gcc-overflow-builtins.sh) | none (the issue lists five options) |
| 35 | Kernel | `__restrict__` is a syntax error unless a Frama-C libc header is included | [draft](./frama-c-kernel-restrict-gnu-spelling.md) | [issue](./filing/35-kernel-restrict-gnu-spelling-issue.md), filed [#2824](https://git.frama-c.com/pub/frama-c/-/work_items/2824) | [MR](./filing/35-kernel-restrict-gnu-spelling-mr.md), opened [!52](https://git.frama-c.com/pub/frama-c/-/merge_requests/52) | [sh](./repro/35-kernel-restrict-gnu-spelling.sh) | [validated](./patches/35-kernel-restrict-gnu-spelling.patch) (one lexer line and a test) |
| 36 | E-ACSL | `--zone-sizes heap:2048` or `stack:2048`: every run crashes (`int` overflow of the size in bytes) | [draft](./frama-c-eacsl-heap-zone-size-overflow.md) | [issue](./filing/36-eacsl-heap-zone-size-overflow-issue.md), filed [#2825](https://git.frama-c.com/pub/frama-c/-/work_items/2825) | [MR](./filing/36-eacsl-heap-zone-size-overflow-mr.md), opened [!53](https://git.frama-c.com/pub/frama-c/-/merge_requests/53) | [sh](./repro/36-eacsl-heap-zone-size-overflow.sh) | [validated](./patches/36-eacsl-heap-zone-size-overflow.patch) |
| 37 | E-ACSL | bittree model: `pt_lookup` returns an uninitialized pointer (every `free` aborts); `int main(void)` crashes at exit | [draft](./frama-c-eacsl-bittree-lookup-uninitialized.md) | [issue](./filing/37-eacsl-bittree-lookup-uninitialized-issue.md), filed [#2826](https://git.frama-c.com/pub/frama-c/-/work_items/2826) | [MR](./filing/37-eacsl-bittree-lookup-uninitialized-mr.md), opened [!54](https://git.frama-c.com/pub/frama-c/-/merge_requests/54) | [sh](./repro/37-eacsl-bittree-lookup-uninitialized.sh) | [validated](./patches/37-eacsl-bittree-lookup-uninitialized.patch) |
| 38 | E-ACSL | bittree model: `stdin`, `stdout`, `stderr` and `errno` are not tracked | [draft](./frama-c-eacsl-bittree-standard-streams-untracked.md) | [issue](./filing/38-eacsl-bittree-standard-streams-untracked-issue.md), filed [#2827](https://git.frama-c.com/pub/frama-c/-/work_items/2827) | [MR](./filing/38-eacsl-bittree-standard-streams-untracked-mr.md), opened [!55](https://git.frama-c.com/pub/frama-c/-/merge_requests/55) | [sh](./repro/38-eacsl-bittree-standard-streams-untracked.sh) | [validated](./patches/38-eacsl-bittree-standard-streams-untracked.patch) (one line; complete under `-G clang` only with 37) |
| 39 | Libc | Linux `<sys/epoll.h>` and `<sys/inotify.h>` are missing (feature request) | [draft](./frama-c-libc-linux-header-gaps.md) | [issue](./filing/39-libc-linux-header-gaps-issue.md), filed [#2828](https://git.frama-c.com/pub/frama-c/-/work_items/2828) | [MR](./filing/39-libc-linux-header-gaps-mr.md), opened [!56](https://git.frama-c.com/pub/frama-c/-/merge_requests/56) | [sh](./repro/39-libc-linux-header-gaps.sh) | [validated](./patches/39-libc-linux-header-gaps.patch) (two headers with contracts, 10 files) |
| 40 | WP | `-wp-report-json` keeps one prover per goal (feature request); two errors in the manual | [draft](./frama-c-wp-report-per-prover-results.md) | [issue](./filing/40-wp-report-per-prover-results-issue.md), filed [#2829](https://git.frama-c.com/pub/frama-c/-/work_items/2829) | [MR](./filing/40-wp-report-per-prover-results-mr.md), opened [!57](https://git.frama-c.com/pub/frama-c/-/merge_requests/57) (manual only; does not close the issue) | [sh](./repro/40-wp-report-per-prover-results.sh) | [manual only](./patches/40-wp-report-per-prover-results.patch) (two sentences; lint run, manual not built) |
| 41 | Libc | `<sys/ioctl.h>`: `TIOCMGET`/`TIOCMSET` without the `TIOCM_*` modem-line bits | [draft](./frama-c-libc-ioctl-modem-bits.md) | [issue](./filing/41-libc-ioctl-modem-bits-issue.md), filed [#2830](https://git.frama-c.com/pub/frama-c/-/work_items/2830) | [MR](./filing/41-libc-ioctl-modem-bits-mr.md), opened [!58](https://git.frama-c.com/pub/frama-c/-/merge_requests/58) | [sh](./repro/41-libc-ioctl-modem-bits.sh) | [validated](./patches/41-libc-ioctl-modem-bits.patch) on `b80fcac74f` (eleven macros and a test, 3 files) |
| 42 | WP | Hexadecimal floating-point literals not read: `DBL_MAX` bound dropped, lemma stops WP, and `0x1.8p1f` read as 0 under `-wp-model +real` (**soundness**); `f32`/`f64` suffixes rejected | [draft](./frama-c-wp-hexadecimal-float-literals.md) | [issue](./filing/42-wp-hexadecimal-float-literals-issue.md), filed [#2831](https://git.frama-c.com/pub/frama-c/-/work_items/2831) | [MR](./filing/42-wp-hexadecimal-float-literals-mr.md), opened [!59](https://git.frama-c.com/pub/frama-c/-/merge_requests/59) | [sh](./repro/42-wp-hexadecimal-float-literals.sh) | [validated](./patches/42-wp-hexadecimal-float-literals.patch) on `b80fcac74f` (one function and a test, 6 files) |
| 43 | E-ACSL | Real constants that are not exactly a `double`: unexpected error with an exponent or in hexadecimal (`1e-9`), and a `long double` one (`0.1L`) is 0 at run time | [draft](./frama-c-eacsl-real-constant-notation.md) | [issue](./filing/43-eacsl-real-constant-notation-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/43-eacsl-real-constant-notation-mr.md), opened [!104](https://git.frama-c.com/pub/frama-c/-/merge_requests/104) | [sh](./repro/43-eacsl-real-constant-notation.sh) | [validated](./patches/43-eacsl-real-constant-notation.patch) on `438c6df4` (one function and a test, 5 files) |
| 44 | Libc | `strlcat`: the result is stated against `dest` after the call, and `assigns` covers a byte past `n`; Eva gives a wrong result without an alarm, WP proves a false postcondition (**soundness**) | [draft](./frama-c-libc-strlcat-contract.md) | [issue](./filing/44-libc-strlcat-contract-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/44-libc-strlcat-contract-mr.md), opened [!78](https://git.frama-c.com/pub/frama-c/-/merge_requests/78) | [sh](./repro/44-libc-strlcat-contract.sh) | [validated](./patches/44-libc-strlcat-contract.patch) on `28dbd8c23b` (four clauses and a test, 4 files) |
| 45 | MetAcsl | `\result` is refused in a `\postcond` property (`\result meaningless`); under `\tguard` it collapses to `\true` | [draft](./frama-c-metacsl-result-in-postcond.md) | [issue](./filing/45-metacsl-result-in-postcond-issue.md), **not filed** (pub/meta; listed in #2832) | [MR](./filing/45-metacsl-result-in-postcond-mr.md), **not opened** | [sh](./repro/45-metacsl-result-in-postcond.sh) | [built](./patches/45-metacsl-result-in-postcond.patch) on pub/meta `4f43801390` (`meta_parse.ml`, doc and a test) |
| 46 | Libc | `<sched.h>`: no `cpu_set_t`, `CPU_*` macros or `sched_setaffinity`/`sched_getaffinity` | [draft](./frama-c-libc-sched-cpu-set.md) | [issue](./filing/46-libc-sched-cpu-set-issue.md), **not filed** (listed in #2832) | [MR](./filing/46-libc-sched-cpu-set-mr.md), **not opened** | [sh](./repro/46-libc-sched-cpu-set.sh) | [validated](./patches/46-libc-sched-cpu-set.patch) on `189053d4a2` (`sched.h` + `sched_cpu_set.c`, 4 files) |
| 47 | MetAcsl | Callee `Old`/`Pre`/`Here` labels copied into `\written`/`\read` instances at a call: `Old` aborts E-ACSL and WP, `Pre` and `Here` (under `After`) let WP prove false properties (**soundness**) | [draft](./frama-c-metacsl-callee-old-label-in-written.md) | [issue](./filing/47-metacsl-callee-old-label-in-written-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/47-metacsl-callee-old-label-in-written-mr.md), opened [pub/meta!2](https://git.frama-c.com/pub/meta/-/merge_requests/2) | [sh](./repro/47-metacsl-callee-old-label-in-written.sh) | [validated](./patches/47-metacsl-callee-old-label-in-written.patch) on pub/meta `0549954` (one visitor and a test) |
| 48 | MetAcsl | `-meta-fold`: folded instances have no location (`<unknown>:0` under E-ACSL) | [draft](./frama-c-metacsl-fold-annotation-location.md) | [issue](./filing/48-metacsl-fold-annotation-location-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/48-metacsl-fold-annotation-location-mr.md), opened [pub/meta!3](https://git.frama-c.com/pub/meta/-/merge_requests/3) | [sh](./repro/48-metacsl-fold-annotation-location.sh) | [validated](./patches/48-metacsl-fold-annotation-location.patch) on pub/meta `0549954` (locations passed, new test + one oracle) |
| 49 | MetAcsl | Feature: a call to a function without specification gets no `\writing`/`\reading` instance and no warning (libc under `e-acsl-gcc`); `\written`/`\read` terms lack locations (`<unknown>:0` E-ACSL guards) | [draft](./frama-c-metacsl-eacsl-libc-instances.md) | [issue](./filing/49-metacsl-eacsl-libc-instances-issue.md), **not filed** (pub/meta; listed in #2832) | [MR](./filing/49-metacsl-eacsl-libc-instances-mr.md), **not opened** | [sh](./repro/49-metacsl-eacsl-libc-instances.sh) | [built](./patches/49-metacsl-eacsl-libc-instances.patch) on pub/meta `4f43801390` (warning only) |
| 50 | E-ACSL | `--validate-format-strings`: `Assertion failed` in `functions.ml:156` on `enum` arguments and `Options.fatal` on `enum *` pointers | [draft](./frama-c-eacsl-format-enum-argument.md) | [issue](./filing/50-eacsl-format-enum-argument-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/50-eacsl-format-enum-argument-mr.md), opened [!105](https://git.frama-c.com/pub/frama-c/-/merge_requests/105) | [sh](./repro/50-eacsl-format-enum-argument.sh) | [validated](./patches/50-eacsl-format-enum-argument.patch) on `438c6df4` (`functions.ml` + `printf_enum.c`, 5 files; stacks with !48) |
| 51 | Kernel (printer) | `H10+N4`: `CReal` without text truncated to 12 digits (`double` precision loss) and non-finite `inf`/`-inf`/`nan` printed as undeclared C identifiers under `-constfold` / `e-acsl-gcc` | [draft](./frama-c-kernel-float-const-printing.md) | [issue](./filing/51-kernel-float-const-printing-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/51-kernel-float-const-printing-mr.md), opened [!84](https://git.frama-c.com/pub/frama-c/-/merge_requests/84) | [sh](./repro/51-kernel-float-const-printing.sh) | [validated](./patches/51-kernel-float-const-printing.patch) on `438c6df4` (`cil_printer.ml`; stacks 4-way with 20, 78, 79) |
| 52 | E-ACSL | `H11`: rational cast to `double`/`float` truncated toward zero by `mpq_get_d` (true assertions abort, false assertions pass; **soundness**) | [draft](./frama-c-eacsl-rational-cast-double-rounding.md) | [issue](./filing/52-eacsl-rational-cast-double-rounding-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/52-eacsl-rational-cast-double-rounding-mr.md), opened [!106](https://git.frama-c.com/pub/frama-c/-/merge_requests/106) | [sh](./repro/52-eacsl-rational-cast-double-rounding.sh) | [validated](./patches/52-eacsl-rational-cast-double-rounding.patch) on `438c6df4` (`gmp.ml` + RTL helpers; stacks with 43) |
| 53 | E-ACSL | `H15`: non-finite suffixed real constant (`1e40f`) emitted as `inf` (fails to compile) or passed to `__gmpq_set_d` (`SIGFPE`) | [draft](./frama-c-eacsl-non-finite-real-constant.md) | [issue](./filing/53-eacsl-non-finite-real-constant-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/53-eacsl-non-finite-real-constant-mr.md), opened [!107](https://git.frama-c.com/pub/frama-c/-/merge_requests/107) | [sh](./repro/53-eacsl-non-finite-real-constant.sh) | [validated](./patches/53-eacsl-non-finite-real-constant.patch) on `438c6df4` (`interval.ml` + `translate_terms.ml`) |
| 54 | E-ACSL | `L4`: `typing was not performed` internal error on `stpncpy`/`strlcat` and quantifiers with unsupported sibling terms (distinct from `#2806`/`!37`) | [draft](./frama-c-eacsl-typing-not-performed-guard.md) | [issue](./filing/54-eacsl-typing-not-performed-guard-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/54-eacsl-typing-not-performed-guard-mr.md), opened [!108](https://git.frama-c.com/pub/frama-c/-/merge_requests/108) | [sh](./repro/54-eacsl-typing-not-performed-guard.sh) | [validated](./patches/54-eacsl-typing-not-performed-guard.patch) on `438c6df4` (`typing.ml`; stacks 4-way with 04, 05, 16) |
| 55 | Eva | `H14`: `numerors` domain decimal-only literal parser turns hex floats (`DBL_MAX`, `FLT_MAX`, `0x1.8p1`, `0x1.ep0`) and non-finite constants (`-warn-special-float none`) into `0` and loses sure alarm on `DBL_MAX` | [draft](./frama-c-eva-numerors-float-literal-parsing.md) | [issue](./filing/55-eva-numerors-float-literal-parsing-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/55-eva-numerors-float-literal-parsing-mr.md), opened [!83](https://git.frama-c.com/pub/frama-c/-/merge_requests/83) | [sh](./repro/55-eva-numerors-float-literal-parsing.sh) | [validated](./patches/55-eva-numerors-float-literal-parsing.patch) on `28dbd8c23b` (`rational.ml` + `IEEE754.ml`, 5 files) |
| 56 | Kernel | `H4`: `(float)` cast of `double`-exact literal dropped in logic (`Cil.isExactFloat`; WP proves false, Eva stops on true assertions; **soundness**) | [draft](./frama-c-kernel-float-cast-dropped-exact.md) | [issue](./filing/56-kernel-float-cast-dropped-exact-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/56-kernel-float-cast-dropped-exact-mr.md), opened [!71](https://git.frama-c.com/pub/frama-c/-/merge_requests/71) | [sh](./repro/56-kernel-float-cast-dropped-exact.sh) | [validated](./patches/56-kernel-float-cast-dropped-exact.patch) on `28dbd8c23b` (`cil.ml`; stacks with 57) |
| 57 | Kernel | `N8`: `(_Bool)` cast of integer literal in `2..255` dropped in logic (`Cil.fitsInInt IBool`; proves `1 == 2`; **soundness**) | [draft](./frama-c-kernel-bool-cast-dropped-logic.md) | [issue](./filing/57-kernel-bool-cast-dropped-logic-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/57-kernel-bool-cast-dropped-logic-mr.md), opened [!72](https://git.frama-c.com/pub/frama-c/-/merge_requests/72) | [sh](./repro/57-kernel-bool-cast-dropped-logic.sh) | [validated](./patches/57-kernel-bool-cast-dropped-logic.patch) on `28dbd8c23b` (`cil.ml`; stacks with 56) |
| 58 | Kernel | `H7`: ACSL `sizeof` of string literal with escape sized from raw escaped text (`logic_typing.ml`) | [draft](./frama-c-kernel-acsl-string-sizeof-escaped.md) | [issue](./filing/58-kernel-acsl-string-sizeof-escaped-issue.md), **fixed upstream** (`261491d1` / `!6009`) | [MR](./filing/58-kernel-acsl-string-sizeof-escaped-mr.md), **not needed** (fixed on `master`) | [sh](./repro/58-kernel-acsl-string-sizeof-escaped.sh) | [superseded on `master`](./patches/58-kernel-acsl-string-sizeof-escaped.patch) by `261491d1` (kept for `34.0~beta` `opam/`) |
| 59 | Kernel | `H6+H18`: ACSL lexer cuts hex escapes into byte pairs (`L'\x20AC'`) and crashes `Char.chr` on octal escapes above `\377` | [draft](./frama-c-kernel-acsl-hex-octal-escapes.md) | [issue](./filing/59-kernel-acsl-hex-octal-escapes-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/59-kernel-acsl-hex-octal-escapes-mr.md), opened [!85](https://git.frama-c.com/pub/frama-c/-/merge_requests/85) | [sh](./repro/59-kernel-acsl-hex-octal-escapes.sh) | [validated](./patches/59-kernel-acsl-hex-octal-escapes.patch) on `438c6df4` (`logic_lexer.mll` + `logic_typing.ml`; stacks with 58, 60, 82) |
| 60 | Kernel | `N11`: ACSL wide string treats `8`/`9` as octal digits and omits `\v` (`logic_typing.ml`) | [draft](./frama-c-kernel-acsl-wstring-octal-escapes.md) | [issue](./filing/60-kernel-acsl-wstring-octal-escapes-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/60-kernel-acsl-wstring-octal-escapes-mr.md), opened [!86](https://git.frama-c.com/pub/frama-c/-/merge_requests/86) | [sh](./repro/60-kernel-acsl-wstring-octal-escapes.sh) | [validated](./patches/60-kernel-acsl-wstring-octal-escapes.patch) on `438c6df4` (`logic_typing.ml`; stacks with 58, 59) |
| 61 | Kernel | `H5`: character constants sign-extended on unsigned-`char` machdeps (`ppc_32`; `Cil.charConstToInt`) | [draft](./frama-c-kernel-char-const-unsigned-machdep.md) | [issue](./filing/61-kernel-char-const-unsigned-machdep-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/61-kernel-char-const-unsigned-machdep-mr.md), opened [!87](https://git.frama-c.com/pub/frama-c/-/merge_requests/87) | [sh](./repro/61-kernel-char-const-unsigned-machdep.sh) | [validated](./patches/61-kernel-char-const-unsigned-machdep.patch) on `438c6df4` (`cil.ml`; stacks 4-way with 56, 57, 62) |
| 62 | Kernel | `H8`: multi-character constants typed `unsigned long`/`unsigned long long` instead of `int` (`Cil.interpret_character_constant`) | [draft](./frama-c-kernel-multichar-const-type.md) | [issue](./filing/62-kernel-multichar-const-type-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/62-kernel-multichar-const-type-mr.md), opened [!88](https://git.frama-c.com/pub/frama-c/-/merge_requests/88) | [sh](./repro/62-kernel-multichar-const-type.sh) | [validated](./patches/62-kernel-multichar-const-type.patch) on `438c6df4` (`cil.ml`; stacks 4-way with 56, 57, 61) |
| 63 | Kernel | `N1`: enumeration constants typed as enum's unsigned type instead of `int` (deliberate `#@1682` regression; **soundness**) | [draft](./frama-c-kernel-enum-const-unsigned-type.md) | [issue](./filing/63-kernel-enum-const-unsigned-type-issue.md), **not filed** (issue-only; cites `#2832` and `#@1682`) | none | [sh](./repro/63-kernel-enum-const-unsigned-type.sh) | none (issue-only design discussion) |
| 64 | WP | `L1`: `TVoid` object sized as `int` (`\block_length(void *)` 4x too large in `Typed`; `void *` shift steps by 4 in `Bytes`; **soundness**) | [draft](./frama-c-wp-void-object-size.md) | [issue](./filing/64-wp-void-object-size-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/64-wp-void-object-size-mr.md), opened [!73](https://git.frama-c.com/pub/frama-c/-/merge_requests/73) | [sh](./repro/64-wp-void-object-size.sh) | [validated](./patches/64-wp-void-object-size.patch) on `28dbd8c23b` (`ctypes.ml`) |
| 65 | WP | `H1`: `\floor`/`\ceil`/`\truncate` and float-to-int casts of constants use `int_of_float (Q.to_float r)` (**soundness**) | [draft](./frama-c-wp-floor-ceil-truncate-float-cast.md) | [issue](./filing/65-wp-floor-ceil-truncate-float-cast-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/65-wp-floor-ceil-truncate-float-cast-mr.md), opened [!74](https://git.frama-c.com/pub/frama-c/-/merge_requests/74) | [sh](./repro/65-wp-floor-ceil-truncate-float-cast.sh) | [validated](./patches/65-wp-floor-ceil-truncate-float-cast.patch) on `28dbd8c23b` (`Cmath.ml`) |
| 66 | WP | `H3+N2`: range addition/subtraction and pointer shifts `p + (a..b) + (c..d)` ignore empty ranges (**soundness**) | [draft](./frama-c-wp-empty-range-addition-shift.md) | [issue](./filing/66-wp-empty-range-addition-shift-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/66-wp-empty-range-addition-shift-mr.md), opened [!75](https://git.frama-c.com/pub/frama-c/-/merge_requests/75) | [sh](./repro/66-wp-empty-range-addition-shift.sh) | [validated](./patches/66-wp-empty-range-addition-shift.patch) on `28dbd8c23b` (`Vset.{mli,ml}` + `Cvalues.ml`) |
| 67 | WP | `H2`: real/integer constant rounded to `float` is double-rounded through `double` (`Cfloat.qmake`) | [draft](./frama-c-wp-float-constant-double-rounding.md) | [issue](./filing/67-wp-float-constant-double-rounding-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/67-wp-float-constant-double-rounding-mr.md), opened [!76](https://git.frama-c.com/pub/frama-c/-/merge_requests/76) | [sh](./repro/67-wp-float-constant-double-rounding.sh) | [validated](./patches/67-wp-float-constant-double-rounding.patch) on `28dbd8c23b` (`Cfloat.ml`; stacks 3-way with 42, 68) |
| 68 | WP | `N3`: overflowed float constant becomes infinite `Kreal` (false proofs + `Invalid_argument("Wp.Cfloat.const_float")` Why3 crash) | [draft](./frama-c-wp-non-finite-float-constant.md) | [issue](./filing/68-wp-non-finite-float-constant-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/68-wp-non-finite-float-constant-mr.md), opened [!77](https://git.frama-c.com/pub/frama-c/-/merge_requests/77) | [sh](./repro/68-wp-non-finite-float-constant.sh) | [validated](./patches/68-wp-non-finite-float-constant.patch) on `28dbd8c23b` (`Cfloat.ml`; stacks 3-way with 42, 67) |
| 69 | WP | `H16`: `strategy` timeout with suffix or overflow crashes (`Invalid_argument` caught instead of `Failure`) | [draft](./frama-c-wp-strategy-timeout-exception.md) | [issue](./filing/69-wp-strategy-timeout-exception-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/69-wp-strategy-timeout-exception-mr.md), opened [!100](https://git.frama-c.com/pub/frama-c/-/merge_requests/100) | [sh](./repro/69-wp-strategy-timeout-exception.sh) | [validated](./patches/69-wp-strategy-timeout-exception.patch) on `438c6df4` (`ProofStrategy.ml`) |
| 70 | WP | `H17`: `-wp-time-margin` unchecked (`float_of_string` crash after proving; accepts `nan`; manual says `5s` vs `0.5`) | [draft](./frama-c-wp-time-margin-validation.md) | [issue](./filing/70-wp-time-margin-validation-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/70-wp-time-margin-validation-mr.md), opened [!101](https://git.frama-c.com/pub/frama-c/-/merge_requests/101) | [sh](./repro/70-wp-time-margin-validation.sh) | [validated](./patches/70-wp-time-margin-validation.patch) on `438c6df4` (`wp_parameters.{ml,mli}` + manual; stacks with 71) |
| 71 | WP | `N16`: `-wp-par 0` / negative value crashes `Prove_client.set_max_running_provers` | [draft](./frama-c-wp-par-range-check.md) | [issue](./filing/71-wp-par-range-check-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/71-wp-par-range-check-mr.md), opened [!102](https://git.frama-c.com/pub/frama-c/-/merge_requests/102) | [sh](./repro/71-wp-par-range-check.sh) | [validated](./patches/71-wp-par-range-check.patch) on `438c6df4` (`wp_parameters.ml`; stacks with 70) |
| 72 | Libc | `L2`: `pclose` proves `\false` under WP (`is_open_pipe` lacks `reads`, `pclose` assigns no state; **soundness**) | [draft](./frama-c-libc-pclose-pipe-status-soundness.md) | [issue](./filing/72-libc-pclose-pipe-status-soundness-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/72-libc-pclose-pipe-status-soundness-mr.md), opened [!79](https://git.frama-c.com/pub/frama-c/-/merge_requests/79) | [sh](./repro/72-libc-pclose-pipe-status-soundness.sh) | [validated](./patches/72-libc-pclose-pipe-status-soundness.patch) on `28dbd8c23b` (`share/libc/stdio.h`; stacks with 76, 96, 101) |
| 73 | Libc | `L3`: `sigaction` `oldact` assigns `&__fc_sigaction` and postcondition lacks `\old` (Eva marks code after call dead) | [draft](./frama-c-libc-sigaction-oldact-contract.md) | [issue](./filing/73-libc-sigaction-oldact-contract-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/73-libc-sigaction-oldact-contract-mr.md), opened [!80](https://git.frama-c.com/pub/frama-c/-/merge_requests/80) | [sh](./repro/73-libc-sigaction-oldact-contract.sh) | [validated](./patches/73-libc-sigaction-oldact-contract.patch) on `28dbd8c23b` (`share/libc/signal.h`) |
| 74 | Libc | `N6` + `utmp.h`: `getpwnam_r`/`getpwuid_r`/`getut*_r` result pointer assigns `&__fc_*`, making success branch dead in Eva | [draft](./frama-c-libc-reentrant-result-pointer-assigns.md) | [issue](./filing/74-libc-reentrant-result-pointer-assigns-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/74-libc-reentrant-result-pointer-assigns-mr.md), opened [!81](https://git.frama-c.com/pub/frama-c/-/merge_requests/81) | [sh](./repro/74-libc-reentrant-result-pointer-assigns.sh) | [validated](./patches/74-libc-reentrant-result-pointer-assigns.patch) on `28dbd8c23b` (`share/libc/pwd.h` + `utmp.h`) |
| 75 | Libc | `L5`: `<syslog.h>` omits `__fc_string_axiomatic.h`, dropping `syslog` string preconditions in Eva | [draft](./frama-c-libc-syslog-string-axiomatic.md) | [issue](./filing/75-libc-syslog-string-axiomatic-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/75-libc-syslog-string-axiomatic-mr.md), opened [!82](https://git.frama-c.com/pub/frama-c/-/merge_requests/82) | [sh](./repro/75-libc-syslog-string-axiomatic.sh) | [validated](./patches/75-libc-syslog-string-axiomatic.patch) on `28dbd8c23b` (`share/libc/syslog.h`) |
| 76 | Libc | `N20`: `<wchar.h>` without `<stdio.h>` cannot locate `__fc_stdout`/`__fc_stdin` for `wprintf`/`wscanf` | [draft](./frama-c-libc-wchar-stdio-streams.md) | [issue](./filing/76-libc-wchar-stdio-streams-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/76-libc-wchar-stdio-streams-mr.md), opened [!103](https://git.frama-c.com/pub/frama-c/-/merge_requests/103) | [sh](./repro/76-libc-wchar-stdio-streams.sh) | [validated](./patches/76-libc-wchar-stdio-streams.patch) on `438c6df4` (`__fc_define_file.h` + `stdio.h`; stacks with 72) |
| 77 | Kernel (printer) | `H12+N14`: wide-string printer emits invalid `\u` escapes, crashes `>= 2^32`, and resets trigraph state per char (`escape.ml`) | [draft](./frama-c-kernel-wstring-escape-trigraph.md) | [issue](./filing/77-kernel-wstring-escape-trigraph-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/77-kernel-wstring-escape-trigraph-mr.md), opened [!89](https://git.frama-c.com/pub/frama-c/-/merge_requests/89) | [sh](./repro/77-kernel-wstring-escape-trigraph.sh) | [validated](./patches/77-kernel-wstring-escape-trigraph.patch) on `438c6df4` (`escape.ml`) |
| 78 | Kernel (printer) | `N12`: ACSL wide strings double-escaped by `%S` and empty `L""` printed as unbound `L` (`cil_printer.ml`) | [draft](./frama-c-kernel-acsl-wstring-double-escape.md) | [issue](./filing/78-kernel-acsl-wstring-double-escape-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/78-kernel-acsl-wstring-double-escape-mr.md), opened [!90](https://git.frama-c.com/pub/frama-c/-/merge_requests/90) | [sh](./repro/78-kernel-acsl-wstring-double-escape.sh) | [validated](./patches/78-kernel-acsl-wstring-double-escape.patch) on `438c6df4` (`cil_printer.ml`; stacks 4-way with 20, 51, 79) |
| 79 | Kernel (printer) | `N5`: `__int128` constants printed with `LL`/`ULL` suffix (silently truncated by gcc, rejected on Frama-C re-parse) | [draft](./frama-c-kernel-int128-const-printing.md) | [issue](./filing/79-kernel-int128-const-printing-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/79-kernel-int128-const-printing-mr.md), opened [!91](https://git.frama-c.com/pub/frama-c/-/merge_requests/91) | [sh](./repro/79-kernel-int128-const-printing.sh) | [validated](./patches/79-kernel-int128-const-printing.patch) on `438c6df4` (`cil_printer.ml`; stacks 4-way with 20, 51, 78) |
| 80 | Kernel | `N7`: hexadecimal float literal with `f` suffix double-rounded through `double` (`typed_float.ml`) | [draft](./frama-c-kernel-hex-float-double-rounding.md) | [issue](./filing/80-kernel-hex-float-double-rounding-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/80-kernel-hex-float-double-rounding-mr.md), opened [!92](https://git.frama-c.com/pub/frama-c/-/merge_requests/92) | [sh](./repro/80-kernel-hex-float-double-rounding.sh) | [validated](./patches/80-kernel-hex-float-double-rounding.patch) on `438c6df4` (`typed_float.ml`) |
| 81 | Kernel | `N9`: ACSL adjacent string literals concatenated as raw text (`"\x4" "1"` -> `"A"`; `logic_parser.mly`) | [draft](./frama-c-kernel-acsl-adjacent-string-concat.md) | [issue](./filing/81-kernel-acsl-adjacent-string-concat-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/81-kernel-acsl-adjacent-string-concat-mr.md), opened [!93](https://git.frama-c.com/pub/frama-c/-/merge_requests/93) | [sh](./repro/81-kernel-acsl-adjacent-string-concat.sh) | [validated](./patches/81-kernel-acsl-adjacent-string-concat.patch) on `438c6df4` (`logic_parser.mly`; stacks with 58) |
| 82 | Kernel | `N10`: ACSL lexer silently keeps unknown escapes (`'\e'`, `'\z'`) as two characters (`logic_lexer.mll`) | [draft](./frama-c-kernel-acsl-unknown-escape-char.md) | [issue](./filing/82-kernel-acsl-unknown-escape-char-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/82-kernel-acsl-unknown-escape-char-mr.md), opened [!94](https://git.frama-c.com/pub/frama-c/-/merge_requests/94) | [sh](./repro/82-kernel-acsl-unknown-escape-char.sh) | [validated](./patches/82-kernel-acsl-unknown-escape-char.patch) on `438c6df4` (`logic_lexer.mll`; stacks with 59) |
| 83 | Kernel | `N13`: C lexer rejects ISO C99/C11 universal character names `\uXXXX`/`\UXXXXXXXX` (`clexer.mll`) | [draft](./frama-c-kernel-clexer-universal-char-names.md) | [issue](./filing/83-kernel-clexer-universal-char-names-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/83-kernel-clexer-universal-char-names-mr.md), opened [!95](https://git.frama-c.com/pub/frama-c/-/merge_requests/95) | [sh](./repro/83-kernel-clexer-universal-char-names.sh) | [validated](./patches/83-kernel-clexer-universal-char-names.patch) on `438c6df4` (`clexer.mll`) |
| 84 | Kernel | `N15`: `//@ loop unroll 1/0;` crashes with `Division_by_zero` (`logic_utils.ml:2385`) | [draft](./frama-c-kernel-logic-constfold-div-zero.md) | [issue](./filing/84-kernel-logic-constfold-div-zero-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/84-kernel-logic-constfold-div-zero-mr.md), opened [!96](https://git.frama-c.com/pub/frama-c/-/merge_requests/96) | [sh](./repro/84-kernel-logic-constfold-div-zero.sh) | [validated](./patches/84-kernel-logic-constfold-div-zero.patch) on `438c6df4` (`logic_utils.ml`) |
| 85 | Kernel | `N17`: custom YAML machdep with `sizeof_int: 0` crashes `Z.shift_left` (`machdep.ml`) | [draft](./frama-c-kernel-machdep-zero-size-crash.md) | [issue](./filing/85-kernel-machdep-zero-size-crash-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/85-kernel-machdep-zero-size-crash-mr.md), opened [!97](https://git.frama-c.com/pub/frama-c/-/merge_requests/97) | [sh](./repro/85-kernel-machdep-zero-size-crash.sh) | [validated](./patches/85-kernel-machdep-zero-size-crash.patch) on `438c6df4` (`machdep.ml`) |
| 86 | Kernel | `N18`: C narrow character constant with out-of-range escape (`'\777'`, `'\x1ff'`) accepted silently (`cparser.mly`) | [draft](./frama-c-kernel-narrow-char-escape-range.md) | [issue](./filing/86-kernel-narrow-char-escape-range-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/86-kernel-narrow-char-escape-range-mr.md), opened [!98](https://git.frama-c.com/pub/frama-c/-/merge_requests/98) | [sh](./repro/86-kernel-narrow-char-escape-range.sh) | [validated](./patches/86-kernel-narrow-char-escape-range.patch) on `438c6df4` (`cparser.mly`) |
| 87 | Kernel | `N19`: unbalanced quote or C23 digit separator `1'000` in annotation aborts with internal error (`logic_preprocess.mll`) | [draft](./frama-c-kernel-logic-preprocess-unbalanced-quote.md) | [issue](./filing/87-kernel-logic-preprocess-unbalanced-quote-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/87-kernel-logic-preprocess-unbalanced-quote-mr.md), opened [!99](https://git.frama-c.com/pub/frama-c/-/merge_requests/99) | [sh](./repro/87-kernel-logic-preprocess-unbalanced-quote.sh) | [validated](./patches/87-kernel-logic-preprocess-unbalanced-quote.patch) on `438c6df4` (`logic_preprocess.mll`) |
| 88 | Eva | `Cvalue_backward`: implement sound `backward_shiftlt` for left shifts | [draft](./frama-c-eva-backward-shiftlt.md) | [issue](./filing/88-eva-backward-shiftlt-issue.md), **not filed** | [MR](./filing/88-eva-backward-shiftlt-mr.md), **not opened** | [sh](./repro/88-eva-backward-shiftlt.sh) | [validated](./patches/88-eva-backward-shiftlt.patch) on `382121def1` (`cvalue_backward.ml`) |
| 89 | Kernel | `Ival.backward_mult_int_left` passes `Z.one` instead of `Z.minus_one` when right straddles zero (**soundness**) | [draft](./frama-c-kernel-ival-backward-mult-neg-bound.md) | [issue](./filing/89-kernel-ival-backward-mult-neg-bound-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/89-kernel-ival-backward-mult-neg-bound-mr.md), opened [!60](https://git.frama-c.com/pub/frama-c/-/merge_requests/60) | [sh](./repro/89-kernel-ival-backward-mult-neg-bound.sh) | [validated](./patches/89-kernel-ival-backward-mult-neg-bound.patch) on `28dbd8c23b` (`ival.ml`) |
| 90 | Eva | `Cvalue_backward`: enable overflow-guarded `backward_mult` (depends on `!60`) | [draft](./frama-c-eva-backward-mult.md) | [issue](./filing/90-eva-backward-mult-issue.md), **not filed** | [MR](./filing/90-eva-backward-mult-mr.md), **not opened** | [sh](./repro/90-eva-backward-mult.sh) | [validated, on top of 89](./patches/90-eva-backward-mult.patch) on `382121def1` (`cvalue_backward.ml`) |
| 91 | Kernel / Eva | `Float_interval.backward_cast` drops `+/-INFINITY` on `double -> single`, turning live NULL deref into dead code (**soundness**) | [draft](./frama-c-kernel-fval-backward-cast-inf.md) | [issue](./filing/91-kernel-fval-backward-cast-inf-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/91-kernel-fval-backward-cast-inf-mr.md), opened [!61](https://git.frama-c.com/pub/frama-c/-/merge_requests/61) | [sh](./repro/91-kernel-fval-backward-cast-inf.sh) | [validated](./patches/91-kernel-fval-backward-cast-inf.patch) on `28dbd8c23b` (`float_interval.ml`) |
| 92 | Kernel | `Int_interval.complement_under` and `Int_set.complement_under` return values outside `[min..max]` (**soundness**) | [draft](./frama-c-kernel-ival-complement-under-clamp.md) | [issue](./filing/92-kernel-ival-complement-under-clamp-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/92-kernel-ival-complement-under-clamp-mr.md), opened [!62](https://git.frama-c.com/pub/frama-c/-/merge_requests/62) | [sh](./repro/92-kernel-ival-complement-under-clamp.sh) | [validated](./patches/92-kernel-ival-complement-under-clamp.patch) on `28dbd8c23b` (`int_interval.ml` + `int_set.ml`) |
| 93 | Libc | `realpath`: overlapping `filesystem_error` proves `\false` in WP and marks callers non-terminating in Eva; missing `\result`/`errno` assigns (**soundness**) | [draft](./frama-c-libc-realpath-overlapping-behaviors.md) | [issue](./filing/93-libc-realpath-overlapping-behaviors-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/93-libc-realpath-overlapping-behaviors-mr.md), opened [!66](https://git.frama-c.com/pub/frama-c/-/merge_requests/66) | [sh](./repro/93-libc-realpath-overlapping-behaviors.sh) | [validated](./patches/93-libc-realpath-overlapping-behaviors.patch) on `28dbd8c23b` (`share/libc/stdlib.h`) |
| 94 | Libc | `aligned_alloc`: `__STDC__VERSION` / `__STDC_VERSION` typos activate C17 `no_allocation_invalid_align` under C11 (`Doomed` behavior in WP) | [draft](./frama-c-libc-aligned-alloc-stdc-version-typo.md) | [issue](./filing/94-libc-aligned-alloc-stdc-version-typo-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/94-libc-aligned-alloc-stdc-version-typo-mr.md), opened [!67](https://git.frama-c.com/pub/frama-c/-/merge_requests/67) | [sh](./repro/94-libc-aligned-alloc-stdc-version-typo.sh) | [validated](./patches/94-libc-aligned-alloc-stdc-version-typo.patch) on `28dbd8c23b` (`share/libc/stdlib.h`) |
| 95 | WP | `LogicCompiler.ml` compiles `predicate`/`inductive` definitions with `` `Positive `` polarity, collapsing unsupported `\dangling`/`\allocable`/etc. (e.g. `non_escaping`) to `false`/`true` and proving `\false` (**soundness**) | [draft](./frama-c-wp-dangling-in-predicate-soundness.md) | [issue](./filing/95-wp-dangling-in-predicate-soundness-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/95-wp-dangling-in-predicate-soundness-mr.md), opened [!65](https://git.frama-c.com/pub/frama-c/-/merge_requests/65) | [sh](./repro/95-wp-dangling-in-predicate-soundness.sh) | [validated](./patches/95-wp-dangling-in-predicate-soundness.patch) on `28dbd8c23b` (`LogicCompiler.ml`) |
| 96 | Libc | `freopen` and `fdopen`: `assigns ... \from &__fc_fopen` produces Eva garbled mix, and `freopen` ensures `\result \in &__fc_fopen[..]` making `f == stdin` dead code (**soundness**) | [draft](./frama-c-libc-freopen-stream-assigns.md) | [issue](./filing/96-libc-freopen-stream-assigns-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/96-libc-freopen-stream-assigns-mr.md), opened [!68](https://git.frama-c.com/pub/frama-c/-/merge_requests/68) | [sh](./repro/96-libc-freopen-stream-assigns.sh) | [validated](./patches/96-libc-freopen-stream-assigns.patch) on `28dbd8c23b` (`share/libc/stdio.h`; stacks with 72, 76, 101) |
| 97 | Libc | `<iconv.h>`: missing `\from` on `assigns errno` (Eva User Error), missing `\result` assigns, `*outbuf[...]` precedence bug, and missing pointer/length assigns causing dead code (**soundness**) | [draft](./frama-c-libc-iconv-errno-missing-from.md) | [issue](./filing/97-libc-iconv-errno-missing-from-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/97-libc-iconv-errno-missing-from-mr.md), opened [!69](https://git.frama-c.com/pub/frama-c/-/merge_requests/69) | [sh](./repro/97-libc-iconv-errno-missing-from.sh) | [validated](./patches/97-libc-iconv-errno-missing-from.patch) on `28dbd8c23b` (`share/libc/iconv.h`) |
| 98 | Kernel / E-ACSL | `Int_interval.c_rem` checks `Z.is_zero max2` instead of both bounds, returning `Bottom` for `[min2..0]` divisors and causing E-ACSL to silently pass false quantified assertions (**soundness**) | [draft](./frama-c-kernel-ival-c-rem-max-zero.md) | [issue](./filing/98-kernel-ival-c-rem-max-zero-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/98-kernel-ival-c-rem-max-zero-mr.md), opened [!63](https://git.frama-c.com/pub/frama-c/-/merge_requests/63) | [sh](./repro/98-kernel-ival-c-rem-max-zero.sh) | [validated](./patches/98-kernel-ival-c-rem-max-zero.patch) on `28dbd8c23b` (`int_interval.ml`; stacks with 92) |
| 99 | Kernel / Eva | `Float_interval.backward_add_one` crashes with `Kernel.fatal "Invalid bounds for float interval: -nan .. inf"` on `-DBL_MAX`/`-FLT_MAX` result and `{-inf}`/`{+inf}` operand (reachable from Eva) | [draft](./frama-c-kernel-fval-backward-add-inf-crash.md) | [issue](./filing/99-kernel-fval-backward-add-inf-crash-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/99-kernel-fval-backward-add-inf-crash-mr.md), opened [!64](https://git.frama-c.com/pub/frama-c/-/merge_requests/64) | [sh](./repro/99-kernel-fval-backward-add-inf-crash.sh) | [validated](./patches/99-kernel-fval-backward-add-inf-crash.patch) on `28dbd8c23b` (`float_interval.ml`; stacks with 91) |
| 101 | Libc | `<stdio.h>`: `format_length` lacks `reads` clause (`LBnone`), so WP treats it as `reads \nothing` and proves overflowing `snprintf` preconditions after in-place format mutation (**soundness**) | [draft](./frama-c-libc-stdio-format-length-reads.md) | [issue](./filing/101-libc-stdio-format-length-reads-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/101-libc-stdio-format-length-reads-mr.md), opened [!70](https://git.frama-c.com/pub/frama-c/-/merge_requests/70) (combined with 102) | [sh](./repro/101-libc-stdio-format-length-reads.sh) | [validated](./patches/101-102-libc-format-length-reads.patch) on `28dbd8c23b` (combined `stdio.h` + `wchar.h`; individual [101](./patches/101-libc-stdio-format-length-reads.patch)) |
| 102 | Libc | `<wchar.h>`: `wformat_length` lacks `reads` clause (`LBnone`), so WP treats it as `reads \nothing` and proves overflowing `swprintf` preconditions after in-place wide-format mutation (**soundness**) | [draft](./frama-c-libc-wchar-wformat-length-reads.md) | [issue](./filing/102-libc-wchar-wformat-length-reads-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | in 101's MR, [!70](https://git.frama-c.com/pub/frama-c/-/merge_requests/70) | [sh](./repro/102-libc-wchar-wformat-length-reads.sh) | in [101-102](./patches/101-102-libc-format-length-reads.patch) (individual [102](./patches/102-libc-wchar-wformat-length-reads.patch)) |
| 103 | E-ACSL | `_Float32` and `_Float64` assertion registration formats `Printer.pp_fkind` and crashes with `Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float32")` (`assert.ml`) | [draft](./frama-c-eacsl-float32-assert-register.md) | [issue](./filing/103-eacsl-float32-assert-register-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/103-eacsl-float32-assert-register-mr.md), opened [!109](https://git.frama-c.com/pub/frama-c/-/merge_requests/109) | [sh](./repro/103-eacsl-float32-assert-register.sh) | [validated](./patches/103-eacsl-float32-assert-register.patch) on `438c6df4` (`assert.ml` + `float32_float64.c`) |
| 104 | E-ACSL | Runtime non-finite `float`/`double` (`+inf`, `-inf`, `NaN`) promoted to GMP rational via `__gmpq_set_d` raises `SIGFPE` (exit 136) instead of clean E-ACSL diagnostic (`gmp.ml` + `e_acsl_floating_point.{h,c}`) | [draft](./frama-c-eacsl-non-finite-float-gmp-set-d.md) | [issue](./filing/104-eacsl-non-finite-float-gmp-set-d-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/104-eacsl-non-finite-float-gmp-set-d-mr.md), opened [!110](https://git.frama-c.com/pub/frama-c/-/merge_requests/110) | [sh](./repro/104-eacsl-non-finite-float-gmp-set-d.sh) | [validated](./patches/104-eacsl-non-finite-float-gmp-set-d.patch) on `438c6df4` (`gmp.ml` + `e_acsl_floating_point.{h,c}`) |
| 105 | E-ACSL | `\old` / `\at` subterms evaluated eagerly at their label before short-circuit guards (`||`, `&&`, `==>`, `?:`, `assumes`), causing false RTE aborts (`old-guard`) | [draft](./frama-c-eacsl-old-term-under-guard.md) | [issue](./filing/105-eacsl-old-term-under-guard-issue.md), **not filed** (listed in #2832) | none | [sh](./repro/105-eacsl-old-term-under-guard.sh) | none (issue-only maintainer design decision) |
| 106 | Kernel | `Offsetmap.paste_slice` crashes with unhandled `Abstract_interp.Error_Bottom` on `Ival.bottom` and returns `` `Value dst `` instead of `` `Bottom `` on `Base.Invalid` when `size = 0` (`offsetmap.ml`) | [draft](./frama-c-kernel-offsetmap-paste-slice-bottom-crash.md) | [issue](./filing/106-kernel-offsetmap-paste-slice-bottom-crash-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/106-kernel-offsetmap-paste-slice-bottom-crash-mr.md), opened [!111](https://git.frama-c.com/pub/frama-c/-/merge_requests/111) | [sh](./repro/106-kernel-offsetmap-paste-slice-bottom-crash.sh) | [validated](./patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch) on `438c6df4` (`offsetmap.ml`; stacks with 107, 109) |
| 107 | Kernel | `Offsetmap.update_under` over-approximates `Tr_offset.Overlap` offsets via `V.topify_with_origin` and overwrites `dst` with `[--..--]` (`offsetmap.ml`) | [draft](./frama-c-kernel-offsetmap-update-under-overlap.md) | [issue](./filing/107-kernel-offsetmap-update-under-overlap-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/107-kernel-offsetmap-update-under-overlap-mr.md), opened [!112](https://git.frama-c.com/pub/frama-c/-/merge_requests/112) | [sh](./repro/107-kernel-offsetmap-update-under-overlap.sh) | [validated](./patches/107-kernel-offsetmap-update-under-overlap.patch) on `438c6df4` (`offsetmap.ml`; stacks with 106, 109) |
| 108 | Kernel | `Cvalue.V_Or_Uninitialized.widen` copies flags from `t2` alone and drops `t1`'s `UNINITIALIZED`/`ESCAPINGADDR` flags (`cvalue.ml`) | [draft](./frama-c-kernel-cvalue-v-or-uninit-widen-flags.md) | [issue](./filing/108-kernel-cvalue-v-or-uninit-widen-flags-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/108-kernel-cvalue-v-or-uninit-widen-flags-mr.md), opened [!113](https://git.frama-c.com/pub/frama-c/-/merge_requests/113) | [sh](./repro/108-kernel-cvalue-v-or-uninit-widen-flags.sh) | [validated](./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch) on `438c6df4` (`cvalue.ml`) |
| 109 | Kernel / Eva | Unsound weak isotropic update in `Offsetmap.update_itv_with_rem` skips topification for straddling slices, allowing default Eva with 0 alarms to prove false assertions `Valid` on C bitfields (**soundness**) | [draft](./frama-c-kernel-offsetmap-update-itv-isotropic.md) | [issue](./filing/109-kernel-offsetmap-update-itv-isotropic-issue.md), via [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832) | [MR](./filing/109-kernel-offsetmap-update-itv-isotropic-mr.md), opened [!114](https://git.frama-c.com/pub/frama-c/-/merge_requests/114) | [sh](./repro/109-kernel-offsetmap-update-itv-isotropic.sh) | [validated](./patches/109-kernel-offsetmap-update-itv-isotropic.patch) on `438c6df4` (`offsetmap.ml` + `weak_isotropic_update.c`; stacks with 106, 107) |

Not filed, by decision (see the catalog): Issues 2, 6, 7 and 11. Feature requests and enhancements
(`45`, `46`, `49`, `88`, `90`, `100`) and issue-only design questions (`63`, `105`) remain unfiled;
`H13` ([private draft](./frama-c-kernel-compilation-db-quoting.md)) awaits an explicit
disclosure-channel decision and has no public filing text.

## How to file

1. **Issue first.** Open the issue from `filing/NN-*-issue.md`: the first line (without `# `) is the
   title, and everything below the HTML comment is the description.
2. **Order where texts reference each other:**
   - 23 and 27 cite each other: done (27 filed first, then 23, then 27's description edited).
   - 12 before 10.
   - 8 and 13 can go together.
   - 30 to 33: the MR texts of 32 and 33 cite the issues of 30 and 31 (and 33's cites 32's), and
     32's issue cites 33's. File the four issues before filling in any of these texts.
   - 37 before 38: 38's issue and MR cite 37's issue (`#<issue-37>`).
3. **Replace the placeholders** with the real numbers: `#<issue>`, `#<issue-37>` and `#ISSUE-NN` in
   the texts, and `!<MR>` in MR 10.
4. **Merge request.** Fork `pub/frama-c`, create the branch named in the MR text from `3dff90fc70` (or
   current `master`), then apply the patch and push:

   ```sh
   git am --keep-non-patch patches/NN-<slug>.patch
   ```

   `--keep-non-patch` keeps the `[e-acsl]` / `[kernel]` / `[wp]` / `[libc]` prefix in the subject;
   plain `git am` strips it.
   - The commits are authored as Florian Stosse and carry a `Co-Authored-By: Claude` trailer. Each
     text also ends with an LLM-assistance line. Keep or drop both consistently.
   - MR 10's branch goes on top of 12's.
5. **Contributor Licence Agreement:** upstream asks for it on a first non-trivial contribution
   (`CLA.md`, `TCA.md`). Patches 13 (63 files) and 26 (16 files) are the largest. **Sent on
   2026-11-24** by the owner to `cla@frama-c.com`, signed as an individual, after `maroneze` asked
   for it on #2832; the cover email is [`filing/00-cla-cover-email.md`](./filing/00-cla-cover-email.md).
   Upstream said not to tick the CLA box on each merge request.
6. **Lint and headers (2026-11-15):** upstream's own `./dev/check-files.sh -p HEAD~1`
   (`make check-lint` and `make check-headers` on the files each branch changes) was run on every
   branch with patches (all 22), in a git clone inside the image `framac-lint:3dff90f`
   (`framac-master-audit:3dff90f` plus ocp-indent 1.10.0, headache 1.08 and clang-format 19.1.7).
   A negative control confirmed that it fails on a mis-indented `.ml`, an unformatted `.c` and a
   missing header.
   - 20 passed as they were.
   - 13 (!28) and 08 (!32) failed clang-format on their new test file. Each branch got a second
     commit, "[e-acsl] clang-format the new test", which formats the test and updates its oracles
     (the default configuration of its test directory rerun clean). It was pushed as a fast-forward
     (a force-push was refused by the session's permission policy), and the patch files of 13 and 08
     now hold both commits (`git am` applies them in order). Both MR descriptions were updated.
   - The MR texts of 01, 09, 10, 12, 19, 20, 22, 25 and 26 now state the clean lint run.
   - New oracle files keep ptests' trailing spaces, as upstream oracles do.
7. **`make default-tests` (CONTRIBUTING.md step 8, 2026-11-16):** run once on all 21 merge-request
   branches merged together onto `3dff90fc70` (no merge conflict), and on pristine `3dff90fc70` as a
   baseline, in `framac-lint:3dff90f` as the non-root user `opam`. Run as root, the cram test
   `tests/misc/user_directories.unix.t` fails on pristine `master` too, because `chmod -w` does not
   stop root.
   - Baseline: exit 0, 6740 result logs.
   - Merged: exactly 7 oracle diffs, each one added `__e_acsl_full_init((void *)(& <formal>));` line.
     That is the intended effect of !28 (Issue 13, formals marked initialized) on the new tests of
     other merge requests: `constructs/incomplete_type` (!36), `constructs/iff_labelled_terms` (!31),
     `constructs/logic_app_reading_memory` (!37), `libc/default_source` (!40), `libc/getenv` (2
     oracles, !33) and `memory/unbounded_range` (!29). No existing upstream oracle changes. After
     promoting those 7, the whole `make default-tests` passes: exit 0, 6780 result logs.
   - So whichever of these merge requests lands after !28 (or !28 after them) needs those oracles
     regenerated. Each branch was not run on its own; the merged run covers every change at once.
   - Posted on 2026-11-16 as a note on each of the seven merge requests (!28, !29, !31, !33, !36,
     !37, !40), saying who regenerates the oracles depending on the merge order.

## Open questions for the owner

28 to 40 were filed on 2026-11-18 with the option each row calls "current"; their rows stay as
points the maintainers may raise, and are no longer blocking. 41 and 42 were filed the same day.
43 and 44 are drafted and wait for the owner.

| # | Question |
| :-- | :-- |
| all | Only 01, 09, 10 and 12 add a `plugins/e-acsl/doc/Changelog` entry. Add entries to the others, or drop these four and leave the Changelog to the maintainers? |
| 10 / 12 | Two stacked MRs (current), or one combined MR? |
| 12 | Keep the 220-line generated oracle of the `stpcpy` test, or trim the test? |
| 13 | Ship the 57 promoted `gen_*.c` oracles in the MR (current), or let the maintainers promote them? |
| 15 | Which of the three fixes in the issue to propose, if any, once the maintainers answer. |
| 22 | The fix also makes `Rtl.Symbols.mem_vi` true for user functions linked to RTL ones, so a local named like one of them would no longer be monitored. Asked in #2816 (option 1, option 2 = separate table, or another approach); open the MR once they answer. |
| 25 | Accept non-constant indexes silently (current patch), warn, or restrict to GCC-like machdeps? The issue asks this. |
| 26 | Keep the `fd_set` part (independent), and should the dead `__USE_MISC`/`__USE_GNU` guards in `__fc_inet.h` go? Only glibc was compared. |
| 27 | Structs without bitfields keep per-field read-only marking (from e-acsl#223); the const-pointer case is real in the generated code, but no failing program was found. |
| 28 | Is a kernel API (`demote_list`) acceptable inside an E-ACSL MR? Should default mode use it too (4,000 asserted literals take 217 s on `master`)? Is the 467-line generated oracle of the new test acceptable? |
| 29 | Keep the impact counts (minmea 371/372, nettle 15/24) in the issue? Keep the `\object_pointer(stdin)` case in the test? The MR's closing note describes two bittree defects that are now packages 37 and 38; as filed, it cites #2826 and #2827. |
| 30 | `_Bool` reuses the letter `C`, so a rejected `_Bool` is named `'unsigned char'`; a new letter would shift 85 lines of the `printf.c` dev oracle. |
| 30 / 31 | The MR texts reference each other's issue (#2819 and #2820 since the filing of 2026-11-18). 31's issue notes the cosmetic `%n` message ("argument 1" for directive 2) without fixing it. |
| 30 / 31 / 32 | Three merge requests (current; they apply in any order and pass together), or one for the three format fixes? |
| 32 | Offer a follow-up for POSIX numbered `*` arguments (`%2$*1$d`), which the patch leaves unchecked? |
| 33 | File it although upstream tracks it privately as e-acsl#118? The issue text says so. Its patch regenerates three existing oracles (`gen_printf.0.c` alone: 3,297 lines added, 547 removed); land it after 30 to 32, or let whichever lands second regenerate the `gen_*.0.c` of the other tests? |
| 34 | One issue (current), or two: the kernel part (an implicit declaration printed as C that no compiler accepts) and the libc part (the `_Generic` model)? No patch is proposed; the issue lists five options. |
| 35 | Also remove the now redundant `#define __restrict__ __restrict` from `share/libc/features.h`? |
| 36 | Make `--zone-sizes tls:N` work, or document that it does nothing? `PGM_TLS_SIZE` is never read; the patch leaves it. |
| 37 / 38 | Is the bittree model still supported upstream? Every `free` has aborted there since 25.0, and the manual recommends the model for targets other than x86-64. Its other defects are listed under "Seen during the audit, not drafted". |
| 39 | Keep the packed attribute on `struct epoll_event` (Frama-C then warns `addr-of-packed-field`)? Report `pipe2`, `dup3` and `accept4` (POSIX.1-2024) as a separate issue? |
| 40 | Decided on 2026-11-18: the issue keeps the feature request and names the two manual errors, and a manual-only merge request (!57) corrects them. |
| 41 | Decided on 2026-11-18: a new issue with its merge request, not a note on #2828. Still open for the maintainers: eleven names, as glibc's `<sys/ioctl.h>` (as filed), or also the three Linux-only ones (`TIOCM_OUT1`, `TIOCM_OUT2`, `TIOCM_LOOP`)? Both texts offer the three. |
| 42 | Filed on 2026-11-18 as one issue for the three symptoms. Still open for the maintainers: the wrong proof under `-wp-model +real` on its own issue? A `plugins/wp/Changelog` entry? The patch has none, as 19's. |
| 43 | File it? If so: one issue for the two symptoms (current), or the silent 0 of `0.1L` on its own? Report a suffixed constant as not yet supported (current), or give it the value of the target's `long double`? A `plugins/e-acsl/doc/Changelog` entry? The patch has none. |
| 44 | File it? Decided on 2026-11-18: the patch also strengthens the `separation` precondition to `src+(0..strlen(src))` (measured: no oracle of `tests/libc` or of the E-ACSL suite changes with it; both texts say it can be dropped). Rename the check `imprecise` of `tests/libc/string_h.c`, which becomes valid? |
| 45 | File it on `pub/meta` (issue and validated MR are ready, still paused)? Stacks cleanly with 47 to 49 (only `CHANGELOG.md` conflicts). `file_upstream.py` knows project 780 only, so it is filed by hand. |
| 46 | File it on `pub/frama-c` once the filing pause lifts? Open for maintainers: declare unconditionally (matching `pthread.h`/`unistd.h`, since `features.h` does not define `__USE_GNU` from `_GNU_SOURCE`) or guard under `#ifdef _GNU_SOURCE`? Keep `CPU_ALLOC`/`CPU_FREE` omitted for now? |
| 47 to 49 | File them on `pub/meta` (issues and MRs)? 49 cites 47 and 48, so file those first and replace `#ISSUE-47` and `#ISSUE-48`. Listed in #2832 since 2026-11-20. `file_upstream.py` knows project 780 only, so they are filed by hand. |
| 50 | File it on `pub/frama-c` once the filing pause lifts, or fold it into a combined format-validation MR with `!48`, `!49` and `!50` if the maintainers answer question 3 of `#2832` in favour of combining them? Stacks cleanly with `!48` in either order. |
| hunt (`51`–`87`, `H13`) | All candidates of [`./frama-c-hunt-2026-11-18-candidates.md`](./frama-c-hunt-2026-11-18-candidates.md) are now vetted and packaged as `51`–`87` (36 validated patches + issue-only `63` for `N1`) plus private internal draft `H13` ([`./frama-c-kernel-compilation-db-quoting.md`](./frama-c-kernel-compilation-db-quoting.md)). Open decisions: (1) which of `51`–`87` to file once `#2832` pause lifts; (2) disclosure channel for `H13`; (3) which of the 16 high-value patches to cherry-pick into `opam/`. |

## Identified, not filed

Each of these is worked around or documented in the pipeline. None is a defect to report as a bug:

| Item | Where | Why not filed |
| :-- | :-- | :-- |
| Issues 2, 6, 7, 11 | [catalog](./frama-c-e-acsl-issues.md) | Documented behaviour, deliberate convention, or changelog notes |
| E-ACSL resets `__e_acsl_sound_verdict` after `strto*`/`wcsto*` calls | `scripts/eacsl_toolchain.py` `rewrite_sound_verdict_resets` | By design: no model for those functions, so later verdicts are marked unsound |
| E-ACSL ignores a quantifier without an upper bound | [`../../troubleshooting/eacsl-and-fuzzing.md`](../../troubleshooting/eacsl-and-fuzzing.md) | Documented limitation (warning "Missing upper bound") |
| E-ACSL rejects pointers from uninstrumented libraries | same | Inherent to shadow memory |
| WP `Typed`: casts between pointer types, unions | [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md) | Documented memory-model limitation; the pipeline uses `Bytes` |
| WP `Typed`: `lsl` missing upper-bound and symbolic-shift lemmas (`byte << N`, `1 << shift`) | [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md) | Prover/Why3 theory completeness limitation, not a bug |
| WP: no framing stub for variadic callees | [`../../troubleshooting/harnesses-and-seeds.md`](../../troubleshooting/harnesses-and-seeds.md) | Documented limitation |
| WP: `ioctl` (`__va_ioctl_ptr` assigns `((char *)argp)[0..]`) aborts WP with `Invalid infinite range` when a contract names another location | [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md) | Same unbounded-range family as #2798/#2799, but `ioctl`'s written size depends on the request code; needs a request-specific stub |
| Frama-C libc missing headers and declarations (`<netinet/ip_icmp.h>`, glibc `__int8_t` aliases, Linux declarations) | `templates/fc_stubs/` | Coverage gaps, not wrong contracts. `sys/epoll.h` and `sys/inotify.h` are now package 39, whose issue lists the other Linux gaps and asks which are wanted |

## Seen during the audit, not drafted

- **Other defects of the E-ACSL bittree model** (seen on 2026-11-17 while drafting 37 and 38; the
  first two fail in upstream's `memory/` suite run with `--memory-model bittree`, the rest were
  read in the source and not run):
  - a `__attribute__((constructor))` that allocates crashes (`memory/constructor.c`);
  - `\initialized` on a range past the end of a block is true (`memory/ranges_in_builtins.c:65`);
  - `free` seems not to release the `bt_block`;
  - `eacsl_make_memory_spaces(MB_SZ(64), MB_SZ(64))` evaluates to 0 and 0;
  - `eacsl_memory_init` is not run-once.
- **`e-acsl-gcc --zone-sizes tls:N` has no effect** (`PGM_TLS_SIZE` is never read), and
  `e-acsl-gcc:381` spells a variable `OPTIONS_TLS_SIZE`. Noted in package 36, not fixed.
- **`--validate-format-strings` does not check POSIX numbered `*` arguments** (`%2$*1$d`). Noted in
  package 32, not fixed.
- **Dead branch in `e_acsl_temporal.c`.** `eacsl_temporal_save_return` tests a comma expression,
  which is always true. Noted in
  [`./frama-c-eacsl-temporal-function-address-argument.md`](./frama-c-eacsl-temporal-function-address-argument.md).
- **Cosmetic wrong names in E-ACSL libc-replacement diagnostics:** `memmove` reports "memcmp",
  `strcpy` reports "strlen" and `strncat` reports "strcat". Mentioned in issue 17 as a follow-up.
- **Kernel accepts `sizeof x` on an incomplete struct** in a file-scope initializer. Seen while
  probing `ip_mreqn`; not confirmed.
- **E-ACSL crashes on a real literal with an exponent** (seen on 2026-11-18, looking for siblings
  of 42): now package 43, see the coverage table.
- **The hunt of 2026-11-18** (siblings of 42 and 43, by four subagents and the parent session,
  then a second opinion by six reviewers): processed on 2026-11-23 into validated packages `51`–`87`
  plus private internal draft `H13` (see the coverage table above and the annotated ledger in
  [`./frama-c-hunt-2026-11-18-candidates.md`](./frama-c-hunt-2026-11-18-candidates.md)).
- **E-ACSL aborts with `labels pre-analysis was not performed on construct \old(idx)` on ranged
  `ensures \initialized(dest + (idx .. idx + n))`** (seen on libmodbus run-1, 2026-11-18,
  [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md)).
  Reproduced on 2026-11-20 in `framac-analysis:latest` (`34.0~beta`) with a 9-line reproducer
  (`e-acsl-gcc -c` internal error); no duplicate on `pub/frama-c` (live search returned only our
  #2800 for `<==>`). Not yet tested on `master` (no `framac-master-audit` image on disk), not
  drafted, and not listed in #2832.
- **WP tail-call `return strerror(errnum)` `assigns` sub-goal** (`modbus_strerror`, seen on
  libmodbus run-1, 2026-11-18,
  [`../../troubleshooting/wp-and-guardrail.md`](../../troubleshooting/wp-and-guardrail.md)). A
  minimal standalone `/*@ assigns \nothing; */ const char *my_str(int e) { return strerror(e); }`
  did not reproduce on `34.0~beta` (5/5 goals proved by Qed); needs extraction of a standalone
  reproducer from `libmodbus`'s `modbus_strerror` before drafting or adding to #2832.

Drafted since this list was written: the bittree crash on `int main(void)` is package 37, and the
literal format string rejected without `-M` is package 33.
