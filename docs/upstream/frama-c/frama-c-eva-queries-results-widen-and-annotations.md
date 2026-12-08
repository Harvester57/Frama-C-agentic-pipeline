# Eva Queries, Results, Widen, Annotations, and Red Statuses: Soundness Bugs, Codec Collision, and Crashes

- **Package:** `197`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Three soundness bugs (one CLI C99, one CLI + OCaml API, two OCaml API), one codec collision (CLI C99), and two crashes (OCaml API `Error_Top` exit 125 and `Assert_failure`)
- **Affected version:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`)
- **Affected files:** `plugins/eva/src/utils/widen.ml` (`dynamic_bases_of_lval`, lines 422–430), `plugins/eva/src/utils/eva_annotations.ml` (`SplitTermAnnotation`, lines 208–239), `plugins/eva/src/domains/cvalue/cvalue_queries.ml` (`backward_location`, lines 115–150), `plugins/eva/src/utils/eva_results.ml` (`get_results`/`set_results`, lines 137–138, 144–183), `plugins/eva/src/utils/results.ml` (`Response.consolidated`, lines 121–125; `Make.callstacks`/`by_callstack`, lines 256–266; `is_bottom`, lines 494–498, 757–764; `callee`, lines 591–601; `is_empty`, lines 751–755), `plugins/eva/src/utils/red_statuses.ml` (`is_red`, lines 86–102), and `plugins/eva/src/legacy/eval_annots.ml` (`mark_green_and_red`, lines 181–205; `mark_invalid_initializers`, lines 229–240)
- **Filing text:** [`./filing/197-eva-queries-results-widen-and-annotations-issue.md`](./filing/197-eva-queries-results-widen-and-annotations-issue.md)
- **Reproducer:** [`./repro/197-eva-queries-results-widen-and-annotations.sh`](./repro/197-eva-queries-results-widen-and-annotations.sh) ([`widen-top.c`](./repro/197-eva-queries-results-widen-and-annotations-widen-top.c), [`widen-top.ml`](./repro/197-eva-queries-results-widen-and-annotations-widen-top.ml), [`cases.c`](./repro/197-eva-queries-results-widen-and-annotations-cases.c), [`padded.c`](./repro/197-eva-queries-results-widen-and-annotations-padded.c), [`roundtrip.c`](./repro/197-eva-queries-results-widen-and-annotations-roundtrip.c), [`roundtrip.ml`](./repro/197-eva-queries-results-widen-and-annotations-roundtrip.ml), [`results.c`](./repro/197-eva-queries-results-widen-and-annotations-results.c), [`callee.c`](./repro/197-eva-queries-results-widen-and-annotations-callee.c), [`results.ml`](./repro/197-eva-queries-results-widen-and-annotations-results.ml), [`red-at.c`](./repro/197-eva-queries-results-widen-and-annotations-red-at.c), [`red-kglobal.c`](./repro/197-eva-queries-results-widen-and-annotations-red-kglobal.c), [`red.ml`](./repro/197-eva-queries-results-widen-and-annotations-red.ml))
- **Patch:** [`./patches/197-eva-queries-results-widen-and-annotations.patch`](./patches/197-eva-queries-results-widen-and-annotations.patch) (MR text: [`./filing/197-eva-queries-results-widen-and-annotations-mr.md`](./filing/197-eva-queries-results-widen-and-annotations-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#145`, `#146`, `#147`, `#148`, `#149`, `#150`

## Diagnosis

1. **`Widen.dynamic_bases_of_lval` uncaught `Error_Top` (`#145`, OCaml API + C crash):**
   - `dynamic_bases_of_lval` (`widen.ml:422-430`) calls `Addresses.Bits.fold_bases` on `location.Locations.addr` without catching `Abstract_interp.Error_Top`.
   - When `Eva_results.set_initial_state Cvalue.Model.top` is used on a program with `/*@ loop widen_hints *gp, 10; */`, Eva aborts with uncaught `Frama_c_kernel_base.Abstract_interp.Error_Top` (exit code 125).

2. **`Eva_annotations.SplitTermAnnotation` `\\cases` vs `\cases` codec collision (`#146`, CLI C99):**
   - `SplitTermAnnotation.export` (`eva_annotations.ml:230-233`) serializes `ConditionalCases` as `Ext_terms [Logic_const.tstring "\\cases"]`, which collides with `Term (TConst (LStr "\\cases"))`.
   - `SplitTermAnnotation.import` (`eva_annotations.ml:235-239`) matches `Ext_terms [{term_node=TConst (LStr "\\cases")}] -> ConditionalCases`, turning `/*@ split "\\cases"; */` into `/*@ \eva::split \cases; */ ;` under `-eva -print`.

3. **`Cvalue_queries.backward_location` collapses initialized padded structs to `BOTTOM` (`#147`, CLI C99 soundness):**
   - `extract_lval` (`cvalue_queries.ml:110-113`) dispatches non-scalar lvalues to `extract_aggregate_lval` (offsetmap copy + `find_imprecise_everywhere`), whereas `backward_location` (`cvalue_queries.ml:115-150`) always calls `Cvalue.Model.find state single_loc` (default `~conflate_bottom:true`).
   - For `struct S { char c; int i; }` with uninitialized padding bytes between `c` and `i`, `Model.find` returns `Cvalue.V.bottom` for every element of `a[0..1]`, causing `Cvalue.V.intersects` to fail everywhere and `Frama_C_domain_show_each(a[k])` to print `a[k] : BOTTOM`.

4. **`Eva_results.get_results`/`set_results` drops `Property.IPReachable` (`#148`, OCaml API soundness):**
   - `get_results` (`eva_results.ml:137-138`) skips `Property.IPReachable _` with a `TODO` comment.
   - `set_results` (`eva_results.ml:144-183`) clears statuses via `Parameters.change_correctness ()` and re-emits saved properties with `~hyps:[]` and no reachability status, promoting both `assert 1 == 0;` and `ensures \result == 42` from `Valid_but_dead` to unconditionally `Valid`.

5. **`Results` wrong results and `by_callstack` `Assert_failure` (`#149`, OCaml API soundness & crash):**
   - `Results.is_empty` (`results.ml:751-755`) computes `E.callstacks rq = []`, returning `true` on `Top` under `-eva-no-results` (contradicting `is_reachable = true` and `results.mli:141`) and on reachable `in_cvalue_state Cvalue.Model.empty_map`.
   - `Response.consolidated` (`results.ml:121-125`) maps `` `Top `` to `Consolidated top` (`Ok`), disagreeing with `filter_callstack (fun _ -> true)` which returns `Error Top`.
   - `Results.is_bottom` (`results.ml:494-498, 757-764`) checks only outer `Response.is_bottom`, returning `false` on `eval_exp (1 / 0)` while `as_cvalue_result` returns `Error Bottom`.
   - `Results.by_callstack (in_cvalue_state s)` hits `assert false` at `results.ml:261`.
   - `Results.callee` (`results.ml:591-601`) ignores `_args` on `Call (_, callee_lv, _args, _)`, returning `[g]` for `fp(1)` where Eva rejected `void g(int, int)` with invalid `Eva,function_pointer`.

6. **`Red_statuses.is_red` false on `Kglobal` initializer alarms and `\at(_, L)` assertions (`#150`, CLI + OCaml API soundness):**
   - `Eval_annots.mark_invalid_initializers` (`eval_annots.ml:239`) inserts global-initializer red alarms under `Kglobal`, while `Red_statuses.is_red` (`red_statuses.ml:86-102`) queries `Property.get_kinstr ip` (`Kstmt first_stmt`) and never checks `Kglobal`.
   - `Eval_annots.mark_green_and_red` (`eval_annots.ml:181-205`) evaluates `\at(x, L)` assertions post-analysis and emits `False_if_reachable` without calling `Red_statuses.add_red_property`, so `is_red` returns `false` and `-eva-report-red-statuses` emits an empty CSV (header only).

## Formal Witness Reference

Refuted against specifications in `eva-infra-verified/rocq/NegativeWitnesses.v` (`refute_widen_dynamic_top_crash`, `refute_eva_annotations_cases_collision`, `refute_cvalue_queries_backward_aggregate_padding`, `refute_eva_results_roundtrip_dead_to_valid`, `refute_results_queries_bottom_empty_top_callee`, `refute_red_statuses_kglobal_and_at_label`).

## Duplicate Search

Checked [`./README.md`](./README.md) (including packages `165`–`184`; note `169` is a distinct `widen_hints` `Logic_to_c.No_conversion` crash in `widen_hints_ext.ml`, and `168` is a distinct `find_next_branches` hang on `split \cases`) and searched `pub/frama-c` issues and merge requests (all states, read-only `glab api`, 2026-12-08) for `dynamic_bases_of_lval`, `SplitTermAnnotation`, `backward_location`, `set_results`, `by_callstack`, `Red_statuses`, `widen_hints`, `eva_annotations`, `cvalue_queries`, `eva_results`, `red_statuses`, `IPReachable`, and `Eva.Results`. Zero duplicates found (related closed feature request `#2729` reintroduced `Eva_results.get_results`/`set_results`).

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- [`./repro/197-eva-queries-results-widen-and-annotations.sh`](./repro/197-eva-queries-results-widen-and-annotations.sh) exits `1` before the patch (`RESULT: bug present (widen=0, cases=0, padded=0, roundtrip=0, results=0 [6/6 failed], red=0)`) and exits `0` after installing [`./patches/197-eva-queries-results-widen-and-annotations.patch`](./patches/197-eva-queries-results-widen-and-annotations.patch) (`RESULT: fixed`).
- Regression tests (`split_cases_literal.c`, `backward_padded_struct.c`, `queries-results-widen-red.t`) fail on unpatched `master` and pass with the patch; `plugins/eva/tests/{value,float,builtins,utils}` pass with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes. Stacks cleanly with packages `196` and `198`.
