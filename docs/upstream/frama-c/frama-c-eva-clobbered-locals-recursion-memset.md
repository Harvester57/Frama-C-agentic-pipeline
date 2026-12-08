# Eva Escaping-Local `clobbered_set` Soundness Bugs in Recursive Call Finalization and `frama_c_memset`

- **Package:** `167`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (false `NON TERMINATING FUNCTION` with invalid initialization alarm on valid direct recursion, and missed `ESCAPINGADDR` / false `Valid` on `!\dangling` for both mutual recursion and `memset` of a garbled-mix local address)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/cvalue_domain.ml` (`finalize_recursive_call`, lines 179–187; `finalize_call`, lines 189–206) and `plugins/eva/src/domains/cvalue/builtins_memory.ml` (`frama_c_memset`, line 572)
- **Filing text:** [`./filing/167-eva-clobbered-locals-recursion-memset-issue.md`](./filing/167-eva-clobbered-locals-recursion-memset-issue.md)
- **Reproducer:** [`./repro/167-eva-clobbered-locals-recursion-memset.sh`](./repro/167-eva-clobbered-locals-recursion-memset.sh) ([`167-eva-clobbered-locals-recursion-memset-direct.c`](./repro/167-eva-clobbered-locals-recursion-memset-direct.c), [`167-eva-clobbered-locals-recursion-memset-mutual.c`](./repro/167-eva-clobbered-locals-recursion-memset-mutual.c), [`167-eva-clobbered-locals-recursion-memset-memset.c`](./repro/167-eva-clobbered-locals-recursion-memset-memset.c))
- **Patch:** none (draft issue package only)

## Diagnosis

Both defects break the fundamental `Locals_scoping.clobbered_set` soundness invariant: every base whose offsetmap currently contains the address of any local variable (or recursive copy of a local variable) must belong to `clob.clob`.

1. **Un-reverted recursive copy bases in `post_clob` (`cvalue_domain.ml:179-196`):**
   - During a recursive call (`-eva-unroll-recursive-calls 2`), `start_recursive_call` substitutes caller bases `x -> \copy<x>[1]` and `p -> \copy<p>[1]`. Inside the callee, `*pp = px` writes `&\copy<x>[1]` into `\copy<p>[1]`, so `post_clob.clob` records `\copy<p>[1]` (not `p`).
   - On return, `finalize_call` (line 192) merges `post_clob.clob` verbatim into caller `clob`:
     ```ocaml
     Locals_scoping.(remember_bases_with_locals clob post_clob.clob);
     ```
     without reverting `\copy<p>[1]` back to `p` via `recursion.base_substitution`.
   - Then `finalize_recursive_call` (lines 183–185) runs `Cvalue.Model.replace_base substitution state` (which renames keys `\copy<p>[1] -> p` and `\copy<x>[1] -> x`) and calls `Locals_scoping.substitute substitution clob state`:
     - **Direct recursion (`167-eva-clobbered-locals-recursion-memset-direct.c`):** Because `direct = true`, `Locals_scoping.substitute` iterates only over `clob.clob`, which contains `\copy<p>[1]` instead of `p`. Since key `\copy<p>[1]` was already renamed to `p` on line 183, `p`'s value is never substituted from `&\copy<x>[1]` back to `&x`. The subsequent read `res = *p` accesses the withdrawn copy base, emits `assertion 'Eva,initialization' got final status invalid`, and marks `main` as `NON TERMINATING FUNCTION` (while `gcc` compiles and runs the program cleanly with exit status 2).
     - **Mutual recursion (`167-eva-clobbered-locals-recursion-memset-mutual.c`):** Because `direct = false`, line 184 temporarily overrides `clob` with `Locals_scoping.top ()` for `Locals_scoping.substitute`, so `p`'s value is rewritten to `&x` in `state`. However, the caller's persistent `clob` returned at line 206 still contains `\copy<p>[1]` instead of `p`. When the inner block `{ int x = 42; g(1, &x, &p); }` exits, `leave_scope` scans only bases in `clob.clob`, misses `p`, leaves `p IN {{ NULL ; &x }}` with no `ESCAPINGADDR`, and unsoundly proves `/*@ assert !\dangling(&p); */` `Valid`.

2. **`frama_c_memset` hardcodes `c_clobbered = Base.SetLattice.bottom` (`builtins_memory.ml:572`):**
   - Unlike `frama_c_memcpy` / `frama_c_memmove` in the same file (line 253), which computes `Builtins.clobbered_set_from_ret state dst_cvalue`, `frama_c_memset` (line 572) unconditionally returns:
     ```ocaml
     c_clobbered = Base.SetLattice.bottom;
     ```
   - When `v` is a garbled mix containing the address of a local variable (for example, `int v = (int)(uintptr_t)&x; memset(global_buf, v, sizeof(global_buf));`), `frama_c_memset` writes `garbled mix of &{x}` into `global_buf` without adding `global_buf` to `clob`.
   - When `x`'s block exits, `leave_scope` skips `global_buf`, emits no escaping-locals warning, leaves `global_buf` without `ESCAPINGADDR`, and unsoundly proves `/*@ assert !\dangling(&global_buf[0]); */` `Valid`.

## Proposed Fixes

1. **`cvalue_domain.ml` (`finalize_call` / `finalize_recursive_call`):** When `recursion` is `Some r`, apply `r.base_substitution` to `post_clob.clob` (and `clob.clob` if any copy bases could appear) before merging into caller `clob` and calling `Locals_scoping.substitute`. (Note that `Locals_scoping.remember_bases_with_locals` should receive the reverted `Base.SetLattice.t` so both direct recursion's `Locals_scoping.substitute` and subsequent `leave_scope` calls see `p` rather than `\copy<p>[1]`.)
2. **`builtins_memory.ml` (`frama_c_memset`, line 572):** When `Cvalue.V.contains_addresses_of_any_locals v` is true (or uniformly via `Builtins.clobbered_set_from_ret state dst_cvalue`, matching `frama_c_memcpy` at line 253), return the written destination bases in `c_clobbered` instead of `Base.SetLattice.bottom`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `clobbered`, `finalize_recursive_call`, and `frama_c_memset`:

- Package `154` (`builtins_memory.ml:290-296`) is a separate bug in `frama_c_memset_imprecise` on optional tail writes.
- Packages `130`, `139`, `151`, and `164` cover recursion bugs in the Equality, Octagons, Taint, and Symbolic Locations domains, not `Cvalue_domain` `clobbered_set`.
- Zero matching issues found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta (Selenium)`) and `framac-master-audit:438c6df4` (`35.0~~dev (Bromine)`, `master` at `438c6df4`):

- `gcc -std=c99 -Wall -Wextra -Werror` compiles and runs all three C reproducers cleanly (`rec_direct` exits 2; `rec_mutual` and `memset_clob` exit 0).
- `167-eva-clobbered-locals-recursion-memset.sh` exits 1 on both `34.0~beta` and `master` `438c6df4`, reproducing all three failure modes (`direct_ok=0, mutual_ok=0, memset_ok=0`).
