# Eva Builtins Malloc: Strong Free on Weak VLA Base in `frama_c_vla_free`

- **Package:** `159`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (live caller VLA marked `ESCAPINGADDR`, false invalid `dangling_pointer` alarm, dead post-call code)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (`frama_c_vla_free`, lines 661–671)
- **Filing text:** [`./filing/159-eva-builtins-vla-free-weak-base-issue.md`](./filing/159-eva-builtins-vla-free-weak-base-issue.md)
- **MR text:** [`./filing/159-eva-builtins-vla-free-weak-base-mr.md`](./filing/159-eva-builtins-vla-free-weak-base-mr.md)
- **Reproducer:** [`./repro/159-eva-builtins-vla-free-weak-base.sh`](./repro/159-eva-builtins-vla-free-weak-base.sh) ([`159-eva-builtins-vla-free-weak-base.c`](./repro/159-eva-builtins-vla-free-weak-base.c))
- **Patch:** [`./patches/159-eva-builtins-vla-free-weak-base.patch`](./patches/159-eva-builtins-vla-free-weak-base.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml` (lines 661–671), `frama_c_vla_free` calls `resolve_bases_to_free arg`, discards `card_to_remove` as `_card_to_remove`, and passes `~strong:true` unconditionally to `free_aux`. The comment above `frama_c_vla_free` states that a VLA should always be mapped to a single base, conflating "single abstract base" with "strong (single-instance) base".

When VLAs share a weak base (for instance under `-eva-alloc-builtin imprecise`, where `alloc_weakest_base Base.VLA` creates a single weak base `__alloc_w_main` for all VLAs, or under `fresh_weak` / `by_stack` beyond `-eva-malloc-level`), `resolve_bases_to_free` returns `card_to_remove = 2` for the weak base. Calling `free_aux state ~strong:true bases_to_remove` removes `__alloc_w_main` from the state and rewrites every live pointer to that weak base (including caller VLAs still on the stack) to `ESCAPINGADDR`. Reading the caller's live VLA after `helper(n)` returns then triggers a false invalid `!\dangling(&v)` alarm and marks `main` as `NON TERMINATING FUNCTION` (with reachable post-call code dropped as dead code).

By contrast, `frama_c_free` (line 648) computes `let strong = card_to_remove <= 1`, and `realloc_builtin_aux` (line 825) computes `let strong = card_ok <= 1 && not Base.(Hptset.exists is_weak bases)`.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/cvalue/builtins_malloc.ml`, update `frama_c_vla_free` to use `card_to_remove`:

```ocaml
let bases_to_remove, card_to_remove, _null = resolve_bases_to_free arg in
let strong = card_to_remove <= 1 in
let state, changed = free_aux state ~strong bases_to_remove in
```

Verified offline in `framac-master-audit:438c6df4` (and `framac-analysis:latest` for before):

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master 438c6df4`: invalid `dangling_pointer` alarm, `NON TERMINATING FUNCTION`, 21/24 statements reached) to exit 0 (after: `outer_val ∈ {84; 141; 198}`, `__retres ∈ {0}`, 24/24 statements reached, 100% coverage).
- Regression test `plugins/eva/tests/builtins/vla_imprecise.c` (with default, `equality`, and `symblocs` oracles) fails on unpatched `master` and passes with the patch.
- Full `plugins/eva/tests/builtins` suite (default config), all 7 domain configs (`apron`, `bitwise`, `equality`, `gauges`, `multidim`, `octagon`, `symblocs`) on `vla_imprecise.c`, and `plugins/eva/tests/value/automalloc.i` pass with zero unintended oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes; stacks cleanly with packages `160` and `161`.
