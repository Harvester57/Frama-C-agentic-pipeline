# Eva Symbolic Locations: Stale Bindings Across Recursive Calls (`start_call` and `finalize_call`)

- **Package:** `164`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (proves true check invalid and marks reachable functions non-terminating without alarms on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/symbolic_locs.ml` (`Memory.remove_variables`, lines 343–349; `D.start_recursive_call`, lines 538–540; `D.finalize_call`, line 547)
- **Filing text:** [`./filing/164-eva-symbolic-locs-recursion-issue.md`](./filing/164-eva-symbolic-locs-recursion-issue.md)
- **MR text:** [`./filing/164-eva-symbolic-locs-recursion-mr.md`](./filing/164-eva-symbolic-locs-recursion-mr.md)
- **Reproducer:** [`./repro/164-eva-symbolic-locs-recursion.sh`](./repro/164-eva-symbolic-locs-recursion.sh) ([`164-eva-symbolic-locs-recursion.c`](./repro/164-eva-symbolic-locs-recursion.c))
- **Patch:** [`./patches/164-eva-symbolic-locs-recursion.patch`](./patches/164-eva-symbolic-locs-recursion.patch)

## Diagnosis

Under `-eva-unroll-recursive-calls 2`, Eva substitutes caller locals/formals with shadow copies (`\copy<x>[1]`) at `start_call` and reverts the substitution before `finalize_call` (`plugins/eva/src/engine/recursion.ml`, `transfer_stmt.ml`). In `plugins/eva/src/domains/symbolic_locs.ml`, both call hooks mishandle recursion bases:

1. **Stale binding across `start_call` (`rec_start`):** `D.start_recursive_call` calls `Memory.remove_variables`, which only looks up `state.syntactic_deps` (lines 343–349). When `*p = 5` is recorded with `p = nd ? &x : &y`, the key `*p` mentions only `p` syntactically while its dependency zone `{p, x, y}` lives in `state.deps`. `start_recursive_call` leaves `*p -> {5}` alive across `rec_start(n - 1)`, the inner write `*q = 7` updates `\copy<x>[1]`/`\copy<y>[1]` rather than `x`/`y`, and `res = *p` reads stale `5` from `symbolic-locations`, proving the true check `res == 7` invalid.
2. **Stale binding across `finalize_call` (`rec_finalize`):** `D.finalize_call` (line 547) ignores `_recursion` and returns `` `Value post `` unchanged. An inner-instance binding `*g -> {7}` whose zone mentions `\copy<x>[1]` and `\copy<y>[1]` survives return into the caller, is untouched by `x = 9; y = 9;`, and collides with `cvalue`'s `{9}` at `res = *g`, deriving bottom without alarms (`NON TERMINATING FUNCTION`) and losing the rest of `main`.

Without `-eva-domains symbolic-locations`, `-eva -eva-unroll-recursive-calls 2` reports 1 valid, 1 unknown, 0 invalid checks and 100% statement coverage. Both `gcc` 14.2.0 (`-std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address`) and `clang` 19.1.7 (`-std=c99 -Wall -Wextra -Werror`) compile cleanly and exit with status 0.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `symbolic_locs` and `recursion`; zero matching issues found (packages `130`, `139`, and `151` fix distinct recursion defects in `equality_domain.ml`, `octagons.ml`, and `taint_domain.ml`).

## Fix & Validation

In `plugins/eva/src/domains/symbolic_locs.ml`:

- Update `Memory.remove_variables` to remove every key bound in either `state.deps` or `state.syntactic_deps` for each variable's base.
- Add `remove_recursion_vars` removing `List.map fst recursion.substitution @ List.map snd recursion.substitution @ recursion.withdrawal`, and apply it on `Some recursion` in both `D.start_call` and `D.finalize_call`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`: `res == 7` invalid, `rec_finalize` / `main` `NON TERMINATING FUNCTION`) to exit 0 (after: `res == 7` unknown, `res == 9` valid, 100% statement coverage).
- Regression test `plugins/eva/tests/value/symbolic_locs_recursion.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`).
- Existing `plugins/eva/tests/value` (including `symbolic_locs.i` and `recursion.c`) and `plugins/eva/tests/builtins` suites pass, and stacking `162 + 163 + 164` with `git am --3way --keep-non-patch` passes cleanly.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
