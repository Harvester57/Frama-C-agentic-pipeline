# Eva Symbolic Locations: Stale Bindings After `free()` Mask `\dangling` Alarms

- **Package:** `163`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (drops `!\dangling` alarm on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/symbolic_locs.ml` (`Memory.v_deps`, line 220; `D.logic_assign`, lines 618–620)
- **Filing text:** [`./filing/163-eva-symbolic-locs-free-dangling-issue.md`](./filing/163-eva-symbolic-locs-free-dangling-issue.md)
- **MR text:** [`./filing/163-eva-symbolic-locs-free-dangling-mr.md`](./filing/163-eva-symbolic-locs-free-dangling-mr.md)
- **Reproducer:** [`./repro/163-eva-symbolic-locs-free-dangling.sh`](./repro/163-eva-symbolic-locs-free-dangling.sh) ([`163-eva-symbolic-locs-free-dangling.c`](./repro/163-eva-symbolic-locs-free-dangling.c))
- **Patch:** [`./patches/163-eva-symbolic-locs-free-dangling.patch`](./patches/163-eva-symbolic-locs-free-dangling.patch)

## Diagnosis

In `plugins/eva/src/domains/symbolic_locs.ml`, `Memory.v_deps` (line 220) explicitly includes `Base.Allocated _` in `syntactic_deps` with the comment `(* can be freed. TODO: handle free *)`. However, `D.logic_assign` (lines 618–620) ignores its `assigns` argument and only calls `Memory.kill loc state`.

Because `Memory.kill` only inspects `state.deps` (the bases in a key's read/address dependency zone `z`), a binding such as `t[i] -> { &__malloc_main_l9 }` whose zone is `{t, i}` is never invalidated when `free(p)` runs. Note that in Eva's `Compute_functions.compute_builtin`, `Spec.compute_using_specification` evaluates the `frees` clause of `free`, `realloc`, `reallocarray`, and `__fc_vla_free` and passes `Some (Eval.Frees _, _)` with the freed location to `Domain.logic_assign`. Because `D.logic_assign` does not remove keys referencing the freed base in `syntactic_deps`, `Symbolic_locs` continues to answer `extract_lval` for `t[i]` with `{ &__malloc_main_l9 }` and `Alarmset.none`, masking the `cvalue` domain's `assert !\dangling(&t[i]);` alarm.

Under `gcc` 14.2.0 (`-std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address`) and `clang` 19.1.7 (`-std=c99 -Wall -Wextra -Werror`), the C99 reproducer compiles cleanly and exits with status 0.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `symbolic_locs` and `dangling`; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/symbolic_locs.ml`:

- Update `D.logic_assign` to match `Some (Eval.Frees _, _)` and extract the freed bases via `Addresses.Bits.get_bases loc.Locations.addr`: reset to `Memory.top` on `Base.SetLattice.Top`, and otherwise remove every key bound in either `state.Memory.deps` or `state.Memory.syntactic_deps` for each freed base.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`: only 1 escaping-address alarm, missing `!\dangling(&t[i])`) to exit 0 (after: 2 escaping-address alarms including `!\dangling(&t[i])`, matching `-eva` alone).
- Also verified on `realloc()` (which also carries a `frees` clause) and nullable `free(p)`.
- Regression test `plugins/eva/tests/value/symbolic_locs_free.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`).
- Existing `plugins/eva/tests/value` and `plugins/eva/tests/builtins` suites pass, and stacking `162 + 163 + 164` with `git am --3way --keep-non-patch` passes cleanly.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
