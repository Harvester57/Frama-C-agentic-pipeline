# Eva Symbolic Locations: MemExec Replay Retains Out-of-Scope Keys and Crashes on Merge

- **Package:** `162`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (dead code / false bottom without alarms) and crash (`Assert_failure` at `symbolic_locs.ml:62`, exit 125) on clean ISO C99
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/symbolic_locs.ml` (`K2V.merge`, lines 59–63; `Memory.filter`, lines 407–411; `Memory.merge`, lines 425–429; `D.reuse`, lines 583–586)
- **Filing text:** [`./filing/162-eva-symbolic-locs-memexec-soundness-crash-issue.md`](./filing/162-eva-symbolic-locs-memexec-soundness-crash-issue.md)
- **MR text:** [`./filing/162-eva-symbolic-locs-memexec-soundness-crash-mr.md`](./filing/162-eva-symbolic-locs-memexec-soundness-crash-mr.md)
- **Reproducer:** [`./repro/162-eva-symbolic-locs-memexec-soundness-crash.sh`](./repro/162-eva-symbolic-locs-memexec-soundness-crash.sh) ([`162-eva-symbolic-locs-memexec-soundness-crash.c`](./repro/162-eva-symbolic-locs-memexec-soundness-crash.c))
- **Patch:** [`./patches/162-eva-symbolic-locs-memexec-soundness-crash.patch`](./patches/162-eva-symbolic-locs-memexec-soundness-crash.patch)

## Diagnosis

In `plugins/eva/src/domains/symbolic_locs.ml`, `Memory.filter` (lines 407–411) projects a state onto a set of bases `bases` for `Mem_exec` caching by calling `Memory.gather_keys bases t`, which takes the union of `t.deps` and `t.syntactic_deps`. Because `Memory.add_deps` records `v_deps v` (non-global variable bases and allocated bases referenced by stored pointer values) in `syntactic_deps`, a binding such as `t[i] -> {&x}` is retained when `x` is in `bases` even though the binding's dependency zone `{t, i}` lies completely outside `bases`.

This causes two tightly coupled MemExec replay defects when a function `f()` reading `g` and writing `*g = 1` (with `g = &x`) is called twice:

1. **Stale replay / false bottom (`test_stale_reuse`):** Between the two calls to `f()`, `t[0] = &y; t[1] = &y;` overwrites `t` and kills `t[i]` in `current_input`. On the MemExec hit at the second call, `D.reuse` calls `Memory.merge` to inject the cached `t[i] -> {&x}` binding back into the state. Evaluating `t[i]` then collides `{&x}` from `symbolic-locations` with `{&y}` from `cvalue`, deriving bottom without alarms (`led to bottom without alarms`) and marking `test_stale_reuse` non-terminating.
2. **Merge crash (`test_merge_crash`):** Between the two calls to `f()`, `t[i] = &y;` rebinds `t[i]` to `{&y}` in `current_input`. Because `{g, x}` does not intersect `{t, i, y}`, `Memory.diff {g, x} current_input` keeps `t[i] -> {&y}` while `Memory.rebuild previous_output` supplies `t[i] -> {&x}`. `Memory.merge` calls `K2V.merge` (lines 59–63), whose `decide` function is `assert false` (and which also reused the `.join` persistent cache name), aborting Frama-C with `Assertion failed` at `plugins/eva/src/domains/symbolic_locs.ml`, line 62 (exit status 125).

Both defects disappear with `-eva-no-memexec` or without `-eva-domains symbolic-locations`, and the C99 program compiles cleanly with `gcc` 14.2.0 (`-std=c99 -Wall -Wextra -Werror -fsanitize=undefined,address`) and `clang` 19.1.7 (`-std=c99 -Wall -Wextra -Werror`) and exits with status 0.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `symbolic_locs` and `Mem_exec`; zero matching issues found.

## Fix & Validation

In `plugins/eva/src/domains/symbolic_locs.ml`:

- Factor out `fold_deps` from `gather_keys` and add `zone_within bases z` (using `Memory_zone.get_bases`). In `Memory.filter`, iterate over `fold_deps t.deps bases` and retain only keys present in `t.values` whose entire dependency zone lies within `bases`.
- In `K2V.merge`, use the dedicated cache name `cache_prefix ^ ".merge"` and replace `let decide _ _ _ = assert false` with `let decide _ _ v2 = v2` (`~symmetric:false ~idempotent:true`), matching `HCEToZone.merge` in `plugins/eva/src/domains/hcexprs.ml`.

Verified offline in `framac-master-audit:438c6df4`:

- Standalone reproducer transitions from failing (`led to bottom without alarms` + `Assertion failed` exit 125 on both `34.0~beta` and `master` `438c6df4`) to exit 0 (2 valid checks, 0 alarms).
- Regression test `plugins/eva/tests/value/symbolic_locs_memexec.c` fails on unpatched `master` and passes with the patch (default and `-c symblocs`).
- Existing `plugins/eva/tests/value` and `plugins/eva/tests/builtins` suites pass (including `-c symblocs` on `symbolic_locs.i`, `alloc_weak.c`, `malloc-optimistic.c`), and stacking `162 + 163 + 164` with `git am --3way --keep-non-patch` passes cleanly.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
