# Eva Builtins Memory: `frama_c_memset_imprecise` Collapses Reachable C99 Paths to Bottom on OOB Optional Tail

- **Package:** `154`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (valid C99 continuations marked `NON TERMINATING FUNCTION` / dead code)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_memory.ml` (`frama_c_memset_imprecise`, lines 290–297)
- **Filing text:** [`./filing/154-eva-builtins-memset-imprecise-oob-issue.md`](./filing/154-eva-builtins-memset-imprecise-oob-issue.md)
- **MR text:** [`./filing/154-eva-builtins-memset-imprecise-oob-mr.md`](./filing/154-eva-builtins-memset-imprecise-oob-mr.md)
- **Reproducer:** [`./repro/154-eva-builtins-memset-imprecise-oob.sh`](./repro/154-eva-builtins-memset-imprecise-oob.sh) ([`154-eva-builtins-memset-imprecise-oob.c`](./repro/154-eva-builtins-memset-imprecise-oob.c))
- **Patch:** [`./patches/154-eva-builtins-memset-imprecise-oob.patch`](./patches/154-eva-builtins-memset-imprecise-oob.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_memory.ml` (lines 270–330), `frama_c_memset_imprecise` executes in two phases:

1. Write `v` over `[dst .. dst + size_min - 1]` via `Cvalue.Model.paste_offsetmap` (when `size_min > 0`).
2. When `size_max > size_min`, construct `loc = char_location dst ~min_size:size_min size_max` and weakly bind `v` via `Cvalue.Model.add_binding ~exact:false state loc v` (lines 290–297).

When every byte in `[size_min .. size_max - 1]` lies outside the valid write range of `dst` (for example `char b[2]; memset(b, 0, n)` with `n` in `[2..4]`, or `memset(b + 2, 0, n)` with `n` in `[0..4]`), `Cvalue.Model.add_binding` returns `Cvalue.Model.bottom`. Because `frama_c_memset_imprecise` assigns that return value directly to `state`, it erases the reachable pre-tail state even though `n <= size_min` is valid in ISO C99.

By contrast, `imprecise_copy` in the same file (lines 164–169) already guards against this exact failure mode with `if Model.is_reachable new_state then new_state else dst_state`.

## Verification & Fix

- Concrete C99 behavior (`n = 2` on `b[2]` and `n = 0` on `b + 2`) compiles cleanly and runs under `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address` with exit status 0.
- Under `-eva-no-builtins-auto`, Eva reaches all 19/19 statements (100% coverage) with `reached_a ∈ {1}` and `reached_b ∈ {1}`.
- Patch wraps the optional tail write in `if Cvalue.Model.is_reachable new_state then new_state else state` and adds regression test `plugins/eva/tests/builtins/memset_imprecise_oob.c`.
- Verified offline in `framac-master-audit:438c6df4`: standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after), new test fails on unpatched `master` and passes with the patch, `plugins/eva/tests/builtins` passes with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes. Stacks cleanly with `155` via `git am --3way --keep-non-patch`.
