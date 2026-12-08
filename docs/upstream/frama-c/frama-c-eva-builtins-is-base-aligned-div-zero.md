# Eva Builtins Memory: `Frama_C_is_base_aligned` Crashes with `Division_by_zero` on Zero Alignment

- **Package:** `155`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Crash (uncaught `Division_by_zero`, exit 125)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_memory.ml` (`is_aligned_by`, lines 584–585; `frama_C_is_base_aligned`, lines 587–601)
- **Filing text:** [`./filing/155-eva-builtins-is-base-aligned-div-zero-issue.md`](./filing/155-eva-builtins-is-base-aligned-div-zero-issue.md)
- **MR text:** [`./filing/155-eva-builtins-is-base-aligned-div-zero-mr.md`](./filing/155-eva-builtins-is-base-aligned-div-zero-mr.md)
- **Reproducer:** [`./repro/155-eva-builtins-is-base-aligned-div-zero.sh`](./repro/155-eva-builtins-is-base-aligned-div-zero.sh) ([`155-eva-builtins-is-base-aligned-div-zero.c`](./repro/155-eva-builtins-is-base-aligned-div-zero.c))
- **Patch:** [`./patches/155-eva-builtins-is-base-aligned-div-zero.patch`](./patches/155-eva-builtins-is-base-aligned-div-zero.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_memory.ml` (lines 584–601), `frama_C_is_base_aligned` projects its second argument `y` via `Ival.project_small_set (Cvalue.V.project_ival y)`. When `y` is a small integer set `si`, it checks `Addresses.Bytes.for_all (fun b _o -> List.for_all (is_aligned_by b) si) x`, returning `Cvalue.V.singleton_one` if true and `Cvalue.V.zero_or_one` if false.

`is_aligned_by` directly computes `Z.is_zero (Z.erem (Z.of_int (Base.alignof base)) alignment)` without guarding against `alignment <= 0`. Passing 0 or an interval containing 0 (such as `Frama_C_size_t_interval(0, 4)`) raises `Division_by_zero` inside `Z.rem`, crashing Frama-C with exit code 125.

## Verification & Fix

- Adding `Z.gt alignment Z.zero` in `is_aligned_by` makes zero and negative alignments return `false`, causing `frama_C_is_base_aligned` to fall back to `Cvalue.V.zero_or_one` while preserving `{1}` for valid alignments (such as `4` or `[2..4]` on `int x`).
- Verified offline in `framac-master-audit:438c6df4`: standalone reproducer transitions from exit 1 (crash 125 before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after), regression test `plugins/eva/tests/builtins/is_base_aligned.c` fails on unpatched `master` and passes with the patch, `plugins/eva/tests/builtins` passes with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes. Stacks cleanly with `154`.
