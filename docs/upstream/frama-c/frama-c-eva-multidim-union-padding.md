# Eva Multidim: `Typed_memory.raw` Drops Union Padding and Kills Reachable Branch

- **Package:** `135`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (evaluates reachable union read to bottom without alarms and kills a reachable branch on clean ISO C99)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected file:** `plugins/eva/src/domains/multidim/typed_memory.ml` (`ProtoMemory.raw`, line 228)
- **Filing text:** [`./filing/135-eva-multidim-union-padding-issue.md`](./filing/135-eva-multidim-union-padding-issue.md)
- **MR text:** [`./filing/135-eva-multidim-union-padding-mr.md`](./filing/135-eva-multidim-union-padding-mr.md)
- **Reproducer:** [`./repro/135-eva-multidim-union-padding.sh`](./repro/135-eva-multidim-union-padding.sh) ([`./repro/135-eva-multidim-union-padding.c`](./repro/135-eva-multidim-union-padding.c))
- **Patch:** [`./patches/135-eva-multidim-union-padding.patch`](./patches/135-eva-multidim-union-padding.patch)

## Diagnosis

In `plugins/eva/src/domains/multidim/typed_memory.ml`, `ProtoMemory.raw` (lines 223–229) extracts the bit summary of a typed memory tree. For `Union u` (line 228), it returned `raw u.union_value` and dropped `u.union_padding`.

When `union U { char c; int i; } u;` is assigned `u.i = v ? 0x01020300 : 0x01020301;` and then tested via `if (u.c == 0)`, the multidim domain switches the active union member to `c` with value 0 and stores the remaining bytes in `u.union_padding`. On the subsequent read `int x = u.i;`, `i` is not the active member `c`, so `Typed_memory` falls back to `raw`, which ignores `u.union_padding` and returns only the zero bit from `u.c`. That produces `u.i ∈ {0}`, which contradicts cvalue's `{0x01020300}` and collapses the product state to bottom without alarms (`__retres ∈ {1}`, 7/10 statements reached).

Both `gcc` (14.2.0) and `clang` (19.1.7) with `-std=c99 -Wall -Wextra -fsanitize=undefined,address` compile the reproducer without warnings and execute the `if (u.c == 0)` branch cleanly (exit 0).

## Duplicate Search

Searched the live `pub/frama-c` tracker (`glab api projects/780/issues?search=multidim` and `projects/780/merge_requests?search=multidim`, 2026-12-06), [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv), and [`./README.md`](./README.md); zero matching issues or merge requests found.

## Fix & Validation

In `plugins/eva/src/domains/multidim/typed_memory.ml` line 228, change `| Union u -> raw u.union_value` to `| Union u -> Bit.join u.union_padding (raw u.union_value)`.

Verified offline in `framac-master-audit:438c6df4` and `framac-analysis:latest`:

- Standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after, `__retres ∈ {0; 1}`, 10/10 statements reached).
- Regression test `plugins/eva/tests/value/multidim_union_padding.c` fails on unpatched `master` and passes with the patch.
- Existing multidim tests (`plugins/eva/tests/value/multidim.c` and `multidim-relations.c`) pass with zero oracle diffs.
- `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- Stacks cleanly with packages `136` and `137` via `git am --keep-non-patch`.
