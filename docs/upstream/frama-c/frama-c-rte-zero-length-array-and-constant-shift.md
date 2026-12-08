# RTE: Missing Upper Bound on GNU Zero-Length Array Variables and Constant Left-Shift Overflow Defects

- **Package:** `186`
- **Tracker:** `pub/frama-c` (`[RTE]`)
- **Severity:** One soundness bug (unguarded out-of-bounds zero-length array access), one false `guaranteed RTE` alarm (precision), and one analyzer crash (`Z.Overflow`, `exit 125`) in `plugins/rte/src/rte.ml`
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4`)
- **Affected files:** `plugins/rte/src/rte.ml` (`valid_index`, lines 24–53; `lval_assertion` / `check_array_access`, lines 60–91; `shift_overflow_assertion`, lines 286–316) and `src/lib/zarith/z.ml` (`shift_left_z`, line 43)
- **Filing text:** [`./filing/186-rte-zero-length-array-and-constant-shift-issue.md`](./filing/186-rte-zero-length-array-and-constant-shift-issue.md)
- **Reproducer:** [`./repro/186-rte-zero-length-array-and-constant-shift.sh`](./repro/186-rte-zero-length-array-and-constant-shift.sh) ([`zla`](./repro/186-rte-zero-length-array-and-constant-shift-zla.c), [`shiftmax`](./repro/186-rte-zero-length-array-and-constant-shift-shiftmax.c), [`shiftcrash`](./repro/186-rte-zero-length-array-and-constant-shift-shiftcrash.c))
- **Patch:** [`./patches/186-rte-zero-length-array-and-constant-shift.patch`](./patches/186-rte-zero-length-array-and-constant-shift.patch) (MR text: [`./filing/186-rte-zero-length-array-and-constant-shift-mr.md`](./filing/186-rte-zero-length-array-and-constant-shift-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#195`, `#196`, `#197`

## Diagnosis

All three defects live in `plugins/rte/src/rte.ml`:

1. **GNU zero-length array on a `Var` host gets only `0 <= i` (`#195`, soundness):**
   - `valid_index` (`rte.ml:24–53`) suppresses the `Upper_bound` alarm when `Cil.isZero size` (line 31) so that dynamically allocated structs with a trailing GNU zero-length array (`s->fam[i]`) are not falsely rejected.
   - `lval_assertion` (`rte.ml:60–91`) calls `check_array_access true off ...` for `Mem _` hosts (line 91), ensuring `\valid` / `\valid_read` is still emitted at `NoOffset` (lines 66–67), but calls `check_array_access false off ...` for `Var vi` hosts (line 88).
   - In the `TArray (bt, Some size)` branch (lines 73–78), `default` is not flipped to `true` when `Cil.isZero size` (unlike `TArray (bt, None)` at line 84, which sets `default = true`). Consequently, `s.a[i] = 1`, `s.a[i]`, and `a[i]` on variables emit only `assert rte: index_bound: 0 <= i;`, leaving guaranteed out-of-bounds accesses unchecked.
   - Upstream's regression test `plugins/rte/tests/basic/gnu_zero_length.c` covers only the pointer (`s->fam[i]`) case.
   - Fix: set `default = true` (or `default || Cil.isZero size`) in the `TArray (bt, Some size)` branch when `Cil.isZero size`.

2. **Constant shift `INT_MAX << 0` / `UINT_MAX << 0` falsely flagged as `guaranteed RTE` (`#196`, precision):**
   - `shift_overflow_assertion` (`rte.ml:309–314`) checks `Z.(rval64 >= zero && (shift_left_z lval64 rval64) >= maxValResult)` at line 312.
   - Because it uses `>=` rather than `>`, any constant shift whose exact result equals `maxValResult` (`2147483647 << 0` for signed `int`, or `4294967295U << 0` under `-warn-unsigned-overflow`) is marked `~invalid:true` (`guaranteed RTE`) and reported as `[ Alarm ]` by `-report`, even though the emitted assertion `2147483647 << 0 <= 2147483647` holds and C99 6.5.7p4 defines the operation.
   - Fix: replace `>=` with strict `>` when comparing against `maxValResult`.

3. **Constant shift counts >= `2^62` crash with uncaught `Z.Overflow` (`#197`, crash):**
   - `shift_overflow_assertion` (`rte.ml:312`) passes `rval64` directly to `Fclib.Z.shift_left_z lval64 rval64` (`src/lib/zarith/z.ml:43`), which calls `Z.to_int rval64`.
   - On 64-bit OCaml, `Z.to_int` raises `Z.Overflow` for any `rval64 >= 2^62` (`4611686018427387904`), aborting Frama-C with `Unexpected error (Z.Overflow)` and exit code 125 (even though the `shift` width alarm `0 <= r < size` was already emitted as `guaranteed RTE`).
   - Fix: bound `rval64` against `Z.of_int size` before calling `Z.shift_left`: when `rval64 >= 0` and `lval64 > 0`, `rval64 >= Z.of_int size` already guarantees overflow without computing `lval64 << rval64` (also avoiding OOM on large counts below `2^62`), while `lval64 <= 0` cannot exceed positive `maxValResult`.

## Formal Witness Reference

Each defect is formally refuted against its specification in `Frama-C-Verification/rte-verified/rocq/NegativeWitnesses.v`:
- `refute_buggy_zero_length_var_unguarded` / `fixed_zero_length_var_unguarded_satisfies_spec`
- `refute_buggy_shift_trivial_false_invalid` / `fixed_shift_trivial_false_invalid_satisfies_spec`
- `refute_buggy_shift_trivial_zoverflow_crash` / `fixed_shift_trivial_zoverflow_crash_satisfies_spec`

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` issues and merge requests via read-only `glab api` searches (`zero-length`, `zero_length`, `index_bound`, `shift_overflow`, `shift_left_z`, `Z.Overflow`, `guaranteed RTE`, `[RTE]`). No existing issue or merge request matches any of these three defects:
- Closed `#2550` (`Frama-c crash with z.Overflow error`) was a completely unrelated `cabs2cil.ml` crash on huge GNU `case 0 ... 9999999999999999999:` switch ranges in Frama-C 21/22.
- Closed `#1857` (`Missing index_bound`, Mantis 1429) was about taking `&ps->t[i]` without dereferencing.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4`):

- `zla` compiles cleanly with `gcc -std=gnu99 -Wall -Wextra -c`; `shiftmax` compiles cleanly with `gcc -std=c99 -Wall -Wextra -c`; `shiftcrash` compiles with `gcc -std=c99 -c` (with `-Wshift-count-overflow` warnings as expected).
- [`./repro/186-rte-zero-length-array-and-constant-shift.sh`](./repro/186-rte-zero-length-array-and-constant-shift.sh) exits `1` (`RESULT: bug present (zla=0, shiftmax=0, shiftcrash=0)`) on unpatched `master` and exits `0` (`RESULT: fixed`: 4 `mem_access` assertions, 0 false `guaranteed RTE` alarms on max shifts by 0, exit `0` with 4 `guaranteed RTE` alarms on huge constant shift counts) after applying and installing [`./patches/186-rte-zero-length-array-and-constant-shift.patch`](./patches/186-rte-zero-length-array-and-constant-shift.patch).
- New regression tests `plugins/rte/tests/basic/gnu_zero_length_var.c` and `plugins/rte/tests/basic/shift_const_overflow.c` fail on unpatched `master` and pass with the patch; `./dev/test.sh -p plugins/rte/tests` (zero diffs on existing oracles) and `./dev/check-files.sh -p HEAD~1` pass (including when stacked with package `185`).
