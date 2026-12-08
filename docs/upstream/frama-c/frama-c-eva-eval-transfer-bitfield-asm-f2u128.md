# Eva Eval & Transfer: Bitfield Equality, Missed `asm`-Written Formals, and `float` to `unsigned __int128` `Z.Overflow`

- **Package:** `180`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (`Equality_domain` bitfield truncation, `Backward_formals` `asm` outputs) + Crash (`Evaluation.truncate_float_bound` `Z.Overflow` exit 125)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `plugins/eva/src/domains/equality/equality_domain.ml` (`assign_eq`, lines 386–400; `reduce_further`, lines 202–212)
  - `plugins/eva/src/utils/backward_formals.ml` (`written_formals`, lines 27–51)
  - `plugins/eva/src/engine/transfer_stmt.ml` (`filter_safe_arguments`, lines 317–324; `gather_reduced_arguments`, lines 337–362)
  - `plugins/eva/src/engine/evaluation.ml` (`truncate_float_bound`, lines 727–745; `backward_eval`, lines 1320–1337)
- **Filing text:** [`./filing/180-eva-eval-transfer-bitfield-asm-f2u128-issue.md`](./filing/180-eva-eval-transfer-bitfield-asm-f2u128-issue.md)
- **Reproducer:** [`./repro/180-eva-eval-transfer-bitfield-asm-f2u128.sh`](./repro/180-eva-eval-transfer-bitfield-asm-f2u128.sh) ([`180-eva-eval-transfer-bitfield-asm-f2u128-bitfield.c`](./repro/180-eva-eval-transfer-bitfield-asm-f2u128-bitfield.c), [`180-eva-eval-transfer-bitfield-asm-f2u128-asm.c`](./repro/180-eva-eval-transfer-bitfield-asm-f2u128-asm.c), [`180-eva-eval-transfer-bitfield-asm-f2u128-f2u128.c`](./repro/180-eva-eval-transfer-bitfield-asm-f2u128-f2u128.c))
- **Patch:** none (draft issue package; consolidates `Frama-C-verification` GH `#111`, `#112`, and `#113` from `eval-transfer-verified/`)

## Diagnosis

### 1. Equality domain records truncating bitfield store (GH `#111`)

In `plugins/eva/src/domains/equality/equality_domain.ml:386–400`, `assign_eq` records `left_lval == right_expr` whenever `left_lval` is scalar and not an indeterminate copy, without checking whether `left_lval` is a bitfield. Because CIL leaves bitfield truncation implicit, `s.u3 = x` unifies `s.u3` with `(unsigned int)x`, and `if (s.u3 == 1)` reduces `x` to `{1}` and proves `x != 9` valid with zero alarms even though `x = 9` stores `9 mod 8 = 1`.

### 2. `Backward_formals.written_formals` ignores `Asm` outputs (GH `#112`)

In `plugins/eva/src/utils/backward_formals.ml:27–51`, `written_formals` checks only `Call` and `Set` instructions and ignores inline-assembly `Asm` output operands. `Transfer_stmt.gather_reduced_arguments` then reduces caller argument `y` (`[0..9]`) to callee formal `a`'s post-asm value `{5}` under default Eva options.

### 3. `Evaluation.truncate_float_bound` raises `Z.Overflow` on `float` to `unsigned __int128` (GH `#113`)

In `plugins/eva/src/engine/evaluation.ml:727–745`, `truncate_float_bound` computes `ibound = 2^128` for `unsigned __int128`, rounds it to binary32 `+inf` at line 734, and calls `Z.of_float fbound` at line 736, raising uncaught `Z.Overflow` (exit 125).

## Proposed Fix

1. Do not record bitfield assignments in `Equality_domain.assign_eq` (unless the RHS is provably within the bitfield's range).
2. Add `Asm (_, _, outputs, _, _, _)` handling in `Backward_formals.written_formals` to mark formals written by output operands.
3. Guard `Z.of_float fbound` in `Evaluation.truncate_float_bound` against non-finite `fbound` (stepping back with `prev_float`, or treating `+inf` as strictly beyond `ibound`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicates found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- `eq_bitfield.c` prints `{1}` and proves `may_be_9` valid under `-eva-domains equality` (control prints `[0..15]` and `unknown`) on both images.
- `asm_formal.c` prints `{5}` under default `-eva` on both images.
- `f2u128.c` crashes with `Unexpected error (Z.Overflow)` (exit 125) on both images.
- `180-eva-eval-transfer-bitfield-asm-f2u128.sh` exits 1 on `master` `438c6df4`.
