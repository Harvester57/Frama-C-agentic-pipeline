# Eva Builtins & Float_interval: `pow` Drops C99 Result 1 on NaN and Split/Watch Builtins Crash

- **Package:** `178`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness (`Float_interval.pow` drops C99 result 1.0 under `-warn-special-float none`) + Crashes (`Frama_C_builtin_split` uncaught `Z.Overflow` exit 125; `Frama_C_watch_value`/`Frama_C_watch_cardinal` internal fatal error exit 4)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `src/kernel/services/abstract_interp/float_interval.ml` (`pow`, lines 918–929)
  - `plugins/eva/src/domains/cvalue/builtins_float.ml` (`arity2`, lines 27–43)
  - `plugins/eva/src/domains/cvalue/builtins_split.ml` (`aux_split`, lines 159–171)
  - `plugins/eva/src/domains/cvalue/builtins_watchpoint.ml` (`add_watch`, lines 36–51)
  - `plugins/eva/src/domains/cvalue/builtins.ml` (`apply_builtin`, lines 301–303)
- **Filing text:** [`./filing/178-eva-float-interval-pow-nan-and-builtins-crash-issue.md`](./filing/178-eva-float-interval-pow-nan-and-builtins-crash-issue.md)
- **Reproducer:** [`./repro/178-eva-float-interval-pow-nan-and-builtins-crash.sh`](./repro/178-eva-float-interval-pow-nan-and-builtins-crash.sh) ([`178-eva-float-interval-pow-nan-and-builtins-crash-pow.c`](./repro/178-eva-float-interval-pow-nan-and-builtins-crash-pow.c), [`178-eva-float-interval-pow-nan-and-builtins-crash-split.c`](./repro/178-eva-float-interval-pow-nan-and-builtins-crash-split.c), [`178-eva-float-interval-pow-nan-and-builtins-crash-watch.c`](./repro/178-eva-float-interval-pow-nan-and-builtins-crash-watch.c))
- **Patch:** none (draft issue package; consolidates `Frama-C-verification` GH `#106`, `#107`, and `#110` from `builtins-float-verified/`)

## Diagnosis

### 1. `Float_interval.pow` drops 1.0 on NaN operands (GH `#106`)

In `src/kernel/services/abstract_interp/float_interval.ml:918–929`, `pow` checks `is_one x || is_a_zero y` and otherwise executes `(x, y) >>% ...`. Whenever either operand is `NaN`-only (`FRange.NaN`), `>>%` immediately returns `FRange.nan`, even when `y` contains +-0.0 or `x` contains 1.0. Under C99 Annex F (F.9.4.4), `pow(NaN, +-0.0) == 1.0` and `pow(1.0, NaN) == 1.0`. Eva therefore reports `NaN` only and drops both reachable `r == 1.0` branches under `-warn-special-float none`.

### 2. `Frama_C_builtin_split` uncaught `Z.Overflow` (GH `#107`)

In `plugins/eva/src/domains/cvalue/builtins_split.ml:159–171`, `aux_split` calls `Z.to_int` at line 164 and catches only `V.Not_based_on_null` and `Ival.Not_Singleton_Int`. Passing a split level `>= 2^62` (for example `0x4000000000000000LL`) raises `Z.Overflow` and crashes Frama-C with exit code 125.

### 3. `Frama_C_watch_value`/`Frama_C_watch_cardinal` internal fatal error (GH `#110`)

In `plugins/eva/src/domains/cvalue/builtins_watchpoint.ml:36–51`, `add_watch` raises `Builtins.Outside_builtin_possibilities` when `size` or `number` is not a singleton integer. `Builtins.apply_builtin` (`builtins.ml:301–303`) maps `Outside_builtin_possibilities` to `Self.fatal`, stopping Eva with internal error exit code 4 on valid C input.

## Proposed Fix

1. Join `one prec` in `Float_interval.pow` when `x` may be `NaN` and `y` may be +-0.0, or when `y` may be `NaN` and `x` may be 1.0.
2. Catch `Z.Overflow` (or saturate positive overflows to `max_int`) in `Builtins_split.aux_split`.
3. Emit a warning and leave the state unchanged in `Builtins_watchpoint.add_watch` when `size` or `number` is non-constant.

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicate packages or upstream issues found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-master-audit:438c6df4` (`master` `438c6df4`):

- `pow_nan.c` prints `NaN` for both `r1` and `r2` and leaves both `== 1.0` branches dead on both images.
- `split_overflow.c` aborts with `Unexpected error (Z.Overflow)` (exit 125) on both images.
- `watch_fatal.c` aborts with `internal error (Call to builtin Frama_C_watch_value failed)` (exit 4) on both images.
- `178-eva-float-interval-pow-nan-and-builtins-crash.sh` exits 1 on `master` `438c6df4`.
