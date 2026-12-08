# Kernel CIL: Soundness Bugs in `Cil.constFold` (UB Wrapping, Absorbing Rules, Int-to-Float Double Rounding, Unnormalized `&&`/`||`)

- **Package:** `187`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Four soundness bugs in `Cil.constFold` / `Cil.constFoldBinOp` (default mode for 64-bit int-to-float casts and `enum` absorbing; `-constfold` and `-keep-logical-operators -constfold` for UB wrapping, absorbing, and logical normalization)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` `438c6df4c2`
- **Affected files:** `src/kernel/services/ast_queries/cil.ml` (`kinteger64`, lines 2499–2515; `constFold`, lines 3690–3693, 3766–3769; `constFoldBinOp`, lines 3847–3908, 3940–3949), `src/kernel/services/abstract_interp/fc_float.ml` (`of_integer`, lines 54–56), `src/lib/floating_point/floating_point.ml` / `floating_point.mli`
- **Filing text:** [`./filing/187-kernel-cil-constfold-ub-float-and-logic-issue.md`](./filing/187-kernel-cil-constfold-ub-float-and-logic-issue.md), [`./filing/187-kernel-cil-constfold-ub-float-and-logic-mr.md`](./filing/187-kernel-cil-constfold-ub-float-and-logic-mr.md)
- **Reproducer:** [`./repro/187-kernel-cil-constfold-ub-float-and-logic.sh`](./repro/187-kernel-cil-constfold-ub-float-and-logic.sh) ([`ub`](./repro/187-kernel-cil-constfold-ub-float-and-logic-ub.c), [`absorb`](./repro/187-kernel-cil-constfold-ub-float-and-logic-absorb.c), [`absorb-enum`](./repro/187-kernel-cil-constfold-ub-float-and-logic-absorb-enum.c), [`i2f`](./repro/187-kernel-cil-constfold-ub-float-and-logic-i2f.c), [`logic`](./repro/187-kernel-cil-constfold-ub-float-and-logic-logic.c))
- **Patch:** [`./patches/187-kernel-cil-constfold-ub-float-and-logic.patch`](./patches/187-kernel-cil-constfold-ub-float-and-logic.patch)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#199`, `#200`, `#201`, `#210` (note: `#202` and `#211` omitted as duplicates of existing packages `80` / `!92` and `57` / `!72`; see Duplicate Search below)

## Diagnosis

All four defects live in `src/kernel/services/ast_queries/cil.ml`:

1. **Signed overflow, `INT_MIN / -1`, `INT_MIN % -1`, `-INT_MIN`, and invalid shifts wrapped (`#199`):**
   - `constFold` (`cil.ml:3690-3693`) and `constFoldBinOp` (`cil.ml:3847-3853, 3862-3880, 3891-3893`) fold signed arithmetic and left shifts straight into `kinteger64`, which calls `truncateInteger64` and silently wraps out-of-range results.
   - Under `-constfold -eva`, all six UB alarms reported by default `-eva` vanish (`f_add`, `f_div`, `f_mod`, `f_shl`, `f_neg`, `f_shl_neg` all return wrapped integers instead of `NON TERMINATING FUNCTION`).

2. **Absorbing rules discard UB operands (`#200`):**
   - `constFoldBinOp` (`cil.ml:3854-3861, 3881-3884, 3894-3908, 3942-3949`) rewrites `0 * e`, `0 & e`, `0 << e`, `0 >> e`, `e && 0`, and `e || 1` to constants without checking that the dropped operand is UB-free.
   - Under `-keep-logical-operators -constfold -eva`, all five sure UB alarms (`y / 0`, `y - 1` negative shift, `y % 0`, `(y / 0) && 0`, `(y / 0) || 1`) disappear.
   - Even without `-constfold`, `enum { E = 0 * (1 / 0) };` is accepted silently by Frama-C (rejected by both `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic`), and under `-constfold -eva` loses its division-by-zero alarm too.

3. **64-bit integer-to-`float` cast double-rounded through `double` (`#201`):**
   - `constFold` (`cil.ml:3766-3769`) handles `CastE (TFloat FFloat, Const (CInt64 (i, _, _)))` via `Z.to_float i |> Floating_point.round_to_single_precision`.
   - For `18014399583223809LL` (`2^54 + 2^30 + 1`), single rounding yields `0x1.000002p+54f` (`18014400656965632LL`, matching `gcc` and `clang`), while double rounding yields `0x1.0000000000000p54`.
   - Reproduces in default mode (without `-constfold`) in both `enum` constants and global initializers.

4. **Unnormalized `&&` / `||` folding (`#210`):**
   - `constFoldBinOp` (`cil.ml:3940-3949`) folds `LAnd` / `LOr` with one constant operand to the other operand directly (`5 && 7 -> 7`, `0 || 80 -> 80`), assuming `LAnd`/`LOr` only appear in global initializers.
   - With `-keep-logical-operators -constfold -eva`, `a = 3`, `b = 80`, `c = 0` (invalidating `a == 1 && b == 1 && c == 1`), whereas `gcc`, `clang`, and `-keep-logical-operators -eva` produce `a = 1`, `b = 1`, `c = 1`.

## Formal Witness Reference

Refuted against the verified `Cil_core` specification in `cil-verified/rocq/NegativeWitnesses.v` (`refute_buggy_constfold_overflow_wrap`, `refute_buggy_constfold_absorb_ub`, `refute_buggy_constfold_int_to_float_double_round`, `refute_buggy_constfold_logical_unnormalized`).

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` (read-only `glab api` across issues and merge requests, all states, 2026-12-08):

- **Omitted as duplicates of existing packages / open MRs:**
  - `GH #202` (`Typed_float.parse_hexadecimal` hex-float `f` suffix double rounding) is an exact duplicate of package `80` ([`./frama-c-kernel-hex-float-double-rounding.md`](./frama-c-kernel-hex-float-double-rounding.md), open MR `!92`).
  - `GH #211` (API-only `Cil.constFold` `(_Bool)256 -> 0` via `kinteger64` -> `Cil.truncateInteger64`) shares the exact root cause and fix of package `57` ([`./frama-c-kernel-bool-cast-dropped-logic.md`](./frama-c-kernel-bool-cast-dropped-logic.md), open MR `!72`, which patches `Cil.fitsInInt IBool` and `Cil.truncateInteger64 IBool`).
- **Related (distinct):** package `67` ([`./frama-c-wp-float-constant-double-rounding.md`](./frama-c-wp-float-constant-double-rounding.md), `!76`) fixes double rounding in WP's `Cfloat.qmake`, not `Cil.constFold`; package `84` ([`./frama-c-kernel-logic-constfold-div-zero.md`](./frama-c-kernel-logic-constfold-div-zero.md), `!96`) fixes division-by-zero crash in `Logic_utils.constFoldBinOpToInt`.
- **Zero duplicates** found for `#199`, `#200`, `#201`, and `#210`.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- `gcc -std=c99` and `clang -std=c99` reject `absorb-enum.c` (`exit 1`) and execute `i2f.c` and `logic.c` with `exit 0`.
- [`./repro/187-kernel-cil-constfold-ub-float-and-logic.sh`](./repro/187-kernel-cil-constfold-ub-float-and-logic.sh) exits `1` before the patch (`RESULT: bug present (ub=0, absorb=0, absorb_enum=0, i2f=0, logic=0)`) and `0` after installing [`./patches/187-kernel-cil-constfold-ub-float-and-logic.patch`](./patches/187-kernel-cil-constfold-ub-float-and-logic.patch) (`RESULT: fixed`).
- New regression tests `tests/syntax/constfold_enum_divzero.i` and `tests/misc/constfold_soundness.c` fail on unpatched `master` and pass with the patch; `./dev/test.sh -p tests/syntax tests/misc tests/cil plugins/constant_propagation/tests plugins/eva/tests/float` and `./dev/check-files.sh -p HEAD~1` pass with zero diffs on existing oracles, both standalone and stacked with patches `188`–`190`.
