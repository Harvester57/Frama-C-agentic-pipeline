# E-ACSL: runtime non-finite `float`/`double` values passed to `__gmpq_set_d` raise `SIGFPE`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Package 104 of this folder, drafted on 2026-12-04. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/104-eacsl-non-finite-float-gmp-set-d-issue.md),
[MR text](./filing/104-eacsl-non-finite-float-gmp-set-d-mr.md),
[reproducer](./repro/104-eacsl-non-finite-float-gmp-set-d.sh) with its
[C file](./repro/104-eacsl-non-finite-float-gmp-set-d.c), and
[patch](./patches/104-eacsl-non-finite-float-gmp-set-d.patch) (validated on `master` `382121def1`).

## Summary

When a C `float` or `double` variable holds a non-finite IEEE-754 value (`+inf`, `-inf`, or `NaN`)
at run time and is promoted to a GMP rational (`__e_acsl_mpq_t`) inside an ACSL annotation (for
example in a comparison against a decimal real literal such as `d > 0.1`, a `(real)d` cast, real
arithmetic `d + 0.1 > 0`, or an RTE `float_to_int` bound check), E-ACSL emits a direct call to
`__gmpq_set_d`. Because GMP's `mpq_set_d` cannot represent infinity or `NaN` and explicitly raises
`SIGFPE`, the instrumented executable crashes with `Floating point exception` (exit `136`) and no
E-ACSL diagnostic.

## Distinction from Package 53

Package 104 is distinct from and complementary to
[package 53](./frama-c-eacsl-non-finite-real-constant.md):

- **Package 53** guards *compile-time* non-finite suffixed floating-point literals in ACSL
  annotations (`1e40f`, `1e400d`, `0x1p2000d`), where `Logic_utils.parse_float` produces an `LReal`
  with `r_lower = r_upper = r_nearest = infinity`, causing E-ACSL to emit `CReal(infinity, FDouble, None)`.
- **Package 104** guards *runtime* non-finite `float` and `double` values stored in C variables or
  returned by expressions (such as `__builtin_inf()`, `-__builtin_inf()`, `__builtin_nan("")`, or
  overflowing arithmetic), which have ordinary C floating-point types at translation time and bypass
  all compile-time literal checks.

Note on scientific-notation literals: on unpatched `master` `382121def1`, unsuffixed scientific
literals like `1.0e300` trigger `Gmp.Q.Not_a_decimal` at translation time (package 43). Using `0.1`
triggers the `__gmpq_set_d` runtime `SIGFPE` identically on both `34.0~beta` and `master`
`382121def1`.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-04) | **crashes with `SIGFPE`** (`exit 136` on all 6 non-finite cases; `RESULT: bug present (6 of 8 cases fail)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-12-04) | **crashes with `SIGFPE`** (`exit 136` on all 6 non-finite cases; `RESULT: bug present (6 of 8 cases fail)`) |
| `master` `382121def1` + [`./patches/104-eacsl-non-finite-float-gmp-set-d.patch`](./patches/104-eacsl-non-finite-float-gmp-set-d.patch) | **fixed** (`RESULT: fixed`, all 6 non-finite cases abort cleanly via `SIGABRT` exit `134` with diagnostic, 2 safe/finite cases exit `0`) |

Debian 13 (trixie), OCaml 5.5, gcc 14.2.0, glibc 2.41.

## Root cause

1. In `plugins/e-acsl/src/code_generator/gmp.ml` (`get_set_suffix_and_arg` at lines 56-60 and
   `generic_assign` at lines 71-77), any `C_float` expression (`FFloat | FFloat32 | FFloat64 | FDouble`)
   assigned to a GMP rational `Gmp_types.Q.t ()` emits `__gmpq_set_d(ev, e)` directly without
   checking whether `e` is finite.
2. In ACSL, converting a non-finite floating-point value to mathematical `real` is undefined, and
   GMP's `mpq_set_d` terminates with `SIGFPE` (`136`) on `±inf` and `NaN` with no E-ACSL error
   message.
3. Because `Rte_analysis` runs before `Typing` (`plugins/e-acsl/src/analyses/analyses.ml:73-78`),
   `Rte_analysis` does not know which `float`/`double` expressions will be promoted to `Rational`
   versus kept as C IEEE-754 floats (where `d > 1.0d` is well-defined and must not abort), and
   `Rte_analysis` is also skipped under `-e-acsl-rte 0`. Guarding `__gmpq_set_d` at the RTL
   conversion site (`__e_acsl_mpq_set_d`) protects every promotion path (including `Loops`,
   `Translate_ats`, `Translate_utils`, `Interlang_trans`, `-e-acsl-rte 0`, and `-e-acsl-O-gmp-only`)
   while leaving pure C float comparisons untouched.

## Fix and validation

Patch [`./patches/104-eacsl-non-finite-float-gmp-set-d.patch`](./patches/104-eacsl-non-finite-float-gmp-set-d.patch):
one commit (`5377f4c687`) on `master` `382121def1`, 14 files (`+646 / -38` lines):

- `plugins/e-acsl/share/e-acsl/numerical_model/e_acsl_floating_point.h`: includes
  `e_acsl_gmp_api.h`, defines `export_alias(mpq_set_d)`, and declares `eacsl_mpq_set_d`.
- `plugins/e-acsl/share/e-acsl/numerical_model/e_acsl_floating_point.c`: defines
  `eacsl_mpq_set_d(q, d)`, checking `!isfinite(d)` and calling `private_abort` (`SIGABRT`, exit
  `134`) with `"Non-finite floating-point value (%s) cannot be converted to rational\n"` (`+inf`,
  `-inf`, or `NaN`) before delegating to `__gmpq_set_d(q, d)`.
- `plugins/e-acsl/src/code_generator/gmp.ml`: adds `is_finite_float_const` and routes non-constant
  `Q` `_d` assignments in `generic_assign` through `__e_acsl_mpq_set_d` (keeping finite `CReal`
  constants on direct `__gmpq_set_d`).
- New test `plugins/e-acsl/tests/arith/non_finite_float.c` (+ 3 oracles across `oracle/` and
  `oracle_dev/`), plus 7 updated `gen_*.c` oracles where runtime float variables are converted to
  `__e_acsl_mpq_t` (`gen_rte.0.c`, `gen_let.1.c`, `gen_neg_rte_int.0.c`, `gen_rationals.0.c`,
  `gen_bts1307.0.c`, `gen_functions.0.c`, `gen_functions.1.c`). Zero `.res.oracle` files changed.

Validated on 2026-12-04 in `framac-eva-audit-trial:382121d` (`master` `382121def1`):

- **Patch hygiene:** `git apply --check` and `git am --keep-non-patch` apply cleanly on pristine
  `382121def1` with zero mode changes (`100644` on all new files).
- **New test against unpatched `master`:** `non_finite_float.c` FAILS in both default (oracle diff:
  `__gmpq_set_d` vs `__e_acsl_mpq_set_d`) and `dev` (`SIGFPE` instead of `SIGABRT`, exit `1`).
- **New test against patched sources:** `non_finite_float.c` PASSES in both default and `dev`
  configurations.
- **Entire E-ACSL suite, default configuration:** `./dev/test.sh -p plugins/e-acsl -- -j 8` PASSES
  (exit `0`, zero unintended diffs).
- **E-ACSL `arith` suite, `dev` configuration:** `./dev/test.sh -c dev -p plugins/e-acsl/tests/arith -- -j 4`
  PASSES (exit `0`).
- **Installed patched tree + reproducer:** `RESULT: fixed` (exit `0`; before patch:
  `RESULT: bug present (6 of 8 cases fail)`, exit `1`).

Not run: `./dev/check-files.sh -p HEAD~1` could not complete in `framac-eva-audit-trial:382121d`
because `ocp-indent.dynlink`, `clang-format`, and `headache` are not installed in that container;
32-bit targets and `make default-tests` outside `plugins/e-acsl` were not run.

## Duplicates

Checked [`./README.md`](./README.md) and [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md):
zero duplicates. Distinct from [package 53](./frama-c-eacsl-non-finite-real-constant.md), which
addresses compile-time non-finite suffixed real literals rather than runtime `float`/`double`
variables.
