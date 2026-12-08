# Eva `numerors` domain: decimal-only literal parser turns hex floats (`DBL_MAX`, `FLT_MAX`, `0x1.8p1`) and non-finite constants into `0` and drops a sure alarm

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Opened as self-contained MR [!83](https://git.frama-c.com/pub/frama-c/-/merge_requests/83)
(`Related to #2832.`, no duplicate issue).** Issue 55 of this folder, drafted on 2026-11-22 (hunt
candidate `H14`), rebased and re-validated on `master` `28dbd8c23b` on 2026-12-04 after upstream
commit `9c34e464` (`!5539`), and opened as `!83` referencing `9c34e464`.

**Package:**
[issue text](./filing/55-eva-numerors-float-literal-parsing-issue.md),
[MR text](./filing/55-eva-numerors-float-literal-parsing-mr.md),
[reproducer](./repro/55-eva-numerors-float-literal-parsing.sh) with its
[C file](./repro/55-eva-numerors-float-literal-parsing.c), and
[patch](./patches/55-eva-numerors-float-literal-parsing.patch) (rebased and validated on `master` `28dbd8c23b`).

## Summary

Under `-eva -eva-domains numerors`, `IEEE754.Make.constant` parses C floating-point constant source
text via `Rational.of_string` (`src/lib/arithmetic/rational.ml`). Upstream commit `9c34e464`
(`Better parsing of rational numbers`, merged `2026-11-27` in `16586d35` / `frama-c/frama-c!5539`
for `plugins/eva/tests/float/dr.i`) replaced the manual splitter with decimal-only regular
expressions (`[+-]?[0-9]*[.]?[0-9]*` and `[eE][+-]?[0-9]+`). That incidentally stopped `1.5d` from
crashing, but did not fix `H14` and turned several crashes into silent unsound zero intervals:

1. **Unsoundness (lost sure alarm):** `<float.h>` `DBL_MAX` (`0x1.fffffffffffffp+1023`) matches
   only `"0"` before `'x'` and parses as `0.0` (on `34.0~beta`, `8.096e+304`), causing
   `if (x < DBL_MAX)` to be treated as dead for `x` in `[1e305 .. 1e306]` and dropping the sure
   out-of-bounds alarm on `t[2] = 1`.
2. **Silent zero real bounds on all hex float literals:** `0x1.8p1`, `0x1.ep0`, and `<float.h>`
   `FLT_MAX` all evaluate to `Real : [0. .. 0.]` on `master` `28dbd8c23b` (on `34.0~beta`,
   `0x1.8p1` gave `0.048` and `0x1.ep0`/`FLT_MAX` crashed with `Failure("int_of_string")`).
3. **Silent zero real bounds on non-finite constants:** `IEEE754.Make.constant` passes `"INFINITY"`,
   `"NAN"`, and `"HUGE_VAL"` to `Rational.of_string`, where the regex matches `""` and Zarith's
   `Q.of_string ""` returns `0`; under `-warn-special-float none`, `numerors` silently reports
   `Real : [0. .. 0.]` instead of `Top` (on `34.0~beta`, these crashed with exit 125).

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, stock opam (`framac-analysis:34.0-beta-stock`, 2026-12-04) | **unsound / crashes** (`RESULT: bug present (7 of 7 cases fail)`) |
| `35.0~~dev (Bromine)`, `master` `189053d4a2` (`framac-master-audit:189053d`, 2026-11-22) | **unsound / crashes** (`RESULT: bug present (6 of 6 cases fail)`) |
| `35.0~~dev (Bromine)`, `master` `28dbd8c23b` (`framac-master-audit:28dbd8c`, 2026-12-04) | **silently unsound** (`RESULT: bug present (5 of 7 cases fail)`: `DBL_MAX`, `0x1.8p1`, `0x1.ep0`, `FLT_MAX`, and `INFINITY` under `-warn-special-float none` all evaluate to `[0. .. 0.]`) |
| `master` `28dbd8c23b` + [`./patches/55-eva-numerors-float-literal-parsing.patch`](./patches/55-eva-numerors-float-literal-parsing.patch) | **fixed** (`RESULT: fixed`, 7/7 cases pass: sure alarm restored, exact intervals, `Top` for non-finite constants) |

Debian 13 (trixie), OCaml 5.5, gcc 14.2.0.

## Root cause

1. `Rational.of_string` (`src/lib/arithmetic/rational.ml:35-77` on `28dbd8c23b`):
   - `Str.regexp {|\([+-]?\)\([0-9]*[.]?[0-9]*\)|}` matches `"0"` on any `0x...` literal and `""`
     on any non-numeric token; Zarith's `Q.of_string ""` returns `Q.zero`.
2. `IEEE754.Make.constant` (`plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml:574-591`):
   - Matches `CReal (_, fkind, Some str)` without checking `Float.is_finite f`, sending `"INFINITY"`,
     `"NAN"`, or `"HUGE_VAL"` to `Scalar.of_string`.

## Subtlety notes

- **Preserving `dr.i` (`9c34e464`):** `plugins/eva/tests/float/dr.i` contains
  `1e-99999999999999999999999f`, on which `Q.of_string` raises `Z.Overflow`. Catching `Z.Overflow`
  and handling overflowing decimal and hexadecimal exponents in `of_overflowing_float` preserves
  `dr.i` (and `parse.i`'s `0.0E9999999999999999999`) while adding exact hex float support.
- **Preserving `parse.i` (`long-double-unsupported` warning):** `plugins/eva/tests/float/parse.i`
  declares `long double l = 0x1p32767L;` (non-finite as OCaml 64-bit `float`). Calling
  `ignore (format_of_fkind fkind)` before returning `Top` preserves the expected
  `[kernel:typing:long-double-unsupported]` warning in `oracle_numerors/parse.0.res.oracle`.
- **Suffix stripping safety:** `remove_float_suffix` strips `f`/`d`/`l`/`f32`/`f64` only when the
  preceding character is `[0-9.]` and, for `0x`/`+0x`/`-0x` strings, only when `'p'` is present,
  leaving hexadecimal integer literals (`0x1f`, `0x1d`) untouched.
- **Relationship to `#2831`:** same literal-parsing family as WP issue `#2831`, in a separate module.

## Fix and validation

Patch [`./patches/55-eva-numerors-float-literal-parsing.patch`](./patches/55-eva-numerors-float-literal-parsing.patch):
one commit (`26650798fa`) on `master` `28dbd8c23b`, 5 files (274 insertions, 31 deletions:
`src/lib/arithmetic/rational.ml`, `plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml`, and
`plugins/eva/tests/numerors/float_literals.c` with 2 oracles).

Validated on 2026-12-04 in `framac-master-audit:28dbd8c` (`master`
`28dbd8c23b43276cc977eadeb1361149971c8918`):

- **Patch hygiene:** `git am --keep-non-patch` applies cleanly on pristine `28dbd8c23b` with zero
  file-mode changes (all 3 new files `100644`).
- **New test against unpatched `master`:** `float_literals.c` FAILS on both configurations (missing
  out-of-bounds alarm, `[0. .. 0.]` for all hex literals and non-finite constants).
- **New test against patched sources:** `float_literals.c` PASSES.
- **Numerors and float suites:** `./dev/test.sh -p plugins/eva/tests/numerors -- -j 8` and
  `./dev/test.sh -p -c numerors plugins/eva/tests/float -- -j 8` both PASS (exit 0, zero diffs on
  any existing oracle, including `dr.i` and `parse.i`).
- **Installed reproducer:** flips from `RESULT: bug present (5 of 7 cases fail)` on stock
  `28dbd8c23b` (and `7 of 7 cases fail` on stock `34.0~beta`) to `RESULT: fixed` (7/7 pass, exit 0)
  on patched `28dbd8c23b`.

Not run: `./dev/check-files.sh` (`ocp-indent` is not installed in `framac-master-audit:28dbd8c`),
32-bit targets, and `make default-tests` outside `plugins/eva/tests/{numerors,float}`.

## Duplicates

Searched live on 2026-11-22 via read-only GitLab API (`pub/frama-c`, issues and merge requests, all
states) for `numerors`, `Rational.of_string`, `split_significant_exponent`, `DBL_MAX`, `FLT_MAX`,
and `IEEE754`. Zero duplicates in `pub/frama-c` issues/MRs or packages `01`-`50`.

## For the pipeline

Do **not** add to the local `opam/` patch queue: `numerors` is an experimental opt-in Eva domain
not used by the Frama-C verification pipeline.
