# [eva] numerors: parse hex/suffixed float literals and handle non-finite constants

- Source branch: `fix/eva-numerors-float-literal-parsing` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/55-eva-numerors-float-literal-parsing.patch`](../patches/55-eva-numerors-float-literal-parsing.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

Commit 9c34e464 ("Better parsing of rational numbers", merged in 16586d35 / `frama-c/frama-c!5539`
for `plugins/eva/tests/float/dr.i`) rewrote `Rational.of_string` (`src/lib/arithmetic/rational.ml`)
with decimal-only regular expressions (`[+-]?[0-9]*[.]?[0-9]*` and `[eE][+-]?[0-9]+`). While that
handles overflowing decimal exponents and stops GCC `d`-suffixed literals like `1.5d` from crashing,
it leaves hexadecimal floating-point literals and non-finite constants broken and turns several
earlier crashes into silent wrong zero values under `-eva -eva-domains numerors`:

- On any hexadecimal floating-point literal (`0x1.8p1`, `0x1.ep0`, `<float.h>` `FLT_MAX`, or
  `DBL_MAX`), the regex matches only the leading `0` before `x` and passes `"0"` to `Q.of_string`.
  All of them silently evaluate to `Real : [0. .. 0.]`. For `if (x < DBL_MAX)` with `x` in
  `[1e305 .. 1e306]`, Eva treats the branch as dead and drops a sure out-of-bounds alarm.
- `IEEE754.Make.constant` (`plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml`) passes
  non-finite `CReal` source text (`INFINITY`, `NAN`, `HUGE_VAL`) directly to `Scalar.of_string`.
  Because the regex accepts the empty string and Zarith's `Q.of_string ""` returns `0`, non-finite
  constants silently evaluate to `Real : [0. .. 0.]` instead of `Top` under
  `-warn-special-float none`.

## Reproducer

Lost sure alarm (`alarm.c`, reproduces on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <float.h>
#include "__fc_builtin.h"

int t[2];

int main(void) {
  double x = Frama_C_double_interval(1e305, 1e306);
  double m = DBL_MAX;
  int i = 0;
  if (x < m)
    i = 2;
  t[i] = 1;
  return i;
}
```

```sh
frama-c -eva alarm.c
frama-c -eva -eva-domains numerors alarm.c
```

Silent zero intervals on hex literals and non-finite constants (`literals.c`):

```c
#include <float.h>
#include <math.h>
#include "__fc_builtin.h"

int main(void) {
  double x = Frama_C_double_interval(1.0, 2.0);
  double h = x * 0x1.8p1;
  double d = x * 3.0;
  double he = 0x1.ep0;
  float fm = FLT_MAX;
  float inf = INFINITY;
  float nanv = NAN;
  Frama_C_domain_show_each_hex(h);
  Frama_C_domain_show_each_dec(d);
  Frama_C_domain_show_each_he(he);
  Frama_C_domain_show_each_fm(fm);
  Frama_C_domain_show_each_inf(inf);
  Frama_C_domain_show_each_nan(nanv);
  return 0;
}
```

```sh
frama-c -machdep gcc_x86_64 -warn-special-float none \
  -eva -eva-domains numerors -eva-msg-key=d-numerors literals.c
```

- **Before (on `master` `28dbd8c23b`, after `9c34e464`):** on `alarm.c`, plain `-eva` reports the
  sure out-of-bounds alarm `assert i < 2;` while `-eva -eva-domains numerors` reports 0 alarms and
  marks `main` non-terminating. On `literals.c`, `h`, `he`, `fm`, `inf`, and `nanv` all report
  `numerors: Real : [0. .. 0.]` while `d` reports `[3. .. 6.]`. (On `34.0~beta`, `0x1.8p1` gives
  `[0.048 .. 0.096]` and `0x1.ep0`, `FLT_MAX`, `INFINITY`, and `NAN` crash with exit 125.)
- **Expected / after:** `alarm.c` preserves the sure out-of-bounds alarm; on `literals.c`, `h` and
  `d` both report `[3. .. 6.]`, `he` reports `[1.875 .. 1.875]`, `fm` reports
  `[3.40282346639e+38 .. 3.40282346639e+38]`, and `inf` and `nanv` report `Top`.

## Change

- `src/lib/arithmetic/rational.ml`: strip C float suffixes (`f`, `d`, `l`, `f32`, `f64`,
  case-insensitively, without stripping hex digits from integer literals), reject empty or digitless
  strings, delegate parsing to Zarith `Q.of_string` (supporting decimal, scientific, hexadecimal
  float `0x...p...`, and rational notations natively), and handle `Z.Overflow` for overflowing
  decimal and hexadecimal exponents (preserving `9c34e464`'s fix for `plugins/eva/tests/float/dr.i`).
- `plugins/eva/src/values/non_integer_arithmetic/IEEE754.ml` (`Make.constant`): for non-finite
  `CReal` values, invoke `format_of_fkind` (preserving the long-double warning expected by
  `plugins/eva/tests/float/parse.i`) and return `Top`.
- New test `plugins/eva/tests/numerors/float_literals.c` with two oracles covering hexadecimal
  literals (`0x1.8p1` vs `3.0`, `0x1.ep0`, `FLT_MAX`, `DBL_MAX`), `1.5d`, overflowing underflow
  exponents (`1e-99999999999999999999999f`, `0x1p-99999999999999999999999`), the sure
  out-of-bounds alarm on `x < DBL_MAX`, and `INFINITY`/`NAN`/`HUGE_VAL` (both default alarms and
  `Top` under `-warn-special-float none`).

No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), upstream `master` at
`28dbd8c23b`:

- **New test on unpatched `master`:** `plugins/eva/tests/numerors/float_literals.c` fails on both
  configurations (`[0. .. 0.]` intervals, dropped alarm, and `[0. .. 0.]` instead of `Top`). With
  the patch, both configurations pass.
- **ptests:** `./dev/test.sh -p plugins/eva/tests/numerors -- -j 8` and
  `./dev/test.sh -p -c numerors plugins/eva/tests/float -- -j 8` (including `dr.i` and `parse.i`)
  both pass with zero diffs on any existing oracle.
- **Standalone reproducer (7 cases):** flips from `5 of 7 cases fail` on stock `master` `28dbd8c23b`
  (`7 of 7 cases fail` on `34.0~beta`) to `7 of 7 cases pass` on patched `28dbd8c23b`.
- **Not run:** `./dev/check-files.sh` (`ocp-indent` is not installed in the `28dbd8c23b` build
  container), 32-bit targets, and `make default-tests` outside `plugins/eva/tests/{numerors,float}`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
