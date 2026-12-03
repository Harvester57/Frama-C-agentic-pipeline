# [Kernel] Int_interval.c_rem returns Bottom when the divisor upper bound is zero

<!-- Everything below this line is the issue description. -->

### Summary

`Int_interval.c_rem` checks only whether the divisor's upper bound is zero instead of checking that
both bounds are zero. Whenever a bounded interval divisor has a negative lower bound and an upper
bound of zero (such as `[-10..0]` or `[-1000000..0]`), `Int_interval.c_rem` and `Ival.c_rem`
unsoundly return bottom, discarding all valid negative divisors.

This causes an end-to-end soundness bug in E-ACSL on clean, division-by-zero-free quantifiers. For
a quantifier over `-1000000 <= y < 0`, E-ACSL extends the loop bound interval to `[-1000000..0]`,
receives bottom from `Ival.c_rem`, maps bottom to 32-bit signed `int`, elides 64-bit/GMP promotion,
and emits wrapping 32-bit C arithmetic that silently passes a mathematically false assertion.

### Steps to reproduce the issue

`repro.c`:

```c
int main(void) {
  int x = 1000000000;
  /*@ assert \exists integer y; -1000000 <= y < 0 && (x % y) * 3000000 < 0; */
  return 0;
}
```

Run with default `e-acsl-gcc` and compare against `-e-acsl-gmp-only`:

```sh
e-acsl-gcc -q -c -o gen.c -O bin repro.c
./bin.e-acsl; echo "default exit: $?"

e-acsl-gcc -q -c -F -e-acsl-gmp-only -o gen_gmp.c -O bin_gmp repro.c
./bin_gmp.e-acsl; echo "gmp-only exit: $?"
```

### Expected behaviour

Because `x` is 1000000000 (positive), the remainder `x % y` is non-negative for every nonzero
integer `y`, so `(x % y) * 3000000` is never negative. Both the default instrumented binary and the
GMP-only binary should abort with an assertion failure (exit 134):

```text
repro.c: In function 'main'
repro.c:3: Error: Assertion failed:
	The failing predicate is:
	∃ ℤ y; -1000000 ≤ y < 0 ∧ (x % y) * 3000000 < 0.
	With values at failure point:
	- ∃ ℤ y; -1000000 ≤ y < 0 ∧ (x % y) * 3000000 < 0: 0
Aborted
```

### Actual behaviour

The default `e-acsl-gcc` binary exits 0 and silently accepts the false assertion, while
`-e-acsl-gmp-only` aborts as expected:

```text
default exit: 0
repro.c: In function 'main'
repro.c:3: Error: Assertion failed:
	The failing predicate is:
	∃ ℤ y; -1000000 ≤ y < 0 ∧ (x % y) * 3000000 < 0.
	With values at failure point:
	- ∃ ℤ y; -1000000 ≤ y < 0 ∧ (x % y) * 3000000 < 0: 0
Aborted
gmp-only exit: 134
```

In `gen.c`, E-ACSL generates wrapping 32-bit multiplication instead of promoting to 64-bit `long`:

```c
if (! ((int)((unsigned int)(x % __gen_e_acsl_y) * 3000000U) < 0))
```

At `y = -999999`, `1000000000 % (-999999)` is 1000, and `1000U * 3000000U` wraps to -1294967296
when cast to signed 32-bit `int`, making the existential predicate evaluate to true.

The same output is produced on 34.0~beta (Selenium) and on master (`382121def1`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Int_interval.c_rem`, `Ival.c_rem`), observed end-to-end via E-ACSL
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/int_interval.ml` (lines 637-660), `c_rem` tests
only whether the upper bound `max2` is zero:

```ocaml
  | Some min2, Some max2 ->
    if Z.is_zero max2
    then `Bottom (* completely undefined. *)
```

Whenever `t2` is a bounded interval with a negative lower bound and an upper bound of zero (and
more than `small_cardinal` elements so `Int_val` represents it as `Itv` rather than `Set`),
`Int_interval.c_rem` returns bottom even though every negative element in `[min2..-1]` is a valid
divisor. The rest of `c_rem` already handles negative bounds via `pos_rem = max(|min2|, |max2|)`.

In E-ACSL, `plugins/e-acsl/src/analyses/interval.ml` (line 340) calls `Ival.c_rem` directly for
`%`. Because E-ACSL extends the upper bound of the loop variable in `-1000000 <= y < 0` by 1 to
`[-1000000..0]`, `Ival.c_rem` returns bottom, `Ival.mul` propagates bottom, and
`Interval_utils.ikind_of_ival` maps bottom to 32-bit `IInt`. Sibling operations
`Int_interval.div_generic`, `Int_set.c_rem`, and `Int_val.c_rem` do not share this bug.

**Fix.** Replace `if Z.is_zero max2` with `if Z.is_zero min2 && Z.is_zero max2` in
`Int_interval.c_rem` so bottom is returned only when the divisor interval is `{0}`. With this
change, E-ACSL infers `[0..999999]` for `x % y`, promotes the multiplication to 64-bit `long`, and
correctly aborts on the false assertion. Over small-domain exhaustive checks, unsound results drop
from 749/11449 to 0/11449 for `Int_interval.c_rem` and from 42/484 to 0/484 for `Ival.c_rem`. A
merge request with this fix and regression test `tests/misc/ival_c_rem.i` is ready.

**Workaround.** Pass `-F -e-acsl-gmp-only` to `e-acsl-gcc` to bypass interval-based C-type
selection and evaluate ACSL arithmetic with GMP.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
