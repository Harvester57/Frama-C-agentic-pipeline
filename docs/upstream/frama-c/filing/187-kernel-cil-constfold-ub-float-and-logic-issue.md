# [Kernel] Cil.constFold erases UB alarms, double-rounds 64-bit integer-to-float casts, and skips logical normalization

<!-- Everything below this line is the issue description. -->

### Summary

Four soundness defects in `Cil.constFold` and `Cil.constFoldBinOp` (`src/kernel/services/ast_queries/cil.ml`) produce wrong constant values or silently erase undefined behavior before downstream analyzers such as Eva run:

1. Under `-constfold`, signed arithmetic overflow, `INT_MIN / -1`, `INT_MIN % -1`, `-INT_MIN`, and invalid signed left shifts are wrapped through `kinteger64`, erasing all six Eva undefined-behavior alarms.
2. Absorbing rules for multiplication, shifts, bitwise AND, and logical AND/OR silently drop operands with undefined behavior, erasing five Eva alarms under `-constfold` and accepting the invalid enumerator `0 * (1 / 0)` even without `-constfold`.
3. Casting a 64-bit integer constant to `float` converts via `Z.to_float` (binary64) and then rounds a second time to binary32, producing the wrong constant even in default mode (without `-constfold`) for enumerators and global initializers.
4. Under `-keep-logical-operators -constfold`, `LAnd` and `LOr` with one constant operand fold directly to the other operand rather than normalizing it to 0 or 1.

### Steps to reproduce the issue

1. Signed overflow and invalid shifts wrapped under `-constfold` — `ub.c`:

```c
#include <limits.h>

volatile int nd;

int f_add(void) { return INT_MAX + 1; }
int f_div(void) { return INT_MIN / -1; }
int f_mod(void) { return INT_MIN % -1; }
int f_shl(void) { return 1 << 31; }
int f_neg(void) { return -INT_MIN; }
int f_shl_neg(void) { return -1 << 1; }

int main(void) {
  int r = 0;
  if (nd) r = f_add();
  if (nd) r = f_div();
  if (nd) r = f_mod();
  if (nd) r = f_shl();
  if (nd) r = f_neg();
  if (nd) r = f_shl_neg();
  return r;
}
```

```sh
frama-c -no-unicode -eva ub.c
frama-c -no-unicode -constfold -eva ub.c
```

2. Absorbing rules drop undefined-behavior operands — `absorb.c` and `absorb_enum.c`:

`absorb.c`:

```c
volatile int nd;

int f_mul(int y) { return 0 * (y / 0); }
int f_shl(int y) { return 0 << (y - 1); }
int f_and(int y) { return 0 & (y % 0); }
int f_land(int y) { return (y / 0) && 0; }
int f_lor(int y) { return (y / 0) || 1; }

int main(void) {
  int r = 0;
  if (nd) r = f_mul(nd);
  if (nd) r = f_shl(0);
  if (nd) r = f_and(nd);
  if (nd) r = f_land(nd);
  if (nd) r = f_lor(nd);
  return r;
}
```

`absorb_enum.c`:

```c
enum { E = 0 * (1 / 0) };

int main(void) {
  return E;
}
```

```sh
frama-c -no-unicode -keep-logical-operators -eva absorb.c
frama-c -no-unicode -keep-logical-operators -constfold -eva absorb.c
gcc -std=c99 -pedantic absorb_enum.c
clang -std=c99 -pedantic absorb_enum.c
frama-c -no-unicode -eva absorb_enum.c
frama-c -no-unicode -constfold -eva absorb_enum.c
```

3. 64-bit integer-to-float cast double-rounded through double — `i2f.c`:

```c
enum { Q1 = (long long)(float)18014399583223809LL == 18014400656965632LL };
float g = (float)18014399583223809LL;

int main(void) {
  int q = Q1;
  float f = g;
  /*@ check q_ok: q == 1; */
  /*@ check f_ok: f == 0x1.000002p+54f; */
  return (q == 1 && f == 0x1.000002p+54f) ? 0 : 1;
}
```

```sh
gcc -std=c99 i2f.c -o i2f_gcc && ./i2f_gcc
clang -std=c99 i2f.c -o i2f_clang && ./i2f_clang
frama-c -no-unicode -eva -float-print hex i2f.c
```

4. Logical AND/OR folded without 0/1 normalization — `logic.c`:

```c
int y = 9;

int main(void) {
  int a = ((y * 0 + 5) && 7) & 3;
  int b = (y * 0 || 80) * 1;
  int c = ((y & 0) + 2 && 4) == 1;
  /*@ check ok: a == 1 && b == 1 && c == 1; */
  return (a == 1 && b == 1 && c == 1) ? 0 : 1;
}
```

```sh
gcc -std=c99 logic.c -o logic_gcc && ./logic_gcc
clang -std=c99 logic.c -o logic_clang && ./logic_clang
frama-c -no-unicode -keep-logical-operators -eva logic.c
frama-c -no-unicode -keep-logical-operators -constfold -eva logic.c
```

### Expected behaviour

1. `ub.c`: every helper executes undefined behavior under ISO C99 (6.5p5, 6.5.5p6, 6.5.7p4). With `-constfold -eva`, constant folding must preserve undefined expressions so Eva emits the same six sure alarms (5 integer overflows, 1 invalid shift) as without `-constfold`.
2. `absorb.c` and `absorb_enum.c`: every operand with division by zero or negative shift count is undefined behavior and must not be dropped. With `-keep-logical-operators -constfold -eva`, Eva should emit the same five sure alarms on `absorb.c` as without `-constfold`. For `absorb_enum.c`, `0 * (1 / 0)` is not a valid integer constant expression (ISO C99 6.6p3-4) and is rejected by both gcc and clang; Frama-C should reject it at typing time or retain the division-by-zero alarm under `-constfold`.
3. `i2f.c`: the integer 2^54 + 2^30 + 1 (18014399583223809) lies strictly above the single-precision midpoint between 2^54 and 2^54 + 2^31, so single rounding to IEEE 754 binary32 yields 0x1.000002p+54 (18014400656965632), matching both gcc and clang (both exit 0). Frama-C should compute `q = 1`, `f = 0x1.000002p+54`, and prove both checks valid.
4. `logic.c`: by ISO C99 6.5.13p3 and 6.5.14p3, `&&` and `||` always yield 0 or 1. Both gcc and clang exit 0 with `a = 1`, `b = 1`, `c = 1`, matching Frama-C without `-constfold`. With `-keep-logical-operators -constfold -eva`, Frama-C should likewise compute `a = 1`, `b = 1`, `c = 1` and prove check `ok` valid.

### Actual behaviour

1. `ub.c`: without `-constfold`, Eva emits six sure alarms and marks every helper non-terminating; with `-constfold`, all six expressions are replaced by wrapped integers and Eva reports zero alarms (exit 0):

```text
[kernel] Parsing ub.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nd IN [--..--]
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function f_add:
  __retres IN {-2147483648}
[eva:final-states] Values at end of function f_div:
  __retres IN {-2147483648}
[eva:final-states] Values at end of function f_mod:
  __retres IN {0}
[eva:final-states] Values at end of function f_neg:
  __retres IN {-2147483648}
[eva:final-states] Values at end of function f_shl:
  __retres IN {-2147483648}
[eva:final-states] Values at end of function f_shl_neg:
  __retres IN {-2}
[eva:final-states] Values at end of function main:
  r IN {-2147483648; -2; 0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  7 functions analyzed (out of 7): 100% coverage.
  In these functions, 26 statements reached (out of 26): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

2. `absorb.c`: without `-constfold`, Eva emits five sure alarms (four divisions by zero, one invalid shift); with `-constfold`, all five alarms vanish (exit 0):

```text
[kernel] Parsing absorb.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  nd IN [--..--]
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function f_and:
  __retres IN {0}
[eva:final-states] Values at end of function f_land:
  __retres IN {0}
[eva:final-states] Values at end of function f_lor:
  __retres IN {1}
[eva:final-states] Values at end of function f_mul:
  __retres IN {0}
[eva:final-states] Values at end of function f_shl:
  __retres IN {0}
[eva:final-states] Values at end of function main:
  r IN {0; 1}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  6 functions analyzed (out of 6): 100% coverage.
  In these functions, 22 statements reached (out of 22): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

`absorb_enum.c`: gcc and clang both reject the enumerator (exit 1):

```text
absorb_enum.c:1:19: warning: division by zero [-Wdiv-by-zero]
    1 | enum { E = 0 * (1 / 0) };
      |                   ^
absorb_enum.c:1:8: error: enumerator value for 'E' is not an integer constant
    1 | enum { E = 0 * (1 / 0) };
      |        ^
```

```text
absorb_enum.c:1:12: error: expression is not an integer constant expression
    1 | enum { E = 0 * (1 / 0) };
      |            ^~~~~~~~~~~
absorb_enum.c:1:19: note: division by zero
    1 | enum { E = 0 * (1 / 0) };
      |                   ^ ~
1 error generated.
```

Frama-C accepts `absorb_enum.c` without any parsing error or warning; under `-constfold -eva`, even the division-by-zero alarm disappears and `main` returns 0 (exit 0):

```text
[kernel] Parsing absorb_enum.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  __retres IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In these functions, 2 statements reached (out of 2): 100% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  No logical properties have been reached by the analysis.
  ----------------------------------------------------------------------------
```

3. `i2f.c`: both `gcc -std=c99` and `clang -std=c99` execute and exit 0, whereas Frama-C (even without `-constfold`) rounds the constant to `0x1.0000000000000p54`, sets `q` to 0, and marks both checks invalid (exit 0):

```text
[kernel] Parsing i2f.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  g IN {0x1.0000000000000p54}
[eva:alarm] i2f.c:7: Warning: check 'q_ok' got status invalid.
[eva:alarm] i2f.c:8: Warning: check 'f_ok' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  q IN {0}
  f IN {0x1.0000000000000p54}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In these functions, 7 statements reached (out of 10): 70% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     2 invalid      2 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

4. `logic.c`: both `gcc -std=c99` and `clang -std=c99` exit 0 (`a = 1`, `b = 1`, `c = 1`), and `frama-c -no-unicode -keep-logical-operators -eva` proves check `ok` valid. Adding `-constfold` folds `a` to 3, `b` to 80, and `c` to 0, marking check `ok` invalid (exit 0):

```text
[kernel] Parsing logic.c (with preprocessing)
[eva] Analyzing a complete application starting at main
[eva:initial-state] Values of globals at initialization
  y IN {9}
[eva:alarm] logic.c:7: Warning: check 'ok' got status invalid.
[eva] ====== VALUES COMPUTED ======
[eva:final-states] Values at end of function main:
  a IN {3}
  b IN {80}
  c IN {0}
[eva:summary] ====== ANALYSIS SUMMARY ======
  ----------------------------------------------------------------------------
  1 function analyzed (out of 1): 100% coverage.
  In these functions, 7 statements reached (out of 8): 88% coverage.
  ----------------------------------------------------------------------------
  No errors or warnings raised during the analysis.
  ----------------------------------------------------------------------------
  0 alarms generated by the analysis.
  ----------------------------------------------------------------------------
  Evaluation of the logical properties reached by the analysis:
    Assertions        0 valid     0 unknown     1 invalid      1 total
    Preconditions     0 valid     0 unknown     0 invalid      0 total
  0% of the logical properties reached have been proven.
  ----------------------------------------------------------------------------
```

### Contextual information

- Frama-C installation mode: from source (`master` built inside Docker)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Kernel (`Cil.constFold`, `Cil.constFoldBinOp`; observed with Eva)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** All four defects are in `src/kernel/services/ast_queries/cil.ml` on `438c6df4c2`:

1. **UB arithmetic and shifts wrapped** (lines 2499 to 2515, 3690 to 3693, 3847 to 3853, 3862 to 3880, 3891 to 3893): `constFold` (unary `Neg`) and `constFoldBinOp` (`PlusA`, `MinusA`, `Mult`, `Div`, `Mod`, `Shiftlt`) pass the mathematical result straight to `kinteger64`, which calls `truncateInteger64` and silently wraps signed overflows, `INT_MIN / -1`, `INT_MIN % -1`, negative left-shift operands, and signed left-shift overflows.
2. **Absorbing rules discard UB operands** (lines 3854 to 3861, 3881 to 3884, 3894 to 3908, 3942 to 3949): `constFoldBinOp` simplifies `0 * e`, `0 & e`, `0 << e`, `0 >> e`, `e && 0`, and `e || 1` to a constant without checking whether the discarded operand can trigger undefined behavior (or fail to be a valid integer constant expression in an enumerator).
3. **Double rounding on 64-bit integer to `float`** (lines 3766 to 3769): the `CastE` branch for `Const (CInt64 (i, _, _)), TFloat FFloat` converts `i` to binary64 via `Z.to_float i` and then applies `Floating_point.round_to_single_precision`. For integers with more than 53 significant bits near a binary32 midpoint, the intermediate binary64 rounding shifts the value onto an exact midpoint and ties-to-even rounds in the wrong direction.
4. **Unnormalized logical operators** (lines 3940 to 3949): `LAnd` and `LOr` return `e2'` or `e1'` directly when the other operand is a constant (`5 && 7` folds to 7, `0 || 80` folds to 80). The comment assumes these operators appear only in global initializers, but `-keep-logical-operators` retains `LAnd` and `LOr` in ordinary C expressions.

**Fix.**

1. Guard signed `Neg`, `PlusA`, `MinusA`, `Mult`, `Div`, `Mod`, and `Shiftlt` folding with `fitsInInt tk res` (plus `Z.geq i1 Z.zero` for signed `Shiftlt` and an explicit `INT_MIN / -1` / `INT_MIN % -1` check when signed) and keep the expression unfolded on overflow or invalid shift.
2. Restrict absorbing rules (`0 * e`, `0 & e`, `0 << e`, `0 >> e`, `e && 0`, `e || 1`) to discarded operands that are provably pure and UB-free (for instance, integer constants), and never fold away non-constant subexpressions containing division by zero in constant-expression contexts.
3. Convert arbitrary-precision `Z.t` directly to binary32 in one round-to-nearest-even step instead of passing through `Z.to_float` (binary64).
4. In the `LAnd` and `LOr` cases of `constFoldBinOp`, return `zero` or `one` when both operands are constants, and wrap any remaining non-constant operand in `BinOp (Ne, e, zero)` (or leave the `BinOp` unfolded) instead of returning `e` unnormalized.

**Related.** Related open merge requests cover sibling constant-folding and float-parsing issues: !72 (`Cil.fitsInInt` and `Cil.truncateInteger64` for `_Bool`), !76 (WP `Cfloat.qmake` double rounding), !92 (`Typed_float.parse_hexadecimal` hex-float double rounding), and !96 (`Logic_utils.constFoldBinOpToInt` division by zero).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
