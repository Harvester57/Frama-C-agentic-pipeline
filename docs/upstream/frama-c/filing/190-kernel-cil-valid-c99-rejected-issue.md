# [Kernel] Cabs2cil rejects valid ISO C99: multi-designator union initializers, sizeof of VLA with call, and logical negation on LHS of &&/|| in constant expressions

<!-- Everything below this line is the issue description. -->

### Summary

Three valid ISO C99 constructs accepted by `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic` are rejected with user errors during CABS-to-CIL elaboration (`src/kernel/internals/typing/cabs2cil.ml`):

1. A union initializer containing two field designators (where ISO C99 6.7.9p17-19 specifies that the last designator overrides earlier ones) aborts with `Can initialize only one field for union`.
2. `sizeof` applied to a variably modified type whose size expression contains a function call (such as `sizeof(int[f()])`, which ISO C99 6.5.3.4p2 requires to evaluate `f()`) aborts with `Call to f in constant.`.
3. Logical negation (`!`) as the left operand of `&&` or `||` in an integer constant expression (ISO C99 6.6p6, such as `enum { E = !1 || 0 };`, static initializers, array bounds, or `case` labels) aborts with `Constant expression tmp has effects`.

### Steps to reproduce the issue

1. Union initializer with two designators — `union_init.c`:

```c
union U { int i; char c; };
union U g = { .i = 0x01020304, .c = 9 };

int main(void) {
  union U u = { .c = 1, .i = 0x01020304 };
  return (u.i == 0x01020304 && g.c == 9) ? 0 : 1;
}
```

```sh
gcc -std=c99 -pedantic union_init.c -o union_gcc && ./union_gcc
clang -std=c99 -pedantic union_init.c -o union_clang && ./union_clang
frama-c -no-unicode union_init.c
```

2. `sizeof` of a VLA type containing a function call — `vla_sizeof.c`:

```c
int calls;

int f(void) { calls++; return 3; }

int main(void) {
  unsigned long s = sizeof(int[f()]);
  return (s == 3 * sizeof(int) && calls == 1) ? 0 : 1;
}
```

```sh
gcc -std=c99 -pedantic vla_sizeof.c -o vla_gcc && ./vla_gcc
clang -std=c99 -pedantic vla_sizeof.c -o vla_clang && ./vla_clang
frama-c -no-unicode vla_sizeof.c
```

3. Logical negation on the left of `&&` or `||` in an integer constant expression — `lnot_const.c`:

```c
enum { E = !1 || 0 };
int g = !0 && 1;
int a[!0 || 0];

int main(void) {
  int c = 0;
  switch (g) {
  case !0 && 1: c = 1; break;
  default: break;
  }
  return (E == 0 && g == 1 && sizeof(a) == sizeof(int) && c == 1) ? 0 : 1;
}
```

```sh
gcc -std=c99 -pedantic-errors lnot_const.c -o lnot_gcc && ./lnot_gcc
clang -std=c99 -pedantic-errors lnot_const.c -o lnot_clang && ./lnot_clang
frama-c -no-unicode lnot_const.c
```

### Expected behaviour

All three files are strictly conforming ISO C99:

1. `union_init.c`: both `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic` compile and execute cleanly with exit code 0 (`u.i == 0x01020304` and `g.c == 9`, the last designator winning). Frama-C should accept the file (optionally emitting `initializer-overrides`) and initialize only the last designated member.
2. `vla_sizeof.c`: both `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic` compile and execute cleanly with exit code 0 (`s == 12`, `calls == 1`). Frama-C should accept the file and evaluate the VLA size expression `f()` once.
3. `lnot_const.c`: both `gcc -std=c99 -pedantic-errors` and `clang -std=c99 -pedantic-errors` compile with zero warnings and exit 0 (`E == 0`, `g == 1`, `sizeof(a) == sizeof(int)`, `c == 1`). Frama-C should fold the constant expressions and accept the file (as it already does when `!` appears on the right operand, e.g. `0 || !1`).

### Actual behaviour

All three files compile and run with exit code 0 under both `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic` (and `-pedantic-errors` for `lnot_const.c`). Frama-C rejects all three with exit code 1:

1. `union_init.c` (exit code 1):

```text
[kernel] Parsing union_init.c (with preprocessing)
[kernel] union_init.c:2: User Error: 
  Can initialize only one field for union
  1     union U { int i; char c; };
  2     union U g = { .i = 0x01020304, .c = 9 };
                ^
  3     
  4     int main(void) {
[kernel] Frama-C aborted: invalid user input.
```

2. `vla_sizeof.c` (exit code 1):

```text
[kernel] Parsing vla_sizeof.c (with preprocessing)
[kernel] vla_sizeof.c:6: User Error: 
  Call to f in constant.
  4     
  5     int main(void) {
  6       unsigned long s = sizeof(int[f()]);
                                       ^^^
  7       return (s == 3 * sizeof(int) && calls == 1) ? 0 : 1;
  8     }
[kernel] Frama-C aborted: invalid user input.
```

3. `lnot_const.c` (exit code 1):

```text
[kernel] Parsing lnot_const.c (with preprocessing)
[kernel] lnot_const.c:1: User Error: Constant expression tmp has effects
[kernel] lnot_const.c:1: User Error: 
  Constant initializer tmp not an integer
        enum { E = !1 || 0 };
        ^^^^^^^^^^^^^^^^^^^^^
  in code pre-processed from the original source
  1     enum { E = !1 || 0 };
        ^^^^^^^^^^^^^^^^^^^^^
  2     int g = !0 && 1;
  3     int a[!0 || 0];
[kernel] Frama-C aborted: invalid user input.
```

### Contextual information

- Frama-C installation mode: from source (`master` built inside Docker)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: Kernel (`Cabs2cil` front-end elaboration)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7)

### Additional information (optional)

**Cause.** All three rejections originate in `src/kernel/internals/typing/cabs2cil.ml` on `438c6df4c2`:

1. **Multi-designator union initializer** (lines 3084 to 3115): `collectInitializer` scans the `CompoundPre` array for a union and aborts at line 3105 (`Can initialize only one field for union`) whenever more than one slot is non-`NoInitPre`, because `doInit` / `setOneInit` records each union member designator in its own array slot without clearing the previously initialized union member (or tracking the last active designator).
2. **`sizeof` of a VLA type containing a call** (lines 4781 to 4795, 5774 to 5778, 7065 to 7072, 7820 to 7827): `Cabs.TYPE_SIZEOF` calls `doOnlyType`, which elaborates `Cabs.ARRAY` lengths via `doPureExp` (line 4788). `doPureExp` unconditionally passes `CConst` to `doExp` (line 7821), which rejects any function call at line 7070 (`Call to %a in constant.`), even inside a block-scope `sizeof` where a VLA length expression is evaluated at run time.
3. **Logical negation on LHS of `&&` / `||` in constant expressions** (lines 5383 to 5394, 7676 to 7731): in `doCondExp`, the `Cabs.UNARY (Cabs.NOT, e1)` branch (lines 7701 to 7709) constructs `UnOp (LNot, e, intType)` without calling `Cil.constFold true` when `asconst <> CNoConst` (unlike the default branch at lines 7727 to 7730). Because `simplify_binop` (lines 7676 to 7687) short-circuits only when `ce1` is already `CEExp (se1, { enode = Const ci1 })`, `!1 || 0` stays `CEOr`, is lowered using a temporary variable `tmp`, and then fails `getIntConstExp` (line 5387).

**Fix.**

1. When setting a field designator on a union in `doInit` / `setOneInit`, clear any previously initialized union field (emitting `Kernel.wkey_initializer_overrides` when appropriate) so only the last designated member remains active.
2. In `Cabs.TYPE_SIZEOF`, when elaborating a variably modified array type in a runtime expression context, allow non-constant array length expressions with side effects (`CNoConst`), bind the computed size into the enclosing statement chunk, and evaluate it once.
3. In `doCondExp`, fold the constructed `UnOp (LNot, e, intType)` with `Cil.constFold true` whenever `asconst <> CNoConst`, matching the default branch at lines 7727 to 7730.

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
