# [E-ACSL] Runtime non-finite `float`/`double` values passed to `__gmpq_set_d` crash with `SIGFPE`

<!-- Everything below this line is the issue description. -->

### Summary

When a C `float` or `double` variable holds a non-finite value (`+inf`, `-inf`, or `NaN`) at run
time and is promoted to a GMP rational in an ACSL annotation (for example in a comparison with a
decimal real literal, a `(real)` cast, or real arithmetic), E-ACSL emits a direct call to
`__gmpq_set_d`. Because GMP's `mpq_set_d` cannot represent infinity or `NaN` and raises `SIGFPE`, the
instrumented program crashes with a raw floating-point exception (exit 136) and no E-ACSL
diagnostic.

### Steps to reproduce the issue

`repro.c`:

```c
int main(void) {
  double d = __builtin_inf();
  /*@ assert d > 0.1; */
  return 0;
}
```

```sh
e-acsl-gcc -c -o repro.gen.c -O repro repro.c
./repro.e-acsl
```

The same crash occurs with `-__builtin_inf()`, `__builtin_nan("")`, and the corresponding `float`
values (`__builtin_inff()`, `-__builtin_inff()`, `__builtin_nanf("")`), as well as `(real)d > 0.1`
and `d + 0.1 > 0`.

### Expected behaviour

Converting a non-finite floating-point value to a mathematical real / GMP rational is undefined and
cannot be represented by `mpq_t`. Instead of crashing inside GMP with a raw `SIGFPE` (exit 136),
E-ACSL should check finiteness before calling `__gmpq_set_d` and abort cleanly with an E-ACSL
diagnostic (`SIGABRT`, exit 134), while short-circuited expressions (such as `\true || d > 0.1`)
and pure C floating-point comparisons (such as `d > 1.0d`) continue to execute normally.

### Actual behaviour

`e-acsl-gcc -c` emits `__gmpq_set_d(__gen_e_acsl_d,d);` at line 296 of `repro.gen.c`:

```c
    __gmpq_init(__gen_e_acsl_d);
    __gmpq_set_d(__gen_e_acsl_d,d);
    __gmpq_init(__gen_e_acsl_);
    __gmpq_set_str(__gen_e_acsl_,"01/10",10);
```

Running `./repro.e-acsl` aborts immediately with `SIGFPE`:

```text
Floating point exception
```

Exit status: 136. Identical behaviour on `34.0~beta`.

### Contextual information

- Frama-C installation mode: from source (master) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), master at `382121def1`; also 34.0~beta (Selenium), same output
- Plug-in used: E-ACSL (`e-acsl-gcc` and `frama-c -e-acsl`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `plugins/e-acsl/src/code_generator/gmp.ml` (`get_set_suffix_and_arg` and
`generic_assign`), any `C_float` expression assigned to a GMP rational (`Gmp_types.Q.t ()`) emits
`__gmpq_set_d` directly without a runtime finiteness check. Note that `Rte_analysis` runs before
`Typing`, so it does not know which float expressions will be coerced to rationals versus kept as
C floating-point operations (where `d > 1.0d` is well-defined), and `Rte_analysis` is also disabled
under `-e-acsl-rte 0`.

**Fix.** Add an RTL wrapper `__e_acsl_mpq_set_d` in `e_acsl_floating_point.{h,c}` that checks
`isfinite(d)` and aborts cleanly via `private_abort` with a diagnostic naming `+inf`, `-inf`, or
`NaN` before calling `__gmpq_set_d`, and route non-constant float/double-to-rational conversions in
`Gmp.generic_assign` through this wrapper. A merge request with a regression test follows.

The analysis and fix were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and
ran the reproducer and tests described above.
