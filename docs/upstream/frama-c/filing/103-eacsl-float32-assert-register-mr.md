# [e-acsl] map FFloat32 and FFloat64 to float/double in assert registration

- Source branch: `fix/eacsl-float32-assert-register` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/103-eacsl-float32-assert-register.patch`](../patches/103-eacsl-float32-assert-register.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `plugins/e-acsl/src/code_generator/assert.ml`, `fkind_to_string` formats floating-point kinds with `Printer.pp_fkind` rather than matching exhaustively as `ikind_to_string` does for integers. Since Frama-C 33.0 added the `_Float32` and `_Float64` kinds, registering any expression of those types in an assertion, check, or contract generates a call to an unregistered RTL function and aborts E-ACSL with an unexpected error.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* repro.c */
int main(void) {
  _Float32 f = 1.5f32;
  //@ assert f == 1.5f32;
  return 0;
}
```

```sh
e-acsl-gcc -o r.inst.c -O r repro.c
```

Replacing `_Float32` with `_Float64` and 1.5f32 with 2.5f64 triggers the same crash for `__e_acsl_assert_register__Float64`.

- **Before:** aborts during instrumentation with `Unexpected error (E_ACSL__Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float32"))` (exit 1 from `e-acsl-gcc`).
- **Expected / after:** registers `_Float32` and `_Float64` via the existing float and double RTL entry points and compiles cleanly with exit 0.

## Change

- Replaced `fkind_to_string` in `plugins/e-acsl/src/code_generator/assert.ml` with an exhaustive match mapping single-precision kinds to float, double-precision kinds to double, and long double to longdouble, removing the separate long-double special case in `add_pending_register_data`. Reusing the existing RTL entry points keeps `e_acsl_assert_data_api.h` strictly C99-compliant.
- Added regression test `plugins/e-acsl/tests/arith/float32_float64.c` (plus 3 default and dev oracles) covering locals, typedefs, struct fields, contracts, and runtime failure value printing. No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 382121def1):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/e-acsl/tests/arith/float32_float64.c` passes cleanly.
- **New test on unpatched master:** fails in both default and dev configurations with `Unregistered("__e_acsl_assert_register__Float32")`; passes in both with the patch.
- **ptests suites:** full `plugins/e-acsl` default suite and `plugins/e-acsl/tests/arith` in dev pass with zero unintended oracle diffs.
- **Standalone reproducer (2 cases):** flips from 2 of 2 failing on both master and 34.0~beta to exit 0.
- **Not run:** `./dev/check-files.sh -p HEAD~1` (lint tools absent in the build container) and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
