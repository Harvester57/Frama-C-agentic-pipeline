# E-ACSL: `Unexpected error (E_ACSL__Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float32"))` on `_Float32` / `_Float64` assertions (draft 103)

- **Upstream index:** [`./README.md`](./README.md)
- **Issue text:** [`./filing/103-eacsl-float32-assert-register-issue.md`](./filing/103-eacsl-float32-assert-register-issue.md)
- **MR text:** [`./filing/103-eacsl-float32-assert-register-mr.md`](./filing/103-eacsl-float32-assert-register-mr.md)
- **Patch:** [`./patches/103-eacsl-float32-assert-register.patch`](./patches/103-eacsl-float32-assert-register.patch)
- **Reproducer:** [`./repro/103-eacsl-float32-assert-register.sh`](./repro/103-eacsl-float32-assert-register.sh) ([`./repro/103-eacsl-float32-assert-register.c`](./repro/103-eacsl-float32-assert-register.c))

**Status:** full filing package validated on `master` `382121def1` and `34.0~beta`; **not filed**
(filing remains paused pending maintainer response in
[#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832)).

## Summary

Any E-ACSL assertion (or precondition, postcondition, or check) that references a `_Float32` or
`_Float64` variable, struct field, parameter, `typedef`, or `\result` crashes Frama-C during E-ACSL
code generation with:

```text
[kernel] Unexpected error (E_ACSL__Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float32")).
```

or the corresponding `__e_acsl_assert_register__Float64` for `_Float64`.

## Diagnosis (`master` `382121def1`)

In `plugins/e-acsl/src/code_generator/assert.ml:127-141`:

```ocaml
let fkind_to_string fk = Format.asprintf "%a" Printer.pp_fkind fk

let add_pending_register_data ~loc { data_ptr } name e =
...
      | TInt ikind -> ikind_to_string ikind, [ Cil.zero ~loc; e ]
      | TFloat FLongDouble -> "longdouble", [ e ]
      | TFloat fk -> fkind_to_string fk, [ e ]
```

Unlike `ikind_to_string` (`assert.ml:111-125`), which explicitly matches every `ikind` constructor,
`fkind_to_string` delegates to `Printer.pp_fkind` (`src/kernel/services/ast_printing/cil_printer.ml:1948-1953`).
Since Frama-C 33.0 (Arsenic) added `FFloat32` and `FFloat64` to `Floating_point.fkind`
(`src/lib/floating_point/floating_point.mli:12-17`), `Printer.pp_fkind` formats them as `"_Float32"`
and `"_Float64"`. `add_pending_register_data` prepends `"assert_register_"` and invokes
`Smart_stmt.rtl_call` (`plugins/e-acsl/src/code_generator/smart_stmt.ml:137`) with
`"assert_register__Float32"` or `"assert_register__Float64"`, which do not exist in
`plugins/e-acsl/share/e-acsl/instrumentation_model/e_acsl_assert_data_api.h` (`float`, `double`,
`longdouble`, `mpq`). `Rtl.Symbols.find_vi` then raises `Rtl.Symbols.Unregistered`.

Other C extended float type keywords (`_Float16`, `_Float128`, `_Float32x`, `_Float64x`,
`__float128`) are rejected at parse time by Frama-C's lexer/parser (`clexer.mll:133,135` only
recognizes `_Float32` and `_Float64`).

Related observation outside the scope of this fix: under `-e-acsl-O-no-print-values` (bypassing
`assert.ml`), `Gmp.Q.add_cast` (`plugins/e-acsl/src/code_generator/gmp.ml:362-377`) also matches
only `FLongDouble`, `FDouble`, and `FFloat`, so an explicit ACSL cast `(_Float32)r` or
`(_Float64)r` from a real term falls through to `Error.not_yet "R to <typ>"`.

## Fix and rationale

Replace `fkind_to_string` in `plugins/e-acsl/src/code_generator/assert.ml` with an explicit
exhaustive pattern match (mirroring `ikind_to_string`, `interval_utils.ml`, `functions.ml`, and
`gmp.ml:56`):

```ocaml
let fkind_to_string = function
  | FFloat | FFloat32 -> "float"
  | FDouble | FFloat64 -> "double"
  | FLongDouble -> "longdouble"
```

and simplify `add_pending_register_data` to `| TFloat fk -> fkind_to_string fk, [ e ]`.

Reasons for mapping to `assert_register_float` / `assert_register_double` in OCaml rather than
adding `_Float32` / `_Float64` API functions to `e_acsl_assert_data_api.h`:

1. `e_acsl.h` and `e_acsl_rtl.c` are compiled with `-std=c99` (and Clang 19 or GCC `-pedantic-errors`
   rejects `_Float32` before C23). Adding `_Float32` / `_Float64` to the RTL header would break
   strict C99/C11 builds of the E-ACSL runtime for all programs.
2. `Smart_stmt.do_call` (`plugins/e-acsl/src/code_generator/smart_stmt.ml:102`) already inserts
   `Cil.mkCast ~force:false ~newt:ty e`, casting `_Float32` to `float` and `_Float64` to `double`
   before passing them to `__e_acsl_assert_register_float` / `__e_acsl_assert_register_double`.
3. Making `fkind_to_string` an exhaustive match ensures the OCaml compiler flags any future `fkind`
   constructor at build time.

## Validation

Validated in `framac-eva-audit-trial:382121d` (`master` `382121def1e508b3c80c6a126d18a0e9cb7f21af`,
Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41) and `framac-analysis:latest` (`34.0~beta`):

- **Standalone reproducer (`103-eacsl-float32-assert-register.sh`):** fails before on both `34.0~beta`
  and `382121def1` (`RESULT: bug present (2 of 2 checks fail)`, exit `1`); passes after installing
  [`./patches/103-eacsl-float32-assert-register.patch`](./patches/103-eacsl-float32-assert-register.patch)
  on `382121def1` (`RESULT: fixed`, exit `0`).
- **New regression test (`plugins/e-acsl/tests/arith/float32_float64.c`):** fails on unpatched
  `master` in both `default` and `dev` configurations with `Unregistered("__e_acsl_assert_register__Float32")`,
  and passes with the patch in both configurations (covering `_Float32`, `_Float64`, `typedef`s,
  struct fields, function contracts with `\result` and `\old`, and runtime value printing on
  failing `check`s).
- **Test suites:** full `./dev/test.sh -p plugins/e-acsl -- -j 8` (default configuration) and
  `./dev/test.sh -p -c dev plugins/e-acsl/tests/arith -- -j 8` (`dev` configuration) pass with zero
  unrelated oracle diffs.
- **Patch hygiene:** single commit (`bf0329b0`) authored and committed as
  `Harvester57 <1315-Harvester57@users.noreply.git.frama-c.com>`, zero file-mode changes. Note:
  `./dev/check-files.sh -p HEAD~1` could not complete inside the offline container because `headache`
  and `ocp-indent.dynlink` are not preinstalled in `framac-eva-audit-trial:382121d`.

## Duplicate check

Searched [`./README.md`](./README.md), [`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md),
and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for
`Float32`, `Float64`, `Float128`, `assert_register`, `Unregistered`, and `Rtl.Symbols`: zero
duplicates (package `22` is a separate `Rtl.Symbols.Unregistered("__gmpz_clear")` defect; package
`51` covers Kernel `CReal` constant printing for `_Float32`/`_Float64`). No live network search was
performed during this offline session.
