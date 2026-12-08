# Eva Cvalue Init: `initialize_var_using_type` Hardcodes `Fval.top_finite`, Ignoring `-warn-special-float none|nan`

- **Package:** `166`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (false `Valid` on `\is_finite`, `!\is_NaN`, and `!\is_infinite` for `-lib-entry` floating-point globals and `main` floating-point formals under `-warn-special-float none` and `-warn-special-float nan`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/cvalue_init.ml` (`initialize_var_using_type`, lines 108–112)
- **Filing text:** [`./filing/166-eva-cvalue-init-special-float-issue.md`](./filing/166-eva-cvalue-init-special-float-issue.md)
- **Reproducer:** [`./repro/166-eva-cvalue-init-special-float.sh`](./repro/166-eva-cvalue-init-special-float.sh) ([`166-eva-cvalue-init-special-float.c`](./repro/166-eva-cvalue-init-special-float.c))
- **Patch:** none (draft issue package only)

## Diagnosis

In `plugins/eva/src/domains/cvalue/cvalue_init.ml` lines 108–112, `initialize_var_using_type` initializes every floating-point global under `-lib-entry` and every floating-point formal parameter of the entry point using `Fval.top_finite`:

```ocaml
    | TFloat fkind -> begin
        (* TODO: depend on the option for finitness *)
        bind_entire_loc
          (Cvalue.V.inject_float (Fval.top_finite (Fval.kind fkind)))
      end
```

The existing `TODO` comment explicitly notes the missing check on `Kernel.SpecialFloat.get ()`.

- Under `-warn-special-float none`, IEEE-754 `NaN` and `+/-Inf` are permitted without alarm, yet Eva initializes both `double g` (`-lib-entry`) and `double x` (`main` formal) to `[-1.79769313486e+308 .. 1.79769313486e+308]` (finite only). Eva therefore proves all six assertions (`\is_finite`, `!\is_NaN`, `!\is_infinite` on `x` and `g`) `Valid` with zero alarms.
- Under `-warn-special-float nan`, `+/-Inf` values are still permitted (only `NaN` is excluded), yet Eva still initializes `g` and `x` to finite-only intervals and falsely proves `\is_finite` and `!\is_infinite` `Valid`.
- The same issue affects `<math.h>` predicates (`isnan(x)`, `isinf(x)`, `isnan(g)` all evaluate to `{0}`).

## Proposed Fix

In `plugins/eva/src/domains/cvalue/cvalue_init.ml` lines 108–112, select the initial `Fval.t` according to `Kernel.SpecialFloat.get ()` (matching `plugins/eva/src/engine/evaluation.ml:424-428` and `plugins/eva/src/domains/cvalue/builtins_float.ml:21-24`):

- `"non-finite"`: `Fval.top_finite kind` (current default behavior)
- `"nan"`: `Fval.inject ~nan:false kind Fval.F.minus_infinity Fval.F.plus_infinity` (finite and infinite values, excluding `NaN`)
- `"none"`: `Fval.top` (all IEEE-754 values, including `+/-Inf` and `NaN`)

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `top_finite`, `warn-special-float`, and `cvalue_init`; zero matching issues found. (Package `55` concerns `numerors` literal parsing, not `Cvalue_init.initialize_var_using_type`.)

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta (Selenium)`) and `framac-master-audit:438c6df4` (`35.0~~dev (Bromine)`, `master` at `438c6df4`):

- `166-eva-cvalue-init-special-float.sh` exits 1 on both `34.0~beta` and `master` `438c6df4`, with all 6 assertions proved `Valid` under both `-warn-special-float none` and `-warn-special-float nan` (`none_ok=0, nan_ok=0`).
