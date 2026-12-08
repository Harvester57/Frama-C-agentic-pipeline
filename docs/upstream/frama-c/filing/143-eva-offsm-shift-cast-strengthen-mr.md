# [eva] offsm: strengthen cvalue on shifts and forward_cast in reduced product

- Source branch: `fix/eva-offsm-shift-cast-strengthen` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/143-eva-offsm-shift-cast-strengthen.patch`](../patches/143-eva-offsm-shift-cast-strengthen.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/values/offsm_value.ml`, the reduced product between `CVal` and `Offsm` called `strengthen_v` after `BNot`, `BAnd`, `BOr`, and `BXor`, but left `CVal` unrefined after `Shiftlt`, `Shiftrt`, and `forward_cast`. Valid assertions on shifted or cast values whose surviving bits are known in the bitwise offsetmap therefore remained `unknown` under `-eva-domains bitwise`.

## Change

- Factor `strengthen_v_raw` in `plugins/eva/src/values/offsm_value.ml` to support both `Cil_types.typ` (`strengthen_v`) and `Eval_typ.integer_range` (`strengthen_v_int`).
- In the reduced product `forward_binop` for `Shiftlt | Shiftrt`, call `strengthen_v` on `Shiftrt` and on `Shiftlt` when `CVal` fits within `typ`'s bounds, deferring narrowing on overflowing `Shiftlt` so `Evaluation.handle_integer_overflow` still emits overflow alarms.
- Override `rewrap_integer` to narrow `CVal` against `Offsm` when the offsetmap size matches `range.i_bits`.
- Override `forward_cast` to narrow `CVal` against the cast offsetmap for integer and pointer destination types.
- Add regression test `plugins/eva/tests/value/bitwise_shift_cast.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (0 valid, 3 unknown, exit 1); passes after installing the patch (3 valid, 0 unknown, exit 0; `gcc -std=c99 -Wall -Wextra -fsanitize=undefined,address` exits 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/value/bitwise_shift_cast.c` fails on unpatched `master` and passes with the patch; the full `plugins/eva/tests/value` suite passes under `-c bitwise` with zero unintended oracle diffs (including `modulo.i`, `volatile2.i`, `shift.i`, and `ulongvslonglong.i`).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
