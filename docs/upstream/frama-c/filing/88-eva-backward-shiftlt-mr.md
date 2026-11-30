# [eva] cvalue: implement backward reduction for left shift (Shiftlt)

- Source branch: `fix/eva-backward-shiftlt` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `382121def1`. Patch: [`../patches/88-eva-backward-shiftlt.patch`](../patches/88-eva-backward-shiftlt.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

`Cvalue_backward.backward_binop` (`plugins/eva/src/values/cvalue_backward.ml`) returned `None` for
`Shiftlt`, so Eva could not narrow either the shifted operand (`v1`) or the shift count (`v2`) from
the result of a left shift. For example:

- After a signed-overflow alarm `assert 1 << n <= 2147483647;` with `n` in `[0..31]`, `n` stayed
  `[0..31]` instead of tightening to `[0..30]`.
- Conditions such as `(x << 2) == 12`, `(y << k) == 5`, `(u << 2) <= 20u`, and wrapping unsigned
  equalities `(w << 1) == 2u` failed to reduce their operands.

## Change

- `plugins/eva/src/values/cvalue_backward.ml`: implement `backward_shiftlt ~typ ~v1 ~v2 ~res` and
  dispatch `Shiftlt, TInt _` to it in `backward_binop`.
  - Restricts `i2` to valid shift counts `[0 .. size - 1]` and iterates with `Ival.fold_int`
    (bounded by `size`, at most 128 iterations).
  - For each shift count `s`, narrows `ires` to multiples of `2^s` via `Ival.inject_interval`
    (always sound because `2^s | 2^size`).
  - When overflow is disallowed (`Kernel.SignedOverflow` for signed types or
    `Kernel.UnsignedOverflow` for unsigned types), narrows `i1` with
    `Ival.scale_div ~pos:true (2^s) ires_s`.
  - When wrapping is allowed and `ires_s` is a singleton `y`, narrows `i1` to the exact congruence
    class `(y / 2^s) mod 2^(size - s)` via `Ival.inject_interval`.
  - When wrapping is allowed on an unsigned type and `max(i1) < 2^(size - s)`, no wraparound can
    occur for `s`, so `Ival.scale_div ~pos:true (2^s) ires_s` is applied.
  - Joins all feasible `(i1_s, {s})` pairs.
- New regression test `plugins/eva/tests/value/backward_shiftlt.c` (with oracles
  `oracle/backward_shiftlt.0.res.oracle` and `oracle/backward_shiftlt.1.res.oracle`, covering both
  default `-warn-signed-overflow` and `-no-warn-signed-overflow`): exercises shift-count overflow
  reduction, signed equality/range/wrapping, non-divisible pruning, and unsigned non-wrapping and
  wrapping shifts.
- Updated `plugins/eva/tests/value/oracle/shift_big.0.res.oracle`: strictly tighter final values
  for `j` (`[0..31]` -> `[0..30]` in `t1`, `{1; 10; 31}` -> `{1; 10}` in `t2`).

## Soundness and benchmark impact

- **Bitwuzla SMT verification:** checked the backward transfer rule against exact bitvector
  semantics across 4-, 8-, and 32-bit signed and unsigned types under both overflow-disallowed and
  wrapping semantics (480 randomized interval queries, 0 counterexamples).
- **Open-source case studies (`gzip124`):** discharges 3 alarms (`862 -> 859`, unknown properties
  `1013 -> 1010`, 0 new alarms, 0 red alarms):
  - `inflate.c:400 [huft_build] (shift) 0 <= j_0 < 32`
  - `unlzw.c:274 [unlzw] (signed_overflow) n_bits + 1 <= 2147483647`
  - `unlzw.c:280 [unlzw] (signed_overflow) 1 << n_bits <= 2147483647`
  Zero regressions across `mini-gmp`, `hiredis`, `miniz`, `x509-parser`, `libmodbus`, `libspng`,
  and `gzip124`.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), upstream `master` at `382121def1`:

- **Reproducer (`88-eva-backward-shiftlt.c`, 5 checks):**
  - Before (on `master` `382121def1` and `34.0~beta`): `0 valid, 5 unknown, 0 invalid` (exit 1).
  - After (installed patched `master`): `5 valid, 0 unknown, 0 invalid` (exit 0).
- **New test on unpatched `master`:** `plugins/eva/tests/value/backward_shiftlt.c` fails against
  the new oracles (35 diff lines). With the patch, both configurations pass.
- **ptests, default configuration:** `./dev/test.sh -p plugins/eva/tests/value` passes completely;
  `shift_big.0.res.oracle` is the only existing oracle that changes (strictly tighter `j` in `t1`
  and `t2`).
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 5 file(s)` after installing `ocp-indent` and
  `headache` in the scratch container).
- **Not run:** 32-bit targets, and `make default-tests` outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
