# [eva] cvalue: enable overflow-guarded backward reduction for Mult

- Source branch: `fix/eva-backward-mult` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `382121def1` + #ISSUE-89 (`Ival.backward_mult_int_left` negative-bound fix). Patch: [`../patches/90-eva-backward-mult.patch`](../patches/90-eva-backward-mult.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.
Depends on #ISSUE-89.

## Problem

`Cvalue_backward.backward_binop` (`plugins/eva/src/values/cvalue_backward.ml`) had `Mult` commented
out (`_backward_mult`), so Eva could not narrow operands across integer multiplication. For
example:

- Bounds checks such as `if (count * 4 <= 100)` left `count` at `[0..999]` instead of `[0..25]`.
- Equalities such as `if (a * b == 12)` with zero-straddling `b` in `[-3..3]` left `a` unreduced.
- Post-overflow narrowing after `assert p * q <= 2147483647;` left `p` unreduced.
- Bounded non-overflowing unsigned multiplications such as `if (u * 4u <= 100u)` left `u`
  unreduced.

## Change

- `plugins/eva/src/values/cvalue_backward.ml`:
  - Move `fits_in_ikind` above `backward_mult` and replace the commented-out `_backward_mult` stub
    with an overflow-guarded `backward_mult ik v1 v2 res_value`, dispatched from
    `| Mult, TInt ik -> backward_mult ik v1 v2 res_value`.
  - Reduce only when no wraparound can occur:
    `(signed && Kernel.SignedOverflow.get ()) || (not signed && Kernel.UnsignedOverflow.get ()) || fits_in_ikind ik (V.mul v1 v2)`.
  - Guard against non-integer `Ival.Float` results (`V.project_ival res_value` + `Ival.is_int`)
    before calling `V.backward_mult_int_left`, preventing `assert false` in `Ival.neg_int` on
    type-punned floats.
  - Omit `Cvalue_forward.reinterpret` so out-of-range mathematical preimages (such as
    `INT_MIN / (-1)` under `-warn-signed-overflow`) narrow soundly to bottom instead of wrapping.
- New regression test `plugins/eva/tests/value/backward_mult.c` (with oracles
  `oracle/backward_mult.0.res.oracle` and `oracle/backward_mult.1.res.oracle`, covering both
  default `-warn-signed-overflow` and `-no-warn-signed-overflow`): exercises bounds-check guards,
  zero-straddling divisors (exercising #ISSUE-89), post-alarm narrowing, bounded non-overflowing
  unsigned multiplication, wrapping unsigned and signed soundness (`x * 16 == 0`), and
  `INT_MIN / (-1)`.
- Updated three strictly-tighter existing oracles in `plugins/eva/tests/value/oracle/`:
  - `modulo.0.res.oracle`: discharges 2 redundant signed-overflow alarms on `modulo.i:10`
    (`4 * i`) and removes the now-unnecessary `[scope:rm_asserts] removing 2 assertion(s)` line.
  - `overflow.0.res.oracle`: `overflow.i:20` (`60000 * y <= 2147483647`) tightens `y` from
    `{1; 100000}` to `{1}`, discharging 2 downstream signed-overflow alarms on lines 21 and 22.
  - `hierarchical_convergence.0.res.oracle`: `return i * j;` tightens `j` from `[0..2147483647]`
    to `[0..21474836]`.

## Soundness

- **Z3 SMT verification:** checked the backward transfer rule (with #ISSUE-89's `ival.ml:645` fix)
  against exact integer and modular semantics (`QF_BV` for 4- and 8-bit, `QF_NIA` for 32- and
  64-bit) across signed and unsigned types under both overflow-disallowed and wrapping semantics
  (688 queries, 0 counterexamples).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), upstream `master` at `382121def1` + #ISSUE-89:

- **Reproducer (`90-eva-backward-mult.c`, 4 checks):**
  - Before (on `master` `382121def1` and `34.0~beta`): `0 valid, 4 unknown, 0 invalid` (exit 1).
  - After (installed patched `master` with #ISSUE-89 + this patch): `4 valid, 0 unknown, 0 invalid`
    (exit 0).
- **New test on `master` + #ISSUE-89 without this patch:** `plugins/eva/tests/value/backward_mult.c`
  fails against the new oracles (45 diff lines). With the patch, both configurations pass.
- **ptests, default configuration:** `./dev/test.sh -p plugins/eva/tests/value` passes completely;
  only `hierarchical_convergence.0.res.oracle`, `modulo.0.res.oracle`, and `overflow.0.res.oracle`
  change (all strictly tighter).
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 7 file(s)` after installing `ocp-indent` and
  `headache` in the scratch container).
- **Not run:** 32-bit targets, and `make default-tests` outside `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
