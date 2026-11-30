# Eva `Cvalue_backward`: enable overflow-guarded backward reduction for `Mult`

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 90 of this folder, drafted on 2026-11-30. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Prerequisite:** Package 89 (`#ISSUE-89`,
[`./patches/89-kernel-ival-backward-mult-neg-bound.patch`](./patches/89-kernel-ival-backward-mult-neg-bound.patch)),
which fixes the `Z.one` -> `Z.minus_one` soundness bug in `Ival.backward_mult_int_left`
(`src/kernel/services/abstract_interp/ival.ml:645`) for zero-straddling divisors.

**Package:**
[issue text](./filing/90-eva-backward-mult-issue.md),
[MR text](./filing/90-eva-backward-mult-mr.md),
[reproducer](./repro/90-eva-backward-mult.sh) with its
[C file](./repro/90-eva-backward-mult.c), and
[patch](./patches/90-eva-backward-mult.patch) (validated on `master` `382121def1` + Package 89).

## Summary

`Cvalue_backward.backward_binop` (`plugins/eva/src/values/cvalue_backward.ml`) has `Mult`
commented out (`_backward_mult` at lines 176-184 and `| Mult, TInt _` at lines 311-313), so Eva
performs no backward reduction across integer multiplication. As a result:

1. Bounds-check guards such as `if (count * 4 <= 100)` leave `count` at `[0..999]` instead of
   `[0..25]`.
2. Equalities such as `if (a * b == 12)` with `b` in `[-3..3]` leave `a` at `[-100..100]` instead
   of `[-12..12]`.
3. After emitting a signed-overflow alarm `assert p * q <= 2147483647;` on `p` in `[0..1000000]`
   and `q` in `[10000..20000]`, Eva truncates the result to `[0..2147483647]` but leaves `p`
   unreduced at `[0..1000000]` instead of `[0..214748]`.
4. Bounded non-overflowing unsigned multiplications such as `if (u * 4u <= 100u)` with `u` in
   `[0..1000]` leave `u` unreduced at `[0..999]` instead of `[0..25]`.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-11-30) | **no backward reduction** (`0 valid, 4 unknown`; `RESULT: bug present (4 of 4 checks unknown)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-11-30) | **no backward reduction**, identical output (`RESULT: bug present (4 of 4 checks unknown)`) |
| `master` `382121def1` + Package 89 + [`./patches/90-eva-backward-mult.patch`](./patches/90-eva-backward-mult.patch) | **fixed** (`4 valid, 0 unknown`; `RESULT: fixed`) |

Debian 13 (trixie), OCaml 5.5.2, gcc 14.2.0.

## Root cause

In `plugins/eva/src/values/cvalue_backward.ml` (lines 176-184 and 311-313 on `382121def1`),
`_backward_mult` was left commented out with the note `(* Correct only when no overflow occurs. *)`:

```ocaml
(* Correct only when no overflow occurs. *)
let _backward_mult typ v1 v2 res_value =
  let result = res_value in
  let v1' = Cvalue.V.backward_mult_int_left ~right:v2 ~result
  and v2' = Cvalue.V.backward_mult_int_left ~right:v1 ~result in
  let v1 = convert v1 v1'
  and v2 = convert v2 v2' in
  Cvalue_forward.reinterpret typ v1,
  Cvalue_forward.reinterpret typ v2
```

```ocaml
(*
  | Mult, TInt _ -> Some (backward_mult typ v1 v2 res_value)
*)
```

Enabling it safely requires two things:

1. Fixing the latent soundness bug in `Ival.backward_mult_int_left` (`src/kernel/services/abstract_interp/ival.ml:645`,
   Package 89 / `#ISSUE-89`), where zero-straddling divisors dropped all negative-divisor solutions.
2. Guarding `backward_mult` so it only reduces when no wraparound can occur, and guarding against
   type-punned `Ival.Float` results (which would otherwise hit `assert false` in `Ival.neg_int`).

## Soundness and design notes

- **Overflow guard:** `backward_mult ik v1 v2 res_value` reduces only when
  `(signed && Kernel.SignedOverflow.get ()) || (not signed && Kernel.UnsignedOverflow.get ()) || fits_in_ikind ik (V.mul v1 v2)`.
  - Under `-warn-signed-overflow` (default for signed) or `-warn-unsigned-overflow`, any
    alarm-free execution satisfies `v1 * v2 = res_value` in exact mathematical integers `Z`.
  - Under wrapping semantics (unsigned by default, or signed with `-no-warn-signed-overflow`),
    `fits_in_ikind ik (V.mul v1 v2)` verifies that the unbounded product of all concrete pairs
    in `(v1, v2)` lies within the representable range of `ik`; when it might wrap (e.g.
    `uint32_t x; if (x * 16u == 0u)` or signed `x * 16 == 0` under `-no-warn-signed-overflow`),
    `backward_mult` returns `None` and does not unsoundly discard wrapping solutions.
- **`Ival.Float` guard:** `Cvalue.V.backward_mult_int_left` calls `Ival.backward_mult_int_left`,
  which calls `Ival.neg_int result` on negative divisors; `Ival.neg_int (Float _)` raises
  `assert false`. Checking `V.project_ival res_value` and `Ival.is_int ires` prevents crashes on
  type-punned float values in integer expressions.
- **No `Cvalue_forward.reinterpret`:** Because `no_overflow` guarantees exact mathematical
  multiplication, every valid concrete operand already lies in `v1` (resp. `v2`). Omitting
  `Cvalue_forward.reinterpret` avoids wrapping out-of-range mathematical preimages back into the
  type range (for example, `x * (-1) == INT_MIN` under `-warn-signed-overflow` yields `{INT_MAX + 1}`,
  which `evaluation.ml` narrows against `v1` to `Bottom` instead of wrapping to `{INT_MIN}`).
- **Z3 SMT verification:** Checked the exact transfer rule (with Package 89's `ival.ml:645` fix)
  against Z3 (`QF_BV` for 4- and 8-bit, `QF_NIA` for 32- and 64-bit) across signed and unsigned
  types under both overflow-disallowed and wrapping semantics (688 queries including directed edge
  cases and randomized intervals, 0 counterexamples).

## Fix and validation

Patch [`./patches/90-eva-backward-mult.patch`](./patches/90-eva-backward-mult.patch):
one commit (`67758d76`) on top of `master` `382121def1` + Package 89 (`411fce64`), 7 files
(576 insertions, 28 deletions: `plugins/eva/src/values/cvalue_backward.ml`, new test
`plugins/eva/tests/value/backward_mult.c` with its two oracles, and three strictly-tighter
existing oracles).

Validated on 2026-11-30 in `framac-eva-audit-trial:382121d` (`master`
`382121def1e508b3c80c6a126d18a0e9cb7f21af`):

- **Patch hygiene:** `git format-patch` produces zero file-mode changes and zero executable files
  (all new files `100644`); `git am --keep-non-patch` of `89 + 90` applies cleanly on `382121def1`.
- **Stacking with Package 88:** both `git am --3way --keep-non-patch` of `88 + 89 + 90` (verified
  to build with `dune build @install`) and `89 + 90 + 88` auto-merge cleanly with zero conflicts.
- **New test against unpatched `master + 89`:** `backward_mult.c` FAILS (exit 1, 45 diff lines).
- **New test against patched sources (`89 + 90`):** `backward_mult.c` PASSES (both default and
  `-no-warn-signed-overflow`).
- **Eva value suite, default configuration:** `./dev/test.sh -p plugins/eva/tests/value` PASSES
  (exit 0). Three existing oracles change, all strictly tighter and verified sound:
  - `plugins/eva/tests/value/oracle/modulo.0.res.oracle`: discharges 2 redundant signed-overflow
    alarms on `modulo.i:10` (`4 * i`) after line 9 already constrained `4 * i` (and removes the
    now-unnecessary `[scope:rm_asserts] removing 2 assertion(s)` line).
  - `plugins/eva/tests/value/oracle/overflow.0.res.oracle`: `overflow.i:20` (`60000 * y <= INT_MAX`)
    tightens `y` from `{1; 100000}` to `{1}`, discharging 2 downstream signed-overflow alarms on
    lines 21 and 22 (`(y * 1000) * 1000` and `(-y) * 10000000`).
  - `plugins/eva/tests/value/oracle/hierarchical_convergence.0.res.oracle`: `return i * j;` with
    `i in [100..2147483647]` tightens `j` from `[0..2147483647]` to `[0..21474836]`.
- **`./dev/check-files.sh -p HEAD~1`:** PASSES (`Lint 7 file(s)` after installing `ocp-indent`
  and `headache` in the ephemeral scratch container).
- **Installed patched tree + reproducer:** `RESULT: fixed` (`4 valid, 0 unknown`, exit 0; before
  patch on both `34.0~beta` and `master` `382121def1`: `RESULT: bug present (4 of 4 checks unknown)`,
  exit 1).

Not run: 32-bit targets and `make default-tests` outside `plugins/eva/tests/value`.

## Duplicates

Searched [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for
`backward_mult`, `cvalue_backward`, `backward.*mult`, and `mult.*backward` (0 matches). Related
prerequisite is Package 89 (`#ISSUE-89`, `Ival.backward_mult_int_left` negative bound).

## For the pipeline

Improves Eva precision on multiplication bounds checks and post-overflow operand narrowing (for
example, buffer-size guards `count * elem_size <= limit`), reducing false alarms that otherwise
spill over to Phase 3 (WP). Candidate for inclusion once upstream accepts `#ISSUE-89` and this MR.
