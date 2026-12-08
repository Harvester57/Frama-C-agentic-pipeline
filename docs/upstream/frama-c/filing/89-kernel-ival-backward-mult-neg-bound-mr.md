# [kernel] fix negative bound in Ival.backward_mult_int_left

- Source branch: `fix/kernel-ival-backward-mult-neg-bound` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/89-kernel-ival-backward-mult-neg-bound.patch`](../patches/89-kernel-ival-backward-mult-neg-bound.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/ival.ml:639-645`, when `right` straddles zero and `result`
does not contain zero, `Ival.backward_mult_int_left` called:

```ocaml
      `Value (Some (join
                      (backward_mult_pos_left Z.one max result)
                      (backward_mult_neg_left min Z.one result)))
```

Because `backward_mult_neg_left` negates its upper bound before calling `backward_mult_pos_left`,
passing `Z.one` instead of `Z.minus_one` passed `min_right = -1` instead of `1`. This produced
inverted bounds (`Bottom`) for the negative-`right` branch and unsoundly dropped all solutions with
`right < 0`.

## Reproducer

`repro.ml` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```ocaml
let range lo hi =
  Ival.inject_range (Some (Z.of_int lo)) (Some (Z.of_int hi))

let check label right result witness_x witness_r =
  match Ival.backward_mult_int_left ~right ~result with
  | `Bottom -> Format.printf "%s: Bottom@." label
  | `Value None -> Format.printf "%s: None@." label
  | `Value (Some v) ->
    let ok = Ival.is_included (Ival.inject_singleton (Z.of_int witness_x)) v in
    Format.printf "%s: %a (contains %d: %b)@." label Ival.pretty v witness_x ok

let () =
  check "pos_result" (range (-10) 10) (range 1 10) (-5) (-2);
  check "neg_result" (range (-10) 10) (range (-10) (-1)) 5 (-2)
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

- **Before:** `pos_result: [0..10] (contains -5: false)` and `neg_result: [-10..-1] (contains 5: false)`.
- **Expected / after:** both return `[-10..10]`, containing `-5` (since `(-5) * (-2) = 10`) and `5` (since `5 * (-2) = -10`).

## Change

`src/kernel/services/abstract_interp/ival.ml` (line 645):

- Pass `Z.minus_one` instead of `Z.one` to `backward_mult_neg_left`, matching the `b = Z.zero`
  branch on line 637.

New regression test `tests/misc/ival_backward_mult.i`, `tests/misc/ival_backward_mult.ml`, and
`tests/misc/oracle/ival_backward_mult.0.res.oracle` covering straddling-zero cases (bounded and
half-unbounded) plus an exhaustive small-domain soundness check over 1,849 `(right, result)`
interval pairs. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), verified on upstream `master` at `28dbd8c23b` (originally drafted on `382121def1`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p tests/misc` passes cleanly with zero diffs on existing oracles.

- **Standalone reproducer (`pos_result` and `neg_result`):**
  - Before (`master` `382121def1` and `34.0~beta`): both cases drop the negative-`right` witness
    (`pos_result: [0..10] (contains -5: false)`, `neg_result: [-10..-1] (contains 5: false)`,
    `RESULT: bug present (2 of 2 cases fail)`, exit 1).
  - After (installed patched `master`): both cases return `[-10..10]` containing the witnesses
    (`RESULT: fixed`, exit 0).
- **New test on unpatched `master`:** `tests/misc/ival_backward_mult.i` fails (all 4 straddling
  cases wrong and `180 unsound pairs out of 1849`); passes with the patch (`0 unsound pairs out of
  1849`).
- **ptests, default configuration:** `./dev/test.sh -p tests/misc -- -j 2` passes with zero diffs
  on any existing oracle.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 4 file(s)`).
- **Not run:** suites outside `tests/misc` (`Ival.backward_mult_int_left` is currently only
  referenced by unused `_backward_mult` in `cvalue_backward.ml`).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
