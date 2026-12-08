# [kernel] clamp bounds in Int_interval and Int_set complement_under

- Source branch: `fix/kernel-ival-complement-under-clamp` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/92-kernel-ival-complement-under-clamp.patch`](../patches/92-kernel-ival-complement-under-clamp.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

Both `Int_interval.complement_under` (`src/kernel/services/abstract_interp/int_interval.ml:387-402`)
and `Int_set.complement_under` (`src/kernel/services/abstract_interp/int_set.ml:594-615`), exposed
through `Int_val.complement_under` and `Ival.complement_int_under`, did not clamp candidate
complement bounds to `[min..max]`.

When an input interval or set had bounds or elements outside `[min..max]`, the result could include
integers outside the requested range (or even an interval completely disjoint from `[min..max]`, as
with a two-element set below `min`), and both functions could return non-bottom values when called
directly with `min > max`.

## Reproducer

`repro.ml` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```ocaml
let uint8 = Ival.inject_range (Some Z.zero) (Some (Z.of_int 255))
let range lo hi = Ival.inject_range (Option.map Z.of_int lo) (Option.map Z.of_int hi)

let check label v =
  match Ival.complement_int_under ~size:8 ~signed:false v with
  | `Bottom -> Format.printf "%s: Bottom@." label
  | `Value c ->
    let ok = Ival.is_included c uint8 && not (Ival.intersects c v) in
    Format.printf "%s: %a (in [0..255]: %b)@." label Ival.pretty c ok

let () =
  check "set_below" (Ival.inject_singleton (Z.of_int (-2)));
  check "set_above" (Ival.inject_singleton (Z.of_int 257));
  check "set_gap_below"
    (Ival.join (Ival.inject_singleton (Z.of_int (-2000))) (Ival.inject_singleton (Z.of_int (-500))));
  check "itv_below" (range (Some (-20)) (Some (-2)));
  check "itv_above" (range (Some 257) (Some 280));
  check "itv_half_below" (range None (Some (-2)));
  check "itv_half_above" (range (Some 257) None)
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

- **Before:** returns `[-1..255]`, `[0..256]`, and `[-1999..-501]` (completely disjoint from `[0..255]`).
- **Expected / after:** all 7 cases return `[0..255]`.

## Change

- In `src/kernel/services/abstract_interp/int_interval.ml`, clamp candidate bounds inside the local
  `inject_range` helper to the outer `[min..max]` limits before checking `b <= e`. This handles all
  bounded and half-unbounded branches as well as inverted ranges (`min > max`) while preserving the
  existing larger-side selection.
- In `src/kernel/services/abstract_interp/int_set.ml`, return bottom immediately when `min > max`
  and clamp each `set.(idx)` lookup to `[min - 1 .. max + 1]` in the virtual `get` accessor so
  every candidate gap lies inside `[min..max]` and gap sizes count only in-range integers.
- Add regression test `tests/misc/ival_complement_under.i`, `tests/misc/ival_complement_under.ml`,
  and `tests/misc/oracle/ival_complement_under.0.res.oracle` covering both set and interval paths,
  signed and unsigned types, inverted target ranges, and exhaustive small-domain soundness and
  optimality checks. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0), verified on upstream `master` at `28dbd8c23b` (originally drafted on `382121def1`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p tests/misc` passes cleanly with zero diffs on existing oracles. Stacks cleanly via `git am --3way` with the sibling `int_interval.ml` fix (`fix/kernel-ival-c-rem-max-zero`).

- **Standalone reproducer (7 cases across set and interval paths):**
  - Before (`master` `382121def1` and 34.0~beta): all 7 cases return integers outside `[0..255]`
    (`RESULT: bug present (7 of 7 cases fail)`, exit 1).
  - After (installed patched `master`): all 7 cases return `[0..255]` (`RESULT: fixed`, exit 0).
- **New test on unpatched `master`:** `tests/misc/ival_complement_under.i` fails (all 14 targeted
  cases wrong; 683/2550 unsound for `Int_interval`, 3327/4080 unsound for `Int_set`, and 73/168
  unsound for `Ival`); passes with the patch (0 unsound across all three exhaustive suites and 0
  suboptimal gaps for `Int_set`).
- **ptests, default configuration:** `./dev/test.sh -p tests/misc -- -j 2` and
  `./dev/test.sh -p plugins/eva/tests/value -- -j 2` (including `auto_loop_unroll.c`) pass with
  zero diffs on any existing oracle.
- **Not run:** `./dev/check-files.sh -p HEAD~1` could not run in this container image because
  `ocp-indent` and `headache` are not installed (`ocp-indent.dynlink` missing); touched OCaml files
  were checked manually for UTF-8, LF endings, header preservation, and `ocp-indent` normal style.
  Test suites outside `tests/misc` and `plugins/eva/tests/value` were not run.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
