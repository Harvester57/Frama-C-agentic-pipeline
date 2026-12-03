# [Kernel] Int_interval and Int_set complement_under return out-of-range integers

<!-- Everything below this line is the issue description. -->

### Summary

Both `Int_interval.complement_under` and `Int_set.complement_under` (exposed via
`Int_val.complement_under` and `Ival.complement_int_under`) fail to clamp candidate complement
bounds to the requested range `[min..max]`. When the input contains bounds or elements outside
`[min..max]`, the returned under-approximation includes integers outside the requested type or
range, violating the documented contract in `int_interval.mli` and `ival.mli`. Both functions also
return non-bottom results when called directly with an empty range (`min > max`).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
let uint8 = Ival.inject_range (Some Z.zero) (Some (Z.of_int 255))

let range lo hi =
  Ival.inject_range (Option.map Z.of_int lo) (Option.map Z.of_int hi)

let check label v =
  match Ival.complement_int_under ~size:8 ~signed:false v with
  | `Bottom ->
    Format.printf "%s: Bottom@." label
  | `Value c ->
    let ok = Ival.is_included c uint8 && not (Ival.intersects c v) in
    Format.printf "%s: %a (in [0..255]: %b)@." label Ival.pretty c ok

let () =
  check "set_below" (Ival.inject_singleton (Z.of_int (-2)));
  check "set_above" (Ival.inject_singleton (Z.of_int 257));
  check "set_gap_below"
    (Ival.join
       (Ival.inject_singleton (Z.of_int (-2000)))
       (Ival.inject_singleton (Z.of_int (-500))));
  check "itv_below" (range (Some (-20)) (Some (-2)));
  check "itv_above" (range (Some 257) (Some 280));
  check "itv_half_below" (range None (Some (-2)));
  check "itv_half_above" (range (Some 257) None)
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Every input above is disjoint from `[0..255]`, so every call should return `[0..255]` (contained in
the 8-bit unsigned integer range):

```text
set_below: [0..255] (in [0..255]: true)
set_above: [0..255] (in [0..255]: true)
set_gap_below: [0..255] (in [0..255]: true)
itv_below: [0..255] (in [0..255]: true)
itv_above: [0..255] (in [0..255]: true)
itv_half_below: [0..255] (in [0..255]: true)
itv_half_above: [0..255] (in [0..255]: true)
```

### Actual behaviour

All seven calls return integers outside `[0..255]`, and the two-element set case returns an
interval completely disjoint from `[0..255]`:

```text
set_below: [-1..255] (in [0..255]: false)
set_above: [0..256] (in [0..255]: false)
set_gap_below: [-1999..-501] (in [0..255]: false)
itv_below: [-1..255] (in [0..255]: false)
itv_above: [0..256] (in [0..255]: false)
itv_half_below: [-1..255] (in [0..255]: false)
itv_half_above: [0..256] (in [0..255]: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`382121def1`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Int_interval.complement_under`, `Int_set.complement_under`, `Int_val.complement_under`, `Ival.complement_int_under`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** Two implementations share the same missing range clamp:

1. In `src/kernel/services/abstract_interp/int_interval.ml` (lines 387-402), `complement_under`
   defines a local helper that checks `min <= max` on its arguments without intersecting them with
   the outer target bounds. When the input interval has a lower bound above `max + 1` or an upper
   bound below `min - 1` (in any of the bounded or half-unbounded branches), `Z.pred b` exceeds
   `max` or `Z.succ e` falls below `min`, leaking out-of-range integers into the result.
2. In `src/kernel/services/abstract_interp/int_set.ml` (lines 594-615), `complement_under` reads
   raw elements `set.(idx)` without clamping them to `[min - 1 .. max + 1]`. Elements below `min`
   or above `max` extend candidate gaps outside `[min..max]`, distort gap lengths (causing a gap
   between two out-of-range elements such as -2000 and -500 to beat the in-range complement, or a
   fully covered target range to return a non-bottom out-of-range gap), and can produce non-bottom
   results when `min > max`.

In the current codebase, the only caller of `Ival.complement_int_under` is Eva's
`Auto_loop_unroll` heuristic (`plugins/eva/src/partitioning/auto_loop_unroll.ml:354`), so this
does not compromise Eva's value-analysis soundness directly, but it violates the documented
contracts of the public `Int_interval`, `Int_set`, `Int_val`, and `Ival` kernel APIs.

**Fix.** Clamp the candidate bounds to `[min..max]` inside `Int_interval.complement_under`'s local
`inject_range` helper, and in `Int_set.complement_under` return bottom immediately when `min > max`
and clamp `set.(idx)` to `[min - 1 .. max + 1]` in the virtual accessor. Over small-domain
exhaustive checks, unsound results drop from 683/2550 to 0/2550 for `Int_interval`, from 3327/4080
to 0/4080 (with 0 suboptimal gaps) for `Int_set`, and from 73/168 to 0/168 for `Ival`. A merge
request with this fix and regression test `tests/misc/ival_complement_under.i` is ready.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
