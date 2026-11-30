# [Kernel] Ival.backward_mult_int_left drops negative-divisor solutions when right straddles zero

<!-- Everything below this line is the issue description. -->

### Summary

In `Ival.backward_mult_int_left`, when `right` straddles zero (e.g. `[-10..10]`) and `result` does
not contain zero (e.g. `[1..10]` or `[-10..-1]`), the negative-`right` branch passes `Z.one`
instead of `Z.minus_one` to `backward_mult_neg_left`. This produces inverted bounds (`Bottom`) for
the negative part of `right` and unsoundly drops every concrete solution `(left, right)` with
`right < 0` (such as `(-5) * (-2) = 10` for `result = [1..10]`).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
let range lo hi =
  Ival.inject_range (Some (Z.of_int lo)) (Some (Z.of_int hi))

let check label right result witness_x witness_r =
  match Ival.backward_mult_int_left ~right ~result with
  | `Bottom ->
    Format.printf "%s: Bottom (dropped %d; %d * %d = %d)@."
      label witness_x witness_x witness_r (witness_x * witness_r)
  | `Value None ->
    Format.printf "%s: None (ok)@." label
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

### Expected behaviour

Both calls should return `` `Value (Some [-10..10]) ``, containing `-5` for `pos_result` (since
`(-5) * (-2) = 10` is in `[1..10]`) and `5` for `neg_result` (since `5 * (-2) = -10` is in
`[-10..-1]`):

```text
pos_result: [-10..10] (contains -5: true)
neg_result: [-10..10] (contains 5: true)
```

### Actual behaviour

Both calls omit the entire negative-`right` branch and drop the concrete witnesses:

```text
pos_result: [0..10] (contains -5: false)
neg_result: [-10..-1] (contains 5: false)
```

The same output is produced on `34.0~beta (Selenium)` and on `master` (`382121def1`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `382121def1`; also `34.0~beta` (Selenium)
- Plug-in used: kernel (`Ival.backward_mult_int_left`, also exposed via `Cvalue.V.backward_mult_int_left`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/ival.ml` (lines 639-645), the straddling-zero
branch of `backward_mult_int_left` writes:

```ocaml
  | min, max ->
    if contains_zero result
    then `Value None
    else
      `Value (Some (join
                      (backward_mult_pos_left Z.one max result)
                      (backward_mult_neg_left min Z.one result)))
```

Compare with the `min, Some b when b = Z.zero` branch immediately above (line 637), which passes
`Z.minus_one`. Because `backward_mult_neg_left min_right max_right result` calls
`backward_mult_pos_left (Z.neg max_right) (Infty.neg min_right) (neg_int result)`, passing `Z.one`
passes `min_right = -1` instead of `1`. Dividing by `-1` in `backward_mult_pos_left` flips the
sign of the resulting bound, producing `min_left > max_left` (hence `Ival.bottom`) and discarding
all solutions with `right < 0`.

Note that Eva's `_backward_mult` in `plugins/eva/src/values/cvalue_backward.ml:177` is currently
unused, so this does not affect default Eva runs today, but it makes the public
`Ival.backward_mult_int_left` and `Cvalue.V.backward_mult_int_left` APIs unsound.

**Fix.** Change line 645 from `backward_mult_neg_left min Z.one result` to
`backward_mult_neg_left min Z.minus_one result`. An exhaustive check over 1,849 small-domain
`(right, result)` interval pairs drops from 180 unsound pairs before the fix to 0 after. A merge
request with this one-line fix and a regression test (`tests/misc/ival_backward_mult.i`) is ready.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
