# [Kernel] Locations.overlaps ~partial:true misses two locations of different sizes that start at the same address

<!-- Everything below this line is the issue description. -->

### Summary

`Locations.overlaps ~partial:true l1 l2` answers `false` when `l1` and `l2` start at the same address and have different sizes, for instance bits 0 to 7 and bits 0 to 15 of the same variable. The second location strictly contains the first, so the two overlap and are not the same location: the answer must be `true`, as it is when the smaller location starts anywhere else inside the larger one.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
let z = Z.of_int

let g32 = Base.of_varinfo (Cil.makeGlobalVar "overlaps_g32" Cil_const.intType)

let loc o n =
  Locations.make
    (Addresses.Bits.inject g32 (Ival.inject_singleton (z o))) (`Value (z n))

let check label ~partial (o1, s1) (o2, s2) expected =
  let res = Locations.overlaps ~partial (loc o1 s1) (loc o2 s2) in
  Format.printf
    "%s: overlaps ~partial:%b (bits %d, size %d) (bits %d, size %d) = %b \
     expected=%b (ok: %b)@."
    label partial o1 s1 o2 s2 res expected (res = expected)

let run () =
  (* Same start, different sizes: the locations overlap and cannot be equal. *)
  check "prefix" ~partial:true (0, 8) (0, 16) true;
  check "prefix_sym" ~partial:true (0, 16) (0, 8) true;
  check "prefix_wide" ~partial:true (8, 8) (8, 24) true;
  (* Unchanged cases. *)
  check "prefix_not_partial" ~partial:false (0, 8) (0, 16) true;
  check "equal" ~partial:true (0, 8) (0, 8) false;
  check "equal_not_partial" ~partial:false (0, 8) (0, 8) true;
  check "inner" ~partial:true (0, 16) (8, 8) true;
  check "disjoint" ~partial:true (0, 8) (8, 8) false;
  check "zero_size" ~partial:true (0, 0) (0, 8) false

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

A partial overlap is reported for the three `prefix` cases: the two locations share bits and are not equal.

```text
prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = true expected=true (ok: true)
prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = true expected=true (ok: true)
prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
```

### Actual behaviour

The three `prefix` cases answer `false`. The same pairs answer `true` with `~partial:false`, and the `inner` case (the smaller location does not start at the same bit) answers `true`.

```text
prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = false expected=true (ok: false)
prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = false expected=true (ok: false)
prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = false expected=true (ok: false)
prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Locations.overlaps`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `Locations.overlaps` (`src/kernel/services/abstract_interp/locations.ml`, lines 275 to 279 on `438c6df4`) calls `Addresses.Bits.overlaps ~partial ~size` with the larger of the two sizes. With `~partial:true`, `Addresses.Bits.overlaps` excludes the pairs of equal addresses, which is the right meaning of "partial" only when both locations have the same size. For different sizes, equal addresses are a strict inclusion.

**Fix.** Ask `Addresses.Bits.overlaps` for a partial overlap only when both sizes are equal. Two non-empty locations of different sizes that overlap always overlap partially. The answers for a location of size 0 are unchanged. A merge request follows.

**Reach.** The only caller with `~partial:true` in the tree is the check of overlapping assignments `lv1 = lv2` in Eva (`plugins/eva/src/engine/transfer_stmt.ml`, line 192), where both locations have the size of the assigned type. I found no C program on which an analysis of the tree gives a wrong result because of this; the defect is on the kernel API, as seen by an external plug-in.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
