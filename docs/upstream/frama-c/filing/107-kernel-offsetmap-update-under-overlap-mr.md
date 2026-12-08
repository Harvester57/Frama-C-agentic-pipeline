# [kernel] avoid over-approximating Overlap offsets in Offsetmap.update_under

- Source branch: `fix/kernel-offsetmap-update-under-overlap` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/107-kernel-offsetmap-update-under-overlap.patch`](../patches/107-kernel-offsetmap-update-under-overlap.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/offsetmap.ml` (line 1795),
`update_aux_tr_offsets_approximates` returns `false` for `Tr_offset.Overlap _`. When
`Offsetmap.Make.update_under` (lines 1878-1889) receives overlapping offsets, it therefore falls
through to `update_aux_tr_offsets`, which topifies the written value with `V.topify_with_origin`
and overwrites `[mn..mx]` at bit size 1 with `[--..--]`. This violates the contract of
`Offsetmap_sig.S.update_under` (`offsetmap_sig.ml:239-241`), which requires leaving the offsetmap
unchanged whenever offsets or values would be over-approximated.

## Reproducer

`repro.ml` (reproduces identically on `master` `438c6df4` and 34.0~beta):

```ocaml
open Cvalue

let check label ~validity ~exact ~offsets ~size ~v ~dst_size =
  let v0 = V_Or_Uninitialized.initialized V.singleton_zero in
  let dst = V_Offsetmap.create_isotropic ~size:(Z.of_int dst_size) v0 in
  match V_Offsetmap.update_under ~validity ~exact ~offsets ~size:(Z.of_int size) v dst with
  | `Bottom -> Format.printf "%s: Bottom (ok: false)@." label
  | `Value res ->
    let unchanged = V_Offsetmap.equal res dst in
    let read_back =
      match V_Offsetmap.find ~validity ~offsets:Ival.zero ~size:(Z.of_int size) res with
      | `Bottom -> "Bottom"
      | `Value rv -> Format.asprintf "%a" V_Or_Uninitialized.pretty rv
    in
    Format.printf "%s: read0=%s unchanged=%b (ok: %b)@." label read_back unchanged unchanged

let () =
  let v1 = V_Or_Uninitialized.initialized (V.inject_int Z.one) in
  let v42 = V_Or_Uninitialized.initialized (V.inject_int (Z.of_int 42)) in
  let offs_0_64_mod4 =
    Ival.scale (Z.of_int 4) (Ival.inject_range (Some Z.zero) (Some (Z.of_int 16)))
  in
  let offs_0_128_mod8 =
    Ival.scale (Z.of_int 8) (Ival.inject_range (Some Z.zero) (Some (Z.of_int 16)))
  in
  check "overlap_weak_8"
    ~validity:(Base.Known (Z.zero, Z.of_int 71))
    ~exact:false ~offsets:offs_0_64_mod4 ~size:8 ~v:v1 ~dst_size:72;
  check "overlap_exact_8"
    ~validity:(Base.Known (Z.zero, Z.of_int 71))
    ~exact:true ~offsets:offs_0_64_mod4 ~size:8 ~v:v1 ~dst_size:72;
  check "overlap_weak_32"
    ~validity:(Base.Known (Z.zero, Z.of_int 159))
    ~exact:false ~offsets:offs_0_128_mod8 ~size:32 ~v:v42 ~dst_size:160
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

- **Before:** all three calls overwrite `dst` with `[--..--]` (`unchanged=false`).
- **Expected / after:** all three calls return `dst` unchanged (`read0={0} unchanged=true`).

## Change

- In `src/kernel/services/abstract_interp/offsetmap.ml`, return `true` for `Tr_offset.Overlap _` in
  `update_aux_tr_offsets_approximates` and update the comment above it.
- Add regression test `tests/misc/offsetmap_update_under_overlap.i`,
  `tests/misc/offsetmap_update_under_overlap.ml`, and
  `tests/misc/oracle/offsetmap_update_under_overlap.0.res.oracle`. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta
  (`RESULT: bug present (3 of 3 cases fail)`, exit 1); passes after installing the patch
  (`RESULT: fixed`, exit 0).
- **New test on unpatched `master`:** `tests/misc/offsetmap_update_under_overlap.i` fails on all 3
  `Overlap` cases (`unchanged=false`); passes with the patch.
- **ptests, default configuration:** full `./dev/test.sh -p tests/misc` passes with zero diffs on
  existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
- **Stacking:** applies cleanly with `git am --3way` alongside sibling `offsetmap.ml` fixes
  (`fix/kernel-offsetmap-paste-slice-bottom-crash` and `fix/kernel-offsetmap-update-itv-isotropic`).
- **Not run:** test suites outside `tests/misc`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
