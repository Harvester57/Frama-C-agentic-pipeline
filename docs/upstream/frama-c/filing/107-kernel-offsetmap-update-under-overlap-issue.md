# [Kernel] Offsetmap.update_under over-approximates Tr_offset.Overlap offsets with topified values

<!-- Everything below this line is the issue description. -->

### Summary

`Offsetmap.Make.update_under` (exposed as `Cvalue.V_Offsetmap.update_under`) is specified in
`offsetmap_sig.ml` to perform no over-approximation on the set of offsets or on the value written,
leaving the offsetmap unchanged on imprecision. However, `update_aux_tr_offsets_approximates`
returns `false` for `Tr_offset.Overlap _`, causing `update_under` to call `update_aux_tr_offsets`,
which topifies the value via `V.topify_with_origin` and overwrites the entire span `[mn..mx]` with
`[--..--]`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
open Cvalue

let check label ~validity ~exact ~offsets ~size ~v ~dst_size =
  let v0 = V_Or_Uninitialized.initialized V.singleton_zero in
  let dst = V_Offsetmap.create_isotropic ~size:(Z.of_int dst_size) v0 in
  match V_Offsetmap.update_under ~validity ~exact ~offsets ~size:(Z.of_int size) v dst with
  | `Bottom ->
    Format.printf "%s: Bottom (ok: false)@." label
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

### Expected behaviour

Each call trims `offsets` to `Tr_offset.Overlap`, which approximates both the written offsets and
the written value, so `update_under` should leave `dst` unchanged:

```text
overlap_weak_8: read0={0} unchanged=true (ok: true)
overlap_exact_8: read0={0} unchanged=true (ok: true)
overlap_weak_32: read0={0} unchanged=true (ok: true)
```

### Actual behaviour

All three calls overwrite `dst` with topified `[--..--]`:

```text
overlap_weak_8: read0=[--..--] unchanged=false (ok: false)
overlap_exact_8: read0=[--..--] unchanged=false (ok: false)
overlap_weak_32: read0=[--..--] unchanged=false (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Offsetmap.Make.update_under`, `Cvalue.V_Offsetmap.update_under`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/offsetmap.ml` (line 1795),
`update_aux_tr_offsets_approximates` returns `false` for `Tr_offset.Overlap _`. Yet
`update_aux_tr_offsets` (lines 1809-1817) handles `Tr_offset.Overlap (mn, mx, origin)` by topifying
`v` with `V.topify_with_origin` and writing across the full contiguous span `[mn..mx]` at bit size 1,
over-approximating both the value and the set of written offsets. `update_under` (lines 1878-1889)
therefore executes that branch instead of returning `` `Value t `` unchanged.

In the current codebase, `update_under` has no in-tree callers outside `offsetmap.ml`, so this
defect does not directly affect Eva's value analysis, but it breaks the documented contract of the
public `Offsetmap_sig.S.update_under` kernel API.

**Fix.** Return `true` for `Tr_offset.Overlap _` in `update_aux_tr_offsets_approximates`. A patch
with regression test `tests/misc/offsetmap_update_under_overlap.i` is ready.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
