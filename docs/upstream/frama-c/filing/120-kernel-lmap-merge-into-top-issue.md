# [Kernel] Lmap.merge ~into:top returns the merged map instead of top

<!-- Everything below this line is the issue description. -->

### Summary

`Cvalue.Model.merge ~into:Cvalue.Model.top m` returns `m`. `merge ~into m` replaces in `into` the bindings of the bases bound in `m` and keeps the others; when `into` is top, the bases that `m` does not bind are unknown, so the result must be top. With `m` the empty map, the result is the empty map: all the information that top stood for is replaced by "every base has its default value". The symmetric call `merge ~into:m top` returns top.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
module Model = Cvalue.Model
module V = Cvalue.V

let z = Z.of_int

let g = Base.of_varinfo (Cil.makeGlobalVar "merge_g" Cil_const.intType)

let state =
  let zero = Cvalue.V_Or_Uninitialized.initialized V.singleton_zero in
  let offsetmap = Cvalue.V_Offsetmap.create_isotropic ~size:(z 32) zero in
  Model.add_base g offsetmap Model.empty_map

let describe m =
  if Model.is_top m then "top"
  else if not (Model.is_reachable m) then "bottom"
  else if Model.is_empty_map m then "empty map"
  else "map"

let check label m expected =
  let res = describe m in
  Format.printf "%s: %s expected=%s (ok: %b)@."
    label res expected (res = expected)

let run () =
  (* Top stands for every memory state: adding bindings to it cannot give a
     state that says more than top. *)
  check "empty_into_top" (Model.merge ~into:Model.top Model.empty_map) "top";
  check "map_into_top" (Model.merge ~into:Model.top state) "top";
  (* Unchanged cases. *)
  check "top_into_map" (Model.merge ~into:state Model.top) "top";
  check "bottom_into_map" (Model.merge ~into:state Model.bottom) "bottom";
  check "bottom_into_top" (Model.merge ~into:Model.top Model.bottom) "bottom";
  check "map_into_map" (Model.merge ~into:state state) "map"

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

`merge ~into:top empty_map` and `merge ~into:top state` are top.

```text
empty_into_top: top expected=top (ok: true)
map_into_top: top expected=top (ok: true)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

### Actual behaviour

They are the empty map and `state`. The four other cases (top or bottom as second argument, bottom into top, map into map) give the expected result.

```text
empty_into_top: empty map expected=top (ok: false)
map_into_top: map expected=top (ok: false)
top_into_map: top expected=top (ok: true)
bottom_into_map: bottom expected=bottom (ok: true)
bottom_into_top: bottom expected=bottom (ok: true)
map_into_map: map expected=map (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap.merge`, here through `Cvalue.Model`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `merge` (`src/kernel/services/abstract_interp/lmap.ml`, lines 703 to 706 on `438c6df4`) is `match into, t with | Bottom, _ | _, Bottom | Top, _ | _, Top -> t | Map into, Map m -> Map (M.merge into m)`. The case `Top, _` returns `t`, which is right for `Bottom` but not for `Top`.

**Fix.** Return `Top` when either argument is `Top`, after the case of a `Bottom` second argument, which still gives `Bottom`. A merge request follows.

**Reach.** Eva stops the analysis when the cvalue state becomes top, so I found no C program that reaches `merge` with `~into:top`. The defect is on the kernel API, as seen by an external plug-in.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
