# [Kernel] Lmap_bitwise.is_included answers true for the empty map even when the default value is not bottom

<!-- Everything below this line is the issue description. -->

### Summary

For a map built with `Lmap_bitwise.Make_bitwise (V)` where `V.default_is_bottom` is `false`, `is_included empty m` is always `true`. In such a map a base that is not bound stands for `V.default`, so the empty map binds every base to `V.default`, which is not included in `m` when `m` binds a base to a smaller value. `find` on the two maps shows the contradiction: the empty map answers `true` (top), `m` answers `false`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
(* Booleans ordered by implication. The default value is [true], the top of
   the lattice: an unbound base means "every bit is true". *)
module Bool_default_top = struct
  include Datatype.Bool
  let name = "is_included_fast_path_bool"
  let datatype_name = name
  let join = ( || )
  let is_included a b = (not a) || b
  let top = true
  let default = true
  let default_is_bottom = false
end

module M = Lmap_bitwise.Make_bitwise (Bool_default_top)

let z = Z.of_int

let g = Base.of_varinfo (Cil.makeGlobalVar "is_included_g" Cil_const.intType)
let l = Base.of_varinfo (Cil.makeGlobalVar "is_included_l" Cil_const.intType)

let whole b = Memory_zone.inject b (Int_Intervals.inject_bounds Z.zero (z 31))

let find m b =
  match M.find m (whole b) with
  | `Bottom -> "bottom"
  | `Value v -> string_of_bool v

let check label m1 m2 expected =
  let res = M.is_included m1 m2 in
  Format.printf "%s: is_included = %b expected=%b (ok: %b)@."
    label res expected (res = expected)

let run () =
  let g_false = M.add_binding ~exact:true M.empty (whole g) false in
  let l_true = M.add_binding ~exact:true M.empty (whole l) true in
  let g_true = M.add_binding ~exact:true M.empty (whole g) true in
  Format.printf "find empty g = %s; find g_false g = %s@."
    (find M.empty g) (find g_false g);
  (* g reads true in the left map and false in the right one. *)
  check "empty_in_g_false" M.empty g_false false;
  check "l_true_in_g_false" l_true g_false false;
  (* Unchanged cases. *)
  check "g_false_in_empty" g_false M.empty true;
  check "empty_in_g_true" M.empty g_true true;
  check "empty_in_empty" M.empty M.empty true;
  check "g_false_in_g_false" g_false g_false true

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

`is_included empty g_false` and `is_included l_true g_false` are `false`: for the base `g`, the first map holds `true` (the default, which is top here) and the second holds `false`.

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = false expected=false (ok: true)
l_true_in_g_false: is_included = false expected=false (ok: true)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

### Actual behaviour

Both are `true`. The reproducer first prints the values read in the two maps (`find empty g = true; find g_false g = false`), which shows that the first is not included in the second.

```text
find empty g = true; find g_false g = false
empty_in_g_false: is_included = true expected=false (ok: false)
l_true_in_g_false: is_included = true expected=false (ok: false)
g_false_in_empty: is_included = true expected=true (ok: true)
empty_in_g_true: is_included = true expected=true (ok: true)
empty_in_empty: is_included = true expected=true (ok: true)
g_false_in_g_false: is_included = true expected=true (ok: true)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Lmap_bitwise.Make_bitwise`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** `is_included_map` (`src/kernel/services/abstract_interp/lmap_bitwise.ml`, lines 323 to 331 on `438c6df4`) always passes `~decide_fast:LBase.decide_fast_inclusion`. That function (`src/lib/utils/hptmap.ml`, line 490) is `if s == t || s == Empty then PTrue else PUnknown`: an empty map is declared included in any map before `decide_snd`, which compares `LOffset.default` with the value bound on the other side, is consulted. This is only right when the default is bottom. `join_on_map`, a few lines above, already distinguishes the two cases with `V.default_is_bottom`.

**Fix.** Use `decide_fast_inclusion` only when `V.default_is_bottom`; otherwise only physically equal maps are decided without looking at the bindings. A merge request follows.

**Reach.** The only instance of the tree with `default_is_bottom = false` is the dependency map of Eva's assigns (`DepsOrUnassigned`), whose default is the least element of its lattice, so the shortcut happens to be right there (`Unassigned` is included in every value, `plugins/eva/src/types/assigns.ml`). With the fix, that instance no longer gets the constant-time answer for an empty left map: the comparison goes through the bindings of the other map, with the same result. I found no C program on which an analysis of the tree gives a wrong result; the defect is in the functor, as seen by any other instance.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer described above.
