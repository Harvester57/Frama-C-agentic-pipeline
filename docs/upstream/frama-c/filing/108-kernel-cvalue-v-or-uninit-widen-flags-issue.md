# [Kernel] V_Or_Uninitialized.widen drops uninitialized and escaping flags from its first argument

<!-- Everything below this line is the issue description. -->

### Summary

`Cvalue.V_Or_Uninitialized.widen` copies the initialized/escaping flag tag exclusively from its
second argument `t2`, silently dropping `UNINITIALIZED` and `ESCAPINGADDR` flags present in `t1`
even when `V.is_included (get_v t1) (get_v t2)` holds. This violates the documented contract of
`Offsetmap_lattice_with_isotropy.S.widen` (`widen ~size ~hint v1 v2` is an over-approximation of
`join v1 v2`).

### Steps to reproduce the issue

`repro.ml`:

```ocaml
open Cvalue

let iv_01 = V.inject_ival (Ival.inject_range (Some Z.zero) (Some Z.one))
let iv_02 = V.inject_ival (Ival.inject_range (Some Z.zero) (Some (Z.of_int 2)))

let check label t1 t2 =
  let j = V_Or_Uninitialized.join t1 t2 in
  let w = V_Or_Uninitialized.widen t1 t2 in
  let ok = V_Or_Uninitialized.is_included j w in
  Format.printf "%s: widen=%a join_incl_widen=%b (ok: %b)@."
    label V_Or_Uninitialized.pretty w ok ok

let () =
  check "uninit_to_init"
    (V_Or_Uninitialized.make ~initialized:false ~escaping:false iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "esc_to_noesc"
    (V_Or_Uninitialized.make ~initialized:true ~escaping:true iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "uninit_esc_to_init_noesc"
    (V_Or_Uninitialized.make ~initialized:false ~escaping:true iv_01)
    (V_Or_Uninitialized.make ~initialized:true ~escaping:false iv_02);
  check "uninit_bot_to_init"
    V_Or_Uninitialized.uninitialized
    (V_Or_Uninitialized.initialized (V.inject_int Z.one))
```

```sh
ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

In all four cases `V.is_included (get_v t1) (get_v t2)` holds, and `widen t1 t2` should preserve
the joined `UNINITIALIZED` / `ESCAPINGADDR` flags so `is_included (join t1 t2) (widen t1 t2)` is
true:

```text
uninit_to_init: widen=[0..--] or UNINITIALIZED join_incl_widen=true (ok: true)
esc_to_noesc: widen=[0..--] or ESCAPINGADDR join_incl_widen=true (ok: true)
uninit_esc_to_init_noesc: widen=[0..--] or UNINITIALIZED or ESCAPINGADDR join_incl_widen=true (ok: true)
uninit_bot_to_init: widen={1} or UNINITIALIZED join_incl_widen=true (ok: true)
```

### Actual behaviour

All four calls silently drop the `UNINITIALIZED` and `ESCAPINGADDR` flags from `t1`:

```text
uninit_to_init: widen=[0..--] join_incl_widen=false (ok: false)
esc_to_noesc: widen=[0..--] join_incl_widen=false (ok: false)
uninit_esc_to_init_noesc: widen=[0..--] join_incl_widen=false (ok: false)
uninit_bot_to_init: widen={1} join_incl_widen=false (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on master (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: kernel (`Cvalue.V_Or_Uninitialized.widen`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `src/kernel/services/abstract_interp/cvalue.ml` (lines 714-715):

```ocaml
  let widen ?size ?hint t1 t2 =
    create (get_flags t2) (V.widen ?size ?hint (get_v t1) (get_v t2))
```

By contrast, `V_Or_Uninitialized.join` on line 723 computes `(get_flags t1) land (get_flags t2)`.
`Offsetmap.widen` (`offsetmap.ml:1264`) guards its call to `V.widen` by joining `v1` into `v2`
when `not (V.is_included v1 v2)`, and `V.widen` itself (`addresses.ml:343`, `ival.ml:287`,
`float_interval.ml:316`) assumes `V.is_included (get_v t1) (get_v t2)`. Still,
`V_Or_Uninitialized.widen` is exported under `Offsetmap_lattice_with_isotropy.S` without stating an
`is_included` precondition, and dropping `t1`'s flags when `V.is_included (get_v t1) (get_v t2)`
holds silently discards `UNINITIALIZED` and `ESCAPINGADDR` information.

**Fix.** Replace `get_flags t2` with `(get_flags t1) land (get_flags t2)` in
`V_Or_Uninitialized.widen`. This adds only a single integer `land`, leaves results identical
whenever `is_included t1 t2` holds, and fixes all 7 failing pairs in the 16-case flag matrix.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
