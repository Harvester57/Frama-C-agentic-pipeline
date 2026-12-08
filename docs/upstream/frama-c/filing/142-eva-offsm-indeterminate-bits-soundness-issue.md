# [Eva] Offsm_value.read_bit and sign_bit / signed_default drop V_Or_Uninitialized flags on indeterminate bits

<!-- Everything below this line is the issue description. -->

### Summary

Two functions in `plugins/eva/src/values/offsm_value.ml` strip `V_Or_Uninitialized` initialization and escaping flags via `V_Or_Uninitialized.get_v`, producing unsound results on indeterminate offsetmap slices:

1. `read_bit` discards flags via `get_v` and maps bottom (`contains_zero = false, contains_non_zero = false`) to `` `Zero ``, so `explode_range` turns `UNINITIALIZED`, `ESCAPINGADDR`, `BOTVALUE`, and possibly uninitialized zero slices into initialized `{0}` during bitwise operations.
2. `sign_bit` discards flags via `get_v` and `signed_default` re-wraps the result with `V_Or_Uninitialized.initialized`, so signed `cast` (including `Offsm.forward_cast`) and signed right `shift` fill extended bits with `BOTVALUE` (`C_init_noesc V.bottom`) when the sign bit is `UNINITIALIZED` or `ESCAPINGADDR`.

### Steps to reproduce the issue

`repro.ml`:

```ocaml
open Eva__Offsm_value
open Cvalue

let rec top_ctx : type c. c Eva__Abstract_context.dependencies -> c = function
  | Leaf (module Ctx) -> Ctx.top
  | Node (l, r) -> (top_ctx l, top_ctx r)

let read_bits ~start ~size o =
  let validity = Base.Known (Z.zero, Z.pred (Z.add start size)) in
  let offsets = Ival.inject_singleton start in
  match V_Offsetmap.find ~validity ~offsets ~size o with
  | `Bottom -> assert false
  | `Value v -> v

let check_bor label o1 o2 ~exp_init ~exp_noesc ~exp_bot =
  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  match Offsm.forward_binop ctx Cil_const.ucharType Eva__Eva_ast.BOr (O o1) (O o2) with
  | `Value (O res) ->
    let v = read_bits ~start:Z.zero ~size:(Z.of_int 8) res in
    let init = V_Or_Uninitialized.is_initialized v in
    let noesc = V_Or_Uninitialized.is_noesc v in
    let bot = V_Or_Uninitialized.is_bottom v in
    let ok = init = exp_init && noesc = exp_noesc && bot = exp_bot in
    Format.printf "%s: init=%b noesc=%b bot=%b v=%a (ok: %b)@."
      label init noesc bot V_Or_Uninitialized.pretty v ok
  | _ -> Format.printf "%s: unexpected result (ok: false)@." label

let check_cast label o ~exp_init ~exp_noesc ~exp_bot =
  let res = cast ~old_size:(Z.of_int 8) ~new_size:(Z.of_int 16) ~signed:true o in
  let hi = read_bits ~start:(Z.of_int 8) ~size:(Z.of_int 8) res in
  let init = V_Or_Uninitialized.is_initialized hi in
  let noesc = V_Or_Uninitialized.is_noesc hi in
  let bot = V_Or_Uninitialized.is_bottom hi in
  let ok = init = exp_init && noesc = exp_noesc && bot = exp_bot in
  Format.printf "%s: hi_init=%b hi_noesc=%b hi_bot=%b hi=%a (ok: %b)@."
    label init noesc bot V_Or_Uninitialized.pretty hi ok

let run () =
  Ast.compute ();
  let o_uninit =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8) V_Or_Uninitialized.uninitialized
  in
  let o_esc =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.make ~initialized:true ~escaping:true V.bottom)
  in
  let o_uninit_zero =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.make ~initialized:false ~escaping:false V.singleton_zero)
  in
  let o_bot =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8) V_Or_Uninitialized.bottom
  in
  let o_zero =
    V_Offsetmap.create_isotropic ~size:(Z.of_int 8)
      (V_Or_Uninitialized.initialized V.singleton_zero)
  in
  let o_neg1 =
    V_Offsetmap.create ~size:(Z.of_int 8) ~size_v:(Z.of_int 8)
      (V_Or_Uninitialized.initialized (V.inject_int (Z.of_int (-1))))
  in

  check_bor "bor_uninit_zero" o_uninit o_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_bor "bor_esc_zero" o_esc o_zero ~exp_init:true ~exp_noesc:false ~exp_bot:false;
  check_bor "bor_uninit0_zero" o_uninit_zero o_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_bor "bor_bot_zero" o_bot o_zero ~exp_init:true ~exp_noesc:true ~exp_bot:true;

  check_cast "cast_uninit" o_uninit ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_cast "cast_esc" o_esc ~exp_init:true ~exp_noesc:false ~exp_bot:false;
  check_cast "cast_uninit0" o_uninit_zero ~exp_init:false ~exp_noesc:true ~exp_bot:false;
  check_cast "cast_neg1" o_neg1 ~exp_init:true ~exp_noesc:true ~exp_bot:false;

  let ctx = Eva__Abstract_value.{ from_domains = top_ctx Offsm.context } in
  let src_type = Eva__Eval_typ.(TSInt { i_bits = 8; i_signed = true }) in
  let dst_type = Eva__Eval_typ.(TSInt { i_bits = 16; i_signed = true }) in
  match Offsm.forward_cast ctx ~src_type ~dst_type (O o_uninit) with
  | `Value (O res) ->
    let hi = read_bits ~start:(Z.of_int 8) ~size:(Z.of_int 8) res in
    let init = V_Or_Uninitialized.is_initialized hi in
    let noesc = V_Or_Uninitialized.is_noesc hi in
    let bot = V_Or_Uninitialized.is_bottom hi in
    let ok = (not init) && noesc && (not bot) in
    Format.printf "forward_cast_uninit: hi_init=%b hi_noesc=%b hi_bot=%b hi=%a (ok: %b)@."
      init noesc bot V_Or_Uninitialized.pretty hi ok
  | _ -> Format.printf "forward_cast_uninit: unexpected result (ok: false)@."

let () = Boot.Main.extend run
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared -open Frama_c_kernel repro.ml -o repro.cmxs
frama-c -load-module ./repro.cmxs
```

### Expected behaviour

Both bitwise operations with zero and signed casts must preserve the initialization, escaping, and bottom flags of indeterminate bits:

```text
bor_uninit_zero: init=false noesc=true bot=false v=UNINITIALIZED (ok: true)
bor_esc_zero: init=true noesc=false bot=false v=ESCAPINGADDR (ok: true)
bor_uninit0_zero: init=false noesc=true bot=false v={0} or UNINITIALIZED (ok: true)
bor_bot_zero: init=true noesc=true bot=true v=BOTVALUE (ok: true)
cast_uninit: hi_init=false hi_noesc=true hi_bot=false hi=UNINITIALIZED (ok: true)
cast_esc: hi_init=true hi_noesc=false hi_bot=false hi=ESCAPINGADDR (ok: true)
cast_uninit0: hi_init=false hi_noesc=true hi_bot=false hi={0} or UNINITIALIZED (ok: true)
cast_neg1: hi_init=true hi_noesc=true hi_bot=false hi={255} (ok: true)
forward_cast_uninit: hi_init=false hi_noesc=true hi_bot=false hi=UNINITIALIZED (ok: true)
```

### Actual behaviour

Eight of the nine checks fail: `BOr` with zero collapses `UNINITIALIZED`, `ESCAPINGADDR`, `BOTVALUE`, and `{0} or UNINITIALIZED` to initialized `{0}`, and signed `cast` (both `Offsm_value.cast` and `Offsm.forward_cast`) turns `UNINITIALIZED` and `ESCAPINGADDR` extension bits into `BOTVALUE`:

```text
bor_uninit_zero: init=true noesc=true bot=false v={0} (ok: false)
bor_esc_zero: init=true noesc=true bot=false v={0} (ok: false)
bor_uninit0_zero: init=true noesc=true bot=false v={0} (ok: false)
bor_bot_zero: init=true noesc=true bot=false v={0} (ok: false)
cast_uninit: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
cast_esc: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
cast_uninit0: hi_init=true hi_noesc=true hi_bot=false hi={0} (ok: false)
cast_neg1: hi_init=true hi_noesc=true hi_bot=false hi={255} (ok: true)
forward_cast_uninit: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
```

The same output is produced on 34.0~beta (Selenium) and on `master` (`438c6df4`).

### Contextual information

- Frama-C installation mode: from source (`master`) and opam (Docker image based on `framac/frama-c:dev`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`; also 34.0~beta (Selenium)
- Plug-in used: Eva (`Offsm_value.read_bit`, `Offsm_value.sign_bit`, `Offsm_value.signed_default`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** In `plugins/eva/src/values/offsm_value.ml` on `438c6df4`:

1. `read_bit` (lines 70 to 80) calls `V_Or_Uninitialized.get_v`, discarding flags, and maps `(contains_zero = false, contains_non_zero = false)` (`V.bottom`) to `` `Zero ``, causing `explode_range` (lines 84 to 111) to overwrite indeterminate or bottom slices with initialized `{0}`.
2. `sign_bit` (lines 273 to 281) calls `Cvalue.V_Or_Uninitialized.get_v sign_v`, and `signed_default` (lines 283 to 286) wraps it with `V_Or_Uninitialized.initialized`, producing `BOTVALUE` on signed extension or signed right shift of `UNINITIALIZED` or `ESCAPINGADDR` values.

**Fix.** In `read_bit`, return `` `ZeroOne `` whenever `V_Or_Uninitialized.is_indeterminate v` holds or when the projected `Ival` is bottom. In `sign_bit` and `signed_default`, keep the `V_Or_Uninitialized.t` value directly instead of stripping and re-wrapping its flags. A merge request follows.

**Reach.** Under `-eva -eva-domains bitwise`, `Offsm_domain` initializes memory to `V_Or_Uninitialized.top` (whose `get_v` is `V.top`, not `V.bottom`) and converts `CVal` values with `V_Or_Uninitialized.initialized`, while `CVal` stops on bottom after emitting initialization or dangling alarms before `Offsm` runs on fully indeterminate operands. I found no C program on which `-eva -eva-domains bitwise` exhibits this defect directly; it affects the exported `Offsm_value` API (`Offsm_value.cast`, `Offsm.forward_cast`, and `Offsm.forward_binop`) as seen by OCaml callers.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
