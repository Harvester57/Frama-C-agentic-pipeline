# [kernel] join uninitialized and escaping flags in V_Or_Uninitialized.widen

- Source branch: `fix/kernel-cvalue-v-or-uninit-widen-flags` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch`](../patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/cvalue.ml` (lines 714-715), `V_Or_Uninitialized.widen`
computes `create (get_flags t2) (V.widen ?size ?hint (get_v t1) (get_v t2))`, copying the
initialized and escaping flags solely from `t2`. Whenever `t1` carries an `UNINITIALIZED` or
`ESCAPINGADDR` flag absent from `t2` (even when `V.is_included (get_v t1) (get_v t2)` holds so
`V.widen` succeeds), `widen` silently drops `t1`'s flags, violating the contract of
`Offsetmap_lattice_with_isotropy.S.widen` (`offsetmap_lattice_with_isotropy.ml:21`).

Note: `Offsetmap.widen` (`offsetmap.ml:1264`) already normalizes `v2` with `V.join` before calling
`V.widen`, and `V.widen` itself still assumes `V.is_included (get_v t1) (get_v t2)`. Joining the
flag bits in `V_Or_Uninitialized.widen` via `land` costs one integer instruction, preserves
existing behavior whenever `is_included t1 t2` holds, and avoids silent flag loss for direct callers
of `V_Or_Uninitialized.widen`.

## Reproducer

`repro.ml` (reproduces identically on `master` `438c6df4` and 34.0~beta):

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

- **Before:** all four calls drop `UNINITIALIZED`/`ESCAPINGADDR` (`join_incl_widen=false`).
- **Expected / after:** all four calls preserve the joined flags (`join_incl_widen=true`).

## Change

- In `src/kernel/services/abstract_interp/cvalue.ml`, replace `get_flags t2` with
  `(get_flags t1) land (get_flags t2)` in `V_Or_Uninitialized.widen`, matching
  `V_Or_Uninitialized.join`.
- Add regression test `tests/misc/v_or_uninitialized_widen.i`,
  `tests/misc/v_or_uninitialized_widen.ml`, and
  `tests/misc/oracle/v_or_uninitialized_widen.0.res.oracle` covering all 16 flag combinations plus
  `uninitialized` widened with an initialized value. No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta
  (`RESULT: bug present (4 of 4 cases fail)`, exit 1); passes after installing the patch
  (`RESULT: fixed`, exit 0).
- **New test on unpatched `master`:** `tests/misc/v_or_uninitialized_widen.i` fails (9/16 ok on the
  flag matrix, and `uninit_bot_to_init` fails); passes with the patch (16/16 ok).
- **ptests, default configuration:** full `./dev/test.sh -p tests/misc` and full
  `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
- **Not run:** test suites outside `tests/misc` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
