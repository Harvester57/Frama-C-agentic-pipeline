# Kernel: `Cvalue.V_Or_Uninitialized.widen` drops uninitialized and escaping flags from its first argument

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 108 of this folder, drafted on 2026-12-05 (discovered during formal
verification and differential testing of `Offsetmap` and `V_Or_Uninitialized` against
`Frama_c_kernel`).

**Package:**
[issue text](./filing/108-kernel-cvalue-v-or-uninit-widen-flags-issue.md),
[MR text](./filing/108-kernel-cvalue-v-or-uninit-widen-flags-mr.md),
[reproducer](./repro/108-kernel-cvalue-v-or-uninit-widen-flags.sh) with its
[OCaml driver](./repro/108-kernel-cvalue-v-or-uninit-widen-flags.ml), and
[patch](./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch) (validated on `master` `438c6df4`).

## Summary

In `src/kernel/services/abstract_interp/cvalue.ml` (lines 714-715), `V_Or_Uninitialized.widen`
computes `create (get_flags t2) (V.widen ?size ?hint (get_v t1) (get_v t2))`, copying the
initialized/escaping flag tag exclusively from `t2`. Whenever `t1` carries an `UNINITIALIZED` or
`ESCAPINGADDR` flag that `t2` does not — even when `V.is_included (get_v t1) (get_v t2)` holds so
`V.widen` succeeds cleanly — `widen` silently drops `t1`'s flags, violating the documented contract
in `Offsetmap_lattice_with_isotropy.S` (`offsetmap_lattice_with_isotropy.ml:21-24`: "`widen ~size
~hint v1 v2` is an over-approximation of `join v1 v2`").

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-12-05) | **unsound** (all 4 cases drop `UNINITIALIZED`/`ESCAPINGADDR` flags so `is_included (join t1 t2) (widen t1 t2) = false`; `RESULT: bug present (4 of 4 cases fail)`, exit 1) |
| `35.0~~dev (Bromine)`, `master` `438c6df4` (`framac-master-audit:438c6df4`, 2026-12-05) | **unsound**, identical output (exhaustive 16-case flag matrix fails 7 of 16 pairs; `RESULT: bug present (4 of 4 cases fail)`, exit 1) |
| `master` `438c6df4` + [`./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch`](./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch) | **fixed** (all 4 reproducer cases and 16/16 flag-matrix pairs preserve flags; `RESULT: fixed`, exit 0) |

Debian 13 (trixie; glibc 2.41, gcc 14.2.0), OCaml 5.5.2.

## Duplicate check

Checked on 2026-12-05 against [`./README.md`](./README.md),
[`./frama-c-e-acsl-issues.md`](./frama-c-e-acsl-issues.md), and the live read-only GitLab API for
`pub/frama-c` (issues and merge requests, all states):

- `issues?search=V_Or_Uninitialized&state=all`: 0 results
- `merge_requests?search=V_Or_Uninitialized&state=all`: 0 results

No duplicates found.

## Root cause

In `src/kernel/services/abstract_interp/cvalue.ml:713-724`:

```ocaml
  type widen_hint = V.widen_hint
  let widen ?size ?hint t1 t2 =
    create (get_flags t2) (V.widen ?size ?hint (get_v t1) (get_v t2))

  let equal t1 t2 = ...

  let join t1 t2 =
    create
      ((get_flags t1) land (get_flags t2))
      (V.join (get_v t1) (get_v t2))
```

In `V_Or_Uninitialized`, the four constructors map to tags 0 (`C_uninit_esc`), 1 (`C_uninit_noesc`),
2 (`C_init_esc`), and 3 (`C_init_noesc`), so bitwise `land` is the lattice join of the two flag
bits. `widen` copied `get_flags t2` directly under the assumption that `is_included t1 t2` already
holds.

Note on callers and `V.widen`: `Offsetmap.widen` (`offsetmap.ml:1263-1265`) guards its call to
`V.widen` with `if not (V.is_included v1 v2) then V.join v1 v2 else v2`, and `V.widen` itself
(`addresses.ml:343`, `ival.ml:287`, `float_interval.ml:316`) assumes `V.is_included (get_v t1)
(get_v t2)`. However, `V_Or_Uninitialized.widen` is exported as a public `Cvalue` API under
`Offsetmap_lattice_with_isotropy.S` (which documents no `is_included` precondition), and joining the
flag tags with `(get_flags t1) land (get_flags t2)` costs a single integer `land` instruction,
produces identical results whenever `is_included t1 t2` holds, and eliminates silent loss of
`UNINITIALIZED` and `ESCAPINGADDR` flags whenever `V.is_included (get_v t1) (get_v t2)` holds.

## Fix and validation

Patch [`./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch`](./patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch):
one commit (`6b984cf714`) on `master` `438c6df4`, 4 files (`cvalue.ml`, plus regression test
`tests/misc/v_or_uninitialized_widen.i`, `tests/misc/v_or_uninitialized_widen.ml`, and
`tests/misc/oracle/v_or_uninitialized_widen.0.res.oracle`, all mode `100644`):

- Replace `get_flags t2` with `(get_flags t1) land (get_flags t2)` in `V_Or_Uninitialized.widen`,
  matching `V_Or_Uninitialized.join`.
- Validated on 2026-12-05 in `framac-master-audit:438c6df4`:
  - `git am --keep-non-patch` applies cleanly on stock `master` `438c6df4` with zero mode changes.
  - New test `tests/misc/v_or_uninitialized_widen.i` fails on unpatched `master` (9/16 ok on the
    flag matrix, and `uninit_bot_to_init` drops `UNINITIALIZED`) and passes with the patch (16/16 ok
    and `included=true`).
  - Full `./dev/test.sh -p tests/misc` and full `./dev/test.sh -p plugins/eva/tests/value` pass
    with zero diffs on existing oracles.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`).
  - Standalone reproducer flips from `RESULT: bug present (4 of 4 cases fail)` (exit 1) on both
    `34.0~beta` and `master` `438c6df4` to `RESULT: fixed` (exit 0) on installed patched `master`.
- Local `opam/` queue recommendation: **NO** (`Offsetmap.widen` already normalizes `v2` via `V.join`
  before calling `V_Or_Uninitialized.widen`; public kernel API defense-in-depth fix).
