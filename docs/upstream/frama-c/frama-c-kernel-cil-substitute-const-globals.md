# Kernel CIL: `Substitute_const_globals` Replaces Non-Constant/OOB Array Reads by 0 and Folds `const volatile` Globals

- **Package:** `188`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Two soundness bugs under `-constfold` (wrong values, erased out-of-bounds alarms, dropped volatile loads)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` `438c6df4c2`
- **Affected files:** `src/kernel/internals/typing/substitute_const_globals.ml` (`replace_by_zero`, lines 15–22; `vglob`, lines 44–56; `vexpr`, lines 66–95)
- **Filing text:** [`./filing/188-kernel-cil-substitute-const-globals-issue.md`](./filing/188-kernel-cil-substitute-const-globals-issue.md), [`./filing/188-kernel-cil-substitute-const-globals-mr.md`](./filing/188-kernel-cil-substitute-const-globals-mr.md)
- **Reproducer:** [`./repro/188-kernel-cil-substitute-const-globals.sh`](./repro/188-kernel-cil-substitute-const-globals.sh) ([`index`](./repro/188-kernel-cil-substitute-const-globals-index.c), [`volatile`](./repro/188-kernel-cil-substitute-const-globals-volatile.c))
- **Patch:** [`./patches/188-kernel-cil-substitute-const-globals.patch`](./patches/188-kernel-cil-substitute-const-globals.patch)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#203`, `#204`

## Diagnosis

Both defects live in `src/kernel/internals/typing/substitute_const_globals.ml`:

1. **Non-constant and out-of-bounds `const` array reads replaced by 0 (`#203`):**
   - `vexpr` (`substitute_const_globals.ml:95`) calls `find_replace NoOffset i (replace_by_zero e)` for `CInit i`.
   - `find_replace` matches `Cil_datatype.OffsetStructEq.equal offset current_offset` across `Cil.foldLeftCompound ~implicit:true`.
   - Any non-constant offset (`tab[j]`, `m2[1][j]`) or out-of-bounds offset (`tab[5]`) matches nothing and falls back to `replace_by_zero e`, turning `a` and `c` into `0` and erasing Eva's out-of-bounds alarm on `tab[5]`.
   - Note that the `StrInit` branches right below (`lines 96-116`) already return `Cil.DoChildren` on non-constant or out-of-bounds indices.

2. **`const volatile` globals folded to their initializer (`#204`):**
   - `vglob` (`substitute_const_globals.ml:53-55`) checks only `is_arithmetic_type typ && Ast_types.C.is_const typ`, never rejecting `volatile`.
   - Under `-constfold`, reads of `const volatile int hw = 5;` are replaced by `5` in the AST (`-print` shows `__retres = 5;`), collapsing Eva's `[--..--]` to `{5}`, whereas both `gcc -O2 -S` and `clang -O2 -S` emit `movl hw(%rip), %eax`.

## Formal Witness Reference

Refuted against `CilInit.subst_sound` in `cil-verified/rocq/NegativeWitnesses.v` (`refute_buggy_const_subst_zero_fallback`, `companion_const_subst_zero_fallback_oob`, `refute_buggy_const_subst_volatile`).

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` (read-only `glab api` across issues and merge requests, all states, 2026-12-08) for `substitute_const_globals`, `const volatile`, `constfold`: zero duplicates found.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- `gcc -std=c99` and `clang -std=c99` exit `0` on `index.c` (`a == 20 && c == 4`), and both emit `movl hw(%rip), %eax` in `read_hw` at `-O2 -S`.
- [`./repro/188-kernel-cil-substitute-const-globals.sh`](./repro/188-kernel-cil-substitute-const-globals.sh) exits `1` before the patch (`RESULT: bug present (index=0, volatile=0)`) and `0` after installing [`./patches/188-kernel-cil-substitute-const-globals.patch`](./patches/188-kernel-cil-substitute-const-globals.patch) (`RESULT: fixed`).
- New regression test `tests/misc/substitute_const_globals.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax tests/misc tests/cil plugins/constant_propagation/tests` and `./dev/check-files.sh -p HEAD~1` pass with zero diffs on existing oracles (including `const_globals.c`), both standalone and stacked with patches `187`, `189`, and `190`.
