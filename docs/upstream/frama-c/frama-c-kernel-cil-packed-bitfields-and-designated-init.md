# Kernel CIL: Packed Struct Bit-Field Layout and Designated Brace Re-Initialization Diverge from C99 / GCC / Clang

- **Package:** `189`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Two default-mode soundness bugs (wrong `sizeof`/`offsetof`/bit-field positions and stale initial values)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` `438c6df4c2`
- **Affected files:** `src/kernel/services/ast_queries/cil.ml` (`bytesAlignOfField`, lines 3244–3248; `offsetOfFieldAcc_GCC`, lines 3352–3385) and `src/kernel/internals/typing/cabs2cil.ml` (`setOneInit`, lines 2810–2928; `doInit`, lines 8201–8228, 8262–8283)
- **Filing text:** [`./filing/189-kernel-cil-packed-bitfields-and-designated-init-issue.md`](./filing/189-kernel-cil-packed-bitfields-and-designated-init-issue.md), [`./filing/189-kernel-cil-packed-bitfields-and-designated-init-mr.md`](./filing/189-kernel-cil-packed-bitfields-and-designated-init-mr.md)
- **Reproducer:** [`./repro/189-kernel-cil-packed-bitfields-and-designated-init.sh`](./repro/189-kernel-cil-packed-bitfields-and-designated-init.sh) ([`packed`](./repro/189-kernel-cil-packed-bitfields-and-designated-init-packed.c), [`desig`](./repro/189-kernel-cil-packed-bitfields-and-designated-init-desig.c))
- **Patch:** [`./patches/189-kernel-cil-packed-bitfields-and-designated-init.patch`](./patches/189-kernel-cil-packed-bitfields-and-designated-init.patch)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#205`, `#209`

## Diagnosis

1. **Packed struct bit-fields laid out with byte alignment (`#209`):**
   - `Cil.offsetOfFieldAcc_GCC` (`cil.ml:3352-3385`) sets `ftypeAlign = 8 * bytesAlignOfField ~standard_or_gcc:`Standard fi`, and `bytesAlignOfField` (`cil.ml:3244-3248`) returns `1` for every field of a `packed` struct.
   - Two symptoms follow from that single line:
     - Zero-width bit-fields (`int : 0;`, `long long : 0;`) pad only to 1 byte instead of the declared type's alignment (`sz1 = 2, ob1 = 1, sz2 = 2, ob2 = 1` vs `gcc`/`clang` `sz1 = 5, ob1 = 4, sz2 = 9, ob2 = 8`).
     - Nonzero packed bit-fields that span more bytes than their type (`unsigned char a : 7; unsigned b : 31; unsigned char c : 2;`) trigger the spanning guard at lines 3370–3377 and are pushed to the next byte (`sz3 = 6`, padding at bits 7 and 39, `c3 = 0` vs `gcc`/`clang` `sz3 = 5`, `c3 = 3`).

2. **Designated brace initializer keeps stale prior elements (`#205`):**
   - In `Cabs2cil.doInit` (`cabs2cil.ml:8201-8228` for `TArray`, `8262-8283` for `TComp`), a non-empty `COMPOUND_INIT` recurses directly on the existing `preinit` without clearing the subobject at `so'.curOff`.
   - For `.b[1] = 5, .b = { 7 }`, `.p.y = 4, .p = { 1 }`, and `[0][1] = 6, [0] = { 2 }` (both globals and locals), Frama-C retains `5`, `4`, `6`, `5` instead of zeroing the unmentioned elements per C99/C11 6.7.9p19 (matching `gcc` and `clang`).

## Formal Witness Reference

Refuted in `cil-verified/rocq/NegativeWitnesses.v` (`refute_buggy_packed_zero_width_bitfield_layout`, `refute_buggy_desig_brace_reinit_stale`, `CilInit.elab_brace_independent`).

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` (read-only `glab api` across issues and merge requests, all states, 2026-12-08) for `packed bitfield`, `packed bit-field`, `designated initializer`, `init_designator`: zero duplicates found (`#1165` closed, printing only).

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- Both `gcc -std=c99` and `clang -std=c99` compile and run `packed.c` and `desig.c` with exit code `0`.
- [`./repro/189-kernel-cil-packed-bitfields-and-designated-init.sh`](./repro/189-kernel-cil-packed-bitfields-and-designated-init.sh) exits `1` before the patch (`RESULT: bug present (packed=0, desig=0)`) and `0` after installing [`./patches/189-kernel-cil-packed-bitfields-and-designated-init.patch`](./patches/189-kernel-cil-packed-bitfields-and-designated-init.patch) (`RESULT: fixed`).
- New regression test `tests/misc/packed_bitfields_and_desig_init.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax tests/misc tests/cil` and `./dev/check-files.sh -p HEAD~1` pass with zero diffs on existing oracles, both standalone and stacked with patches `187`, `188`, and `190`.
