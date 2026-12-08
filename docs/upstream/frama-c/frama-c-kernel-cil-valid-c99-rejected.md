# Kernel CIL: `Cabs2cil` Rejects Three Valid ISO C99 Constructs (Union Multi-Designators, VLA `sizeof` with Call, `!` on LHS of `&&`/`||` in Constant Expressions)

- **Package:** `190`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Three valid ISO C99 front-end rejections (`User Error`, exit 1; no soundness impact)
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` `438c6df4c2`
- **Affected files:** `src/kernel/internals/typing/cabs2cil.ml` (`collectInitializer`, lines 3084–3115; `doType` `Cabs.ARRAY`, lines 4781–4795; `getIntConstExp`, lines 5383–5394; `Cabs.TYPE_SIZEOF`, lines 5774–5778; `doExp` `Cabs.CALL`, lines 7065–7072; `doCondExp`, lines 7676–7731; `doPureExp`, lines 7820–7827)
- **Filing text:** [`./filing/190-kernel-cil-valid-c99-rejected-issue.md`](./filing/190-kernel-cil-valid-c99-rejected-issue.md), [`./filing/190-kernel-cil-valid-c99-rejected-mr.md`](./filing/190-kernel-cil-valid-c99-rejected-mr.md)
- **Reproducer:** [`./repro/190-kernel-cil-valid-c99-rejected.sh`](./repro/190-kernel-cil-valid-c99-rejected.sh) ([`union`](./repro/190-kernel-cil-valid-c99-rejected-union.c), [`vla`](./repro/190-kernel-cil-valid-c99-rejected-vla.c), [`lnot`](./repro/190-kernel-cil-valid-c99-rejected-lnot.c))
- **Patch:** [`./patches/190-kernel-cil-valid-c99-rejected.patch`](./patches/190-kernel-cil-valid-c99-rejected.patch)
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#206`, `#207`, `#208`

## Diagnosis

All three defects are in `src/kernel/internals/typing/cabs2cil.ml`:

1. **Union initializer with two designators rejected (`#206`):**
   - `collectInitializer` (`cabs2cil.ml:3084-3115`) aborts at line 3105 (`Can initialize only one field for union`) whenever two union slots in `CompoundPre` are populated, rather than letting the later designator override the earlier one per ISO C99 6.7.9p17–19.

2. **`sizeof` of a VLA type containing a function call rejected (`#207`):**
   - `Cabs.TYPE_SIZEOF` (`cabs2cil.ml:5774-5778`) calls `doOnlyType`, whose `Cabs.ARRAY` handler (`cabs2cil.ml:4788`) elaborates the array length with `doPureExp` (`cabs2cil.ml:7820-7827`).
   - `doPureExp` passes `CConst` to `doExp`, which aborts on `Cabs.CALL` at line 7070 (`Call to f in constant.`), even though ISO C99 6.5.3.4p2 requires evaluating the VLA size expression in `sizeof(int[f()])`.

3. **Logical negation as left operand of `&&` / `||` in an integer constant expression rejected (`#208`):**
   - In `doCondExp` (`cabs2cil.ml:7701-7709`), `Cabs.UNARY (Cabs.NOT, e1)` returns `UnOp (LNot, e, intType)` without calling `Cil.constFold true` when `asconst <> CNoConst`, unlike the default branch at lines 7727–7730.
   - `simplify_binop` (`cabs2cil.ml:7676-7687`) only short-circuits a `Const` left operand, so `!1 || 0` and `!0 && 1` remain `CEOr`/`CEAnd`, lower through a temporary `tmp`, and abort in `getIntConstExp` (`cabs2cil.ml:5387`: `Constant expression tmp has effects`).

## Formal Witness Reference

Refuted in `cil-verified/rocq/NegativeWitnesses.v` (`refute_buggy_union_multi_designator_rejected`, `refute_buggy_sizeof_vla_call_rejected`, `refute_buggy_constexpr_lnot_logic_rejected`).

## Duplicate Search

Checked [`./README.md`](./README.md) and live `pub/frama-c` (read-only `glab api` across issues and merge requests, all states, 2026-12-08) for `union initializer`, `sizeof VLA`, `integer constant expression`, `cabs2cil`: zero duplicates found.

## Verification

Verified offline (`--network=none`) in `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13, glibc 2.41, gcc 14.2.0, clang 19.1.7):

- `gcc -std=c99 -pedantic` and `clang -std=c99 -pedantic` (and `-pedantic-errors` on `lnot.c`) compile and execute all three C files with exit code `0`.
- [`./repro/190-kernel-cil-valid-c99-rejected.sh`](./repro/190-kernel-cil-valid-c99-rejected.sh) exits `1` before the patch (`RESULT: bug present (union=0, vla=0, lnot=0)`) and `0` after installing [`./patches/190-kernel-cil-valid-c99-rejected.patch`](./patches/190-kernel-cil-valid-c99-rejected.patch) (`RESULT: fixed`).
- New regression test `tests/misc/c99_union_vla_lnot.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p tests/syntax tests/misc tests/cil` and `./dev/check-files.sh -p HEAD~1` pass with zero diffs on existing oracles, both standalone and stacked with patches `187`–`189`.
