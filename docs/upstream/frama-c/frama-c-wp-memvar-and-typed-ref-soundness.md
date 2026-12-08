# WP MemVar and Typed+ref: 2D range_check, loc_compare, CREF always_initialized, and Local const valid_base Soundness Defects

- **Package:** `195`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Four soundness bugs in `MemVar` (`Typed` / `Typed+ref`) proving false `\valid`, pointer-ordering, and `\false` postconditions
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`); originally surfaced against `34.0~beta (Selenium)` in `wp-qed-verified`
- **Affected files:** `plugins/wp/src/MemVar.ml` (`load_init`, line 541; `loc_compare` / `loc_lt`, lines 626–639; `range_check`, lines 694–711, specifically line 706; `valid_base`, lines 745–755; `initialized`, lines 919 and 945; `scope_init`, line 1036; `monotonic_initialized`, line 1150; `domain`, line 1386), `plugins/wp/src/Cvalues.ml` (`always_initialized`, lines 175–176), and `plugins/wp/src/MemTyped.ml` (`Base.generate`, lines 588 and 599)
- **Filing text:** [`./filing/195-wp-memvar-and-typed-ref-soundness-issue.md`](./filing/195-wp-memvar-and-typed-ref-soundness-issue.md)
- **Reproducer:** [`./repro/195-wp-memvar-and-typed-ref-soundness.sh`](./repro/195-wp-memvar-and-typed-ref-soundness.sh) ([`2drange`](./repro/195-wp-memvar-and-typed-ref-soundness-2drange.c), [`loccmp`](./repro/195-wp-memvar-and-typed-ref-soundness-loccmp.c), [`refinit`](./repro/195-wp-memvar-and-typed-ref-soundness-refinit.c), [`constlocal`](./repro/195-wp-memvar-and-typed-ref-soundness-constlocal.c))
- **Patch:** [`./patches/195-wp-memvar-and-typed-ref-soundness.patch`](./patches/195-wp-memvar-and-typed-ref-soundness.patch) (MR text: [`./filing/195-wp-memvar-and-typed-ref-soundness-mr.md`](./filing/195-wp-memvar-and-typed-ref-soundness-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#172`, `#173`, `#174`, `#176`

## Diagnosis

All four defects live in `plugins/wp/src/MemVar.ml` on `master` (`438c6df4c2`):

1. **`MemVar.range_check` multiplies outer array dimension into inner bounds (`#172`, soundness):**
   - In `range_check` (`MemVar.ml:694–711`), when matching `Shift(te, k) :: ofs` against an array allocation `Some (e, Some n)` with `Ctypes.equal e te`, line 706 recurses with `range_check fitting cond (e, n) ofs range` instead of `(e, 1)`.
   - On `int a[3][4]`, after checking `0 <= 2 < 3`, `range_check` checks the inner range against `(int[4], 3)`, allowing 3 * 4 = 12 elements from `a[2]`. Qed therefore proves `ensures \valid(a[2] + (0..11))` valid, 8 `int`s past the end of `a`.

2. **`MemVar.loc_compare` returns `p_true` for `<` on distinct variables (`#173`, soundness):**
   - `loc_compare lcmp icmp same a b` (`MemVar.ml:626–639`) returns `p_not same` whenever `a` and `b` denote distinct `Ref`/`Val` variables (`lines 630, 632, 634`).
   - `loc_lt` (`line 637`) instantiates `same = F.p_false`, so `p_not F.p_false` simplifies to `F.p_true` for any pair of distinct variables. Qed proves `ensures &x < &y && &y < &x` valid.

3. **`Typed+ref` applies `Cvalues.always_initialized` to `CREF` formal pointer parameters (`#174`, soundness):**
   - `Cvalues.always_initialized x` (`Cvalues.ml:175–176`) returns `true` for every scalar/pointer formal parameter (`x.vformal`).
   - In `MemVar.ml`, `Val(CREF, x, ofs)` models the pointee `*x` rather than the pointer `x`, yet `load_init` (`line 541`), `initialized` (`lines 919, 945`), `scope_init` (`line 1036`), `monotonic_initialized` (`line 1150`), and `domain` (`line 1386`) all treat `CREF` variables with `Cvalues.always_initialized x` as unconditionally initialized.
   - Under `-wp-model Typed+ref`, Qed reduces `\initialized(p)` to `p_true` and proves `ensures \false` from `requires \valid(p) && !\initialized(p)`, even though WP's emitted `wp_typed_ref` hypothesis only assumes `\valid(p)`.

4. **`MemVar.valid_base` omits the `const` check on non-global variables (`#176`, soundness):**
   - `MemVar.valid_base` (`MemVar.ml:745–755`) checks `Ast_types.C.has_qualifier "const" x.vtype` only inside `if x.vglob then` (`line 748`). On the non-global `else` branch (`lines 750–755`), `CVAL` and `HEAP` return `p_bool (SALLOC.value sigma x)` regardless of `acs = RW` or `const`.
   - In contrast, `MemTyped.Base.generate` (`MemTyped.ml:588, 599`) assigns a negative base (`-x.vid - 1`) to every `const` variable, global or local.
   - Consequently, for `const int x = 1; const int *p = &x;`, WP proves both `check \valid(&x)` (via `MemVar`) and `check !\valid(p)` (via `MemTyped`) valid simultaneously.

## Formal Witness Reference

Each defect is formally refuted in `wp-qed-verified/rocq/NegativeWitnesses.v` (`refute_buggy_memvar_2d_range_check`, `refute_buggy_memvar_loc_compare_lt`, `refute_buggy_memvar_cref_always_initialized`, `refute_buggy_memvar_const_local_valid`).

## Duplicate Search

Checked [`./README.md`](./README.md) and ran read-only `glab api` searches on `pub/frama-c` (2026-12-08) across `MemVar`, `range_check`, `loc_compare`, `Typed+ref`, `always_initialized`, `2D array`, and `const local`:

- No existing issue or MR matches any of these four `MemVar` / `Typed+ref` defects.
- Close neighbors reviewed and ruled distinct: `#571`, `#635` (closed, assigns PO assertion failure in `MemVar`), `#1483` (closed, variable-analysis loop), `#2651` (closed, user loop invariant on 2D array), `#2801` (open, E-ACSL struct `\result` initialization).

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7, Alt-Ergo 2.6.4, Z3 4.13.3):

- [`./repro/195-wp-memvar-and-typed-ref-soundness.sh`](./repro/195-wp-memvar-and-typed-ref-soundness.sh) exits `1` (`RESULT: bug present (2drange=0, loccmp=0, refinit=0, constlocal=0)`).
- `python tools/upstream_audit/file_upstream.py check 195` passes with 0 errors and 0 warnings.
- **Patch verification (`438c6df4c2`, offline Docker):**
  - Patch [`./patches/195-wp-memvar-and-typed-ref-soundness.patch`](./patches/195-wp-memvar-and-typed-ref-soundness.patch) fixes all four `MemVar.ml` defects (`#172`, `#173`, `#174`, `#176`).
  - [`./repro/195-wp-memvar-and-typed-ref-soundness.sh`](./repro/195-wp-memvar-and-typed-ref-soundness.sh) transitions from exit `1` (`2drange=0, loccmp=0, refinit=0, constlocal=0`) to exit `0` (`RESULT: fixed`).
  - New regression test `plugins/wp/tests/wp_typed/memvar_soundness.i` (default and `+ref`) fails on unpatched `master` and passes with the patch.
  - Default configurations of `wp_typed`, `wp_acsl`, `wp_bts`, `wp_plugin`, and `wp` pass with zero diffs on existing oracles.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 4 file(s)`), with zero file-mode changes and LF endings.
  - Stacks cleanly via `git am --3way --keep-non-patch` with `191` and `194` (`Lint 22 file(s)`, all 6 core WP test suites passing, `repro/195-*.sh` exit `0`).
