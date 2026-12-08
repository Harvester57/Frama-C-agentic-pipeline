# Eva Global Initialization: Non-First Volatile Union Members, `-lib-entry` `const` Union Overwrite, and `fc_mutable` `StrInit` Crash

- **Package:** `165`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bugs (two false `Valid` assertions) and internal error crash (`Self.fatal`, exit code 4), all in `plugins/eva/src/engine/initialization.ml`
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/engine/initialization.ml` (`initialize_var_zero_or_volatile`, lines 206–210; `initialize_var_not_lib_entry`, lines 231–234; `apply_cil_const_initializer`, lines 249–270; `initialize_var_lib_entry`, lines 296–308; `is_fully_const`, lines 371–374)
- **Filing text:** [`./filing/165-eva-init-union-volatile-lib-entry-issue.md`](./filing/165-eva-init-union-volatile-lib-entry-issue.md)
- **Reproducer:** [`./repro/165-eva-init-union-volatile-lib-entry.sh`](./repro/165-eva-init-union-volatile-lib-entry.sh) ([`165-eva-init-union-volatile-lib-entry-volatile.c`](./repro/165-eva-init-union-volatile-lib-entry-volatile.c), [`165-eva-init-union-volatile-lib-entry-const.c`](./repro/165-eva-init-union-volatile-lib-entry-const.c), [`165-eva-init-union-volatile-lib-entry-mutable.c`](./repro/165-eva-init-union-volatile-lib-entry-mutable.c))
- **Patch:** none (draft issue package only)

## Diagnosis

All three defects live in `plugins/eva/src/engine/initialization.ml` and stem from assuming that `Cil.makeZeroInit`, `Cil.foldLeftCompound`, and `Ast_types.C.is_const` respect union member overlap and the `fc_mutable` attribute:

1. **Non-first `volatile` union member skipped during zero-initialization (`initialization.ml:206-210, 231-234`):**
   - For `union U { char c; volatile int i; }; union U u;`, `initialize_var_not_lib_entry` checks `Ast_types.C.is_volatile vi.vtype` at line 232 (which returns `true` because `is_volatile` traverses all union members) and enters `initialize_var_zero_or_volatile` (line 234).
   - However, `initialize_var_zero_or_volatile` (line 208) calls `Cil.makeZeroInit ~loc vi.vtype`, which for a union emits a `CompoundInit` for only the first named member (`char c`).
   - `apply_eva_initializer ~top_volatile:true` never visits the second member `volatile int i`, leaving `u` initialized to `{0}` instead of `[--..--]`. Consequently, reading `int r = u.i;` evaluates to `{0}` and `/*@ assert r == 0; */` is proved `Valid`.
   - Reordering the union members to `union U2 { volatile int i; char c; };` causes `Cil.makeZeroInit` to pick `volatile int i`, and Eva initializes `u2` to `[--..--]` as expected.

2. **`-lib-entry` pins a `const` union member over an overlapping mutable sibling (`initialization.ml:249-270, 296-308`):**
   - For `union U { const int a; int b; }; union U u = { 42 };` under `-lib-entry`, `u` is not `is_fully_const` (so it enters `initialize_var_lib_entry`, lines 384–385) and is initialized to `Top` via `initialize_variable_using_type`.
   - Then line 296 tests `Ast_types.C.is_const vi.vtype` (which returns `true` because member `a` is `const`) and calls `apply_cil_const_initializer` (line 307).
   - `apply_cil_const_initializer` writes `42` into `u.a`, overwriting the same storage occupied by the mutable sibling `u.b`.
   - Under `-lib-entry`, a caller may legally mutate `u.b = 99` before invoking `main`, so `u.b` can hold any `int`. Pinning `u{.a; .b}` to `{42}` unsoundly proves `/*@ assert r == 42; */` `Valid`.

3. **`-lib-entry` `Self.fatal` crash on `const` `fc_mutable` char array with `StrInit` (`initialization.ml:296-308, 371-374`):**
   - For `typedef char __attribute__((fc_mutable)) mchar; const mchar s[4] = "abc";` under `-lib-entry`:
     - `is_fully_const` (lines 371–374) returns `false` because `Ast_types.C.has_attribute_memory_block frama_c_mutable vi.vtype` is `true`, so `initialize_global_variable` (line 384) routes `s` to `initialize_var_lib_entry`.
     - Inside `initialize_var_lib_entry`, line 296 tests `Ast_types.C.is_const vi.vtype` (without checking `fc_mutable`), which returns `true`.
     - Matching `init` hits `Some (Cil_types.StrInit _)` at lines 301–305, where the comment assumes `(* A char array cannot be partially const. *)` and aborts with `Self.fatal "Initializer StrInit for variable %a, which is not a char array"` (exit code 4).

## Proposed Fixes

1. **Non-first volatile union members:** In `initialize_var_zero_or_volatile`, traverse all union members (not just the first field emitted by `Cil.makeZeroInit`) and call `initialize_top_volatile` on any member (or nested subobject) carrying a `volatile` qualifier, or handle unions directly in a type-driven zero-or-volatile initializer.
2. **`-lib-entry` `const` union members:** In `apply_cil_const_initializer`, do not apply a `const` initializer to a union member whose byte range overlaps a non-`const` (or `fc_mutable`) sibling member (skip `CompoundInit` when `typ` is a union containing any mutable member, or only apply the initializer when the entire union is immutable).
3. **`const` `fc_mutable` `StrInit`:** In `initialize_var_lib_entry`, guard line 296 against `fc_mutable` (or handle `Some (Cil_types.StrInit _)` without calling `Self.fatal` when the element type has `fc_mutable`, since every element is mutable and already initialized to generic values by `initialize_variable_using_type`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for `makeZeroInit`, `StrInit`, `fc_mutable`, and `volatile` union initialization; zero matching issues found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta (Selenium)`) and `framac-master-audit:438c6df4` (`35.0~~dev (Bromine)`, `master` at `438c6df4`):

- `gcc -std=c99 -Wall -Wextra -Werror` compiles both `165-eva-init-union-volatile-lib-entry-volatile.c` and `165-eva-init-union-volatile-lib-entry-const.c` cleanly.
- `165-eva-init-union-volatile-lib-entry.sh` exits 1 on both `34.0~beta` and `master` `438c6df4`, reproducing all three defects (`vol_ok=0, const_ok=0, mut_ok=0`).
