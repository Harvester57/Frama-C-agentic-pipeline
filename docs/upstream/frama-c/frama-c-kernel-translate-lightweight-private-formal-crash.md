# Kernel Translate_lightweight: Crash on `__attribute__((private))` / `((public))` on a Formal Parameter

- **Package:** `183`
- **Tracker:** `pub/frama-c` (`[Kernel]`)
- **Severity:** Fatal crash (OCaml `Assertion failed`, exit code 125 during AST preparation)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:**
  - `src/kernel/internals/typing/translate_lightweight.ml` (`annotateFunFromDeclspec.annotate_var`, lines 88–108)
- **Filing text:** [`./filing/183-kernel-translate-lightweight-private-formal-crash-issue.md`](./filing/183-kernel-translate-lightweight-private-formal-crash-issue.md)
- **Reproducer:** [`./repro/183-kernel-translate-lightweight-private-formal-crash.sh`](./repro/183-kernel-translate-lightweight-private-formal-crash.sh) ([`183-kernel-translate-lightweight-private-formal-crash.c`](./repro/183-kernel-translate-lightweight-private-formal-crash.c))
- **Patch:** none (draft issue package; from `Frama-C-verification` GH `#180` in `dropin-integration/`)

## Diagnosis

In `src/kernel/internals/typing/translate_lightweight.ml` (lines 89–95), `annotateFunFromDeclspec.annotate_var` iterates over the attributes of every formal parameter and calls `Logic_env.find_all_logic_functions name`. If a single entry `p` is found, line 94 asserts `List.length p.l_profile = List.length(args) + 1` and line 105 constructs `Papp(p, labels, term_of_var v :: args)`.

Because Eva's taint/secure-flow support registers 0-ary logic constants named `private` and `public`, `find_all_logic_functions` returns `[p]` with `List.length p.l_profile = 0` whereas `List.length args + 1 = 1`, crashing the kernel before any analysis begins.

## Proposed Fix

Guard the lookup in `annotate_var` so only predicates (`p.l_type = None`) with `List.length p.l_profile = List.length args + 1` and `List.length p.l_labels <= 1` are translated as lightweight annotations; ignore all other attributes (`raise Not_found`).

## Duplicate Search

Checked [`./README.md`](./README.md) and [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv); zero duplicates found.

## Verification

Verified offline in both `framac-analysis:latest` (`34.0~beta`) and `framac-dropin-src:local` (`master` `438c6df4`):

- Both images abort with `Unexpected error (File "src/kernel/internals/typing/translate_lightweight.ml", line 94, characters 15-21: Assertion failed)` (exit code 125) on both `private` and `public`.
- `183-kernel-translate-lightweight-private-formal-crash.sh` exits 1 on `master` `438c6df4`.
