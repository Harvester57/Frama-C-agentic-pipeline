# [kernel] type multi-character constants as int in Cil.interpret_character_constant

- Source branch: `fix/kernel-multichar-const-type` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/62-kernel-multichar-const-type.patch`](../patches/62-kernel-multichar-const-type.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Cil.interpret_character_constant` (`src/kernel/services/ast_queries/cil.ml`) typed multi-character constants as unsigned long or unsigned long long instead of `int`, violating ISO C11 6.4.4.4p10. On x86_64, `sizeof('ab')` evaluated to 8 instead of 4, `_Generic` selected unsigned long, `('ab' - 30000) < 0` wrapped unsigned to 0, and a 4-byte constant evaluated to 4294967295ULL instead of -1. Multi-character constants below 256 (such as `'\0\200'`) were also misclassified as single-character `CChr`.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* multichar_const_type.c */
int main(void) {
  int lt = ('ab' - 30000) < 0;
  int sz = sizeof('ab');
  int cmp4 = ('\377\377\377\377' < 0);
  long long hi4 = '\377\377\377\377';
  int gen = _Generic('ab', int: 1, unsigned long: 2, default: 0);
  int c0 = '\0\200';
  //@ check t1: lt == 1;
  //@ check t2: sz == sizeof(int);
  //@ check t3: cmp4 == 1;
  //@ check t4: hi4 == -1;
  //@ check t5: gen == 1;
  //@ check t6: c0 == 128;
  return 0;
}
```

```sh
frama-c -eva multichar_const_type.c
```

- **Before:** `-print` emits unsigned long and unsigned long long literals, `_Generic` selects 2, and Eva marks all 6 checks invalid.
- **Expected / after:** multi-character constants have type `int` (matching ISO C11 and gcc), and Eva proves all 6 checks valid.

## Change

- In `src/kernel/services/ast_queries/cil.ml` (`interpret_character_constant`): emit `CChr` only for single-element character lists below 256. For multi-character constants, truncate to `IInt` via `truncateInteger64` and return int type.
- Added regression test `tests/syntax/multichar_const_type.c` (plus oracle) and updated the single affected line in `tests/syntax/oracle/define_string_logic_pp_bts2101.0.res.oracle` (32-bit int truncation of a multi-character literal instead of 64-bit unsigned long long).

Stacks cleanly via `git am --3way` with sibling `cil.ml` fixes (!71, !72, and `fix/kernel-char-const-unsigned-machdep`).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/syntax/multichar_const_type.c tests/syntax/define_string_logic_pp_bts2101.c` passes cleanly.
- **New test on unpatched master:** fails on all 6 checks; passes with the patch.
- **ptests suites:** the spec, syntax, and cil test suites pass (with only the expected 1-line oracle update above).
- **Standalone reproducer (2 checks):** flips from 2 of 2 failing to passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** suites outside spec, syntax, and cil.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
