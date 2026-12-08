# [kernel] respect Machine.char_is_unsigned in Cil.charConstToInt

- Source branch: `fix/kernel-char-const-unsigned-machdep` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/61-kernel-char-const-unsigned-machdep.patch`](../patches/61-kernel-char-const-unsigned-machdep.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Cil.charConstToInt` (`src/kernel/services/ast_queries/cil.ml`) unconditionally sign-extended character constants with byte values 128..255 to -128..-1, ignoring whether plain char is unsigned on the active machdep (such as `ppc_32`). On unsigned-char machdeps, `'\377'` evaluated to -1 while `(char)255` and `"\377"[0]` evaluated to 255, contradicting ISO C11 6.4.4.4p10 and `gcc -funsigned-char` and turning live comparisons false.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* char_const_unsigned.c */
int main(void) {
  int h = '\377';
  char c = 255;
  char a[] = "\377";
  int eq = (a[0] == '\377');
  int sz = sizeof(char[('\377' > 0) ? 2 : 1]);
  //@ check h1: h == 255;
  //@ check h2: h == c;
  //@ check h3: '\377' == 255;
  //@ check h4: eq == 1;
  //@ check h5: sz == 2;
  return 0;
}
```

```sh
frama-c -machdep ppc_32 -eva char_const_unsigned.c
```

- **Before:** folds sz to `sizeof(char [1])` and Eva marks all 5 checks invalid.
- **Expected / after:** `'\377'` evaluates to 255 on `ppc_32`, sz is 2, and Eva proves all 5 checks valid.

## Change

- In `src/kernel/services/ast_queries/cil.ml` (`charConstToInt`): check `Machine.char_is_unsigned () || c' < 128` before sign-extending `c' - 256`.
- Added regression test `tests/syntax/char_const_unsigned.c` (2 oracles: ppc_32 and x86_64 control). No existing oracle changes.

Stacks cleanly via `git am --3way` with sibling `cil.ml` fixes (!71, !72, and `fix/kernel-multichar-const-type`).

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p tests/syntax/char_const_unsigned.c` passes cleanly.
- **New test on unpatched master:** fails under `-machdep ppc_32`; passes with the patch.
- **ptests suites:** the spec, syntax, and cil test suites pass with zero diffs on existing oracles.
- **Standalone reproducer (2 checks):** flips from 2 of 2 failing to passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (4 files).
- **Not run:** suites outside spec, syntax, and cil.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
