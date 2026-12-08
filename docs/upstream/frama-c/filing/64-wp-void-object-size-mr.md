# [wp] size void objects as char instead of int

- Source branch: `fix/wp-void-object-size` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/64-wp-void-object-size.patch`](../patches/64-wp-void-object-size.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Ctypes.object_of` (`plugins/wp/src/ctypes.ml:285-289`) already maps `TPtr TVoid` (`void *`) to `C_pointer Cil_const.charType` (1-byte `char *`), so `MemTyped` already treats `void *` as `sint8*`. However, lines 316-318 mapped `TVoid` itself to `C_int (c_int IInt)` (`sizeof(int)` bytes: 4 on 32/64-bit targets, 2 on `x86_16`). As a result:

- in the default `Typed` model, `\block_length(p)` on `void *p = buf` (`char buf[8]`) scaled by `sizeof(int)`, proving `\block_length(p) == 32` while leaving `\block_length(p) == 8` unproved;
- in the `Bytes` model, pointer shifts (`p + 4`) and pointer differences (`q - p`) on `void *` stepped by `sizeof(int)`, proving `(char *)(p + 4) == buf + 16`, `q - p == 1`, and false assertions on Frama-C's `mempcpy` contract (`share/libc/string.h:148`).

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
char buf[8];

void bl_test(void) {
  void *p = buf;
  //@ check bl_true:  \block_length(p) == 8;
  //@ check bl_false: \block_length(p) == 32;
}

void bytes_test(void) {
  void *p = buf;
  void *q = buf + 4;
  //@ check sh_true:    (char *)(p + 4) == buf + 4;
  //@ check sh_false:   (char *)(p + 4) == buf + 16;
  //@ check diff_true:  q - p == 4;
  //@ check diff_false: q - p == 1;
}
```

```sh
frama-c -wp -wp-prover alt-ergo -wp-fct bl_test repro.c
frama-c -wp -wp-model Bytes -wp-prover alt-ergo -wp-fct bytes_test repro.c
```

- **Before:** WP proves `bl_false`, `sh_false`, and `diff_false` Valid while leaving `bl_true`, `sh_true`, and `diff_true` unproved (and proves `(char *)r == d + 8` after `mempcpy(d, s, 2)` under `-wp-model Bytes`).
- **Expected / after:** WP proves `bl_true`, `sh_true`, and `diff_true` Valid and leaves the false checks unproved.

## Change

`plugins/wp/src/ctypes.ml` (1 line changed):

- Map `| TVoid -> ... C_int (c_char ())` instead of `C_int (c_int IInt)`, consistent with `TPtr TVoid` at line 287 and GNU C `sizeof(void) == 1`.

New test `plugins/wp/tests/wp_acsl/void_object.i` (3 runs, 3 oracles): `Typed` `\block_length(void *)` on `x86_64`, `Bytes` `void *` shift and pointer difference, and `Typed` `\block_length(void *)` on `x86_16`.

No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5, gcc 14.2.0, Alt-Ergo 2.6.4), verified on upstream `master` at `28dbd8c23b` (originally drafted on `189053d4a2`):

- **ptests on `master` `28dbd8c23b`:** `./dev/test.sh -p plugins/wp/tests/wp_acsl` passes cleanly with zero diffs on existing oracles.

- **Reproducer (`Typed` `\block_length`, `Bytes` shift and `q - p`, `x86_16` `\block_length`, `Bytes` `mempcpy`):**
  - Before (stock `master` `189053d4a2` and stock `34.0~beta`): 4 of 4 cases fail.
  - After (patched `master`): 4 of 4 cases pass (`RESULT: fixed`).
- **New test on unpatched `master`:** `plugins/wp/tests/wp_acsl/void_object.i` fails on unpatched `master` and passes with the patch.
- **ptests, default configuration:** `./dev/test.sh -p plugins/wp` passes with zero existing oracle diffs.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 5 file(s)`).
- **Not run:** `make default-tests` outside `plugins/wp` and the WP `qualif` configuration (offline cache).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
