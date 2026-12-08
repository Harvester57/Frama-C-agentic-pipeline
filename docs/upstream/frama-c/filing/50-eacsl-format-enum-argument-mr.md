# [e-acsl] handle enum arguments and enum pointers in --validate-format-strings

- Source branch: `fix/eacsl-format-enum-argument` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/50-eacsl-format-enum-argument.patch`](../patches/50-eacsl-format-enum-argument.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

With `-e-acsl-validate-format-strings`, `Functions.Libc.get_printf_argument_str` in `plugins/e-acsl/src/libraries/functions.ml` puts enum types in the unreachable `assert false` branch at line 156. Because `default_argument_promotion` in `cabs2cil.ml` preserves `TEnum`, passing any enum value (variable, typedef enum, or enum bit-field) to printf-family functions crashes Frama-C with an assertion failure.

In the same function, `get_pkind_str` does not handle enum types either, so passing a pointer to an enum (such as `&e` for `%n` on a signed enum, or a mismatched pointer directive) aborts E-ACSL with an internal error.

## Reproducer

Host headers on Debian 13 (glibc 2.41, gcc 14.2.0); reproduces on master (438c6df4) and 34.0~beta:

```c
/* enum_printf.c */
#include <stdio.h>
enum Color { RED = 0, GREEN = 1 };
enum Err { ERR_FAIL = -1, ERR_OK = 0 };
int main(void) {
  enum Color c = GREEN;
  enum Err e = ERR_FAIL;
  printf("%u %d\n", c, e);
  return 0;
}
```

```c
/* enum_ptr.c */
#include <stdio.h>
enum Err { ERR_FAIL = -1, ERR_OK = 0 };
int main(void) {
  enum Err e = ERR_OK;
  printf("hi%n\n", &e);
  return e != 2;
}
```

```sh
e-acsl-gcc -q -c -M -G gcc --validate-format-strings -o m.c -O m enum_printf.c && ./m.e-acsl
e-acsl-gcc -q -c -M -G gcc --validate-format-strings -o mp.c -O mp enum_ptr.c && ./mp.e-acsl
```

- **Before:** enum_printf.c crashes during instrumentation with `Unexpected error (File "plugins/e-acsl/src/libraries/functions.ml", line 156, characters 33-39: Assertion failed)`. enum_ptr.c aborts with `[e-acsl] Failure: unexpected argument type in printf: type enum Err of arg & e`.
- **Expected / after:** both files instrument, compile, and exit 0 (printing 1 -1 and setting e to 2), while mismatched directives on enum arguments or pointers instrument cleanly and abort at run time.

## Change

- In `plugins/e-acsl/src/libraries/functions.ml`: map enum arguments through their underlying integer kind in `param_str`, and make `get_pkind_str` recurse on the underlying integer type for enum pointers (matching `interval_utils.ml`).
- Added regression test `plugins/e-acsl/tests/format/printf_enum.c` (14 sub-tests covering valid and mismatched enum values and pointers, plus 3 oracles). No existing oracle changes.

Interaction with open merge requests: stacks cleanly with !48 (#2819) via `git am --3way` in either order (if !48 lands first, the packed-enum line in `gen_printf_enum.0.c` updates to `"dCC"`). If !28 (#2797) lands first, `gen_printf_enum.0.c` needs regenerating for `utils/signalled.h`.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **ptests on master (438c6df4):** `./dev/test.sh -p plugins/e-acsl/tests/format/printf_enum.c` passes cleanly.
- **New test on unpatched master:** fails in both default and dev configurations (`functions.ml:156: Assertion failed`); passes in both with the patch (14/14 sub-tests).
- **ptests suites:** full `plugins/e-acsl` default suite and `plugins/e-acsl/tests/format` in dev pass with zero diffs on existing oracles, and stack cleanly with !48 in both orders.
- **Standalone reproducer (12 cases):** flips from 12 of 12 failing during instrumentation to 12 of 12 passing.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (5 files).
- **Not run:** 32-bit targets and suites outside E-ACSL.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
