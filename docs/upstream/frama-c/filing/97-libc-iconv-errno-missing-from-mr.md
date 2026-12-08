# [libc] iconv.h: fix missing \from and broken assigns clauses

- Source branch: `fix/libc-iconv-errno-missing-from` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `28dbd8c23b`. Patch: [`../patches/97-libc-iconv-errno-missing-from.patch`](../patches/97-libc-iconv-errno-missing-from.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `share/libc/iconv.h`, all three declarations (`iconv`, `iconv_close`, and `iconv_open`) have
bare `assigns errno;` clauses without a `\from` part, which aborts Eva with a deferred
`[eva:assigns:missing]` user error. In addition, `iconv` and `iconv_close` omit `assigns \result`,
and `iconv` has two further specification defects: unparenthesized `*outbuf[0 .. *outbytesleft-1]`
and `*inbuf[0 .. *inbytesleft-1]` bind subscripting tighter than dereference (leaving all output
bytes past index 0 unassigned), and the four updated in-out arguments are missing from `assigns`.

## Reproducer

`repro.c` (reproduces identically on `master` `28dbd8c23b` and `34.0~beta`):

```c
#include <iconv.h>
#include <stddef.h>

int main(void) {
  iconv_t cd = iconv_open("UTF-8", "ISO-8859-1");
  if (cd == (iconv_t)-1) return 1;
  char src[4] = "abc", dst[8];
  char *in = src, *out = dst;
  size_t inleft = 3, outleft = sizeof(dst);
  size_t r = iconv(cd, &in, &inleft, &out, &outleft);
  size_t written = sizeof(dst) - outleft;
  int c = iconv_close(cd);
  return (r == (size_t)-1 || c == -1 || written == 0) ? 1 : 0;
}
```

```sh
frama-c -eva repro.c
```

- **Before:** aborts Eva with three `[eva:assigns:missing]` user errors (`assigns __fc_errno;`), leaves `dst[1..7]` uninitialized, leaves `in`/`out`/`inleft`/`outleft` unchanged (`written == 0`), and reports `__retres ∈ {1}` (making the normal exit-0 path unreachable).
- **Expected / after:** exits 0 with no `assigns:missing` errors, assigns all bytes of `dst[0..7]` and all four in-out arguments, and keeps both return values 0 and 1 reachable.

## Change

**`share/libc/iconv.h`:**

- Updates `iconv_open` to assign both the return value and `errno` indirectly from non-negative
  slices of both encoding-name strings, following `mqueue.h` and `dlfcn.h`.
- Names the `iconv_close` parameter `cd` (matching POSIX) and assigns both the return value and
  `errno` indirectly from `cd`, preserving the existing return-value postcondition.
- Fixes `iconv` by parenthesizing the input and output buffer slices, assigning all updated in-out
  pointers and remaining-byte counters along with the return value and `errno`, and structuring the
  contract into three complete, disjoint POSIX behaviors (normal conversion, shift-state flush to an
  output buffer, and shift-state reset). Each buffer-updating behavior bounds the updated pointers
  and byte counts and ensures initialization of the written output prefix, preventing garbled mixes
  in Eva while keeping WP consistent.

**New test `tests/libc/iconv_h.c` and its oracle:**

- Exercises `iconv_open`, normal `iconv` conversion (including pointer/counter checks), shift-state
  flushing with both a null `inbuf` and a pointer to null, shift-state reset with all null buffer
  pointers, zero-length input conversion, and `iconv_close`.

## Testing

Validated on a fresh build of `master` `28dbd8c23b` (originally drafted on `382121def1`; Debian 13, OCaml 5.5.2, gcc 14.2.0, glibc 2.41):

- **ptests on `master` `28dbd8c23b`:** `tests/libc` passes cleanly with zero diffs on existing oracles.

- **Reproducer:** fails before on both `382121def1` and 34.0~beta (exit 1; all 3 checks fail);
  passes after installing the patch (exit 0; `RESULT: fixed`).
- **New test on unpatched `master`:** `tests/libc/iconv_h.c` fails on unpatched `master` and passes
  with the patch; it also compiles and runs cleanly with `gcc -Wall -Wextra -Werror`.
- **ptests, default configuration:** `./dev/test.sh -p tests/libc` passes completely (including
  `fc_libc` and all libc header/convention checks) with zero diffs on existing oracles.
- **WP spot check:** running `-wp -wp-rte -wp-smoke-tests` on the reproducer proves all 26 goals
  with 8/8 smoke tests passing; running it on `tests/libc/iconv_h.c` passes all 15/15 smoke tests.
- **`./dev/check-files.sh -p HEAD~1`:** passes (`Lint 3 file(s)` and header checks clean).
- **Not run:** unrelated plugin test suites outside `tests/libc`.

The analysis and fix were prepared with LLM assistance (Antigravity / Gemini); I reviewed them and
ran the reproducer and tests described above.
