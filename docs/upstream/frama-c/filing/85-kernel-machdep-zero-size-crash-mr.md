# [kernel] validate positive type sizes and alignments in YAML machdeps

- Source branch: `fix/kernel-machdep-zero-size-crash` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/85-kernel-machdep-zero-size-crash.patch`](../patches/85-kernel-machdep-zero-size-crash.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

`Machdep.mach_of_yaml` (`src/kernel/internals/runtime/machdep.ml`) did not validate that concrete scalar and pointer type sizes and alignments are strictly positive. Loading a custom YAML machdep with `sizeof_int: 0` or `sizeof_long: -1` crashed Frama-C in `Machdep.max_val` with an uncaught `Z.shift_left` exception (exit 125), while `alignof_ptr: 0` was accepted silently.

## Reproducer

Reproduces identically on master (438c6df4) and 34.0~beta:

```c
/* empty.c */
int main(void) {
  return 0;
}
```

```sh
sed 's/^sizeof_int: .*/sizeof_int: 0/' "$(frama-c -print-share-path)/machdeps/machdep_x86_64.yaml" > zero_int.yaml
frama-c -no-autoload-plugins -machdep zero_int.yaml empty.c
```

- **Before:** crashes with exit 125 (`Unexpected error (Invalid_argument("Z.shift_left: count argument must be positive"))`). Setting `alignof_ptr: 0` exits 0 silently.
- **Expected / after:** exits 1 with a clean user error (`Error during machdep parsing: Field sizeof_int must be strictly positive (got 0)`).

## Change

- Added `validate_mach` in `src/kernel/internals/runtime/machdep.ml` checking that the 16 concrete scalar/pointer size and alignment fields (short, int, long, longlong, ptr, float, double, longdouble) are strictly positive, and bound it after `mach_of_yaml` so `File.get_machdep` emits a clean user error.
- Left optional/sentinel fields (void, fun, aligned, max_align_t, max_extended_alignment, and gcc_alignof fields) unrestricted so all shipped machdeps (including MSVC with `sizeof_void: 0`) remain valid.
- Extended Cram test `tests/misc/machdep.t/run.t` with 3 regression cases (zero int size, negative long size, and zero pointer alignment). No existing oracle changes.

## Testing

All on Debian GNU/Linux 13 (trixie; OCaml 5.5, glibc 2.41, gcc 14.2.0), verified on upstream master (438c6df4, originally drafted on 189053d4a2):

- **Cram test on master (438c6df4):** `dune runtest tests/misc/machdep.t` passes cleanly.
- **New Cram test on unpatched master:** fails with exit 125 / silent exit 0; passes with the patch.
- **ptests suites:** `tests/misc` passes with zero diffs on existing oracles.
- **Standalone reproducer (3 cases):** flips from 3 of 3 failing to 3 of 3 exiting 1 with clean user errors.
- **Lint:** `./dev/check-files.sh -p HEAD~1` is clean (2 files).
- **Not run:** suites outside `tests/misc` (all shipped machdeps satisfy positivity).

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
