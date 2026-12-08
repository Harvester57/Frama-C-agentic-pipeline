# [eva] taint: taint full valid buffer suffix for -eva-taint-auto char/void pointers

- Source branch: `fix/eva-taint-auto-arg-buffer-size` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/150-eva-taint-auto-arg-buffer-size.patch`](../patches/150-eva-taint-auto-arg-buffer-size.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

Under `-eva-taint-auto`, `TransferSingleTaint.arg_to_zone` computed the zone to taint using `Bit_utils.sizeof_pointed arg.formal.vtype`. For `char *` and `void *` buffer parameters of `fgets`, `gets`, `fgets_unlocked`, `fread`, `fread_unlocked`, `read`, and `scanf`/`fscanf` string conversions, `sizeof_pointed` returned 8 bits (1 byte, plus a `using size of 'void'` warning for `void *`), leaving bytes 1 through N-1 of the destination buffer untainted.

## Change

- Add `buffer_zone` and `is_buffer_ptr` in `TransferSingleTaint` so `char *` and `void *` arguments taint from the minimum valid write offset through the upper bound of `Base.valid_range (Base.validity base)` for each pointed base, while keeping `Bit_utils.sizeof_pointed` for typed scalar pointers such as `int *` in `scanf("%d", ...)`.
- Add regression test `plugins/eva/tests/value/taint_auto_buffer.c` and its oracle.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`buf[1]` proved untainted, exit 1); passes after installing the patch (both `buf[0]` and `buf[1]` reported unknown, exit 0).
- **ptests:** `./dev/test.sh plugins/eva/tests/value/taint_auto_buffer.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh plugins/eva/tests/value` and `./dev/test.sh plugins/eva/tests/secure_flow` pass with zero unintended oracle diffs.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes with zero file-mode changes.
- **Not run:** test suites outside `plugins/eva/tests/value` and `plugins/eva/tests/secure_flow`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
