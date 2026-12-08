# [eva] builtins: round up offset bound in Builtins_string.read_exact_char

- Source branch: `fix/eva-builtins-string-read-exact-char` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/156-eva-builtins-string-read-exact-char.patch`](../patches/156-eva-builtins-string-read-exact-char.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Closes #<issue>.

## Problem

In `plugins/eva/src/domains/cvalue/builtins_string.ml`, `read_exact_char` truncated `offset` at `Z.max (the_max_int from) (pos_min_int offset)` with `Rle`, dropping periodic matching offsets strictly above `max(from)` when `max(from)` was not congruent to `offset`. This caused `strlen`, `strnlen`, `strchr`, `memchr`, and ACSL `strlen` to drop valid concrete results and prove false assertions valid. In addition, the non-singleton length bound used `Rlt` with `Z.max start_length modu`, dropping `start_length` itself whenever `start_length >= modu`.

## Change

- In `plugins/eva/src/domains/cvalue/builtins_string.ml`, guard against singleton offsets (where `Ival.min_max_r_mod` can report `modu = 0` for `{0}`) and round `min` up to the smallest congruent offset with `Z.round_up_to_r` before applying `backward_comp_left Rle`.
- Replace the non-singleton length cap `Rlt ... (Z.max start_length modu)` with `Rle ... (Z.max start_length (Z.pred modu))`.
- Add regression test `plugins/eva/tests/builtins/string_periodic.c` and its oracles across default, `-eva-ilevel 2`, and `-machdep gcc_x86_64` configurations.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer:** fails before on both `master` `438c6df4` and 34.0~beta (`res_strchr_a` drops `&a[3]`, `res_strlen_c` drops 8, `res_strlen_b` collapses to `{0}` under `-eva-ilevel 2`, `res_strlen_128` collapses to `{0}` on `gcc_x86_64`, exit 1); passes after installing the patch (all missing concrete values restored, exit 0).
- **ptests:** `./dev/test.sh -p plugins/eva/tests/builtins/string_periodic.c` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/eva/tests/builtins` and `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on existing oracles (with the companion `builtins_memory.ml` and `builtins_string.ml` fixes stacked).
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** test suites outside `plugins/eva/tests/builtins` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and tests described above.
