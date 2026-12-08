# [wp] fix Qed getmatrix, MemLoader bounds, MemTyped chunk/layout/OBJ, and MemAddr ranges

- Source branch: `fix/wp-memtyped-memloader-memaddr-soundness` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/194-wp-memtyped-memloader-memaddr-soundness.patch`](../patches/194-wp-memtyped-memloader-memaddr-soundness.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #<issue>.

## Problem

Several soundness and typing defects affect Qed's multi-dimensional array simplifier and WP's typed memory model:

- In `src/lib/qed/term.ml`, `getmatrix` reverses collected index lists before invoking `builtins_get`, swapping row and column indices on multi-dimensional array loads.
- In `plugins/wp/src/MemLoader.ml`, `set_builtin_get` rewrites indexed array loads unconditionally without checking `env.index_range`, contradicting the framed-equality lemma on out-of-bounds indices and deriving false.
- In `plugins/wp/src/MemTyped.ml`, `Chunk.rank` assigns ranks 9 and 10 to both 128-bit integer chunks and floating-point chunks, causing Why3 type-mismatch failures when both appear in the same function, and `all_value_chunks` omits 128-bit integer chunks.
- In `plugins/wp/src/MemAddr.ml`, semi-infinite ranges drop the base pointer offset, and `range_set` converts half-open `LOC` intervals into closed `Vset` ranges without subtracting 1 from the upper bound, causing separated ranges to overlap.
- In `plugins/wp/src/MemTyped.ml`, `s_valid` for `\object_pointer` ignores the range length, accepting out-of-bounds pointer ranges from single-element validity.
- In `plugins/wp/src/MemTyped.ml`, `Layout.clayout` omits internal and tail struct padding and `Layout.fits` equates all pointer types, accepting incompatible struct and pointer-to-pointer casts without warning under the default Typed model.
- In `plugins/wp/src/MemTyped.ml` and `plugins/wp/src/MemAddr.ml`, integer-to-pointer conversions are not truncated to target pointer width and `phi_int_of_addr` unconditionally simplifies `int_of_addr(addr_of_int(a))` to `a`, preserving values wider than 32 bits on 32-bit targets.
- Under `Typed+cast` (documented as unsound in the WP manual), `MemTyped.cast` tags incompatible casts with a non-severe warning, marking affected goals as Stronger rather than Degenerated.

## Change

- Remove `List.rev` in `src/lib/qed/term.ml` (`getmatrix`) so `builtins_get` receives indices in row-major order as documented in `src/lib/qed/logic.ml`.
- Guard `set_builtin_get` in `plugins/wp/src/MemLoader.ml` with the instantiated `env.index_range` predicate so out-of-bounds or unconstrained symbolic accesses stay unrewritten and rely on the guarded access axiom.
- Shift float, pointer, allocation, and initialization chunk ranks in `plugins/wp/src/MemTyped.ml` to 11..15 so all 16 chunk kinds have distinct ranks, and include 128-bit integer chunks in `all_value_chunks`.
- Update `range` and `range_set` in `plugins/wp/src/MemAddr.ml` to compute semi-infinite bounds from the shifted pointer offset (plus element size minus 1 for upper-bounded ranges) and map `LOC` to the closed interval `[a, a + n - 1]`.
- Handle `OBJ` ranges in `MemTyped.valid` by checking `valid_obj` on both endpoints whenever the range is non-empty, leaving single-location checks unchanged.
- Extend `MemTyped.Layout` to record struct internal and tail padding bits using CIL field offsets and struct sizes, prevent single-field struct unwrapping when tail padding is present, and require pointed-to type compatibility when comparing pointer slots and pointer types.
- Truncate `MemTyped.loc_of_int` to `Ctypes.c_ptr` width and restrict `MemAddr.phi_int_of_addr` simplification to integers provably within pointer-width bounds.
- Mark incompatible pointer-cast warnings under `Typed+cast` (`Unsafe`) as severe (`Degenerated` rather than `Stronger`), leaving any architectural change to signed/unsigned chunk aliasing in `Typed+cast` for maintainer design.
- Add regression tests `memtyped_soundness.i`, `memtyped_chunkrank.i`, and `memtyped_int_of_addr_32.i` under `plugins/wp/tests/wp_typed/` and update the affected oracles (`loader.0`, `bug_9.0`, `bug_9.1`, and `opaque_struct.0`).

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0, Alt-Ergo 2.6.4, Z3 4.13.3) against upstream `master` at `438c6df4`:

- **Standalone reproducers:** after installing the patch, the false postconditions in `2drev.c`, `oobframed.c`, `rangeofs.c`, `objlen.c`, `tailpad.c`, and `intofaddr.c` are no longer proved valid; `chunkrank.c` proves 5/5 goals (3 by Qed, 0 Why3 errors); `ptrptr.c` now emits the incompatible pointer-cast warning for `int**` to `char**` and fails `Assigns nothing` (3/4 goals proved; the `Post-condition` stays valid only because `Typed` keeps `Mchar` and `Mint` disjoint after `Hide sub-term definition`, matching `(char *)&x`). Under `Typed+cast`, `typedcast.c` remains unsound by design of `Typed+cast` and is left for maintainer design.
- **ptests:** all three new tests fail on unpatched `master` and pass with the patch. Default configurations of `plugins/wp/tests/wp_typed`, `plugins/wp/tests/wp_acsl`, `plugins/wp/tests/wp_bts`, `plugins/wp/tests/wp_plugin`, `plugins/wp/tests/wp`, `plugins/wp/tests/wp_bytes`, `plugins/wp/tests/wp_hoare`, `plugins/wp/tests/wp_gallery`, `plugins/wp/tests/wp_store`, `plugins/wp/tests/wp_usage`, and `plugins/wp/tests/wp_region` pass cleanly (with expected oracle updates on `loader.0`, `bug_9.{0,1}`, and `opaque_struct.0`).
- **Stacking:** applies cleanly via `git am --3way --keep-non-patch` together with the companion Qed `Acst`/consequence and `MemVar` patches, and all six core WP test suites pass on the combined stack.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes.
- **Not run:** `-c qualif` suites and test suites outside `plugins/wp/tests`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducers and tests described above.
