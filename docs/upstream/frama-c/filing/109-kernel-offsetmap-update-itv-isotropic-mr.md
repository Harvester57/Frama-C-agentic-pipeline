# [kernel] topify partially overwritten slices on weak isotropic offsetmap updates

- Source branch: `fix/kernel-offsetmap-update-itv-isotropic` on the fork of `pub/frama-c`; target branch `master`.
- Based on: `438c6df4`. Patch: [`../patches/109-kernel-offsetmap-update-itv-isotropic.patch`](../patches/109-kernel-offsetmap-update-itv-isotropic.patch)

<!-- Everything below this line is the merge request description. -->

Before submitting the merge request, please confirm (by adding a X in the [ ]):

- [ ] you contributed to Frama-C as prescribed in the [instructions](https://git.frama-c.com/pub/frama-c/-/blob/master/CONTRIBUTING.md).
- [ ] if the size of the PR requires it, you have signed the
  [Contributor Licensing Agreement](https://git.frama-c.com/pub/frama-c/-/blob/master/CLA.md)

Related to #2832.

## Problem

In `src/kernel/services/abstract_interp/offsetmap.ml` (lines 1666 and 1683), `update_itv_with_rem`
skips topification on weak (`exact = false`, `once = false`) writes of an isotropic value whenever
`size > write_max - new_offset`:

1. `new_node_size = write_max -~ new_offset` is off by one (`length - 1`), so an 8-bit slice
   straddling a byte boundary (`[4..11]`) satisfies `8 > 7`.
2. Even when a slice is strictly narrower than `size` (such as a 7-bit bitfield at `[4..10]` under
   8-bit writes at `0, 16, ...`), a write at `offset + k * size` can overwrite only part of the
   slice and leave the remaining bits untouched, producing concrete mixed bit patterns outside
   `V.join v_node v`. Under default `frama-c -eva` with zero alarms, Eva proves false assertions
   Valid on standard ISO C99 bitfields that concretely violate them under gcc.
3. In `update_aux_tr_offsets` (lines 1833-1843), when `period mod size <> 0` exceeds `plevel`, `v`
   is topified but the original `size` is still passed to `update_itv`, treating misaligned writes
   as `size`-aligned even when an existing node holds a non-isotropic pointer.

## Reproducer

`repro.c` (reproduces identically on `master` `438c6df4` and 34.0~beta):

```c
#include <stdint.h>

struct S8 {
  unsigned int a : 4;
  unsigned int b : 8;
  unsigned int c : 4;
};

struct S7 {
  unsigned int a : 4;
  unsigned int b : 7;
  unsigned int c : 5;
};

volatile unsigned int k;

int main(void) {
  union {
    struct S8 s;
    uint8_t bytes[512];
  } u8 = { .bytes = {0} };
  u8.s.b = 0xffu;
  unsigned int idx = k;
  if (idx <= 250u) {
    u8.bytes[2u * idx] = 0;
  }
  unsigned int v8 = u8.s.b;
  /*@ assert v8 == 0u || v8 == 255u; */

  union {
    struct S7 s;
    uint8_t bytes[512];
  } u7 = { .bytes = {0} };
  u7.s.b = 0x7fu;
  if (idx <= 250u) {
    u7.bytes[2u * idx] = 0;
  }
  unsigned int v7 = u7.s.b;
  /*@ assert v7 == 0u || v7 == 127u; */

  return (v8 == 240u && v7 == 112u) ? 0 : 1;
}
```

```sh
frama-c -eva repro.c
gcc -Wall -Wextra repro.c -o repro && ./repro
```

- **Before:** `frama-c -eva repro.c` reports 0 alarms and proves both assertions Valid
  (`v8 ∈ {0; 255}`, `v7 ∈ {0; 127}`), while `./repro` exits 0 with `v8 == 240u` and `v7 == 112u`.
- **Expected / after:** `frama-c -eva repro.c` topifies both straddling bitfields and reports
  `0 valid, 2 unknown`.

## Change

- In `src/kernel/services/abstract_interp/offsetmap.ml`:
  - Replace `new_node_size` / `size >~ new_node_size` in `update_itv_with_rem` with
    `same_write_slot ()`, checking `Z.equal (Z.ediv (new_offset -~ offset) size)
    (Z.ediv (write_max -~ offset) size)` so topification is skipped for `once = false` only when
    the slice lies entirely inside a single `size`-aligned write slot (preserving exact precision for
    aligned sub-slices).
  - In `update_aux_tr_offsets`, pass `Z.one` as the write size alongside the topified value when
    `period mod size <> 0` (matching `Tr_offset.Overlap`).
- Add regression tests `tests/misc/offsetmap_update_itv_isotropic.{i,ml}` (covering straddling
  8-bit and 7-bit slices, aligned 4-bit and 8-bit precision preservation, and misaligned-period
  pointer topification) and `plugins/eva/tests/value/weak_isotropic_update.c` with their oracles.
  No existing oracle changes.

## Testing

All on Debian 13 (OCaml 5.5.2, gcc 14.2.0) against upstream `master` at `438c6df4`:

- **Standalone reproducer (C/Eva + OCaml API):** fails before on both `master` `438c6df4` and
  34.0~beta (`RESULT: bug present (eva_sound_unknown=0, ml_fail=2 of 2)`, exit 1); passes after
  installing the patch (`RESULT: fixed`, exit 0).
- **New tests on unpatched `master`:** both `plugins/eva/tests/value/weak_isotropic_update.c`
  (2 valid instead of 2 unknown) and `tests/misc/offsetmap_update_itv_isotropic.i` (drops 240 and
  112) fail; both pass with the patch.
- **ptests, default configuration:** full `./dev/test.sh -p tests/misc` and full
  `./dev/test.sh -p plugins/eva/tests/value` pass with zero diffs on any existing oracle.
- **Lint:** `./dev/check-files.sh -p HEAD~1` passes (`Lint 6 file(s)`).
- **Stacking:** applies cleanly with `git am --3way` alongside sibling `offsetmap.ml` fixes
  (`fix/kernel-offsetmap-paste-slice-bottom-crash` and `fix/kernel-offsetmap-update-under-overlap`).
- **Not run:** test suites outside `tests/misc` and `plugins/eva/tests/value`.

The analysis and fix were prepared with LLM assistance; I reviewed them and ran the reproducer and
tests described above.
