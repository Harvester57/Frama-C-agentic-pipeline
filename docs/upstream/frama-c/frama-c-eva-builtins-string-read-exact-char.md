# Eva Builtins String: `read_exact_char` Truncates Periodic Offsets and Non-Singleton Lengths

- **Package:** `156`
- **Tracker:** `pub/frama-c` (`[Eva]`)
- **Severity:** Soundness bug (drops valid concrete results in `strlen`, `strnlen`, `strchr`, `memchr`, and ACSL `strlen` via `eval_terms.ml`)
- **Affected versions:** Frama-C `34.0~beta (Selenium)` and `master` (`438c6df4`)
- **Affected files:** `plugins/eva/src/domains/cvalue/builtins_string.ml` (`read_exact_char`, lines 66–77)
- **Filing text:** [`./filing/156-eva-builtins-string-read-exact-char-issue.md`](./filing/156-eva-builtins-string-read-exact-char-issue.md)
- **MR text:** [`./filing/156-eva-builtins-string-read-exact-char-mr.md`](./filing/156-eva-builtins-string-read-exact-char-mr.md)
- **Reproducer:** [`./repro/156-eva-builtins-string-read-exact-char.sh`](./repro/156-eva-builtins-string-read-exact-char.sh) ([`156-eva-builtins-string-read-exact-char.c`](./repro/156-eva-builtins-string-read-exact-char.c))
- **Patch:** [`./patches/156-eva-builtins-string-read-exact-char.patch`](./patches/156-eva-builtins-string-read-exact-char.patch)

## Diagnosis

In `plugins/eva/src/domains/cvalue/builtins_string.ml` (lines 66–77):

```ocaml
let read_exact_char ~offset ~from =
  let min = Z.max (the_max_int from) (pos_min_int offset) in
  let offset = backward_comp_left Rle offset min in
  let length = Ival.sub_int offset from in
  if not (Ival.is_singleton_int offset)
  then
    let _, _, _, modu = Ival.min_max_r_mod offset in
    let start_length = Z.sub (pos_min_int offset) (pos_min_int from) in
    let max_length = Z.max start_length modu in
    let length = backward_comp_left Rlt length max_length in
    offset, length
  else offset, length
```

Two distinct soundness bugs sit in this function:

1. **Missing upward congruence rounding on `min` (lines 67–68):** `backward_comp_left Rle offset min` restricts `offset <= min` instead of rounding `min` up to the smallest element of `offset` that is `>= min`. When `offset` is periodic (for instance `{0, 32, 64, 96, 128}` bits from an `int[5]` array filled with `0x01020300`), and `from` has `max(from) = 80` or `88` bits, the search starting from `max(from)` reaches the NUL at bit 96 (`&a[3]`). Because `96 > min`, `Rle offset min` discards 96, dropping `&a[3]` from `strchr`/`memchr` and collapsing `strlen`/`strnlen` to `{0}` (and making ACSL `strlen(...) == 0` valid even with `-eva-no-builtins-auto`).
2. **Off-by-one `Rlt` cap when `start_length >= modu` (lines 73–75):** When `offset` remains non-singleton, the maximum possible distance from a start offset `o_start <= pos_min_int offset` is `start_length = pos_min_int offset - pos_min_int from`, and from `o_start > pos_min_int offset` is at most `modu - 1`. Using `backward_comp_left Rlt length (Z.max start_length modu)` yields `length < start_length` whenever `start_length >= modu` (e.g., `c` with two non-zero words before periodic `0x01020300` words and `k` in `[0..13]`), dropping the concrete length `8` (`64` bits) for `k = 0`.

Note: `Ival.min_max_r_mod` on a singleton `{0}` delegates to `Int_val.make_top_from_set` and returns `modu = 0`, which would trigger `Division_by_zero` in `Z.round_up_to_r` if called unconditionally. Guarding the `Z.round_up_to_r` step with `if Ival.is_singleton_int offset then offset else ...` avoids `modu = 0` on all singleton offsets.

## Verification & Fix

- Fixed `read_exact_char` to skip reduction on singletons, round `min` up via `Z.round_up_to_r ~min ~r:rem ~modu`, and cap non-singleton lengths with `backward_comp_left Rle length (Z.max start_length (Z.pred modu))`.
- Verified offline in `framac-master-audit:438c6df4`: standalone reproducer transitions from exit 1 (before, on both `34.0~beta` and `master` `438c6df4`) to exit 0 (after), regression test `plugins/eva/tests/builtins/string_periodic.c` fails on unpatched `master` and passes with the patch across all 3 configurations, `plugins/eva/tests/builtins` passes with zero diffs on existing oracles, and `./dev/check-files.sh -p HEAD~1` passes. Stacks cleanly with `157` and `158` via `git am --3way --keep-non-patch`.
