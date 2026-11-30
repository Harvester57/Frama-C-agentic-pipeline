# Eva `Cvalue_backward`: implement backward reduction for left shift (`Shiftlt`)

Draft for the Frama-C issue tracker (https://git.frama-c.com/pub/frama-c/-/issues).
**Not filed.** Issue 88 of this folder, drafted on 2026-11-30. Filing remains paused pending the
maintainers' reply on [#2832](https://git.frama-c.com/pub/frama-c/-/work_items/2832).

**Package:**
[issue text](./filing/88-eva-backward-shiftlt-issue.md),
[MR text](./filing/88-eva-backward-shiftlt-mr.md),
[reproducer](./repro/88-eva-backward-shiftlt.sh) with its
[C file](./repro/88-eva-backward-shiftlt.c), and
[patch](./patches/88-eva-backward-shiftlt.patch) (validated on `master` `382121def1`).

## Summary

`Cvalue_backward.backward_binop` (`plugins/eva/src/values/cvalue_backward.ml`) returns `None` for
`Shiftlt`, so Eva performs no backward reduction on either operand of an integer left shift. When
Eva emits a signed-overflow alarm `assert 1 << n <= 2147483647;` on `n` in `[0..31]` (or evaluates
conditions like `(x << 2) == 12`, `(y << k) == 5`, `(u << 2) <= 20u`, or `(w << 1) == 2u`), the
result is narrowed but `v1` and `v2` are not reduced. In real codebases such as `gzip124`, leaving
the shift count unreduced causes cascading false alarms on subsequent arithmetic and shift
operations.

## Versions

| | Result |
| :-- | :-- |
| `34.0~beta (Selenium)`, opam build (`framac-analysis:latest`, 2026-11-30) | **no backward reduction** (`0 valid, 5 unknown`; `RESULT: bug present (5 of 5 checks unknown)`) |
| `35.0~~dev (Bromine)`, `master` `382121def1` (`framac-eva-audit-trial:382121d`, 2026-11-30) | **no backward reduction**, identical output (`RESULT: bug present (5 of 5 checks unknown)`) |
| `master` `382121def1` + [`./patches/88-eva-backward-shiftlt.patch`](./patches/88-eva-backward-shiftlt.patch) | **fixed** (`5 valid, 0 unknown`; `RESULT: fixed`) |

Debian 13 (trixie), OCaml 5.5.2, gcc 14.2.0.

## Root cause

In `plugins/eva/src/values/cvalue_backward.ml` (lines 281-283 on `382121def1`), `backward_binop`
leaves `Shiftlt` unimplemented:

```ocaml
  | (Shiftrt | Shiftlt), TFloat _ -> None
  | Shiftrt, _
  | Shiftlt, _ -> None
```

## Soundness and design notes

- **Bounded iteration over shift counts:** `valid_s` narrows `i2` to `[0 .. bitsSizeOf typ - 1]`,
  so `Ival.fold_int` performs at most `size` iterations (typically 32 or 64, at most 128) and never
  raises `Abstract_interp.Error_Top`.
- **Divisibility filter:** For every `0 <= s < size`, `2^s | 2^size`, so even under wrapping
  semantics `(x << s)` is always a multiple of `2^s`. Narrowing `ires` by
  `Ival.inject_interval ~min:None ~max:None ~rem:Z.zero ~modu:pow2s` is always sound.
- **Overflow-disallowed vs wrapping:**
  - When `(signed && Kernel.SignedOverflow.get ()) || (not signed && Kernel.UnsignedOverflow.get ())`,
    no wraparound occurs and `Ival.scale_div ~pos:true pow2s ires_s` is exact on `ires_s` (whose
    endpoints are multiples of `pow2s`).
  - When wrapping is allowed and `ires_s` is a singleton `y`, `x * 2^s ≡ y (mod 2^size)` is
    equivalent to `x ≡ (y / 2^s) (mod 2^(size - s))`, narrowed exactly by `Ival.narrow` with
    `Ival.inject_interval`.
  - When wrapping is allowed on an unsigned type and `max(i1) < 2^(size - s)`, no wraparound can
    occur for that `s`, so `Ival.scale_div ~pos:true pow2s ires_s` is sound.
  - Otherwise, `i1` is preserved unchanged while infeasible shift counts `s` are still pruned.
- **Bitwuzla SMT verification:** Verified against exact bitvector semantics across 4-, 8-, and
  32-bit signed and unsigned types under both `no_ovf = true` and `no_ovf = false` (480 randomized
  interval queries, 0 counterexamples).
- **Case-study benchmark (`gzip124`):** Discharges 3 alarms (`862 -> 859`, unknown properties
  `1013 -> 1010`, 0 new alarms, 0 red alarms):
  - `inflate.c:400 [huft_build] (shift) 0 <= j_0 < 32`
  - `unlzw.c:274 [unlzw] (signed_overflow) n_bits + 1 <= 2147483647`
  - `unlzw.c:280 [unlzw] (signed_overflow) 1 << n_bits <= 2147483647`
  Zero regressions across `mini-gmp`, `hiredis`, `miniz`, `x509-parser`, `libmodbus`, `libspng`,
  and `gzip124`.

## Fix and validation

Patch [`./patches/88-eva-backward-shiftlt.patch`](./patches/88-eva-backward-shiftlt.patch):
one commit (`1dc1503b`) on `master` `382121def1`, 5 files (666 insertions, 2 deletions:
`plugins/eva/src/values/cvalue_backward.ml`, new test `plugins/eva/tests/value/backward_shiftlt.c`
with its two oracles, and strictly-tighter `plugins/eva/tests/value/oracle/shift_big.0.res.oracle`).

Validated on 2026-11-30 in `framac-eva-audit-trial:382121d` (`master`
`382121def1e508b3c80c6a126d18a0e9cb7f21af`):

- **Patch hygiene:** `git format-patch` produces zero file-mode changes and zero executable files
  (all new files `100644`); `git am --keep-non-patch` applies cleanly on clean `master`.
- **New test against unpatched `master`:** `backward_shiftlt.c` FAILS (exit 1, 35 diff lines).
- **New test against patched sources:** `backward_shiftlt.c` PASSES (both default and
  `-no-warn-signed-overflow`).
- **Eva value suite, default configuration:** `./dev/test.sh -p plugins/eva/tests/value` PASSES
  (exit 0). Only `shift_big.0.res.oracle` changes (`j` tightens `[0..31] -> [0..30]` in `t1` and
  `{1; 10; 31} -> {1; 10}` in `t2`).
- **`./dev/check-files.sh -p HEAD~1`:** PASSES (`Lint 5 file(s)` after installing `ocp-indent`
  and `headache` in the ephemeral scratch container).
- **Installed patched tree + reproducer:** `RESULT: fixed` (`5 valid, 0 unknown`, exit 0; before
  patch on both `34.0~beta` and `master` `382121def1`: `RESULT: bug present (5 of 5 checks unknown)`,
  exit 1).

Not run: 32-bit targets and `make default-tests` outside `plugins/eva/tests/value`.

## Duplicates

Searched [`./pub-frama-c_work_items_2026-11-09.csv`](./pub-frama-c_work_items_2026-11-09.csv) for
`shiftlt`, `backward_shift`, `cvalue_backward`, and `backward` (0 matches). No duplicate in
existing packages under [`./README.md`](./README.md).

## For the pipeline

Improves Eva precision on bit-shift heavy C code (e.g., compression/decompression, parsers,
bitfields) with zero regressions and negligible runtime impact. Candidate for inclusion once
upstream accepts the MR.
