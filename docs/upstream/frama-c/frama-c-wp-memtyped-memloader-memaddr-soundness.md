# WP Qed getmatrix, MemLoader, MemTyped, and MemAddr: Soundness and Why3 Type-Mismatch Defects

- **Package:** `194`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Seven soundness bugs and one chunk-rank collision causing Why3 type-mismatch failures (`[Failure]`) in WP's typed memory model and Qed's array-loader simplifier
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`); originally surfaced against `34.0~beta (Selenium)` in `wp-qed-verified`
- **Affected files:** `src/lib/qed/term.ml` (`e_get` / `getmatrix`, lines 2053–2074), `plugins/wp/src/MemLoader.ml` (`frame_lemmas`, lines 93–117; `ARRAY_GEN.generate` / `set_builtin_get`, lines 285–318), `plugins/wp/src/MemTyped.ml` (`Chunk.int_rank`, `Chunk.rank`, `all_value_chunks`, lines 120–156 and 193–205; `Layout.eq_atom`, `Layout.clayout`, `Layout.fits`, lines 660–665, 755–845, 891–903; `cast`, lines 925–938; `loc_of_int` / `int_of_loc`, lines 940–941; `s_valid` / `segment`, lines 1061–1084), `plugins/wp/src/MemAddr.ml` (`phi_int_of_addr`, lines 293–300; `range`, `range_set`, `r_included`, `r_disjoint`, lines 375–417), and `plugins/wp/src/CodeSemantics.ml` (lines 260–266)
- **Filing text:** [`./filing/194-wp-memtyped-memloader-memaddr-soundness-issue.md`](./filing/194-wp-memtyped-memloader-memaddr-soundness-issue.md)
- **Reproducer:** [`./repro/194-wp-memtyped-memloader-memaddr-soundness.sh`](./repro/194-wp-memtyped-memloader-memaddr-soundness.sh) ([`2drev`](./repro/194-wp-memtyped-memloader-memaddr-soundness-2drev.c), [`oobframed`](./repro/194-wp-memtyped-memloader-memaddr-soundness-oobframed.c), [`chunkrank`](./repro/194-wp-memtyped-memloader-memaddr-soundness-chunkrank.c), [`rangeofs`](./repro/194-wp-memtyped-memloader-memaddr-soundness-rangeofs.c), [`objlen`](./repro/194-wp-memtyped-memloader-memaddr-soundness-objlen.c), [`tailpad`](./repro/194-wp-memtyped-memloader-memaddr-soundness-tailpad.c), [`ptrptr`](./repro/194-wp-memtyped-memloader-memaddr-soundness-ptrptr.c), [`typedcast`](./repro/194-wp-memtyped-memloader-memaddr-soundness-typedcast.c), [`intofaddr`](./repro/194-wp-memtyped-memloader-memaddr-soundness-intofaddr.c))
- **Patch:** [`./patches/194-wp-memtyped-memloader-memaddr-soundness.patch`](./patches/194-wp-memtyped-memloader-memaddr-soundness.patch) (MR text: [`./filing/194-wp-memtyped-memloader-memaddr-soundness-mr.md`](./filing/194-wp-memtyped-memloader-memaddr-soundness-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#168`, `#169`, `#170`, `#171`, `#175`, `#177`, `#178`, `#179`

## Diagnosis

1. **Qed `getmatrix` reverses multi-dimensional array indices (`#168`, soundness):**
   - In `src/lib/qed/term.ml:2066–2071`, `e_get` collects nested `Aget(m0, k)` indices from outermost to innermost by prepending `k :: ks`. When `getmatrix` reaches `Fun(f, es)`, `ks` is already in row-major order `[k1; k2]`.
   - Line 2069 invokes `(BUILTIN.find f !state.builtins_get) es (List.rev ks)`, reversing the indices before `MemLoader` (`plugins/wp/src/MemLoader.ml:305–311`) applies them to `env.index_var`.
   - On `struct S { int a[2][3]; }`, WP + Alt-Ergo prove `s.a[0][1] == 2` when `p->a[0][1] == 1 && p->a[1][0] == 2`, whereas `gcc 14.2.0` and `clang 19.1.7` return 1.

2. **`MemLoader` `set_builtin_get` rewrites out-of-bounds accesses unconditionally (`#169`, soundness):**
   - `MemLoader.ARRAY_GEN.generate` (`plugins/wp/src/MemLoader.ml:289–302`) emits the guarded axiom `Array_*_access` under `env.index_range` and the frame lemma `Array_*_framed` (`lines 93–117`) equating two array loads when their in-bounds memory slices agree.
   - However, `set_builtin_get` (`lines 305–311`) rewrites `Array_*(...)[k]` to `F.e_apply pr (es @ ks)` whenever `List.length ks = nk`, without checking `env.index_range`.
   - For `struct S { int a[2]; }`, writing `*(&p->a[2])` changes `s1.a[2]` vs `s2.a[2]` via the unguarded rewrite while `Array_*_framed` proves `s1 == s2`, deriving `ensures \false`.

3. **`MemTyped.Chunk.rank` collides `UInt128`/`SInt128` with `M_f32`/`M_f64` (`#170`, soundness + Why3 type mismatch):**
   - `plugins/wp/src/MemTyped.ml:120–139` assigns `UInt128 -> 9` and `SInt128 -> 10` in `Chunk.int_rank`, while `Chunk.rank` also assigns `M_f32 -> 9` and `M_f64 -> 10`.
   - Since `Chunk.compare a b = rank a - rank b` (`line 149`), `Sigma` treats `M_int UInt128` and `M_f32` (and `M_int SInt128` and `M_f64`) as the same chunk, producing `[Why3 Error] Type mismatch between int and ieee_float.Float32.t` (and `Float64.t`).
   - `all_value_chunks` (`lines 193–205`) also omits `SInt128` and `UInt128`.

4. **`MemAddr.range` drops base offset on semi-infinite ranges and `range_set` mixes half-open/closed `Vset` bounds (`#171`, soundness):**
   - In `plugins/wp/src/MemAddr.ml:385–390`, `Rrange(loc, obj, Some a, None)` and `Rrange(loc, obj, None, Some b)` construct `Vset.range` from `e_mul s a` / `e_mul s b` without adding `offset (addrof loc)`.
   - In `range_set` (`lines 392–397`), `LOC(l, n)` (half-open `[a, a + n)`) is turned into `Vset.range (Some a) (Some (e_add a n))`, which is closed `[a, a + n]`.
   - Both defects are exposed in `rangeofs.c`: WP + Alt-Ergo prove both `!\separated(a + 2, (a + 5) + (0..))` and `!\separated(a + 0, a + (1..))` valid.

5. **`MemTyped.s_valid` drops range length `n` for `OBJ` (`#175`, soundness):**
   - `plugins/wp/src/MemTyped.ml:1065` defines `| OBJ -> (fun m p _ -> MemAddr.valid_obj m p)`, discarding the length `n` passed by `segment` (`lines 1072–1078`).
   - WP + Alt-Ergo prove `ensures \object_pointer(p + (0..1000))` from `requires \valid(p)`.

6. **`MemTyped.Layout.fits` ignores struct tail padding and conflates `T1**` with `T2**` in default `Typed` (`#177`, soundness):**
   - `Layout.clayout` (`plugins/wp/src/MemTyped.ml:755–761`) flattens field lists without padding or byte offsets, so `struct O1 { struct Inner { int a; char b; } in1; char c; }` matches `struct O2 { int a; char b; char c; }` in default `Typed` with zero warnings, proving `o1.c == 4` when C99 yields 7.
   - `Layout.eq_atom` (`line 662`) and `Layout.fits` (`line 896`) unconditionally equate all pointer types (`C_pointer _, C_pointer _ -> true`), accepting `(char **)&p` for `int *p` with zero warnings and proving `x == 1` after `**qq = 0` (C99 yields 0).

7. **`Typed+cast` (`MemTyped.Unsafe`) silently splits `int` and `unsigned int` chunks (`#178`, soundness; WP manual caveat noted):**
   - Note on [`./README.md`](./README.md) "Identified, not filed" and [`../../references/wp/frama-c-wp-manual.md`](../../references/wp/frama-c-wp-manual.md) (Section 2.4.3, p. 33): the WP manual explicitly labels the `cast` selector "Select Typed memory model with unlimited casts (unsound)", and `MemTyped.cast` (`plugins/wp/src/MemTyped.ml:933–937`) emits a non-severe warning `Cast with incompatible pointers types (source: sint32*) (target: uint32*)`.
   - However, `int` and `unsigned int` are permitted to alias in ISO C99 6.5p7, and because `Warning.emit ~severe:false` does not degrade goal status, WP reports `Proved goals: 4 / 4` and `[  Valid  ]` for `ensures \result == 1` after `*(unsigned int *)&x = 2` (C99 yields 2). The issue text cites the exact manual wording and warning transparently.

8. **`MemAddr.phi_int_of_addr` omits pointer-width truncation (`#179`, soundness):**
   - `plugins/wp/src/MemAddr.ml:293–297` unconditionally rewrites `int_of_addr(addr_of_int(a))` to `a`, and `MemTyped.loc_of_int` (`plugins/wp/src/MemTyped.ml:940`) does not truncate `v` to `uintptr_t` width.
   - Under `-machdep gcc_x86_32`, Qed proves `(unsigned long long)(void *)4294967296ULL == 4294967296ULL` valid even though 32-bit pointers truncate `4294967296ULL` to 0.

## Formal Witness Reference

Each defect is formally refuted in `wp-qed-verified/rocq/NegativeWitnesses.v` (`refute_buggy_memloader_2d_index_reversal`, `refute_buggy_memloader_oob_vs_framed`, `refute_buggy_memtyped_chunk_rank_u128_f32`, `refute_buggy_memaddr_range_drop_offset`, `refute_buggy_memtyped_obj_drops_len`, `refute_buggy_memtyped_layout_fits_padding_ptr`, `refute_buggy_memtyped_cast_type_pun`, `refute_buggy_memaddr_int_of_addr_trunc`).

## Duplicate Search

Checked [`./README.md`](./README.md) and ran read-only `glab api` searches on `pub/frama-c` (2026-12-08) across `MemLoader`, `getmatrix`, `MemTyped`, `Chunk.rank`, `__int128`, `MemAddr`, `int_of_addr`, `object_pointer`, `Layout.fits`, `Typed+cast`, `Array_framed`, `tail padding`, and `separated range`:

- No existing issue or MR matches any of these eight defects.
- Close neighbors reviewed and ruled distinct: `#2583` (closed, stack overflow in `Layout.compare_slot`), `#2651` (closed, user loop-invariant error on 2D array), `#2760` (closed, missing unsigned cast on `int_of_addr` for `uintptr_t`, complementary to `#179`).
- Caveat documented for `#178`: [`./README.md`](./README.md) lists WP `Typed` pointer casts as a documented memory-model limitation (and the WP manual Section 2.4.3 labels `cast` as unsound); the filing text states this explicitly while documenting the silent `Valid` status on C99 6.5p7 compatible `int`/`unsigned int` aliasing.

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7, Alt-Ergo 2.6.4, Z3 4.13.3):

- [`./repro/194-wp-memtyped-memloader-memaddr-soundness.sh`](./repro/194-wp-memtyped-memloader-memaddr-soundness.sh) exits `1` (`RESULT: bug present (2drev=0, oob=0, rank=0, range=0, obj=0, pad=0, ptr=0, cast=0, ioa=0)`).
- Native C99 execution with both `gcc -std=c99 -O0` and `clang -std=c99 -O0` yields `2d=1`, `pad=7`, `ptr_ptr=0`, `cast=2`, contradicting WP's proved `2d=2`, `pad=4`, `ptr_ptr=1`, `cast=1`.
- `python tools/upstream_audit/file_upstream.py check 194` passes with 0 errors and 0 warnings.
- **Patch verification (`438c6df4c2`, offline Docker):**
  - Patch [`./patches/194-wp-memtyped-memloader-memaddr-soundness.patch`](./patches/194-wp-memtyped-memloader-memaddr-soundness.patch) fixes all seven concrete defects (`#168`, `#169`, `#170`, `#171`, `#175`, `#177`a/b, `#179`) and upgrades `MemTyped.Unsafe` (`#178`) from `~severe:false` (`Stronger`) to `~severe:true` (`Degenerated`) while leaving `Typed+cast` chunk-splitting architecture for maintainer design.
  - Three new regression tests (`plugins/wp/tests/wp_typed/memtyped_soundness.i`, `memtyped_chunkrank.i`, `memtyped_int_of_addr_32.i`) fail on unpatched `master` and pass with the patch.
  - Default configurations of 11 WP test suites (`wp_typed`, `wp_acsl`, `wp_bts`, `wp_plugin`, `wp`, `wp_bytes`, `wp_hoare`, `wp_gallery`, `wp_store`, `wp_usage`, `wp_region`) pass cleanly, with expected oracle updates on `loader.0`, `bug_9.{0,1}`, and `opaque_struct.0`.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 15 file(s)`), with zero file-mode changes and LF endings.
  - Stacks cleanly via `git am --3way --keep-non-patch` with `191` and `195` (`Lint 22 file(s)`, all 6 core WP test suites passing).
  - Post-patch standalone reproducer note: `2drev`, `oob`, `range`, `obj`, `pad`, and `ioa` pass `repro/194-*.sh` (`=1`); `chunkrank.c` proves 5/5 goals with 0 Why3 errors (`repro/194-*.sh`'s `all_proved` awk helper checked `$3 == $5` instead of `$4 == $6` on `[wp] Proved goals:    5 / 5`); `ptrptr.c` emits `Cast with incompatible pointers types (source: int**) (target: char**)` and drops proved goals from 4/4 to 3/4 (`Assigns nothing` unproved, `Default behavior` unvalidated, while `Post-condition` stays `Valid` under `Hide sub-term definition` because `Mchar` and `Mint` are disjoint in `Typed`); `typedcast.c` (`#178`) remains intentionally unsound under `Typed+cast` and is left for maintainer design (`Related to #<issue>.`).
