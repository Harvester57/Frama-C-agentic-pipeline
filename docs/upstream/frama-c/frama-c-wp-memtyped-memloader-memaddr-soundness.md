# WP Qed getmatrix, MemLoader, MemTyped, and MemAddr: Soundness and Why3 Type-Mismatch Defects

- **Package:** `194`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Six defects that let WP report false properties as valid, and one chunk-rank collision causing Why3 type-mismatch failures (`[Failure]`), in WP's typed memory model and Qed's array-loader simplifier
- **Affected versions:** Frama-C `35.0~~dev (Bromine)`, `master` (`438c6df4c2`); originally surfaced against `34.0~beta (Selenium)` in `wp-qed-verified`
- **Affected files:** `src/lib/qed/term.ml` (`e_get` / `getmatrix`, lines 2053–2074), `plugins/wp/src/MemLoader.ml` (`frame_lemmas`, lines 93–117; `ARRAY_GEN.generate` / `set_builtin_get`, lines 285–318), `plugins/wp/src/MemTyped.ml` (`Chunk.int_rank`, `Chunk.rank`, `all_value_chunks`, lines 120–156 and 193–205; `Layout.get_slot`, `Layout.clayout`, lines 687–693 and 755–845; `loc_of_int` / `int_of_loc`, lines 940–941; `s_valid` / `segment`, lines 1061–1084), `plugins/wp/src/MemAddr.ml` (`phi_int_of_addr`, lines 293–300; `range`, `range_set`, `r_included`, `r_disjoint`, lines 375–417), and `plugins/wp/src/CodeSemantics.ml` (lines 260–266)
- **Filing text:** [`./filing/194-wp-memtyped-memloader-memaddr-soundness-issue.md`](./filing/194-wp-memtyped-memloader-memaddr-soundness-issue.md)
- **Reproducer:** [`./repro/194-wp-memtyped-memloader-memaddr-soundness.sh`](./repro/194-wp-memtyped-memloader-memaddr-soundness.sh) ([`2drev`](./repro/194-wp-memtyped-memloader-memaddr-soundness-2drev.c), [`oobframed`](./repro/194-wp-memtyped-memloader-memaddr-soundness-oobframed.c), [`chunkrank`](./repro/194-wp-memtyped-memloader-memaddr-soundness-chunkrank.c), [`rangeofs`](./repro/194-wp-memtyped-memloader-memaddr-soundness-rangeofs.c), [`objlen`](./repro/194-wp-memtyped-memloader-memaddr-soundness-objlen.c), [`tailpad`](./repro/194-wp-memtyped-memloader-memaddr-soundness-tailpad.c), [`intofaddr`](./repro/194-wp-memtyped-memloader-memaddr-soundness-intofaddr.c))
- **Patch:** [`./patches/194-wp-memtyped-memloader-memaddr-soundness.patch`](./patches/194-wp-memtyped-memloader-memaddr-soundness.patch) (MR text: [`./filing/194-wp-memtyped-memloader-memaddr-soundness-mr.md`](./filing/194-wp-memtyped-memloader-memaddr-soundness-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#168`, `#169`, `#170`, `#171`, `#175`, `#177` (tail padding only), `#179`; `#178` and the pointer-to-pointer half of `#177` were removed on 2026-12-13 (see below)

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

6. **`MemTyped.Layout.clayout` ignores struct tail padding in default `Typed` (`#177`):**
   - `Layout.clayout` (`plugins/wp/src/MemTyped.ml:755–761`) flattens field lists without padding or byte offsets, so `struct O1 { struct Inner { int a; char b; } in1; char c; }` matches `struct O2 { int a; char b; char c; }` in default `Typed` with zero warnings, proving `o1.c == 4` when C99 yields 7.

7. **`MemAddr.phi_int_of_addr` omits pointer-width truncation (`#179`, soundness):**
   - `plugins/wp/src/MemAddr.ml:293–297` unconditionally rewrites `int_of_addr(addr_of_int(a))` to `a`, and `MemTyped.loc_of_int` (`plugins/wp/src/MemTyped.ml:940`) does not truncate `v` to `uintptr_t` width.
   - Under `-machdep gcc_x86_32`, Qed proves `(unsigned long long)(void *)4294967296ULL == 4294967296ULL` valid even though 32-bit pointers truncate `4294967296ULL` to 0.

## Formal Witness Reference

Each defect is formally refuted in `wp-qed-verified/rocq/NegativeWitnesses.v` (`refute_buggy_memloader_2d_index_reversal`, `refute_buggy_memloader_oob_vs_framed`, `refute_buggy_memtyped_chunk_rank_u128_f32`, `refute_buggy_memaddr_range_drop_offset`, `refute_buggy_memtyped_obj_drops_len`, `refute_buggy_memtyped_layout_fits_padding_ptr`, `refute_buggy_memaddr_int_of_addr_trunc`).

## Duplicate Search

Checked [`./README.md`](./README.md) and ran read-only `glab api` searches on `pub/frama-c` (2026-12-08) across `MemLoader`, `getmatrix`, `MemTyped`, `Chunk.rank`, `__int128`, `MemAddr`, `int_of_addr`, `object_pointer`, `Layout.fits`, `Typed+cast`, `Array_framed`, `tail padding`, and `separated range`:

- No existing issue or MR matches any of these defects.
- Close neighbors reviewed and ruled distinct: `#2583` (closed, stack overflow in `Layout.compare_slot`), `#2651` (closed, user loop-invariant error on 2D array), `#2760` (closed, missing unsigned cast on `int_of_addr` for `uintptr_t`, complementary to `#179`).

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2`, Debian 13 trixie, glibc 2.41, gcc 14.2.0, clang 19.1.7, Alt-Ergo 2.6.4, Z3 4.13.3):

- [`./repro/194-wp-memtyped-memloader-memaddr-soundness.sh`](./repro/194-wp-memtyped-memloader-memaddr-soundness.sh) exits `1` (`RESULT: bug present (2drev=0, oob=0, rank=0, range=0, obj=0, pad=0, ioa=0)`; rerun 2026-12-13).
- Native C99 execution with both `gcc -std=c99 -O0` and `clang -std=c99 -O0` yields `2d=1` and `pad=7`, contradicting WP's proved `2d=2` and `pad=4`.
- `python tools/upstream_audit/file_upstream.py check 194` passes with 0 errors and 0 warnings.
- **Patch verification (`438c6df4c2`, offline Docker, rerun 2026-12-13 on the reduced patch):**
  - Patch [`./patches/194-wp-memtyped-memloader-memaddr-soundness.patch`](./patches/194-wp-memtyped-memloader-memaddr-soundness.patch) fixes the seven defects (`#168`, `#169`, `#170`, `#171`, `#175`, `#177` tail padding, `#179`): the reproducer exits `0` (`RESULT: fixed`).
  - Three new regression tests (`plugins/wp/tests/wp_typed/memtyped_soundness.i`, `memtyped_chunkrank.i`, `memtyped_int_of_addr_32.i`) fail on unpatched `master` and pass with the patch.
  - Default configurations of 11 WP test suites (`wp_typed`, `wp_acsl`, `wp_bts`, `wp_plugin`, `wp`, `wp_bytes`, `wp_hoare`, `wp_gallery`, `wp_store`, `wp_usage`, `wp_region`) pass cleanly (418 tests), with expected oracle updates on `loader.0` and `opaque_struct.0`.
  - `./dev/check-files.sh -p HEAD~1` passes (`Lint 13 file(s)`).
  - Stacks via `git am --3way --keep-non-patch` after `191` and before `195`. On the three stacked, the 11 suites run 421 tests and one differs: `wp_hoare/dispatch_var2.0` gains two `Call Effects` hypotheses; the same difference appears with `191` and `195` stacked without `194`.

## Removed items (2026-12-13)

Two items left the package after the triage of the filed packages (open point O5). Both were rerun
offline in `framac-dropin-src:local` before removal.

- **Pointer-to-pointer half of `#177` (`ptrptr.c`).** The removed `eq_pointer` change made WP emit
  `Cast with incompatible pointers types (source: int**) (target: char**)`, but the post-condition
  `\result == 1` stayed `Valid`. Stock WP does the same for a plain `char *c = (char *)&x; *c = 0;`
  (post-condition `Valid` under the warning `Hide sub-term definition`), because the `Typed` model
  keeps `char` and `int` cells in separate memories. No change to `Layout.fits` alters that. The
  witness also reads an `int *` object through a `char *` lvalue, which ISO C11 6.5p7 leaves
  undefined, so no UB-free execution contradicts the proved post-condition.
- **`Typed+cast` (`#178`, `typedcast.c`).** `severe:true` changes only the console suffix
  (`Degenerated` instead of `Stronger`, `plugins/wp/src/register.ml` lines 176 to 182), not the
  property status, which stays `Valid`. The WP manual labels `Typed+cast` unsound.
