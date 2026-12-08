# [WP] Soundness and Why3 type-mismatch bugs in Qed getmatrix, MemLoader, MemTyped, and MemAddr

<!-- Everything below this line is the issue description. -->

### Summary

Eight related defects across WP's typed memory model and Qed's array-loader simplifier (`src/lib/qed/term.ml`, `plugins/wp/src/MemLoader.ml`, `plugins/wp/src/MemTyped.ml`, and `plugins/wp/src/MemAddr.ml`) cause WP to prove false postconditions valid or emit ill-typed Why3 goals:

1. Qed's `getmatrix` passes reversed index lists to `MemLoader`, swapping row and column indices on multi-dimensional array loads and proving `s.a[0][1] == 2` when the value is 1.
2. `MemLoader` registers an unconditional `set_builtin_get` rewrite for array loads without checking index bounds, contradicting the `Array_*_framed` lemma on out-of-bounds indices and proving `\false`.
3. `MemTyped.Chunk.rank` assigns ranks 9 and 10 to both 128-bit integer chunks (`UInt128`, `SInt128`) and floating-point chunks (`M_f32`, `M_f64`), colliding them in `Sigma` and producing Why3 type-mismatch failures (`int` vs `Float32.t` / `Float64.t`); `all_value_chunks` also omits 128-bit integer chunks.
4. `MemAddr.range` drops the base pointer offset on semi-infinite ranges and `MemAddr.range_set` converts half-open `LOC` intervals to closed `Vset` ranges, proving separated ranges to be overlapping (`!\separated`).
5. `MemTyped.s_valid` ignores the range length `n` for `\object_pointer` (`OBJ`), proving `\object_pointer(p + (0..1000))` from single-element `\valid(p)`.
6. In the default `Typed` model (without `+cast` and with zero warnings), `MemTyped.Layout.fits` ignores struct tail padding and treats all pointer-to-pointer types as compatible, proving false postconditions after struct or `int **` to `char **` casts.
7. Under `Typed+cast` (`MemTyped.Unsafe`), `MemTyped` separates `int` and `unsigned int` (compatible under ISO C99 6.5p7) into disjoint chunks while emitting only a non-severe warning, reporting `Proved` on `x == 1` after `*(unsigned int *)&x = 2`.
8. `MemAddr.phi_int_of_addr` unconditionally simplifies `int_of_addr(addr_of_int(a))` to `a` without pointer-width truncation, proving that a 32-bit pointer round-trip preserves 4294967296.

### Steps to reproduce the issue

1. Reversed 2D array indices in `getmatrix` — `2drev.c`:

```c
struct S { int a[2][3]; };

/*@ requires \valid(p);
    requires p->a[0][1] == 1 && p->a[1][0] == 2;
    assigns \nothing;
    ensures \result == 2;
*/
int f(struct S *p) {
  struct S s = *p;
  /*@ assert s.a[0][1] == 2; */
  return s.a[0][1];
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo 2drev.c -then -report
```

2. Unconditional `MemLoader` array projection contradicting `Array_*_framed` — `oob_framed.c`:

```c
struct S { int a[2]; };

/*@ requires \valid(p) && \valid(&p->a[2]);
    assigns p->a[2];
    ensures \false;
*/
void f(struct S *p) {
  struct S s1 = *p;
  int *q = &p->a[2];
  *q = p->a[2] + 1;
  struct S s2 = *p;
  /*@ assert s1.a[2] == p->a[2] - 1; */
  /*@ assert s2.a[2] == p->a[2]; */
  /*@ assert s1 == s2; */
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo oob_framed.c -then -report
```

3. `MemTyped.Chunk.rank` collision between `unsigned __int128` and `float` (and likewise `__int128` and `double`) — `chunk_rank.c`:

```c
/*@ requires \valid(p) && \valid(q) && \separated(p, q);
    requires *p == 1 && *q == 2.0f;
    assigns *p, *q;
    ensures *p == 1 && *q == 2.0f;
*/
void f(unsigned __int128 *p, float *q) {
  *p = 1;
  *q = 2.0f;
}
```

```sh
frama-c -no-unicode -machdep gcc_x86_64 -wp -wp-cache none -wp-prover qed,alt-ergo,z3 chunk_rank.c
```

4. `MemAddr.range` offset drop and half-open/closed `Vset` mismatch — `range_offset.c`:

```c
/*@ requires \valid(a + (0..9));
    assigns \nothing;
    ensures drop_offset: !\separated(a + 2, (a + 5) + (0..));
    ensures closed_vset: !\separated(a + 0, a + (1..));
*/
void f(int *a) {
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo range_offset.c -then -report
```

5. `MemTyped.s_valid` dropping length for `\object_pointer` — `obj_len.c`:

```c
/*@ requires \valid(p);
    assigns *p;
    ensures \object_pointer(p + (0..1000));
*/
void f(int *p) {
  *p = 1;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo obj_len.c -then -report
```

6a. Default `Typed` `Layout.fits` ignoring struct tail padding — `tail_pad.c`:

```c
struct Inner { int a; char b; };
struct O1 { struct Inner in1; char c; };
struct O2 { int a; char b; char c; };

/*@ assigns \nothing;
    ensures \result == 4;
*/
char f(void) {
  struct O1 o1;
  o1.in1.a = 1;
  o1.in1.b = 2;
  o1.c = 7;
  ((struct O2 *)&o1)->c = 4;
  return o1.c;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo tail_pad.c -then -report
```

6b. Default `Typed` `Layout.fits` conflating `int **` and `char **` — `ptr_ptr.c`:

```c
/*@ assigns \nothing;
    ensures \result == 1;
*/
int f(void) {
  int x = 1;
  int *p = &x;
  char **qq = (char **)&p;
  **qq = 0;
  return x;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo ptr_ptr.c -then -report
```

7. `Typed+cast` splitting `int` and `unsigned int` into disjoint heaps — `typed_cast.c`:

```c
/*@ assigns \nothing;
    ensures \result == 1;
*/
int f(void) {
  int x = 1;
  *(unsigned int *)&x = 2;
  return x;
}
```

```sh
frama-c -no-unicode -wp -wp-cache none -wp-model Typed+cast -wp-prover qed,alt-ergo typed_cast.c -then -report
```

8. `MemAddr.phi_int_of_addr` omitting pointer-width truncation on 32-bit target — `int_of_addr.c`:

```c
/*@ assigns \nothing;
    ensures \result == 4294967296ULL;
*/
unsigned long long f(void) {
  unsigned long long a = 4294967296ULL;
  void *p = (void *)a;
  return (unsigned long long)p;
}
```

```sh
frama-c -no-unicode -machdep gcc_x86_32 -wp -wp-cache none -wp-prover qed,alt-ergo int_of_addr.c -then -report
```

### Expected behaviour

1. `2drev.c`: copying `*p` preserves `s.a[0][1] == 1` (confirmed by both gcc 14.2.0 and clang 19.1.7, which return 1). Neither the assertion `s.a[0][1] == 2` nor the postcondition `\result == 2` may be proved valid.
2. `oob_framed.c`: the precondition is satisfiable (for instance when `p` points to the first element of `struct S arr[2]`), so `ensures \false` must not be proved valid.
3. `chunk_rank.c`: `unsigned __int128` and `float` must occupy distinct memory chunks with no Why3 type error, and the valid postcondition `*p == 1 && *q == 2.0f` should be provable.
4. `range_offset.c`: `a + 2` is separated from `(a + 5) + (0..)` and `a + 0` is separated from `a + (1..)`, so neither `drop_offset` nor `closed_vset` may be proved valid.
5. `obj_len.c`: `\valid(p)` only guarantees a single valid `int` at `p`, so `\object_pointer(p + (0..1000))` must not be proved valid.
6. `tail_pad.c` and `ptr_ptr.c`: under gcc 14.2.0 and clang 19.1.7, `tail_pad.c` returns 7 (because `struct Inner` has 3 bytes of tail padding, placing `O1.c` at byte offset 8 while `O2.c` writes byte offset 5) and `ptr_ptr.c` returns 0 on little-endian x86_64. The default `Typed` model must reject both casts as incompatible instead of proving the false postconditions valid without warning.
7. `typed_cast.c`: ISO C99 6.5p7 permits aliasing between `int` and `unsigned int`, and gcc 14.2.0 and clang 19.1.7 return 2. Although the WP manual notes that `Typed+cast` is unsound, proving `ensures \result == 1` as `Valid` on a C99-compliant signed/unsigned access with only a non-severe warning silently hides an unsound proof.
8. `int_of_addr.c`: on 32-bit `gcc_x86_32`, `void *` is 32 bits wide, so `(void *)4294967296ULL` truncates to 0 and `(unsigned long long)p` cannot be proved equal to 4294967296.

### Actual behaviour

All nine commands reproduce on `master` (`438c6df4c2`):

1. `2drev.c` (exit code 0; false assertion and postcondition proved valid):

```text
[kernel] Parsing 2drev.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 3 goals scheduled
[wp] Proved goals:    5 / 5
  Terminating:       1
  Unreachable:       1
  Qed:               2 (0.46ms)
  Alt-Ergo 2.6.4:    1 (14ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("2drev.c", line 6)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "2drev.c", lines 8-12)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "2drev.c", lines 8-12)
            by Wp.typed (v1).
[  Valid  ] Assigns nothing
            by Wp.typed (v1).
[  Valid  ] Assertion ("2drev.c", line 10)
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     6 Completely validated
     6 Total
--------------------------------------------------------------------------------
```

2. `oob_framed.c` (exit code 0; `ensures \false` proved valid):

```text
[kernel] Parsing oob_framed.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 5 goals scheduled
[wp] Proved goals:    7 / 7
  Terminating:       1
  Unreachable:       1
  Qed:               4 (0.62ms)
  Alt-Ergo 2.6.4:    1 (22ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("oob_framed.c", line 5)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "oob_framed.c", lines 7-15)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "oob_framed.c", lines 7-15)
            by Wp.typed (v1).
[  Valid  ] Assigns ("oob_framed.c", line 4)
            by Wp.typed (v1).
[  Valid  ] Assertion ("oob_framed.c", line 12)
            by Wp.typed (v1).
[  Valid  ] Assertion ("oob_framed.c", line 13)
            by Wp.typed (v1).
[  Valid  ] Assertion ("oob_framed.c", line 14)
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     8 Completely validated
     8 Total
--------------------------------------------------------------------------------
```

3. `chunk_rank.c` (exit code 0; Why3 rejects the generated goal with a type mismatch):

```text
[kernel] Parsing chunk_rank.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 3 goals scheduled
[wp] Warning: Goal Property:
    running prover Z3:4.13.3 failed ([Why3 Error] Type mismatch between int and ieee_float.Float32.t)
[wp] Warning: Goal Property:
    running prover Alt-Ergo:2.6.4 failed ([Why3 Error] Type mismatch between int and ieee_float.Float32.t)
[wp] [Failure] typed_f_ensures (Qed 2ms) (Alt-Ergo)
[wp] Proved goals:    4 / 5
  Terminating:     1
  Unreachable:     1
  Qed:             2 (0.78ms)
  Failed:          1
```

(The analogous `__int128 *` and `double *` program fails with `[Why3 Error] Type mismatch between int and ieee_float.Float64.t`.)

4. `range_offset.c` (exit code 0; both false postconditions proved valid):

```text
[kernel] Parsing range_offset.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 3 goals scheduled
[wp] Proved goals:    5 / 5
  Terminating:       1
  Unreachable:       1
  Qed:               1
  Alt-Ergo 2.6.4:    2 (9ms-11ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition 'drop_offset'
            by Wp.typed (v1).
[  Valid  ] Post-condition 'closed_vset'
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "range_offset.c", lines 6-7)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "range_offset.c", lines 6-7)
            by Wp.typed (v1).
[  Valid  ] Assigns nothing
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     6 Completely validated
     6 Total
--------------------------------------------------------------------------------
```

5. `obj_len.c` (exit code 0; false postcondition proved valid):

```text
[kernel] Parsing obj_len.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 2 goals scheduled
[wp] Proved goals:    4 / 4
  Terminating:       1
  Unreachable:       1
  Qed:               1 (0.31ms)
  Alt-Ergo 2.6.4:    1 (13ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("obj_len.c", line 3)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "obj_len.c", lines 5-7)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "obj_len.c", lines 5-7)
            by Wp.typed (v1).
[  Valid  ] Assigns ("obj_len.c", line 2)
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     5 Completely validated
     5 Total
--------------------------------------------------------------------------------
```

6a. `tail_pad.c` (exit code 0; false postcondition proved valid with zero cast warnings):

```text
[kernel] Parsing tail_pad.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 6 goals scheduled
[wp] Proved goals:    8 / 8
  Terminating:       1
  Unreachable:       1
  Qed:               5 (0.18ms)
  Alt-Ergo 2.6.4:    1 (10ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("tail_pad.c", line 6)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "tail_pad.c", lines 8-15)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "tail_pad.c", lines 8-15)
            by Wp.typed (v1).
[  Valid  ] Assigns nothing
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     5 Completely validated
     5 Total
--------------------------------------------------------------------------------
```

6b. `ptr_ptr.c` (exit code 0; false postcondition proved valid with zero cast warnings):

```text
[kernel] Parsing ptr_ptr.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 2 goals scheduled
[wp] Proved goals:    4 / 4
  Terminating:       1
  Unreachable:       1
  Qed:               1 (0.63ms)
  Alt-Ergo 2.6.4:    1 (10ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("ptr_ptr.c", line 2)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "ptr_ptr.c", lines 4-10)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "ptr_ptr.c", lines 4-10)
            by Wp.typed (v1).
[  Valid  ] Assigns nothing
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     5 Completely validated
     5 Total
--------------------------------------------------------------------------------
```

7. `typed_cast.c` (exit code 0; emits a non-severe warning and still proves the false postcondition valid):

```text
[kernel] Parsing typed_cast.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] typed_cast.c:6: Warning: 
  Cast with incompatible pointers types (source: sint32*) (target: uint32*)
[wp] 2 goals scheduled
[wp] Proved goals:    4 / 4
  Terminating:       1
  Unreachable:       1
  Qed:               1 (0.26ms)
  Alt-Ergo 2.6.4:    1 (6ms)
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("typed_cast.c", line 2)
            by Wp.typed_cast (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "typed_cast.c", lines 4-8)
            by Wp.typed_cast (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "typed_cast.c", lines 4-8)
            by Wp.typed_cast (v1).
[  Valid  ] Assigns nothing
            by Wp.typed_cast (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     5 Completely validated
     5 Total
--------------------------------------------------------------------------------
```

8. `int_of_addr.c` (exit code 0; false postcondition proved valid by Qed):

```text
[kernel] Parsing int_of_addr.c (with preprocessing)
[wp] Running WP plugin...
[wp] Warning: Missing RTE guards
[wp] 2 goals scheduled
[wp] Proved goals:    4 / 4
  Terminating:     1
  Unreachable:     1
  Qed:             2
[report] Computing properties status...

--------------------------------------------------------------------------------
--- Properties of Function 'f'
--------------------------------------------------------------------------------

[  Valid  ] Post-condition ("int_of_addr.c", line 2)
            by Wp.typed (v1).
[  Valid  ] Exit-condition (generated by Frama-C kernel from "int_of_addr.c", lines 4-8)
            by Wp.typed (v1).
[  Valid  ] Termination-condition (generated by Frama-C kernel from "int_of_addr.c", lines 4-8)
            by Wp.typed (v1).
[  Valid  ] Assigns nothing
            by Wp.typed (v1).
[  Valid  ] Default behavior
            by Frama-C kernel.

--------------------------------------------------------------------------------
--- Status Report Summary
--------------------------------------------------------------------------------
     5 Completely validated
     5 Total
--------------------------------------------------------------------------------
```

### Contextual information

- Frama-C installation mode: from source (`master`, Docker image `framac-dropin-src:local`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4c2`
- Plug-in used: WP
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0, clang 19.1.7, Alt-Ergo 2.6.4, Z3 4.13.3)

### Additional information (optional)

**Cause.** All eight defects are located on `master` (`438c6df4c2`):

1. **Reversed 2D indices (`src/lib/qed/term.ml`, lines 2066 to 2071):** When peeling nested `Aget(Aget(Fun(f, es), k1), k2)`, `getmatrix` prepends each outer index (`k :: ks`), so `ks` is already in outermost-to-innermost order `[k1; k2]` when it reaches `Fun(f, es)`. Line 2069 passes `List.rev ks` (`[k2; k1]`) to the `builtins_get` callback instead of `ks`, which `MemLoader` (`plugins/wp/src/MemLoader.ml`, lines 285 to 311) applies to `env.index_var` in row-major order.
2. **Unconditional `MemLoader` rewrite (`plugins/wp/src/MemLoader.ml`, lines 93 to 117 and 289 to 317):** The generated `Array_*_access` axiom (line 289) guards `va = vm` by `env.index_range` (in-bounds indices), and `frame_lemmas` (lines 93 to 117) states that equality of the in-bounds memory region implies equality of the loaded array values. However, `set_builtin_get` (lines 305 to 311) rewrites every `nk`-indexed read `F.e_apply pr (es @ ks)` unconditionally, without checking that `ks` satisfy `env.index_range`. For an out-of-bounds index such as `s.a[2]`, the rewrite maps `s1.a[2]` and `s2.a[2]` to distinct values at `&p->a[2]`, while `Array_*_framed` equates `s1` and `s2`.
3. **Chunk rank collision (`plugins/wp/src/MemTyped.ml`, lines 120 to 156 and 193 to 205):** `Chunk.int_rank` assigns 9 to `UInt128` and 10 to `SInt128`, while `Chunk.rank` assigns 9 to `M_f32`, 10 to `M_f64`, 11 to `M_pointer`, 12 to `T_alloc`, and 13 to `T_init`. Because `Chunk.compare a b = rank a - rank b`, `Sigma` merges `M_int UInt128` with `M_f32` and `M_int SInt128` with `M_f64` into the same heap map variable, producing ill-typed Why3 formulas. In addition, `all_value_chunks` (lines 193 to 205) omits `SInt128` and `UInt128`.
4. **Semi-infinite range offset and `Vset` endpoints (`plugins/wp/src/MemAddr.ml`, lines 375 to 417):** In `range` (lines 385 to 390), `Rrange(loc, obj, Some a, None)` and `Rrange(loc, obj, None, Some b)` construct `Vset.range` from `s * a` or `s * b` alone, dropping `offset (addrof loc)`. Furthermore, `range_set` (lines 392 to 397) maps `LOC(l, n)` (a half-open interval of `n` elements starting at `a`) to `Vset.range (Some a) (Some (e_add a n))`, whereas `Vset.range` represents a closed interval `[a, a + n]`, adding one spurious element at `a + n` (and making empty intervals `n <= 0` non-empty).
5. **Ignored length in `s_valid OBJ` (`plugins/wp/src/MemTyped.ml`, lines 1061 to 1084):** Line 1065 defines `| OBJ -> (fun m p _ -> MemAddr.valid_obj m p)`, discarding the range length `n` computed by `segment` (lines 1072 to 1078). Checking `\object_pointer(p + (0..1000))` therefore checks only whether `p` itself is an object pointer.
6. **`Layout.fits` padding and pointer-to-pointer conflation (`plugins/wp/src/MemTyped.ml`, lines 660 to 665, 755 to 761, and 891 to 903):** `clayout` flattens struct fields without accounting for struct alignment or tail padding, so `struct O1` (`{ struct Inner { int; char; }; char; }`) has the same flattened slot sequence `[int; char; char]` as `struct O2` despite different field offsets. In addition, `eq_atom` (line 662) returns true for any `P _, P _`, and `fits` (line 896) returns true for any `C_pointer _, C_pointer _`, treating `int **` and `char **` as layout-compatible even though dereferencing them accesses different typed chunks.
7. **`Typed+cast` on C99-compatible signed/unsigned pointers (`plugins/wp/src/MemTyped.ml`, lines 925 to 938):** Under `Unsafe` (`Typed+cast`), `cast` emits a non-severe warning (`Warning.emit ~severe:false`) and keeps the pointer unchanged even when source and target belong to disjoint chunks (`M_int SInt32` vs `M_int UInt32`). The WP manual (Section 2.4.3) documents `cast` as "Select Typed memory model with unlimited casts (unsound)"; however, `int *` and `unsigned int *` are explicitly permitted to alias under ISO C99 6.5p7, and the non-severe warning leaves the resulting proof marked `Valid` with no degraded status.
8. **Missing pointer-width truncation in `phi_int_of_addr` (`plugins/wp/src/MemAddr.ml`, lines 293 to 300; `plugins/wp/src/MemTyped.ml`, lines 940 to 941; `plugins/wp/src/CodeSemantics.ml`, lines 260 to 266):** `MemTyped.loc_of_int` passes an arbitrary integer directly to `MemAddr.addr_of_int` without reducing modulo the target pointer width (`uintptr_t`), and `MemAddr.phi_int_of_addr` unconditionally rewrites `int_of_addr(addr_of_int(a))` to `a`. When converted back to an integer wider than a pointer (such as `unsigned long long` on 32-bit `gcc_x86_32`), `Cint.of_integer` does not truncate to pointer width either. Related neighbor: issue `#2760` addressed missing target-type conversion on `int_of_addr`, whereas this defect affects the `addr_of_int` round-trip truncation.

**Fix.**

1. In `src/lib/qed/term.ml` line 2069, pass `ks` (without `List.rev`) to the `builtins_get` handler.
2. In `plugins/wp/src/MemLoader.ml` lines 305 to 311, only fire the `set_builtin_get` rewrite when every index `k` is provably within its corresponding `env.index_range` bounds (or remove the unguarded `set_builtin_get` rewrite and rely on the guarded `Array_*_access` axiom).
3. In `plugins/wp/src/MemTyped.ml` lines 133 to 156 and 193 to 205, shift `M_f32`..`T_init` to ranks 11..15 so all 16 chunk kinds have distinct ranks, and add `SInt128` and `UInt128` to `all_value_chunks`.
4. In `plugins/wp/src/MemAddr.ml` lines 375 to 397, add `offset (addrof loc)` to the `Vset.range` bounds in the semi-infinite `Rrange` branches (and include `s - 1` on the upper bound for `Rrange(_, obj, None, Some b)`), and in `range_set` map `LOC(l, n)` to the closed interval `[a, a + n - 1]` (or empty when `n <= 0`).
5. In `plugins/wp/src/MemTyped.ml` line 1065, check the full range `[p, p + n)` in `s_valid` for `OBJ` (e.g., via a range-aware `valid_obj` predicate verifying `0 <= offset(p)` and `offset(p) + n <= block_length` for `n > 0`, or checking both endpoints for non-empty ranges).
6. In `plugins/wp/src/MemTyped.ml`, track field byte offsets (or padding slots) in `Layout.clayout` / `Layout.fits`, and require pointed-to types in `C_pointer t1, C_pointer t2` and `P t1, P t2` to satisfy `fits` (or equality) recursively rather than returning true unconditionally.
7. For `Typed+cast`, consider either emitting a severe warning / degrading affected goals when a cast crosses disjoint chunks, or documenting/handling same-width signed/unsigned integer aliasing; users needing sound type-punning can use `-wp-model Bytes`.
8. In `plugins/wp/src/MemTyped.ml` (`loc_of_int`) and/or `plugins/wp/src/MemAddr.ml` (`phi_int_of_addr`), convert the integer argument of `addr_of_int` to the target `uintptr_t` width (or drop the unconditional `int_of_addr(addr_of_int(a)) -> a` rewrite when `a` is not known to fit in pointer width).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
