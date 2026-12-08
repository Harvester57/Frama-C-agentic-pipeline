# WP Cmath and Cint: Qed Simplifier Soundness Defects and Z.Overflow Crash

- **Package:** `192`
- **Tracker:** `pub/frama-c` (`[WP]`)
- **Severity:** Four soundness defects and one analyzer crash (`exit 125`, `Z.Overflow`) in WP Qed simplifiers
- **Affected versions:** Frama-C `master` (`438c6df4`, `35.0~~dev (Bromine)`) (originally identified during differential verification against `34.0~beta (Selenium)`)
- **Affected files:** `plugins/wp/src/Cmath.ml` (`builtin_pow`, lines 257–263), `plugins/wp/share/why3/frama_c_wp/cmath.mlw` (lines 79–96), `plugins/wp/src/Cint.ml` (`smp_bitk_positive`, lines 449–496, 816; `smp_shift`, lines 531–544; `smp_eq_with_lsl_cst`, lines 690–699; `smp_cmp_with_lsl`, lines 715–720; sibling unguarded shift sites at lines 688, 758, 1328–1329, 1336–1337, 1428–1429, 1437–1438), `src/lib/zarith/z.ml` (`shift_left_z`, `shift_right_z`, lines 43–44), `src/kernel/services/abstract_interp/sign_val.ml` (lines 9–26)
- **Filing text:** [`./filing/192-wp-cint-cmath-simplifier-soundness-and-crash-issue.md`](./filing/192-wp-cint-cmath-simplifier-soundness-and-crash-issue.md)
- **Reproducer:** [`./repro/192-wp-cint-cmath-simplifier-soundness-and-crash.sh`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash.sh) ([`pow`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash-pow.c), [`lsl-cmp`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash-lsl-cmp.c), [`bittest`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash-bittest.ml), [`lsl-cst`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash-lsl-cst.c), [`shift-overflow`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash-shift-overflow.c))
- **Patch:** [`./patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch`](./patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch) ([MR text](./filing/192-wp-cint-cmath-simplifier-soundness-and-crash-mr.md))
- **Tracking issues (`Harvester57/Frama-C-verification`):** `#157`, `#158`, `#159`, `#160`, `#161`

## Diagnosis

All five defects occur in WP's Qed simplifier hooks in `plugins/wp/src/Cmath.ml` and `plugins/wp/src/Cint.ml` on `master` (`438c6df4`):

1. **`Cmath.builtin_pow` omits `a > 0` guard (`#157`, soundness, CLI-reachable):**
   - `Cmath.ml:258–263` rewrites `pow(a, 0) -> 1.0` and `pow(a, 1) -> a` unconditionally, without checking `domain_log a` (`0.0 < a`).
   - `plugins/wp/share/why3/frama_c_wp/cmath.mlw:79–96` defines `Pow_def`, `Pow_x_zero`, and `Pow_x_one` exclusively under `x > 0.0`.
   - Qed proves `/*@ lemma pow_nonpos: \pow(0.0, 0.0) == 1.0 && \pow(-1.0, 1.0) == -1.0; */` `Valid`.

2. **`Cint.smp_cmp_with_lsl` treats `Sign_val.non_zero` as strictly positive (`#158`, soundness, CLI-reachable):**
   - `Cint.ml:715–720` checks `not sign_a.Sign_val.zero && (cmp == e_eq || sign_a.Sign_val.pos)` to justify simplifying `(a << p) cmp (a << q)` to `p cmp q`.
   - `Sign_val.non_zero` (`sign_val.ml:21`) has `{ pos = true; zero = false; neg = true }`, so `Sign.get (1 | x) = non_zero` satisfies the branch meant for `Sign_val.gt_zero`.
   - Qed proves `/*@ lemma bad_lsl_cmp: \forall integer x; ((1 | x) << 1) <= ((1 | x) << 2); */` `Valid`, even though at `x = -2` the LHS is `-2` and the RHS is `-4` (`-2 <= -4` is false).

3. **`Cint.smp_bitk_positive` omits `k >= 0` guard (`#159`, soundness, OCaml API):**
   - `Cint.ml:449–496` is registered on `p_bit_test` at line 816 with a comment `(* requires k>=0 *)` on line 450, but never verifies `is_positive ~strict:false k`.
   - `bit_test (lsr x 1) (-1)` rewrites to `bit_test x 0` (line 461), which instantiates to `true` at `x = 5`, while `bit_test (lsr 5 1) (-1) = bit_test 2 (-1)` rewrites via `match_power2` (line 452) to `e_eq 1 (-1) = false`, breaking equality congruence.

4. **`Cint.smp_eq_with_lsl_cst` checks `is_negative` instead of `not is_positive` (`#160`, soundness, CLI-reachable):**
   - `Cint.ml:691` guards the rule `(a1 << e) == b1 -> false` with `if is_negative ~strict:true e then raise Not_found` instead of `if not (is_positive ~strict:false e) then raise Not_found`.
   - For unconstrained `k`, `Sign.get k = top`, so `is_negative ~strict:true k` is `false`, and Qed proves `/*@ lemma bad_lsl_cst: \forall integer k; (1 << k) != 0; */` `Valid` even though `Cbits.lsl` is uninterpreted for `k < 0`.

5. **`Cint.smp_shift` raises uncaught `Z.Overflow` on large constant shift counts (`#161`, crash, CLI-reachable):**
   - `Cint.ml:538` calls `zf c1 c2` (`Z.shift_left_z` / `Z.shift_right_z` in `src/lib/zarith/z.ml:43–44`, which call `Z.to_int y`) without catching `Z.Overflow` (whereas `two_power_k` and `two_power_k_minus1` at `Cint.ml:669–675` do catch `Z.Overflow` and convert to `Not_found`).
   - `/*@ lemma shift_overflow: (1 << 4611686018427387904) == 0; */` crashes Frama-C WP with exit code 125 (`Unexpected error (Z.Overflow)`). Passing `-wp-msg-key raised` bypasses `Wp__Register.step_finally` (`register.ml:977`) and exposes the full backtrace from `Z.to_int` -> `Fclib__Z.shift_left_z` -> `Wp__Cint.smp_shift`.
   - Sibling unguarded `Z.shift_left_z` / `Z.shift_right_z` call sites in `Cint.ml`: lines 457, 688, 758, 1328–1329, 1336–1337, 1428–1429, 1437–1438.

## Formal Witness Reference

Each defect is formally refuted against its specification in `wp-qed-verified/rocq/NegativeWitnesses.v`:

- `refute_buggy_cmath_pow_nonpos` / `fixed_cmath_pow_nonpos_satisfies_spec`
- `refute_buggy_cint_lsl_cmp_nonzero` / `fixed_cint_lsl_cmp_nonzero_satisfies_spec`
- `refute_buggy_cint_bittest_neg_k` / `fixed_cint_bittest_neg_k_satisfies_spec`
- `refute_buggy_cint_lsl_cst_unconstrained_shift` / `fixed_cint_lsl_cst_unconstrained_shift_satisfies_spec`
- `refute_buggy_cint_shift_overflow_crash` / `fixed_cint_shift_overflow_crash_satisfies_spec`

## Duplicate Search

Checked [`./README.md`](./README.md) and ran read-only `glab api` searches on `pub/frama-c` (issues and merge requests, all states, 2026-12-08) for `builtin_pow`, `Cmath`, `Cint`, `smp_shift`, `bit_test`, `Z.Overflow`, `lsl`, and `pow`. Close neighbors inspected and ruled out:

- `#2792` (closed): right-shift (`>>`) comparison soundness in `smp_leq_with_lsr` (already fixed on `438c6df4`; distinct from `smp_cmp_with_lsl` / `smp_eq_with_lsl_cst`).
- `#2762` (open): completeness of the Why3 `bit_test`/`land` axiomatization (distinct from `smp_bitk_positive` missing `k >= 0`).
- `#2550` (closed): `Z.Overflow` in `cabs2cil.ml` on large `switch` case ranges (unrelated to WP `Cint.smp_shift`).

## Verification

Verified offline (`--network=none`) inside `framac-dropin-src:local` (`35.0~~dev (Bromine)`, `master` `438c6df4c2ad8f2de022cf866ed56a30e685117a`, Debian GNU/Linux 13 trixie, glibc 2.41, gcc 14.2.0):

- [`./repro/192-wp-cint-cmath-simplifier-soundness-and-crash.sh`](./repro/192-wp-cint-cmath-simplifier-soundness-and-crash.sh) exits `1` before the patch (`RESULT: bug present (pow=0, lsl_cmp=0, bittest=0, lsl_cst=0, shift_ovf=0)`, with `exit=125` and full `OCAMLRUNPARAM=b` `-wp-msg-key raised -debug 1` backtrace for `shift-overflow.c`) and exits `0` after installing [`./patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch`](./patches/192-wp-cint-cmath-simplifier-soundness-and-crash.patch) (`RESULT: fixed`, all 5 checks pass).
- Regression test `plugins/wp/tests/wp/cint_cmath_simplifiers.i` fails on unpatched `master` and passes with the patch; `./dev/test.sh -p plugins/wp/tests/wp plugins/wp/tests/wp_acsl plugins/wp/tests/wp_bts plugins/wp/tests/wp_plugin plugins/wp/tests/wp_typed` passes with zero diffs on existing oracles (standalone and stacked with `191`); `./dev/check-files.sh -p HEAD~1` passes.
