# [WP] Qed simplifier soundness defects and Z.Overflow crash in Cmath and Cint

<!-- Everything below this line is the issue description. -->

### Summary

Five related Qed simplifier defects in WP's `Cmath` and `Cint` built-ins (`plugins/wp/src/Cmath.ml` and `plugins/wp/src/Cint.ml`) cause Qed to prove false or under-specified ACSL lemmas valid, break equality congruence on `bit_test`, and crash WP with an uncaught `Z.Overflow` exception:

1. `Cmath.builtin_pow` simplifies `pow(a, 0)` to 1 and `pow(a, 1)` to `a` unconditionally without checking `a > 0`, even though `cmath.mlw` only defines and axiomatizes `pow x y` for strictly positive bases (`x > 0.0`). Qed proves `\pow(0.0, 0.0) == 1.0 && \pow(-1.0, 1.0) == -1.0` valid.
2. `Cint.smp_cmp_with_lsl` checks `not sign_a.zero && sign_a.pos` to decide whether `a` is strictly positive, which also holds for `Sign_val.non_zero` (`{ neg = true; zero = false; pos = true }`). Qed therefore proves the false universal lemma `((1 | x) << 1) <= ((1 | x) << 2)` valid (false at `x = -2`, where -2 is greater than -4).
3. `Cint.smp_bitk_positive` is registered on `p_bit_test` without checking `k >= 0`, even though its rewrite rules assume a non-negative bit index. Via the public `Wp.Cint.bit_test` API (or any tactic/driver building `bit_test` with a negative index), `bit_test(lsr(x, 1), -1)` rewrites to `bit_test(x, 0)` (evaluating to true at `x = 5`), whereas `bit_test(lsr(5, 1), -1) = bit_test(2, -1)` rewrites to false, violating equality congruence.
4. `Cint.smp_eq_with_lsl_cst` guards `(a1 << e) == b1` with `if is_negative ~strict:true e then raise Not_found` instead of requiring `is_positive ~strict:false e`. For an unconstrained shift count `k`, `is_negative ~strict:true k` is false, so Qed proves `(1 << k) != 0` valid even though `Cbits.lsl` is uninterpreted for negative shift counts.
5. `Cint.smp_shift` passes constant shift counts directly to `Z.shift_left_z` and `Z.shift_right_z` without catching `Z.Overflow` (unlike `two_power_k` and `two_power_k_minus1` in the same file). A large constant shift count such as `1 << 4611686018427387904` crashes Frama-C WP with exit code 125.

Defects 1, 2, 4, and 5 reproduce directly from C/ACSL with `frama-c -wp`; defect 3 is reproduced via the public `Wp.Cint.bit_test` OCaml API.

### Steps to reproduce the issue

1. Unconditional `pow` simplification on non-positive bases — `pow.c`:

```c
/*@ lemma pow_nonpos: \pow(0.0, 0.0) == 1.0 && \pow(-1.0, 1.0) == -1.0; */
```

```sh
frama-c -no-unicode -wp -wp-prover qed -wp-print pow.c
```

2. False shift inequality from `Sign_val.non_zero` — `lsl_cmp.c`:

```c
/*@ lemma bad_lsl_cmp: \forall integer x; ((1 | x) << 1) <= ((1 | x) << 2); */
```

```sh
frama-c -no-unicode -wp -wp-prover qed -wp-print lsl_cmp.c
```

3. Missing non-negative bit-index guard in `smp_bitk_positive` — `bittest.ml`:

```ocaml
module Lang = Wp.Lang
module F = Wp.Lang.F
module Cint = Wp.Cint
module Cfloat = Wp.Cfloat
module Factory = Wp.Factory
module WpContext = Wp.WpContext
module LogicBuiltins = Wp.LogicBuiltins

let pp_term t = Format.asprintf "%a" F.pp_term t
let pp_pred p = Format.asprintf "%a" F.pp_pred p

let run () =
  Lang.local (fun () ->
    let x_var = Lang.freshvar ~basename:"x" Lang.t_int in
    let x = F.e_var x_var in
    let p_lsr = Cint.bit_test (Cint.l_lsr x (F.e_int 1)) (F.e_int (-1)) in
    let p_lsr_at5 = F.p_bool (F.QED.e_subst_var x_var (F.e_int 5) (F.e_prop p_lsr)) in
    let lsr_5_1 = Cint.l_lsr (F.e_int 5) (F.e_int 1) in
    let p_direct = Cint.bit_test lsr_5_1 (F.e_int (-1)) in
    let congruent =
      not (F.equal (F.e_prop p_lsr_at5) F.e_true
           && F.equal (F.e_prop p_direct) F.e_false)
    in
    Format.printf "lsr(5, 1) = %s@." (pp_term lsr_5_1);
    Format.printf "bit_test(lsr(x, 1), -1) = %s@." (pp_pred p_lsr);
    Format.printf "subst(x=5, bit_test(lsr(x, 1), -1)) = %s@." (pp_pred p_lsr_at5);
    Format.printf "bit_test(lsr(5, 1), -1) = %s@." (pp_pred p_direct);
    Format.printf "bittest_neg_k_congruent: %b (ok: %b)@." congruent congruent
  ) ()

let main () =
  let drv = LogicBuiltins.new_driver ~id:"repro_192_bittest" () in
  let setup = { Factory.default with cint = Cint.Machine; cfloat = Cfloat.Float } in
  let model = Factory.instance setup drv in
  WpContext.on_context (model, WpContext.Global) run ()

let () = Frama_c_kernel.Boot.Main.extend main
```

```sh
ocamlfind ocamlopt -package frama-c.kernel,qed,frama-c-wp.core -shared bittest.ml -o bittest.cmxs
frama-c -no-unicode -load-module ./bittest.cmxs
```

4. Unconstrained shift count in `smp_eq_with_lsl_cst` — `lsl_cst.c`:

```c
/*@ lemma bad_lsl_cst: \forall integer k; (1 << k) != 0; */
```

```sh
frama-c -no-unicode -wp -wp-prover qed -wp-print lsl_cst.c
```

5. Crash on large constant shift count — `shift_overflow.c`:

```c
/*@ lemma shift_overflow: (1 << 4611686018427387904) == 0; */
```

```sh
OCAMLRUNPARAM=b frama-c -no-unicode -wp -wp-prover qed -wp-msg-key raised -debug 1 shift_overflow.c
```

### Expected behaviour

1. `pow.c`: because neither 0.0 nor -1.0 satisfies `x > 0.0` (the domain guard of `Pow_def`, `Pow_x_zero`, and `Pow_x_one` in `cmath.mlw`), Qed must not simplify `pow_nonpos` to true.
2. `lsl_cmp.c`: at `x = -2`, `1 | (-2)` is -1, so `((1 | x) << 1)` is -2 and `((1 | x) << 2)` is -4, making `-2 <= -4` false. Qed must not prove `bad_lsl_cmp` valid.
3. `bittest.ml`: `smp_bitk_positive` must not rewrite `bit_test(e, k)` unless `k >= 0` is established, so `bit_test(lsr(x, 1), -1)` instantiated at `x = 5` cannot evaluate to true while `bit_test(lsr(5, 1), -1)` evaluates to false.
4. `lsl_cst.c`: because `Cbits.lsl` is unspecified for negative shift counts, Qed must not prove `(1 << k) != 0` valid for an unconstrained `k`.
5. `shift_overflow.c`: WP must not crash with `Z.Overflow`; `smp_shift` should raise `Not_found` (leaving the term unsimplified) when the shift count cannot be evaluated safely.

### Actual behaviour

All five reproducers fail on `master` (`438c6df4`):

1. `pow.c` (exit code 0; Qed proves the lemma valid):

```text
[kernel] Parsing pow.c (with preprocessing)
[wp] Running WP plugin...
[wp] 1 goal scheduled
[wp] [Cache] not used
[wp] Proved goals:    1 / 1
  Qed:             1
------------------------------------------------------------
  Global
------------------------------------------------------------

Goal Lemma 'pow_nonpos':
Prove: true.
Prover Qed returns Valid

------------------------------------------------------------
```

2. `lsl_cmp.c` (exit code 0; Qed proves the false universal inequality valid):

```text
[kernel] Parsing lsl_cmp.c (with preprocessing)
[wp] Running WP plugin...
[wp] 1 goal scheduled
[wp] [Cache] not used
[wp] Proved goals:    1 / 1
  Qed:             1
------------------------------------------------------------
  Global
------------------------------------------------------------

Goal Lemma 'bad_lsl_cmp':
Prove: true.
Prover Qed returns Valid

------------------------------------------------------------
```

3. `bittest.ml` (exit code 0; equality congruence violated on negative bit index):

```text
lsr(5, 1) = 2
bit_test(lsr(x, 1), -1) = (bit_test x_0 0)
subst(x=5, bit_test(lsr(x, 1), -1)) = true
bit_test(lsr(5, 1), -1) = false
bittest_neg_k_congruent: false (ok: false)
```

4. `lsl_cst.c` (exit code 0; Qed proves `(1 << k) != 0` valid for unconstrained `k`):

```text
[kernel] Parsing lsl_cst.c (with preprocessing)
[wp] Running WP plugin...
[wp] 1 goal scheduled
[wp] [Cache] not used
[wp] Proved goals:    1 / 1
  Qed:             1
------------------------------------------------------------
  Global
------------------------------------------------------------

Goal Lemma 'bad_lsl_cst':
Prove: true.
Prover Qed returns Valid

------------------------------------------------------------
```

5. `shift_overflow.c` (exit code 125; uncaught `Z.Overflow` in `Wp.Cint.smp_shift`):

```text
[kernel] Parsing shift_overflow.c (with preprocessing)
[wp] Running WP plugin...
[kernel] Unexpected error (Z.Overflow).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

<details>
<summary>Full backtrace for shift_overflow.c</summary>

```text
[kernel] Parsing shift_overflow.c (with preprocessing)
[wp] Running WP plugin...
[kernel:backtrace] 
  Current location was: <generated by Frama-C kernel>
  The full backtrace is:
  Raised by primitive operation at Z.to_int in file "z.ml", line 221, characters 46-56
  Called from Fclib__Z.shift_left_z in file "src/lib/zarith/z.ml", line 43, characters 36-46
  Called from Wp__Cint.smp_shift in file "plugins/wp/src/Cint.ml", line 538, characters 15-25
  Called from Qed__Term.Make.builtin_fun in file "src/lib/qed/term.ml", line 936, characters 8-51
  Called from Qed__Cache.Unary.compute in file "src/lib/qed/cache.ml", line 54, characters 19-22
  Called from Wp__Cvalues.Logic.apply_lift in file "plugins/wp/src/Cvalues.ml", line 715, characters 11-35
  Called from Wp__Warning.handle in file "plugins/wp/src/Warning.ml", line 131, characters 6-10
  Called from Wp__LogicSemantics.Make.term_trigger in file "plugins/wp/src/LogicSemantics.ml", line 998, characters 12-32
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Wp__LogicSemantics.Make.val_of_term in file "plugins/wp/src/LogicSemantics.ml", line 85, characters 10-23
  Called from Wp__LogicSemantics.Make.term_equal in file "plugins/wp/src/LogicSemantics.ml", line 331, characters 14-33
  Called from Wp__Warning.handle in file "plugins/wp/src/Warning.ml", line 131, characters 6-10
  Called from Wp__LogicSemantics.Make.pred_trigger in file "plugins/wp/src/LogicSemantics.ml", line 1009, characters 12-42
  Called from Stdlib__Fun.protect in file "fun.ml", line 34, characters 8-15
  Re-raised at Stdlib__Fun.protect in file "fun.ml", line 39, characters 6-52
  Called from Wp__LogicCompiler.Make.compile_step.(fun) in file "plugins/wp/src/LogicCompiler.ml", line 431, characters 21-32
  Called from Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 43, characters 14-17
  Re-raised at Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 44, characters 37-48
  Called from Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 43, characters 14-17
  Re-raised at Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 44, characters 37-48
  Called from Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 43, characters 14-17
  Re-raised at Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 44, characters 37-48
  Called from Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 43, characters 14-17
  Re-raised at Wp__Context.bind_with in file "plugins/wp/src/Context.ml", line 44, characters 37-48
  Called from Wp__LogicCompiler.Make.compile_lemma in file "plugins/wp/src/LogicCompiler.ml", line 497, characters 6-65
  Called from Wp__LogicCompiler.Make.define_lemma in file "plugins/wp/src/LogicCompiler.ml", line 800, characters 6-67
  Called from Wp__LogicCompiler.Make.lemma in file "plugins/wp/src/LogicCompiler.ml", line 816, characters 24-46
  Called from Wp__CfgWP.VC.register_lemma in file "plugins/wp/src/cfgWP.ml", line 1630, characters 32-43
  Called from Stdlib__Map.Make.iter in file "map.ml", line 310, characters 20-25
  Called from Wp__CfgGenerator.Make.compute.(fun) in file "plugins/wp/src/cfgGenerator.ml", lines 210-213, characters 12-43
  Called from Wp__WpContext.on_context in file "plugins/wp/src/wpContext.ml", line 125, characters 17-20
  Re-raised at Wp__WpContext.on_context in file "plugins/wp/src/wpContext.ml", line 132, characters 4-13
  Called from Wp__CfgGenerator.Make.compute in file "plugins/wp/src/cfgGenerator.ml", lines 208-220, characters 8-16
  Called from Wp__Register.cmdline_run in file "plugins/wp/src/register.ml", line 828, characters 16-57
  Called from Stdlib__List.iter in file "list.ml", line 114, characters 12-15
  Called from Stdlib__Queue.iter.iter in file "queue.ml", line 130, characters 6-15
  Called from Frama_c_kernel_base__Boot.play_analysis in file "src/kernel/internals/runtime/boot.ml", line 24, characters 4-17
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel_one_shot in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 946, characters 2-9
  Called from Frama_c_kernel_base__Cmdline.play_in_toplevel in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 979, characters 18-64
  Called from Frama_c_kernel_base__Cmdline.catch_toplevel_run in file "src/kernel/services/cmdline_parameters/cmdline.ml", line 189, characters 4-8
[kernel] Unexpected error (Z.Overflow).
  Please report as 'crash' at https://git.frama-c.com/pub/frama-c/issues
  Your Frama-C version is 35.0~~dev (Bromine).
  Note that a version and a backtrace alone often do not contain enough
  information to understand the bug. Guidelines for reporting bugs are at:
  https://git.frama-c.com/pub/frama-c/-/wikis/Guidelines-for-reporting-bugs
```

</details>

### Contextual information

- Frama-C installation mode: from source (`master`)
- Frama-C version: 35.0~~dev (Bromine), `master` at `438c6df4`
- Plug-in used: WP (`Cmath.ml` and `Cint.ml`)
- OS name: Debian GNU/Linux
- OS version: 13 (trixie; glibc 2.41, gcc 14.2.0)

### Additional information (optional)

**Cause.** On `438c6df4`:

1. **`Cmath.builtin_pow`** (`plugins/wp/src/Cmath.ml`, lines 257 to 263): rewrites `pow(a, 0)` to 1 and `pow(a, 1)` to `a` without checking `domain_log a` (`0.0 < a`), even though `builtin_exp` and `builtin_log` just above (lines 243 and 252) check `domain_log x` and `plugins/wp/share/why3/frama_c_wp/cmath.mlw` (lines 79 to 96) guards `Pow_def`, `Pow_x_zero`, and `Pow_x_one` with `x > 0.0`.
2. **`Cint.smp_cmp_with_lsl`** (`plugins/wp/src/Cint.ml`, lines 715 to 720): tests `not sign_a.Sign_val.zero && (cmp == e_eq || sign_a.Sign_val.pos)`. Because `Sign_val` represents signs as three maybe-flags (`src/kernel/services/abstract_interp/sign_val.ml`, lines 9 to 26), `Sign_val.non_zero` has `pos = true`, `zero = false`, and `neg = true`. Thus `1 | x` (which has sign `non_zero`) satisfies the branch intended for `a > 0` (`Sign_val.gt_zero sign_a`).
3. **`Cint.smp_bitk_positive`** (`plugins/wp/src/Cint.ml`, lines 449 to 496 and 816): registered directly as the Qed built-in for `p_bit_test` with a comment `(* requires k>=0 *)` on line 450, but never enforces `is_positive ~strict:false k` before rewriting `match_power2`, `lsr`, `lsl`, bitwise connectives, or C integer conversions.
4. **`Cint.smp_eq_with_lsl_cst`** (`plugins/wp/src/Cint.ml`, lines 690 to 699): line 691 tests `if is_negative ~strict:true e then raise Not_found`, which only rejects expressions proved strictly negative rather than requiring `e >= 0` (`if not (is_positive ~strict:false e) then raise Not_found`), even though the comments on lines 694 and 697 explicitly state `e >= 0`.
5. **`Cint.smp_shift`** (`plugins/wp/src/Cint.ml`, lines 531 to 544): line 538 calls `zf c1 c2` (`Z.shift_left_z` or `Z.shift_right_z` in `src/lib/zarith/z.ml`, lines 43 to 44, which call `Z.to_int y`) without catching `Z.Overflow` or bounding the shift count. Other sites in `Cint.ml` share the same unguarded `Z.shift_left_z` / `Z.shift_right_z` calls (`smp_bitk_positive` line 457, `smp_eq_with_lsl_cst` line 688, `smp_eq_with_lsr` line 758, and `Masks` lines 1328 to 1329, 1336 to 1337, 1428 to 1429, and 1437 to 1438).

Note that this issue is distinct from the closed right-shift comparison bug #2792 (which concerned `smp_leq_with_lsr` on `>>`) and from #2762 (which concerns completeness of the Why3 `bit_test`/`land` axiomatization).

**Fix.**

1. Guard both `builtin_pow` rules in `Cmath.ml` with `domain_log a` (matching `cmath.mlw` and `builtin_exp`/`builtin_log`).
2. In `Cint.smp_cmp_with_lsl`, replace `sign_a.Sign_val.pos` with `Sign_val.gt_zero sign_a` (i.e. `not sign_a.neg && not sign_a.zero`).
3. At the entry of `Cint.smp_bitk_positive`, check `if not (is_positive ~strict:false k) then raise Not_found`.
4. In `Cint.smp_eq_with_lsl_cst`, replace `if is_negative ~strict:true e then raise Not_found` with `if not (is_positive ~strict:false e) then raise Not_found`.
5. Wrap `Z.shift_left_z` and `Z.shift_right_z` calls in `Cint.ml` (`smp_shift` and the sibling sites listed above) with safe shift helpers that catch `Z.Overflow` (and cap huge left-shift exponents similarly to `Z.two_power`) and raise `Not_found` (or return `Masks.top` in `Masks`).

The analysis was prepared with LLM assistance; I reviewed it and ran the reproducers described above.
