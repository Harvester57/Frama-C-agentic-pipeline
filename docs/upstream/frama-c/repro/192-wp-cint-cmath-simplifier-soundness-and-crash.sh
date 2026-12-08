#!/bin/sh
# Issue 192: [WP] Cmath and Cint Qed simplifier soundness defects and
# Z.Overflow crash (plugins/wp/src/Cmath.ml, plugins/wp/src/Cint.ml):
#   1. Cmath.builtin_pow rewrites pow(a, 0) -> 1 and pow(a, 1) -> a without
#      requiring a > 0 (GH #157)
#   2. Cint.smp_cmp_with_lsl treats Sign_val.non_zero as strictly positive,
#      proving ((1 | x) << 1) <= ((1 | x) << 2) (GH #158)
#   3. Cint.smp_bitk_positive omits k >= 0 guard, violating congruence on
#      negative bit index (GH #159)
#   4. Cint.smp_eq_with_lsl_cst checks is_negative instead of not is_positive,
#      proving (1 << k) != 0 for unconstrained k (GH #160)
#   5. Cint.smp_shift raises uncaught Z.Overflow on large constant shift
#      counts (GH #161)
#
# Image: framac-dropin-src:local (master 438c6df4, 35.0~~dev Bromine).
#
# Exits 1 when any defect reproduces, 0 when all 5 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=192-wp-cint-cmath-simplifier-soundness-and-crash
tmp=$(mktemp -d)
frama-c -version

echo "== 1. Cmath.builtin_pow non-positive base ($n-pow.c) =="
frama-c -no-unicode -wp -wp-prover qed -wp-print "$n-pow.c" >"$tmp/pow.log" 2>&1
rc_pow=$?
grep -E "Prover Qed|Proved goals" "$tmp/pow.log" || true

echo "== 2. Cint.smp_cmp_with_lsl Sign_val.non_zero ($n-lsl-cmp.c) =="
frama-c -no-unicode -wp -wp-prover qed -wp-print "$n-lsl-cmp.c" >"$tmp/lsl_cmp.log" 2>&1
rc_lsl_cmp=$?
grep -E "Prover Qed|Proved goals" "$tmp/lsl_cmp.log" || true

echo "== 3. Cint.smp_bitk_positive negative bit index ($n-bittest.ml) =="
cp "$n-bittest.ml" "$tmp/bittest.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,qed,frama-c-wp.core -shared \
    "$tmp/bittest.ml" -o "$tmp/bittest.cmxs" 2>"$tmp/bittest.err"; then
  cat "$tmp/bittest.err" >&2
  rm -rf "$tmp"
  exit 2
fi
frama-c -no-unicode -load-module "$tmp/bittest.cmxs" >"$tmp/bittest.log" 2>&1
rc_bit=$?
cat "$tmp/bittest.log"

echo "== 4. Cint.smp_eq_with_lsl_cst unconstrained shift ($n-lsl-cst.c) =="
frama-c -no-unicode -wp -wp-prover qed -wp-print "$n-lsl-cst.c" >"$tmp/lsl_cst.log" 2>&1
rc_lsl_cst=$?
grep -E "Prover Qed|Proved goals" "$tmp/lsl_cst.log" || true

echo "== 5. Cint.smp_shift Z.Overflow crash ($n-shift-overflow.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -wp -wp-prover qed -wp-msg-key raised -debug 1 "$n-shift-overflow.c" >"$tmp/shift_ovf.log" 2>&1
rc_ovf=$?
grep -E "Raised |Called from Wp__Cint|Unexpected error|Proved goals" "$tmp/shift_ovf.log" || true
echo "exit=$rc_ovf"

ok_pow=0
if [ "$rc_pow" = 0 ] && ! grep -q "Prover Qed returns Valid" "$tmp/pow.log"; then
  ok_pow=1
fi

ok_lsl_cmp=0
if [ "$rc_lsl_cmp" = 0 ] && ! grep -q "Prover Qed returns Valid" "$tmp/lsl_cmp.log"; then
  ok_lsl_cmp=1
fi

ok_bit=0
if [ "$rc_bit" = 0 ] && grep -q "(ok: true)" "$tmp/bittest.log" \
   && ! grep -q "(ok: false)" "$tmp/bittest.log"; then
  ok_bit=1
fi

ok_lsl_cst=0
if [ "$rc_lsl_cst" = 0 ] && ! grep -q "Prover Qed returns Valid" "$tmp/lsl_cst.log"; then
  ok_lsl_cst=1
fi

ok_ovf=0
if [ "$rc_ovf" = 0 ] && ! grep -q "Unexpected error" "$tmp/shift_ovf.log"; then
  ok_ovf=1
fi

rm -rf "$tmp"
if [ "$ok_pow" = 1 ] && [ "$ok_lsl_cmp" = 1 ] && [ "$ok_bit" = 1 ] \
   && [ "$ok_lsl_cst" = 1 ] && [ "$ok_ovf" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (pow=$ok_pow, lsl_cmp=$ok_lsl_cmp, bittest=$ok_bit, lsl_cst=$ok_lsl_cst, shift_ovf=$ok_ovf)"
  exit 1
fi
