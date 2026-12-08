#!/bin/sh
# Issue 193: [WP] Floating-point soundness bugs in Cfloat and cfloat.mlw, and
# Why3 type error on C float boolean conditions in CodeSemantics:
#   1. Cfloat / Qed collapses signed zero -0.0 to +0.0 in literals and folding (GH #162)
#   2. Cfloat.round unconditionally rewrites to_f32(of_f32 b) -> b (GH #163)
#   3. cfloat.mlw overflow axioms and f32_to_f64/f64_to_f32 derive \false (GH #164)
#   4. cfloat.mlw 2-constructor sign axioms derive \false on NaN (GH #165)
#   5. cfloat.mlw round_float/round_double overflow to +/-inf under RTZ/RTN/RTP (GH #166)
#   6. CodeSemantics emits ill-typed Float32.t vs int comparison on if(x)/!x/x&&y (GH #167)
#
# Image: framac-dropin-src:local (master 438c6df4c2, 35.0~~dev).
#
# Exits 1 when any defect reproduces, 0 when all 6 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=193-wp-cfloat-and-why3-float-soundness-and-crash
tmp=$(mktemp -d)
frama-c -version

echo "== 1. signed zero collapse ($n-neg-zero.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3 "$n-neg-zero.c" >"$tmp/neg_zero.log" 2>&1
rc_nz=$?
grep -E "Proved goals:|Z3 |Alt-Ergo |Timeout|Unknown|Failed" "$tmp/neg_zero.log" || true

echo "== 2. Cfloat.round unconditional to_f32(of_f32 b) -> b ($n-round-of-real.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed "$n-round-of-real.c" >"$tmp/round_real.log" 2>&1
rc_rr=$?
grep -E "Proved goals:|Qed:|Timeout|Unknown" "$tmp/round_real.log" || true

echo "== 3. cfloat.mlw overflow and conversion axioms ($n-cfloat-conv.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 "$n-cfloat-conv.c" >"$tmp/conv.log" 2>&1
rc_conv=$?
grep -E "Proved goals:|Alt-Ergo |Z3 |CVC5 |Timeout|Unknown|Failed" "$tmp/conv.log" || true

echo "== 4. cfloat.mlw 2-constructor sign on NaN ($n-sign-nan.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 "$n-sign-nan.c" >"$tmp/sign_nan.log" 2>&1
rc_sn=$?
grep -E "Proved goals:|Alt-Ergo |Z3 |CVC5 |Timeout|Unknown|Failed" "$tmp/sign_nan.log" || true

echo "== 5. cfloat.mlw directed rounding overflow ($n-round-directed.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3,cvc5 "$n-round-directed.c" >"$tmp/rtz.log" 2>&1
rc_rtz=$?
grep -E "Proved goals:|Alt-Ergo |Z3 |CVC5 |Timeout|Unknown|Failed" "$tmp/rtz.log" || true

echo "== 6. CodeSemantics float boolean Why3 type error ($n-bool-float.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-prover qed,alt-ergo,z3 "$n-bool-float.c" >"$tmp/bool_flt.log" 2>&1
rc_bf=$?
grep -E "Why3 Error|Failed:|Proved goals:" "$tmp/bool_flt.log" || true

ok_nz=0
if [ "$rc_nz" = 0 ] && ! grep -qE "Proved goals:[[:space:]]+8 / 8" "$tmp/neg_zero.log"; then
  ok_nz=1
fi

ok_rr=0
if [ "$rc_rr" = 0 ] && ! grep -qE "Proved goals:[[:space:]]+2 / 2" "$tmp/round_real.log"; then
  ok_rr=1
fi

ok_conv=0
if [ "$rc_conv" = 0 ] && ! grep -qE "Proved goals:[[:space:]]+16 / 16" "$tmp/conv.log"; then
  ok_conv=1
fi

ok_sn=0
if [ "$rc_sn" = 0 ] && ! grep -qE "Proved goals:[[:space:]]+5 / 5" "$tmp/sign_nan.log"; then
  ok_sn=1
fi

ok_rtz=0
if [ "$rc_rtz" = 0 ] && ! grep -qE "Proved goals:[[:space:]]+4 / 4" "$tmp/rtz.log"; then
  ok_rtz=1
fi

ok_bf=0
if [ "$rc_bf" = 0 ] \
   && ! grep -q "Type mismatch between ieee_float.Float32.t and int" "$tmp/bool_flt.log" \
   && ! grep -qE "Failed:[[:space:]]+[1-9]" "$tmp/bool_flt.log"; then
  ok_bf=1
fi

rm -rf "$tmp"
if [ "$ok_nz" = 1 ] && [ "$ok_rr" = 1 ] && [ "$ok_conv" = 1 ] && [ "$ok_sn" = 1 ] && [ "$ok_rtz" = 1 ] && [ "$ok_bf" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (neg_zero=$ok_nz, round_of_real=$ok_rr, cfloat_conv=$ok_conv, sign_nan=$ok_sn, round_directed=$ok_rtz, bool_float=$ok_bf)"
  exit 1
fi
