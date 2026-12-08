#!/bin/sh
# Issue 185: [RTE] Missing float_to_int alarms on typedef and enum targets, and
# exact real arithmetic in Float_to_int predicates:
#   1. float_to_int missing on typedef'd integer destination (GH #192)
#   2. float_to_int missing on enum destination (GH #193)
#   3. Alarms.Float_to_int evaluates compound float operands in exact real
#      arithmetic via overflowed_expr_to_term, so WP proves UB casts valid (GH #194)
#
# Image: framac-dropin-src:local (35.0~~dev, master 438c6df4).
#
# Exits 1 when any defect reproduces, 0 when all 3 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=185-rte-float-to-int-typedef-enum-and-real-sum
tmp=$(mktemp -d)
frama-c -version

echo "== 1. float_to_int typedef destination ($n-typedef.c) =="
frama-c -no-unicode -rte "$n-typedef.c" -print >"$tmp/typedef.log" 2>&1
rc_td=$?
td_cnt=$(grep -c "assert rte: float_to_int:" "$tmp/typedef.log" || true)
echo "float_to_int assertions=$td_cnt (expected >= 8 across f1, f2, f3, ctrl)"
grep "assert rte: float_to_int:" "$tmp/typedef.log" || true

echo "== 2. float_to_int enum destination ($n-enum.c) =="
frama-c -no-unicode -rte "$n-enum.c" -print >"$tmp/enum.log" 2>&1
rc_en=$?
en_cnt=$(grep -c "assert rte: float_to_int:" "$tmp/enum.log" || true)
echo "float_to_int assertions=$en_cnt (expected >= 4 across f, ctrl)"
grep "assert rte: float_to_int:" "$tmp/enum.log" || true

echo "== 3. Float_to_int exact real sum ($n-realsum.c) =="
frama-c -no-unicode -wp -wp-rte -wp-prover qed "$n-realsum.c" -then -report -print >"$tmp/realsum.log" 2>&1
rc_rs=$?
grep -E "assert rte: float_to_int:|Proved goals:|Qed:|Partial.*float_to_int" "$tmp/realsum.log" || true

ok_td=0
if [ "$rc_td" = 0 ] && [ "$td_cnt" -ge 8 ]; then
  ok_td=1
fi

ok_en=0
if [ "$rc_en" = 0 ] && [ "$en_cnt" -ge 4 ]; then
  ok_en=1
fi

ok_rs=0
if [ "$rc_rs" = 0 ] \
   && ! grep -q "float_to_int: a + 64.0f <" "$tmp/realsum.log" \
   && ! grep -q "float_to_int: d + 512.0 <" "$tmp/realsum.log" \
   && ! grep -q "\[ Partial \] Assertion 'rte,float_to_int'" "$tmp/realsum.log"; then
  ok_rs=1
fi

rm -rf "$tmp"
if [ "$ok_td" = 1 ] && [ "$ok_en" = 1 ] && [ "$ok_rs" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (typedef=$ok_td, enum=$ok_en, realsum=$ok_rs)"
  exit 1
fi
