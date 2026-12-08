#!/bin/sh
# Issue 187: [Kernel] Constant folding in Cil.constFold erases UB alarms,
# double-rounds 64-bit integer-to-float casts, and skips &&/|| normalization
# (src/kernel/services/ast_queries/cil.ml):
#   1. Signed overflow, INT_MIN/-1, INT_MIN%-1, -INT_MIN, invalid shifts
#      wrapped under -constfold (GH #199)
#   2. Absorbing rules (0*e, 0<<e, 0&e, e&&0, e||1) drop UB operands and
#      accept invalid enum constant 0*(1/0) (GH #200)
#   3. 64-bit integer-to-float cast double-rounded through double (GH #201)
#   4. -keep-logical-operators -constfold folds &&/|| to unnormalized operand
#      instead of 0/1 (GH #210)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any defect reproduces, 0 when all 4 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=187-kernel-cil-constfold-ub-float-and-logic
tmp=$(mktemp -d)
frama-c -version

echo "== 1. UB overflow/shift folding ($n-ub.c) =="
frama-c -no-unicode -constfold -eva "$n-ub.c" >"$tmp/ub.log" 2>&1
rc_ub=$?
grep -E "alarms generated|NON TERMINATING" "$tmp/ub.log" || true

echo "== 2a. Absorbing rules drop UB ($n-absorb.c) =="
frama-c -no-unicode -keep-logical-operators -constfold -eva "$n-absorb.c" >"$tmp/absorb.log" 2>&1
rc_ab=$?
grep -E "alarms generated|NON TERMINATING" "$tmp/absorb.log" || true

echo "== 2b. Invalid enum constant 0*(1/0) ($n-absorb-enum.c) =="
frama-c -no-unicode -constfold -eva "$n-absorb-enum.c" >"$tmp/enum.log" 2>&1
rc_en=$?
grep -E "User Error|alarms generated|__retres" "$tmp/enum.log" || true

echo "== 3. 64-bit int-to-float double rounding ($n-i2f.c) =="
frama-c -no-unicode -eva -float-print hex "$n-i2f.c" >"$tmp/i2f.log" 2>&1
rc_i2f=$?
grep -E "check '.*' got status|q IN |f IN |Assertions " "$tmp/i2f.log" || true

echo "== 4. Unnormalized && / || folding ($n-logic.c) =="
frama-c -no-unicode -keep-logical-operators -constfold -eva "$n-logic.c" >"$tmp/logic.log" 2>&1
rc_log=$?
grep -E "check 'ok' got status|a IN |b IN |c IN |Assertions " "$tmp/logic.log" || true

ok_ub=0
if [ "$rc_ub" = 0 ] && grep -q "6 alarms generated" "$tmp/ub.log"; then
  ok_ub=1
fi

ok_ab=0
if [ "$rc_ab" = 0 ] && grep -q "5 alarms generated" "$tmp/absorb.log"; then
  ok_ab=1
fi

ok_en=0
if [ "$rc_en" != 0 ] || grep -q "1 alarm generated" "$tmp/enum.log"; then
  ok_en=1
fi

ok_i2f=0
if [ "$rc_i2f" = 0 ] \
   && ! grep -q "check 'q_ok' got status invalid" "$tmp/i2f.log" \
   && ! grep -q "check 'f_ok' got status invalid" "$tmp/i2f.log"; then
  ok_i2f=1
fi

ok_log=0
if [ "$rc_log" = 0 ] \
   && ! grep -q "check 'ok' got status invalid" "$tmp/logic.log"; then
  ok_log=1
fi

rm -rf "$tmp"
if [ "$ok_ub" = 1 ] && [ "$ok_ab" = 1 ] && [ "$ok_en" = 1 ] && [ "$ok_i2f" = 1 ] && [ "$ok_log" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (ub=$ok_ub, absorb=$ok_ab, absorb_enum=$ok_en, i2f=$ok_i2f, logic=$ok_log)"
  exit 1
fi
