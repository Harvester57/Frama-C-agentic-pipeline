#!/bin/sh
# Issue 186: [RTE] Missing upper bound on GNU zero-length array variables and
# constant left-shift overflow defects in Rte:
#   1. GNU zero-length array of a Var host gets only 0 <= i (GH #195)
#   2. Constant INT_MAX << 0 / UINT_MAX << 0 flagged as guaranteed RTE (GH #196)
#   3. Constant shift counts >= 2^62 crash with uncaught Z.Overflow (GH #197)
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
n=186-rte-zero-length-array-and-constant-shift
tmp=$(mktemp -d)
frama-c -version

echo "== 1. GNU zero-length array variable ($n-zla.c) =="
frama-c -no-unicode -machdep gcc_x86_64 -rte "$n-zla.c" -print >"$tmp/zla.log" 2>&1
rc_zla=$?
zla_cnt=$(grep -cE "assert rte: (mem_access:|index_bound: i <)" "$tmp/zla.log" || true)
echo "upper-bound or mem_access assertions=$zla_cnt (expected >= 4 across f, g, ctrl)"
grep "assert rte:" "$tmp/zla.log" || true

echo "== 2. constant shift at max representable value ($n-shiftmax.c) =="
frama-c -no-unicode -rte -warn-unsigned-overflow "$n-shiftmax.c" -then -report -print >"$tmp/shiftmax.log" 2>&1
rc_sm=$?
grep -E "guaranteed RTE:|Alarm" "$tmp/shiftmax.log" || true

echo "== 3. constant shift count >= 2^62 crash ($n-shiftcrash.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -rte -debug 1 "$n-shiftcrash.c" >"$tmp/shiftcrash.log" 2>&1
rc_sc=$?
grep -E "guaranteed RTE:|Raised|Unexpected error" "$tmp/shiftcrash.log" || true
echo "exit=$rc_sc"

ok_zla=0
if [ "$rc_zla" = 0 ] && [ "$zla_cnt" -ge 4 ]; then
  ok_zla=1
fi

ok_sm=0
if [ "$rc_sm" = 0 ] \
   && ! grep -q "guaranteed RTE:" "$tmp/shiftmax.log" \
   && ! grep -q "Alarm" "$tmp/shiftmax.log"; then
  ok_sm=1
fi

ok_sc=0
if [ "$rc_sc" = 0 ] \
   && ! grep -q "Unexpected error" "$tmp/shiftcrash.log"; then
  ok_sc=1
fi

rm -rf "$tmp"
if [ "$ok_zla" = 1 ] && [ "$ok_sm" = 1 ] && [ "$ok_sc" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (zla=$ok_zla, shiftmax=$ok_sm, shiftcrash=$ok_sc)"
  exit 1
fi
