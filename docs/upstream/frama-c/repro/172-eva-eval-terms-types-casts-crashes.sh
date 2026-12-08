#!/bin/sh
# Issue 172: [Eva] Term typing, cast, and logic-variable narrowing defects in
# Eval_terms (plugins/eva/src/legacy/eval_terms.ml):
#   1. ~ on integer term with stale unsigned etype (GH #82)
#   2. (_Bool)e treated as no-op on narrow unsigned types (GH #87)
#   3. \block_length given char * etype crashes infer_binop_res_type (GH #88)
#   4. Float-to-int logic cast silently drops out-of-range values (GH #89)
#   5. Integer logic variable narrowed by real crashes Ival.add_int (GH #90)
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Exits 1 when any defect reproduces, 0 when all 5 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=172-eva-eval-terms-types-casts-crashes
tmp=$(mktemp -d)
frama-c -version

echo "== 1. bnot unsigned etype ($n-bnot.c) =="
frama-c -no-unicode -eva "$n-bnot.c" -then -report >"$tmp/bnot.log" 2>&1
rc_bnot=$?
grep -E "assertion 'neg' got status|NON TERMINATING|Assertions " "$tmp/bnot.log" || true

echo "== 2. bool cast noop ($n-bool.c) =="
frama-c -no-unicode -eva "$n-bool.c" -then -report >"$tmp/bool.log" 2>&1
rc_bool=$?
grep -E "check 'c1' got status|Assertions " "$tmp/bool.log" || true

echo "== 3. block_length etype crash ($n-blocklen.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 "$n-blocklen.c" >"$tmp/blocklen.log" 2>&1
rc_bl=$?
grep -E "Raised at|Unexpected error|Assertions " "$tmp/blocklen.log" || true
echo "exit=$rc_bl"

echo "== 4. float-to-int cast range ($n-f2i.c) =="
frama-c -no-unicode -eva "$n-f2i.c" -then -report >"$tmp/f2i.log" 2>&1
rc_f2i=$?
grep -E "d IN |check 'c' got status|alarms generated|Assertions " "$tmp/f2i.log" || true

echo "== 5. integer var narrowed by real crash ($n-realnarrow.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 "$n-realnarrow.c" >"$tmp/realnarrow.log" 2>&1
rc_rn=$?
grep -E "Raised at|Unexpected error|Assertions " "$tmp/realnarrow.log" || true
echo "exit=$rc_rn"

ok_bnot=0
if [ "$rc_bnot" = 0 ] \
   && ! grep -q "assertion 'neg' got status invalid" "$tmp/bnot.log" \
   && ! grep -q "NON TERMINATING FUNCTION" "$tmp/bnot.log"; then
  ok_bnot=1
fi

ok_bool=0
if [ "$rc_bool" = 0 ] \
   && ! grep -q "check 'c1' got status invalid" "$tmp/bool.log"; then
  ok_bool=1
fi

ok_bl=0
if [ "$rc_bl" = 0 ] \
   && ! grep -q "Unexpected error" "$tmp/blocklen.log" \
   && ! grep -q "check 'c' got status invalid" "$tmp/blocklen.log"; then
  ok_bl=1
fi

ok_f2i=0
if [ "$rc_f2i" = 0 ] \
   && ! (grep -qE "Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid" "$tmp/f2i.log" \
         && grep -q "0 alarms generated" "$tmp/f2i.log"); then
  ok_f2i=1
fi

ok_rn=0
if [ "$rc_rn" = 0 ] \
   && ! grep -q "Unexpected error" "$tmp/realnarrow.log"; then
  ok_rn=1
fi

rm -rf "$tmp"
if [ "$ok_bnot" = 1 ] && [ "$ok_bool" = 1 ] && [ "$ok_bl" = 1 ] && [ "$ok_f2i" = 1 ] && [ "$ok_rn" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (bnot=$ok_bnot, bool=$ok_bool, blocklen=$ok_bl, f2i=$ok_f2i, realnarrow=$ok_rn)"
  exit 1
fi
