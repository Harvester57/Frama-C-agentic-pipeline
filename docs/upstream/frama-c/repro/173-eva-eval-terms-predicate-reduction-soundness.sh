#!/bin/sh
# Issue 173: [Eva] Memory-predicate, set-operation, and predicate-reduction
# soundness bugs in Eval_terms (plugins/eva/src/legacy/eval_terms.ml):
#   1. Negated \exists reduces body positively (GH #83)
#   2. !\aligned ignores polarity and keeps aligned addresses (GH #84)
#   3. \subset treats may-be-empty flag as definitely-empty (GH #85)
#   4. !\initialized on partially initialized aggregate reduces to Bottom (GH #86)
#   5. \valid on const * empty range returns False (GH #91)
#   6. \valid{L}/\valid_read{L} ignores label L (GH #92)
#   7. Set comprehension keeps non-empty eunder -> \separated False (GH #94)
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Exits 1 when any defect reproduces, 0 when all 7 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=173-eva-eval-terms-predicate-reduction-soundness
tmp=$(mktemp -d)
frama-c -version

echo "== 1. negated exists positive reduce ($n-nexists.c) =="
frama-c -no-unicode -eva "$n-nexists.c" -then -report >"$tmp/nexists.log" 2>&1
rc1=$?
grep -E "got status|Assertions " "$tmp/nexists.log" || true

echo "== 2. negated aligned polarity ($n-aligned.c) =="
frama-c -no-unicode -eva "$n-aligned.c" -then -report >"$tmp/aligned.log" 2>&1
rc2=$?
grep -E "got status|Assertions " "$tmp/aligned.log" || true

echo "== 3. subset maybe-empty ($n-subset.c) =="
frama-c -no-unicode -eva "$n-subset.c" -then -report >"$tmp/subset.log" 2>&1
rc3=$?
grep -E "got status|Assertions " "$tmp/subset.log" || true

echo "== 4. negated initialized aggregate ($n-notinit.c) =="
frama-c -no-unicode -eva "$n-notinit.c" -then -report >"$tmp/notinit.log" 2>&1
rc4=$?
grep -E "got status|NON TERMINATING|Assertions " "$tmp/notinit.log" || true

echo "== 5. valid const empty range ($n-validconst.c) =="
frama-c -no-unicode -eva "$n-validconst.c" -then -report >"$tmp/validconst.log" 2>&1
rc5=$?
grep -E "got status|Assertions " "$tmp/validconst.log" || true

echo "== 6. valid label ignored ($n-validlabel.c) =="
frama-c -no-unicode -eva "$n-validlabel.c" -then -report >"$tmp/validlabel.log" 2>&1
rc6=$?
grep -E "got status|Assertions |Check 'c'" "$tmp/validlabel.log" || true

echo "== 7. comprehension under-approx separated ($n-comprehension.c) =="
frama-c -no-unicode -eva "$n-comprehension.c" -then -report >"$tmp/comp.log" 2>&1
rc7=$?
grep -E "got status|Assertions " "$tmp/comp.log" || true

ok1=0; [ "$rc1" = 0 ] && ! grep -q "check 'c' got status invalid" "$tmp/nexists.log" && ok1=1
ok2=0; [ "$rc2" = 0 ] && ! grep -q "check 'c' got status invalid" "$tmp/aligned.log" && ok2=1
ok3=0; [ "$rc3" = 0 ] && ! grep -q "check 'c1' got status invalid" "$tmp/subset.log" && ! grep -q "check 'c2' got status invalid" "$tmp/subset.log" && ok3=1
ok4=0; [ "$rc4" = 0 ] && ! grep -q "NON TERMINATING FUNCTION" "$tmp/notinit.log" && ok4=1
ok5=0; [ "$rc5" = 0 ] && ! grep -q "check 'c1' got status invalid" "$tmp/validconst.log" && ok5=1
ok6=0; [ "$rc6" = 0 ] && ! grep -qE "Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid" "$tmp/validlabel.log" && ok6=1
ok7=0; [ "$rc7" = 0 ] && ! grep -q "check 'c' got status invalid" "$tmp/comp.log" && ok7=1

rm -rf "$tmp"
if [ "$ok1" = 1 ] && [ "$ok2" = 1 ] && [ "$ok3" = 1 ] && [ "$ok4" = 1 ] && [ "$ok5" = 1 ] && [ "$ok6" = 1 ] && [ "$ok7" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (nexists=$ok1, aligned=$ok2, subset=$ok3, notinit=$ok4, validconst=$ok5, validlabel=$ok6, comp=$ok7)"
  exit 1
fi
