#!/bin/sh
# Issue 199: [Eva] Logic evaluation, behavior status, \freeable, \max/\min crash,
# and offsetmap under-approximation defects:
#   1. check_from looks up From deps at under-approximated assigns zone (GH #123)
#   2. -eva-use-spec emits ensures status with ~hyps:[] (GH #124)
#   3. refine_active treats Unknown assumes as active on per-behavior route (GH #125)
#   4. interp_annot emits raw Invalid for for-behavior assertion on Unknown assumes (GH #126)
#   5. \freeable ignores free() via monotonic Dynamic_Alloc_Bases (GH #127)
#   6. \max/\min exact int range with real arithmetic body crashes Ival.project_float (GH #128)
#   7. Eval_op.find_offsm_under Interval branch adds truncated/misaligned bindings (GH #129)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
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
n=199-eva-logic-eval-behaviors-freeable-and-minmax
tmp=$(mktemp -d)
frama-c -version

echo "== 1. check_from under-approximated assigns zone ($n-from.c) =="
frama-c -no-unicode -eva -from-verify-assigns "$n-from.c" -then -report >"$tmp/from.log" 2>&1
rc_from=$?
grep -E "assigns got status|Froms |a FROM |b FROM " "$tmp/from.log" || true

echo "== 2. -eva-use-spec postcondition without hyps ($n-usespec.c) =="
frama-c -no-unicode -eva -eva-use-spec f "$n-usespec.c" -then -report >"$tmp/usespec.log" 2>&1
rc_usespec=$?
grep -E "using specification|Post-condition |Completely validated" "$tmp/usespec.log" || true

echo "== 3. per-behavior Unknown assumes active ($n-perbhv.c) =="
frama-c -no-unicode -eva "$n-perbhv.c" -then -report >"$tmp/perbhv.log" 2>&1
rc_perbhv=$?
grep -E "precondition got status|Pre-condition for 'never'" "$tmp/perbhv.log" || true

echo "== 4. for-behavior assertion raw Invalid on Unknown assumes ($n-forannot.c) =="
frama-c -no-unicode -eva "$n-forannot.c" -then -report >"$tmp/forannot.log" 2>&1
rc_forannot=$?
grep -E "assertion got status|Assertion for 'never'" "$tmp/forannot.log" || true

printf '%s\n' "== 5. \freeable ignores free() ($n-freeable.c) =="
frama-c -no-unicode -eva "$n-freeable.c" >"$tmp/freeable.log" 2>&1
rc_freeable=$?
grep -E "postcondition 'not_freeable'|__retres IN |statements reached" "$tmp/freeable.log" || true

printf '%s\n' "== 6. \max real arithmetic empty sub-range crash ($n-minmax.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 "$n-minmax.c" >"$tmp/minmax.log" 2>&1
rc_minmax=$?
grep -E "Raised at|Unexpected error|check 'n1' got status" "$tmp/minmax.log" || true
echo "exit=$rc_minmax"

echo "== 7. find_offsm_under Interval truncated binding ($n-subset.c) =="
frama-c -no-unicode -eva "$n-subset.c" -then -report >"$tmp/subset.log" 2>&1
rc_subset=$?
grep -E "Check 'p1'|Check 'p0'|check 'p1' got status" "$tmp/subset.log" || true

ok_from=0
if [ "$rc_from" = 0 ] \
   && ! grep -qE "\[  Valid  \] Froms" "$tmp/from.log"; then
  ok_from=1
fi

ok_usespec=0
if [ "$rc_usespec" = 0 ] \
   && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/usespec.log"; then
  ok_usespec=1
fi

ok_perbhv=0
if [ "$rc_perbhv" = 0 ] \
   && ! grep -q "precondition got status invalid" "$tmp/perbhv.log"; then
  ok_perbhv=1
fi

ok_forannot=0
if [ "$rc_forannot" = 0 ] \
   && ! grep -q "assertion got status invalid" "$tmp/forannot.log"; then
  ok_forannot=1
fi

ok_freeable=0
if [ "$rc_freeable" = 0 ] \
   && ! grep -q "postcondition 'not_freeable' got status invalid" "$tmp/freeable.log" \
   && grep -q "10 statements reached (out of 10)" "$tmp/freeable.log"; then
  ok_freeable=1
fi

ok_minmax=0
if [ "$rc_minmax" = 0 ] \
   && ! grep -q "Unexpected error" "$tmp/minmax.log" \
   && ! grep -q "check 'n1' got status invalid" "$tmp/minmax.log"; then
  ok_minmax=1
fi

ok_subset=0
if [ "$rc_subset" = 0 ] \
   && ! grep -qE "\[  Valid  \] Check 'p1'" "$tmp/subset.log"; then
  ok_subset=1
fi

rm -rf "$tmp"
if [ "$ok_from" = 1 ] && [ "$ok_usespec" = 1 ] && [ "$ok_perbhv" = 1 ] \
   && [ "$ok_forannot" = 1 ] && [ "$ok_freeable" = 1 ] && [ "$ok_minmax" = 1 ] \
   && [ "$ok_subset" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (from=$ok_from, usespec=$ok_usespec, perbhv=$ok_perbhv, forannot=$ok_forannot, freeable=$ok_freeable, minmax=$ok_minmax, subset=$ok_subset)"
  exit 1
fi
