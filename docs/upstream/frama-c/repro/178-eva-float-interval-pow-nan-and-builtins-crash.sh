#!/bin/sh
# Issue 178: [Eva] Float_interval.pow drops C99 result 1 on NaN operands and
# Eva split/watch builtins crash on large or non-constant arguments.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == pow(NaN, [0..1]) and pow([0.5..1], NaN) ==
#   [eva:show] 178-eva-float-interval-pow-nan-and-builtins-crash-pow.c:8: Frama_C_show_each_pow_nan_y: NaN
#   [eva:show] 178-eva-float-interval-pow-nan-and-builtins-crash-pow.c:14: Frama_C_show_each_pow_x_nan: NaN
#   == Frama_C_builtin_split >= 2^62 ==
#   [kernel] Unexpected error (Z.Overflow).
#   rc_split=125
#   == Frama_C_watch_value non-constant size ==
#   [eva] 178-eva-float-interval-pow-nan-and-builtins-crash-watch.c:5: Failure: Call to builtin Frama_C_watch_value failed
#   [kernel] Plug-in eva aborted: internal error (Call to builtin Frama_C_watch_value failed).
#   rc_watch=4
#   RESULT: bug present (pow_ok=0, split_ok=0, watch_ok=0)
#
# Expected after fix:
#   - pow_nan prints both Frama_C_show_each_one1 and Frama_C_show_each_one2
#   - Frama_C_builtin_split completes without Z.Overflow (exit 0)
#   - Frama_C_watch_value does not abort with internal error (exit 0 or user error)
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=178-eva-float-interval-pow-nan-and-builtins-crash
tmp=$(mktemp -d)
frama-c -version

echo "== pow(NaN, [0..1]) and pow([0.5..1], NaN) =="
frama-c -no-unicode -eva -warn-special-float none \
  "$n-pow.c" >"$tmp/pow.log" 2>&1
rc1=$?
grep -E 'Frama_C_show_each_' "$tmp/pow.log" || true

echo "== Frama_C_builtin_split >= 2^62 =="
frama-c -no-unicode -eva "$n-split.c" >"$tmp/split.log" 2>&1
rc2=$?
grep -E 'Unexpected error|Frama_C_show_each_x' "$tmp/split.log" || true
echo "rc_split=$rc2"

echo "== Frama_C_watch_value non-constant size =="
frama-c -no-unicode -eva "$n-watch.c" >"$tmp/watch.log" 2>&1
rc3=$?
grep -E 'Failure:|aborted: internal error|User Error|Warning:' "$tmp/watch.log" || true
echo "rc_watch=$rc3"

ok_pow=0
if [ "$rc1" = 0 ] && grep -q 'Frama_C_show_each_one1' "$tmp/pow.log" && grep -q 'Frama_C_show_each_one2' "$tmp/pow.log"; then
  ok_pow=1
fi
ok_split=0
if [ "$rc2" = 0 ] && ! grep -q 'Unexpected error' "$tmp/split.log"; then
  ok_split=1
fi
ok_watch=0
if [ "$rc3" != 4 ] && ! grep -q 'aborted: internal error' "$tmp/watch.log"; then
  ok_watch=1
fi

rm -rf "$tmp"
if [ "$ok_pow" = 1 ] && [ "$ok_split" = 1 ] && [ "$ok_watch" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (pow_ok=$ok_pow, split_ok=$ok_split, watch_ok=$ok_watch)"
  exit 1
fi
