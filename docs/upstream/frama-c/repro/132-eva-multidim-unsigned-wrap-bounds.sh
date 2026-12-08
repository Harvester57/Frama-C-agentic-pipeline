#!/bin/sh
# Issue 132: [Eva] Unsound unsigned wraparound handling in the multidim domain
# (Bound.of_exp, Bound.linearity, and Cell_memory.Model.update_var_references)
# treats wrapping unsigned C arithmetic as unbounded mathematical integers,
# causing Eva with -eva-domains multidim to reduce valid reads a[0] to bottom
# without alarms and mark both reachable functions NON TERMINATING FUNCTION
# while concrete C99 execution completes cleanly under UBSan/ASan.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/132-eva-multidim-unsigned-wrap-bounds.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     132-eva-multidim-unsigned-wrap-bounds.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     led to bottom without alarms:
#     led to bottom without alarms:
#   [eva:final-states] Values at end of function test_bound_wrap:
#     NON TERMINATING FUNCTION
#   [eva:final-states] Values at end of function test_incr_wrap:
#     NON TERMINATING FUNCTION
#   [eva:final-states] Values at end of function main:
#   RESULT: bug present (nonterm=2, bottom=2, retres=0)
#
# Output after (master 438c6df4 + patches/132-eva-multidim-unsigned-wrap-bounds.patch):
#   35.0~~dev (Bromine)
#   [eva:final-states] Values at end of function test_bound_wrap:
#     __retres ∈ {7}
#   [eva:final-states] Values at end of function test_incr_wrap:
#     __retres ∈ {7}
#   [eva:final-states] Values at end of function main:
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=132-eva-multidim-unsigned-wrap-bounds
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains multidim "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'led to bottom without alarms|Values at end of function|NON TERMINATING FUNCTION|__retres ∈' "$tmp/eva.log" || true
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
bad_bot=$(grep -c 'led to bottom without alarms' "$tmp/eva.log" || true)
ok_ret=$(grep -cE '__retres .*\{7\}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$bad_nt" = 0 ] && [ "$bad_bot" = 0 ] && [ "$ok_ret" = 2 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (nonterm=$bad_nt, bottom=$bad_bot, retres=$ok_ret)"
  exit 1
fi
