#!/bin/sh
# Issue 135: [Eva] Typed_memory.ProtoMemory.raw in the multidim domain drops
# union_padding on Union values. After testing a smaller union member
# (u.c == 0), reading a larger member (u.i) falls back to raw and ignores the
# non-zero padding bytes, so the product with cvalue evaluates to bottom
# without alarms and kills a reachable branch while concrete C99 execution
# enters the branch and returns 0 cleanly under UBSan/ASan.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/135-eva-multidim-union-padding.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     135-eva-multidim-union-padding.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     The evaluation of the expression u.i
#     led to bottom without alarms:
#     __retres ∈ {1}
#     In this function, 7 statements reached (out of 10): 70% coverage.
#   RESULT: bug present (retres=0, bottom=1)
#
# Output after (master 438c6df4 + patches/135-eva-multidim-union-padding.patch):
#   35.0~~dev (Bromine)
#     __retres ∈ {0; 1}
#     In this function, 10 statements reached (out of 10): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=135-eva-multidim-union-padding
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains multidim "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'The evaluation of the expression|led to bottom without alarms|__retres ∈|statements reached' "$tmp/eva.log" || true
ok_ret=$(grep -cE '__retres .*\{0; 1\}' "$tmp/eva.log" || true)
has_bot=$(grep -c 'led to bottom without alarms' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_ret" = 1 ] && [ "$has_bot" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (retres=$ok_ret, bottom=$has_bot)"
  exit 1
fi
