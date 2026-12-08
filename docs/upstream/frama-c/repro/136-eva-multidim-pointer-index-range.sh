#!/bin/sh
# Issue 136: [Eva] Abstract_offset.add_index in the multidim domain omits the
# inner-array bounds check when shifting an array index by a pointer index
# expression. Writing p[5] = 7 through an unsigned char * into
# unsigned char m[2][4] updates the wrong abstract cell and leaves m[1][1] at
# 0, so the product with cvalue evaluates to bottom without alarms and marks
# main as NON TERMINATING FUNCTION while concrete C99 execution returns 0
# cleanly under UBSan/ASan.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/136-eva-multidim-pointer-index-range.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     136-eva-multidim-pointer-index-range.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     NON TERMINATING FUNCTION
#     In this function, 4 statements reached (out of 9): 44% coverage.
#   RESULT: bug present (retres=0, nonterm=1)
#
# Output after (master 438c6df4 + patches/136-eva-multidim-pointer-index-range.patch):
#   35.0~~dev (Bromine)
#     __retres ∈ {0}
#     In this function, 8 statements reached (out of 9): 89% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=136-eva-multidim-pointer-index-range
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains multidim "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'NON TERMINATING FUNCTION|__retres ∈|statements reached' "$tmp/eva.log" || true
ok_ret=$(grep -cE '__retres .*\{0\}' "$tmp/eva.log" || true)
has_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_ret" = 1 ] && [ "$has_nt" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (retres=$ok_ret, nonterm=$has_nt)"
  exit 1
fi
