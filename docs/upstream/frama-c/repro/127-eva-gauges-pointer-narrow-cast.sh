#!/bin/sh
# Issue 127: [Eva] Unsound pointer cast to narrower integer type in
# Gauges_domain.G.translate_exp (fits_in_type) retains the pointer gauge on a
# narrow integer variable, causing Eva with -eva-domains gauges to prove a
# false check Valid and mark a reachable else branch dead with zero alarms
# while concrete C99 execution takes the else branch cleanly under UBSan/ASan.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/127-eva-gauges-pointer-narrow-cast.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     127-eva-gauges-pointer-narrow-cast.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     eq ∈ {1}
#     __retres ∈ {1}
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (unknown=0, retres=0)
#
# Output after (master 438c6df4 + patches/127-eva-gauges-pointer-narrow-cast.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 127-eva-gauges-pointer-narrow-cast.c:10: Warning: check got status unknown.
#     eq ∈ {0; 1}
#     __retres ∈ {0; 1}
#       Assertions        0 valid     1 unknown     0 invalid      1 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=127-eva-gauges-pointer-narrow-cast
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains gauges "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|eq ∈|__retres ∈|Assertions ' "$tmp/eva.log" || true
ok_chk=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown' "$tmp/eva.log" || true)
ok_ret=$(grep -cE '__retres .*\{0; 1\}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_chk" = 1 ] && [ "$ok_ret" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_chk, retres=$ok_ret)"
  exit 1
fi
