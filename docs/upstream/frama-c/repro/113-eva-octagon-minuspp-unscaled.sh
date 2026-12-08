#!/bin/sh
# Issue 113: [Eva] Unsound pointer scaling in Octagons.Rewriting (PlusPI/MinusPI
# right_linearized and MinusPP make_octagons) creates byte/element mismatches,
# causing Eva with -eva-domains octagon to mark a reachable branch dead and
# prove a false assertion Valid (reached == 0) with zero alarms.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/113-eva-octagon-minuspp-unscaled.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     113-eva-octagon-minuspp-unscaled.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     reached ∈ {0} or UNINITIALIZED
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (unknown=0)
#
# Output after (master 438c6df4 + patches/113-eva-octagon-minuspp-unscaled.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 113-eva-octagon-minuspp-unscaled.c:16: Warning: assertion got status unknown.
#     reached ∈ {0; 1} or UNINITIALIZED
#       Assertions        0 valid     1 unknown     0 invalid      1 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=113-eva-octagon-minuspp-unscaled
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains octagon "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'assertion got status|reached ∈|Assertions ' "$tmp/eva.log" || true
ok=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok)"
  exit 1
fi
