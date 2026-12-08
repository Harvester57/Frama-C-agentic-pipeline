#!/bin/sh
# Issue 112: [Eva] Unsound self-indirect assignment in Octagons.Domain.assign_variable
# runs State.sub_delta before checking Memory_zone.intersects data indirect,
# causing Eva with -eva-domains octagon to prove a false assertion Valid
# (diff == 1) with zero alarms while concrete C99 execution yields diff == 2.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/112-eva-octagon-self-indirect-sub-delta.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     112-eva-octagon-self-indirect-sub-delta.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     diff ∈ {1}
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (unknown=0)
#
# Output after (master 438c6df4 + patches/112-eva-octagon-self-indirect-sub-delta.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 112-eva-octagon-self-indirect-sub-delta.c:11: Warning: assertion got status unknown.
#     diff ∈ {-2; -1; 0; 1; 2; 3}
#       Assertions        0 valid     1 unknown     0 invalid      1 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=112-eva-octagon-self-indirect-sub-delta
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains octagon "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'assertion got status|diff ∈|Assertions ' "$tmp/eva.log" || true
ok=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok)"
  exit 1
fi
