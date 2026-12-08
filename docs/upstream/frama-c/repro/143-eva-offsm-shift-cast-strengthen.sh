#!/bin/sh
# Issue 143: [Eva] Offsm_value reduced product omits strengthen_v on
# Shiftlt / Shiftrt and does not override forward_cast.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/143-eva-offsm-shift-cast-strengthen.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 143-eva-offsm-shift-cast-strengthen.c:6: Warning: assertion got status unknown.
#   [eva:alarm] 143-eva-offsm-shift-cast-strengthen.c:8: Warning: assertion got status unknown.
#   [eva:alarm] 143-eva-offsm-shift-cast-strengthen.c:13: Warning: assertion got status unknown.
#     Assertions        0 valid     3 unknown     0 invalid      3 total
#   RESULT: bug present (unknown=3)
#
# Output after (master 438c6df4 + patches/143-eva-offsm-shift-cast-strengthen.patch):
#   35.0~~dev (Bromine)
#     Assertions        3 valid     0 unknown     0 invalid      3 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=143-eva-offsm-shift-cast-strengthen
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains bitwise "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'assertion got status|Assertions ' "$tmp/eva.log" || true
ok_sum=$(grep -cE 'Assertions[[:space:]]+3 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
unk=$(grep -c 'assertion got status unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_sum" = 1 ] && [ "$unk" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$unk)"
  exit 1
fi
