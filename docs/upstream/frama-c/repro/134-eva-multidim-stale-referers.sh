#!/bin/sh
# Issue 134: [Eva] Multidim domain loses bound-variable referers across
# struct copy, eva_domain_scope, and memexec cache replay, causing
# reachable array reads to evaluate to bottom without alarms on clean C99.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/134-eva-multidim-stale-referers.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     134-eva-multidim-stale-referers.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     led to bottom without alarms:
#     led to bottom without alarms:
#     led to bottom without alarms:
#     NON TERMINATING FUNCTION
#     NON TERMINATING FUNCTION
#     No logical properties have been reached by the analysis.
#   RESULT: bug present (bottoms=3, valid=0)
#
# Output after (master 438c6df4 + patches/134-eva-multidim-stale-referers.patch):
#   35.0~~dev (Bromine)
#       Assertions        3 valid     0 unknown     0 invalid      3 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=134-eva-multidim-stale-referers
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains multidim "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'led to bottom without alarms|NON TERMINATING FUNCTION|Assertions |No logical properties' "$tmp/eva.log" || true
n_bot=$(grep -c 'led to bottom without alarms' "$tmp/eva.log" || true)
ok_val=$(grep -cE 'Assertions[[:space:]]+3 valid[[:space:]]+0 unknown[[:space:]]+0 invalid[[:space:]]+3 total' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$n_bot" = 0 ] && [ "$ok_val" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (bottoms=$n_bot, valid=$ok_val)"
  exit 1
fi
