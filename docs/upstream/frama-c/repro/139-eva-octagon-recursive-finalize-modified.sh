#!/bin/sh
# Issue 139: [Eva] Octagons.Domain.finalize_call ignores recursion and fails to
# revert copy variables in post.modified back to caller variables, leaving
# stale octagonal relations alive across recursive calls and deriving bottom
# without alarms.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/139-eva-octagon-recursive-finalize-modified.patch
#         built and installed (after).
# Command, from this directory (or via docker cp into a writable /tmp/work):
#   sh 139-eva-octagon-recursive-finalize-modified.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     reached ∈ {0}
#     led to bottom without alarms:
#     NON TERMINATING FUNCTION
#   RESULT: bug present (nonterm=1, bottom=1, reach_ok=0, cov_ok=0)
#
# Output after (master 438c6df4 + patches/139-eva-octagon-recursive-finalize-modified.patch):
#   35.0~~dev (Bromine)
#     reached ∈ {0}
#     reached ∈ {0; 1}
#     reached ∈ {0; 1}
#     In these functions, 23 statements reached (out of 23): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=139-eva-octagon-recursive-finalize-modified
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains octagon -eva-unroll-recursive-calls 2 "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'led to bottom|NON TERMINATING|reached ∈|statements reached' "$tmp/eva.log" || true
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
bad_bot=$(grep -c 'led to bottom without alarms' "$tmp/eva.log" || true)
reach_ok=$(grep -cE 'reached ∈ \{0; 1\}' "$tmp/eva.log" || true)
cov_ok=$(grep -c '23 statements reached (out of 23): 100% coverage' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$bad_nt" = 0 ] && [ "$bad_bot" = 0 ] && [ "$reach_ok" -ge 1 ] && [ "$cov_ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (nonterm=$bad_nt, bottom=$bad_bot, reach_ok=$reach_ok, cov_ok=$cov_ok)"
  exit 1
fi
