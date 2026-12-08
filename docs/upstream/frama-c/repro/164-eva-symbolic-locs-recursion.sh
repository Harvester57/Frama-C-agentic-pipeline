#!/bin/sh
# Issue 164: [Eva] Symbolic locations leaves stale bindings across recursive
# calls (start_call checks syntactic_deps only, finalize_call ignores recursion).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/164-eva-symbolic-locs-recursion.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     164-eva-symbolic-locs-recursion.sh
#
# Output before (master 438c6df4 and 34.0~beta):
#   check got status invalid.
#   led to bottom without alarms:
#   NON TERMINATING FUNCTION
#   RESULT: bug present (rc=0, ok_sum=0, invalid=1, nonterm=1)
#
# Output after (master 438c6df4 + patches/164-eva-symbolic-locs-recursion.patch):
#   check got status unknown.
#   Assertions        1 valid     1 unknown     0 invalid      2 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=164-eva-symbolic-locs-recursion
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains symbolic-locations -eva-unroll-recursive-calls 2 "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|led to bottom|NON TERMINATING|Assertions ' "$tmp/eva.log" || true
ok_sum=$(grep -cE 'Assertions[[:space:]]+1 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
bad_inv=$(grep -c 'check got status invalid' "$tmp/eva.log" || true)
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_sum" = 1 ] && [ "$bad_inv" = 0 ] && [ "$bad_nt" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc, ok_sum=$ok_sum, invalid=$bad_inv, nonterm=$bad_nt)"
  exit 1
fi
