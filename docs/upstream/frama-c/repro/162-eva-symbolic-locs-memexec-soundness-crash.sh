#!/bin/sh
# Issue 162: [Eva] Symbolic locations MemExec replay re-injects stale keys
# whose zone is outside the call's bases (Memory.filter uses gather_keys,
# which includes syntactic_deps/v_deps) and crashes in K2V.merge (decide =
# assert false) when current_input also binds the key.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/162-eva-symbolic-locs-memexec-soundness-crash.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     162-eva-symbolic-locs-memexec-soundness-crash.sh
#
# Output before (master 438c6df4 and 34.0~beta):
#   led to bottom without alarms: (test_stale_reuse)
#   [kernel] Unexpected error (.../symbolic_locs.ml", line 62, ... Assertion failed).
#   rc=125
#   RESULT: bug present (rc=125, valid=0, bottom=1, crash=1)
#
# Output after (master 438c6df4 + patches/162-eva-symbolic-locs-memexec-soundness-crash.patch):
#   Assertions        2 valid     0 unknown     0 invalid      2 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=162-eva-symbolic-locs-memexec-soundness-crash
tmp=$(mktemp -d)
frama-c -version
OCAMLRUNPARAM=b frama-c -eva -eva-domains symbolic-locations "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|led to bottom|NON TERMINATING|Assertion failed|Assertions ' "$tmp/eva.log" || true
ok_sum=$(grep -cE 'Assertions[[:space:]]+2 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
bad_bot=$(grep -c 'led to bottom' "$tmp/eva.log" || true)
bad_crash=$(grep -c 'Assertion failed' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_sum" = 1 ] && [ "$bad_bot" = 0 ] && [ "$bad_crash" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc, valid=$ok_sum, bottom=$bad_bot, crash=$bad_crash)"
  exit 1
fi
