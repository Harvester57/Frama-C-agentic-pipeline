#!/bin/sh
# Issue 130: [Eva] Equality domain drops caller-local writes from modified_zone
# during recursive leave_scope (Equality_domain.Make.kill subtracts Deleted
# zones from modified_zone), causing finalize_call to restore stale equalities
# and derive bottom without alarms under -eva-equality-through-calls formals
# or none.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/130-eva-equality-recursive-unscope-diff.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     130-eva-equality-recursive-unscope-diff.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     led to bottom without alarms:
#     NON TERMINATING FUNCTION
#   RESULT: bug present (valid=0, retres=0, nonterm=1)
#
# Output after (master 438c6df4 + patches/130-eva-equality-recursive-unscope-diff.patch):
#   35.0~~dev (Bromine)
#     __retres ∈ {0}
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=130-eva-equality-recursive-unscope-diff
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains equality -eva-unroll-recursive-calls 2 "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'led to bottom|NON TERMINATING|__retres ∈|Assertions ' "$tmp/eva.log" || true
ok_chk=$(grep -cE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
ok_ret=$(grep -cE '__retres .*\{0\}' "$tmp/eva.log" || true)
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_chk" = 1 ] && [ "$ok_ret" = 1 ] && [ "$bad_nt" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (valid=$ok_chk, retres=$ok_ret, nonterm=$bad_nt)"
  exit 1
fi
