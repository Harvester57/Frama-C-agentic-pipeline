#!/bin/sh
# Issue 151: [Eva] Taint domain ignores recursion and drops caller local taint
# during recursive leave_scope (TransferSingleTaint.start_call / finalize_call
# ignore recursion while Domain.leave_scope removes caller local bases).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/151-eva-taint-recursive-unscope.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Valid  ] Check ("151-eva-taint-recursive-unscope.c", line 18)
#   RESULT: bug present (unknown=0, valid=1)
#
# Output after (master 438c6df4 + patches/151-eva-taint-recursive-unscope.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 151-eva-taint-recursive-unscope.c:18: Warning: check got status unknown.
#     Assertions        0 valid     1 unknown     0 invalid      1 total
#   [    -    ] Check ("151-eva-taint-recursive-unscope.c", line 18)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=151-eva-taint-recursive-unscope
tmp=$(mktemp -d)
frama-c -version
frama-c -no-unicode -eva -eva-domains taint -eva-unroll-recursive-calls 2 \
  "$n.c" -then -report >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|Assertions |Check \(' "$tmp/eva.log" || true
ok_unk=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
bad_val=$(grep -cE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_unk" = 1 ] && [ "$bad_val" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_unk, valid=$bad_val)"
  exit 1
fi
