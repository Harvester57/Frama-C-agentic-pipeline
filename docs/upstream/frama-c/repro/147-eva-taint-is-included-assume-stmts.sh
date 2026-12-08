#!/bin/sh
# Issue 147: [Eva] Taint LatticeSingleTaint.is_included ignores assume_stmts and
# tainted_call, causing premature loop fixpoint termination that drops control
# taint on assignments after a tainted break.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/147-eva-taint-is-included-assume-stmts.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [  Valid  ] Check ("147-eva-taint-is-included-assume-stmts.c", line 16)
#   RESULT: bug present (unknown=0, valid=1)
#
# Output after (master 438c6df4 + patches/147-eva-taint-is-included-assume-stmts.patch):
#   35.0~~dev (Bromine)
#   [    -    ] Check ("147-eva-taint-is-included-assume-stmts.c", line 16)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=147-eva-taint-is-included-assume-stmts
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains taint "$n.c" -then -report >"$tmp/eva.log" 2>&1
rc=$?
grep -F "Check (\"$n.c\"" "$tmp/eva.log" || true
ok_unk=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -c '^\[    -    \]' || true)
bad_val=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -c '^\[  Valid  \]' || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_unk" = 1 ] && [ "$bad_val" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_unk, valid=$bad_val)"
  exit 1
fi
