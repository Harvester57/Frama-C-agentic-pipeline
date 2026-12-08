#!/bin/sh
# Issue 149: [Eva] Taint Domain.logic_assign_per_taint drops tainted control
# scope and tainted LHS target dependencies, and misclassifies indirect \from
# dependencies as direct taint.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/149-eva-taint-logic-assign-soundness.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [  Valid  ] Check ("149-eva-taint-logic-assign-soundness.c", line 21)
#   [  Valid  ] Check ("149-eva-taint-logic-assign-soundness.c", line 25)
#   [  Valid  ] Check ("149-eva-taint-logic-assign-soundness.c", line 32)
#   [    -    ] Check ("149-eva-taint-logic-assign-soundness.c", line 33)
#   RESULT: bug present (unknown=0, valid_dir=0, bad_valid=3)
#
# Output after (master 438c6df4 + patches/149-eva-taint-logic-assign-soundness.patch):
#   35.0~~dev (Bromine)
#   [    -    ] Check ("149-eva-taint-logic-assign-soundness.c", line 21)
#   [    -    ] Check ("149-eva-taint-logic-assign-soundness.c", line 25)
#   [    -    ] Check ("149-eva-taint-logic-assign-soundness.c", line 32)
#   [  Valid  ] Check ("149-eva-taint-logic-assign-soundness.c", line 33)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=149-eva-taint-logic-assign-soundness
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains taint "$n.c" -then -report >"$tmp/eva.log" 2>&1
rc=$?
grep -F "Check (\"$n.c\"" "$tmp/eva.log" || true
ok_unk=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -E 'line (21|25|32)\)' | grep -c '^\[    -    \]' || true)
ok_dir=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -F 'line 33)' | grep -c '^\[  Valid  \]' || true)
bad_val=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -E 'line (21|25|32)\)' | grep -c '^\[  Valid  \]' || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_unk" = 3 ] && [ "$ok_dir" = 1 ] && [ "$bad_val" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_unk, valid_dir=$ok_dir, bad_valid=$bad_val)"
  exit 1
fi
