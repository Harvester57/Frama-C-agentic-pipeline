#!/bin/sh
# Issue 150: [Eva] Taint -eva-taint-auto arg_to_zone only taints byte 0 of
# char * / void * buffer parameters (Bit_utils.sizeof_pointed).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/150-eva-taint-auto-arg-buffer-size.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [    -    ] Check ("150-eva-taint-auto-arg-buffer-size.c", line 8)
#   [  Valid  ] Check ("150-eva-taint-auto-arg-buffer-size.c", line 9)
#   RESULT: bug present (unknown=1, valid=1)
#
# Output after (master 438c6df4 + patches/150-eva-taint-auto-arg-buffer-size.patch):
#   35.0~~dev (Bromine)
#   [    -    ] Check ("150-eva-taint-auto-arg-buffer-size.c", line 8)
#   [    -    ] Check ("150-eva-taint-auto-arg-buffer-size.c", line 9)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=150-eva-taint-auto-arg-buffer-size
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains taint -eva-taint-auto "$n.c" -then -report >"$tmp/eva.log" 2>&1
rc=$?
grep -F "Check (\"$n.c\"" "$tmp/eva.log" || true
ok_unk=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -c '^\[    -    \]' || true)
bad_val=$(grep -F "Check (\"$n.c\"" "$tmp/eva.log" | grep -c '^\[  Valid  \]' || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_unk" = 2 ] && [ "$bad_val" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_unk, valid=$bad_val)"
  exit 1
fi
