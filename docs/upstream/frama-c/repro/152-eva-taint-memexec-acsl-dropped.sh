#!/bin/sh
# Issue 152: [Eva] Taint domain loses ACSL taint on MemExec cache reuse
# (Mem_exec.store_computed_call filters outputs to Inout's C output bases,
# stripping globals tainted only by /*@ taint g; */).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/152-eva-taint-memexec-acsl-dropped.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 152-eva-taint-memexec-acsl-dropped.c:14: Warning: check 'c1' got status unknown.
#     Assertions        1 valid     1 unknown     0 invalid      2 total
#   RESULT: bug present (unknown=0, valid=1)
#
# Output after (master 438c6df4 + patches/152-eva-taint-memexec-acsl-dropped.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 152-eva-taint-memexec-acsl-dropped.c:14: Warning: check 'c1' got status unknown.
#   [eva:alarm] 152-eva-taint-memexec-acsl-dropped.c:18: Warning: check 'c2' got status unknown.
#     Assertions        0 valid     2 unknown     0 invalid      2 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=152-eva-taint-memexec-acsl-dropped
tmp=$(mktemp -d)
frama-c -version
frama-c -no-unicode -eva -eva-domains taint \
  "$n.c" -then -report >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check .*got status|Assertions ' "$tmp/eva.log" || true
ok_unk=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+2 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
bad_val=$(grep -cE 'Assertions[[:space:]]+1 valid[[:space:]]+1 unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_unk" = 1 ] && [ "$bad_val" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (unknown=$ok_unk, valid=$bad_val)"
  exit 1
fi
