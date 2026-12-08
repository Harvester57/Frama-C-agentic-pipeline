#!/bin/sh
# Issue 153: [Eva] Taint domain drops control taint under trace partitioning
# (-eva-slevel >= 2) when a one-sided tainted branch leaves the untainted
# trace unchanged up to or across the post-dominator.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == ptr witness (153-eva-taint-slevel-one-sided-branch.c) ==
#   [eva:alarm] 153-eva-taint-slevel-one-sided-branch.c:15: Warning: check 'c_y' got status unknown.
#     Assertions        1 valid     1 unknown     0 invalid      2 total
#   [  Valid  ] Check 'c_x' ("153-eva-taint-slevel-one-sided-branch.c", line 14)
#   == flag witness (153-eva-taint-slevel-one-sided-branch-flag.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Valid  ] Check 'c_x' ("153-eva-taint-slevel-one-sided-branch-flag.c", line 15)
#   RESULT: bug present (ptr_unk=0, flag_unk=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=153-eva-taint-slevel-one-sided-branch
tmp=$(mktemp -d)
frama-c -version
echo "== ptr witness ($n.c) =="
frama-c -no-unicode -eva -eva-domains taint -eva-slevel 2 \
  "$n.c" -then -report >"$tmp/ptr.log" 2>&1
rc1=$?
grep -E 'check .*got status|Assertions |Check .c_x.' "$tmp/ptr.log" || true
echo "== flag witness ($n-flag.c) =="
frama-c -no-unicode -eva -eva-domains taint -eva-slevel 2 \
  "$n-flag.c" -then -report >"$tmp/flag.log" 2>&1
rc2=$?
grep -E 'check .*got status|Assertions |Check .c_x.' "$tmp/flag.log" || true
ok_ptr=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+2 unknown[[:space:]]+0 invalid' "$tmp/ptr.log" || true)
ok_flag=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/flag.log" || true)
rm -rf "$tmp"
if [ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$ok_ptr" = 1 ] && [ "$ok_flag" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (ptr_unk=$ok_ptr, flag_unk=$ok_flag)"
  exit 1
fi
