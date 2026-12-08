#!/bin/sh
# Issue 168: [Eva] Three bugs in Eva partitioning (plugins/eva/src/partitioning/):
#   1. Trace_partitioning.reset_store under -eva-hierarchical-convergence clears
#      store_partition without resetting store_index (soundness: dead code and
#      false Valid assertion).
#   2. Partitioning_parameters.flow_actions_v disables rationing on Skip
#      statements with //@ merge or //@ split annotations (non-termination when
#      that Skip is a WTO loop head).
#   3. Partitioning_parameters.find_next_branches follows single-successor edges
#      without a visited set (non-termination on //@ split \cases; before an
#      unconditional loop).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Expected exit status:
#   1 while any of the three bugs is present;
#   0 once all three bugs are fixed.
#
# Output on master 438c6df4 (34.0~beta prints the same with "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == 1. hierarchical-convergence stale store_index (168-eva-partitioning-store-and-flow-bugs-hc.c) ==
#     In these functions, 16 statements reached (out of 20): 80% coverage.
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Valid  ] Assertion ("168-eva-partitioning-store-and-flow-bugs-hc.c", line 14)
#   == 2. Skip with //@ merge at WTO head (168-eva-partitioning-store-and-flow-bugs-skip-head.c) ==
#     Trace partitioning superposing up to 5300 states
#   [eva:partition] 168-eva-partitioning-store-and-flow-bugs-skip-head.c:7:
#     Trace partitioning superposing up to 5400 states
#   exit=124
#   == 3. //@ split \cases before while(1) (168-eva-partitioning-store-and-flow-bugs-split-cases.c) ==
#   [eva] Analyzing a complete application starting at main
#   [eva:initial-state] Values of globals at initialization
#   exit=124
#   RESULT: bug present (hc_fixed=0, skip_head_fixed=0, split_cases_fixed=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=168-eva-partitioning-store-and-flow-bugs
tmp=$(mktemp -d)
frama-c -version

echo "== 1. hierarchical-convergence stale store_index ($n-hc.c) =="
frama-c -no-unicode -eva -eva-hierarchical-convergence \
  "$n-hc.c" -then -report >"$tmp/hc.log" 2>&1
rc1=$?
grep -E 'statements reached|Assertions |Assertion ' "$tmp/hc.log" || true
ok_hc_unk=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/hc.log" || true)
ok_hc_cov=$(grep -cE '20 statements reached \(out of 20\)' "$tmp/hc.log" || true)
ok_hc=0
if [ "$rc1" = 0 ] && [ "$ok_hc_unk" = 1 ] && [ "$ok_hc_cov" = 1 ]; then
  ok_hc=1
fi

echo "== 2. Skip with //@ merge at WTO head ($n-skip-head.c) =="
timeout 10 frama-c -no-unicode -eva "$n-skip-head.c" >"$tmp/skip.log" 2>&1
rc2=$?
tail -n 3 "$tmp/skip.log" || true
echo "exit=$rc2"
ok_skip=0
if [ "$rc2" = 0 ]; then
  ok_skip=1
fi

printf '%s\n' "== 3. //@ split \cases before while(1) ($n-split-cases.c) =="
timeout 10 frama-c -no-unicode -eva "$n-split-cases.c" >"$tmp/split.log" 2>&1
rc3=$?
tail -n 3 "$tmp/split.log" || true
echo "exit=$rc3"
ok_split=0
if [ "$rc3" = 0 ]; then
  ok_split=1
fi

rm -rf "$tmp"
if [ "$ok_hc" = 1 ] && [ "$ok_skip" = 1 ] && [ "$ok_split" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (hc_fixed=$ok_hc, skip_head_fixed=$ok_skip, split_cases_fixed=$ok_split)"
  exit 1
fi
