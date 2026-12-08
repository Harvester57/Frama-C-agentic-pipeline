#!/bin/sh
# Issue 137: [Eva] Typed_memory.ProtoMemory.add_segmentation_bounds in the
# multidim domain calls Segmentation.single on the first two bounds of an
# array_partition hint without checking that the lower bound is strictly less
# than the upper bound. With equal bounds (array_partition a, 0, i; where
# i == 0), this builds a single empty segment; the subsequent update removes
# it and crashes with Assert_failure at segmentation.ml:517 (exit 125).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/137-eva-multidim-partition-empty-crash.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     137-eva-multidim-partition-empty-crash.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [kernel] Unexpected error (File "plugins/eva/src/domains/multidim/segmentation.ml", line 517, characters 12-18: Assertion failed).
#   RESULT: bug present (rc=125, retres=0)
#
# Output after (master 438c6df4 + patches/137-eva-multidim-partition-empty-crash.patch):
#   35.0~~dev (Bromine)
#     __retres ∈ {0}
#     In this function, 5 statements reached (out of 5): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=137-eva-multidim-partition-empty-crash
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains multidim "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'Unexpected error|__retres ∈|statements reached' "$tmp/eva.log" || true
ok_ret=$(grep -cE '__retres .*\{0\}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_ret" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc, retres=$ok_ret)"
  exit 1
fi
