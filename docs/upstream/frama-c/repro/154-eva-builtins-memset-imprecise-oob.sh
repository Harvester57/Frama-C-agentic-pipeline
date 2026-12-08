#!/bin/sh
# Issue 154: [Eva] frama_c_memset_imprecise collapses reachable C99 paths to
# Bottom when the optional imprecise tail [size_min .. size_max - 1] is
# completely out of bounds (plugins/eva/src/domains/cvalue/builtins_memory.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/154-eva-builtins-memset-imprecise-oob.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#     NON TERMINATING FUNCTION
#     NON TERMINATING FUNCTION
#     NON TERMINATING FUNCTION
#     In these functions, 9 statements reached (out of 19): 47% coverage.
#   RESULT: bug present (nonterm=3, reached=0, cov=0)
#
# Output after fix:
#   35.0~~dev (Bromine)
#     reached_a ∈ {1}
#     reached_b ∈ {1}
#     __retres ∈ {1}
#     In these functions, 19 statements reached (out of 19): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=154-eva-builtins-memset-imprecise-oob
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-builtins-auto "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'NON TERMINATING FUNCTION|reached_[ab] ∈|__retres ∈|statements reached' "$tmp/eva.log" || true
nonterm=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
ra=$(grep -c 'reached_a ∈ {1}' "$tmp/eva.log" || true)
rb=$(grep -c 'reached_b ∈ {1}' "$tmp/eva.log" || true)
cov=$(grep -c '19 statements reached (out of 19): 100% coverage' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$nonterm" = 0 ] && [ "$ra" = 1 ] && [ "$rb" = 1 ] && [ "$cov" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (nonterm=$nonterm, ra=$ra, rb=$rb, cov=$cov)"
  exit 1
fi
