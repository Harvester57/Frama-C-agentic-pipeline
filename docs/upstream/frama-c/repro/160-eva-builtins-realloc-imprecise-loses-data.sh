#!/bin/sh
# Issue 160: [Eva] realloc_imprecise_weakest drops contents of reallocated bases
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/160-eva-builtins-realloc-imprecise-loses-data.patch
#         built and installed (after).
#
# Expected before:
#   res ∈ {0}
#   14 statements reached (out of 17): 82% coverage. (post-realloc success branch is dead code)
#   RESULT: bug present
#
# Expected after:
#   res ∈ {0; 42}
#   reached ∈ {0; 1}
#   17 statements reached (out of 17): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=160-eva-builtins-realloc-imprecise-loses-data
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-builtins-auto "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'res ∈|reached ∈|statements reached' "$tmp/eva.log" || true
ok_res=$(grep -c 'res ∈ {0; 42}' "$tmp/eva.log" || true)
ok_reach=$(grep -c 'reached ∈ {0; 1}' "$tmp/eva.log" || true)
ok_cov=$(grep -c '17 statements reached (out of 17): 100% coverage' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_res" = 1 ] && [ "$ok_reach" = 1 ] && [ "$ok_cov" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc res=$ok_res reach=$ok_reach cov=$ok_cov)"
  exit 1
fi
