#!/bin/sh
# Issue 114: [Eva] Octagons.Rewriting.evaluate_through_octagons omits Ne,
# leaving x != y and x != z unknown even when octagons know x - y = -1
# and x - z = 0.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/114-eva-octagon-eval-ne-missing.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     114-eva-octagon-eval-ne-missing.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 114-eva-octagon-eval-ne-missing.c:10: Warning: check got status unknown.
#   [eva:alarm] 114-eva-octagon-eval-ne-missing.c:11: Warning: check got status unknown.
#     ne_true ∈ {0; 1} or UNINITIALIZED
#     ne_false ∈ {0; 1} or UNINITIALIZED
#       Assertions        0 valid     2 unknown     0 invalid      2 total
#   RESULT: bug present (valid=0)
#
# Output after (master 438c6df4 + patches/114-eva-octagon-eval-ne-missing.patch):
#   35.0~~dev (Bromine)
#     ne_true ∈ {1} or UNINITIALIZED
#     ne_false ∈ {0} or UNINITIALIZED
#       Assertions        2 valid     0 unknown     0 invalid      2 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=114-eva-octagon-eval-ne-missing
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains octagon "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|ne_true ∈|ne_false ∈|Assertions ' "$tmp/eva.log" || true
ok=$(grep -cE 'Assertions[[:space:]]+2 valid[[:space:]]+0 unknown' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (valid=$ok)"
  exit 1
fi
