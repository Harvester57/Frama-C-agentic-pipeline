#!/bin/sh
# Issue 128: [Eva] Gauges_domain.G.translate_exp (fits_in_type) skips the
# Base.null range check for pointer arithmetic (TSPtr) when
# -warn-unsigned-overflow is enabled, even though Eva emits no unsigned-overflow
# alarm on pointer operations and wraps absolute addresses modulo 2^bits in the
# cvalue domain. Stepping an absolute pointer below address 0 then intersects a
# negative gauge with the wrapped cvalue to bottom, marking reachable code after
# the loop dead (NON TERMINATING FUNCTION) with zero alarms.
#
# Scope note: stepping a pointer below address 0 is undefined behaviour in ISO C
# and is caught by -warn-invalid-pointer; this defect is unsound with respect to
# Eva's default wrapping semantics for absolute addresses.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/128-eva-gauges-absolute-pointer-wrap.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     128-eva-gauges-absolute-pointer-wrap.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#     NON TERMINATING FUNCTION
#   RESULT: bug present (nonterm=1, retres=0)
#
# Output after (master 438c6df4 + patches/128-eva-gauges-absolute-pointer-wrap.patch):
#   35.0~~dev (Bromine)
#     __retres ∈ {0; 1}
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=128-eva-gauges-absolute-pointer-wrap
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains gauges -warn-unsigned-overflow "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'NON TERMINATING FUNCTION|__retres ∈' "$tmp/eva.log" || true
nonterm=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
ok_ret=$(grep -cE '__retres .*\{0; 1\}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$nonterm" = 0 ] && [ "$ok_ret" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (nonterm=$nonterm, retres=$ok_ret)"
  exit 1
fi
