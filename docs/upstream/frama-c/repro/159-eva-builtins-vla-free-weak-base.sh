#!/bin/sh
# Issue 159: [Eva] frama_c_vla_free strongly frees weak VLA base under imprecise allocation
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/159-eva-builtins-vla-free-weak-base.patch
#         built and installed (after).
#
# Expected before:
#   assertion 'Eva,dangling_pointer' got final status invalid.
#   NON TERMINATING FUNCTION
#   RESULT: bug present
#
# Expected after:
#   outer_val ∈ {84; 141; 198}
#   __retres ∈ {0}
#   24 statements reached (out of 24): 100% coverage.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=159-eva-builtins-vla-free-weak-base
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-builtins-auto -eva-alloc-builtin imprecise "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'dangling_pointer|NON TERMINATING|outer_val|__retres|statements reached' "$tmp/eva.log" || true
bad_inv=$(grep -c "assertion 'Eva,dangling_pointer' got final status invalid" "$tmp/eva.log" || true)
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
ok_cov=$(grep -c '24 statements reached (out of 24): 100% coverage' "$tmp/eva.log" || true)
ok_val=$(grep -c 'outer_val ∈ {84; 141; 198}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$bad_inv" = 0 ] && [ "$bad_nt" = 0 ] && [ "$ok_cov" = 1 ] && [ "$ok_val" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc inv=$bad_inv nt=$bad_nt cov=$ok_cov val=$ok_val)"
  exit 1
fi
