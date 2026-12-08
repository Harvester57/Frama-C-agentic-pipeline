#!/bin/sh
# Issue 161: [Eva] zero_to_max_bytes uses SIZE_MAX + 1 in calloc and reallocarray
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/161-eva-builtins-calloc-reallocarray-max-bytes.patch
#         built and installed (after).
#
# Expected before:
#   x86_64 default: exit 125 Unexpected error (Frama_c_kernel_base.Cil.Not_representable)
#   x86_32 -eva-no-alloc-returns-null: is_null ∈ {0}, orig ∈ ESCAPINGADDR, 0 warnings
#   x86_64 imprecise -eva-no-alloc-returns-null: is_null ∈ {0}, 0 warnings
#   RESULT: bug present
#
# Expected after:
#   All three configs exit 0 with calloc/reallocarray out-of-bounds warnings,
#   p ∈ {0}, is_null ∈ {1} (or {-1; 1} with default alloc-returns-null), and orig does not escape.
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=161-eva-builtins-calloc-reallocarray-max-bytes
tmp=$(mktemp -d)
frama-c -version

frama-c -eva -eva-builtins-auto "$n.c" >"$tmp/x64.log" 2>&1
rc64=$?
frama-c -machdep x86_32 -eva -eva-builtins-auto -eva-no-alloc-returns-null "$n.c" >"$tmp/x32.log" 2>&1
rc32=$?
frama-c -eva -eva-builtins-auto -eva-alloc-builtin imprecise -eva-no-alloc-returns-null "$n.c" >"$tmp/imp.log" 2>&1
rcimp=$?

echo "=== x86_64 (rc=$rc64) ==="
grep -E 'Unexpected error|out of bounds|p ∈|is_null ∈|orig ∈' "$tmp/x64.log" || true
echo "=== x86_32 (rc=$rc32) ==="
grep -E 'out of bounds|p ∈|is_null ∈|orig ∈' "$tmp/x32.log" || true
echo "=== imprecise (rc=$rcimp) ==="
grep -E 'out of bounds|p ∈|is_null ∈|orig ∈' "$tmp/imp.log" || true

ok64=$(grep -cE 'is_null ∈ \{-1; 1\}' "$tmp/x64.log" || true)
ok32=$(grep -c 'is_null ∈ {1}' "$tmp/x32.log" || true)
okimp=$(grep -c 'is_null ∈ {1}' "$tmp/imp.log" || true)
esc32=$(grep -c 'orig ∈ ESCAPINGADDR' "$tmp/x32.log" || true)
escimp=$(grep -c 'orig ∈ .*ESCAPINGADDR' "$tmp/imp.log" || true)

rm -rf "$tmp"
if [ "$rc64" = 0 ] && [ "$rc32" = 0 ] && [ "$rcimp" = 0 ] && \
   [ "$ok64" = 1 ] && [ "$ok32" = 1 ] && [ "$okimp" = 1 ] && \
   [ "$esc32" = 0 ] && [ "$escimp" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc64=$rc64 rc32=$rc32 rcimp=$rcimp ok64=$ok64 ok32=$ok32 okimp=$okimp esc32=$esc32 escimp=$escimp)"
  exit 1
fi
