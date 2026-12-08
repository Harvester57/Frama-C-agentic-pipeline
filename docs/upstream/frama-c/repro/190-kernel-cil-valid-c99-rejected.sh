#!/bin/sh
# Issue 190: [Kernel] Cabs2cil rejects three valid ISO C99 constructs
# (src/kernel/internals/typing/cabs2cil.ml):
#   1. Union initializer with two designators ("Can initialize only one field
#      for union") (GH #206)
#   2. sizeof of a VLA type whose size expression contains a function call
#      ("Call to f in constant.") (GH #207)
#   3. Logical negation as left operand of && or || in an integer constant
#      expression ("Constant expression tmp has effects") (GH #208)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any defect reproduces, 0 when all 3 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=190-kernel-cil-valid-c99-rejected
tmp=$(mktemp -d)
frama-c -version

echo "== 1. Union initializer with two designators ($n-union.c) =="
frama-c -no-unicode "$n-union.c" >"$tmp/union.log" 2>&1
rc_un=$?
grep -E "User Error|Can initialize only one|aborted" "$tmp/union.log" || true
echo "exit=$rc_un"

echo "== 2. sizeof of VLA type containing a call ($n-vla.c) =="
frama-c -no-unicode "$n-vla.c" >"$tmp/vla.log" 2>&1
rc_vl=$?
grep -E "User Error|Call to f in constant|aborted" "$tmp/vla.log" || true
echo "exit=$rc_vl"

echo "== 3. Logical negation on LHS of &&/|| in constant expr ($n-lnot.c) =="
frama-c -no-unicode "$n-lnot.c" >"$tmp/lnot.log" 2>&1
rc_ln=$?
grep -E "User Error|Constant expression|aborted" "$tmp/lnot.log" || true
echo "exit=$rc_ln"

ok_un=0
[ "$rc_un" = 0 ] && ok_un=1

ok_vl=0
[ "$rc_vl" = 0 ] && ok_vl=1

ok_ln=0
[ "$rc_ln" = 0 ] && ok_ln=1

rm -rf "$tmp"
if [ "$ok_un" = 1 ] && [ "$ok_vl" = 1 ] && [ "$ok_ln" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (union=$ok_un, vla=$ok_vl, lnot=$ok_ln)"
  exit 1
fi
