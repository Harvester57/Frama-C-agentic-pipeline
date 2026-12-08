#!/bin/sh
# Issue 189: [Kernel] Packed struct bit-field layout and designated brace
# re-initialization differ from C99 / GCC / Clang
# (src/kernel/services/ast_queries/cil.ml,
#  src/kernel/internals/typing/cabs2cil.ml):
#   1. Cil.offsetOfFieldAcc_GCC aligns packed bit-fields with byte alignment
#      (zero-width bit-field padding and bit-level packing differ from GCC
#      and Clang) (GH #209)
#   2. Cabs2cil.doInit keeps stale element values when a designated brace
#      initializer follows an element designator (GH #205)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any defect reproduces, 0 when both are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=189-kernel-cil-packed-bitfields-and-designated-init
tmp=$(mktemp -d)
frama-c -version

echo "== 1. Packed struct bit-fields ($n-packed.c) =="
frama-c -no-unicode -eva "$n-packed.c" >"$tmp/packed.log" 2>&1
rc_pk=$?
grep -E "check 'ok' got status|sz[123] IN |ob[12] IN |byte1 IN |c3 IN |Assertions " "$tmp/packed.log" || true

echo "== 2. Designated brace re-initialization ($n-desig.c) =="
frama-c -no-unicode -eva "$n-desig.c" >"$tmp/desig.log" 2>&1
rc_dg=$?
grep -E "check 'ok' got status|g1b[01] IN |g2py IN |g3_01 IN |l1b1 IN |Assertions " "$tmp/desig.log" || true

ok_pk=0
if [ "$rc_pk" = 0 ] && ! grep -q "check 'ok' got status invalid" "$tmp/packed.log"; then
  ok_pk=1
fi

ok_dg=0
if [ "$rc_dg" = 0 ] && ! grep -q "check 'ok' got status invalid" "$tmp/desig.log"; then
  ok_dg=1
fi

rm -rf "$tmp"
if [ "$ok_pk" = 1 ] && [ "$ok_dg" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (packed=$ok_pk, desig=$ok_dg)"
  exit 1
fi
