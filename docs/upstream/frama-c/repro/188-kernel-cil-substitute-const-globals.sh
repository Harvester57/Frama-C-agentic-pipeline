#!/bin/sh
# Issue 188: [Kernel] Substitute_const_globals replaces non-constant/OOB array
# reads by 0 and folds const volatile globals under -constfold
# (src/kernel/internals/typing/substitute_const_globals.ml):
#   1. Non-constant and out-of-bounds indexed reads of const arrays replaced
#      by 0 via replace_by_zero (GH #203)
#   2. Reads of const volatile globals folded to their initializer (GH #204)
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
n=188-kernel-cil-substitute-const-globals
tmp=$(mktemp -d)
frama-c -version

echo "== 1. Non-constant and OOB const-array reads ($n-index.c) =="
frama-c -no-unicode -constfold -eva "$n-index.c" >"$tmp/index.log" 2>&1
rc_idx=$?
grep -E "check 'ok' got status|a IN |c IN |alarms generated|NON TERMINATING" "$tmp/index.log" || true

echo "== 2. const volatile global folded ($n-volatile.c) =="
frama-c -no-unicode -constfold -eva "$n-volatile.c" >"$tmp/vol.log" 2>&1
rc_vol=$?
grep -E "h IN |__retres IN " "$tmp/vol.log" || true

ok_idx=0
if [ "$rc_idx" = 0 ] \
   && ! grep -q "check 'ok' got status invalid" "$tmp/index.log" \
   && grep -q "1 alarm generated" "$tmp/index.log"; then
  ok_idx=1
fi

ok_vol=0
if [ "$rc_vol" = 0 ] && grep -q "h IN \[--..--\]" "$tmp/vol.log"; then
  ok_vol=1
fi

rm -rf "$tmp"
if [ "$ok_idx" = 1 ] && [ "$ok_vol" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (index=$ok_idx, volatile=$ok_vol)"
  exit 1
fi
