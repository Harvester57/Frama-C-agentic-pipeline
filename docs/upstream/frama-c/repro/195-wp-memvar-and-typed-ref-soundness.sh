#!/bin/sh
# Issue 195: [WP] Soundness defects in MemVar and Typed+ref
# (plugins/wp/src/MemVar.ml):
#   1. MemVar.range_check multiplies outer array dimension into inner bounds,
#      proving OOB \valid on 2D arrays (GH #172)
#   2. MemVar.loc_compare returns p_true for distinct variables under <,
#      proving &x < &y && &y < &x (GH #173)
#   3. Typed+ref applies Cvalues.always_initialized to CREF formal pointers,
#      proving \false from !\initialized(p) (GH #174)
#   4. MemVar.valid_base omits const check on non-global variables,
#      contradicting MemTyped negative bases (GH #176)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any defect reproduces, 0 when all 4 are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=195-wp-memvar-and-typed-ref-soundness
tmp=$(mktemp -d)
frama-c -version

echo "== 1. MemVar.range_check 2D array OOB valid ($n-2drange.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed "$n-2drange.c" -then -report >"$tmp/2drange.log" 2>&1
rc_2d=$?
grep -E "Proved goals:|Post-condition" "$tmp/2drange.log" || true

echo "== 2. MemVar.loc_compare < on distinct globals ($n-loccmp.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed "$n-loccmp.c" -then -report >"$tmp/loccmp.log" 2>&1
rc_cmp=$?
grep -E "Proved goals:|Post-condition" "$tmp/loccmp.log" || true

echo "== 3. Typed+ref CREF always_initialized ($n-refinit.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-model Typed+ref -wp-timeout 10 -wp-prover qed "$n-refinit.c" -then -report >"$tmp/refinit.log" 2>&1
rc_ref=$?
grep -E "Proved goals:|Post-condition" "$tmp/refinit.log" || true

echo "== 4. MemVar.valid_base omits const on local ($n-constlocal.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-constlocal.c" -then -report >"$tmp/constlocal.log" 2>&1
rc_cl=$?
grep -E "Proved goals:|writable_x|readonly_p" "$tmp/constlocal.log" || true

ok_2d=0
if [ "$rc_2d" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/2drange.log"; then
  ok_2d=1
fi

ok_cmp=0
if [ "$rc_cmp" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/loccmp.log"; then
  ok_cmp=1
fi

ok_ref=0
if [ "$rc_ref" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/refinit.log"; then
  ok_ref=1
fi

ok_cl=0
if [ "$rc_cl" = 0 ] && ! grep -qE "\[  Valid  \] Check 'writable_x'" "$tmp/constlocal.log"; then
  ok_cl=1
fi

rm -rf "$tmp"
if [ "$ok_2d" = 1 ] && [ "$ok_cmp" = 1 ] && [ "$ok_ref" = 1 ] && [ "$ok_cl" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (2drange=$ok_2d, loccmp=$ok_cmp, refinit=$ok_ref, constlocal=$ok_cl)"
  exit 1
fi
