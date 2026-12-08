#!/bin/sh
# Issue 194: [WP] Soundness and Why3 type-mismatch defects in Qed getmatrix,
# MemLoader, MemTyped, and MemAddr:
#   1. Qed getmatrix reverses 2D array indices for MemLoader (GH #168)
#   2. MemLoader set_builtin_get rewrites OOB accesses unconditionally,
#      contradicting Array_*_framed (GH #169)
#   3. MemTyped.Chunk.rank collides UInt128/SInt128 with M_f32/M_f64 at ranks
#      9 and 10, causing Why3 Type mismatch (GH #170)
#   4. MemAddr.range drops base pointer offset on semi-infinite ranges and
#      range_set mixes half-open/closed Vset bounds (GH #171)
#   5. MemTyped.s_valid for OBJ (\object_pointer) drops range length n (GH #175)
#   6a. Default Typed Layout.fits ignores struct tail padding (GH #177)
#   6b. Default Typed Layout.fits conflates T1** and T2** (GH #177)
#   7. Typed+cast (MemTyped.Unsafe) silently splits int / unsigned int chunks,
#      proving x == 1 after *(unsigned int *)&x = 2 (GH #178)
#   8. MemAddr.phi_int_of_addr drops pointer-width truncation on 32-bit machdep
#      (GH #179)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any defect reproduces, 0 when all 9 checks pass.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=194-wp-memtyped-memloader-memaddr-soundness
tmp=$(mktemp -d)
frama-c -version

all_proved() {
  awk '/Proved goals:/ { if ($4 == $6 && $6 + 0 > 0) ok=1 } END { exit (ok ? 0 : 1) }' "$1"
}

echo "== 1. Qed getmatrix 2D index reversal ($n-2drev.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-2drev.c" -then -report >"$tmp/2drev.log" 2>&1
rc_2d=$?
grep -E "Proved goals:|Post-condition|Assertion|Valid|Unknown" "$tmp/2drev.log" || true

echo "== 2. MemLoader OOB vs Array_framed ($n-oobframed.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-oobframed.c" -then -report >"$tmp/oob.log" 2>&1
rc_oob=$?
grep -E "Proved goals:|Post-condition|Valid|Unknown" "$tmp/oob.log" || true

echo "== 3. MemTyped.Chunk.rank UInt128/M_f32 collision ($n-chunkrank.c) =="
frama-c -no-unicode -machdep gcc_x86_64 -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo,z3 "$n-chunkrank.c" >"$tmp/rank.log" 2>&1
rc_rank=$?
grep -E "Why3 Error|\[Failure\]|Proved goals:|Failed:" "$tmp/rank.log" || true

echo "== 4. MemAddr.range drop offset & closed Vset ($n-rangeofs.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-rangeofs.c" -then -report >"$tmp/range.log" 2>&1
rc_range=$?
grep -E "Proved goals:|drop_offset|closed_vset" "$tmp/range.log" || true

echo "== 5. MemTyped.s_valid OBJ drops length ($n-objlen.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-objlen.c" -then -report >"$tmp/obj.log" 2>&1
rc_obj=$?
grep -E "Proved goals:|Post-condition" "$tmp/obj.log" || true

echo "== 6a. Layout.fits ignores struct tail padding ($n-tailpad.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-tailpad.c" -then -report >"$tmp/pad.log" 2>&1
rc_pad=$?
grep -E "Proved goals:|Post-condition|incompatible pointers" "$tmp/pad.log" || true

echo "== 6b. Layout.fits conflates T1** and T2** ($n-ptrptr.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-ptrptr.c" -then -report >"$tmp/ptr.log" 2>&1
rc_ptr=$?
grep -E "Proved goals:|Post-condition|incompatible pointers" "$tmp/ptr.log" || true

echo "== 7. Typed+cast splits int / unsigned int ($n-typedcast.c) =="
frama-c -no-unicode -wp -wp-cache none -wp-model Typed+cast -wp-timeout 10 -wp-prover qed,alt-ergo "$n-typedcast.c" -then -report >"$tmp/cast.log" 2>&1
rc_cast=$?
grep -E "Proved goals:|Post-condition|incompatible pointers" "$tmp/cast.log" || true

echo "== 8. MemAddr.phi_int_of_addr drops 32-bit truncation ($n-intofaddr.c) =="
frama-c -no-unicode -machdep gcc_x86_32 -wp -wp-cache none -wp-timeout 10 -wp-prover qed,alt-ergo "$n-intofaddr.c" -then -report >"$tmp/ioa.log" 2>&1
rc_ioa=$?
grep -E "Proved goals:|Post-condition" "$tmp/ioa.log" || true

ok_2d=0
if [ "$rc_2d" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/2drev.log"; then
  ok_2d=1
fi

ok_oob=0
if [ "$rc_oob" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/oob.log"; then
  ok_oob=1
fi

ok_rank=0
if [ "$rc_rank" = 0 ] \
   && ! grep -q "Why3 Error" "$tmp/rank.log" \
   && ! grep -q "\[Failure\]" "$tmp/rank.log" \
   && all_proved "$tmp/rank.log"; then
  ok_rank=1
fi

ok_range=0
if [ "$rc_range" = 0 ] \
   && ! grep -qE "\[  Valid  \] Post-condition 'drop_offset'" "$tmp/range.log" \
   && ! grep -qE "\[  Valid  \] Post-condition 'closed_vset'" "$tmp/range.log"; then
  ok_range=1
fi

ok_obj=0
if [ "$rc_obj" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/obj.log"; then
  ok_obj=1
fi

ok_pad=0
if [ "$rc_pad" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/pad.log"; then
  ok_pad=1
fi

ok_ptr=0
if [ "$rc_ptr" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/ptr.log"; then
  ok_ptr=1
fi

ok_cast=0
if [ "$rc_cast" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/cast.log"; then
  ok_cast=1
fi

ok_ioa=0
if [ "$rc_ioa" = 0 ] && ! grep -qE "\[  Valid  \] Post-condition" "$tmp/ioa.log"; then
  ok_ioa=1
fi

rm -rf "$tmp"
if [ "$ok_2d" = 1 ] && [ "$ok_oob" = 1 ] && [ "$ok_rank" = 1 ] \
   && [ "$ok_range" = 1 ] && [ "$ok_obj" = 1 ] && [ "$ok_pad" = 1 ] \
   && [ "$ok_ptr" = 1 ] && [ "$ok_cast" = 1 ] && [ "$ok_ioa" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (2drev=$ok_2d, oob=$ok_oob, rank=$ok_rank, range=$ok_range, obj=$ok_obj, pad=$ok_pad, ptr=$ok_ptr, cast=$ok_cast, ioa=$ok_ioa)"
  exit 1
fi
