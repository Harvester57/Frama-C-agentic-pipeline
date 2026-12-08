#!/bin/sh
# Issue 180: [Eva] Evaluation/transfer soundness and crash defects:
#   1. Equality domain records truncating bitfield store without truncation
#   2. Backward_formals.written_formals ignores asm output operands
#   3. Evaluation.truncate_float_bound raises Z.Overflow on float -> unsigned __int128
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == equality bitfield ==
#   [eva:show] 180-eva-eval-transfer-bitfield-asm-f2u128-bitfield.c:10: Frama_C_show_each_x: {1}
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == asm written formal ==
#   [eva:show] 180-eva-eval-transfer-bitfield-asm-f2u128-asm.c:13: Frama_C_show_each_y: {5}
#   == float to unsigned __int128 ==
#   [kernel] Unexpected error (Z.Overflow).
#   rc_f2u=125
#   RESULT: bug present (bitfield_ok=0, asm_ok=0, f2u_ok=0)
#
# Expected after fix:
#   - bitfield: may_be_9 is unknown (x is not reduced to {1})
#   - asm: y_after_call keeps [0..9] (not reduced to {5})
#   - f2u128: completes with exit code 0 and u == 1
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=180-eva-eval-transfer-bitfield-asm-f2u128
tmp=$(mktemp -d)
frama-c -version

echo "== equality bitfield =="
frama-c -no-unicode -eva -eva-domains equality "$n-bitfield.c" >"$tmp/bf.log" 2>&1
rc1=$?
grep -E 'Frama_C_show_each_x|Assertions |check .may_be_9.' "$tmp/bf.log" || true

echo "== asm written formal =="
frama-c -no-unicode -eva "$n-asm.c" >"$tmp/asm.log" 2>&1
rc2=$?
grep -E 'Frama_C_show_each_y' "$tmp/asm.log" || true

echo "== float to unsigned __int128 =="
frama-c -no-unicode -machdep gcc_x86_64 -eva "$n-f2u128.c" >"$tmp/f2u.log" 2>&1
rc3=$?
grep -E 'Unexpected error|__retres IN' "$tmp/f2u.log" || true
echo "rc_f2u=$rc3"

ok_bf=0
if [ "$rc1" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/bf.log"; then
  ok_bf=1
fi
ok_asm=0
if [ "$rc2" = 0 ] && grep -q 'Frama_C_show_each_y: \[0\.\.9\]' "$tmp/asm.log"; then
  ok_asm=1
fi
ok_f2u=0
if [ "$rc3" = 0 ] && ! grep -q 'Unexpected error' "$tmp/f2u.log"; then
  ok_f2u=1
fi

rm -rf "$tmp"
if [ "$ok_bf" = 1 ] && [ "$ok_asm" = 1 ] && [ "$ok_f2u" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (bitfield_ok=$ok_bf, asm_ok=$ok_asm, f2u_ok=$ok_f2u)"
  exit 1
fi
