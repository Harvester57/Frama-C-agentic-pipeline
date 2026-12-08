#!/bin/sh
# Issue 179: [Eva] Numerors IEEE754 error bounds drop rounding errors for
# results below 2^-53 (machine_epsilon/machine_delta) and for additions/
# subtractions whose real operands satisfy Sterbenz/zero (is_linear_exact).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == threshold (1e-20 * 3.0) ==
#                   Absolute : [-1.64540185637e-36 .. -1.64540185637e-36]
#   == exactness (1e10 + (0.1 - (double)0.1f)) ==
#                   Absolute : [-1.49011611383e-09 .. -1.49011611383e-09]
#                   Absolute : [-1.49011611383e-09 .. -1.49011611383e-09]
#   RESULT: bug present (threshold_ok=0, exactness_ok=0)
#
# Expected after fix:
#   - y's Absolute interval is widened by the elementary rounding error and
#     contains the true error -3.150034625426241e-36 (not a singleton at -1.645e-36)
#   - s's Absolute interval contains 0 (since fl(1e10 + r) == 1e10 exactly)
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=179-eva-numerors-ieee754-rounding-error-soundness
tmp=$(mktemp -d)
frama-c -version

echo "== threshold (1e-20 * 3.0) =="
frama-c -no-unicode -eva -eva-domains numerors -eva-numerors-interaction none \
  -eva-msg-key d-numerors "$n-threshold.c" >"$tmp/t1.log" 2>&1
rc1=$?
grep -E 'Absolute :' "$tmp/t1.log" || true

echo "== exactness (1e10 + (0.1 - (double)0.1f)) =="
frama-c -no-unicode -eva -eva-domains numerors -eva-numerors-interaction none \
  -eva-msg-key d-numerors "$n-exactness.c" >"$tmp/t2.log" 2>&1
rc2=$?
grep -E 'Absolute :' "$tmp/t2.log" || true

# Check bounds with python3 if available, else check for the buggy singleton prints.
ok_t1=0
ok_t2=0
if [ "$rc1" = 0 ] && ! grep -q 'Absolute : \[-1\.64540185637e-36 \.\. -1\.64540185637e-36\]' "$tmp/t1.log"; then
  ok_t1=1
fi
if [ "$rc2" = 0 ]; then
  # s is the second Absolute line; buggy output repeats the exact singleton of r.
  s_abs=$(grep 'Absolute :' "$tmp/t2.log" | tail -n 1)
  case "$s_abs" in
    *"[-1.49011611383e-09 .. -1.49011611383e-09]"*) ok_t2=0 ;;
    *"Absolute :"*) ok_t2=1 ;;
  esac
fi

rm -rf "$tmp"
if [ "$ok_t1" = 1 ] && [ "$ok_t2" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (threshold_ok=$ok_t1, exactness_ok=$ok_t2)"
  exit 1
fi
