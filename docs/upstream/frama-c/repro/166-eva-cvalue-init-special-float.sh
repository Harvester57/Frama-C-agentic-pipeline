#!/bin/sh
# Issue 166: [Eva] Cvalue_init.initialize_var_using_type hardcodes
# Fval.top_finite, ignoring -warn-special-float none and -warn-special-float nan
# for -lib-entry float globals and main float formals.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == -warn-special-float none (166-eva-cvalue-init-special-float.c) ==
#     g IN [-1.79769313486e+308 .. 1.79769313486e+308]
#     Assertions        6 valid     0 unknown     0 invalid      6 total
#   == -warn-special-float nan (166-eva-cvalue-init-special-float.c) ==
#     g IN [-1.79769313486e+308 .. 1.79769313486e+308]
#     Assertions        6 valid     0 unknown     0 invalid      6 total
#   RESULT: bug present (none_ok=0, nan_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=166-eva-cvalue-init-special-float
tmp=$(mktemp -d)
frama-c -version

echo "== -warn-special-float none ($n.c) =="
frama-c -no-unicode -eva -lib-entry -warn-special-float none \
  "$n.c" -then -report >"$tmp/none.log" 2>&1
rc1=$?
grep -E '^[[:space:]]+g IN|Assertions ' "$tmp/none.log" || true

echo "== -warn-special-float nan ($n.c) =="
frama-c -no-unicode -eva -lib-entry -warn-special-float nan \
  "$n.c" -then -report >"$tmp/nan.log" 2>&1
rc2=$?
grep -E '^[[:space:]]+g IN|Assertions ' "$tmp/nan.log" || true

ok_none=0
if [ "$rc1" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+6 unknown[[:space:]]+0 invalid' "$tmp/none.log"; then
  ok_none=1
fi
ok_nan=0
if [ "$rc2" = 0 ] && grep -qE 'Assertions[[:space:]]+2 valid[[:space:]]+4 unknown[[:space:]]+0 invalid' "$tmp/nan.log"; then
  ok_nan=1
fi

rm -rf "$tmp"
if [ "$ok_none" = 1 ] && [ "$ok_nan" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (none_ok=$ok_none, nan_ok=$ok_nan)"
  exit 1
fi
