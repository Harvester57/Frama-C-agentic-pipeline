#!/bin/sh
# Issue 155: [Eva] Frama_C_is_base_aligned crashes with Division_by_zero
# when alignment contains 0 (plugins/eva/src/domains/cvalue/builtins_memory.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/155-eva-builtins-is-base-aligned-div-zero.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#   [kernel] Unexpected error (Division_by_zero).
#   RESULT: bug present (rc=125)
#
# Output after fix:
#   35.0~~dev (Bromine)
#     r_zero ∈ {0; 1}
#     r_itv ∈ {0; 1}
#     r_four ∈ {1}
#     __retres ∈ {1; 2; 3}
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=155-eva-builtins-is-base-aligned-div-zero
tmp=$(mktemp -d)
frama-c -version
OCAMLRUNPARAM=b frama-c -eva -eva-builtins-auto "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'Unexpected error|Division_by_zero|r_zero ∈|r_itv ∈|r_four ∈|__retres ∈' "$tmp/eva.log" || true
ok_zero=$(grep -c 'r_zero ∈ {0; 1}' "$tmp/eva.log" || true)
ok_itv=$(grep -c 'r_itv ∈ {0; 1}' "$tmp/eva.log" || true)
ok_four=$(grep -c 'r_four ∈ {1}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_zero" = 1 ] && [ "$ok_itv" = 1 ] && [ "$ok_four" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc)"
  exit 1
fi
