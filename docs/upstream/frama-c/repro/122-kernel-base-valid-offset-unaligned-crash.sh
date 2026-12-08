#!/bin/sh
# Issue 122: [Kernel] Ival.inject_interval fails an assertion on a non-empty range that holds
# no integer of the congruence; Base.valid_offset ~bitfield:false crashes on a
# base whose validity holds no multiple of 8.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     122-kernel-base-valid-offset-unaligned-crash.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   inject_interval_1_6_mod_8: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
#   inject_interval_9_14_mod_8: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
#   valid_offset_known_1_6: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
#   valid_offset_known_9_14: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=BottomMod (ok: false)
#   valid_part_known_1_6: exception File "src/kernel/services/abstract_interp/int_val.ml", line 77, characters 4-10: Assertion failed expected=bottom (ok: false)
#   inject_interval_6_1_mod_8: BottomMod expected=BottomMod (ok: true)
#   inject_interval_1_22_mod_8: {8; 16} expected={8; 16} (ok: true)
#   inject_interval_8_8_mod_8: {8} expected={8} (ok: true)
#   valid_offset_known_1_22: {8; 16} expected={8; 16} (ok: true)
#   valid_offset_known_0_31: {0; 8; 16; 24} expected={0; 8; 16; 24} (ok: true)
#   RESULT: bug present (5 of 10 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   inject_interval_1_6_mod_8: BottomMod expected=BottomMod (ok: true)
#   inject_interval_9_14_mod_8: BottomMod expected=BottomMod (ok: true)
#   valid_offset_known_1_6: BottomMod expected=BottomMod (ok: true)
#   valid_offset_known_9_14: BottomMod expected=BottomMod (ok: true)
#   valid_part_known_1_6: bottom expected=bottom (ok: true)
#   inject_interval_6_1_mod_8: BottomMod expected=BottomMod (ok: true)
#   inject_interval_1_22_mod_8: {8; 16} expected={8; 16} (ok: true)
#   inject_interval_8_8_mod_8: {8} expected={8} (ok: true)
#   valid_offset_known_1_22: {8; 16} expected={8; 16} (ok: true)
#   valid_offset_known_0_31: {0; 8; 16; 24} expected={0; 8; 16; 24} (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=122-kernel-base-valid-offset-unaligned-crash
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel -shared -open Frama_c_kernel \
    "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
  cat "$tmp/build.err" >&2
  rm -rf "$tmp"
  exit 2
fi

frama-c -load-module "$tmp/repro.cmxs" >"$tmp/out.log" 2>&1
rc=$?
cat "$tmp/out.log"

bad=$(grep -c '(ok: false)' "$tmp/out.log" || true)
ok=$(grep -c '(ok: true)' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$ok" = 10 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 10 cases fail)"
  exit 1
fi
