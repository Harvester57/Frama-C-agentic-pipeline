#!/bin/sh
# Issue 198: [Eva] Soundness, crash, and dispatch defects in Eva builtins
# (plugins/eva/src/domains/cvalue/builtins.ml, builtins_misc.ml,
#  plugins/eva/src/engine/compute_functions.ml):
#   1. Builtins.process_result drops Locals_scoping.clobbered_set for Result
#      builtins, missing locals-escaping and !\dangling alarms (GH #151)
#   2. Builtins.inconsistent_builtin_typ raises Assert_failure (exit 125) on
#      function-type typedefs (GH #152a)
#   3. Builtins.compute_arguments appends call.rest and aborts on extra args
#      through a weakly compatible function pointer (GH #152b)
#   4. Frama_C_assert silently prints true with 0 alarms on an uninitialized
#      struct and crashes with Self.fatal (exit 4) on a struct containing zero
#      (GH #153)
#
# Image: framac-dropin-src:local (35.0~~dev (Bromine), master 438c6df4c2).
# Exits 1 when any defect reproduces, 0 when all defects are fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=198-eva-builtins-dispatch-scoping-and-assert
tmp=$(mktemp -d)
frama-c -version

echo "== 1. Builtins.process_result drops clobbered_set ($n-clobbered.c) =="
frama-c -no-unicode -eva -eva-builtin my_offset:Frama_C_offset "$n-clobbered.c" >"$tmp/clob.log" 2>&1
rc_clob=$?
grep -E "locals-escaping|dangling|alarms generated" "$tmp/clob.log" || true

echo "== 2. Builtins.inconsistent_builtin_typ typedef crash ($n-typedef.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 -eva-builtin my_free:Frama_C_free "$n-typedef.c" >"$tmp/typedef.log" 2>&1
rc_td=$?
grep -E "Raised at|Unexpected error|Assertion failed" "$tmp/typedef.log" || true
echo "exit=$rc_td"

echo "== 3. Builtins.compute_arguments extra args abort ($n-extra-args.c) =="
frama-c -no-unicode -eva "$n-extra-args.c" >"$tmp/xargs.log" 2>&1
rc_xa=$?
grep -E "Invalid number of arguments|User Error|aborted" "$tmp/xargs.log" || true
echo "exit=$rc_xa"

echo "== 4a. Frama_C_assert uninitialized struct ($n-uninit.c) =="
frama-c -no-unicode -eva "$n-uninit.c" >"$tmp/uninit.log" 2>&1
rc_un=$?
grep -E "Frama_C_assert|alarms generated" "$tmp/uninit.log" || true

echo "== 4b. Frama_C_assert struct containing zero ($n-struct.c) =="
OCAMLRUNPARAM=b frama-c -no-unicode -eva -debug 1 "$n-struct.c" >"$tmp/struct.log" 2>&1
rc_st=$?
grep -E "Failure:|non-scalar type|aborted" "$tmp/struct.log" || true
echo "exit=$rc_st"

ok_clob=0
if [ "$rc_clob" = 0 ] \
   && grep -q "locals-escaping" "$tmp/clob.log" \
   && grep -q 'dangling(&g)' "$tmp/clob.log"; then
  ok_clob=1
fi

ok_td=0
if [ "$rc_td" != 125 ] && ! grep -q "Unexpected error" "$tmp/typedef.log"; then
  ok_td=1
fi

ok_xa=0
if [ "$rc_xa" = 0 ] && ! grep -q "Invalid number of arguments" "$tmp/xargs.log"; then
  ok_xa=1
fi

ok_un=0
if [ "$rc_un" = 0 ] \
   && ! (grep -q "Frama_C_assert: true" "$tmp/uninit.log" \
         && grep -q "0 alarms generated" "$tmp/uninit.log"); then
  ok_un=1
fi

ok_st=0
if [ "$rc_st" != 4 ] && ! grep -q "non-scalar type" "$tmp/struct.log"; then
  ok_st=1
fi

rm -rf "$tmp"
if [ "$ok_clob" = 1 ] && [ "$ok_td" = 1 ] && [ "$ok_xa" = 1 ] && [ "$ok_un" = 1 ] && [ "$ok_st" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (clob=$ok_clob, typedef=$ok_td, xargs=$ok_xa, uninit=$ok_un, struct=$ok_st)"
  exit 1
fi
