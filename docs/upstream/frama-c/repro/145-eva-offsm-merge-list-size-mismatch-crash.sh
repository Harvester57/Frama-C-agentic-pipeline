#!/bin/sh
# Issue 145: [Eva] Offsm_value.merge_list crashes with Assert_failure (offsm_value.ml:160)
# on mismatched-width offsetmaps.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/145-eva-offsm-merge-list-size-mismatch-crash.patch built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   bor_32_8: exception File "plugins/eva/src/values/offsm_value.ml", line 160, characters 31-37: Assertion failed (ok: false)
#   band_8_32: exception File "plugins/eva/src/values/offsm_value.ml", line 160, characters 31-37: Assertion failed (ok: false)
#   bxor_32_16: exception File "plugins/eva/src/values/offsm_value.ml", line 160, characters 31-37: Assertion failed (ok: false)
#   bor_32_32: O r[0..7] -> (0, 4, {15});   [8..31] -> (0, 1, {0});    (ok: true)
#   RESULT: bug present (3 of 4 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   bor_32_8: TopO (ok: true)
#   band_8_32: TopO (ok: true)
#   bxor_32_16: TopO (ok: true)
#   bor_32_32: O r[0..7] -> (0, 4, {15});   [8..31] -> (0, 1, {0});    (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=145-eva-offsm-merge-list-size-mismatch-crash
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared \
    -open Frama_c_kernel "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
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

if [ "$rc" = 0 ] && [ "$ok" = 4 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 4 cases fail)"
  exit 1
fi
