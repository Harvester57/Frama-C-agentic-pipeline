#!/bin/sh
# Issue 144: [Eva] Offsm_value.bnot crashes with Assert_failure (ival.ml:979) on float slices
# (plugins/eva/src/values/offsm_value.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/144-eva-offsm-bnot-float-crash.patch built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   float32_1_5: exception File "src/kernel/services/abstract_interp/ival.ml", line 979, characters 15-21: Assertion failed (ok: false)
#   float64_1_5: exception File "src/kernel/services/abstract_interp/ival.ml", line 979, characters 15-21: Assertion failed (ok: false)
#   float16_non_ieee: exception File "src/kernel/services/abstract_interp/ival.ml", line 979, characters 15-21: Assertion failed (ok: false)
#   int32_5: O r[0..31] -> (0, 32, {-6});    (ok: true)
#   RESULT: bug present (3 of 4 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   float32_1_5: O r[0..31] -> (0, 32, {-1069547521});    (ok: true)
#   float64_1_5: O r[0..63] -> (0, 64, {-4609434218613702657});    (ok: true)
#   float16_non_ieee: O r[0..15] -> (0, 1, [--..--]);    (ok: true)
#   int32_5: O r[0..31] -> (0, 32, {-6});    (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=144-eva-offsm-bnot-float-crash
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
