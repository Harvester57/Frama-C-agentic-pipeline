#!/bin/sh
# Issue 138: [Eva] Cvalue_forward.assume_pointer widens Float values to
# Ival.top via Addresses.Bits.of_bytes, spuriously collapsing non-zero floats
# (such as 1.0 and -0.0) to NULL instead of returning `False.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/138-eva-cvalue-assume-pointer-float.patch
#         built and installed (after).
# Command, from this directory (or via docker cp into a writable /tmp/work):
#   sh 138-eva-cvalue-assume-pointer-float.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   1.0: Unknown({0}) (ok: false)
#   -0.0: Unknown({0}) (ok: false)
#   [-0.0..+0.0]: Unknown({0}) (ok: true)
#   +0.0: True (ok: true)
#   {1.0; &x}: Unknown({{ NULL ; &x }}) (ok: false)
#   RESULT: bug present (3 of 5 checks fail)
#
# Output after (master 438c6df4 + patches/138-eva-cvalue-assume-pointer-float.patch):
#   35.0~~dev (Bromine)
#   1.0: False (ok: true)
#   -0.0: False (ok: true)
#   [-0.0..+0.0]: Unknown({0}) (ok: true)
#   +0.0: True (ok: true)
#   {1.0; &x}: Unknown({{ &x }}) (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=138-eva-cvalue-assume-pointer-float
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

if [ "$rc" = 0 ] && [ "$ok" = 5 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 5 checks fail)"
  exit 1
fi
