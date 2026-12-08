#!/bin/sh
# Issue 124: [Kernel] Memory_zone.of_bases includes the bit past the end of each base.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     124-kernel-memory-zone-of-bases-extra-bit.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   int: of_bases = of_bases_g32{[0..32]}
#   int: expected = of_bases_g32{[0..31]} (ok: false)
#   char: of_bases = of_bases_g8{[0..8]}
#   char: expected = of_bases_g8{[0..7]} (ok: false)
#   both: of_bases = of_bases_g32{[0..32]} of_bases_g8{[0..8]}
#   both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: false)
#   RESULT: bug present (3 of 3 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   int: of_bases = of_bases_g32{[0..31]}
#   int: expected = of_bases_g32{[0..31]} (ok: true)
#   char: of_bases = of_bases_g8{[0..7]}
#   char: expected = of_bases_g8{[0..7]} (ok: true)
#   both: of_bases = of_bases_g32{[0..31]} of_bases_g8{[0..7]}
#   both: expected = of_bases_g32{[0..31]} of_bases_g8{[0..7]} (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=124-kernel-memory-zone-of-bases-extra-bit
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

if [ "$rc" = 0 ] && [ "$ok" = 3 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 3 cases fail)"
  exit 1
fi
