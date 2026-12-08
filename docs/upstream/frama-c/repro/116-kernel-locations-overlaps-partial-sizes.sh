#!/bin/sh
# Issue 116: [Kernel] Locations.overlaps ~partial:true answers false for two locations of
# different sizes that start at the same address.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     116-kernel-locations-overlaps-partial-sizes.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = false expected=true (ok: false)
#   prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = false expected=true (ok: false)
#   prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = false expected=true (ok: false)
#   prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
#   equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
#   equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
#   inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
#   disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
#   zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
#   RESULT: bug present (3 of 9 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   prefix: overlaps ~partial:true (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
#   prefix_sym: overlaps ~partial:true (bits 0, size 16) (bits 0, size 8) = true expected=true (ok: true)
#   prefix_wide: overlaps ~partial:true (bits 8, size 8) (bits 8, size 24) = true expected=true (ok: true)
#   prefix_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 16) = true expected=true (ok: true)
#   equal: overlaps ~partial:true (bits 0, size 8) (bits 0, size 8) = false expected=false (ok: true)
#   equal_not_partial: overlaps ~partial:false (bits 0, size 8) (bits 0, size 8) = true expected=true (ok: true)
#   inner: overlaps ~partial:true (bits 0, size 16) (bits 8, size 8) = true expected=true (ok: true)
#   disjoint: overlaps ~partial:true (bits 0, size 8) (bits 8, size 8) = false expected=false (ok: true)
#   zero_size: overlaps ~partial:true (bits 0, size 0) (bits 0, size 8) = false expected=false (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=116-kernel-locations-overlaps-partial-sizes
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

if [ "$rc" = 0 ] && [ "$ok" = 9 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 9 cases fail)"
  exit 1
fi
