#!/bin/sh
# Issue 125: [Kernel] Lmap_bitwise find, add_binding and add_binding_loc on the bottom map
# answer top for a top zone.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     125-kernel-lmap-bitwise-bottom-top-zone.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   find_bottom_top_zone: true expected=bottom (ok: false)
#   add_binding_bottom_top_zone: top expected=bottom (ok: false)
#   add_binding_loc_bottom_top_loc: top expected=bottom (ok: false)
#   find_bottom_zone: bottom expected=bottom (ok: true)
#   add_binding_bottom_zone: bottom expected=bottom (ok: true)
#   find_empty_top_zone: true expected=true (ok: true)
#   add_binding_empty_top_zone: top expected=top (ok: true)
#   RESULT: bug present (3 of 7 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   find_bottom_top_zone: bottom expected=bottom (ok: true)
#   add_binding_bottom_top_zone: bottom expected=bottom (ok: true)
#   add_binding_loc_bottom_top_loc: bottom expected=bottom (ok: true)
#   find_bottom_zone: bottom expected=bottom (ok: true)
#   add_binding_bottom_zone: bottom expected=bottom (ok: true)
#   find_empty_top_zone: true expected=true (ok: true)
#   add_binding_empty_top_zone: top expected=top (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=125-kernel-lmap-bitwise-bottom-top-zone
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

if [ "$rc" = 0 ] && [ "$ok" = 7 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 7 cases fail)"
  exit 1
fi
