#!/bin/sh
# Issue 119: [Kernel] Lmap_bitwise.add_binding_loc ~exact:true performs a strong update on a
# location that is not a single location.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   range_g64_bit0 (ok: false)
#   two_bases_g32_bit0 (ok: false)
#   two_bases_g64_bit0 (ok: false)
#   two_offsets_g64_bit0 (ok: false)
#   two_offsets_g64_bit32 (ok: false)
#   precise_g64_bit0_cleared (ok: true)
#   precise_g64_bit8_kept (ok: true)
#   RESULT: bug present (5 of 7 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   range_g64_bit0 (ok: true)
#   two_bases_g32_bit0 (ok: true)
#   two_bases_g64_bit0 (ok: true)
#   two_offsets_g64_bit0 (ok: true)
#   two_offsets_g64_bit32 (ok: true)
#   precise_g64_bit0_cleared (ok: true)
#   precise_g64_bit8_kept (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=119-kernel-lmap-bitwise-add-binding-loc-exact-imprecise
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
