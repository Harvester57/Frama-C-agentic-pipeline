#!/bin/sh
# Issue 107: [Kernel] Offsetmap.update_aux_tr_offsets_approximates returns
# false for Tr_offset.Overlap, causing Offsetmap.update_under to topify and
# overwrite dst instead of leaving dst unchanged.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/107-kernel-offsetmap-update-under-overlap.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     107-kernel-offsetmap-update-under-overlap.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   overlap_weak_8: read0=[--..--] unchanged=false (ok: false)
#   overlap_exact_8: read0=[--..--] unchanged=false (ok: false)
#   overlap_weak_32: read0=[--..--] unchanged=false (ok: false)
#   RESULT: bug present (3 of 3 cases fail)
#
# Output after (master 438c6df4 + patches/107-kernel-offsetmap-update-under-overlap.patch):
#   35.0~~dev (Bromine)
#   overlap_weak_8: read0={0} unchanged=true (ok: true)
#   overlap_exact_8: read0={0} unchanged=true (ok: true)
#   overlap_weak_32: read0={0} unchanged=true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=107-kernel-offsetmap-update-under-overlap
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
