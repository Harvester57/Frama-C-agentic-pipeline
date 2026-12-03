#!/bin/sh
# Issue 92: [Kernel] Int_interval.complement_under and Int_set.complement_under
# (exposed via Ival.complement_int_under) do not clamp candidate complement
# bounds to [min..max], returning out-of-range integers when the input has
# elements or bounds outside [min..max].
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/92-kernel-ival-complement-under-clamp.patch built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     92-kernel-ival-complement-under-clamp.sh
#
# Output before (master 382121def1; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   set_below: [-1..255] (in [0..255]: false)
#   set_above: [0..256] (in [0..255]: false)
#   set_gap_below: [-1999..-501] (in [0..255]: false)
#   itv_below: [-1..255] (in [0..255]: false)
#   itv_above: [0..256] (in [0..255]: false)
#   itv_half_below: [-1..255] (in [0..255]: false)
#   itv_half_above: [0..256] (in [0..255]: false)
#   RESULT: bug present (7 of 7 cases fail)
#
# Output after (master 382121def1 + patches/92-kernel-ival-complement-under-clamp.patch):
#   35.0~~dev (Bromine)
#   set_below: [0..255] (in [0..255]: true)
#   set_above: [0..255] (in [0..255]: true)
#   set_gap_below: [0..255] (in [0..255]: true)
#   itv_below: [0..255] (in [0..255]: true)
#   itv_above: [0..255] (in [0..255]: true)
#   itv_half_below: [0..255] (in [0..255]: true)
#   itv_half_above: [0..255] (in [0..255]: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=92-kernel-ival-complement-under-clamp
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

fail=$(grep -c '(in \[0\.\.255\]: false)' "$tmp/out.log" || true)
total=$(grep -c '(in \[0\.\.255\]: ' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$total" = 7 ] && [ "$fail" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($fail of $total cases fail)"
  exit 1
fi
