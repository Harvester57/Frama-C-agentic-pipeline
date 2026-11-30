#!/bin/sh
# Issue 89: [Kernel] Ival.backward_mult_int_left passes Z.one instead of
# Z.minus_one to backward_mult_neg_left when right straddles zero, dropping
# all solutions with right < 0.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/89-kernel-ival-backward-mult-neg-bound.patch built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     89-kernel-ival-backward-mult-neg-bound.sh
#
# Output before (master 382121def1; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   pos_result: [0..10] (contains -5: false)
#   neg_result: [-10..-1] (contains 5: false)
#   RESULT: bug present (2 of 2 cases fail)
#
# Output after (master 382121def1 + patches/89-kernel-ival-backward-mult-neg-bound.patch):
#   35.0~~dev (Bromine)
#   pos_result: [-10..10] (contains -5: true)
#   neg_result: [-10..10] (contains 5: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=89-kernel-ival-backward-mult-neg-bound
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

fail=$(grep -c 'contains .*: false' "$tmp/out.log" || true)
total=$(grep -c 'contains .*:' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$total" = 2 ] && [ "$fail" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($fail of $total cases fail)"
  exit 1
fi
