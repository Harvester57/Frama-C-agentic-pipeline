#!/bin/sh
# Issue 110: [Kernel] Int_val.forward_eq_int checks intersects i2 i2 instead of
# intersects i1 i2, making the False branch unreachable for Req / Rneq.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     110-kernel-int-val-forward-eq-intersects-typo.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   disjoint_mod_eq: got=Unknown expected=False (ok: false)
#   disjoint_mod_ne: got=Unknown expected=True (ok: false)
#   disjoint_range_eq: got=Unknown expected=False (ok: false)
#   disjoint_range_ne: got=Unknown expected=True (ok: false)
#   RESULT: bug present (4 of 4 cases fail)
#
# Output after fix (intersects i1 i2):
#   35.0~~dev (Bromine)
#   disjoint_mod_eq: got=False expected=False (ok: true)
#   disjoint_mod_ne: got=True expected=True (ok: true)
#   disjoint_range_eq: got=False expected=False (ok: true)
#   disjoint_range_ne: got=True expected=True (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=110-kernel-int-val-forward-eq-intersects-typo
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

if [ "$rc" = 0 ] && [ "$ok" = 4 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 4 cases fail)"
  exit 1
fi
