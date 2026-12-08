#!/bin/sh
# Issue 117: [Kernel] Lmap_bitwise.is_included answers true for the empty map even when the
# default value of the map is not bottom.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     117-kernel-lmap-bitwise-is-included-fast-path.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   find empty g = true; find g_false g = false
#   empty_in_g_false: is_included = true expected=false (ok: false)
#   l_true_in_g_false: is_included = true expected=false (ok: false)
#   g_false_in_empty: is_included = true expected=true (ok: true)
#   empty_in_g_true: is_included = true expected=true (ok: true)
#   empty_in_empty: is_included = true expected=true (ok: true)
#   g_false_in_g_false: is_included = true expected=true (ok: true)
#   RESULT: bug present (2 of 6 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   find empty g = true; find g_false g = false
#   empty_in_g_false: is_included = false expected=false (ok: true)
#   l_true_in_g_false: is_included = false expected=false (ok: true)
#   g_false_in_empty: is_included = true expected=true (ok: true)
#   empty_in_g_true: is_included = true expected=true (ok: true)
#   empty_in_empty: is_included = true expected=true (ok: true)
#   g_false_in_g_false: is_included = true expected=true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=117-kernel-lmap-bitwise-is-included-fast-path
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

if [ "$rc" = 0 ] && [ "$ok" = 6 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 6 cases fail)"
  exit 1
fi
