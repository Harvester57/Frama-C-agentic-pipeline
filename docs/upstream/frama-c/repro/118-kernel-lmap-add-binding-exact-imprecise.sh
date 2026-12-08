#!/bin/sh
# Issue 118: [Kernel] Lmap.add_binding ~exact:true performs a strong update on a location that
# is not a single location.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     118-kernel-lmap-add-binding-exact-imprecise.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   two_bases: cardinal_zero_or_one = false
#   two_bases_a0: read {5}, must contain 1 (ok: false)
#   two_bases_b0: read {5}, must contain 1 (ok: false)
#   two_offsets_a0: read {5}, must contain 1 (ok: false)
#   two_offsets_a1: read {5}, must contain 0 (ok: false)
#   precise_a0: read {5}, must be {5} (ok: true)
#   RESULT: bug present (4 of 5 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   two_bases: cardinal_zero_or_one = false
#   two_bases_a0: read {1; 5}, must contain 1 (ok: true)
#   two_bases_b0: read {1; 5}, must contain 1 (ok: true)
#   two_offsets_a0: read {1; 5}, must contain 1 (ok: true)
#   two_offsets_a1: read {0; 5}, must contain 0 (ok: true)
#   precise_a0: read {5}, must be {5} (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=118-kernel-lmap-add-binding-exact-imprecise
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

if [ "$rc" = 0 ] && [ "$ok" = 5 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 5 cases fail)"
  exit 1
fi
