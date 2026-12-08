#!/bin/sh
# Issue 126: [Kernel] Lmap.paste_offsetmap to an entirely invalid destination returns the
# state unchanged and reachable.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     126-kernel-lmap-paste-all-invalid-unchanged.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   paste_invalid_offset: reachable expected=bottom (ok: false)
#   add_binding_invalid_offset: bottom expected=bottom (ok: true)
#   paste_valid_offset: reachable expected=reachable (ok: true)
#   paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
#   RESULT: bug present (1 of 4 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   paste_invalid_offset: bottom expected=bottom (ok: true)
#   add_binding_invalid_offset: bottom expected=bottom (ok: true)
#   paste_valid_offset: reachable expected=reachable (ok: true)
#   paste_valid_or_invalid_offset: reachable expected=reachable (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=126-kernel-lmap-paste-all-invalid-unchanged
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
