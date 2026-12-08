#!/bin/sh
# Issue 106: [Kernel] Offsetmap.paste_slice crashes with unhandled
# Abstract_interp.Error_Bottom when offsets = Ival.bottom, and returns
# `Value dst instead of `Bottom on Base.Invalid with size = 0 (inconsistent
# with Offsetmap.update).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     106-kernel-offsetmap-paste-slice-bottom-crash.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   bottom_offsets_iso: CRASH (Abstract_interp.Error_Bottom)
#   bottom_offsets_noniso: CRASH (Abstract_interp.Error_Bottom)
#   invalid_validity_zero_size: Value (ok: false)
#   bottom_offsets_zero_size: Value (ok: false)
#   RESULT: bug present (2 crashes, 2 wrong out of 4 cases)
#
# Output after (master 438c6df4 + patches/106-kernel-offsetmap-paste-slice-bottom-crash.patch):
#   35.0~~dev (Bromine)
#   bottom_offsets_iso: Bottom (ok: true)
#   bottom_offsets_noniso: Bottom (ok: true)
#   invalid_validity_zero_size: Bottom (ok: true)
#   bottom_offsets_zero_size: Bottom (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=106-kernel-offsetmap-paste-slice-bottom-crash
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

crashes=$(grep -c 'CRASH (Abstract_interp.Error_Bottom)' "$tmp/out.log" || true)
bad=$(grep -c '(ok: false)' "$tmp/out.log" || true)
ok=$(grep -c '(ok: true)' "$tmp/out.log" || true)
rm -rf "$tmp"

if [ "$rc" = 0 ] && [ "$ok" = 4 ] && [ "$crashes" = 0 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($crashes crashes, $bad wrong out of 4 cases)"
  exit 1
fi
