#!/bin/sh
# Issue 158: [Eva] Builtins_string.return_top raises uncaught Error_Top on
# Cvalue.V.top when length = false (plugins/eva/src/domains/cvalue/builtins_string.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/158-eva-builtins-string-return-top-crash.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   strchr_v_top: exception Frama_c_kernel_base.Abstract_interp.Error_Top (ok: false)
#   wcschr_v_top: exception Frama_c_kernel_base.Abstract_interp.Error_Top (ok: false)
#   strlen_v_top: [--..--] (alarm=true) (ok: true)
#   memchr_off_v_top: [--..--] (alarm=true) (ok: true)
#   RESULT: bug present (2 of 4 cases fail)
#
# Output after fix:
#   35.0~~dev (Bromine)
#   [kernel] Warning: no input file.
#   strchr_v_top: {{ ANYTHING }} (alarm=true) (ok: true)
#   wcschr_v_top: {{ ANYTHING }} (alarm=true) (ok: true)
#   strlen_v_top: [--..--] (alarm=true) (ok: true)
#   memchr_off_v_top: [--..--] (alarm=true) (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=158-eva-builtins-string-return-top-crash
tmp=$(mktemp -d)
frama-c -version

cp "$n.ml" "$tmp/repro.ml"
if ! ocamlfind ocamlopt -package frama-c.kernel,frama-c-eva.core -shared \
    -open Frama_c_kernel "$tmp/repro.ml" -o "$tmp/repro.cmxs" 2>"$tmp/build.err"; then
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
