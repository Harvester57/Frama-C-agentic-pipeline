#!/bin/sh
# Issue 108: [Kernel] Cvalue.V_Or_Uninitialized.widen copies flags from its
# second argument alone, silently dropping uninitialized and escaping flags
# from its first argument even when V.is_included (get_v t1) (get_v t2) holds.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     108-kernel-cvalue-v-or-uninit-widen-flags.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   uninit_to_init: widen=[0..--] join_incl_widen=false (ok: false)
#   esc_to_noesc: widen=[0..--] join_incl_widen=false (ok: false)
#   uninit_esc_to_init_noesc: widen=[0..--] join_incl_widen=false (ok: false)
#   uninit_bot_to_init: widen={1} join_incl_widen=false (ok: false)
#   RESULT: bug present (4 of 4 cases fail)
#
# Output after (master 438c6df4 + patches/108-kernel-cvalue-v-or-uninit-widen-flags.patch):
#   35.0~~dev (Bromine)
#   uninit_to_init: widen=[0..--] or UNINITIALIZED join_incl_widen=true (ok: true)
#   esc_to_noesc: widen=[0..--] or ESCAPINGADDR join_incl_widen=true (ok: true)
#   uninit_esc_to_init_noesc: widen=[0..--] or UNINITIALIZED or ESCAPINGADDR join_incl_widen=true (ok: true)
#   uninit_bot_to_init: widen={1} or UNINITIALIZED join_incl_widen=true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=108-kernel-cvalue-v-or-uninit-widen-flags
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
