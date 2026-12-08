#!/bin/sh
# Issue 142: [Eva] Offsm_value.read_bit and sign_bit / signed_default drop
# V_Or_Uninitialized initialization and escaping flags, turning indeterminate
# bits into initialized {0} or BOTVALUE.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/142-eva-offsm-indeterminate-bits-soundness.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   bor_uninit_zero: init=true noesc=true bot=false v={0} (ok: false)
#   bor_esc_zero: init=true noesc=true bot=false v={0} (ok: false)
#   bor_uninit0_zero: init=true noesc=true bot=false v={0} (ok: false)
#   bor_bot_zero: init=true noesc=true bot=false v={0} (ok: false)
#   cast_uninit: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
#   cast_esc: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
#   cast_uninit0: hi_init=true hi_noesc=true hi_bot=false hi={0} (ok: false)
#   cast_neg1: hi_init=true hi_noesc=true hi_bot=false hi={255} (ok: true)
#   forward_cast_uninit: hi_init=true hi_noesc=true hi_bot=true hi=BOTVALUE (ok: false)
#   RESULT: bug present (8 of 9 checks fail)
#
# Output after (master 438c6df4 + patches/142-eva-offsm-indeterminate-bits-soundness.patch):
#   35.0~~dev (Bromine)
#   bor_uninit_zero: init=false noesc=true bot=false v=UNINITIALIZED (ok: true)
#   bor_esc_zero: init=true noesc=false bot=false v=ESCAPINGADDR (ok: true)
#   bor_uninit0_zero: init=false noesc=true bot=false v={0} or UNINITIALIZED (ok: true)
#   bor_bot_zero: init=true noesc=true bot=true v=BOTVALUE (ok: true)
#   cast_uninit: hi_init=false hi_noesc=true hi_bot=false hi=UNINITIALIZED (ok: true)
#   cast_esc: hi_init=true hi_noesc=false hi_bot=false hi=ESCAPINGADDR (ok: true)
#   cast_uninit0: hi_init=false hi_noesc=true hi_bot=false hi={0} or UNINITIALIZED (ok: true)
#   cast_neg1: hi_init=true hi_noesc=true hi_bot=false hi={255} (ok: true)
#   forward_cast_uninit: hi_init=false hi_noesc=true hi_bot=false hi=UNINITIALIZED (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=142-eva-offsm-indeterminate-bits-soundness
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

if [ "$rc" = 0 ] && [ "$ok" = 9 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 9 checks fail)"
  exit 1
fi
