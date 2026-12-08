#!/bin/sh
# Issue 141: [Eva] Offsm_value.merge_list computes negative Rel remainders
# violating Rel.check ~rem ~modu and V_Offsetmap.equal / lattice antisymmetry.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/141-eva-offsm-merge-list-negative-rem.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   bor_ff_range32: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
#   bor_range32_ff: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
#   bor_ffff_rep16: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
#   bor_rep16_ffff: rel_ok=false equal=false offsm_eq=false equiv=true (ok: false)
#   band_ff_range32: rel_ok=true (ok: true)
#   bxor_ff_range32: rel_ok=false (ok: false)
#   RESULT: bug present (5 of 6 checks fail)
#
# Output after (master 438c6df4 + patches/141-eva-offsm-merge-list-negative-rem.patch):
#   35.0~~dev (Bromine)
#   bor_ff_range32: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
#   bor_range32_ff: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
#   bor_ffff_rep16: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
#   bor_rep16_ffff: rel_ok=true equal=true offsm_eq=true equiv=true (ok: true)
#   band_ff_range32: rel_ok=true (ok: true)
#   bxor_ff_range32: rel_ok=true (ok: true)
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
command -v ocamlfind >/dev/null 2>&1 || { echo "ocamlfind is not in PATH" >&2; exit 2; }
n=141-eva-offsm-merge-list-negative-rem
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

if [ "$rc" = 0 ] && [ "$ok" = 6 ] && [ "$bad" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($bad of 6 checks fail)"
  exit 1
fi
