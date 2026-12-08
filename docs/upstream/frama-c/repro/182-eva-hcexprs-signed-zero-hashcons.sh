#!/bin/sh
# Issue 182: [Eva] Hcexprs hash-conses a * -0. and a * -(-0.) to the same HCE
# because Eva_ast.Exp.equal uses OCaml float (=) on CReal, so Equality proves
# a true assertion invalid.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 182-eva-hcexprs-signed-zero-hashcons.c:10: Warning: 
#     assertion 'pos_inf' got status invalid (stopping propagation).
#     Assertions        0 valid     0 unknown     1 invalid      1 total
#   RESULT: bug present (pos_inf_not_invalid=0)
#
# Expected after fix:
#   assertion 'pos_inf' is valid or unknown (never invalid).
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=182-eva-hcexprs-signed-zero-hashcons
tmp=$(mktemp -d)
frama-c -version

frama-c -no-unicode -eva -eva-domains equality -warn-special-float none \
  "$n.c" >"$tmp/out.log" 2>&1
rc=$?
grep -E 'pos_inf|Assertions ' "$tmp/out.log" || true

ok=0
if [ "$rc" = 0 ] && grep -qE 'Assertions[[:space:]]+[01] valid[[:space:]]+[01] unknown[[:space:]]+0 invalid[[:space:]]+1 total' "$tmp/out.log"; then
  ok=1
fi

rm -rf "$tmp"
if [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (pos_inf_not_invalid=$ok)"
  exit 1
fi
