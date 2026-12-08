#!/bin/sh
# Issue 174: [Eva] Postcondition of behavior with unknown assumes emitted with
# raw Invalid status (plugins/eva/src/engine/transfer_logic.ml, GH #93).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Exits 1 when bug present, 0 when fixed.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=174-eva-transfer-logic-unknown-assumes-behavior
tmp=$(mktemp -d)
frama-c -version
frama-c -no-unicode -eva "$n.c" -then -report >"$tmp/out.log" 2>&1
rc=$?
grep -E "postcondition got status|Post-condition for 'never'|Behavior 'never'" "$tmp/out.log" || true
bad_warn=$(grep -c "postcondition got status invalid" "$tmp/out.log" || true)
bad_rep=$(grep -cE "\[  Alarm  \] Post-condition for 'never'" "$tmp/out.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$bad_warn" = 0 ] && [ "$bad_rep" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (bad_warn=$bad_warn, bad_rep=$bad_rep)"
  exit 1
fi
