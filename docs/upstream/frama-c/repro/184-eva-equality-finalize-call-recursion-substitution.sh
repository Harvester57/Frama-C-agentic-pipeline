#!/bin/sh
# Issue 184: [Eva] Equality_domain.finalize_call ignores the recursion
# substitution, so a callee write into the caller frame keeps a stale equality
# and proves a true assertion invalid.
#
# Images: framac-dropin-src:local (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 184-eva-equality-finalize-call-recursion-substitution.c:10: Warning: 
#     assertion 'd_ge_97' got status invalid (stopping propagation).
#     Assertions        0 valid     0 unknown     1 invalid      1 total
#   RESULT: bug present (d_ge_97_not_invalid=0)
#
# Expected after fix:
#   assertion 'd_ge_97' is valid or unknown (never invalid).
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=184-eva-equality-finalize-call-recursion-substitution
tmp=$(mktemp -d)
frama-c -version

frama-c -no-unicode -eva -eva-domains equality -eva-unroll-recursive-calls 2 \
  "$n.c" >"$tmp/out.log" 2>&1
rc=$?
grep -E 'd_ge_97|Assertions ' "$tmp/out.log" || true

ok=0
if [ "$rc" = 0 ] && grep -qE 'Assertions[[:space:]]+[01] valid[[:space:]]+[01] unknown[[:space:]]+0 invalid[[:space:]]+1 total' "$tmp/out.log"; then
  ok=1
fi

rm -rf "$tmp"
if [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (d_ge_97_not_invalid=$ok)"
  exit 1
fi
