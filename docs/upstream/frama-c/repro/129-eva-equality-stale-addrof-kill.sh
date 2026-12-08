#!/bin/sh
# Issue 129: [Eva] Equality domain keeps stale AddrOf / StartOf equalities
# after modifying an index or base pointer (Hcexprs.syntactic_lvalues omits
# Mem host and Index offset lvalues, and Hcexprs.E.replace skips AddrOf and
# StartOf on Modified kills).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/129-eva-equality-stale-addrof-kill.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     129-eva-equality-stale-addrof-kill.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [eva:alarm] 129-eva-equality-stale-addrof-kill.c:11: Warning: check got status invalid.
#     led to bottom without alarms:
#   [eva:alarm] 129-eva-equality-stale-addrof-kill.c:33: Warning: check got status invalid.
#     NON TERMINATING FUNCTION
#     __retres ∈ {1}
#       Assertions        0 valid     0 unknown     2 invalid      2 total
#   RESULT: bug present (valid_unk=0, invalid=2, nonterm=1)
#
# Output after (master 438c6df4 + patches/129-eva-equality-stale-addrof-kill.patch):
#   35.0~~dev (Bromine)
#   [eva:alarm] 129-eva-equality-stale-addrof-kill.c:11: Warning: check got status unknown.
#   [eva:alarm] 129-eva-equality-stale-addrof-kill.c:33: Warning: check got status unknown.
#     __retres ∈ {0; 1}
#       Assertions        1 valid     2 unknown     0 invalid      3 total
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=129-eva-equality-stale-addrof-kill
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains equality "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'check got status|led to bottom|NON TERMINATING|__retres ∈|Assertions ' "$tmp/eva.log" || true
ok_sum=$(grep -cE 'Assertions[[:space:]]+1 valid[[:space:]]+2 unknown[[:space:]]+0 invalid' "$tmp/eva.log" || true)
bad_inv=$(grep -c 'check got status invalid' "$tmp/eva.log" || true)
bad_nt=$(grep -c 'NON TERMINATING FUNCTION' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_sum" = 1 ] && [ "$bad_inv" = 0 ] && [ "$bad_nt" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (valid_unk=$ok_sum, invalid=$bad_inv, nonterm=$bad_nt)"
  exit 1
fi
