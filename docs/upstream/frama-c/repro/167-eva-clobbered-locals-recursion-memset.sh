#!/bin/sh
# Issue 167: [Eva] Incomplete clobbered_set maintenance in Cvalue_domain
# recursive-call finalization and frama_c_memset builtin (false
# NON TERMINATING FUNCTION on direct recursion and missed ESCAPINGADDR /
# false Valid on !\dangling for mutual recursion and memset).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == direct recursion (167-eva-clobbered-locals-recursion-memset-direct.c) ==
#     res IN {0}
#     accessing uninitialized left-value. assert \initialized(p);
#     assertion 'Eva,initialization' got final status invalid.
#     res IN {0}
#     NON TERMINATING FUNCTION
#          1 access to uninitialized left-values
#   == mutual recursion (167-eva-clobbered-locals-recursion-memset-mutual.c) ==
#     p IN {{ NULL ; &x }}
#     p IN {{ &x }}
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == memset builtin (167-eva-clobbered-locals-recursion-memset-memset.c) ==
#         garbled mix of &{x}
#               {{ garbled mix of &{x}
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (direct_ok=0, mutual_ok=0, memset_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=167-eva-clobbered-locals-recursion-memset
tmp=$(mktemp -d)
frama-c -version

echo "== direct recursion ($n-direct.c) =="
frama-c -no-unicode -eva -eva-unroll-recursive-calls 2 \
  "$n-direct.c" -then -report >"$tmp/direct.log" 2>&1
rc1=$?
grep -E 'uninitialized|got final status|NON TERMINATING|res IN|Assertions ' "$tmp/direct.log" || true

echo "== mutual recursion ($n-mutual.c) =="
frama-c -no-unicode -eva -eva-unroll-recursive-calls 2 \
  "$n-mutual.c" -then -report >"$tmp/mutual.log" 2>&1
rc2=$?
grep -E '^[[:space:]]+p IN|ESCAPINGADDR|escaping|Assertions ' "$tmp/mutual.log" || true

echo "== memset builtin ($n-memset.c) =="
frama-c -no-unicode -eva "$n-memset.c" >"$tmp/memset.log" 2>&1
rc3=$?
grep -E 'garbled mix of &\{x\}|ESCAPINGADDR|escaping|Assertions ' "$tmp/memset.log" || true

ok_direct=0
if [ "$rc1" = 0 ] && ! grep -q 'NON TERMINATING FUNCTION' "$tmp/direct.log" \
   && grep -qE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/direct.log"; then
  ok_direct=1
fi
ok_mutual=0
if [ "$rc2" = 0 ] && grep -q 'ESCAPINGADDR' "$tmp/mutual.log" \
   && ! grep -qE 'Assertions[[:space:]]+1 valid' "$tmp/mutual.log"; then
  ok_mutual=1
fi
ok_memset=0
if [ "$rc3" = 0 ] && grep -q 'ESCAPINGADDR' "$tmp/memset.log" \
   && ! grep -qE 'Assertions[[:space:]]+1 valid' "$tmp/memset.log"; then
  ok_memset=1
fi

rm -rf "$tmp"
if [ "$ok_direct" = 1 ] && [ "$ok_mutual" = 1 ] && [ "$ok_memset" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (direct_ok=$ok_direct, mutual_ok=$ok_mutual, memset_ok=$ok_memset)"
  exit 1
fi
