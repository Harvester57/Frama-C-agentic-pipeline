#!/bin/sh
# Issue 176: [Eva] Mthread interference engine and shared-variable tracking
# miss self-replicated threads, expanded access footprints, write-only globals,
# escaped stack locals, and non-Cvalue domain injection after mutex unlock.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == self-replicated thread (176-eva-mthread-interferences-and-shared-vars-replicated.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == access footprint inclusion (176-eva-mthread-interferences-and-shared-vars-access.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == write-only shared var (176-eva-mthread-interferences-and-shared-vars-writeonly.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == escaped stack local (176-eva-mthread-interferences-and-shared-vars-local.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == unlock non-Cvalue domains (176-eva-mthread-interferences-and-shared-vars-unlock.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (repl_ok=0, acc_ok=0, wo_ok=0, loc_ok=0, unl_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=176-eva-mthread-interferences-and-shared-vars
tmp=$(mktemp -d)
frama-c -version

echo "== self-replicated thread ($n-replicated.c) =="
frama-c -no-unicode -eva -mthread "$n-replicated.c" -then -report >"$tmp/repl.log" 2>&1
rc1=$?
grep -E 'Shared memory:|Assertions |Assertion \(' "$tmp/repl.log" || true

echo "== access footprint inclusion ($n-access.c) =="
frama-c -no-unicode -eva -mthread "$n-access.c" -then -report >"$tmp/acc.log" 2>&1
rc2=$?
grep -E 'Shared memory:|Assertions |Assertion \(' "$tmp/acc.log" || true

echo "== write-only shared var ($n-writeonly.c) =="
frama-c -no-unicode -eva -mthread "$n-writeonly.c" -then -report >"$tmp/wo.log" 2>&1
rc3=$?
grep -E 'Shared memory:|Assertions |Assertion \(' "$tmp/wo.log" || true

echo "== escaped stack local ($n-local.c) =="
frama-c -no-unicode -eva -mthread "$n-local.c" -then -report >"$tmp/loc.log" 2>&1
rc4=$?
grep -E 'Shared memory:|Assertions |Assertion \(' "$tmp/loc.log" || true

echo "== unlock non-Cvalue domains ($n-unlock.c) =="
frama-c -no-unicode -eva -mthread -eva-domains symbolic-locations \
  "$n-unlock.c" -then -report >"$tmp/unl.log" 2>&1
rc5=$?
grep -E 'Shared memory:|Assertions |Assertion \(' "$tmp/unl.log" || true

ok_repl=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/repl.log" || true)
ok_acc=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/acc.log" || true)
ok_wo=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/wo.log" || true)
ok_loc=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/loc.log" || true)
ok_unl=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/unl.log" || true)
rm -rf "$tmp"

if [ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$rc3" = 0 ] && [ "$rc4" = 0 ] && [ "$rc5" = 0 ] \
   && [ "$ok_repl" = 1 ] && [ "$ok_acc" = 1 ] && [ "$ok_wo" = 1 ] \
   && [ "$ok_loc" = 1 ] && [ "$ok_unl" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (repl_ok=$ok_repl, acc_ok=$ok_acc, wo_ok=$ok_wo, loc_ok=$ok_loc, unl_ok=$ok_unl)"
  exit 1
fi
