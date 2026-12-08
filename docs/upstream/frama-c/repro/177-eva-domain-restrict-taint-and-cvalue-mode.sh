#!/bin/sh
# Issue 177: [Eva] Domain_builder.Restrict drops taint on no-write functions
# (Taint_domain.logic_assign None) and accepts cvalue in -eva-domains-function.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == taint copy- ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Valid  ] Check 'not_tainted' ("177-eva-domain-restrict-taint-and-cvalue-mode-taint.c", line 13)
#   == taint main+,copy+r ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Valid  ] Check 'not_tainted' ("177-eva-domain-restrict-taint-and-cvalue-mode-taint.c", line 13)
#   == cvalue f+r ==
#   [eva] 177-eva-domain-restrict-taint-and-cvalue-mode-cvalue.c:4: assertion 'Eva,initialization' got final status invalid.
#     NON TERMINATING FUNCTION
#   == cvalue f+w ==
#   [kernel] Plug-in eva aborted: internal error (writing at a completely unknown address because of unknown origin.
#   rc_w=4
#   RESULT: bug present (taint_minus_ok=0, taint_r_ok=0, cvalue_r_ok=0, cvalue_w_ok=0)
#
# Expected after fix:
#   - taint:copy- and taint:main+,taint:copy+r report not_tainted as unknown
#   - cvalue:f+r and cvalue:f+w are rejected cleanly (user error, exit 1) or
#     preserve soundness without false invalid alarms or internal errors.
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=177-eva-domain-restrict-taint-and-cvalue-mode
tmp=$(mktemp -d)
frama-c -version

echo "== taint copy- =="
frama-c -no-unicode -eva -eva-domains taint \
  -eva-domains-function=taint:copy- "$n-taint.c" -then -report >"$tmp/t1.log" 2>&1
rc1=$?
grep -E 'Assertions |Check .not_tainted.|check .not_tainted.' "$tmp/t1.log" || true

echo "== taint main+,copy+r =="
frama-c -no-unicode -eva \
  -eva-domains-function=taint:main+,taint:copy+r "$n-taint.c" -then -report >"$tmp/t2.log" 2>&1
rc2=$?
grep -E 'Assertions |Check .not_tainted.|check .not_tainted.' "$tmp/t2.log" || true

echo "== cvalue f+r =="
frama-c -no-unicode -eva -eva-domains-function=cvalue:f+r \
  "$n-cvalue.c" >"$tmp/c1.log" 2>&1
rc3=$?
grep -E 'got final status invalid|NON TERMINATING|User Error|Assertions ' "$tmp/c1.log" || true

echo "== cvalue f+w =="
frama-c -no-unicode -eva -eva-domains-function=cvalue:f+w \
  "$n-cvalue.c" >"$tmp/c2.log" 2>&1
rc4=$?
grep -E 'aborted: internal error|User Error|Assertions ' "$tmp/c2.log" || true
echo "rc_w=$rc4"

ok_t1=0
if [ "$rc1" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/t1.log"; then
  ok_t1=1
fi
ok_t2=0
if [ "$rc2" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/t2.log"; then
  ok_t2=1
fi
ok_c1=0
if [ "$rc3" = 1 ] && grep -qi 'user error' "$tmp/c1.log"; then
  ok_c1=1
elif [ "$rc3" = 0 ] && grep -qE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/c1.log"; then
  ok_c1=1
fi
ok_c2=0
if [ "$rc4" = 1 ] && grep -qi 'user error' "$tmp/c2.log"; then
  ok_c2=1
elif [ "$rc4" = 0 ] && grep -qE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/c2.log"; then
  ok_c2=1
fi

rm -rf "$tmp"
if [ "$ok_t1" = 1 ] && [ "$ok_t2" = 1 ] && [ "$ok_c1" = 1 ] && [ "$ok_c2" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (taint_minus_ok=$ok_t1, taint_r_ok=$ok_t2, cvalue_r_ok=$ok_c1, cvalue_w_ok=$ok_c2)"
  exit 1
fi
