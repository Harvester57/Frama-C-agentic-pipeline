#!/bin/sh
# Issue 102: [Libc] wformat_length in wchar.h has no reads clause, causing WP
# to treat it as invariant across writes to the format buffer and unsoundly
# prove swprintf buffer-safety preconditions.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     102-libc-wchar-wformat-length-reads.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   fmt_unchanged: FAIL (Qed proved invariance; reads-nothing warning present)
#   swprintf_precond: FAIL (Qed proved overflowing swprintf precond; reads-nothing warning present)
#   RESULT: bug present (2 of 2 checks fail)
#
# Output after (master 382121def1 with
# patches/102-libc-wchar-wformat-length-reads.patch installed), exit 0:
#   fmt_unchanged: ok
#   swprintf_precond: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro102.$$
mkdir -p "$tmp"
failed=0
n=0

# Check 1: wformat_length(fmt) == \at(wformat_length(fmt), Pre) must NOT be
# proved after overwriting fmt in-place, and WP must not warn reads nothing.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct f -wp-prop fmt_unchanged \
  102-libc-wchar-wformat-length-reads.c > "$tmp/c1.log" 2>&1
rc1=$?
if [ "$rc1" != 0 ] \
   || grep -q 'Prove: true\.' "$tmp/c1.log" \
   || grep -q "interpreted as reads nothing" "$tmp/c1.log"; then
  reasons=""
  grep -q 'Prove: true\.' "$tmp/c1.log" && reasons="Qed proved invariance"
  if grep -q "interpreted as reads nothing" "$tmp/c1.log"; then
    reasons="${reasons:+$reasons; }reads-nothing warning present"
  fi
  printf '%s\n' "fmt_unchanged: FAIL (${reasons:-exit $rc1})"
  failed=$((failed + 1))
else
  printf '%s\n' "fmt_unchanged: ok"
fi

# Check 2: swprintf buffer-safety precondition must NOT be proved by Qed when
# buf has 4 wchar_t, n is 8, and fmt was overwritten with 8 wchar_t.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct f -wp-prop @requires \
  102-libc-wchar-wformat-length-reads.c > "$tmp/c2.log" 2>&1
rc2=$?
if [ "$rc2" != 0 ] \
   || grep -q 'Prove: true\.' "$tmp/c2.log" \
   || grep -q "interpreted as reads nothing" "$tmp/c2.log"; then
  reasons=""
  grep -q 'Prove: true\.' "$tmp/c2.log" && reasons="Qed proved overflowing swprintf precond"
  if grep -q "interpreted as reads nothing" "$tmp/c2.log"; then
    reasons="${reasons:+$reasons; }reads-nothing warning present"
  fi
  printf '%s\n' "swprintf_precond: FAIL (${reasons:-exit $rc2})"
  failed=$((failed + 1))
else
  printf '%s\n' "swprintf_precond: ok"
fi

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
