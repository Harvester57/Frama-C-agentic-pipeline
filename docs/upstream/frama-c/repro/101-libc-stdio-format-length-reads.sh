#!/bin/sh
# Issue 101: [Libc] format_length{L}(char *format) in share/libc/stdio.h lacks
# a reads clause, so WP treats it as reads nothing and unsoundly proves
# format_length invariance and snprintf buffer-safety preconditions after
# mutating the format string in-place.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     101-libc-stdio-format-length-reads.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   mutate_format: FAIL (Qed proved format_length unchanged; reads-nothing warning present)
#   snprintf_after_mutate: FAIL (Qed proved overflowing snprintf precondition; reads-nothing warning present)
#   RESULT: bug present (2 of 2 checks fail)
#
# Output after (master 382121def1 with
# patches/101-libc-stdio-format-length-reads.patch installed), exit 0:
#   mutate_format: ok
#   snprintf_after_mutate: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro101.$$
mkdir -p "$tmp"
failed=0
n=0

# Check 1: mutating fmt[0] must NOT preserve format_length(fmt) by Qed, and
# WP must NOT warn that format_length is interpreted as reads nothing.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct mutate_format -wp-prop unchanged \
  101-libc-stdio-format-length-reads.c > "$tmp/c1.log" 2>&1
rc1=$?
if [ "$rc1" != 0 ] \
   || grep -q 'Prove: true\.' "$tmp/c1.log" \
   || grep -q "interpreted as reads nothing" "$tmp/c1.log"; then
  reasons=""
  grep -q 'Prove: true\.' "$tmp/c1.log" \
    && reasons="Qed proved format_length unchanged"
  if grep -q "interpreted as reads nothing" "$tmp/c1.log"; then
    reasons="${reasons:+$reasons; }reads-nothing warning present"
  fi
  printf '%s\n' "mutate_format: FAIL (${reasons:-exit $rc1})"
  failed=$((failed + 1))
else
  printf '%s\n' "mutate_format: ok"
fi

# Check 2: after overwriting fmt in-place to a longer string ("abcde"),
# the second snprintf(buf, 16, fmt) buffer-safety precondition must NOT be
# proved by Qed (it must remain Unknown).
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover qed \
  -wp-fct snprintf_after_mutate \
  101-libc-stdio-format-length-reads.c > "$tmp/c2.log" 2>&1
rc2=$?
if [ "$rc2" != 0 ] \
   || ! grep -q '\[Unknown\] typed_snprintf_after_mutate_call_snprintf_va_2_requires_2' "$tmp/c2.log" \
   || grep -q "interpreted as reads nothing" "$tmp/c2.log"; then
  reasons=""
  if ! grep -q '\[Unknown\] typed_snprintf_after_mutate_call_snprintf_va_2_requires_2' "$tmp/c2.log"; then
    reasons="Qed proved overflowing snprintf precondition"
  fi
  if grep -q "interpreted as reads nothing" "$tmp/c2.log"; then
    reasons="${reasons:+$reasons; }reads-nothing warning present"
  fi
  printf '%s\n' "snprintf_after_mutate: FAIL (${reasons:-exit $rc2})"
  failed=$((failed + 1))
else
  printf '%s\n' "snprintf_after_mutate: ok"
fi

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
