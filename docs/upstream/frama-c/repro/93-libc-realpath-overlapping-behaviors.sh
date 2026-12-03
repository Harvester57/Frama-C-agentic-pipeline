#!/bin/sh
# Issue 93: [Libc] realpath behavior filesystem_error overlaps with
# resolved_name_buffer, not_enough_memory, and allocate_resolved_name,
# making WP prove \false and Eva mark callers non-terminating.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     93-libc-realpath-overlapping-behaviors.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   wp_buffer_false: FAIL (Qed proved \false)
#   wp_nomem_false: FAIL (Qed proved \false)
#   wp_null_always_null: FAIL (Qed proved r == \null)
#   wp_smoke_tests: FAIL (Doomed realpath call reported)
#   eva_buffer_spec: FAIL (ensures-false; non-terminating; missing-result)
#   RESULT: bug present (5 of 5 checks fail)
#
# Output after (master 382121def1 with
# patches/93-libc-realpath-overlapping-behaviors.patch installed), exit 0:
#   wp_buffer_false: ok
#   wp_nomem_false: ok
#   wp_null_always_null: ok
#   wp_smoke_tests: ok
#   eva_buffer_spec: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro93.$$
mkdir -p "$tmp"
failed=0
n=0

src=93-libc-realpath-overlapping-behaviors.c

# Check 1: realpath(path, buf) must NOT let Qed prove \false.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct with_buffer -wp-prop unreachable_buf \
  "$src" > "$tmp/c1.log" 2>&1
rc1=$?
if [ "$rc1" != 0 ] || grep -q 'Prove: true\.' "$tmp/c1.log"; then
  printf '%s\n' "wp_buffer_false: FAIL (Qed proved \\false)"
  failed=$((failed + 1))
else
  printf '%s\n' "wp_buffer_false: ok"
fi

# Check 2: realpath(path, NULL) under !is_allocable(PATH_MAX) must NOT let Qed prove \false.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct with_null_nomem -wp-prop unreachable_nomem \
  "$src" > "$tmp/c2.log" 2>&1
rc2=$?
if [ "$rc2" != 0 ] || grep -q 'Prove: true\.' "$tmp/c2.log"; then
  printf '%s\n' "wp_nomem_false: FAIL (Qed proved \\false)"
  failed=$((failed + 1))
else
  printf '%s\n' "wp_nomem_false: ok"
fi

# Check 3: realpath(path, NULL) must NOT unconditionally prove r == \null.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover none -wp-print \
  -wp-fct with_null_any -wp-prop always_null \
  "$src" > "$tmp/c3.log" 2>&1
rc3=$?
if [ "$rc3" != 0 ] || grep -q 'Prove: true\.' "$tmp/c3.log"; then
  printf '%s\n' "wp_null_always_null: FAIL (Qed proved r == \\null)"
  failed=$((failed + 1))
else
  printf '%s\n' "wp_null_always_null: ok"
fi

# Check 4: -wp-smoke-tests (Qed only) must not report Doomed realpath calls.
n=$((n + 1))
frama-c -no-unicode -wp -wp-par 1 -wp-prover qed -wp-smoke-tests \
  -wp-fct with_buffer,with_null_nomem \
  "$src" > "$tmp/c4.log" 2>&1
rc4=$?
if [ "$rc4" != 0 ] || grep -q 'Doomed' "$tmp/c4.log"; then
  printf '%s\n' "wp_smoke_tests: FAIL (Doomed realpath call reported)"
  failed=$((failed + 1))
else
  printf '%s\n' "wp_smoke_tests: ok"
fi

# Check 5: Eva using stdlib.h spec must not hit ensures-false / NON TERMINATING / missing-result.
n=$((n + 1))
frama-c -no-unicode -eva -main main "$src" > "$tmp/c5.log" 2>&1
rc5=$?
if [ "$rc5" != 0 ] \
   || grep -q 'eva:ensures-false' "$tmp/c5.log" \
   || grep -q 'NON TERMINATING FUNCTION' "$tmp/c5.log" \
   || grep -q 'eva:assigns:missing-result' "$tmp/c5.log" \
   || ! grep -q "check 'unreachable_main' got status invalid" "$tmp/c5.log"; then
  reasons=""
  grep -q 'eva:ensures-false' "$tmp/c5.log" && reasons="ensures-false"
  grep -q 'NON TERMINATING FUNCTION' "$tmp/c5.log" && reasons="${reasons:+$reasons; }non-terminating"
  grep -q 'eva:assigns:missing-result' "$tmp/c5.log" && reasons="${reasons:+$reasons; }missing-result"
  printf '%s\n' "eva_buffer_spec: FAIL (${reasons:-exit $rc5})"
  failed=$((failed + 1))
else
  printf '%s\n' "eva_buffer_spec: ok"
fi

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
