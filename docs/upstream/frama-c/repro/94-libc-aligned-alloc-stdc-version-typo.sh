#!/bin/sh
# Issue 94: [Libc] aligned_alloc contract in share/libc/stdlib.h misspells
# __STDC_VERSION__ as __STDC__VERSION / __STDC_VERSION, leaving C17 behaviors
# active under default C11 and making no_allocation_invalid_align contradictory.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     94-libc-aligned-alloc-stdc-version-typo.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   c11_printed_contract: FAIL (C17 behavior no_allocation_invalid_align active under C11)
#   c11_wp_smoke_tests: FAIL (Doomed behavior reported under C11)
#   c17_wp_smoke_tests: ok
#   c17_eva_invalid_align: ok
#   RESULT: bug present (2 of 4 checks fail)
#
# Output after (master 382121def1 with
# patches/94-libc-aligned-alloc-stdc-version-typo.patch installed), exit 0:
#   c11_printed_contract: ok
#   c11_wp_smoke_tests: ok
#   c17_wp_smoke_tests: ok
#   c17_eva_invalid_align: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro94.$$
mkdir -p "$tmp"
failed=0
n=0
src=94-libc-aligned-alloc-stdc-version-typo.c

# Check 1: Under default C11 (-std=c11), aligned_alloc must have C11
# preconditions (valid_alignment, alignment_modulo) and MUST NOT include
# the C17-only behavior no_allocation_invalid_align or redundant assumes
# valid_alignment.
n=$((n + 1))
frama-c -no-unicode -std=c11 -print -print-libc "$src" > "$tmp/c1.log" 2>&1
rc1=$?
if [ "$rc1" != 0 ] \
   || ! grep -q 'requires valid_alignment:' "$tmp/c1.log" \
   || ! grep -q 'requires alignment_modulo:' "$tmp/c1.log" \
   || grep -q 'behavior no_allocation_invalid_align:' "$tmp/c1.log" \
   || grep -q 'assumes valid_alignment:' "$tmp/c1.log"; then
  reasons=""
  grep -q 'behavior no_allocation_invalid_align:' "$tmp/c1.log" \
    && reasons="C17 behavior no_allocation_invalid_align active under C11"
  printf '%s\n' "c11_printed_contract: FAIL (${reasons:-unexpected C11 contract, exit $rc1})"
  failed=$((failed + 1))
else
  printf '%s\n' "c11_printed_contract: ok"
fi

# Check 2: Under default C11 (-std=c11), WP -wp-smoke-tests on aligned_alloc
# must not report a Doomed behavior.
n=$((n + 1))
frama-c -no-unicode -std=c11 -wp -wp-par 1 -wp-prover qed -wp-smoke-tests \
  -wp-fct aligned_alloc "$src" > "$tmp/c2.log" 2>&1
rc2=$?
if [ "$rc2" != 0 ] \
   || grep -q 'Doomed' "$tmp/c2.log" \
   || grep -q 'Failed smoke-test' "$tmp/c2.log"; then
  printf '%s\n' "c11_wp_smoke_tests: FAIL (Doomed behavior reported under C11)"
  failed=$((failed + 1))
else
  printf '%s\n' "c11_wp_smoke_tests: ok"
fi

# Check 3: Under C17 (-std=c17), aligned_alloc must omit C11 requires, include
# behavior no_allocation_invalid_align, and pass WP smoke tests with no Doomed
# behavior.
n=$((n + 1))
frama-c -no-unicode -std=c17 -print -print-libc "$src" > "$tmp/c3_print.log" 2>&1
rc3p=$?
frama-c -no-unicode -std=c17 -wp -wp-par 1 -wp-prover qed -wp-smoke-tests \
  -wp-fct aligned_alloc "$src" > "$tmp/c3_wp.log" 2>&1
rc3w=$?
if [ "$rc3p" != 0 ] || [ "$rc3w" != 0 ] \
   || grep -q 'requires valid_alignment:' "$tmp/c3_print.log" \
   || ! grep -q 'behavior no_allocation_invalid_align:' "$tmp/c3_print.log" \
   || grep -q 'Doomed' "$tmp/c3_wp.log"; then
  printf '%s\n' "c17_wp_smoke_tests: FAIL (unexpected C17 contract or smoke failure)"
  failed=$((failed + 1))
else
  printf '%s\n' "c17_wp_smoke_tests: ok"
fi

# Check 4: Under Eva with -std=c17, calling aligned_alloc(3, 16) via its spec
# must have 0 invalid preconditions and set errno to EINVAL (22).
n=$((n + 1))
frama-c -no-unicode -std=c17 -eva -eva-use-spec aligned_alloc \
  -main call_invalid_align "$src" > "$tmp/c4.log" 2>&1
rc4=$?
if [ "$rc4" != 0 ] \
   || grep -q 'got status invalid' "$tmp/c4.log" \
   || ! grep -q 'errno IN {22}' "$tmp/c4.log"; then
  printf '%s\n' "c17_eva_invalid_align: FAIL (C17 invalid alignment did not set errno=EINVAL)"
  failed=$((failed + 1))
else
  printf '%s\n' "c17_eva_invalid_align: ok"
fi

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
