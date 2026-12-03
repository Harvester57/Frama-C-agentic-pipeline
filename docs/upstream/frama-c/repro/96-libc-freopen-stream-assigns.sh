#!/bin/sh
# Issue 96: [Libc] freopen and fdopen assign FILE structs from &__fc_fopen
# (garbled mix) and freopen's return contract contradicts ISO C / POSIX.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:34.0-beta-stock / framac-analysis:latest (34.0~beta);
#         same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     96-libc-freopen-stream-assigns.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   test_freopen_fopen: FAIL (garbled-mix:assigns; garbled mix of &{__fc_fopen})
#   test_freopen_stdin: FAIL (check invalid; branch_reached unreachable)
#   test_fdopen: FAIL (garbled-mix:assigns; garbled mix of &{__fc_fopen})
#   RESULT: bug present (3 of 3 checks fail)
#
# Output after (master 382121def1 with
# patches/96-libc-freopen-stream-assigns.patch installed), exit 0:
#   test_freopen_fopen: ok
#   test_freopen_stdin: ok
#   test_fdopen: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro96.$$
mkdir -p "$tmp"
failed=0
n=0

check_garbled() {
  fn=$1
  n=$((n + 1))
  frama-c -no-unicode -eva -main "$fn" \
    96-libc-freopen-stream-assigns.c > "$tmp/$fn.log" 2>&1
  rc=$?
  if [ "$rc" != 0 ] \
     || grep -q 'eva:garbled-mix:assigns' "$tmp/$fn.log" \
     || grep -q 'garbled mix of &{__fc_fopen}' "$tmp/$fn.log"; then
    reasons=""
    grep -q 'eva:garbled-mix:assigns' "$tmp/$fn.log" && reasons="garbled-mix:assigns"
    if grep -q 'garbled mix of &{__fc_fopen}' "$tmp/$fn.log"; then
      reasons="${reasons:+$reasons; }garbled mix of &{__fc_fopen}"
    fi
    echo "$fn: FAIL (${reasons:-exit $rc})"
    failed=$((failed + 1))
  else
    echo "$fn: ok"
  fi
}

check_stdin() {
  fn=test_freopen_stdin
  n=$((n + 1))
  share=$(frama-c -print-share-path)
  frama-c -no-unicode -eva -main "$fn" \
    96-libc-freopen-stream-assigns.c "$share/libc/stdio.c" \
    > "$tmp/$fn.log" 2>&1
  rc=$?
  if [ "$rc" != 0 ] \
     || grep -q 'got status invalid' "$tmp/$fn.log" \
     || ! grep -q 'Assertions[[:space:]]*2 valid[[:space:]]*0 unknown[[:space:]]*0 invalid[[:space:]]*2 total' "$tmp/$fn.log"; then
    reasons=""
    grep -q 'got status invalid' "$tmp/$fn.log" && reasons="check invalid"
    if ! grep -q 'Assertions[[:space:]]*2 valid[[:space:]]*0 unknown[[:space:]]*0 invalid[[:space:]]*2 total' "$tmp/$fn.log"; then
      reasons="${reasons:+$reasons; }branch_reached unreachable"
    fi
    echo "$fn: FAIL (${reasons:-exit $rc})"
    failed=$((failed + 1))
  else
    echo "$fn: ok"
  fi
}

check_garbled test_freopen_fopen
check_stdin
check_garbled test_fdopen

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
