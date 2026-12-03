#!/bin/sh
# Issue 97: [Libc] share/libc/iconv.h has bare `assigns errno;` without \from
# (aborting Eva with [eva:assigns:missing] User Error), omits `assigns \result`
# on iconv and iconv_close, mis-parenthesizes *outbuf[0 .. *outbytesleft-1] /
# *inbuf[0 .. *inbytesleft-1], and fails to assign *inbuf, *inbytesleft,
# *outbuf, and *outbytesleft.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     97-libc-iconv-errno-missing-from.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   eva_exit_and_from: FAIL (exit 1; assigns:missing; assigns:missing-result)
#   iconv_output_buffer: FAIL (dst[1..7] left UNINITIALIZED)
#   iconv_inout_state: FAIL (written stuck at {0}, __retres stuck at {1})
#   RESULT: bug present (3 of 3 checks fail)
#
# Output after (master 382121def1 with
# patches/97-libc-iconv-errno-missing-from.patch installed), exit 0:
#   eva_exit_and_from: ok
#   iconv_output_buffer: ok
#   iconv_inout_state: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro97.$$
mkdir -p "$tmp"
failed=0
n=0

frama-c -no-unicode -eva 97-libc-iconv-errno-missing-from.c > "$tmp/eva.log" 2>&1
rc=$?

# Check 1: Eva exits 0 with no assigns:missing error or assigns:missing-result warning.
n=$((n + 1))
if [ "$rc" != 0 ] \
   || grep -q 'assigns:missing' "$tmp/eva.log"; then
  reasons="exit $rc"
  if grep -q '\[eva:assigns:missing\]' "$tmp/eva.log"; then
    reasons="${reasons}; assigns:missing"
  fi
  if grep -q '\[eva:assigns:missing-result\]' "$tmp/eva.log"; then
    reasons="${reasons}; assigns:missing-result"
  fi
  printf '%s\n' "eva_exit_and_from: FAIL ($reasons)"
  failed=$((failed + 1))
else
  printf '%s\n' "eva_exit_and_from: ok"
fi

# Check 2: iconv assigns (*outbuf)[0 .. *outbytesleft-1], not only dst[0].
n=$((n + 1))
if grep -q 'dst\[0\.\.7\] IN \[--\.\.--\]' "$tmp/eva.log" \
   && ! grep -q '\[1\.\.7\] IN UNINITIALIZED' "$tmp/eva.log"; then
  printf '%s\n' "iconv_output_buffer: ok"
else
  printf '%s\n' "iconv_output_buffer: FAIL (dst[1..7] left UNINITIALIZED)"
  failed=$((failed + 1))
fi

# Check 3: iconv updates *inbuf/*outbuf/*inbytesleft/*outbytesleft so written > 0 is reachable.
n=$((n + 1))
if grep -q 'written IN \[0\.\.8\]' "$tmp/eva.log" \
   && grep -q '__retres IN {0; 1}' "$tmp/eva.log"; then
  printf '%s\n' "iconv_inout_state: ok"
else
  printf '%s\n' "iconv_inout_state: FAIL (written stuck at {0}, __retres stuck at {1})"
  failed=$((failed + 1))
fi

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
