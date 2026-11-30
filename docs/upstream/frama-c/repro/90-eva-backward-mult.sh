#!/bin/sh
# Issue 90: [Eva] Cvalue_backward.backward_binop has Mult commented out,
# preventing backward reduction across integer multiplication (for example,
# `count * 4 <= 100` leaves `count` in `[0..1000]` instead of `[0..25]`,
# `a * b == 12` with `b` straddling zero leaves `a` in `[-100..100]`,
# post-overflow `p * q <= INT_MAX` leaves `p` unreduced, and bounded
# non-overflowing `unsigned int` `u * 4u <= 100u` leaves `u` in `[0..1000]`).
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/89-kernel-ival-backward-mult-neg-bound.patch and
#         ../patches/90-eva-backward-mult.patch built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     90-eva-backward-mult.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   Assertions        0 valid     4 unknown     0 invalid      4 total
#   RESULT: bug present (4 of 4 checks unknown)
#
# Output after (patched master 89+90, exit 0):
#   35.0~~dev (Bromine)
#   Assertions        4 valid     0 unknown     0 invalid      4 total
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=90-eva-backward-mult
tmp=$(mktemp -d)
frama-c -version
frama-c -eva "$n.c" > "$tmp/eva.log" 2>&1
rc=$?
if [ "$rc" != 0 ]; then
  echo "frama-c exited with $rc"
  cat "$tmp/eva.log"
  rm -rf "$tmp"
  exit 1
fi
summary=$(grep -E 'Assertions[ ]+[0-9]+ valid' "$tmp/eva.log" | head -n 1 | sed 's/^[ ]*//')
echo "${summary:-no summary}"
if grep -qE 'Assertions[ ]+4 valid[ ]+0 unknown[ ]+0 invalid[ ]+4 total' "$tmp/eva.log"; then
  rm -rf "$tmp"
  echo "RESULT: fixed"
  exit 0
else
  unk=$(echo "$summary" | sed -n 's/.*valid[ ]*\([0-9][0-9]*\) unknown.*/\1/p')
  rm -rf "$tmp"
  echo "RESULT: bug present (${unk:-?} of 4 checks unknown)"
  exit 1
fi
