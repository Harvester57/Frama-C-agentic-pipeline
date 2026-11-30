#!/bin/sh
# Issue 88: [Eva] Cvalue_backward.backward_binop returns None for Shiftlt,
# preventing backward reduction of both the shifted operand and the shift count
# (for example, `1 << n <= INT_MAX` leaves `n` in `[0..31]` instead of `[0..30]`,
# `(x << 2) == 12` leaves `x` in `[1..99]` instead of `{3}`, and unsigned
# wrapping/non-wrapping left shifts are not narrowed).
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/88-eva-backward-shiftlt.patch built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     88-eva-backward-shiftlt.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   Assertions        0 valid     5 unknown     0 invalid      5 total
#   RESULT: bug present (5 of 5 checks unknown)
#
# Output after (patched master, exit 0):
#   35.0~~dev (Bromine)
#   Assertions        5 valid     0 unknown     0 invalid      5 total
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=88-eva-backward-shiftlt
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
if grep -qE 'Assertions[ ]+5 valid[ ]+0 unknown[ ]+0 invalid[ ]+5 total' "$tmp/eva.log"; then
  rm -rf "$tmp"
  echo "RESULT: fixed"
  exit 0
else
  unk=$(echo "$summary" | sed -n 's/.*valid[ ]*\([0-9][0-9]*\) unknown.*/\1/p')
  rm -rf "$tmp"
  echo "RESULT: bug present (${unk:-?} of 5 checks unknown)"
  exit 1
fi
