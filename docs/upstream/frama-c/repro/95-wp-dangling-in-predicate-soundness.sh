#!/bin/sh
# Issue 95: [WP] Unsound compilation of predicates and inductive definitions
# containing unsupported constructs (\dangling on non-pointer, \allocable,
# \freeable, \fresh, \aligned, \valid_function, etc.): LogicCompiler.compile_lbpred
# and compile_lbinduction compile bodies with `Positive polarity, so
# pred_protected replaces unsupported sub-predicates with p_false or p_true and
# emits the corrupted formula as an equivalence or inductive rule.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:34.0-beta-stock / framac-analysis:latest (34.0~beta),
#         and master with ../patches/95-wp-dangling-in-predicate-soundness.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     95-wp-dangling-in-predicate-soundness.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   [wp] Proved goals:   16 / 16
#   RESULT: bug present (4 of 4 unsound postconditions proved)
#
# Output after (patched master, exit 0):
#   35.0~~dev (Bromine)
#   [wp] Proved goals:   12 / 16
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=95-wp-dangling-in-predicate-soundness
tmp=$(mktemp -d)
frama-c -version
frama-c -wp -wp-cache none "$n.c" > "$tmp/wp.log" 2>&1
rc=$?
if [ "$rc" != 0 ]; then
  echo "frama-c exited with $rc"
  cat "$tmp/wp.log"
  rm -rf "$tmp"
  exit 1
fi
summary=$(grep -E 'Proved goals:[ ]+[0-9]+ / [0-9]+' "$tmp/wp.log" | head -n 1)
echo "${summary:-no summary}"
unproved=$(grep -cE '\[(Unknown|Timeout)\][ ]+typed_f_(dangling_req|alloc_req|not_alloc_ens|ind_ens)_ensures' "$tmp/wp.log")
if grep -qE 'Proved goals:[ ]+12 / 16' "$tmp/wp.log" && [ "$unproved" -eq 4 ]; then
  rm -rf "$tmp"
  echo "RESULT: fixed"
  exit 0
else
  proved=$(echo "$summary" | sed -n 's/.*Proved goals:[ ]*\([0-9][0-9]*\) \/ 16.*/\1/p')
  if [ -n "$proved" ] && [ "$proved" -ge 12 ]; then
    unsound=$((proved - 12))
  else
    unsound="?"
  fi
  rm -rf "$tmp"
  echo "RESULT: bug present (${unsound} of 4 unsound postconditions proved)"
  exit 1
fi
