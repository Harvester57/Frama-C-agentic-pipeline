#!/bin/sh
# Issue 133: [Eva] Multidim Bound.linearity accepts AddrOf/StartOf expressions
# as linearity 0 without inspecting their offsets, causing two defects:
#   1. Soundness (133-eva-multidim-addrof-bounds-soundness.c): &b[j] - &b[0]
#      is kept as a symbolic bound with linearity 0 in j, so assigning j leaves
#      the bound stale and a subsequent read evaluates to bottom without alarms
#      (marking reachable code NON TERMINATING FUNCTION).
#   2. Crash (133-eva-multidim-addrof-bounds-crash.c): i + (p - b) (where b
#      decays to StartOf) is accepted as a symbolic bound and later causes
#      Cell_oracle.default_oracle to abort with a fatal internal error (exit 4).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/133-eva-multidim-addrof-bounds.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     133-eva-multidim-addrof-bounds.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   === soundness ===
#     NON TERMINATING FUNCTION
#     No logical properties have been reached by the analysis.
#   === crash ===
#   [eva] Failure: This type of array index expression is not supported: b
#   [kernel] Plug-in eva aborted: internal error (This type of array index expression is not supported: b).
#   crash_exit=4
#   RESULT: bug present (soundness_ok=0, crash_ok=0)
#
# Output after (master 438c6df4 + patches/133-eva-multidim-addrof-bounds.patch):
#   35.0~~dev (Bromine)
#   === soundness ===
#     x ∈ {0}
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   === crash ===
#      [5] ∈ {7}
#   crash_exit=0
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=133-eva-multidim-addrof-bounds
tmp=$(mktemp -d)
frama-c -version

echo "=== soundness ==="
frama-c -eva -eva-domains multidim "$n-soundness.c" >"$tmp/sound.log" 2>&1
rc_s=$?
grep -E 'NON TERMINATING FUNCTION|x ∈|Assertions |No logical properties' "$tmp/sound.log" || true
ok_s=0
if [ "$rc_s" = 0 ] \
   && grep -qE 'Assertions[[:space:]]+1 valid[[:space:]]+0 unknown[[:space:]]+0 invalid' "$tmp/sound.log" \
   && ! grep -q 'NON TERMINATING FUNCTION' "$tmp/sound.log"; then
  ok_s=1
fi

echo "=== crash ==="
frama-c -eva -eva-domains multidim "$n-crash.c" >"$tmp/crash.log" 2>&1
rc_c=$?
grep -E 'Failure:|aborted: internal error|\[5\] ∈' "$tmp/crash.log" || true
echo "crash_exit=$rc_c"
ok_c=0
if [ "$rc_c" = 0 ] \
   && grep -qE '\[5\] .*\{7\}' "$tmp/crash.log" \
   && ! grep -q 'aborted: internal error' "$tmp/crash.log"; then
  ok_c=1
fi

rm -rf "$tmp"
if [ "$ok_s" = 1 ] && [ "$ok_c" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (soundness_ok=$ok_s, crash_ok=$ok_c)"
  exit 1
fi
