#!/bin/sh
# Issue 115: [Kernel] A status emitted before a tuning parameter is set back to
# an earlier value is never replaced nor cleared: after
#   -eva -main m1 -then -eva-slevel 40 -then -eva-slevel 0 -then -main m2
# the assertion of f, dead from m1 but reachable and false from m2, keeps the
# status "valid, but unreachable" of the first analysis.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/115-kernel-stale-status-tuning-revert.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     115-kernel-stale-status-tuning-revert.sh
#
# Output before (master 438c6df4; 34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   concrete: assertion i != 3 fails in f for x = 3
#     assertion got status unknown.
#       Assertions        1 valid     0 unknown     0 invalid      1 total
#   [  Dead   ] Assertion ("115-kernel-stale-status-tuning-revert.c", line 14)
#               Locally valid, but unreachable.
#               By Eva (v3) because:
#   [Unreachable] Unreachable program point ("115-kernel-stale-status-tuning-revert.c", line 14)
#        1 Dead property
#        1 Unreachable
#   control (no -eva-slevel round trip):      1 To be validated
#   RESULT: bug present (dead=1 to_be_validated=0)
#
# Output after (master 438c6df4 + patches/115-kernel-stale-status-tuning-revert.patch):
#   35.0~~dev (Bromine)
#   concrete: assertion i != 3 fails in f for x = 3
#     assertion got status unknown.
#       Assertions        0 valid     1 unknown     0 invalid      1 total
#   [    -    ] Assertion ("115-kernel-stale-status-tuning-revert.c", line 14)
#               tried with Eva (v3).
#        1 To be validated
#   control (no -eva-slevel round trip):      1 To be validated
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=115-kernel-stale-status-tuning-revert
tmp=$(mktemp -d)
frama-c -version

# The assertion fails in a concrete run of m2 (skipped when no C compiler).
if command -v gcc >/dev/null 2>&1; then
  gcc -DREPRO_CONCRETE "$n.c" -o "$tmp/concrete" && "$tmp/concrete"
fi

frama-c -no-unicode -eva -main m1 "$n.c" \
  -then -eva-slevel 40 -then -eva-slevel 0 -then -main m2 -then -report \
  >"$tmp/out.log" 2>&1
rc=$?
grep -E 'assertion got status|Assertions |Assertion \(|Locally valid|By Eva|tried with|Unreachable program point|Dead property|[0-9] Unreachable|To be validated' \
  "$tmp/out.log" | grep -v '^ *- ' || true

frama-c -no-unicode -eva -main m1 "$n.c" -then -main m2 -then -report \
  >"$tmp/control.log" 2>&1
echo "control (no -eva-slevel round trip): $(grep -E 'To be validated|Dead property' "$tmp/control.log")"

dead=$(grep -c 'Dead property' "$tmp/out.log" || true)
tbv=$(grep -c '1 To be validated' "$tmp/out.log" || true)
unk=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown' "$tmp/out.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$dead" = 0 ] && [ "$tbv" = 1 ] && [ "$unk" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (dead=$dead to_be_validated=$tbv)"
  exit 1
fi
