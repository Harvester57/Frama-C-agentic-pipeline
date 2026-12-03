#!/bin/sh
# Issue 98: [Kernel] Int_interval.c_rem returns Bottom whenever the divisor
# interval has max = 0 (e.g. [-1000000..0]), discarding all negative divisors.
# In E-ACSL, a division-by-zero-free quantifier -1000000 <= y < 0 has extended
# loop bound [-1000000..0]; Ival.c_rem returns Bottom, which maps to 32-bit
# int and causes wrapping arithmetic that silently passes a false assertion.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/98-kernel-ival-c-rem-max-zero.patch built and
#         installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     98-kernel-ival-c-rem-max-zero.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   default: built, run exit 0 (passed)
#   gmp-only: built, run exit 134 (Assertion failed)
#   RESULT: bug present (default silently passed false assertion, exit 0)
#
# Output after (patched master, exit 0):
#   35.0~~dev (Bromine)
#   default: built, run exit 134 (Assertion failed)
#   gmp-only: built, run exit 134 (Assertion failed)
#   RESULT: fixed
set -u
ulimit -c 0 2>/dev/null || true
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
EG=$(command -v e-acsl-gcc || command -v e-acsl-gcc.sh) || { echo "e-acsl-gcc is not in PATH" >&2; exit 2; }
n=98-kernel-ival-c-rem-max-zero
tmp=$(mktemp -d)
frama-c -version
if "$EG" -q -c -o "$tmp/def.c" -O "$tmp/def" "$n.c" > "$tmp/def_build.log" 2>&1; then
  "$tmp/def.e-acsl" > "$tmp/def_run.log" 2>&1
  def_rc=$?
  if grep -q 'Assertion failed' "$tmp/def_run.log"; then
    def_msg="Assertion failed"
  else
    def_msg="passed"
  fi
  echo "default: built, run exit $def_rc ($def_msg)"
else
  def_rc=$?
  def_msg="build failed"
  echo "default: build failed (exit $def_rc)"
  cat "$tmp/def_build.log"
fi
if "$EG" -q -c -F -e-acsl-gmp-only -o "$tmp/gmp.c" -O "$tmp/gmp" "$n.c" > "$tmp/gmp_build.log" 2>&1; then
  "$tmp/gmp.e-acsl" > "$tmp/gmp_run.log" 2>&1
  gmp_rc=$?
  if grep -q 'Assertion failed' "$tmp/gmp_run.log"; then
    gmp_msg="Assertion failed"
  else
    gmp_msg="passed"
  fi
  echo "gmp-only: built, run exit $gmp_rc ($gmp_msg)"
else
  gmp_rc=$?
  gmp_msg="build failed"
  echo "gmp-only: build failed (exit $gmp_rc)"
  cat "$tmp/gmp_build.log"
fi
rm -rf "$tmp"
if [ "$def_rc" = 134 ] && [ "$def_msg" = "Assertion failed" ] \
   && [ "$gmp_rc" = 134 ] && [ "$gmp_msg" = "Assertion failed" ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (default silently passed false assertion, exit $def_rc)"
  exit 1
fi
