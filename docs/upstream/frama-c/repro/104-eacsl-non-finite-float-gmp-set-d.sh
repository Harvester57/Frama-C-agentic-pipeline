#!/bin/sh
# Issue 104: [E-ACSL] Runtime non-finite float/double values passed to
# __gmpq_set_d raise raw SIGFPE (exit 136) instead of aborting cleanly with
# an E-ACSL diagnostic.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/104-eacsl-non-finite-float-gmp-set-d.patch built
#         and installed (after).
# Command, from this directory:
#   docker run --rm --network=none -v "$PWD:/w" -w /w --entrypoint sh \
#     <image> 104-eacsl-non-finite-float-gmp-set-d.sh
#
# Output before (master 382121def1 and 34.0~beta, exit 1):
#   35.0~~dev (Bromine)  [or: 34.0~beta (Selenium)]
#   d_pinf: run exit 136 (SIGFPE)
#   d_ninf: run exit 136 (SIGFPE)
#   d_nan: run exit 136 (SIGFPE)
#   f_pinf: run exit 136 (SIGFPE)
#   f_ninf: run exit 136 (SIGFPE)
#   f_nan: run exit 136 (SIGFPE)
#   short_circuit: run exit 0
#   finite: run exit 0
#   RESULT: bug present (6 of 8 cases fail)
#
# Output after (patched master, exit 0):
#   35.0~~dev (Bromine)
#   d_pinf: run exit 134 (Non-finite floating-point value (+inf) cannot be converted to rational)
#   d_ninf: run exit 134 (Non-finite floating-point value (-inf) cannot be converted to rational)
#   d_nan: run exit 134 (Non-finite floating-point value (NaN) cannot be converted to rational)
#   f_pinf: run exit 134 (Non-finite floating-point value (+inf) cannot be converted to rational)
#   f_ninf: run exit 134 (Non-finite floating-point value (-inf) cannot be converted to rational)
#   f_nan: run exit 134 (Non-finite floating-point value (NaN) cannot be converted to rational)
#   short_circuit: run exit 0
#   finite: run exit 0
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
EG=$(command -v e-acsl-gcc || command -v e-acsl-gcc.sh) || { echo "e-acsl-gcc is not in PATH" >&2; exit 2; }
n=104-eacsl-non-finite-float-gmp-set-d
tmp=$(mktemp -d)
fail=0
total=0
frama-c -version
run() { # $1: case, $2: expected line once fixed
  total=$((total + 1))
  c=$1
  expect=$2
  if "$EG" -q -c -E "-DCASE_$c" -e "-DCASE_$c" -o "$tmp/$c.c" -O "$tmp/$c" "$n.c" > "$tmp/build.log" 2>&1; then
    prlimit --core=1:1 "$tmp/$c.e-acsl" > "$tmp/run.log" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
      got="run exit 0"
    elif [ "$rc" -eq 136 ]; then
      got="run exit 136 (SIGFPE)"
    elif [ "$rc" -eq 134 ]; then
      msg=$(grep -m 1 "Non-finite floating-point value" "$tmp/run.log" || true)
      if [ -n "$msg" ]; then
        got="run exit 134 ($msg)"
      else
        got="run exit 134"
      fi
    else
      got="run exit $rc"
    fi
  else
    got="build failed"
  fi
  echo "$c: $got"
  [ "$got" = "$expect" ] || fail=$((fail + 1))
}
run d_pinf 'run exit 134 (Non-finite floating-point value (+inf) cannot be converted to rational)'
run d_ninf 'run exit 134 (Non-finite floating-point value (-inf) cannot be converted to rational)'
run d_nan 'run exit 134 (Non-finite floating-point value (NaN) cannot be converted to rational)'
run f_pinf 'run exit 134 (Non-finite floating-point value (+inf) cannot be converted to rational)'
run f_ninf 'run exit 134 (Non-finite floating-point value (-inf) cannot be converted to rational)'
run f_nan 'run exit 134 (Non-finite floating-point value (NaN) cannot be converted to rational)'
run short_circuit 'run exit 0'
run finite 'run exit 0'
rm -rf "$tmp"
if [ "$fail" = 0 ]; then echo "RESULT: fixed"; exit 0
else echo "RESULT: bug present ($fail of $total cases fail)"; exit 1
fi
