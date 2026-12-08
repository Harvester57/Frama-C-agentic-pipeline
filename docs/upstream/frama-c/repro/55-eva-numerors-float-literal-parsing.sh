#!/bin/sh
# Issue 55: [Eva] numerors domain uses a decimal-only parser (Rational.of_string)
# and fails to guard non-finite CReal constants (IEEE754.Make.constant): loses a
# sure out-of-bounds alarm on DBL_MAX, silently parses hexadecimal float literals
# (0x1.8p1, 0x1.ep0, FLT_MAX, DBL_MAX) and non-finite constants (INFINITY under
# -warn-special-float none) as 0 on master 28dbd8c23b (after 9c34e464), and
# crashes on 0x1.ep0, FLT_MAX, 1.5d, and INFINITY on 34.0~beta.
#
# Images: framac-master-audit:28dbd8c (master 28dbd8c23b, before),
#         framac-analysis:34.0-beta-stock (34.0~beta, before), and master
#         28dbd8c23b with ../patches/55-eva-numerors-float-literal-parsing.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     55-eva-numerors-float-literal-parsing.sh
#
# Output before on master 28dbd8c23b (exit 1):
#   35.0~~dev (Bromine)
#   dbl_max_alarm: exit 0: 0 alarms generated
#   hex_val: exit 0: Real     : [0. .. 0.]
#   hex_e: exit 0: Real     : [0. .. 0.]
#   flt_max: exit 0: Real     : [0. .. 0.]
#   suffix_d: exit 0: Real     : [1.5 .. 1.5]
#   infinity: exit 0: 1 alarm generated
#   infinity_nofail: exit 0: # numerors: Real     : [0. .. 0.]
#   RESULT: bug present (5 of 7 cases fail)
#
# Output before on 34.0~beta (exit 1):
#   34.0~beta (Selenium)
#   dbl_max_alarm: exit 0: 0 alarms generated
#   hex_val: exit 0: Real     : [0.048 .. 0.096]
#   hex_e: crash exit 125: Unexpected error (Failure("int_of_string")).
#   flt_max: crash exit 125: Unexpected error (Failure("int_of_string")).
#   suffix_d: crash exit 125: Unexpected error (Invalid_argument("Z.of_substring_base: invalid digit")).
#   infinity: crash exit 125: Unexpected error (Invalid_argument("Z.of_substring_base: invalid digit")).
#   infinity_nofail: crash exit 125: Unexpected error (Invalid_argument("Z.of_substring_base: invalid digit")).
#   RESULT: bug present (7 of 7 cases fail)
#
# Output after (patched master 28dbd8c23b, exit 0):
#   35.0~~dev (Bromine)
#   dbl_max_alarm: exit 0: 1 alarm generated
#   hex_val: exit 0: Real     : [3. .. 6.]
#   hex_e: exit 0: Real     : [1.875 .. 1.875]
#   flt_max: exit 0: Real     : [3.40282346639e+38 .. 3.40282346639e+38]
#   suffix_d: exit 0: Real     : [1.5 .. 1.5]
#   infinity: exit 0: 1 alarm generated
#   infinity_nofail: exit 0: # numerors: ⊤
#   RESULT: fixed
set -u
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=55-eva-numerors-float-literal-parsing
tmp=$(mktemp -d)
fail=0
total=0
frama-c -version
run() { # $1: label, $2: define, $3: extra opts, $4: check pattern, $5: expected line once fixed
  total=$((total + 1))
  lbl=$1
  def=$2
  extra=$3
  pat=$4
  expect=$5
  # shellcheck disable=SC2086
  frama-c -machdep gcc_x86_64 -cpp-extra-args="-DCASE_$def" $extra \
    -eva -eva-domains numerors -eva-msg-key=d-numerors "$n.c" > "$tmp/$lbl.log" 2>&1
  rc=$?
  if [ "$rc" = 0 ]; then
    hit=$(grep -oE "$pat" "$tmp/$lbl.log" | head -n 1)
    got="exit 0: ${hit:-no match}"
  else
    err=$(grep -oE 'Unexpected error \(.*\)\.' "$tmp/$lbl.log" | head -n 1)
    got="crash exit $rc: ${err:-unknown}"
  fi
  echo "$lbl: $got"
  [ "$got" = "$expect" ] || fail=$((fail + 1))
}
run dbl_max_alarm dbl_max_alarm '' '1 alarm generated|0 alarms generated' 'exit 0: 1 alarm generated'
run hex_val hex_val '' 'Real[ ]*: \[[^]]+\]' 'exit 0: Real     : [3. .. 6.]'
run hex_e hex_e '' 'Real[ ]*: \[[^]]+\]' 'exit 0: Real     : [1.875 .. 1.875]'
run flt_max flt_max '' 'Real[ ]*: \[[^]]+\]' 'exit 0: Real     : [3.40282346639e+38 .. 3.40282346639e+38]'
run suffix_d suffix_d '' 'Real[ ]*: \[[^]]+\]' 'exit 0: Real     : [1.5 .. 1.5]'
run infinity infinity '' '1 alarm generated' 'exit 0: 1 alarm generated'
run infinity_nofail infinity '-warn-special-float none' '# numerors: .*' 'exit 0: # numerors: ⊤'
rm -rf "$tmp"
if [ "$fail" = 0 ]; then echo "RESULT: fixed"; exit 0
else echo "RESULT: bug present ($fail of $total cases fail)"; exit 1
fi
