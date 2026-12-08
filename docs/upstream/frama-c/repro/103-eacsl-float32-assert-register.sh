#!/bin/sh
# Issue 103: [E-ACSL] Assert.fkind_to_string uses Printer.pp_fkind, producing
# unregistered RTL symbols __e_acsl_assert_register__Float32 and
# __e_acsl_assert_register__Float64 for _Float32 / _Float64 terms in assertions.
#
# Images: framac-eva-audit-trial:382121d (master 382121def1) and
#         framac-analysis:latest (34.0~beta); same "before" output on both.
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     103-eacsl-float32-assert-register.sh
#
# Output before (master 382121def1; 34.0~beta prints the same), exit 1:
#   _Float32: FAIL (E_ACSL__Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float32"))
#   _Float64: FAIL (E_ACSL__Rtl.Symbols.Unregistered("__e_acsl_assert_register__Float64"))
#   RESULT: bug present (2 of 2 checks fail)
#
# Output after (master 382121def1 with
# patches/103-eacsl-float32-assert-register.patch installed), exit 0:
#   _Float32: ok
#   _Float64: ok
#   RESULT: fixed
set -u
tmp=${TMPDIR:-/tmp}/repro103.$$
mkdir -p "$tmp"
failed=0
n=0

check_case() {
  label=$1
  src=$2
  n=$((n + 1))
  e-acsl-gcc -q -X -o "$tmp/$label.inst.c" -O "$tmp/$label" "$src" > "$tmp/$label.log" 2>&1
  rc=$?
  if [ "$rc" = 0 ] && "$tmp/$label.e-acsl" > "$tmp/$label.run.log" 2>&1; then
    printf '%s\n' "$label: ok"
  else
    err=$(grep -o 'E_ACSL__Rtl\.Symbols\.Unregistered("[^"]*")' "$tmp/$label.log" | head -n 1)
    printf '%s\n' "$label: FAIL (${err:-exit $rc})"
    failed=$((failed + 1))
  fi
}

check_case "_Float32" "103-eacsl-float32-assert-register.c"
grep -v 'f32' "103-eacsl-float32-assert-register.c" > "$tmp/f64.c"
check_case "_Float64" "$tmp/f64.c"

rm -rf "$tmp"
if [ "$failed" = 0 ]; then
  printf '%s\n' "RESULT: fixed"
  exit 0
else
  printf '%s\n' "RESULT: bug present ($failed of $n checks fail)"
  exit 1
fi
