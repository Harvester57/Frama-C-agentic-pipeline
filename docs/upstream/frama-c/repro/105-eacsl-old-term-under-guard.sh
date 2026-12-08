#!/bin/sh
# Package 105: E-ACSL evaluates \old / \at terms eagerly at their label even
# when an enclosing guard makes them unneeded, triggering false E-ACSL RTE
# failures on valid calls.
#
# Images: framac-eva-audit-trial:382121d (35.0~~dev, master 382121def1) and
# framac-analysis:latest (34.0~beta). From the repro directory:
#   docker run --rm --network=none -v "$PWD:/w" -w /w --entrypoint sh \
#     framac-analysis:latest 105-eacsl-old-term-under-guard.sh
#
# Observed output on master 382121def1 and 34.0~beta (before fix, exit code 1):
#   build: exit 0
#   guard_or(NULL): gcc=0 eacsl=134 repro.c:8: Error: E-ACSL RTE failed: \valid_read(&p->debug)
#   guard_implies(NULL): gcc=0 eacsl=134 repro.c:16: Error: E-ACSL RTE failed: \valid_read(p)
#   guard_and(NULL): gcc=0 eacsl=134 repro.c:25: Error: E-ACSL RTE failed: \valid_read(p)
#   guard_cond(NULL): gcc=0 eacsl=134 repro.c:34: Error: E-ACSL RTE failed: \valid_read(p)
#   guard_behavior(NULL): gcc=0 eacsl=134 repro.c:44: Error: E-ACSL RTE failed: \valid_read(p)
#   guard_div(0): gcc=0 eacsl=134 repro.c:53: Error: E-ACSL RTE failed: d ≢ 0
#   guard_at(NULL): gcc=0 eacsl=134 repro.c:67: Error: E-ACSL RTE failed: \valid_read(q)
#
# Expected output after fix (exit code 0):
#   all 7 cases report gcc=0 eacsl=0.
set -u
n=105-eacsl-old-term-under-guard
tmp=$(mktemp -d)
cp "$n.c" "$tmp/repro.c"
cd "$tmp" || exit 1
frama-c -version
e-acsl-gcc -q -c -O prog repro.c > build.log 2>&1
brc=$?
echo "build: exit $brc"
if [ "$brc" -ne 0 ] || [ ! -x prog.e-acsl ]; then
  cat build.log
  rm -rf "$tmp"
  exit 1
fi
failed=0
i=0
for label in "guard_or(NULL)" "guard_implies(NULL)" "guard_and(NULL)" \
  "guard_cond(NULL)" "guard_behavior(NULL)" "guard_div(0)" "guard_at(NULL)"; do
  set --
  j=0
  while [ "$j" -lt "$i" ]; do set -- "$@" x; j=$((j + 1)); done
  ./prog "$@" > /dev/null 2>&1
  grc=$?
  ./prog.e-acsl "$@" > run.log 2>&1
  erc=$?
  if [ "$grc" -ne 0 ] || [ "$erc" -ne 0 ]; then
    failed=1
  fi
  err_line=$(grep -m1 'Error:' run.log)
  pred_line=$(awk '/The failing predicate is:/{f=2; next} f>0{f--; if(f==0){sub(/^[[:space:]]+/, ""); sub(/\.$/, ""); print; exit}}' run.log)
  printf '%s\n' "$label: gcc=$grc eacsl=$erc${err_line:+ $err_line}${pred_line:+ $pred_line}"
  i=$((i + 1))
done
rm -rf "$tmp"
exit "$failed"
