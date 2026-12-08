#!/bin/sh
# Issue 165: [Eva] Global initialization bugs in initialization.ml for unions
# and -lib-entry (non-first volatile union member, const union member pinning
# mutable sibling, and Self.fatal crash on const fc_mutable StrInit).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == non-first volatile union member (165-eva-init-union-volatile-lib-entry-volatile.c) ==
#     u IN {0}
#     r IN {0}
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == -lib-entry const union member overwrite (165-eva-init-union-volatile-lib-entry-const.c) ==
#     u{.a; .b} IN {42}
#     r IN {42}
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == -lib-entry const fc_mutable StrInit crash (165-eva-init-union-volatile-lib-entry-mutable.c) ==
#   [eva] Failure: Initializer StrInit for variable s, which is not a char array
#   [kernel] Plug-in eva aborted: internal error (Initializer StrInit for variable s, which is not a char array).
#   rc=4
#   RESULT: bug present (vol_ok=0, const_ok=0, mut_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=165-eva-init-union-volatile-lib-entry
tmp=$(mktemp -d)
frama-c -version

echo "== non-first volatile union member ($n-volatile.c) =="
frama-c -no-unicode -eva "$n-volatile.c" -then -report >"$tmp/vol.log" 2>&1
rc1=$?
grep -E '^[[:space:]]+u IN|^[[:space:]]+r IN|Assertions ' "$tmp/vol.log" || true

echo "== -lib-entry const union member overwrite ($n-const.c) =="
frama-c -no-unicode -eva -lib-entry "$n-const.c" -then -report >"$tmp/const.log" 2>&1
rc2=$?
grep -E '^[[:space:]]+u\{|^[[:space:]]+u IN|^[[:space:]]+r IN|Assertions ' "$tmp/const.log" || true

echo "== -lib-entry const fc_mutable StrInit crash ($n-mutable.c) =="
frama-c -no-unicode -eva -lib-entry "$n-mutable.c" >"$tmp/mut.log" 2>&1
rc3=$?
grep -E 'Failure:|aborted:|s\[0\]|__retres IN' "$tmp/mut.log" || true
echo "rc=$rc3"

ok_vol=0
if [ "$rc1" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/vol.log"; then
  ok_vol=1
fi
ok_const=0
if [ "$rc2" = 0 ] && grep -qE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/const.log"; then
  ok_const=1
fi
ok_mut=0
if [ "$rc3" = 0 ] && ! grep -q 'aborted: internal error' "$tmp/mut.log"; then
  ok_mut=1
fi

rm -rf "$tmp"
if [ "$ok_vol" = 1 ] && [ "$ok_const" = 1 ] && [ "$ok_mut" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (vol_ok=$ok_vol, const_ok=$ok_const, mut_ok=$ok_mut)"
  exit 1
fi
