#!/bin/sh
# Issue 175: [Eva] Mthread lockset register, unlock error fallback, CFG
# call-argument protection context, and imprecise thread hooks are unsound.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   == imprecise lock (175-eva-mthread-register-lockset-and-hooks-lock.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == imprecise unlock (175-eva-mthread-register-lockset-and-hooks-unlock.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == cfg call-arg race (175-eva-mthread-register-lockset-and-hooks-cfg.c) ==
#       g  protected by m1
#       g: Read by <main>, Write by w: protected by m1
#       none
#   == imprecise thread_start (175-eva-mthread-register-lockset-and-hooks-start.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   == imprecise thread_create (175-eva-mthread-register-lockset-and-hooks-create.c) ==
#     Assertions        1 valid     0 unknown     0 invalid      1 total
#   RESULT: bug present (lock_ok=0, unlock_ok=0, cfg_ok=0, start_ok=0, create_ok=0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=175-eva-mthread-register-lockset-and-hooks
tmp=$(mktemp -d)
frama-c -version

echo "== imprecise lock ($n-lock.c) =="
frama-c -no-unicode -eva -mthread "$n-lock.c" -then -report >"$tmp/lock.log" 2>&1
rc1=$?
grep -E 'Assertions |Assertion \(|Warning:.*mutex' "$tmp/lock.log" || true

echo "== imprecise unlock ($n-unlock.c) =="
frama-c -no-unicode -eva -mthread "$n-unlock.c" -then -report >"$tmp/unlock.log" 2>&1
rc2=$?
grep -E 'Assertions |Assertion \(|Warning:.*mutex|protected by' "$tmp/unlock.log" || true

echo "== cfg call-arg race ($n-cfg.c) =="
frama-c -no-unicode -eva -mthread \
  -eva-msg-key data-races,shared-memory:mutex,shared-memory:mutex-details \
  "$n-cfg.c" >"$tmp/cfg.log" 2>&1
rc3=$?
grep -E 'protected by|unprotected|Possible read/write data races:|^[[:space:]]+none$' "$tmp/cfg.log" || true

echo "== imprecise thread_start ($n-start.c) =="
frama-c -no-unicode -eva -mthread "$n-start.c" -then -report >"$tmp/start.log" 2>&1
rc4=$?
grep -E 'Assertions |Assertion \(|Warning:.*thread|Analysis performed' "$tmp/start.log" || true

echo "== imprecise thread_create ($n-create.c) =="
frama-c -no-unicode -eva -mthread "$n-create.c" -then -report >"$tmp/create.log" 2>&1
rc5=$?
grep -E 'Assertions |Assertion \(|Warning:.*thread|Analysis performed' "$tmp/create.log" || true

ok_lock=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/lock.log" || true)
ok_unlock=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/unlock.log" || true)
ok_cfg=$(grep -cE 'read by <main>.*unprotected|g: Read by <main>, Write by w: unprotected' "$tmp/cfg.log" || true)
ok_start=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/start.log" || true)
ok_create=$(grep -cE 'Assertions[[:space:]]+0 valid[[:space:]]+1 unknown[[:space:]]+0 invalid' "$tmp/create.log" || true)
rm -rf "$tmp"

if [ "$rc1" = 0 ] && [ "$rc2" = 0 ] && [ "$rc3" = 0 ] && [ "$rc4" = 0 ] && [ "$rc5" = 0 ] \
   && [ "$ok_lock" = 1 ] && [ "$ok_unlock" = 1 ] && [ "$ok_cfg" -ge 1 ] \
   && [ "$ok_start" = 1 ] && [ "$ok_create" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (lock_ok=$ok_lock, unlock_ok=$ok_unlock, cfg_ok=$ok_cfg, start_ok=$ok_start, create_ok=$ok_create)"
  exit 1
fi
