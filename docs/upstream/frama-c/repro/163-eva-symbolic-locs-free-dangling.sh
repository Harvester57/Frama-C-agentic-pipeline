#!/bin/sh
# Issue 163: [Eva] Symbolic locations keeps bindings pointing into freed
# bases after free(), masking cvalue's \dangling(&t[i]) alarm.
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/163-eva-symbolic-locs-free-dangling.patch
#         built and installed (after).
# Command, from this directory:
#   docker run --rm -v "$PWD:/w" -w /w --entrypoint sh <image> \
#     163-eva-symbolic-locs-free-dangling.sh
#
# Output before (master 438c6df4 and 34.0~beta):
#   1 escaping address (only !\dangling(&p); !\dangling(&t[i]) is missing)
#   RESULT: bug present (rc=0, dangling_ti=0, alarms=0)
#
# Output after (master 438c6df4 + patches/163-eva-symbolic-locs-free-dangling.patch):
#   assert ¬\dangling(&t[i]);
#   2 escaping addresses
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=163-eva-symbolic-locs-free-dangling
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-domains symbolic-locations "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'dangling|escaping address' "$tmp/eva.log" || true
ok_ti=$(grep -c 'dangling(&t\[i\])' "$tmp/eva.log" || true)
ok_alarms=$(grep -c '2 escaping addresses' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_ti" -ge 1 ] && [ "$ok_alarms" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (rc=$rc, dangling_ti=$ok_ti, alarms=$ok_alarms)"
  exit 1
fi
