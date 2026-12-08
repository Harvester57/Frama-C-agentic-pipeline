#!/bin/sh
# Issue 200: [Eva] Equality_domain.coop_eval returns Alarmset.none, silently
# suppressing dangling-pointer alarms after free() or leave_scope (GH #198):
#   1. Heap pointer equality across free() ($n-free.c)
#   2. Stack pointer equality across block leave_scope ($n-scope.c)
#
# Image: framac-dropin-src:local (35.0~~dev Bromine, master 438c6df4c2).
#
# Exits 1 when any dangling-pointer alarm is suppressed under cvalue,equality,
# 0 when all expected alarms are preserved.
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
cd "$(dirname -- "$0")" || exit 2
n=200-eva-equality-coop-eval-suppresses-dangling-alarms
tmp=$(mktemp -d)
frama-c -version

echo "== 1a. free() baseline: cvalue only ($n-free.c) =="
frama-c -no-unicode -eva -eva-domains cvalue "$n-free.c" >"$tmp/free_cv.log" 2>&1
grep -E 'assert !\\dangling|alarms generated' "$tmp/free_cv.log" || true

echo "== 1b. free() with equality: cvalue,equality ($n-free.c) =="
frama-c -no-unicode -eva -eva-domains cvalue,equality "$n-free.c" >"$tmp/free_eq.log" 2>&1
rc_free=$?
grep -E 'assert !\\dangling|alarms generated' "$tmp/free_eq.log" || true

echo "== 2a. leave_scope baseline: cvalue only ($n-scope.c) =="
frama-c -no-unicode -eva -eva-domains cvalue "$n-scope.c" >"$tmp/scope_cv.log" 2>&1
grep -E 'assert !\\dangling|alarms generated' "$tmp/scope_cv.log" || true

echo "== 2b. leave_scope with equality: cvalue,equality ($n-scope.c) =="
frama-c -no-unicode -eva -eva-domains cvalue,equality "$n-scope.c" >"$tmp/scope_eq.log" 2>&1
rc_scope=$?
grep -E 'assert !\\dangling|alarms generated' "$tmp/scope_eq.log" || true

ok_free=0
if [ "$rc_free" = 0 ] \
   && grep -Fq 'assert !\dangling(&q);' "$tmp/free_eq.log" \
   && grep -Fq 'assert !\dangling(&p);' "$tmp/free_eq.log"; then
  ok_free=1
fi

ok_scope=0
if [ "$rc_scope" = 0 ] \
   && grep -Fq 'assert !\dangling(&q);' "$tmp/scope_eq.log" \
   && grep -Fq 'assert !\dangling(&p);' "$tmp/scope_eq.log"; then
  ok_scope=1
fi

rm -rf "$tmp"
if [ "$ok_free" = 1 ] && [ "$ok_scope" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (free=$ok_free, scope=$ok_scope)"
  exit 1
fi
