#!/bin/sh
# Issue 183: [Kernel] __attribute__((private)) or ((public)) on a formal
# parameter crashes Translate_lightweight.annotateFunFromDeclspec.annotate_var
# with Assertion failed (line 94, exit code 125).
#
# Images: framac-dropin-src:local (master 438c6df4) and
#         framac-analysis:latest (34.0~beta).
#
# Output on master 438c6df4 (34.0~beta prints the same with
# "34.0~beta (Selenium)"):
#   35.0~~dev (Bromine)
#   [kernel] Unexpected error (File "src/kernel/internals/typing/translate_lightweight.ml", line 94, characters 15-21: Assertion failed).
#   RESULT: bug present (exit=125)
#
# Expected after fix:
#   No crash (exit code 0 or user error, never exit 125 / Assertion failed).
#   RESULT: fixed (exit 0)
set -u
eval "$(opam env 2>/dev/null || true)"
if [ -d /home/opam/.opam/5.5/bin ]; then
  PATH="/home/opam/.opam/5.5/bin:$PATH"
  export PATH
fi
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=183-kernel-translate-lightweight-private-formal-crash
tmp=$(mktemp -d)
frama-c -version

frama-c -no-unicode "$n.c" >"$tmp/out.log" 2>&1
rc=$?
grep -E 'Unexpected error|Assertion failed' "$tmp/out.log" || true

ok=1
if [ "$rc" = 125 ] || grep -qE 'Unexpected error|Assertion failed' "$tmp/out.log"; then
  ok=0
fi

rm -rf "$tmp"
if [ "$ok" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (exit=$rc)"
  exit 1
fi
