#!/bin/sh
# Issue 157: [Eva] Builtins_string.return_pointer overwrites Base.null
# instead of joining NULL (plugins/eva/src/domains/cvalue/builtins_string.ml).
#
# Images: framac-master-audit:438c6df4 (master 438c6df4, before),
#         framac-analysis:latest (34.0~beta), and the master tree with
#         ../patches/157-eva-builtins-string-return-pointer-null.patch
#         built and installed (after).
#
# Output before (master 438c6df4; 34.0~beta prints the same):
#   35.0~~dev (Bromine)
#     res_strchr ∈ {0}
#     res_memchr ∈ {0}
#     res_wcschr ∈ {0}
#     res_wmemchr ∈ {0}
#     __retres ∈ {0}
#   RESULT: bug present (strchr=0, memchr=0, wcschr=0, wmemchr=0)
#
# Output after fix:
#   35.0~~dev (Bromine)
#     res_strchr ∈ {0; 256}
#     res_memchr ∈ {0; 256}
#     res_wcschr ∈ {0; 512}
#     res_wmemchr ∈ {0; 512}
#     __retres ∈ [0..4]
#   RESULT: fixed
set -u
eval "$(opam env 2>/dev/null || true)"
command -v frama-c >/dev/null 2>&1 || { echo "frama-c is not in PATH" >&2; exit 2; }
n=157-eva-builtins-string-return-pointer-null
tmp=$(mktemp -d)
frama-c -version
frama-c -eva -eva-builtins-auto -absolute-valid-range 0x100-0x2ff "$n.c" >"$tmp/eva.log" 2>&1
rc=$?
grep -E 'res_strchr ∈|res_memchr ∈|res_wcschr ∈|res_wmemchr ∈|__retres ∈' "$tmp/eva.log" || true
ok_s=$(grep -c 'res_strchr ∈ {0; 256}' "$tmp/eva.log" || true)
ok_m=$(grep -c 'res_memchr ∈ {0; 256}' "$tmp/eva.log" || true)
ok_ws=$(grep -c 'res_wcschr ∈ {0; 512}' "$tmp/eva.log" || true)
ok_wm=$(grep -c 'res_wmemchr ∈ {0; 512}' "$tmp/eva.log" || true)
rm -rf "$tmp"
if [ "$rc" = 0 ] && [ "$ok_s" = 1 ] && [ "$ok_m" = 1 ] && [ "$ok_ws" = 1 ] && [ "$ok_wm" = 1 ]; then
  echo "RESULT: fixed"
  exit 0
else
  echo "RESULT: bug present (strchr=$ok_s, memchr=$ok_m, wcschr=$ok_ws, wmemchr=$ok_wm)"
  exit 1
fi
